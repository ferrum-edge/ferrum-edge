use ferrum_edge::config::types::{
    AuthMode, BackendScheme, BackendTlsConfig, Consumer, DispatchKind, GatewayConfig,
    H2UpgradePolicy, LocalityPreference, MeshSdConfig, PluginAssociation, PluginConfig,
    PluginScope, Proxy, ResolvedPortOverride, ResolvedSubsetTrafficPolicy, RetryConfig, SdProvider,
    ServiceDiscoveryConfig, Upstream, UpstreamPortOverride, UpstreamTarget, hosts_overlap,
    route_conflict_index_steps_for_test, route_conflict_pair_checks_for_test,
    upstream_tls_projections_for_test, validate_host_entry, validate_resource_id, wildcard_matches,
};
use ferrum_edge::modes::mesh::config::{
    AppProtocol, MeshConfig, MeshService, MeshTracingConfig, ServicePort, TracingProvider,
};
use ferrum_edge::time_compat::UtcTimestamp;
use std::collections::HashMap;

/// Helper to create a minimal proxy with required fields.
fn make_proxy(id: &str, listen_path: &str) -> Proxy {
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
        pool_tcp_keepalive_seconds: None,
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

/// Helper to create a minimal consumer.
fn make_consumer(id: &str, username: &str) -> Consumer {
    Consumer {
        labels: Default::default(),
        id: id.into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        username: username.into(),
        custom_id: None,
        credentials: HashMap::new(),
        acl_groups: Vec::new(),
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

/// Helper to create a minimal upstream.
fn make_upstream(id: &str) -> Upstream {
    Upstream {
        labels: Default::default(),
        id: id.into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: None,
        targets: vec![UpstreamTarget {
            host: "localhost".into(),
            port: 3000,
            service_port_policy_key: None,
            weight: 100,
            tags: HashMap::new(),
            locality: None,
            path: None,
        }],
        algorithm: Default::default(),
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
fn upstream_target_service_port_policy_key_is_derived_not_serialized() {
    let target = UpstreamTarget {
        host: "10.0.0.1".to_string(),
        port: 8080,
        service_port_policy_key: Some(80),
        weight: 1,
        tags: HashMap::new(),
        locality: None,
        path: None,
    };

    let serialized = serde_json::to_value(&target).expect("serialize target");
    assert!(
        serialized.get("service_port_policy_key").is_none(),
        "derived policy key must not be emitted into config JSON"
    );

    // `UpstreamTarget` is closed (1.0 config freeze), so config JSON that
    // tries to set the derived key is refused rather than silently ignored.
    let error = serde_json::from_value::<UpstreamTarget>(serde_json::json!({
        "host": "10.0.0.1",
        "port": 8080,
        "service_port_policy_key": 80,
        "weight": 1
    }))
    .expect_err("config JSON must not be able to set the derived policy key");
    assert!(
        error.to_string().contains("service_port_policy_key"),
        "the refusal must name the derived key: {error}"
    );
}

#[test]
fn upstream_backend_tls_sni_and_sans_round_trip_through_serde() {
    let mut upstream = make_upstream("tls-upstream");
    upstream.backend_tls_sni = Some("reviews.mesh.internal".to_string());
    upstream.backend_tls_san_allow_list = vec![
        "reviews.mesh.internal".to_string(),
        "spiffe://cluster.local/ns/default/sa/reviews".to_string(),
    ];

    let json = serde_json::to_string(&upstream).expect("serialize upstream");
    let parsed: Upstream = serde_json::from_str(&json).expect("deserialize upstream");

    assert_eq!(
        parsed.backend_tls_sni.as_deref(),
        Some("reviews.mesh.internal")
    );
    assert_eq!(
        parsed.backend_tls_san_allow_list,
        upstream.backend_tls_san_allow_list
    );
}

#[test]
fn upstream_backend_tls_new_fields_default_when_absent() {
    let upstream: Upstream = serde_json::from_value(serde_json::json!({
        "id": "old-upstream",
        "targets": [{"host": "reviews.default.svc.cluster.local", "port": 8080}]
    }))
    .expect("old upstream shape should deserialize");

    assert!(upstream.backend_tls_sni.is_none());
    assert!(upstream.backend_tls_san_allow_list.is_empty());
    assert!(upstream.source_locality.is_none());
    assert!(upstream.locality_lb_setting.is_none());
    assert!(upstream.targets[0].locality.is_none());

    let json = serde_json::to_value(&upstream).expect("serialize upstream");
    let object = json.as_object().expect("upstream object");
    assert!(!object.contains_key("backend_tls_sni"));
    assert!(!object.contains_key("backend_tls_san_allow_list"));
    assert!(!object.contains_key("source_locality"));
    assert!(
        !object.contains_key("locality_lb_setting"),
        "locality_lb_setting must be omitted from serialized JSON when None"
    );
    assert!(
        !object["targets"][0]
            .as_object()
            .expect("target object")
            .contains_key("locality")
    );
}

#[test]
fn upstream_locality_lb_setting_round_trips_through_serde() {
    use std::collections::BTreeMap;

    use ferrum_edge::config::types::{
        LocalityDistribute, LocalityFailover, UpstreamLocalityLbSetting,
    };

    let mut upstream: Upstream = serde_json::from_value(serde_json::json!({
        "id": "u",
        "targets": [{"host": "reviews", "port": 8080}]
    }))
    .expect("upstream deserialize");
    let mut to = BTreeMap::new();
    to.insert("us-west".to_string(), 80u32);
    to.insert("us-east".to_string(), 20u32);
    upstream.locality_lb_setting = Some(UpstreamLocalityLbSetting {
        enabled: true,
        distribute: vec![LocalityDistribute {
            from: "us-west/us-west-1/a".to_string(),
            to,
        }],
        failover: vec![LocalityFailover {
            from: "us-west".to_string(),
            to: "us-east".to_string(),
        }],
        failover_priority: Vec::new(),
    });

    let json = serde_json::to_value(&upstream).expect("serialize upstream");
    let setting = json
        .as_object()
        .expect("object")
        .get("locality_lb_setting")
        .expect("locality_lb_setting present in JSON")
        .as_object()
        .expect("locality_lb_setting object");
    assert_eq!(setting.get("enabled"), Some(&serde_json::json!(true)));
    let distribute = setting
        .get("distribute")
        .expect("distribute key")
        .as_array();
    assert_eq!(distribute.map(|a| a.len()), Some(1));

    let round_tripped: Upstream = serde_json::from_value(json).expect("round-trip");
    let setting = round_tripped
        .locality_lb_setting
        .as_ref()
        .expect("setting round-trips");
    assert!(setting.enabled);
    assert_eq!(setting.distribute.len(), 1);
    assert_eq!(setting.distribute[0].from, "us-west/us-west-1/a");
    assert_eq!(setting.distribute[0].to.get("us-west"), Some(&80u32));
    assert_eq!(setting.distribute[0].to.get("us-east"), Some(&20u32));
    assert_eq!(setting.failover.len(), 1);
    assert_eq!(setting.failover[0].from, "us-west");
    assert_eq!(setting.failover[0].to, "us-east");
}

#[test]
fn parse_failover_priority_entry_rejects_adversarial_shapes() {
    use ferrum_edge::config::types::parse_failover_priority_entry;

    assert!(parse_failover_priority_entry("").is_none());
    assert!(parse_failover_priority_entry("   ").is_none());
    assert!(parse_failover_priority_entry(" leading").is_none());
    assert!(parse_failover_priority_entry("trailing ").is_none());
    assert!(parse_failover_priority_entry("=novalue").is_none());
    assert_eq!(
        parse_failover_priority_entry("version"),
        Some(("version", None))
    );
    assert!(parse_failover_priority_entry("version=a=b").is_none());
    assert_eq!(
        parse_failover_priority_entry("version="),
        Some(("version", Some("")))
    );
    assert_eq!(
        parse_failover_priority_entry("topology.kubernetes.io/region"),
        Some(("topology.kubernetes.io/region", None))
    );
}

#[test]
fn upstream_locality_lb_setting_failover_priority_round_trips_through_serde() {
    use ferrum_edge::config::types::UpstreamLocalityLbSetting;

    let mut upstream: Upstream = serde_json::from_value(serde_json::json!({
        "id": "u",
        "targets": [{"host": "reviews", "port": 8080}]
    }))
    .expect("upstream deserialize");
    upstream.locality_lb_setting = Some(UpstreamLocalityLbSetting {
        enabled: true,
        distribute: Vec::new(),
        failover: Vec::new(),
        failover_priority: vec![
            "topology.kubernetes.io/region".to_string(),
            "version=v1".to_string(),
        ],
    });

    let json = serde_json::to_value(&upstream).expect("serialize");
    let setting = json["locality_lb_setting"]
        .as_object()
        .expect("locality_lb_setting object");
    assert_eq!(
        setting.get("failover_priority"),
        Some(&serde_json::json!([
            "topology.kubernetes.io/region",
            "version=v1"
        ]))
    );
    assert!(setting.get("distribute").is_none());
    assert!(setting.get("failover").is_none());

    let round_tripped: Upstream = serde_json::from_value(json).expect("round-trip");
    let setting = round_tripped
        .locality_lb_setting
        .as_ref()
        .expect("setting round-trips");
    assert_eq!(
        setting.failover_priority,
        vec![
            "topology.kubernetes.io/region".to_string(),
            "version=v1".to_string(),
        ]
    );
}

#[test]
fn upstream_port_override_locality_lb_setting_round_trips_through_serde() {
    use std::collections::BTreeMap;

    use ferrum_edge::config::types::{
        LocalityDistribute, LocalityFailover, UpstreamLocalityLbSetting, UpstreamPortOverride,
    };

    // Default UpstreamPortOverride has no locality_lb_setting and must omit
    // the key when serialized so old DPs reading new slices see a no-op.
    let default_override = UpstreamPortOverride::default();
    let default_json = serde_json::to_value(&default_override).expect("serialize default");
    let object = default_json.as_object().expect("object");
    assert!(
        !object.contains_key("locality_lb_setting"),
        "UpstreamPortOverride.locality_lb_setting must be omitted when None"
    );

    let mut to = BTreeMap::new();
    to.insert("us-west".to_string(), 70u32);
    to.insert("us-east".to_string(), 30u32);
    let override_with_locality = UpstreamPortOverride {
        locality_lb_setting: Some(UpstreamLocalityLbSetting {
            enabled: true,
            distribute: vec![LocalityDistribute {
                from: "us-west/us-west-1/a".to_string(),
                to,
            }],
            failover: vec![LocalityFailover {
                from: "us-west".to_string(),
                to: "us-east".to_string(),
            }],
            failover_priority: Vec::new(),
        }),
        ..UpstreamPortOverride::default()
    };

    let json = serde_json::to_value(&override_with_locality).expect("serialize override");
    let object = json.as_object().expect("object");
    assert!(
        object.contains_key("locality_lb_setting"),
        "locality_lb_setting must be present when Some"
    );

    let round_tripped: UpstreamPortOverride =
        serde_json::from_value(json).expect("round-trip override");
    let setting = round_tripped
        .locality_lb_setting
        .as_ref()
        .expect("locality_lb_setting present after round-trip");
    assert!(setting.enabled);
    assert_eq!(setting.distribute.len(), 1);
    assert_eq!(setting.distribute[0].from, "us-west/us-west-1/a");
    assert_eq!(setting.distribute[0].to.get("us-west"), Some(&70u32));
    assert_eq!(setting.failover[0].from, "us-west");
    assert_eq!(setting.failover[0].to, "us-east");
}

#[test]
fn upstream_port_override_connection_pool_http_fields_round_trip_through_serde() {
    use ferrum_edge::config::types::UpstreamPortOverride;

    // Default omits the three new HTTP fields so old DPs reading new slices
    // see a no-op (wire-compatibility invariant for `#[serde(default,
    // skip_serializing_if = "Option::is_none")]`).
    let default_override = UpstreamPortOverride::default();
    let default_json = serde_json::to_value(&default_override).expect("serialize default");
    let object = default_json.as_object().expect("object");
    for field in ["http_idle_timeout_ms", "h2_max_concurrent_streams"] {
        assert!(
            !object.contains_key(field),
            "UpstreamPortOverride.{field} must be omitted when None (wire compatibility)"
        );
    }

    // Round-trip with each field set independently — verifies that partial
    // overlays don't auto-fill the other fields.
    let override_with_http = UpstreamPortOverride {
        http_idle_timeout_ms: Some(90_000),
        h2_max_concurrent_streams: Some(500),
        ..UpstreamPortOverride::default()
    };
    let json = serde_json::to_value(&override_with_http).expect("serialize override");
    let object = json.as_object().expect("object");
    assert_eq!(
        object.get("http_idle_timeout_ms"),
        Some(&serde_json::json!(90_000))
    );
    assert_eq!(
        object.get("h2_max_concurrent_streams"),
        Some(&serde_json::json!(500))
    );

    let round_tripped: UpstreamPortOverride =
        serde_json::from_value(json).expect("round-trip override");
    assert_eq!(round_tripped.http_idle_timeout_ms, Some(90_000));
    assert_eq!(round_tripped.h2_max_concurrent_streams, Some(500));
}

/// codex round-3 Finding 3: `H2UpgradePolicy` must deserialize from the
/// operator-facing Istio spelling (`DO_NOT_UPGRADE`, SCREAMING_SNAKE_CASE, like
/// the sibling `MeshSimpleLb`) — not the Rust variant name `DoNotUpgrade` — so a
/// native/file mesh slice (`FERRUM_MESH_CONFIG_PROTOCOL=file`) or an xDS carrier
/// authored with the Istio value parses. The snake alias is also accepted.
#[test]
fn h2_upgrade_policy_serde_uses_istio_screaming_names_with_snake_alias() {
    use ferrum_edge::config::types::H2UpgradePolicy;

    // Istio SCREAMING_SNAKE_CASE form (the canonical operator-facing spelling).
    for (s, expected) in [
        ("\"DEFAULT\"", H2UpgradePolicy::Default),
        ("\"UPGRADE\"", H2UpgradePolicy::Upgrade),
        ("\"DO_NOT_UPGRADE\"", H2UpgradePolicy::DoNotUpgrade),
    ] {
        let parsed: H2UpgradePolicy = serde_json::from_str(s).expect("parse SCREAMING form");
        assert_eq!(parsed, expected, "SCREAMING form {s} must parse");
    }

    // snake_case aliases also accepted for ergonomics.
    for (s, expected) in [
        ("\"default\"", H2UpgradePolicy::Default),
        ("\"upgrade\"", H2UpgradePolicy::Upgrade),
        ("\"do_not_upgrade\"", H2UpgradePolicy::DoNotUpgrade),
    ] {
        let parsed: H2UpgradePolicy = serde_json::from_str(s).expect("parse snake alias");
        assert_eq!(parsed, expected, "snake alias {s} must parse");
    }

    // Serialization emits the canonical SCREAMING form (carrier round-trip).
    assert_eq!(
        serde_json::to_value(H2UpgradePolicy::DoNotUpgrade).expect("serialize"),
        serde_json::json!("DO_NOT_UPGRADE")
    );

    // The real file-config path: `MeshConnectionPoolHttp.h2_upgrade_policy`
    // deserialized with the Istio value must land on `DoNotUpgrade`.
    use ferrum_edge::modes::mesh::config::MeshConnectionPoolHttp;
    let http: MeshConnectionPoolHttp = serde_json::from_value(serde_json::json!({
        "h2_upgrade_policy": "DO_NOT_UPGRADE",
    }))
    .expect("MeshConnectionPoolHttp deserializes the Istio value");
    assert_eq!(http.h2_upgrade_policy, Some(H2UpgradePolicy::DoNotUpgrade));
}

#[test]
fn resolved_port_override_from_upstream_override_projects_http_fields() {
    use ferrum_edge::config::types::{ResolvedPortOverride, UpstreamPortOverride};

    let port_override = UpstreamPortOverride {
        http_idle_timeout_ms: Some(60_000),
        h2_max_concurrent_streams: Some(250),
        ..UpstreamPortOverride::default()
    };

    let resolved = ResolvedPortOverride::from_upstream_override(&port_override)
        .expect("non-empty overlay produces Some");
    assert_eq!(resolved.http_idle_timeout_ms, Some(60_000));
    assert_eq!(resolved.h2_max_concurrent_streams, Some(250));

    // Empty overlay returns None so empty entries don't bloat
    // `Proxy.dispatch_port_overrides`.
    let empty = UpstreamPortOverride::default();
    assert!(
        ResolvedPortOverride::from_upstream_override(&empty).is_none(),
        "empty overlay must collapse to None"
    );
}

#[test]
fn resolve_upstream_tls_projects_sni_and_sans_to_proxy_cache() {
    let mut upstream = make_upstream("reviews-u");
    upstream.backend_tls_sni = Some("reviews.mesh.internal".to_string());
    upstream.backend_tls_san_allow_list =
        vec!["spiffe://cluster.local/ns/default/sa/reviews".to_string()];
    let mut proxy = make_proxy("reviews-p", "/reviews");
    proxy.upstream_id = Some("reviews-u".to_string());

    let mut config = GatewayConfig {
        upstreams: vec![upstream],
        proxies: vec![proxy],
        ..empty_config()
    };
    config.resolve_upstream_tls();

    let resolved = &config.proxies[0].resolved_tls;
    assert_eq!(resolved.sni.as_deref(), Some("reviews.mesh.internal"));
    assert_eq!(
        resolved.san_allow_list,
        vec!["spiffe://cluster.local/ns/default/sa/reviews".to_string()]
    );
}

#[test]
fn normalize_fields_rebuilds_upstream_resolved_tls_after_serde_round_trip() {
    let mut upstream = make_upstream("reviews-u");
    upstream.backend_tls_sni = Some("Reviews.Mesh.Internal".to_string());
    upstream.backend_tls_san_allow_list = vec!["Reviews.Mesh.Internal".to_string()];
    let mut proxy = make_proxy("reviews-p", "/reviews");
    proxy.upstream_id = Some("reviews-u".to_string());
    proxy.resolved_tls.sni = Some("stale.example".to_string());

    let config = GatewayConfig {
        upstreams: vec![upstream],
        proxies: vec![proxy],
        ..empty_config()
    };
    let json = serde_json::to_string(&config).expect("serialize config");
    let mut decoded: GatewayConfig = serde_json::from_str(&json).expect("deserialize config");
    assert_eq!(
        decoded.proxies[0].resolved_tls.sni, None,
        "resolved_tls is skipped on the wire and must be rebuilt"
    );

    decoded.normalize_fields();

    let resolved = &decoded.proxies[0].resolved_tls;
    assert_eq!(resolved.sni.as_deref(), Some("reviews.mesh.internal"));
    assert_eq!(resolved.san_allow_list, vec!["reviews.mesh.internal"]);
    assert_eq!(
        decoded.upstreams[0].backend_tls_sni.as_deref(),
        Some("reviews.mesh.internal")
    );
}

#[test]
fn normalize_fields_recomputes_per_port_tls_san_digests_after_serde_round_trip() {
    let mut upstream = make_upstream("reviews-u");
    upstream.port_overrides.insert(
        8443,
        UpstreamPortOverride {
            tls: Some(BackendTlsConfig {
                sni: Some("Reviews.Mesh.Internal".to_string()),
                san_allow_list: vec!["Reviews.Mesh.Internal".to_string()],
                ..BackendTlsConfig::default_verify()
            }),
            ..UpstreamPortOverride::default()
        },
    );
    upstream.port_overrides.insert(
        9443,
        UpstreamPortOverride {
            tls: Some(BackendTlsConfig {
                sni: Some("Ratings.Mesh.Internal".to_string()),
                san_allow_list: vec!["Ratings.Mesh.Internal".to_string()],
                ..BackendTlsConfig::default_verify()
            }),
            ..UpstreamPortOverride::default()
        },
    );

    let mut proxy = make_proxy("reviews-p", "/reviews");
    proxy.upstream_id = Some("reviews-u".to_string());

    let config = GatewayConfig {
        upstreams: vec![upstream],
        proxies: vec![proxy],
        ..empty_config()
    };
    let json = serde_json::to_string(&config).expect("serialize config");
    let mut decoded: GatewayConfig = serde_json::from_str(&json).expect("deserialize config");
    assert!(
        decoded.upstreams[0]
            .port_overrides
            .values()
            .all(|override_config| override_config
                .tls
                .as_ref()
                .is_some_and(|tls| tls.san_allow_list_key_digest.is_none())),
        "per-port TLS SAN digests are skipped on the wire and must be rebuilt"
    );

    decoded.normalize_fields();

    let dispatch_overrides = decoded.proxies[0]
        .dispatch_port_overrides
        .as_ref()
        .expect("dispatch port overrides projected");
    let reviews_tls = dispatch_overrides
        .get(&8443)
        .and_then(|override_config| override_config.tls.as_ref())
        .expect("reviews per-port TLS projected");
    let ratings_tls = dispatch_overrides
        .get(&9443)
        .and_then(|override_config| override_config.tls.as_ref())
        .expect("ratings per-port TLS projected");

    assert_eq!(reviews_tls.sni.as_deref(), Some("reviews.mesh.internal"));
    assert_eq!(reviews_tls.san_allow_list, vec!["reviews.mesh.internal"]);
    assert!(reviews_tls.san_allow_list_key_digest.is_some());
    assert!(ratings_tls.san_allow_list_key_digest.is_some());
    assert_ne!(
        reviews_tls.san_allow_list_key_digest, ratings_tls.san_allow_list_key_digest,
        "distinct per-port SAN policies must fragment backend pool keys"
    );
}

#[test]
fn normalize_fields_rebuilds_direct_proxy_resolved_tls_after_mutation() {
    let mut proxy = make_proxy("direct-p", "/direct");
    proxy.backend_tls_client_cert_path = Some("/certs/client.pem".to_string());
    proxy.backend_tls_client_key_path = Some("/certs/client-key.pem".to_string());
    proxy.backend_tls_server_ca_cert_path = Some("/certs/ca.pem".to_string());
    proxy.backend_tls_verify_server_cert = false;

    let mut config = GatewayConfig {
        proxies: vec![proxy],
        ..empty_config()
    };
    config.normalize_fields();

    let resolved = &config.proxies[0].resolved_tls;
    assert_eq!(
        resolved.client_cert_path.as_deref(),
        Some("/certs/client.pem")
    );
    assert_eq!(
        resolved.client_key_path.as_deref(),
        Some("/certs/client-key.pem")
    );
    assert_eq!(
        resolved.server_ca_cert_path.as_deref(),
        Some("/certs/ca.pem")
    );
    assert!(!resolved.verify_server_cert);
}

#[test]
fn normalize_fields_reprojects_resolved_tls_after_upstream_mutation() {
    let mut upstream = make_upstream("reviews-u");
    upstream.backend_tls_sni = Some("old.mesh.internal".to_string());
    let mut proxy = make_proxy("reviews-p", "/reviews");
    proxy.upstream_id = Some("reviews-u".to_string());

    let mut config = GatewayConfig {
        upstreams: vec![upstream],
        proxies: vec![proxy],
        ..empty_config()
    };
    config.normalize_fields();
    assert_eq!(
        config.proxies[0].resolved_tls.sni.as_deref(),
        Some("old.mesh.internal")
    );

    config.upstreams[0].backend_tls_sni = Some("New.Mesh.Internal".to_string());
    config.proxies[0].resolved_tls.sni = Some("stale.mesh.internal".to_string());
    config.normalize_fields();

    assert_eq!(
        config.proxies[0].resolved_tls.sni.as_deref(),
        Some("new.mesh.internal")
    );
}

#[test]
fn resolve_upstream_tls_refreshes_proxy_cache_after_upstream_mutation() {
    let mut upstream = make_upstream("reviews-u");
    upstream.backend_tls_server_ca_cert_path = Some("/mesh/ca-a.pem".to_string());
    upstream.backend_tls_sni = Some("reviews-a.mesh.internal".to_string());
    upstream.backend_tls_san_allow_list = vec!["reviews-a.mesh.internal".to_string()];
    upstream.backend_tls_verify_server_cert = false;

    let mut proxy = make_proxy("reviews-p", "/reviews");
    proxy.upstream_id = Some("reviews-u".to_string());

    let mut config = GatewayConfig {
        upstreams: vec![upstream],
        proxies: vec![proxy],
        ..empty_config()
    };
    config.resolve_upstream_tls();

    assert_eq!(
        config.proxies[0]
            .resolved_tls
            .server_ca_cert_path
            .as_deref(),
        Some("/mesh/ca-a.pem")
    );
    assert_eq!(
        config.proxies[0].resolved_tls.sni.as_deref(),
        Some("reviews-a.mesh.internal")
    );
    assert!(!config.proxies[0].resolved_tls.verify_server_cert);
    let first_digest = config.proxies[0]
        .resolved_tls
        .san_allow_list_key_digest
        .clone();

    config.upstreams[0].backend_tls_server_ca_cert_path = Some("/mesh/ca-b.pem".to_string());
    config.upstreams[0].backend_tls_sni = Some("reviews-b.mesh.internal".to_string());
    config.upstreams[0].backend_tls_san_allow_list = vec!["reviews-b.mesh.internal".to_string()];
    config.upstreams[0].backend_tls_verify_server_cert = true;
    config.resolve_upstream_tls();

    let resolved = &config.proxies[0].resolved_tls;
    assert_eq!(
        resolved.server_ca_cert_path.as_deref(),
        Some("/mesh/ca-b.pem")
    );
    assert_eq!(resolved.sni.as_deref(), Some("reviews-b.mesh.internal"));
    assert!(resolved.verify_server_cert);
    assert_ne!(
        resolved.san_allow_list_key_digest, first_digest,
        "SAN digest must be recomputed when upstream SAN policy changes"
    );
}

#[test]
fn resolve_upstream_tls_switches_upstream_proxy_back_to_direct_tls() {
    let mut upstream = make_upstream("reviews-u");
    upstream.backend_tls_server_ca_cert_path = Some("/mesh/upstream-ca.pem".to_string());

    let mut proxy = make_proxy("reviews-p", "/reviews");
    proxy.upstream_id = Some("reviews-u".to_string());
    proxy.backend_tls_server_ca_cert_path = Some("/direct/proxy-ca.pem".to_string());
    proxy.backend_tls_verify_server_cert = false;

    let mut config = GatewayConfig {
        upstreams: vec![upstream],
        proxies: vec![proxy],
        ..empty_config()
    };
    config.resolve_upstream_tls();

    assert_eq!(
        config.proxies[0]
            .resolved_tls
            .server_ca_cert_path
            .as_deref(),
        Some("/mesh/upstream-ca.pem")
    );
    assert!(config.proxies[0].resolved_tls.verify_server_cert);

    config.proxies[0].upstream_id = None;
    config.resolve_upstream_tls();

    let resolved = &config.proxies[0].resolved_tls;
    assert_eq!(
        resolved.server_ca_cert_path.as_deref(),
        Some("/direct/proxy-ca.pem")
    );
    assert!(!resolved.verify_server_cert);
    assert!(
        resolved.sni.is_none() && resolved.san_allow_list.is_empty(),
        "direct proxy TLS projection must clear upstream-only SNI/SAN cache state"
    );
}

#[test]
fn resolve_upstream_tls_falls_back_when_subset_overlay_is_empty_or_missing() {
    let mut upstream = make_upstream("reviews-u");
    upstream.backend_tls_server_ca_cert_path = Some("/mesh/upstream-ca.pem".to_string());
    upstream
        .resolved_subset_tls
        .insert("empty".to_string(), ResolvedSubsetTrafficPolicy::default());
    upstream.resolved_subset_tls.insert(
        "canary".to_string(),
        ResolvedSubsetTrafficPolicy {
            tls: Some(BackendTlsConfig {
                server_ca_cert_path: Some("/mesh/canary-ca.pem".to_string()),
                sni: Some("canary.mesh.internal".to_string()),
                san_allow_list: vec!["canary.mesh.internal".to_string()],
                ..BackendTlsConfig::default_verify()
            }),
            passive_health_check: None,
            ..Default::default()
        },
    );
    upstream
        .resolved_subset_tls
        .get_mut("canary")
        .and_then(|resolved| resolved.tls.as_mut())
        .expect("canary tls")
        .recompute_san_digest();

    let mut empty = make_proxy("empty-p", "/empty");
    empty.upstream_id = Some("reviews-u".to_string());
    empty.upstream_subset = Some("empty".to_string());
    let mut missing = make_proxy("missing-p", "/missing");
    missing.upstream_id = Some("reviews-u".to_string());
    missing.upstream_subset = Some("missing".to_string());
    let mut canary = make_proxy("canary-p", "/canary");
    canary.upstream_id = Some("reviews-u".to_string());
    canary.upstream_subset = Some("canary".to_string());

    let mut config = GatewayConfig {
        upstreams: vec![upstream],
        proxies: vec![empty, missing, canary],
        ..empty_config()
    };
    config.resolve_upstream_tls();

    assert_eq!(
        config.proxies[0]
            .resolved_tls
            .server_ca_cert_path
            .as_deref(),
        Some("/mesh/upstream-ca.pem"),
        "empty subset TLS overlay should fall back to upstream-level TLS"
    );
    assert_eq!(
        config.proxies[1]
            .resolved_tls
            .server_ca_cert_path
            .as_deref(),
        Some("/mesh/upstream-ca.pem"),
        "missing subset TLS overlay should fall back to upstream-level TLS"
    );
    assert_eq!(
        config.proxies[2]
            .resolved_tls
            .server_ca_cert_path
            .as_deref(),
        Some("/mesh/canary-ca.pem"),
        "non-empty subset TLS overlay should replace upstream-level TLS"
    );
    assert_eq!(
        config.proxies[2].resolved_tls.sni.as_deref(),
        Some("canary.mesh.internal")
    );
}

#[test]
fn backend_tls_san_digest_ignores_order_and_duplicate_entries() {
    let mut with_duplicates = make_upstream("dupes");
    with_duplicates.backend_tls_san_allow_list = vec![
        "reviews.mesh.internal".to_string(),
        "ratings.mesh.internal".to_string(),
        "reviews.mesh.internal".to_string(),
    ];

    let mut canonical = make_upstream("canonical");
    canonical.backend_tls_san_allow_list = vec![
        "ratings.mesh.internal".to_string(),
        "reviews.mesh.internal".to_string(),
    ];

    let with_duplicates = BackendTlsConfig::from_upstream(&with_duplicates);
    let canonical = BackendTlsConfig::from_upstream(&canonical);

    assert_eq!(
        with_duplicates.san_allow_list_key_digest, canonical.san_allow_list_key_digest,
        "duplicate SAN entries should not fragment equivalent backend TLS identities"
    );
}

#[test]
fn upstream_normalize_fields_lowercases_backend_tls_sni() {
    let mut upstream = make_upstream("tls-upstream");
    upstream.backend_tls_sni = Some("Reviews.Mesh.Internal".to_string());

    upstream.normalize_fields();

    assert_eq!(
        upstream.backend_tls_sni.as_deref(),
        Some("reviews.mesh.internal")
    );
}

#[test]
fn upstream_normalize_fields_lowercases_dns_sans_only() {
    let mut upstream = make_upstream("tls-upstream");
    upstream.backend_tls_san_allow_list = vec![
        "Reviews.Mesh.Internal".to_string(),
        "spiffe://Cluster.Local/ns/Default/sa/Reviews".to_string(),
        "10.0.0.8".to_string(),
        "2001:db8::1".to_string(),
    ];

    upstream.normalize_fields();

    assert_eq!(
        upstream.backend_tls_san_allow_list,
        vec![
            "reviews.mesh.internal".to_string(),
            "spiffe://Cluster.Local/ns/Default/sa/Reviews".to_string(),
            "10.0.0.8".to_string(),
            "2001:db8::1".to_string(),
        ]
    );
}

/// Helper to create an empty gateway config.
fn empty_config() -> GatewayConfig {
    GatewayConfig {
        version: "1".to_string(),
        proxies: vec![],
        consumers: vec![],
        plugin_configs: vec![],
        upstreams: vec![],
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        ..Default::default()
    }
}

fn mtls_plugin(
    id: &str,
    scope: PluginScope,
    proxy_id: Option<&str>,
    config: serde_json::Value,
) -> PluginConfig {
    PluginConfig {
        labels: Default::default(),
        id: id.to_string(),
        plugin_name: "mtls_auth".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        config,
        scope,
        proxy_id: proxy_id.map(str::to_string),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

fn stream_proxy(id: &str, scheme: BackendScheme, frontend_tls: bool) -> Proxy {
    let mut proxy = make_proxy(id, "/unused");
    proxy.listen_path = None;
    proxy.backend_scheme = Some(scheme);
    proxy.dispatch_kind = DispatchKind::from(scheme);
    proxy.listen_port = Some(if scheme.is_udp() { 5353 } else { 5432 });
    proxy.frontend_tls = frontend_tls;
    proxy
}

#[test]
fn mtls_auth_compatibility_escapes_document_ids() {
    let proxy_id = "unregistered'proxy\"\\tail";
    let plugin_id = "unregistered'plugin\"\\tail";
    let config = GatewayConfig {
        proxies: vec![stream_proxy(proxy_id, BackendScheme::Tcp, false)],
        plugin_configs: vec![mtls_plugin(
            plugin_id,
            PluginScope::Global,
            None,
            serde_json::json!({}),
        )],
        ..empty_config()
    };
    let errors = config.validate_mtls_auth_compatibility().unwrap_err();
    assert_eq!(errors.len(), 1);
    let error = &errors[0];
    assert!(error.contains(&format!("Proxy {proxy_id:?}")), "{error}");
    assert!(
        error.contains(&format!("PluginConfig {plugin_id:?}")),
        "{error}"
    );
    let rendered = ferrum_edge::startup::render_startup_error(anyhow::anyhow!(error.clone()), &[]);
    assert!(rendered.contains("`mtls_auth`"), "{rendered}");
    assert!(rendered.contains("`frontend_tls=true`"), "{rendered}");
    assert!(rendered.contains("`passthrough=false`"), "{rendered}");
    assert!(!rendered.contains("unregistered"), "{rendered}");
}

#[test]
fn mtls_auth_compatibility_rejects_plaintext_and_passthrough_streams() {
    let plaintext = stream_proxy("plain", BackendScheme::Tcp, false);
    let mut passthrough = stream_proxy("passthrough", BackendScheme::Tcp, false);
    passthrough.passthrough = true;
    let config = GatewayConfig {
        proxies: vec![plaintext, passthrough],
        plugin_configs: vec![mtls_plugin(
            "mtls-global",
            PluginScope::Global,
            None,
            serde_json::json!({}),
        )],
        ..empty_config()
    };

    let errors = config.validate_mtls_auth_compatibility().unwrap_err();
    assert_eq!(errors.len(), 2);
    assert!(errors.iter().any(|error| error.contains("Proxy \"plain\"")));
    assert!(
        errors
            .iter()
            .any(|error| error.contains("passthrough=false"))
    );
}

#[test]
fn mtls_auth_compatibility_checks_proxy_and_proxy_group_scopes() {
    let mut proxy = stream_proxy("tcp", BackendScheme::Tcp, false);
    proxy.plugins = vec![
        PluginAssociation {
            plugin_config_id: "mtls-proxy".to_string(),
        },
        PluginAssociation {
            plugin_config_id: "mtls-group".to_string(),
        },
    ];
    let config = GatewayConfig {
        proxies: vec![proxy],
        plugin_configs: vec![
            mtls_plugin(
                "mtls-proxy",
                PluginScope::Proxy,
                Some("tcp"),
                serde_json::json!({}),
            ),
            mtls_plugin(
                "mtls-group",
                PluginScope::ProxyGroup,
                None,
                serde_json::json!({}),
            ),
        ],
        ..empty_config()
    };

    let errors = config.validate_mtls_auth_compatibility().unwrap_err();
    assert_eq!(errors.len(), 2);
    assert!(errors.iter().any(|error| error.contains("mtls-proxy")));
    assert!(errors.iter().any(|error| error.contains("mtls-group")));
}

#[test]
fn mtls_auth_compatibility_allows_chain_fingerprints_on_dtls() {
    let config = GatewayConfig {
        proxies: vec![stream_proxy("dtls", BackendScheme::Dtls, true)],
        plugin_configs: vec![mtls_plugin(
            "mtls-global",
            PluginScope::Global,
            None,
            serde_json::json!({
                "allowed_ca_fingerprints_sha256": ["00".repeat(32)]
            }),
        )],
        ..empty_config()
    };

    assert!(config.validate_mtls_auth_compatibility().is_ok());
}

#[test]
fn mtls_auth_compatibility_allows_terminated_tcp_and_dtls_issuer_pins() {
    let config = GatewayConfig {
        proxies: vec![
            stream_proxy("tcp", BackendScheme::Tcp, true),
            stream_proxy("dtls", BackendScheme::Dtls, true),
        ],
        plugin_configs: vec![mtls_plugin(
            "mtls-global",
            PluginScope::Global,
            None,
            serde_json::json!({
                "allowed_issuers": [{
                    "cn": "Internal CA",
                    "ca_certificate_pem": "configured CA PEM"
                }]
            }),
        )],
        ..empty_config()
    };

    assert!(config.validate_mtls_auth_compatibility().is_ok());
}

#[test]
fn local_mtls_auth_shadowing_and_fallback_allow_dtls_chain_fingerprints() {
    let mut proxy = stream_proxy("dtls", BackendScheme::Dtls, true);
    proxy.plugins = vec![PluginAssociation {
        plugin_config_id: "mtls-local".to_string(),
    }];
    let config = GatewayConfig {
        proxies: vec![proxy],
        plugin_configs: vec![
            mtls_plugin(
                "mtls-global",
                PluginScope::Global,
                None,
                serde_json::json!({
                    "allowed_ca_fingerprints_sha256": ["00".repeat(32)]
                }),
            ),
            mtls_plugin(
                "mtls-local",
                PluginScope::Proxy,
                Some("dtls"),
                serde_json::json!({}),
            ),
        ],
        ..empty_config()
    };

    assert!(config.validate_mtls_auth_compatibility().is_ok());

    let mut removed = config.clone();
    removed
        .plugin_configs
        .retain(|plugin| plugin.id != "mtls-local");
    assert!(removed.validate_mtls_auth_compatibility().is_ok());

    let mut renamed = config;
    renamed
        .plugin_configs
        .iter_mut()
        .find(|plugin| plugin.id == "mtls-local")
        .expect("local plugin exists")
        .plugin_name = "cors".to_string();
    assert!(renamed.validate_mtls_auth_compatibility().is_ok());
}

#[test]
fn global_mtls_auth_is_screened_across_namespaces() {
    // `PluginScope::Global` is gateway-wide at runtime: `PluginCache` seeds
    // every proxy's merged list from the single global list regardless of
    // namespace. Compatibility screening must therefore be cross-namespace
    // too, or a tenant-b global would install on a tenant-a plaintext stream
    // proxy with no validation error at all.
    let mut tenant_a_proxy = stream_proxy("plain", BackendScheme::Tcp, false);
    tenant_a_proxy.namespace = "tenant-a".to_string();
    let mut tenant_b_global = mtls_plugin(
        "mtls-global",
        PluginScope::Global,
        None,
        serde_json::json!({}),
    );
    tenant_b_global.namespace = "tenant-b".to_string();
    let config = GatewayConfig {
        proxies: vec![tenant_a_proxy],
        plugin_configs: vec![tenant_b_global],
        ..empty_config()
    };

    let errors = config.validate_mtls_auth_compatibility().unwrap_err();
    assert!(
        errors.iter().any(|error| error.contains("Proxy \"plain\"")),
        "a cross-namespace global plugin still applies at runtime and must be screened: {errors:?}"
    );
}

#[test]
fn scoped_mtls_auth_does_not_cross_namespaces() {
    // The namespace-local half: a tenant-b PROXY-scoped config naming proxy id
    // "plain" must not bind to tenant-a's same-id proxy. `validate_plugin_
    // references` reports the dangling reference; compatibility screening must
    // not additionally screen it against the foreign proxy.
    let mut tenant_a_proxy = stream_proxy("plain", BackendScheme::Tcp, false);
    tenant_a_proxy.namespace = "tenant-a".to_string();
    tenant_a_proxy.plugins = vec![PluginAssociation {
        plugin_config_id: "mtls-scoped".to_string(),
    }];
    let mut tenant_b_scoped = mtls_plugin(
        "mtls-scoped",
        PluginScope::Proxy,
        Some("plain"),
        serde_json::json!({}),
    );
    tenant_b_scoped.namespace = "tenant-b".to_string();
    let config = GatewayConfig {
        proxies: vec![tenant_a_proxy],
        plugin_configs: vec![tenant_b_scoped],
        ..empty_config()
    };

    assert!(
        config.validate_mtls_auth_compatibility().is_ok(),
        "a tenant-b proxy-scoped plugin must not attach to tenant-a's same-id proxy"
    );
}

fn spiffe_identity_plugin(id: &str, scope: PluginScope, proxy_id: Option<&str>) -> PluginConfig {
    let mut plugin = mtls_plugin(id, scope, proxy_id, serde_json::json!({}));
    plugin.plugin_name = "spiffe_identity".to_string();
    plugin
}

#[test]
fn scoped_spiffe_identity_is_refused_on_non_terminating_stream_proxies() {
    // A deliberately attached instance on a stream listener that terminates no
    // TLS/DTLS can never see a peer certificate (spiffe_identity-MUSE-2).
    let mut plaintext = stream_proxy("plain", BackendScheme::Tcp, false);
    associate(&mut plaintext, &["spiffe-proxy"]);
    let mut passthrough = stream_proxy("passthrough", BackendScheme::Tcp, true);
    passthrough.passthrough = true;
    associate(&mut passthrough, &["spiffe-group"]);
    let mut plaintext_udp = stream_proxy("udp", BackendScheme::Udp, false);
    associate(&mut plaintext_udp, &["spiffe-group"]);
    let config = GatewayConfig {
        proxies: vec![plaintext, passthrough, plaintext_udp],
        plugin_configs: vec![
            spiffe_identity_plugin("spiffe-proxy", PluginScope::Proxy, Some("plain")),
            spiffe_identity_plugin("spiffe-group", PluginScope::ProxyGroup, None),
        ],
        ..empty_config()
    };

    let errors = config.validate_mtls_auth_compatibility().unwrap_err();
    assert_eq!(errors.len(), 3, "{errors:?}");
    for proxy in ["plain", "passthrough", "udp"] {
        assert!(
            errors
                .iter()
                .any(|error| error.contains(&format!("Proxy {proxy:?}"))
                    && error.contains("cannot use `spiffe_identity` PluginConfig")
                    && error.contains("passthrough=false")),
            "{proxy}: {errors:?}"
        );
    }
    assert!(config.validate_plugin_references().is_err());
    // The standalone validator the shared plugin-graph admission path (and
    // therefore API-spec create/replace) uses reports the same refusals.
    assert_eq!(
        config
            .validate_scoped_spiffe_identity_stream_compatibility()
            .unwrap_err(),
        errors
    );
}

#[test]
fn scoped_spiffe_identity_is_admitted_on_terminating_streams_and_http() {
    let mut tcps = stream_proxy("tcps", BackendScheme::Tcp, true);
    associate(&mut tcps, &["spiffe-group"]);
    let mut dtls = stream_proxy("dtls", BackendScheme::Dtls, true);
    associate(&mut dtls, &["spiffe-group"]);
    let mut http = make_proxy("http", "/api");
    associate(&mut http, &["spiffe-group"]);
    let config = GatewayConfig {
        proxies: vec![tcps, dtls, http],
        plugin_configs: vec![spiffe_identity_plugin(
            "spiffe-group",
            PluginScope::ProxyGroup,
            None,
        )],
        ..empty_config()
    };

    assert!(config.validate_mtls_auth_compatibility().is_ok());
    assert!(
        config
            .validate_scoped_spiffe_identity_stream_compatibility()
            .is_ok()
    );
}

#[test]
fn global_spiffe_identity_stays_a_no_op_beside_plaintext_streams() {
    // The mesh-injected `__mesh_spiffe_identity` (and any operator global)
    // legitimately no-ops on plaintext listeners in mixed deployments.
    let mut passthrough = stream_proxy("passthrough", BackendScheme::Tcp, false);
    passthrough.passthrough = true;
    let mut disabled_scoped = spiffe_identity_plugin("spiffe-off", PluginScope::ProxyGroup, None);
    disabled_scoped.enabled = false;
    let mut plain = stream_proxy("plain", BackendScheme::Tcp, false);
    associate(&mut plain, &["spiffe-off"]);
    let config = GatewayConfig {
        proxies: vec![
            stream_proxy("tcp", BackendScheme::Tcp, false),
            passthrough,
            plain,
        ],
        plugin_configs: vec![
            spiffe_identity_plugin("__mesh_spiffe_identity", PluginScope::Global, None),
            disabled_scoped,
        ],
        ..empty_config()
    };

    assert!(config.validate_mtls_auth_compatibility().is_ok());
}

#[test]
fn omitted_consumers_deserializes_as_empty_vec() {
    let yaml = r#"
version: "1"
proxies: []
plugin_configs: []
"#;
    let config: GatewayConfig = serde_yaml::from_str(yaml).expect("parses without consumers");
    assert!(config.consumers.is_empty());
}

#[test]
fn readme_file_mode_config_example_deserializes_and_validates() {
    let docs = include_str!("../../../README.md");
    let section = docs
        .split("### File Mode Config Format")
        .nth(1)
        .expect("File Mode Config Format section exists");
    let yaml = section
        .split("```yaml")
        .nth(1)
        .and_then(|tail| tail.split("```").next())
        .expect("section contains a YAML example");
    let mut config: GatewayConfig = serde_yaml::from_str(yaml).expect("README YAML parses");

    assert!(config.validate_all_fields(30).is_ok());
    config.normalize_fields();
    assert!(config.validate_plugin_references().is_ok());
}

#[test]
fn frontend_tls_mtls_example_is_a_valid_gateway_config() {
    let docs = include_str!("../../../docs/frontend_tls.md");
    let section = docs
        .split("### Per-Proxy CA Filtering with `mtls_auth`")
        .nth(1)
        .expect("mTLS filtering section exists");
    let yaml = section
        .split("```yaml")
        .nth(1)
        .and_then(|tail| tail.split("```").next())
        .expect("mTLS filtering section contains a YAML example");
    let mut config: GatewayConfig = serde_yaml::from_str(yaml).expect("example YAML parses");

    assert!(config.validate_all_fields(30).is_ok());
    config.normalize_fields();
    assert!(config.validate_plugin_references().is_ok());
    for plugin_config in &config.plugin_configs {
        assert!(
            ferrum_edge::plugins::create_plugin(&plugin_config.plugin_name, &plugin_config.config,)
                .is_ok(),
            "documented PluginConfig '{}' must construct",
            plugin_config.id
        );
    }
}

#[test]
fn test_unique_listen_paths_valid() {
    let config = GatewayConfig {
        version: "1".to_string(),
        proxies: vec![
            Proxy {
                labels: Default::default(),
                id: "1".into(),
                namespace: ferrum_edge::config::types::default_namespace(),
                name: None,
                hosts: vec![],
                listen_path: Some("/api/v1".to_string()),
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

                pool_idle_timeout_seconds: Some(30),
                pool_enable_http_keep_alive: Some(true),
                pool_enable_http2: Some(true),
                pool_http2_keep_alive_interval_seconds: Some(15),
                pool_http2_keep_alive_timeout_seconds: Some(5),
                pool_http2_initial_stream_window_size: None,
                pool_http2_initial_connection_window_size: None,
                pool_http2_adaptive_window: None,
                pool_http2_max_frame_size: None,
                pool_http2_max_concurrent_streams: None,
                pool_http3_connections_per_backend: None,
                h2_upgrade_policy: None,
                pool_http1_max_pending_requests: None,
                pool_tcp_keepalive_seconds: Some(10),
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
            },
            Proxy {
                labels: Default::default(),
                id: "2".into(),
                namespace: ferrum_edge::config::types::default_namespace(),
                name: None,
                hosts: vec![],
                listen_path: Some("/api/v2".to_string()),
                backend_scheme: Some(BackendScheme::Http),
                dispatch_kind: DispatchKind::from(BackendScheme::Http),
                backend_host: "localhost".into(),
                backend_port: 3001,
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

                pool_idle_timeout_seconds: Some(30),
                pool_enable_http_keep_alive: Some(true),
                pool_enable_http2: Some(true),
                pool_http2_keep_alive_interval_seconds: Some(15),
                pool_http2_keep_alive_timeout_seconds: Some(5),
                pool_http2_initial_stream_window_size: None,
                pool_http2_initial_connection_window_size: None,
                pool_http2_adaptive_window: None,
                pool_http2_max_frame_size: None,
                pool_http2_max_concurrent_streams: None,
                pool_http3_connections_per_backend: None,
                h2_upgrade_policy: None,
                pool_http1_max_pending_requests: None,
                pool_tcp_keepalive_seconds: Some(10),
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
            },
        ],
        consumers: vec![],
        plugin_configs: vec![],
        upstreams: vec![],
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        ..Default::default()
    };
    assert!(config.validate_unique_listen_paths().is_ok());
}

#[test]
fn test_unique_listen_paths_duplicate() {
    let config = GatewayConfig {
        version: "1".to_string(),
        proxies: vec![
            Proxy {
                labels: Default::default(),
                id: "1".into(),
                namespace: ferrum_edge::config::types::default_namespace(),
                name: None,
                hosts: vec![],
                listen_path: Some("/api/v1".to_string()),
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

                pool_idle_timeout_seconds: Some(30),
                pool_enable_http_keep_alive: Some(true),
                pool_enable_http2: Some(true),
                pool_http2_keep_alive_interval_seconds: Some(15),
                pool_http2_keep_alive_timeout_seconds: Some(5),
                pool_http2_initial_stream_window_size: None,
                pool_http2_initial_connection_window_size: None,
                pool_http2_adaptive_window: None,
                pool_http2_max_frame_size: None,
                pool_http2_max_concurrent_streams: None,
                pool_http3_connections_per_backend: None,
                h2_upgrade_policy: None,
                pool_http1_max_pending_requests: None,
                pool_tcp_keepalive_seconds: Some(10),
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
            },
            Proxy {
                labels: Default::default(),
                id: "2".into(),
                namespace: ferrum_edge::config::types::default_namespace(),
                name: None,
                hosts: vec![],
                listen_path: Some("/api/v1".to_string()),
                backend_scheme: Some(BackendScheme::Http),
                dispatch_kind: DispatchKind::from(BackendScheme::Http),
                backend_host: "localhost".into(),
                backend_port: 3001,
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

                pool_idle_timeout_seconds: Some(30),
                pool_enable_http_keep_alive: Some(true),
                pool_enable_http2: Some(true),
                pool_http2_keep_alive_interval_seconds: Some(15),
                pool_http2_keep_alive_timeout_seconds: Some(5),
                pool_http2_initial_stream_window_size: None,
                pool_http2_initial_connection_window_size: None,
                pool_http2_adaptive_window: None,
                pool_http2_max_frame_size: None,
                pool_http2_max_concurrent_streams: None,
                pool_http3_connections_per_backend: None,
                h2_upgrade_policy: None,
                pool_http1_max_pending_requests: None,
                pool_tcp_keepalive_seconds: Some(10),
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
            },
        ],
        consumers: vec![],
        plugin_configs: vec![],
        upstreams: vec![],
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        ..Default::default()
    };
    assert!(config.validate_unique_listen_paths().is_err());
}

// ---- Consumer credential uniqueness tests ----

#[test]
fn test_unique_consumer_credentials_valid() {
    let mut c1 = make_consumer("c1", "alice");
    c1.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "key-aaa-0123456789"}]),
    );
    let mut c2 = make_consumer("c2", "bob");
    c2.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "key-bbb-0123456789"}]),
    );
    let mut config = empty_config();
    config.consumers = vec![c1, c2];
    assert!(config.validate_unique_consumer_credentials().is_ok());
}

#[test]
fn test_unique_consumer_credentials_duplicate_keyauth() {
    let mut c1 = make_consumer("c1", "alice");
    c1.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "same-key-0123456789"}]),
    );
    let mut c2 = make_consumer("c2", "bob");
    c2.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "same-key-0123456789"}]),
    );
    let mut config = empty_config();
    config.consumers = vec![c1, c2];
    let err = config.validate_unique_consumer_credentials().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("Duplicate keyauth API key"));
    // Verify the API key value is NOT in the error message (security)
    assert!(!err[0].contains("same-key-0123456789"));
}

#[test]
fn test_unique_consumer_credentials_duplicate_hmac_secret_is_redacted() {
    let secret = "same-hmac-secret-at-least-32-characters";
    let mut c1 = make_consumer("c1", "alice");
    c1.credentials
        .insert("hmac_auth".into(), serde_json::json!([{"secret": secret}]));
    let mut c2 = make_consumer("c2", "bob");
    c2.credentials
        .insert("hmac_auth".into(), serde_json::json!([{"secret": secret}]));
    let mut config = empty_config();
    config.consumers = vec![c1, c2];

    let errors = config.validate_unique_consumer_credentials().unwrap_err();
    assert_eq!(errors.len(), 1);
    assert!(errors[0].contains("Duplicate hmac_auth shared secret"));
    assert!(!errors[0].contains(secret));
}

#[test]
fn test_unique_consumer_credentials_allows_hmac_rotation_within_one_consumer() {
    let mut consumer = make_consumer("c1", "alice");
    consumer.credentials.insert(
        "hmac_auth".into(),
        serde_json::json!([
            {"secret": "first-hmac-secret-at-least-32-characters"},
            {"secret": "second-hmac-secret-at-least-32-characters"}
        ]),
    );
    let mut config = empty_config();
    config.consumers = vec![consumer];
    assert!(config.validate_unique_consumer_credentials().is_ok());
}

#[test]
fn test_validate_unique_hmac_credentials_narrow_surface() {
    let secret = "same-hmac-secret-at-least-32-characters";
    let mut c1 = make_consumer("c1", "alice");
    c1.credentials
        .insert("hmac_auth".into(), serde_json::json!([{"secret": secret}]));
    // Unrelated keyauth collision must NOT surface through the narrow check.
    c1.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "same-key-0123456789"}]),
    );
    let mut c2 = make_consumer("c2", "bob");
    c2.credentials
        .insert("hmac_auth".into(), serde_json::json!([{"secret": secret}]));
    c2.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "same-key-0123456789"}]),
    );
    let mut config = empty_config();
    config.consumers = vec![c1, c2];

    let errors = config.validate_unique_hmac_credentials().unwrap_err();
    assert_eq!(errors.len(), 1);
    assert!(errors[0].contains("Duplicate hmac_auth shared secret"));
    assert!(!errors[0].contains(secret));

    config.consumers[1].credentials.insert(
        "hmac_auth".into(),
        serde_json::json!([{"secret": "distinct-hmac-secret-at-least-32-chars!"}]),
    );
    assert!(config.validate_unique_hmac_credentials().is_ok());
}

#[test]
fn test_hmac_secret_uniqueness_and_quarantine_are_namespace_scoped() {
    let secret = "namespace-reusable-hmac-secret-at-least-32-characters";
    let mut tenant_a = make_consumer("shared-id", "alice");
    tenant_a.namespace = "tenant-a".to_string();
    tenant_a
        .credentials
        .insert("hmac_auth".into(), serde_json::json!([{"secret": secret}]));
    let mut tenant_b = make_consumer("shared-id", "bob");
    tenant_b.namespace = "tenant-b".to_string();
    tenant_b
        .credentials
        .insert("hmac_auth".into(), serde_json::json!([{"secret": secret}]));
    let mut config = empty_config();
    config.consumers = vec![tenant_a, tenant_b];

    assert!(config.validate_unique_hmac_credentials().is_ok());
    assert!(config.validate_unique_consumer_credentials().is_ok());
    assert!(config.quarantine_invalid_hmac_credentials().is_empty());
    assert!(
        config
            .consumers
            .iter()
            .all(|consumer| consumer.has_credential("hmac_auth"))
    );
}

#[test]
fn test_quarantine_hmac_strips_weak_secret_and_keeps_strong() {
    let weak = "short-secret";
    let mut c1 = make_consumer("c1", "alice");
    c1.credentials
        .insert("hmac_auth".into(), serde_json::json!([{"secret": weak}]));
    let mut c2 = make_consumer("c2", "bob");
    c2.credentials.insert(
        "hmac_auth".into(),
        serde_json::json!([{"secret": "strong-hmac-secret-at-least-32-characters"}]),
    );
    let mut config = empty_config();
    config.consumers = vec![c1, c2];

    let messages = config.quarantine_invalid_hmac_credentials();
    assert_eq!(messages.len(), 1);
    assert!(messages[0].contains("consumer \"c1\""));
    assert!(!messages[0].contains(weak));
    assert!(!config.consumers[0].has_credential("hmac_auth"));
    assert!(config.consumers[1].has_credential("hmac_auth"));
}

#[test]
fn test_quarantine_hmac_strips_credential_when_any_rotation_entry_is_weak() {
    // A single weak rotation entry disables the whole credential — fail
    // closed rather than letting the weak entry authenticate.
    let mut consumer = make_consumer("c1", "alice");
    consumer.credentials.insert(
        "hmac_auth".into(),
        serde_json::json!([
            {"secret": "strong-hmac-secret-at-least-32-characters"},
            {"secret": "weak"}
        ]),
    );
    let mut config = empty_config();
    config.consumers = vec![consumer];

    let messages = config.quarantine_invalid_hmac_credentials();
    assert_eq!(messages.len(), 1);
    assert!(!config.consumers[0].has_credential("hmac_auth"));
}

#[test]
fn test_quarantine_hmac_strips_malformed_credentials() {
    // Whitespace padding must not count toward the strength minimum.
    let padded = format!("{}short{}", " ".repeat(20), " ".repeat(20));
    let shapes = [
        serde_json::json!([{"secret": 12345}]),
        serde_json::json!([]),
        serde_json::json!({"secret": "not-an-array-secret-at-least-32-chars!"}),
        serde_json::json!([{"no_secret": true}]),
        serde_json::json!([{
            "secret": "strong-hmac-secret-at-least-32-characters",
            "unexpected": true
        }]),
        serde_json::json!([{"secret": padded}]),
    ];
    for shape in shapes {
        let mut consumer = make_consumer("c1", "alice");
        consumer
            .credentials
            .insert("hmac_auth".into(), shape.clone());
        let mut config = empty_config();
        config.consumers = vec![consumer];

        let messages = config.quarantine_invalid_hmac_credentials();
        assert_eq!(messages.len(), 1, "shape not quarantined: {shape}");
        assert!(!config.consumers[0].credentials.contains_key("hmac_auth"));
    }
}

#[test]
fn test_quarantine_hmac_duplicate_secret_first_loaded_consumer_wins() {
    let secret = "same-hmac-secret-at-least-32-characters";
    let mut c1 = make_consumer("c1", "alice");
    // Intra-consumer rotation reuse of one secret is allowed.
    c1.credentials.insert(
        "hmac_auth".into(),
        serde_json::json!([{"secret": secret}, {"secret": secret}]),
    );
    let mut c2 = make_consumer("c2", "bob");
    c2.credentials
        .insert("hmac_auth".into(), serde_json::json!([{"secret": secret}]));
    let mut config = empty_config();
    config.consumers = vec![c1, c2];

    let messages = config.quarantine_invalid_hmac_credentials();
    assert_eq!(messages.len(), 1);
    assert!(messages[0].contains("consumer \"c2\""));
    assert!(messages[0].contains("consumer \"c1\""));
    assert!(!messages[0].contains(secret));
    assert!(config.consumers[0].has_credential("hmac_auth"));
    assert!(!config.consumers[1].has_credential("hmac_auth"));
}

// ---- Consumer JWT secret policy (jwt_auth-SOL-1 / SOL-2 / CLAUDE-2) ----

fn jwt_consumer(id: &str, username: &str, secrets: &[&str]) -> Consumer {
    let mut consumer = make_consumer(id, username);
    let entries: Vec<serde_json::Value> = secrets
        .iter()
        .map(|secret| serde_json::json!({"secret": secret}))
        .collect();
    consumer
        .credentials
        .insert("jwt".into(), serde_json::Value::Array(entries));
    consumer
}

#[test]
fn test_unique_consumer_credentials_rejects_jwt_secret_shared_across_consumers() {
    let secret = "shared-jwt-secret-at-least-32-characters";
    let mut config = empty_config();
    config.consumers = vec![
        jwt_consumer("alice", "alice", &[secret]),
        jwt_consumer("eve", "eve", &[secret]),
    ];

    let errors = config.validate_unique_consumer_credentials().unwrap_err();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("Duplicate jwt secret"));
    assert!(errors[0].contains("\"eve\"") && errors[0].contains("\"alice\""));
    assert!(
        !errors[0].contains(secret),
        "the secret must never be echoed"
    );
    assert!(
        config
            .validate_unique_jwt_credentials_for_consumers(&["alice", "eve"])
            .is_err()
    );
}

#[test]
fn test_unique_jwt_credentials_rejects_collision_introduced_by_a_rotation_entry() {
    let alice_secret = "alice-jwt-secret-at-least-32-characters";
    let mut config = empty_config();
    config.consumers = vec![
        jwt_consumer("alice", "alice", &[alice_secret]),
        jwt_consumer(
            "eve",
            "eve",
            &["eve-own-jwt-secret-at-least-32-characters", alice_secret],
        ),
    ];

    assert!(
        config
            .validate_unique_jwt_credentials_for_consumers(&["alice", "eve"])
            .is_err()
    );
    assert!(config.validate_unique_consumer_credentials().is_err());
}

#[test]
fn test_unique_jwt_credentials_allow_same_consumer_rotation_and_other_namespaces() {
    let secret = "reusable-jwt-secret-at-least-32-characters";
    let mut tenant_a = jwt_consumer("alice", "alice", &[secret, secret]);
    tenant_a.namespace = "tenant-a".to_string();
    let mut tenant_b = jwt_consumer("bob", "bob", &[secret]);
    tenant_b.namespace = "tenant-b".to_string();
    let mut config = empty_config();
    config.consumers = vec![tenant_a, tenant_b];

    assert!(
        config
            .validate_unique_jwt_credentials_for_consumers(&["alice", "bob"])
            .is_ok()
    );
    assert!(config.validate_unique_consumer_credentials().is_ok());
    assert!(
        config
            .quarantine_invalid_jwt_credentials_against(&Default::default())
            .messages
            .is_empty()
    );
    assert!(
        config
            .consumers
            .iter()
            .all(|consumer| consumer.has_credential("jwt"))
    );
}

#[test]
fn test_unique_jwt_credentials_for_consumers_reports_only_involved_collisions() {
    let legacy = "legacy-shared-jwt-secret-at-least-32-chars";
    let mut config = empty_config();
    config.consumers = vec![
        jwt_consumer("alice", "alice", &[legacy]),
        jwt_consumer("eve", "eve", &[legacy]),
        jwt_consumer("bob", "bob", &["bob-own-jwt-secret-at-least-32-characters"]),
    ];

    // A pre-existing duplicate between two other Consumers does not block a
    // write to an unrelated Consumer...
    assert!(
        config
            .validate_unique_jwt_credentials_for_consumers(&["bob"])
            .is_ok()
    );
    // ...but a write to either side of the duplicate is refused.
    let errors = config
        .validate_unique_jwt_credentials_for_consumers(&["eve"])
        .unwrap_err();
    assert_eq!(errors.len(), 1);
    assert!(!errors[0].contains(legacy));
    assert!(
        config
            .validate_unique_jwt_credentials_for_consumers(&["alice"])
            .is_err()
    );
}

#[test]
fn test_quarantine_jwt_strips_shared_secret_from_every_holder() {
    let secret = "shared-jwt-secret-at-least-32-characters";
    let mut config = empty_config();
    config.consumers = vec![
        jwt_consumer("alice", "alice", &[secret]),
        jwt_consumer("bob", "bob", &["bob-own-jwt-secret-at-least-32-characters"]),
        jwt_consumer(
            "eve",
            "eve",
            &["eve-own-jwt-secret-at-least-32-characters", secret],
        ),
        jwt_consumer("mallory", "mallory", &[secret]),
    ];

    let messages = config
        .quarantine_invalid_jwt_credentials_against(&Default::default())
        .messages;
    assert_eq!(messages.len(), 3, "{messages:?}");
    assert!(messages.iter().all(|message| !message.contains(secret)));
    let holders: Vec<(&str, bool)> = config
        .consumers
        .iter()
        .map(|consumer| (consumer.id.as_str(), consumer.has_credential("jwt")))
        .collect();
    // No first-loaded winner: every holder of the shared secret loses it,
    // and the Consumer with its own secret is untouched.
    assert_eq!(
        holders,
        vec![
            ("alice", false),
            ("bob", true),
            ("eve", false),
            ("mallory", false)
        ]
    );
    assert!(
        config
            .validate_unique_jwt_credentials_for_consumers(&["alice", "bob", "eve", "mallory"])
            .is_ok()
    );
}

#[test]
fn test_quarantine_jwt_strips_weak_or_malformed_credentials() {
    let shapes = [
        serde_json::json!([{"secret": "test-jwt-secret"}]),
        serde_json::json!([{"secret": " ".repeat(32)}]),
        serde_json::json!([{"secret": format!("a{}", " ".repeat(31))}]),
        serde_json::json!([{"secret": format!("{}x", "\t".repeat(31))}]),
        serde_json::json!([
            {"secret": "strong-jwt-secret-at-least-32-characters"},
            {"secret": "weak"}
        ]),
        serde_json::json!([{"secret": 12345}]),
        serde_json::json!([{"no_secret": true}]),
        serde_json::json!(["not-an-object"]),
        serde_json::json!([]),
        serde_json::json!({"secret": "not-an-array-secret-at-least-32-chars!"}),
    ];
    for shape in shapes {
        let mut consumer = make_consumer("c1", "alice");
        consumer.credentials.insert("jwt".into(), shape.clone());
        let mut config = empty_config();
        config.consumers = vec![consumer];

        let messages = config
            .quarantine_invalid_jwt_credentials_against(&Default::default())
            .messages;
        assert_eq!(messages.len(), 1, "shape not quarantined: {shape}");
        assert!(!messages[0].contains("test-jwt-secret"));
        assert!(!config.consumers[0].credentials.contains_key("jwt"));
    }
}

/// PR #6865 review (SOL-1): ownership is judged before any credential is
/// stripped, so a holder whose own credential is malformed or weak still
/// counts as a holder of the strong secret it shares.
#[test]
fn test_quarantine_jwt_counts_holders_whose_own_credential_is_malformed() {
    let shared = "shared-jwt-secret-at-least-32-characters";
    let eve_shapes = [
        serde_json::json!([{"secret": shared}, {"secret": "short"}]),
        serde_json::json!([{"secret": shared}, {"no_secret": true}]),
        serde_json::json!([{"secret": shared}, {"secret": 12345}]),
        serde_json::json!([{"secret": shared}, "not-an-object"]),
        serde_json::json!([{"secret": shared, "extra": true}, {"secret": " ".repeat(40)}]),
        // Legacy single-object shape: never verifiable, but Eve knows it.
        serde_json::json!({"secret": shared}),
    ];
    for eve_shape in eve_shapes {
        let mut eve = make_consumer("eve", "eve");
        eve.credentials.insert("jwt".into(), eve_shape.clone());
        let mut config = empty_config();
        config.consumers = vec![
            jwt_consumer("alice", "alice", &[shared]),
            eve,
            jwt_consumer("bob", "bob", &["bob-own-jwt-secret-at-least-32-characters"]),
        ];

        let messages = config
            .quarantine_invalid_jwt_credentials_against(&Default::default())
            .messages;
        assert_eq!(messages.len(), 2, "eve shape {eve_shape}: {messages:?}");
        assert!(messages.iter().all(|message| !message.contains(shared)));
        assert!(
            !config.consumers[0].has_credential("jwt"),
            "alice must lose the secret eve also holds (eve shape {eve_shape})"
        );
        assert!(!config.consumers[1].credentials.contains_key("jwt"));
        assert!(config.consumers[2].has_credential("jwt"));
    }
}

/// PR #6865 review (SOL-2): an incremental swap patches an already
/// quarantined snapshot that no longer shows the other holder, so the
/// shared-secret history must keep a once-shared key quarantined.
#[test]
fn test_quarantine_jwt_history_keeps_a_once_shared_secret_quarantined() {
    use ferrum_edge::config::types::JwtSharedSecretHistory;

    let shared = "shared-jwt-secret-at-least-32-characters";
    let mut history = JwtSharedSecretHistory::default();

    // Generation 1: Alice and Eve share the secret; both lose it.
    let mut config = empty_config();
    config.consumers = vec![
        jwt_consumer("alice", "alice", &[shared]),
        jwt_consumer("eve", "eve", &[shared]),
    ];
    let outcome = config.quarantine_invalid_jwt_credentials_against(&history);
    assert_eq!(outcome.messages.len(), 2);
    assert_eq!(outcome.shared.len(), 1);
    // The quarantine only reports; the caller records accepted candidates.
    assert!(history.is_empty());
    assert_eq!(history.merge(&outcome.shared), 0);
    assert_eq!(history.len(), 1);

    // Generation 2: a point delta re-delivers Alice with the same secret on
    // top of the stripped snapshot (Eve's stripped credential is gone).
    config.consumers[0] = jwt_consumer("alice", "alice", &[shared]);
    assert!(
        config
            .validate_unique_jwt_credentials_for_consumers(&["alice", "eve"])
            .is_ok()
    );
    let messages = config
        .quarantine_invalid_jwt_credentials_against(&history)
        .messages;
    assert_eq!(messages.len(), 1, "{messages:?}");
    assert!(messages[0].contains("\"alice\""));
    assert!(!messages[0].contains(shared));
    assert!(!config.consumers[0].has_credential("jwt"));

    // Without history (a fresh authoritative load) the same snapshot passes.
    config.consumers[0] = jwt_consumer("alice", "alice", &[shared]);
    let mut fresh = config.clone();
    assert!(
        fresh
            .quarantine_invalid_jwt_credentials_against(&Default::default())
            .messages
            .is_empty()
    );

    // A new distinct secret restores Alice, and the history is namespace
    // bound: another namespace may still use the once-shared value.
    config.consumers[0] = jwt_consumer(
        "alice",
        "alice",
        &["alice-new-jwt-secret-at-least-32-characters"],
    );
    let mut tenant = jwt_consumer("carol", "carol", &[shared]);
    tenant.namespace = "tenant-b".to_string();
    config.consumers.push(tenant);
    assert!(
        config
            .quarantine_invalid_jwt_credentials_against(&history)
            .messages
            .is_empty()
    );
    assert!(config.consumers[0].has_credential("jwt"));
    assert!(config.consumers[2].has_credential("jwt"));
}

/// Issue #6902: stripping a rotation array must retain every omitted key,
/// including new rotation keys on a credential quarantined by old history.
#[test]
fn test_jwt_history_retains_other_keys_in_quarantined_rotation_arrays() {
    use ferrum_edge::config::types::JwtSharedSecretHistory;

    let shared = "rotation-shared-jwt-secret-at-least-32-chars";
    let other = "rotation-other-jwt-secret-at-least-32-chars";
    let later = "rotation-later-jwt-secret-at-least-32-chars";
    let mut history = JwtSharedSecretHistory::default();
    let mut config = empty_config();
    config.consumers = vec![
        jwt_consumer("alice", "alice", &[shared, other]),
        jwt_consumer("eve", "eve", &[shared]),
    ];
    let outcome = config.quarantine_invalid_jwt_credentials_against(&history);
    assert_eq!(outcome.messages.len(), 2);
    assert_eq!(outcome.shared.len(), 2, "retain the whole stripped array");
    history.merge(&outcome.shared);

    // Only the previously unique rotation key is reintroduced, together with
    // a new key. Historical quarantine must retain that new key as well.
    config.consumers = vec![jwt_consumer("eve", "eve", &[other, later])];
    let outcome = config.quarantine_invalid_jwt_credentials_against(&history);
    assert_eq!(outcome.messages.len(), 1);
    assert_eq!(outcome.shared.len(), 2);
    history.merge(&outcome.shared);

    let mut other_namespace = jwt_consumer("tenant", "tenant", &[later]);
    other_namespace.namespace = "tenant-b".to_string();
    config.consumers = vec![
        jwt_consumer("alice", "alice", &[later]),
        other_namespace,
        jwt_consumer(
            "bob",
            "bob",
            &["entirely-new-jwt-secret-at-least-32-characters"],
        ),
    ];
    let outcome = config.quarantine_invalid_jwt_credentials_against(&history);
    assert_eq!(outcome.messages.len(), 1);
    assert!(!config.consumers[0].has_credential("jwt"));
    assert!(config.consumers[1].has_credential("jwt"));
    assert!(config.consumers[2].has_credential("jwt"));
}

/// PR #6865 review (SOL-5 / MUSE-4): the history is bounded per namespace;
/// past the bound the oldest digests are evicted and the eviction is
/// reported so the caller can warn.
#[test]
fn test_jwt_shared_secret_history_is_bounded_per_namespace() {
    use ferrum_edge::config::types::JwtSharedSecretHistory;

    fn shared_pair(namespace: &str, secret: &str) -> GatewayConfig {
        let mut alice = jwt_consumer("alice", "alice", &[secret]);
        alice.namespace = namespace.to_string();
        let mut eve = jwt_consumer("eve", "eve", &[secret]);
        eve.namespace = namespace.to_string();
        let mut config = empty_config();
        config.consumers = vec![alice, eve];
        config
    }

    let mut history = JwtSharedSecretHistory::default();
    let secrets: Vec<String> = (0..4)
        .map(|generation| format!("generation-{generation}-shared-jwt-secret-0123456789"))
        .collect();
    let mut evicted = 0;
    for secret in &secrets {
        let outcome = shared_pair("ferrum", secret)
            .quarantine_invalid_jwt_credentials_against(&JwtSharedSecretHistory::default());
        evicted += history.merge_with_limit(&outcome.shared, 3);
    }
    assert_eq!(evicted, 1, "the fourth distinct secret evicts the oldest");
    assert_eq!(history.len(), 3);

    // Re-merging an already remembered secret neither grows nor evicts.
    let repeat = shared_pair("ferrum", &secrets[3])
        .quarantine_invalid_jwt_credentials_against(&JwtSharedSecretHistory::default());
    assert_eq!(history.merge_with_limit(&repeat.shared, 3), 0);
    assert_eq!(history.len(), 3);

    // The oldest secret is forgotten; the newest is still enforced.
    let mut oldest = empty_config();
    oldest.consumers = vec![jwt_consumer("alice", "alice", &[secrets[0].as_str()])];
    assert!(
        oldest
            .quarantine_invalid_jwt_credentials_against(&history)
            .messages
            .is_empty()
    );
    let mut newest = empty_config();
    newest.consumers = vec![jwt_consumer("alice", "alice", &[secrets[3].as_str()])];
    assert_eq!(
        newest
            .quarantine_invalid_jwt_credentials_against(&history)
            .messages
            .len(),
        1
    );

    // The bound is per namespace: another namespace has its own budget.
    let other = shared_pair("tenant-b", &secrets[0])
        .quarantine_invalid_jwt_credentials_against(&JwtSharedSecretHistory::default());
    assert_eq!(history.merge_with_limit(&other.shared, 3), 0);
    assert_eq!(history.len(), 4);
    assert_eq!(
        ferrum_edge::config::types::JWT_SHARED_SECRET_HISTORY_MAX_PER_NAMESPACE,
        4096
    );
}

/// PR #6865 review (SOL-4 / MUSE-2): a full loader that strips a shared JWT
/// secret hands its digest to the serving process through the snapshot.
#[test]
fn test_jwt_loader_outcome_reports_stripped_shared_secrets() {
    let shared = "loader-shared-jwt-secret-at-least-32-chars";
    let mut config = empty_config();
    config.consumers = vec![
        jwt_consumer("alice", "alice", &[shared]),
        jwt_consumer("eve", "eve", &[shared]),
        jwt_consumer("bob", "bob", &["bob-own-jwt-secret-at-least-32-characters"]),
    ];
    let outcome = config.quarantine_invalid_jwt_credentials_against(
        &ferrum_edge::config::types::JwtSharedSecretHistory::default(),
    );
    assert_eq!(outcome.messages.len(), 2);
    assert_eq!(outcome.shared.len(), 1);
    assert!(config.quarantined_jwt_shared_secrets.is_empty());

    const SQL: &str = include_str!("../../../src/config/db_loader.rs");
    const MONGO: &str = include_str!("../../../src/config/mongo_store.rs");
    for (name, source) in [("SQL", SQL), ("Mongo", MONGO)] {
        assert!(
            source.contains("config.quarantined_jwt_shared_secrets = jwt_outcome.shared;"),
            "{name} full load must hand stripped shared secrets to ProxyState"
        );
    }
}

/// PR #6865 review (MUSE-1): a point-loaded consumer carrying `jwt` escalates
/// database/CP polling to a full reload, like `hmac_auth`, because only the
/// full namespace snapshot sees every holder of a shared secret.
#[test]
fn test_jwt_consumer_change_requires_authoritative_reload() {
    use ferrum_edge::config::db_backend::consumer_change_requires_authoritative_reload;

    assert!(consumer_change_requires_authoritative_reload(
        &jwt_consumer(
            "alice",
            "alice",
            &["alice-jwt-secret-at-least-32-characters"]
        )
    ));
    let mut keyauth_only = make_consumer("k", "k");
    keyauth_only.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "keyauth-only-0123456789"}]),
    );
    assert!(!consumer_change_requires_authoritative_reload(
        &keyauth_only
    ));
}

/// PR #6865 review (MUSE-6): structural wiring of the JWT secret policy. The
/// helper-level tests above call the quarantine and validators directly, so
/// pin that every publication and admission boundary still invokes them.
#[test]
fn test_jwt_secret_policy_is_wired_into_every_boundary() {
    const PROXY: &str = include_str!("../../../src/proxy/mod.rs");
    const SQL: &str = include_str!("../../../src/config/db_loader.rs");
    const MONGO: &str = include_str!("../../../src/config/mongo_store.rs");
    const CRUD: &str = include_str!("../../../src/admin/crud.rs");
    const ADMIN: &str = include_str!("../../../src/admin/mod.rs");

    // Full and incremental swaps quarantine against the shared-secret
    // history; the comparison helper only reads it.
    assert_eq!(
        PROXY
            .matches("self.quarantine_jwt_credentials(&mut new_config, Some(")
            .count(),
        2,
        "update_config and apply_incremental must both quarantine JWT credentials"
    );
    let canonicalize = PROXY
        .split("pub fn canonicalize_snapshot_for_comparison(")
        .nth(1)
        .expect("canonicalize_snapshot_for_comparison");
    let canonicalize = &canonicalize[..canonicalize.find("\n    }\n").expect("function end")];
    assert!(canonicalize.contains("self.quarantine_jwt_credentials(&mut candidate, None)"));
    assert!(!canonicalize.contains("record_jwt"));
    assert!(!canonicalize.contains(".merge("));

    assert!(!PROXY.contains("fn record_jwt_shared_secrets("));

    // Both full loaders judge JWT ownership before identity quarantine can
    // remove a holder.
    for (name, source) in [("SQL", SQL), ("Mongo", MONGO)] {
        let jwt = source
            .find("config.quarantine_invalid_jwt_credentials_against(")
            .unwrap_or_else(|| panic!("{name} full load must quarantine JWT credentials"));
        let identity = source
            .find("config.quarantine_colliding_consumer_identities()")
            .unwrap_or_else(|| panic!("{name} full load identity quarantine"));
        assert!(
            jwt < identity,
            "{name}: JWT quarantine must run before identity quarantine"
        );
    }

    // Admin create/update, the credential endpoints, and batch admission.
    let after_validate = CRUD
        .split("async fn after_validate(")
        .find(|section| {
            section
                .contains("consumer_credential_candidate_errors(db, namespace, resource, checks)")
        })
        .expect("Consumer after_validate");
    assert!(after_validate.contains("jwt: resource.has_credential(\"jwt\")"));
    assert!(after_validate.contains("hmac: resource.has_credential(\"hmac_auth\")"));
    let persist = ADMIN
        .split("async fn persist_consumer_update(")
        .nth(1)
        .expect("persist_consumer_update");
    let persist = &persist[..persist.find("\n}\n").expect("function end")];
    assert!(persist.contains("ensure_consumer_credential_candidate("));
    assert!(persist.contains("jwt: !consumer.credential_entries(\"jwt\").is_empty()"));
    assert!(
        ADMIN.contains(".validate_unique_jwt_credentials_for_consumers(&jwt_batch_consumer_ids)")
    );
    let snapshot_gate = ADMIN
        .split("fn batch_needs_consumer_snapshot(batch: &RestorePayload) -> bool {")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("batch consumer snapshot gate");
    assert!(snapshot_gate.contains("credential_entries(\"jwt\")"));
}

#[test]
fn test_quarantine_jwt_keeps_strong_secrets_and_legacy_selector_fields() {
    // The verifier only reads `secret`, so a historical `algorithm: HS256`
    // selector on an otherwise strong stored entry is left to admission
    // validation rather than stripped at load.
    let mut legacy = make_consumer("legacy", "legacy");
    legacy.credentials.insert(
        "jwt".into(),
        serde_json::json!([{
            "secret": "legacy-jwt-secret-at-least-32-characters",
            "algorithm": "HS256"
        }]),
    );
    let strong_secret = format!("{}\t\n\r", "j".repeat(32));
    let mut config = empty_config();
    config.consumers = vec![
        legacy,
        jwt_consumer("strong", "strong", &[strong_secret.as_str()]),
    ];

    assert!(
        config
            .quarantine_invalid_jwt_credentials_against(&Default::default())
            .messages
            .is_empty()
    );
    assert!(
        config
            .consumers
            .iter()
            .all(|consumer| consumer.has_credential("jwt"))
    );
}

#[test]
fn test_validate_fields_rejects_whitespace_padded_jwt_secrets() {
    for secret in [
        " ".repeat(32),
        format!("a{}", " ".repeat(31)),
        format!("{}x", "\t".repeat(31)),
        format!("{}{}", "j".repeat(31), "\n".repeat(64)),
    ] {
        let mut consumer = make_consumer("c1", "alice");
        consumer
            .credentials
            .insert("jwt".into(), serde_json::json!([{"secret": secret}]));
        let errors = consumer.validate_fields().unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("must be at least 32 non-whitespace characters")),
            "{errors:?}"
        );
    }
}

#[test]
fn test_unique_consumer_credentials_no_keyauth_ok() {
    // Consumers without keyauth credentials should not conflict
    let c1 = make_consumer("c1", "alice");
    let c2 = make_consumer("c2", "bob");
    let mut config = empty_config();
    config.consumers = vec![c1, c2];
    assert!(config.validate_unique_consumer_credentials().is_ok());
}

#[test]
fn test_unique_consumer_credentials_duplicate_basicauth() {
    // Two consumers with basicauth and the same username should conflict
    let mut c1 = make_consumer("c1", "alice");
    c1.credentials.insert(
        "basicauth".into(),
        serde_json::json!([{"password_hash": "hmac_sha256:abc"}]),
    );
    let mut c2 = make_consumer("c2", "alice");
    c2.credentials.insert(
        "basicauth".into(),
        serde_json::json!([{"password_hash": "hmac_sha256:def"}]),
    );
    let mut config = empty_config();
    config.consumers = vec![c1, c2];
    let err = config.validate_unique_consumer_credentials().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("Duplicate basicauth username"));
}

#[test]
fn test_unique_consumer_credentials_basicauth_different_usernames_ok() {
    let mut c1 = make_consumer("c1", "alice");
    c1.credentials.insert(
        "basicauth".into(),
        serde_json::json!([{"password_hash": "hmac_sha256:abc"}]),
    );
    let mut c2 = make_consumer("c2", "bob");
    c2.credentials.insert(
        "basicauth".into(),
        serde_json::json!([{"password_hash": "hmac_sha256:def"}]),
    );
    let mut config = empty_config();
    config.consumers = vec![c1, c2];
    assert!(config.validate_unique_consumer_credentials().is_ok());
}

#[test]
fn test_unique_consumer_credentials_duplicate_mtls_identity() {
    let mut c1 = make_consumer("c1", "alice");
    c1.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "CN=client1"}]),
    );
    let mut c2 = make_consumer("c2", "bob");
    c2.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "CN=client1"}]),
    );
    let mut config = empty_config();
    config.consumers = vec![c1, c2];
    let err = config.validate_unique_consumer_credentials().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("Duplicate mtls_auth identity"));
}

#[test]
fn test_unique_consumer_credentials_mtls_different_identities_ok() {
    let mut c1 = make_consumer("c1", "alice");
    c1.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "CN=client1"}]),
    );
    let mut c2 = make_consumer("c2", "bob");
    c2.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "CN=client2"}]),
    );
    let mut config = empty_config();
    config.consumers = vec![c1, c2];
    assert!(config.validate_unique_consumer_credentials().is_ok());
}

#[test]
fn test_unique_mtls_credentials_ignore_unrelated_credential_collisions() {
    let mut c1 = make_consumer("c1", "shared-user");
    c1.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "legacy-duplicate"}]),
    );
    c1.credentials.insert(
        "basicauth".into(),
        serde_json::json!([{"password_hash": "hmac_sha256:first"}]),
    );
    c1.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "client-a.example.com"}]),
    );
    let mut c2 = make_consumer("c2", "shared-user");
    c2.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "legacy-duplicate"}]),
    );
    c2.credentials.insert(
        "basicauth".into(),
        serde_json::json!([{"password_hash": "hmac_sha256:second"}]),
    );
    c2.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "client-b.example.com"}]),
    );
    let mut config = empty_config();
    config.consumers = vec![c1, c2];

    assert!(config.validate_unique_consumer_credentials().is_err());
    assert!(config.validate_unique_mtls_credentials().is_ok());
}

#[test]
fn test_unique_consumer_credentials_scopes_case_folding_to_san_dns() {
    let mut c1 = make_consumer("c1", "alice");
    c1.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "API.Example.COM"}]),
    );
    let mut c2 = make_consumer("c2", "bob");
    c2.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "api.example.com"}]),
    );
    let mut config = empty_config();
    config.consumers = vec![c1, c2];
    config.proxies.push(make_proxy("p1", "/"));

    assert!(
        config.validate_unique_consumer_credentials().is_ok(),
        "exact-match certificate fields must permit case-variant identities"
    );

    let mut dns_plugin = mtls_plugin(
        "dns-mtls",
        PluginScope::Global,
        None,
        serde_json::json!({"cert_field": "san_dns"}),
    );
    dns_plugin.enabled = false;
    config.plugin_configs.push(dns_plugin);
    assert!(
        config.validate_unique_consumer_credentials().is_ok(),
        "a disabled san_dns policy must not constrain exact-match deployments"
    );
    config.plugin_configs[0].enabled = true;

    let errors = config.validate_unique_consumer_credentials().unwrap_err();
    assert_eq!(errors.len(), 1);
    assert!(errors[0].contains("ASCII case-insensitive"));
}

// ── Runtime refusal of shared auth credentials (issue #6572) ─────────────

#[test]
fn test_unique_consumer_auth_credentials_rejects_shared_keyauth_key() {
    let key = "shared-api-key-value-0123456789abcdef";
    let mut c1 = make_consumer("c1", "alice");
    c1.credentials
        .insert("keyauth".into(), serde_json::json!([{"key": key}]));
    let mut c2 = make_consumer("c2", "bob");
    c2.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "bob-own-key-0123456789"}, {"key": key}]),
    );
    let mut config = empty_config();
    config.consumers = vec![c1, c2];

    let errors = config
        .validate_unique_consumer_auth_credentials()
        .unwrap_err();
    assert_eq!(errors.len(), 1);
    assert!(errors[0].contains("\"c2\"") && errors[0].contains("\"c1\""));
    assert!(!errors[0].contains(key), "the key must never be reported");
}

#[test]
fn test_unique_consumer_auth_credentials_allows_rotation_and_other_namespaces() {
    let mut c1 = make_consumer("c1", "alice");
    c1.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "alice-key-0123456789"}, {"key": "alice-key-0123456789"}]),
    );
    c1.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "client.example.com"}]),
    );
    let mut c2 = make_consumer("c2", "bob");
    c2.namespace = "tenant-b".to_string();
    c2.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "alice-key-0123456789"}]),
    );
    c2.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "client.example.com"}]),
    );
    let mut config = empty_config();
    config.consumers = vec![c1, c2];

    assert!(config.validate_unique_consumer_auth_credentials().is_ok());
}

#[test]
fn test_unique_consumer_auth_credentials_rejects_basicauth_and_mtls_collisions() {
    let mut c1 = make_consumer("c1", "shared-user");
    c1.credentials.insert(
        "basicauth".into(),
        serde_json::json!([{"password_hash": "hash-one"}]),
    );
    c1.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "client.example.com"}]),
    );
    let mut c2 = make_consumer("c2", "shared-user");
    c2.credentials.insert(
        "basicauth".into(),
        serde_json::json!([{"password_hash": "hash-two"}]),
    );
    c2.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "client.example.com"}]),
    );
    let mut config = empty_config();
    config.consumers = vec![c1, c2];

    let errors = config
        .validate_unique_consumer_auth_credentials()
        .unwrap_err();
    assert_eq!(errors.len(), 2);
    assert!(errors.iter().any(|error| error.contains("basicauth")));
    assert!(errors.iter().any(|error| error.contains("mtls_auth")));
    assert!(
        errors
            .iter()
            .all(|error| !error.contains("shared-user") && !error.contains("client.example.com")),
        "diagnostics must not carry credential values: {errors:?}"
    );
}

#[test]
fn test_unique_mtls_dns_identities_include_global_fallback_without_proxies() {
    let mut c1 = make_consumer("c1", "alice");
    c1.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "API.Example.COM"}]),
    );
    let mut c2 = make_consumer("c2", "bob");
    c2.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "api.example.com"}]),
    );
    let config = GatewayConfig {
        consumers: vec![c1, c2],
        plugin_configs: vec![mtls_plugin(
            "global-dns-mtls",
            PluginScope::Global,
            None,
            serde_json::json!({"cert_field": "san_dns"}),
        )],
        ..empty_config()
    };

    let errors = config.validate_unique_mtls_credentials().unwrap_err();
    assert_eq!(errors.len(), 1);
    assert!(errors[0].contains("ASCII case-insensitive"));
}

#[test]
fn test_unique_mtls_dns_identities_ignore_unattached_plugin() {
    let mut c1 = make_consumer("c1", "alice");
    c1.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "API.Example.COM"}]),
    );
    let mut c2 = make_consumer("c2", "bob");
    c2.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "api.example.com"}]),
    );
    let mut proxy = make_proxy("p1", "/");
    let dns_plugin = mtls_plugin(
        "dns-mtls",
        PluginScope::Proxy,
        Some("p1"),
        serde_json::json!({"cert_field": "san_dns"}),
    );
    let mut config = GatewayConfig {
        proxies: vec![proxy.clone()],
        consumers: vec![c1, c2],
        plugin_configs: vec![dns_plugin],
        ..empty_config()
    };

    assert!(config.validate_unique_mtls_credentials().is_ok());

    proxy.plugins.push(PluginAssociation {
        plugin_config_id: "dns-mtls".to_string(),
    });
    config.proxies[0] = proxy;
    assert!(config.validate_unique_mtls_credentials().is_err());
}

#[test]
fn test_unique_mtls_dns_identities_include_global_fallback_when_all_proxies_shadow_it() {
    let mut c1 = make_consumer("c1", "alice");
    c1.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "Api.EXAMPLE.com"}]),
    );
    let mut c2 = make_consumer("c2", "bob");
    c2.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "api.example.com"}]),
    );
    let mut proxy1 = make_proxy("p1", "/one");
    proxy1.plugins.push(PluginAssociation {
        plugin_config_id: "local-exact-mtls-p1".to_string(),
    });
    let mut proxy2 = make_proxy("p2", "/two");
    proxy2.plugins.push(PluginAssociation {
        plugin_config_id: "local-exact-mtls-p2".to_string(),
    });
    let config = GatewayConfig {
        proxies: vec![proxy1, proxy2],
        consumers: vec![c1, c2],
        plugin_configs: vec![
            mtls_plugin(
                "global-dns-mtls",
                PluginScope::Global,
                None,
                serde_json::json!({"cert_field": "san_dns"}),
            ),
            mtls_plugin(
                "local-exact-mtls-p1",
                PluginScope::Proxy,
                Some("p1"),
                serde_json::json!({"cert_field": "subject_cn"}),
            ),
            mtls_plugin(
                "local-exact-mtls-p2",
                PluginScope::Proxy,
                Some("p2"),
                serde_json::json!({"cert_field": "subject_cn"}),
            ),
        ],
        ..empty_config()
    };

    let errors = config.validate_unique_mtls_credentials().unwrap_err();
    assert_eq!(errors.len(), 1);
    assert!(errors[0].contains("ASCII case-insensitive"));
}

// ---- Multi-credential (array format) tests ----

#[test]
fn test_credential_entries_object_value_is_ignored() {
    let mut c = make_consumer("c1", "alice");
    c.credentials
        .insert("keyauth".into(), serde_json::json!({"key": "abc"}));
    let entries = c.credential_entries("keyauth");
    assert!(entries.is_empty());
}

#[test]
fn test_credential_entries_array() {
    let mut c = make_consumer("c1", "alice");
    c.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "abc"}, {"key": "def"}]),
    );
    let entries = c.credential_entries("keyauth");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].get("key").unwrap().as_str().unwrap(), "abc");
    assert_eq!(entries[1].get("key").unwrap().as_str().unwrap(), "def");
}

#[test]
fn test_credential_entries_empty() {
    let c = make_consumer("c1", "alice");
    let entries = c.credential_entries("keyauth");
    assert!(entries.is_empty());
}

#[test]
fn test_credential_entries_filters_non_objects_in_array() {
    let mut c = make_consumer("c1", "alice");
    c.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "abc"}, "not-an-object", 42]),
    );
    let entries = c.credential_entries("keyauth");
    assert_eq!(entries.len(), 1);
}

#[test]
fn test_has_credential_object_value_is_false() {
    let mut c = make_consumer("c1", "alice");
    c.credentials
        .insert("keyauth".into(), serde_json::json!({"key": "abc"}));
    assert!(!c.has_credential("keyauth"));
    assert!(!c.has_credential("jwt"));
}

#[test]
fn test_has_credential_array() {
    let mut c = make_consumer("c1", "alice");
    c.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "abc"}, {"key": "def"}]),
    );
    assert!(c.has_credential("keyauth"));
}

#[test]
fn test_unique_credentials_array_duplicate_keyauth_across_consumers() {
    let mut c1 = make_consumer("c1", "alice");
    c1.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "key-aaa-0123456789"}, {"key": "key-bbb-0123456789"}]),
    );
    let mut c2 = make_consumer("c2", "bob");
    c2.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "key-bbb-0123456789"}]),
    );
    let mut config = empty_config();
    config.consumers = vec![c1, c2];
    let err = config.validate_unique_consumer_credentials().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("Duplicate keyauth API key"));
}

/// Issue #7688: a key repeated inside one consumer's own keyauth array is not a
/// cross-consumer collision (the Admin API stores it, and restore must accept
/// the backup); another consumer reusing it still is.
#[test]
fn test_unique_credentials_keyauth_repeat_within_one_consumer_is_allowed() {
    let mut c1 = make_consumer("c1", "alice");
    c1.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "key-rep-0123456789"}, {"key": "key-rep-0123456789"}]),
    );
    let mut config = empty_config();
    config.consumers = vec![c1.clone()];
    assert!(config.validate_unique_consumer_credentials().is_ok());

    let mut c2 = make_consumer("c2", "bob");
    c2.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "key-rep-0123456789"}]),
    );
    config.consumers = vec![c1.clone(), c2.clone()];
    let err = config.validate_unique_consumer_credentials().unwrap_err();
    assert_eq!(err.len(), 1, "{err:?}");
    assert!(err[0].contains("\"c2\" (conflicts with consumer \"c1\")"));

    // The other order: the repeating consumer comes second.
    config.consumers = vec![c2, c1];
    let err = config.validate_unique_consumer_credentials().unwrap_err();
    assert_eq!(err.len(), 1, "{err:?}");
    assert!(!err[0].contains("key-rep-0123456789"));
}

/// Same-consumer is decided by identity, not by id: two consumers that share
/// an id in different namespaces and claim one key still conflict.
#[test]
fn test_unique_credentials_keyauth_same_id_other_namespace_still_conflicts() {
    let mut c1 = make_consumer("shared-id", "alice");
    c1.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "key-ns-0123456789"}]),
    );
    let mut c2 = make_consumer("shared-id", "alice");
    c2.namespace = "tenant-b".to_string();
    c2.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "key-ns-0123456789"}]),
    );
    let mut config = empty_config();
    config.consumers = vec![c1, c2];
    let err = config.validate_unique_consumer_credentials().unwrap_err();
    assert_eq!(err.len(), 1, "{err:?}");
}

#[test]
fn test_unique_credentials_array_no_duplicate() {
    let mut c1 = make_consumer("c1", "alice");
    c1.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "key-aaa-0123456789"}, {"key": "key-bbb-0123456789"}]),
    );
    let mut c2 = make_consumer("c2", "bob");
    c2.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "key-ccc-0123456789"}]),
    );
    let mut config = empty_config();
    config.consumers = vec![c1, c2];
    assert!(config.validate_unique_consumer_credentials().is_ok());
}

#[test]
fn test_unique_credentials_array_duplicate_mtls_across_consumers() {
    let mut c1 = make_consumer("c1", "alice");
    c1.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "CN=a"}, {"identity": "CN=b"}]),
    );
    let mut c2 = make_consumer("c2", "bob");
    c2.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "CN=b"}]),
    );
    let mut config = empty_config();
    config.consumers = vec![c1, c2];
    let err = config.validate_unique_consumer_credentials().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("Duplicate mtls_auth identity"));
}

#[test]
fn test_validate_fields_rejects_short_keyauth_key() {
    for (key, strength) in [
        ("abc", 3),
        ("fifteen-chars-x", 15),
        ("short key  padded  ", 14),
    ] {
        let mut c = make_consumer("c1", "alice");
        c.credentials
            .insert("keyauth".into(), serde_json::json!([{"key": key}]));
        let err = c.validate_fields().unwrap_err();
        assert!(
            err.iter().any(|e| e.contains("credentials.keyauth[0].key")
                && e.contains("at least 16 non-whitespace characters")
                && e.contains(&format!("(got {strength})"))),
            "unexpected errors for {key:?}: {err:?}"
        );
    }

    let mut c = make_consumer("c1", "alice");
    c.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "sixteen-chars-xy"}]),
    );
    assert!(c.validate_fields().is_ok());
}

#[test]
fn test_validate_fields_array_credentials_within_limit() {
    let mut c = make_consumer("c1", "alice");
    c.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "k1-0123456789abcd"}, {"key": "k2-0123456789abcd"}]),
    );
    assert!(c.validate_fields().is_ok());
}

#[test]
fn test_validate_fields_accepts_well_formed_mtls_credentials() {
    let mut consumer = make_consumer("c1", "alice");
    consumer.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([
            {"identity": "client.example.com"},
            {"identity": "spiffe://example.test/ns/default/sa/alice"}
        ]),
    );
    assert!(consumer.validate_fields().is_ok());
}

#[test]
fn test_validate_fields_rejects_malformed_mtls_credentials() {
    for credential in [
        serde_json::json!({}),
        serde_json::json!({"identity": ""}),
        serde_json::json!({"identity": " \t "}),
        serde_json::json!({"identity": 42}),
        serde_json::json!({"identity": "client.example.com", "unexpected": true}),
        serde_json::json!({"subject": "client.example.com"}),
    ] {
        let mut consumer = make_consumer("c1", "alice");
        consumer
            .credentials
            .insert("mtls_auth".into(), serde_json::json!([credential]));
        assert!(
            consumer.validate_fields().is_err(),
            "malformed credential must fail closed: {:?}",
            consumer.credentials["mtls_auth"]
        );
    }
}

#[test]
fn test_normalize_fields_trims_mtls_identity_without_case_folding() {
    let mut consumer = make_consumer("c1", "alice");
    consumer.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "  Client.Example.COM  "}]),
    );

    consumer.normalize_fields();

    assert_eq!(
        consumer.credentials["mtls_auth"][0]["identity"],
        "Client.Example.COM"
    );
}

#[test]
fn test_validate_fields_array_credentials_exceeds_max_per_type() {
    let mut c = make_consumer("c1", "alice");
    let entries: Vec<serde_json::Value> = (0..10)
        .map(|i| serde_json::json!({"key": format!("key-{}", i)}))
        .collect();
    c.credentials
        .insert("keyauth".into(), serde_json::Value::Array(entries));
    let err = c.validate_fields().unwrap_err();
    assert!(err.iter().any(|e| e.contains("must not exceed")));
}

#[test]
fn test_validate_fields_array_rejects_non_object_elements() {
    let mut c = make_consumer("c1", "alice");
    // Array of strings instead of objects — should be rejected
    c.credentials.insert(
        "keyauth".into(),
        serde_json::json!(["rotated-key", "another-key"]),
    );
    let err = c.validate_fields().unwrap_err();
    assert!(err.iter().any(|e| e.contains("must be a JSON object")));
}

#[test]
fn test_validate_fields_array_rejects_empty_array() {
    let mut c = make_consumer("c1", "alice");
    c.credentials
        .insert("keyauth".into(), serde_json::json!([]));
    let err = c.validate_fields().unwrap_err();
    assert!(err.iter().any(|e| e.contains("must not be empty")));
}

#[test]
fn test_validate_fields_rejects_non_object_credential_value() {
    let mut c = make_consumer("c1", "alice");
    // Plain string instead of array
    c.credentials
        .insert("keyauth".into(), serde_json::json!("just-a-string"));
    let err = c.validate_fields().unwrap_err();
    assert!(
        err.iter()
            .any(|e| e.contains("must be an array of JSON objects"))
    );
}

#[test]
fn test_validate_fields_rejects_single_object_credential_value() {
    let mut c = make_consumer("c1", "alice");
    c.credentials
        .insert("keyauth".into(), serde_json::json!({"key": "abc"}));
    let err = c.validate_fields().unwrap_err();
    assert!(
        err.iter()
            .any(|e| e.contains("must be an array of JSON objects"))
    );
}

#[test]
fn test_validate_fields_rejects_short_jwt_secret() {
    let mut c = make_consumer("c1", "alice");
    c.credentials.insert(
        "jwt".into(),
        serde_json::json!([{"secret": "short-secret"}]),
    );
    let err = c.validate_fields().unwrap_err();
    assert!(
        err.iter()
            .any(|e| e.contains("must be at least 32 non-whitespace characters"))
    );
}

#[test]
fn test_validate_fields_accepts_valid_jwt_secret() {
    let mut c = make_consumer("c1", "alice");
    c.credentials.insert(
        "jwt".into(),
        serde_json::json!([{"secret": "this-is-a-valid-jwt-secret-key-32chars"}]),
    );
    assert!(c.validate_fields().is_ok());
}

#[test]
fn test_validate_fields_rejects_unsupported_jwt_credential_shapes() {
    let valid_secret = "j".repeat(32);
    let oversized_secret = "j".repeat(ferrum_edge::config::types::MAX_CREDENTIAL_VALUE_LENGTH + 1);
    let control_secret = format!("{}{}", valid_secret, '\u{0001}');
    for credential in [
        serde_json::json!({}),
        serde_json::json!({"secret": null}),
        serde_json::json!({"secret": 42}),
        serde_json::json!({"secret": "🔐".repeat(31)}),
        serde_json::json!({"secret": oversized_secret}),
        serde_json::json!({"secret": control_secret}),
        serde_json::json!({"secret": valid_secret, "algorithm": "HS256"}),
        serde_json::json!({
            "secret": valid_secret,
            "algorithm": "RS256",
            "public_key": "pem"
        }),
        serde_json::json!({"secret": valid_secret, "jwks": {"keys": []}}),
        serde_json::json!({
            "secret": valid_secret,
            "jwks_uri": "https://issuer.example/jwks.json"
        }),
    ] {
        let mut consumer = make_consumer("c1", "alice");
        consumer
            .credentials
            .insert("jwt".into(), serde_json::json!([credential]));
        assert!(
            consumer.validate_fields().is_err(),
            "unsupported JWT credential must fail closed: {:?}",
            consumer.credentials["jwt"]
        );
    }
}

#[test]
fn test_validate_fields_accepts_jwt_character_boundaries_and_common_whitespace() {
    for secret in [
        "🔐".repeat(32),
        "j".repeat(ferrum_edge::config::types::MAX_CREDENTIAL_VALUE_LENGTH),
        format!("{}\t\n\r", "j".repeat(32)),
    ] {
        let mut consumer = make_consumer("c1", "alice");
        consumer
            .credentials
            .insert("jwt".into(), serde_json::json!([{"secret": secret}]));
        assert!(consumer.validate_fields().is_ok());
    }
}

#[test]
fn test_validate_fields_rejects_malformed_or_weak_hmac_secrets() {
    for credential in [
        serde_json::json!({}),
        serde_json::json!({"secret": null}),
        serde_json::json!({"secret": 42}),
        serde_json::json!({"secret": ""}),
        serde_json::json!({"secret": "                                "}),
        serde_json::json!({"secret": "short-secret"}),
        serde_json::json!({"secret": format!("{}{}", "h".repeat(31), " ".repeat(64))}),
        serde_json::json!({"secret": "valid-hmac-secret-at-least-32-characters", "extra": true}),
    ] {
        let mut consumer = make_consumer("c1", "alice");
        consumer
            .credentials
            .insert("hmac_auth".into(), serde_json::json!([credential]));
        assert!(
            consumer.validate_fields().is_err(),
            "malformed HMAC credential must fail closed: {:?}",
            consumer.credentials["hmac_auth"]
        );
    }
}

#[test]
fn test_validate_fields_accepts_strong_hmac_rotation_entries() {
    let mut consumer = make_consumer("c1", "alice");
    consumer.credentials.insert(
        "hmac_auth".into(),
        serde_json::json!([
            {"secret": "first-hmac-secret-at-least-32-characters"},
            {"secret": "second-hmac-secret-at-least-32-characters"}
        ]),
    );
    assert!(consumer.validate_fields().is_ok());
}

#[test]
fn test_validate_fields_credential_maxima_use_unicode_characters() {
    let max = ferrum_edge::config::types::MAX_CREDENTIAL_VALUE_LENGTH;
    for (cred_type, field) in [
        ("basicauth", "password"),
        ("keyauth", "key"),
        ("hmac_auth", "secret"),
        ("mtls_auth", "identity"),
    ] {
        let mut accepted = make_consumer("accepted", "alice");
        accepted.credentials.insert(
            cred_type.into(),
            serde_json::json!([{(field): "🔐".repeat(max)}]),
        );
        assert!(
            accepted.validate_fields().is_ok(),
            "{cred_type}.{field} must accept {max} multibyte characters"
        );

        let mut rejected = make_consumer("rejected", "bob");
        rejected.credentials.insert(
            cred_type.into(),
            serde_json::json!([{(field): "🔐".repeat(max + 1)}]),
        );
        let errors = rejected
            .validate_fields()
            .expect_err("4097 credential characters must be rejected");
        assert!(
            errors.iter().any(|error| error.contains(&format!(
                "credentials.{cred_type}[0].{field} must not exceed {max} characters (got {})",
                max + 1
            ))),
            "unexpected errors for {cred_type}.{field}: {errors:?}"
        );
    }
}

#[test]
fn test_validate_fields_rejects_short_jwt_secret_in_array() {
    let mut c = make_consumer("c1", "alice");
    c.credentials.insert(
        "jwt".into(),
        serde_json::json!([{"secret": "short"}, {"secret": "also-too-short-key"}]),
    );
    let err = c.validate_fields().unwrap_err();
    assert_eq!(
        err.iter()
            .filter(|e| e.contains("must be at least 32 non-whitespace characters"))
            .count(),
        2
    );
}

// ---- Consumer identity uniqueness tests ----

#[test]
fn test_unique_consumer_identities_valid() {
    let c1 = make_consumer("c1", "alice");
    let c2 = make_consumer("c2", "bob");
    let mut config = empty_config();
    config.consumers = vec![c1, c2];
    assert!(config.validate_unique_consumer_identities().is_ok());
}

#[test]
fn test_unique_consumer_identities_duplicate_username() {
    let c1 = make_consumer("c1", "alice");
    let c2 = make_consumer("c2", "alice");
    let mut config = empty_config();
    config.consumers = vec![c1, c2];
    let err = config.validate_unique_consumer_identities().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("Duplicate consumer username"));
}

#[test]
fn test_unique_consumer_identities_duplicate_custom_id() {
    let mut c1 = make_consumer("c1", "alice");
    c1.custom_id = Some("shared-id".into());
    let mut c2 = make_consumer("c2", "bob");
    c2.custom_id = Some("shared-id".into());
    let mut config = empty_config();
    config.consumers = vec![c1, c2];
    let err = config.validate_unique_consumer_identities().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("Duplicate consumer custom_id"));
}

#[test]
fn test_unique_consumer_identities_cross_namespace_collision() {
    // Consumer c2's custom_id collides with consumer c1's username
    let c1 = make_consumer("c1", "alice");
    let mut c2 = make_consumer("c2", "bob");
    c2.custom_id = Some("alice".into());
    let mut config = empty_config();
    config.consumers = vec![c1, c2];
    let err = config.validate_unique_consumer_identities().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("collides with username"));
    assert!(err[0].contains("incorrect"));
}

#[test]
fn test_unique_consumer_identities_own_custom_id_matches_own_username() {
    // A consumer whose custom_id matches its own username should NOT be flagged
    let mut c1 = make_consumer("c1", "alice");
    c1.custom_id = Some("alice".into());
    let mut config = empty_config();
    config.consumers = vec![c1];
    assert!(config.validate_unique_consumer_identities().is_ok());
}

#[test]
fn test_unique_consumer_identities_username_collides_with_other_id() {
    let c1 = make_consumer("alice-id", "alice");
    let c2 = make_consumer("c2", "alice-id");
    let mut config = empty_config();
    config.consumers = vec![c1, c2];
    let err = config.validate_unique_consumer_identities().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("collides with id"));
}

#[test]
fn test_unique_consumer_identities_custom_id_collides_with_other_id() {
    let c1 = make_consumer("alice-id", "alice");
    let mut c2 = make_consumer("c2", "bob");
    c2.custom_id = Some("alice-id".into());
    let mut config = empty_config();
    config.consumers = vec![c1, c2];
    let err = config.validate_unique_consumer_identities().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("collides with id"));
}

#[test]
fn test_unique_consumer_identities_own_custom_id_matches_own_id() {
    let mut c1 = make_consumer("alice-id", "alice");
    c1.custom_id = Some("alice-id".into());
    let mut config = empty_config();
    config.consumers = vec![c1];
    assert!(config.validate_unique_consumer_identities().is_ok());
}

// ---- Consumer identity quarantine (issue #2121 fail-closed full load) ----

#[test]
fn test_quarantine_colliding_consumers_keeps_first_loaded() {
    // c2's custom_id collides with c1's username: c1 (loaded first) wins,
    // c2 is quarantined so ConsumerIndex never warn-and-overwrites.
    let c1 = make_consumer("c1", "alice");
    let mut c2 = make_consumer("c2", "bob");
    c2.custom_id = Some("alice".into());
    let mut config = empty_config();
    config.consumers = vec![c1, c2];

    let messages = config.quarantine_colliding_consumer_identities();

    assert_eq!(messages.len(), 1);
    assert!(messages[0].contains("Quarantined consumer \"c2\""));
    assert!(messages[0].contains("custom_id \"alice\""));
    assert_eq!(config.consumers.len(), 1);
    assert_eq!(config.consumers[0].id, "c1");
}

#[test]
fn test_quarantine_no_collisions_is_noop() {
    let c1 = make_consumer("c1", "alice");
    let c2 = make_consumer("c2", "bob");
    let mut config = empty_config();
    config.consumers = vec![c1, c2];

    assert!(config.quarantine_colliding_consumer_identities().is_empty());
    assert_eq!(config.consumers.len(), 2);
}

#[test]
fn test_quarantine_allows_self_collision() {
    // A consumer whose own custom_id equals its own username/id is valid.
    let mut c1 = make_consumer("alice-id", "alice");
    c1.custom_id = Some("alice".into());
    let mut config = empty_config();
    config.consumers = vec![c1];

    assert!(config.quarantine_colliding_consumer_identities().is_empty());
    assert_eq!(config.consumers.len(), 1);
}

#[test]
fn test_quarantine_removed_consumer_does_not_claim_identities() {
    // c2 collides with c1 and is quarantined; c3 reuses c2's *other* identity
    // value — which must remain claimable because c2 was removed.
    let c1 = make_consumer("c1", "alice");
    let mut c2 = make_consumer("c2", "bob");
    c2.custom_id = Some("alice".into());
    let c3 = make_consumer("c3", "bob");
    let mut config = empty_config();
    config.consumers = vec![c1, c2, c3];

    let messages = config.quarantine_colliding_consumer_identities();

    assert_eq!(messages.len(), 1);
    assert_eq!(config.consumers.len(), 2);
    assert!(config.consumers.iter().any(|c| c.id == "c3"));
}

#[test]
fn test_quarantine_id_vs_username_collision() {
    let c1 = make_consumer("alice-id", "alice");
    let c2 = make_consumer("c2", "alice-id");
    let mut config = empty_config();
    config.consumers = vec![c1, c2];

    let messages = config.quarantine_colliding_consumer_identities();

    assert_eq!(messages.len(), 1);
    assert!(messages[0].contains("Quarantined consumer \"c2\""));
    assert_eq!(config.consumers.len(), 1);
}

// ---- Upstream name uniqueness tests ----

#[test]
fn test_unique_upstream_names_valid() {
    let mut u1 = make_upstream("u1");
    u1.name = Some("backend-api".into());
    let mut u2 = make_upstream("u2");
    u2.name = Some("backend-web".into());
    let mut config = empty_config();
    config.upstreams = vec![u1, u2];
    assert!(config.validate_unique_upstream_names().is_ok());
}

#[test]
fn test_unique_upstream_names_duplicate() {
    let mut u1 = make_upstream("u1");
    u1.name = Some("backend-api".into());
    let mut u2 = make_upstream("u2");
    u2.name = Some("backend-api".into());
    let mut config = empty_config();
    config.upstreams = vec![u1, u2];
    let err = config.validate_unique_upstream_names().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("Duplicate upstream name \"backend-api\""));
}

#[test]
fn test_unique_upstream_names_none_allowed() {
    // Multiple upstreams with no name should be fine
    let u1 = make_upstream("u1");
    let u2 = make_upstream("u2");
    let mut config = empty_config();
    config.upstreams = vec![u1, u2];
    assert!(config.validate_unique_upstream_names().is_ok());
}

// ---- Proxy name uniqueness tests ----

#[test]
fn test_unique_proxy_names_valid() {
    let mut p1 = make_proxy("p1", "/api");
    p1.name = Some("api-proxy".into());
    let mut p2 = make_proxy("p2", "/web");
    p2.name = Some("web-proxy".into());
    let mut config = empty_config();
    config.proxies = vec![p1, p2];
    assert!(config.validate_unique_proxy_names().is_ok());
}

#[test]
fn test_unique_proxy_names_duplicate() {
    let mut p1 = make_proxy("p1", "/api");
    p1.name = Some("my-proxy".into());
    let mut p2 = make_proxy("p2", "/web");
    p2.name = Some("my-proxy".into());
    let mut config = empty_config();
    config.proxies = vec![p1, p2];
    let err = config.validate_unique_proxy_names().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("Duplicate proxy name \"my-proxy\""));
}

#[test]
fn test_unique_proxy_names_none_allowed() {
    let p1 = make_proxy("p1", "/api");
    let p2 = make_proxy("p2", "/web");
    let mut config = empty_config();
    config.proxies = vec![p1, p2];
    assert!(config.validate_unique_proxy_names().is_ok());
}

// ---- Upstream reference validation tests ----

#[test]
fn test_upstream_references_valid() {
    let u1 = make_upstream("upstream-1");
    let mut p1 = make_proxy("p1", "/api");
    p1.upstream_id = Some("upstream-1".into());
    let mut config = empty_config();
    config.upstreams = vec![u1];
    config.proxies = vec![p1];
    assert!(config.validate_upstream_references().is_ok());
}

#[test]
fn test_upstream_references_missing() {
    let mut p1 = make_proxy("p1", "/api");
    p1.upstream_id = Some("nonexistent".into());
    let mut config = empty_config();
    config.proxies = vec![p1];
    let err = config.validate_upstream_references().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("non-existent upstream_id \"nonexistent\""));
}

#[test]
fn test_upstream_references_none_ok() {
    // Proxies without upstream_id should pass
    let p1 = make_proxy("p1", "/api");
    let mut config = empty_config();
    config.proxies = vec![p1];
    assert!(config.validate_upstream_references().is_ok());
}

#[test]
fn retry_proxy_allows_required_mesh_transport_upstream_targets() {
    for tag in ["mesh.hbone", "mesh.mtls"] {
        let mut upstream = make_upstream("mesh-upstream");
        upstream.targets[0]
            .tags
            .insert(tag.to_string(), "true".to_string());
        let mut proxy = make_proxy("p1", "/api");
        proxy.upstream_id = Some("mesh-upstream".into());
        proxy.retry = Some(RetryConfig::default());
        let mut config = empty_config();
        config.upstreams = vec![upstream];
        config.proxies = vec![proxy];

        assert!(
            config.validate_upstream_references().is_ok(),
            "retry must be transport-neutral for {tag} targets"
        );
    }
}

/// Build a plugin config for the SNI admission tests.
fn sni_plugin_config(
    id: &str,
    plugin_name: &str,
    scope: PluginScope,
    config: serde_json::Value,
) -> PluginConfig {
    let proxy_id = match scope {
        PluginScope::Global => None,
        _ => Some("p1".to_string()),
    };
    PluginConfig {
        labels: Default::default(),
        id: id.into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: plugin_name.into(),
        scope,
        proxy_id,
        enabled: true,
        config,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

/// Proxy-scoped plugin config attached to the SNI test proxy.
fn sni_proxy_plugin(id: &str, name: &str, config: serde_json::Value) -> PluginConfig {
    sni_plugin_config(id, name, PluginScope::Proxy, config)
}

/// A plain-HTTPS proxy with an upstream-level backend TLS SNI override — the
/// shape a Gateway API `BackendTLSPolicy` `validation.hostname` translates to —
/// with every non-global plugin config attached to it.
fn sni_config_with_plugins(plugin_configs: Vec<PluginConfig>) -> GatewayConfig {
    let mut upstream = make_upstream("sni-upstream");
    upstream.backend_tls_sni = Some("backend.mesh.internal".into());
    let mut proxy = make_proxy("p1", "/api");
    proxy.backend_scheme = Some(BackendScheme::Https);
    proxy.dispatch_kind = DispatchKind::HttpsPool;
    proxy.upstream_id = Some("sni-upstream".into());
    let mut associations = Vec::new();
    for pc in &plugin_configs {
        if pc.scope != PluginScope::Global {
            associations.push(PluginAssociation {
                plugin_config_id: pc.id.clone(),
            });
        }
    }
    proxy.plugins = associations;
    let mut config = empty_config();
    config.upstreams = vec![upstream];
    config.proxies = vec![proxy];
    config.plugin_configs = plugin_configs;
    config.normalize_fields();
    config
}

/// The same shape, but with the SNI override arriving as a DestinationRule /
/// per-port `BackendTLSPolicy` overlay on the upstream's policy port instead of
/// at the upstream level.
fn per_port_sni_config() -> GatewayConfig {
    let mut upstream = make_upstream("sni-upstream");
    let mut per_port_tls = BackendTlsConfig::default_verify();
    per_port_tls.sni = Some("reviews.mesh.internal".into());
    upstream.port_overrides.insert(
        8443,
        UpstreamPortOverride {
            tls: Some(per_port_tls),
            ..UpstreamPortOverride::default()
        },
    );
    let mut proxy = make_proxy("p1", "/api");
    proxy.backend_scheme = Some(BackendScheme::Https);
    proxy.dispatch_kind = DispatchKind::HttpsPool;
    proxy.upstream_id = Some("sni-upstream".into());
    let mut config = empty_config();
    config.upstreams = vec![upstream];
    config.proxies = vec![proxy];
    config.normalize_fields();
    config
}

/// Admission errors that name the SNI test proxy, if any.
fn sni_admission_errors(config: &GatewayConfig) -> Vec<String> {
    match config.validate_upstream_references() {
        Ok(()) => Vec::new(),
        Err(errors) => errors,
    }
}

/// The runtime honors a backend TLS SNI override on the reqwest/HTTP-1.1 dial,
/// so a retry-enabled route is an ordinary `BackendTLSPolicy` shape. Admission
/// used to reject it on the premise that only the direct-H2 pool could carry a
/// server name; issue #3276 requires that valid policy shapes are not rejected
/// generically.
#[test]
fn backend_tls_sni_with_effective_retry_is_admitted() {
    let mut config = sni_config_with_plugins(Vec::new());
    config.proxies[0].retry = Some(RetryConfig::default());
    config.normalize_fields();

    let errors = sni_admission_errors(&config);
    assert!(
        errors.is_empty(),
        "SNI + retry must be admitted; got {errors:?}"
    );
}

/// Request-body buffering (here `grpc_web`) is served by the reqwest/H1 SNI
/// dial too, at proxy scope and through an inherited same-namespace global.
#[test]
fn backend_tls_sni_with_request_body_buffering_plugin_is_admitted() {
    let empty = serde_json::json!({});
    let local = sni_proxy_plugin("grpc-web-1", "grpc_web", empty.clone());
    let config = sni_config_with_plugins(vec![local]);
    let errors = sni_admission_errors(&config);
    assert!(
        errors.is_empty(),
        "SNI + a proxy-scoped buffering plugin must be admitted; got {errors:?}"
    );

    let global = sni_plugin_config("global-web", "grpc_web", PluginScope::Global, empty);
    let config = sni_config_with_plugins(vec![global]);
    let errors = sni_admission_errors(&config);
    assert!(
        errors.is_empty(),
        "SNI + an inherited global buffering plugin must be admitted; got {errors:?}"
    );
}

/// `pool_enable_http2: false` only removes the direct-H2 pool, which the
/// reqwest/H1 SNI dial does not need.
#[test]
fn backend_tls_sni_with_pool_http2_disabled_is_admitted() {
    let mut config = sni_config_with_plugins(Vec::new());
    config.proxies[0].pool_enable_http2 = Some(false);
    config.normalize_fields();

    let errors = sni_admission_errors(&config);
    assert!(
        errors.is_empty(),
        "SNI + pool_enable_http2=false must be admitted; got {errors:?}"
    );
}

/// All three former conflict legs at once, on the upstream-level override.
#[test]
fn backend_tls_sni_with_retry_buffering_and_http2_disabled_is_admitted() {
    let pc = sni_proxy_plugin("grpc-web-1", "grpc_web", serde_json::json!({}));
    let mut config = sni_config_with_plugins(vec![pc]);
    config.proxies[0].retry = Some(RetryConfig::default());
    config.proxies[0].pool_enable_http2 = Some(false);
    config.normalize_fields();

    let errors = sni_admission_errors(&config);
    assert!(
        errors.is_empty(),
        "every former SNI conflict combination must be admitted; got {errors:?}"
    );
}

/// The DestinationRule / per-port `BackendTLSPolicy` overlay is admitted for the
/// same combinations, both on its own and with all three former conflict legs.
#[test]
fn backend_tls_sni_per_port_overlay_is_admitted_with_every_former_conflict() {
    let config = per_port_sni_config();
    let errors = sni_admission_errors(&config);
    assert!(
        errors.is_empty(),
        "a per-port SNI overlay alone must be admitted; got {errors:?}"
    );

    let pc = sni_proxy_plugin("grpc-web-1", "grpc_web", serde_json::json!({}));
    let mut config = per_port_sni_config();
    config.plugin_configs = vec![pc];
    config.proxies[0].plugins = vec![PluginAssociation {
        plugin_config_id: "grpc-web-1".into(),
    }];
    config.proxies[0].retry = Some(RetryConfig::default());
    config.proxies[0].pool_enable_http2 = Some(false);
    config.normalize_fields();

    let errors = sni_admission_errors(&config);
    assert!(
        errors.is_empty(),
        "a per-port SNI overlay with retry + buffering + no-h2 must be admitted; got {errors:?}"
    );
}

/// A plain SNI route stays admitted, and a proxy carrying no override is never
/// screened for these combinations at all.
#[test]
fn backend_tls_sni_alone_and_non_sni_proxies_pass_validate() {
    let config = sni_config_with_plugins(Vec::new());
    assert!(
        config.validate_upstream_references().is_ok(),
        "SNI alone must pass admission under default body limits"
    );

    let pc = sni_proxy_plugin("grpc-web-1", "grpc_web", serde_json::json!({}));
    let mut config = sni_config_with_plugins(vec![pc]);
    config.upstreams[0].backend_tls_sni = None;
    config.proxies[0].resolved_tls.sni = None;
    assert!(
        config.validate_upstream_references().is_ok(),
        "a proxy without an SNI override must stay admitted"
    );
}

fn subset_sni_upstream(
    subset_v1_policy: ResolvedSubsetTrafficPolicy,
    subset_v2_policy: ResolvedSubsetTrafficPolicy,
) -> Upstream {
    let mut upstream = make_upstream("sni-subset-upstream");
    upstream.backend_tls_sni = Some("backend.mesh.internal".into());
    upstream.targets = vec![
        UpstreamTarget {
            host: "v1.local".into(),
            port: 8080,
            service_port_policy_key: None,
            weight: 100,
            tags: HashMap::from([("version".to_string(), "v1".to_string())]),
            locality: None,
            path: None,
        },
        UpstreamTarget {
            host: "v2.local".into(),
            port: 8080,
            service_port_policy_key: None,
            weight: 100,
            tags: HashMap::from([("version".to_string(), "v2".to_string())]),
            locality: None,
            path: None,
        },
    ];
    upstream.subsets = Some(vec![
        ferrum_edge::config::types::SubsetDefinition {
            name: "v1".into(),
            labels: HashMap::from([("version".to_string(), "v1".to_string())]),
            traffic_policy: None,
        },
        ferrum_edge::config::types::SubsetDefinition {
            name: "v2".into(),
            labels: HashMap::from([("version".to_string(), "v2".to_string())]),
            traffic_policy: None,
        },
    ]);
    upstream.dispatch_port_override_fallback = Some(UpstreamPortOverride {
        h2_upgrade_policy: Some(H2UpgradePolicy::Upgrade),
        max_retries: Some(5),
        http1_max_pending_requests: Some(90),
        ..UpstreamPortOverride::default()
    });
    upstream
        .resolved_subset_tls
        .insert("v1".into(), subset_v1_policy);
    upstream
        .resolved_subset_tls
        .insert("v2".into(), subset_v2_policy);
    upstream
}

/// A DestinationRule subset that forces HTTP/1.1 (`DO_NOT_UPGRADE`) beside an
/// applicable SNI override is an ordinary shape, not an unrepresentable one:
/// the reqwest HTTP/1.1 dial carries the server name in the URL authority with
/// the real target pinned on the resolver. Admission used to reject it on the
/// premise that only the direct-H2 pool could present an SNI override.
#[test]
fn backend_tls_sni_with_subset_do_not_upgrade_is_admitted() {
    let upstream = subset_sni_upstream(
        ResolvedSubsetTrafficPolicy {
            tls: None,
            passive_health_check: None,
            h2_upgrade_policy: Some(H2UpgradePolicy::DoNotUpgrade),
            max_retries: Some(1),
            http1_max_pending_requests: Some(1),
            http_idle_timeout_ms: None,
            http2_max_requests: None,
            h2_max_concurrent_streams: None,
        },
        ResolvedSubsetTrafficPolicy {
            tls: None,
            passive_health_check: None,
            h2_upgrade_policy: Some(H2UpgradePolicy::Upgrade),
            max_retries: Some(3),
            http1_max_pending_requests: Some(4),
            http_idle_timeout_ms: None,
            http2_max_requests: None,
            h2_max_concurrent_streams: None,
        },
    );
    let mut proxy = make_proxy("p1", "/api");
    proxy.backend_scheme = Some(BackendScheme::Https);
    proxy.dispatch_kind = DispatchKind::HttpsPool;
    proxy.upstream_id = Some("sni-subset-upstream".into());
    proxy.upstream_subset = Some("v1".into());
    let mut config = empty_config();
    config.upstreams = vec![upstream];
    config.proxies = vec![proxy];
    config.normalize_fields();

    let errors = sni_admission_errors(&config);
    assert!(
        errors.is_empty(),
        "selected subset DO_NOT_UPGRADE + applicable SNI must be admitted; got {errors:?}"
    );
}

#[test]
fn backend_tls_sni_with_sibling_subset_upgrade_does_not_false_reject() {
    let upstream = subset_sni_upstream(
        ResolvedSubsetTrafficPolicy {
            tls: None,
            passive_health_check: None,
            h2_upgrade_policy: Some(H2UpgradePolicy::DoNotUpgrade),
            max_retries: Some(1),
            http1_max_pending_requests: Some(1),
            http_idle_timeout_ms: None,
            http2_max_requests: None,
            h2_max_concurrent_streams: None,
        },
        ResolvedSubsetTrafficPolicy {
            tls: None,
            passive_health_check: None,
            h2_upgrade_policy: Some(H2UpgradePolicy::Upgrade),
            max_retries: Some(3),
            http1_max_pending_requests: Some(4),
            http_idle_timeout_ms: None,
            http2_max_requests: None,
            h2_max_concurrent_streams: None,
        },
    );
    let mut proxy = make_proxy("p-v2", "/api");
    proxy.backend_scheme = Some(BackendScheme::Https);
    proxy.dispatch_kind = DispatchKind::HttpsPool;
    proxy.upstream_id = Some("sni-subset-upstream".into());
    proxy.upstream_subset = Some("v2".into());
    let mut config = empty_config();
    config.upstreams = vec![upstream];
    config.proxies = vec![proxy];
    config.normalize_fields();

    assert!(
        config.validate_upstream_references().is_ok(),
        "sibling subset UPGRADE must not inherit v1 DO_NOT_UPGRADE into SNI admission"
    );
}

#[test]
fn backend_tls_sni_ignores_sibling_subset_target_port_policy() {
    let mut upstream = subset_sni_upstream(
        ResolvedSubsetTrafficPolicy {
            tls: None,
            passive_health_check: None,
            h2_upgrade_policy: Some(H2UpgradePolicy::DoNotUpgrade),
            max_retries: Some(1),
            http1_max_pending_requests: Some(1),
            http_idle_timeout_ms: None,
            http2_max_requests: None,
            h2_max_concurrent_streams: None,
        },
        ResolvedSubsetTrafficPolicy {
            tls: None,
            passive_health_check: None,
            h2_upgrade_policy: Some(H2UpgradePolicy::Upgrade),
            max_retries: Some(3),
            http1_max_pending_requests: Some(4),
            http_idle_timeout_ms: None,
            http2_max_requests: None,
            h2_max_concurrent_streams: None,
        },
    );
    upstream.targets[1].port = 8443;
    upstream.port_overrides.insert(
        8080,
        UpstreamPortOverride {
            h2_upgrade_policy: Some(H2UpgradePolicy::DoNotUpgrade),
            ..UpstreamPortOverride::default()
        },
    );
    upstream.port_overrides.insert(
        8443,
        UpstreamPortOverride {
            h2_upgrade_policy: Some(H2UpgradePolicy::Upgrade),
            ..UpstreamPortOverride::default()
        },
    );

    let mut proxy = make_proxy("p-v2-distinct-port", "/api");
    proxy.backend_scheme = Some(BackendScheme::Https);
    proxy.dispatch_kind = DispatchKind::HttpsPool;
    proxy.upstream_id = Some("sni-subset-upstream".into());
    proxy.upstream_subset = Some("v2".into());
    let mut config = empty_config();
    config.upstreams = vec![upstream];
    config.proxies = vec![proxy];
    config.normalize_fields();

    assert!(
        config.validate_upstream_references().is_ok(),
        "v1's force-H1 target port must not reject proxy-wide SNI admission for selected subset v2"
    );
}

#[test]
fn backend_tls_sni_per_port_upgrade_clears_inherited_do_not_upgrade() {
    let mut upstream = make_upstream("sni-port-upstream");
    upstream.backend_tls_sni = Some("backend.mesh.internal".into());
    upstream.targets = vec![UpstreamTarget {
        host: "svc.local".into(),
        port: 8080,
        service_port_policy_key: None,
        weight: 100,
        tags: HashMap::new(),
        locality: None,
        path: None,
    }];
    upstream.dispatch_port_override_fallback = Some(UpstreamPortOverride {
        h2_upgrade_policy: Some(H2UpgradePolicy::DoNotUpgrade),
        max_retries: Some(2),
        http1_max_pending_requests: Some(10),
        ..UpstreamPortOverride::default()
    });
    upstream.port_overrides.insert(
        8080,
        UpstreamPortOverride {
            // Explicit UPGRADE clears the inherited DO_NOT_UPGRADE for this port.
            h2_upgrade_policy: Some(H2UpgradePolicy::Upgrade),
            ..UpstreamPortOverride::default()
        },
    );
    let mut proxy = make_proxy("p1", "/api");
    proxy.backend_scheme = Some(BackendScheme::Https);
    proxy.dispatch_kind = DispatchKind::HttpsPool;
    proxy.upstream_id = Some("sni-port-upstream".into());
    let mut config = empty_config();
    config.upstreams = vec![upstream];
    config.proxies = vec![proxy];
    config.normalize_fields();

    assert!(
        config.validate_upstream_references().is_ok(),
        "per-port UPGRADE must clear inherited DO_NOT_UPGRADE for the SNI dial port"
    );
}

#[test]
fn backend_tls_sni_per_port_default_clears_inherited_do_not_upgrade() {
    let mut upstream = make_upstream("sni-port-default-upstream");
    upstream.backend_tls_sni = Some("backend.mesh.internal".into());
    upstream.targets = vec![UpstreamTarget {
        host: "svc.local".into(),
        port: 8080,
        service_port_policy_key: None,
        weight: 100,
        tags: HashMap::new(),
        locality: None,
        path: None,
    }];
    upstream.dispatch_port_override_fallback = Some(UpstreamPortOverride {
        h2_upgrade_policy: Some(H2UpgradePolicy::DoNotUpgrade),
        max_retries: Some(2),
        http1_max_pending_requests: Some(10),
        ..UpstreamPortOverride::default()
    });
    upstream.port_overrides.insert(
        8080,
        UpstreamPortOverride {
            h2_upgrade_policy: Some(H2UpgradePolicy::Default),
            ..UpstreamPortOverride::default()
        },
    );
    let mut proxy = make_proxy("p1", "/api");
    proxy.backend_scheme = Some(BackendScheme::Https);
    proxy.dispatch_kind = DispatchKind::HttpsPool;
    proxy.upstream_id = Some("sni-port-default-upstream".into());
    let mut config = empty_config();
    config.upstreams = vec![upstream];
    config.proxies = vec![proxy];
    config.normalize_fields();

    assert!(
        config.validate_upstream_references().is_ok(),
        "explicit per-port DEFAULT must clear inherited DO_NOT_UPGRADE for SNI admission"
    );
}

/// Per-port `DO_NOT_UPGRADE` beside a per-port SNI override is admitted for the
/// same reason as the subset shape above: the HTTP/1.1 dial can present the
/// server name, so neither the SNI-bearing port nor its sibling is rejected.
#[test]
fn backend_tls_sni_per_port_do_not_upgrade_is_admitted() {
    let mut upstream = make_upstream("sni-mixed-ports");
    let mut port_sni = BackendTlsConfig::default_verify();
    port_sni.sni = Some("reviews.mesh.internal".into());
    upstream.port_overrides.insert(
        8443,
        UpstreamPortOverride {
            tls: Some(port_sni),
            h2_upgrade_policy: Some(H2UpgradePolicy::DoNotUpgrade),
            ..UpstreamPortOverride::default()
        },
    );
    upstream.port_overrides.insert(
        8080,
        UpstreamPortOverride {
            h2_upgrade_policy: Some(H2UpgradePolicy::Upgrade),
            ..UpstreamPortOverride::default()
        },
    );
    let mut proxy = make_proxy("p1", "/api");
    proxy.backend_scheme = Some(BackendScheme::Https);
    proxy.dispatch_kind = DispatchKind::HttpsPool;
    proxy.upstream_id = Some("sni-mixed-ports".into());
    let mut config = empty_config();
    config.upstreams = vec![upstream];
    config.proxies = vec![proxy];
    config.normalize_fields();

    let errors = sni_admission_errors(&config);
    assert!(
        errors.is_empty(),
        "a per-port DO_NOT_UPGRADE SNI overlay must be admitted; got {errors:?}"
    );
}

#[test]
fn selected_subset_http_policy_projects_onto_proxy_fallback_for_admission() {
    // Public normalize/projection path: selected-subset HTTP fields overlay the
    // inherited fallback with port > subset > top-level precedence, using
    // admitted positive caps (not zero).
    let upstream = subset_sni_upstream(
        ResolvedSubsetTrafficPolicy {
            tls: None,
            passive_health_check: None,
            h2_upgrade_policy: Some(H2UpgradePolicy::DoNotUpgrade),
            max_retries: Some(1),
            http1_max_pending_requests: Some(1),
            http_idle_timeout_ms: Some(45_000),
            http2_max_requests: None,
            h2_max_concurrent_streams: Some(10),
        },
        ResolvedSubsetTrafficPolicy {
            tls: None,
            passive_health_check: None,
            h2_upgrade_policy: Some(H2UpgradePolicy::Upgrade),
            max_retries: Some(3),
            http1_max_pending_requests: Some(4),
            http_idle_timeout_ms: Some(12_000),
            http2_max_requests: None,
            h2_max_concurrent_streams: Some(40),
        },
    );
    // No SNI for this projection-only check.
    let mut upstream = upstream;
    upstream.backend_tls_sni = None;
    upstream.dispatch_port_override_fallback = Some(UpstreamPortOverride {
        h2_upgrade_policy: Some(H2UpgradePolicy::Upgrade),
        max_retries: Some(5),
        http1_max_pending_requests: Some(90),
        http_idle_timeout_ms: Some(60_000),
        h2_max_concurrent_streams: Some(200),
        ..UpstreamPortOverride::default()
    });

    let mut v1 = make_proxy("subset-v1", "/v1");
    v1.upstream_id = Some("sni-subset-upstream".into());
    v1.upstream_subset = Some("v1".into());
    let mut v2 = make_proxy("subset-v2", "/v2");
    v2.upstream_id = Some("sni-subset-upstream".into());
    v2.upstream_subset = Some("v2".into());
    let mut unmatched = make_proxy("subset-unmatched", "/unmatched");
    unmatched.upstream_id = Some("sni-subset-upstream".into());

    let mut config = empty_config();
    config.upstreams = vec![upstream];
    config.proxies = vec![v1, v2, unmatched];
    config.normalize_fields();

    let fallback = |id: &str| {
        config
            .proxies
            .iter()
            .find(|p| p.id == id)
            .and_then(|p| p.dispatch_port_override_fallback.clone())
            .expect("fallback projected")
    };
    let v1_fb = fallback("subset-v1");
    assert_eq!(v1_fb.h2_upgrade_policy, Some(H2UpgradePolicy::DoNotUpgrade));
    assert_eq!(v1_fb.max_retries, Some(1));
    assert_eq!(v1_fb.http1_max_pending_requests, Some(1));
    assert_eq!(v1_fb.http_idle_timeout_ms, Some(45_000));
    assert_eq!(v1_fb.h2_max_concurrent_streams, Some(10));

    let v2_fb = fallback("subset-v2");
    assert_eq!(v2_fb.h2_upgrade_policy, Some(H2UpgradePolicy::Upgrade));
    assert_eq!(v2_fb.max_retries, Some(3));
    assert_eq!(v2_fb.http1_max_pending_requests, Some(4));
    assert_eq!(v2_fb.http_idle_timeout_ms, Some(12_000));
    assert_eq!(v2_fb.h2_max_concurrent_streams, Some(40));

    let unmatched_fb = fallback("subset-unmatched");
    assert_eq!(
        unmatched_fb.h2_upgrade_policy,
        Some(H2UpgradePolicy::Upgrade)
    );
    assert_eq!(unmatched_fb.max_retries, Some(5));
    assert_eq!(unmatched_fb.http1_max_pending_requests, Some(90));
    assert_eq!(unmatched_fb.http_idle_timeout_ms, Some(60_000));
    assert_eq!(unmatched_fb.h2_max_concurrent_streams, Some(200));
}

#[test]
fn retry_proxy_allows_mesh_transport_target_outside_selected_subset() {
    let mut upstream = make_upstream("mixed-upstream");
    upstream.targets = vec![
        UpstreamTarget {
            host: "plain.local".into(),
            port: 8080,
            service_port_policy_key: None,
            weight: 100,
            tags: HashMap::from([("version".to_string(), "plain".to_string())]),
            locality: None,
            path: None,
        },
        UpstreamTarget {
            host: "mesh.local".into(),
            port: 8080,
            service_port_policy_key: None,
            weight: 100,
            tags: HashMap::from([
                ("version".to_string(), "mesh".to_string()),
                ("mesh.hbone".to_string(), "true".to_string()),
            ]),
            locality: None,
            path: None,
        },
    ];
    upstream.subsets = Some(vec![ferrum_edge::config::types::SubsetDefinition {
        name: "plain".to_string(),
        labels: HashMap::from([("version".to_string(), "plain".to_string())]),
        traffic_policy: None,
    }]);
    let mut proxy = make_proxy("p1", "/api");
    proxy.upstream_id = Some("mixed-upstream".into());
    proxy.upstream_subset = Some("plain".into());
    proxy.retry = Some(RetryConfig::default());
    let mut config = empty_config();
    config.upstreams = vec![upstream];
    config.proxies = vec![proxy];

    assert!(config.validate_upstream_references().is_ok());
}

#[test]
fn retry_proxy_allows_boolish_truthy_mesh_transport_tags() {
    // Runtime treats `1`/`yes`/`on` as truthy for mesh.hbone/mesh.mtls and the
    // per-attempt planner must preserve that transport after admission.
    for value in ["1", "yes", "YES", "on", "True"] {
        let mut upstream = make_upstream("mesh-upstream");
        upstream.targets[0]
            .tags
            .insert("mesh.hbone".to_string(), value.to_string());
        let mut proxy = make_proxy("p1", "/api");
        proxy.upstream_id = Some("mesh-upstream".into());
        proxy.retry = Some(RetryConfig::default());
        let mut config = empty_config();
        config.upstreams = vec![upstream];
        config.proxies = vec![proxy];

        assert!(
            config.validate_upstream_references().is_ok(),
            "truthy mesh transport tag {value:?} must remain retryable"
        );
    }
}

#[test]
fn retry_proxy_allows_mesh_service_discovery_upstream() {
    // Mesh service-discovery upstreams have empty static targets at admission
    // but later publish HBONE-required targets, so admission must remain
    // transport-neutral even though no static target carries a mesh tag.
    let mut upstream = make_upstream("mesh-sd-upstream");
    upstream.targets.clear();
    upstream.service_discovery = Some(ferrum_edge::config::types::ServiceDiscoveryConfig {
        provider: ferrum_edge::config::types::SdProvider::Mesh,
        dns_sd: None,
        kubernetes: None,
        consul: None,
        mesh: Some(ferrum_edge::config::types::MeshSdConfig {
            service_name: "reviews".to_string(),
            namespace: None,
            port: None,
            poll_interval_seconds: 30,
            topology: Default::default(),
        }),
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });
    let mut proxy = make_proxy("p1", "/api");
    proxy.upstream_id = Some("mesh-sd-upstream".into());
    proxy.retry = Some(RetryConfig::default());
    let mut config = empty_config();
    config.upstreams = vec![upstream];
    config.proxies = vec![proxy];

    assert!(
        config.validate_upstream_references().is_ok(),
        "ambient mesh service-discovery targets must support retry"
    );
}

#[test]
fn retry_proxy_allows_sidecar_topology_mesh_service_discovery_upstream() {
    // Sidecar-topology mesh SD publishes `mesh.mtls`-required targets and must
    // remain valid when retries are enabled.
    let mut upstream = make_upstream("mesh-sd-upstream");
    upstream.targets.clear();
    upstream.service_discovery = Some(ferrum_edge::config::types::ServiceDiscoveryConfig {
        provider: ferrum_edge::config::types::SdProvider::Mesh,
        dns_sd: None,
        kubernetes: None,
        consul: None,
        mesh: Some(ferrum_edge::config::types::MeshSdConfig {
            service_name: "reviews".to_string(),
            namespace: None,
            port: None,
            poll_interval_seconds: 30,
            topology: ferrum_edge::config::types::MeshSdTopology::Sidecar,
        }),
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });
    let mut proxy = make_proxy("p1", "/api");
    proxy.upstream_id = Some("mesh-sd-upstream".into());
    proxy.retry = Some(RetryConfig::default());
    let mut config = empty_config();
    config.upstreams = vec![upstream];
    config.proxies = vec![proxy];

    assert!(
        config.validate_upstream_references().is_ok(),
        "sidecar mesh service-discovery targets must support retry"
    );
}

#[test]
fn retry_proxy_allows_mesh_route_dispatch_override_upstream() {
    let plain = make_upstream("plain-upstream");
    let mut mesh = make_upstream("mesh-upstream");
    mesh.targets[0]
        .tags
        .insert("mesh.hbone".to_string(), "true".to_string());

    let dispatch = PluginConfig {
        labels: Default::default(),
        id: "route-dispatch".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "mesh_route_dispatch".into(),
        config: serde_json::json!({
            "rules": [
                { "match": {}, "destination": { "upstream_id": "mesh-upstream" } }
            ]
        }),
        scope: PluginScope::Proxy,
        proxy_id: Some("p1".into()),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };

    let mut proxy = make_proxy("p1", "/api");
    proxy.upstream_id = Some("plain-upstream".into());
    proxy.retry = Some(RetryConfig::default());
    proxy.plugins = vec![PluginAssociation {
        plugin_config_id: "route-dispatch".into(),
    }];

    let mut config = empty_config();
    config.upstreams = vec![plain, mesh];
    config.proxies = vec![proxy];
    config.plugin_configs = vec![dispatch];

    assert!(
        config.validate_upstream_references().is_ok(),
        "route override retries must resolve the selected mesh transport"
    );
}

#[test]
fn retry_proxy_allows_mesh_target_when_status_retries_miss_allowed_methods() {
    // Status-code retries that only apply to methods this proxy cannot serve can
    // never trigger at runtime, so they must not block a mesh-tagged upstream.
    let mut upstream = make_upstream("mesh-upstream");
    upstream.targets[0]
        .tags
        .insert("mesh.hbone".to_string(), "true".to_string());
    let mut proxy = make_proxy("p1", "/api");
    proxy.upstream_id = Some("mesh-upstream".into());
    proxy.allowed_methods = Some(vec!["GET".to_string()]);
    proxy.retry = Some(RetryConfig {
        max_retries: 3,
        retryable_status_codes: vec![503],
        retryable_methods: vec!["POST".to_string()],
        retry_on_connect_failure: false,
        ..RetryConfig::default()
    });
    let mut config = empty_config();
    config.upstreams = vec![upstream];
    config.proxies = vec![proxy];

    assert!(
        config.validate_upstream_references().is_ok(),
        "status retries for non-served methods should not block mesh targets"
    );
}

#[test]
fn retry_proxy_allows_mesh_target_when_status_retries_hit_allowed_methods() {
    let mut upstream = make_upstream("mesh-upstream");
    upstream.targets[0]
        .tags
        .insert("mesh.hbone".to_string(), "true".to_string());
    let mut proxy = make_proxy("p1", "/api");
    proxy.upstream_id = Some("mesh-upstream".into());
    proxy.allowed_methods = Some(vec!["GET".to_string()]);
    proxy.retry = Some(RetryConfig {
        max_retries: 3,
        retryable_status_codes: vec![503],
        retryable_methods: vec!["GET".to_string()],
        retry_on_connect_failure: false,
        ..RetryConfig::default()
    });
    let mut config = empty_config();
    config.upstreams = vec![upstream];
    config.proxies = vec![proxy];

    assert!(
        config.validate_upstream_references().is_ok(),
        "status retries on admitted methods must preserve mesh transport"
    );
}

fn mesh_target(host: &str, port: u16) -> UpstreamTarget {
    UpstreamTarget {
        host: host.into(),
        port,
        service_port_policy_key: None,
        weight: 100,
        tags: HashMap::from([("mesh.hbone".to_string(), "true".to_string())]),
        locality: None,
        path: None,
    }
}

#[test]
fn retry_proxy_allows_when_a_later_mesh_target_port_keeps_retry_enabled() {
    // The LB can select any mesh target. Capping retry to 0 on the first target
    // must not prevent the second target from using its own retry policy.
    use ferrum_edge::config::types::ResolvedPortOverride;
    let mut upstream = make_upstream("mesh-upstream");
    upstream.targets = vec![mesh_target("a.local", 8080), mesh_target("b.local", 9090)];
    let mut proxy = make_proxy("p1", "/api");
    proxy.upstream_id = Some("mesh-upstream".into());
    proxy.retry = Some(RetryConfig::default());
    // Cap only the first target's port (8080) to zero.
    proxy.dispatch_port_overrides = Some(HashMap::from([(
        8080_u16,
        ResolvedPortOverride {
            max_retries: Some(0),
            ..ResolvedPortOverride::default()
        },
    )]));
    let mut config = empty_config();
    config.upstreams = vec![upstream];
    config.proxies = vec![proxy];

    assert!(
        config.validate_upstream_references().is_ok(),
        "each target port resolves its retry and mesh policy at dispatch"
    );
}

#[test]
fn retry_proxy_allows_when_every_mesh_target_port_is_capped_to_zero() {
    // When every selectable mesh target's port zeroes retry, runtime never
    // engages retry on any of them, so HBONE dispatch is preserved end-to-end.
    use ferrum_edge::config::types::ResolvedPortOverride;
    let mut upstream = make_upstream("mesh-upstream");
    upstream.targets = vec![mesh_target("a.local", 8080), mesh_target("b.local", 9090)];
    let mut proxy = make_proxy("p1", "/api");
    proxy.upstream_id = Some("mesh-upstream".into());
    proxy.retry = Some(RetryConfig::default());
    let zero = || ResolvedPortOverride {
        max_retries: Some(0),
        ..ResolvedPortOverride::default()
    };
    proxy.dispatch_port_overrides = Some(HashMap::from([(8080_u16, zero()), (9090_u16, zero())]));
    let mut config = empty_config();
    config.upstreams = vec![upstream];
    config.proxies = vec![proxy];

    assert!(
        config.validate_upstream_references().is_ok(),
        "every mesh target's retry is capped to zero; no 502 path remains"
    );
}

#[test]
fn retry_proxy_allows_mesh_target_when_policy_port_cap_zeroes_retry() {
    let mut upstream = make_upstream("mesh-upstream");
    upstream.targets = vec![mesh_target("a.local", 8080)];
    upstream.targets[0].service_port_policy_key = Some(80);
    let mut proxy = make_proxy("p1", "/api");
    proxy.upstream_id = Some("mesh-upstream".into());
    proxy.retry = Some(RetryConfig::default());
    proxy.dispatch_port_overrides = Some(HashMap::from([(
        80_u16,
        ResolvedPortOverride {
            max_retries: Some(0),
            ..ResolvedPortOverride::default()
        },
    )]));
    let mut config = empty_config();
    config.upstreams = vec![upstream];
    config.proxies = vec![proxy];

    assert!(
        config.validate_upstream_references().is_ok(),
        "the static target dials 8080 but retry is capped by declared Service port 80"
    );
}

#[test]
fn retry_proxy_allows_mesh_service_discovery_when_selected_policy_port_caps_retry() {
    let namespace = ferrum_edge::config::types::default_namespace();
    let mut upstream = make_upstream("mesh-sd-upstream");
    upstream.targets.clear();
    upstream.service_discovery = Some(ServiceDiscoveryConfig {
        provider: SdProvider::Mesh,
        dns_sd: None,
        kubernetes: None,
        consul: None,
        mesh: Some(MeshSdConfig {
            service_name: "reviews".into(),
            namespace: None,
            port: None,
            poll_interval_seconds: 30,
            topology: Default::default(),
        }),
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });
    let mut proxy = make_proxy("p1", "/api");
    proxy.upstream_id = Some("mesh-sd-upstream".into());
    proxy.retry = Some(RetryConfig::default());
    proxy.dispatch_port_overrides = Some(HashMap::from([(
        80_u16,
        ResolvedPortOverride {
            max_retries: Some(0),
            ..ResolvedPortOverride::default()
        },
    )]));
    let mut config = empty_config();
    config.mesh = Some(Box::new(MeshConfig {
        services: vec![MeshService {
            name: "reviews".into(),
            namespace,
            ports: vec![ServicePort {
                port: 80,
                protocol: AppProtocol::Http,
                name: Some("http".into()),
                target_port: None,
            }],
            workloads: Vec::new(),
            protocol_overrides: HashMap::new(),
            cluster_ips: Vec::new(),
            uid: None,
            allow_path_parameters: false,
        }],
        ..MeshConfig::default()
    }));
    config.upstreams = vec![upstream];
    config.proxies = vec![proxy];

    assert!(
        config.validate_upstream_references().is_ok(),
        "omitted mesh.port selects Service port 80, whose cap disarms retry before HBONE dispatch"
    );
}

#[test]
fn retry_proxy_allows_same_upstream_dispatch_rule_that_adds_retry() {
    // Base proxy has NO retry, but a mesh_route_dispatch rule pointing at the
    // SAME (mesh-tagged) default upstream adds its own retry. Runtime applies
    // that rule retry via `route_override_retry` before dispatch, so those
    // matched requests 502 — the same-upstream rule must be evaluated.
    let mut mesh = make_upstream("mesh-upstream");
    mesh.targets[0]
        .tags
        .insert("mesh.hbone".to_string(), "true".to_string());

    let dispatch = PluginConfig {
        labels: Default::default(),
        id: "route-dispatch".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "mesh_route_dispatch".into(),
        config: serde_json::json!({
            "rules": [
                {
                    "match": {},
                    "destination": { "upstream_id": "mesh-upstream" },
                    "retry": { "max_retries": 3 }
                }
            ]
        }),
        scope: PluginScope::Proxy,
        proxy_id: Some("p1".into()),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };

    let mut proxy = make_proxy("p1", "/api");
    proxy.upstream_id = Some("mesh-upstream".into());
    proxy.retry = None;
    proxy.plugins = vec![PluginAssociation {
        plugin_config_id: "route-dispatch".into(),
    }];

    let mut config = empty_config();
    config.upstreams = vec![mesh];
    config.proxies = vec![proxy];
    config.plugin_configs = vec![dispatch];

    assert!(
        config.validate_upstream_references().is_ok(),
        "route-local retry must preserve the selected mesh transport"
    );
}

#[test]
fn retry_proxy_allows_when_local_dispatch_shadows_conflicting_global() {
    // A global mesh_route_dispatch routes to a mesh upstream, but the proxy
    // attaches its OWN mesh_route_dispatch (which shadows the global of the same
    // name in PluginCache). The global never runs for this proxy, so its rule
    // must not trigger a spurious rejection.
    let plain = make_upstream("plain-upstream");
    let mut mesh = make_upstream("mesh-upstream");
    mesh.targets[0]
        .tags
        .insert("mesh.hbone".to_string(), "true".to_string());

    let global_dispatch = PluginConfig {
        labels: Default::default(),
        id: "global-dispatch".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "mesh_route_dispatch".into(),
        config: serde_json::json!({
            "rules": [
                { "match": {}, "destination": { "upstream_id": "mesh-upstream" } }
            ]
        }),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    // Local instance that shadows the global; routes only to the plain upstream.
    let local_dispatch = PluginConfig {
        labels: Default::default(),
        id: "local-dispatch".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "mesh_route_dispatch".into(),
        config: serde_json::json!({
            "rules": [
                { "match": {}, "destination": { "upstream_id": "plain-upstream" } }
            ]
        }),
        scope: PluginScope::Proxy,
        proxy_id: Some("p1".into()),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };

    let mut proxy = make_proxy("p1", "/api");
    proxy.upstream_id = Some("plain-upstream".into());
    proxy.retry = Some(RetryConfig::default());
    proxy.plugins = vec![PluginAssociation {
        plugin_config_id: "local-dispatch".into(),
    }];

    let mut config = empty_config();
    config.upstreams = vec![plain, mesh];
    config.proxies = vec![proxy];
    config.plugin_configs = vec![global_dispatch, local_dispatch];

    assert!(
        config.validate_upstream_references().is_ok(),
        "shadowed global dispatch must not trigger a retry/mesh rejection"
    );
}

#[test]
fn retry_proxy_allows_unshadowed_global_dispatch_to_mesh() {
    // Control for the shadow test: with NO local dispatch, the global rule does
    // applies and must remain retryable.
    let plain = make_upstream("plain-upstream");
    let mut mesh = make_upstream("mesh-upstream");
    mesh.targets[0]
        .tags
        .insert("mesh.hbone".to_string(), "true".to_string());

    let global_dispatch = PluginConfig {
        labels: Default::default(),
        id: "global-dispatch".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "mesh_route_dispatch".into(),
        config: serde_json::json!({
            "rules": [
                { "match": {}, "destination": { "upstream_id": "mesh-upstream" } }
            ]
        }),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };

    let mut proxy = make_proxy("p1", "/api");
    proxy.upstream_id = Some("plain-upstream".into());
    proxy.retry = Some(RetryConfig::default());

    let mut config = empty_config();
    config.upstreams = vec![plain, mesh];
    config.proxies = vec![proxy];
    config.plugin_configs = vec![global_dispatch];

    assert!(
        config.validate_upstream_references().is_ok(),
        "global route overrides must support mesh transport retry"
    );
}

#[test]
fn retry_proxy_allows_foreign_namespace_global_dispatch() {
    let plain = make_upstream("plain-upstream");
    let mut mesh = make_upstream("mesh-upstream");
    mesh.targets[0]
        .tags
        .insert("mesh.hbone".to_string(), "true".to_string());

    let foreign_dispatch = PluginConfig {
        labels: Default::default(),
        id: "global-dispatch".into(),
        namespace: "tenant-b".into(),
        plugin_name: "mesh_route_dispatch".into(),
        config: serde_json::json!({
            "rules": [
                { "match": {}, "destination": { "upstream_id": "mesh-upstream" } }
            ]
        }),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };

    let mut proxy = make_proxy("p1", "/api");
    proxy.upstream_id = Some("plain-upstream".into());
    proxy.retry = Some(RetryConfig::default());

    let mut config = empty_config();
    config.upstreams = vec![plain, mesh];
    config.proxies = vec![proxy];
    config.plugin_configs = vec![foreign_dispatch];

    // `PluginScope::Global` is gateway-wide at runtime — `PluginCache` merges
    // the single global list into every proxy in every namespace — so a
    // tenant-b global dispatch rule DOES run on this proxy and its
    // transport-neutral retry behavior still applies. Namespace qualification
    // applies to association and proxy_id resolution, not global applicability.
    assert!(
        config.validate_upstream_references().is_ok(),
        "gateway-wide route overrides must support mesh transport retry"
    );
}

#[test]
fn route_dispatch_association_resolves_same_namespace_plugin_id() {
    let plain = make_upstream("plain-upstream");
    let mut mesh = make_upstream("mesh-upstream");
    mesh.targets[0]
        .tags
        .insert("mesh.hbone".to_string(), "true".to_string());

    let foreign_dispatch = PluginConfig {
        labels: Default::default(),
        id: "shared-dispatch".into(),
        namespace: "tenant-b".into(),
        plugin_name: "mesh_route_dispatch".into(),
        config: serde_json::json!({
            "rules": [
                { "match": {}, "destination": { "upstream_id": "mesh-upstream" } }
            ]
        }),
        scope: PluginScope::ProxyGroup,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let mut local_dispatch = foreign_dispatch.clone();
    local_dispatch.namespace = ferrum_edge::config::types::default_namespace();
    local_dispatch.config = serde_json::json!({
        "rules": [
            { "match": {}, "destination": { "upstream_id": "plain-upstream" } }
        ]
    });

    let mut proxy = make_proxy("p1", "/api");
    proxy.upstream_id = Some("plain-upstream".into());
    proxy.retry = Some(RetryConfig::default());
    proxy.plugins = vec![PluginAssociation {
        plugin_config_id: "shared-dispatch".into(),
    }];

    let mut config = empty_config();
    config.upstreams = vec![plain, mesh];
    config.proxies = vec![proxy];
    config.plugin_configs = vec![foreign_dispatch, local_dispatch];

    assert!(
        config.validate_upstream_references().is_ok(),
        "the association must resolve the local same-id plugin, not tenant-b's"
    );
}

// ---- priority_override validation tests ----

#[test]
fn test_plugin_config_priority_override_valid() {
    let pc = PluginConfig {
        labels: Default::default(),
        id: "pc1".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "rate_limiting".into(),
        config: serde_json::json!({}),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: Some(5000),
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    assert!(pc.validate_fields().is_ok());
}

#[test]
fn test_plugin_config_priority_override_none_valid() {
    let pc = PluginConfig {
        labels: Default::default(),
        id: "pc1".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "rate_limiting".into(),
        config: serde_json::json!({}),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    assert!(pc.validate_fields().is_ok());
}

#[test]
fn test_plugin_config_priority_override_too_high() {
    let pc = PluginConfig {
        labels: Default::default(),
        id: "pc1".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "rate_limiting".into(),
        config: serde_json::json!({}),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: Some(10001),
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let err = pc.validate_fields().unwrap_err();
    assert!(err[0].contains("`priority_override` must be between 0 and 10000"));
}

#[test]
fn test_plugin_config_priority_override_boundary() {
    let pc = PluginConfig {
        labels: Default::default(),
        id: "pc1".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "rate_limiting".into(),
        config: serde_json::json!({}),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: Some(10000),
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    assert!(pc.validate_fields().is_ok());
}

#[test]
fn test_plugin_config_priority_override_zero() {
    let pc = PluginConfig {
        labels: Default::default(),
        id: "pc1".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "rate_limiting".into(),
        config: serde_json::json!({}),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: Some(0),
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    assert!(pc.validate_fields().is_ok());
}

#[test]
fn test_plugin_config_priority_override_serde_roundtrip() {
    let pc = PluginConfig {
        labels: Default::default(),
        id: "pc1".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "cors".into(),
        config: serde_json::json!({"allowed_origins": ["*"]}),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: Some(42),
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let json = serde_json::to_string(&pc).unwrap();
    assert!(json.contains("\"priority_override\":42"));

    let deserialized: PluginConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(deserialized.priority_override, Some(42));
}

#[test]
fn test_plugin_config_priority_override_absent_in_json() {
    // When priority_override is absent from JSON, it defaults to None
    let json = r#"{
        "id": "pc1",
        "plugin_name": "cors",
        "config": {"allowed_origins": ["*"]},
        "scope": "global",
        "enabled": true
    }"#;
    let pc: PluginConfig = serde_json::from_str(json).unwrap();
    assert_eq!(pc.priority_override, None);
}

#[test]
fn test_plugin_config_priority_override_null_in_json() {
    let json = r#"{
        "id": "pc1",
        "plugin_name": "cors",
        "config": {"allowed_origins": ["*"]},
        "scope": "global",
        "enabled": true,
        "priority_override": null
    }"#;
    let pc: PluginConfig = serde_json::from_str(json).unwrap();
    assert_eq!(pc.priority_override, None);
}

#[test]
fn test_validate_plugin_references_rejects_global_plugin_association() {
    let mut config = empty_config();
    config.plugin_configs = vec![PluginConfig {
        labels: Default::default(),
        id: "pc1".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "cors".into(),
        config: serde_json::json!({"allowed_origins": ["*"]}),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }];
    let mut proxy = make_proxy("p1", "/api");
    proxy.plugins = vec![PluginAssociation {
        plugin_config_id: "pc1".into(),
    }];
    config.proxies = vec![proxy];

    let errs = config.validate_plugin_references().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("proxy-scoped or proxy_group-scoped plugin configs"))
    );
}

#[test]
fn test_validate_plugin_references_rejects_wrong_proxy_target() {
    let mut config = empty_config();
    config.plugin_configs = vec![PluginConfig {
        labels: Default::default(),
        id: "pc1".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "key_auth".into(),
        config: serde_json::json!({}),
        scope: PluginScope::Proxy,
        proxy_id: Some("other-proxy".into()),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }];
    let mut proxy = make_proxy("p1", "/api");
    proxy.plugins = vec![PluginAssociation {
        plugin_config_id: "pc1".into(),
    }];
    config.proxies = vec![proxy];

    let errs = config.validate_plugin_references().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("targeted to proxy \"other-proxy\""))
    );
}

/// `scope` and `proxy_id` have to agree: a contradictory pair would leave the
/// plugin applied somewhere other than where the operator reads it to be.
#[test]
fn test_validate_plugin_references_rejects_scope_and_proxy_id_mismatch() {
    let plugin = |scope: PluginScope, proxy_id: Option<&str>| PluginConfig {
        labels: Default::default(),
        id: "pc1".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "cors".into(),
        config: serde_json::json!({"allowed_origins": ["*"]}),
        scope,
        proxy_id: proxy_id.map(str::to_string),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let validate = |plugin: PluginConfig| {
        let mut config = empty_config();
        config.proxies = vec![make_proxy("p1", "/api")];
        config.plugin_configs = vec![plugin];
        config.validate_plugin_references()
    };

    assert!(validate(plugin(PluginScope::Global, None)).is_ok());
    assert!(validate(plugin(PluginScope::Proxy, Some("p1"))).is_ok());

    for (scope, proxy_id, needle) in [
        (
            PluginScope::Global,
            Some("p1"),
            "scope `global` must not have proxy_id",
        ),
        (PluginScope::Proxy, None, "scope `proxy` must have proxy_id"),
        (
            PluginScope::Proxy,
            Some("missing"),
            "references non-existent proxy_id \"missing\"",
        ),
    ] {
        let errs = validate(plugin(scope, proxy_id)).unwrap_err();
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert!(errs[0].contains(needle), "expected {needle:?} in {errs:?}");
    }
}

// ---- ProxyGroup validation tests ----

#[test]
fn test_validate_plugin_references_accepts_proxy_group_association() {
    let mut config = empty_config();
    config.plugin_configs = vec![PluginConfig {
        labels: Default::default(),
        id: "pg1".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "cors".into(),
        config: serde_json::json!({"allowed_origins": ["*"]}),
        scope: PluginScope::ProxyGroup,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }];
    let mut proxy = make_proxy("p1", "/api");
    proxy.plugins = vec![PluginAssociation {
        plugin_config_id: "pg1".into(),
    }];
    config.proxies = vec![proxy];

    // Should pass validation — proxy_group plugins can be referenced by any proxy
    assert!(config.validate_plugin_references().is_ok());
}

#[test]
fn test_validate_plugin_references_proxy_group_shared_across_proxies() {
    let mut config = empty_config();
    config.plugin_configs = vec![PluginConfig {
        labels: Default::default(),
        id: "pg1".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "cors".into(),
        config: serde_json::json!({"allowed_origins": ["*"]}),
        scope: PluginScope::ProxyGroup,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }];
    let mut proxy1 = make_proxy("p1", "/api");
    proxy1.plugins = vec![PluginAssociation {
        plugin_config_id: "pg1".into(),
    }];
    let mut proxy2 = make_proxy("p2", "/web");
    proxy2.plugins = vec![PluginAssociation {
        plugin_config_id: "pg1".into(),
    }];
    config.proxies = vec![proxy1, proxy2];

    // Both proxies can reference the same proxy_group plugin
    assert!(config.validate_plugin_references().is_ok());
}

#[test]
fn test_validate_plugin_references_rejects_proxy_group_with_proxy_id() {
    let mut config = empty_config();
    config.plugin_configs = vec![PluginConfig {
        labels: Default::default(),
        id: "pg1".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "cors".into(),
        config: serde_json::json!({"allowed_origins": ["*"]}),
        scope: PluginScope::ProxyGroup,
        proxy_id: Some("p1".into()), // Invalid: proxy_group must not have proxy_id
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }];
    config.proxies = vec![make_proxy("p1", "/api")];

    let errs = config.validate_plugin_references().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("proxy_group") && e.contains("must not have proxy_id"))
    );
}

#[test]
fn test_plugin_scope_proxy_group_serde_round_trip() {
    let pc = PluginConfig {
        labels: Default::default(),
        id: "pg1".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "cors".into(),
        config: serde_json::json!({"allowed_origins": ["*"]}),
        scope: PluginScope::ProxyGroup,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let json = serde_json::to_string(&pc).unwrap();
    assert!(json.contains("\"proxy_group\""));

    let restored: PluginConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(restored.scope, PluginScope::ProxyGroup);
}

// ---- Resource ID validation tests ----

#[test]
fn test_validate_resource_id_valid_uuid() {
    assert!(validate_resource_id("f47ac10b-58cc-4372-a567-0e02b2c3d479").is_ok());
}

#[test]
fn test_validate_resource_id_valid_slug() {
    assert!(validate_resource_id("proxy-httpbin").is_ok());
    assert!(validate_resource_id("consumer.alice").is_ok());
    assert!(validate_resource_id("upstream_backend-v2").is_ok());
    assert!(validate_resource_id("a").is_ok());
    assert!(validate_resource_id("A1").is_ok());
}

#[test]
fn test_validate_resource_id_empty() {
    let err = validate_resource_id("").unwrap_err();
    assert!(err.contains("must not be empty"));
}

#[test]
fn test_validate_resource_id_too_long() {
    let long_id = "a".repeat(255);
    let err = validate_resource_id(&long_id).unwrap_err();
    assert!(err.contains("at most 254"));
}

#[test]
fn test_validate_resource_id_max_length_ok() {
    let id = "a".repeat(254);
    assert!(validate_resource_id(&id).is_ok());
}

#[test]
fn test_validate_resource_id_invalid_start() {
    assert!(validate_resource_id("-proxy").is_err());
    assert!(validate_resource_id(".proxy").is_err());
    assert!(validate_resource_id("_proxy").is_err());
}

#[test]
fn test_validate_resource_id_invalid_chars() {
    assert!(validate_resource_id("proxy httpbin").is_err()); // space
    assert!(validate_resource_id("proxy/httpbin").is_err()); // slash
    assert!(validate_resource_id("proxy@httpbin").is_err()); // at
    assert!(validate_resource_id("proxy!").is_err()); // exclamation
}

// ---- Resource ID format validation on GatewayConfig ----

#[test]
fn test_validate_resource_ids_valid() {
    let mut config = empty_config();
    config.proxies = vec![make_proxy("proxy-1", "/api")];
    config.consumers = vec![make_consumer("consumer-1", "alice")];
    config.upstreams = vec![make_upstream("upstream-1")];
    assert!(config.validate_resource_ids().is_ok());
}

#[test]
fn test_validate_resource_ids_invalid_proxy_id() {
    let mut config = empty_config();
    config.proxies = vec![make_proxy("invalid id!", "/api")];
    let err = config.validate_resource_ids().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("Proxy ID"));
}

#[test]
fn test_validate_resource_ids_invalid_consumer_id() {
    let mut config = empty_config();
    config.consumers = vec![make_consumer("bad id", "alice")];
    let err = config.validate_resource_ids().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("Consumer ID"));
}

#[test]
fn test_validate_resource_ids_rejects_hostile_reserved_mesh_prefix() {
    let mut config = empty_config();
    config.proxies = vec![make_proxy("__mesh_hostile_proxy", "/api")];
    config.upstreams = vec![make_upstream("__mesh_hostile_upstream")];
    config.plugin_configs = vec![mtls_plugin(
        "__mesh_hostile_plugin",
        PluginScope::Global,
        None,
        serde_json::json!({}),
    )];

    let errors = config.validate_resource_ids().unwrap_err();
    assert_eq!(errors.len(), 3, "unexpected identity errors: {errors:?}");
    for resource in ["Proxy ID", "PluginConfig ID", "Upstream ID"] {
        assert!(
            errors.iter().any(|error| error.starts_with(resource)),
            "reserved operator identity must be rejected for {resource}: {errors:?}"
        );
    }
}

#[test]
fn test_validate_resource_ids_rejects_malformed_namespaces_for_every_resource_kind() {
    let mut proxy = make_proxy("proxy-1", "/api");
    proxy.namespace = "tenant|prod".to_string();
    let mut consumer = make_consumer("consumer-1", "alice");
    consumer.namespace = "tenant/prod".to_string();
    let mut upstream = make_upstream("upstream-1");
    upstream.namespace = "tenant prod".to_string();
    let mut plugin = mtls_plugin("plugin-1", PluginScope::Global, None, serde_json::json!({}));
    plugin.namespace = String::new();

    let config = GatewayConfig {
        proxies: vec![proxy],
        consumers: vec![consumer],
        upstreams: vec![upstream],
        plugin_configs: vec![plugin],
        ..empty_config()
    };
    let errors = config.validate_resource_ids().unwrap_err();
    assert_eq!(errors.len(), 4, "unexpected identity errors: {errors:?}");
    for resource in ["Proxy", "Consumer", "Upstream", "PluginConfig"] {
        assert!(
            errors
                .iter()
                .any(|error| error.starts_with(resource) && error.contains("namespace")),
            "missing {resource} namespace rejection: {errors:?}"
        );
    }
}

// ---- Resource ID uniqueness tests ----

#[test]
fn test_validate_unique_resource_ids_valid() {
    let mut config = empty_config();
    config.proxies = vec![make_proxy("p1", "/api"), make_proxy("p2", "/web")];
    config.consumers = vec![make_consumer("c1", "alice"), make_consumer("c2", "bob")];
    assert!(config.validate_unique_resource_ids().is_ok());
}

#[test]
fn test_validate_unique_resource_ids_duplicate_proxy() {
    let mut config = empty_config();
    config.proxies = vec![make_proxy("p1", "/api"), make_proxy("p1", "/web")];
    let err = config.validate_unique_resource_ids().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("Duplicate proxy ID \"p1\""));
    assert!(err[0].contains("namespace"));
}

#[test]
fn test_validate_unique_resource_ids_duplicate_consumer() {
    let mut config = empty_config();
    config.consumers = vec![make_consumer("c1", "alice"), make_consumer("c1", "bob")];
    let err = config.validate_unique_resource_ids().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("Duplicate consumer ID \"c1\""));
}

#[test]
fn test_validate_unique_resource_ids_duplicate_upstream_and_plugin() {
    let mut config = empty_config();
    config.upstreams = vec![make_upstream("u1"), make_upstream("u1")];
    let plugin = PluginConfig {
        labels: Default::default(),
        id: "pc1".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "rate_limiting".into(),
        config: serde_json::json!({}),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    config.plugin_configs = vec![plugin.clone(), plugin];

    let err = config.validate_unique_resource_ids().unwrap_err();
    assert_eq!(err.len(), 2, "{err:?}");
    assert!(
        err.iter()
            .any(|e| e.contains("Duplicate upstream ID \"u1\""))
    );
    assert!(
        err.iter()
            .any(|e| e.contains("Duplicate plugin_config ID \"pc1\""))
    );
}

#[test]
fn test_validate_unique_resource_ids_allows_consumer_id_in_different_namespaces() {
    let mut config = empty_config();
    let mut prod = make_consumer("c1", "alice");
    prod.namespace = "prod".to_string();
    let mut staging = make_consumer("c1", "bob");
    staging.namespace = "staging".to_string();
    config.consumers = vec![prod, staging];

    assert!(config.validate_unique_resource_ids().is_ok());
}

#[test]
fn test_validate_unique_resource_ids_allows_proxy_upstream_plugin_id_in_different_namespaces() {
    // Same resource id may exist in two tenants; uniqueness is per namespace.
    let mut config = empty_config();
    let mut prod_proxy = make_proxy("shared", "/api");
    prod_proxy.namespace = "prod".to_string();
    let mut staging_proxy = make_proxy("shared", "/api");
    staging_proxy.namespace = "staging".to_string();
    let mut prod_upstream = make_upstream("shared");
    prod_upstream.namespace = "prod".to_string();
    let mut staging_upstream = make_upstream("shared");
    staging_upstream.namespace = "staging".to_string();
    let prod_plugin = PluginConfig {
        labels: Default::default(),
        id: "shared".into(),
        namespace: "prod".into(),
        plugin_name: "rate_limiting".into(),
        config: serde_json::json!({}),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let mut staging_plugin = prod_plugin.clone();
    staging_plugin.namespace = "staging".to_string();
    config.proxies = vec![prod_proxy, staging_proxy];
    config.upstreams = vec![prod_upstream, staging_upstream];
    config.plugin_configs = vec![prod_plugin, staging_plugin];

    assert!(config.validate_unique_resource_ids().is_ok());
}

#[test]
fn test_validate_upstream_references_rejects_cross_namespace_same_id() {
    // A proxy in tenant-a referencing upstream "u1" must not pass admission
    // just because tenant-b owns an upstream with that id (issue #3094).
    let mut config = empty_config();
    let mut proxy = make_proxy("p1", "/api");
    proxy.namespace = "tenant-a".to_string();
    proxy.upstream_id = Some("u1".to_string());
    let mut foreign_upstream = make_upstream("u1");
    foreign_upstream.namespace = "tenant-b".to_string();
    config.proxies = vec![proxy];
    config.upstreams = vec![foreign_upstream];

    let err = config.validate_upstream_references().unwrap_err();
    assert!(
        err.iter()
            .any(|e| e.contains("non-existent upstream_id \"u1\"")),
        "expected dangling same-namespace upstream rejection, got {err:?}"
    );
}

#[test]
fn test_resolve_upstream_tls_keeps_same_id_upstreams_in_two_namespaces_independent() {
    // Bare-id TLS projection would last-win and stamp the wrong tenant's CA onto
    // every proxy that references a shared upstream id (issue #3094).
    let mut config = empty_config();
    let mut tenant_a_upstream = make_upstream("u1");
    tenant_a_upstream.namespace = "tenant-a".to_string();
    tenant_a_upstream.backend_tls_server_ca_cert_path = Some("/tenant-a/ca.pem".into());
    let mut tenant_b_upstream = make_upstream("u1");
    tenant_b_upstream.namespace = "tenant-b".to_string();
    tenant_b_upstream.backend_tls_server_ca_cert_path = Some("/tenant-b/ca.pem".into());
    let mut tenant_a_proxy = make_proxy("p1", "/a");
    tenant_a_proxy.namespace = "tenant-a".to_string();
    tenant_a_proxy.upstream_id = Some("u1".to_string());
    let mut tenant_b_proxy = make_proxy("p1", "/b");
    tenant_b_proxy.namespace = "tenant-b".to_string();
    tenant_b_proxy.upstream_id = Some("u1".to_string());
    config.upstreams = vec![tenant_a_upstream, tenant_b_upstream];
    config.proxies = vec![tenant_a_proxy, tenant_b_proxy];

    config.resolve_upstream_tls();

    assert_eq!(
        config.proxies[0]
            .resolved_tls
            .server_ca_cert_path
            .as_deref(),
        Some("/tenant-a/ca.pem")
    );
    assert_eq!(
        config.proxies[1]
            .resolved_tls
            .server_ca_cert_path
            .as_deref(),
        Some("/tenant-b/ca.pem")
    );
}

#[test]
fn test_validate_unique_resource_ids_same_id_different_types_ok() {
    // Same ID across different resource types is fine
    let mut config = empty_config();
    config.proxies = vec![make_proxy("shared-id", "/api")];
    config.consumers = vec![make_consumer("shared-id", "alice")];
    config.upstreams = vec![make_upstream("shared-id")];
    assert!(config.validate_unique_resource_ids().is_ok());
}

// ---- Host validation tests ----

fn make_proxy_with_hosts(id: &str, listen_path: &str, hosts: Vec<&str>) -> Proxy {
    let mut p = make_proxy(id, listen_path);
    p.hosts = hosts.into_iter().map(String::from).collect();
    p
}

#[test]
fn test_validate_host_entry_valid_exact() {
    assert!(validate_host_entry("api.example.com").is_ok());
    assert!(validate_host_entry("example.com").is_ok());
    assert!(validate_host_entry("a.b.c.example.com").is_ok());
    assert!(validate_host_entry("localhost").is_ok());
    assert!(validate_host_entry("my-api.example.com").is_ok());
}

#[test]
fn test_validate_host_entry_valid_wildcard() {
    assert!(validate_host_entry("*.example.com").is_ok());
    assert!(validate_host_entry("*.a.example.com").is_ok());
}

#[test]
fn test_validate_host_entry_rejects_empty_label() {
    let err = validate_host_entry("api..example.com").unwrap_err();
    assert!(err.contains("empty labels"));
}

#[test]
fn test_validate_host_entry_rejects_label_edge_hyphen() {
    let err = validate_host_entry("api.-example.com").unwrap_err();
    assert!(err.contains("start and end"));

    let err = validate_host_entry("api.example-.com").unwrap_err();
    assert!(err.contains("start and end"));
}

#[test]
fn test_validate_host_entry_rejects_oversized_label() {
    let host = format!("{}.example.com", "a".repeat(64));
    let err = validate_host_entry(&host).unwrap_err();
    assert!(err.contains("label longer than 63"));
}

#[test]
fn test_validate_host_entry_rejects_invalid_wildcard_suffix_labels() {
    let err = validate_host_entry("*.api..example.com").unwrap_err();
    assert!(err.contains("empty labels"));

    let err = validate_host_entry("*.api-.example.com").unwrap_err();
    assert!(err.contains("start and end"));
}

#[test]
fn test_validate_host_entry_rejects_scheme() {
    let err = validate_host_entry("http://example.com").unwrap_err();
    assert!(err.contains("scheme"));
}

#[test]
fn test_validate_host_entry_rejects_port() {
    let err = validate_host_entry("example.com:8080").unwrap_err();
    assert!(err.contains("port"));
}

#[test]
fn test_validate_host_entry_rejects_path() {
    let err = validate_host_entry("example.com/path").unwrap_err();
    assert!(err.contains("path"));
}

#[test]
fn test_validate_host_entry_rejects_uppercase() {
    let err = validate_host_entry("API.example.com").unwrap_err();
    assert!(err.contains("lowercase"));
}

#[test]
fn test_validate_host_entry_rejects_invalid_wildcard() {
    // Wildcard not at start
    let err = validate_host_entry("api.*.com").unwrap_err();
    assert!(err.contains("wildcard"));

    // Bare wildcard
    let err = validate_host_entry("*").unwrap_err();
    assert!(err.contains("wildcard"));
}

#[test]
fn test_validate_host_entry_rejects_empty() {
    let err = validate_host_entry("").unwrap_err();
    assert!(err.contains("empty"));
}

#[test]
fn test_wildcard_matches_single_level() {
    assert!(wildcard_matches("*.example.com", "api.example.com"));
    assert!(wildcard_matches("*.example.com", "admin.example.com"));
}

#[test]
fn test_wildcard_does_not_match_base_domain() {
    assert!(!wildcard_matches("*.example.com", "example.com"));
}

#[test]
fn test_wildcard_matches_multi_level() {
    assert!(wildcard_matches("*.example.com", "a.b.example.com"));
}

#[test]
fn test_wildcard_matches_exact_pattern() {
    // Non-wildcard pattern should do exact matching
    assert!(wildcard_matches("api.example.com", "api.example.com"));
    assert!(!wildcard_matches("api.example.com", "other.example.com"));
}

#[test]
fn test_hosts_overlap_both_empty_catch_all() {
    // Both catch-all → overlap
    assert!(hosts_overlap(&[], &[]));
}

#[test]
fn test_hosts_overlap_one_empty_catch_all() {
    // Catch-all overlaps with everything
    let hosts = vec!["api.example.com".to_string()];
    assert!(hosts_overlap(&hosts, &[]));
    assert!(hosts_overlap(&[], &hosts));
}

#[test]
fn test_hosts_overlap_disjoint() {
    let a = vec!["api.example.com".to_string()];
    let b = vec!["admin.example.com".to_string()];
    assert!(!hosts_overlap(&a, &b));
}

#[test]
fn test_hosts_overlap_shared_host() {
    let a = vec!["api.example.com".to_string()];
    let b = vec![
        "api.example.com".to_string(),
        "admin.example.com".to_string(),
    ];
    assert!(hosts_overlap(&a, &b));
}

#[test]
fn test_hosts_overlap_wildcard_matches_exact() {
    let a = vec!["*.example.com".to_string()];
    let b = vec!["api.example.com".to_string()];
    assert!(hosts_overlap(&a, &b));
}

#[test]
fn test_hosts_overlap_wildcard_no_match() {
    let a = vec!["*.example.com".to_string()];
    let b = vec!["api.other.org".to_string()];
    assert!(!hosts_overlap(&a, &b));
}

// ---- Host+listen_path uniqueness validation tests ----

#[test]
fn test_unique_listen_paths_same_path_disjoint_hosts() {
    // Same listen_path but different hosts → OK
    let mut config = empty_config();
    config.proxies = vec![
        make_proxy_with_hosts("p1", "/api", vec!["api.example.com"]),
        make_proxy_with_hosts("p2", "/api", vec!["admin.example.com"]),
    ];
    assert!(config.validate_unique_listen_paths().is_ok());
}

#[test]
fn test_unique_listen_paths_same_path_overlapping_hosts() {
    // Same listen_path AND overlapping hosts → conflict
    let mut config = empty_config();
    config.proxies = vec![
        make_proxy_with_hosts("p1", "/api", vec!["api.example.com"]),
        make_proxy_with_hosts("p2", "/api", vec!["api.example.com"]),
    ];
    let err = config.validate_unique_listen_paths().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("Overlapping"));
}

#[test]
fn test_unique_listen_paths_allows_same_host_path_on_distinct_listen_ports() {
    let mut plain = make_proxy_with_hosts("p1", "/api", vec!["api.example.com"]);
    plain.listen_port = Some(80);
    let mut tls = make_proxy_with_hosts("p2", "/api", vec!["api.example.com"]);
    tls.listen_port = Some(443);
    let mut config = empty_config();
    config.proxies = vec![plain, tls];
    assert!(
        config.validate_unique_listen_paths().is_ok(),
        "port-scoped siblings must not collide"
    );
}

#[test]
fn test_unique_listen_paths_allows_port_agnostic_alongside_port_scoped() {
    let agnostic = make_proxy_with_hosts("fallback", "/api", vec!["api.example.com"]);
    let mut scoped = make_proxy_with_hosts("scoped", "/api", vec!["api.example.com"]);
    scoped.listen_port = Some(8080);
    let mut config = empty_config();
    config.proxies = vec![agnostic, scoped];
    assert!(
        config.validate_unique_listen_paths().is_ok(),
        "port-agnostic and port-scoped routes coexist; scoped wins at request time"
    );
}

#[test]
fn test_unique_listen_paths_allows_same_host_path_in_different_namespaces() {
    let mut tenant_a = make_proxy_with_hosts("p1", "/api", vec!["api.example.com"]);
    tenant_a.namespace = "tenant-a".to_string();
    let mut tenant_b = make_proxy_with_hosts("p2", "/api", vec!["api.example.com"]);
    tenant_b.namespace = "tenant-b".to_string();
    let mut config = empty_config();
    config.proxies = vec![tenant_a, tenant_b];

    assert!(
        config.validate_unique_listen_paths().is_ok(),
        "proxy listen_path uniqueness is namespace-scoped"
    );
}

/// Mesh block for the sibling-exemption tests: one service per entry,
/// `(namespace, name, declared HTTP ports)`. The validator derives sibling
/// identity forward from this, exactly like the router grouping.
fn mesh_block_for_uniqueness(
    services: &[(&str, &str, &[u16])],
) -> Option<Box<ferrum_edge::modes::mesh::config::MeshConfig>> {
    use ferrum_edge::modes::mesh::config::{AppProtocol, MeshConfig, MeshService, ServicePort};
    Some(Box::new(MeshConfig {
        services: services
            .iter()
            .map(|(namespace, name, ports)| MeshService {
                cluster_ips: Vec::new(),
                name: name.to_string(),
                namespace: namespace.to_string(),
                ports: ports
                    .iter()
                    .map(|port| ServicePort {
                        port: *port,
                        protocol: AppProtocol::Http,
                        name: None,
                        target_port: None,
                    })
                    .collect(),
                workloads: Vec::new(),
                protocol_overrides: std::collections::HashMap::new(),
                uid: None,
                allow_path_parameters: false,
            })
            .collect(),
        ..MeshConfig::default()
    }))
}

#[test]
fn test_unique_listen_paths_exempts_mesh_outbound_per_port_siblings() {
    // Materialized mesh outbound per-port siblings of ONE service share hosts
    // and `/` by design: the route table holds a single lowest-port
    // representative and the request path disambiguates by the captured
    // original-destination port. The uniqueness validator must not reject the
    // slice apply that carries them. Sibling identity is derived from the
    // config's mesh block. (Operator configs can't reach this shape:
    // resource-id validation rejects ids starting with `_`.)
    let mut config = empty_config();
    config.mesh = mesh_block_for_uniqueness(&[("default", "reviews", &[80, 9080])]);
    config.proxies = vec![
        make_proxy_with_hosts(
            "__mesh-outbound-default-reviews-80",
            "/",
            vec!["reviews.default.svc.cluster.local"],
        ),
        make_proxy_with_hosts(
            "__mesh-outbound-default-reviews-9080",
            "/",
            vec!["reviews.default.svc.cluster.local"],
        ),
    ];
    for proxy in &mut config.proxies {
        proxy.namespace = "default".to_string();
    }
    assert!(
        config.validate_unique_listen_paths().is_ok(),
        "same-service per-port outbound siblings must not conflict"
    );
}

#[test]
fn test_unique_listen_paths_exempts_mesh_inbound_per_port_siblings() {
    // Sidecar INBOUND per-port siblings share hosts + `/` exactly like the
    // outbound ones (disambiguated post-match by inbound orig-dst / the
    // request authority port) and get the same same-service exemption.
    let mut config = empty_config();
    config.mesh = mesh_block_for_uniqueness(&[("default", "reviews", &[80, 9080])]);
    config.proxies = vec![
        make_proxy_with_hosts(
            "__mesh-inbound-default-reviews-80",
            "/",
            vec!["reviews.default.svc.cluster.local"],
        ),
        make_proxy_with_hosts(
            "__mesh-inbound-default-reviews-9080",
            "/",
            vec!["reviews.default.svc.cluster.local"],
        ),
    ];
    for proxy in &mut config.proxies {
        proxy.namespace = "default".to_string();
    }
    assert!(
        config.validate_unique_listen_paths().is_ok(),
        "same-service per-port inbound siblings must not conflict"
    );
}

#[test]
fn test_unique_listen_paths_mesh_cross_direction_same_service_still_conflicts() {
    // The owner key is DIRECTION-DISTINCT: an inbound and an outbound route
    // of the SAME service must never legitimately coexist (the outbound
    // materializer yields to existing inbound routes), so their coexistence
    // is a materializer bug that must keep failing validation.
    let mut config = empty_config();
    config.mesh = mesh_block_for_uniqueness(&[("default", "reviews", &[80])]);
    config.proxies = vec![
        make_proxy_with_hosts(
            "__mesh-inbound-default-reviews-80",
            "/",
            vec!["reviews.default.svc.cluster.local"],
        ),
        make_proxy_with_hosts(
            "__mesh-outbound-default-reviews-80",
            "/",
            vec!["reviews.default.svc.cluster.local"],
        ),
    ];
    let err = config.validate_unique_listen_paths().unwrap_err();
    assert_eq!(
        err.len(),
        1,
        "an inbound/outbound pair of one service must still conflict"
    );
}

#[test]
fn test_unique_listen_paths_mesh_outbound_different_services_still_conflict() {
    // The sibling exemption is keyed on the OWNING SERVICE: two DIFFERENT
    // services' outbound routes overlapping on a host remain a genuine routing
    // ambiguity and must still be rejected — including the lossy `{ns}-{name}`
    // id-join collision (ns `a` / svc `b-c` vs ns `a-b` / svc `c`), which a
    // backwards id parse would have wrongly exempted.
    let mut config = empty_config();
    config.mesh =
        mesh_block_for_uniqueness(&[("default", "reviews", &[80]), ("default", "ratings", &[80])]);
    config.proxies = vec![
        make_proxy_with_hosts(
            "__mesh-outbound-default-reviews-80",
            "/",
            vec!["shared-alias.example.com"],
        ),
        make_proxy_with_hosts(
            "__mesh-outbound-default-ratings-80",
            "/",
            vec!["shared-alias.example.com"],
        ),
    ];
    let err = config.validate_unique_listen_paths().unwrap_err();
    assert_eq!(err.len(), 1, "cross-service overlap must still conflict");

    // The id-join collision pair: same joined `{ns}-{name}` text, distinct
    // services. Overlapping hosts must still conflict.
    let mut config = empty_config();
    config.mesh = mesh_block_for_uniqueness(&[("a", "b-c", &[80]), ("a-b", "c", &[90])]);
    config.proxies = vec![
        make_proxy_with_hosts("__mesh-outbound-a-b-c-80", "/", vec!["shared.example.com"]),
        make_proxy_with_hosts("__mesh-outbound-a-b-c-90", "/", vec!["shared.example.com"]),
    ];
    let err = config.validate_unique_listen_paths().unwrap_err();
    assert_eq!(
        err.len(),
        1,
        "the lossy id-join collision must not be exempted across services"
    );
}

#[test]
fn test_mesh_sibling_exemption_qualifies_lossy_ids_by_namespace() {
    // ns `a` / service `b-c` and ns `a-b` / service `c` generate the same
    // port-80 id. The foreign service must not overwrite the owner of only one
    // sibling and make the valid two-port service fail uniqueness validation.
    let mut a80 = make_proxy_with_hosts(
        "__mesh-outbound-a-b-c-80",
        "/",
        vec!["b-c.a.svc.cluster.local"],
    );
    a80.namespace = "a".to_string();
    let mut a90 = make_proxy_with_hosts(
        "__mesh-outbound-a-b-c-90",
        "/",
        vec!["b-c.a.svc.cluster.local"],
    );
    a90.namespace = "a".to_string();
    let mut foreign = make_proxy_with_hosts(
        "__mesh-outbound-a-b-c-80",
        "/",
        vec!["c.a-b.svc.cluster.local"],
    );
    foreign.namespace = "a-b".to_string();

    let mut config = empty_config();
    config.mesh = mesh_block_for_uniqueness(&[("a", "b-c", &[80, 90]), ("a-b", "c", &[80])]);
    config.proxies = vec![a80, a90, foreign];

    assert!(
        config.validate_unique_listen_paths().is_ok(),
        "foreign lossy-id collisions must not corrupt same-service sibling ownership"
    );
}

#[test]
fn test_unique_listen_paths_mesh_outbound_without_mesh_block_conflicts() {
    // Without a mesh block claiming the ids (non-mesh modes, hand-crafted
    // configs), reserved-prefix proxies get no exemption.
    let mut config = empty_config();
    config.proxies = vec![
        make_proxy_with_hosts(
            "__mesh-outbound-default-reviews-80",
            "/",
            vec!["reviews.default.svc.cluster.local"],
        ),
        make_proxy_with_hosts(
            "__mesh-outbound-default-reviews-9080",
            "/",
            vec!["reviews.default.svc.cluster.local"],
        ),
    ];
    assert!(
        config.validate_unique_listen_paths().is_err(),
        "unclaimed reserved-prefix proxies must not be exempted"
    );
}

#[test]
fn test_unique_listen_paths_same_path_catchall_conflict() {
    // Two catch-all proxies (no hosts) with same path → conflict
    let mut config = empty_config();
    config.proxies = vec![make_proxy("p1", "/api"), make_proxy("p2", "/api")];
    let err = config.validate_unique_listen_paths().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("Duplicate `listen_path`"));
}

#[test]
fn test_unique_listen_paths_catchall_vs_specific_host() {
    // Catch-all overlaps with any specific host
    let mut config = empty_config();
    config.proxies = vec![
        make_proxy("p1", "/api"),
        make_proxy_with_hosts("p2", "/api", vec!["api.example.com"]),
    ];
    let err = config.validate_unique_listen_paths().unwrap_err();
    assert_eq!(err.len(), 1);
}

#[test]
fn test_unique_listen_paths_allows_exact_host_over_wildcard_same_path() {
    let mut config = empty_config();
    config.proxies = vec![
        make_proxy_with_hosts("exact", "/api", vec!["foo.example.com"]),
        make_proxy_with_hosts("wildcard", "/api", vec!["*.example.com"]),
    ];

    assert!(
        config.validate_unique_listen_paths().is_ok(),
        "router checks exact host routes before wildcard routes, so this overlap is deterministic"
    );
}

#[test]
fn test_unique_listen_paths_different_paths_same_hosts_ok() {
    // Different listen_path → OK even with same hosts
    let mut config = empty_config();
    config.proxies = vec![
        make_proxy_with_hosts("p1", "/api", vec!["api.example.com"]),
        make_proxy_with_hosts("p2", "/web", vec!["api.example.com"]),
    ];
    assert!(config.validate_unique_listen_paths().is_ok());
}

#[test]
fn test_validate_hosts_valid() {
    let mut config = empty_config();
    config.proxies = vec![
        make_proxy_with_hosts("p1", "/api", vec!["api.example.com"]),
        make_proxy_with_hosts("p2", "/web", vec!["*.example.com"]),
    ];
    assert!(config.validate_hosts().is_ok());
}

#[test]
fn test_validate_hosts_invalid() {
    let mut config = empty_config();
    config.proxies = vec![make_proxy_with_hosts("p1", "/api", vec!["INVALID.COM"])];
    let err = config.validate_hosts().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("p1"));
}

#[test]
fn test_normalize_hosts() {
    let mut config = empty_config();
    let mut p = make_proxy("p1", "/api");
    p.hosts = vec!["API.EXAMPLE.COM".to_string()];
    config.proxies = vec![p];
    config.normalize_hosts();
    assert_eq!(config.proxies[0].hosts[0], "api.example.com");
}

#[test]
fn test_hosts_deserialization_default_empty() {
    // When hosts field is missing from JSON, it should default to empty vec
    let json = r#"{
        "id": "p1",
        "listen_path": "/api",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 3000
    }"#;
    let proxy: Proxy = serde_json::from_str(json).unwrap();
    assert!(proxy.hosts.is_empty());
}

#[test]
fn proxy_deserializes_without_backend_host_when_upstream_id_is_set() {
    let json = r#"{
        "id": "via-up",
        "listen_path": "/via-up",
        "backend_scheme": "http",
        "upstream_id": "user-svc-upstream"
    }"#;
    let proxy: Proxy = serde_json::from_str(json).unwrap();
    assert_eq!(proxy.backend_host, "");
    assert_eq!(proxy.backend_port, 0);
    assert_eq!(proxy.upstream_id.as_deref(), Some("user-svc-upstream"));
    if let Err(errors) = proxy.validate_fields() {
        assert!(
            errors
                .iter()
                .all(|e| !e.contains("backend_host") && !e.contains("backend_port")),
            "upstream-backed proxy must not require host/port: {errors:?}"
        );
    }
}

#[test]
fn proxy_still_requires_backend_host_without_upstream_id() {
    let json = r#"{
        "id": "direct",
        "listen_path": "/direct",
        "backend_scheme": "http"
    }"#;
    let proxy: Proxy = serde_json::from_str(json).unwrap();
    let errors = proxy.validate_fields().unwrap_err();
    assert!(
        errors.iter().any(|e| e.contains("backend_host")),
        "direct-backend proxy must still require host: {errors:?}"
    );
    assert!(
        errors.iter().any(|e| e.contains("backend_port")),
        "direct-backend proxy must still require port: {errors:?}"
    );
}

#[test]
fn test_hosts_deserialization_with_values() {
    let json = r#"{
        "id": "p1",
        "hosts": ["api.example.com", "*.example.org"],
        "listen_path": "/api",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 3000
    }"#;
    let proxy: Proxy = serde_json::from_str(json).unwrap();
    assert_eq!(proxy.hosts, vec!["api.example.com", "*.example.org"]);
}

// ---- Regex listen_path validation tests ----

#[test]
fn test_regex_listen_path_valid() {
    let mut config = empty_config();
    config.proxies = vec![make_proxy("p1", "~/api/v[0-9]+/.*")];
    assert!(config.validate_regex_listen_paths().is_ok());
}

#[test]
fn test_regex_listen_path_valid_literal_trailing_dollar() {
    let mut config = empty_config();
    config.proxies = vec![make_proxy("p1", r"~/prices/\$")];
    assert!(config.validate_regex_listen_paths().is_ok());
}

#[test]
fn test_regex_listen_path_invalid_pattern() {
    let mut config = empty_config();
    config.proxies = vec![make_proxy("p1", "~(invalid[regex")];
    let err = config.validate_regex_listen_paths().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("invalid regex listen_path"));
}

#[test]
fn test_regex_listen_path_empty_pattern() {
    let mut config = empty_config();
    config.proxies = vec![make_proxy("p1", "~")];
    let err = config.validate_regex_listen_paths().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("empty pattern"));
}

#[test]
fn test_regex_listen_path_non_regex_not_checked() {
    // Normal listen_paths should not be validated as regex
    let mut config = empty_config();
    config.proxies = vec![make_proxy("p1", "/api")];
    assert!(config.validate_regex_listen_paths().is_ok());
}

// ---- Listen path encoded-slash validation tests ----

#[test]
fn test_listen_path_encodings_accepts_clean_paths() {
    let mut config = empty_config();
    config.proxies = vec![
        make_proxy("p1", "/api"),
        make_proxy("p2", "=/exact/path"),
        make_proxy("p3", "~/regex/.*"),
        // A regex listen_path is a pattern, so `\` and `.` are regex syntax
        // there rather than path bytes: `~^/v1\.0/.*` matches the entirely
        // reachable canonical path `/v1.0/x`.
        make_proxy("p4", r"~^/v1\.0/.*"),
        make_proxy("p5", "/v1.0/legacy"),
    ];
    assert!(config.validate_listen_path_encodings().is_ok());
}

#[test]
fn test_listen_path_encodings_rejects_literal_dot_segments_and_backslashes() {
    // No canonical request path can contain a dot segment or a backslash —
    // both are rejected at the frontend boundary — so a literal listen_path
    // carrying one is unreachable config.
    let mut config = empty_config();
    config.proxies = vec![
        make_proxy("good", "/api"),
        make_proxy("bad-dotdot", "/api/../legacy"),
        make_proxy("bad-dot", "/api/./legacy"),
        make_proxy("bad-backslash", "/api\\legacy"),
        make_proxy("bad-exact-dotdot", "=/api/../legacy"),
        // A `;` path parameter does not make `..` an ordinary segment
        // (GHSA-5mrg-vq2h-6j3w), even on a proxy that opts in to path
        // parameters (GHSA-fcqw-793q-wg5x).
        make_param_proxy("bad-param-dotdot", "/api/..;/legacy"),
        make_param_proxy("good-param", "/api/v1;version=2"),
        // A non-final empty segment never survives canonicalization.
        make_proxy("bad-empty", "/api//legacy"),
    ];
    let errs = config.validate_listen_path_encodings().unwrap_err();
    assert_eq!(errs.len(), 6);
    assert!(errs.iter().any(|e| e.contains("bad-empty")));
    assert!(errs.iter().any(|e| e.contains("bad-dotdot")));
    assert!(errs.iter().any(|e| e.contains("bad-dot")));
    assert!(errs.iter().any(|e| e.contains("bad-backslash")));
    assert!(errs.iter().any(|e| e.contains("bad-exact-dotdot")));
    assert!(errs.iter().any(|e| e.contains("bad-param-dotdot")));
    assert!(!errs.iter().any(|e| e.contains("good-param")));
    assert!(errs.iter().all(|e| e.contains("canonical policy path")));
}

fn make_param_proxy(id: &str, listen_path: &str) -> Proxy {
    let mut proxy = make_proxy(id, listen_path);
    proxy.allow_path_parameters = true;
    proxy
}

#[test]
fn test_listen_path_encodings_require_the_path_parameter_opt_in() {
    // A request path carrying `;` is refused unless the routed proxy sets
    // `allow_path_parameters` (GHSA-fcqw-793q-wg5x), so a literal listen_path
    // carrying one is unreachable without it, on every load path.
    let mut config = empty_config();
    config.proxies = vec![
        make_proxy("good", "/api"),
        make_proxy("bad-param", "/api/v1;version=2"),
        make_proxy("bad-exact-param", "=/api;v=1"),
        make_param_proxy("good-param", "/api/v1;version=2"),
        // `;` in a regex is pattern text.
        make_proxy("good-regex", "~^/api(;.*)?$"),
    ];
    let errs = config.validate_listen_path_encodings().unwrap_err();
    assert_eq!(errs.len(), 2, "{errs:?}");
    assert!(errs.iter().any(|e| e.contains("\"bad-param\"")));
    assert!(errs.iter().any(|e| e.contains("bad-exact-param")));
    assert!(errs.iter().all(|e| e.contains("allow_path_parameters")));
}

#[test]
fn test_listen_path_encodings_rejects_escapes_that_cannot_be_forwarded_literally() {
    // An escaped space, brace, or non-ASCII byte is outside the `pchar` decode
    // set, so the runtime refuses any request that spells one — a `listen_path`
    // carrying such an escape can only ever be dead config.
    let mut config = empty_config();
    config.proxies = vec![
        make_proxy("good", "/api"),
        make_proxy("bad-space", "/with-space%20here"),
        make_proxy("bad-brace", "/api/%7Bid%7D"),
        make_proxy("bad-utf8", "/caf%C3%A9"),
    ];
    let errs = config.validate_listen_path_encodings().unwrap_err();
    assert_eq!(errs.len(), 3);
    assert!(errs.iter().any(|e| e.contains("bad-space")));
    assert!(errs.iter().any(|e| e.contains("bad-brace")));
    assert!(errs.iter().any(|e| e.contains("bad-utf8")));
    assert!(errs.iter().all(|e| e.contains("canonical policy path")));
}

#[test]
fn test_listen_path_encodings_rejects_single_encoded_slash() {
    let mut config = empty_config();
    config.proxies = vec![
        make_proxy("good", "/api"),
        make_proxy("bad-upper", "/api%2Fadmin"),
        make_proxy("bad-lower", "/foo%2fbar"),
    ];
    let errs = config.validate_listen_path_encodings().unwrap_err();
    assert_eq!(errs.len(), 2);
    assert!(errs.iter().any(|e| e.contains("bad-upper")));
    assert!(errs.iter().any(|e| e.contains("bad-lower")));
    assert!(errs.iter().all(|e| e.contains("canonical policy path")));
}

#[test]
fn test_listen_path_encodings_rejects_ordinary_single_encoding() {
    // The advisory's headline case: `/%61dmin` is not a stricter spelling of
    // `/admin`, it is an unreachable one, because request paths canonicalize
    // before route lookup.
    let mut config = empty_config();
    config.proxies = vec![
        make_proxy("good", "/admin"),
        make_proxy("bad", "/%61dmin"),
        make_proxy("bad-dot-segment", "/api/%2e%2e/admin"),
        make_proxy("bad-backslash", "/api%5Cadmin"),
        make_proxy("bad-truncated-escape", "/api%2"),
    ];
    let errs = config.validate_listen_path_encodings().unwrap_err();
    assert_eq!(errs.len(), 4);
    assert!(errs.iter().any(|e| e.contains("bad-dot-segment")));
    assert!(errs.iter().any(|e| e.contains("bad-backslash")));
    assert!(errs.iter().any(|e| e.contains("bad-truncated-escape")));
    assert!(errs.iter().all(|e| e.contains("canonical policy path")));
}

#[test]
fn test_listen_path_encodings_rejects_double_encoded_slash() {
    let mut config = empty_config();
    config.proxies = vec![
        make_proxy("bad-upper", "/api%252Fadmin"),
        make_proxy("bad-lower", "/api%252fadmin"),
    ];
    let errs = config.validate_listen_path_encodings().unwrap_err();
    assert_eq!(errs.len(), 2);
}

#[test]
fn test_listen_path_encodings_rejects_exact_and_regex_forms() {
    let mut config = empty_config();
    config.proxies = vec![
        make_proxy("exact-bad", "=/api%2Fadmin"),
        make_proxy("regex-bad", "~/api%2F.*"),
    ];
    let errs = config.validate_listen_path_encodings().unwrap_err();
    assert_eq!(errs.len(), 2);
}

#[test]
fn test_exact_listen_path_validates() {
    let p = make_proxy("exact-path", "=/api/v1");
    assert!(p.validate_fields().is_ok());
}

#[test]
fn test_exact_listen_path_rejects_missing_slash() {
    let p = make_proxy("bad-exact-path", "=api/v1");
    let errs = p.validate_fields().unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains("exact listen_path")),
        "expected exact listen_path error, got {:?}",
        errs
    );
}

#[test]
fn test_exact_listen_path_rejects_empty_path() {
    let p = make_proxy("empty-exact-path", "=");
    let errs = p.validate_fields().unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains("exact listen_path")),
        "expected exact listen_path error, got {:?}",
        errs
    );
}

// ---- anchor_regex_pattern tests ----

#[test]
fn test_anchor_regex_pattern_adds_both_anchors() {
    use ferrum_edge::config::types::anchor_regex_pattern;

    assert_eq!(anchor_regex_pattern("/users/[^/]+"), "^(?:/users/[^/]+)$");
}

#[test]
fn test_anchor_regex_pattern_preserves_existing_start() {
    use ferrum_edge::config::types::anchor_regex_pattern;

    assert_eq!(anchor_regex_pattern("^/users/[^/]+"), "^(?:/users/[^/]+)$");
}

#[test]
fn test_anchor_regex_pattern_preserves_existing_end() {
    use ferrum_edge::config::types::anchor_regex_pattern;

    assert_eq!(anchor_regex_pattern("/users/[^/]+$"), "^(?:/users/[^/]+)$");
}

#[test]
fn test_anchor_regex_pattern_preserves_escaped_trailing_dollar() {
    use ferrum_edge::config::types::anchor_regex_pattern;

    assert_eq!(anchor_regex_pattern(r"/prices/\$"), r"^(?:/prices/\$)$");
}

#[test]
fn test_anchor_regex_pattern_preserves_both_existing() {
    use ferrum_edge::config::types::anchor_regex_pattern;

    assert_eq!(anchor_regex_pattern("^/users/[^/]+$"), "^(?:/users/[^/]+)$");
}

#[test]
fn test_anchor_regex_pattern_groups_top_level_alternation() {
    use ferrum_edge::config::types::anchor_regex_pattern;

    assert_eq!(anchor_regex_pattern("/api|/admin"), "^(?:/api|/admin)$");
}

#[test]
fn test_anchor_regex_pattern_wildcard_suffix_preserved() {
    use ferrum_edge::config::types::anchor_regex_pattern;

    // Operators use .* to opt out of strict end-anchoring
    assert_eq!(
        anchor_regex_pattern("/users/[^/]+/orders.*"),
        "^(?:/users/[^/]+/orders.*)$"
    );
}

#[test]
fn test_anchor_regex_pattern_verbose_mode_trailing_comment_stays_valid() {
    use ferrum_edge::config::types::anchor_regex_pattern;

    // Verbose-mode `(?x)` pattern ending in a `#` line comment: the plain
    // `^(?:...)$` wrap would leave the group unclosed (the comment swallows the
    // appended `)$`), so the anchorer terminates the comment with a newline
    // before the close. anchor_regex_pattern only returns this form when it
    // compiles, so this also confirms the result is a valid regex.
    assert_eq!(
        anchor_regex_pattern("(?x)/foo$ # exact route"),
        "^(?:(?x)/foo$ # exact route\n)$"
    );

    // Non-verbose patterns are untouched — no spurious newline (which would be
    // a literal `\n` that breaks matching).
    assert_eq!(anchor_regex_pattern("/users/[^/]+"), "^(?:/users/[^/]+)$");
    assert_eq!(anchor_regex_pattern("/api|/admin"), "^(?:/api|/admin)$");
}

// ---- Stream proxy validation tests ----

#[test]
fn test_stream_proxy_tcp_requires_listen_port() {
    let mut proxy = make_proxy("p1", "/tcp");
    proxy.backend_scheme = Some(BackendScheme::Tcp);
    proxy.dispatch_kind = DispatchKind::from(BackendScheme::Tcp);
    proxy.listen_port = None;
    let mut config = empty_config();
    config.proxies = vec![proxy];
    let err = config.validate_stream_proxies().unwrap_err();
    assert!(err[0].contains("must have a listen_port"));
}

#[test]
fn test_stream_proxy_tcp_with_listen_port_ok() {
    let mut proxy = make_proxy("p1", "/tcp");
    proxy.backend_scheme = Some(BackendScheme::Tcp);
    proxy.dispatch_kind = DispatchKind::from(BackendScheme::Tcp);
    proxy.listen_port = Some(5432);
    let mut config = empty_config();
    config.proxies = vec![proxy];
    assert!(config.validate_stream_proxies().is_ok());
}

#[test]
fn test_stream_proxy_duplicate_ports() {
    let mut p1 = make_proxy("p1", "/tcp1");
    p1.backend_scheme = Some(BackendScheme::Tcp);
    p1.dispatch_kind = DispatchKind::from(BackendScheme::Tcp);
    p1.listen_port = Some(5432);
    let mut p2 = make_proxy("p2", "/tcp2");
    p2.backend_scheme = Some(BackendScheme::Tcp);
    p2.dispatch_kind = DispatchKind::from(BackendScheme::Tcp);
    p2.listen_port = Some(5432);
    let mut config = empty_config();
    config.proxies = vec![p1, p2];
    let err = config.validate_stream_proxies().unwrap_err();
    assert!(err[0].contains("Duplicate listen_port"));
}

#[test]
fn test_stream_proxy_shared_port_validation_keeps_same_id_namespaces_distinct() {
    let mut prod = make_proxy("shared", "/prod");
    prod.namespace = "prod".to_string();
    prod.backend_scheme = Some(BackendScheme::Tcp);
    prod.dispatch_kind = DispatchKind::from(BackendScheme::Tcp);
    prod.listen_port = Some(5432);
    prod.passthrough = true;

    let mut staging = make_proxy("shared", "/staging");
    staging.namespace = "staging".to_string();
    staging.backend_scheme = Some(BackendScheme::Tcp);
    staging.dispatch_kind = DispatchKind::from(BackendScheme::Tcp);
    staging.listen_port = Some(5432);
    staging.passthrough = false;

    let mut config = empty_config();
    config.proxies = vec![prod, staging];
    let errors = config.validate_stream_proxies().unwrap_err();
    assert!(
        errors
            .iter()
            .any(|error| error.contains("mixes passthrough and non-passthrough proxies")),
        "the non-passthrough staging proxy must not be replaced by prod's same-ID entry"
    );
}

#[test]
fn test_http_proxy_may_set_listen_port_for_port_scoped_routing() {
    let mut proxy = make_proxy("p1", "/api");
    proxy.listen_port = Some(8080);
    let mut config = empty_config();
    config.proxies = vec![proxy];
    assert!(config.validate_stream_proxies().is_ok());
}

#[test]
fn test_http_proxy_rejects_listen_port_zero() {
    let mut proxy = make_proxy("p1", "/api");
    proxy.listen_port = Some(0);
    let mut config = empty_config();
    config.proxies = vec![proxy];
    let err = config.validate_stream_proxies().unwrap_err();
    assert!(err[0].contains("invalid listen_port"));
}

// ---- Restore pre-deletion validation tests ----
// These test the GatewayConfig validation methods used by handle_restore
// to validate the entire payload before deleting existing data.

#[test]
fn test_restore_payload_valid() {
    let mut config = empty_config();
    config.proxies = vec![make_proxy("p1", "/api")];
    config.consumers = vec![make_consumer("c1", "alice")];
    config.upstreams = vec![make_upstream("u1")];
    assert!(config.validate_unique_resource_ids().is_ok());
    assert!(config.validate_unique_consumer_identities().is_ok());
    assert!(config.validate_unique_consumer_credentials().is_ok());
    assert!(config.validate_regex_listen_paths().is_ok());
    assert!(config.validate_unique_listen_paths().is_ok());
    assert!(config.validate_stream_proxies().is_ok());
}

#[test]
fn test_restore_payload_rejects_duplicate_resource_ids() {
    let mut config = empty_config();
    config.proxies = vec![make_proxy("same-id", "/a"), make_proxy("same-id", "/b")];
    let err = config.validate_unique_resource_ids().unwrap_err();
    assert!(!err.is_empty());
    assert!(err[0].contains("same-id"));
}

#[test]
fn test_restore_payload_rejects_invalid_regex() {
    let mut config = empty_config();
    config.proxies = vec![make_proxy("p1", "~(broken[regex")];
    let err = config.validate_regex_listen_paths().unwrap_err();
    assert!(err[0].contains("invalid regex"));
}

#[test]
fn test_restore_payload_rejects_duplicate_listen_paths() {
    let mut config = empty_config();
    config.proxies = vec![make_proxy("p1", "/api"), make_proxy("p2", "/api")];
    let err = config.validate_unique_listen_paths().unwrap_err();
    assert!(!err.is_empty());
}

#[test]
fn test_restore_payload_ignores_stream_proxy_listen_path_collisions() {
    let mut p1 = make_proxy("p1", "");
    p1.backend_scheme = Some(BackendScheme::Tcp);
    p1.dispatch_kind = DispatchKind::from(BackendScheme::Tcp);
    p1.listen_port = Some(5432);
    let mut p2 = make_proxy("p2", "");
    p2.backend_scheme = Some(BackendScheme::Udp);
    p2.dispatch_kind = DispatchKind::from(BackendScheme::Udp);
    p2.listen_port = Some(5353);
    let mut config = empty_config();
    config.proxies = vec![p1, p2];
    assert!(config.validate_unique_listen_paths().is_ok());
    assert!(config.validate_regex_listen_paths().is_ok());
}

#[test]
fn test_restore_payload_rejects_missing_upstream_reference() {
    let mut p = make_proxy("p1", "/api");
    p.upstream_id = Some("nonexistent".into());
    let mut config = empty_config();
    config.proxies = vec![p];
    let err = config.validate_upstream_references().unwrap_err();
    assert!(err[0].contains("nonexistent"));
}

#[test]
fn test_restore_payload_accepts_valid_upstream_reference() {
    let mut p = make_proxy("p1", "/api");
    p.upstream_id = Some("u1".into());
    let mut config = empty_config();
    config.proxies = vec![p];
    config.upstreams = vec![make_upstream("u1")];
    assert!(config.validate_upstream_references().is_ok());
}

#[test]
fn test_upstream_target_path_serde_with_path() {
    let target: UpstreamTarget =
        serde_json::from_str(r#"{"host":"a","port":80,"path":"/v2"}"#).unwrap();
    assert_eq!(target.path, Some("/v2".into()));

    let json = serde_json::to_string(&target).unwrap();
    assert!(json.contains(r#""path":"/v2""#));
}

#[test]
fn test_upstream_target_path_serde_without_path() {
    let target: UpstreamTarget = serde_json::from_str(r#"{"host":"a","port":80}"#).unwrap();
    assert_eq!(target.path, None);

    // path should be omitted from serialized output when None
    let json = serde_json::to_string(&target).unwrap();
    assert!(!json.contains("path"));
}

// --- allowed_methods tests ---

#[test]
fn test_proxy_allowed_methods_defaults_to_none() {
    let p = make_proxy("p1", "/api");
    assert!(p.allowed_methods.is_none());
}

#[test]
fn test_proxy_allowed_methods_deserialize_with_methods() {
    let json = serde_json::json!({
        "id": "p1",
        "listen_path": "/api",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 3000,
        "allowed_methods": ["GET", "POST"]
    });
    let proxy: Proxy = serde_json::from_value(json).unwrap();
    assert_eq!(
        proxy.allowed_methods,
        Some(vec!["GET".to_string(), "POST".to_string()])
    );
}

#[test]
fn test_proxy_allowed_methods_deserialize_null() {
    let json = serde_json::json!({
        "id": "p1",
        "listen_path": "/api",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 3000,
        "allowed_methods": null
    });
    let proxy: Proxy = serde_json::from_value(json).unwrap();
    assert!(proxy.allowed_methods.is_none());
}

#[test]
fn test_proxy_allowed_methods_deserialize_omitted() {
    let json = serde_json::json!({
        "id": "p1",
        "listen_path": "/api",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 3000
    });
    let proxy: Proxy = serde_json::from_value(json).unwrap();
    assert!(proxy.allowed_methods.is_none());
}

#[test]
fn test_proxy_allowed_methods_roundtrip_serialization() {
    let mut p = make_proxy("p1", "/api");
    p.allowed_methods = Some(vec!["GET".into(), "HEAD".into()]);
    let json = serde_json::to_string(&p).unwrap();
    let deserialized: Proxy = serde_json::from_str(&json).unwrap();
    assert_eq!(
        deserialized.allowed_methods,
        Some(vec!["GET".to_string(), "HEAD".to_string()])
    );
}

#[test]
fn test_proxy_normalize_fields_trims_and_uppercases_allowed_methods() {
    let mut proxy = make_proxy("p1", "/api");
    proxy.allowed_methods = Some(vec![" GET ".into(), "post".into()]);
    proxy.normalize_fields();
    assert_eq!(
        proxy.allowed_methods,
        Some(vec!["GET".to_string(), "POST".to_string()])
    );
}

// ---------------------------------------------------------------------------
// Namespace validation & cross-namespace uniqueness
// ---------------------------------------------------------------------------

#[test]
fn test_validate_namespace_accepts_default() {
    assert!(ferrum_edge::config::types::validate_namespace("ferrum").is_ok());
}

#[test]
fn test_validate_namespace_accepts_alnum_and_separators() {
    for ns in ["prod", "staging-1", "team_alpha", "v0.9", "a1"] {
        assert!(
            ferrum_edge::config::types::validate_namespace(ns).is_ok(),
            "expected {ns} to be valid"
        );
    }
}

#[test]
fn test_validate_namespace_rejects_empty() {
    assert!(ferrum_edge::config::types::validate_namespace("").is_err());
}

#[test]
fn test_validate_namespace_rejects_bad_chars() {
    // Whitespace, slashes, and symbols are rejected by `ID_REGEX`.
    for ns in ["bad ns", "bad/ns", "bad:ns", "bad*ns", "-leadinghyphen"] {
        assert!(
            ferrum_edge::config::types::validate_namespace(ns).is_err(),
            "expected {ns} to be invalid"
        );
    }
}

// The in-memory validators keep proxy uniqueness namespace-scoped. This
// matches the admission-layer and storage invariants, where listen paths and
// ports are unique within a namespace but can be reused by another namespace.
#[test]
fn test_listen_path_validator_is_namespace_scoped() {
    let mut a = make_proxy("p-a", "/shared");
    a.namespace = "prod".to_string();
    let mut b = make_proxy("p-b", "/shared");
    b.namespace = "staging".to_string();

    let config = GatewayConfig {
        proxies: vec![a, b],
        ..Default::default()
    };
    assert!(
        config.validate_unique_listen_paths().is_ok(),
        "duplicate listen_path values in different namespaces should be allowed"
    );
}

// ---- Host-only proxy validation ----

fn make_host_only_proxy(id: &str, hosts: &[&str]) -> Proxy {
    let mut p = make_proxy(id, "/placeholder");
    p.listen_path = None;
    p.hosts = hosts.iter().map(|s| s.to_string()).collect();
    p
}

#[test]
fn test_host_only_proxy_validates() {
    let p = make_host_only_proxy("ho-1", &["api.example.com"]);
    assert!(
        p.validate_fields().is_ok(),
        "host-only proxy with hosts set should validate"
    );
}

#[test]
fn test_http_proxy_rejects_neither_hosts_nor_listen_path() {
    let mut p = make_proxy("catch-all", "/placeholder");
    p.listen_path = None;
    p.hosts = vec![];
    let errs = p.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("hosts") && e.contains("listen_path")),
        "expected error about missing hosts AND listen_path, got {:?}",
        errs
    );
}

#[test]
fn test_http_proxy_rejects_empty_string_listen_path() {
    // `Some("")` is invalid input — must be None or a non-empty string.
    let p = make_proxy("empty-path", "");
    let errs = p.validate_fields().unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains("listen_path")),
        "expected rejection of empty-string listen_path, got {:?}",
        errs
    );
}

#[test]
fn test_stream_proxy_with_listen_path_is_rejected() {
    let mut p = make_proxy("stream-with-path", "/nope");
    p.backend_scheme = Some(BackendScheme::Tcp);
    p.dispatch_kind = DispatchKind::from(BackendScheme::Tcp);
    p.listen_port = Some(5432);
    let errs = p.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("listen_path") && e.contains("stream")),
        "expected stream proxy + listen_path error, got {:?}",
        errs
    );
}

#[test]
fn test_validate_unique_listen_paths_rejects_overlapping_host_only_proxies() {
    let a = make_host_only_proxy("a", &["shared.example.com"]);
    let b = make_host_only_proxy("b", &["shared.example.com"]);
    let config = GatewayConfig {
        proxies: vec![a, b],
        ..Default::default()
    };
    assert!(
        config.validate_unique_listen_paths().is_err(),
        "two host-only proxies on the same host must conflict"
    );
}

#[test]
fn test_validate_unique_listen_paths_allows_disjoint_host_only_proxies() {
    let a = make_host_only_proxy("a", &["a.example.com"]);
    let b = make_host_only_proxy("b", &["b.example.com"]);
    let config = GatewayConfig {
        proxies: vec![a, b],
        ..Default::default()
    };
    assert!(
        config.validate_unique_listen_paths().is_ok(),
        "host-only proxies on disjoint hosts must not conflict"
    );
}

#[test]
fn test_validate_unique_listen_paths_allows_host_only_alongside_path_proxy_same_host() {
    // A host-only proxy and a path-carrying proxy on the same host don't
    // conflict — they occupy different tiers (path first, host-only fallback).
    let mut path_proxy = make_proxy("path", "/api");
    path_proxy.hosts = vec!["shared.example.com".to_string()];
    let host_only = make_host_only_proxy("host-only", &["shared.example.com"]);
    let config = GatewayConfig {
        proxies: vec![path_proxy, host_only],
        ..Default::default()
    };
    assert!(
        config.validate_unique_listen_paths().is_ok(),
        "host-only + path-carrying proxy on same host is allowed (different tiers)"
    );
}

#[test]
fn mesh_tracing_config_rejects_singular_provider_spelling() {
    let error = serde_json::from_value::<MeshTracingConfig>(serde_json::json!({
        "provider": {
            "kind": "zipkin",
            "config": {
                "url": "http://zipkin:9411/api/v2/spans"
            }
        }
    }))
    .expect_err("the removed singular `provider` key must fail the load");

    assert!(
        error.to_string().contains("unknown field `provider`"),
        "unexpected error: {error}"
    );
}

#[test]
fn mesh_tracing_config_rejects_single_object_providers() {
    let result = serde_json::from_value::<MeshTracingConfig>(serde_json::json!({
        "providers": {
            "kind": "zipkin",
            "config": {
                "url": "http://zipkin:9411/api/v2/spans"
            }
        }
    }));

    assert!(result.is_err(), "`providers` must be an array");
}

#[test]
fn mesh_tracing_config_deserializes_providers_array() {
    let config: MeshTracingConfig = serde_json::from_value(serde_json::json!({
        "providers": [{
            "kind": "zipkin",
            "config": {
                "url": "http://zipkin:9411/api/v2/spans"
            }
        }]
    }))
    .expect("providers array deserializes");

    assert_eq!(config.providers.len(), 1);
    match &config.providers[0] {
        TracingProvider::Zipkin { url } => {
            assert_eq!(url, "http://zipkin:9411/api/v2/spans");
        }
        other => panic!("expected Zipkin provider, got {other:?}"),
    }
}

#[test]
fn mesh_tracing_config_round_trips_custom_env_tags() {
    let config: MeshTracingConfig = serde_json::from_value(serde_json::json!({
        "custom_tags": {
            "cluster": "fallback"
        },
        "custom_env_tags": {
            "cluster": "ISTIO_META_CLUSTER_ID"
        },
        "disableSpanReporting": false
    }))
    .expect("custom_env_tags deserialize");

    assert_eq!(
        config.custom_env_tags.get("cluster").map(String::as_str),
        Some("ISTIO_META_CLUSTER_ID")
    );
    assert_eq!(
        config.custom_tags.get("cluster").map(String::as_str),
        Some("fallback")
    );

    let encoded = serde_json::to_value(&config).expect("serialize");
    assert_eq!(
        encoded["custom_env_tags"]["cluster"].as_str(),
        Some("ISTIO_META_CLUSTER_ID")
    );
}

#[test]
fn mesh_tracing_config_deserializes_provider_array() {
    let config: MeshTracingConfig = serde_json::from_value(serde_json::json!({
        "providers": [
            {
                "kind": "zipkin",
                "config": {
                    "url": "http://zipkin:9411/api/v2/spans"
                }
            },
            {
                "kind": "opentelemetry",
                "config": {
                    "endpoint": "http://otel:4318/v1/traces"
                }
            }
        ],
        "disableSpanReporting": true
    }))
    .expect("provider array deserializes");

    assert_eq!(config.disable_span_reporting, Some(true));
    assert_eq!(config.providers.len(), 2);
}

#[test]
fn locality_preference_parse_handles_empty_input() {
    assert_eq!(LocalityPreference::parse(""), None);
    assert_eq!(LocalityPreference::parse("   "), None);
    assert_eq!(LocalityPreference::parse("/zone/sub"), None);
    assert_eq!(LocalityPreference::parse("/"), None);
}

#[test]
fn locality_preference_parse_strips_whitespace() {
    let parsed = LocalityPreference::parse(" us-west / us-west-1 / a ").expect("parses");
    assert_eq!(parsed.region, "us-west");
    assert_eq!(parsed.zone.as_deref(), Some("us-west-1"));
    assert_eq!(parsed.sub_zone.as_deref(), Some("a"));
}

#[test]
fn locality_preference_parse_region_only() {
    let parsed = LocalityPreference::parse("us-west").expect("region-only parses");
    assert_eq!(parsed.region, "us-west");
    assert_eq!(parsed.zone, None);
    assert_eq!(parsed.sub_zone, None);
}

#[test]
fn locality_preference_parse_empty_middle_segment_skips_zone() {
    // `region//sub` — empty zone is dropped (lenient), sub_zone preserved.
    // `same_zone()` against this preference always returns false since
    // `zone` is None — documents and locks the current behavior.
    let parsed = LocalityPreference::parse("region//sub").expect("parses");
    assert_eq!(parsed.region, "region");
    assert_eq!(parsed.zone, None);
    assert_eq!(parsed.sub_zone.as_deref(), Some("sub"));

    let other = LocalityPreference::parse("region/zone/sub").expect("normal triple parses");
    assert!(!parsed.same_zone(&other));
    assert!(parsed.same_region(&other));
}

#[test]
fn locality_preference_parse_glues_extra_slash_into_sub_zone() {
    // splitn(3) glues any trailing slashes into the third segment — locks
    // the current behavior so operators see consistent rank-3 fallback for
    // overlong locality strings rather than silent partial parsing.
    let parsed = LocalityPreference::parse("region/zone/sub/extra").expect("parses");
    assert_eq!(parsed.region, "region");
    assert_eq!(parsed.zone.as_deref(), Some("zone"));
    assert_eq!(parsed.sub_zone.as_deref(), Some("sub/extra"));
}

#[test]
fn locality_preference_tier_helpers_are_consistent() {
    let source = LocalityPreference::parse("us-west/us-west-1/a").expect("source parses");

    let exact = LocalityPreference::parse("us-west/us-west-1/a").expect("exact");
    assert!(source.exact_matches(&exact));
    assert!(source.same_zone(&exact));
    assert!(source.same_region(&exact));

    let same_zone = LocalityPreference::parse("us-west/us-west-1/b").expect("same-zone");
    assert!(!source.exact_matches(&same_zone));
    assert!(source.same_zone(&same_zone));
    assert!(source.same_region(&same_zone));

    let same_region = LocalityPreference::parse("us-west/us-west-2/a").expect("same-region");
    assert!(!source.exact_matches(&same_region));
    assert!(!source.same_zone(&same_region));
    assert!(source.same_region(&same_region));

    let other = LocalityPreference::parse("eu-central/eu-central-1/a").expect("other");
    assert!(!source.exact_matches(&other));
    assert!(!source.same_zone(&other));
    assert!(!source.same_region(&other));
}

#[test]
fn locality_preference_same_zone_requires_zone_present() {
    // Two region-only preferences are in the same region, but neither is in
    // a defined zone — `same_zone` must therefore be false.
    let a = LocalityPreference::parse("us-west").expect("a");
    let b = LocalityPreference::parse("us-west").expect("b");
    assert!(a.same_region(&b));
    assert!(!a.same_zone(&b));
}

// ---- Admin/runtime validation-contract consistency (issue #2158) ----
//
// The admin write path (`PluginConfig::validate_fields`) and the runtime
// rejecting contract shared by database full-loads / CP broadcasts
// (`GatewayConfig::validate_plugin_references`, invoked via
// `collect_rejecting_runtime_config_errors`) MUST agree on which plugin-config
// shapes are admissible. If admin admits a shape the full-load then rejects, the
// database-mode poll loop flips `db_available=false` and wedges the entire admin
// API read-only — the self-DoS in #2158, first surfaced by the
// `test_admin_mongodb_runtime_resource_crud_matrix` functional test which
// created `transaction_log_schema` at proxy_group scope.

fn transaction_log_schema_pc(scope: PluginScope, proxy_id: Option<&str>) -> PluginConfig {
    PluginConfig {
        labels: Default::default(),
        id: "tls-schema".into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "transaction_log_schema".into(),
        config: serde_json::json!({ "schemas": { "default": { "summary_type": "both" } } }),
        scope,
        proxy_id: proxy_id.map(str::to_string),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

fn prometheus_metrics_pc(id: &str, scope: PluginScope, proxy_id: Option<&str>) -> PluginConfig {
    PluginConfig {
        labels: Default::default(),
        id: id.into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "prometheus_metrics".into(),
        config: serde_json::json!({}),
        scope,
        proxy_id: proxy_id.map(str::to_string),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

#[test]
fn transaction_log_schema_global_scope_admitted_by_both_surfaces() {
    let pc = transaction_log_schema_pc(PluginScope::Global, None);
    assert!(
        pc.validate_fields().is_ok(),
        "admin write path should admit transaction_log_schema at global scope"
    );

    let mut config = empty_config();
    config.plugin_configs = vec![pc];
    assert!(
        config.validate_plugin_references().is_ok(),
        "runtime rejecting contract should admit transaction_log_schema at global scope"
    );
}

#[test]
fn transaction_log_schema_proxy_group_scope_rejected_by_both_surfaces() {
    let pc = transaction_log_schema_pc(PluginScope::ProxyGroup, None);

    // Admin write path must fail closed at write time (4xx), mirroring the
    // runtime rejecting contract — this is the fix for #2158. Before the fix
    // `validate_fields` admitted this shape and only the full-load rejected it,
    // wedging the DB poll loop.
    let field_errors = pc
        .validate_fields()
        .expect_err("admin write path must reject transaction_log_schema at proxy_group scope");
    assert!(
        field_errors
            .iter()
            .any(|m| m.contains("transaction_log_schema") && m.contains("scope `global`")),
        "unexpected validate_fields errors: {field_errors:?}"
    );

    let mut config = empty_config();
    config.plugin_configs = vec![pc];
    let ref_errors = config.validate_plugin_references().expect_err(
        "runtime rejecting contract must reject transaction_log_schema at proxy_group scope",
    );
    assert!(
        ref_errors
            .iter()
            .any(|m| m.contains("transaction_log_schema") && m.contains("scope `global`")),
        "unexpected validate_plugin_references errors: {ref_errors:?}"
    );
}

#[test]
fn transaction_log_schema_proxy_scope_rejected_by_both_surfaces() {
    // proxy_id points at an existing proxy so the ONLY disagreement under test
    // is the transaction_log_schema global-scope invariant, not a dangling ref.
    let pc = transaction_log_schema_pc(PluginScope::Proxy, Some("p1"));

    let field_errors = pc
        .validate_fields()
        .expect_err("admin write path must reject transaction_log_schema at proxy scope");
    assert!(
        field_errors
            .iter()
            .any(|m| m.contains("transaction_log_schema") && m.contains("scope `global`")),
        "unexpected validate_fields errors: {field_errors:?}"
    );

    let mut config = empty_config();
    config.proxies = vec![make_proxy("p1", "/api")];
    config.plugin_configs = vec![pc];
    let ref_errors = config
        .validate_plugin_references()
        .expect_err("runtime rejecting contract must reject transaction_log_schema at proxy scope");
    assert!(
        ref_errors
            .iter()
            .any(|m| m.contains("transaction_log_schema") && m.contains("scope `global`")),
        "unexpected validate_plugin_references errors: {ref_errors:?}"
    );
}

#[test]
fn prometheus_metrics_requires_global_scope_on_both_validation_surfaces() {
    for (scope, proxy_id) in [
        (PluginScope::ProxyGroup, None),
        (PluginScope::Proxy, Some("p1")),
    ] {
        let pc = prometheus_metrics_pc("prometheus", scope, proxy_id);
        let field_errors = pc
            .validate_fields()
            .expect_err("admin validation must reject scoped prometheus_metrics");
        assert!(field_errors.iter().any(|error| {
            error.contains("prometheus_metrics") && error.contains("scope `global`")
        }));

        let mut config = empty_config();
        config.proxies = vec![make_proxy("p1", "/api")];
        config.plugin_configs = vec![pc];
        let reference_errors = config
            .validate_plugin_references()
            .expect_err("runtime validation must reject scoped prometheus_metrics");
        assert!(reference_errors.iter().any(|error| {
            error.contains("prometheus_metrics") && error.contains("scope `global`")
        }));
    }
}

#[test]
fn rendered_configuration_guidance_retains_scope_and_wildcard_examples() {
    let sensitive_id = "'SENSITIVE_PLUGIN_ID\"";
    let pc = prometheus_metrics_pc(sensitive_id, PluginScope::ProxyGroup, None);
    let mut config = empty_config();
    config.plugin_configs = vec![pc.clone()];
    for errors in [
        pc.validate_fields().expect_err("invalid plugin scope"),
        config
            .validate_plugin_references()
            .expect_err("invalid runtime plugin scope"),
    ] {
        let rendered =
            ferrum_edge::startup::render_startup_error(anyhow::anyhow!(errors.join("; ")), &[]);
        assert!(rendered.contains("scope `global`"), "{rendered}");
        assert!(!rendered.contains("SENSITIVE_PLUGIN_ID"), "{rendered}");
    }

    let error = ferrum_edge::config::types::validate_host_entry("bad*private_host_token")
        .expect_err("invalid wildcard host");
    let rendered = ferrum_edge::startup::render_startup_error(anyhow::anyhow!(error), &[]);
    assert!(rendered.contains("prefix `*.domain`"), "{rendered}");
    assert!(!rendered.contains("private_host_token"), "{rendered}");
}

#[test]
fn prometheus_metrics_rejects_duplicate_enabled_global_instances() {
    let mut config = empty_config();
    config.plugin_configs = vec![
        prometheus_metrics_pc("prometheus-a", PluginScope::Global, None),
        prometheus_metrics_pc("prometheus-b", PluginScope::Global, None),
    ];

    let errors = config
        .validate_plugin_references()
        .expect_err("one process may have only one enabled Prometheus registry owner");
    assert!(errors.iter().any(|error| {
        error.contains("at most one enabled global instance")
            && error.contains("prometheus-a")
            && error.contains("prometheus-b")
    }));

    config.plugin_configs[1].enabled = false;
    assert!(config.validate_plugin_references().is_ok());
}

#[test]
fn api_chargeback_rejects_duplicate_effective_instances_on_one_proxy() {
    let mut config = empty_config();
    let mut proxy = make_proxy("p1", "/api");
    proxy.plugins = vec![
        PluginAssociation {
            plugin_config_id: "charge-a".into(),
        },
        PluginAssociation {
            plugin_config_id: "charge-b".into(),
        },
    ];
    config.proxies = vec![proxy];
    config.plugin_configs = vec![
        PluginConfig {
            labels: Default::default(),
            id: "charge-a".into(),
            namespace: ferrum_edge::config::types::default_namespace(),
            plugin_name: "api_chargeback".into(),
            config: serde_json::json!({
                "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}],
                "cleanup_interval_seconds": 0
            }),
            scope: PluginScope::Proxy,
            proxy_id: Some("p1".into()),
            enabled: true,
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        },
        PluginConfig {
            labels: Default::default(),
            id: "charge-b".into(),
            namespace: ferrum_edge::config::types::default_namespace(),
            plugin_name: "api_chargeback".into(),
            config: serde_json::json!({
                "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.02}],
                "cleanup_interval_seconds": 0
            }),
            scope: PluginScope::Proxy,
            proxy_id: Some("p1".into()),
            enabled: true,
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        },
    ];

    let errors = config
        .validate_plugin_references()
        .expect_err("duplicate effective api_chargeback must be rejected");
    assert!(errors.iter().any(|error| {
        error.contains("at most one effective instance per proxy")
            && error.contains("charge-a")
            && error.contains("charge-b")
    }));
}

#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn api_chargeback_sink_rejects_duplicate_effective_instances_on_one_proxy() {
    let mut config = empty_config();
    let mut proxy = make_proxy("p1", "/api");
    proxy.plugins = vec![
        PluginAssociation {
            plugin_config_id: "charge-a".into(),
        },
        PluginAssociation {
            plugin_config_id: "charge-b".into(),
        },
    ];
    config.proxies = vec![proxy];
    config.plugin_configs = vec![
        PluginConfig {
            labels: Default::default(),
            id: "charge-a".into(),
            namespace: ferrum_edge::config::types::default_namespace(),
            plugin_name: "api_chargeback_sink".into(),
            config: serde_json::json!({
                "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}],
                "clickhouse": {"url": "http://localhost:8123"},
                "spool": {"enabled": false}
            }),
            scope: PluginScope::Proxy,
            proxy_id: Some("p1".into()),
            enabled: true,
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        },
        PluginConfig {
            labels: Default::default(),
            id: "charge-b".into(),
            namespace: ferrum_edge::config::types::default_namespace(),
            plugin_name: "api_chargeback_sink".into(),
            config: serde_json::json!({
                "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.02}],
                "clickhouse": {"url": "http://localhost:8123"},
                "spool": {"enabled": false}
            }),
            scope: PluginScope::Proxy,
            proxy_id: Some("p1".into()),
            enabled: true,
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        },
    ];

    let errors = config
        .validate_plugin_references()
        .expect_err("duplicate effective api_chargeback_sink must be rejected");
    assert!(errors.iter().any(|error| {
        error.contains("at most one effective instance per proxy")
            && error.contains("charge-a")
            && error.contains("charge-b")
    }));
    assert!(
        ferrum_edge::PluginCache::new(&config).is_err(),
        "cache construction must enforce sink exclusivity too"
    );
    let duplicates = config.clone();
    config.proxies[0].plugins.pop();
    config.plugin_configs.pop();
    config.validate_plugin_references().unwrap();
    let cache = ferrum_edge::PluginCache::new(&config).expect("one sink must build with a runtime");
    assert!(
        cache.rebuild(&duplicates).is_err(),
        "reload must refuse duplicate sinks"
    );
    // A scoped sink shadows a global sink rather than multiplying its output.
    let mut global = config.plugin_configs[0].clone();
    global.id = "global-sink".into();
    global.scope = PluginScope::Global;
    global.proxy_id = None;
    config.plugin_configs.push(global);
    config.validate_plugin_references().unwrap();
    cache
        .rebuild(&config)
        .expect("scoped override must remain valid");
}

#[test]
fn api_chargeback_rejects_conflicting_shared_tunables_in_plugin_references() {
    let mut config = empty_config();
    let mut p1 = make_proxy("p1", "/api");
    p1.plugins = vec![PluginAssociation {
        plugin_config_id: "charge-a".into(),
    }];
    let mut p2 = make_proxy("p2", "/web");
    p2.plugins = vec![PluginAssociation {
        plugin_config_id: "charge-b".into(),
    }];
    config.proxies = vec![p1, p2];
    config.plugin_configs = vec![
        PluginConfig {
            labels: Default::default(),
            id: "charge-a".into(),
            namespace: ferrum_edge::config::types::default_namespace(),
            plugin_name: "api_chargeback".into(),
            config: serde_json::json!({
                "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}],
                "render_cache_ttl_seconds": 5,
                "cleanup_interval_seconds": 0
            }),
            scope: PluginScope::Proxy,
            proxy_id: Some("p1".into()),
            enabled: true,
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        },
        PluginConfig {
            labels: Default::default(),
            id: "charge-b".into(),
            namespace: ferrum_edge::config::types::default_namespace(),
            plugin_name: "api_chargeback".into(),
            config: serde_json::json!({
                "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}],
                "render_cache_ttl_seconds": 60,
                "cleanup_interval_seconds": 0
            }),
            scope: PluginScope::Proxy,
            proxy_id: Some("p2".into()),
            enabled: true,
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        },
    ];

    let errors = config
        .validate_plugin_references()
        .expect_err("disagreeing shared tunables must be rejected");
    assert!(errors.iter().any(|error| {
        error.contains("shared render/cleanup tunables must match")
            && error.contains("charge-a")
            && error.contains("charge-b")
    }));
}

#[test]
fn admin_admitted_plugin_scope_implies_runtime_reference_admit() {
    // Invariant guarding the whole functional CRUD matrix: for the proxy_group
    // scope the matrix assigns to every plugin, if the admin write path admits a
    // plugin config, the runtime rejecting contract must admit it too. This is
    // the per-plugin form of "admin-accept implies fullload-accept" and would
    // catch any future single-resource plugin-scope rule that lands in
    // `validate_plugin_references` but not in `validate_fields`.
    for plugin_name in ferrum_edge::plugins::available_plugins() {
        let pc = PluginConfig {
            labels: Default::default(),
            id: format!("pc-{plugin_name}"),
            namespace: ferrum_edge::config::types::default_namespace(),
            plugin_name: plugin_name.to_string(),
            // Field/reference validation does not schema-check `config`; an empty
            // object exercises the scope/reference contract without per-plugin
            // fixtures.
            config: serde_json::json!({}),
            scope: PluginScope::ProxyGroup,
            proxy_id: None,
            enabled: true,
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        };

        if pc.validate_fields().is_err() {
            // Admin rejects this shape (e.g. transaction_log_schema at
            // proxy_group scope after the #2158 fix); the implication holds
            // vacuously, and the runtime is free to reject it too.
            continue;
        }

        let mut config = empty_config();
        config.plugin_configs = vec![pc];
        assert!(
            config.validate_plugin_references().is_ok(),
            "plugin '{plugin_name}' is admitted by the admin write path at proxy_group scope but \
             rejected by the runtime rejecting contract — this admit/reject skew wedges the DB \
             poll loop (issue #2158)"
        );
    }
}

// ── request_deduplication / mcp_gateway replay-provenance composition ────────
//
// A `request_deduplication` hit serves a *finalized* representation whose
// presentation transforms are deliberately skipped. `mcp_gateway`'s public
// URI/name rewrite is resolved against a per-session catalog re-listed from
// upstream on a discovery TTL, so nothing computed from configuration can prove
// a stored replay still matches the live mapping. Admission refuses the pair
// rather than replaying under an unprovable policy.

fn dedup_plugin_config(id: &str, scope: PluginScope, proxy_id: Option<&str>) -> PluginConfig {
    PluginConfig {
        labels: Default::default(),
        id: id.into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "request_deduplication".into(),
        config: serde_json::json!({}),
        scope,
        proxy_id: proxy_id.map(str::to_string),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

fn mcp_gateway_plugin_config(id: &str, scope: PluginScope, proxy_id: Option<&str>) -> PluginConfig {
    PluginConfig {
        labels: Default::default(),
        id: id.into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "mcp_gateway".into(),
        config: serde_json::json!({
            "enabled": true,
            "mode": "aggregate_router",
            "endpoint": {"path": "/mcp", "protocol_versions": ["2025-11-25"]},
            "servers": {
                "github": {
                    "upstream_url": "http://mcp-alpha:8080",
                    "namespace": "github",
                    "enabled": true,
                }
            },
        }),
        scope,
        proxy_id: proxy_id.map(str::to_string),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

fn associate(proxy: &mut Proxy, plugin_config_ids: &[&str]) {
    proxy.plugins = plugin_config_ids
        .iter()
        .map(|id| PluginAssociation {
            plugin_config_id: (*id).to_string(),
        })
        .collect();
}

#[test]
fn dedup_and_mcp_gateway_on_one_proxy_are_rejected() {
    let mut config = empty_config();
    config.plugin_configs = vec![
        dedup_plugin_config("dedup1", PluginScope::Proxy, Some("p1")),
        mcp_gateway_plugin_config("mcp1", PluginScope::Proxy, Some("p1")),
    ];
    let mut proxy = make_proxy("p1", "/api");
    associate(&mut proxy, &["dedup1", "mcp1"]);
    config.proxies = vec![proxy];

    let errs = config
        .validate_plugin_references()
        .expect_err("dedup + mcp_gateway on one proxy must be refused");
    let joined = errs.join("; ");
    assert!(
        joined.contains("request_deduplication cannot be composed with `mcp_gateway`"),
        "unexpected errors: {joined}"
    );
    // Operators need both offending ids to act on the error.
    assert!(
        joined.contains("dedup1") && joined.contains("mcp1"),
        "{joined}"
    );
    assert!(joined.contains("p1"), "{joined}");
}

#[test]
fn dedup_and_a_global_mcp_gateway_are_rejected() {
    // The global instance is effective on every proxy that has no local
    // `mcp_gateway`, so it composes with a proxy-scoped dedup just the same.
    let mut config = empty_config();
    config.plugin_configs = vec![
        dedup_plugin_config("dedup1", PluginScope::Proxy, Some("p1")),
        mcp_gateway_plugin_config("mcp-global", PluginScope::Global, None),
    ];
    let mut proxy = make_proxy("p1", "/api");
    associate(&mut proxy, &["dedup1"]);
    config.proxies = vec![proxy];

    let errs = config
        .validate_plugin_references()
        .expect_err("a global mcp_gateway still composes with a proxy-scoped dedup");
    assert!(
        errs.iter()
            .any(|e| e.contains("request_deduplication cannot be composed with `mcp_gateway`")),
        "unexpected errors: {errs:?}"
    );
}

#[test]
fn a_disabled_mcp_gateway_does_not_block_dedup() {
    let mut config = empty_config();
    let mut mcp = mcp_gateway_plugin_config("mcp1", PluginScope::Proxy, Some("p1"));
    mcp.enabled = false;
    config.plugin_configs = vec![
        dedup_plugin_config("dedup1", PluginScope::Proxy, Some("p1")),
        mcp,
    ];
    let mut proxy = make_proxy("p1", "/api");
    associate(&mut proxy, &["dedup1", "mcp1"]);
    config.proxies = vec![proxy];

    assert!(
        config.validate_plugin_references().is_ok(),
        "a disabled mcp_gateway applies no rewrite and must not block deduplication"
    );
}

#[test]
fn an_internally_disabled_mcp_gateway_does_not_block_dedup() {
    let mut config = empty_config();
    let mut mcp = mcp_gateway_plugin_config("mcp1", PluginScope::Proxy, Some("p1"));
    mcp.config["enabled"] = serde_json::Value::Bool(false);
    config.plugin_configs = vec![
        dedup_plugin_config("dedup1", PluginScope::Proxy, Some("p1")),
        mcp,
    ];
    let mut proxy = make_proxy("p1", "/api");
    associate(&mut proxy, &["dedup1", "mcp1"]);
    config.proxies = vec![proxy];

    assert!(
        config.validate_plugin_references().is_ok(),
        "an internally disabled mcp_gateway applies no rewrite and must not block deduplication"
    );
}

fn mcp_gateway_at(id: &str, proxy_id: &str, path: &str) -> PluginConfig {
    let mut plugin = mcp_gateway_plugin_config(id, PluginScope::Proxy, Some(proxy_id));
    plugin.config["endpoint"]["path"] = serde_json::Value::String(path.to_string());
    plugin
}

// An MCP endpoint reserves its whole slash-delimited subtree and answers 404
// inside it, so a second gateway nested under the first can never be reached.
// No single instance can see that, which is why it is decided over the merged
// configuration.

#[test]
fn nesting_mcp_gateway_endpoint_scopes_on_one_proxy_are_rejected() {
    for (first, second) in [
        ("/mcp", "/mcp/v2"),
        ("/mcp/v2", "/mcp"),
        ("/mcp", "/mcp"),
        ("/mcp/", "/mcp"),
        ("/mcp", "/MCP"),
        ("/mcp/", "/Mcp/v2"),
    ] {
        let mut config = empty_config();
        config.plugin_configs = vec![
            mcp_gateway_at("mcp-a", "p1", first),
            mcp_gateway_at("mcp-b", "p1", second),
        ];
        let mut proxy = make_proxy("p1", "/api");
        associate(&mut proxy, &["mcp-a", "mcp-b"]);
        config.proxies = vec![proxy];

        let Err(errs) = config.validate_plugin_references() else {
            panic!("{first} + {second} must be refused");
        };
        let joined = errs.join("; ");
        assert!(joined.contains("nesting"), "{joined}");
        // Operators need both offending ids and the proxy to act on the error.
        assert!(
            joined.contains("mcp-a") && joined.contains("mcp-b") && joined.contains("p1"),
            "{joined}"
        );
    }
}

#[test]
fn disjoint_mcp_gateway_endpoint_scopes_on_one_proxy_are_admitted() {
    // `/mcpx` is a sibling, not a descendant, and nothing about `/tools`
    // overlaps `/mcp`: both are reachable in every ordering.
    for (first, second) in [("/mcp", "/tools"), ("/mcp", "/mcpx")] {
        let mut config = empty_config();
        config.plugin_configs = vec![
            mcp_gateway_at("mcp-a", "p1", first),
            mcp_gateway_at("mcp-b", "p1", second),
        ];
        let mut proxy = make_proxy("p1", "/api");
        associate(&mut proxy, &["mcp-a", "mcp-b"]);
        config.proxies = vec![proxy];

        assert!(
            config.validate_plugin_references().is_ok(),
            "{first} + {second} reserve disjoint subtrees"
        );
    }
}

#[test]
fn a_disabled_nested_mcp_gateway_does_not_conflict() {
    // Both switches matter: an outer-disabled instance is never constructed,
    // and an inner-disabled one returns Continue for every request, so
    // neither can pre-empt the sibling that actually serves the endpoint.
    for disable_outer in [true, false] {
        let mut config = empty_config();
        let mut nested = mcp_gateway_at("mcp-b", "p1", "/mcp/v2");
        if disable_outer {
            nested.enabled = false;
        } else {
            nested.config["enabled"] = serde_json::Value::Bool(false);
        }
        config.plugin_configs = vec![mcp_gateway_at("mcp-a", "p1", "/mcp"), nested];
        let mut proxy = make_proxy("p1", "/api");
        associate(&mut proxy, &["mcp-a", "mcp-b"]);
        config.proxies = vec![proxy];

        assert!(
            config.validate_plugin_references().is_ok(),
            "a disabled nested gateway reserves nothing (outer disabled: {disable_outer})"
        );
    }
}

#[test]
fn nesting_mcp_gateway_endpoint_scopes_on_separate_proxies_are_admitted() {
    let mut config = empty_config();
    config.plugin_configs = vec![
        mcp_gateway_at("mcp-a", "p1", "/mcp"),
        mcp_gateway_at("mcp-b", "p2", "/mcp/v2"),
    ];
    let mut first = make_proxy("p1", "/api");
    associate(&mut first, &["mcp-a"]);
    let mut second = make_proxy("p2", "/other");
    associate(&mut second, &["mcp-b"]);
    config.proxies = vec![first, second];

    assert!(
        config.validate_plugin_references().is_ok(),
        "each proxy resolves its own endpoint scope"
    );
}

#[test]
fn dedup_and_mcp_gateway_on_separate_proxies_are_admitted() {
    // The documented remedy: keep both behaviors by splitting them across
    // proxies, where no replay is ever served under the MCP mapping.
    let mut config = empty_config();
    config.plugin_configs = vec![
        dedup_plugin_config("dedup1", PluginScope::Proxy, Some("p1")),
        mcp_gateway_plugin_config("mcp1", PluginScope::Proxy, Some("p2")),
    ];
    let mut dedup_proxy = make_proxy("p1", "/api");
    associate(&mut dedup_proxy, &["dedup1"]);
    let mut mcp_proxy = make_proxy("p2", "/mcp");
    associate(&mut mcp_proxy, &["mcp1"]);
    config.proxies = vec![dedup_proxy, mcp_proxy];

    assert!(
        config.validate_plugin_references().is_ok(),
        "the two plugins on separate proxies never compose and must be admitted"
    );
}

#[test]
fn a_proxy_local_mcp_gateway_shadowing_a_global_one_is_still_rejected() {
    // Scope resolution must mirror the runtime merge: the local instance
    // replaces the global for this proxy, and it is still effective.
    let mut config = empty_config();
    config.plugin_configs = vec![
        dedup_plugin_config("dedup1", PluginScope::Proxy, Some("p1")),
        mcp_gateway_plugin_config("mcp-global", PluginScope::Global, None),
        mcp_gateway_plugin_config("mcp-local", PluginScope::Proxy, Some("p1")),
    ];
    let mut proxy = make_proxy("p1", "/api");
    associate(&mut proxy, &["dedup1", "mcp-local"]);
    config.proxies = vec![proxy];

    let errs = config
        .validate_plugin_references()
        .expect_err("a proxy-local mcp_gateway is effective and must be refused");
    let joined = errs.join("; ");
    assert!(
        joined.contains("mcp-local"),
        "the effective local instance must be named: {joined}"
    );
    assert!(
        !joined.contains("mcp-global"),
        "the shadowed global instance is not effective on this proxy: {joined}"
    );
}

#[test]
fn a_global_mcp_gateway_in_another_namespace_blocks_dedup() {
    // Globals are gateway-wide at runtime. Namespace qualification controls
    // scoped associations and identity, not global applicability.
    let mut config = empty_config();
    let mut dedup = dedup_plugin_config("dedup1", PluginScope::Proxy, Some("p1"));
    dedup.namespace = "tenant-a".to_string();
    let mut mcp = mcp_gateway_plugin_config("mcp-global", PluginScope::Global, None);
    mcp.namespace = "tenant-b".to_string();
    config.plugin_configs = vec![dedup, mcp];
    let mut proxy = make_proxy("p1", "/api");
    proxy.namespace = "tenant-a".to_string();
    associate(&mut proxy, &["dedup1"]);
    config.proxies = vec![proxy];

    let errors = config
        .validate_plugin_references()
        .expect_err("a foreign-namespace global mcp_gateway still runs on this proxy");
    assert!(
        errors.iter().any(|error| {
            error.contains("request_deduplication cannot be composed with `mcp_gateway`")
                && error.contains("p1")
        }),
        "the gateway-wide composition conflict must be reported: {errors:?}"
    );
}

#[test]
fn an_internally_disabled_local_mcp_gateway_shadows_an_enabled_global_one() {
    // The runtime decides shadowing on the outer `enabled` flag alone: the
    // local instance is constructed and replaces the global for this proxy even
    // though its inner switch is off. Resolving the effective set before asking
    // which members are active is what keeps this composition admitted.
    let mut config = empty_config();
    let mut local = mcp_gateway_plugin_config("mcp-local", PluginScope::Proxy, Some("p1"));
    local.config["enabled"] = serde_json::Value::Bool(false);
    config.plugin_configs = vec![
        dedup_plugin_config("dedup1", PluginScope::Proxy, Some("p1")),
        mcp_gateway_plugin_config("mcp-global", PluginScope::Global, None),
        local,
    ];
    let mut proxy = make_proxy("p1", "/api");
    associate(&mut proxy, &["dedup1", "mcp-local"]);
    config.proxies = vec![proxy];

    assert!(
        config.validate_plugin_references().is_ok(),
        "the effective mcp_gateway on this proxy is the internally disabled local instance, \
         which applies no rewrite"
    );
}

// ── request_deduplication / a2a_gateway CONDITIONAL composition ──────────────
//
// Unlike `mcp_gateway`, `a2a_gateway` is not dynamic by name. With
// `discovery.public_base_url` configured, its Agent Card rewrite is a pure
// function of configuration and enrolls a static replay digest. Only the
// request-derived mode — no configured base plus
// `discovery.trust_forwarded_headers` — is unprovable, because the rewritten
// origin then depends on forwarded headers and on whether the connection itself
// is secure, and the deduplication fingerprint binds neither. Admission
// must therefore refuse per instance, never by name.

fn a2a_gateway_plugin_config(
    id: &str,
    scope: PluginScope,
    proxy_id: Option<&str>,
    discovery: serde_json::Value,
) -> PluginConfig {
    PluginConfig {
        labels: Default::default(),
        id: id.into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "a2a_gateway".into(),
        config: serde_json::json!({
            "endpoint": {"path": "/a2a", "protocol_versions": ["0.3.0"]},
            "discovery": discovery,
        }),
        scope,
        proxy_id: proxy_id.map(str::to_string),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

/// One proxy, dedup plus a forwarded-derived `a2a_gateway`: refused, naming both
/// instances and the actionable remedy.
#[test]
fn dedup_and_request_derived_a2a_gateway_are_rejected() {
    let mut config = empty_config();
    config.plugin_configs = vec![
        dedup_plugin_config("dedup1", PluginScope::Proxy, Some("p1")),
        a2a_gateway_plugin_config(
            "a2a1",
            PluginScope::Proxy,
            Some("p1"),
            serde_json::json!({
                "trust_forwarded_headers": true,
                "allowed_public_origins": ["https://agents.example.com"]
            }),
        ),
    ];
    let mut proxy = make_proxy("p1", "/api");
    associate(&mut proxy, &["dedup1", "a2a1"]);
    config.proxies = vec![proxy];

    let errs = config
        .validate_plugin_references()
        .expect_err("dedup + a request-derived a2a_gateway must be refused");
    let joined = errs.join("; ");
    assert!(
        joined.contains("request_deduplication cannot be composed with `a2a_gateway`"),
        "unexpected errors: {joined}"
    );
    assert!(
        joined.contains("derives its public base from the request"),
        "the error must name the configuration that is actually unprovable: {joined}"
    );
    assert!(
        joined.contains("Set `discovery.public_base_url`"),
        "the error must name the remedy: {joined}"
    );
    assert!(
        joined.contains("dedup1") && joined.contains("a2a1") && joined.contains("p1"),
        "{joined}"
    );
}

/// A global forwarded-derived instance is effective on every proxy without a
/// local one, exactly like the `mcp_gateway` case.
#[test]
fn dedup_and_a_global_request_derived_a2a_gateway_are_rejected() {
    let mut config = empty_config();
    config.plugin_configs = vec![
        dedup_plugin_config("dedup1", PluginScope::Proxy, Some("p1")),
        a2a_gateway_plugin_config(
            "a2a-global",
            PluginScope::Global,
            None,
            serde_json::json!({
                "trust_forwarded_headers": true,
                "allowed_public_origins": ["https://agents.example.com"]
            }),
        ),
    ];
    let mut proxy = make_proxy("p1", "/api");
    associate(&mut proxy, &["dedup1"]);
    config.proxies = vec![proxy];

    let errs = config
        .validate_plugin_references()
        .expect_err("a global request-derived a2a_gateway still composes with a scoped dedup");
    assert!(
        errs.iter()
            .any(|e| e.contains("request_deduplication cannot be composed with `a2a_gateway`")),
        "unexpected errors: {errs:?}"
    );
}

/// The load-bearing negative: a configured public base is provable, enrolls a
/// static digest, and must keep composing. Refusing `a2a_gateway` by name would
/// break every ordinary deployment.
#[test]
fn dedup_and_a_configured_public_base_a2a_gateway_are_admitted() {
    for discovery in [
        serde_json::json!({"public_base_url": "https://agents.example.com"}),
        // A configured base wins over forwarded headers, so trusting them
        // alongside it is still provable.
        serde_json::json!({
            "public_base_url": "https://agents.example.com",
            "trust_forwarded_headers": true,
            "allowed_public_origins": ["https://agents.example.com"],
        }),
        // Explicit passthrough needs no public base.
        serde_json::json!({"rewrite_agent_card_urls": false}),
        // Nothing is rewritten.
        serde_json::json!({
            "rewrite_agent_card_urls": false,
            "trust_forwarded_headers": true,
            "allowed_public_origins": ["https://agents.example.com"],
        }),
    ] {
        let mut config = empty_config();
        config.plugin_configs = vec![
            dedup_plugin_config("dedup1", PluginScope::Proxy, Some("p1")),
            a2a_gateway_plugin_config("a2a1", PluginScope::Proxy, Some("p1"), discovery.clone()),
        ];
        let mut proxy = make_proxy("p1", "/api");
        associate(&mut proxy, &["dedup1", "a2a1"]);
        config.proxies = vec![proxy];

        assert!(
            config.validate_plugin_references().is_ok(),
            "a provable a2a_gateway ({discovery}) must compose with deduplication"
        );
    }
}

#[test]
fn a_disabled_request_derived_a2a_gateway_does_not_block_dedup() {
    for disable in ["outer", "inner"] {
        let mut config = empty_config();
        let mut a2a = a2a_gateway_plugin_config(
            "a2a1",
            PluginScope::Proxy,
            Some("p1"),
            serde_json::json!({
                "trust_forwarded_headers": true,
                "allowed_public_origins": ["https://agents.example.com"]
            }),
        );
        if disable == "outer" {
            a2a.enabled = false;
        } else {
            a2a.config["enabled"] = serde_json::Value::Bool(false);
        }
        config.plugin_configs = vec![
            dedup_plugin_config("dedup1", PluginScope::Proxy, Some("p1")),
            a2a,
        ];
        let mut proxy = make_proxy("p1", "/api");
        associate(&mut proxy, &["dedup1", "a2a1"]);
        config.proxies = vec![proxy];

        assert!(
            config.validate_plugin_references().is_ok(),
            "an {disable}-disabled a2a_gateway rewrites nothing and must not block deduplication"
        );
    }
}

/// Scope resolution mirrors the runtime merge here too: a provable local
/// instance shadows a forwarded-derived global one, and the pair is admitted.
#[test]
fn a_provable_local_a2a_gateway_shadows_a_request_derived_global_one() {
    let mut config = empty_config();
    config.plugin_configs = vec![
        dedup_plugin_config("dedup1", PluginScope::Proxy, Some("p1")),
        a2a_gateway_plugin_config(
            "a2a-global",
            PluginScope::Global,
            None,
            serde_json::json!({
                "trust_forwarded_headers": true,
                "allowed_public_origins": ["https://agents.example.com"]
            }),
        ),
        a2a_gateway_plugin_config(
            "a2a-local",
            PluginScope::Proxy,
            Some("p1"),
            serde_json::json!({"public_base_url": "https://agents.example.com"}),
        ),
    ];
    let mut proxy = make_proxy("p1", "/api");
    associate(&mut proxy, &["dedup1", "a2a-local"]);
    config.proxies = vec![proxy];

    assert!(
        config.validate_plugin_references().is_ok(),
        "the effective a2a_gateway on this proxy is the configured-public-base local instance"
    );
}

/// Issue #6057: composition validators resolve a proxy's global fallback from
/// this index instead of rescanning every plugin config per proxy.
#[test]
fn enabled_global_plugin_configs_are_grouped_by_name_in_config_order() {
    let plugin = |id: &str, name: &str, scope: &str, enabled: bool| -> PluginConfig {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "plugin_name": name,
            "scope": scope,
            "proxy_id": if scope == "proxy" { Some("p1") } else { None },
            "enabled": enabled,
            "config": {},
        }))
        .unwrap()
    };
    let mut config = empty_config();
    config.plugin_configs = vec![
        plugin("dedup-b", "request_deduplication", "global", true),
        plugin("cors", "cors", "global", true),
        plugin("dedup-off", "request_deduplication", "global", false),
        plugin("dedup-local", "request_deduplication", "proxy", true),
        plugin("dedup-a", "request_deduplication", "global", true),
    ];
    let globals = config.enabled_global_plugin_configs_by_name();
    let ids = |name: &str| -> Vec<&str> {
        globals
            .get(name)
            .map(|plugins| plugins.iter().map(|plugin| plugin.id.as_str()).collect())
            .unwrap_or_default()
    };
    assert_eq!(ids("request_deduplication"), ["dedup-b", "dedup-a"]);
    assert_eq!(ids("cors"), ["cors"]);
    assert!(ids("soap_ws_security").is_empty());
}

// ---- Indexed route-conflict validation (issue #8264) ----

/// The same-path overlap rule, stated directly.
fn reference_path_overlap(a: &[String], b: &[String]) -> bool {
    a.is_empty()
        || b.is_empty()
        || a.iter().any(|host_a| {
            b.iter().any(|host_b| {
                host_a == host_b
                    || (host_a.starts_with("*.") == host_b.starts_with("*.")
                        && (wildcard_matches(host_a, host_b) || wildcard_matches(host_b, host_a)))
            })
        })
}

/// The diagnostics a scan of every pair of one bucket produces, in order.
fn reference_route_conflicts(proxies: &[Proxy]) -> Vec<String> {
    let mut errors = Vec::new();
    for (i, a) in proxies.iter().enumerate() {
        for b in &proxies[i + 1..] {
            match a.listen_path.as_deref() {
                Some(path) if reference_path_overlap(&a.hosts, &b.hosts) => {
                    errors.push(if a.hosts.is_empty() && b.hosts.is_empty() {
                        format!(
                            "Duplicate `listen_path` {:?} found in proxy {:?} (conflicts with {:?})",
                            path, b.id, a.id
                        )
                    } else {
                        format!(
                            "Overlapping host+listen_path for {:?} in proxy {:?} (conflicts with \
                             {:?})",
                            path, b.id, a.id
                        )
                    });
                }
                None if hosts_overlap(&a.hosts, &b.hosts) => errors.push(format!(
                    "Overlapping host-only proxies {:?} and {:?} — each host can route to at most \
                     one host-only proxy",
                    b.id, a.id
                )),
                _ => {}
            }
        }
    }
    errors
}

#[test]
fn route_conflict_index_reports_the_same_conflicts_as_a_full_pair_scan() {
    // Includes mixed case and malformed entries: validation runs on whatever
    // it is given, and comparison is byte for byte.
    const HOSTS: &[&str] = &[
        "a.example.com",
        "b.example.com",
        "A.example.com",
        "x.a.example.com",
        "y.x.a.example.com",
        "example.com",
        "other.test",
        "sub.other.test",
        "localhost",
        "notexample.com",
        "*.example.com",
        "*.Example.com",
        "*.a.example.com",
        "*.x.a.example.com",
        "*.com",
        "*.test",
        "*.unrelated.org",
        "*.",
        "trailing.",
        ".com",
        ".example.com",
        "a..com",
        "",
    ];
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = |bound: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % bound as u64) as usize
    };
    // Past the length limit and with a dot in every other byte, alone and
    // under or over the short names.
    let oversized: Vec<String> = ["example.com", "other.test", "unrelated.org"]
        .iter()
        .flat_map(|base| {
            let long = format!("{}{base}", "a.".repeat(200));
            [format!("*.{long}"), format!("b.{long}"), long]
        })
        .collect();
    let mut conflicts = 0;
    let mut clean = 0;
    let mut indexed = 0;
    for round in 0..600 {
        // Small buckets with many wildcard lengths are scanned; large ones and
        // those that draw few distinct names are indexed.
        let group_size = if round % 3 == 0 {
            48 + next(16)
        } else {
            2 + next(12)
        };
        let host_only = round % 2 == 0;
        let with_oversized = round % 5 == 0;
        let first_name = next(HOSTS.len());
        let names = if round % 4 < 2 { HOSTS.len() } else { 6 };
        let steps_before = route_conflict_index_steps_for_test();
        let proxies: Vec<Proxy> = (0..group_size)
            .map(|index| {
                // Mostly short lists; one round in ten also has a long list,
                // which takes the set-based branch of the path predicate.
                let host_count = match next(20) {
                    0 if group_size < 20 => 0,
                    1 if round % 10 < 2 => 12,
                    n => 1 + n % 3,
                };
                let hosts = (0..host_count)
                    .map(|_| {
                        if with_oversized && next(12) == 0 {
                            oversized[next(oversized.len())].as_str()
                        } else {
                            HOSTS[(first_name + next(names)) % HOSTS.len()]
                        }
                    })
                    .collect();
                let mut proxy = make_proxy_with_hosts(&format!("p{index}"), "/", hosts);
                if host_only {
                    proxy.listen_path = None;
                }
                proxy
            })
            .collect();
        let expected = reference_route_conflicts(&proxies);
        let mut config = empty_config();
        config.proxies = proxies;
        let actual = config
            .validate_unique_listen_paths()
            .err()
            .unwrap_or_default();
        assert_eq!(actual, expected, "round {round}: {:?}", {
            config.proxies.iter().map(|p| &p.hosts).collect::<Vec<_>>()
        });
        if route_conflict_index_steps_for_test() > steps_before {
            indexed += 1;
        }
        if expected.is_empty() {
            clean += 1;
        } else {
            conflicts += 1;
        }
    }
    assert!(conflicts > 0 && clean > 0, "{conflicts} / {clean}");
    assert!(indexed > 200, "{indexed}");
}

#[test]
fn route_conflict_validation_does_not_compare_distinct_hosts_pairwise() {
    for host_only in [false, true] {
        let mut config = empty_config();
        config.proxies = (0..1_000)
            .map(|index| {
                let host = format!("h{index}.example.com");
                let mut proxy =
                    make_proxy_with_hosts(&format!("p{index}"), "/", vec![host.as_str()]);
                if host_only {
                    proxy.listen_path = None;
                }
                proxy
            })
            .collect();
        let before = route_conflict_pair_checks_for_test();
        assert!(config.validate_unique_listen_paths().is_ok());
        assert_eq!(
            route_conflict_pair_checks_for_test() - before,
            0,
            "distinct exact hosts must propose no pair (host_only={host_only})"
        );

        // One duplicate costs one pair, reported once although two hosts match.
        config.proxies[10].hosts = vec!["dup-a.test".to_string(), "dup-b.test".to_string()];
        config.proxies[900].hosts = config.proxies[10].hosts.clone();
        let before = route_conflict_pair_checks_for_test();
        let errors = config
            .validate_unique_listen_paths()
            .expect_err("duplicate hosts conflict");
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(route_conflict_pair_checks_for_test() - before, 1);
    }
}

/// Validate `proxies` as one bucket and return the number of conflicts, the
/// pairs examined and the index work done.
fn route_conflict_work(host_only: bool, hosts: Vec<Vec<String>>) -> (usize, u64, u64) {
    let mut config = empty_config();
    config.proxies = hosts
        .into_iter()
        .enumerate()
        .map(|(index, hosts)| {
            let mut proxy = make_proxy_with_hosts(&format!("p{index}"), "/", Vec::new());
            proxy.hosts = hosts;
            if host_only {
                proxy.listen_path = None;
            }
            proxy
        })
        .collect();
    let pairs = route_conflict_pair_checks_for_test();
    let steps = route_conflict_index_steps_for_test();
    let conflicts = config
        .validate_unique_listen_paths()
        .err()
        .map_or(0, |errors| errors.len());
    (
        conflicts,
        route_conflict_pair_checks_for_test() - pairs,
        route_conflict_index_steps_for_test() - steps,
    )
}

#[test]
fn route_conflict_index_walks_each_list_once_per_proxy() {
    const REPEATS: usize = 2_000;
    let repeated = |host: &str| vec![host.to_string(); REPEATS];
    for host_only in [false, true] {
        // The one shared entry is visited once, not once per repetition.
        let exact = vec![repeated("dup.test"), repeated("dup.test")];
        assert_eq!(route_conflict_work(host_only, exact), (1, 1, 1));

        // Enough unrelated proxies for the bucket to be indexed.
        let mut wildcard = vec![repeated("*.dup.test"), repeated("*.dup.test")];
        wildcard.extend((0..20).map(|index| vec![format!("h{index}.other.org")]));
        // `dup.test` has eight bytes and `*.dup.test` a dot before them, so
        // every repetition is hashed twice for the first two proxies.
        let (conflicts, pairs, steps) = route_conflict_work(host_only, wildcard);
        assert_eq!((conflicts, pairs), (1, 1), "host_only={host_only}");
        assert!(
            steps <= 4 * REPEATS as u64 + 100,
            "{steps} (host_only={host_only})"
        );
    }

    // Many hosts of one proxy under another proxy's wildcard.
    let mut covered = vec![
        vec!["*.wide.test".to_string()],
        (0..REPEATS).map(|n| format!("h{n}.wide.test")).collect(),
        (0..REPEATS).map(|n| format!("g{n}.wide.test")).collect(),
    ];
    covered.extend((0..20).map(|index| vec![format!("h{index}.other.org")]));
    let (conflicts, pairs, steps) = route_conflict_work(true, covered);
    // The two host lists share only the pattern, so they are not a pair.
    assert_eq!((conflicts, pairs), (2, 2));
    assert!(steps <= 4 * REPEATS as u64 + 100, "{steps}");
}

#[test]
fn route_conflict_index_does_not_hash_every_suffix_of_a_dotted_host() {
    let dotted = "a.".repeat(50_000);
    // An oversized host is not hashed: its proxy is compared with each other.
    let mut hosts = vec![
        vec![format!("{dotted}example.com")],
        vec!["*.example.com".to_string()],
        vec![format!("*.{dotted}example.com")],
    ];
    hosts.extend((0..20).map(|index| vec![format!("h{index}.other.org")]));
    let others = hosts.len() as u64 - 1;
    let (conflicts, pairs, steps) = route_conflict_work(true, hosts.clone());
    // `*.example.com` covers both long names. The long pattern covers neither
    // the long host, which equals its suffix, nor anything else.
    assert_eq!(conflicts, 2);
    // The two long proxies propose every later one, `*.example.com` only the
    // long one after it.
    assert_eq!(pairs, others + 1 + (others - 2));
    assert!(steps < 100, "{steps}");
    // On a shared path a wildcard conflicts only with a wildcard.
    let (conflicts, _, steps) = route_conflict_work(false, hosts);
    assert_eq!(conflicts, 1);
    assert!(steps < 100, "{steps}");

    // A host within the limit is hashed only at configured wildcard lengths.
    let mut hosts: Vec<Vec<String>> = (0..100)
        .map(|index| vec![format!("h{index}.{}other.org", "a.".repeat(100))])
        .collect();
    hosts.push(vec!["*.example.com".to_string()]);
    let (conflicts, pairs, steps) = route_conflict_work(true, hosts.clone());
    assert_eq!((conflicts, pairs), (0, 0));
    assert!(steps <= 2 * 101, "{steps}");

    // With too many lengths for the bucket the pairs are scanned instead.
    hosts.extend((1..=60).map(|labels| vec![format!("*.{}net", "b.".repeat(labels))]));
    let proxies = hosts.len() as u64;
    let (_, pairs, steps) = route_conflict_work(true, hosts);
    assert_eq!((pairs, steps), (proxies * (proxies - 1) / 2, 0));
}

#[test]
fn normalize_fields_projects_upstream_tls_once_and_completely() {
    // Loads and reloads no longer project a second time after normalization
    // (issue #8277), so its own projection must already be the final one.
    let mut config = empty_config();
    let mut upstream = make_upstream("u1");
    upstream.backend_tls_server_ca_cert_path = Some("/first/ca.pem".into());
    config.upstreams = vec![upstream];
    config.proxies = (0..3)
        .map(|index| {
            let mut proxy = make_proxy(&format!("p{index}"), &format!("/{index}"));
            proxy.upstream_id = Some("u1".to_string());
            proxy
        })
        .collect();

    let before = upstream_tls_projections_for_test();
    config.normalize_fields();
    assert_eq!(upstream_tls_projections_for_test() - before, 1);

    config.upstreams[0].backend_tls_server_ca_cert_path = Some("/second/ca.pem".into());
    config.normalize_fields();
    let normalized = config.proxies.clone();
    config.resolve_upstream_tls();
    assert_eq!(config.proxies, normalized);
    assert_eq!(
        config.proxies[2]
            .resolved_tls
            .server_ca_cert_path
            .as_deref(),
        Some("/second/ca.pem")
    );
}
