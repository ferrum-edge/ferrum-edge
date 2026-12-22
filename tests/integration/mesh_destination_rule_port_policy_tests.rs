use std::collections::HashMap;

use ferrum_edge::config::types::{
    DEFAULT_NAMESPACE, GatewayConfig, LoadBalancerAlgorithm, MAX_TARGET_WEIGHT, Proxy, Upstream,
    UpstreamTarget,
};
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects,
};
use ferrum_edge::health_check::HealthChecker;
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::modes::mesh::config::{
    AppProtocol, MeshConfig, MeshConsistentHash, MeshCorsUnmatchedPreflights, MeshDestinationRule,
    MeshLoadBalancer, MeshOutlierDetection, MeshSimpleLb, MeshTrafficPolicy, ServicePort,
    WorkloadPort, cors_plugin_config_from_mesh_policy,
};
use ferrum_edge::modes::mesh::{
    MeshConfigProtocol, MeshRuntimeConfig, MeshTopology,
    prepare_gateway_config_via_mesh_slice_with_fixtures,
};

use super::mesh_test_support::{service_for, workload_for};
use ferrum_edge::time_compat::UtcTimestamp;

fn runtime() -> MeshRuntimeConfig {
    MeshRuntimeConfig {
        node_id: "node-a".to_string(),
        namespace: "default".to_string(),
        cp_urls: vec!["http://127.0.0.1:1".to_string()],
        config_protocol: MeshConfigProtocol::Native,
        file_config_path: None,
        stock_xds_urls: Vec::new(),
        stock_xds_node_id: None,
        stock_xds_node_metadata: Default::default(),
        stock_xds_token_file: None,
        stock_xds_credential_policy: Default::default(),
        stock_xds_allow_plaintext: false,
        stock_xds_limits: Default::default(),
        topology: MeshTopology::Sidecar,
        stream_gateway_ref: Some("mesh".into()),
        inbound_listen_addr: "127.0.0.1:0".parse().expect("addr"),
        outbound_listen_addr: "127.0.0.1:0".parse().expect("addr"),
        hbone_listen_addr: "127.0.0.1:0".parse().expect("addr"),
        east_west_listen_port: 15443,
        egress_hbone_port: 15008,
        egress_mtls_port: 15006,
        egress_listen_addr: "0.0.0.0:15090".parse().expect("addr"),
        egress_gateway: None,
        workload_spiffe_id: None,
        waypoint_name: None,
        xds_node_cluster: "default".to_string(),
        xds_stream_channel_capacity: 32,
        xds_primary_retry_secs: 300,
        xds_connect_timeout_seconds: 10,
        trust_domain_aliases: Vec::new(),
        trusted_hbone_assertors: Vec::new(),
        unix_socket_allowed_roots: Vec::new(),
        unix_socket_allowed_uids: Vec::new(),
        workload_labels: HashMap::new(),
        workload_ports: None,
        dns_enabled: false,
        dns_listen_addr: "127.0.0.1:15053".parse().expect("addr"),
        dns_upstream_addr: "127.0.0.53:53".parse().expect("addr"),
        dns_ttl_seconds: 60,
        dns_max_concurrent_queries: 1024,
        dns_response_cache_max_entries: 4096,
        cluster_domain: "cluster.local".to_string(),
        capture_mode: ferrum_edge::capture::CaptureMode::Explicit,
        outbound_traffic_policy: ferrum_edge::modes::mesh::config::OutboundTrafficPolicy::AllowAny,
        outbound_registry_reject_status: 502,
        sidecar_enforced: false,
        sidecar_enforced_dry_run: false,
        sidecar_identity_narrowing: false,
        workload_svid_cert_path: None,
        workload_svid_key_path: None,
        workload_svid_trust_bundle_path: None,
        ca_backend: ferrum_edge::identity::ca::CaBackend::None,
        egress_stream_enabled: false,
        egress_stream_allow_plaintext: false,
        prometheus_metrics_enabled: false,
        request_auth_require_exp: true,
        locality_lb_strict: false,
    }
}

fn upstream() -> Upstream {
    let now = UtcTimestamp::now();
    Upstream {
        labels: Default::default(),
        id: "reviews-u".to_string(),
        namespace: "default".to_string(),
        name: Some("reviews".to_string()),
        targets: vec![UpstreamTarget {
            host: "reviews.default.svc.cluster.local".to_string(),
            port: 8080,
            service_port_policy_key: None,
            weight: MAX_TARGET_WEIGHT.min(1),
            tags: HashMap::new(),
            locality: None,
            path: None,
        }],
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
        created_at: now,
        updated_at: now,
        k8s_service_uid: None,
        admission_upstream_id: None,
        pending_limit_scope: None,
    }
}

fn proxy() -> Proxy {
    serde_json::from_value(serde_json::json!({
        "id": "reviews-p",
        "namespace": "default",
        "hosts": ["reviews.example.com"],
        "backend_host": "reviews.default.svc.cluster.local",
        "backend_port": 0,
        "backend_scheme": "http",
        "upstream_id": "reviews-u"
    }))
    .expect("proxy fixture")
}

fn k8s_object(kind: &str, name: &str, spec: serde_json::Value) -> K8sObject {
    K8sObject {
        api_version: "networking.istio.io/v1".to_string(),
        kind: kind.to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: String::new(),
            namespace: "default".to_string(),
            generation: None,
            labels: Default::default(),
            annotations: Default::default(),
            creation_timestamp: None,
            deletion_timestamp: None,
        },
        spec,
        status: serde_json::Value::Object(serde_json::Map::new()),
    }
}

fn k8s_options() -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        "default".to_string(),
        TrustDomain::new("cluster.local").expect("trust domain"),
    )
}

#[test]
fn destination_rule_port_level_load_balancer_projects_to_upstream_override() {
    let mut port_level_settings = HashMap::new();
    port_level_settings.insert(
        8080,
        MeshTrafficPolicy {
            load_balancer: Some(MeshLoadBalancer::Simple(MeshSimpleLb::Random)),
            ..MeshTrafficPolicy::default()
        },
    );
    let mut config = GatewayConfig {
        upstreams: vec![upstream()],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: None,
                port_level_settings,
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");
    let port_override = prepared.upstreams[0]
        .port_overrides
        .get(&8080)
        .expect("port override projected");
    assert_eq!(port_override.algorithm, Some(LoadBalancerAlgorithm::Random));
}

#[test]
fn destination_rule_max_requests_only_rule_does_not_clear_prior_locality_policy() {
    let mut translated = translate_k8s_objects(
        &[
            k8s_object(
                "DestinationRule",
                "a-locality",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "loadBalancer": {
                            "localityLbSetting": {
                                "enabled": true,
                                "distribute": [
                                    {
                                        "from": "us-west/us-west-1/a",
                                        "to": {"us-west/us-west-1/a": 100}
                                    }
                                ]
                            }
                        }
                    }
                }),
            ),
            k8s_object(
                "DestinationRule",
                "z-max-requests-only",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {
                            "http": {"maxRequestsPerConnection": 2}
                        }
                    }
                }),
            ),
        ],
        k8s_options(),
    )
    .expect("DestinationRules translate");

    let mesh = translated.config.mesh.as_ref().expect("mesh config");
    let later = mesh
        .destination_rules
        .iter()
        .find(|dr| dr.name == "z-max-requests-only")
        .expect("later DR translated");
    assert!(
        later.traffic_policy.is_none(),
        "a deferred-only later DR must not carry an empty effective traffic policy"
    );

    translated.config.upstreams.push(upstream());
    translated.config.proxies.push(proxy());
    translated.config.normalize_fields();

    let prepared =
        prepare_gateway_config_via_mesh_slice_with_fixtures(translated.config, &runtime())
            .expect("mesh config");
    let locality = prepared.upstreams[0]
        .locality_lb_setting
        .as_ref()
        .expect("earlier locality policy must survive deferred-only later DR");
    assert!(locality.enabled);
    assert_eq!(locality.distribute.len(), 1);
}

#[test]
fn destination_rule_port_level_outlier_detection_projects_to_dispatch_override() {
    let mut port_level_settings = HashMap::new();
    port_level_settings.insert(
        8080,
        MeshTrafficPolicy {
            load_balancer: Some(MeshLoadBalancer::Simple(MeshSimpleLb::Random)),
            outlier_detection: Some(MeshOutlierDetection {
                consecutive_errors: Some(5),
                interval_seconds: Some(11),
                base_ejection_seconds: Some(17),
                max_ejection_percent: Some(50),
                ..Default::default()
            }),
            ..MeshTrafficPolicy::default()
        },
    );
    let mut config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![upstream()],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: None,
                port_level_settings,
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");
    let upstream_override = prepared.upstreams[0]
        .port_overrides
        .get(&8080)
        .expect("upstream port override projected");
    assert_eq!(
        upstream_override.algorithm,
        Some(LoadBalancerAlgorithm::Random)
    );
    let upstream_passive = upstream_override
        .passive_health_check
        .as_ref()
        .expect("upstream passive health projected");
    assert_eq!(upstream_passive.unhealthy_threshold, 5);
    assert_eq!(upstream_passive.unhealthy_window_seconds, 11);
    assert_eq!(upstream_passive.healthy_after_seconds, 17);
    assert_eq!(upstream_passive.max_ejection_percent, Some(50));

    let dispatch_override = prepared.proxies[0]
        .dispatch_port_overrides
        .as_ref()
        .and_then(|overrides| overrides.get(&8080))
        .expect("proxy dispatch port override projected");
    assert_eq!(
        dispatch_override.algorithm,
        Some(LoadBalancerAlgorithm::Random)
    );
    let dispatch_passive = dispatch_override
        .passive_health_check
        .as_ref()
        .expect("dispatch passive health projected");
    assert_eq!(dispatch_passive.unhealthy_threshold, 5);
    assert_eq!(dispatch_passive.unhealthy_window_seconds, 11);
    assert_eq!(dispatch_passive.healthy_after_seconds, 17);
    assert_eq!(dispatch_passive.max_ejection_percent, Some(50));
}

#[test]
fn destination_rule_empty_outlier_detection_applies_istio_defaults_at_overlay_time() {
    let mut config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![upstream()],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: Some(MeshTrafficPolicy {
                    outlier_detection: Some(MeshOutlierDetection {
                        consecutive_errors: None,
                        interval_seconds: None,
                        base_ejection_seconds: None,
                        max_ejection_percent: None,
                        ..Default::default()
                    }),
                    ..MeshTrafficPolicy::default()
                }),
                port_level_settings: HashMap::new(),
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");
    let passive = prepared.upstreams[0]
        .health_checks
        .as_ref()
        .and_then(|health| health.passive.as_ref())
        .expect("top-level outlierDetection must project passive health");
    assert!(passive.consecutive_error_mode);
    assert_eq!(passive.unhealthy_threshold, 5);
    assert_eq!(passive.max_ejection_percent, Some(10));
}

#[test]
fn partial_port_outlier_overlay_inherits_explicit_top_level_fields() {
    let mut port_level_settings = HashMap::new();
    port_level_settings.insert(
        8080,
        MeshTrafficPolicy {
            outlier_detection: Some(MeshOutlierDetection {
                consecutive_errors: None,
                interval_seconds: Some(5),
                base_ejection_seconds: None,
                max_ejection_percent: None,
                ..Default::default()
            }),
            ..MeshTrafficPolicy::default()
        },
    );
    let mut config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![upstream()],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: Some(MeshTrafficPolicy {
                    outlier_detection: Some(MeshOutlierDetection {
                        consecutive_errors: Some(20),
                        interval_seconds: Some(10),
                        base_ejection_seconds: Some(30),
                        max_ejection_percent: Some(100),
                        ..Default::default()
                    }),
                    ..MeshTrafficPolicy::default()
                }),
                port_level_settings,
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");
    let passive = prepared.upstreams[0]
        .port_overrides
        .get(&8080)
        .and_then(|slot| slot.passive_health_check.as_ref())
        .expect("port outlierDetection must project passive health");
    assert_eq!(passive.unhealthy_threshold, 20);
    assert_eq!(passive.unhealthy_window_seconds, 5);
    assert_eq!(passive.healthy_after_seconds, 30);
    assert_eq!(passive.max_ejection_percent, Some(100));
}

#[test]
fn partial_subset_and_port_outlier_overlays_share_field_level_precedence() {
    use ferrum_edge::modes::mesh::config::MeshSubset;

    let mut selected_proxy = proxy();
    selected_proxy.upstream_subset = Some("v1".to_string());
    let mut selected_upstream = upstream();
    selected_upstream.targets[0]
        .tags
        .insert("version".to_string(), "v1".to_string());
    let mut port_level_settings = HashMap::new();
    port_level_settings.insert(
        8080,
        MeshTrafficPolicy {
            outlier_detection: Some(MeshOutlierDetection {
                consecutive_errors: Some(7),
                interval_seconds: None,
                base_ejection_seconds: Some(45),
                max_ejection_percent: None,
                ..Default::default()
            }),
            ..MeshTrafficPolicy::default()
        },
    );
    let mut config = GatewayConfig {
        proxies: vec![selected_proxy],
        upstreams: vec![selected_upstream],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: Some(MeshTrafficPolicy {
                    outlier_detection: Some(MeshOutlierDetection {
                        consecutive_errors: Some(20),
                        interval_seconds: Some(10),
                        base_ejection_seconds: Some(30),
                        max_ejection_percent: Some(100),
                        ..Default::default()
                    }),
                    ..MeshTrafficPolicy::default()
                }),
                port_level_settings,
                subsets: vec![MeshSubset {
                    name: "v1".to_string(),
                    labels: HashMap::from([("version".to_string(), "v1".to_string())]),
                    traffic_policy: Some(MeshTrafficPolicy {
                        outlier_detection: Some(MeshOutlierDetection {
                            consecutive_errors: None,
                            interval_seconds: Some(15),
                            base_ejection_seconds: None,
                            max_ejection_percent: Some(80),
                            ..Default::default()
                        }),
                        ..MeshTrafficPolicy::default()
                    }),
                }],
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let mut prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");
    let subset_passive = prepared.upstreams[0]
        .resolved_subset_tls
        .get("v1")
        .and_then(|resolved| resolved.passive_health_check.as_ref())
        .expect("subset outlierDetection must project passive health");
    assert_eq!(subset_passive.unhealthy_threshold, 20);
    assert_eq!(subset_passive.unhealthy_window_seconds, 15);
    assert_eq!(subset_passive.healthy_after_seconds, 30);
    assert_eq!(subset_passive.max_ejection_percent, Some(80));

    let port_passive = prepared.proxies[0]
        .dispatch_port_overrides
        .as_ref()
        .and_then(|overrides| overrides.get(&8080))
        .and_then(|override_slot| override_slot.passive_health_check.as_ref())
        .expect("port outlierDetection must layer over selected subset passive health");
    assert_eq!(port_passive.unhealthy_threshold, 7);
    assert_eq!(port_passive.unhealthy_window_seconds, 15);
    assert_eq!(port_passive.healthy_after_seconds, 45);
    assert_eq!(port_passive.max_ejection_percent, Some(80));

    // Native per-port fields outside Istio's outlierDetection model must
    // survive when the raw port mask is re-projected for a selected subset.
    let authored_port_passive = prepared.upstreams[0]
        .port_overrides
        .get_mut(&8080)
        .and_then(|override_slot| override_slot.passive_health_check.as_mut())
        .expect("port passive health");
    authored_port_passive.unhealthy_status_codes = vec![429, 503];
    prepared.resolve_dispatch_port_overrides();

    let reprojected = prepared.proxies[0]
        .dispatch_port_overrides
        .as_ref()
        .and_then(|overrides| overrides.get(&8080))
        .and_then(|override_slot| override_slot.passive_health_check.as_ref())
        .expect("reprojected port passive health");
    assert_eq!(reprojected.unhealthy_status_codes, vec![429, 503]);
    assert_eq!(reprojected.unhealthy_threshold, 7);
    assert_eq!(reprojected.unhealthy_window_seconds, 15);
    assert_eq!(reprojected.healthy_after_seconds, 45);
    assert_eq!(reprojected.max_ejection_percent, Some(80));
}

#[test]
fn port_level_positive_outlier_overlay_clears_top_level_disable_sentinel() {
    let mut port_level_settings = HashMap::new();
    port_level_settings.insert(
        8080,
        MeshTrafficPolicy {
            outlier_detection: Some(MeshOutlierDetection {
                consecutive_errors: Some(5),
                interval_seconds: None,
                base_ejection_seconds: None,
                max_ejection_percent: None,
                ..Default::default()
            }),
            ..MeshTrafficPolicy::default()
        },
    );
    let mut config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![upstream()],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: Some(MeshTrafficPolicy {
                    outlier_detection: Some(MeshOutlierDetection {
                        consecutive_errors: Some(0),
                        interval_seconds: None,
                        base_ejection_seconds: None,
                        max_ejection_percent: None,
                        ..Default::default()
                    }),
                    ..MeshTrafficPolicy::default()
                }),
                port_level_settings,
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");
    let port_passive = prepared.upstreams[0]
        .port_overrides
        .get(&8080)
        .and_then(|override_slot| override_slot.passive_health_check.as_ref())
        .expect("port-level outlier projected");
    assert!(
        !port_passive.consecutive_5xx_ejection_disabled,
        "per-port consecutive5xxErrors must clear a top-level disable sentinel"
    );
    assert!(port_passive.consecutive_error_mode);
    assert_eq!(port_passive.unhealthy_threshold, 5);

    let checker = HealthChecker::new();
    let target = UpstreamTarget {
        host: "reviews.default.svc.cluster.local".to_string(),
        port: 8080,
        service_port_policy_key: None,
        weight: 1,
        tags: HashMap::new(),
        locality: None,
        path: None,
    };
    for _ in 0..4 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            "reviews-p",
            "reviews-u",
            &target,
            500,
            false,
            Some(port_passive),
        );
    }
    assert!(
        !checker
            .passive_health
            .get(&ferrum_edge::config::db_backend::namespaced_runtime_key(
                "ferrum",
                "reviews-p"
            ))
            .is_some_and(|ps| ps
                .unhealthy
                .contains_key("reviews.default.svc.cluster.local:8080")),
        "must not eject below the per-port consecutive threshold"
    );
    checker.report_response(
        DEFAULT_NAMESPACE,
        "reviews-p",
        "reviews-u",
        &target,
        500,
        false,
        Some(port_passive),
    );
    assert!(
        checker
            .passive_health
            .get(&ferrum_edge::config::db_backend::namespaced_runtime_key(
                "ferrum",
                "reviews-p"
            ))
            .is_some_and(|ps| ps
                .unhealthy
                .contains_key("reviews.default.svc.cluster.local:8080")),
        "the fifth consecutive failure must eject once the disable sentinel is cleared"
    );
}

#[test]
fn port_level_zero_outlier_overlay_disables_top_level_positive_threshold() {
    let mut port_level_settings = HashMap::new();
    port_level_settings.insert(
        8080,
        MeshTrafficPolicy {
            outlier_detection: Some(MeshOutlierDetection {
                consecutive_errors: Some(0),
                interval_seconds: None,
                base_ejection_seconds: None,
                max_ejection_percent: None,
                ..Default::default()
            }),
            ..MeshTrafficPolicy::default()
        },
    );
    let mut config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![upstream()],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: Some(MeshTrafficPolicy {
                    outlier_detection: Some(MeshOutlierDetection {
                        consecutive_errors: Some(5),
                        interval_seconds: None,
                        base_ejection_seconds: None,
                        max_ejection_percent: None,
                        ..Default::default()
                    }),
                    ..MeshTrafficPolicy::default()
                }),
                port_level_settings,
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");
    let port_passive = prepared.upstreams[0]
        .port_overrides
        .get(&8080)
        .and_then(|override_slot| override_slot.passive_health_check.as_ref())
        .expect("port-level outlier projected");
    assert!(
        port_passive.consecutive_5xx_ejection_disabled,
        "per-port consecutive5xxErrors: 0 must disable a top-level positive threshold"
    );

    let checker = HealthChecker::new();
    let target = UpstreamTarget {
        host: "reviews.default.svc.cluster.local".to_string(),
        port: 8080,
        service_port_policy_key: None,
        weight: 1,
        tags: HashMap::new(),
        locality: None,
        path: None,
    };
    for _ in 0..20 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            "reviews-p",
            "reviews-u",
            &target,
            500,
            false,
            Some(port_passive),
        );
        checker.report_response(
            DEFAULT_NAMESPACE,
            "reviews-p",
            "reviews-u",
            &target,
            0,
            true,
            Some(port_passive),
        );
    }
    assert!(
        !checker
            .passive_health
            .get(&ferrum_edge::config::db_backend::namespaced_runtime_key(
                "ferrum",
                "reviews-p"
            ))
            .is_some_and(|ps| ps
                .unhealthy
                .contains_key("reviews.default.svc.cluster.local:8080")),
        "port-level consecutive5xxErrors: 0 must not eject on HTTP 5xx or connection errors"
    );
}

#[test]
fn destination_rule_top_level_max_connections_fans_out_to_all_target_ports() {
    use ferrum_edge::config::types::TcpKeepaliveCfg;

    // Upstream serves a single target port; top-level
    // `connectionPool.tcp.maxConnections` and `tcpKeepalive` MUST land on
    // `port_overrides[target_port]` and project through to the proxy's
    // `dispatch_port_overrides` so the L4 dispatch can see them.
    let config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![upstream()],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: Some(MeshTrafficPolicy {
                    max_connections: Some(50),
                    tcp_keepalive: Some(TcpKeepaliveCfg {
                        time_seconds: Some(300),
                        interval_seconds: Some(30),
                        probes: Some(3),
                    }),
                    ..MeshTrafficPolicy::default()
                }),
                port_level_settings: HashMap::new(),
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    let mut config = config;
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");
    let upstream_override = prepared.upstreams[0]
        .port_overrides
        .get(&8080)
        .expect("top-level fan-out must populate port 8080");
    assert_eq!(upstream_override.max_connections, Some(50));
    let keepalive = upstream_override
        .tcp_keepalive
        .as_ref()
        .expect("keepalive must land on port slot");
    assert_eq!(keepalive.time_seconds, Some(300));
    assert_eq!(keepalive.interval_seconds, Some(30));
    assert_eq!(keepalive.probes, Some(3));

    let dispatch = prepared.proxies[0]
        .dispatch_port_overrides
        .as_ref()
        .and_then(|map| map.get(&8080))
        .expect("dispatch port override projected");
    assert_eq!(dispatch.max_connections, Some(50));
    let dispatch_keepalive = dispatch
        .tcp_keepalive
        .as_ref()
        .expect("dispatch keepalive projected");
    assert_eq!(dispatch_keepalive.time_seconds, Some(300));
}

#[test]
fn destination_rule_tcp_idle_timeout_fans_out_and_applies_to_proxy() {
    let config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![upstream()],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: Some(MeshTrafficPolicy {
                    tcp_idle_timeout_seconds: Some(3600),
                    ..MeshTrafficPolicy::default()
                }),
                port_level_settings: HashMap::new(),
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    let mut config = config;
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");
    let upstream_override = prepared.upstreams[0]
        .port_overrides
        .get(&8080)
        .expect("top-level idleTimeout fan-out must populate port 8080");
    assert_eq!(upstream_override.tcp_idle_timeout_seconds, Some(3600));

    let dispatch = prepared.proxies[0]
        .dispatch_port_overrides
        .as_ref()
        .and_then(|map| map.get(&8080))
        .expect("dispatch port override projected");
    assert_eq!(dispatch.tcp_idle_timeout_seconds, Some(3600));
    assert_eq!(prepared.proxies[0].tcp_idle_timeout_seconds, Some(3600));
}

#[test]
fn destination_rule_tcp_idle_timeout_zero_disables_and_is_not_unset() {
    let config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![upstream()],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: Some(MeshTrafficPolicy {
                    tcp_idle_timeout_seconds: Some(0),
                    ..MeshTrafficPolicy::default()
                }),
                port_level_settings: HashMap::new(),
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    let mut config = config;
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");
    assert_eq!(
        prepared.upstreams[0]
            .port_overrides
            .get(&8080)
            .and_then(|slot| slot.tcp_idle_timeout_seconds),
        Some(0),
        "0 must land as explicit disable, not inherit"
    );
    assert_eq!(prepared.proxies[0].tcp_idle_timeout_seconds, Some(0));
}

#[test]
fn destination_rule_port_level_max_connections_overrides_top_level() {
    // Per-port `connectionPool.tcp.maxConnections` overrides the top-level
    // fan-out for that specific port; ports not enumerated in
    // `portLevelSettings` keep the top-level cap.
    use ferrum_edge::config::types::TcpKeepaliveCfg;

    let mut upstream_with_two_ports = upstream();
    upstream_with_two_ports.targets.push({
        let mut second = upstream_with_two_ports.targets[0].clone();
        second.port = 9090;
        second
    });

    let mut port_level_settings = HashMap::new();
    port_level_settings.insert(
        8080,
        MeshTrafficPolicy {
            max_connections: Some(10),
            tcp_keepalive: Some(TcpKeepaliveCfg {
                time_seconds: Some(60),
                interval_seconds: None,
                probes: None,
            }),
            ..MeshTrafficPolicy::default()
        },
    );

    let config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![upstream_with_two_ports],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: Some(MeshTrafficPolicy {
                    max_connections: Some(100),
                    tcp_keepalive: Some(TcpKeepaliveCfg {
                        time_seconds: Some(900),
                        interval_seconds: Some(60),
                        probes: Some(9),
                    }),
                    ..MeshTrafficPolicy::default()
                }),
                port_level_settings,
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    let mut config = config;
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");

    // Port 8080: per-port overrides BOTH fields. The unset
    // `interval_seconds` / `probes` on the per-port keepalive replace the
    // top-level keepalive — Istio's per-port-overrides-top-level shape.
    let p8080 = prepared.upstreams[0]
        .port_overrides
        .get(&8080)
        .expect("port 8080 entry");
    assert_eq!(p8080.max_connections, Some(10), "per-port cap wins");
    let p8080_keepalive = p8080.tcp_keepalive.as_ref().expect("keepalive present");
    assert_eq!(p8080_keepalive.time_seconds, Some(60));
    assert!(p8080_keepalive.interval_seconds.is_none());
    assert!(p8080_keepalive.probes.is_none());

    // Port 9090: top-level fan-out applies because no per-port entry
    // overrides it.
    let p9090 = prepared.upstreams[0]
        .port_overrides
        .get(&9090)
        .expect("port 9090 entry from top-level fan-out");
    assert_eq!(p9090.max_connections, Some(100));
    let p9090_keepalive = p9090.tcp_keepalive.as_ref().expect("keepalive present");
    assert_eq!(p9090_keepalive.time_seconds, Some(900));
    assert_eq!(p9090_keepalive.interval_seconds, Some(60));
    assert_eq!(p9090_keepalive.probes, Some(9));
}

#[test]
fn destination_rule_top_level_max_connections_skips_phantom_ports() {
    // Top-level fan-out targets only ports actually served by the upstream.
    // Without this guard, a typo (or wider DR than needed) would silently
    // create `port_overrides` entries for unreferenced ports.
    use ferrum_edge::config::types::TcpKeepaliveCfg;

    let config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![upstream()], // only target port 8080
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: Some(MeshTrafficPolicy {
                    max_connections: Some(20),
                    tcp_keepalive: Some(TcpKeepaliveCfg {
                        time_seconds: Some(120),
                        ..TcpKeepaliveCfg::default()
                    }),
                    ..MeshTrafficPolicy::default()
                }),
                port_level_settings: HashMap::new(),
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    let mut config = config;
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");
    // Only port 8080 should have an entry; no phantom ports.
    assert_eq!(prepared.upstreams[0].port_overrides.len(), 1);
    assert!(prepared.upstreams[0].port_overrides.contains_key(&8080));
}

// ── T1-C: connectionPool.http per-port projection ───────────────────────

#[test]
fn destination_rule_top_level_connection_pool_http_projects_inherited_fields() {
    use ferrum_edge::modes::mesh::config::MeshConnectionPoolHttp;

    // Single target on port 8080. A top-level `trafficPolicy.connectionPool.http`
    // block accumulates every applied HTTP field on the inherited fallback so a
    // selected subset can overlay without losing source-tier identity. Explicit
    // per-port fields remain separate and win at dispatch.
    let mut config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![upstream()],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: Some(MeshTrafficPolicy {
                    connection_pool_http: Some(MeshConnectionPoolHttp {
                        idle_timeout_ms: Some(45_000),
                        http2_max_requests: Some(250),
                        max_concurrent_streams: None,
                        h2_upgrade_policy: Some(
                            ferrum_edge::config::types::H2UpgradePolicy::DoNotUpgrade,
                        ),
                        max_retries: Some(2),
                        http1_max_pending_requests: Some(128),
                    }),
                    ..MeshTrafficPolicy::default()
                }),
                port_level_settings: HashMap::new(),
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");
    assert!(
        !prepared.upstreams[0].port_overrides.contains_key(&8080)
            || prepared.upstreams[0]
                .port_overrides
                .get(&8080)
                .is_some_and(|o| {
                    o.http_idle_timeout_ms.is_none()
                        && o.http2_max_requests.is_none()
                        && o.h2_upgrade_policy.is_none()
                        && o.max_retries.is_none()
                        && o.http1_max_pending_requests.is_none()
                }),
        "top-level HTTP fields must not fan out onto port_overrides"
    );

    let inherited = prepared.proxies[0]
        .dispatch_port_override_fallback
        .as_ref()
        .expect("top-level HTTP fields project as a fallback");
    assert_eq!(inherited.http_idle_timeout_ms, Some(45_000));
    assert_eq!(inherited.http2_max_requests, Some(250));
    assert_eq!(
        inherited.h2_upgrade_policy,
        Some(ferrum_edge::config::types::H2UpgradePolicy::DoNotUpgrade)
    );
    assert_eq!(inherited.max_retries, Some(2));
    assert_eq!(inherited.http1_max_pending_requests, Some(128));
}

#[test]
fn destination_rule_top_level_connection_pool_http_on_sd_upstream_goes_to_fallback() {
    use ferrum_edge::config::types::{DnsSdConfig, SdProvider, ServiceDiscoveryConfig};
    use ferrum_edge::modes::mesh::config::MeshConnectionPoolHttp;

    // #1806: a SERVICE-DISCOVERY upstream cannot fan the top-level
    // `connectionPool.http` overlay onto a known apply-time port set (targets
    // resolve at runtime). The overlay must instead be captured on
    // `dispatch_port_override_fallback` and projected onto the referencing
    // proxy, where the HTTP dispatch resolvers apply it by the LB-selected
    // port. It must NOT silently land on (or skip) `port_overrides`.
    let mut sd_upstream = upstream();
    sd_upstream.service_discovery = Some(ServiceDiscoveryConfig {
        provider: SdProvider::DnsSd,
        dns_sd: Some(DnsSdConfig {
            service_name: "_http._tcp.reviews.default.svc.cluster.local".to_string(),
            poll_interval_seconds: 30,
        }),
        kubernetes: None,
        consul: None,
        mesh: None,
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });

    let mut config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![sd_upstream],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: Some(MeshTrafficPolicy {
                    connection_pool_http: Some(MeshConnectionPoolHttp {
                        idle_timeout_ms: Some(45_000),
                        http2_max_requests: Some(250),
                        max_retries: Some(2),
                        ..MeshConnectionPoolHttp::default()
                    }),
                    ..MeshTrafficPolicy::default()
                }),
                port_level_settings: HashMap::new(),
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");

    // The SD upstream's top-level overlay landed on the fallback, NOT fanned
    // onto a (declared static target) port_overrides entry.
    let fallback = prepared.upstreams[0]
        .dispatch_port_override_fallback
        .as_ref()
        .expect("SD top-level connectionPool.http must populate the fallback overlay");
    assert_eq!(fallback.http_idle_timeout_ms, Some(45_000));
    assert_eq!(fallback.http2_max_requests, Some(250));
    assert_eq!(fallback.max_retries, Some(2));
    assert!(
        prepared.upstreams[0].port_overrides.is_empty(),
        "SD upstream top-level overlay must not fan out onto port_overrides"
    );

    // The fallback is projected onto the referencing proxy for runtime
    // resolution; the per-port dispatch map stays None (no explicit port entries).
    assert!(prepared.proxies[0].dispatch_port_overrides.is_none());
    let proxy_fallback = prepared.proxies[0]
        .dispatch_port_override_fallback
        .as_ref()
        .expect("SD fallback must project onto the referencing proxy");
    assert_eq!(proxy_fallback.http_idle_timeout_ms, Some(45_000));
    assert_eq!(proxy_fallback.http2_max_requests, Some(250));
    assert_eq!(proxy_fallback.max_retries, Some(2));
}

#[test]
fn destination_rule_named_target_port_sd_keeps_per_port_and_fallback_separate() {
    use ferrum_edge::config::types::{DnsSdConfig, SdProvider, ServiceDiscoveryConfig};
    use ferrum_edge::modes::mesh::config::MeshConnectionPoolHttp;

    // SD upstreams keep explicit per-port policy keyed by the declared Service
    // port and keep the top-level `connectionPool.http` overlay as the fallback.
    // Runtime target materialization now carries the owning Service port on each
    // discovered target, so the hot path can apply the explicit entry without
    // folding it into the fallback and leaking it to sibling ports.
    let mut sd_upstream = upstream();
    // Resolved workload target port differs from the declared service port (80).
    sd_upstream.targets[0].port = 8080;
    sd_upstream.service_discovery = Some(ServiceDiscoveryConfig {
        provider: SdProvider::DnsSd,
        dns_sd: Some(DnsSdConfig {
            service_name: "_http._tcp.reviews.default.svc.cluster.local".to_string(),
            poll_interval_seconds: 30,
        }),
        kubernetes: None,
        consul: None,
        mesh: None,
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });

    // Per-port entry on the DECLARED service port (80): conflicting maxRetries (5)
    // that must WIN over the top-level (2), plus an inherited-only field.
    let mut port_level_settings = HashMap::new();
    port_level_settings.insert(
        80,
        MeshTrafficPolicy {
            connection_pool_http: Some(MeshConnectionPoolHttp {
                max_retries: Some(5),
                ..MeshConnectionPoolHttp::default()
            }),
            ..MeshTrafficPolicy::default()
        },
    );

    let mut config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![sd_upstream],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: Some(MeshTrafficPolicy {
                    connection_pool_http: Some(MeshConnectionPoolHttp {
                        idle_timeout_ms: Some(45_000),
                        max_retries: Some(2),
                        ..MeshConnectionPoolHttp::default()
                    }),
                    ..MeshTrafficPolicy::default()
                }),
                port_level_settings,
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");

    let per_port = prepared.proxies[0]
        .dispatch_port_overrides
        .as_ref()
        .and_then(|overrides| overrides.get(&80))
        .expect("declared service port entry must project to the proxy");
    assert_eq!(
        per_port.max_retries,
        Some(5),
        "explicit per-port maxRetries stays keyed by the declared service port"
    );

    // The projected proxy fallback carries the TOP-LEVEL overlay ONLY (no
    // per-port folding): the top-level maxRetries (2) and idleTimeout (45s).
    let proxy_fallback = prepared.proxies[0]
        .dispatch_port_override_fallback
        .as_ref()
        .expect("SD fallback must project onto the referencing proxy");
    assert_eq!(
        proxy_fallback.max_retries,
        Some(2),
        "top-level fallback remains separate from explicit per-port policy"
    );
    assert_eq!(
        proxy_fallback.http_idle_timeout_ms,
        Some(45_000),
        "a top-level-only field is inherited by the fallback"
    );
}

#[test]
fn destination_rule_port_level_connection_pool_http_overrides_top_level_fan_out() {
    use ferrum_edge::modes::mesh::config::MeshConnectionPoolHttp;

    // Top-level fallback sets every field; per-port `portLevelSettings.http`
    // overrides just one of them. The other fields must survive via the
    // inherited fallback at resolve time (field-level merge).
    let mut port_level_settings = HashMap::new();
    port_level_settings.insert(
        8080,
        MeshTrafficPolicy {
            connection_pool_http: Some(MeshConnectionPoolHttp {
                // Only override http2_max_requests; the other fields stay
                // on the inherited fallback.
                http2_max_requests: Some(999),
                ..MeshConnectionPoolHttp::default()
            }),
            ..MeshTrafficPolicy::default()
        },
    );
    let mut config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![upstream()],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: Some(MeshTrafficPolicy {
                    connection_pool_http: Some(MeshConnectionPoolHttp {
                        idle_timeout_ms: Some(45_000),
                        http2_max_requests: Some(250),
                        max_concurrent_streams: None,
                        h2_upgrade_policy: None,
                        max_retries: None,
                        http1_max_pending_requests: None,
                    }),
                    ..MeshTrafficPolicy::default()
                }),
                port_level_settings,
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");
    let port_override = prepared.upstreams[0]
        .port_overrides
        .get(&8080)
        .expect("per-port overlay present");
    // Per-port wins for the field it sets:
    assert_eq!(port_override.http2_max_requests, Some(999));
    // Supported fields not respecified by per-port stay on the fallback, not
    // the port override slot; maxRequestsPerConnection is deferred and has no
    // carrier field.
    assert!(
        port_override.http_idle_timeout_ms.is_none(),
        "top-level idleTimeout stays on the fallback, not the partial per-port slot"
    );
    let fallback = prepared.proxies[0]
        .dispatch_port_override_fallback
        .as_ref()
        .expect("top-level HTTP fields project as a fallback");
    assert_eq!(fallback.http_idle_timeout_ms, Some(45_000));
    assert_eq!(fallback.http2_max_requests, Some(250));
}

#[test]
fn destination_rule_connection_pool_http_only_per_port_no_fan_out() {
    use ferrum_edge::modes::mesh::config::MeshConnectionPoolHttp;

    // No top-level overlay; only port 8080 carries the HTTP block via
    // `portLevelSettings`. The single-port overlay should land only on
    // port 8080 and not bleed onto any other port.
    let mut port_level_settings = HashMap::new();
    port_level_settings.insert(
        8080,
        MeshTrafficPolicy {
            connection_pool_http: Some(MeshConnectionPoolHttp {
                idle_timeout_ms: Some(30_000),
                http2_max_requests: Some(20),
                max_concurrent_streams: None,
                h2_upgrade_policy: None,
                max_retries: None,
                http1_max_pending_requests: None,
            }),
            ..MeshTrafficPolicy::default()
        },
    );
    let mut config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![upstream()],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: None,
                port_level_settings,
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");
    let port_override = prepared.upstreams[0]
        .port_overrides
        .get(&8080)
        .expect("per-port overlay present");
    assert_eq!(port_override.http_idle_timeout_ms, Some(30_000));
    assert_eq!(port_override.http2_max_requests, Some(20));

    // Phantom-port guard: 9090 isn't on any target, so it must NOT receive
    // the per-port overlay either (would be a phantom-port skip with warn).
    assert!(!prepared.upstreams[0].port_overrides.contains_key(&9090));
}

#[test]
fn destination_rule_port_level_explicit_default_clears_inherited_h2_upgrade_policy() {
    use ferrum_edge::config::types::H2UpgradePolicy;
    use ferrum_edge::modes::mesh::config::MeshConnectionPoolHttp;

    // A top-level `UPGRADE` supplies the inherited fallback, but an EXPLICIT
    // port-level `DEFAULT` on 8080 must CLEAR the inherited
    // `UPGRADE` for that port (operator explicitly chose probe-driven), not
    // leave it inherited. `H2UpgradePolicy::Default` is carried (not collapsed
    // to `None`) precisely so the apply layer can distinguish explicit-DEFAULT
    // from absent.
    let mut port_level_settings = HashMap::new();
    port_level_settings.insert(
        8080,
        MeshTrafficPolicy {
            connection_pool_http: Some(MeshConnectionPoolHttp {
                // Explicit DEFAULT: clears the inherited top-level UPGRADE.
                h2_upgrade_policy: Some(H2UpgradePolicy::Default),
                ..MeshConnectionPoolHttp::default()
            }),
            ..MeshTrafficPolicy::default()
        },
    );
    let mut config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![upstream()],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: Some(MeshTrafficPolicy {
                    connection_pool_http: Some(MeshConnectionPoolHttp {
                        // Top-level UPGRADE fans out to every port first.
                        h2_upgrade_policy: Some(H2UpgradePolicy::Upgrade),
                        ..MeshConnectionPoolHttp::default()
                    }),
                    ..MeshTrafficPolicy::default()
                }),
                port_level_settings,
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");
    let port_override = prepared.upstreams[0]
        .port_overrides
        .get(&8080)
        .expect("per-port overlay present");
    // Explicit port-level DEFAULT overwrote the inherited UPGRADE → Default
    // (probe-driven), NOT Upgrade.
    assert_eq!(
        port_override.h2_upgrade_policy,
        Some(H2UpgradePolicy::Default),
        "explicit port-level DEFAULT must clear the inherited top-level UPGRADE"
    );

    // Dispatch projection carries the cleared value, so dispatch is
    // probe-driven for that port (Default and None are identical at the fork).
    let dispatch_override = prepared.proxies[0]
        .dispatch_port_overrides
        .as_ref()
        .and_then(|overrides| overrides.get(&8080))
        .expect("proxy dispatch port override projected");
    assert_eq!(
        dispatch_override.h2_upgrade_policy,
        Some(H2UpgradePolicy::Default)
    );
}

#[test]
fn destination_rule_combined_subset_http_policy_precedence_no_leakage_and_removal() {
    use ferrum_edge::config::types::H2UpgradePolicy;
    use ferrum_edge::modes::mesh::config::{MeshConnectionPoolHttp, MeshSubset};

    let build = |v1_http: Option<MeshConnectionPoolHttp>,
                 v2_http: Option<MeshConnectionPoolHttp>| {
        let mut stable = proxy();
        stable.id = "reviews-stable".to_string();
        stable.upstream_subset = Some("v1".to_string());
        let mut canary = proxy();
        canary.id = "reviews-canary".to_string();
        canary.upstream_subset = Some("v2".to_string());
        let mut unmatched = proxy();
        unmatched.id = "reviews-unmatched".to_string();

        let mut port_level_settings = HashMap::new();
        port_level_settings.insert(
            8080,
            MeshTrafficPolicy {
                connection_pool_http: Some(MeshConnectionPoolHttp {
                    h2_upgrade_policy: Some(H2UpgradePolicy::Default),
                    // Partial port overlay: only idleTimeout among the residual
                    // pair — http2MaxRequests must still inherit from subset/top.
                    idle_timeout_ms: Some(15_000),
                    ..MeshConnectionPoolHttp::default()
                }),
                ..MeshTrafficPolicy::default()
            },
        );
        let subsets = [("v1", v1_http), ("v2", v2_http)]
            .into_iter()
            .map(|(name, http)| MeshSubset {
                name: name.to_string(),
                labels: HashMap::from([("version".to_string(), name.to_string())]),
                traffic_policy: Some(MeshTrafficPolicy {
                    connection_pool_http: http,
                    ..MeshTrafficPolicy::default()
                }),
            })
            .collect();
        let mut config = GatewayConfig {
            proxies: vec![stable, canary, unmatched],
            upstreams: vec![upstream()],
            mesh: Some(Box::new(MeshConfig {
                destination_rules: vec![MeshDestinationRule {
                    name: "reviews-dr".to_string(),
                    namespace: "default".to_string(),
                    host: "reviews.default.svc.cluster.local".to_string(),
                    traffic_policy: Some(MeshTrafficPolicy {
                        connection_pool_http: Some(MeshConnectionPoolHttp {
                            h2_upgrade_policy: Some(H2UpgradePolicy::Upgrade),
                            max_retries: Some(9),
                            http1_max_pending_requests: Some(90),
                            idle_timeout_ms: Some(60_000),
                            http2_max_requests: Some(200),
                            ..MeshConnectionPoolHttp::default()
                        }),
                        ..MeshTrafficPolicy::default()
                    }),
                    port_level_settings,
                    subsets,
                    export_to: vec!["*".to_string()],
                }],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };
        config.normalize_fields();
        prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
            .expect("mesh config")
    };

    let initial = build(
        Some(MeshConnectionPoolHttp {
            h2_upgrade_policy: Some(H2UpgradePolicy::DoNotUpgrade),
            max_retries: Some(2),
            http1_max_pending_requests: Some(1),
            idle_timeout_ms: Some(45_000),
            http2_max_requests: Some(10),
            ..MeshConnectionPoolHttp::default()
        }),
        Some(MeshConnectionPoolHttp {
            h2_upgrade_policy: Some(H2UpgradePolicy::Upgrade),
            max_retries: Some(5),
            http1_max_pending_requests: Some(4),
            // Partial subset overlay: only http2MaxRequests among the residual
            // pair — idleTimeout inherits top-level until the port tier wins.
            http2_max_requests: Some(40),
            ..MeshConnectionPoolHttp::default()
        }),
    );

    fn inherited<'a>(
        config: &'a GatewayConfig,
        id: &str,
    ) -> &'a ferrum_edge::config::types::ResolvedPortOverride {
        config
            .proxies
            .iter()
            .find(|proxy| proxy.id == id)
            .and_then(|proxy| proxy.dispatch_port_override_fallback.as_ref())
            .expect("inherited HTTP policy")
    }
    let stable = inherited(&initial, "reviews-stable");
    assert_eq!(
        stable.h2_upgrade_policy,
        Some(H2UpgradePolicy::DoNotUpgrade)
    );
    assert_eq!(stable.max_retries, Some(2));
    assert_eq!(stable.http1_max_pending_requests, Some(1));
    assert_eq!(stable.http_idle_timeout_ms, Some(45_000));
    assert_eq!(stable.http2_max_requests, Some(10));

    let canary = inherited(&initial, "reviews-canary");
    assert_eq!(canary.h2_upgrade_policy, Some(H2UpgradePolicy::Upgrade));
    assert_eq!(canary.max_retries, Some(5));
    assert_eq!(canary.http1_max_pending_requests, Some(4));
    assert_eq!(
        canary.http_idle_timeout_ms,
        Some(60_000),
        "partial canary overlay inherits top-level idleTimeout"
    );
    assert_eq!(canary.http2_max_requests, Some(40));

    let unmatched = inherited(&initial, "reviews-unmatched");
    assert_eq!(unmatched.h2_upgrade_policy, Some(H2UpgradePolicy::Upgrade));
    assert_eq!(unmatched.max_retries, Some(9));
    assert_eq!(unmatched.http1_max_pending_requests, Some(90));
    assert_eq!(unmatched.http_idle_timeout_ms, Some(60_000));
    assert_eq!(unmatched.http2_max_requests, Some(200));

    for proxy in &initial.proxies {
        let port = proxy
            .dispatch_port_overrides
            .as_ref()
            .and_then(|overrides| overrides.get(&8080))
            .expect("explicit port override");
        assert_eq!(
            port.h2_upgrade_policy,
            Some(H2UpgradePolicy::Default),
            "explicit port-level policy is the highest-precedence tier"
        );
        assert_eq!(
            port.http_idle_timeout_ms,
            Some(15_000),
            "explicit port-level idleTimeout wins over subset and top-level"
        );
        assert!(
            port.http2_max_requests.is_none(),
            "unrelated port-level idleTimeout must not erase subset/top http2MaxRequests"
        );
    }

    let updated = build(
        Some(MeshConnectionPoolHttp {
            h2_upgrade_policy: Some(H2UpgradePolicy::Upgrade),
            max_retries: Some(0),
            http1_max_pending_requests: Some(6),
            idle_timeout_ms: Some(12_000),
            http2_max_requests: Some(8),
            ..MeshConnectionPoolHttp::default()
        }),
        Some(MeshConnectionPoolHttp {
            h2_upgrade_policy: Some(H2UpgradePolicy::Upgrade),
            max_retries: Some(5),
            http1_max_pending_requests: Some(4),
            http2_max_requests: Some(40),
            ..MeshConnectionPoolHttp::default()
        }),
    );
    let updated_stable = inherited(&updated, "reviews-stable");
    assert_eq!(updated_stable.max_retries, Some(0));
    assert_eq!(updated_stable.http1_max_pending_requests, Some(6));
    assert_eq!(updated_stable.http_idle_timeout_ms, Some(12_000));
    assert_eq!(updated_stable.http2_max_requests, Some(8));
    assert_eq!(stable.max_retries, Some(2), "old snapshot stays coherent");
    assert_eq!(
        stable.http_idle_timeout_ms,
        Some(45_000),
        "old snapshot idleTimeout stays coherent across reload"
    );

    let removed = build(None, None);
    for id in ["reviews-stable", "reviews-canary", "reviews-unmatched"] {
        let fallback = inherited(&removed, id);
        assert_eq!(fallback.h2_upgrade_policy, Some(H2UpgradePolicy::Upgrade));
        assert_eq!(fallback.max_retries, Some(9));
        assert_eq!(fallback.http1_max_pending_requests, Some(90));
        assert_eq!(fallback.http_idle_timeout_ms, Some(60_000));
        assert_eq!(fallback.http2_max_requests, Some(200));
    }
}

#[test]
fn destination_rule_subset_zero_pending_fails_while_zero_retries_is_valid() {
    use ferrum_edge::modes::mesh::config::{MeshConnectionPoolHttp, MeshSubset};

    let mut config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![upstream()],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: None,
                port_level_settings: HashMap::new(),
                subsets: vec![MeshSubset {
                    name: "v1".to_string(),
                    labels: HashMap::from([("version".to_string(), "v1".to_string())]),
                    traffic_policy: Some(MeshTrafficPolicy {
                        connection_pool_http: Some(MeshConnectionPoolHttp {
                            max_retries: Some(0),
                            http1_max_pending_requests: Some(0),
                            ..MeshConnectionPoolHttp::default()
                        }),
                        ..MeshTrafficPolicy::default()
                    }),
                }],
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let error = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect_err("invalid subset HTTP caps must reject the whole snapshot")
        .to_string();
    assert!(error.contains("subsets[0]"));
    assert!(
        error.contains("subsets[0].traffic_policy.connection_pool_http.http1_max_pending_requests must be positive"),
        "native diagnostics must name the native field path: {error}"
    );
    assert!(
        !error.contains("maxRetries"),
        "maxRetries=0 is an explicit disabling cap, not a validation error: {error}"
    );
}

// `resolve_effective_proxy_for_target` is `pub(crate)`, so the per-field
// projection and Cow::Borrowed/Owned branches are tested inline in
// `src/proxy/mod.rs` (see the `resolve_effective_proxy_*` tests block).

// ── VirtualService-derived CORS on materialized mesh outbound routes ────────
//
// Issue #1973 coverage. These live here (rather than mesh_l7_routing_tests)
// to reuse this file's `runtime()` + `prepare_gateway_config_via_mesh_slice_with_fixtures`
// harness — the property under test is route-policy application at mesh
// prepare time, the same layer the DR tests above exercise.

#[test]
fn virtual_service_cors_policy_synthesizes_cors_plugin_on_mesh_outbound_route() {
    // The mesh document shape is exactly what the file source accepts —
    // doubling as a schema pin for the live fixture's client config. The
    // bare-name `host: svc` must resolve with DestinationRule host semantics.
    let mesh: MeshConfig = serde_yaml::from_str(
        r#"
workloads:
  - spiffe_id: spiffe://cluster.local/ns/default/sa/svc
    service_name: svc
    namespace: default
    trust_domain: cluster.local
    service_account: svc
    addresses: ["10.0.0.9"]
    ports:
      - port: 8080
        protocol: http
        name: http
    selector:
      namespace: default
services:
  - name: svc
    namespace: default
    ports:
      - port: 8080
        protocol: http
        name: http
    workloads:
      - spiffe_id: spiffe://cluster.local/ns/default/sa/svc
virtual_service_cors_policies:
  - name: svc-cors
    namespace: default
    host: svc
    cors:
      allowed_origins:
        - exact: "https://fixture.example"
      allowed_methods: ["GET", "OPTIONS"]
      max_age_seconds: 600
"#,
    )
    .expect("mesh yaml parses");
    let config = GatewayConfig {
        mesh: Some(Box::new(mesh)),
        ..GatewayConfig::default()
    };

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");

    let proxy = prepared
        .proxies
        .iter()
        .find(|proxy| proxy.id == "__mesh-outbound-default-svc-8080")
        .expect("materialized outbound route");
    let plugin = prepared
        .plugin_configs
        .iter()
        .find(|plugin| plugin.id == "__mesh-cors-default-svc-8080")
        .expect("synthesized cors plugin config");
    assert_eq!(plugin.plugin_name, "cors");
    assert_eq!(plugin.proxy_id.as_deref(), Some(proxy.id.as_str()));
    assert!(plugin.enabled);
    assert_eq!(
        plugin.config["allowed_origins"],
        serde_json::json!([{ "exact": "https://fixture.example" }])
    );
    assert_eq!(
        plugin.config["allowed_methods"],
        serde_json::json!(["GET", "OPTIONS"])
    );
    assert_eq!(plugin.config["max_age"], serde_json::json!(600));
    assert_eq!(plugin.config["allowed_headers"], serde_json::json!([]));
    assert_eq!(plugin.config["exposed_headers"], serde_json::json!([]));
    assert_eq!(
        plugin.config["unmatched_preflights"],
        serde_json::json!("forward")
    );
    assert!(
        plugin.config.get("preflight_continue").is_none(),
        "the plugin must answer preflights itself (Istio semantics)"
    );
    assert!(
        proxy
            .plugins
            .iter()
            .any(|association| association.plugin_config_id == plugin.id),
        "route must carry the plugin association"
    );
}

#[test]
fn virtual_service_cors_policy_rides_the_mesh_block_and_matches_gateway_projection() {
    let translated = translate_k8s_objects(
        &[k8s_object(
            "VirtualService",
            "vs-cors",
            serde_json::json!({
                "hosts": ["svc.default.svc.cluster.local", "svc"],
                "http": [{
                    "match": [{"uri": {"prefix": "/"}}],
                    "route": [{"destination": {
                        "host": "svc.default.svc.cluster.local",
                        "port": {"number": 8080}
                    }}],
                    "corsPolicy": {
                        "allowOrigins": [
                            {"exact": "https://fixture.example"},
                            // Host-bounded prefix: a bare `https://app.` is
                            // not host-constraining under `starts_with`, so
                            // with credentials it defers (issue #4522).
                            {"prefix": "https://app.example.com:"},
                            {"regex": "https://.*\\.example\\.com"}
                        ],
                        "allowMethods": ["GET", "POST"],
                        "allowHeaders": ["x-fixture"],
                        "exposeHeaders": ["x-out"],
                        "maxAge": "10m",
                        "allowCredentials": true,
                        "unmatchedPreflights": "IGNORE"
                    }
                }]
            }),
        )],
        k8s_options(),
    )
    .expect("VirtualService translates");

    let mesh = translated.config.mesh.as_ref().expect("mesh block");
    assert_eq!(
        mesh.virtual_service_cors_policies.len(),
        2,
        "one carried policy per VS host"
    );
    let policy = &mesh.virtual_service_cors_policies[0];
    assert_eq!(policy.name, "vs-cors");
    assert_eq!(policy.namespace, "default");
    assert_eq!(policy.host, "svc.default.svc.cluster.local");
    assert_eq!(
        policy.export_to,
        vec!["*".to_string()],
        "an omitted spec.exportTo must be carried as Istio's explicit public default"
    );

    // Single-source-of-truth pin: the slice-carried typed policy must project
    // to EXACTLY the plugin config the gateway-side translation emits for the
    // same corsPolicy — if either projection drifts, this fails.
    let gateway_cors = translated
        .config
        .plugin_configs
        .iter()
        .find(|plugin| plugin.plugin_name == "cors")
        .expect("gateway-side cors plugin emitted");
    assert_eq!(
        cors_plugin_config_from_mesh_policy(&policy.cors),
        gateway_cors.config,
        "slice-carried and gateway-projected CORS configs must be identical"
    );
}

#[test]
fn virtual_service_cors_unmatched_modes_survive_gateway_and_mesh_projection() {
    for (source, carried, projected) in [
        (None, None, "forward"),
        (
            Some("UNSPECIFIED"),
            Some(MeshCorsUnmatchedPreflights::Forward),
            "forward",
        ),
        (
            Some("FORWARD"),
            Some(MeshCorsUnmatchedPreflights::Forward),
            "forward",
        ),
        (
            Some("IGNORE"),
            Some(MeshCorsUnmatchedPreflights::Ignore),
            "ignore",
        ),
    ] {
        let mut cors_policy = serde_json::json!({
            "allowOrigins": [{"exact": "https://app.example"}]
        });
        if let Some(source) = source {
            cors_policy["unmatchedPreflights"] = serde_json::json!(source);
        }
        let translated = translate_k8s_objects(
            &[k8s_object(
                "VirtualService",
                "vs-unmatched-cors",
                serde_json::json!({
                    "hosts": ["svc.default.svc.cluster.local"],
                    "http": [{
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": cors_policy
                    }]
                }),
            )],
            k8s_options(),
        )
        .expect("CORS unmatched mode translates");
        let gateway = translated
            .config
            .plugin_configs
            .iter()
            .find(|plugin| plugin.plugin_name == "cors")
            .expect("gateway CORS plugin");
        let mesh = translated
            .config
            .mesh
            .as_ref()
            .expect("mesh block")
            .virtual_service_cors_policies
            .first()
            .expect("mesh CORS policy");
        assert_eq!(mesh.cors.unmatched_preflights, carried);
        assert_eq!(
            gateway.config["unmatched_preflights"],
            serde_json::json!(projected)
        );
        assert_eq!(
            cors_plugin_config_from_mesh_policy(&mesh.cors),
            gateway.config
        );
    }
}

/// Issue #3254: an Istio exact that is wildcard-shaped or not the canonical
/// browser serialization is projected LITERALLY on BOTH paths — it must reach
/// the plugin as `{"exact": <source string>}`, never as the plugin's
/// plain-string form (which canonicalizes and reads a leading `*` as native
/// wildcard-subdomain syntax, widening the source matcher).
#[test]
fn virtual_service_cors_literal_exact_origin_survives_both_projections_unwidened() {
    for source_origin in [
        "https://example.com:443",
        "HTTPS://EXAMPLE.COM",
        "https://bücher.example",
        "*.example.com",
    ] {
        for cors_policy in [
            serde_json::json!({"allowOrigins": [{"exact": source_origin}]}),
            serde_json::json!({"allowOrigin": [source_origin]}),
        ] {
            let translated = translate_k8s_objects(
                &[k8s_object(
                    "VirtualService",
                    "vs-literal-cors",
                    serde_json::json!({
                        "hosts": ["svc.default.svc.cluster.local"],
                        "http": [{
                            "route": [{"destination": {
                                "host": "svc.default.svc.cluster.local",
                                "port": {"number": 8080}
                            }}],
                            "corsPolicy": cors_policy
                        }]
                    }),
                )],
                k8s_options(),
            )
            .expect("literal exact translates");

            let gateway = translated
                .config
                .plugin_configs
                .iter()
                .find(|plugin| plugin.plugin_name == "cors")
                .expect("literal Istio exact must project a gateway CORS plugin");
            assert_eq!(
                gateway.config["allowed_origins"],
                serde_json::json!([{ "exact": source_origin }]),
                "the source string must be preserved byte-for-byte as a literal matcher"
            );
            ferrum_edge::plugins::validate_plugin_config("cors", &gateway.config)
                .expect("projected literal CORS config constructs");

            let mesh = translated
                .config
                .mesh
                .as_ref()
                .expect("mesh block")
                .virtual_service_cors_policies
                .first()
                .expect("literal Istio exact must ride the mesh slice");
            assert_eq!(
                cors_plugin_config_from_mesh_policy(&mesh.cors),
                gateway.config,
                "slice-carried and gateway-projected CORS configs must be identical"
            );
        }
    }
}

/// Reload / update / delete: a route-local CORS policy must follow its source
/// through re-translation, and rule ordering must be preserved. Each pass is a
/// full re-translate — the same path a config reload or a K8s watch event takes
/// — so a stale or leaked route-local plugin would show up here.
#[test]
fn virtual_service_cors_policy_follows_updates_and_deletes_preserving_rule_order() {
    let translate = |first_cors: Option<serde_json::Value>| {
        let mut api_rule = serde_json::json!({
            "match": [{"uri": {"prefix": "/api"}}],
            "route": [{"destination": {
                "host": "svc.default.svc.cluster.local",
                "port": {"number": 8080}
            }}]
        });
        if let Some(cors) = first_cors {
            api_rule["corsPolicy"] = cors;
        }
        translate_k8s_objects(
            &[k8s_object(
                "VirtualService",
                "vs-cors-lifecycle",
                serde_json::json!({
                    "hosts": ["svc.default.svc.cluster.local"],
                    "http": [
                        api_rule,
                        {
                            "match": [{"uri": {"prefix": "/"}}],
                            "route": [{"destination": {
                                "host": "svc.default.svc.cluster.local",
                                "port": {"number": 8080}
                            }}]
                        }
                    ]
                }),
            )],
            k8s_options(),
        )
        .expect("VirtualService translates")
    };

    let cors_plugins = |translated: &ferrum_edge::config_sources::k8s::K8sTranslation| {
        translated
            .config
            .plugin_configs
            .iter()
            .filter(|plugin| plugin.plugin_name == "cors")
            .map(|plugin| {
                (
                    plugin.proxy_id.clone(),
                    plugin.config["allowed_origins"].clone(),
                )
            })
            .collect::<Vec<_>>()
    };
    let listen_paths = |translated: &ferrum_edge::config_sources::k8s::K8sTranslation| {
        translated
            .config
            .proxies
            .iter()
            .map(|proxy| proxy.listen_path.clone())
            .collect::<Vec<_>>()
    };

    // ADD: the policy lands on the `/api` route's own proxy only.
    let added = translate(Some(
        serde_json::json!({"allowOrigins": [{"exact": "https://one.example"}]}),
    ));
    let added_plugins = cors_plugins(&added);
    assert_eq!(added_plugins.len(), 1, "{added_plugins:?}");
    let scoped_proxy = added_plugins[0].0.clone().expect("cors is proxy-scoped");
    assert_eq!(
        added_plugins[0].1,
        serde_json::json!([{ "exact": "https://one.example" }])
    );
    let order = listen_paths(&added);

    // UPDATE: re-translating with a changed matcher replaces the projection in
    // place — same route scope, new origins, no second instance.
    let updated = translate(Some(serde_json::json!({
        "allowOrigins": [
            {"exact": "*.two.example"},
            {"regex": "https://[a-z]+\\.two\\.example"}
        ]
    })));
    let updated_plugins = cors_plugins(&updated);
    assert_eq!(updated_plugins.len(), 1, "{updated_plugins:?}");
    assert_eq!(updated_plugins[0].0.as_deref(), Some(scoped_proxy.as_str()));
    assert_eq!(
        updated_plugins[0].1,
        serde_json::json!([
            { "exact": "*.two.example" },
            { "regex": "https://[a-z]+\\.two\\.example" }
        ])
    );
    assert_eq!(
        listen_paths(&updated),
        order,
        "rule ordering must survive a CORS-only update"
    );

    // DELETE: removing the corsPolicy leaves no residual route-local plugin.
    let deleted = translate(None);
    assert!(
        cors_plugins(&deleted).is_empty(),
        "a removed corsPolicy must leave no route-local plugin behind"
    );
    let deleted_paths = listen_paths(&deleted);
    for path in &order {
        assert!(
            deleted_paths.contains(path),
            "rule `{path:?}` must survive a CORS delete: {deleted_paths:?}"
        );
    }
}

/// Issue #3253: matcher shapes outside the explicit byte / complexity / count
/// bounds stay fail-closed on BOTH projections — unprojected and uncarried,
/// never truncated, approximated, or widened.
#[test]
fn virtual_service_cors_out_of_bounds_matchers_are_deferred_across_both_projections() {
    let oversized = "a".repeat(600);
    let too_many: Vec<serde_json::Value> = (0..65)
        .map(|i| serde_json::json!({"exact": format!("https://app{i}.example.com")}))
        .collect();
    for cors_policy in [
        serde_json::json!({"allowOrigins": [{"exact": &oversized}]}),
        serde_json::json!({"allowOrigins": [{"prefix": &oversized}]}),
        serde_json::json!({"allowOrigins": [{"regex": &oversized}]}),
        serde_json::json!({"allowOrigins": [{"regex": "((((((((((((((((((((((((((((a))))))))))))))))))))))))))))"}]}),
        serde_json::json!({"allowOrigins": too_many}),
        serde_json::json!({"allowOrigins": [{"exact": "   "}]}),
    ] {
        let translated = translate_k8s_objects(
            &[k8s_object(
                "VirtualService",
                "vs-out-of-bounds-cors",
                serde_json::json!({
                    "hosts": ["svc.default.svc.cluster.local"],
                    "http": [{
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": cors_policy
                    }]
                }),
            )],
            k8s_options(),
        )
        .expect("an unrepresentable corsPolicy still leaves routing translated");
        assert!(
            translated
                .config
                .mesh
                .as_ref()
                .map(|mesh| mesh.virtual_service_cors_policies.is_empty())
                .unwrap_or(true),
            "an out-of-bounds Istio CORS matcher must not ride the mesh slice"
        );
        assert!(
            !translated
                .config
                .plugin_configs
                .iter()
                .any(|plugin| plugin.plugin_name == "cors"),
            "an out-of-bounds Istio CORS matcher must not project a gateway CORS plugin"
        );
    }
}

#[test]
fn virtual_service_cors_policy_respects_gateways_and_first_bearing_route() {
    // Bound only to an ingress gateway (no reserved `mesh` entry): Istio never
    // applies this VS to sidecars, so nothing may ride the mesh slice.
    let ingress_only = translate_k8s_objects(
        &[k8s_object(
            "VirtualService",
            "vs-ingress-only",
            serde_json::json!({
                "hosts": ["svc.default.svc.cluster.local"],
                "gateways": ["ingress-gw"],
                "http": [{
                    "match": [{"uri": {"prefix": "/"}}],
                    "route": [{"destination": {
                        "host": "svc.default.svc.cluster.local",
                        "port": {"number": 8080}
                    }}],
                    "corsPolicy": {"allowOrigins": [{"exact": "https://a.example"}]}
                }]
            }),
        )],
        k8s_options(),
    )
    .expect("VirtualService translates");
    assert!(
        ingress_only
            .config
            .mesh
            .as_ref()
            .map(|mesh| mesh.virtual_service_cors_policies.is_empty())
            .unwrap_or(true),
        "an ingress-gateway-only VS must not carry mesh CORS"
    );

    // Explicitly including the reserved `mesh` gateway keeps the carry path.
    let mesh_bound = translate_k8s_objects(
        &[k8s_object(
            "VirtualService",
            "vs-mesh-bound",
            serde_json::json!({
                "hosts": ["svc.default.svc.cluster.local"],
                "gateways": ["mesh", "ingress-gw"],
                "http": [{
                    "match": [{"uri": {"prefix": "/"}}],
                    "route": [{"destination": {
                        "host": "svc.default.svc.cluster.local",
                        "port": {"number": 8080}
                    }}],
                    "corsPolicy": {"allowOrigins": [{"exact": "https://a.example"}]}
                }]
            }),
        )],
        k8s_options(),
    )
    .expect("VirtualService translates");
    assert_eq!(
        mesh_bound
            .config
            .mesh
            .as_ref()
            .expect("mesh block")
            .virtual_service_cors_policies
            .len(),
        1
    );

    // The FIRST corsPolicy-bearing http[] entry decides: if ITS policy is not
    // translatable (bad regex), NOTHING is carried -- promoting the later
    // route's valid policy host-wide would enforce the wrong CORS on paths
    // whose own policy was deferred.
    let first_untranslatable = translate_k8s_objects(
        &[k8s_object(
            "VirtualService",
            "vs-first-bad",
            serde_json::json!({
                "hosts": ["svc.default.svc.cluster.local"],
                "http": [
                    {
                        "match": [{"uri": {"prefix": "/"}}],
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": {"allowOrigins": [{"regex": "("}]}
                    },
                    {
                        "match": [{"uri": {"prefix": "/b"}}],
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": {"allowOrigins": [{"exact": "https://b.example"}]}
                    }
                ]
            }),
        )],
        k8s_options(),
    )
    .expect("VirtualService translates");
    assert!(
        first_untranslatable
            .config
            .mesh
            .as_ref()
            .map(|mesh| mesh.virtual_service_cors_policies.is_empty())
            .unwrap_or(true),
        "a later route's policy must not be promoted host-wide over an untranslatable first"
    );
}

#[test]
fn virtual_service_cors_policy_earlier_corsless_catch_all_suppresses_later_policy() {
    // Istio evaluates http[] in order: an earlier host-wide catch-all WITHOUT
    // corsPolicy wins all host traffic, so a later route's CORS never applies
    // in Istio — carrying it host-wide would answer preflights and reject
    // disallowed Origins on traffic whose winning route has no CORS at all.
    let translated = translate_k8s_objects(
        &[k8s_object(
            "VirtualService",
            "vs-corsless-catch-all-first",
            serde_json::json!({
                "hosts": ["svc.default.svc.cluster.local"],
                "http": [
                    {
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}]
                    },
                    {
                        "match": [{"uri": {"prefix": "/"}}],
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": {"allowOrigins": [{"exact": "https://later.example"}]}
                    }
                ]
            }),
        )],
        k8s_options(),
    )
    .expect("VirtualService translates");
    assert!(
        translated
            .config
            .mesh
            .as_ref()
            .map(|mesh| mesh.virtual_service_cors_policies.is_empty())
            .unwrap_or(true),
        "a later route's CORS must not override an earlier corsless host-wide catch-all"
    );

    // `ignoreUriCase` is URI-comparison metadata, not a scoping predicate: a
    // catch-all `/` prefix carrying it is still host-wide-representable.
    let ignore_uri_case = translate_k8s_objects(
        &[k8s_object(
            "VirtualService",
            "vs-ignore-uri-case",
            serde_json::json!({
                "hosts": ["svc.default.svc.cluster.local"],
                "http": [{
                    "match": [{"uri": {"prefix": "/"}, "ignoreUriCase": true}],
                    "route": [{"destination": {
                        "host": "svc.default.svc.cluster.local",
                        "port": {"number": 8080}
                    }}],
                    "corsPolicy": {"allowOrigins": [{"exact": "https://a.example"}]}
                }]
            }),
        )],
        k8s_options(),
    )
    .expect("VirtualService translates");
    assert_eq!(
        ignore_uri_case
            .config
            .mesh
            .as_ref()
            .expect("mesh block")
            .virtual_service_cors_policies
            .len(),
        1,
        "ignoreUriCase on a catch-all match must not make host-wide CORS disappear"
    );
}

#[test]
fn virtual_service_cors_policy_match_level_mesh_gateway_overrides_ingress_only_vs() {
    // Istio `HTTPMatchRequest.gateways` OVERRIDE the top-level `spec.gateways`
    // list: an ingress-only VS whose catch-all match names the reserved `mesh`
    // gateway still applies that route to sidecars, so its CORS must ride the
    // slice. (The inherit direction — a match WITHOUT `gateways` under an
    // ingress-only VS carries nothing — is pinned by
    // `virtual_service_cors_policy_respects_gateways_and_first_bearing_route`.)
    let translated = translate_k8s_objects(
        &[k8s_object(
            "VirtualService",
            "vs-match-mesh-override",
            serde_json::json!({
                "hosts": ["svc.default.svc.cluster.local"],
                "gateways": ["ingress-gw"],
                "http": [{
                    "match": [{"uri": {"prefix": "/"}, "gateways": ["mesh"]}],
                    "route": [{"destination": {
                        "host": "svc.default.svc.cluster.local",
                        "port": {"number": 8080}
                    }}],
                    "corsPolicy": {"allowOrigins": [{"exact": "https://a.example"}]}
                }]
            }),
        )],
        k8s_options(),
    )
    .expect("VirtualService translates");
    assert_eq!(
        translated
            .config
            .mesh
            .as_ref()
            .expect("mesh block")
            .virtual_service_cors_policies
            .len(),
        1,
        "a mesh-scoped match must override the ingress-only VS-level gateways"
    );
}

#[test]
fn virtual_service_cors_policy_legacy_allow_origin_shares_the_exact_gate() {
    // The deprecated `allowOrigin` string list projects through the SAME
    // literal `{exact}` matcher as `allowOrigins[].exact`, so it shares that
    // gate exactly: only values the plugin itself refuses (empty /
    // whitespace-only / over-budget) defer.
    for invalid in ["", "   "] {
        let translated = translate_k8s_objects(
            &[k8s_object(
                "VirtualService",
                "vs-legacy-invalid",
                serde_json::json!({
                    "hosts": ["svc.default.svc.cluster.local"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/"}}],
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": {"allowOrigin": [invalid]}
                    }]
                }),
            )],
            k8s_options(),
        )
        .expect("VirtualService translates");
        assert!(
            translated
                .config
                .mesh
                .as_ref()
                .map(|mesh| mesh.virtual_service_cors_policies.is_empty())
                .unwrap_or(true),
            "legacy allowOrigin `{invalid}` must not ride the mesh slice"
        );
        assert!(
            !translated
                .config
                .plugin_configs
                .iter()
                .any(|plugin| plugin.plugin_name == "cors"),
            "legacy allowOrigin `{invalid}` must not project a gateway cors plugin"
        );
    }

    // A valid legacy list still translates and carries.
    let valid = translate_k8s_objects(
        &[k8s_object(
            "VirtualService",
            "vs-legacy-valid",
            serde_json::json!({
                "hosts": ["svc.default.svc.cluster.local"],
                "http": [{
                    "match": [{"uri": {"prefix": "/"}}],
                    "route": [{"destination": {
                        "host": "svc.default.svc.cluster.local",
                        "port": {"number": 8080}
                    }}],
                    "corsPolicy": {"allowOrigin": ["*"]}
                }]
            }),
        )],
        k8s_options(),
    )
    .expect("VirtualService translates");
    assert_eq!(
        valid
            .config
            .mesh
            .as_ref()
            .expect("mesh block")
            .virtual_service_cors_policies
            .len(),
        1
    );
    let plugin = valid
        .config
        .plugin_configs
        .iter()
        .find(|plugin| plugin.plugin_name == "cors")
        .expect("legacy wildcard projects a CORS plugin");
    assert_eq!(
        plugin.config["allowed_origins"],
        serde_json::json!([{ "exact": "*" }])
    );

    // A padded / non-origin legacy entry is a valid LITERAL matcher now: it is
    // carried verbatim and matches only that exact string, never trimmed or
    // canonicalized into a wider matcher.
    for literal in [" https://app.example", "https://app.example/"] {
        let translated = translate_k8s_objects(
            &[k8s_object(
                "VirtualService",
                "vs-legacy-literal",
                serde_json::json!({
                    "hosts": ["svc.default.svc.cluster.local"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/"}}],
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": {"allowOrigin": [literal]}
                    }]
                }),
            )],
            k8s_options(),
        )
        .expect("VirtualService translates");
        let plugin = translated
            .config
            .plugin_configs
            .iter()
            .find(|plugin| plugin.plugin_name == "cors")
            .unwrap_or_else(|| panic!("legacy literal `{literal}` must project"));
        assert_eq!(
            plugin.config["allowed_origins"],
            serde_json::json!([{ "exact": literal }])
        );
    }
}

#[test]
fn virtual_service_cors_policy_invalid_methods_and_headers_defer() {
    // allowMethods/allowHeaders/exposeHeaders are copied verbatim into the
    // plugin config, whose construction rejects invalid tokens — such a
    // policy must be non-translatable (deferred) everywhere instead of
    // failing CorsPlugin construction after translation.
    for (key, value) in [
        ("allowMethods", "not a method"),
        ("allowHeaders", "bad header"),
        ("exposeHeaders", "bad header"),
    ] {
        let mut cors_policy = serde_json::json!({
            "allowOrigins": [{"exact": "https://a.example"}]
        });
        cors_policy[key] = serde_json::json!([value]);
        let translated = translate_k8s_objects(
            &[k8s_object(
                "VirtualService",
                "vs-bad-tokens",
                serde_json::json!({
                    "hosts": ["svc.default.svc.cluster.local"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/"}}],
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": cors_policy
                    }]
                }),
            )],
            k8s_options(),
        )
        .expect("VirtualService translates");
        assert!(
            translated
                .config
                .mesh
                .as_ref()
                .map(|mesh| mesh.virtual_service_cors_policies.is_empty())
                .unwrap_or(true),
            "invalid {key} `{value}` must not ride the mesh slice"
        );
        assert!(
            !translated
                .config
                .plugin_configs
                .iter()
                .any(|plugin| plugin.plugin_name == "cors"),
            "invalid {key} `{value}` must not project a gateway cors plugin"
        );
    }
}

#[test]
fn virtual_service_cors_policy_export_to_gates_slice_visibility() {
    use ferrum_edge::modes::mesh::slice::{MeshSlice, MeshSliceRequest};

    let mesh_yaml = |export_to: &str| -> MeshConfig {
        serde_yaml::from_str(&format!(
            r#"
workloads:
  - spiffe_id: spiffe://cluster.local/ns/producer/sa/svc
    service_name: svc
    namespace: producer
    trust_domain: cluster.local
    service_account: svc
    addresses: ["10.0.0.9"]
    ports:
      - port: 8080
        protocol: http
        name: http
    selector:
      namespace: producer
services:
  - name: svc
    namespace: producer
    ports:
      - port: 8080
        protocol: http
        name: http
    workloads:
      - spiffe_id: spiffe://cluster.local/ns/producer/sa/svc
virtual_service_cors_policies:
  - name: svc-cors
    namespace: producer
    host: svc.producer.svc.cluster.local
{export_to}
    cors:
      allowed_origins:
        - exact: "https://fixture.example"
"#
        ))
        .expect("mesh yaml parses")
    };
    let request = |namespace: &str| MeshSliceRequest {
        node_id: "n1".to_string(),
        namespace: namespace.to_string(),
        ..MeshSliceRequest::default()
    };
    let config_for = |export_to: &str| GatewayConfig {
        mesh: Some(Box::new(mesh_yaml(export_to))),
        ..GatewayConfig::default()
    };

    // exportTo ["."] is namespace-local: a consumer slice in another
    // namespace must NOT receive the policy, the producer's own must.
    let consumer =
        MeshSlice::from_gateway_config(&config_for("    export_to: [\".\"]"), request("consumer"));
    assert!(
        consumer.virtual_service_cors_policies.is_empty(),
        "namespace-local VS CORS must not leak to another namespace's slice"
    );
    let producer =
        MeshSlice::from_gateway_config(&config_for("    export_to: [\".\"]"), request("producer"));
    assert_eq!(producer.virtual_service_cors_policies.len(), 1);

    // "*" is public; an OMITTED export_to on the native/file source is
    // namespace-local by Ferrum convention (matching ServiceEntry).
    let public =
        MeshSlice::from_gateway_config(&config_for("    export_to: [\"*\"]"), request("consumer"));
    assert_eq!(public.virtual_service_cors_policies.len(), 1);
    let omitted = MeshSlice::from_gateway_config(&config_for(""), request("consumer"));
    assert!(omitted.virtual_service_cors_policies.is_empty());
}

#[test]
fn virtual_service_cors_policy_exact_star_projects_and_other_wildcards_stay_literal() {
    let translated_star = translate_k8s_objects(
        &[k8s_object(
            "VirtualService",
            "vs-exact-star",
            serde_json::json!({
                "hosts": ["svc.default.svc.cluster.local"],
                "http": [{
                    "match": [{"uri": {"prefix": "/"}}],
                    "route": [{"destination": {
                        "host": "svc.default.svc.cluster.local",
                        "port": {"number": 8080}
                    }}],
                    "corsPolicy": {"allowOrigins": [{"exact": "*"}]}
                }]
            }),
        )],
        k8s_options(),
    )
    .expect("exact star translates");
    assert_eq!(
        translated_star
            .config
            .mesh
            .as_ref()
            .expect("mesh block")
            .virtual_service_cors_policies
            .len(),
        1
    );
    let star_plugin = translated_star
        .config
        .plugin_configs
        .iter()
        .find(|plugin| plugin.plugin_name == "cors")
        .expect("exact star projects a gateway CORS plugin");
    assert_eq!(
        star_plugin.config["allowed_origins"],
        serde_json::json!([{ "exact": "*" }])
    );
    assert_eq!(
        star_plugin.config["unmatched_preflights"],
        serde_json::json!("forward")
    );

    // The native cors plugin cannot combine `Access-Control-Allow-Origin: *`
    // with credentials and would silently disable the credential flag. Keep
    // both Istio spellings deferred until the concrete request origin can be
    // reflected safely, rather than weakening the source policy in transit.
    for cors_policy in [
        serde_json::json!({
            "allowOrigins": [{"exact": "*"}],
            "allowCredentials": true
        }),
        serde_json::json!({
            "allowOrigin": ["*"],
            "allowCredentials": true
        }),
    ] {
        let translated = translate_k8s_objects(
            &[k8s_object(
                "VirtualService",
                "vs-credentialed-star",
                serde_json::json!({
                    "hosts": ["svc.default.svc.cluster.local"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/"}}],
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": cors_policy
                    }]
                }),
            )],
            k8s_options(),
        )
        .expect("credentialed exact star leaves routing translated");
        assert!(
            translated
                .config
                .mesh
                .as_ref()
                .map(|mesh| mesh.virtual_service_cors_policies.is_empty())
                .unwrap_or(true),
            "credentialed exact star must not ride the mesh slice"
        );
        assert!(
            !translated
                .config
                .plugin_configs
                .iter()
                .any(|plugin| plugin.plugin_name == "cors"),
            "credentialed exact star must not project a credential-stripping cors plugin"
        );
    }

    // Issue #3254: every OTHER wildcard-shaped exact is a LITERAL matcher. It
    // projects (it is not deferred) and must reach the plugin as
    // `{"exact": <source>}` — never allow-all, and never the plain-string form
    // that would read it as native wildcard-subdomain syntax.
    for wildcard in ["*.example.com", "**"] {
        let translated = translate_k8s_objects(
            &[k8s_object(
                "VirtualService",
                "vs-wildcard-exact",
                serde_json::json!({
                    "hosts": ["svc.default.svc.cluster.local"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/"}}],
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": {"allowOrigins": [{"exact": wildcard}]}
                    }]
                }),
            )],
            k8s_options(),
        )
        .expect("VirtualService translates");
        let plugin = translated
            .config
            .plugin_configs
            .iter()
            .find(|plugin| plugin.plugin_name == "cors")
            .unwrap_or_else(|| panic!("literal wildcard exact `{wildcard}` must project"));
        assert_eq!(
            plugin.config["allowed_origins"],
            serde_json::json!([{ "exact": wildcard }]),
            "wildcard-shaped exact `{wildcard}` must stay a literal matcher"
        );
        let carried = translated
            .config
            .mesh
            .as_ref()
            .expect("mesh block")
            .virtual_service_cors_policies
            .first()
            .unwrap_or_else(|| panic!("literal wildcard exact `{wildcard}` must ride the slice"));
        assert_eq!(
            cors_plugin_config_from_mesh_policy(&carried.cors),
            plugin.config
        );
    }
}

#[test]
fn virtual_service_credentialed_unbounded_origin_matchers_are_deferred() {
    // Issues #4521 / #4522: the breadth classifier the credentials interlock
    // uses is shared with the Istio translator, so a credentialed `corsPolicy`
    // whose origin matcher does not constrain the host is now DEFERRED rather
    // than projected onto a plugin that would refuse to construct.
    //
    // - a bare `scheme://host` prefix is matched with an unbounded
    //   `starts_with`, so it also admits `https://app.example.com.evil.net`;
    // - a hostname-character-class regex full-matches every reserved DNS probe
    //   and is therefore scheme-universal.
    for cors_policy in [
        serde_json::json!({
            "allowOrigins": [{"prefix": "https://app.example.com"}],
            "allowCredentials": true
        }),
        serde_json::json!({
            "allowOrigins": [{"regex": "https://[\\w.-]+"}],
            "allowCredentials": true
        }),
    ] {
        let translated = translate_k8s_objects(
            &[k8s_object(
                "VirtualService",
                "vs-credentialed-unbounded",
                serde_json::json!({
                    "hosts": ["svc.default.svc.cluster.local"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/"}}],
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": cors_policy.clone()
                    }]
                }),
            )],
            k8s_options(),
        )
        .expect("credentialed unbounded matcher leaves routing translated");
        assert!(
            translated
                .config
                .mesh
                .as_ref()
                .map(|mesh| mesh.virtual_service_cors_policies.is_empty())
                .unwrap_or(true),
            "credentialed unbounded matcher must not ride the mesh slice: {cors_policy}"
        );
        assert!(
            !translated
                .config
                .plugin_configs
                .iter()
                .any(|plugin| plugin.plugin_name == "cors"),
            "credentialed unbounded matcher must not project a cors plugin: {cors_policy}"
        );
    }

    // The host-bounded `scheme://host:` prefix still projects with credentials.
    let translated = translate_k8s_objects(
        &[k8s_object(
            "VirtualService",
            "vs-credentialed-bounded",
            serde_json::json!({
                "hosts": ["svc.default.svc.cluster.local"],
                "http": [{
                    "match": [{"uri": {"prefix": "/"}}],
                    "route": [{"destination": {
                        "host": "svc.default.svc.cluster.local",
                        "port": {"number": 8080}
                    }}],
                    "corsPolicy": {
                        "allowOrigins": [{"prefix": "https://app.example.com:"}],
                        "allowCredentials": true
                    }
                }]
            }),
        )],
        k8s_options(),
    )
    .expect("host-bounded credentialed prefix translates");
    let plugin = translated
        .config
        .plugin_configs
        .iter()
        .find(|plugin| plugin.plugin_name == "cors")
        .expect("host-bounded credentialed prefix must project a cors plugin");
    assert_eq!(
        plugin.config["allowed_origins"],
        serde_json::json!([{ "prefix": "https://app.example.com:" }])
    );
}

#[test]
fn virtual_service_cors_policy_skips_gateway_scoped_matches() {
    // http[0]'s CORS is scoped to an ingress gateway via match[].gateways —
    // it must neither donate its policy to the mesh slice nor suppress the
    // later mesh-bound http[1] policy.
    let translated = translate_k8s_objects(
        &[k8s_object(
            "VirtualService",
            "vs-match-gateways",
            serde_json::json!({
                "hosts": ["svc.default.svc.cluster.local"],
                "gateways": ["mesh", "ingress-gw"],
                "http": [
                    {
                        "match": [{"uri": {"prefix": "/ingress"}, "gateways": ["ingress-gw"]}],
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": {"allowOrigins": [{"exact": "https://ingress-only.example"}]}
                    },
                    {
                        "match": [{"uri": {"prefix": "/"}, "gateways": ["mesh"]}],
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": {"allowOrigins": [{"exact": "https://mesh.example"}]}
                    }
                ]
            }),
        )],
        k8s_options(),
    )
    .expect("VirtualService translates");
    let mesh = translated.config.mesh.as_ref().expect("mesh block");
    assert_eq!(mesh.virtual_service_cors_policies.len(), 1);
    assert_eq!(
        cors_plugin_config_from_mesh_policy(&mesh.virtual_service_cors_policies[0].cors)["allowed_origins"],
        serde_json::json!([{ "exact": "https://mesh.example" }]),
        "the mesh-bound entry's policy must be carried, not the ingress-scoped first entry's"
    );
}

#[test]
fn virtual_service_cors_synthesis_is_sidecar_topology_only() {
    // Ambient also materializes __mesh-outbound-* routes, but VS CORS is a
    // client-SIDECAR behavior (the GA row's scope) — no plugin may be
    // synthesized for sidecarless topologies.
    let mesh: MeshConfig = serde_yaml::from_str(
        r#"
workloads:
  - spiffe_id: spiffe://cluster.local/ns/default/sa/svc
    service_name: svc
    namespace: default
    trust_domain: cluster.local
    service_account: svc
    addresses: ["10.0.0.9"]
    ports:
      - port: 8080
        protocol: http
        name: http
    selector:
      namespace: default
services:
  - name: svc
    namespace: default
    ports:
      - port: 8080
        protocol: http
        name: http
    workloads:
      - spiffe_id: spiffe://cluster.local/ns/default/sa/svc
virtual_service_cors_policies:
  - name: svc-cors
    namespace: default
    host: svc
    cors:
      allowed_origins:
        - exact: "https://fixture.example"
"#,
    )
    .expect("mesh yaml parses");
    let config = GatewayConfig {
        mesh: Some(Box::new(mesh)),
        ..GatewayConfig::default()
    };
    let ambient_runtime = MeshRuntimeConfig {
        topology: MeshTopology::Ambient,
        ..runtime()
    };
    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &ambient_runtime)
        .expect("mesh config");
    assert!(
        prepared
            .proxies
            .iter()
            .any(|proxy| proxy.id.starts_with("__mesh-outbound-")),
        "ambient still materializes outbound routes"
    );
    assert!(
        !prepared
            .plugin_configs
            .iter()
            .any(|plugin| plugin.id.starts_with("__mesh-cors-")),
        "no cors plugin may be synthesized for a sidecarless topology"
    );
}

#[test]
fn virtual_service_cors_policy_wildcard_padding_and_predicate_scoping() {
    // A whitespace-padded exact is a LITERAL matcher carried byte-for-byte
    // (issue #3254). The security property is that padding can never be
    // trimmed into something WIDER: " *" must stay the literal string " *",
    // never Istio's allow-all `*`, and a padded wildcard shape must never
    // become the plugin's native wildcard-subdomain syntax.
    for padded in [" *", " *.example.com", "*.example.com "] {
        let translated = translate_k8s_objects(
            &[k8s_object(
                "VirtualService",
                "vs-padded-wildcard",
                serde_json::json!({
                    "hosts": ["svc.default.svc.cluster.local"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/"}}],
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": {"allowOrigins": [{"exact": padded}]}
                    }]
                }),
            )],
            k8s_options(),
        )
        .expect("VirtualService translates");
        let plugin = translated
            .config
            .plugin_configs
            .iter()
            .find(|plugin| plugin.plugin_name == "cors")
            .unwrap_or_else(|| panic!("padded literal exact `{padded}` must project"));
        assert_eq!(
            plugin.config["allowed_origins"],
            serde_json::json!([{ "exact": padded }]),
            "padded exact `{padded}` must be carried verbatim, never trimmed into a wider matcher"
        );
        let carried = translated
            .config
            .mesh
            .as_ref()
            .expect("mesh block")
            .virtual_service_cors_policies
            .first()
            .unwrap_or_else(|| panic!("padded literal exact `{padded}` must ride the slice"));
        assert_eq!(
            cors_plugin_config_from_mesh_policy(&carried.cors),
            plugin.config
        );
    }

    // Values that are not `scheme://host[:port]` origins are still valid
    // LITERAL matchers: they are carried verbatim and can only ever match an
    // Origin header equal to that exact string. The origin grammar belongs to
    // the plugin's NATIVE plain-string form, which this path no longer uses,
    // so nothing here can be canonicalized into a wider matcher.
    for literal in [
        " https://app.example",
        "https://app.example ",
        "https://app.example/",
        "https://app.example/path",
        "https://app.example/foo/..",
        "https://app.example/%2e%2e",
        "https://user:pw@app.example",
        "ftp://app.example",
        "not a url",
    ] {
        let translated = translate_k8s_objects(
            &[k8s_object(
                "VirtualService",
                "vs-invalid-exact",
                serde_json::json!({
                    "hosts": ["svc.default.svc.cluster.local"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/"}}],
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": {"allowOrigins": [{"exact": literal}]}
                    }]
                }),
            )],
            k8s_options(),
        )
        .expect("VirtualService translates");
        let plugin = translated
            .config
            .plugin_configs
            .iter()
            .find(|plugin| plugin.plugin_name == "cors")
            .unwrap_or_else(|| panic!("literal exact `{literal}` must project"));
        assert_eq!(
            plugin.config["allowed_origins"],
            serde_json::json!([{ "exact": literal }])
        );
        ferrum_edge::plugins::validate_plugin_config("cors", &plugin.config)
            .expect("projected literal CORS config constructs");
    }

    // An EARLIER sidecar-applicable predicate-scoped entry SUPPRESSES the
    // carry (codex round 7): Istio routes `/api` through the scoped entry
    // (its own CORS), so promoting the later catch-all's policy host-wide
    // would enforce the wrong CORS on `/api` traffic — the materialized mesh
    // route has no path predicates to keep the two apart.
    let predicate_scoped = translate_k8s_objects(
        &[k8s_object(
            "VirtualService",
            "vs-predicate-scoped",
            serde_json::json!({
                "hosts": ["svc.default.svc.cluster.local"],
                "http": [
                    {
                        "match": [{"uri": {"prefix": "/api"}}],
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": {"allowOrigins": [{"exact": "https://api-only.example"}]}
                    },
                    {
                        "match": [{"uri": {"prefix": "/"}}],
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": {"allowOrigins": [{"exact": "https://host-wide.example"}]}
                    }
                ]
            }),
        )],
        k8s_options(),
    )
    .expect("VirtualService translates");
    assert!(
        predicate_scoped
            .config
            .mesh
            .as_ref()
            .map(|mesh| mesh.virtual_service_cors_policies.is_empty())
            .unwrap_or(true),
        "an earlier scoped entry must suppress a later host-wide carry"
    );

    // Reversed order: the catch-all comes FIRST, so it wins all host traffic
    // in Istio's in-order evaluation and its policy carries — the later
    // scoped entry can never win traffic and is irrelevant.
    let host_wide_first = translate_k8s_objects(
        &[k8s_object(
            "VirtualService",
            "vs-host-wide-first",
            serde_json::json!({
                "hosts": ["svc.default.svc.cluster.local"],
                "http": [
                    {
                        "match": [{"uri": {"prefix": "/"}}],
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": {"allowOrigins": [{"exact": "https://host-wide.example"}]}
                    },
                    {
                        "match": [{"uri": {"prefix": "/api"}}],
                        "route": [{"destination": {
                            "host": "svc.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }}],
                        "corsPolicy": {"allowOrigins": [{"exact": "https://api-only.example"}]}
                    }
                ]
            }),
        )],
        k8s_options(),
    )
    .expect("VirtualService translates");
    let mesh = host_wide_first.config.mesh.as_ref().expect("mesh block");
    assert_eq!(mesh.virtual_service_cors_policies.len(), 1);
    assert_eq!(
        cors_plugin_config_from_mesh_policy(&mesh.virtual_service_cors_policies[0].cors)["allowed_origins"],
        serde_json::json!([{ "exact": "https://host-wide.example" }]),
        "a first host-wide entry's policy carries; later scoped entries are unreachable"
    );

    // A VS whose ONLY corsPolicy-bearing entries are predicate-scoped carries
    // nothing (header-predicate variant exercises the fail-closed default arm).
    let scoped_only = translate_k8s_objects(
        &[k8s_object(
            "VirtualService",
            "vs-scoped-only",
            serde_json::json!({
                "hosts": ["svc.default.svc.cluster.local"],
                "http": [{
                    "match": [{
                        "uri": {"prefix": "/"},
                        "headers": {"x-canary": {"exact": "true"}}
                    }],
                    "route": [{"destination": {
                        "host": "svc.default.svc.cluster.local",
                        "port": {"number": 8080}
                    }}],
                    "corsPolicy": {"allowOrigins": [{"exact": "https://canary.example"}]}
                }]
            }),
        )],
        k8s_options(),
    )
    .expect("VirtualService translates");
    assert!(
        scoped_only
            .config
            .mesh
            .as_ref()
            .map(|mesh| mesh.virtual_service_cors_policies.is_empty())
            .unwrap_or(true),
        "a header-scoped corsPolicy must not be promoted host-wide"
    );
}

// ── issue #3775: http2MaxRequests is the destination ACTIVE-REQUEST budget ──
//
// Istio's `connectionPool.http.http2MaxRequests` is "the maximum number of
// active requests to a destination, applicable to both HTTP1.1 and HTTP2", while
// the neighbouring `maxConcurrentStreams` is the per-HTTP/2-connection stream
// control. The two must land on DIFFERENT slots: one on the destination-wide
// admission budget, the other on the H2 transport builder. Projecting the
// request budget onto the transport knob is the defect #3775 filed — an
// operator would see the field accepted while ordinary HTTP/1.1 traffic and
// every extra connection bypassed the ceiling.

#[test]
fn destination_rule_http2_max_requests_and_max_concurrent_streams_project_to_distinct_slots() {
    let translated = translate_k8s_objects(
        &[k8s_object(
            "DestinationRule",
            "reviews-dr",
            serde_json::json!({
                "host": "reviews.default.svc.cluster.local",
                "trafficPolicy": {
                    "connectionPool": {"http": {
                        "http2MaxRequests": 32,
                        "maxConcurrentStreams": 128
                    }}
                }
            }),
        )],
        k8s_options(),
    )
    .expect("DestinationRule translates");

    let http = translated
        .config
        .mesh
        .as_ref()
        .expect("mesh block")
        .destination_rules
        .first()
        .expect("destination rule")
        .traffic_policy
        .as_ref()
        .expect("traffic policy")
        .connection_pool_http
        .as_ref()
        .expect("http overlay");
    assert_eq!(
        http.http2_max_requests,
        Some(32),
        "http2MaxRequests must carry the destination active-request budget"
    );
    assert_eq!(
        http.max_concurrent_streams,
        Some(128),
        "maxConcurrentStreams must carry the per-connection stream limit"
    );
}

#[test]
fn destination_rule_http2_max_requests_does_not_program_the_h2_stream_knob() {
    use ferrum_edge::modes::mesh::config::MeshConnectionPoolHttp;

    let mut config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![upstream()],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: Some(MeshTrafficPolicy {
                    connection_pool_http: Some(MeshConnectionPoolHttp {
                        http2_max_requests: Some(32),
                        ..MeshConnectionPoolHttp::default()
                    }),
                    ..MeshTrafficPolicy::default()
                }),
                port_level_settings: HashMap::new(),
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");
    let inherited = prepared.proxies[0]
        .dispatch_port_override_fallback
        .as_ref()
        .expect("top-level HTTP fields project as a fallback");
    assert_eq!(inherited.http2_max_requests, Some(32));
    assert_eq!(
        inherited.h2_max_concurrent_streams, None,
        "http2MaxRequests must NOT be projected as an HTTP/2 per-connection stream cap: a \
         SETTINGS value is per connection, is replaceable by the peer, and does not apply to \
         HTTP/1.1 at all (issue #3775)"
    );
}

#[test]
fn destination_rule_max_concurrent_streams_projects_only_to_the_transport_knob() {
    use ferrum_edge::modes::mesh::config::MeshConnectionPoolHttp;

    let mut port_level_settings = HashMap::new();
    port_level_settings.insert(
        8080,
        MeshTrafficPolicy {
            connection_pool_http: Some(MeshConnectionPoolHttp {
                max_concurrent_streams: Some(64),
                ..MeshConnectionPoolHttp::default()
            }),
            ..MeshTrafficPolicy::default()
        },
    );
    let mut config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![upstream()],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: None,
                port_level_settings,
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");
    let port_override = prepared.upstreams[0]
        .port_overrides
        .get(&8080)
        .expect("port 8080 override");
    assert_eq!(port_override.h2_max_concurrent_streams, Some(64));
    assert_eq!(
        port_override.http2_max_requests, None,
        "maxConcurrentStreams must not consume the destination request budget"
    );
}

#[test]
fn destination_rule_http2_max_requests_precedence_is_port_over_subset_over_top_level() {
    use ferrum_edge::modes::mesh::config::{MeshConnectionPoolHttp, MeshSubset};

    let mut port_level_settings = HashMap::new();
    port_level_settings.insert(
        8080,
        MeshTrafficPolicy {
            connection_pool_http: Some(MeshConnectionPoolHttp {
                http2_max_requests: Some(3),
                ..MeshConnectionPoolHttp::default()
            }),
            ..MeshTrafficPolicy::default()
        },
    );
    let mut stable = proxy();
    stable.id = "reviews-stable".to_string();
    stable.upstream_subset = Some("stable".to_string());
    let mut unmatched = proxy();
    unmatched.id = "reviews-unmatched".to_string();

    let mut config = GatewayConfig {
        proxies: vec![stable, unmatched],
        upstreams: vec![upstream()],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: Some(MeshTrafficPolicy {
                    connection_pool_http: Some(MeshConnectionPoolHttp {
                        http2_max_requests: Some(100),
                        ..MeshConnectionPoolHttp::default()
                    }),
                    ..MeshTrafficPolicy::default()
                }),
                port_level_settings,
                subsets: vec![MeshSubset {
                    name: "stable".to_string(),
                    labels: HashMap::from([("version".to_string(), "stable".to_string())]),
                    traffic_policy: Some(MeshTrafficPolicy {
                        connection_pool_http: Some(MeshConnectionPoolHttp {
                            http2_max_requests: Some(7),
                            ..MeshConnectionPoolHttp::default()
                        }),
                        ..MeshTrafficPolicy::default()
                    }),
                }],
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");
    let fallback_for = |id: &str| {
        prepared
            .proxies
            .iter()
            .find(|proxy| proxy.id == id)
            .and_then(|proxy| proxy.dispatch_port_override_fallback.as_ref())
            .expect("inherited HTTP policy")
            .http2_max_requests
    };
    assert_eq!(
        fallback_for("reviews-stable"),
        Some(7),
        "the selected subset's budget must overlay the top-level one"
    );
    assert_eq!(
        fallback_for("reviews-unmatched"),
        Some(100),
        "an unmatched destination keeps the top-level budget"
    );
    assert_eq!(
        prepared.upstreams[0]
            .port_overrides
            .get(&8080)
            .expect("port 8080 override")
            .http2_max_requests,
        Some(3),
        "an explicit portLevelSettings budget wins for that destination port"
    );
}

// ── Top-level connectTimeout on proxy-less relay upstreams (issue #7232) ──
//
// Raw-TCP egress upstreams are referenced by no config proxy; the relay the
// router synthesizes reads the connect timeout from the upstream's per-port
// overrides. A top-level `connectionPool.tcp.connectTimeout` must therefore be
// seeded onto those port slots, as it already was for UDP egress upstreams.

/// A Sidecar client slice with one in-mesh `db` service exposing raw TCP 5432
/// beside HTTP 8080, backed by one workload, and a DestinationRule for it.
fn raw_tcp_destination_rule_config(
    traffic_policy: Option<MeshTrafficPolicy>,
    port_level_settings: HashMap<u16, MeshTrafficPolicy>,
) -> GatewayConfig {
    let mut db = workload_for("db", "default", [("app", "db")], ["10.0.0.7"]);
    db.ports = vec![
        WorkloadPort {
            port: 5432,
            protocol: AppProtocol::Tcp,
            name: Some("tcp".to_string()),
        },
        WorkloadPort {
            port: 8080,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
        },
    ];
    let mut service = service_for("db", "default", &[&db]);
    // Raw-TCP egress is keyed by the Service VIP; the per-port TCP upstream
    // materializes only for a Service that has one.
    service.cluster_ips = vec!["10.96.0.60".to_string()];
    service.ports = vec![
        ServicePort {
            port: 5432,
            protocol: AppProtocol::Tcp,
            name: Some("tcp".to_string()),
            target_port: None,
        },
        ServicePort {
            port: 8080,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
            target_port: None,
        },
    ];
    GatewayConfig {
        mesh: Some(Box::new(MeshConfig {
            workloads: vec![db],
            services: vec![service],
            destination_rules: vec![MeshDestinationRule {
                name: "db-dr".to_string(),
                namespace: "default".to_string(),
                host: "db.default.svc.cluster.local".to_string(),
                traffic_policy,
                port_level_settings,
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    }
}

fn sidecar_client_runtime() -> MeshRuntimeConfig {
    let mut runtime = runtime();
    runtime.workload_spiffe_id = Some("spiffe://cluster.local/ns/default/sa/client".to_string());
    runtime
}

fn port_connect_timeout(config: &GatewayConfig, upstream_id: &str, port: u16) -> Option<u64> {
    config
        .upstreams
        .iter()
        .find(|upstream| upstream.id == upstream_id)
        .unwrap_or_else(|| panic!("upstream {upstream_id} materialized"))
        .port_overrides
        .get(&port)
        .and_then(|slot| slot.connect_timeout_ms)
}

const DB_TCP_UPSTREAM: &str = "__mesh-out-tcp-upstream-default-db-5432";
const DB_HTTP_UPSTREAM: &str = "__mesh-out-upstream-default-db-8080";

#[test]
fn destination_rule_top_level_connect_timeout_reaches_raw_tcp_egress_upstream() {
    let config = raw_tcp_destination_rule_config(
        Some(MeshTrafficPolicy {
            connect_timeout_ms: Some(750),
            ..MeshTrafficPolicy::default()
        }),
        HashMap::new(),
    );

    let prepared =
        prepare_gateway_config_via_mesh_slice_with_fixtures(config, &sidecar_client_runtime())
            .expect("mesh config");

    assert_eq!(
        port_connect_timeout(&prepared, DB_TCP_UPSTREAM, 5432),
        Some(750),
        "top-level connectTimeout must seed the raw-TCP relay's policy port"
    );
    // HTTP upstreams reach config proxies, which apply the top-level value
    // themselves; a seeded port slot would outrank a subset connectTimeout.
    assert_eq!(
        port_connect_timeout(&prepared, DB_HTTP_UPSTREAM, 8080),
        None
    );
    let http_proxy = prepared
        .proxies
        .iter()
        .find(|proxy| proxy.upstream_id.as_deref() == Some(DB_HTTP_UPSTREAM))
        .expect("HTTP outbound route");
    assert_eq!(http_proxy.backend_connect_timeout_ms, 750);
}

#[test]
fn destination_rule_port_level_connect_timeout_wins_over_top_level_on_raw_tcp() {
    let config = raw_tcp_destination_rule_config(
        Some(MeshTrafficPolicy {
            connect_timeout_ms: Some(750),
            ..MeshTrafficPolicy::default()
        }),
        HashMap::from([(
            5432u16,
            MeshTrafficPolicy {
                connect_timeout_ms: Some(300),
                ..MeshTrafficPolicy::default()
            },
        )]),
    );

    let prepared =
        prepare_gateway_config_via_mesh_slice_with_fixtures(config, &sidecar_client_runtime())
            .expect("mesh config");

    assert_eq!(
        port_connect_timeout(&prepared, DB_TCP_UPSTREAM, 5432),
        Some(300),
        "portLevelSettings must win over the top-level seed"
    );
}

// ── Phantom portLevelSettings port on per-port upstreams (issue #7763) ──

#[derive(Clone, Default)]
struct PortPolicyLogs(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl PortPolicyLogs {
    fn lines(&self) -> Vec<String> {
        let bytes = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        String::from_utf8_lossy(&bytes)
            .lines()
            .map(str::to_string)
            .collect()
    }
}

impl std::io::Write for PortPolicyLogs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for PortPolicyLogs {
    type Writer = PortPolicyLogs;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

const PHANTOM_PORT_WARNING: &str =
    "DestinationRule portLevelSettings entry references a port not used by any target; skipping";
const SIBLING_PORT_DEBUG: &str =
    "DestinationRule portLevelSettings entry belongs to a sibling per-port upstream; skipping here";

/// Every mesh outbound upstream is per port, so a `portLevelSettings` key other
/// than an upstream's own port used to take the "sibling per-port upstream"
/// DEBUG branch even when no sibling owns it. A port the Service never declared
/// is a phantom: it must warn (once per rule and port, not once per upstream)
/// and land nowhere, while a real sibling's port stays a DEBUG skip.
#[test]
fn destination_rule_phantom_port_on_per_port_upstreams_warns_once() {
    let timeout = |ms: u64| MeshTrafficPolicy {
        connect_timeout_ms: Some(ms),
        ..MeshTrafficPolicy::default()
    };
    // `db` declares 5432 (tcp) and 8080 (http); 5433 is a typo for 5432.
    let config = raw_tcp_destination_rule_config(
        None,
        HashMap::from([
            (5432u16, timeout(300)),
            (8080u16, timeout(400)),
            (5433u16, timeout(999)),
        ]),
    );

    let logs = PortPolicyLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_target(false)
        .without_time()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(logs.clone())
        .finish();
    crate::diagnostic_test_interest::ensure_interest_floor();
    let prepared = {
        let _guard = tracing::subscriber::set_default(subscriber);
        prepare_gateway_config_via_mesh_slice_with_fixtures(config, &sidecar_client_runtime())
            .expect("mesh config")
    };

    let lines = logs.lines();
    let phantom_warnings: Vec<&String> = lines
        .iter()
        .filter(|line| line.contains("WARN") && line.contains(PHANTOM_PORT_WARNING))
        .collect();
    assert_eq!(
        phantom_warnings.len(),
        1,
        "the phantom port must warn exactly once for the rule, not once per per-port \
         upstream, and the declared ports 5432/8080 must not warn at all; got \
         {phantom_warnings:#?}"
    );
    // Mesh diagnostics withhold scalar values, so check the warning carries
    // the rule, upstream and port fields rather than their values.
    assert!(
        ["rule=", "upstream=", "port="]
            .iter()
            .all(|field| phantom_warnings[0].contains(field)),
        "the warning carries the rule, upstream and phantom port fields: {}",
        phantom_warnings[0]
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains("DEBUG") && line.contains(SIBLING_PORT_DEBUG)),
        "a port a sibling per-port upstream owns keeps the DEBUG skip"
    );

    // The phantom entry lands on neither per-port upstream; the real entry
    // still reaches its own upstream.
    for upstream_id in [DB_TCP_UPSTREAM, DB_HTTP_UPSTREAM] {
        assert_eq!(
            port_connect_timeout(&prepared, upstream_id, 5433),
            None,
            "{upstream_id} must not carry the phantom port's policy"
        );
    }
    assert_eq!(
        port_connect_timeout(&prepared, DB_TCP_UPSTREAM, 5432),
        Some(300)
    );
}

// ── Stale `hash_on` after switching to a non-hash algorithm (issue #7232) ──

#[test]
fn destination_rule_simple_load_balancer_clears_a_stale_upstream_hash_key() {
    let mut operator_upstream = upstream();
    operator_upstream.algorithm = LoadBalancerAlgorithm::ConsistentHashing;
    operator_upstream.hash_on = Some("header:x-user".to_string());
    let mut config = GatewayConfig {
        upstreams: vec![operator_upstream],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: Some(MeshTrafficPolicy {
                    load_balancer: Some(MeshLoadBalancer::Simple(MeshSimpleLb::RoundRobin)),
                    ..MeshTrafficPolicy::default()
                }),
                port_level_settings: HashMap::new(),
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");

    assert_eq!(
        prepared.upstreams[0].algorithm,
        LoadBalancerAlgorithm::RoundRobin
    );
    assert_eq!(
        prepared.upstreams[0].hash_on, None,
        "a non-hash algorithm must not keep a hash key"
    );
}

#[test]
fn later_simple_destination_rule_clears_an_earlier_rules_hash_key() {
    let rule = |name: &str, load_balancer: MeshLoadBalancer| MeshDestinationRule {
        name: name.to_string(),
        namespace: "default".to_string(),
        host: "reviews.default.svc.cluster.local".to_string(),
        traffic_policy: Some(MeshTrafficPolicy {
            load_balancer: Some(load_balancer),
            ..MeshTrafficPolicy::default()
        }),
        port_level_settings: HashMap::new(),
        subsets: Vec::new(),
        export_to: vec!["*".to_string()],
    };
    let mut config = GatewayConfig {
        upstreams: vec![upstream()],
        mesh: Some(Box::new(MeshConfig {
            // Applied in (namespace, name) order: `a-hash` then `b-round-robin`.
            destination_rules: vec![
                rule(
                    "b-round-robin",
                    MeshLoadBalancer::Simple(MeshSimpleLb::RoundRobin),
                ),
                rule(
                    "a-hash",
                    MeshLoadBalancer::ConsistentHash(MeshConsistentHash {
                        http_header_name: Some("x-user".to_string()),
                        http_cookie_name: None,
                        use_source_ip: false,
                    }),
                ),
            ],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");

    assert_eq!(
        prepared.upstreams[0].algorithm,
        LoadBalancerAlgorithm::RoundRobin
    );
    assert_eq!(prepared.upstreams[0].hash_on, None);
}

#[test]
fn destination_rule_outlier_extended_fields_overlay_and_defaults() {
    use ferrum_edge::modes::mesh::config::MeshSubset;
    let mut port_level_settings = HashMap::new();
    port_level_settings.insert(
        8080,
        MeshTrafficPolicy {
            outlier_detection: Some(MeshOutlierDetection {
                consecutive_local_origin_failures: Some(0),
                ..Default::default()
            }),
            ..MeshTrafficPolicy::default()
        },
    );

    let mut config = GatewayConfig {
        proxies: vec![proxy()],
        upstreams: vec![upstream()],
        mesh: Some(Box::new(MeshConfig {
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr-ext".to_string(),
                namespace: "default".to_string(),
                host: "reviews.default.svc.cluster.local".to_string(),
                traffic_policy: Some(MeshTrafficPolicy {
                    outlier_detection: Some(MeshOutlierDetection {
                        consecutive_errors: Some(4),
                        consecutive_gateway_errors: Some(2),
                        split_external_local_origin_errors: Some(true),
                        min_health_percent: Some(50),
                        ..Default::default()
                    }),
                    ..MeshTrafficPolicy::default()
                }),
                port_level_settings,
                subsets: vec![MeshSubset {
                    name: "v1".to_string(),
                    labels: HashMap::from([("version".to_string(), "v1".to_string())]),
                    traffic_policy: Some(MeshTrafficPolicy {
                        outlier_detection: Some(MeshOutlierDetection {
                            consecutive_gateway_errors: Some(0),
                            min_health_percent: Some(0),
                            ..Default::default()
                        }),
                        ..MeshTrafficPolicy::default()
                    }),
                }],
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime())
        .expect("mesh config");
    let upstream = &prepared.upstreams[0];

    let top_passive = upstream
        .health_checks
        .as_ref()
        .and_then(|hc| hc.passive.as_ref())
        .expect("top-level passive health");
    assert_eq!(top_passive.unhealthy_threshold, 4);
    assert_eq!(top_passive.consecutive_gateway_errors, Some(2));
    assert!(top_passive.split_external_local_origin_errors);
    assert_eq!(
        top_passive.consecutive_local_origin_failures,
        Some(5),
        "omitted consecutiveLocalOriginFailures defaults to 5 when split=true"
    );
    assert_eq!(top_passive.min_health_percent, Some(50));

    let subset_passive = upstream
        .resolved_subset_tls
        .get("v1")
        .and_then(|p| p.passive_health_check.as_ref())
        .expect("subset passive health");
    assert_eq!(
        subset_passive.consecutive_gateway_errors, None,
        "subset consecutiveGatewayErrors=0 disables inherited gateway detector"
    );
    assert_eq!(
        subset_passive.min_health_percent, None,
        "subset minHealthPercent=0 clears inherited min_health_percent"
    );
    assert!(subset_passive.split_external_local_origin_errors);
    assert_eq!(subset_passive.consecutive_local_origin_failures, Some(5));

    let port_passive = upstream
        .port_overrides
        .get(&8080)
        .and_then(|p| p.passive_health_check.as_ref())
        .expect("port 8080 passive health");
    assert!(port_passive.split_external_local_origin_errors);
    assert_eq!(
        port_passive.consecutive_local_origin_failures,
        Some(0),
        "explicit consecutiveLocalOriginFailures=0 is preserved as disabled even with split=true"
    );
    assert_eq!(port_passive.consecutive_gateway_errors, Some(2));
    assert_eq!(port_passive.min_health_percent, Some(50));
}
