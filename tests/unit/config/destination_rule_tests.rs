//! Tests for DestinationRule runtime support:
//! - SubsetDefinition / SubsetTrafficPolicy serde round-trip
//! - PassiveHealthCheck optional-field serde and unknown-field rejection
//! - Upstream subset validation (duplicate names, empty labels, max count)
//! - Proxy upstream_subset validation
//! - retired pool_max_requests_per_connection is refused

use ferrum_edge::config::types::{
    GatewayConfig, H2UpgradePolicy, LoadBalancerAlgorithm, PassiveHealthCheck, Proxy,
    SubsetDefinition, SubsetTrafficPolicy, Upstream, UpstreamTarget,
};
use ferrum_edge::time_compat::UtcTimestamp;
use std::collections::HashMap;

// ── SubsetDefinition / SubsetTrafficPolicy serde ─────────────────────────────

#[test]
fn subset_definition_round_trip_json() {
    let subset = SubsetDefinition {
        name: "canary".into(),
        labels: HashMap::from([("version".into(), "v2".into())]),
        traffic_policy: Some(SubsetTrafficPolicy {
            load_balancer_algorithm: Some(LoadBalancerAlgorithm::Random),
            hash_on: Some("header:x-user".into()),
            tls: None,
            connect_timeout_ms: None,
            h2_upgrade_policy: Some(H2UpgradePolicy::DoNotUpgrade),
            max_retries: Some(2),
            http1_max_pending_requests: Some(7),
            http_idle_timeout_ms: None,
            http2_max_requests: None,
            h2_max_concurrent_streams: None,
            passive_health_check: None,
        }),
    };

    let json = serde_json::to_string(&subset).unwrap();
    let deserialized: SubsetDefinition = serde_json::from_str(&json).unwrap();

    assert_eq!(deserialized.name, "canary");
    assert_eq!(deserialized.labels.get("version").unwrap(), "v2");
    assert_eq!(
        deserialized
            .traffic_policy
            .as_ref()
            .unwrap()
            .load_balancer_algorithm,
        Some(LoadBalancerAlgorithm::Random)
    );
    assert_eq!(
        deserialized
            .traffic_policy
            .as_ref()
            .unwrap()
            .hash_on
            .as_deref(),
        Some("header:x-user")
    );
    let policy = deserialized.traffic_policy.as_ref().unwrap();
    assert_eq!(
        policy.h2_upgrade_policy,
        Some(H2UpgradePolicy::DoNotUpgrade)
    );
    assert_eq!(policy.max_retries, Some(2));
    assert_eq!(policy.http1_max_pending_requests, Some(7));
}

#[test]
fn subset_definition_without_traffic_policy() {
    let json = r#"{"name":"stable","labels":{"env":"prod"}}"#;
    let subset: SubsetDefinition = serde_json::from_str(json).unwrap();

    assert_eq!(subset.name, "stable");
    assert!(subset.traffic_policy.is_none());
}

#[test]
fn subset_definition_multi_label_selector() {
    let subset = SubsetDefinition {
        name: "prod-v3".into(),
        labels: HashMap::from([
            ("env".into(), "production".into()),
            ("version".into(), "v3".into()),
        ]),
        traffic_policy: None,
    };

    let json = serde_json::to_string(&subset).unwrap();
    let back: SubsetDefinition = serde_json::from_str(&json).unwrap();
    assert_eq!(back.labels.len(), 2);
    assert_eq!(back.labels["env"], "production");
    assert_eq!(back.labels["version"], "v3");
}

#[test]
fn subset_traffic_policy_omits_none_fields() {
    let policy = SubsetTrafficPolicy {
        load_balancer_algorithm: None,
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
    };
    let json = serde_json::to_string(&policy).unwrap();
    // skip_serializing_if = "Option::is_none" should omit both optional fields,
    // producing a wire-compatible empty object.
    assert!(!json.contains("load_balancer_algorithm"));
    assert!(!json.contains("\"tls\""));
    assert_eq!(json, "{}");
}

#[test]
fn subset_traffic_policy_tls_round_trip_json() {
    use ferrum_edge::modes::mesh::config::{MeshTrafficPolicyTls, MtlsMode};

    let policy = SubsetTrafficPolicy {
        load_balancer_algorithm: None,
        hash_on: None,
        tls: Some(MeshTrafficPolicyTls {
            mode: MtlsMode::Mutual,
            ca_certificates: Some("/etc/certs/subset-ca.pem".into()),
            client_certificate: Some("/etc/certs/subset-client.pem".into()),
            private_key: Some("/etc/certs/subset-client.key".into()),
            sni: Some("subset.mesh.internal".into()),
            subject_alt_names: vec!["spiffe://mesh.local/ns/default/sa/canary".into()],
            insecure_skip_verify: false,
        }),
        connect_timeout_ms: None,
        h2_upgrade_policy: None,
        max_retries: None,
        http1_max_pending_requests: None,
        http_idle_timeout_ms: None,
        http2_max_requests: None,
        h2_max_concurrent_streams: None,
        passive_health_check: None,
    };

    let json = serde_json::to_string(&policy).unwrap();
    assert!(json.contains("\"tls\""));
    assert!(json.contains("\"ca_certificates\""));
    assert!(json.contains("\"subject_alt_names\""));

    let back: SubsetTrafficPolicy = serde_json::from_str(&json).unwrap();
    let tls = back.tls.expect("subset tls round-trips");
    assert_eq!(tls.mode, MtlsMode::Mutual);
    assert_eq!(
        tls.ca_certificates.as_deref(),
        Some("/etc/certs/subset-ca.pem")
    );
    assert_eq!(
        tls.client_certificate.as_deref(),
        Some("/etc/certs/subset-client.pem")
    );
    assert_eq!(
        tls.private_key.as_deref(),
        Some("/etc/certs/subset-client.key")
    );
    assert_eq!(tls.sni.as_deref(), Some("subset.mesh.internal"));
    assert_eq!(
        tls.subject_alt_names,
        vec!["spiffe://mesh.local/ns/default/sa/canary".to_string()]
    );
    assert!(!tls.insecure_skip_verify);
}

// ── PassiveHealthCheck optional fields serde ──────────────────────────────────

#[test]
fn passive_health_check_default_omits_optional_fields() {
    let phc = PassiveHealthCheck::default();
    assert!(phc.max_ejection_percent.is_none());
    assert!(!phc.consecutive_error_mode);
    assert!(!phc.consecutive_5xx_ejection_disabled);
}

#[test]
fn passive_health_check_with_optional_fields_round_trip() {
    let phc = PassiveHealthCheck {
        max_ejection_percent: Some(50),
        min_health_percent: Some(40),
        consecutive_error_mode: true,
        consecutive_gateway_errors: Some(3),
        consecutive_local_origin_failures: Some(2),
        split_external_local_origin_errors: true,
        ..Default::default()
    };

    let json = serde_json::to_string(&phc).unwrap();
    let back: PassiveHealthCheck = serde_json::from_str(&json).unwrap();

    assert_eq!(back.max_ejection_percent, Some(50));
    assert_eq!(back.min_health_percent, Some(40));
    assert!(back.consecutive_error_mode);
    assert_eq!(back.consecutive_gateway_errors, Some(3));
    assert_eq!(back.consecutive_local_origin_failures, Some(2));
    assert!(back.split_external_local_origin_errors);
}

#[test]
fn passive_health_check_skip_serializing_none_fields() {
    let phc = PassiveHealthCheck::default();
    let json = serde_json::to_string(&phc).unwrap();
    assert!(!json.contains("max_ejection_percent"));
    assert!(!json.contains("min_health_percent"));
    assert!(!json.contains("consecutive_error_mode"));
    assert!(!json.contains("consecutive_5xx_ejection_disabled"));
    assert!(!json.contains("consecutive_gateway_errors"));
    assert!(!json.contains("consecutive_local_origin_failures"));
    assert!(!json.contains("split_external_local_origin_errors"));
}

/// Removed reserved fields and any other unknown key must fail deserialization
/// rather than being silently dropped.
#[test]
fn passive_health_check_rejects_removed_and_unknown_fields() {
    for (field, value) in [
        ("gateway_error_codes", serde_json::json!([502, 503, 504])),
        ("unhealthy_treshold", serde_json::json!(3)),
    ] {
        let mut body = serde_json::json!({"unhealthy_threshold": 3});
        body[field] = value;
        let error = serde_json::from_value::<PassiveHealthCheck>(body)
            .expect_err("unknown passive health field must be rejected");
        assert!(
            error.to_string().contains(field),
            "error must name the unknown field {field}: {error}"
        );
    }
}

/// Every nested upstream object rejects unknown keys, naming the key, rather
/// than silently dropping a misspelled policy (1.0 config freeze).
#[test]
fn upstream_nested_objects_reject_unknown_keys() {
    let base = serde_json::json!({
        "id": "u1",
        "targets": [{"host": "backend.example", "port": 8080}],
    });
    for (pointer, key, value) in [
        (
            "",
            "health_checks",
            serde_json::json!({"pasive": {"unhealthy_threshold": 1}}),
        ),
        (
            "",
            "health_checks",
            serde_json::json!({"active": {"intervl_seconds": 5}}),
        ),
        ("", "hash_on_cookie_config", serde_json::json!({"pth": "/"})),
        (
            "",
            "locality_lb_setting",
            serde_json::json!({"enabeld": true}),
        ),
        (
            "",
            "subsets",
            serde_json::json!([{"name": "v1", "labels": {"v": "1"}, "lables": {}}]),
        ),
        (
            "",
            "port_overrides",
            serde_json::json!({"8080": {"conect_timeout_ms": 5}}),
        ),
        (
            "",
            "service_discovery",
            serde_json::json!({
                "provider": "dns_sd",
                "dns_sd": {"service_name": "backend", "poll_intervl_seconds": 5}
            }),
        ),
        ("/targets/0", "wieght", serde_json::json!(1)),
    ] {
        let mut body = base.clone();
        body.pointer_mut(pointer)
            .and_then(serde_json::Value::as_object_mut)
            .expect("object")
            .insert(key.to_string(), value);
        let error = serde_json::from_value::<Upstream>(body)
            .expect_err("an unknown nested upstream key must be rejected");
        assert!(
            error.to_string().contains("unknown field"),
            "{pointer}/{key}: {error}"
        );
    }
}

#[test]
fn upstream_with_removed_passive_field_is_rejected() {
    let body = serde_json::json!({
        "id": "u1",
        "targets": [{"host": "backend.example", "port": 8080}],
        "health_checks": {
            "passive": {"gateway_error_codes": [502, 503, 504]}
        }
    });
    let error = serde_json::from_value::<Upstream>(body)
        .expect_err("an upstream carrying a removed passive field must be rejected");
    assert!(
        error.to_string().contains("gateway_error_codes"),
        "error must name the removed field: {error}"
    );
}

// ── Upstream subset validation ───────────────────────────────────────────────

fn make_upstream(subsets: Option<Vec<SubsetDefinition>>) -> Upstream {
    Upstream {
        labels: Default::default(),
        id: "u1".into(),
        namespace: "ferrum".into(),
        name: Some("test-upstream".into()),
        targets: vec![UpstreamTarget {
            host: "10.0.0.1".into(),
            port: 8080,
            service_port_policy_key: None,
            weight: 1,
            tags: HashMap::new(),
            locality: None,
            path: None,
        }],
        algorithm: LoadBalancerAlgorithm::RoundRobin,
        hash_on: None,
        hash_on_cookie_config: None,
        health_checks: None,
        service_discovery: None,
        subsets,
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
fn upstream_validates_duplicate_subset_names() {
    let u = make_upstream(Some(vec![
        SubsetDefinition {
            name: "canary".into(),
            labels: HashMap::from([("v".into(), "1".into())]),
            traffic_policy: None,
        },
        SubsetDefinition {
            name: "canary".into(),
            labels: HashMap::from([("v".into(), "2".into())]),
            traffic_policy: None,
        },
    ]));

    let errors = u.validate_fields().unwrap_err();
    assert!(
        errors.iter().any(|e| e.contains("duplicate")),
        "Expected duplicate subset name error, got: {:?}",
        errors
    );
}

#[test]
fn upstream_validates_oversized_subset_hash_on() {
    // codex: a syntactically valid but very long subset hash_on (e.g. `header:`
    // + megabytes) must be rejected at admission like upstream-level hash_on
    // (MAX_HASH_ON_LENGTH), since it's persisted, cloned into the LB cache, and
    // read per request.
    let long = format!("header:{}", "x".repeat(1000));
    let policy: SubsetTrafficPolicy =
        serde_json::from_value(serde_json::json!({ "hash_on": long }))
            .expect("subset traffic policy");
    let u = make_upstream(Some(vec![SubsetDefinition {
        name: "big".into(),
        labels: HashMap::from([("v".into(), "1".into())]),
        traffic_policy: Some(policy),
    }]));

    let errors = u.validate_fields().unwrap_err();
    assert!(
        errors
            .iter()
            .any(|e| e.contains("subsets[0].traffic_policy.hash_on")),
        "Expected oversized subset hash_on length error, got: {:?}",
        errors
    );
}

#[test]
fn upstream_rejects_non_token_subset_hash_on_name() {
    let policy: SubsetTrafficPolicy = serde_json::from_value(serde_json::json!({
        "hash_on": "cookie:sid; Secure"
    }))
    .expect("subset traffic policy");
    let upstream = make_upstream(Some(vec![SubsetDefinition {
        name: "unsafe".into(),
        labels: HashMap::from([("v".into(), "1".into())]),
        traffic_policy: Some(policy),
    }]));

    let errors = upstream.validate_fields().unwrap_err();
    assert!(
        errors.iter().any(|error| {
            error.contains("subsets[0].traffic_policy.hash_on")
                && error.contains("ASCII HTTP token")
        }),
        "expected subset cookie-name token rejection, got: {errors:?}"
    );
}

#[test]
fn upstream_validates_empty_subset_labels() {
    let u = make_upstream(Some(vec![SubsetDefinition {
        name: "empty-labels".into(),
        labels: HashMap::new(),
        traffic_policy: None,
    }]));

    let errors = u.validate_fields().unwrap_err();
    assert!(
        errors
            .iter()
            .any(|e| e.contains("labels must not be empty")),
        "Expected empty labels error, got: {:?}",
        errors
    );
}

#[test]
fn upstream_validates_empty_subset_name() {
    let u = make_upstream(Some(vec![SubsetDefinition {
        name: "".into(),
        labels: HashMap::from([("v".into(), "1".into())]),
        traffic_policy: None,
    }]));

    let errors = u.validate_fields().unwrap_err();
    assert!(
        errors.iter().any(|e| e.contains("name must not be empty")),
        "Expected empty name error, got: {:?}",
        errors
    );
}

#[test]
fn upstream_validates_too_many_subsets() {
    let subsets: Vec<SubsetDefinition> = (0..101)
        .map(|i| SubsetDefinition {
            name: format!("subset-{}", i),
            labels: HashMap::from([("idx".into(), i.to_string())]),
            traffic_policy: None,
        })
        .collect();

    let u = make_upstream(Some(subsets));
    let errors = u.validate_fields().unwrap_err();
    assert!(
        errors.iter().any(|e| e.contains("must not have more than")),
        "Expected max subsets error, got: {:?}",
        errors
    );
}

#[test]
fn upstream_rejects_empty_subset_list() {
    let u = make_upstream(Some(vec![]));
    let errors = u.validate_fields().unwrap_err();
    assert!(
        errors
            .iter()
            .any(|e| e.contains("subsets must not be empty")),
        "Expected empty subset list error, got: {:?}",
        errors
    );
}

#[test]
fn upstream_valid_subsets_pass_validation() {
    let u = make_upstream(Some(vec![
        SubsetDefinition {
            name: "stable".into(),
            labels: HashMap::from([("version".into(), "v1".into())]),
            traffic_policy: None,
        },
        SubsetDefinition {
            name: "canary".into(),
            labels: HashMap::from([("version".into(), "v2".into())]),
            traffic_policy: Some(SubsetTrafficPolicy {
                load_balancer_algorithm: Some(LoadBalancerAlgorithm::Random),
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
    ]));

    assert!(
        u.validate_fields().is_ok(),
        "Expected no errors for valid subsets"
    );
}

// ── PassiveHealthCheck max_ejection_percent validation ────────────────────────

#[test]
fn passive_health_check_validates_ejection_percent_over_100() {
    // The validation lives inside HealthCheckConfig.validate_fields() which wraps
    // the passive config. Build a HealthCheckConfig with an invalid percentage.
    use ferrum_edge::config::types::HealthCheckConfig;

    let hc = HealthCheckConfig {
        active: None,
        passive: Some(PassiveHealthCheck {
            max_ejection_percent: Some(101),
            ..Default::default()
        }),
    };

    let result = hc.validate_fields();
    let errors = result.unwrap_err();
    assert!(
        errors
            .iter()
            .any(|e| e.contains("`passive.max_ejection_percent` must be between 0 and 100")),
        "Expected max_ejection_percent validation error, got: {:?}",
        errors
    );
}

#[test]
fn passive_health_check_valid_ejection_percent_passes() {
    use ferrum_edge::config::types::HealthCheckConfig;

    let hc = HealthCheckConfig {
        active: None,
        passive: Some(PassiveHealthCheck {
            max_ejection_percent: Some(50),
            ..Default::default()
        }),
    };

    assert!(
        hc.validate_fields().is_ok(),
        "Expected no errors for valid ejection percent"
    );
}

#[test]
fn passive_health_check_zero_ejection_percent_passes() {
    use ferrum_edge::config::types::HealthCheckConfig;

    let hc = HealthCheckConfig {
        active: None,
        passive: Some(PassiveHealthCheck {
            max_ejection_percent: Some(0),
            ..Default::default()
        }),
    };

    assert!(
        hc.validate_fields().is_ok(),
        "Expected no errors for 0% ejection cap"
    );
}

// ── retired pool_max_requests_per_connection ──────────────────────────────────

/// Issue #7218: the no-op `pool_max_requests_per_connection` compatibility
/// field is removed, and `Proxy` refuses unknown fields, so a document that
/// still carries it is rejected instead of silently persisting a dead knob.
#[test]
fn proxy_rejects_retired_pool_max_requests_per_connection() {
    let json = r#"{
        "id": "p1",
        "listen_path": "/test",
        "backend_host": "localhost",
        "backend_port": 8080,
        "pool_max_requests_per_connection": 1000
    }"#;

    let error = serde_json::from_str::<Proxy>(json)
        .expect_err("the retired field must be an unknown field");
    assert!(
        error
            .to_string()
            .contains("pool_max_requests_per_connection"),
        "{error}"
    );
}

#[test]
fn proxy_upstream_subset_defaults_to_none() {
    let json = r#"{
        "id": "p1",
        "listen_path": "/test",
        "backend_host": "localhost",
        "backend_port": 8080
    }"#;

    let proxy: ferrum_edge::config::types::Proxy = serde_json::from_str(json).unwrap();
    assert!(proxy.upstream_subset.is_none());
}

#[test]
fn proxy_upstream_subset_round_trip() {
    let json = r#"{
        "id": "p1",
        "listen_path": "/test",
        "backend_host": "localhost",
        "backend_port": 8080,
        "upstream_id": "u1",
        "upstream_subset": "canary"
    }"#;

    let proxy: ferrum_edge::config::types::Proxy = serde_json::from_str(json).unwrap();
    assert_eq!(proxy.upstream_subset.as_deref(), Some("canary"));
}

#[test]
fn proxy_upstream_subset_rejects_udp_and_dtls_until_runtime_supports_it() {
    for scheme in ["udp", "dtls"] {
        let json = serde_json::json!({
            "id": format!("p-{scheme}"),
            "backend_scheme": scheme,
            "listen_port": 5353,
            "backend_host": "localhost",
            "backend_port": 5353,
            "upstream_id": "u1",
            "upstream_subset": "stable"
        });

        let proxy: Proxy = serde_json::from_value(json).unwrap();
        let errors = proxy.validate_fields().unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("upstream_subset is not supported for udp/dtls")),
            "expected UDP/DTLS subset rejection for {scheme}, got: {errors:?}"
        );
    }
}

#[test]
fn gateway_config_validates_proxy_subset_reference() {
    let config: GatewayConfig = serde_json::from_value(serde_json::json!({
        "version": "1",
        "proxies": [{
            "id": "p1",
            "listen_path": "/test",
            "backend_host": "localhost",
            "backend_port": 8080,
            "upstream_id": "u1",
            "upstream_subset": "missing"
        }],
        "consumers": [],
        "plugin_configs": [],
        "upstreams": [{
            "id": "u1",
            "targets": [{
                "host": "10.0.0.1",
                "port": 8080,
                "tags": {"version": "v1"}
            }],
            "subsets": [{
                "name": "stable",
                "labels": {"version": "v1"}
            }]
        }]
    }))
    .unwrap();

    let errors = config.validate_upstream_references().unwrap_err();
    assert!(
        errors.iter().any(|e| {
            e.contains("upstream_subset \"missing\"") && e.contains("upstream_id \"u1\"")
        }),
        "Expected missing subset reference error, got: {:?}",
        errors
    );
}

#[test]
fn gateway_config_accepts_valid_proxy_subset_reference() {
    let config: GatewayConfig = serde_json::from_value(serde_json::json!({
        "version": "1",
        "proxies": [{
            "id": "p1",
            "listen_path": "/test",
            "backend_host": "localhost",
            "backend_port": 8080,
            "upstream_id": "u1",
            "upstream_subset": "stable"
        }],
        "consumers": [],
        "plugin_configs": [],
        "upstreams": [{
            "id": "u1",
            "targets": [{
                "host": "10.0.0.1",
                "port": 8080,
                "tags": {"version": "v1"}
            }],
            "subsets": [{
                "name": "stable",
                "labels": {"version": "v1"}
            }]
        }]
    }))
    .unwrap();

    assert!(config.validate_upstream_references().is_ok());
}

// ── UpstreamPortOverride max_connections / tcp_keepalive serde ────────────────

#[test]
fn upstream_port_override_max_connections_round_trips() {
    use ferrum_edge::config::types::{TcpKeepaliveCfg, UpstreamPortOverride};

    let override_slot = UpstreamPortOverride {
        max_connections: Some(50),
        tcp_keepalive: Some(TcpKeepaliveCfg {
            time_seconds: Some(300),
            interval_seconds: Some(30),
            probes: Some(3),
        }),
        ..UpstreamPortOverride::default()
    };
    let json = serde_json::to_string(&override_slot).unwrap();
    assert!(json.contains("\"max_connections\":50"));
    assert!(json.contains("\"tcp_keepalive\""));

    let back: UpstreamPortOverride = serde_json::from_str(&json).unwrap();
    assert_eq!(back.max_connections, Some(50));
    let keepalive = back.tcp_keepalive.expect("keepalive round-trips");
    assert_eq!(keepalive.time_seconds, Some(300));
    assert_eq!(keepalive.interval_seconds, Some(30));
    assert_eq!(keepalive.probes, Some(3));
}

#[test]
fn upstream_port_override_default_omits_new_fields_from_json() {
    use ferrum_edge::config::types::UpstreamPortOverride;

    // Wire compatibility: an `UpstreamPortOverride::default()` MUST omit
    // both new fields from the JSON shape so old DPs reading new slices see
    // the same byte-for-byte serialization as before.
    let empty = UpstreamPortOverride::default();
    let json = serde_json::to_string(&empty).unwrap();
    assert!(
        !json.contains("max_connections"),
        "max_connections=None must NOT appear in JSON: {json}"
    );
    assert!(
        !json.contains("tcp_keepalive"),
        "tcp_keepalive=None must NOT appear in JSON: {json}"
    );
    assert_eq!(
        json, "{}",
        "default override must serialize to empty object"
    );
}

#[test]
fn tcp_keepalive_cfg_partial_fields_round_trip() {
    use ferrum_edge::config::types::TcpKeepaliveCfg;

    // Each field is independently optional. A keepalive cfg with only
    // `time_seconds` must round-trip without resurrecting None fields.
    let cfg = TcpKeepaliveCfg {
        time_seconds: Some(600),
        ..TcpKeepaliveCfg::default()
    };
    let json = serde_json::to_string(&cfg).unwrap();
    assert!(json.contains("\"time_seconds\":600"));
    assert!(!json.contains("interval_seconds"));
    assert!(!json.contains("probes"));

    let back: TcpKeepaliveCfg = serde_json::from_str(&json).unwrap();
    assert_eq!(back.time_seconds, Some(600));
    assert!(back.interval_seconds.is_none());
    assert!(back.probes.is_none());
}

#[test]
fn tcp_keepalive_cfg_is_empty_recognises_all_none() {
    use ferrum_edge::config::types::TcpKeepaliveCfg;
    assert!(TcpKeepaliveCfg::default().is_empty());
    assert!(
        !TcpKeepaliveCfg {
            probes: Some(1),
            ..TcpKeepaliveCfg::default()
        }
        .is_empty()
    );
}

#[test]
fn passive_health_check_validates_min_health_percent_and_extended_consecutive_thresholds() {
    use ferrum_edge::config::types::{
        HealthCheckConfig, MAX_CONSECUTIVE_OUTLIER_THRESHOLD, PassiveHealthCheck,
    };

    // Valid boundaries pass.
    let valid = HealthCheckConfig {
        active: None,
        passive: Some(PassiveHealthCheck {
            max_ejection_percent: Some(100),
            min_health_percent: Some(100),
            consecutive_gateway_errors: Some(MAX_CONSECUTIVE_OUTLIER_THRESHOLD),
            consecutive_local_origin_failures: Some(MAX_CONSECUTIVE_OUTLIER_THRESHOLD),
            split_external_local_origin_errors: true,
            ..Default::default()
        }),
    };
    assert!(
        valid.validate_fields().is_ok(),
        "{:?}",
        valid.validate_fields()
    );

    // min_health_percent > 100 fails.
    let bad_min = HealthCheckConfig {
        active: None,
        passive: Some(PassiveHealthCheck {
            min_health_percent: Some(101),
            ..Default::default()
        }),
    };
    let errs = bad_min.validate_fields().unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains("min_health_percent")),
        "expected min_health_percent error, got {errs:?}"
    );

    // consecutive_gateway_errors > MAX fails.
    let bad_gw = HealthCheckConfig {
        active: None,
        passive: Some(PassiveHealthCheck {
            consecutive_gateway_errors: Some(MAX_CONSECUTIVE_OUTLIER_THRESHOLD + 1),
            ..Default::default()
        }),
    };
    let errs = bad_gw.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("consecutive_gateway_errors")),
        "expected consecutive_gateway_errors error, got {errs:?}"
    );

    // consecutive_local_origin_failures > MAX fails.
    let bad_local = HealthCheckConfig {
        active: None,
        passive: Some(PassiveHealthCheck {
            consecutive_local_origin_failures: Some(MAX_CONSECUTIVE_OUTLIER_THRESHOLD + 1),
            ..Default::default()
        }),
    };
    let errs = bad_local.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("consecutive_local_origin_failures")),
        "expected consecutive_local_origin_failures error, got {errs:?}"
    );
}
