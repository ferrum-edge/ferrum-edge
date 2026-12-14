//! Layer-2 mesh type tests: serde round-trips and decode helpers.

use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::identity::spiffe::{SpiffeId, TrustDomain};
use ferrum_edge::modes::mesh::config::{
    AppProtocol, EastWestGateway, JwtHeader, MeshConfig, MeshEndpoint, MeshJwtRule, MeshPolicy,
    MeshRequestAuthentication, MeshRule, MeshService, MtlsMode, MultiClusterConfig,
    PeerAuthentication, PolicyAction, PolicyScope, PrincipalMatch, RemoteCluster, RequestMatch,
    Resolution, ServiceEntry, ServiceEntryLocation, ServicePort, TrustBundle, TrustBundleSet,
    Workload, WorkloadPort, WorkloadRef, WorkloadSelector,
};
use std::collections::HashMap;

// ── Backwards-compat (byte-identical) ────────────────────────────────────

/// A non-mesh `GatewayConfig` must round-trip through JSON without ANY of
/// the new mesh fields appearing in the output. This is the critical
/// guarantee that lets file/DB users adopt the binary upgrade transparently.
#[test]
fn non_mesh_config_round_trips_without_mesh_fields() {
    let cfg = GatewayConfig::default();
    let json = serde_json::to_value(&cfg).unwrap();
    let obj = json.as_object().expect("object");
    assert!(
        !obj.contains_key("mesh"),
        "non-mesh config serialised an empty `mesh` field",
    );
}

#[test]
fn mesh_config_round_trips_through_serde() {
    let td = TrustDomain::new("prod.example.com").unwrap();
    let id = SpiffeId::from_parts(&td, "ns/svc/sa/api").unwrap();
    let cfg = GatewayConfig {
        mesh: Some(Box::new(MeshConfig {
            workloads: vec![Workload {
                spiffe_id: id.clone(),
                selector: WorkloadSelector {
                    labels: HashMap::from([("app".into(), "api".into())]),
                    namespace: Some("svc".into()),
                },
                service_name: "api".into(),
                service_namespace: None,
                addresses: Vec::new(),
                ports: vec![WorkloadPort {
                    port: 8443,
                    protocol: AppProtocol::Http2,
                    name: Some("https".into()),
                }],
                trust_domain: td.clone(),
                namespace: "svc".into(),
                network: None,
                cluster: None,
                weight: None,
                locality: None,
                service_account: None,
                pod_uid: None,
                node_waypoint: None,
                remote_provenance: false,
                mesh_transport: None,
            }],
            services: vec![MeshService {
                cluster_ips: Vec::new(),
                name: "api".into(),
                namespace: "svc".into(),
                ports: vec![ServicePort {
                    port: 8443,
                    protocol: AppProtocol::Http2,
                    name: None,
                    target_port: None,
                }],
                workloads: vec![WorkloadRef { spiffe_id: id }],
                protocol_overrides: HashMap::new(),
                uid: None,
                allow_path_parameters: false,
            }],
            ..Default::default()
        })),
        ..GatewayConfig::default()
    };
    let json = serde_json::to_string(&cfg).expect("serialises");
    let back: GatewayConfig = serde_json::from_str(&json).expect("deserialises");
    let mesh = back.mesh.as_ref().expect("mesh present");
    assert_eq!(mesh.workloads.len(), 1);
    assert_eq!(mesh.services.len(), 1);
    assert_eq!(mesh.workloads[0].service_name, "api");
}

#[test]
fn workload_node_waypoint_endpoint_defaults_and_round_trips() {
    let workload_json = serde_json::json!({
        "spiffe_id": "spiffe://prod.example.com/ns/svc/sa/api",
        "selector": {"labels": {"app": "api"}, "namespace": "svc"},
        "service_name": "api",
        "addresses": ["10.1.2.3"],
        "ports": [{"port": 8443, "protocol": "http2", "name": "https"}],
        "trust_domain": "prod.example.com",
        "namespace": "svc",
        "node_waypoint": {
            "address": "10.2.0.17",
            "spiffe_id": "spiffe://prod.example.com/ns/ferrum-system/sa/node-waypoint",
            "node_name": "worker-a",
            "node_uid": "node-uid-a",
            "network": "network-a",
            "cluster": "cluster-a"
        }
    });

    let workload: Workload = serde_json::from_value(workload_json).expect("workload decodes");
    let endpoint = workload
        .node_waypoint
        .as_ref()
        .expect("node waypoint endpoint present");
    assert_eq!(endpoint.address, "10.2.0.17");
    assert_eq!(endpoint.hbone_port, 15008);
    assert_eq!(
        endpoint.spiffe_id.as_str(),
        "spiffe://prod.example.com/ns/ferrum-system/sa/node-waypoint"
    );
    assert_eq!(endpoint.node_name.as_deref(), Some("worker-a"));
    assert_eq!(endpoint.node_uid.as_deref(), Some("node-uid-a"));
    assert_eq!(endpoint.network.as_deref(), Some("network-a"));
    assert_eq!(endpoint.cluster.as_deref(), Some("cluster-a"));

    let encoded = serde_json::to_value(&workload).expect("workload encodes");
    assert!(
        encoded["node_waypoint"].get("hbone_port").is_none(),
        "default HBONE port should stay compact on the wire"
    );

    let mut non_default = workload;
    non_default
        .node_waypoint
        .as_mut()
        .expect("endpoint present")
        .hbone_port = 16008;
    let encoded = serde_json::to_value(&non_default).expect("workload encodes");
    assert_eq!(encoded["node_waypoint"]["hbone_port"], 16008);
}

#[test]
fn mesh_config_defaults_istio_root_namespace_for_old_slices() {
    let mesh: MeshConfig = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(mesh.istio_root_namespace, "istio-system");

    let json = serde_json::to_value(&mesh).unwrap();
    let obj = json.as_object().expect("mesh object");
    assert!(
        !obj.contains_key("istio_root_namespace"),
        "default root namespace should stay wire-compatible"
    );
}

#[test]
fn mesh_config_round_trips_custom_istio_root_namespace() {
    let mesh: MeshConfig =
        serde_json::from_value(serde_json::json!({"istio_root_namespace": "mesh-root"})).unwrap();
    assert_eq!(mesh.istio_root_namespace, "mesh-root");

    let json = serde_json::to_value(&mesh).unwrap();
    assert_eq!(json["istio_root_namespace"], "mesh-root");
}

#[test]
fn mesh_service_path_parameter_opt_in_defaults_off_and_round_trips() {
    // Issue #5937: absent means refused, and the default stays off the wire so
    // existing slices and carriers are byte-identical.
    let service: MeshService = serde_json::from_value(serde_json::json!({
        "name": "java-app",
        "namespace": "default"
    }))
    .unwrap();
    assert!(!service.allow_path_parameters);
    let json = serde_json::to_value(&service).unwrap();
    assert!(
        !json
            .as_object()
            .expect("service object")
            .contains_key("allow_path_parameters"),
        "the default opt-in must not be serialized"
    );

    let service: MeshService = serde_json::from_value(serde_json::json!({
        "name": "java-app",
        "namespace": "default",
        "allow_path_parameters": true
    }))
    .unwrap();
    assert!(service.allow_path_parameters);
    let json = serde_json::to_value(&service).unwrap();
    assert_eq!(json["allow_path_parameters"], true);
}

#[test]
fn unknown_mesh_fields_are_rejected() {
    // 1.0 config freeze: native mesh resources, inventory types included, are
    // closed. A misspelled or unknown member is refused by name instead of
    // being dropped. CP and data planes must run the same build, so a field
    // added by a newer build is never silently ignored by an older one.
    let json = r#"{
        "version": "1",
        "proxies": [],
        "consumers": [],
        "plugin_configs": [],
        "upstreams": [],
        "loaded_at": "2026-04-28T00:00:00Z",
        "known_namespaces": [],
        "mesh": {
            "workloads": [
                {
                    "spiffe_id": "spiffe://td/ns/foo/sa/bar",
                    "selector": {"labels": {}, "namespace": null},
                    "service_name": "svc",
                    "ports": [],
                    "trust_domain": "td",
                    "namespace": "default",
                    "future_field_that_does_not_exist": "ignored"
                }
            ]
        }
    }"#;
    let error = serde_json::from_str::<GatewayConfig>(json)
        .expect_err("unknown workload members are rejected");
    assert!(
        error
            .to_string()
            .contains("future_field_that_does_not_exist"),
        "the error must name the unknown member: {error}"
    );
}

// ── Per-type smoke tests ─────────────────────────────────────────────────

#[test]
fn mesh_policy_serializes_with_oneof_scope() {
    let policy = MeshPolicy {
        name: "deny-cross-ns".into(),
        namespace: "default".into(),
        scope: PolicyScope::Namespace {
            namespace: "default".into(),
        },
        rules: vec![MeshRule {
            from: vec![PrincipalMatch {
                spiffe_id_pattern: Some("spiffe://prod/ns/ext/sa/*".into()),
                namespace_pattern: None,
                trust_domain: None,
                trust_domain_pattern: None,
            }],
            to: vec![RequestMatch {
                methods: vec!["GET".into()],
                paths: vec!["/api/*".into()],
                ports: Vec::new(),
                ..Default::default()
            }],
            when: Vec::new(),
            request_principals: Vec::new(),
            not_request_principals: Vec::new(),
            source_negation: Default::default(),
            never_matches: false,
            action: PolicyAction::Deny,
        }],
    };
    let s = serde_json::to_string(&policy).unwrap();
    let back: MeshPolicy = serde_json::from_str(&s).unwrap();
    assert_eq!(back, policy);
}

#[test]
fn peer_authentication_default_mtls_mode_is_permissive() {
    let pa = PeerAuthentication {
        name: "allow-mixed".into(),
        namespace: "default".into(),
        scope: PolicyScope::Namespace {
            namespace: "default".into(),
        },
        mtls_mode: MtlsMode::default(),
        port_overrides: HashMap::new(),
    };
    assert_eq!(pa.mtls_mode, MtlsMode::Permissive);
}

/// Native/file/xDS PeerAuthentication keeps `permissive` as the default for an
/// omitted `mtls_mode`, accepts an explicit `unset` (inherit) on the policy and
/// its port overrides, and round-trips `unset` so a K8s-translated inherit
/// marker survives the CP -> DP carrier.
#[test]
fn peer_authentication_unset_mode_is_explicit_and_round_trips() {
    let omitted = serde_json::json!({
        "name": "omitted",
        "namespace": "default",
        "scope": {"kind": "namespace", "namespace": "default"}
    });
    let omitted: PeerAuthentication = serde_json::from_value(omitted).unwrap();
    assert_eq!(omitted.mtls_mode, MtlsMode::Permissive);

    let unset = serde_json::json!({
        "name": "inherit",
        "namespace": "default",
        "scope": {"kind": "namespace", "namespace": "default"},
        "mtls_mode": "unset",
        "port_overrides": {"8080": "unset"}
    });
    let unset: PeerAuthentication = serde_json::from_value(unset).unwrap();
    assert_eq!(unset.mtls_mode, MtlsMode::Unset);
    assert_eq!(
        unset.port_overrides.get(&8080).copied(),
        Some(MtlsMode::Unset)
    );
    assert!(unset.mtls_mode.is_peer_auth_mode());

    let encoded = serde_json::to_string(&unset).unwrap();
    let back: PeerAuthentication = serde_json::from_str(&encoded).unwrap();
    assert_eq!(back, unset);
}

fn decode_peer_authentication(value: serde_json::Value) -> Result<PeerAuthentication, String> {
    serde_json::from_value(value).map_err(|error| error.to_string())
}

fn api_selector(namespace: Option<&str>) -> WorkloadSelector {
    WorkloadSelector {
        labels: HashMap::from([("app".to_string(), "api".to_string())]),
        namespace: namespace.map(str::to_string),
    }
}

/// `scope` is the one PeerAuthentication applicability shape (issue #7243),
/// and it is what a PeerAuthentication serializes: no `selector` member.
#[test]
fn peer_authentication_serializes_scope_and_no_selector() {
    let pa = PeerAuthentication {
        name: "api-strict".into(),
        namespace: "default".into(),
        scope: PolicyScope::WorkloadSelector {
            selector: api_selector(Some("default")),
        },
        mtls_mode: MtlsMode::Strict,
        port_overrides: HashMap::new(),
    };
    let encoded = serde_json::to_value(&pa).unwrap();
    assert!(encoded.get("selector").is_none(), "{encoded}");
    assert_eq!(
        encoded["scope"],
        serde_json::json!({
            "kind": "workload_selector",
            "selector": {"labels": {"app": "api"}, "namespace": "default"}
        })
    );
    assert_eq!(decode_peer_authentication(encoded).unwrap(), pa);
}

/// The scope-less form earlier builds wrote is refused (issue #7243): a
/// document without `scope` is missing a required field, and the legacy
/// `selector` member is refused like any other unknown member, with or
/// without a `scope` beside it. ConfigSync protocol revision 4 carries this
/// shape, so no earlier build's snapshot reaches this decoder.
#[test]
fn peer_authentication_legacy_scope_less_forms_are_refused() {
    let missing_scope = decode_peer_authentication(serde_json::json!({
        "name": "ns-strict",
        "namespace": "default",
        "mtls_mode": "strict"
    }))
    .unwrap_err();
    assert!(
        missing_scope.contains("missing field `scope`"),
        "unexpected error: {missing_scope}"
    );

    for document in [
        serde_json::json!({
            "name": "api-strict",
            "namespace": "default",
            "selector": {"labels": {"app": "api"}},
            "mtls_mode": "strict"
        }),
        serde_json::json!({
            "name": "api-strict",
            "namespace": "default",
            "scope": {
                "kind": "workload_selector",
                "selector": {"labels": {"app": "api"}, "namespace": "default"}
            },
            "selector": {"labels": {"app": "api"}, "namespace": "default"}
        }),
    ] {
        let error = decode_peer_authentication(document).unwrap_err();
        assert!(
            error.contains("unknown field `selector`"),
            "unexpected error: {error}"
        );
    }
}

/// The decode shape stays closed (issue #6616): an unknown member is refused.
#[test]
fn peer_authentication_unknown_member_is_refused() {
    let error = decode_peer_authentication(serde_json::json!({
        "name": "api-strict",
        "namespace": "default",
        "scope": {"kind": "namespace", "namespace": "default"},
        "mtls_mod": "strict"
    }))
    .unwrap_err();
    assert!(error.contains("unknown field"), "unexpected error: {error}");
}

#[test]
fn service_entry_static_resolution_with_endpoints() {
    let entry = ServiceEntry {
        name: "external-api".into(),
        namespace: "default".into(),
        hosts: vec!["api.partner.example".into()],
        endpoints: vec![MeshEndpoint {
            address: "10.0.0.1".into(),
            ports: HashMap::from([("https".into(), 443u16)]),
            labels: HashMap::new(),
            network: None,
            weight: None,
            locality: None,
        }],
        resolution: Resolution::Static,
        location: ServiceEntryLocation::MeshExternal,
        ports: vec![ServicePort {
            port: 443,
            protocol: AppProtocol::Http2,
            name: Some("https".into()),
            target_port: None,
        }],
        export_to: Vec::new(),
        workload_selector: None,
    };
    let s = serde_json::to_string(&entry).unwrap();
    let back: ServiceEntry = serde_json::from_str(&s).unwrap();
    assert_eq!(back, entry);
}

#[test]
fn trust_bundle_decodes_base64_authorities() {
    use base64::Engine;
    let raw_der = b"fake DER blob";
    let b64 = base64::engine::general_purpose::STANDARD.encode(raw_der);
    let bundle = TrustBundle {
        trust_domain: TrustDomain::new("td").unwrap(),
        x509_authorities: vec![b64],
        jwt_authorities: Vec::new(),
        refresh_hint_seconds: None,
    };
    let decoded = bundle.decode_x509_authorities().unwrap();
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded[0], raw_der);
}

#[test]
fn trust_bundle_set_to_runtime_fills_local_and_federated() {
    use base64::Engine;
    let engine = base64::engine::general_purpose::STANDARD;
    let bundle = TrustBundleSet {
        local: TrustBundle {
            trust_domain: TrustDomain::new("local.test").unwrap(),
            x509_authorities: vec![engine.encode(b"local-root")],
            jwt_authorities: Vec::new(),
            refresh_hint_seconds: None,
        },
        federated: vec![TrustBundle {
            trust_domain: TrustDomain::new("partner.test").unwrap(),
            x509_authorities: vec![engine.encode(b"partner-root")],
            jwt_authorities: Vec::new(),
            refresh_hint_seconds: Some(300),
        }],
    };
    let runtime = bundle.to_runtime().unwrap();
    assert_eq!(runtime.local.x509_authorities.len(), 1);
    assert_eq!(runtime.federated.len(), 1);
    let partner_td = TrustDomain::new("partner.test").unwrap();
    assert!(runtime.federated.contains_key(&partner_td));
}

#[test]
fn multi_cluster_config_round_trips_through_serde() {
    let cfg = MultiClusterConfig {
        local_cluster: Some("cluster-a".to_string()),
        federation_endpoint: Some("https://eastwest-a.example/.well-known/spiffe".to_string()),
        remote_clusters: vec![RemoteCluster {
            name: "cluster-b".to_string(),
            trust_domain: TrustDomain::new("remote.test").unwrap(),
            network: Some("network-b".to_string()),
            control_plane_url: Some("https://cp-b.example:50051".to_string()),
            federation_endpoint: Some("https://eastwest-b.example/.well-known/spiffe".to_string()),
            discovery_credential_ref: None,
        }],
        east_west_gateways: vec![EastWestGateway {
            name: "cluster-b".to_string(),
            namespace: "mesh-system".to_string(),
            host: "eastwest-b.example".to_string(),
            port: 15443,
            sni_hosts: vec!["*.global".to_string()],
            trust_domain: Some(TrustDomain::new("remote.test").unwrap()),
            network: Some("network-b".to_string()),
        }],
    };

    let json = serde_json::to_string(&cfg).unwrap();
    let back: MultiClusterConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn mesh_normalize_strips_trailing_dot_from_request_match_hosts() {
    let mut mesh = MeshConfig {
        mesh_policies: vec![MeshPolicy {
            name: "p".into(),
            namespace: "default".into(),
            scope: PolicyScope::MeshWide,
            rules: vec![MeshRule {
                from: Vec::new(),
                to: vec![RequestMatch {
                    hosts: vec!["Example.COM.".to_string()],
                    ..RequestMatch::default()
                }],
                when: Vec::new(),
                request_principals: Vec::new(),
                not_request_principals: Vec::new(),
                source_negation: Default::default(),
                never_matches: false,
                action: PolicyAction::Allow,
            }],
        }],
        ..MeshConfig::default()
    };

    mesh.normalize();
    let request = &mesh.mesh_policies[0].rules[0].to[0];
    assert_eq!(request.hosts, vec!["example.com"]);
}

#[test]
fn mesh_normalize_preserves_request_match_host_port() {
    let mut mesh = MeshConfig {
        mesh_policies: vec![MeshPolicy {
            name: "p".into(),
            namespace: "default".into(),
            scope: PolicyScope::MeshWide,
            rules: vec![MeshRule {
                from: Vec::new(),
                to: vec![RequestMatch {
                    hosts: vec!["API.Default.:8443".to_string()],
                    ..RequestMatch::default()
                }],
                when: Vec::new(),
                request_principals: Vec::new(),
                not_request_principals: Vec::new(),
                source_negation: Default::default(),
                never_matches: false,
                action: PolicyAction::Allow,
            }],
        }],
        ..MeshConfig::default()
    };

    mesh.normalize();
    let request = &mesh.mesh_policies[0].rules[0].to[0];
    assert_eq!(request.hosts, vec!["api.default:8443"]);
}

#[test]
fn mesh_normalize_trims_request_match_port_pattern_whitespace() {
    let mut mesh = MeshConfig {
        mesh_policies: vec![MeshPolicy {
            name: "p".into(),
            namespace: "default".into(),
            scope: PolicyScope::MeshWide,
            rules: vec![MeshRule {
                from: Vec::new(),
                to: vec![RequestMatch {
                    port_patterns: vec![" 8* ".to_string()],
                    ..RequestMatch::default()
                }],
                when: Vec::new(),
                request_principals: Vec::new(),
                not_request_principals: Vec::new(),
                source_negation: Default::default(),
                never_matches: false,
                action: PolicyAction::Allow,
            }],
        }],
        ..MeshConfig::default()
    };

    mesh.normalize();
    let request = &mesh.mesh_policies[0].rules[0].to[0];
    assert_eq!(request.port_patterns, vec!["8*"]);
}

#[test]
fn mesh_normalize_trims_request_match_not_port_pattern_whitespace() {
    let mut mesh = MeshConfig {
        mesh_policies: vec![MeshPolicy {
            name: "p".into(),
            namespace: "default".into(),
            scope: PolicyScope::MeshWide,
            rules: vec![MeshRule {
                from: Vec::new(),
                to: vec![RequestMatch {
                    not_port_patterns: vec![" *443 ".to_string()],
                    ..RequestMatch::default()
                }],
                when: Vec::new(),
                request_principals: Vec::new(),
                not_request_principals: Vec::new(),
                source_negation: Default::default(),
                never_matches: false,
                action: PolicyAction::Allow,
            }],
        }],
        ..MeshConfig::default()
    };

    mesh.normalize();
    let request = &mesh.mesh_policies[0].rules[0].to[0];
    assert_eq!(request.not_port_patterns, vec!["*443"]);
}

#[test]
fn request_match_not_port_patterns_serde_round_trip_skips_empty() {
    let with_patterns = RequestMatch {
        not_ports: vec![8080],
        not_port_patterns: vec!["8*".to_string()],
        ..RequestMatch::default()
    };
    let encoded = serde_json::to_value(&with_patterns).expect("serialize");
    assert_eq!(
        encoded.get("not_port_patterns"),
        Some(&serde_json::json!(["8*"]))
    );
    let decoded: RequestMatch = serde_json::from_value(encoded).expect("deserialize");
    assert_eq!(decoded.not_ports, vec![8080]);
    assert_eq!(decoded.not_port_patterns, vec!["8*"]);

    let legacy = serde_json::json!({
        "not_ports": [9090]
    });
    let from_legacy: RequestMatch = serde_json::from_value(legacy).expect("legacy deserialize");
    assert_eq!(from_legacy.not_ports, vec![9090]);
    assert!(from_legacy.not_port_patterns.is_empty());

    let empty_patterns = RequestMatch {
        not_ports: vec![443],
        ..RequestMatch::default()
    };
    let empty_encoded = serde_json::to_value(&empty_patterns).expect("serialize empty");
    assert!(
        empty_encoded.get("not_port_patterns").is_none(),
        "empty not_port_patterns must skip serialization for carrier parity"
    );
}

#[test]
fn mesh_slice_carrier_preserves_not_port_patterns_across_json() {
    use ferrum_edge::modes::mesh::slice::MeshSlice;

    let slice = MeshSlice {
        version: "v-not-ports".to_string(),
        mesh_policies: vec![MeshPolicy {
            name: "allow-except-8".into(),
            namespace: "default".into(),
            scope: PolicyScope::MeshWide,
            rules: vec![MeshRule {
                from: Vec::new(),
                to: vec![RequestMatch {
                    not_port_patterns: vec!["8*".to_string(), "*443".to_string()],
                    not_ports: vec![7070],
                    ..RequestMatch::default()
                }],
                when: Vec::new(),
                request_principals: Vec::new(),
                not_request_principals: Vec::new(),
                source_negation: Default::default(),
                never_matches: false,
                action: PolicyAction::Allow,
            }],
        }],
        ..MeshSlice::default()
    };

    let encoded = serde_json::to_value(&slice).expect("slice serialize");
    let decoded: MeshSlice = serde_json::from_value(encoded).expect("slice deserialize");
    let request = &decoded.mesh_policies[0].rules[0].to[0];
    assert_eq!(request.not_ports, vec![7070]);
    assert_eq!(
        request.not_port_patterns,
        vec!["8*".to_string(), "*443".to_string()]
    );
}

#[test]
fn mesh_normalize_lowercases_multi_cluster_sni_hosts() {
    let mut mesh = MeshConfig {
        multi_cluster: Some(MultiClusterConfig {
            east_west_gateways: vec![EastWestGateway {
                name: "cluster-b".to_string(),
                namespace: "mesh-system".to_string(),
                host: "EastWest-B.Example".to_string(),
                port: 15443,
                sni_hosts: vec!["API.Global".to_string()],
                trust_domain: None,
                network: None,
            }],
            ..MultiClusterConfig::default()
        }),
        ..MeshConfig::default()
    };

    mesh.normalize();
    let gateway = &mesh.multi_cluster.as_ref().unwrap().east_west_gateways[0];
    assert_eq!(gateway.host, "eastwest-b.example");
    assert_eq!(gateway.sni_hosts, vec!["api.global"]);
}

#[test]
fn mesh_normalize_lowercases_policy_header_names() {
    let mut mesh = MeshConfig {
        mesh_policies: vec![MeshPolicy {
            name: "tenant".to_string(),
            namespace: "default".to_string(),
            scope: PolicyScope::MeshWide,
            rules: vec![MeshRule {
                from: Vec::new(),
                to: vec![RequestMatch {
                    headers: HashMap::from([("X-Tenant".to_string(), "prod".to_string())]),
                    ..RequestMatch::default()
                }],
                when: Vec::new(),
                request_principals: Vec::new(),
                not_request_principals: Vec::new(),
                source_negation: Default::default(),
                never_matches: false,
                action: PolicyAction::Allow,
            }],
        }],
        ..MeshConfig::default()
    };

    mesh.normalize();

    let headers = &mesh.mesh_policies[0].rules[0].to[0].headers;
    assert_eq!(headers.get("x-tenant").map(String::as_str), Some("prod"));
    assert!(!headers.contains_key("X-Tenant"));
}

#[test]
fn mesh_normalize_collapses_policy_header_case_collisions() {
    // Spec change (PR #992 / commit 8cdba9d8): case-colliding policy header
    // entries were previously preserved verbatim, leaving deny rules
    // unmatchable. Normalization now canonicalises every entry to lowercase
    // so authorization evaluation is deterministic; the collision is
    // collapsed to a single entry (HashMap iteration order picks the
    // surviving value, so the test only asserts that the lower-cased key
    // exists and the upper-cased duplicate is gone).
    let mut mesh = MeshConfig {
        mesh_policies: vec![MeshPolicy {
            name: "tenant".to_string(),
            namespace: "default".to_string(),
            scope: PolicyScope::MeshWide,
            rules: vec![MeshRule {
                from: Vec::new(),
                to: vec![RequestMatch {
                    headers: HashMap::from([
                        ("X-Tenant".to_string(), "prod".to_string()),
                        ("x-tenant".to_string(), "dev".to_string()),
                    ]),
                    ..RequestMatch::default()
                }],
                when: Vec::new(),
                request_principals: Vec::new(),
                not_request_principals: Vec::new(),
                source_negation: Default::default(),
                never_matches: false,
                action: PolicyAction::Allow,
            }],
        }],
        ..MeshConfig::default()
    };

    mesh.normalize();

    let headers = &mesh.mesh_policies[0].rules[0].to[0].headers;
    assert!(
        !headers.contains_key("X-Tenant"),
        "upper-cased entry must be canonicalised away"
    );
    assert!(
        headers.contains_key("x-tenant"),
        "lower-cased entry must remain after canonicalisation"
    );
    assert_eq!(
        headers.len(),
        1,
        "case-colliding entries must collapse to a single canonical entry"
    );
}

#[test]
fn app_protocol_default_is_unknown() {
    assert_eq!(AppProtocol::default(), AppProtocol::Unknown);
}

// ── MeshRequestAuthentication ────────────────────────────────────────────

#[test]
fn request_authentication_round_trips_through_serde() {
    let ra = MeshRequestAuthentication {
        refused: false,
        name: "jwt-auth".to_string(),
        namespace: "default".to_string(),
        scope: PolicyScope::WorkloadSelector {
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "httpbin".to_string())]),
                namespace: Some("default".to_string()),
            },
        },
        jwt_rules: vec![MeshJwtRule {
            issuer: "https://accounts.google.com".to_string(),
            audiences: vec!["my-app".to_string()],
            jwks_uri: Some("https://www.googleapis.com/oauth2/v3/certs".to_string()),
            jwks: None,
            from_headers: vec![
                JwtHeader {
                    name: "Authorization".to_string(),
                    prefix: Some("Bearer ".to_string()),
                },
                JwtHeader {
                    name: "X-Custom-Token".to_string(),
                    prefix: None,
                },
            ],
            from_params: vec!["access_token".to_string()],
            forward_original_token: true,
            output_claim_to_headers: Vec::new(),
        }],
    };

    let json = serde_json::to_string(&ra).unwrap();
    let back: MeshRequestAuthentication = serde_json::from_str(&json).unwrap();
    assert_eq!(back, ra);
}

#[test]
fn request_authentication_empty_jwt_rules_round_trips() {
    let ra = MeshRequestAuthentication {
        refused: false,
        name: "no-rules".to_string(),
        namespace: "default".to_string(),
        scope: PolicyScope::Namespace {
            namespace: "default".to_string(),
        },
        jwt_rules: Vec::new(),
    };

    let json = serde_json::to_string(&ra).unwrap();
    let back: MeshRequestAuthentication = serde_json::from_str(&json).unwrap();
    assert_eq!(back, ra);
    // Empty jwt_rules should be omitted from serialized output
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(value.get("jwt_rules").is_none());
}

#[test]
fn request_authentication_optional_fields_omitted_when_default() {
    let rule = MeshJwtRule {
        issuer: "https://auth.example.com".to_string(),
        audiences: Vec::new(),
        jwks_uri: None,
        jwks: None,
        from_headers: Vec::new(),
        from_params: Vec::new(),
        forward_original_token: false,
        output_claim_to_headers: Vec::new(),
    };

    let json = serde_json::to_string(&rule).unwrap();
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    // Only issuer should be present; optional/empty fields should be omitted
    assert!(value.get("issuer").is_some());
    assert!(value.get("audiences").is_none());
    assert!(value.get("jwks_uri").is_none());
    assert!(value.get("jwks").is_none());
    assert!(value.get("from_headers").is_none());
    assert!(value.get("from_params").is_none());
}

#[test]
fn request_authentication_meshwide_scope() {
    let ra = MeshRequestAuthentication {
        refused: false,
        name: "global-jwt".to_string(),
        namespace: "istio-system".to_string(),
        scope: PolicyScope::MeshWide,
        jwt_rules: vec![MeshJwtRule {
            issuer: "https://global.example.com".to_string(),
            audiences: Vec::new(),
            jwks_uri: Some("https://global.example.com/.well-known/jwks.json".to_string()),
            jwks: None,
            from_headers: Vec::new(),
            from_params: Vec::new(),
            forward_original_token: false,
            output_claim_to_headers: Vec::new(),
        }],
    };

    let json = serde_json::to_string(&ra).unwrap();
    let back: MeshRequestAuthentication = serde_json::from_str(&json).unwrap();
    assert_eq!(back.scope, PolicyScope::MeshWide);
}

#[test]
fn mesh_config_with_request_authentications_round_trips() {
    let cfg = GatewayConfig {
        mesh: Some(Box::new(MeshConfig {
            request_authentications: vec![MeshRequestAuthentication {
                refused: false,
                name: "test-ra".to_string(),
                namespace: "default".to_string(),
                scope: PolicyScope::Namespace {
                    namespace: "default".to_string(),
                },
                jwt_rules: vec![MeshJwtRule {
                    issuer: "https://issuer.example.com".to_string(),
                    audiences: vec!["aud1".to_string()],
                    jwks_uri: Some("https://issuer.example.com/jwks".to_string()),
                    jwks: None,
                    from_headers: Vec::new(),
                    from_params: Vec::new(),
                    forward_original_token: false,
                    output_claim_to_headers: Vec::new(),
                }],
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };

    let json = serde_json::to_string(&cfg).unwrap();
    let back: GatewayConfig = serde_json::from_str(&json).unwrap();
    let mesh = back.mesh.as_ref().unwrap();
    assert_eq!(mesh.request_authentications.len(), 1);
    assert_eq!(mesh.request_authentications[0].name, "test-ra");
    assert_eq!(mesh.request_authentications[0].jwt_rules.len(), 1);
}

// ── Telemetry closure (issue #6616) ──────────────────────────────────────

fn telemetry_resource_fixture() -> serde_json::Value {
    serde_json::json!({
        "name": "mesh-telemetry",
        "namespace": "default",
        "scope": {"kind": "namespace", "namespace": "default"},
        "config": {
            "tracing": {
                "mode": "client_and_server",
                "sampling_percentage": 10.0,
                "providers": [
                    {"kind": "zipkin", "config": {"url": "http://zipkin:9411/api/v2/spans"}}
                ]
            },
            "metrics": {
                "tag_overrides": [
                    {"name": "request_protocol", "operation": {"type": "remove"}},
                    {
                        "metric": "REQUEST_COUNT",
                        "name": "team",
                        "operation": {"type": "set", "value": "payments"}
                    }
                ],
                "disabled_metrics": ["REQUEST_SIZE"]
            },
            "access_logging": {"enabled": true, "filter": {"status_code_min": 500}}
        }
    })
}

#[test]
fn telemetry_resource_round_trips_through_its_closed_schema() {
    use ferrum_edge::modes::mesh::config::MeshTelemetryResource;

    let parsed: MeshTelemetryResource =
        serde_json::from_value(telemetry_resource_fixture()).expect("fixture is valid");
    let reparsed: MeshTelemetryResource =
        serde_json::from_value(serde_json::to_value(&parsed).expect("serializes"))
            .expect("serialized form is accepted by the closed schema");
    assert_eq!(parsed, reparsed);
}

#[test]
fn telemetry_resource_rejects_unknown_members_at_every_level() {
    use ferrum_edge::modes::mesh::config::MeshTelemetryResource;

    for pointer in [
        "",
        "/config",
        "/config/tracing",
        "/config/tracing/providers/0",
        "/config/tracing/providers/0/config",
        "/config/metrics",
        "/config/metrics/tag_overrides/0",
        "/config/metrics/tag_overrides/0/operation",
        "/config/metrics/tag_overrides/1/operation",
        "/config/access_logging",
        "/config/access_logging/filter",
    ] {
        let mut document = telemetry_resource_fixture();
        document
            .pointer_mut(pointer)
            .and_then(serde_json::Value::as_object_mut)
            .unwrap_or_else(|| panic!("fixture has an object at {pointer:?}"))
            .insert("misspelled_member".to_string(), serde_json::json!(true));
        let result = serde_json::from_value::<MeshTelemetryResource>(document);
        assert!(
            result.is_err(),
            "unknown member at {pointer:?} must be rejected"
        );
    }
}

fn mesh_config_fixture() -> serde_json::Value {
    serde_json::json!({
        "services": [{
            "name": "reviews",
            "namespace": "default",
            "ports": [{"port": 9080, "name": "http"}]
        }],
        "destination_rules": [{
            "name": "reviews-dr",
            "namespace": "default",
            "host": "reviews.default.svc.cluster.local",
            "traffic_policy": {
                "connect_timeout_ms": 100,
                "outlier_detection": {"consecutive_errors": 5}
            },
            "subsets": [{
                "name": "v1",
                "labels": {"version": "v1"},
                "traffic_policy": {"connect_timeout_ms": 50}
            }]
        }]
    })
}

/// Native mesh config (mesh file YAML, ConfigMap, MeshSubscribe slices) is a
/// closed schema for 1.0: a misspelled member at any level is refused instead
/// of being dropped, while the fixture's own serialized form round-trips.
#[test]
fn mesh_config_rejects_unknown_members_at_every_level() {
    use ferrum_edge::modes::mesh::config::MeshConfig;

    let parsed: MeshConfig =
        serde_json::from_value(mesh_config_fixture()).expect("fixture is valid");
    let reparsed: MeshConfig =
        serde_json::from_value(serde_json::to_value(&parsed).expect("serializes"))
            .expect("serialized form is accepted by the closed schema");
    assert_eq!(parsed, reparsed);

    for pointer in [
        "",
        "/services/0",
        "/services/0/ports/0",
        "/destination_rules/0",
        "/destination_rules/0/traffic_policy",
        "/destination_rules/0/traffic_policy/outlier_detection",
        "/destination_rules/0/subsets/0",
        "/destination_rules/0/subsets/0/traffic_policy",
    ] {
        let mut document = mesh_config_fixture();
        document
            .pointer_mut(pointer)
            .and_then(serde_json::Value::as_object_mut)
            .unwrap_or_else(|| panic!("fixture has an object at {pointer:?}"))
            .insert("misspelled_member".to_string(), serde_json::json!(true));
        let error = serde_json::from_value::<MeshConfig>(document)
            .expect_err("unknown mesh member must be rejected");
        assert!(
            error.to_string().contains("misspelled_member"),
            "unknown member at {pointer:?} must be named: {error}"
        );
    }
}
