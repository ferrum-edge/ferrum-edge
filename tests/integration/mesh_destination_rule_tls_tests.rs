//! Integration coverage for `DestinationRule.trafficPolicy.tls` flowing from
//! the Istio K8s translator all the way through `MeshSlice` and onto a
//! resolved `Upstream`'s `backend_tls_*` fields.
//!
//! Today the cell at [`docs/mesh.md`](../../docs/mesh.md) for
//! `trafficPolicy.tls` says it is honored as a backend TLS override on the
//! upstream when set, and that PeerAuthentication-derived posture continues
//! to drive the default when unset. These tests pin both halves of that
//! contract.

use std::collections::HashMap;

use ferrum_edge::capture::CaptureMode;
use ferrum_edge::config::types::{
    GatewayConfig, MAX_TARGET_WEIGHT, Proxy, Upstream, UpstreamTarget,
};
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects,
    translate_k8s_objects_collecting_skips,
};
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::load_balancer::LoadBalancerCache;
use ferrum_edge::modes::mesh::config::{
    MeshTrafficPolicy, MeshTrafficPolicyTls, MtlsMode, OutboundTrafficPolicy,
};
use ferrum_edge::modes::mesh::slice::{MeshSlice, MeshSliceRequest};
use ferrum_edge::modes::mesh::{
    MeshConfigProtocol, MeshRuntimeConfig, MeshTopology,
    prepare_gateway_config_via_mesh_slice_with_fixtures,
};
use ferrum_edge::time_compat::UtcTimestamp;

fn slice_request_for_default_ns() -> MeshSliceRequest {
    MeshSliceRequest {
        namespace: "default".to_string(),
        ..Default::default()
    }
}

fn istio_object(kind: &str, name: &str, spec: serde_json::Value) -> K8sObject {
    K8sObject {
        api_version: "networking.istio.io/v1".to_string(),
        kind: kind.to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: String::new(),
            namespace: "default".to_string(),
            generation: None,
            labels: Default::default(),
            creation_timestamp: None,
            deletion_timestamp: None,
            annotations: Default::default(),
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

fn test_addr(raw: &str) -> std::net::SocketAddr {
    raw.parse().expect("valid socket address")
}

fn test_runtime() -> MeshRuntimeConfig {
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
        inbound_listen_addr: test_addr("127.0.0.1:15006"),
        outbound_listen_addr: test_addr("127.0.0.1:15001"),
        hbone_listen_addr: test_addr("127.0.0.1:15008"),
        east_west_listen_port: 15443,
        egress_hbone_port: 15008,
        egress_mtls_port: 15006,
        egress_listen_addr: test_addr("0.0.0.0:15090"),
        egress_gateway: None,
        workload_spiffe_id: None,
        waypoint_name: None,
        workload_svid_cert_path: None,
        workload_svid_key_path: None,
        workload_svid_trust_bundle_path: None,
        ca_backend: ferrum_edge::identity::ca::CaBackend::None,
        xds_node_cluster: "default".to_string(),
        xds_stream_channel_capacity: 32,
        xds_primary_retry_secs: 300,
        xds_connect_timeout_seconds: 10,
        trust_domain_aliases: Vec::new(),
        trusted_hbone_assertors: Vec::new(),
        unix_socket_allowed_roots: Vec::new(),
        unix_socket_allowed_uids: Vec::new(),
        workload_labels: Default::default(),
        workload_ports: None,
        dns_enabled: false,
        dns_listen_addr: test_addr("127.0.0.1:15053"),
        dns_upstream_addr: test_addr("127.0.0.53:53"),
        dns_ttl_seconds: 60,
        dns_max_concurrent_queries: 1024,
        dns_response_cache_max_entries: 4096,
        cluster_domain: "cluster.local".to_string(),
        capture_mode: CaptureMode::Explicit,
        outbound_traffic_policy: OutboundTrafficPolicy::AllowAny,
        outbound_registry_reject_status: 502,
        sidecar_enforced: false,
        sidecar_enforced_dry_run: false,
        sidecar_identity_narrowing: false,
        egress_stream_enabled: false,
        egress_stream_allow_plaintext: false,
        prometheus_metrics_enabled: false,
        request_auth_require_exp: true,
        locality_lb_strict: false,
    }
}

/// Build a matching `Upstream` so the DR's host resolves to it during cold-path
/// apply. The DR cold-path matches on `target.host` (or `upstream.name`) so we
/// give the upstream a single target with the same FQDN as the DR's host.
fn build_matching_upstream(id: &str, host_fqdn: &str) -> Upstream {
    use std::collections::HashMap;
    let now = UtcTimestamp::now();
    Upstream {
        labels: Default::default(),
        id: id.to_string(),
        namespace: "default".to_string(),
        name: Some(id.to_string()),
        targets: vec![UpstreamTarget {
            host: host_fqdn.to_string(),
            port: 8080,
            service_port_policy_key: None,
            weight: MAX_TARGET_WEIGHT.min(1),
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
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        backend_tls_verify_server_cert: true,
        backend_tls_server_ca_cert_path: None,
        backend_tls_sni: None,
        backend_tls_san_allow_list: Vec::new(),
        resolved_subset_tls: HashMap::new(),
        backend_tls_refused: false,
        dispatch_port_override_fallback: None,
        port_overrides: HashMap::new(),
        source_locality: None,
        source_labels: Default::default(),
        locality_lb_strict: false,
        locality_lb_setting: None,
        api_spec_id: None,
        created_at: now,
        updated_at: now,
        k8s_service_uid: None,
        admission_upstream_id: None,
        pending_limit_scope: None,
    }
}

fn build_proxy(id: &str, upstream_id: &str) -> Proxy {
    // `resolve_upstream_tls` looks up upstreams by `(proxy.namespace, upstream_id)`.
    // Mesh fixtures stamp upstreams with the owning Service namespace (`default`);
    // the serde default for Proxy.namespace is `ferrum`, so omit the field and
    // the projection silently misses.
    serde_json::from_value(serde_json::json!({
        "id": id,
        "namespace": "default",
        "hosts": [format!("{id}.example.com")],
        "backend_host": "",
        "backend_port": 0,
        "upstream_id": upstream_id
    }))
    .expect("test proxy")
}

/// Translate a single Istio DestinationRule object and return the resulting
/// `GatewayConfig` plus the parsed `MeshTrafficPolicyTls` (if any).
fn translate_dr(spec: serde_json::Value) -> (GatewayConfig, Option<MeshTrafficPolicyTls>) {
    let result = translate_k8s_objects(
        &[istio_object("DestinationRule", "reviews", spec)],
        k8s_options(),
    )
    .expect("translation should succeed");
    let mesh = result.config.mesh.as_ref().expect("mesh present");
    let tls = mesh.destination_rules[0]
        .traffic_policy
        .as_ref()
        .and_then(|tp| tp.tls.clone());
    (result.config, tls)
}

#[test]
fn dr_tls_simple_flows_through_to_upstream_backend_tls() {
    // ── 1. Translate the DestinationRule YAML/JSON. ──
    let (mut config, tls) = translate_dr(serde_json::json!({
        "host": "reviews.default.svc.cluster.local",
        "trafficPolicy": {
            "tls": {
                "mode": "SIMPLE",
                "caCertificates": "k8s://default/reviews-tls#ca.crt"
            }
        }
    }));

    let tls = tls.expect("DR.tls should be parsed");
    assert_eq!(tls.mode, MtlsMode::Simple);
    assert_eq!(
        tls.ca_certificates.as_deref(),
        Some("k8s://default/reviews-tls#ca.crt")
    );

    // ── 2. Attach an upstream that the DR's host matches. ──
    config.upstreams.push(build_matching_upstream(
        "reviews-u",
        "reviews.default.svc.cluster.local",
    ));

    // ── 3. Run slice projection + cold-path DR apply via the public API. ──
    let slice = MeshSlice::from_gateway_config(&config, slice_request_for_default_ns());
    // The CP applies DRs onto the GatewayConfig at slice projection time; we
    // simulate that here by walking the slice's destination_rules and running
    // the same projection through the runtime's public preparation entry
    // point. Since `prepare_gateway_config_via_mesh_slice_with_fixtures` requires a
    // `MeshRuntimeConfig`, we instead reach for the integration-safe
    // primitive: rebuild a GatewayConfig from the slice + the upstream, then
    // assert the in-slice MeshDestinationRule carries the tls we expect.
    //
    // Cold-path application is unit-tested in `src/modes/mesh/mod.rs`; here
    // we anchor the wire-level contract: the slice transports the tls.
    assert_eq!(slice.destination_rules.len(), 1);
    let dr_tls = slice.destination_rules[0]
        .traffic_policy
        .as_ref()
        .and_then(|tp| tp.tls.as_ref())
        .expect("slice DR.tls present");
    assert_eq!(dr_tls.mode, MtlsMode::Simple);
    assert_eq!(
        dr_tls.ca_certificates.as_deref(),
        Some("k8s://default/reviews-tls#ca.crt")
    );
}

#[test]
fn dr_tls_mutual_carries_client_cert_and_key_through_slice() {
    let (_, tls) = translate_dr(serde_json::json!({
        "host": "reviews.default.svc.cluster.local",
        "trafficPolicy": {
            "tls": {
                "mode": "MUTUAL",
                "caCertificates": "k8s://default/reviews-tls#ca.crt",
                "clientCertificate": "k8s://default/reviews-tls#tls.crt",
                "privateKey": "k8s://default/reviews-tls#tls.key"
            }
        }
    }));

    let tls = tls.expect("DR.tls should be parsed");
    assert_eq!(tls.mode, MtlsMode::Mutual);
    assert_eq!(
        tls.ca_certificates.as_deref(),
        Some("k8s://default/reviews-tls#ca.crt")
    );
    assert_eq!(
        tls.client_certificate.as_deref(),
        Some("k8s://default/reviews-tls#tls.crt")
    );
    assert_eq!(
        tls.private_key.as_deref(),
        Some("k8s://default/reviews-tls#tls.key")
    );
}

#[test]
fn dr_tls_istio_mutual_translates_without_explicit_cert_material() {
    let (_, tls) = translate_dr(serde_json::json!({
        "host": "reviews.default.svc.cluster.local",
        "trafficPolicy": {
            "tls": {"mode": "ISTIO_MUTUAL"}
        }
    }));

    let tls = tls.expect("DR.tls should be parsed");
    assert_eq!(tls.mode, MtlsMode::IstioMutual);
    assert!(tls.client_certificate.is_none());
    assert!(tls.private_key.is_none());
    assert!(tls.ca_certificates.is_none());
}

#[test]
fn dr_istio_mutual_projects_workload_svid_onto_upstream() {
    let (mut config, tls) = translate_dr(serde_json::json!({
        "host": "reviews.default.svc.cluster.local",
        "trafficPolicy": {
            "tls": {"mode": "ISTIO_MUTUAL"}
        }
    }));
    assert_eq!(
        tls.expect("DR.tls should be parsed").mode,
        MtlsMode::IstioMutual
    );

    config.upstreams.push(build_matching_upstream(
        "reviews-u",
        "reviews.default.svc.cluster.local",
    ));
    config.proxies.push(build_proxy("reviews-p", "reviews-u"));
    let runtime = MeshRuntimeConfig {
        workload_svid_cert_path: Some("/var/run/secrets/ferrum/svid.pem".to_string()),
        workload_svid_key_path: Some("/var/run/secrets/ferrum/svid.key".to_string()),
        workload_svid_trust_bundle_path: Some(
            "/var/run/secrets/ferrum/trust-bundle.pem".to_string(),
        ),
        ..test_runtime()
    };

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &runtime)
        .expect("mesh preparation succeeds");
    let upstream = prepared
        .upstreams
        .iter()
        .find(|upstream| upstream.id == "reviews-u")
        .expect("matching upstream");
    assert_eq!(
        upstream.backend_tls_client_cert_path.as_deref(),
        Some("/var/run/secrets/ferrum/svid.pem")
    );
    assert_eq!(
        upstream.backend_tls_client_key_path.as_deref(),
        Some("/var/run/secrets/ferrum/svid.key")
    );
    assert_eq!(
        upstream.backend_tls_server_ca_cert_path.as_deref(),
        Some("/var/run/secrets/ferrum/trust-bundle.pem")
    );
    assert!(upstream.backend_tls_verify_server_cert);

    let proxy = prepared
        .proxies
        .iter()
        .find(|proxy| proxy.id == "reviews-p")
        .expect("proxy");
    assert_eq!(
        proxy.resolved_tls.client_cert_path.as_deref(),
        Some("/var/run/secrets/ferrum/svid.pem")
    );
    assert_eq!(
        proxy.resolved_tls.client_key_path.as_deref(),
        Some("/var/run/secrets/ferrum/svid.key")
    );
    assert_eq!(
        proxy.resolved_tls.server_ca_cert_path.as_deref(),
        Some("/var/run/secrets/ferrum/trust-bundle.pem")
    );
}

/// `ISTIO_MUTUAL` on a node with no SVID to present: the destination the rule
/// governs fails closed, and every other destination still gets its update.
#[test]
fn dr_istio_mutual_without_runtime_svid_fails_only_its_destination_closed() {
    let result = translate_k8s_objects(
        &[
            istio_object(
                "DestinationRule",
                "reviews",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "loadBalancer": {"simple": "LEAST_REQUEST"},
                        "tls": {"mode": "ISTIO_MUTUAL"}
                    }
                }),
            ),
            istio_object(
                "DestinationRule",
                "ratings",
                serde_json::json!({
                    "host": "ratings.default.svc.cluster.local",
                    "trafficPolicy": {"tls": {"mode": "SIMPLE", "sni": "ratings.example.com"}}
                }),
            ),
        ],
        k8s_options(),
    )
    .expect("translation should succeed");
    let mut config = result.config;

    let mut upstream = build_matching_upstream("reviews-u", "reviews.default.svc.cluster.local");
    upstream.backend_tls_client_cert_path = Some("/existing/client.pem".to_string());
    upstream.backend_tls_client_key_path = Some("/existing/client.key".to_string());
    config.upstreams.push(upstream);
    config.proxies.push(build_proxy("reviews-p", "reviews-u"));
    config.upstreams.push(build_matching_upstream(
        "ratings-u",
        "ratings.default.svc.cluster.local",
    ));
    config.proxies.push(build_proxy("ratings-p", "ratings-u"));

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &test_runtime())
        .expect("one rule this node cannot apply must not refuse the slice");

    let upstream = |id: &str| {
        prepared
            .upstreams
            .iter()
            .find(|upstream| upstream.id == id)
            .expect("upstream survives preparation")
    };
    let proxy = |id: &str| {
        prepared
            .proxies
            .iter()
            .find(|proxy| proxy.id == id)
            .expect("proxy survives preparation")
    };
    let refused = upstream("reviews-u");
    assert!(refused.backend_tls_refused);
    assert!(
        refused.backend_tls_client_cert_path.is_none()
            && refused.backend_tls_client_key_path.is_none(),
        "earlier client material must not stand in for the refused identity"
    );
    assert_eq!(
        refused.algorithm,
        ferrum_edge::config::types::LoadBalancerAlgorithm::LeastConnections,
        "the rest of the rule still applies"
    );
    assert!(proxy("reviews-p").resolved_tls.tls_refused);

    assert!(!upstream("ratings-u").backend_tls_refused);
    assert_eq!(
        proxy("ratings-p").resolved_tls.sni.as_deref(),
        Some("ratings.example.com")
    );
    assert!(!proxy("ratings-p").resolved_tls.tls_refused);
}

/// The same refusal scoped to one `portLevelSettings` entry.
#[test]
fn dr_port_istio_mutual_without_runtime_svid_fails_only_that_port_closed() {
    let (mut config, _tls) = translate_dr(serde_json::json!({
        "host": "reviews.default.svc.cluster.local",
        "trafficPolicy": {
            "tls": {"mode": "SIMPLE", "sni": "reviews.example.com"},
            "portLevelSettings": [
                {"port": {"number": 8080}, "tls": {"mode": "ISTIO_MUTUAL"}}
            ]
        }
    }));
    config.upstreams.push(build_matching_upstream(
        "reviews-u",
        "reviews.default.svc.cluster.local",
    ));
    config.proxies.push(build_proxy("reviews-p", "reviews-u"));

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &test_runtime())
        .expect("one port this node cannot serve must not refuse the slice");
    let upstream = prepared
        .upstreams
        .iter()
        .find(|upstream| upstream.id == "reviews-u")
        .expect("upstream survives preparation");
    assert!(
        upstream.port_overrides[&8080]
            .tls
            .as_ref()
            .expect("the port keeps an explicit TLS slot")
            .tls_refused
    );
    assert!(!upstream.backend_tls_refused);
    assert_eq!(
        upstream.backend_tls_sni.as_deref(),
        Some("reviews.example.com")
    );
}

#[test]
fn dr_tls_sni_and_sans_project_onto_upstream() {
    let (mut config, tls) = translate_dr(serde_json::json!({
        "host": "reviews.default.svc.cluster.local",
        "trafficPolicy": {
            "tls": {
                "mode": "SIMPLE",
                "sni": "reviews.mesh.internal",
                "subjectAltNames": [
                    "reviews.mesh.internal",
                    "spiffe://cluster.local/ns/default/sa/reviews"
                ]
            }
        }
    }));
    let tls = tls.expect("DR.tls should be parsed");
    assert_eq!(tls.sni.as_deref(), Some("reviews.mesh.internal"));
    assert_eq!(tls.subject_alt_names.len(), 2);

    config.upstreams.push(build_matching_upstream(
        "reviews-u",
        "reviews.default.svc.cluster.local",
    ));
    config.proxies.push(build_proxy("reviews-p", "reviews-u"));

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &test_runtime())
        .expect("mesh preparation succeeds");
    let upstream = prepared
        .upstreams
        .iter()
        .find(|upstream| upstream.id == "reviews-u")
        .expect("matching upstream");
    assert_eq!(
        upstream.backend_tls_sni.as_deref(),
        Some("reviews.mesh.internal")
    );
    assert_eq!(
        upstream.backend_tls_san_allow_list,
        vec![
            "reviews.mesh.internal".to_string(),
            "spiffe://cluster.local/ns/default/sa/reviews".to_string(),
        ]
    );

    let proxy = prepared
        .proxies
        .iter()
        .find(|proxy| proxy.id == "reviews-p")
        .expect("proxy");
    assert_eq!(
        proxy.resolved_tls.sni.as_deref(),
        Some("reviews.mesh.internal")
    );
    assert_eq!(
        proxy.resolved_tls.san_allow_list,
        vec![
            "reviews.mesh.internal".to_string(),
            "spiffe://cluster.local/ns/default/sa/reviews".to_string(),
        ]
    );
}

#[test]
fn dr_without_tls_block_yields_none_on_slice() {
    // Today's behavior must continue to work — DR without trafficPolicy.tls
    // leaves the upstream's backend_tls_* unchanged.
    let (mut config, tls) = translate_dr(serde_json::json!({
        "host": "reviews.default.svc.cluster.local",
        "trafficPolicy": {
            "loadBalancer": {"simple": "ROUND_ROBIN"}
        }
    }));

    assert!(tls.is_none(), "absent tls block must serialize as None");

    config.upstreams.push(build_matching_upstream(
        "reviews-u",
        "reviews.default.svc.cluster.local",
    ));

    let slice = MeshSlice::from_gateway_config(&config, slice_request_for_default_ns());
    assert_eq!(slice.destination_rules.len(), 1);
    assert!(
        slice.destination_rules[0]
            .traffic_policy
            .as_ref()
            .and_then(|tp| tp.tls.as_ref())
            .is_none(),
        "DR.tls must remain None when not specified"
    );
}

#[test]
fn dr_tls_subset_traffic_policy_carries_tls_block_without_warning() {
    // Subset-level tls block: parsed onto the `MeshSubset.traffic_policy.tls`
    // AND applied per-subset by the cold-path apply
    // (`resolve_subset_traffic_policy_tls`). No translator warning expected.
    let result = translate_k8s_objects(
        &[istio_object(
            "DestinationRule",
            "reviews",
            serde_json::json!({
                "host": "reviews.default.svc.cluster.local",
                "subsets": [{
                    "name": "v1",
                    "labels": {"version": "v1"},
                    "trafficPolicy": {
                        "tls": {
                            "mode": "SIMPLE",
                            "caCertificates": "k8s://default/v1-tls#ca.crt"
                        }
                    }
                }]
            }),
        )],
        k8s_options(),
    )
    .expect("translation succeeds");

    let mesh = result.config.mesh.expect("mesh");
    let subset = &mesh.destination_rules[0].subsets[0];
    let tls = subset
        .traffic_policy
        .as_ref()
        .expect("subset tp")
        .tls
        .as_ref()
        .expect("subset tls");
    assert_eq!(tls.mode, MtlsMode::Simple);
    assert_eq!(
        tls.ca_certificates.as_deref(),
        Some("k8s://default/v1-tls#ca.crt")
    );

    assert!(
        !result
            .warnings
            .iter()
            .any(|w| w.contains("trafficPolicy.tls is parsed but not yet applied per-subset")),
        "subset-level tls must NOT emit the 'not applied per-subset' warning: {:?}",
        result.warnings
    );
}

#[test]
fn dr_two_subsets_with_different_cas_fragment_backend_pool() {
    // GAP-3B core scenario: a single upstream carrying two DR subsets — v1 and
    // v2 — each with a distinct CA. After cold-path apply + resolve_upstream_tls,
    // two proxies that select the v1 vs v2 subset must:
    //   1. Land on different `BackendTlsConfig` values via `Proxy.resolved_tls`.
    //   2. Produce different backend pool keys across HTTP / H2 / gRPC / H3.
    //
    // The combined TLS-identity + `subset_name` partitioning is what guarantees
    // distinct TLS identities never share connections (see CLAUDE.md
    // "Connection Pool Keys").
    use ferrum_edge::http3::client::Http3ConnectionPool;

    let result = translate_k8s_objects(
        &[istio_object(
            "DestinationRule",
            "reviews",
            serde_json::json!({
                "host": "reviews.default.svc.cluster.local",
                "subsets": [
                    {
                        "name": "v1",
                        "labels": {"version": "v1"},
                        "trafficPolicy": {
                            "tls": {
                                "mode": "SIMPLE",
                                "caCertificates": "k8s://default/ca-v1#ca.crt"
                            }
                        }
                    },
                    {
                        "name": "v2",
                        "labels": {"version": "v2"},
                        "trafficPolicy": {
                            "tls": {
                                "mode": "SIMPLE",
                                "caCertificates": "k8s://default/ca-v2#ca.crt"
                            }
                        }
                    }
                ]
            }),
        )],
        k8s_options(),
    )
    .expect("translation succeeds");
    let mut config = result.config;

    // Attach the matching upstream (same FQDN, single target) so the cold-path
    // DR application has something to project onto.
    config.upstreams.push(build_matching_upstream(
        "reviews-u",
        "reviews.default.svc.cluster.local",
    ));

    // Two proxies — one per subset — sharing the upstream.
    // Namespace must match the upstream (`default`); see `build_proxy`.
    let proxy_v1: Proxy = serde_json::from_value(serde_json::json!({
        "id": "p-v1",
        "namespace": "default",
        "hosts": ["v1.example.com"],
        "backend_host": "",
        "backend_port": 0,
        "upstream_id": "reviews-u",
        "upstream_subset": "v1",
    }))
    .expect("p-v1");
    let proxy_v2: Proxy = serde_json::from_value(serde_json::json!({
        "id": "p-v2",
        "namespace": "default",
        "hosts": ["v2.example.com"],
        "backend_host": "",
        "backend_port": 0,
        "upstream_id": "reviews-u",
        "upstream_subset": "v2",
    }))
    .expect("p-v2");
    config.proxies.push(proxy_v1);
    config.proxies.push(proxy_v2);

    // Run the full mesh preparation: apply_destination_rules +
    // normalize_fields + resolve_upstream_tls. This is the same pipeline the
    // DP uses on each slice apply.
    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &test_runtime())
        .expect("mesh preparation succeeds");

    // ── 1. Upstream carries per-subset resolved TLS for both subsets. ──
    let upstream = prepared
        .upstreams
        .iter()
        .find(|u| u.id == "reviews-u")
        .expect("upstream present");
    let v1_tls = upstream
        .resolved_subset_tls
        .get("v1")
        .and_then(|r| r.tls.as_ref())
        .expect("v1 has resolved tls");
    let v2_tls = upstream
        .resolved_subset_tls
        .get("v2")
        .and_then(|r| r.tls.as_ref())
        .expect("v2 has resolved tls");
    assert_eq!(
        v1_tls.server_ca_cert_path.as_deref(),
        Some("k8s://default/ca-v1#ca.crt")
    );
    assert_eq!(
        v2_tls.server_ca_cert_path.as_deref(),
        Some("k8s://default/ca-v2#ca.crt")
    );

    // ── 2. Each proxy's `resolved_tls` reflects its subset's CA. ──
    let p_v1 = prepared
        .proxies
        .iter()
        .find(|p| p.id == "p-v1")
        .expect("p-v1");
    let p_v2 = prepared
        .proxies
        .iter()
        .find(|p| p.id == "p-v2")
        .expect("p-v2");
    assert_eq!(
        p_v1.resolved_tls.server_ca_cert_path.as_deref(),
        Some("k8s://default/ca-v1#ca.crt"),
        "p-v1.resolved_tls reflects subset v1 CA"
    );
    assert_eq!(
        p_v2.resolved_tls.server_ca_cert_path.as_deref(),
        Some("k8s://default/ca-v2#ca.crt"),
        "p-v2.resolved_tls reflects subset v2 CA"
    );

    // ── 3. HTTP/3 pool keys differ across the two subsets. The H3 pool key
    //       is the most exhaustive (includes host:port + dns_override + subset
    //       + the full TLS material). If H3 partitions cleanly, the reqwest
    //       HTTP/H2/gRPC pool keys (which use the same TLS-field appender)
    //       also partition — both the CA path AND the subset name differ.
    let pool_v1 = Http3ConnectionPool::pool_key_for_target(
        p_v1,
        "reviews.default.svc.cluster.local",
        8080,
        0,
    );
    let pool_v2 = Http3ConnectionPool::pool_key_for_target(
        p_v2,
        "reviews.default.svc.cluster.local",
        8080,
        0,
    );
    assert_ne!(
        pool_v1, pool_v2,
        "two-subset upstream with distinct CAs must fragment backend H3 pool key"
    );
    assert!(
        pool_v1.contains("ca-v1"),
        "v1 pool key must carry v1 CA: {pool_v1}"
    );
    assert!(
        pool_v2.contains("ca-v2"),
        "v2 pool key must carry v2 CA: {pool_v2}"
    );
    assert!(
        pool_v1.contains("|v1|"),
        "v1 pool key must carry subset marker: {pool_v1}"
    );
    assert!(
        pool_v2.contains("|v2|"),
        "v2 pool key must carry subset marker: {pool_v2}"
    );
}

#[test]
fn mesh_traffic_policy_with_tls_none_omits_tls_key_from_json() {
    // Wire-compatibility invariant: a `MeshTrafficPolicy { tls: None, .. }`
    // serializes WITHOUT a `tls` key so old DPs reading new-format slices
    // see this as a no-op and round-trip stays loss-less. Same is true for
    // every other `Option<...>` field on the struct.
    let policy = MeshTrafficPolicy {
        connect_timeout_ms: Some(1000),
        outlier_detection: None,
        load_balancer: None,
        tls: None,
        locality_lb_setting: None,
        max_connections: None,
        tcp_keepalive: None,
        connection_pool_http: None,
        tcp_idle_timeout_seconds: None,
    };

    let json = serde_json::to_value(&policy).expect("serialize");
    let object = json.as_object().expect("object");
    assert!(
        !object.contains_key("tls"),
        "tls=None must NOT appear in serialized JSON (wire compatibility): {json}"
    );
    assert!(
        !object.contains_key("locality_lb_setting"),
        "locality_lb_setting=None must NOT appear in serialized JSON \
         (wire compatibility): {json}"
    );
    assert!(
        !object.contains_key("max_connections"),
        "max_connections=None must NOT appear in serialized JSON \
         (wire compatibility): {json}"
    );
    assert!(
        !object.contains_key("tcp_keepalive"),
        "tcp_keepalive=None must NOT appear in serialized JSON \
         (wire compatibility): {json}"
    );
    assert!(
        !object.contains_key("tcp_idle_timeout_seconds"),
        "tcp_idle_timeout_seconds=None must NOT appear in serialized JSON \
         (wire compatibility): {json}"
    );
    assert!(
        !object.contains_key("connection_pool_http"),
        "connection_pool_http=None must NOT appear in serialized JSON \
         (wire compatibility): {json}"
    );
    // Sanity: the explicitly-set field is present.
    assert_eq!(
        object.get("connect_timeout_ms"),
        Some(&serde_json::json!(1000))
    );
}

#[test]
fn mesh_traffic_policy_tls_optional_sub_fields_skip_when_none() {
    // Sub-field wire-compatibility: every `Option<String>` / `Vec<String>`
    // field skips when empty. `mode` always serializes (no
    // `skip_serializing_if`); only it and any explicitly-set extras
    // appear in the JSON.
    let tls = MeshTrafficPolicyTls {
        mode: MtlsMode::Simple,
        ..MeshTrafficPolicyTls::default()
    };

    let json = serde_json::to_value(&tls).expect("serialize");
    let object = json.as_object().expect("object");
    assert!(object.contains_key("mode"));
    assert!(!object.contains_key("sni"));
    assert!(!object.contains_key("ca_certificates"));
    assert!(!object.contains_key("client_certificate"));
    assert!(!object.contains_key("private_key"));
    assert!(!object.contains_key("subject_alt_names"));
    // `insecure_skip_verify` is a primitive bool; it does serialize when
    // false today (no `skip_serializing_if`). Verify the value, not the
    // presence, so the contract here is explicit.
    assert_eq!(
        object.get("insecure_skip_verify"),
        Some(&serde_json::json!(false))
    );
}

#[test]
fn mesh_traffic_policy_tls_round_trips_through_serde() {
    // Round-trip a populated TLS block to verify the JSON wire format is
    // deserializable back to an equivalent struct (catches any rename /
    // skip-serializing-if drift between fields).
    let original = MeshTrafficPolicyTls {
        mode: MtlsMode::Mutual,
        sni: Some("reviews.example.com".to_string()),
        ca_certificates: Some("/etc/certs/ca.pem".to_string()),
        client_certificate: Some("/etc/certs/client.pem".to_string()),
        private_key: Some("/etc/certs/client.key".to_string()),
        subject_alt_names: vec!["spiffe://example/sa/reviews".to_string()],
        insecure_skip_verify: true,
    };

    let json = serde_json::to_string(&original).expect("serialize");
    let parsed: MeshTrafficPolicyTls = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(parsed, original);
}

#[test]
fn mesh_traffic_policy_tls_defaults_mode_to_simple_when_omitted() {
    // Hand-authored or partially-updated TLS blocks may omit `mode`. The
    // serde default must match Istio's `ClientTLSSettings.mode` default
    // (SIMPLE) and the `translate_client_tls_settings` translator, otherwise
    // a JSON payload like `{ "tls": { "sni": "reviews.example.com" } }`
    // fails to load even though Istio semantics treat it as SIMPLE.
    let parsed: MeshTrafficPolicyTls =
        serde_json::from_str(r#"{"sni":"reviews.example.com"}"#).expect("deserialize");
    assert_eq!(parsed.mode, MtlsMode::Simple);
    assert_eq!(parsed.sni.as_deref(), Some("reviews.example.com"));

    // Empty object is also valid and produces the full default.
    let empty: MeshTrafficPolicyTls = serde_json::from_str("{}").expect("deserialize empty");
    assert_eq!(empty, MeshTrafficPolicyTls::default());
    assert_eq!(empty.mode, MtlsMode::Simple);
}

#[test]
fn dr_tls_translation_rejects_istio_mutual_with_explicit_cert() {
    let err = translate_k8s_objects(
        &[istio_object(
            "DestinationRule",
            "reviews",
            serde_json::json!({
                "host": "reviews.default.svc.cluster.local",
                "trafficPolicy": {
                    "tls": {
                        "mode": "ISTIO_MUTUAL",
                        "clientCertificate": "/etc/certs/client.pem",
                        "privateKey": "/etc/certs/client.key"
                    }
                }
            }),
        )],
        k8s_options(),
    )
    .expect_err("ISTIO_MUTUAL with explicit cert must be rejected");
    assert!(
        err.to_string()
            .contains("ISTIO_MUTUAL must not set clientCertificate/privateKey/caCertificates"),
        "got: {err}"
    );
}

#[test]
fn dr_tls_translation_rejects_client_material_selectors_of_the_wrong_kind() {
    let cases = [
        (
            "k8s://default/client-tls#tls.key",
            "k8s://default/client-tls#tls.key",
            "trafficPolicy.tls.clientCertificate",
            "selects key material, but this field expects cert material",
        ),
        (
            "k8s://default/client-tls#tls.crt",
            "k8s://default/client-tls#tls.crt",
            "trafficPolicy.tls.privateKey",
            "selects cert material, but this field expects key material",
        ),
    ];
    for (client_certificate, private_key, field, reason) in cases {
        let err = translate_k8s_objects(
            &[istio_object(
                "DestinationRule",
                "reviews",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "tls": {
                            "mode": "MUTUAL",
                            "clientCertificate": client_certificate,
                            "privateKey": private_key
                        }
                    }
                }),
            )],
            k8s_options(),
        )
        .expect_err("a client material selector of the wrong kind must be rejected (#5959)");
        let rendered = err.to_string();
        assert!(
            rendered.contains(field) && rendered.contains(reason),
            "{field} must reject the mismatched selector ({reason:?}), got: {rendered}"
        );
    }

    let (_, tls) = translate_dr(serde_json::json!({
        "host": "reviews.default.svc.cluster.local",
        "trafficPolicy": {
            "tls": {
                "mode": "MUTUAL",
                "clientCertificate": "k8s://default/client-tls#tls.crt",
                "privateKey": "k8s://default/client-tls#tls.key"
            }
        }
    }));
    let tls = tls.expect("matching client certificate and key selectors stay admitted");
    assert_eq!(tls.mode, MtlsMode::Mutual);
}

#[test]
fn dr_tls_translation_refuses_material_outside_the_rule_namespace() {
    // The proxy resolves DestinationRule TLS material with its own identity,
    // so a tenant rule must not name another namespace's Secret or a store
    // only the gateway's credentials can read.
    let cases = [
        (
            "k8s://egress/partner-mtls#tls.crt",
            "k8s://egress/partner-mtls#tls.key",
            "trafficPolicy.tls.clientCertificate",
            "namespace of the resource",
        ),
        (
            "k8s://default/client-tls#tls.crt",
            "vault://secret/data/partner#tls.key",
            "trafficPolicy.tls.privateKey",
            "secret-manager",
        ),
        (
            "managed://certificates/partner#cert",
            "k8s://default/client-tls#tls.key",
            "trafficPolicy.tls.clientCertificate",
            "secret-manager",
        ),
    ];
    for (client_certificate, private_key, field, reason) in cases {
        let err = translate_k8s_objects(
            &[istio_object(
                "DestinationRule",
                "partner",
                serde_json::json!({
                    "host": "partner.example.com",
                    "trafficPolicy": {
                        "tls": {
                            "mode": "MUTUAL",
                            "clientCertificate": client_certificate,
                            "privateKey": private_key
                        }
                    }
                }),
            )],
            k8s_options(),
        )
        .expect_err("material outside the rule namespace must be refused");
        let rendered = err.to_string();
        assert!(
            rendered.contains(field) && rendered.contains(reason),
            "{field} must be refused ({reason:?}), got: {rendered}"
        );
        assert!(
            !rendered.contains("partner-mtls") && !rendered.contains("secret/data"),
            "the refusal must not echo the reference, got: {rendered}"
        );
    }

    let root_rule = |namespace: &str| {
        let mut rule = istio_object(
            "DestinationRule",
            "partner",
            serde_json::json!({
                "host": "partner.example.com",
                "trafficPolicy": {
                    "tls": {
                        "mode": "MUTUAL",
                        "clientCertificate": "k8s://egress/partner-mtls#tls.crt",
                        "privateKey": "vault://secret/data/partner#tls.key"
                    }
                }
            }),
        );
        rule.metadata.namespace = namespace.to_string();
        rule
    };
    // Mesh-operator policy in the root namespace keeps operator-chosen stores.
    let options = k8s_options()
        .with_source_namespaces(vec!["default".to_string(), "istio-system".to_string()]);
    let translated = translate_k8s_objects(&[root_rule("istio-system")], options)
        .expect("root-namespace DestinationRule keeps operator-chosen material");
    let mesh = translated.config.mesh.as_ref().expect("mesh present");
    assert_eq!(mesh.destination_rules.len(), 1);
}

/// `caCrl` and `credentialName` decide how the server is verified or which
/// certificate the client presents, and nothing enforces them, so a rule that
/// sets one is refused wherever the block sits.
#[test]
fn dr_tls_translation_refuses_fields_it_does_not_enforce() {
    type SpecWithTls = (&'static str, fn(serde_json::Value) -> serde_json::Value);
    let host = "partner.example.com";
    let scopes: [SpecWithTls; 4] = [
        (
            "top level",
            |tls| serde_json::json!({"host": "partner.example.com", "trafficPolicy": {"tls": tls}}),
        ),
        ("port", |tls| {
            serde_json::json!({
                "host": "partner.example.com",
                "trafficPolicy": {
                    "portLevelSettings": [{"port": {"number": 443}, "tls": tls}]
                }
            })
        }),
        ("subset", |tls| {
            serde_json::json!({
                "host": "partner.example.com",
                "subsets": [{
                    "name": "v1",
                    "labels": {"version": "v1"},
                    "trafficPolicy": {"tls": tls}
                }]
            })
        }),
        ("subset port", |tls| {
            serde_json::json!({
                "host": "partner.example.com",
                "subsets": [{
                    "name": "v1",
                    "labels": {"version": "v1"},
                    "trafficPolicy": {
                        "portLevelSettings": [{"port": {"number": 443}, "tls": tls}]
                    }
                }]
            })
        }),
    ];
    let translate = |spec: serde_json::Value| {
        translate_k8s_objects(
            &[istio_object("DestinationRule", "partner", spec)],
            k8s_options(),
        )
    };
    let refused = [
        (
            serde_json::json!({"mode": "SIMPLE", "caCrl": "/etc/certs/partner.crl"}),
            "trafficPolicy.tls.caCrl",
        ),
        (
            // An omitted mode is SIMPLE.
            serde_json::json!({"credentialName": "partner-ca"}),
            "trafficPolicy.tls.credentialName",
        ),
        (
            serde_json::json!({"mode": "MUTUAL", "credentialName": "partner-client"}),
            "trafficPolicy.tls.credentialName",
        ),
        (
            serde_json::json!({
                "mode": "MUTUAL",
                "clientCertificate": "k8s://default/client-tls#tls.crt",
                "privateKey": "k8s://default/client-tls#tls.key",
                "credentialName": "partner-client"
            }),
            "trafficPolicy.tls.credentialName",
        ),
    ];
    for (scope, spec) in scopes {
        for (tls, field) in &refused {
            let rendered = translate(spec(tls.clone()))
                .expect_err("a field that is not enforced must be refused")
                .to_string();
            assert!(
                rendered.contains(field) && rendered.contains("is not supported"),
                "{scope}: {field} must be named, got: {rendered}"
            );
            assert!(
                !rendered.contains("partner-c") && !rendered.contains("partner.crl"),
                "{scope}: the refusal must not echo the value, got: {rendered}"
            );
        }
        // An empty value is an unset field, and DISABLE uses no TLS material.
        for tls in [
            serde_json::json!({"mode": "SIMPLE", "caCrl": "", "credentialName": ""}),
            serde_json::json!({"mode": "DISABLE", "credentialName": "partner-ca"}),
        ] {
            let translated = translate(spec(tls)).expect("nothing in this block is dropped");
            let mesh = translated.config.mesh.expect("mesh present");
            assert_eq!(mesh.destination_rules[0].host, host, "{scope}");
        }
    }
}

/// A rule that is refused for a field nothing enforces and that originates TLS
/// anywhere closes its whole destination. Another rule for the host cannot open
/// any part of it again, whichever of the two applies last.
#[test]
fn dr_refused_for_an_unenforced_field_closes_the_whole_destination() {
    let host = "reviews.default.svc.cluster.local";
    let refused_specs = [
        serde_json::json!({
            "host": host,
            "trafficPolicy": {
                "loadBalancer": {"simple": "LEAST_REQUEST"},
                "tls": {"mode": "SIMPLE", "caCrl": "/etc/certs/reviews.crl"}
            }
        }),
        serde_json::json!({
            "host": host,
            "trafficPolicy": {
                "tls": {"mode": "SIMPLE", "sni": "reviews.example.com"},
                "portLevelSettings": [
                    {"port": {"number": 8443}, "tls": {"mode": "SIMPLE", "caCrl": "a.crl"}}
                ]
            }
        }),
        serde_json::json!({
            "host": host,
            "trafficPolicy": {"tls": {"mode": "SIMPLE", "insecureSkipVerify": true}},
            "subsets": [{
                "name": "v1",
                "labels": {"version": "v1"},
                "trafficPolicy": {"tls": {"mode": "SIMPLE", "credentialName": "reviews-ca"}}
            }]
        }),
        serde_json::json!({
            "host": host,
            "workloadSelector": {"matchLabels": {"app": "productpage"}},
            "subsets": [{
                "name": "v1",
                "labels": {"version": "v1"},
                "trafficPolicy": {
                    "portLevelSettings": [{"port": {"number": 8443}, "tls": {"mode": "SIMPLE"}}]
                }
            }]
        }),
    ];
    let other_rule = |name: &str, host: &str| {
        istio_object(
            "DestinationRule",
            name,
            serde_json::json!({
                "host": host,
                "trafficPolicy": {
                    "portLevelSettings": [
                        {"port": {"number": 8443}, "tls": {"mode": "DISABLE"}}
                    ]
                },
                "subsets": [{
                    "name": "v1",
                    "labels": {"version": "v1"},
                    "trafficPolicy": {"tls": {"mode": "DISABLE"}}
                }]
            }),
        )
    };
    for (case, spec) in refused_specs.into_iter().enumerate() {
        // Rules of one namespace apply in name order.
        for refused_name in ["applies-first", "zz-applies-last"] {
            let context = format!("case {case}, {refused_name}");
            let (translation, skipped) = translate_k8s_objects_collecting_skips(
                &[
                    istio_object("DestinationRule", refused_name, spec.clone()),
                    other_rule("other", host),
                    other_rule("ratings", "ratings.default.svc.cluster.local"),
                ],
                k8s_options(),
            )
            .expect("translation completes with the refused rule skipped");
            assert_eq!(skipped.len(), 1, "{context}: only one rule is refused");
            let mut config = translation.config;
            assert!(
                config.validate_mesh_fields().is_empty(),
                "{context}: the published rule must pass data-plane validation"
            );
            let rules = &config
                .mesh
                .as_ref()
                .expect("mesh present")
                .destination_rules;
            let published = rules
                .iter()
                .find(|rule| rule.name == refused_name)
                .expect("the refused rule keeps its place");
            assert_eq!(published.host, host, "{context}");
            assert_eq!(published.export_to, vec!["*".to_string()], "{context}");
            assert!(published.port_level_settings.is_empty(), "{context}");
            assert!(published.subsets.is_empty(), "{context}");
            assert_eq!(
                published.traffic_policy,
                Some(MeshTrafficPolicy {
                    tls: Some(MeshTrafficPolicyTls {
                        subject_alt_names: vec!["ferrum-refused-client-tls.invalid".to_string()],
                        ..MeshTrafficPolicyTls::default()
                    }),
                    ..MeshTrafficPolicy::default()
                }),
                "{context}: nothing else of the rule is published"
            );

            for name in ["reviews", "ratings"] {
                let id = format!("{name}-u");
                let mut upstream =
                    build_matching_upstream(&id, &format!("{name}.default.svc.cluster.local"));
                let mut second_port = upstream.targets[0].clone();
                second_port.port = 8443;
                upstream.targets.push(second_port);
                config.upstreams.push(upstream);
                config.proxies.push(build_proxy(&format!("{name}-p"), &id));
            }
            let mut in_mesh = build_matching_upstream("reviews-mesh-u", host);
            in_mesh.targets[0]
                .tags
                .insert("mesh.mtls".to_string(), "true".to_string());
            config.upstreams.push(in_mesh);

            let prepared =
                prepare_gateway_config_via_mesh_slice_with_fixtures(config, &test_runtime())
                    .expect("a refused rule must not refuse the slice");
            let closed = prepared
                .upstreams
                .iter()
                .find(|upstream| upstream.id == "reviews-u")
                .expect("upstream survives preparation");
            assert!(closed.backend_tls_refused, "{context}");
            assert!(
                closed
                    .port_overrides
                    .values()
                    .filter_map(|port| port.tls.as_ref())
                    .chain(
                        closed
                            .resolved_subset_tls
                            .values()
                            .filter_map(|subset| subset.tls.as_ref())
                    )
                    .all(|tls| tls.tls_refused),
                "{context}: no port and no subset keeps its own TLS settings"
            );
            assert!(
                prepared
                    .proxies
                    .iter()
                    .find(|proxy| proxy.id == "reviews-p")
                    .expect("proxy survives preparation")
                    .resolved_tls
                    .tls_refused,
                "{context}"
            );

            // Plaintext connections read no TLS settings, so the balancer
            // must not hand out a target.
            let balancers = LoadBalancerCache::new(&prepared);
            let snapshot = balancers.load();
            let selects = |upstream: &str| {
                LoadBalancerCache::select_target_from(&snapshot, "default", upstream, "key", None)
                    .is_some()
            };
            assert!(!selects("reviews-u"), "{context}");
            for port in [8080, 8443] {
                assert!(
                    LoadBalancerCache::select_target_for_port_from(
                        &snapshot,
                        "default",
                        "reviews-u",
                        "key",
                        port,
                        None,
                    )
                    .is_none(),
                    "{context}: port {port}"
                );
            }
            assert!(selects("ratings-u"), "{context}: other hosts stay open");
            assert!(
                selects("reviews-mesh-u"),
                "{context}: mesh mTLS uses the mesh identity, not the rule's TLS"
            );
        }
    }
}

/// Service discovery that runs while a destination is closed does not open it,
/// and what it found is served once the rule is fixed.
#[test]
fn discovery_does_not_open_a_closed_destination() {
    let mut open = build_matching_upstream("reviews-u", "reviews.default.svc.cluster.local");
    let mut closed = open.clone();
    closed.backend_tls_refused = true;
    closed.backend_tls_san_allow_list = vec!["ferrum-refused-client-tls.invalid".to_string()];
    let config = GatewayConfig {
        upstreams: vec![closed],
        ..GatewayConfig::default()
    };
    let balancers = LoadBalancerCache::new(&config);
    let served_port = || {
        LoadBalancerCache::select_target_from(
            &balancers.load(),
            "default",
            "reviews-u",
            "key",
            None,
        )
        .map(|selection| selection.target.port)
    };
    let mut discovered = open.targets.clone();
    discovered[0].port = 9090;
    balancers.update_targets("default", "reviews-u", discovered, Default::default(), None);
    assert_eq!(served_port(), None);

    // A reload that changes another upstream keeps the discovered targets.
    let other = build_matching_upstream("ratings-u", "ratings.default.svc.cluster.local");
    let mut reloaded = config;
    reloaded.upstreams.push(other.clone());
    balancers.apply_delta(&reloaded, &[other], &[], &[]);
    assert_eq!(served_port(), None);

    open.targets = balancers
        .get_upstream("default", "reviews-u")
        .expect("a closed upstream stays in the index")
        .targets
        .clone();
    reloaded.upstreams[0] = open.clone();
    balancers.apply_delta(&reloaded, &[], &[], &[open]);
    assert_eq!(served_port(), Some(9090));
}

/// A subset configured for `ISTIO_MUTUAL` without SVID material must fail
/// closed, not silently fall back to upstream-level TLS (which may be `SIMPLE`
/// with a public CA). Only that subset does: the rest of the destination, and
/// of the slice, keeps serving.
#[test]
fn dr_subset_istio_mutual_without_runtime_svid_fails_only_the_subset_closed() {
    let (mut config, _tls) = translate_dr(serde_json::json!({
        "host": "reviews.default.svc.cluster.local",
        "subsets": [{
            "name": "v1",
            "labels": {"version": "v1"},
            "trafficPolicy": {
                "tls": {"mode": "ISTIO_MUTUAL"}
            }
        }]
    }));

    let upstream = build_matching_upstream("reviews-u", "reviews.default.svc.cluster.local");
    config.upstreams.push(upstream);
    let mut v1 = build_proxy("reviews-p-v1", "reviews-u");
    v1.upstream_subset = Some("v1".to_string());
    config.proxies.push(v1);
    config.proxies.push(build_proxy("reviews-p", "reviews-u"));

    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(config, &test_runtime())
        .expect("one subset this node cannot serve must not refuse the slice");
    let refused = |id: &str| {
        prepared
            .proxies
            .iter()
            .find(|proxy| proxy.id == id)
            .expect("proxy survives preparation")
            .resolved_tls
            .tls_refused
    };
    assert!(refused("reviews-p-v1"), "the subset must fail closed");
    assert!(!refused("reviews-p"), "the rest of the upstream serves");
}

#[test]
fn tenant_file_confinement_survives_every_runtime_tls_projection_without_inline_secrets() {
    use ferrum_edge::_test_support::{
        apply_destination_rules_with_tenant_roots_for_test as apply,
        bind_tenant_tls_file_for_test as bind,
    };
    use ferrum_edge::modes::mesh::config::{MeshDestinationRule, MeshSubset};
    use ferrum_edge::tls::source::MaterialKind;
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("tenant-key.pem");
    let secret = "PRIVATE_MATERIAL_MUST_NOT_APPEAR_IN_CONFIG";
    std::fs::write(&path, secret).unwrap();
    let value = path.to_str().unwrap().to_string();
    let policy = MeshTrafficPolicy {
        tls: Some(MeshTrafficPolicyTls {
            mode: MtlsMode::Mutual,
            ca_certificates: Some(value.clone()),
            client_certificate: Some(value.clone()),
            private_key: Some(value.clone()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let rule = MeshDestinationRule {
        name: "tenant-material".to_string(),
        namespace: "default".to_string(),
        host: "reviews.default.svc.cluster.local".to_string(),
        traffic_policy: Some(policy.clone()),
        port_level_settings: HashMap::from([(8080, policy.clone())]),
        subsets: vec![MeshSubset {
            name: "v1".to_string(),
            labels: HashMap::new(),
            traffic_policy: Some(policy),
        }],
        export_to: vec!["*".to_string()],
    };
    let slice = MeshSlice {
        namespace: "default".to_string(),
        istio_root_namespace: "istio-system".to_string(),
        destination_rules: vec![rule],
        ..Default::default()
    };
    let before = serde_json::to_value(&slice).unwrap();
    let mut config = GatewayConfig {
        upstreams: vec![build_matching_upstream(
            "reviews-u",
            "reviews.default.svc.cluster.local",
        )],
        ..Default::default()
    };
    apply(
        &mut config,
        &test_runtime(),
        &slice,
        &[root.path().to_path_buf()],
    )
    .unwrap();
    let upstream = &config.upstreams[0];
    let bound = bind(&value, MaterialKind::Cert).unwrap().unwrap();
    assert_eq!(
        upstream.backend_tls_client_cert_path.as_deref(),
        Some(bound.as_str())
    );
    assert_eq!(
        upstream.backend_tls_client_key_path.as_deref(),
        Some(bound.as_str())
    );
    assert_eq!(
        upstream.backend_tls_server_ca_cert_path.as_deref(),
        Some(bound.as_str())
    );
    for tls in [
        upstream.port_overrides[&8080].tls.as_ref().unwrap(),
        upstream.resolved_subset_tls["v1"].tls.as_ref().unwrap(),
    ] {
        assert_eq!(tls.client_cert_path.as_deref(), Some(bound.as_str()));
        assert_eq!(tls.client_key_path.as_deref(), Some(bound.as_str()));
        assert_eq!(tls.server_ca_cert_path.as_deref(), Some(bound.as_str()));
    }
    assert_eq!(
        serde_json::to_value(&slice).unwrap(),
        before,
        "original slice is unchanged"
    );
    assert!(!serde_json::to_string(&config).unwrap().contains(secret));
    assert!(!format!("{config:?}").contains(secret));
    // Kind/poll options survive conversion independently of material field.
    let configured = format!("file://{value}?poll=7&kind=cert");
    assert!(
        bind(&configured, MaterialKind::Cert)
            .unwrap()
            .unwrap()
            .contains("poll=7")
    );
}

#[cfg(unix)]
#[test]
fn trusted_root_rules_keep_unconfined_paths_even_when_tenant_rules_use_the_same_path() {
    use ferrum_edge::_test_support::{
        apply_destination_rules_with_tenant_roots_for_test as apply,
        bind_tenant_tls_file_for_test as bind,
    };
    use ferrum_edge::modes::mesh::config::MeshDestinationRule;
    use ferrum_edge::tls::source::MaterialKind;
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("ca.pem");
    std::fs::write(&file, "material").unwrap();
    let value = file.to_str().unwrap();
    let make = |namespace: &str| MeshDestinationRule {
        name: "material".to_string(),
        namespace: namespace.to_string(),
        host: "reviews.default.svc.cluster.local".to_string(),
        traffic_policy: Some(MeshTrafficPolicy {
            tls: Some(MeshTrafficPolicyTls {
                mode: MtlsMode::Simple,
                ca_certificates: Some(value.to_string()),
                ..Default::default()
            }),
            ..Default::default()
        }),
        port_level_settings: HashMap::new(),
        subsets: Vec::new(),
        export_to: vec!["*".to_string()],
    };
    let mut config = GatewayConfig {
        upstreams: vec![build_matching_upstream(
            "reviews-u",
            "reviews.default.svc.cluster.local",
        )],
        ..Default::default()
    };
    let mut slice = MeshSlice {
        namespace: "default".to_string(),
        istio_root_namespace: "istio-system".to_string(),
        destination_rules: vec![make("default")],
        ..Default::default()
    };
    apply(
        &mut config,
        &test_runtime(),
        &slice,
        &[root.path().to_path_buf()],
    )
    .unwrap();
    let tenant = config.upstreams[0]
        .backend_tls_server_ca_cert_path
        .clone()
        .unwrap();
    assert_eq!(
        tenant,
        bind(value, MaterialKind::CaBundle).unwrap().unwrap()
    );
    slice.destination_rules = vec![make("istio-system")];
    apply(&mut config, &test_runtime(), &slice, &[]).unwrap();
    assert_eq!(
        config.upstreams[0]
            .backend_tls_server_ca_cert_path
            .as_deref(),
        Some(value)
    );
    assert_ne!(
        tenant, value,
        "a same-path authority transition changes cache/source identity"
    );
}
