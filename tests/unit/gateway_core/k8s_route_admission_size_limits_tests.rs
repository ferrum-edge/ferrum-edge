//! Per-route admission checks for Kubernetes route size and listen-path limits.
//!
//! Covers three classes of route configurations that data planes refuse as a
//! whole snapshot or mesh slice:
//!
//! 1. Istio `VirtualService` HTTP routes whose `match[].uri` yields a
//!    `listen_path` the proxy validator refuses (longer than
//!    `MAX_LISTEN_PATH_LENGTH`, control characters, non-canonical encoding, or
//!    an invalid regex — including when collapsed onto a broader `listen_path`),
//!    as well as HTTP routes exceeding `MAX_TARGETS_PER_UPSTREAM` destinations.
//! 2. Routes expanding headless Services, selector-less Services (including
//!    per-slice port multiplication), `ServiceImport`s, or multi-`backendRefs`
//!    rules to more than `MAX_TARGETS_PER_UPSTREAM` (1000) targets.
//! 3. `mesh_route_dispatch` plugin configurations exceeding
//!    `MAX_PLUGIN_CONFIG_SIZE` (1 MiB), whether from a single route
//!    (`HTTPRoute` / `GRPCRoute` / `VirtualService`) or from multiple routes
//!    merging onto one shared Gateway listener or GAMMA Service proxy.
//!
//! Every case refuses only the offending route object (in Gateway API conflict
//! order when routes merge) with a status condition naming the limit, so
//! sibling routes and other tenants on a shared Gateway keep updating without
//! namespace containment.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use arc_swap::ArcSwap;
use ferrum_edge::_test_support::{
    CpPublicationGate, K8sOverlaySlot, empty_k8s_overlay_slot, publish_k8s_reconcile,
    with_route_table_admission_stats,
};
use ferrum_edge::config::types::{
    GatewayConfig, MAX_LISTEN_PATH_LENGTH, MAX_PLUGIN_CONFIG_SIZE, MAX_TARGETS_PER_UPSTREAM,
};
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sResourceKey, K8sTranslateError, K8sTranslation,
    K8sTranslationOptions, translate_k8s_objects, translate_k8s_objects_collecting_skips,
    translate_k8s_objects_collecting_skips_with_pass_count,
};
use ferrum_edge::grpc::cp_server::{CpScope, DpNodeRegistry, NamespaceBroadcasts};
use ferrum_edge::grpc::mesh_registry::MeshNodeRegistry;
use ferrum_edge::grpc::mesh_server::MeshConfigBroadcast;
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::k8s_controller::istio_status::{IstioStatusUpdate, plan_istio_status_updates};
use ferrum_edge::k8s_controller::status::{
    FERRUM_GATEWAY_CONTROLLER_NAME, GatewayApiStatusUpdate, plan_gateway_api_status_updates,
};
use serde_json::{Value, json};
use tokio::sync::broadcast;

const MCS_CONTROLLER: &str = "mcs-controller.example.io";

pub(super) fn multi_ns_options(pod_discovery: bool) -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        "infra".to_string(),
        TrustDomain::new("cluster.local").expect("test trust domain"),
    )
    .with_source_namespaces(vec![
        "infra".to_string(),
        "team-a".to_string(),
        "team-b".to_string(),
        "team-c".to_string(),
    ])
    .with_pod_discovery_enabled(pod_discovery)
}

pub(super) fn object(
    api_version: &str,
    kind: &str,
    namespace: &str,
    name: &str,
    created: &str,
    spec: Value,
) -> K8sObject {
    K8sObject {
        api_version: api_version.to_string(),
        kind: kind.to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: format!("uid-{namespace}-{name}"),
            namespace: namespace.to_string(),
            generation: Some(1),
            labels: HashMap::new(),
            creation_timestamp: Some(created.to_string()),
            deletion_timestamp: None,
            annotations: HashMap::new(),
        },
        spec,
        status: Value::Object(serde_json::Map::new()),
    }
}

pub(super) fn gateway_class() -> K8sObject {
    object(
        "gateway.networking.k8s.io/v1",
        "GatewayClass",
        "",
        "ferrum",
        "2026-01-01T00:00:00Z",
        json!({ "controllerName": FERRUM_GATEWAY_CONTROLLER_NAME }),
    )
}

pub(super) fn shared_gateway(namespace: &str, name: &str, hostname: Option<&str>) -> K8sObject {
    let mut listener = json!({
        "name": "http",
        "protocol": "HTTP",
        "port": 8080,
        "allowedRoutes": {
            "namespaces": { "from": "All" }
        }
    });
    if let Some(host) = hostname {
        listener["hostname"] = json!(host);
    }
    object(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        namespace,
        name,
        "2026-01-01T00:00:00Z",
        json!({
            "gatewayClassName": "ferrum",
            "listeners": [listener]
        }),
    )
}

pub(super) fn service_object(
    namespace: &str,
    name: &str,
    cluster_ip: Option<&str>,
    has_selector: bool,
    port: u16,
) -> K8sObject {
    let mut spec = json!({
        "ports": [{"name": "http", "port": port, "targetPort": port, "protocol": "TCP"}]
    });
    match cluster_ip {
        Some(ip) => {
            spec["clusterIP"] = json!(ip);
            spec["clusterIPs"] = json!([ip]);
        }
        None => {
            spec["clusterIP"] = json!("None");
        }
    }
    if has_selector {
        spec["selector"] = json!({"app": name});
    }
    object(
        "v1",
        "Service",
        namespace,
        name,
        "2026-01-01T00:00:00Z",
        spec,
    )
}

pub(super) fn pod_object(namespace: &str, name: &str, ip: &str) -> K8sObject {
    let mut pod = object(
        "v1",
        "Pod",
        namespace,
        name,
        "2026-01-01T00:00:00Z",
        json!({}),
    );
    pod.status = json!({
        "phase": "Running",
        "podIP": ip,
        "podIPs": [{"ip": ip}],
        "conditions": [{"type": "Ready", "status": "True"}]
    });
    pod
}

pub(super) fn service_endpoint_slice(
    namespace: &str,
    slice_name: &str,
    service_name: &str,
    port: u16,
    ips: &[String],
) -> K8sObject {
    let mut slice = object(
        "discovery.k8s.io/v1",
        "EndpointSlice",
        namespace,
        slice_name,
        "2026-01-01T00:00:00Z",
        json!({
            "addressType": "IPv4",
            "ports": [{"name": "http", "port": port, "protocol": "TCP"}],
            "endpoints": ips.iter().map(|ip| json!({
                "addresses": [ip],
                "conditions": { "ready": true }
            })).collect::<Vec<_>>()
        }),
    );
    slice.metadata.labels.insert(
        "kubernetes.io/service-name".to_string(),
        service_name.to_string(),
    );
    slice
}

fn service_import_object(namespace: &str, name: &str, port: u16) -> K8sObject {
    object(
        "multicluster.x-k8s.io/v1alpha1",
        "ServiceImport",
        namespace,
        name,
        "2026-01-01T00:00:00Z",
        json!({
            "type": "ClusterSetIP",
            "ports": [{"name": "http", "port": port, "protocol": "TCP"}]
        }),
    )
}

fn mcs_endpoint_slice(
    namespace: &str,
    slice_name: &str,
    import_name: &str,
    port: u16,
    ips: &[String],
) -> K8sObject {
    let mut slice = object(
        "discovery.k8s.io/v1",
        "EndpointSlice",
        namespace,
        slice_name,
        "2026-01-01T00:00:00Z",
        json!({
            "addressType": "IPv4",
            "ports": [{"name": "http", "port": port, "protocol": "TCP"}],
            "endpoints": ips.iter().map(|ip| json!({
                "addresses": [ip],
                "conditions": { "ready": true }
            })).collect::<Vec<_>>()
        }),
    );
    slice.metadata.labels.insert(
        "multicluster.kubernetes.io/service-name".to_string(),
        import_name.to_string(),
    );
    slice.metadata.labels.insert(
        "endpointslice.kubernetes.io/managed-by".to_string(),
        MCS_CONTROLLER.to_string(),
    );
    slice
}

fn make_ips(subnet_octet: u8, count: usize) -> Vec<String> {
    (0..count)
        .map(|i| format!("10.{subnet_octet}.{}.{}", (i / 250) + 1, (i % 250) + 1))
        .collect()
}

pub(super) fn http_route_to_gateway(
    namespace: &str,
    name: &str,
    created: &str,
    gw_namespace: &str,
    gw_name: &str,
    hostnames: &[&str],
    rules: Value,
) -> K8sObject {
    object(
        "gateway.networking.k8s.io/v1",
        "HTTPRoute",
        namespace,
        name,
        created,
        json!({
            "parentRefs": [{
                "group": "gateway.networking.k8s.io",
                "kind": "Gateway",
                "namespace": gw_namespace,
                "name": gw_name
            }],
            "hostnames": hostnames,
            "rules": rules
        }),
    )
}

fn http_route_to_service(
    namespace: &str,
    name: &str,
    created: &str,
    service_name: &str,
    rules: Value,
) -> K8sObject {
    object(
        "gateway.networking.k8s.io/v1",
        "HTTPRoute",
        namespace,
        name,
        created,
        json!({
            "parentRefs": [{
                "group": "",
                "kind": "Service",
                "name": service_name
            }],
            "rules": rules
        }),
    )
}

pub(super) fn virtual_service(
    namespace: &str,
    name: &str,
    created: &str,
    spec: Value,
) -> K8sObject {
    object(
        "networking.istio.io/v1beta1",
        "VirtualService",
        namespace,
        name,
        created,
        spec,
    )
}

/// Build `rule_count` HTTPRoute rules, each carrying `matches_per_rule`
/// matches with `headers_per_match` exact header predicates padded to
/// `value_len` bytes. Distinct header names keyed by `tag` prevent match
/// conflicts between sibling routes so they merge onto one dispatch plugin.
fn padded_http_route_rules(
    backend_service: &str,
    tag: &str,
    rule_count: usize,
    matches_per_rule: usize,
    headers_per_match: usize,
    value_len: usize,
) -> Value {
    let pad = "a".repeat(value_len);
    let rules: Vec<Value> = (0..rule_count)
        .map(|rule_idx| {
            let matches: Vec<Value> = (0..matches_per_rule)
                .map(|match_idx| {
                    let headers: Vec<Value> = (0..headers_per_match)
                        .map(|hdr_idx| {
                            json!({
                                "type": "Exact",
                                "name": format!("x-{tag}-r{rule_idx}-m{match_idx}-h{hdr_idx}"),
                                "value": format!("{tag}-{rule_idx}-{match_idx}-{hdr_idx}-{pad}")
                            })
                        })
                        .collect();
                    json!({
                        "path": { "type": "PathPrefix", "value": "/" },
                        "headers": headers
                    })
                })
                .collect();
            json!({
                "matches": matches,
                "backendRefs": [{ "name": backend_service, "port": 8080 }]
            })
        })
        .collect();
    Value::Array(rules)
}

pub(super) fn assert_data_plane_valid(config: &GatewayConfig) {
    let mut normalized = config.clone();
    normalized.normalize_fields();
    normalized.resolve_upstream_tls();
    let field_errors = normalized.validate_all_fields_without_node_local_checks();
    assert!(
        field_errors.is_ok(),
        "translated config must pass data-plane field validation: {:?}",
        field_errors.err()
    );
    assert!(
        normalized.validate_hosts().is_ok(),
        "translated config must pass host validation: {:?}",
        normalized.validate_hosts().err()
    );
    assert!(
        normalized.validate_unique_resource_ids().is_ok(),
        "translated config must pass unique resource-id validation: {:?}",
        normalized.validate_unique_resource_ids().err()
    );
    assert!(
        normalized.validate_regex_listen_paths().is_ok(),
        "translated config must pass regex listen-path validation: {:?}",
        normalized.validate_regex_listen_paths().err()
    );
    assert!(
        normalized.validate_listen_path_encodings().is_ok(),
        "translated config must pass listen-path encoding validation: {:?}",
        normalized.validate_listen_path_encodings().err()
    );
    assert!(
        normalized.validate_unique_listen_paths().is_ok(),
        "translated config must pass unique listen-path validation: {:?}",
        normalized.validate_unique_listen_paths().err()
    );
    assert!(
        normalized.validate_stream_proxies().is_ok(),
        "translated config must pass stream-proxy validation: {:?}",
        normalized.validate_stream_proxies().err()
    );
}

fn only_skipped(skipped: &HashMap<K8sResourceKey, K8sTranslateError>) -> &K8sTranslateError {
    assert_eq!(
        skipped.len(),
        1,
        "expected exactly one skipped resource, got: {skipped:?}"
    );
    skipped.values().next().expect("checked non-empty")
}

fn find_gwapi_status<'a>(
    updates: &'a [GatewayApiStatusUpdate],
    kind: &str,
    namespace: &str,
    name: &str,
) -> &'a GatewayApiStatusUpdate {
    updates
        .iter()
        .find(|u| u.kind == kind && u.namespace == namespace && u.name == name)
        .unwrap_or_else(|| panic!("missing status update for {kind} {namespace}/{name}"))
}

fn parent_condition<'a>(
    update: &'a GatewayApiStatusUpdate,
    condition_type: &str,
) -> (&'a str, &'a str, &'a str) {
    let cond = update
        .status
        .get("parents")
        .and_then(Value::as_array)
        .and_then(|parents| parents.first())
        .and_then(|parent| parent.get("conditions"))
        .and_then(Value::as_array)
        .and_then(|conds| {
            conds
                .iter()
                .find(|c| c.get("type").and_then(Value::as_str) == Some(condition_type))
        })
        .unwrap_or_else(|| {
            panic!(
                "missing parent condition {condition_type} in status: {}",
                update.status
            )
        });
    (
        cond.get("status").and_then(Value::as_str).unwrap_or(""),
        cond.get("reason").and_then(Value::as_str).unwrap_or(""),
        cond.get("message").and_then(Value::as_str).unwrap_or(""),
    )
}

fn find_istio_status<'a>(
    updates: &'a [IstioStatusUpdate],
    namespace: &str,
    name: &str,
) -> &'a IstioStatusUpdate {
    updates
        .iter()
        .find(|u| u.kind == "VirtualService" && u.namespace == namespace && u.name == name)
        .unwrap_or_else(|| {
            panic!("missing Istio status update for VirtualService {namespace}/{name}")
        })
}

fn istio_accepted_condition(update: &IstioStatusUpdate) -> (&str, &str, &str) {
    let cond = update
        .status
        .get("conditions")
        .and_then(Value::as_array)
        .and_then(|conds| {
            conds
                .iter()
                .find(|c| c.get("type").and_then(Value::as_str) == Some("FerrumAccepted"))
        })
        .unwrap_or_else(|| {
            panic!(
                "missing FerrumAccepted condition in Istio status: {}",
                update.status
            )
        });
    (
        cond.get("status").and_then(Value::as_str).unwrap_or(""),
        cond.get("reason").and_then(Value::as_str).unwrap_or(""),
        cond.get("message").and_then(Value::as_str).unwrap_or(""),
    )
}

struct PublishHarness {
    gate: CpPublicationGate,
    config_arc: Arc<ArcSwap<GatewayConfig>>,
    overlay_slot: K8sOverlaySlot,
    broadcasts: Arc<NamespaceBroadcasts>,
    dp_registry: Arc<DpNodeRegistry>,
    cp_scope: CpScope,
    mesh_tx: broadcast::Sender<MeshConfigBroadcast>,
    mesh_registry: Arc<MeshNodeRegistry>,
    managed: BTreeSet<String>,
}

impl PublishHarness {
    fn new(namespaces: &[&str]) -> Self {
        let (mesh_tx, _) = broadcast::channel(64);
        let ns_set: HashSet<String> = namespaces.iter().map(|s| (*s).to_string()).collect();
        let managed: BTreeSet<String> = namespaces.iter().map(|s| (*s).to_string()).collect();
        Self {
            gate: CpPublicationGate::new(),
            config_arc: Arc::new(ArcSwap::from_pointee(GatewayConfig::default())),
            overlay_slot: empty_k8s_overlay_slot(),
            broadcasts: Arc::new(NamespaceBroadcasts::new(64)),
            dp_registry: Arc::new(DpNodeRegistry::new()),
            cp_scope: CpScope::Set(ns_set),
            mesh_tx,
            mesh_registry: Arc::new(MeshNodeRegistry::new()),
            managed,
        }
    }

    fn publish(&self, translation: &K8sTranslation) -> Arc<GatewayConfig> {
        publish_k8s_reconcile(
            &self.gate,
            self.config_arc.as_ref(),
            &self.overlay_slot,
            &translation.config,
            &self.managed,
            "infra",
            self.broadcasts.as_ref(),
            self.dp_registry.as_ref(),
            &self.cp_scope,
            &self.mesh_tx,
            self.mesh_registry.as_ref(),
            None,
            None,
        )
        .config
        .expect("translation must publish cleanly")
    }

    fn live_listen_paths(&self, namespace: &str) -> Vec<String> {
        self.config_arc
            .load()
            .proxies
            .iter()
            .filter(|proxy| proxy.namespace == namespace)
            .filter_map(|proxy| proxy.listen_path.clone())
            .collect()
    }
}

// =========================================================================
// Case 1: Istio VirtualService listen_path & HTTP target admission
// =========================================================================

#[test]
fn virtual_service_overlong_uri_refused_at_translation_time_and_other_namespaces_unaffected() {
    let overlong = format!("/{}", "x".repeat(MAX_LISTEN_PATH_LENGTH));
    assert!(overlong.len() > MAX_LISTEN_PATH_LENGTH);

    // Public mesh-bound VirtualService (omitted gateways + omitted exportTo).
    let bad_vs = virtual_service(
        "team-a",
        "bad-vs",
        "2026-01-01T00:00:00Z",
        json!({
            "hosts": ["bad.team-a.svc.cluster.local"],
            "http": [{
                "match": [{ "uri": { "prefix": overlong } }],
                "route": [{ "destination": { "host": "bad", "port": { "number": 8080 } } }]
            }]
        }),
    );
    let good_a = virtual_service(
        "team-a",
        "good-a",
        "2026-01-01T00:01:00Z",
        json!({
            "hosts": ["good-a.team-a.svc.cluster.local"],
            "http": [{
                "match": [{ "uri": { "prefix": "/ok-a" } }],
                "route": [{ "destination": { "host": "good-a", "port": { "number": 8080 } } }]
            }]
        }),
    );
    let good_b = virtual_service(
        "team-b",
        "good-b",
        "2026-01-01T00:02:00Z",
        json!({
            "hosts": ["good-b.team-b.svc.cluster.local"],
            "http": [{
                "match": [{ "uri": { "prefix": "/ok-b" } }],
                "route": [{ "destination": { "host": "good-b", "port": { "number": 8080 } } }]
            }]
        }),
    );

    let objects = vec![bad_vs, good_a, good_b];
    let opts = multi_ns_options(false);

    // Direct translation refuses the offending VirtualService at translation
    // time BEFORE reaching route-table admission, naming the HTTP match and
    // the 500-byte limit.
    let (direct_result, stats) =
        with_route_table_admission_stats(|| translate_k8s_objects(&objects, opts.clone()));
    let err = direct_result.expect_err("overlong VirtualService URI must be refused");
    assert_eq!(
        stats.full_namespace_validations, 0,
        "overlong VirtualService URI must be refused at translation time before route-table admission"
    );
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("VirtualService http[0].match[0]")
            && err_msg.contains(&MAX_LISTEN_PATH_LENGTH.to_string()),
        "error should name the VirtualService match and the listen_path limit: {err_msg}"
    );

    // Collecting skips drops only `team-a/bad-vs` while both healthy
    // VirtualServices in `team-a` and `team-b` survive and pass DP checks.
    let (translation, skipped) =
        translate_k8s_objects_collecting_skips(&objects, opts.clone()).expect("snapshot succeeds");
    assert!(matches!(
        only_skipped(&skipped),
        K8sTranslateError::InvalidResource { kind, namespace, name, .. }
            if kind == "VirtualService" && namespace == "team-a" && name == "bad-vs"
    ));
    assert_data_plane_valid(&translation.config);
    assert!(
        translation
            .config
            .proxies
            .iter()
            .any(|p| p.namespace == "team-a" && p.listen_path.as_deref() == Some("/ok-a")),
        "healthy VirtualService in team-a must stay materialized"
    );
    assert!(
        translation
            .config
            .proxies
            .iter()
            .any(|p| p.namespace == "team-b" && p.listen_path.as_deref() == Some("/ok-b")),
        "healthy VirtualService in team-b must stay materialized"
    );

    // Istio status reports FerrumAccepted=False naming the 500-byte limit on
    // `bad-vs` and FerrumAccepted=True on the healthy VirtualServices.
    let status_updates = plan_istio_status_updates(&objects, opts);
    let (status, reason, message) =
        istio_accepted_condition(find_istio_status(&status_updates, "team-a", "bad-vs"));
    assert_eq!(status, "False");
    assert_eq!(reason, "Invalid");
    assert!(
        message.contains(&MAX_LISTEN_PATH_LENGTH.to_string()),
        "FerrumAccepted=False message must name the limit: {message}"
    );
    assert_eq!(
        istio_accepted_condition(find_istio_status(&status_updates, "team-a", "good-a")).0,
        "True"
    );
    assert_eq!(
        istio_accepted_condition(find_istio_status(&status_updates, "team-b", "good-b")).0,
        "True"
    );
}

#[test]
fn virtual_service_control_char_non_canonical_and_invalid_regex_refused_at_translation_time() {
    let cases = [
        ("ctrl", json!({ "prefix": "/api\u{0001}bad" }), "control"),
        ("dotdot", json!({ "exact": "/api/../admin" }), "canonical"),
        ("bad-regex", json!({ "regex": "[" }), "regex"),
    ];
    for (name, uri, expected_substr) in cases {
        let bad_vs = virtual_service(
            "team-a",
            name,
            "2026-01-01T00:00:00Z",
            json!({
                "hosts": ["app.example.com"],
                "gateways": ["team-a/ingress-gw"],
                "http": [{
                    "match": [{ "uri": uri }],
                    "route": [{ "destination": { "host": "app", "port": { "number": 8080 } } }]
                }]
            }),
        );
        let (result, stats) = with_route_table_admission_stats(|| {
            translate_k8s_objects(&[bad_vs], multi_ns_options(false))
        });
        let err = result.expect_err("malformed VirtualService URI must be refused");
        assert_eq!(
            stats.full_namespace_validations, 0,
            "case {name}: malformed VirtualService URI must be refused before route-table admission"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("VirtualService http[0].match[0]") && msg.contains(expected_substr),
            "case {name}: unexpected error message: {msg}"
        );
    }
}

#[test]
fn virtual_service_collapsed_invalid_uri_regex_refused_without_freezing_namespace() {
    let harness = PublishHarness::new(&["infra", "team-a", "team-b"]);
    let opts = multi_ns_options(false);

    // Seed initial healthy routes in team-a and team-b.
    let good_a_v1 = virtual_service(
        "team-a",
        "good-a",
        "2026-01-01T00:00:00Z",
        json!({
            "hosts": ["good-a.team-a.svc.cluster.local"],
            "http": [{
                "match": [{ "uri": { "prefix": "/v1" } }],
                "route": [{ "destination": { "host": "good-a", "port": { "number": 8080 } } }]
            }]
        }),
    );
    let (t1, skipped1) =
        translate_k8s_objects_collecting_skips(&[good_a_v1], opts.clone()).expect("initial ok");
    assert!(skipped1.is_empty());
    harness.publish(&t1);
    assert!(
        harness
            .live_listen_paths("team-a")
            .contains(&"/v1".to_string())
    );

    // Now add a VirtualService whose guarded first route carries an invalid
    // regex URI that collapses onto the second route's `/` listen_path, while
    // updating `good-a` to `/v2`. Without translation-time listen-path
    // admission on VirtualService candidates, the proxy's `/` listen_path
    // bypasses route-table admission and plugin construction fails at publish,
    // freezing all of `team-a` on `/v1`.
    let collapsed_bad = virtual_service(
        "team-a",
        "collapsed-bad",
        "2026-01-01T00:01:00Z",
        json!({
            "hosts": ["collapsed.team-a.svc.cluster.local"],
            "http": [
                {
                    "match": [{
                        "uri": { "regex": "[" },
                        "headers": { "x-env": { "exact": "canary" } }
                    }],
                    "route": [{ "destination": { "host": "canary", "port": { "number": 8080 } } }]
                },
                {
                    "match": [{ "uri": { "prefix": "/" } }],
                    "route": [{ "destination": { "host": "main", "port": { "number": 8080 } } }]
                }
            ]
        }),
    );
    let good_a_v2 = virtual_service(
        "team-a",
        "good-a",
        "2026-01-01T00:00:00Z",
        json!({
            "hosts": ["good-a.team-a.svc.cluster.local"],
            "http": [{
                "match": [{ "uri": { "prefix": "/v2" } }],
                "route": [{ "destination": { "host": "good-a", "port": { "number": 8080 } } }]
            }]
        }),
    );

    let objects = vec![collapsed_bad, good_a_v2];
    let (t2, skipped2) =
        translate_k8s_objects_collecting_skips(&objects, opts.clone()).expect("second ok");
    assert!(matches!(
        only_skipped(&skipped2),
        K8sTranslateError::InvalidResource { kind, namespace, name, .. }
            if kind == "VirtualService" && namespace == "team-a" && name == "collapsed-bad"
    ));
    assert_data_plane_valid(&t2.config);
    harness.publish(&t2);
    assert!(
        harness
            .live_listen_paths("team-a")
            .contains(&"/v2".to_string()),
        "healthy sibling VirtualService in team-a must keep updating"
    );

    let status_updates = plan_istio_status_updates(&objects, opts);
    assert_eq!(
        istio_accepted_condition(find_istio_status(
            &status_updates,
            "team-a",
            "collapsed-bad"
        ))
        .0,
        "False"
    );
    assert_eq!(
        istio_accepted_condition(find_istio_status(&status_updates, "team-a", "good-a")).0,
        "True"
    );
}

#[test]
fn virtual_service_http_over_max_targets_per_upstream_refused() {
    let destinations: Vec<Value> = (0..=MAX_TARGETS_PER_UPSTREAM)
        .map(|i| {
            json!({
                "destination": { "host": format!("svc-{i}"), "port": { "number": 8080 } },
                "weight": 1
            })
        })
        .collect();
    let bad_vs = virtual_service(
        "team-a",
        "too-many-dests",
        "2026-01-01T00:00:00Z",
        json!({
            "hosts": ["many.team-a.svc.cluster.local"],
            "http": [{
                "match": [{ "uri": { "prefix": "/many" } }],
                "route": destinations
            }]
        }),
    );
    let good_vs = virtual_service(
        "team-a",
        "good-vs",
        "2026-01-01T00:01:00Z",
        json!({
            "hosts": ["good.team-a.svc.cluster.local"],
            "http": [{
                "match": [{ "uri": { "prefix": "/good" } }],
                "route": [{ "destination": { "host": "good", "port": { "number": 8080 } } }]
            }]
        }),
    );

    let objects = vec![bad_vs, good_vs];
    let opts = multi_ns_options(false);
    let (translation, skipped) =
        translate_k8s_objects_collecting_skips(&objects, opts.clone()).expect("snapshot ok");
    let skipped_err = only_skipped(&skipped);
    assert!(
        skipped_err
            .to_string()
            .contains(&MAX_TARGETS_PER_UPSTREAM.to_string()),
        "refusal must name MAX_TARGETS_PER_UPSTREAM: {skipped_err}"
    );
    assert_data_plane_valid(&translation.config);
    assert!(
        translation
            .config
            .proxies
            .iter()
            .any(|p| p.listen_path.as_deref() == Some("/good"))
    );

    let status_updates = plan_istio_status_updates(&objects, opts);
    let (status, reason, message) = istio_accepted_condition(find_istio_status(
        &status_updates,
        "team-a",
        "too-many-dests",
    ));
    assert_eq!(status, "False");
    assert_eq!(reason, "Invalid");
    assert!(message.contains(&MAX_TARGETS_PER_UPSTREAM.to_string()));
}

// =========================================================================
// Case 2: Upstream MAX_TARGETS_PER_UPSTREAM (1000) across headless Services,
//         selector-less Services, ServiceImports, and multi-backendRefs
// =========================================================================

#[test]
fn shared_gateway_cross_ns_headless_service_over_max_targets_refuses_only_offending_route() {
    let harness = PublishHarness::new(&["infra", "team-a", "team-b"]);
    let opts = multi_ns_options(true);

    let base_objects = vec![
        gateway_class(),
        shared_gateway("infra", "shared-gw", None),
        service_object("team-b", "good-svc", Some("10.96.2.10"), true, 8080),
    ];

    // Step 1: publish initial Tenant B route on `/tenant-b-v1`.
    let mut snap1 = base_objects.clone();
    snap1.push(http_route_to_gateway(
        "team-b",
        "tenant-b-route",
        "2026-01-01T00:00:00Z",
        "infra",
        "shared-gw",
        &["b.example.com"],
        json!([{
            "matches": [{ "path": { "type": "PathPrefix", "value": "/tenant-b-v1" } }],
            "backendRefs": [{ "name": "good-svc", "port": 8080 }]
        }]),
    ));
    let (t1, s1) = translate_k8s_objects_collecting_skips(&snap1, opts.clone()).expect("snap1 ok");
    assert!(s1.is_empty());
    harness.publish(&t1);
    assert!(
        harness
            .live_listen_paths("infra")
            .contains(&"/tenant-b-v1".to_string())
    );

    // Step 2: add Tenant A's cross-namespace HTTPRoute pointing to a headless
    // Service with 1001 ready Pods AND update Tenant B's route to `/tenant-b-v2`.
    let ips = make_ips(20, MAX_TARGETS_PER_UPSTREAM + 1);
    let mut snap2 = base_objects;
    snap2.push(service_object("team-a", "big-headless", None, true, 8080));
    for (idx, ip) in ips.iter().enumerate() {
        snap2.push(pod_object("team-a", &format!("hl-{idx}"), ip));
    }
    snap2.push(service_endpoint_slice(
        "team-a",
        "big-headless-slice",
        "big-headless",
        8080,
        &ips,
    ));
    snap2.push(http_route_to_gateway(
        "team-a",
        "oversize-route",
        "2026-01-01T00:01:00Z",
        "infra",
        "shared-gw",
        &["a.example.com"],
        json!([{
            "matches": [{ "path": { "type": "PathPrefix", "value": "/oversize" } }],
            "backendRefs": [{ "name": "big-headless", "port": 8080 }]
        }]),
    ));
    snap2.push(http_route_to_gateway(
        "team-b",
        "tenant-b-route",
        "2026-01-01T00:00:00Z",
        "infra",
        "shared-gw",
        &["b.example.com"],
        json!([{
            "matches": [{ "path": { "type": "PathPrefix", "value": "/tenant-b-v2" } }],
            "backendRefs": [{ "name": "good-svc", "port": 8080 }]
        }]),
    ));

    let (t2, s2) = translate_k8s_objects_collecting_skips(&snap2, opts.clone()).expect("snap2 ok");
    assert!(matches!(
        only_skipped(&s2),
        K8sTranslateError::InvalidResource { kind, namespace, name, message }
            if kind == "HTTPRoute"
                && namespace == "team-a"
                && name == "oversize-route"
                && message.contains(&MAX_TARGETS_PER_UPSTREAM.to_string())
    ));
    assert_data_plane_valid(&t2.config);

    // Publish into the shared Gateway's namespace: `infra` must NOT be
    // contained, so Tenant B's update to `/tenant-b-v2` goes live immediately.
    harness.publish(&t2);
    let live_infra = harness.live_listen_paths("infra");
    assert!(
        live_infra.contains(&"/tenant-b-v2".to_string()),
        "Tenant B's update on the shared Gateway must publish without containment: {live_infra:?}"
    );
    assert!(
        !live_infra.contains(&"/oversize".to_string()),
        "refused oversize route must not materialize in infra"
    );

    // Gateway API status reports Accepted=False / UnsupportedValue naming 1000
    // on Tenant A's route, and Accepted=True / Programmed=True on Tenant B's.
    let updates = plan_gateway_api_status_updates(&snap2, opts, &t2.route_conflicts);
    let (a_status, a_reason, a_msg) = parent_condition(
        find_gwapi_status(&updates, "HTTPRoute", "team-a", "oversize-route"),
        "Accepted",
    );
    assert_eq!(a_status, "False");
    assert_eq!(a_reason, "UnsupportedValue");
    assert!(
        a_msg.contains(&MAX_TARGETS_PER_UPSTREAM.to_string()),
        "Accepted=False message must name the target limit: {a_msg}"
    );
    assert_eq!(
        parent_condition(
            find_gwapi_status(&updates, "HTTPRoute", "team-b", "tenant-b-route"),
            "Accepted",
        )
        .0,
        "True"
    );
    assert_eq!(
        parent_condition(
            find_gwapi_status(&updates, "HTTPRoute", "team-b", "tenant-b-route"),
            "Programmed",
        )
        .0,
        "True"
    );
}

#[test]
fn selectorless_service_per_slice_ports_multiply_targets_refused_while_same_port_dedups() {
    let opts = multi_ns_options(true);
    let ips = make_ips(21, 100);

    let build_objects = |distinct_ports: bool| {
        let mut objects = vec![
            gateway_class(),
            shared_gateway("infra", "shared-gw", None),
            service_object("team-a", "selectorless", None, false, 8080),
        ];
        for (idx, ip) in ips.iter().enumerate() {
            objects.push(pod_object("team-a", &format!("sl-{idx}"), ip));
        }
        // 11 EndpointSlices over the same 100 Pods:
        // - with distinct ports (8001..=8011): 100 * 11 = 1100 unique (address, port) > 1000
        // - with one shared port (8080): 100 unique (address, port) <= 1000 after dedup
        for slice_idx in 0..11u16 {
            let port = if distinct_ports {
                8001 + slice_idx
            } else {
                8080
            };
            objects.push(service_endpoint_slice(
                "team-a",
                &format!("sl-slice-{slice_idx}"),
                "selectorless",
                port,
                &ips,
            ));
        }
        objects.push(http_route_to_gateway(
            "team-a",
            "sl-route",
            "2026-01-01T00:00:00Z",
            "infra",
            "shared-gw",
            &["sl.example.com"],
            json!([{
                "matches": [{ "path": { "type": "PathPrefix", "value": "/sl" } }],
                "backendRefs": [{ "name": "selectorless", "port": 8080 }]
            }]),
        ));
        objects
    };

    // Sub-case A: same port across 11 slices deduplicates to 100 targets -> admitted.
    let same_port_objects = build_objects(false);
    let (t_ok, s_ok) =
        translate_k8s_objects_collecting_skips(&same_port_objects, opts.clone()).expect("ok");
    assert!(
        s_ok.is_empty(),
        "deduplicated 100 targets must be admitted: {s_ok:?}"
    );
    assert_data_plane_valid(&t_ok.config);
    let upstream = t_ok
        .config
        .upstreams
        .iter()
        .find(|u| u.namespace == "infra")
        .expect("materialized upstream in infra");
    assert_eq!(upstream.targets.len(), 100);

    // Sub-case B: 11 distinct per-slice ports multiply to 1100 unique targets -> refused.
    let multi_port_objects = build_objects(true);
    let (t_refused, s_refused) =
        translate_k8s_objects_collecting_skips(&multi_port_objects, opts.clone()).expect("ok");
    assert!(
        only_skipped(&s_refused)
            .to_string()
            .contains(&MAX_TARGETS_PER_UPSTREAM.to_string())
    );
    assert_data_plane_valid(&t_refused.config);
    assert!(t_refused.config.upstreams.is_empty());

    let updates =
        plan_gateway_api_status_updates(&multi_port_objects, opts, &t_refused.route_conflicts);
    let (status, reason, msg) = parent_condition(
        find_gwapi_status(&updates, "HTTPRoute", "team-a", "sl-route"),
        "Accepted",
    );
    assert_eq!(status, "False");
    assert_eq!(reason, "UnsupportedValue");
    assert!(msg.contains(&MAX_TARGETS_PER_UPSTREAM.to_string()));
}

#[test]
fn service_import_over_max_targets_refused_and_shared_gateway_other_tenant_updates() {
    let harness = PublishHarness::new(&["infra", "team-a", "team-b"]);
    let opts = multi_ns_options(true);

    let base = vec![
        gateway_class(),
        shared_gateway("infra", "shared-gw", None),
        service_object("team-b", "good-svc", Some("10.96.2.10"), true, 8080),
    ];

    // Step 1: seed Tenant B on `/b-v1`.
    let mut snap1 = base.clone();
    snap1.push(http_route_to_gateway(
        "team-b",
        "b-route",
        "2026-01-01T00:00:00Z",
        "infra",
        "shared-gw",
        &["b.example.com"],
        json!([{
            "matches": [{ "path": { "type": "PathPrefix", "value": "/b-v1" } }],
            "backendRefs": [{ "name": "good-svc", "port": 8080 }]
        }]),
    ));
    let (t1, s1) = translate_k8s_objects_collecting_skips(&snap1, opts.clone()).expect("t1 ok");
    assert!(s1.is_empty());
    harness.publish(&t1);

    // Step 2: add Tenant A's cross-namespace route to a ServiceImport with
    // 1001 remote endpoints AND update Tenant B to `/b-v2`.
    let ips = make_ips(30, MAX_TARGETS_PER_UPSTREAM + 1);
    let mut snap2 = base;
    snap2.push(service_import_object("team-a", "big-import", 8080));
    snap2.push(mcs_endpoint_slice(
        "team-a",
        "big-import-mcs",
        "big-import",
        8080,
        &ips,
    ));
    snap2.push(http_route_to_gateway(
        "team-a",
        "import-route",
        "2026-01-01T00:01:00Z",
        "infra",
        "shared-gw",
        &["imp.example.com"],
        json!([{
            "matches": [{ "path": { "type": "PathPrefix", "value": "/imp" } }],
            "backendRefs": [{
                "group": "multicluster.x-k8s.io",
                "kind": "ServiceImport",
                "name": "big-import",
                "port": 8080
            }]
        }]),
    ));
    snap2.push(http_route_to_gateway(
        "team-b",
        "b-route",
        "2026-01-01T00:00:00Z",
        "infra",
        "shared-gw",
        &["b.example.com"],
        json!([{
            "matches": [{ "path": { "type": "PathPrefix", "value": "/b-v2" } }],
            "backendRefs": [{ "name": "good-svc", "port": 8080 }]
        }]),
    ));

    let (t2, s2) = translate_k8s_objects_collecting_skips(&snap2, opts.clone()).expect("t2 ok");
    assert!(matches!(
        only_skipped(&s2),
        K8sTranslateError::InvalidResource { kind, namespace, name, message }
            if kind == "HTTPRoute"
                && namespace == "team-a"
                && name == "import-route"
                && message.contains("ServiceImport")
                && message.contains(&MAX_TARGETS_PER_UPSTREAM.to_string())
    ));
    assert_data_plane_valid(&t2.config);
    harness.publish(&t2);
    assert!(
        harness
            .live_listen_paths("infra")
            .contains(&"/b-v2".to_string()),
        "Tenant B's update must publish without containment"
    );

    let updates = plan_gateway_api_status_updates(&snap2, opts, &t2.route_conflicts);
    let (status, reason, msg) = parent_condition(
        find_gwapi_status(&updates, "HTTPRoute", "team-a", "import-route"),
        "Accepted",
    );
    assert_eq!(status, "False");
    assert_eq!(reason, "UnsupportedValue");
    assert!(msg.contains(&MAX_TARGETS_PER_UPSTREAM.to_string()));
}

#[test]
fn multi_backend_refs_sum_over_max_targets_refused_while_exact_limit_admitted() {
    let opts = multi_ns_options(true);
    let ips_a = make_ips(40, 600);
    let ips_b = make_ips(41, 400);
    let ips_c = make_ips(42, 401);

    let mut base = vec![
        gateway_class(),
        shared_gateway("infra", "shared-gw", None),
        service_object("team-a", "svc-a", None, true, 8080),
        service_object("team-a", "svc-b", None, true, 8080),
        service_object("team-a", "svc-c", None, true, 8080),
        service_endpoint_slice("team-a", "svc-a-s", "svc-a", 8080, &ips_a),
        service_endpoint_slice("team-a", "svc-b-s", "svc-b", 8080, &ips_b),
        service_endpoint_slice("team-a", "svc-c-s", "svc-c", 8080, &ips_c),
    ];
    for (i, ip) in ips_a.iter().enumerate() {
        base.push(pod_object("team-a", &format!("a-{i}"), ip));
    }
    for (i, ip) in ips_b.iter().enumerate() {
        base.push(pod_object("team-a", &format!("b-{i}"), ip));
    }
    for (i, ip) in ips_c.iter().enumerate() {
        base.push(pod_object("team-a", &format!("c-{i}"), ip));
    }

    // 600 + 400 = 1000 -> admitted.
    let mut exact = base.clone();
    exact.push(http_route_to_gateway(
        "team-a",
        "exact-1000",
        "2026-01-01T00:00:00Z",
        "infra",
        "shared-gw",
        &["exact.example.com"],
        json!([{
            "matches": [{ "path": { "type": "PathPrefix", "value": "/exact" } }],
            "backendRefs": [
                { "name": "svc-a", "port": 8080, "weight": 1 },
                { "name": "svc-b", "port": 8080, "weight": 1 }
            ]
        }]),
    ));
    let (t_exact, s_exact) =
        translate_k8s_objects_collecting_skips(&exact, opts.clone()).expect("exact ok");
    assert!(
        s_exact.is_empty(),
        "1000 targets must be admitted: {s_exact:?}"
    );
    assert_data_plane_valid(&t_exact.config);
    assert_eq!(
        t_exact.config.upstreams[0].targets.len(),
        MAX_TARGETS_PER_UPSTREAM
    );

    // 600 + 401 = 1001 -> refused.
    let mut over = base;
    over.push(http_route_to_gateway(
        "team-a",
        "over-1001",
        "2026-01-01T00:00:00Z",
        "infra",
        "shared-gw",
        &["over.example.com"],
        json!([{
            "matches": [{ "path": { "type": "PathPrefix", "value": "/over" } }],
            "backendRefs": [
                { "name": "svc-a", "port": 8080, "weight": 1 },
                { "name": "svc-c", "port": 8080, "weight": 1 }
            ]
        }]),
    ));
    let (t_over, s_over) =
        translate_k8s_objects_collecting_skips(&over, opts).expect("over snapshot ok");
    assert!(
        only_skipped(&s_over)
            .to_string()
            .contains(&MAX_TARGETS_PER_UPSTREAM.to_string())
    );
    assert_data_plane_valid(&t_over.config);
    assert!(t_over.config.upstreams.is_empty());
}

#[test]
fn cluster_ip_session_persistence_over_max_targets_keeps_dns_fallback() {
    let opts = multi_ns_options(true);
    let ips = make_ips(43, MAX_TARGETS_PER_UPSTREAM + 1);
    let mut objects = vec![
        gateway_class(),
        shared_gateway("infra", "shared-gw", None),
        service_object("team-a", "sticky-vip", Some("10.96.5.10"), true, 8080),
        service_endpoint_slice("team-a", "sticky-vip-s", "sticky-vip", 8080, &ips),
        http_route_to_gateway(
            "team-a",
            "sticky-route",
            "2026-01-01T00:00:00Z",
            "infra",
            "shared-gw",
            &["sticky.example.com"],
            json!([{
                "matches": [{ "path": { "type": "PathPrefix", "value": "/sticky" } }],
                "sessionPersistence": { "sessionName": "sid", "type": "Cookie" },
                "backendRefs": [{ "name": "sticky-vip", "port": 8080 }]
            }]),
        ),
    ];
    for (i, ip) in ips.iter().enumerate() {
        objects.push(pod_object("team-a", &format!("st-{i}"), ip));
    }

    let (t, skipped) =
        translate_k8s_objects_collecting_skips(&objects, opts).expect("session fallback ok");
    assert!(
        skipped.is_empty(),
        "selector-backed ClusterIP Service with sessionPersistence keeps DNS fallback: {skipped:?}"
    );
    assert_data_plane_valid(&t.config);
    assert_eq!(t.config.upstreams.len(), 1);
    assert_eq!(t.config.upstreams[0].targets.len(), 1);
    assert_eq!(
        t.config.upstreams[0].targets[0].host,
        "sticky-vip.team-a.svc.cluster.local"
    );
    assert!(
        t.warnings
            .iter()
            .any(|w| w.contains("MAX_TARGETS_PER_UPSTREAM")),
        "expected session-persistence fallback warning: {:?}",
        t.warnings
    );
}

// =========================================================================
// Case 3: mesh_route_dispatch plugin config > 1 MiB (MAX_PLUGIN_CONFIG_SIZE)
// =========================================================================

#[test]
fn shared_gateway_merged_mesh_route_dispatch_over_1mib_refuses_newer_route_and_other_tenants_keep_updating()
 {
    let opts = multi_ns_options(false);

    // Each route contributes ~600 KiB of dispatch rules (4 rules * 4 matches *
    // 10 headers * 3800 bytes ≈ 610 KiB). Alone each fits inside 1 MiB; merged
    // onto the shared Gateway's `app.example.com` + `/` slot they exceed 1 MiB.
    let old_route = http_route_to_gateway(
        "team-a",
        "old-route",
        "2026-01-01T00:00:00Z",
        "infra",
        "shared-gw",
        &["app.example.com"],
        padded_http_route_rules("svc-a", "old", 4, 4, 10, 3800),
    );
    let new_route = http_route_to_gateway(
        "team-b",
        "new-route",
        "2026-01-02T00:00:00Z",
        "infra",
        "shared-gw",
        &["app.example.com"],
        padded_http_route_rules("svc-b", "new", 4, 4, 10, 3800),
    );

    let base = vec![
        gateway_class(),
        shared_gateway("infra", "shared-gw", None),
        service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
        service_object("team-b", "svc-b", Some("10.96.2.10"), true, 8080),
        service_object("team-c", "svc-c", Some("10.96.3.10"), true, 8080),
    ];

    // Verify both object orders (`[old, new]` and `[new, old]`) always keep
    // the older route and refuse the newer one, while Tenant C keeps updating.
    for newest_first in [false, true] {
        let harness = PublishHarness::new(&["infra", "team-a", "team-b", "team-c"]);

        // Step 1: seed Tenant C on `/c-v1`.
        let mut snap1 = base.clone();
        snap1.push(http_route_to_gateway(
            "team-c",
            "tenant-c",
            "2026-01-01T00:00:00Z",
            "infra",
            "shared-gw",
            &["c.example.com"],
            json!([{
                "matches": [{ "path": { "type": "PathPrefix", "value": "/c-v1" } }],
                "backendRefs": [{ "name": "svc-c", "port": 8080 }]
            }]),
        ));
        let (t1, s1) =
            translate_k8s_objects_collecting_skips(&snap1, opts.clone()).expect("snap1 ok");
        assert!(s1.is_empty());
        harness.publish(&t1);

        // Step 2: add `old_route` + `new_route` (in tested order) and update
        // Tenant C to `/c-v2`.
        let mut snap2 = base.clone();
        if newest_first {
            snap2.push(new_route.clone());
            snap2.push(old_route.clone());
        } else {
            snap2.push(old_route.clone());
            snap2.push(new_route.clone());
        }
        snap2.push(http_route_to_gateway(
            "team-c",
            "tenant-c",
            "2026-01-01T00:00:00Z",
            "infra",
            "shared-gw",
            &["c.example.com"],
            json!([{
                "matches": [{ "path": { "type": "PathPrefix", "value": "/c-v2" } }],
                "backendRefs": [{ "name": "svc-c", "port": 8080 }]
            }]),
        ));

        let (t2, s2) =
            translate_k8s_objects_collecting_skips(&snap2, opts.clone()).expect("snap2 ok");
        assert!(matches!(
            only_skipped(&s2),
            K8sTranslateError::InvalidResource { kind, namespace, name, message }
                if kind == "HTTPRoute"
                    && namespace == "team-b"
                    && name == "new-route"
                    && message.contains(&MAX_PLUGIN_CONFIG_SIZE.to_string())
        ));
        assert_data_plane_valid(&t2.config);

        let dispatch_plugin = t2
            .config
            .plugin_configs
            .iter()
            .find(|p| p.namespace == "infra" && p.plugin_name == "mesh_route_dispatch")
            .expect("surviving older route keeps its mesh_route_dispatch plugin");
        let serialized = serde_json::to_string(&dispatch_plugin.config).expect("serialize");
        assert!(
            serialized.len() <= MAX_PLUGIN_CONFIG_SIZE,
            "published dispatch config must fit within MAX_PLUGIN_CONFIG_SIZE (got {})",
            serialized.len()
        );
        assert!(
            serialized.contains("x-old-"),
            "older route's rules must survive"
        );
        assert!(
            !serialized.contains("x-new-"),
            "refused newer route's rules must be absent"
        );

        harness.publish(&t2);
        assert!(
            harness
                .live_listen_paths("infra")
                .contains(&"/c-v2".to_string()),
            "newest_first={newest_first}: Tenant C's update must publish without containment"
        );

        let updates = plan_gateway_api_status_updates(&snap2, opts.clone(), &t2.route_conflicts);
        let (old_accepted, _, _) = parent_condition(
            find_gwapi_status(&updates, "HTTPRoute", "team-a", "old-route"),
            "Accepted",
        );
        assert_eq!(old_accepted, "True");
        let (new_accepted, new_reason, new_msg) = parent_condition(
            find_gwapi_status(&updates, "HTTPRoute", "team-b", "new-route"),
            "Accepted",
        );
        assert_eq!(new_accepted, "False");
        assert_eq!(new_reason, "UnsupportedValue");
        assert!(
            new_msg.contains(&MAX_PLUGIN_CONFIG_SIZE.to_string()),
            "Accepted=False message must name 1 MiB limit: {new_msg}"
        );
    }
}

#[test]
fn single_http_route_mesh_route_dispatch_over_1mib_refused() {
    let opts = multi_ns_options(false);
    // One single rule whose own `mesh_route_dispatch` plugin exceeds 1 MiB
    // (1 rule * 8 matches * 16 headers * 8500 bytes ≈ 1.1 MiB), plus a second
    // route whose two rules each fit alone (~600 KiB) but self-merge past 1 MiB.
    let single_rule_huge = http_route_to_gateway(
        "team-a",
        "single-rule-huge",
        "2026-01-01T00:00:00Z",
        "infra",
        "shared-gw",
        &["huge1.example.com"],
        padded_http_route_rules("svc-a", "s1", 1, 8, 16, 8500),
    );
    let self_merged_huge = http_route_to_gateway(
        "team-a",
        "self-merged-huge",
        "2026-01-01T00:01:00Z",
        "infra",
        "shared-gw",
        &["huge2.example.com"],
        padded_http_route_rules("svc-a", "s2", 8, 4, 10, 3800),
    );
    let healthy = http_route_to_gateway(
        "team-b",
        "healthy",
        "2026-01-01T00:02:00Z",
        "infra",
        "shared-gw",
        &["ok.example.com"],
        json!([{
            "matches": [{ "path": { "type": "PathPrefix", "value": "/ok" } }],
            "backendRefs": [{ "name": "svc-b", "port": 8080 }]
        }]),
    );

    let objects = vec![
        gateway_class(),
        shared_gateway("infra", "shared-gw", None),
        service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
        service_object("team-b", "svc-b", Some("10.96.2.10"), true, 8080),
        single_rule_huge,
        self_merged_huge,
        healthy,
    ];

    let (t, skipped) =
        translate_k8s_objects_collecting_skips(&objects, opts.clone()).expect("snapshot ok");
    assert_eq!(
        skipped.len(),
        2,
        "both oversized routes must be refused: {skipped:?}"
    );
    for err in skipped.values() {
        assert!(
            err.to_string()
                .contains(&MAX_PLUGIN_CONFIG_SIZE.to_string()),
            "refusal must name MAX_PLUGIN_CONFIG_SIZE: {err}"
        );
    }
    assert_data_plane_valid(&t.config);
    assert!(
        t.config
            .proxies
            .iter()
            .any(|p| p.listen_path.as_deref() == Some("/ok")),
        "healthy sibling route must survive"
    );

    let updates = plan_gateway_api_status_updates(&objects, opts, &t.route_conflicts);
    for name in ["single-rule-huge", "self-merged-huge"] {
        let (status, reason, msg) = parent_condition(
            find_gwapi_status(&updates, "HTTPRoute", "team-a", name),
            "Accepted",
        );
        assert_eq!(status, "False");
        assert_eq!(reason, "UnsupportedValue");
        assert!(msg.contains(&MAX_PLUGIN_CONFIG_SIZE.to_string()));
    }
    assert_eq!(
        parent_condition(
            find_gwapi_status(&updates, "HTTPRoute", "team-b", "healthy"),
            "Accepted",
        )
        .0,
        "True"
    );
}

#[test]
fn virtual_service_mesh_route_dispatch_over_1mib_refused() {
    let opts = multi_ns_options(false);
    let pad = "v".repeat(4000);
    let matches: Vec<Value> = (0..300)
        .map(|i| {
            json!({
                "uri": { "prefix": "/big" },
                "headers": {
                    format!("x-hdr-{i}"): { "exact": format!("{i}-{pad}") }
                }
            })
        })
        .collect();
    let huge_vs = virtual_service(
        "team-a",
        "huge-dispatch-vs",
        "2026-01-01T00:00:00Z",
        json!({
            "hosts": ["huge.team-a.svc.cluster.local"],
            "http": [{
                "match": matches,
                "route": [{ "destination": { "host": "huge", "port": { "number": 8080 } } }]
            }]
        }),
    );
    let good_vs = virtual_service(
        "team-a",
        "good-vs",
        "2026-01-01T00:01:00Z",
        json!({
            "hosts": ["good.team-a.svc.cluster.local"],
            "http": [{
                "match": [{ "uri": { "prefix": "/good" } }],
                "route": [{ "destination": { "host": "good", "port": { "number": 8080 } } }]
            }]
        }),
    );

    let objects = vec![huge_vs, good_vs];
    let (t, skipped) =
        translate_k8s_objects_collecting_skips(&objects, opts.clone()).expect("snapshot ok");
    let skipped_err = only_skipped(&skipped);
    assert!(
        skipped_err
            .to_string()
            .contains(&MAX_PLUGIN_CONFIG_SIZE.to_string()),
        "VirtualService refusal must name MAX_PLUGIN_CONFIG_SIZE: {skipped_err}"
    );
    assert_data_plane_valid(&t.config);
    assert!(
        t.config
            .proxies
            .iter()
            .any(|p| p.listen_path.as_deref() == Some("/good"))
    );

    let status_updates = plan_istio_status_updates(&objects, opts);
    let (status, reason, msg) = istio_accepted_condition(find_istio_status(
        &status_updates,
        "team-a",
        "huge-dispatch-vs",
    ));
    assert_eq!(status, "False");
    assert_eq!(reason, "Invalid");
    assert!(msg.contains(&MAX_PLUGIN_CONFIG_SIZE.to_string()));
}

#[test]
fn gamma_merged_mesh_route_dispatch_over_1mib_refuses_newer_route() {
    let opts = multi_ns_options(false);
    let svc = service_object("team-a", "mesh-app", Some("10.96.9.10"), true, 8080);
    let old_gamma = http_route_to_service(
        "team-a",
        "gamma-old",
        "2026-01-01T00:00:00Z",
        "mesh-app",
        padded_http_route_rules("mesh-app", "gold", 4, 4, 10, 3800),
    );
    let new_gamma = http_route_to_service(
        "team-a",
        "gamma-new",
        "2026-01-02T00:00:00Z",
        "mesh-app",
        padded_http_route_rules("mesh-app", "gnew", 4, 4, 10, 3800),
    );

    for newest_first in [false, true] {
        let objects = if newest_first {
            vec![svc.clone(), new_gamma.clone(), old_gamma.clone()]
        } else {
            vec![svc.clone(), old_gamma.clone(), new_gamma.clone()]
        };

        let (t, skipped) =
            translate_k8s_objects_collecting_skips(&objects, opts.clone()).expect("gamma ok");
        assert!(
            skipped.is_empty(),
            "GAMMA routes record refusal on Service parent status without failing translation"
        );
        assert_data_plane_valid(&t.config);

        let dispatch_plugin = t
            .config
            .plugin_configs
            .iter()
            .find(|p| p.namespace == "team-a" && p.plugin_name == "mesh_route_dispatch")
            .expect("older GAMMA route keeps its dispatch plugin");
        let serialized = serde_json::to_string(&dispatch_plugin.config).expect("serialize");
        assert!(serialized.len() <= MAX_PLUGIN_CONFIG_SIZE);
        assert!(serialized.contains("x-gold-"));
        assert!(!serialized.contains("x-gnew-"));

        let updates = plan_gateway_api_status_updates(&objects, opts.clone(), &t.route_conflicts);
        let (old_accepted, _, _) = parent_condition(
            find_gwapi_status(&updates, "HTTPRoute", "team-a", "gamma-old"),
            "Accepted",
        );
        assert_eq!(old_accepted, "True");
        let (new_accepted, new_reason, new_msg) = parent_condition(
            find_gwapi_status(&updates, "HTTPRoute", "team-a", "gamma-new"),
            "Accepted",
        );
        assert_eq!(new_accepted, "False");
        assert_eq!(new_reason, "UnsupportedValue");
        assert!(new_msg.contains(&MAX_PLUGIN_CONFIG_SIZE.to_string()));
    }
}

#[test]
fn mesh_route_dispatch_exact_1mib_boundary_and_reject_unmatched_flip() {
    let opts = multi_ns_options(false);
    let base_objects = vec![
        gateway_class(),
        shared_gateway("infra", "shared-gw", None),
        service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
        service_object("team-b", "svc-b", Some("10.96.2.10"), true, 8080),
    ];

    let padded_route = |value: String| {
        http_route_to_gateway(
            "team-a",
            "exact-boundary",
            "2026-01-01T00:00:00Z",
            "infra",
            "shared-gw",
            &["boundary.example.com"],
            json!([{
                "matches": [{
                    "path": { "type": "PathPrefix", "value": "/" },
                    "headers": [{ "type": "Exact", "name": "x-pad", "value": value }]
                }],
                "backendRefs": [{ "name": "svc-a", "port": 8080 }]
            }]),
        )
    };

    // Measure the empty-value serialized size so we can hit MAX_PLUGIN_CONFIG_SIZE
    // to the exact byte.
    let mut probe = base_objects.clone();
    probe.push(padded_route(String::new()));
    let (probe_t, probe_s) =
        translate_k8s_objects_collecting_skips(&probe, opts.clone()).expect("probe ok");
    assert!(probe_s.is_empty());
    let probe_plugin = probe_t
        .config
        .plugin_configs
        .iter()
        .find(|p| p.plugin_name == "mesh_route_dispatch")
        .expect("probe dispatch plugin");
    let base_len = serde_json::to_string(&probe_plugin.config)
        .expect("serialize")
        .len();
    let exact_pad = MAX_PLUGIN_CONFIG_SIZE - base_len;

    // 1. Exactly MAX_PLUGIN_CONFIG_SIZE bytes -> admitted.
    let mut at_limit = base_objects.clone();
    at_limit.push(padded_route("a".repeat(exact_pad)));
    let (t_ok, s_ok) =
        translate_k8s_objects_collecting_skips(&at_limit, opts.clone()).expect("at-limit ok");
    assert!(s_ok.is_empty(), "exact 1 MiB must be admitted: {s_ok:?}");
    let ok_plugin = t_ok
        .config
        .plugin_configs
        .iter()
        .find(|p| p.plugin_name == "mesh_route_dispatch")
        .expect("dispatch plugin at exact limit");
    assert_eq!(
        serde_json::to_string(&ok_plugin.config)
            .expect("serialize")
            .len(),
        MAX_PLUGIN_CONFIG_SIZE
    );
    assert_data_plane_valid(&t_ok.config);

    // 2. MAX_PLUGIN_CONFIG_SIZE + 1 bytes -> refused.
    let mut one_over = base_objects.clone();
    one_over.push(padded_route("a".repeat(exact_pad + 1)));
    let (_, s_over) =
        translate_k8s_objects_collecting_skips(&one_over, opts.clone()).expect("one-over ok");
    assert!(
        only_skipped(&s_over)
            .to_string()
            .contains(&MAX_PLUGIN_CONFIG_SIZE.to_string())
    );

    // 3. Exact 1 MiB with `reject_unmatched: true` + newer path-only default
    //    route that would flip `reject_unmatched` to `false` (+1 byte = 1 MiB + 1):
    //    older stays admitted, newer is refused.
    let mut flipped = base_objects;
    flipped.push(padded_route("a".repeat(exact_pad)));
    flipped.push(http_route_to_gateway(
        "team-b",
        "default-flipper",
        "2026-01-02T00:00:00Z",
        "infra",
        "shared-gw",
        &["boundary.example.com"],
        json!([{
            "matches": [{ "path": { "type": "PathPrefix", "value": "/" } }],
            "backendRefs": [{ "name": "svc-b", "port": 8080 }]
        }]),
    ));
    let (t_flip, s_flip) =
        translate_k8s_objects_collecting_skips(&flipped, opts).expect("flip snapshot ok");
    assert!(matches!(
        only_skipped(&s_flip),
        K8sTranslateError::InvalidResource { kind, namespace, name, .. }
            if kind == "HTTPRoute" && namespace == "team-b" && name == "default-flipper"
    ));
    assert_data_plane_valid(&t_flip.config);
}

#[test]
fn virtual_service_http_1000_active_plus_zero_weight_destination_admitted() {
    let mut destinations: Vec<Value> = (0..MAX_TARGETS_PER_UPSTREAM)
        .map(|i| {
            json!({
                "destination": { "host": format!("svc-{i}"), "port": { "number": 8080 } },
                "weight": 1
            })
        })
        .collect();
    destinations.push(json!({
        "destination": { "host": "disabled-canary", "port": { "number": 8080 } },
        "weight": 0
    }));

    let vs = virtual_service(
        "team-a",
        "exact-active-1000",
        "2026-01-01T00:00:00Z",
        json!({
            "hosts": ["active1000.team-a.svc.cluster.local"],
            "http": [{
                "match": [{ "uri": { "prefix": "/active1000" } }],
                "route": destinations
            }]
        }),
    );

    let (t, skipped) = translate_k8s_objects_collecting_skips(&[vs], multi_ns_options(false))
        .expect("snapshot ok");
    assert!(
        skipped.is_empty(),
        "1000 active + 1 weight-0 destination must stay admitted: {skipped:?}"
    );
    assert_data_plane_valid(&t.config);
    assert_eq!(t.config.upstreams.len(), 1);
    assert_eq!(
        t.config.upstreams[0].targets.len(),
        MAX_TARGETS_PER_UPSTREAM
    );
}

fn grpc_route_to_service(
    namespace: &str,
    name: &str,
    created: &str,
    service_name: &str,
    port: Option<u16>,
    rules: Value,
) -> K8sObject {
    let mut parent = json!({
        "group": "",
        "kind": "Service",
        "name": service_name
    });
    if let Some(p) = port {
        parent["port"] = json!(p);
    }
    object(
        "gateway.networking.k8s.io/v1",
        "GRPCRoute",
        namespace,
        name,
        created,
        json!({
            "parentRefs": [parent],
            "rules": rules
        }),
    )
}

fn padded_grpc_route_rules(
    backend_service: &str,
    backend_port: u16,
    tag: &str,
    rule_count: usize,
    matches_per_rule: usize,
    headers_per_match: usize,
    value_len: usize,
) -> Value {
    let pad = "g".repeat(value_len);
    let rules: Vec<Value> = (0..rule_count)
        .map(|rule_idx| {
            let matches: Vec<Value> = (0..matches_per_rule)
                .map(|match_idx| {
                    let headers: Vec<Value> = (0..headers_per_match)
                        .map(|hdr_idx| {
                            json!({
                                "type": "Exact",
                                "name": format!("x-{tag}-r{rule_idx}-m{match_idx}-h{hdr_idx}"),
                                "value": format!("{tag}-{rule_idx}-{match_idx}-{hdr_idx}-{pad}")
                            })
                        })
                        .collect();
                    json!({
                        "method": {
                            "type": "Exact",
                            "service": format!("svc.{tag}.S{rule_idx}"),
                            "method": format!("M{match_idx}")
                        },
                        "headers": headers
                    })
                })
                .collect();
            json!({
                "matches": matches,
                "backendRefs": [{ "name": backend_service, "port": backend_port }]
            })
        })
        .collect();
    Value::Array(rules)
}

#[test]
fn gamma_oversized_grpc_route_does_not_conflict_healthy_http_route_on_same_port() {
    let opts = multi_ns_options(false);
    let svc = service_object("team-a", "dual-app", Some("10.96.10.10"), true, 8080);

    // Oversized GRPCRoute (> 1 MiB) attached to port 8080.
    let huge_grpc = grpc_route_to_service(
        "team-a",
        "huge-grpc",
        "2026-01-01T00:00:00Z",
        "dual-app",
        Some(8080),
        padded_grpc_route_rules("dual-app", 8080, "gbig", 8, 4, 10, 3800),
    );
    // Healthy HTTPRoute on the same Service port 8080.
    let good_http = object(
        "gateway.networking.k8s.io/v1",
        "HTTPRoute",
        "team-a",
        "good-http",
        "2026-01-01T00:01:00Z",
        json!({
            "parentRefs": [{
                "group": "",
                "kind": "Service",
                "name": "dual-app",
                "port": 8080
            }],
            "rules": [{
                "matches": [{ "path": { "type": "PathPrefix", "value": "/ok" } }],
                "backendRefs": [{ "name": "dual-app", "port": 8080 }]
            }]
        }),
    );

    let objects = vec![svc, huge_grpc, good_http];
    let (t, skipped) =
        translate_k8s_objects_collecting_skips(&objects, opts.clone()).expect("gamma ok");
    assert!(skipped.is_empty());
    assert_data_plane_valid(&t.config);

    let updates = plan_gateway_api_status_updates(&objects, opts, &t.route_conflicts);
    let (g_acc, g_reason, g_msg) = parent_condition(
        find_gwapi_status(&updates, "GRPCRoute", "team-a", "huge-grpc"),
        "Accepted",
    );
    assert_eq!(g_acc, "False");
    assert_eq!(g_reason, "UnsupportedValue");
    assert!(g_msg.contains(&MAX_PLUGIN_CONFIG_SIZE.to_string()));

    let (h_acc, _, _) = parent_condition(
        find_gwapi_status(&updates, "HTTPRoute", "team-a", "good-http"),
        "Accepted",
    );
    let (h_prog, _, _) = parent_condition(
        find_gwapi_status(&updates, "HTTPRoute", "team-a", "good-http"),
        "Programmed",
    );
    assert_eq!(h_acc, "True");
    assert_eq!(
        h_prog, "True",
        "healthy HTTPRoute must be programmed when oversized GRPCRoute is refused"
    );
}

#[test]
fn gamma_equal_timestamp_tie_breaks_by_namespace_and_name_before_kind() {
    let opts = multi_ns_options(false);
    let svc = object(
        "v1",
        "Service",
        "team-a",
        "multi-port",
        "2026-01-01T00:00:00Z",
        json!({
            "clusterIP": "10.96.11.10",
            "clusterIPs": ["10.96.11.10"],
            "selector": { "app": "multi-port" },
            "ports": [
                { "name": "http", "port": 8080, "targetPort": 8080, "protocol": "TCP" },
                { "name": "grpc", "port": 8081, "targetPort": 8081, "protocol": "TCP" }
            ]
        }),
    );

    // Same creationTimestamp, distinct ports: HTTPRoute "a-route" must win over
    // GRPCRoute "z-route" by name order even though "GRPCRoute" < "HTTPRoute".
    let http_a = object(
        "gateway.networking.k8s.io/v1",
        "HTTPRoute",
        "team-a",
        "a-route",
        "2026-01-01T00:00:00Z",
        json!({
            "parentRefs": [{
                "group": "",
                "kind": "Service",
                "name": "multi-port",
                "port": 8080
            }],
            "rules": padded_http_route_rules("multi-port", "ha", 4, 4, 10, 3800)
        }),
    );
    let grpc_z = grpc_route_to_service(
        "team-a",
        "z-route",
        "2026-01-01T00:00:00Z",
        "multi-port",
        Some(8081),
        padded_grpc_route_rules("multi-port", 8081, "gz", 4, 4, 10, 3800),
    );

    let objects = vec![svc, grpc_z, http_a];
    let (t, skipped) =
        translate_k8s_objects_collecting_skips(&objects, opts.clone()).expect("gamma ok");
    assert!(skipped.is_empty());
    assert_data_plane_valid(&t.config);

    let updates = plan_gateway_api_status_updates(&objects, opts, &t.route_conflicts);
    let (a_prog, _, _) = parent_condition(
        find_gwapi_status(&updates, "HTTPRoute", "team-a", "a-route"),
        "Programmed",
    );
    let (z_acc, z_reason, _) = parent_condition(
        find_gwapi_status(&updates, "GRPCRoute", "team-a", "z-route"),
        "Accepted",
    );
    assert_eq!(
        a_prog, "True",
        "a-route must win over z-route by name order"
    );
    assert_eq!(z_acc, "False");
    assert_eq!(z_reason, "UnsupportedValue");
}

#[test]
fn gamma_three_port_service_preserves_healthy_grpc_route_when_oversized_grpc_dropped() {
    let opts = multi_ns_options(false);
    let svc = object(
        "v1",
        "Service",
        "team-a",
        "tri-port",
        "2026-01-01T00:00:00Z",
        json!({
            "clusterIP": "10.96.12.10",
            "clusterIPs": ["10.96.12.10"],
            "selector": { "app": "tri-port" },
            "ports": [
                { "name": "http1", "port": 8081, "targetPort": 8081, "protocol": "TCP" },
                { "name": "http2", "port": 8082, "targetPort": 8082, "protocol": "TCP" },
                { "name": "grpc3", "port": 8083, "targetPort": 8083, "protocol": "TCP" }
            ]
        }),
    );

    // Older HTTPRoute targeting ports 8081 and 8082 (600 KiB per port -> 1200 KiB total).
    let http_old = object(
        "gateway.networking.k8s.io/v1",
        "HTTPRoute",
        "team-a",
        "http-old",
        "2026-01-01T00:00:00Z",
        json!({
            "parentRefs": [
                { "group": "", "kind": "Service", "name": "tri-port", "port": 8081 },
                { "group": "", "kind": "Service", "name": "tri-port", "port": 8082 }
            ],
            "rules": padded_http_route_rules("tri-port", "ho", 4, 4, 10, 3800)
        }),
    );
    // Healthy 600 KiB GRPCRoute on port 8083.
    let grpc_good = grpc_route_to_service(
        "team-a",
        "grpc-good",
        "2026-01-01T00:01:00Z",
        "tri-port",
        Some(8083),
        padded_grpc_route_rules("tri-port", 8083, "gg", 4, 4, 10, 3800),
    );
    // Independently oversized (> 1 MiB) GRPCRoute on port 8082.
    let grpc_huge = grpc_route_to_service(
        "team-a",
        "grpc-huge",
        "2026-01-01T00:02:00Z",
        "tri-port",
        Some(8082),
        padded_grpc_route_rules("tri-port", 8082, "gh", 8, 4, 10, 3800),
    );

    let objects = vec![svc, http_old, grpc_good, grpc_huge];
    let (t, skipped) =
        translate_k8s_objects_collecting_skips(&objects, opts.clone()).expect("gamma ok");
    assert!(skipped.is_empty());
    assert_data_plane_valid(&t.config);

    let updates = plan_gateway_api_status_updates(&objects, opts, &t.route_conflicts);
    assert_eq!(
        parent_condition(
            find_gwapi_status(&updates, "GRPCRoute", "team-a", "grpc-good"),
            "Programmed",
        )
        .0,
        "True",
        "healthy GRPCRoute on port 8083 must stay programmed once oversized GRPCRoute is pre-screened"
    );
    assert_eq!(
        parent_condition(
            find_gwapi_status(&updates, "GRPCRoute", "team-a", "grpc-huge"),
            "Accepted",
        )
        .0,
        "False"
    );
    assert_eq!(
        parent_condition(
            find_gwapi_status(&updates, "HTTPRoute", "team-a", "http-old"),
            "Accepted",
        )
        .0,
        "False"
    );
}

#[test]
fn invalid_older_route_does_not_crowd_out_healthy_newer_route_on_dispatch_budget() {
    let opts = multi_ns_options(false);
    // Older route contributes ~600 KiB on `app.example.com` but also carries
    // a second hostname with a 64-char DNS label (rejected by route-table
    // admission's host validation). Route-table admission must refuse the
    // invalid older route first so the healthy newer 600 KiB route survives.
    let invalid_host = format!("{}.example.com", "a".repeat(64));
    let invalid_old = http_route_to_gateway(
        "team-a",
        "invalid-old",
        "2026-01-01T00:00:00Z",
        "infra",
        "shared-gw",
        &["app.example.com", &invalid_host],
        padded_http_route_rules("svc-a", "inv", 4, 4, 10, 3800),
    );
    let healthy_new = http_route_to_gateway(
        "team-b",
        "healthy-new",
        "2026-01-02T00:00:00Z",
        "infra",
        "shared-gw",
        &["app.example.com"],
        padded_http_route_rules("svc-b", "okn", 4, 4, 10, 3800),
    );

    let objects = vec![
        gateway_class(),
        shared_gateway("infra", "shared-gw", None),
        service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
        service_object("team-b", "svc-b", Some("10.96.2.10"), true, 8080),
        invalid_old,
        healthy_new,
    ];

    let (t, skipped) =
        translate_k8s_objects_collecting_skips(&objects, opts.clone()).expect("snapshot ok");
    assert!(matches!(
        only_skipped(&skipped),
        K8sTranslateError::InvalidResource { kind, namespace, name, .. }
            if kind == "HTTPRoute" && namespace == "team-a" && name == "invalid-old"
    ));
    assert_data_plane_valid(&t.config);
    let updates = plan_gateway_api_status_updates(&objects, opts, &t.route_conflicts);
    assert_eq!(
        parent_condition(
            find_gwapi_status(&updates, "HTTPRoute", "team-b", "healthy-new"),
            "Programmed",
        )
        .0,
        "True",
        "healthy newer route must survive when invalid older route is refused by route-table admission"
    );
}

#[test]
fn gamma_port_precedence_budget_cycle_avoids_stale_http_conflict() {
    let opts = multi_ns_options(false);
    let svc = object(
        "v1",
        "Service",
        "team-a",
        "cycle-svc",
        "2026-01-01T00:00:00Z",
        json!({
            "clusterIP": "10.96.13.10",
            "clusterIPs": ["10.96.13.10"],
            "selector": { "app": "cycle-svc" },
            "ports": [
                { "name": "http1", "port": 8081, "targetPort": 8081, "protocol": "TCP" },
                { "name": "http2", "port": 8082, "targetPort": 8082, "protocol": "TCP" }
            ]
        }),
    );

    // Oldest: HTTPRoute A on port 8082 (~245 KiB).
    let http_a = object(
        "gateway.networking.k8s.io/v1",
        "HTTPRoute",
        "team-a",
        "route-a",
        "2026-01-01T00:00:00Z",
        json!({
            "parentRefs": [
                { "group": "", "kind": "Service", "name": "cycle-svc", "port": 8082 }
            ],
            "rules": padded_http_route_rules("cycle-svc", "ra", 2, 3, 10, 4000)
        }),
    );
    // Second: HTTPRoute B on both ports 8081 and 8082 (~427 KiB/port -> ~855 KiB total).
    let http_b = object(
        "gateway.networking.k8s.io/v1",
        "HTTPRoute",
        "team-a",
        "route-b",
        "2026-01-01T00:01:00Z",
        json!({
            "parentRefs": [
                { "group": "", "kind": "Service", "name": "cycle-svc", "port": 8081 },
                { "group": "", "kind": "Service", "name": "cycle-svc", "port": 8082 }
            ],
            "rules": padded_http_route_rules("cycle-svc", "rb", 3, 4, 10, 3500)
        }),
    );
    // Third: GRPCRoute C on port 8082 (~715 KiB).
    let grpc_c = grpc_route_to_service(
        "team-a",
        "route-c",
        "2026-01-01T00:02:00Z",
        "cycle-svc",
        Some(8082),
        padded_grpc_route_rules("cycle-svc", 8082, "rc", 5, 4, 10, 3500),
    );

    let objects = vec![svc, http_a, http_b, grpc_c];
    let (t, skipped) =
        translate_k8s_objects_collecting_skips(&objects, opts.clone()).expect("gamma ok");
    assert!(skipped.is_empty());
    assert_data_plane_valid(&t.config);

    let updates = plan_gateway_api_status_updates(&objects, opts, &t.route_conflicts);
    assert_eq!(
        parent_condition(
            find_gwapi_status(&updates, "HTTPRoute", "team-a", "route-a"),
            "Programmed",
        )
        .0,
        "True",
        "HTTPRoute A must be programmed rather than left conflicted against a rejected GRPCRoute C"
    );
    assert_eq!(
        parent_condition(
            find_gwapi_status(&updates, "HTTPRoute", "team-a", "route-b"),
            "Accepted",
        )
        .0,
        "False"
    );
    let (c_acc, c_reason, c_msg) = parent_condition(
        find_gwapi_status(&updates, "GRPCRoute", "team-a", "route-c"),
        "Accepted",
    );
    assert_eq!(c_acc, "False");
    assert_eq!(c_reason, "UnsupportedValue");
    assert!(
        c_msg.contains("port precedence cycle") && c_msg.contains("GRPCRoute"),
        "expected cycle refusal reason naming GRPCRoute port precedence cycle, got: {c_msg}"
    );
    assert!(
        !c_msg.contains("cannot admit this GRPCRoute within"),
        "cycle refusal must not misreport pure budget exhaustion, got: {c_msg}"
    );
}

#[test]
fn gamma_unrestricted_pass_cap_converges_deterministically_with_cycle_reason() {
    let opts = multi_ns_options(false);
    let svc = object(
        "v1",
        "Service",
        "team-a",
        "cap-svc",
        "2026-01-01T00:00:00Z",
        json!({
            "clusterIP": "10.96.14.10",
            "clusterIPs": ["10.96.14.10"],
            "selector": { "app": "cap-svc" },
            "ports": [
                { "name": "http1", "port": 8081, "targetPort": 8081, "protocol": "TCP" },
                { "name": "http2", "port": 8082, "targetPort": 8082, "protocol": "TCP" }
            ]
        }),
    );

    // Sizes chosen so the unrestricted phase visits 4 distinct port sets
    // ({8081, 8082} -> {8081} -> {8082} -> {}), hitting the explicit
    // `distinct_ports + 1` pass cap before any port set repeats:
    //   http-1 (~500 KB, port 8082), http-2 (~666 KB, port 8081),
    //   grpc-1 (~634 KB, port 8081), grpc-2 (~451 KB, port 8082).
    let http_1 = object(
        "gateway.networking.k8s.io/v1",
        "HTTPRoute",
        "team-a",
        "http-1",
        "2026-01-01T00:00:00Z",
        json!({
            "parentRefs": [
                { "group": "", "kind": "Service", "name": "cap-svc", "port": 8082 }
            ],
            "rules": padded_http_route_rules("cap-svc", "h1", 3, 4, 10, 4100)
        }),
    );
    let http_2 = object(
        "gateway.networking.k8s.io/v1",
        "HTTPRoute",
        "team-a",
        "http-2",
        "2026-01-01T00:01:00Z",
        json!({
            "parentRefs": [
                { "group": "", "kind": "Service", "name": "cap-svc", "port": 8081 }
            ],
            "rules": padded_http_route_rules("cap-svc", "h2", 4, 4, 10, 4100)
        }),
    );
    let grpc_1 = grpc_route_to_service(
        "team-a",
        "grpc-1",
        "2026-01-01T00:02:00Z",
        "cap-svc",
        Some(8081),
        padded_grpc_route_rules("cap-svc", 8081, "g1", 4, 4, 10, 3900),
    );
    let grpc_2 = grpc_route_to_service(
        "team-a",
        "grpc-2",
        "2026-01-01T00:03:00Z",
        "cap-svc",
        Some(8082),
        padded_grpc_route_rules("cap-svc", 8082, "g2", 3, 4, 10, 3700),
    );

    let forward = vec![
        svc.clone(),
        http_1.clone(),
        http_2.clone(),
        grpc_1.clone(),
        grpc_2.clone(),
    ];
    let reversed = vec![svc, grpc_2, grpc_1, http_2, http_1];

    for objects in [&forward, &reversed] {
        let (t, skipped) =
            translate_k8s_objects_collecting_skips(objects, opts.clone()).expect("gamma ok");
        assert!(skipped.is_empty());
        assert_data_plane_valid(&t.config);

        let updates = plan_gateway_api_status_updates(objects, opts.clone(), &t.route_conflicts);
        assert_eq!(
            parent_condition(
                find_gwapi_status(&updates, "HTTPRoute", "team-a", "http-1"),
                "Programmed",
            )
            .0,
            "True"
        );
        let (h2_acc, h2_reason, h2_msg) = parent_condition(
            find_gwapi_status(&updates, "HTTPRoute", "team-a", "http-2"),
            "Accepted",
        );
        assert_eq!(h2_acc, "False");
        assert_eq!(h2_reason, "UnsupportedValue");
        assert!(h2_msg.contains(&MAX_PLUGIN_CONFIG_SIZE.to_string()));

        for grpc_name in ["grpc-1", "grpc-2"] {
            let (g_acc, g_reason, g_msg) = parent_condition(
                find_gwapi_status(&updates, "GRPCRoute", "team-a", grpc_name),
                "Accepted",
            );
            assert_eq!(g_acc, "False", "{grpc_name} must be refused");
            assert_eq!(g_reason, "UnsupportedValue");
            assert!(
                g_msg.contains("port precedence cycle") && g_msg.contains("GRPCRoute"),
                "expected port precedence cycle reason for {grpc_name}, got: {g_msg}"
            );
        }
    }
}

#[test]
fn merged_dispatch_batch_refuses_many_distinct_overflowing_routes() {
    let opts = multi_ns_options(false);
    let mut objects = vec![
        gateway_class(),
        shared_gateway("infra", "shared-gw", None),
        service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
    ];
    let count = 20usize;
    for idx in 0..count {
        objects.push(http_route_to_gateway(
            "team-a",
            &format!("route-{idx:02}"),
            &format!("2026-01-01T00:{idx:02}:00Z"),
            "infra",
            "shared-gw",
            &["app.example.com"],
            padded_http_route_rules("svc-a", &format!("r{idx:02}"), 4, 4, 10, 3800),
        ));
    }

    let (t, skipped) =
        translate_k8s_objects_collecting_skips(&objects, opts.clone()).expect("snapshot ok");
    assert_eq!(skipped.len(), count - 1);
    assert_data_plane_valid(&t.config);

    let updates = plan_gateway_api_status_updates(&objects, opts, &t.route_conflicts);
    assert_eq!(
        parent_condition(
            find_gwapi_status(&updates, "HTTPRoute", "team-a", "route-00"),
            "Programmed",
        )
        .0,
        "True",
        "oldest route must remain programmed"
    );
    for idx in 1..count {
        let (status, reason, _) = parent_condition(
            find_gwapi_status(&updates, "HTTPRoute", "team-a", &format!("route-{idx:02}")),
            "Accepted",
        );
        assert_eq!(status, "False", "route-{idx:02} must be refused");
        assert_eq!(reason, "UnsupportedValue");
    }
}

pub(super) fn single_header_http_route_rules(
    backend_service: &str,
    header_name: &str,
    header_value: &str,
) -> Value {
    json!([{
        "matches": [{
            "path": { "type": "PathPrefix", "value": "/" },
            "headers": [{ "type": "Exact", "name": header_name, "value": header_value }]
        }],
        "backendRefs": [{ "name": backend_service, "port": 8080 }]
    }])
}

fn translate_one_at_a_time(
    objects: &[K8sObject],
    options: K8sTranslationOptions,
) -> (K8sTranslation, BTreeSet<K8sResourceKey>) {
    let mut remaining: Vec<K8sObject> = objects.to_vec();
    let mut skipped: BTreeSet<K8sResourceKey> = BTreeSet::new();
    loop {
        match translate_k8s_objects(&remaining, options.clone()) {
            Ok(translation) => return (translation, skipped),
            Err(error) => {
                let pos = remaining
                    .iter()
                    .position(|object| match &error {
                        K8sTranslateError::Unsupported(resource) => {
                            object.kind == resource.kind
                                && object.metadata.namespace == resource.namespace
                                && object.metadata.name == resource.name
                        }
                        K8sTranslateError::InvalidResource {
                            kind,
                            namespace,
                            name,
                            ..
                        } => {
                            object.kind == *kind
                                && object.metadata.namespace == *namespace
                                && object.metadata.name == *name
                        }
                    })
                    .expect("refused object must exist in remaining slice");
                let removed = remaining.remove(pos);
                let inserted = skipped.insert(K8sResourceKey::from_object(&removed));
                assert!(inserted, "one-at-a-time refusal must make strict progress");
            }
        }
    }
}

#[test]
fn merged_dispatch_batches_overflowing_routes_despite_unrelated_slot_ambiguity_and_overlap() {
    let opts = multi_ns_options(false);
    let gw = object(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        "infra",
        "shared-gw",
        "2026-01-01T00:00:00Z",
        json!({
            "gatewayClassName": "ferrum",
            "listeners": [
                {
                    "name": "primary",
                    "protocol": "HTTP",
                    "port": 8080,
                    "hostname": "app.example.com",
                    "allowedRoutes": { "namespaces": { "from": "All" } }
                },
                {
                    "name": "ambig-a",
                    "protocol": "HTTP",
                    "port": 8081,
                    "hostname": "*.ambig.example.com",
                    "allowedRoutes": { "namespaces": { "from": "All" } }
                },
                {
                    "name": "ambig-b",
                    "protocol": "HTTP",
                    "port": 8081,
                    "hostname": "sub.ambig.example.com",
                    "allowedRoutes": { "namespaces": { "from": "All" } }
                },
                {
                    "name": "overlap",
                    "protocol": "HTTP",
                    "port": 8082,
                    "allowedRoutes": { "namespaces": { "from": "All" } }
                }
            ]
        }),
    );

    let mut objects = vec![
        gateway_class(),
        gw,
        service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
        service_object("team-b", "svc-b", Some("10.96.2.10"), true, 8080),
    ];

    // Unrelated tenant creates an ambiguous-slot refusal on port 8081.
    for (name, section) in [("ambig-a", "ambig-a"), ("ambig-b", "ambig-b")] {
        objects.push(object(
            "gateway.networking.k8s.io/v1",
            "HTTPRoute",
            "team-b",
            name,
            "2026-01-01T00:00:00Z",
            json!({
                "parentRefs": [{
                    "group": "gateway.networking.k8s.io",
                    "kind": "Gateway",
                    "namespace": "infra",
                    "name": "shared-gw",
                    "sectionName": section
                }],
                "hostnames": ["sub.ambig.example.com"],
                "rules": [{
                    "matches": [{ "path": { "type": "PathPrefix", "value": "/ambig" } }],
                    "backendRefs": [{ "name": "svc-b", "port": 8080 }]
                }]
            }),
        ));
    }

    // Unrelated tenant also creates a host-overlap conflict on port 8082
    // (hostless catch-all route overlapping a hostnamed route on the same path).
    objects.push(object(
        "gateway.networking.k8s.io/v1",
        "HTTPRoute",
        "team-b",
        "overlap-catch-all",
        "2026-01-01T00:00:00Z",
        json!({
            "parentRefs": [{
                "group": "gateway.networking.k8s.io",
                "kind": "Gateway",
                "namespace": "infra",
                "name": "shared-gw",
                "sectionName": "overlap"
            }],
            "rules": [{
                "matches": [{ "path": { "type": "PathPrefix", "value": "/ov" } }],
                "backendRefs": [{ "name": "svc-b", "port": 8080 }]
            }]
        }),
    ));
    objects.push(object(
        "gateway.networking.k8s.io/v1",
        "HTTPRoute",
        "team-b",
        "overlap-exact",
        "2026-01-01T00:01:00Z",
        json!({
            "parentRefs": [{
                "group": "gateway.networking.k8s.io",
                "kind": "Gateway",
                "namespace": "infra",
                "name": "shared-gw",
                "sectionName": "overlap"
            }],
            "hostnames": ["a.overlap.example.com"],
            "rules": [{
                "matches": [{ "path": { "type": "PathPrefix", "value": "/ov" } }],
                "backendRefs": [{ "name": "svc-b", "port": 8080 }]
            }]
        }),
    ));

    // Base route fills ~1,040 KB on `app.example.com` so each 10 KB sibling
    // overflows the 1 MiB merged dispatch limit.
    objects.push(object(
        "gateway.networking.k8s.io/v1",
        "HTTPRoute",
        "team-a",
        "base-filler",
        "2026-01-01T00:00:00Z",
        json!({
            "parentRefs": [{
                "group": "gateway.networking.k8s.io",
                "kind": "Gateway",
                "namespace": "infra",
                "name": "shared-gw",
                "sectionName": "primary"
            }],
            "hostnames": ["app.example.com"],
            "rules": single_header_http_route_rules("svc-a", "x-base", &"a".repeat(1_040_000))
        }),
    ));
    let small_pad = "b".repeat(10_000);
    let overflow_count = 50usize;
    for idx in 0..overflow_count {
        objects.push(object(
            "gateway.networking.k8s.io/v1",
            "HTTPRoute",
            "team-a",
            &format!("overflow-{idx:02}"),
            &format!("2026-01-01T01:{idx:02}:00Z"),
            json!({
                "parentRefs": [{
                    "group": "gateway.networking.k8s.io",
                    "kind": "Gateway",
                    "namespace": "infra",
                    "name": "shared-gw",
                    "sectionName": "primary"
                }],
                "hostnames": ["app.example.com"],
                "rules": single_header_http_route_rules(
                    "svc-a",
                    &format!("x-ov-{idx:02}"),
                    &small_pad,
                )
            }),
        ));
    }

    let (batched_t, batched_skipped, passes) =
        translate_k8s_objects_collecting_skips_with_pass_count(&objects, opts.clone())
            .expect("batched snapshot ok");
    assert!(
        !batched_t.refused_route_attachments.is_empty(),
        "test setup must trigger an unrelated slot-ambiguity refusal"
    );
    assert!(
        !batched_t.route_conflicts.is_empty(),
        "test setup must trigger an unrelated host-overlap conflict"
    );
    assert_eq!(
        passes, 2,
        "all {overflow_count} overflowing routes must be refused in 1 batch pass plus 1 clean pass"
    );
    assert_eq!(batched_skipped.len(), overflow_count);
    assert_data_plane_valid(&batched_t.config);

    let (naive_t, naive_skipped) = translate_one_at_a_time(&objects, opts);
    let batched_keys: BTreeSet<K8sResourceKey> = batched_skipped.keys().cloned().collect();
    assert_eq!(batched_keys, naive_skipped);
    let batched_proxies: BTreeSet<(String, String)> = batched_t
        .config
        .proxies
        .iter()
        .map(|p| (p.namespace.clone(), p.id.clone()))
        .collect();
    let naive_proxies: BTreeSet<(String, String)> = naive_t
        .config
        .proxies
        .iter()
        .map(|p| (p.namespace.clone(), p.id.clone()))
        .collect();
    assert_eq!(batched_proxies, naive_proxies);
    assert_eq!(batched_t.route_conflicts, naive_t.route_conflicts);
    assert_eq!(
        batched_t.refused_route_attachments,
        naive_t.refused_route_attachments
    );
}

#[test]
fn merged_dispatch_batches_overflowing_routes_with_duplicate_match_twins() {
    let opts = multi_ns_options(false);
    let mut objects = vec![
        gateway_class(),
        shared_gateway("infra", "shared-gw", None),
        service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
        http_route_to_gateway(
            "team-a",
            "base-filler",
            "2026-01-01T00:00:00Z",
            "infra",
            "shared-gw",
            &["app.example.com"],
            single_header_http_route_rules("svc-a", "x-base", &"a".repeat(1_040_000)),
        ),
    ];

    let small_pad = "p".repeat(10_000);
    let pair_count = 50usize;
    for idx in 0..pair_count {
        let header_name = format!("x-pair-{idx:02}");
        let rules = single_header_http_route_rules("svc-a", &header_name, &small_pad);
        objects.push(http_route_to_gateway(
            "team-a",
            &format!("primary-{idx:02}"),
            &format!("2026-01-01T01:{idx:02}:00Z"),
            "infra",
            "shared-gw",
            &["app.example.com"],
            rules.clone(),
        ));
        objects.push(http_route_to_gateway(
            "team-a",
            &format!("twin-{idx:02}"),
            &format!("2026-01-01T01:{idx:02}:30Z"),
            "infra",
            "shared-gw",
            &["app.example.com"],
            rules,
        ));
    }

    let (batched_t, batched_skipped, passes) =
        translate_k8s_objects_collecting_skips_with_pass_count(&objects, opts.clone())
            .expect("batched snapshot ok");
    assert_eq!(
        passes, 3,
        "all {pair_count} primaries should batch in pass 1, all {pair_count} twins in pass 2, clean pass 3"
    );
    assert_eq!(batched_skipped.len(), pair_count * 2);
    assert_data_plane_valid(&batched_t.config);

    let (naive_t, naive_skipped) = translate_one_at_a_time(&objects, opts);
    let batched_keys: BTreeSet<K8sResourceKey> = batched_skipped.keys().cloned().collect();
    assert_eq!(batched_keys, naive_skipped);
    let batched_proxies: BTreeSet<(String, String)> = batched_t
        .config
        .proxies
        .iter()
        .map(|p| (p.namespace.clone(), p.id.clone()))
        .collect();
    let naive_proxies: BTreeSet<(String, String)> = naive_t
        .config
        .proxies
        .iter()
        .map(|p| (p.namespace.clone(), p.id.clone()))
        .collect();
    assert_eq!(batched_proxies, naive_proxies);
}

#[test]
fn merged_dispatch_frozen_budget_matches_one_at_a_time_when_unblocked_twin_evicts_middle_route() {
    let opts = multi_ns_options(false);
    let dup_pad = "d".repeat(100_000);
    let objects = vec![
        gateway_class(),
        shared_gateway("infra", "shared-gw", None),
        service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
        // Oldest: ~800 KB, always admitted.
        http_route_to_gateway(
            "team-a",
            "base-800",
            "2026-01-01T00:00:00Z",
            "infra",
            "shared-gw",
            &["app.example.com"],
            single_header_http_route_rules("svc-a", "x-base", &"a".repeat(800_000)),
        ),
        // Second: ~300 KB (overflows 800 + 300 > 1048 KB), wins x-dup over twin-100.
        http_route_to_gateway(
            "team-a",
            "winner-300",
            "2026-01-01T00:01:00Z",
            "infra",
            "shared-gw",
            &["app.example.com"],
            json!([
                {
                    "matches": [{
                        "path": { "type": "PathPrefix", "value": "/" },
                        "headers": [{ "type": "Exact", "name": "x-dup", "value": dup_pad }]
                    }],
                    "backendRefs": [{ "name": "svc-a", "port": 8080 }]
                },
                {
                    "matches": [{
                        "path": { "type": "PathPrefix", "value": "/" },
                        "headers": [{ "type": "Exact", "name": "x-extra", "value": "e".repeat(200_000) }]
                    }],
                    "backendRefs": [{ "name": "svc-a", "port": 8080 }]
                }
            ]),
        ),
        // Third: ~100 KB duplicate-match twin of winner-300's first rule.
        // Unblocked in pass 2 -> admitted (900 KB) and evicts mid-200.
        http_route_to_gateway(
            "team-a",
            "twin-100",
            "2026-01-01T00:02:00Z",
            "infra",
            "shared-gw",
            &["app.example.com"],
            single_header_http_route_rules("svc-a", "x-dup", &dup_pad),
        ),
        // Fourth: ~200 KB. Fits pass 1 (1000 KB) if unblocked twin is ignored,
        // but evicted in pass 2 (900 + 200 > 1048 KB).
        http_route_to_gateway(
            "team-a",
            "mid-200",
            "2026-01-01T00:03:00Z",
            "infra",
            "shared-gw",
            &["app.example.com"],
            single_header_http_route_rules("svc-a", "x-mid", &"m".repeat(200_000)),
        ),
        // Fifth: ~80 KB. Would be falsely refused in pass 1 if mid-200 were
        // tentatively added to the frozen budget (1000 + 80 > 1048 KB), but
        // fits once twin-100 evicts mid-200 (900 + 80 = 980 KB <= 1048 KB).
        http_route_to_gateway(
            "team-a",
            "small-80",
            "2026-01-01T00:04:00Z",
            "infra",
            "shared-gw",
            &["app.example.com"],
            single_header_http_route_rules("svc-a", "x-small", &"s".repeat(80_000)),
        ),
    ];

    let (batched_t, batched_skipped, _passes) =
        translate_k8s_objects_collecting_skips_with_pass_count(&objects, opts.clone())
            .expect("batched snapshot ok");
    let (naive_t, naive_skipped) = translate_one_at_a_time(&objects, opts.clone());

    let batched_keys: BTreeSet<K8sResourceKey> = batched_skipped.keys().cloned().collect();
    assert_eq!(
        batched_keys, naive_skipped,
        "batched refusal must match one-at-a-time refusal identically"
    );
    let refused_names: BTreeSet<&str> = batched_keys.iter().map(|k| k.name.as_str()).collect();
    assert_eq!(
        refused_names,
        BTreeSet::from(["mid-200", "winner-300"]),
        "base-800, twin-100, and small-80 must stay admitted"
    );
    assert_data_plane_valid(&batched_t.config);
    assert_data_plane_valid(&naive_t.config);
}

/// Translation passes a snapshot may take when size admission is the only
/// reason to refuse a route: five rounds of refusals and one clean pass.
const MAX_SIZE_ADMISSION_PASSES: usize = 6;

/// A Gateway with one HTTP listener per `(name, port, hostname)`.
fn gateway_with_listeners(listeners: &[(&str, u16, &str)]) -> K8sObject {
    let listeners: Vec<Value> = listeners
        .iter()
        .map(|(name, port, hostname)| {
            json!({
                "name": name,
                "protocol": "HTTP",
                "port": port,
                "hostname": hostname,
                "allowedRoutes": { "namespaces": { "from": "All" } }
            })
        })
        .collect();
    object(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        "infra",
        "shared-gw",
        "2026-01-01T00:00:00Z",
        json!({ "gatewayClassName": "ferrum", "listeners": listeners }),
    )
}

/// A `team-a` route attached to named listeners of `shared-gw`. `age` is the
/// creation order.
fn route_on_listeners(
    kind: &str,
    name: &str,
    age: usize,
    listeners: &[&str],
    hostnames: &[&str],
    rules: Value,
) -> K8sObject {
    let parents: Vec<Value> = listeners
        .iter()
        .map(|listener| {
            json!({
                "group": "gateway.networking.k8s.io",
                "kind": "Gateway",
                "namespace": "infra",
                "name": "shared-gw",
                "sectionName": listener
            })
        })
        .collect();
    object(
        "gateway.networking.k8s.io/v1",
        kind,
        "team-a",
        name,
        &format!("2026-01-01T{:02}:{:02}:00Z", 1 + age / 60, age % 60),
        json!({ "parentRefs": parents, "hostnames": hostnames, "rules": rules }),
    )
}

/// One rule with a header value of `bytes` bytes, unique to `tag`.
fn sized_rules(tag: &str, bytes: usize) -> Value {
    single_header_http_route_rules("svc-a", &format!("x-{tag}"), &"v".repeat(bytes))
}

fn header_grpc_rules(tag: &str) -> Value {
    json!([{
        "matches": [{ "headers": [{ "type": "Exact", "name": format!("x-{tag}"), "value": "1" }] }],
        "backendRefs": [{ "name": "svc-a", "port": 8080 }]
    }])
}

fn served_route_table(config: &GatewayConfig) -> BTreeSet<(String, String)> {
    config
        .proxies
        .iter()
        .map(|proxy| (proxy.namespace.clone(), proxy.id.clone()))
        .collect()
}

/// Translate with batched refusals and assert that the outcome is the one
/// refusing a single route per pass reaches. Returns the refused route names
/// and the number of passes.
pub(super) fn assert_batched_matches_one_at_a_time(
    objects: &[K8sObject],
) -> (K8sTranslation, BTreeSet<String>, usize) {
    let opts = multi_ns_options(false);
    let (batched, skipped, passes) =
        translate_k8s_objects_collecting_skips_with_pass_count(objects, opts.clone())
            .expect("batched snapshot ok");
    assert_data_plane_valid(&batched.config);
    let (reference, reference_skipped) = translate_one_at_a_time(objects, opts);
    let skipped: BTreeSet<K8sResourceKey> = skipped.into_keys().collect();
    assert_eq!(skipped, reference_skipped);
    assert_eq!(
        served_route_table(&batched.config),
        served_route_table(&reference.config)
    );
    assert_eq!(batched.route_conflicts, reference.route_conflicts);
    assert_eq!(
        batched.refused_route_attachments,
        reference.refused_route_attachments
    );
    assert_eq!(
        batched.transport_refused_route_attachments,
        reference.transport_refused_route_attachments
    );
    let names = skipped.into_iter().map(|key| key.name).collect();
    (batched, names, passes)
}

/// Issue #8103: refusing `owner-2` gives `grpc-x` back its claim on the
/// wildcard listener, which makes `app.example.com` on port 8080 ambiguous and
/// withdraws the claims of the SIBLING listener. `owner-3` no longer overflows
/// there, so it must not be refused, and keeps serving port 9091.
#[test]
fn merged_dispatch_waits_when_a_refusal_changes_a_sibling_listener() {
    let objects = vec![
        gateway_class(),
        gateway_with_listeners(&[
            ("app", 8080, "app.example.com"),
            ("wild", 8080, "*.example.com"),
            ("other", 9090, "other.example.com"),
            ("own", 9091, "app.example.com"),
        ]),
        service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
        route_on_listeners(
            "HTTPRoute",
            "owner-0",
            0,
            &["other"],
            &["other.example.com"],
            sized_rules("owner-0", 600_000),
        ),
        route_on_listeners(
            "HTTPRoute",
            "owner-1",
            1,
            &["app"],
            &["app.example.com"],
            sized_rules("owner-1", 600_000),
        ),
        route_on_listeners(
            "HTTPRoute",
            "owner-2",
            2,
            &["other", "wild"],
            &["other.example.com"],
            sized_rules("owner-2", 500_000),
        ),
        route_on_listeners(
            "GRPCRoute",
            "grpc-x",
            3,
            &["wild"],
            &["other.example.com", "app.example.com"],
            header_grpc_rules("grpc-x"),
        ),
        route_on_listeners(
            "HTTPRoute",
            "owner-3",
            4,
            &["app", "own"],
            &["app.example.com"],
            sized_rules("owner-3", 500_000),
        ),
    ];
    let (translation, refused, _) = assert_batched_matches_one_at_a_time(&objects);
    assert_eq!(refused, BTreeSet::from(["owner-2".to_string()]));
    assert!(
        translation
            .config
            .proxies
            .iter()
            .any(|proxy| proxy.listen_port == Some(9091)),
        "owner-3 keeps the listener nothing else claims: {:?}",
        translation.config.proxies
    );
}

/// `twin` fits today, but comes back on port 8080 when `first` is refused and
/// is then refused itself. Its claim on port 9090 had beaten `grpc-g`, which
/// takes that listener from `large` and `last`. So `last` must not be refused
/// for the size of port 9090, and keeps serving port 9191.
#[test]
fn merged_dispatch_waits_for_the_claims_of_a_route_that_may_be_refused_later() {
    let duplicate = json!({
        "matches": [{
            "path": { "type": "PathPrefix", "value": "/" },
            "headers": [{ "type": "Exact", "name": "x-dup", "value": "d".repeat(500_000) }]
        }],
        "backendRefs": [{ "name": "svc-a", "port": 8080 }]
    });
    let objects = vec![
        gateway_class(),
        gateway_with_listeners(&[
            ("app", 8080, "app.example.com"),
            ("shared", 9090, "app.example.com"),
            ("own", 9191, "app.example.com"),
        ]),
        service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
        route_on_listeners(
            "HTTPRoute",
            "base",
            0,
            &["app"],
            &["app.example.com"],
            sized_rules("base", 600_000),
        ),
        route_on_listeners(
            "HTTPRoute",
            "first",
            1,
            &["app"],
            &["app.example.com"],
            json!([duplicate]),
        ),
        route_on_listeners(
            "HTTPRoute",
            "twin",
            2,
            &["app", "shared"],
            &["app.example.com"],
            json!([duplicate]),
        ),
        route_on_listeners(
            "GRPCRoute",
            "grpc-g",
            3,
            &["shared"],
            &["app.example.com"],
            header_grpc_rules("grpc-g"),
        ),
        route_on_listeners(
            "HTTPRoute",
            "large",
            4,
            &["shared"],
            &["app.example.com"],
            sized_rules("large", 540_000),
        ),
        route_on_listeners(
            "HTTPRoute",
            "last",
            5,
            &["shared", "own"],
            &["app.example.com"],
            sized_rules("last", 520_000),
        ),
    ];
    let (translation, refused, _) = assert_batched_matches_one_at_a_time(&objects);
    assert_eq!(
        refused,
        BTreeSet::from(["first".to_string(), "twin".to_string()])
    );
    assert!(
        translation
            .config
            .proxies
            .iter()
            .any(|proxy| proxy.listen_port == Some(9191)),
        "{:?}",
        translation.config.proxies
    );
}

/// The proxy is based on a route that forwards nowhere, and one route is
/// refused on it because it dials its backend over TLS. Neither changes when
/// the newer small routes are refused, so one pass refuses them all.
#[test]
fn merged_dispatch_refuses_many_routes_beside_a_transport_refusal_in_one_pass() {
    let mut blackhole = sized_rules("base", 1_040_000);
    blackhole[0]["backendRefs"][0]["weight"] = json!(0);
    let mut over_tls = sized_rules("over-tls", 100);
    over_tls[0]["backendRefs"][0]["name"] = json!("svc-tls");
    let mut objects = vec![
        gateway_class(),
        gateway_with_listeners(&[("app", 8080, "app.example.com")]),
        service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
        service_object("team-a", "svc-tls", Some("10.96.1.11"), true, 8080),
        object(
            "gateway.networking.k8s.io/v1",
            "BackendTLSPolicy",
            "team-a",
            "svc-tls",
            "2026-01-01T00:00:00Z",
            json!({
                "targetRefs": [{ "group": "", "kind": "Service", "name": "svc-tls" }],
                "validation": {
                    "hostname": "backend.example.com",
                    "wellKnownCACertificates": "System"
                }
            }),
        ),
        route_on_listeners(
            "HTTPRoute",
            "base",
            0,
            &["app"],
            &["app.example.com"],
            blackhole,
        ),
        route_on_listeners(
            "HTTPRoute",
            "over-tls",
            1,
            &["app"],
            &["app.example.com"],
            over_tls,
        ),
    ];
    let small_routes = 24usize;
    for index in 0..small_routes {
        let name = format!("small-{index:02}");
        objects.push(route_on_listeners(
            "HTTPRoute",
            &name,
            2 + index,
            &["app"],
            &["app.example.com"],
            sized_rules(&name, 10_000),
        ));
    }
    let (translation, refused, passes) = assert_batched_matches_one_at_a_time(&objects);
    assert!(
        !translation.transport_refused_route_attachments.is_empty(),
        "the setup must refuse one claim for its transport"
    );
    assert_eq!(refused.len(), small_routes);
    assert_eq!(passes, 2, "one pass refuses them all, one is clean");
}

/// Every small route also claims a slot that stays refused, because another
/// listener claims it too. The slot is refused with or without any of them, so
/// one pass refuses them all.
#[test]
fn merged_dispatch_refuses_many_routes_sharing_an_ambiguous_slot_in_one_pass() {
    let mut objects = vec![
        gateway_class(),
        gateway_with_listeners(&[
            ("wild", 8080, "*.example.com"),
            ("nested", 8080, "*.app.example.com"),
        ]),
        service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
        route_on_listeners(
            "HTTPRoute",
            "base",
            0,
            &["wild"],
            &["*.example.com"],
            sized_rules("base", 1_040_000),
        ),
        route_on_listeners(
            "HTTPRoute",
            "nested",
            1,
            &["nested"],
            &["x.app.example.com"],
            sized_rules("nested", 100),
        ),
    ];
    let small_routes = 24usize;
    for index in 0..small_routes {
        let name = format!("small-{index:02}");
        objects.push(route_on_listeners(
            "HTTPRoute",
            &name,
            2 + index,
            &["wild"],
            &["*.example.com", "x.app.example.com"],
            sized_rules(&name, 10_000),
        ));
    }
    let single_pass = translate_k8s_objects_collecting_skips(
        // Small enough that nothing is refused by size.
        &objects
            .iter()
            .filter(|object| object.metadata.name != "base")
            .cloned()
            .collect::<Vec<_>>(),
        multi_ns_options(false),
    )
    .expect("snapshot ok")
    .0;
    assert!(
        !single_pass.refused_route_attachments.is_empty(),
        "the setup must make the slot ambiguous"
    );

    let (translation, refused, passes) = assert_batched_matches_one_at_a_time(&objects);
    assert_eq!(refused.len(), small_routes);
    assert_eq!(passes, 2, "one pass refuses them all, one is clean");
    assert!(
        translation.refused_route_attachments.is_empty(),
        "the slot is served again without the small routes: {:?}",
        translation.refused_route_attachments
    );
}

/// Routes with one identical match: each keeps the next newer one off the
/// proxy, so refusing one uncovers exactly one more. However long the chain,
/// the number of passes is bounded, the older routes keep serving, and the
/// published configuration is one a data plane accepts.
#[test]
fn merged_dispatch_pass_count_is_bounded_for_a_chain_of_identical_routes() {
    for depth in [12usize, 30] {
        let mut objects = vec![
            gateway_class(),
            gateway_with_listeners(&[
                ("app", 8080, "app.example.com"),
                ("own", 9091, "app.example.com"),
            ]),
            service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
            route_on_listeners(
                "HTTPRoute",
                "base",
                0,
                &["app"],
                &["app.example.com"],
                sized_rules("base", 600_000),
            ),
        ];
        for index in 0..depth {
            objects.push(route_on_listeners(
                "HTTPRoute",
                &format!("twin-{index:02}"),
                1 + index,
                &["app"],
                &["app.example.com"],
                sized_rules("twin", 500_000),
            ));
        }
        objects.push(route_on_listeners(
            "HTTPRoute",
            "bystander",
            1 + depth,
            &["own"],
            &["app.example.com"],
            sized_rules("bystander", 100),
        ));

        let opts = multi_ns_options(false);
        let (translation, skipped, passes) =
            translate_k8s_objects_collecting_skips_with_pass_count(&objects, opts.clone())
                .expect("snapshot ok");
        assert_eq!(passes, MAX_SIZE_ADMISSION_PASSES, "depth {depth}");
        assert_data_plane_valid(&translation.config);
        let refused: BTreeSet<String> = skipped.into_keys().map(|key| key.name).collect();
        let expected: BTreeSet<String> = (0..MAX_SIZE_ADMISSION_PASSES - 1)
            .map(|index| format!("twin-{index:02}"))
            .collect();
        assert_eq!(
            refused, expected,
            "depth {depth}: the oldest twins, in order"
        );

        // The rest are not served either, and say why.
        let served: HashSet<&str> = translation
            .materialized_route_parents
            .iter()
            .map(|parent| parent.route.name.as_str())
            .collect();
        assert_eq!(served, HashSet::from(["base", "bystander"]));
        for index in MAX_SIZE_ADMISSION_PASSES - 1..depth {
            let name = format!("twin-{index:02}");
            assert!(
                translation
                    .route_conflicts
                    .iter()
                    .any(|conflict| conflict.loser.name == name),
                "{name} must be reported as conflicted"
            );
        }
        assert!(
            translation
                .warnings
                .iter()
                .any(|warning| warning.contains("stay withdrawn until")),
            "{:?}",
            translation.warnings
        );
        let updates = plan_gateway_api_status_updates(&objects, opts, &translation.route_conflicts);
        assert_eq!(
            parent_condition(
                find_gwapi_status(&updates, "HTTPRoute", "team-a", "base"),
                "Programmed",
            )
            .0,
            "True"
        );

        // Deterministic: the object order does not matter.
        objects.reverse();
        let (reversed, reversed_skipped, reversed_passes) =
            translate_k8s_objects_collecting_skips_with_pass_count(
                &objects,
                multi_ns_options(false),
            )
            .expect("snapshot ok");
        assert_eq!(reversed_passes, passes);
        assert_eq!(
            reversed_skipped
                .into_keys()
                .map(|key| key.name)
                .collect::<BTreeSet<String>>(),
            expected
        );
        assert_data_plane_valid(&reversed.config);
    }
}

/// The last twin the bounded rounds refuse also made a slot ambiguous. The
/// claim it kept off is not served in the same translation, because nothing
/// checked what serving it would change, and its status says so.
#[test]
fn a_claim_uncovered_by_the_final_size_refusal_stays_withdrawn() {
    let last_refused = MAX_SIZE_ADMISSION_PASSES - 2;
    let mut objects = vec![
        gateway_class(),
        gateway_with_listeners(&[
            ("chain", 9090, "app.example.com"),
            ("wild", 8080, "*.example.com"),
            ("app", 8080, "app.example.com"),
        ]),
        service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
        route_on_listeners(
            "HTTPRoute",
            "base",
            0,
            &["chain"],
            &["app.example.com"],
            sized_rules("base", 600_000),
        ),
        route_on_listeners(
            "HTTPRoute",
            "uncovered",
            50,
            &["app"],
            &["app.example.com"],
            sized_rules("uncovered", 100),
        ),
    ];
    for index in 0..8usize {
        let listeners: &[&str] = if index == last_refused {
            &["chain", "wild"]
        } else {
            &["chain"]
        };
        objects.push(route_on_listeners(
            "HTTPRoute",
            &format!("twin-{index:02}"),
            1 + index,
            listeners,
            &["app.example.com"],
            sized_rules("twin", 500_000),
        ));
    }
    let (translation, skipped, passes) =
        translate_k8s_objects_collecting_skips_with_pass_count(&objects, multi_ns_options(false))
            .expect("snapshot ok");
    assert_eq!(passes, MAX_SIZE_ADMISSION_PASSES);
    assert_eq!(skipped.len(), MAX_SIZE_ADMISSION_PASSES - 1);
    assert_data_plane_valid(&translation.config);
    assert!(
        translation
            .refused_route_attachments
            .iter()
            .any(|attachment| attachment.route.name == "uncovered"),
        "{:?}",
        translation.refused_route_attachments
    );
    assert!(
        translation
            .warnings
            .iter()
            .any(|warning| warning.contains("stays withdrawn")),
        "{:?}",
        translation.warnings
    );
}

/// Routes that cannot be translated at all are collected in one pass, whatever
/// their number, and the healthy route beside them is unaffected.
#[test]
fn many_untranslatable_routes_are_refused_in_one_pass() {
    let mut objects = vec![
        gateway_class(),
        gateway_with_listeners(&[("app", 8080, "app.example.com")]),
        service_object("team-a", "svc-a", Some("10.96.1.10"), true, 8080),
        route_on_listeners(
            "HTTPRoute",
            "healthy",
            0,
            &["app"],
            &["app.example.com"],
            sized_rules("healthy", 100),
        ),
    ];
    let invalid_routes = 30usize;
    for index in 0..invalid_routes {
        let kind = if index % 2 == 0 {
            "HTTPRoute"
        } else {
            "GRPCRoute"
        };
        objects.push(route_on_listeners(
            kind,
            &format!("invalid-{index:02}"),
            1 + index,
            &["app"],
            &["app.example.com"],
            json!([{ "notARuleField": true }]),
        ));
    }
    let (translation, refused, passes) = assert_batched_matches_one_at_a_time(&objects);
    assert_eq!(passes, 2);
    assert_eq!(refused.len(), invalid_routes);
    assert!(!refused.contains("healthy"));
    assert_eq!(translation.config.proxies.len(), 1);
}
