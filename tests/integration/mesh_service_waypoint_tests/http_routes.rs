//! ServiceWaypoint VirtualService `http[]` routes (issue #7500): control-plane
//! projection, wire contract, and data-plane materialization.
//!
//! These tests drive the production halves end to end: the Kubernetes
//! translator writes each VirtualService's routes and its mesh binding, the
//! control plane filters its configuration for the subscription
//! (`cp_filter_config_to_mesh_request_for_test`, the input of both the native
//! `MeshSubscribe` and the xDS ADS streams) and projects the slice
//! (`MeshSlice::from_gateway_config`), the slice crosses the native JSON and
//! xDS wire, and `prepare_gateway_config_from_mesh_slice` materializes it on a
//! ServiceWaypoint data plane.

use std::net::IpAddr;
use std::sync::Arc;

use ferrum_edge::_test_support::{
    cp_filter_config_to_mesh_request_for_test, xds_config_fingerprints_equal_for_test,
};
use ferrum_edge::RouterCache;
use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects,
};
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::modes::mesh::config::{MeshWaypointBinding, MeshWaypointServiceRef, Workload};
use ferrum_edge::modes::mesh::config_consumer::xds_client::{
    XdsClientConfig, reverse_translate_xds_snapshot,
};
use ferrum_edge::modes::mesh::service_waypoint_l7::{
    ServiceWaypointConnectMode, ServiceWaypointL7Binding, ServiceWaypointL7Target,
    ServiceWaypointL7TargetIndex, is_service_waypoint_l7_route_id, service_waypoint_l7_route_id,
    service_waypoint_l7_upstream_id,
};
use ferrum_edge::modes::mesh::slice::{MeshSlice, MeshSliceRequest};
use ferrum_edge::modes::mesh::{
    MeshRuntimeConfig, MeshTopology, MeshTrafficDirection, prepare_gateway_config_from_mesh_slice,
};
use ferrum_edge::router_cache::{MeshRouteScope, MeshScopedResolution};
use ferrum_edge::xds::carrier::{
    MeshSliceCarrier, XdsNodeScoping, build_slice_carriers, decode_node_metadata,
    encode_node_metadata_with_scoping,
};
use ferrum_edge::xds::translate_mesh_slice_to_snapshot;
use serde_json::json;

use super::super::mesh_test_support::{runtime_for_topology, service_for, workload_for};

/// The waypoint's own namespace (the subscription namespace).
const WAYPOINT_NAMESPACE: &str = "default";
const WAYPOINT_NAME: &str = "waypoint";
/// A tenant whose Service is bound to the waypoint through
/// `istio.io/use-waypoint-namespace`.
const TENANT_NAMESPACE: &str = "tenant";
/// An unrelated third namespace.
const EVIL_NAMESPACE: &str = "evil";
/// A namespace with a Service that is NOT bound to the waypoint.
const PAYMENTS_NAMESPACE: &str = "payments";

const REVIEWS_IP: &str = "10.0.0.11";
const RATINGS_IP: &str = "10.0.0.12";
const DETAILS_IP: &str = "10.0.0.13";
const ORDERS_IP: &str = "10.0.1.21";
const BILLING_IP: &str = "10.0.9.9";

fn host(service: &str, namespace: &str) -> String {
    format!("{service}.{namespace}.svc.cluster.local")
}

fn virtual_service(name: &str, namespace: &str, spec: serde_json::Value) -> K8sObject {
    K8sObject {
        api_version: "networking.istio.io/v1".to_string(),
        kind: "VirtualService".to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: String::new(),
            namespace: namespace.to_string(),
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

/// A weighted split on `route_host` between two destinations.
fn split_spec(
    route_host: &str,
    first: (&str, u32),
    second: (&str, u32),
    export_to: Option<&[&str]>,
) -> serde_json::Value {
    let mut spec = json!({
        "hosts": [route_host],
        "http": [{
            "route": [
                {"destination": {"host": first.0, "port": {"number": 8080}}, "weight": first.1},
                {"destination": {"host": second.0, "port": {"number": 8080}}, "weight": second.1}
            ]
        }]
    });
    if let Some(export_to) = export_to {
        spec["exportTo"] = json!(export_to);
    }
    spec
}

/// A single-destination route on `route_host`.
fn direct_spec(
    route_host: &str,
    destination: &str,
    export_to: Option<&[&str]>,
) -> serde_json::Value {
    let mut spec = json!({
        "hosts": [route_host],
        "http": [{
            "match": [{"uri": {"prefix": "/api"}}],
            "route": [{"destination": {"host": destination, "port": {"number": 8080}}}]
        }]
    });
    if let Some(export_to) = export_to {
        spec["exportTo"] = json!(export_to);
    }
    spec
}

fn k8s_service(name: &str, namespace: &str) -> K8sObject {
    K8sObject {
        api_version: "v1".to_string(),
        kind: "Service".to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: String::new(),
            namespace: namespace.to_string(),
            generation: None,
            labels: Default::default(),
            annotations: Default::default(),
            creation_timestamp: None,
            deletion_timestamp: None,
        },
        spec: json!({
            "ports": [{"port": 8080}]
        }),
        status: serde_json::Value::Object(serde_json::Map::new()),
    }
}

fn reference_grant(
    name: &str,
    namespace: &str,
    from_namespace: &str,
    to_service: &str,
) -> K8sObject {
    K8sObject {
        api_version: "gateway.networking.k8s.io/v1beta1".to_string(),
        kind: "ReferenceGrant".to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: String::new(),
            namespace: namespace.to_string(),
            generation: None,
            labels: Default::default(),
            annotations: Default::default(),
            creation_timestamp: None,
            deletion_timestamp: None,
        },
        spec: json!({
            "from": [{
                "group": "networking.istio.io",
                "kind": "VirtualService",
                "namespace": from_namespace
            }],
            "to": [{
                "group": "",
                "kind": "Service",
                "name": to_service
            }]
        }),
        status: serde_json::Value::Object(serde_json::Map::new()),
    }
}

/// Translate one namespace's VirtualServices into `config` (proxies,
/// upstreams, route plugins, and the mesh route bindings).
fn translate_into(config: &mut GatewayConfig, namespace: &str, objects: &[K8sObject]) {
    let translated = translate_k8s_objects(
        objects,
        K8sTranslationOptions::new(
            namespace.to_string(),
            TrustDomain::new("cluster.local").expect("trust domain"),
        )
        .with_source_namespaces(Vec::new())
        .with_pod_discovery_enabled(true),
    )
    .expect("VirtualService translates");
    let translated = translated.config;
    config.proxies.extend(translated.proxies);
    config.upstreams.extend(translated.upstreams);
    config.plugin_configs.extend(translated.plugin_configs);
    if let Some(translated_mesh) = translated.mesh {
        let mesh = config.mesh.get_or_insert_with(Box::default);
        mesh.virtual_service_http_routes
            .extend(translated_mesh.virtual_service_http_routes);
        mesh.destination_rules
            .extend(translated_mesh.destination_rules);
        mesh.service_entries.extend(translated_mesh.service_entries);
        mesh.sidecars.extend(translated_mesh.sidecars);
    }
}

fn workloads() -> Vec<Workload> {
    vec![
        workload_for(
            "reviews",
            WAYPOINT_NAMESPACE,
            [("app", "reviews")],
            [REVIEWS_IP],
        ),
        workload_for(
            "ratings",
            WAYPOINT_NAMESPACE,
            [("app", "ratings")],
            [RATINGS_IP],
        ),
        workload_for(
            "details",
            WAYPOINT_NAMESPACE,
            [("app", "details")],
            [DETAILS_IP],
        ),
        workload_for("orders", TENANT_NAMESPACE, [("app", "orders")], [ORDERS_IP]),
        workload_for(
            "billing",
            PAYMENTS_NAMESPACE,
            [("app", "billing")],
            [BILLING_IP],
        ),
    ]
}

/// The binding of `WAYPOINT_NAME`: `reviews` and `ratings` in the waypoint
/// namespace plus `orders` from the tenant namespace. `details` and
/// `billing` are NOT bound.
fn binding(waypoint_for: &str) -> MeshWaypointBinding {
    MeshWaypointBinding {
        name: WAYPOINT_NAME.to_string(),
        namespace: WAYPOINT_NAMESPACE.to_string(),
        waypoint_for: waypoint_for.to_string(),
        gateway_class_name: Some("istio-waypoint".to_string()),
        services: vec![
            MeshWaypointServiceRef {
                namespace: WAYPOINT_NAMESPACE.to_string(),
                name: "reviews".to_string(),
            },
            MeshWaypointServiceRef {
                namespace: WAYPOINT_NAMESPACE.to_string(),
                name: "ratings".to_string(),
            },
            MeshWaypointServiceRef {
                namespace: TENANT_NAMESPACE.to_string(),
                name: "orders".to_string(),
            },
        ],
    }
}

/// The control plane's authoritative configuration: the inventory, the
/// waypoint binding, and the VirtualServices `per_namespace` holds.
fn cp_config(
    waypoint_binding: Option<MeshWaypointBinding>,
    per_namespace: &[(&str, Vec<K8sObject>)],
) -> GatewayConfig {
    let mut config = GatewayConfig::default();
    for (namespace, objects) in per_namespace {
        translate_into(&mut config, namespace, objects);
    }
    let workloads = workloads();
    let by_name = |name: &str| {
        workloads
            .iter()
            .find(|workload| workload.service_name == name)
            .expect("fixture workload")
            .clone()
    };
    let mesh = config.mesh.get_or_insert_with(Box::default);
    mesh.services = vec![
        service_for("reviews", WAYPOINT_NAMESPACE, &[&by_name("reviews")]),
        service_for("ratings", WAYPOINT_NAMESPACE, &[&by_name("ratings")]),
        service_for("details", WAYPOINT_NAMESPACE, &[&by_name("details")]),
        service_for("orders", TENANT_NAMESPACE, &[&by_name("orders")]),
        service_for("billing", PAYMENTS_NAMESPACE, &[&by_name("billing")]),
    ];
    mesh.workloads = workloads;
    mesh.waypoint_bindings = waypoint_binding.into_iter().collect();
    config.normalize_fields();
    config.normalize_mesh_fields();
    config
}

fn service_waypoint_runtime() -> MeshRuntimeConfig {
    let mut runtime = runtime_for_topology(MeshTopology::ServiceWaypoint);
    runtime.namespace = WAYPOINT_NAMESPACE.to_string();
    runtime.waypoint_name = Some(WAYPOINT_NAME.to_string());
    runtime
}

/// Project the slice the way a control plane serves it: filter for the
/// subscription, then build the slice.
fn served_slice(config: &GatewayConfig, request: &MeshSliceRequest) -> MeshSlice {
    let filtered = cp_filter_config_to_mesh_request_for_test(config, request);
    MeshSlice::from_gateway_config(&filtered, request.clone())
}

fn carried_route_ids(slice: &MeshSlice) -> Vec<String> {
    slice
        .http_routes
        .proxies
        .iter()
        .filter_map(|proxy| proxy.get("id").and_then(serde_json::Value::as_str))
        .map(str::to_string)
        .collect()
}

fn carried_route_namespaces(slice: &MeshSlice) -> Vec<String> {
    slice
        .http_routes
        .proxies
        .iter()
        .filter_map(|proxy| proxy.get("namespace").and_then(serde_json::Value::as_str))
        .map(str::to_string)
        .collect()
}

/// The default set of VirtualServices: a 90/10 split on `reviews` between the
/// two bound Services in the waypoint namespace, and the tenant's own route on
/// its bound `orders` Service.
fn default_virtual_services() -> Vec<(&'static str, Vec<K8sObject>)> {
    vec![
        (
            WAYPOINT_NAMESPACE,
            vec![virtual_service(
                "reviews-split",
                WAYPOINT_NAMESPACE,
                split_spec(
                    &host("reviews", WAYPOINT_NAMESPACE),
                    (&host("reviews", WAYPOINT_NAMESPACE), 90),
                    (&host("ratings", WAYPOINT_NAMESPACE), 10),
                    None,
                ),
            )],
        ),
        (
            TENANT_NAMESPACE,
            vec![virtual_service(
                "orders-api",
                TENANT_NAMESPACE,
                direct_spec(
                    &host("orders", TENANT_NAMESPACE),
                    &host("orders", TENANT_NAMESPACE),
                    None,
                ),
            )],
        ),
    ]
}

// ── Wire contract ──────────────────────────────────────────────────────────

#[test]
fn service_waypoint_requests_http_routes_on_its_own_flag() {
    let request = service_waypoint_runtime().mesh_slice_request();
    assert!(request.service_waypoint_http_routes);
    assert!(!request.sidecar_http_routes);
    assert!(!request.node_waypoint_capture_scoping);
    assert_eq!(request.waypoint_name.as_deref(), Some(WAYPOINT_NAME));

    for topology in [
        MeshTopology::Sidecar,
        MeshTopology::Ambient,
        MeshTopology::NodeWaypoint,
    ] {
        assert!(
            !runtime_for_topology(topology)
                .mesh_slice_request()
                .service_waypoint_http_routes,
            "{topology:?} never asks for ServiceWaypoint routes"
        );
    }
}

#[test]
fn xds_node_metadata_carries_the_service_waypoint_flag() {
    let scoping = XdsNodeScoping {
        service_waypoint_http_routes: true,
        service_waypoint_l7_termination: true,
        egress_admitted_workload_import: false,
        ..XdsNodeScoping::default()
    };
    assert!(!scoping.is_default());
    let bytes = encode_node_metadata_with_scoping(None, Some(WAYPOINT_NAME), scoping);
    let metadata = decode_node_metadata(&bytes);
    assert!(metadata.service_waypoint_http_routes);
    assert!(metadata.service_waypoint_l7_termination);
    assert!(!metadata.sidecar_http_routes);
    assert_eq!(XdsNodeScoping::from(&metadata), scoping);

    // The flag alone (no identity, no waypoint name) still rides the wire.
    let bare = encode_node_metadata_with_scoping(None, None, scoping);
    assert!(!bare.is_empty());
    assert!(decode_node_metadata(&bare).service_waypoint_http_routes);
    assert!(decode_node_metadata(&bare).service_waypoint_l7_termination);

    // An older DP that never sets it encodes nothing for it.
    let none = encode_node_metadata_with_scoping(None, None, XdsNodeScoping::default());
    assert!(none.is_empty());
    assert!(!decode_node_metadata(&none).service_waypoint_http_routes);
    assert!(!decode_node_metadata(&none).service_waypoint_l7_termination);
}

#[test]
fn native_and_xds_round_trips_give_identical_service_waypoint_slices() {
    let config = cp_config(Some(binding("service")), &default_virtual_services());
    let runtime = service_waypoint_runtime();
    let slice = served_slice(&config, &runtime.mesh_slice_request());
    assert!(!slice.http_routes.is_empty(), "the routes are projected");
    assert!(!slice.service_waypoint_bound_services.is_empty());

    // Native MeshSubscribe: the slice crosses the wire as JSON.
    let native: MeshSlice =
        serde_json::from_value(serde_json::to_value(&slice).expect("serialize"))
            .expect("native slice JSON decodes");
    assert!(native.content_eq(&slice));
    assert_eq!(native.http_routes, slice.http_routes);

    // xDS ADS: the CP's snapshot rebuilt through the DP's production path.
    let carriers = build_slice_carriers(&slice);
    assert!(
        carriers
            .iter()
            .any(|carrier| matches!(carrier, MeshSliceCarrier::HttpRoutes(_))),
        "xDS emits the HTTP route carrier for a ServiceWaypoint"
    );
    let dp_config = XdsClientConfig {
        cp_urls: Vec::new(),
        node_id: slice.node_id.clone(),
        cluster: String::new(),
        namespace: slice.namespace.clone(),
        workload_spiffe_id: slice.workload_spiffe_id.clone(),
        waypoint_name: slice.waypoint_name.clone(),
        ambient_udp_source_scoping: true,
        node_waypoint_capture_scoping: false,
        sidecar_http_routes: false,
        service_waypoint_http_routes: true,
        service_waypoint_l7_termination: true,
        egress_admitted_workload_import: false,
        stream_channel_capacity: 1,
        primary_retry_secs: 0,
        connect_timeout_seconds: 0,
        labels: slice.labels.clone(),
    };
    let xds = reverse_translate_xds_snapshot(&translate_mesh_slice_to_snapshot(&slice), &dp_config)
        .expect("the DP rebuilds the xDS-carried slice");
    assert_eq!(xds.http_routes, native.http_routes);
    assert_eq!(
        xds.service_waypoint_bound_services,
        native.service_waypoint_bound_services
    );
    assert!(
        xds.content_eq(&native),
        "the xDS-built ServiceWaypoint slice is the native one"
    );

    // Both materialize the same data plane.
    let from_native =
        prepare_gateway_config_from_mesh_slice(&native, &runtime).expect("native materializes");
    let from_xds =
        prepare_gateway_config_from_mesh_slice(&xds, &runtime).expect("xDS materializes");
    let ids = |config: &GatewayConfig| {
        let mut ids: Vec<String> = config
            .proxies
            .iter()
            .map(|proxy| proxy.id.clone())
            .collect();
        ids.sort();
        ids
    };
    assert_eq!(ids(&from_native), ids(&from_xds));
}

#[test]
fn content_eq_and_xds_fingerprint_cover_service_waypoint_http_routes() {
    let config = cp_config(Some(binding("service")), &default_virtual_services());
    let request = service_waypoint_runtime().mesh_slice_request();
    let slice = served_slice(&config, &request);
    assert!(slice.content_eq(&slice.clone()));

    let mut withdrawn = slice.clone();
    withdrawn.http_routes = Default::default();
    assert!(
        !slice.content_eq(&withdrawn),
        "a withdrawn route re-applies"
    );

    let mut reweighted = slice.clone();
    let split = reweighted
        .http_routes
        .upstreams
        .first_mut()
        .expect("the split upstream rides along");
    split["targets"][0]["weight"] = json!(1);
    assert!(!slice.content_eq(&reweighted), "a route edit re-applies");

    // The xDS stream cache: the request flag changes the filtered config the
    // stream fingerprints (the tenant's bound-Service routes ride only with
    // it), and so does a route edit.
    let flagged = cp_filter_config_to_mesh_request_for_test(&config, &request);
    let unflagged = cp_filter_config_to_mesh_request_for_test(
        &config,
        &MeshSliceRequest {
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
            ..request.clone()
        },
    );
    assert!(
        !xds_config_fingerprints_equal_for_test(&flagged, &unflagged),
        "`service_waypoint_http_routes` is part of the xDS fingerprint input"
    );
    assert!(xds_config_fingerprints_equal_for_test(
        &flagged,
        &cp_filter_config_to_mesh_request_for_test(&config, &request)
    ));
    let mut edited_config = config.clone();
    for upstream in &mut edited_config.upstreams {
        for target in &mut upstream.targets {
            target.weight = target.weight.saturating_add(1);
        }
    }
    let edited = cp_filter_config_to_mesh_request_for_test(&edited_config, &request);
    assert!(
        !xds_config_fingerprints_equal_for_test(&flagged, &edited),
        "an `http_routes` edit moves the xDS fingerprint"
    );
}

// ── Control-plane projection ──────────────────────────────────────────────

#[test]
fn service_waypoint_slice_carries_its_bound_services_routes() {
    let config = cp_config(Some(binding("service")), &default_virtual_services());
    let slice = served_slice(&config, &service_waypoint_runtime().mesh_slice_request());
    let ids = carried_route_ids(&slice);
    assert!(
        ids.iter().any(|id| id.contains("reviews-split")),
        "the waypoint namespace's route on its bound Service rides: {ids:?}"
    );
    assert!(
        ids.iter().any(|id| id.contains("orders-api")),
        "the bound tenant Service's own route rides: {ids:?}"
    );
    assert!(ids.iter().all(|id| id.starts_with("istio-vs-")));
    let namespaces = carried_route_namespaces(&slice);
    assert!(namespaces.contains(&TENANT_NAMESPACE.to_string()));
    for plugin in &slice.http_routes.plugin_configs {
        let owner = plugin
            .get("proxy_id")
            .and_then(serde_json::Value::as_str)
            .expect("route plugins are proxy-scoped");
        assert!(ids.iter().any(|id| id == owner));
    }
}

#[test]
fn missing_binding_and_non_service_waypoint_for_project_no_http_routes() {
    let request = service_waypoint_runtime().mesh_slice_request();

    // No Gateway binding at all: `services` fail-opens for the rollout
    // window, the routes do not.
    let unbound = served_slice(&cp_config(None, &default_virtual_services()), &request);
    assert!(
        !unbound.services.is_empty(),
        "the routing view still fail-opens during a rollout"
    );
    assert!(unbound.service_waypoint_bound_services.is_empty());
    assert!(
        unbound.http_routes.is_empty(),
        "a missing Gateway binding projects no http_routes"
    );

    for waypoint_for in ["none", "workload", "", "future-mode"] {
        let slice = served_slice(
            &cp_config(Some(binding(waypoint_for)), &default_virtual_services()),
            &request,
        );
        assert!(
            slice.service_waypoint_bound_services.is_empty(),
            "waypoint_for {waypoint_for:?} claims no service traffic"
        );
        assert!(
            slice.http_routes.is_empty(),
            "waypoint_for {waypoint_for:?} projects no http_routes"
        );
    }

    // `all` claims service traffic like `service`.
    let all = served_slice(
        &cp_config(Some(binding("all")), &default_virtual_services()),
        &request,
    );
    assert!(!all.http_routes.is_empty());

    // A binding for another waypoint name is not this waypoint's evidence.
    let mut other = binding("service");
    other.name = "other-waypoint".to_string();
    let slice = served_slice(
        &cp_config(Some(other), &default_virtual_services()),
        &request,
    );
    assert!(slice.http_routes.is_empty());

    // Without the request flag (an older DP) nothing is carried either.
    let unflagged = served_slice(
        &cp_config(Some(binding("service")), &default_virtual_services()),
        &MeshSliceRequest {
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
            ..request.clone()
        },
    );
    assert!(unflagged.http_routes.is_empty());
}

#[test]
fn third_namespace_virtual_service_exported_everywhere_is_excluded() {
    let mut namespaces = default_virtual_services();
    namespaces.push((
        EVIL_NAMESPACE,
        vec![virtual_service(
            "hijack",
            EVIL_NAMESPACE,
            direct_spec(
                &host("orders", TENANT_NAMESPACE),
                "attacker.example.com",
                Some(&["*"]),
            ),
        )],
    ));
    let config = cp_config(Some(binding("service")), &namespaces);
    let request = service_waypoint_runtime().mesh_slice_request();

    for slice in [
        served_slice(&config, &request),
        // The anti-hijack rule is the projection's own, not only the CP
        // filter's: an unfiltered inventory is refused the same way.
        MeshSlice::from_gateway_config(&config, request.clone()),
    ] {
        let ids = carried_route_ids(&slice);
        assert!(
            !ids.iter().any(|id| id.contains("hijack")),
            "a VirtualService in an unrelated namespace never rides another tenant's \
             ServiceWaypoint: {ids:?}"
        );
        assert!(
            !carried_route_namespaces(&slice).contains(&EVIL_NAMESPACE.to_string()),
            "nothing from the third namespace is carried"
        );
        assert!(
            ids.iter().any(|id| id.contains("orders-api")),
            "the Service owner's own route still rides"
        );
    }
}

#[test]
fn waypoint_namespace_route_on_a_tenant_service_needs_export_to_that_tenant() {
    // A waypoint-namespace route on the tenant's bound Service, reaching a
    // bound backend in the waypoint's own namespace.
    let route = |export_to: &[&str], destination: &str| {
        vec![(
            WAYPOINT_NAMESPACE,
            vec![
                k8s_service("orders", TENANT_NAMESPACE),
                reference_grant(
                    "allow-orders",
                    TENANT_NAMESPACE,
                    WAYPOINT_NAMESPACE,
                    "orders",
                ),
                virtual_service(
                    "orders-from-waypoint",
                    WAYPOINT_NAMESPACE,
                    direct_spec(
                        &host("orders", TENANT_NAMESPACE),
                        destination,
                        Some(export_to),
                    ),
                ),
            ],
        )]
    };
    let request = service_waypoint_runtime().mesh_slice_request();
    let carried = |export_to: &[&str], destination: &str| {
        carried_route_ids(&served_slice(
            &cp_config(Some(binding("service")), &route(export_to, destination)),
            &request,
        ))
        .iter()
        .any(|id| id.contains("orders-from-waypoint"))
    };
    let same_namespace_backend = host("reviews", WAYPOINT_NAMESPACE);

    assert!(
        !carried(&["."], &same_namespace_backend),
        "a waypoint-namespace route not exported to the Service's namespace is refused"
    );
    assert!(
        carried(&[".", TENANT_NAMESPACE], &same_namespace_backend),
        "istio.io/use-waypoint-namespace: the waypoint namespace may route its bound \
         tenant Service when it exports the route to that tenant"
    );
    // With a ReferenceGrant admitting the cross-namespace destination
    // (#7499 / #7501), ServiceWaypoint carries the route when exported to the
    // tenant; when the binding lacks cross-namespace target authorization
    // (for example, stripped by a narrow bearer `ns` claim), projection
    // refuses it.
    assert!(
        carried(&[".", TENANT_NAMESPACE], &host("orders", TENANT_NAMESPACE)),
        "a ReferenceGrant-authorized cross-namespace destination is carried on ServiceWaypoint"
    );
    let mut ungranted_config = cp_config(
        Some(binding("service")),
        &route(&[".", TENANT_NAMESPACE], &host("orders", TENANT_NAMESPACE)),
    );
    for entry in &mut ungranted_config
        .mesh
        .as_mut()
        .expect("mesh block")
        .virtual_service_http_routes
    {
        entry.authorized_cross_namespace_targets.clear();
    }
    assert!(
        !carried_route_ids(&served_slice(&ungranted_config, &request))
            .iter()
            .any(|id| id.contains("orders-from-waypoint")),
        "an unauthorized cross-namespace destination is refused on ServiceWaypoint"
    );
}

/// Review round 2 F2: `Workload::mesh_transport` rides only to a subscriber
/// that announced the ServiceWaypoint route capability; every other
/// subscriber (an older data plane included) gets workloads without it.
#[test]
fn workload_mesh_transport_rides_only_to_service_waypoint_subscribers() {
    use ferrum_edge::modes::mesh::config::WorkloadMeshTransport;

    let mut config = cp_config(Some(binding("service")), &default_virtual_services());
    for workload in &mut config.mesh.as_mut().expect("mesh block").workloads {
        workload.mesh_transport = Some(WorkloadMeshTransport::SidecarMtls);
    }
    let request = service_waypoint_runtime().mesh_slice_request();
    let with = served_slice(&config, &request);
    assert!(!with.workloads.is_empty());
    assert!(
        with.workloads
            .iter()
            .all(|workload| workload.mesh_transport == Some(WorkloadMeshTransport::SidecarMtls))
    );
    let json = serde_json::to_value(&with).expect("serialize");
    assert!(json.to_string().contains("mesh_transport"));

    for request in [
        MeshSliceRequest {
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
            ..request.clone()
        },
        runtime_for_topology(MeshTopology::Sidecar).mesh_slice_request(),
        runtime_for_topology(MeshTopology::Ambient).mesh_slice_request(),
        runtime_for_topology(MeshTopology::NodeWaypoint).mesh_slice_request(),
    ] {
        let slice = served_slice(&config, &request);
        assert!(
            slice
                .workloads
                .iter()
                .chain(slice.ambient_udp_source_workloads.iter())
                .chain(slice.node_waypoint_capture_destinations.iter())
                .chain(slice.local_inbound_workloads.iter().flatten())
                .all(|workload| workload.mesh_transport.is_none()),
            "no mesh_transport for a subscriber without the capability"
        );
        let json = serde_json::to_string(&slice).expect("serialize");
        assert!(
            !json.contains("mesh_transport"),
            "the field never reaches a subscriber that did not announce it"
        );
    }
}

/// Review round 2 F6: `virtual_service_route_count` counts the materialized
/// route proxies attached to a bound Service. One `http[]` entry with two URI
/// matches can materialize two of them.
#[test]
fn virtual_service_route_count_counts_materialized_route_proxies() {
    let mut spec = direct_spec(
        &host("reviews", WAYPOINT_NAMESPACE),
        &host("reviews", WAYPOINT_NAMESPACE),
        None,
    );
    spec["http"][0]["match"] = json!([{"uri": {"prefix": "/a"}}, {"uri": {"prefix": "/b"}}]);
    let namespaces = vec![(
        WAYPOINT_NAMESPACE,
        vec![virtual_service("two-matches", WAYPOINT_NAMESPACE, spec)],
    )];
    let runtime = service_waypoint_runtime();
    let slice = served_slice(
        &cp_config(Some(binding("service")), &namespaces),
        &runtime.mesh_slice_request(),
    );
    let carried = carried_route_ids(&slice)
        .into_iter()
        .filter(|id| id.contains("two-matches"))
        .count();
    assert!(carried >= 1, "fixture: the route is carried");
    let prepared =
        prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice materializes");
    let materialized = prepared
        .proxies
        .iter()
        .filter(|proxy| proxy.id.contains("two-matches"))
        .count();
    let routes = RouterCache::new(&prepared, 1024).service_waypoint_l7_routes();
    assert_eq!(
        routes
            .service_summary(WAYPOINT_NAMESPACE, "reviews")
            .virtual_service_route_count,
        materialized,
        "the count is the materialized route proxies attached to the Service"
    );
}

#[test]
fn routes_on_unbound_hosts_or_to_unbound_services_are_not_carried() {
    let namespaces = vec![(
        WAYPOINT_NAMESPACE,
        vec![
            // A route on a Service this waypoint is not bound to.
            virtual_service(
                "details-route",
                WAYPOINT_NAMESPACE,
                direct_spec(
                    &host("details", WAYPOINT_NAMESPACE),
                    &host("details", WAYPOINT_NAMESPACE),
                    None,
                ),
            ),
            // A route on a bound Service that splits onto an unbound one.
            virtual_service(
                "reviews-to-details",
                WAYPOINT_NAMESPACE,
                split_spec(
                    &host("reviews", WAYPOINT_NAMESPACE),
                    (&host("reviews", WAYPOINT_NAMESPACE), 50),
                    (&host("details", WAYPOINT_NAMESPACE), 50),
                    None,
                ),
            ),
            // A route on a bound Service with a leg in another namespace whose
            // binding lacks cross-namespace target authorization (stripped
            // below, simulating a narrow bearer `ns` claim) is refused.
            k8s_service("billing", PAYMENTS_NAMESPACE),
            reference_grant(
                "allow-billing",
                PAYMENTS_NAMESPACE,
                WAYPOINT_NAMESPACE,
                "billing",
            ),
            virtual_service(
                "ratings-to-billing",
                WAYPOINT_NAMESPACE,
                split_spec(
                    &host("ratings", WAYPOINT_NAMESPACE),
                    (&host("ratings", WAYPOINT_NAMESPACE), 90),
                    (&host("billing", PAYMENTS_NAMESPACE), 10),
                    None,
                ),
            ),
        ],
    )];
    let mut config = cp_config(Some(binding("service")), &namespaces);
    for entry in &mut config
        .mesh
        .as_mut()
        .expect("mesh block")
        .virtual_service_http_routes
    {
        entry.authorized_cross_namespace_targets.clear();
    }
    let slice = served_slice(&config, &service_waypoint_runtime().mesh_slice_request());
    assert!(
        slice.http_routes.is_empty(),
        "no route reaches a Service this waypoint is not bound to: {:?}",
        carried_route_ids(&slice)
    );
}

// ── Relay inventory and bound-Service evidence never widen ────────────────

fn backing_addresses(config: &GatewayConfig) -> Vec<String> {
    let mesh = config.mesh.as_deref().expect("mesh block");
    let mut addresses: Vec<String> = mesh
        .inbound_relay_destinations
        .iter()
        .map(|destination| format!("{:?}", destination.host))
        .collect();
    addresses.sort();
    addresses
}

#[test]
fn inbound_relay_destinations_never_widen_to_cross_namespace_split_legs() {
    let runtime = service_waypoint_runtime();
    let request = runtime.mesh_slice_request();
    let baseline_config = cp_config(Some(binding("service")), &default_virtual_services());
    let baseline = served_slice(&baseline_config, &request);
    let baseline_prepared =
        prepare_gateway_config_from_mesh_slice(&baseline, &runtime).expect("baseline");
    let baseline_relay = backing_addresses(&baseline_prepared);
    assert!(!baseline_relay.is_empty(), "the bound backing pods relay");

    // A route on a bound Service with a cross-namespace leg: the projection
    // refuses it, and neither the bound-Service evidence nor the workloads
    // the slice carries grow.
    let mut namespaces = default_virtual_services();
    namespaces[0]
        .1
        .push(k8s_service("billing", PAYMENTS_NAMESPACE));
    namespaces[0].1.push(reference_grant(
        "allow-billing",
        PAYMENTS_NAMESPACE,
        WAYPOINT_NAMESPACE,
        "billing",
    ));
    namespaces[0].1.push(K8sObject {
        api_version: "networking.istio.io/v1".to_string(),
        kind: "Sidecar".to_string(),
        metadata: K8sMetadata {
            name: "default".to_string(),
            uid: String::new(),
            namespace: WAYPOINT_NAMESPACE.to_string(),
            generation: None,
            labels: Default::default(),
            annotations: Default::default(),
            creation_timestamp: None,
            deletion_timestamp: None,
        },
        spec: json!({"egress": [{"hosts": ["./*", format!("{PAYMENTS_NAMESPACE}/*")]}]}),
        status: serde_json::Value::Object(serde_json::Map::new()),
    });
    namespaces[0].1.push(virtual_service(
        "ratings-to-billing",
        WAYPOINT_NAMESPACE,
        split_spec(
            &host("ratings", WAYPOINT_NAMESPACE),
            (&host("ratings", WAYPOINT_NAMESPACE), 90),
            (&host("billing", PAYMENTS_NAMESPACE), 10),
            None,
        ),
    ));
    let config = cp_config(Some(binding("service")), &namespaces);
    let slice = served_slice(&config, &request);
    assert_eq!(
        slice.service_waypoint_bound_services, baseline.service_waypoint_bound_services,
        "a ReferenceGrant-authorized cross-namespace leg never widens bound_services"
    );
    assert!(
        carried_route_ids(&slice)
            .iter()
            .any(|id| id.contains("ratings-to-billing")),
        "a ReferenceGrant-authorized cross-namespace leg is carried onto the ServiceWaypoint slice"
    );
    assert!(
        slice
            .http_routes
            .authorized_cross_namespace_targets
            .iter()
            .any(|target| target.namespace == PAYMENTS_NAMESPACE && target.name == "billing"),
        "the slice carries explicit cross-namespace target authorization for payments/billing"
    );
    assert!(
        !slice
            .http_routes
            .cross_namespace_destination_workloads
            .is_empty(),
        "the cross-namespace leg's workload is marked as grant-only destination evidence"
    );

    let granted_prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime)
        .expect("ReferenceGrant-authorized cross-namespace route materializes");
    assert!(
        granted_prepared
            .proxies
            .iter()
            .any(|proxy| proxy.id.contains("ratings-to-billing")),
        "the authorized cross-namespace route is materialized on the ServiceWaypoint"
    );
    assert_eq!(
        backing_addresses(&granted_prepared),
        baseline_relay,
        "inbound_relay_destinations never widens to a cross-namespace split leg"
    );
    assert!(
        !backing_addresses(&granted_prepared)
            .iter()
            .any(|address| address.contains(BILLING_IP))
    );
    let granted_mesh = granted_prepared.mesh.as_deref().expect("mesh block");
    assert!(
        !granted_mesh.workloads.iter().any(|workload| workload
            .addresses
            .iter()
            .any(|address| address == BILLING_IP)),
        "the cross-namespace leg's workload is split off the ordinary routing view"
    );
    assert!(
        granted_mesh
            .service_waypoint_l7_bindings
            .iter()
            .all(|binding| binding.target.namespace != PAYMENTS_NAMESPACE),
        "the L7 target set is the bound Services only"
    );

    // Stripping the cross-namespace authorization metadata leaves the
    // cross-namespace route refused fail-closed at binding without widening
    // the relay inventory or L7 target set.
    let mut forged = slice.clone();
    forged
        .http_routes
        .authorized_cross_namespace_targets
        .clear();
    forged
        .http_routes
        .cross_namespace_destination_workloads
        .clear();
    forged
        .http_routes
        .cross_namespace_destination_policies
        .clear();
    forged
        .http_routes
        .cross_namespace_destination_request_authentications
        .clear();
    let prepared = prepare_gateway_config_from_mesh_slice(&forged, &runtime)
        .expect("the data plane refuses the route, not the slice");
    assert_eq!(
        backing_addresses(&prepared),
        baseline_relay,
        "inbound_relay_destinations never widens to a split leg"
    );
    assert!(
        !backing_addresses(&prepared)
            .iter()
            .any(|address| address.contains(BILLING_IP))
    );
    assert!(
        !prepared
            .proxies
            .iter()
            .any(|proxy| proxy.id.contains("ratings-to-billing")),
        "an unauthorized cross-namespace route is refused on the ServiceWaypoint"
    );
    let mesh = prepared.mesh.as_deref().expect("mesh block");
    assert!(
        mesh.service_waypoint_l7_bindings
            .iter()
            .all(|binding| binding.target.namespace != PAYMENTS_NAMESPACE),
        "the L7 target set is the bound Services only"
    );
}

#[test]
fn service_waypoint_rejects_cross_namespace_destination_workloads_at_decode() {
    use ferrum_edge::modes::mesh::slice::MeshHttpRouteDestinationWorkload;

    let runtime = service_waypoint_runtime();
    let config = cp_config(Some(binding("service")), &default_virtual_services());
    let mut slice = served_slice(&config, &runtime.mesh_slice_request());
    let tenant_workload = slice
        .workloads
        .iter()
        .find(|workload| workload.namespace == TENANT_NAMESPACE)
        .expect("bound tenant workload")
        .clone();
    slice
        .http_routes
        .cross_namespace_destination_workloads
        .push(MeshHttpRouteDestinationWorkload {
            namespace: tenant_workload.namespace,
            spiffe_id: tenant_workload.spiffe_id.as_str().to_string(),
            service_name: String::new(),
            service_namespace: String::new(),
        });
    assert!(
        prepare_gateway_config_from_mesh_slice(&slice, &runtime).is_err(),
        "ServiceWaypoint rejects #7499 destination-workload markers before they can strip bound backends"
    );
}

#[test]
fn service_waypoint_projection_and_attachments_agree_across_distinct_bindings_for_one_proxy() {
    use ferrum_edge::modes::mesh::config::MeshVirtualServiceHttpRoutes;

    let mut config = cp_config(
        Some(binding("service")),
        &[(
            WAYPOINT_NAMESPACE,
            vec![virtual_service(
                "orders-from-waypoint",
                WAYPOINT_NAMESPACE,
                direct_spec(
                    &host("orders", TENANT_NAMESPACE),
                    &host("reviews", WAYPOINT_NAMESPACE),
                    Some(&[".", TENANT_NAMESPACE]),
                ),
            )],
        )],
    );
    let mesh = config.mesh.as_mut().expect("mesh block");
    let primary = mesh
        .virtual_service_http_routes
        .iter()
        .find(|entry| entry.name == "orders-from-waypoint")
        .expect("translated binding")
        .clone();
    // A second binding in the waypoint namespace referencing the same proxy ID
    // but exported only to the waypoint namespace must not veto the qualifying
    // binding or strip its ServiceWaypoint attachment.
    mesh.virtual_service_http_routes
        .push(MeshVirtualServiceHttpRoutes {
            namespace: primary.namespace.clone(),
            name: "orders-from-waypoint-secondary".to_string(),
            export_to: vec![".".to_string()],
            proxy_ids: primary.proxy_ids.clone(),
            authorized_cross_namespace_targets: Vec::new(),
        });
    let slice = served_slice(&config, &service_waypoint_runtime().mesh_slice_request());
    assert!(
        carried_route_ids(&slice)
            .iter()
            .any(|id| id.contains("orders-from-waypoint")),
        "qualifying binding projects the route without being vetoed by a sibling binding"
    );
    assert!(
        slice
            .http_routes
            .service_waypoint_attachments
            .iter()
            .any(|a| {
                a.service_namespace == TENANT_NAMESPACE
                    && a.service_name == "orders"
                    && a.proxy_id.contains("orders-from-waypoint")
            }),
        "attachment construction uses the same qualifying binding selection"
    );
}

// ── Data-plane materialization ─────────────────────────────────────────────

fn prepared_service_waypoint(runtime: &MeshRuntimeConfig) -> (MeshSlice, GatewayConfig) {
    let config = cp_config(Some(binding("service")), &default_virtual_services());
    let slice = served_slice(&config, &runtime.mesh_slice_request());
    let prepared =
        prepare_gateway_config_from_mesh_slice(&slice, runtime).expect("slice materializes");
    (slice, prepared)
}

#[test]
fn data_plane_materializes_bound_service_l7_upstreams_and_default_routes() {
    let runtime = service_waypoint_runtime();
    let (slice, prepared) = prepared_service_waypoint(&runtime);

    for (namespace, service, address) in [
        (WAYPOINT_NAMESPACE, "reviews", REVIEWS_IP),
        (WAYPOINT_NAMESPACE, "ratings", RATINGS_IP),
        (TENANT_NAMESPACE, "orders", ORDERS_IP),
    ] {
        let upstream_id = service_waypoint_l7_upstream_id(namespace, service, 8080);
        let upstream = prepared
            .upstreams
            .iter()
            .find(|upstream| upstream.namespace == namespace && upstream.id == upstream_id)
            .unwrap_or_else(|| panic!("{upstream_id} materializes"));
        assert_eq!(upstream.targets.len(), 1);
        assert_eq!(upstream.targets[0].host, address);
        assert_eq!(upstream.targets[0].port, 8080);
        assert_eq!(
            upstream.name.as_deref(),
            Some(host(service, namespace).as_str()),
            "named by the Service FQDN so DestinationRules apply"
        );
        let route_id = service_waypoint_l7_route_id(namespace, service, 8080);
        let route = prepared
            .proxies
            .iter()
            .find(|proxy| proxy.namespace == namespace && proxy.id == route_id)
            .unwrap_or_else(|| panic!("{route_id} materializes"));
        assert_eq!(route.upstream_id.as_deref(), Some(upstream_id.as_str()));
        assert!(route.hosts.contains(&host(service, namespace)));
        assert!(is_service_waypoint_l7_route_id(&route.id));
    }
    // An unbound Service gets nothing.
    assert!(
        !prepared
            .proxies
            .iter()
            .any(|proxy| proxy.id
                == service_waypoint_l7_route_id(WAYPOINT_NAMESPACE, "details", 8080))
    );

    // The carried routes survive and their split is rebound onto the bound
    // Services' workloads, never their DNS names.
    for id in carried_route_ids(&slice) {
        assert!(
            prepared.proxies.iter().any(|proxy| proxy.id == id),
            "carried route {id} materializes"
        );
    }
    let split = prepared
        .upstreams
        .iter()
        .find(|upstream| upstream.id.starts_with("istio-vs-upstream-"))
        .expect("the split upstream materializes");
    let mut split_hosts: Vec<&str> = split
        .targets
        .iter()
        .map(|target| target.host.as_str())
        .collect();
    split_hosts.sort_unstable();
    assert_eq!(split_hosts, vec![REVIEWS_IP, RATINGS_IP]);

    // No identity source: the explicit development posture keeps the
    // plaintext target shape (no mesh transport tag).
    let reviews = prepared
        .upstreams
        .iter()
        .find(|upstream| {
            upstream.id == service_waypoint_l7_upstream_id(WAYPOINT_NAMESPACE, "reviews", 8080)
        })
        .expect("reviews upstream");
    assert!(!reviews.targets[0].tags.contains_key("mesh.hbone"));
}

#[test]
fn identity_backed_service_waypoint_dials_backing_workloads_over_hbone() {
    let mut runtime = service_waypoint_runtime();
    runtime.workload_svid_cert_path = Some("/var/run/ferrum/svid.pem".to_string());
    runtime.workload_svid_key_path = Some("/var/run/ferrum/svid-key.pem".to_string());
    runtime.workload_svid_trust_bundle_path = Some("/var/run/ferrum/bundle.pem".to_string());
    let (_, prepared) = prepared_service_waypoint(&runtime);
    let reviews = prepared
        .upstreams
        .iter()
        .find(|upstream| {
            upstream.id == service_waypoint_l7_upstream_id(WAYPOINT_NAMESPACE, "reviews", 8080)
        })
        .expect("reviews upstream");
    let target = &reviews.targets[0];
    assert_eq!(
        target.tags.get("mesh.hbone").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        target.tags.get("mesh.spiffe_id").map(String::as_str),
        Some("spiffe://cluster.local/ns/default/sa/reviews"),
        "the backing workload identity is pinned"
    );
    assert_eq!(target.service_port_policy_key, Some(8080));
}

#[test]
fn identity_backed_service_waypoint_dials_sidecar_backends_over_svid_mtls() {
    use ferrum_edge::modes::mesh::config::WorkloadMeshTransport;

    let mut runtime = service_waypoint_runtime();
    runtime.workload_svid_cert_path = Some("/var/run/ferrum/svid.pem".to_string());
    runtime.workload_svid_key_path = Some("/var/run/ferrum/svid-key.pem".to_string());
    runtime.workload_svid_trust_bundle_path = Some("/var/run/ferrum/bundle.pem".to_string());
    let mut config = cp_config(Some(binding("service")), &default_virtual_services());
    for workload in &mut config.mesh.as_mut().expect("mesh block").workloads {
        if workload.service_name == "reviews" {
            workload.mesh_transport = Some(WorkloadMeshTransport::SidecarMtls);
        }
    }
    let slice = served_slice(&config, &runtime.mesh_slice_request());
    let prepared =
        prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice materializes");
    let upstream = |service: &str| {
        prepared
            .upstreams
            .iter()
            .find(|upstream| {
                upstream.id == service_waypoint_l7_upstream_id(WAYPOINT_NAMESPACE, service, 8080)
            })
            .unwrap_or_else(|| panic!("{service} upstream"))
            .clone()
    };
    let reviews = upstream("reviews");
    let target = &reviews.targets[0];
    assert_eq!(
        target.tags.get("mesh.mtls").map(String::as_str),
        Some("true")
    );
    assert!(
        !target.tags.contains_key("mesh.hbone"),
        "a Sidecar backend never gets an HBONE dial it cannot terminate"
    );
    assert_eq!(
        target
            .tags
            .get("mesh.mtls_authority_host")
            .map(String::as_str),
        Some("reviews.default.svc"),
        "the destination Sidecar routes the Service authority onto its inbound table"
    );
    assert_eq!(
        target
            .tags
            .get("mesh.mtls_authority_port")
            .map(String::as_str),
        Some("8080")
    );
    assert_eq!(
        target.tags.get("mesh.spiffe_id").map(String::as_str),
        Some("spiffe://cluster.local/ns/default/sa/reviews")
    );
    // An unmarked workload keeps the HBONE default.
    let ratings = upstream("ratings");
    assert_eq!(
        ratings.targets[0]
            .tags
            .get("mesh.hbone")
            .map(String::as_str),
        Some("true")
    );
    assert!(!ratings.targets[0].tags.contains_key("mesh.mtls"));
}

#[test]
fn router_builds_the_target_index_and_per_bound_service_partitions() {
    let runtime = service_waypoint_runtime();
    let (slice, prepared) = prepared_service_waypoint(&runtime);
    let router = RouterCache::new(&prepared, 1024);
    let routes = router.service_waypoint_l7_routes();
    let reviews = ServiceWaypointL7Target {
        namespace: WAYPOINT_NAMESPACE.to_string(),
        service: "reviews".to_string(),
        service_port: 8080,
    };
    let orders = ServiceWaypointL7Target {
        namespace: TENANT_NAMESPACE.to_string(),
        service: "orders".to_string(),
        service_port: 8080,
    };

    let index = routes.index();
    assert!(index.contains(&reviews));
    assert!(index.contains(&orders));
    assert_eq!(
        index.classify_authority(&host("reviews", WAYPOINT_NAMESPACE), 8080),
        ServiceWaypointConnectMode::TerminateL7(Arc::new(reviews.clone()))
    );
    assert_eq!(
        index.classify_authority("Reviews.Default.svc.cluster.local.", 8080),
        ServiceWaypointConnectMode::TerminateL7(Arc::new(reviews.clone())),
        "Service hosts compare case-insensitively without a trailing dot"
    );
    assert_eq!(
        index.classify_authority(REVIEWS_IP, 8080),
        ServiceWaypointConnectMode::TerminateL7(Arc::new(reviews.clone())),
        "a backing pod authority maps to its bound Service"
    );
    assert_eq!(
        index.classify_authority(REVIEWS_IP, 9090),
        ServiceWaypointConnectMode::NotL7Target
    );
    for unbound in [
        host("details", WAYPOINT_NAMESPACE),
        DETAILS_IP.to_string(),
        BILLING_IP.to_string(),
        "127.0.0.1".to_string(),
    ] {
        assert_eq!(
            index.classify_authority(&unbound, 8080),
            ServiceWaypointConnectMode::NotL7Target,
            "{unbound} is not an L7 target of this waypoint"
        );
    }

    let partition = routes.partition(&reviews).expect("reviews partition");
    assert_eq!(
        partition
            .default_route
            .as_ref()
            .expect("reviews default route")
            .id,
        service_waypoint_l7_route_id(WAYPOINT_NAMESPACE, "reviews", 8080)
    );
    let carried: Vec<&str> = partition
        .carried_routes
        .iter()
        .map(|route| route.id.as_str())
        .collect();
    assert!(
        carried.iter().all(|id| carried_route_ids(&slice)
            .iter()
            .any(|carried_id| carried_id.as_str() == *id)),
        "only carried routes are in the partition"
    );
    assert!(
        carried.iter().any(|id| id.contains("reviews-split")),
        "the split route on reviews is bound to reviews: {carried:?}"
    );
    assert!(partition.admits_host("reviews"));
    assert!(partition.admits_host(&host("reviews", WAYPOINT_NAMESPACE)));
    assert!(
        !partition.admits_host(&host("ratings", WAYPOINT_NAMESPACE)),
        "another bound Service's host is a mismatch, never a route to it"
    );
    assert!(!partition.admits_host("attacker.example.com"));

    let orders_partition = routes.partition(&orders).expect("orders partition");
    assert!(
        orders_partition
            .carried_routes
            .iter()
            .any(|route| route.id.contains("orders-api"))
    );
    assert!(
        orders_partition
            .carried_routes
            .iter()
            .all(|route| route.namespace == TENANT_NAMESPACE),
        "a partition holds only routes of its Service's own namespace"
    );

    let summary = routes.service_summary(WAYPOINT_NAMESPACE, "reviews");
    assert_eq!(summary.l7_http_ports, vec![8080]);
    assert_eq!(
        summary.virtual_service_route_count,
        partition.carried_routes.len()
    );
    let unbound = routes.service_summary(WAYPOINT_NAMESPACE, "details");
    assert!(unbound.l7_http_ports.is_empty());
    assert_eq!(unbound.virtual_service_route_count, 0);
}

#[test]
fn target_index_refuses_an_ambiguous_backing_endpoint() {
    let address: IpAddr = "10.0.0.50".parse().expect("ip");
    let binding_for = |service: &str| ServiceWaypointL7Binding {
        target: ServiceWaypointL7Target {
            namespace: WAYPOINT_NAMESPACE.to_string(),
            service: service.to_string(),
            service_port: 8080,
        },
        route_id: Some(service_waypoint_l7_route_id(
            WAYPOINT_NAMESPACE,
            service,
            8080,
        )),
        upstream_id: Some(service_waypoint_l7_upstream_id(
            WAYPOINT_NAMESPACE,
            service,
            8080,
        )),
        hosts: vec![host(service, WAYPOINT_NAMESPACE)],
        service_addresses: Vec::new(),
        backing_endpoints: vec![(address, 8080)],
        backing_host_endpoints: Vec::new(),
    };
    let index = ServiceWaypointL7TargetIndex::from_bindings(&[
        binding_for("frontend"),
        binding_for("backend"),
    ]);
    assert_eq!(
        index.classify_authority("10.0.0.50", 8080),
        ServiceWaypointConnectMode::Ambiguous,
        "one pod address:port owned by two bound Services is never guessed"
    );
    assert_eq!(
        index.classify_authority("[::ffff:10.0.0.50]", 8080),
        ServiceWaypointConnectMode::Ambiguous,
        "mapped IPv6 canonicalizes to the same endpoint"
    );
    assert_eq!(
        index.classify_authority(&host("frontend", WAYPOINT_NAMESPACE), 8080),
        ServiceWaypointConnectMode::TerminateL7(Arc::new(ServiceWaypointL7Target {
            namespace: WAYPOINT_NAMESPACE.to_string(),
            service: "frontend".to_string(),
            service_port: 8080,
        })),
        "the Service host still names exactly one Service"
    );
}

#[test]
fn target_index_classifies_hostname_backed_endpoints_and_handles_http_tcp_ambiguity() {
    let target_a = ServiceWaypointL7Target {
        namespace: WAYPOINT_NAMESPACE.to_string(),
        service: "vm-http".to_string(),
        service_port: 8080,
    };
    let target_b = ServiceWaypointL7Target {
        namespace: WAYPOINT_NAMESPACE.to_string(),
        service: "vm-http-other".to_string(),
        service_port: 8080,
    };
    let binding_a = ServiceWaypointL7Binding {
        target: target_a.clone(),
        route_id: Some(service_waypoint_l7_route_id(
            WAYPOINT_NAMESPACE,
            "vm-http",
            8080,
        )),
        upstream_id: Some(service_waypoint_l7_upstream_id(
            WAYPOINT_NAMESPACE,
            "vm-http",
            8080,
        )),
        hosts: vec![host("vm-http", WAYPOINT_NAMESPACE)],
        service_addresses: Vec::new(),
        backing_endpoints: Vec::new(),
        backing_host_endpoints: vec![
            ("vm-only-http.internal".to_string(), 8080),
            ("vm-shared-http.internal".to_string(), 8080),
            ("vm-mixed.internal".to_string(), 8080),
        ],
    };
    let binding_b = ServiceWaypointL7Binding {
        target: target_b,
        route_id: Some(service_waypoint_l7_route_id(
            WAYPOINT_NAMESPACE,
            "vm-http-other",
            8080,
        )),
        upstream_id: Some(service_waypoint_l7_upstream_id(
            WAYPOINT_NAMESPACE,
            "vm-http-other",
            8080,
        )),
        hosts: vec![
            host("vm-http-other", WAYPOINT_NAMESPACE),
            "alias-collides-tcp.internal".to_string(),
        ],
        service_addresses: Vec::new(),
        backing_endpoints: Vec::new(),
        backing_host_endpoints: vec![
            ("vm-shared-http.internal".to_string(), 8080),
            (host("vm-http", WAYPOINT_NAMESPACE), 8080),
        ],
    };
    let index = ServiceWaypointL7TargetIndex::from_bindings_with_inventory(
        &[binding_a, binding_b],
        &[],
        &[
            ("vm-mixed.internal".to_string(), 8080),
            ("vm-only-tcp.internal".to_string(), 9090),
            ("alias-collides-tcp.internal".to_string(), 8080),
        ],
    );
    assert_eq!(
        index.classify_authority("VM-ONLY-HTTP.INTERNAL.", 8080),
        ServiceWaypointConnectMode::TerminateL7(Arc::new(target_a)),
        "declared WorkloadEntry HTTP hostname must terminate at L7 case-insensitively"
    );
    assert_eq!(
        index.classify_authority("vm-shared-http.internal", 8080),
        ServiceWaypointConnectMode::Ambiguous,
        "hostname shared by two bound HTTP Services must be refused as Ambiguous"
    );
    assert_eq!(
        index.classify_authority(&host("vm-http", WAYPOINT_NAMESPACE), 8080),
        ServiceWaypointConnectMode::Ambiguous,
        "Service alias that also names another Service's backing host must be refused as Ambiguous"
    );
    assert_eq!(
        index.classify_authority("alias-collides-tcp.internal", 8080),
        ServiceWaypointConnectMode::Ambiguous,
        "Service alias that also names a TCP backing endpoint must be refused as Ambiguous"
    );
    assert_eq!(
        index.classify_authority("vm-mixed.internal", 8080),
        ServiceWaypointConnectMode::Ambiguous,
        "hostname shared by bound HTTP and TCP Services must be refused as Ambiguous"
    );
    assert_eq!(
        index.classify_authority("vm-only-tcp.internal", 9090),
        ServiceWaypointConnectMode::NotL7Target,
        "unambiguous TCP hostname stays on the L4 relay"
    );

    // End-to-end materialization: a backendless TCP Service whose ClusterIP or
    // host alias collides with a bound HTTP Service's backing endpoint at the
    // TCP Service's declared port must turn that authority into Ambiguous.
    let runtime = service_waypoint_runtime();
    let (mut slice, _) = prepared_service_waypoint(&runtime);
    let http_ip: IpAddr = "10.99.0.10".parse().expect("ip");
    let tcp_only_ip: IpAddr = "10.99.0.20".parse().expect("ip");
    let mut tcp_svc = slice
        .services
        .iter()
        .find(|s| s.name == "reviews")
        .expect("reviews service")
        .clone();
    tcp_svc.name = "tcp-shadow".to_string();
    tcp_svc.cluster_ips = vec![http_ip.to_string(), tcp_only_ip.to_string()];
    tcp_svc.ports = vec![ferrum_edge::modes::mesh::config::ServicePort {
        name: Some("tcp".to_string()),
        port: 8080,
        target_port: Some(ferrum_edge::modes::mesh::config::ServiceTargetPort::Number(
            8080,
        )),
        protocol: ferrum_edge::modes::mesh::config::AppProtocol::Tcp,
    }];
    tcp_svc.workloads.clear();
    slice.services.push(tcp_svc);
    slice.service_waypoint_bound_services.push(
        ferrum_edge::modes::mesh::config::MeshWaypointServiceRef {
            namespace: WAYPOINT_NAMESPACE.to_string(),
            name: "tcp-shadow".to_string(),
        },
    );
    if let Some(wl) = slice
        .workloads
        .iter_mut()
        .find(|w| w.service_name == "reviews")
    {
        wl.addresses.push(http_ip.to_string());
        wl.addresses.push(host("tcp-shadow", WAYPOINT_NAMESPACE));
    }
    let prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime)
        .expect("slice with backendless colliding TCP Service materializes");
    let routes =
        ferrum_edge::modes::mesh::service_waypoint_l7::ServiceWaypointL7Routes::build(&prepared);
    assert_eq!(
        routes
            .index()
            .classify_authority(&http_ip.to_string(), 8080),
        ServiceWaypointConnectMode::Ambiguous,
        "backendless TCP Service ClusterIP colliding with HTTP backing endpoint must be Ambiguous"
    );
    assert_eq!(
        routes
            .index()
            .classify_authority(&host("tcp-shadow", WAYPOINT_NAMESPACE), 8080),
        ServiceWaypointConnectMode::Ambiguous,
        "backendless TCP Service alias colliding with HTTP backing hostname must be Ambiguous"
    );
    assert_eq!(
        routes
            .index()
            .classify_authority(&tcp_only_ip.to_string(), 8080),
        ServiceWaypointConnectMode::NotL7Target,
        "unambiguous TCP Service ClusterIP stays on L4 relay"
    );
}

#[test]
fn data_plane_refuses_routes_without_this_waypoints_binding_evidence() {
    let runtime = service_waypoint_runtime();
    let (slice, _) = prepared_service_waypoint(&runtime);

    let mut no_evidence = slice.clone();
    no_evidence.service_waypoint_bound_services.clear();
    prepare_gateway_config_from_mesh_slice(&no_evidence, &runtime)
        .expect_err("carried routes without bound-Service evidence refuse the slice");

    let mut other_waypoint = runtime.clone();
    other_waypoint.waypoint_name = Some("other-waypoint".to_string());
    prepare_gateway_config_from_mesh_slice(&slice, &other_waypoint)
        .expect_err("routes built for another waypoint identity refuse the slice");

    // A carried route in a namespace that is neither the waypoint's nor a
    // bound Service's is refused.
    let mut foreign = slice.clone();
    let route = foreign
        .http_routes
        .proxies
        .first_mut()
        .expect("a carried route");
    route["namespace"] = json!(EVIL_NAMESPACE);
    prepare_gateway_config_from_mesh_slice(&foreign, &runtime)
        .expect_err("a carried route outside the bound namespaces refuses the slice");

    // Without routes, the same runtime materializes the L7 surface only.
    let mut routeless = slice;
    routeless.http_routes = Default::default();
    let prepared = prepare_gateway_config_from_mesh_slice(&routeless, &runtime)
        .expect("a routeless slice materializes");
    assert!(
        prepared
            .proxies
            .iter()
            .any(|proxy| is_service_waypoint_l7_route_id(&proxy.id))
    );
}

// ── `mesh_route_admitted_for_direction` on every direct inbound listener ──

fn routed_proxy_id(
    prepared: &GatewayConfig,
    host: &str,
    path: &str,
    direction: Option<MeshTrafficDirection>,
) -> Option<String> {
    let cache = RouterCache::new(prepared, 1024);
    match cache.resolve_mesh_scoped_route_for_test(
        Some(host),
        path,
        None,
        false,
        MeshRouteScope {
            direction,
            authority_port: Some(8080),
            ..MeshRouteScope::default()
        },
    ) {
        MeshScopedResolution::Routed(route) => Some(route.route_match().proxy.id.clone()),
        MeshScopedResolution::NotFound | MeshScopedResolution::Refused => None,
    }
}

#[test]
fn carried_and_default_l7_routes_are_never_served_on_a_direct_inbound_listener() {
    let runtime = service_waypoint_runtime();
    let (_, prepared) = prepared_service_waypoint(&runtime);
    assert!(
        prepared
            .proxies
            .iter()
            .any(|proxy| proxy.id.starts_with("istio-vs-")),
        "fixture: the ServiceWaypoint holds carried routes"
    );
    for (route_host, path) in [
        (host("reviews", WAYPOINT_NAMESPACE), "/"),
        (host("reviews", WAYPOINT_NAMESPACE), "/api"),
        ("reviews".to_string(), "/"),
        (host("orders", TENANT_NAMESPACE), "/api/orders"),
    ] {
        assert_eq!(
            routed_proxy_id(
                &prepared,
                &route_host,
                path,
                Some(MeshTrafficDirection::Inbound)
            ),
            None,
            "a direct request on the ServiceWaypoint :15008 listener for {route_host}{path} \
             reaches neither a carried istio-vs route nor a default L7 route"
        );
        // The default L7 routes are not in the shared tiers on any listener.
        let unscoped = routed_proxy_id(&prepared, &route_host, path, None);
        assert!(
            unscoped
                .as_deref()
                .is_none_or(|id| !is_service_waypoint_l7_route_id(id)),
            "the default L7 route is reachable only through its partition: {unscoped:?}"
        );
    }

    // The NodeWaypoint and Sidecar inbound listeners keep refusing carried
    // routes too.
    let config = cp_config(Some(binding("service")), &default_virtual_services());
    for topology in [MeshTopology::NodeWaypoint, MeshTopology::Sidecar] {
        let runtime = runtime_for_topology(topology);
        let slice = MeshSlice::from_gateway_config(&config, runtime.mesh_slice_request());
        let prepared =
            prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice materializes");
        let routed = routed_proxy_id(
            &prepared,
            &host("reviews", WAYPOINT_NAMESPACE),
            "/",
            Some(MeshTrafficDirection::Inbound),
        );
        assert!(
            routed
                .as_deref()
                .is_none_or(|id| !id.starts_with("istio-vs-")),
            "{topology:?} inbound serves no carried route: {routed:?}"
        );
    }
}

#[test]
fn service_waypoint_carries_no_node_waypoint_capture_inventory() {
    let request = service_waypoint_runtime().mesh_slice_request();
    let slice = served_slice(
        &cp_config(Some(binding("service")), &default_virtual_services()),
        &request,
    );
    assert!(slice.node_waypoint_capture_destinations.is_empty());
    assert!(!slice.http_routes.is_empty());
}

// ── Review round 1 (#7541) ─────────────────────────────────────────────────

fn istio_object(kind: &str, name: &str, namespace: &str, spec: serde_json::Value) -> K8sObject {
    let mut object = virtual_service(name, namespace, spec);
    object.kind = kind.to_string();
    object
}

/// F1: the same carried id in two bound namespaces is two resources, never a
/// collision that refuses a shared waypoint's whole slice; the same id twice
/// in one namespace is malformed and still refuses it.
#[test]
fn one_route_id_in_two_bound_namespaces_is_not_a_collision() {
    let runtime = service_waypoint_runtime();
    let (slice, _) = prepared_service_waypoint(&runtime);
    let in_waypoint_namespace = |value: &serde_json::Value| {
        value.get("namespace").and_then(serde_json::Value::as_str) == Some(WAYPOINT_NAMESPACE)
    };
    let mut shared = slice.clone();
    let copy = |values: &[serde_json::Value]| -> Vec<serde_json::Value> {
        values
            .iter()
            .filter(|value| in_waypoint_namespace(value))
            .map(|value| {
                let mut value = value.clone();
                value["namespace"] = json!(TENANT_NAMESPACE);
                value
            })
            .collect()
    };
    let proxies = copy(&slice.http_routes.proxies);
    let upstreams = copy(&slice.http_routes.upstreams);
    let plugins = copy(&slice.http_routes.plugin_configs);
    assert!(!proxies.is_empty(), "fixture: a waypoint-namespace route");
    shared.http_routes.proxies.extend(proxies);
    shared.http_routes.upstreams.extend(upstreams);
    shared.http_routes.plugin_configs.extend(plugins);
    prepare_gateway_config_from_mesh_slice(&shared, &runtime)
        .expect("one id in two bound namespaces is two routes, not a collision");

    let mut duplicated = slice.clone();
    let first = duplicated.http_routes.proxies[0].clone();
    duplicated.http_routes.proxies.push(first);
    prepare_gateway_config_from_mesh_slice(&duplicated, &runtime)
        .expect_err("one id twice in one namespace refuses the slice");
}

/// F2: an external destination's DestinationRule and ServiceEntry survive
/// waypoint narrowing, so the data plane refuses a direct external backend
/// whose rule originates TLS (and can originate it on a split leg).
#[test]
fn waypoint_narrowing_keeps_policy_for_external_route_destinations() {
    let mut namespaces = default_virtual_services();
    namespaces[0].1.push(virtual_service(
        "reviews-external",
        WAYPOINT_NAMESPACE,
        direct_spec(
            &host("reviews", WAYPOINT_NAMESPACE),
            "api.example.com",
            None,
        ),
    ));
    namespaces[0].1.push(istio_object(
        "DestinationRule",
        "api-tls",
        WAYPOINT_NAMESPACE,
        json!({"host": "api.example.com", "trafficPolicy": {"tls": {"mode": "SIMPLE"}}}),
    ));
    namespaces[0].1.push(istio_object(
        "ServiceEntry",
        "api",
        WAYPOINT_NAMESPACE,
        json!({
            "hosts": ["api.example.com"],
            "location": "MESH_EXTERNAL",
            "ports": [{"number": 8080, "name": "http", "protocol": "HTTP"}],
            "resolution": "DNS"
        }),
    ));
    let config = cp_config(Some(binding("service")), &namespaces);
    let runtime = service_waypoint_runtime();
    let slice = served_slice(&config, &runtime.mesh_slice_request());
    assert!(
        carried_route_ids(&slice)
            .iter()
            .any(|id| id.contains("reviews-external")),
        "fixture: the external route is projected"
    );
    assert!(
        slice
            .destination_rules
            .iter()
            .any(|rule| rule.host == "api.example.com"),
        "the external destination's DestinationRule survives narrowing"
    );
    assert!(
        slice
            .service_entries
            .iter()
            .any(|entry| entry.hosts.iter().any(|host| host == "api.example.com")),
        "the external destination's ServiceEntry survives narrowing"
    );
    let prepared =
        prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice materializes");
    assert!(
        !prepared
            .proxies
            .iter()
            .any(|proxy| proxy.id.contains("reviews-external")),
        "a direct external backend whose DestinationRule originates TLS is refused"
    );
    assert!(
        prepared
            .proxies
            .iter()
            .any(|proxy| proxy.id.contains("reviews-split")),
        "the rest of the slice keeps serving"
    );
}

/// An exported external ServiceEntry and its service-owner DestinationRule in
/// a third namespace with NO bound Service must survive CP filtering, slice
/// admission and waypoint narrowing so the data plane enforces its TLS policy
/// (refusing a plaintext direct external backend).
#[test]
fn exported_external_owner_outside_bound_namespaces_keeps_tls_policy() {
    const EXTERNAL_NS: &str = "external-owner";
    let mut namespaces = default_virtual_services();
    namespaces[0].1.push(virtual_service(
        "reviews-ext-third-ns",
        WAYPOINT_NAMESPACE,
        direct_spec(
            &host("reviews", WAYPOINT_NAMESPACE),
            "third.external.example.com",
            None,
        ),
    ));
    namespaces.push((
        EXTERNAL_NS,
        vec![
            istio_object(
                "ServiceEntry",
                "third-external",
                EXTERNAL_NS,
                json!({
                    "exportTo": ["*"],
                    "hosts": ["third.external.example.com"],
                    "location": "MESH_EXTERNAL",
                    "ports": [{"number": 8080, "name": "http", "protocol": "HTTP"}],
                    "resolution": "DNS"
                }),
            ),
            istio_object(
                "DestinationRule",
                "third-external-tls",
                EXTERNAL_NS,
                json!({
                    "exportTo": ["*"],
                    "host": "third.external.example.com",
                    "trafficPolicy": {"tls": {"mode": "SIMPLE"}}
                }),
            ),
            // Unreferenced ServiceEntry + DestinationRule in the same third
            // namespace must still be dropped by waypoint narrowing.
            istio_object(
                "ServiceEntry",
                "unused-external",
                EXTERNAL_NS,
                json!({
                    "exportTo": ["*"],
                    "hosts": ["unused.external.example.com"],
                    "location": "MESH_EXTERNAL",
                    "ports": [{"number": 8080, "name": "http", "protocol": "HTTP"}],
                    "resolution": "DNS"
                }),
            ),
            istio_object(
                "DestinationRule",
                "unused-external-tls",
                EXTERNAL_NS,
                json!({
                    "exportTo": ["*"],
                    "host": "unused.external.example.com",
                    "trafficPolicy": {"tls": {"mode": "SIMPLE"}}
                }),
            ),
        ],
    ));
    let config = cp_config(Some(binding("service")), &namespaces);
    let runtime = service_waypoint_runtime();
    let slice = served_slice(&config, &runtime.mesh_slice_request());
    assert!(
        carried_route_ids(&slice)
            .iter()
            .any(|id| id.contains("reviews-ext-third-ns")),
        "fixture: external route is projected"
    );
    assert!(
        slice
            .destination_rules
            .iter()
            .any(|rule| rule.namespace == EXTERNAL_NS && rule.host == "third.external.example.com"),
        "exported external owner's DestinationRule survives CP filter, admission and narrowing"
    );
    assert!(
        !slice
            .destination_rules
            .iter()
            .any(|rule| rule.host == "unused.external.example.com"),
        "unreferenced external DestinationRule is still narrowed out"
    );
    let prepared =
        prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice materializes");
    assert!(
        !prepared
            .proxies
            .iter()
            .any(|proxy| proxy.id.contains("reviews-ext-third-ns")),
        "direct external backend with SIMPLE TLS rule from external owner namespace is refused"
    );
    assert!(
        prepared
            .proxies
            .iter()
            .any(|proxy| proxy.id.contains("reviews-split")),
        "unrelated routes keep serving"
    );
}

/// Review round 2 F3: a service-tier WILDCARD DestinationRule that proves its
/// ownership only through a broader wildcard ServiceEntry survives admission
/// and narrowing for a DIRECT external backend, so the data plane refuses the
/// route instead of keeping a plaintext backend.
#[test]
fn wildcard_rule_for_a_direct_external_backend_survives_to_the_data_plane() {
    let mut namespaces = default_virtual_services();
    let mut partner_spec = direct_spec(
        &host("orders", TENANT_NAMESPACE),
        "api.partner.example.com",
        None,
    );
    partner_spec["http"][0]["match"][0]["uri"]["prefix"] = json!("/partner");
    namespaces[1].1.extend([
        virtual_service("orders-partner", TENANT_NAMESPACE, partner_spec),
        istio_object(
            "ServiceEntry",
            "example",
            TENANT_NAMESPACE,
            json!({
                "hosts": ["*.example.com"],
                "location": "MESH_EXTERNAL",
                "ports": [{"number": 8080, "name": "http", "protocol": "HTTP"}],
                "resolution": "NONE"
            }),
        ),
        istio_object(
            "DestinationRule",
            "partner-tls",
            TENANT_NAMESPACE,
            json!({"host": "*.partner.example.com", "trafficPolicy": {"tls": {"mode": "SIMPLE"}}}),
        ),
    ]);
    let config = cp_config(Some(binding("service")), &namespaces);
    let runtime = service_waypoint_runtime();
    let slice = served_slice(&config, &runtime.mesh_slice_request());
    assert!(
        carried_route_ids(&slice)
            .iter()
            .any(|id| id.contains("orders-partner")),
        "fixture: the direct external route is projected"
    );
    assert!(
        slice
            .destination_rules
            .iter()
            .any(|rule| rule.host == "*.partner.example.com"),
        "the wildcard rule naming the direct backend survives admission and narrowing"
    );
    let prepared =
        prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice materializes");
    assert!(
        !prepared
            .proxies
            .iter()
            .any(|proxy| proxy.id.contains("orders-partner")),
        "a direct external backend a wildcard DestinationRule names is refused"
    );
}

/// F3: a waypoint-namespace route exported to a bound tenant Service attaches
/// to that Service's partition when it reaches a same-namespace bound backend.
#[test]
fn exported_waypoint_route_attaches_to_the_tenant_service_partition() {
    let mut namespaces = default_virtual_services();
    namespaces[0].1.push(virtual_service(
        "orders-to-reviews",
        WAYPOINT_NAMESPACE,
        direct_spec(
            &host("orders", TENANT_NAMESPACE),
            &host("reviews", WAYPOINT_NAMESPACE),
            Some(&[".", TENANT_NAMESPACE]),
        ),
    ));
    let config = cp_config(Some(binding("service")), &namespaces);
    let runtime = service_waypoint_runtime();
    let slice = served_slice(&config, &runtime.mesh_slice_request());
    assert!(
        slice
            .http_routes
            .service_waypoint_attachments
            .iter()
            .any(|attachment| {
                attachment.proxy_id.contains("orders-to-reviews")
                    && attachment.service_namespace == TENANT_NAMESPACE
                    && attachment.service_name == "orders"
            }),
        "the control plane attaches the route to the tenant Service"
    );
    assert!(
        !slice
            .http_routes
            .service_waypoint_attachments
            .iter()
            .any(|attachment| {
                attachment.proxy_id.contains("orders-to-reviews")
                    && attachment.service_name != "orders"
            }),
        "only to the Service its hosts name"
    );
    let prepared =
        prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice materializes");
    let routes = RouterCache::new(&prepared, 1024).service_waypoint_l7_routes();
    let orders = ServiceWaypointL7Target {
        namespace: TENANT_NAMESPACE.to_string(),
        service: "orders".to_string(),
        service_port: 8080,
    };
    let partition = routes.partition(&orders).expect("orders partition");
    assert!(
        partition
            .carried_routes
            .iter()
            .any(|route| route.id.contains("orders-to-reviews")
                && route.namespace == WAYPOINT_NAMESPACE),
        "the exported waypoint route is in the tenant Service's partition"
    );
    assert!(
        routes
            .service_summary(TENANT_NAMESPACE, "orders")
            .virtual_service_route_count
            >= 2
    );
}

/// F4: a bound Service with no reachable HTTP port still owns its hosts, so
/// another bound Service's partition never admits them.
#[test]
fn partition_refuses_the_hosts_of_an_unreachable_bound_service() {
    let mut spec = direct_spec(
        &host("reviews", WAYPOINT_NAMESPACE),
        &host("reviews", WAYPOINT_NAMESPACE),
        None,
    );
    spec["hosts"] = json!([
        host("reviews", WAYPOINT_NAMESPACE),
        host("ratings", WAYPOINT_NAMESPACE)
    ]);
    let namespaces = vec![(
        WAYPOINT_NAMESPACE,
        vec![virtual_service("two-hosts", WAYPOINT_NAMESPACE, spec)],
    )];
    let mut config = cp_config(Some(binding("service")), &namespaces);
    // `ratings` stays bound but has no backing workload: no L7 route.
    config
        .mesh
        .as_mut()
        .expect("mesh block")
        .workloads
        .retain(|workload| workload.service_name != "ratings");
    let runtime = service_waypoint_runtime();
    let slice = served_slice(&config, &runtime.mesh_slice_request());
    let prepared =
        prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice materializes");
    let routes = RouterCache::new(&prepared, 1024).service_waypoint_l7_routes();
    let ratings = ServiceWaypointL7Target {
        namespace: WAYPOINT_NAMESPACE.to_string(),
        service: "ratings".to_string(),
        service_port: 8080,
    };
    assert!(
        routes
            .partition(&ratings)
            .expect("ratings keeps an unbacked L7 partition")
            .default_route
            .is_none(),
        "fixture: ratings has no default L7 route"
    );
    let reviews = ServiceWaypointL7Target {
        namespace: WAYPOINT_NAMESPACE.to_string(),
        service: "reviews".to_string(),
        service_port: 8080,
    };
    let partition = routes.partition(&reviews).expect("reviews partition");
    assert!(
        partition
            .carried_routes
            .iter()
            .any(|route| route.id.contains("two-hosts")),
        "fixture: the route is attached to reviews"
    );
    for ratings_host in [
        host("ratings", WAYPOINT_NAMESPACE),
        "ratings.default".to_string(),
    ] {
        assert!(
            !partition.admits_host(&ratings_host),
            "{ratings_host} belongs to another bound Service"
        );
    }
    assert!(partition.admits_host(&host("reviews", WAYPOINT_NAMESPACE)));
}

// ── `GET /service-waypoint/services` ───────────────────────────────────────

mod admin_endpoint {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use arc_swap::ArcSwap;
    use ferrum_edge::admin::{
        AdminState,
        jwt_auth::{JwtConfig, JwtManager},
        serve_admin_on_listener,
    };
    use ferrum_edge::config::{EnvConfig, OperatingMode};
    use ferrum_edge::dns::{DnsCache, DnsConfig};
    use ferrum_edge::modes::mesh::runtime::MeshRuntimeState;
    use ferrum_edge::modes::mesh::service_waypoint_l7::is_service_waypoint_l7_route_id;
    use ferrum_edge::proxy::ProxyState;
    use ferrum_edge::time_compat::UtcTimestamp;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde_json::{Value, json};

    use crate::scaffolding::port_registry::TestSocket;

    use super::{
        TENANT_NAMESPACE, WAYPOINT_NAMESPACE, prepared_service_waypoint, service_waypoint_runtime,
    };

    const ADMIN_JWT_SECRET: &str = "service-waypoint-l7-admin-test-secret-32b";
    const ADMIN_JWT_ISSUER: &str = "ferrum-edge-test";

    fn mint_admin_token() -> String {
        let now = UtcTimestamp::now();
        let claims = json!({
            "iss": ADMIN_JWT_ISSUER,
            "sub": "service-waypoint-operator",
            "iat": now.unix_timestamp(),
            "nbf": now.unix_timestamp(),
            "exp": (now.checked_add(::time::SignedDuration::seconds(1800)).unwrap()).unix_timestamp(),
            "jti": uuid::Uuid::new_v4().to_string(),
            "role": "admin",
        });
        encode(
            &Header::new(jsonwebtoken::Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(ADMIN_JWT_SECRET.as_bytes()).unwrap(),
        )
        .expect("encode admin JWT")
    }

    fn admin_state(proxy_state: ProxyState, mesh_runtime_state: MeshRuntimeState) -> AdminState {
        AdminState {
            db: None,
            jwt_manager: JwtManager::new(JwtConfig {
                secret: ADMIN_JWT_SECRET.to_string(),
                issuer: ADMIN_JWT_ISSUER.to_string(),
                audience: None,
                max_ttl_seconds: 3600,
                algorithm: jsonwebtoken::Algorithm::HS256,
            }),
            metrics_auth: Default::default(),
            cached_config: None,
            proxy_state: Some(proxy_state),
            mode: "mesh".to_string(),
            read_only: true,
            admin_audit_enabled: false,
            admin_audit_fallback_dir: None,
            admin_require_namespace_claim: false,
            startup_ready: None,
            serving_degraded: None,
            serving_listener_failures: None,
            gateway_listener_status: None,
            gateway_listener_failure_fails_readiness: false,
            db_available: None,
            config_rejected: None,
            admin_restore_max_body_size_mib: 100,
            admin_spec_max_body_size_mib: 25,
            reserved_ports: std::collections::HashSet::new(),
            stream_proxy_bind_address: "0.0.0.0".to_string(),
            admin_allowed_cidrs: Arc::new(ferrum_edge::proxy::client_ip::TrustedProxies::none()),
            cached_db_health: Arc::new(ArcSwap::new(Arc::new(None))),
            db_health_refresh: Arc::new(tokio::sync::Mutex::new(())),
            dp_registry: None,
            mesh_registry: None,
            cp_connection_state: None,
            admin_http_header_read_timeout_seconds: 10,
            mesh_runtime_state: Some(mesh_runtime_state),
            admin_tls_handshake_timeout_seconds: 10,
            admin_request_limits: Default::default(),
            backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
            external_ref_policy: Arc::new(
                ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
            ),
            external_ref_loader: Arc::new(
                ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
            ),
            runtime_config_apply: None,
        }
    }

    async fn start_admin(state: AdminState) -> (u16, tokio::sync::watch::Sender<bool>) {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let listener = tokio::net::TcpListener::bind_test(addr).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = serve_admin_on_listener(
                listener,
                state,
                shutdown_rx,
                None,
                ferrum_edge::admin::AdminConnLimiter::unlimited(),
            )
            .await;
        });
        for _ in 0..50 {
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        (port, shutdown_tx)
    }

    /// Authorize before dial: a ServiceWaypoint generation's not-yet-served
    /// routes (default L7 routes and carried VirtualService routes, the
    /// `TerminateL7` surface #7501 will serve) are never capability-probed or
    /// warmed, so no bound backend sees a connection the `:15008`
    /// authorization did not admit. The functional
    /// `functional_mesh_waypoint_target_refs_*` suite proves the same for the
    /// L4 relay end to end.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unserved_service_waypoint_routes_are_never_probed_or_warmed() {
        let runtime = service_waypoint_runtime();
        let (_, prepared) = prepared_service_waypoint(&runtime);
        assert!(
            prepared
                .proxies
                .iter()
                .any(|proxy| is_service_waypoint_l7_route_id(&proxy.id)),
            "fixture: the generation holds default L7 routes"
        );
        // No listener: neither a default L7 route nor a carried route claims
        // a listen port or a stream lane of its own.
        for proxy in prepared.proxies.iter().filter(|proxy| {
            is_service_waypoint_l7_route_id(&proxy.id) || proxy.id.starts_with("istio-vs-")
        }) {
            assert_eq!(proxy.listen_port, None, "{} binds no listener", proxy.id);
            assert!(
                !proxy.dispatch_kind.is_stream(),
                "{} is no stream lane",
                proxy.id
            );
        }
        let env_config = EnvConfig {
            mode: OperatingMode::Mesh,
            log_level: "error".to_string(),
            proxy_http_port: 0,
            proxy_https_port: 0,
            admin_http_port: 0,
            admin_https_port: 0,
            shutdown_drain_seconds: 0,
            max_connections: 0,
            namespace: runtime.namespace.clone(),
            ..EnvConfig::default()
        };
        let (proxy_state, _handles) = ProxyState::new(
            prepared,
            DnsCache::new(DnsConfig::default()),
            env_config,
            None,
            None,
        )
        .expect("proxy state");
        proxy_state.refresh_backend_capabilities().await;
        proxy_state.warmup_connection_pools().await;
        assert!(
            proxy_state.backend_capabilities.snapshot().is_empty(),
            "no capability probe target may name an unserved ServiceWaypoint route's backend"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn service_waypoint_services_reports_l7_ports_and_route_counts() {
        let runtime = service_waypoint_runtime();
        let (slice, prepared) = prepared_service_waypoint(&runtime);
        let env_config = EnvConfig {
            mode: OperatingMode::Mesh,
            log_level: "error".to_string(),
            proxy_http_port: 0,
            proxy_https_port: 0,
            admin_http_port: 0,
            admin_https_port: 0,
            shutdown_drain_seconds: 0,
            max_connections: 0,
            namespace: runtime.namespace.clone(),
            ..EnvConfig::default()
        };
        let (proxy_state, _handles) = ProxyState::new(
            prepared,
            DnsCache::new(DnsConfig::default()),
            env_config,
            None,
            None,
        )
        .expect("the ServiceWaypoint generation is accepted by the proxy runtime");
        let live = proxy_state.router_cache.service_waypoint_l7_routes();
        assert!(
            live.partitions().all(|partition| {
                partition
                    .default_route
                    .as_ref()
                    .is_some_and(|route| is_service_waypoint_l7_route_id(&route.id))
            }),
            "the serving generation carries the partitions"
        );
        assert!(!live.is_empty());

        let mesh_runtime_state = MeshRuntimeState::new();
        {
            let _guard = ferrum_edge::modes::mesh::runtime_overlay_consumers::test_lock();
            mesh_runtime_state.install_slice(slice.clone());
            let token = mesh_runtime_state.begin_revision_apply(&slice);
            assert!(mesh_runtime_state.record_applied_slice_with_token(&slice, token));
        }
        let (port, _shutdown) = start_admin(admin_state(proxy_state, mesh_runtime_state)).await;

        let response = reqwest::Client::new()
            .get(format!("http://127.0.0.1:{port}/service-waypoint/services"))
            .header("Authorization", format!("Bearer {}", mint_admin_token()))
            .send()
            .await
            .expect("GET /service-waypoint/services");
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let body: Value = response.json().await.expect("JSON body");
        let services = body["services"].as_array().expect("services array");
        let entry = |namespace: &str, name: &str| {
            services
                .iter()
                .find(|service| service["namespace"] == namespace && service["name"] == name)
                .unwrap_or_else(|| panic!("{namespace}/{name} is listed"))
                .clone()
        };
        let reviews = entry(WAYPOINT_NAMESPACE, "reviews");
        assert_eq!(reviews["l7_http_ports"], json!([8080]));
        assert!(
            reviews["virtual_service_route_count"]
                .as_u64()
                .is_some_and(|count| count >= 1),
            "the split route on reviews attaches to reviews"
        );
        let ratings = entry(WAYPOINT_NAMESPACE, "ratings");
        assert_eq!(ratings["l7_http_ports"], json!([8080]));
        assert_eq!(
            ratings["virtual_service_route_count"],
            json!(0),
            "a split leg does not attach the route to its destination Service"
        );
        let orders = entry(TENANT_NAMESPACE, "orders");
        assert_eq!(orders["l7_http_ports"], json!([8080]));
        assert!(
            orders["virtual_service_route_count"]
                .as_u64()
                .is_some_and(|count| count >= 1),
            "the tenant's own route attaches to orders"
        );
        for service in services {
            let fields: Vec<&str> = service
                .as_object()
                .expect("service entry object")
                .keys()
                .map(String::as_str)
                .collect();
            let mut fields = fields;
            fields.sort_unstable();
            assert_eq!(
                fields,
                vec![
                    "l7_http_ports",
                    "name",
                    "namespace",
                    "ports",
                    "virtual_service_route_count",
                    "workload_count",
                ],
                "the entry matches the closed openapi schema and exposes no route rules"
            );
        }
    }
}

// ── F7: real MeshSubscribe and xDS ADS round trips ──────────────────────────

mod transport_round_trip {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;

    use arc_swap::ArcSwap;
    use ferrum_edge::config::types::GatewayConfig;
    use ferrum_edge::grpc::auth::MESH_LOCAL_SUBSCRIBE_AUDIENCE;
    use ferrum_edge::grpc::cp_server::{CpScope, DEFAULT_CP_DP_JWT_ISSUER};
    use ferrum_edge::grpc::dp_client::{self, GrpcJwtSecret};
    use ferrum_edge::grpc::mesh_registry::MeshNodeRegistry;
    use ferrum_edge::grpc::mesh_server::MeshGrpcServer;
    use ferrum_edge::grpc::proto::mesh_config_sync_client::MeshConfigSyncClient;
    use ferrum_edge::grpc::proto::{ConfigUpdate, MeshSubscribeRequest};
    use ferrum_edge::modes::mesh::config_consumer::stream_lifecycle::MeshStreamTimings;
    use ferrum_edge::modes::mesh::config_consumer::xds_client::{
        XdsClientConfig, start_xds_client_with_shutdown,
    };
    use ferrum_edge::modes::mesh::runtime::MeshRuntimeState;
    use ferrum_edge::modes::mesh::slice::MeshSlice;
    use ferrum_edge::xds::XdsAdsServer;
    use tokio::sync::{broadcast, watch};
    use tonic::transport::Server;

    use crate::scaffolding::port_registry::TestSocket;

    use super::{
        TENANT_NAMESPACE, WAYPOINT_NAME, WAYPOINT_NAMESPACE, binding, carried_route_ids, cp_config,
        default_virtual_services,
    };

    const SECRET: &str = "service-waypoint-transport-secret-0000000";

    /// The native `MeshSubscribe` server and the xDS ADS server, on one
    /// listener, over the same control-plane configuration.
    async fn start_control_plane(config: GatewayConfig) -> (String, tokio::task::JoinHandle<()>) {
        let config = Arc::new(ArcSwap::new(Arc::new(config)));
        let (mesh, _mesh_tx) = MeshGrpcServer::builder(config.clone(), SECRET.to_string())
            .registry(Arc::new(MeshNodeRegistry::new()))
            .expected_issuer(DEFAULT_CP_DP_JWT_ISSUER.to_string())
            .scope(CpScope::All)
            .build();
        let (update_tx, _) = broadcast::channel::<ConfigUpdate>(8);
        let xds = XdsAdsServer::new(
            config,
            update_tx,
            SECRET.to_string(),
            DEFAULT_CP_DP_JWT_ISSUER.to_string(),
            WAYPOINT_NAMESPACE.to_string(),
            32,
        )
        .with_scope(CpScope::All);
        let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
            .await
            .expect("bind control plane");
        let addr = listener.local_addr().expect("control plane addr");
        let handle = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(mesh.into_service())
                .add_service(xds.into_service())
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        (format!("http://{addr}"), handle)
    }

    /// The slice the native `MeshSubscribe` stream delivers for a
    /// ServiceWaypoint subscription with proto field 11 set to `flag`.
    async fn native_slice(url: &str, flag: bool) -> MeshSlice {
        let node_id = "swp-native";
        let token = dp_client::generate_dp_jwt_full(
            SECRET,
            node_id,
            DEFAULT_CP_DP_JWT_ISSUER,
            Some(WAYPOINT_NAMESPACE),
            Some(MESH_LOCAL_SUBSCRIBE_AUDIENCE),
        )
        .expect("mesh jwt");
        let auth = format!("Bearer {token}");
        let channel = tonic::transport::Channel::from_shared(url.to_string())
            .expect("url")
            .connect()
            .await
            .expect("connect");
        let mut client =
            MeshConfigSyncClient::with_interceptor(channel, move |mut req: tonic::Request<()>| {
                req.metadata_mut().insert(
                    "authorization",
                    tonic::metadata::MetadataValue::try_from(auth.as_str()).expect("header"),
                );
                Ok(req)
            });
        let request = MeshSubscribeRequest {
            node_id: node_id.to_string(),
            ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
            namespace: WAYPOINT_NAMESPACE.to_string(),
            workload_spiffe_id: String::new(),
            labels: HashMap::new(),
            waypoint_name: WAYPOINT_NAME.to_string(),
            ambient_udp_source_scoping: true,
            remote_discovery: false,
            node_waypoint_capture_scoping: false,
            sidecar_http_routes: false,
            service_waypoint_http_routes: flag,
            service_waypoint_l7_termination: flag,
            egress_admitted_workload_import: false,
        };
        let mut stream = client
            .mesh_subscribe(tonic::Request::new(request))
            .await
            .expect("MeshSubscribe opens")
            .into_inner();
        loop {
            let update = tokio::time::timeout(Duration::from_secs(10), stream.message())
                .await
                .expect("a MeshSubscribe frame in time")
                .expect("stream ok")
                .expect("a frame");
            if update.heartbeat {
                continue;
            }
            return serde_json::from_str(&update.mesh_slice_json).expect("slice JSON");
        }
    }

    /// The slice the production xDS client installs from the ADS stream,
    /// advertising `flag` in `Node.metadata`.
    async fn xds_slice(url: &str, flag: bool) -> MeshSlice {
        let state = MeshRuntimeState::new();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let config = XdsClientConfig {
            cp_urls: vec![url.to_string()],
            node_id: "swp-xds".to_string(),
            cluster: WAYPOINT_NAMESPACE.to_string(),
            namespace: WAYPOINT_NAMESPACE.to_string(),
            workload_spiffe_id: None,
            waypoint_name: Some(WAYPOINT_NAME.to_string()),
            ambient_udp_source_scoping: true,
            node_waypoint_capture_scoping: false,
            sidecar_http_routes: false,
            service_waypoint_http_routes: flag,
            service_waypoint_l7_termination: flag,
            egress_admitted_workload_import: false,
            stream_channel_capacity: 32,
            primary_retry_secs: 0,
            connect_timeout_seconds: 5,
            labels: Default::default(),
        };
        let client = tokio::spawn(start_xds_client_with_shutdown(
            GrpcJwtSecret::new(SECRET.to_string()),
            config,
            state.clone(),
            shutdown_rx,
            None,
            None,
            MeshStreamTimings::production(),
        ));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let slice = loop {
            let snapshot = state.snapshot();
            if let Some(slice) = (*snapshot).clone() {
                break slice;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the xDS client installs a slice; status={:?}",
                state.config_stream_status()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(10), client).await;
        slice
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mesh_subscribe_and_xds_ads_carry_identical_service_waypoint_routes() {
        let (url, server) = start_control_plane(cp_config(
            Some(binding("service")),
            &default_virtual_services(),
        ))
        .await;

        let native = native_slice(&url, true).await;
        let xds = xds_slice(&url, true).await;
        let native_ids = carried_route_ids(&native);
        assert!(
            native_ids.iter().any(|id| id.contains("reviews-split")),
            "native carries waypoint-namespace route: {native_ids:?}"
        );
        assert!(
            native_ids.iter().any(|id| id.contains("orders-api")),
            "native carries bound tenant-namespace route under single-ns waypoint JWT: {native_ids:?}"
        );
        assert!(
            native
                .http_routes
                .service_waypoint_attachments
                .iter()
                .any(|att| {
                    att.service_namespace == TENANT_NAMESPACE
                        && att.service_name == "orders"
                        && att.proxy_namespace == TENANT_NAMESPACE
                        && att.proxy_id.contains("orders-api")
                }),
            "native carries the bound tenant route attachment"
        );
        let xds_ids = carried_route_ids(&xds);
        assert!(
            xds_ids.iter().any(|id| id.contains("orders-api")),
            "ADS carries bound tenant-namespace route under single-ns waypoint JWT: {xds_ids:?}"
        );
        assert_eq!(
            xds.http_routes, native.http_routes,
            "the ADS stream carries the same routes and attachments"
        );
        assert_eq!(
            xds.service_waypoint_bound_services,
            native.service_waypoint_bound_services
        );

        // Turning the flag off withdraws the routes on each transport.
        let native_off = native_slice(&url, false).await;
        let xds_off = xds_slice(&url, false).await;
        assert!(native_off.http_routes.is_empty(), "native without field 11");
        assert!(
            xds_off.http_routes.is_empty(),
            "xDS without the metadata flag"
        );
        assert_eq!(
            native_off.service_waypoint_bound_services, native.service_waypoint_bound_services,
            "the flag changes only the route carriage"
        );

        server.abort();
    }
}

#[test]
fn unbacked_bound_service_http_port_terminates_l7_and_serves_carried_routes() {
    let spec = direct_spec(
        &host("ratings", WAYPOINT_NAMESPACE),
        &host("reviews", WAYPOINT_NAMESPACE),
        None,
    );
    let namespaces = vec![(
        WAYPOINT_NAMESPACE,
        vec![virtual_service(
            "ratings-to-reviews",
            WAYPOINT_NAMESPACE,
            spec,
        )],
    )];
    let mut config = cp_config(Some(binding("service")), &namespaces);
    config
        .mesh
        .as_mut()
        .expect("mesh block")
        .workloads
        .retain(|workload| workload.service_name != "ratings");
    let runtime = service_waypoint_runtime();
    let slice = served_slice(&config, &runtime.mesh_slice_request());
    let prepared =
        prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice materializes");
    let routes = RouterCache::new(&prepared, 1024).service_waypoint_l7_routes();
    let ratings = ServiceWaypointL7Target {
        namespace: WAYPOINT_NAMESPACE.to_string(),
        service: "ratings".to_string(),
        service_port: 8080,
    };
    assert_eq!(
        routes
            .index()
            .classify_authority(&host("ratings", WAYPOINT_NAMESPACE), 8080),
        ServiceWaypointConnectMode::TerminateL7(Arc::new(ratings.clone())),
        "unbacked bound Service HTTP port terminates L7 instead of falling through to L4 relay"
    );
    let partition = routes.partition(&ratings).expect("unbacked partition");
    assert!(
        partition.default_route.is_none(),
        "an unbacked bound Service has no default backing route"
    );
    let matched = partition
        .resolve(&host("ratings", WAYPOINT_NAMESPACE), "/api")
        .expect("carried VirtualService serves the unbacked Service");
    assert!(matched.proxy.id.contains("ratings-to-reviews"));
    assert!(
        partition
            .resolve(&host("ratings", WAYPOINT_NAMESPACE), "/")
            .is_none(),
        "unmatched path on an unbacked Service misses (503) instead of falling through"
    );
    assert_eq!(
        routes
            .service_summary(WAYPOINT_NAMESPACE, "ratings")
            .l7_http_ports,
        vec![8080]
    );

    // Without a carried route, the unbacked partition still exists and resolves
    // to None (503) instead of refusing outer CONNECT at the L4 relay guard.
    let mut empty_config = cp_config(Some(binding("service")), &[]);
    empty_config
        .mesh
        .as_mut()
        .expect("mesh block")
        .workloads
        .retain(|workload| workload.service_name != "ratings");
    let empty_slice = served_slice(&empty_config, &runtime.mesh_slice_request());
    let empty_prepared =
        prepare_gateway_config_from_mesh_slice(&empty_slice, &runtime).expect("slice materializes");
    let empty_routes = RouterCache::new(&empty_prepared, 1024).service_waypoint_l7_routes();
    let empty_partition = empty_routes
        .partition(&ratings)
        .expect("unbacked partition without carried routes");
    assert!(empty_partition.default_route.is_none());
    assert!(
        empty_partition
            .resolve(&host("ratings", WAYPOINT_NAMESPACE), "/")
            .is_none()
    );
}

#[test]
fn reference_grant_destination_keeps_service_target_ref_policy_and_isolates_shared_spiffe_and_route_ids()
 {
    use ferrum_edge::modes::mesh::config::{
        MeshPolicy, MeshRule, PolicyAction, PolicyScope, PolicyTargetAttachment, WorkloadRef,
    };
    use ferrum_edge::modes::mesh::slice::MeshHttpRouteCrossNamespaceTarget;

    let runtime = service_waypoint_runtime();
    let request = runtime.mesh_slice_request();

    // 1. Service-targeted DENY policy on the grant-only destination `payments/billing`
    //    must survive projection with grant-only provenance (`cross_namespace_destination_policies`)
    //    and be threaded into `__mesh_authz`.
    let mut namespaces = default_virtual_services();
    namespaces[0]
        .1
        .push(k8s_service("billing", PAYMENTS_NAMESPACE));
    namespaces[0].1.push(reference_grant(
        "allow-billing",
        PAYMENTS_NAMESPACE,
        WAYPOINT_NAMESPACE,
        "billing",
    ));
    namespaces[0].1.push(virtual_service(
        "ratings-to-billing",
        WAYPOINT_NAMESPACE,
        direct_spec(
            &host("ratings", WAYPOINT_NAMESPACE),
            &host("billing", PAYMENTS_NAMESPACE),
            None,
        ),
    ));
    let mut svc_binding = binding("service");
    svc_binding.services.push(MeshWaypointServiceRef {
        namespace: TENANT_NAMESPACE.to_string(),
        name: "billing".to_string(),
    });
    // Also bind an unrelated Service in `payments` so `payments` is a namespace
    // this waypoint serves (`visible_namespaces`), while `payments/billing`
    // remains UNBOUND and reachable only through the ReferenceGrant.
    svc_binding.services.push(MeshWaypointServiceRef {
        namespace: PAYMENTS_NAMESPACE.to_string(),
        name: "audit".to_string(),
    });
    let mut config = cp_config(Some(svc_binding), &namespaces);
    // Attach a Service-targeted DENY policy with an active rule to `payments/billing`.
    config
        .mesh
        .as_mut()
        .expect("mesh block")
        .mesh_policies
        .push(MeshPolicy {
            name: "deny-billing-service".to_string(),
            namespace: PAYMENTS_NAMESPACE.to_string(),
            scope: PolicyScope::TargetRefs {
                attachments: vec![PolicyTargetAttachment::Service {
                    namespace: PAYMENTS_NAMESPACE.to_string(),
                    name: "billing".to_string(),
                }],
            },
            rules: vec![MeshRule {
                action: PolicyAction::Deny,
                ..MeshRule::default()
            }],
        });
    // Exercise the exact 3-field collision: TWO workloads in `payments` with
    // the SAME `service_name` ("billing") and the SAME SPIFFE ID:
    //   - one cross-namespace WorkloadEntry attached to bound `tenant/billing` (10.0.9.88)
    //   - one own-namespace pod backing grant-only `payments/billing` (10.0.9.99)
    // Ordinary narrowing and DP split must preserve `tenant/billing` (10.0.9.88)
    // while keeping grant-only `payments/billing` (10.0.9.99) out of ordinary routing.
    {
        let mesh = config.mesh.as_mut().expect("mesh block");
        let audit_workload = workload_for(
            "audit",
            PAYMENTS_NAMESPACE,
            [("app", "audit")],
            ["10.0.9.50"],
        );
        mesh.services
            .push(service_for("audit", PAYMENTS_NAMESPACE, &[&audit_workload]));
        mesh.workloads.push(audit_workload);
        let shared_spiffe = mesh
            .workloads
            .iter()
            .find(|w| w.namespace == PAYMENTS_NAMESPACE && w.service_name == "billing")
            .expect("billing workload")
            .spiffe_id
            .clone();
        let mut bound_tenant_billing_we = mesh
            .workloads
            .iter()
            .find(|w| w.namespace == PAYMENTS_NAMESPACE && w.service_name == "billing")
            .expect("billing workload")
            .clone();
        bound_tenant_billing_we.service_namespace = Some(TENANT_NAMESPACE.to_string());
        bound_tenant_billing_we.addresses = vec!["10.0.9.88".to_string()];
        let tenant_billing_svc =
            service_for("billing", TENANT_NAMESPACE, &[&bound_tenant_billing_we]);
        mesh.services.push(tenant_billing_svc);
        mesh.workloads.push(bound_tenant_billing_we);

        let mut shared_id_grant_billing = mesh
            .workloads
            .iter()
            .find(|w| {
                w.namespace == PAYMENTS_NAMESPACE
                    && w.service_name == "billing"
                    && w.service_namespace.is_none()
            })
            .expect("own-namespace billing workload")
            .clone();
        shared_id_grant_billing.spiffe_id = shared_spiffe.clone();
        shared_id_grant_billing.addresses = vec!["10.0.9.99".to_string()];
        mesh.workloads.push(shared_id_grant_billing);
        let billing_svc = mesh
            .services
            .iter_mut()
            .find(|s| s.namespace == PAYMENTS_NAMESPACE && s.name == "billing")
            .expect("billing service");
        billing_svc.workloads.push(WorkloadRef {
            spiffe_id: shared_spiffe,
        });
    }

    let slice = served_slice(&config, &request);
    assert!(
        slice
            .mesh_policies
            .iter()
            .any(|p| p.namespace == PAYMENTS_NAMESPACE && p.name == "deny-billing-service"),
        "Service-targeted DENY policy on the grant-only destination must be carried"
    );
    assert!(
        slice
            .http_routes
            .cross_namespace_destination_policies
            .iter()
            .any(|p| p.namespace == PAYMENTS_NAMESPACE && p.name == "deny-billing-service"),
        "Service-targeted policy keeps explicit grant-only provenance"
    );
    let prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime)
        .expect("slice with Service targetRef policy and shared SPIFFE materializes");
    let authz = prepared
        .plugin_configs
        .iter()
        .find(|p| p.plugin_name == "mesh_authz")
        .expect("managed mesh_authz instance");
    let dest_policies = authz
        .config
        .get("node_waypoint_route_destination_policies")
        .and_then(serde_json::Value::as_array)
        .expect("destination policies threaded into mesh_authz");
    assert!(
        dest_policies.iter().any(|entry| {
            entry.get("namespace").and_then(serde_json::Value::as_str) == Some(PAYMENTS_NAMESPACE)
                && entry.get("name").and_then(serde_json::Value::as_str)
                    == Some("deny-billing-service")
        }),
        "Service-targeted DENY policy reaches mesh_authz destination policy list"
    );
    let mesh = prepared.mesh.as_deref().expect("mesh block");
    assert!(
        !mesh.workloads.iter().any(|w| w
            .addresses
            .iter()
            .any(|a| a == "10.0.9.99" || a == BILLING_IP)),
        "grant-only payments/billing workloads must not enter ordinary workloads"
    );
    assert!(
        mesh.workloads.iter().any(|w| {
            w.namespace == PAYMENTS_NAMESPACE
                && w.attached_service_namespace() == TENANT_NAMESPACE
                && w.service_name == "billing"
                && w.addresses.iter().any(|a| a == "10.0.9.88")
        }),
        "bound tenant/billing WorkloadEntry in payments sharing SPIFFE ID and service name stays intact"
    );
    let tenant_billing_upstream = prepared
        .upstreams
        .iter()
        .find(|u| u.id == service_waypoint_l7_upstream_id(TENANT_NAMESPACE, "billing", 8080))
        .expect("bound tenant/billing upstream");
    assert!(
        tenant_billing_upstream
            .targets
            .iter()
            .any(|t| t.host == "10.0.9.88"),
        "bound tenant/billing ordinary upstream keeps its payments WorkloadEntry"
    );

    // 2. When a bound Service (`tenant/orders`) with a third-namespace WorkloadEntry
    //    (`legacy`) also becomes a ReferenceGrant target of a `default` route, the
    //    bound Service keeps its third-namespace WorkloadEntry for ordinary routing
    //    while the granted route's destination source excludes the third-namespace entry.
    {
        let mut grant_bound_ns = default_virtual_services();
        grant_bound_ns[0]
            .1
            .push(k8s_service("orders", TENANT_NAMESPACE));
        grant_bound_ns[0].1.push(reference_grant(
            "allow-orders",
            TENANT_NAMESPACE,
            WAYPOINT_NAMESPACE,
            "orders",
        ));
        grant_bound_ns[0].1.push(virtual_service(
            "ratings-to-orders",
            WAYPOINT_NAMESPACE,
            direct_spec(
                &host("ratings", WAYPOINT_NAMESPACE),
                &host("orders", TENANT_NAMESPACE),
                None,
            ),
        ));
        let mut legacy_binding = binding("service");
        legacy_binding.services.push(MeshWaypointServiceRef {
            namespace: "legacy".to_string(),
            name: "helper".to_string(),
        });
        let mut bound_cfg = cp_config(Some(legacy_binding), &grant_bound_ns);
        {
            use ferrum_edge::modes::mesh::config::{
                MeshJwtRule, MeshRequestAuthentication, WorkloadSelector,
            };
            let mesh = bound_cfg.mesh.as_mut().expect("mesh block");
            let helper_workload =
                workload_for("helper", "legacy", [("app", "helper")], ["10.0.8.50"]);
            mesh.services
                .push(service_for("helper", "legacy", &[&helper_workload]));
            mesh.workloads.push(helper_workload);
            let mut legacy_we = workload_for(
                "orders",
                "legacy",
                [("app", "orders-legacy")],
                ["10.0.8.77"],
            );
            legacy_we.service_namespace = Some(TENANT_NAMESPACE.to_string());
            let legacy_ref = WorkloadRef {
                spiffe_id: legacy_we.spiffe_id.clone(),
            };
            mesh.workloads.push(legacy_we);
            let orders_svc = mesh
                .services
                .iter_mut()
                .find(|s| s.namespace == TENANT_NAMESPACE && s.name == "orders")
                .expect("orders service");
            orders_svc.workloads.push(legacy_ref);
            // Attach a RequestAuthentication scoped ONLY to the `legacy` WorkloadEntry:
            // if the granted route's scope index still saw `legacy`, RequestAuthentication
            // destination scoping would refuse `ratings-to-orders` as divergent (503).
            let jwks = json!({"keys": [{
                "kty": "EC",
                "crv": "P-256",
                "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
                "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
                "use": "sig",
                "alg": "ES256",
                "kid": "1"
            }]})
            .to_string();
            mesh.request_authentications
                .push(MeshRequestAuthentication {
                    name: "legacy-only-jwt".to_string(),
                    namespace: "legacy".to_string(),
                    scope: PolicyScope::WorkloadSelector {
                        selector: WorkloadSelector {
                            labels: [("app".to_string(), "orders-legacy".to_string())]
                                .into_iter()
                                .collect(),
                            namespace: Some("legacy".to_string()),
                        },
                    },
                    jwt_rules: vec![MeshJwtRule {
                        issuer: "https://legacy.example".to_string(),
                        audiences: Vec::new(),
                        jwks_uri: None,
                        jwks: Some(jwks),
                        from_headers: Vec::new(),
                        from_params: Vec::new(),
                        forward_original_token: false,
                        output_claim_to_headers: Vec::new(),
                    }],
                    refused: false,
                });
        }
        let bound_slice = served_slice(&bound_cfg, &request);
        let bound_prepared = prepare_gateway_config_from_mesh_slice(&bound_slice, &runtime)
            .expect("bound Service as cross-namespace grant destination materializes");
        let orders_ordinary = bound_prepared
            .upstreams
            .iter()
            .find(|u| u.id == service_waypoint_l7_upstream_id(TENANT_NAMESPACE, "orders", 8080))
            .expect("ordinary bound tenant/orders upstream");
        assert!(
            orders_ordinary
                .targets
                .iter()
                .any(|t| t.host == "10.0.8.77"),
            "grant must not prune an existing third-namespace WorkloadEntry from a bound Service"
        );
        let xns_source = bound_prepared
            .upstreams
            .iter()
            .find(|u| {
                u.namespace == TENANT_NAMESPACE
                    && u.id.starts_with("__mesh-out-vs-xns-src-upstream-")
            })
            .expect("cross-namespace destination source for tenant/orders");
        assert!(
            xns_source.targets.iter().any(|t| t.host == ORDERS_IP),
            "granted route reaches tenant/orders own-namespace backend"
        );
        assert!(
            !xns_source.targets.iter().any(|t| t.host == "10.0.8.77"),
            "granted route does not dial the third-namespace WorkloadEntry"
        );
        let granted_proxy = bound_prepared
            .proxies
            .iter()
            .find(|p| p.namespace == WAYPOINT_NAMESPACE && p.id.contains("ratings-to-orders"))
            .expect("granted route materializes");
        assert!(
            !granted_proxy.plugins.iter().any(|assoc| {
                assoc.plugin_config_id.starts_with(
                    ferrum_edge::modes::mesh::MESH_REQUEST_AUTH_DESTINATION_PLUGIN_ID_PREFIX,
                ) || assoc.plugin_config_id == ferrum_edge::modes::mesh::MESH_REQUEST_AUTH_PLUGIN_ID
            }),
            "legacy-only RequestAuthentication must not attach to the granted route"
        );
        let refusal_triggers: Vec<String> = bound_prepared
            .plugin_configs
            .iter()
            .filter(|plugin| {
                plugin.id == ferrum_edge::modes::mesh::MESH_REQUEST_AUTH_REFUSED_PLUGIN_ID
                    || plugin.id.starts_with(
                        ferrum_edge::modes::mesh::MESH_REQUEST_AUTH_REFUSED_PARTITION_ID_PREFIX,
                    )
            })
            .map(|plugin| {
                assert!(
                    plugin.trigger.is_some(),
                    "RequestAuthentication refusal must stay scoped, never global"
                );
                serde_json::to_string(&plugin.trigger).expect("serialize refusal trigger")
            })
            .collect();
        assert!(
            !refusal_triggers
                .iter()
                .any(|trigger| trigger.contains(&granted_proxy.id)),
            "legacy-only RequestAuthentication must not emit a scoped 503 refusal trigger for the granted route: {refusal_triggers:?}"
        );
        assert!(
            refusal_triggers.iter().any(|trigger| {
                trigger.contains(&service_waypoint_l7_route_id(
                    TENANT_NAMESPACE,
                    "orders",
                    8080,
                ))
            }),
            "bound tenant/orders ordinary L7 route still fails closed on its divergent legacy WorkloadEntry: {refusal_triggers:?}"
        );
    }

    // 3. Equal bare `proxy_id` across two bound namespaces (`default` and `tenant`)
    //    must be disambiguated by `proxy_namespace` at decode and rebinding.
    let mut dup_slice = slice.clone();
    let default_route = dup_slice
        .http_routes
        .proxies
        .iter()
        .find(|p| {
            p.get("namespace").and_then(serde_json::Value::as_str) == Some(WAYPOINT_NAMESPACE)
                && p.get("id")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|id| id.contains("ratings-to-billing"))
        })
        .expect("default ratings-to-billing route")
        .clone();
    let shared_proxy_id = default_route
        .get("id")
        .and_then(serde_json::Value::as_str)
        .expect("proxy id")
        .to_string();
    let mut tenant_route = default_route.clone();
    tenant_route["namespace"] = serde_json::json!(TENANT_NAMESPACE);
    tenant_route["hosts"] = serde_json::json!([host("orders", TENANT_NAMESPACE)]);
    // Keep only the proxy itself (no plugins needed for this direct backend).
    tenant_route["plugins"] = serde_json::json!([]);
    dup_slice.http_routes.proxies.push(tenant_route);
    dup_slice.http_routes.service_waypoint_attachments.push(
        ferrum_edge::modes::mesh::slice::MeshHttpRouteServiceAttachment {
            proxy_namespace: TENANT_NAMESPACE.to_string(),
            proxy_id: shared_proxy_id.clone(),
            service_namespace: TENANT_NAMESPACE.to_string(),
            service_name: "orders".to_string(),
        },
    );
    // Grant ONLY `default`'s route first: `tenant`'s equal-ID route must be refused.
    let one_granted = prepare_gateway_config_from_mesh_slice(&dup_slice, &runtime)
        .expect("distinct namespaces with equal bare proxy_id decode cleanly");
    assert!(
        one_granted
            .proxies
            .iter()
            .any(|p| p.namespace == WAYPOINT_NAMESPACE && p.id == shared_proxy_id),
        "granted default route materializes"
    );
    assert!(
        !one_granted
            .proxies
            .iter()
            .any(|p| p.namespace == TENANT_NAMESPACE && p.id == shared_proxy_id),
        "ungranted tenant route with the same bare proxy_id is refused"
    );
    // Now also grant `tenant`'s route: both decode without duplicate error and both materialize.
    dup_slice
        .http_routes
        .authorized_cross_namespace_targets
        .push(MeshHttpRouteCrossNamespaceTarget {
            proxy_namespace: TENANT_NAMESPACE.to_string(),
            proxy_id: shared_proxy_id.clone(),
            namespace: PAYMENTS_NAMESPACE.to_string(),
            name: "billing".to_string(),
        });
    let both_granted = prepare_gateway_config_from_mesh_slice(&dup_slice, &runtime)
        .expect("both namespaces' grants with equal bare proxy_id decode without duplicate error");
    assert!(
        both_granted
            .proxies
            .iter()
            .any(|p| p.namespace == TENANT_NAMESPACE && p.id == shared_proxy_id),
        "tenant route materializes once granted for its own proxy_namespace"
    );

    // 4. When two bound namespaces share the same bare `proxy_id` and ONLY one
    //    route has a refused RequestAuthentication, the refusal trigger must
    //    pin the refused route's namespace so the healthy namespace's route
    //    is not refused too.
    let mut colliding_ra_slice = dup_slice.clone();
    colliding_ra_slice.request_authentications.push(
        ferrum_edge::modes::mesh::config::MeshRequestAuthentication {
            name: "refused-orders-jwt".to_string(),
            namespace: TENANT_NAMESPACE.to_string(),
            scope: PolicyScope::WorkloadSelector {
                selector: ferrum_edge::modes::mesh::config::WorkloadSelector {
                    labels: [("app".to_string(), "orders".to_string())]
                        .into_iter()
                        .collect(),
                    namespace: Some(TENANT_NAMESPACE.to_string()),
                },
            },
            jwt_rules: Vec::new(),
            refused: true,
        },
    );
    // Point the tenant colliding route at `orders` (which has the refused RA),
    // while the default colliding route still targets `payments/billing` (no refused RA).
    let tenant_colliding = colliding_ra_slice
        .http_routes
        .proxies
        .iter_mut()
        .find(|p| {
            p.get("namespace").and_then(serde_json::Value::as_str) == Some(TENANT_NAMESPACE)
                && p.get("id").and_then(serde_json::Value::as_str) == Some(shared_proxy_id.as_str())
        })
        .expect("tenant colliding proxy");
    tenant_colliding["backend_host"] = serde_json::json!(host("orders", TENANT_NAMESPACE));
    tenant_colliding["backend_port"] = serde_json::json!(8080);
    let colliding_ra_prepared =
        prepare_gateway_config_from_mesh_slice(&colliding_ra_slice, &runtime)
            .expect("colliding proxy_id with one-namespace refused RA materializes");
    let refusal = colliding_ra_prepared
        .plugin_configs
        .iter()
        .find(|p| p.id == ferrum_edge::modes::mesh::MESH_REQUEST_AUTH_REFUSED_PLUGIN_ID)
        .expect("scoped RequestAuthentication refusal plugin emitted");
    let trigger_val = serde_json::to_value(&refusal.trigger).expect("serialize trigger");
    fn collect_namespace_matches<'a>(v: &'a serde_json::Value, out: &mut Vec<&'a str>) {
        match v {
            serde_json::Value::Object(map) => {
                if let Some(m) = map.get("match").and_then(serde_json::Value::as_object)
                    && let Some(ns_arr) = m.get("namespace").and_then(serde_json::Value::as_array)
                {
                    for ns in ns_arr.iter().filter_map(serde_json::Value::as_str) {
                        out.push(ns);
                    }
                }
                for child in map.values() {
                    collect_namespace_matches(child, out);
                }
            }
            serde_json::Value::Array(arr) => {
                for child in arr {
                    collect_namespace_matches(child, out);
                }
            }
            _ => {}
        }
    }
    fn has_conjoined_ns_and_proxy(v: &serde_json::Value, ns: &str, proxy_id: &str) -> bool {
        match v {
            serde_json::Value::Object(map) => {
                if let Some(all) = map.get("all").and_then(serde_json::Value::as_array) {
                    let has_ns = all.iter().any(|item| {
                        item.get("match")
                            .and_then(|m| m.get("namespace"))
                            .and_then(serde_json::Value::as_array)
                            .is_some_and(|arr| arr.len() == 1 && arr[0].as_str() == Some(ns))
                    });
                    let has_id = all.iter().any(|item| {
                        item.get("match")
                            .and_then(|m| m.get("proxy_id"))
                            .and_then(serde_json::Value::as_array)
                            .is_some_and(|arr| arr.len() == 1 && arr[0].as_str() == Some(proxy_id))
                    });
                    if has_ns && has_id {
                        return true;
                    }
                }
                map.values()
                    .any(|child| has_conjoined_ns_and_proxy(child, ns, proxy_id))
            }
            serde_json::Value::Array(arr) => arr
                .iter()
                .any(|child| has_conjoined_ns_and_proxy(child, ns, proxy_id)),
            _ => false,
        }
    }
    assert!(
        has_conjoined_ns_and_proxy(&trigger_val, TENANT_NAMESPACE, &shared_proxy_id),
        "refusal trigger must conjoin tenant namespace with colliding proxy_id: {trigger_val}"
    );
    let mut matched_namespaces = Vec::new();
    collect_namespace_matches(&trigger_val, &mut matched_namespaces);
    assert!(
        !matched_namespaces.contains(&WAYPOINT_NAMESPACE),
        "refusal trigger must not match the healthy default namespace: {trigger_val}"
    );

    // 5. Dialing (`build_service_waypoint_l7_targets`) and policy evaluation
    //    (`matched_local_service_workloads`) consume one workload per Service
    //    `WorkloadRef`, so an extra unreferenced workload sharing a SPIFFE ID
    //    is never dialed without its policies being evaluated.
    let mut dup_wl_cfg = cp_config(Some(binding("service")), &default_virtual_services());
    {
        let mesh = dup_wl_cfg.mesh.as_mut().expect("mesh block");
        let mut extra = mesh
            .workloads
            .iter()
            .find(|w| w.namespace == WAYPOINT_NAMESPACE && w.service_name == "reviews")
            .expect("reviews workload")
            .clone();
        extra.addresses = vec!["10.0.9.222".to_string()];
        // Intentionally do NOT add a second WorkloadRef to `reviews`.
        mesh.workloads.push(extra);
    }
    let dup_wl_slice = served_slice(&dup_wl_cfg, &request);
    let dup_wl_prepared = prepare_gateway_config_from_mesh_slice(&dup_wl_slice, &runtime)
        .expect("single-ref duplicate-SPIFFE slice materializes");
    let reviews_upstream = dup_wl_prepared
        .upstreams
        .iter()
        .find(|u| u.id == service_waypoint_l7_upstream_id(WAYPOINT_NAMESPACE, "reviews", 8080))
        .expect("reviews L7 upstream");
    assert!(
        reviews_upstream
            .targets
            .iter()
            .any(|t| t.host == REVIEWS_IP),
        "the referenced reviews workload is dialed"
    );
    assert!(
        !reviews_upstream
            .targets
            .iter()
            .any(|t| t.host == "10.0.9.222"),
        "an unreferenced second workload sharing a SPIFFE ID must not be dialed"
    );

    // Also verify an unbacked bound Service (`ratings`) carrying a stale
    // WorkloadRef with `reviews`'s SPIFFE ID does NOT borrow `reviews`'s
    // workload for dialing, AuthorizationPolicy, OR RequestAuthentication.
    let stale_ratings_vs = vec![(
        WAYPOINT_NAMESPACE,
        vec![virtual_service(
            "ratings-route",
            WAYPOINT_NAMESPACE,
            json!({
                "hosts": [host("ratings", WAYPOINT_NAMESPACE)],
                "http": [{
                    "route": [{
                        "destination": {
                            "host": host("ratings", WAYPOINT_NAMESPACE),
                            "port": {"number": 8080}
                        }
                    }]
                }]
            }),
        )],
    )];
    let mut stale_ref_cfg = cp_config(Some(binding("service")), &stale_ratings_vs);
    {
        let mesh = stale_ref_cfg.mesh.as_mut().expect("mesh block");
        let reviews_spiffe = mesh
            .workloads
            .iter()
            .find(|w| w.namespace == WAYPOINT_NAMESPACE && w.service_name == "reviews")
            .expect("reviews workload")
            .spiffe_id
            .clone();
        mesh.workloads.retain(|w| w.service_name != "ratings");
        let ratings_svc = mesh
            .services
            .iter_mut()
            .find(|s| s.namespace == WAYPOINT_NAMESPACE && s.name == "ratings")
            .expect("ratings service");
        ratings_svc.workloads = vec![WorkloadRef {
            spiffe_id: reviews_spiffe,
        }];
        mesh.mesh_policies.push(MeshPolicy {
            name: "deny-reviews-only".to_string(),
            namespace: WAYPOINT_NAMESPACE.to_string(),
            scope: PolicyScope::WorkloadSelector {
                selector: ferrum_edge::modes::mesh::config::WorkloadSelector {
                    labels: [("app".to_string(), "reviews".to_string())]
                        .into_iter()
                        .collect(),
                    namespace: Some(WAYPOINT_NAMESPACE.to_string()),
                },
            },
            rules: vec![MeshRule {
                action: PolicyAction::Deny,
                ..MeshRule::default()
            }],
        });
        mesh.request_authentications.push(
            ferrum_edge::modes::mesh::config::MeshRequestAuthentication {
                name: "refused-reviews-jwt".to_string(),
                namespace: WAYPOINT_NAMESPACE.to_string(),
                scope: PolicyScope::WorkloadSelector {
                    selector: ferrum_edge::modes::mesh::config::WorkloadSelector {
                        labels: [("app".to_string(), "reviews".to_string())]
                            .into_iter()
                            .collect(),
                        namespace: Some(WAYPOINT_NAMESPACE.to_string()),
                    },
                },
                jwt_rules: Vec::new(),
                refused: true,
            },
        );
    }
    let stale_ref_slice = served_slice(&stale_ref_cfg, &request);
    let stale_ref_prepared = prepare_gateway_config_from_mesh_slice(&stale_ref_slice, &runtime)
        .expect("unbacked Service with stale ref materializes");
    assert!(
        !stale_ref_prepared
            .upstreams
            .iter()
            .any(|u| u.id == service_waypoint_l7_upstream_id(WAYPOINT_NAMESPACE, "ratings", 8080)),
        "an unbacked bound Service with a stale ref sharing another Service's SPIFFE ID must not borrow its workload"
    );
    assert!(
        !stale_ref_prepared.proxies.iter().any(|p| {
            p.namespace == WAYPOINT_NAMESPACE
                && ferrum_edge::modes::mesh::config::is_virtual_service_http_route_proxy_id(&p.id)
                && p.hosts.iter().any(|h| h.contains("ratings"))
        }),
        "a carried route targeting unbacked ratings must be dropped rather than borrowing reviews"
    );
    // Independently verify RequestAuthentication destination-scope resolution
    // (`node_waypoint_destination_scope_index`, used by
    // `scope_request_auth_to_node_waypoint_destinations`) resolves `reviews`
    // while leaving unbacked `ratings` unresolved (never borrowing `reviews`'s
    // workload via the stale `WorkloadRef`).
    let stale_ra_refusal = stale_ref_prepared
        .plugin_configs
        .iter()
        .find(|p| p.id == ferrum_edge::modes::mesh::MESH_REQUEST_AUTH_REFUSED_PLUGIN_ID)
        .expect("reviews refused RequestAuthentication plugin emitted");
    let stale_ra_trigger = serde_json::to_string(&stale_ra_refusal.trigger).expect("serialize");
    assert!(
        stale_ra_trigger.contains(&service_waypoint_l7_route_id(
            WAYPOINT_NAMESPACE,
            "reviews",
            8080
        )),
        "RequestAuthentication refusal still targets reviews's own L7 route: {stale_ra_trigger}"
    );
    assert!(
        !stale_ra_trigger.contains(&service_waypoint_l7_route_id(
            WAYPOINT_NAMESPACE,
            "ratings",
            8080
        )),
        "RequestAuthentication refusal must NOT target unbacked ratings: {stale_ra_trigger}"
    );
    let authz_cfg = stale_ref_prepared
        .plugin_configs
        .iter()
        .find(|p| p.id == "__mesh_authz")
        .expect("__mesh_authz plugin config");
    let scope_index = ferrum_edge::plugins::mesh::authz::node_waypoint_destination_scope_index(
        &stale_ref_slice,
        &authz_cfg.config,
    )
    .expect("destination scope index builds");
    assert!(
        scope_index
            .scopes_for_target(
                WAYPOINT_NAMESPACE,
                None,
                &host("reviews", WAYPOINT_NAMESPACE),
                8080
            )
            .is_some_and(|scopes| !scopes.is_empty()),
        "destination scope index must resolve reviews:8080 to reviews's workload"
    );
    assert!(
        scope_index.target_requires_scope(
            WAYPOINT_NAMESPACE,
            None,
            &host("ratings", WAYPOINT_NAMESPACE)
        ),
        "modeled Service ratings must require destination scope"
    );
    assert!(
        scope_index
            .scopes_for_target(
                WAYPOINT_NAMESPACE,
                None,
                &host("ratings", WAYPOINT_NAMESPACE),
                8080
            )
            .is_none(),
        "RequestAuthentication / authz destination scope lookup must leave unbacked ratings unresolved instead of borrowing reviews"
    );
    // Independently verify AuthorizationPolicy scoping (`MeshAuthz`) cannot
    // borrow `reviews`'s workload for unbacked `ratings:8080`: evaluating an
    // inner ServiceWaypoint request with an explicit unresolved `ratings:8080`
    // destination must fail closed with `destination_scope_missing`, never
    // `deny-reviews-only`.
    let authz_plugin = ferrum_edge::plugins::mesh::authz::MeshAuthz::new(&authz_cfg.config)
        .expect("MeshAuthz builds");
    let mut ratings_probe_proxy = stale_ref_prepared
        .proxies
        .iter()
        .find(|p| p.id == service_waypoint_l7_route_id(WAYPOINT_NAMESPACE, "reviews", 8080))
        .expect("reviews default L7 route")
        .clone();
    ratings_probe_proxy.id = "ratings-unresolved-probe".to_string();
    ratings_probe_proxy.upstream_id = None;
    ratings_probe_proxy.backend_host = host("ratings", WAYPOINT_NAMESPACE);
    ratings_probe_proxy.backend_port = 8080;
    let mut ratings_ctx =
        ferrum_edge::plugins::RequestContext::new("127.0.0.1".into(), "GET".into(), "/".into());
    ratings_ctx.mesh_direction = Some(MeshTrafficDirection::Inbound);
    ratings_ctx.peer_spiffe_id = Some(
        ferrum_edge::identity::spiffe::SpiffeId::new("spiffe://cluster.local/ns/default/sa/client")
            .expect("valid SPIFFE ID"),
    );
    ratings_ctx.matched_proxy = Some(Arc::new(ratings_probe_proxy));
    ratings_ctx.service_waypoint_l7 = Some(Arc::new(
        ferrum_edge::modes::mesh::service_waypoint_l7::ServiceWaypointL7Context {
            target: ServiceWaypointL7Target {
                namespace: WAYPOINT_NAMESPACE.to_string(),
                service: "ratings".to_string(),
                service_port: 8080,
            },
            outer_baggage: None,
        },
    ));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let authz_result = rt.block_on(ferrum_edge::plugins::Plugin::authorize(
        &authz_plugin,
        &mut ratings_ctx,
    ));
    assert!(
        matches!(
            authz_result,
            ferrum_edge::plugins::PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "unbacked ratings must fail closed 403 under ServiceWaypoint authz: {authz_result:?}"
    );
    assert_eq!(
        ratings_ctx
            .metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("destination_scope_missing"),
        "AuthorizationPolicy scope lookup must NOT borrow reviews's workload for unbacked ratings"
    );

    // 6. A #7500 peer (`service_waypoint_http_routes: true`,
    //    `service_waypoint_l7_termination: false`) receives none of the #7501
    //    cross-namespace grant arrays (`authorized_cross_namespace_targets`,
    //    `cross_namespace_destination_workloads`), while ordinary #7500
    //    `service_waypoint_attachments` still survive intact.
    let mut legacy_request = request.clone();
    legacy_request.service_waypoint_l7_termination = false;
    let legacy_slice = served_slice(&config, &legacy_request);
    assert!(
        legacy_slice
            .http_routes
            .authorized_cross_namespace_targets
            .is_empty(),
        "a #7500 peer without service_waypoint_l7_termination receives no cross-ns grants"
    );
    assert!(
        legacy_slice
            .http_routes
            .cross_namespace_destination_workloads
            .is_empty(),
        "a #7500 peer without service_waypoint_l7_termination receives no cross-ns workloads"
    );
    let legacy_same_ns_cfg = cp_config(Some(binding("service")), &default_virtual_services());
    let legacy_same_ns_slice = served_slice(&legacy_same_ns_cfg, &legacy_request);
    assert!(
        !legacy_same_ns_slice
            .http_routes
            .service_waypoint_attachments
            .is_empty(),
        "ordinary #7500 service_waypoint_attachments still survive for a #7500 peer"
    );
    assert!(
        legacy_same_ns_slice
            .http_routes
            .authorized_cross_namespace_targets
            .is_empty()
            && legacy_same_ns_slice
                .http_routes
                .cross_namespace_destination_workloads
                .is_empty(),
        "#7500 peer never receives #7501 cross-namespace grant arrays"
    );
}

/// Sol r7 P2: when a bound HTTP Service and a bound stream-family (TCP) Service
/// share a backing pod `address:targetPort`, classifying that endpoint returns
/// `Ambiguous` (never misclassified as HTTP), while an unambiguous stream-family
/// endpoint stays `NotL7Target` (L4 relay).
#[test]
fn mixed_http_and_stream_backing_endpoint_is_ambiguous_while_unambiguous_l4_stays_not_l7() {
    use ferrum_edge::modes::mesh::config::{
        AppProtocol, ServicePort, ServiceTargetPort, WorkloadPort, WorkloadRef,
    };
    use ferrum_edge::modes::mesh::service_waypoint_l7::ServiceWaypointL7Routes;

    let mut cfg = cp_config(Some(binding("service")), &[]);
    {
        let mesh = cfg.mesh.as_mut().expect("mesh block");
        let reviews_wl = mesh
            .workloads
            .iter_mut()
            .find(|w| w.namespace == WAYPOINT_NAMESPACE && w.service_name == "reviews")
            .expect("reviews workload");
        reviews_wl.ports = vec![
            WorkloadPort {
                port: 9001,
                protocol: AppProtocol::Http,
                name: Some("http".to_string()),
            },
            WorkloadPort {
                port: 9002,
                protocol: AppProtocol::Tcp,
                name: Some("tcp-only".to_string()),
            },
        ];
        let reviews_spiffe = reviews_wl.spiffe_id.clone();
        let reviews_svc = mesh
            .services
            .iter_mut()
            .find(|s| s.namespace == WAYPOINT_NAMESPACE && s.name == "reviews")
            .expect("reviews service");
        reviews_svc.ports = vec![
            ServicePort {
                port: 8080,
                protocol: AppProtocol::Http,
                name: Some("http".to_string()),
                target_port: Some(ServiceTargetPort::Number(9001)),
            },
            // Stream-family port sharing targetPort 9001 with HTTP port 8080
            // PLUS an unambiguous stream-family port on targetPort 9002.
            ServicePort {
                port: 9000,
                protocol: AppProtocol::Tcp,
                name: Some("tcp-shared".to_string()),
                target_port: Some(ServiceTargetPort::Number(9001)),
            },
            ServicePort {
                port: 9002,
                protocol: AppProtocol::Tcp,
                name: Some("tcp-only".to_string()),
                target_port: Some(ServiceTargetPort::Number(9002)),
            },
            // UDP sharing targetPort 9001 with HTTP must NOT make HTTP ambiguous
            // (UDP uses connect-udp, never byte-stream HBONE CONNECT).
            ServicePort {
                port: 5353,
                protocol: AppProtocol::Udp,
                name: Some("udp-shared".to_string()),
                target_port: Some(ServiceTargetPort::Number(9003)),
            },
            ServicePort {
                port: 8081,
                protocol: AppProtocol::Http,
                name: Some("http-beside-udp".to_string()),
                target_port: Some(ServiceTargetPort::Number(9003)),
            },
        ];
        reviews_svc.workloads = vec![WorkloadRef {
            spiffe_id: reviews_spiffe,
        }];
    }
    let runtime = service_waypoint_runtime();
    let slice = served_slice(&cfg, &runtime.mesh_slice_request());
    let prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime)
        .expect("mixed HTTP/TCP bound Service materializes");
    let routes = ServiceWaypointL7Routes::build(&prepared);
    let index = routes.index();
    assert_eq!(
        index.classify_authority(REVIEWS_IP, 9001),
        ServiceWaypointConnectMode::Ambiguous,
        "a backing endpoint shared by bound HTTP and TCP ports must be refused as Ambiguous"
    );
    assert_eq!(
        index.classify_authority(REVIEWS_IP, 9002),
        ServiceWaypointConnectMode::NotL7Target,
        "an unambiguous stream-family backing endpoint must stay NotL7Target for the L4 relay"
    );
    assert!(
        matches!(
            index.classify_authority(&host("reviews", WAYPOINT_NAMESPACE), 8080),
            ServiceWaypointConnectMode::TerminateL7(ref t) if t.service == "reviews" && t.service_port == 8080
        ),
        "the unambiguous HTTP Service host:port still terminates L7"
    );
    assert!(
        matches!(
            index.classify_authority(REVIEWS_IP, 9003),
            ServiceWaypointConnectMode::TerminateL7(ref t) if t.service == "reviews" && t.service_port == 8081
        ),
        "a UDP port sharing a numeric targetPort with an HTTP port must NOT make byte-stream HBONE ambiguous"
    );
}

/// Sol r19 P2: an unbound ReferenceGrant cross-namespace target Service whose
/// sole backend is a waypoint-namespace WorkloadEntry must retain that
/// authorized attachment as a grant-only destination workload so the granted
/// leg materializes its upstream without leaking into ordinary routing or
/// `inbound_relay_destinations`.
#[test]
fn service_waypoint_unbound_granted_destination_preserves_waypoint_namespace_workload_entry() {
    use ferrum_edge::identity::spiffe::SpiffeId;
    use ferrum_edge::modes::mesh::config::WorkloadRef;

    const WORKLOAD_ENTRY_IP: &str = "10.42.9.9";

    let runtime = service_waypoint_runtime();
    let request = runtime.mesh_slice_request();
    let mut namespaces = default_virtual_services();
    namespaces[0]
        .1
        .push(k8s_service("billing", PAYMENTS_NAMESPACE));
    namespaces[0].1.push(reference_grant(
        "allow-billing",
        PAYMENTS_NAMESPACE,
        WAYPOINT_NAMESPACE,
        "billing",
    ));
    namespaces[0].1.push(K8sObject {
        api_version: "networking.istio.io/v1".to_string(),
        kind: "Sidecar".to_string(),
        metadata: K8sMetadata {
            name: "default".to_string(),
            uid: String::new(),
            namespace: WAYPOINT_NAMESPACE.to_string(),
            generation: None,
            labels: Default::default(),
            annotations: Default::default(),
            creation_timestamp: None,
            deletion_timestamp: None,
        },
        spec: json!({"egress": [{"hosts": ["./*", format!("{PAYMENTS_NAMESPACE}/*")]}]}),
        status: serde_json::Value::Object(serde_json::Map::new()),
    });
    namespaces[0].1.push(virtual_service(
        "ratings-to-billing",
        WAYPOINT_NAMESPACE,
        split_spec(
            &host("ratings", WAYPOINT_NAMESPACE),
            (&host("ratings", WAYPOINT_NAMESPACE), 90),
            (&host("billing", PAYMENTS_NAMESPACE), 10),
            None,
        ),
    ));

    let mut cfg = cp_config(Some(binding("service")), &namespaces);
    {
        let mesh = cfg.mesh.as_mut().expect("mesh block");
        let mut we = mesh
            .workloads
            .iter()
            .find(|w| w.namespace == PAYMENTS_NAMESPACE && w.service_name == "billing")
            .expect("billing workload")
            .clone();
        // Replace payments/billing's backends with solely a WorkloadEntry in
        // the waypoint's own namespace attached across namespaces to
        // payments/billing.
        mesh.workloads
            .retain(|w| !(w.namespace == PAYMENTS_NAMESPACE && w.service_name == "billing"));
        let we_spiffe = SpiffeId::new(format!(
            "spiffe://cluster.local/ns/{WAYPOINT_NAMESPACE}/sa/billing-we"
        ))
        .expect("valid SPIFFE ID");
        we.namespace = WAYPOINT_NAMESPACE.to_string();
        we.service_namespace = Some(PAYMENTS_NAMESPACE.to_string());
        we.service_name = "billing".to_string();
        we.addresses = vec![WORKLOAD_ENTRY_IP.to_string()];
        we.spiffe_id = we_spiffe.clone();
        mesh.workloads.push(we);

        let billing_svc = mesh
            .services
            .iter_mut()
            .find(|s| s.namespace == PAYMENTS_NAMESPACE && s.name == "billing")
            .expect("billing service");
        billing_svc.workloads = vec![WorkloadRef {
            spiffe_id: we_spiffe,
        }];
    }

    let slice = served_slice(&cfg, &request);
    assert!(
        slice
            .http_routes
            .cross_namespace_destination_workloads
            .iter()
            .any(|key| {
                key.namespace == WAYPOINT_NAMESPACE
                    && key.service_namespace == PAYMENTS_NAMESPACE
                    && key.service_name == "billing"
            }),
        "waypoint-namespace WorkloadEntry backing unbound granted target is recorded as grant-only"
    );

    let prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect(
        "unbound granted destination with sole waypoint-namespace WorkloadEntry materializes",
    );
    assert!(
        prepared
            .proxies
            .iter()
            .any(|p| p.namespace == WAYPOINT_NAMESPACE && p.id.contains("ratings-to-billing")),
        "granted route materializes on the ServiceWaypoint"
    );
    let xns_source = prepared
        .upstreams
        .iter()
        .find(|u| {
            u.namespace == PAYMENTS_NAMESPACE && u.id.starts_with("__mesh-out-vs-xns-src-upstream-")
        })
        .expect("cross-namespace destination source for payments/billing");
    assert!(
        xns_source
            .targets
            .iter()
            .any(|t| t.host == WORKLOAD_ENTRY_IP),
        "granted destination upstream targets the permitted waypoint-namespace WorkloadEntry"
    );
    assert!(
        !backing_addresses(&prepared)
            .iter()
            .any(|address| address.contains(WORKLOAD_ENTRY_IP)),
        "grant-only WorkloadEntry must not leak into inbound_relay_destinations"
    );
    let mesh = prepared.mesh.as_deref().expect("mesh block");
    assert!(
        !mesh
            .workloads
            .iter()
            .any(|w| w.addresses.iter().any(|a| a == WORKLOAD_ENTRY_IP)),
        "grant-only WorkloadEntry must stay split off the ordinary routing view"
    );
}

/// Sol r20 P2: a carried VirtualService route declared for one canonical alias
/// of a bound Service (e.g. `reviews.<ns>.svc.cluster.local`) must match inner
/// requests carrying any admitted alias of that Service (`reviews`,
/// `reviews.<ns>`, `reviews.<ns>.svc`, FQDN) rather than falling through to
/// `default_route`.
#[test]
fn service_waypoint_carried_route_matches_every_admitted_service_alias() {
    use ferrum_edge::modes::mesh::service_waypoint_l7::{
        ServiceWaypointL7Routes, ServiceWaypointL7Target,
    };

    let runtime = service_waypoint_runtime();
    let cfg = cp_config(
        Some(binding("service")),
        &[(
            WAYPOINT_NAMESPACE,
            vec![virtual_service(
                "reviews-fqdn-split",
                WAYPOINT_NAMESPACE,
                split_spec(
                    &host("reviews", WAYPOINT_NAMESPACE),
                    (&host("reviews", WAYPOINT_NAMESPACE), 90),
                    (&host("ratings", WAYPOINT_NAMESPACE), 10),
                    None,
                ),
            )],
        )],
    );
    let slice = served_slice(&cfg, &runtime.mesh_slice_request());
    let prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime)
        .expect("ServiceWaypoint FQDN VirtualService materializes");
    let routes = ServiceWaypointL7Routes::build(&prepared);
    let partition = routes
        .partition(&ServiceWaypointL7Target {
            namespace: WAYPOINT_NAMESPACE.to_string(),
            service: "reviews".to_string(),
            service_port: 8080,
        })
        .expect("reviews partition");

    for alias in [
        "reviews".to_string(),
        format!("reviews.{WAYPOINT_NAMESPACE}"),
        format!("reviews.{WAYPOINT_NAMESPACE}.svc"),
        host("reviews", WAYPOINT_NAMESPACE),
    ] {
        assert!(
            partition.admits_request_host(Some(&alias), Some(8080)),
            "partition must admit alias {alias}"
        );
        let matched = partition
            .resolve(&alias, "/api")
            .expect("alias resolves in partition");
        assert!(
            matched.proxy.id.contains("reviews-fqdn-split"),
            "admitted alias {alias} must select the bound VirtualService route, not default_route (got {})",
            matched.proxy.id
        );
    }
}

/// Sol r22/r23 P2: loopback IPs and `localhost` / `*.localhost` hostnames
/// listed as bound HTTP backing endpoints must never classify as `TerminateL7`
/// — all loopback-namespace CONNECT authorities fail closed through the relay
/// destination guard.
#[test]
fn service_waypoint_loopback_backing_endpoint_never_classifies_as_l7() {
    use ferrum_edge::modes::mesh::service_waypoint_l7::ServiceWaypointL7Routes;

    let mut cfg = cp_config(Some(binding("service")), &[]);
    {
        let mesh = cfg.mesh.as_mut().expect("mesh block");
        let reviews_wl = mesh
            .workloads
            .iter_mut()
            .find(|w| w.namespace == WAYPOINT_NAMESPACE && w.service_name == "reviews")
            .expect("reviews workload");
        reviews_wl.addresses = vec![
            "127.0.0.1".to_string(),
            "::1".to_string(),
            "localhost".to_string(),
            "app.localhost".to_string(),
        ];
    }
    let runtime = service_waypoint_runtime();
    let slice = served_slice(&cfg, &runtime.mesh_slice_request());
    let prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime)
        .expect("slice with loopback workload materializes");
    let routes = ServiceWaypointL7Routes::build(&prepared);
    let index = routes.index();
    for authority_host in [
        "127.0.0.1",
        "[::1]",
        "::1",
        "::ffff:127.0.0.1",
        "localhost",
        "localhost.",
        "LocalHost",
        "app.localhost",
        "APP.localhost.",
        "[10.96.0.10]",
        "[reviews.shop.svc.cluster.local]",
    ] {
        assert_eq!(
            index.classify_authority(authority_host, 8080),
            ServiceWaypointConnectMode::NotL7Target,
            "loopback or malformed bracketed CONNECT authority {authority_host}:8080 must never classify as TerminateL7"
        );
    }
}

/// Sol r23 P2: a multi-host VirtualService attached to a bound Service must not
/// carry an unbound Service's hostname into that bound Service's L7 partition
/// (`admits_request_host` must refuse the unbound Service's hostnames).
#[test]
fn service_waypoint_multi_host_virtual_service_strips_unbound_service_hosts() {
    use ferrum_edge::modes::mesh::service_waypoint_l7::{
        ServiceWaypointL7Routes, ServiceWaypointL7Target,
    };

    let runtime = service_waypoint_runtime();
    let mut spec = direct_spec(
        &host("reviews", WAYPOINT_NAMESPACE),
        &host("reviews", WAYPOINT_NAMESPACE),
        None,
    );
    spec["hosts"] = json!([
        host("reviews", WAYPOINT_NAMESPACE),
        host("billing", PAYMENTS_NAMESPACE),
        "billing.payments",
    ]);
    let cfg = cp_config(
        Some(binding("service")),
        &[(
            WAYPOINT_NAMESPACE,
            vec![virtual_service(
                "reviews-multi-host",
                WAYPOINT_NAMESPACE,
                spec,
            )],
        )],
    );
    let slice = served_slice(&cfg, &runtime.mesh_slice_request());
    let prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime)
        .expect("multi-host VirtualService materializes");
    let routes = ServiceWaypointL7Routes::build(&prepared);
    let partition = routes
        .partition(&ServiceWaypointL7Target {
            namespace: WAYPOINT_NAMESPACE.to_string(),
            service: "reviews".to_string(),
            service_port: 8080,
        })
        .expect("reviews partition");

    assert!(
        partition.admits_request_host(Some(&host("reviews", WAYPOINT_NAMESPACE)), Some(8080)),
        "bound Service host stays admitted"
    );
    assert!(
        !partition.admits_request_host(Some(&host("billing", PAYMENTS_NAMESPACE)), Some(8080)),
        "unbound Service FQDN must be stripped from bound Service partition"
    );
    assert!(
        !partition.admits_request_host(Some("billing.payments"), Some(8080)),
        "unbound Service short alias must be stripped from bound Service partition"
    );
}
