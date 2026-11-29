//! Gateway API GAMMA routes (`HTTPRoute` / `GRPCRoute` with `Service`
//! parentRefs) carried on Sidecar and NodeWaypoint mesh slices (issue #7538).
//!
//! The production halves end to end: the K8s translator writes the GAMMA mesh
//! route set and binding, `MeshSlice::from_gateway_config` projects it as a
//! control plane does, the slice crosses the native (JSON) and xDS
//! (`HttpRoutesCarrier`) wires unchanged, and
//! `prepare_gateway_config_from_mesh_slice` decodes and materializes it on the
//! data plane through the same checks VirtualService routes pass.

use ferrum_edge::RouterCache;
use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects,
};
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::modes::mesh::slice::{MeshSlice, MeshSliceRequest};
use ferrum_edge::modes::mesh::{
    MeshRuntimeConfig, MeshTopology, MeshTrafficDirection, prepare_gateway_config_from_mesh_slice,
};
use ferrum_edge::router_cache::{MeshRouteScope, MeshScopedResolution};
use ferrum_edge::xds::carrier::{MeshSliceCarrier, build_slice_carriers};
use serde_json::{Value, json};

use super::super::mesh_test_support::{
    DEFAULT_NAMESPACE, runtime_for_topology, service_for, workload_for,
};

const HOST: &str = "reviews.default.svc.cluster.local";

fn object(kind: &str, api_version: &str, namespace: &str, name: &str, spec: Value) -> K8sObject {
    K8sObject {
        api_version: api_version.to_string(),
        kind: kind.to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: format!("uid-{namespace}-{name}"),
            namespace: namespace.to_string(),
            generation: Some(1),
            labels: Default::default(),
            annotations: Default::default(),
            creation_timestamp: Some("2024-01-01T00:00:00Z".to_string()),
            deletion_timestamp: None,
        },
        spec,
        status: Value::Object(serde_json::Map::new()),
    }
}

fn k8s_service(namespace: &str, name: &str) -> K8sObject {
    object(
        "Service",
        "v1",
        namespace,
        name,
        json!({
            "selector": {"app": name},
            "clusterIP": "10.96.0.20",
            "ports": [{"name": "http", "port": 8080, "protocol": "TCP"}]
        }),
    )
}

/// A producer HTTPRoute on `default/reviews`: `/api` with `x-version: v2`
/// splits 50/50 between `reviews` and `ratings` and sets a request header.
fn gamma_route(namespace: &str, parent_namespace: &str, backend_namespace: &str) -> K8sObject {
    object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        namespace,
        "reviews-route",
        json!({
            "parentRefs": [{
                "group": "",
                "kind": "Service",
                "name": "reviews",
                "namespace": parent_namespace,
                "port": 8080
            }],
            "rules": [{
                "matches": [{
                    "path": {"type": "PathPrefix", "value": "/api"},
                    "headers": [{"name": "x-version", "value": "v2"}]
                }],
                "filters": [{
                    "type": "RequestHeaderModifier",
                    "requestHeaderModifier": {"set": [{"name": "x-routed-by", "value": "gamma"}]}
                }],
                "timeouts": {"request": "2s"},
                "backendRefs": [
                    {"name": "reviews", "namespace": backend_namespace, "port": 8080, "weight": 50},
                    {"name": "ratings", "namespace": backend_namespace, "port": 8080, "weight": 50}
                ]
            }]
        }),
    )
}

/// Translate `objects` and add the mesh inventory the routes reach.
fn translated_config(objects: &[K8sObject]) -> GatewayConfig {
    let translated = translate_k8s_objects(
        objects,
        K8sTranslationOptions::new(
            DEFAULT_NAMESPACE.to_string(),
            TrustDomain::new("cluster.local").expect("trust domain"),
        )
        .with_source_namespaces(vec![DEFAULT_NAMESPACE.to_string(), "clients".to_string()]),
    )
    .expect("snapshot translates");
    let mut config = translated.config;
    let reviews = workload_for(
        "reviews",
        DEFAULT_NAMESPACE,
        [("app", "reviews")],
        ["10.0.0.11"],
    );
    let ratings = workload_for(
        "ratings",
        DEFAULT_NAMESPACE,
        [("app", "ratings")],
        ["10.0.0.12"],
    );
    let mesh = config.mesh.get_or_insert_with(Box::default);
    mesh.services = vec![
        service_for("reviews", DEFAULT_NAMESPACE, &[&reviews]),
        service_for("ratings", DEFAULT_NAMESPACE, &[&ratings]),
    ];
    mesh.workloads = vec![reviews, ratings];
    config.normalize_fields();
    config.normalize_mesh_fields();
    config
}

fn producer_config() -> GatewayConfig {
    translated_config(&[
        k8s_service(DEFAULT_NAMESPACE, "reviews"),
        k8s_service(DEFAULT_NAMESPACE, "ratings"),
        gamma_route(DEFAULT_NAMESPACE, DEFAULT_NAMESPACE, DEFAULT_NAMESPACE),
    ])
}

fn slice_for(config: &GatewayConfig, runtime: &MeshRuntimeConfig) -> MeshSlice {
    MeshSlice::from_gateway_config(config, runtime.mesh_slice_request())
}

fn carried_ids(values: &[Value]) -> Vec<String> {
    values
        .iter()
        .filter_map(|value| value.get("id").and_then(Value::as_str))
        .map(str::to_string)
        .collect()
}

fn routed_proxy_id(
    prepared: &GatewayConfig,
    path: &str,
    direction: Option<MeshTrafficDirection>,
) -> Option<String> {
    let cache = RouterCache::new(prepared, 1024);
    match cache.resolve_mesh_scoped_route_for_test(
        Some(HOST),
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

/// Match a Gateway API `PathPrefix` literal inside serialized `mesh_route_dispatch`
/// JSON, accounting for `regex::escape` escaping `-` as `\-` (serialized as `\\-`
/// in JSON).
fn rule_matches_path_prefix(value: &Value, prefix: &str) -> bool {
    let text = value.to_string();
    let regex_json_escaped = prefix.replace('-', r"\\-");
    text.contains(prefix) || text.contains(&regex_json_escaped)
}

#[test]
fn gamma_routes_ride_the_sidecar_and_node_waypoint_slices_only() {
    let config = producer_config();
    let node_waypoint = slice_for(&config, &runtime_for_topology(MeshTopology::NodeWaypoint));
    let proxy_ids = carried_ids(&node_waypoint.http_routes.proxies);
    assert_eq!(
        proxy_ids.len(),
        1,
        "one route for the Service: {proxy_ids:?}"
    );
    assert!(proxy_ids[0].starts_with("istio-vs-gamma_service-"));
    let upstream_ids = carried_ids(&node_waypoint.http_routes.upstreams);
    assert_eq!(upstream_ids.len(), 1, "the weighted split upstream rides");
    assert!(upstream_ids[0].starts_with("istio-vs-upstream-gamma_httproute-"));
    for plugin in &node_waypoint.http_routes.plugin_configs {
        let owner = plugin
            .get("proxy_id")
            .and_then(Value::as_str)
            .expect("route plugins are proxy-scoped");
        assert!(proxy_ids.iter().any(|id| id == owner));
    }

    let sidecar = slice_for(&config, &runtime_for_topology(MeshTopology::Sidecar));
    assert_eq!(
        sidecar.http_routes, node_waypoint.http_routes,
        "one projection for both topologies"
    );

    for topology in [MeshTopology::Ambient, MeshTopology::ServiceWaypoint] {
        assert!(
            slice_for(&config, &runtime_for_topology(topology))
                .http_routes
                .is_empty(),
            "unbound {topology:?} is not served GAMMA routes"
        );
    }

    // Phase 2 (#7538): when the GAMMA parent and backend Services are bound to
    // a ServiceWaypoint, producer GAMMA routes project onto the ServiceWaypoint
    // slice so L7 partitions serve them over HBONE.
    let mut bound_config = config;
    bound_config
        .mesh
        .as_mut()
        .expect("mesh")
        .waypoint_bindings
        .push(ferrum_edge::modes::mesh::config::MeshWaypointBinding {
            name: "waypoint-sw".to_string(),
            namespace: DEFAULT_NAMESPACE.to_string(),
            waypoint_for: "service".to_string(),
            gateway_class_name: None,
            services: vec![
                ferrum_edge::modes::mesh::config::MeshWaypointServiceRef {
                    namespace: DEFAULT_NAMESPACE.to_string(),
                    name: "reviews".to_string(),
                },
                ferrum_edge::modes::mesh::config::MeshWaypointServiceRef {
                    namespace: DEFAULT_NAMESPACE.to_string(),
                    name: "ratings".to_string(),
                },
            ],
        });
    let mut sw_runtime = runtime_for_topology(MeshTopology::ServiceWaypoint);
    sw_runtime.waypoint_name = Some("waypoint-sw".to_string());
    let sw_slice = slice_for(&bound_config, &sw_runtime);
    assert!(
        !sw_slice.service_waypoint_bound_services.is_empty(),
        "ServiceWaypoint binding projected bound Services"
    );
    let sw_proxy_ids = carried_ids(&sw_slice.http_routes.proxies);
    assert_eq!(
        sw_proxy_ids, proxy_ids,
        "bound ServiceWaypoint must carry producer GAMMA routes: {:?}",
        sw_slice.http_routes
    );
    let sw_prepared = prepare_gateway_config_from_mesh_slice(&sw_slice, &sw_runtime)
        .expect("bound ServiceWaypoint materializes producer GAMMA routes");
    assert!(
        sw_prepared
            .proxies
            .iter()
            .any(|proxy| proxy.id == proxy_ids[0]),
        "bound ServiceWaypoint must materialize producer GAMMA proxy"
    );
}

/// F1: the same snapshot handed to a gateway (non-mesh) data plane, or seen on
/// an inbound mesh listener, serves nothing for a GAMMA route.
#[test]
fn a_gateway_listener_never_serves_a_gamma_route() {
    let config = producer_config();
    for path in ["/api/items", "/other"] {
        let routed = routed_proxy_id(&config, path, None);
        assert!(
            routed
                .as_deref()
                .is_none_or(|id| !id.starts_with("istio-vs-gamma_")),
            "a gateway listener given the translated snapshot must not route {path} to the \
             GAMMA proxy, got {routed:?}"
        );
        let inbound = routed_proxy_id(&config, path, Some(MeshTrafficDirection::Inbound));
        assert!(
            inbound
                .as_deref()
                .is_none_or(|id| !id.starts_with("istio-vs-gamma_")),
            "an inbound mesh listener never serves a GAMMA route, got {inbound:?}"
        );
    }
    assert!(
        routed_proxy_id(&config, "/api/items", Some(MeshTrafficDirection::Outbound))
            .is_some_and(|id| id.starts_with("istio-vs-gamma_")),
        "the outbound mesh listener does"
    );
}

fn workload_with_owned_ip(
    name: &str,
    namespace: &str,
    ip: &str,
) -> ferrum_edge::modes::mesh::config::Workload {
    let mut wl = workload_for(name, namespace, [], []);
    wl.selector
        .labels
        .insert("app".to_string(), name.to_string());
    wl.addresses = vec![ip.to_string()];
    wl
}

fn sidecar_importing(
    namespace: &str,
    name: &str,
    hosts: &[&str],
) -> ferrum_edge::modes::mesh::config::MeshSidecar {
    ferrum_edge::modes::mesh::config::MeshSidecar {
        name: name.to_string(),
        namespace: namespace.to_string(),
        workload_selector: None,
        egress: vec![ferrum_edge::modes::mesh::config::MeshSidecarEgress {
            hosts: hosts.iter().map(|h| (*h).to_string()).collect(),
            port: None,
        }],
        ingress: Vec::new(),
        ingress_declared: false,
        outbound_traffic_policy: None,
        egress_inherits_defaults: false,
    }
}

/// Phase 2 (#7538): a cross-namespace consumer route rides ONLY to its own
/// consumer namespace (authorizing the parent namespace's Service targets on
/// the slice), never affects other namespaces, and is NEVER admitted onto a
/// ServiceWaypoint (producer-only anti-hijack guard).
#[test]
fn a_cross_namespace_consumer_route_rides_only_its_own_namespace_and_never_service_waypoint() {
    let mut config = translated_config(&[
        k8s_service(DEFAULT_NAMESPACE, "reviews"),
        k8s_service(DEFAULT_NAMESPACE, "ratings"),
        gamma_route("clients", DEFAULT_NAMESPACE, DEFAULT_NAMESPACE),
    ]);
    config
        .mesh
        .as_mut()
        .expect("mesh")
        .sidecars
        .push(sidecar_importing(
            "clients",
            "clients-imports-default",
            &["./*", "default/*"],
        ));
    let node_waypoint = runtime_for_topology(MeshTopology::NodeWaypoint);
    for namespace in [DEFAULT_NAMESPACE, "other"] {
        let request = MeshSliceRequest {
            namespace: namespace.to_string(),
            ..node_waypoint.mesh_slice_request()
        };
        assert!(
            MeshSlice::from_gateway_config(&config, request)
                .http_routes
                .is_empty(),
            "{namespace}: a consumer route never affects another namespace's traffic"
        );
    }

    let mut clients_runtime = runtime_for_topology(MeshTopology::Sidecar);
    clients_runtime.namespace = "clients".to_string();
    clients_runtime.sidecar_enforced = true;
    let clients_slice = slice_for(&config, &clients_runtime);
    let proxy_ids = carried_ids(&clients_slice.http_routes.proxies);
    assert_eq!(
        proxy_ids.len(),
        1,
        "consumer namespace receives its cross-namespace consumer GAMMA route: {proxy_ids:?}"
    );
    let prepared = prepare_gateway_config_from_mesh_slice(&clients_slice, &clients_runtime)
        .expect("consumer cross-namespace GAMMA slice materializes cleanly");
    assert!(
        prepared
            .proxies
            .iter()
            .any(|proxy| proxy.id == proxy_ids[0]),
        "consumer GAMMA proxy materializes in consumer namespace"
    );

    // Binding `default/reviews` to a ServiceWaypoint must NEVER admit the
    // consumer route from `clients` (neither in `default` nor in `clients`).
    config.mesh.as_mut().expect("mesh").waypoint_bindings.push(
        ferrum_edge::modes::mesh::config::MeshWaypointBinding {
            name: "waypoint-sw".to_string(),
            namespace: DEFAULT_NAMESPACE.to_string(),
            waypoint_for: "service".to_string(),
            gateway_class_name: None,
            services: vec![
                ferrum_edge::modes::mesh::config::MeshWaypointServiceRef {
                    namespace: DEFAULT_NAMESPACE.to_string(),
                    name: "reviews".to_string(),
                },
                ferrum_edge::modes::mesh::config::MeshWaypointServiceRef {
                    namespace: DEFAULT_NAMESPACE.to_string(),
                    name: "ratings".to_string(),
                },
            ],
        },
    );
    for wp_ns in [DEFAULT_NAMESPACE, "clients"] {
        let mut sw_runtime = runtime_for_topology(MeshTopology::ServiceWaypoint);
        sw_runtime.namespace = wp_ns.to_string();
        sw_runtime.waypoint_name = Some("waypoint-sw".to_string());
        assert!(
            slice_for(&config, &sw_runtime).http_routes.is_empty(),
            "ServiceWaypoint in {wp_ns} must never admit a consumer GAMMA route"
        );
    }
}

/// Phase 2 (#7538): a producer GAMMA route in `default` projects to clients in
/// `clients` (re-homing the slice to `clients` and authorizing `default`
/// backends), obeys restrictive Sidecar egress, and yields to a `clients`
/// consumer route per GEP-1294.
#[test]
fn producer_gamma_route_projects_cross_namespace_obeys_sidecar_and_yields_to_consumer_override() {
    let base_config = producer_config();
    let mut config = base_config.clone();
    config
        .mesh
        .as_mut()
        .expect("mesh")
        .sidecars
        .push(sidecar_importing(
            "clients",
            "clients-imports-default",
            &["./*", "default/*"],
        ));

    // 1. Cross-namespace client in `clients` receives the producer GAMMA route
    //    re-homed into `clients` and materializes it cleanly.
    let mut clients_runtime = runtime_for_topology(MeshTopology::Sidecar);
    clients_runtime.namespace = "clients".to_string();
    clients_runtime.sidecar_enforced = true;
    let clients_slice = slice_for(&config, &clients_runtime);
    let producer_ids = carried_ids(&clients_slice.http_routes.proxies);
    assert_eq!(
        producer_ids.len(),
        1,
        "cross-namespace client receives producer GAMMA route: {producer_ids:?}"
    );
    assert_eq!(
        clients_slice.http_routes.proxies[0]
            .get("namespace")
            .and_then(Value::as_str),
        Some("clients"),
        "projected producer GAMMA route is re-homed to subscriber namespace"
    );
    let prepared = prepare_gateway_config_from_mesh_slice(&clients_slice, &clients_runtime)
        .expect("re-homed cross-namespace producer GAMMA route materializes");
    assert!(
        prepared
            .proxies
            .iter()
            .any(|proxy| proxy.id == producer_ids[0]),
        "re-homed producer GAMMA proxy materializes for cross-namespace client"
    );

    // 2. Restrictive Sidecar in `clients` that does NOT import `default/reviews`
    //    must not receive the producer GAMMA route.
    let mut restricted = base_config.clone();
    restricted.mesh.as_mut().expect("mesh").sidecars.push(
        ferrum_edge::modes::mesh::config::MeshSidecar {
            name: "clients-only".to_string(),
            namespace: "clients".to_string(),
            workload_selector: None,
            egress: vec![ferrum_edge::modes::mesh::config::MeshSidecarEgress {
                hosts: vec!["./*".to_string()],
                port: None,
            }],
            ingress: Vec::new(),
            ingress_declared: false,
            outbound_traffic_policy: None,
            egress_inherits_defaults: false,
        },
    );
    let mut strict_clients_runtime = clients_runtime.clone();
    strict_clients_runtime.sidecar_enforced = true;
    assert!(
        slice_for(&restricted, &strict_clients_runtime)
            .http_routes
            .is_empty(),
        "strict Sidecar that does not import default/reviews must not receive its producer GAMMA route"
    );

    // 3. GEP-1294 consumer override: when `clients` defines a consumer route
    //    for `default/reviews`, `clients` receives ONLY its consumer route
    //    (targeting `default/reviews`), while `default` still receives
    //    its producer route.
    let consumer_override = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        "clients",
        "reviews-consumer-override",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "namespace": DEFAULT_NAMESPACE, "port": 8080}],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/override"}}],
                "backendRefs": [{"name": "reviews", "namespace": DEFAULT_NAMESPACE, "port": 8080}]
            }]
        }),
    );
    let mut combined = translated_config(&[
        k8s_service(DEFAULT_NAMESPACE, "reviews"),
        k8s_service(DEFAULT_NAMESPACE, "ratings"),
        gamma_route(DEFAULT_NAMESPACE, DEFAULT_NAMESPACE, DEFAULT_NAMESPACE),
        consumer_override,
    ]);
    combined
        .mesh
        .as_mut()
        .expect("mesh")
        .sidecars
        .push(sidecar_importing(
            "clients",
            "clients-imports-default",
            &["./*", "default/*"],
        ));
    let clients_override_slice = slice_for(&combined, &clients_runtime);
    assert_eq!(
        clients_override_slice.http_routes.proxies.len(),
        1,
        "GEP-1294 consumer override must suppress the producer route in `clients`"
    );
    let clients_dispatch = clients_override_slice
        .http_routes
        .plugin_configs
        .iter()
        .find(|p| p.get("plugin_name").and_then(Value::as_str) == Some("mesh_route_dispatch"))
        .expect("consumer dispatch plugin");
    assert!(
        clients_dispatch.to_string().contains("/override"),
        "consumer namespace must receive its own /override rule, got {clients_dispatch}"
    );
    assert!(
        !clients_dispatch.to_string().contains("/api"),
        "producer /api rule must be overridden in `clients`, got {clients_dispatch}"
    );

    let default_slice = slice_for(&combined, &runtime_for_topology(MeshTopology::Sidecar));
    let default_dispatch = default_slice
        .http_routes
        .plugin_configs
        .iter()
        .find(|p| p.get("plugin_name").and_then(Value::as_str) == Some("mesh_route_dispatch"))
        .expect("producer dispatch plugin");
    assert!(
        default_dispatch.to_string().contains("/api"),
        "producer namespace must retain its /api rule, got {default_dispatch}"
    );

    // 4. Positive strict-Sidecar cross-namespace import (sidecar_enforced = true):
    //    importing `default/reviews` + `default/ratings` carries the producer GAMMA
    //    route cleanly, whereas restricting egress to a different frontend port
    //    (e.g. 9090) withdraws the GAMMA route covering frontend port 8080.
    let mut importing_sidecar = base_config.clone();
    importing_sidecar
        .mesh
        .as_mut()
        .expect("mesh")
        .sidecars
        .push(ferrum_edge::modes::mesh::config::MeshSidecar {
            name: "clients-imports-reviews".to_string(),
            namespace: "clients".to_string(),
            workload_selector: None,
            egress: vec![ferrum_edge::modes::mesh::config::MeshSidecarEgress {
                hosts: vec![
                    "default/reviews.default.svc.cluster.local".to_string(),
                    "default/ratings.default.svc.cluster.local".to_string(),
                ],
                port: Some(8080),
            }],
            ingress: Vec::new(),
            ingress_declared: false,
            outbound_traffic_policy: None,
            egress_inherits_defaults: false,
        });
    let importing_slice = slice_for(&importing_sidecar, &strict_clients_runtime);
    assert_eq!(
        carried_ids(&importing_slice.http_routes.proxies).len(),
        1,
        "strict Sidecar importing parent + backend ports must carry cross-ns producer GAMMA route"
    );

    let mut wrong_frontend_port = base_config.clone();
    wrong_frontend_port
        .mesh
        .as_mut()
        .expect("mesh")
        .sidecars
        .push(ferrum_edge::modes::mesh::config::MeshSidecar {
            name: "clients-wrong-frontend-port".to_string(),
            namespace: "clients".to_string(),
            workload_selector: None,
            egress: vec![
                ferrum_edge::modes::mesh::config::MeshSidecarEgress {
                    hosts: vec!["default/reviews.default.svc.cluster.local".to_string()],
                    port: Some(9090),
                },
                ferrum_edge::modes::mesh::config::MeshSidecarEgress {
                    hosts: vec!["default/ratings.default.svc.cluster.local".to_string()],
                    port: Some(8080),
                },
            ],
            ingress: Vec::new(),
            ingress_declared: false,
            outbound_traffic_policy: None,
            egress_inherits_defaults: false,
        });
    assert!(
        slice_for(&wrong_frontend_port, &strict_clients_runtime)
            .http_routes
            .is_empty(),
        "strict Sidecar excluding the GAMMA parent frontend port (8080) must withhold the route"
    );

    // 5. Unservable local consumer route must NOT suppress a valid producer
    //    GAMMA route: if the consumer targets a backend (`clients/blocked-svc`)
    //    excluded by strict Sidecar egress, the producer route for `default/reviews`
    //    still rides cleanly.
    let blocked_consumer = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        "clients",
        "reviews-blocked-consumer",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "namespace": DEFAULT_NAMESPACE, "port": 8080}],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/blocked"}}],
                "backendRefs": [{"name": "blocked-svc", "namespace": "clients", "port": 8080}]
            }]
        }),
    );
    let mut blocked_combined = translated_config(&[
        k8s_service(DEFAULT_NAMESPACE, "reviews"),
        k8s_service(DEFAULT_NAMESPACE, "ratings"),
        k8s_service("clients", "blocked-svc"),
        gamma_route(DEFAULT_NAMESPACE, DEFAULT_NAMESPACE, DEFAULT_NAMESPACE),
        blocked_consumer,
    ]);
    let blocked_wl = workload_for(
        "blocked-svc",
        "clients",
        [("app", "blocked-svc")],
        ["10.0.1.99"],
    );
    let mesh = blocked_combined.mesh.as_mut().expect("mesh");
    mesh.services
        .push(service_for("blocked-svc", "clients", &[&blocked_wl]));
    mesh.workloads.push(blocked_wl);
    mesh.sidecars
        .push(ferrum_edge::modes::mesh::config::MeshSidecar {
            name: "clients-blocks-local-consumer-target".to_string(),
            namespace: "clients".to_string(),
            workload_selector: None,
            egress: vec![ferrum_edge::modes::mesh::config::MeshSidecarEgress {
                hosts: vec![
                    "default/reviews.default.svc.cluster.local".to_string(),
                    "default/ratings.default.svc.cluster.local".to_string(),
                ],
                port: Some(8080),
            }],
            ingress: Vec::new(),
            ingress_declared: false,
            outbound_traffic_policy: None,
            egress_inherits_defaults: false,
        });
    let fallback_producer_slice = slice_for(&blocked_combined, &strict_clients_runtime);
    let fallback_dispatch = fallback_producer_slice
        .http_routes
        .plugin_configs
        .iter()
        .find(|p| p.get("plugin_name").and_then(Value::as_str) == Some("mesh_route_dispatch"))
        .expect("producer dispatch survives when local consumer is unservable");
    assert!(
        fallback_dispatch.to_string().contains("/api"),
        "unservable consumer must not suppress valid producer route: {fallback_dispatch}"
    );
    assert!(
        !fallback_dispatch.to_string().contains("/blocked"),
        "unservable consumer rule must not ride: {fallback_dispatch}"
    );

    // 6. Multi-tenant NodeWaypoint isolation: when `clients` has a consumer
    //    GAMMA route (no filters) AND `default` has a producer GAMMA route
    //    (with a `RequestHeaderModifier` filter) for `default/reviews`, a
    //    NodeWaypoint subscribed under `clients` guards the consumer rules with
    //    `source_namespace: "clients"`, appends a 404 override barrier for
    //    `clients`, retains the producer's `/api` rule for all other source
    //    namespaces, AND merges the producer's `request_transformer` via a
    //    valid `PluginAssociation` + consumer-bound plugin ID so the merged
    //    slice decodes and materializes cleanly.
    let mut clients_nw_runtime = runtime_for_topology(MeshTopology::NodeWaypoint);
    clients_nw_runtime.namespace = "clients".to_string();
    clients_nw_runtime.sidecar_enforced = true;
    let nw_slice = slice_for(&combined, &clients_nw_runtime);
    assert_eq!(nw_slice.http_routes.proxies.len(), 1);
    let nw_dispatch = nw_slice
        .http_routes
        .plugin_configs
        .iter()
        .find(|p| p.get("plugin_name").and_then(Value::as_str) == Some("mesh_route_dispatch"))
        .expect("NodeWaypoint merged dispatch plugin");
    ferrum_edge::plugins::mesh_route_dispatch::MeshRouteDispatchConfig::from_value_normalized(
        &nw_dispatch["config"],
    )
    .expect("NodeWaypoint merged consumer+producer dispatch config passes validation");
    let nw_rules = nw_dispatch["config"]["rules"]
        .as_array()
        .expect("NodeWaypoint rules array");
    assert!(
        nw_rules.len() >= 3,
        "expected consumer rule + 404 barrier + producer rule, got {nw_rules:?}"
    );
    assert_eq!(
        nw_rules[0]["match"]["source_namespace"],
        json!("clients"),
        "consumer rule must be guarded by attested source_namespace on NodeWaypoint"
    );
    assert_eq!(
        nw_rules[1]["match"]["source_namespace"],
        json!("clients"),
        "consumer override 404 barrier must guard clients"
    );
    assert_eq!(nw_rules[1]["fault"]["abort"]["status_code"], json!(404));
    assert!(
        nw_rules[2..].iter().any(|rule| {
            rule["match"]["source_namespace"].is_null() && rule.to_string().contains("/api")
        }),
        "producer /api rule must remain reachable for other source namespaces on NodeWaypoint: {nw_rules:?}"
    );
    let nw_prepared = prepare_gateway_config_from_mesh_slice(&nw_slice, &clients_nw_runtime)
        .expect("NodeWaypoint merged consumer+producer GAMMA slice with producer transformer materializes");
    nw_prepared
        .validate_upstream_references()
        .expect("merged NodeWaypoint GAMMA upstreams resolve cleanly");
    assert!(
        nw_prepared
            .proxies
            .iter()
            .any(|p| p.id.starts_with("istio-vs-gamma_"))
    );
    assert!(
        nw_prepared
            .plugin_configs
            .iter()
            .any(|p| p.plugin_name == "request_transformer"
                && p.id.starts_with("istio-vs-req-xform-istio-vs-gamma_")),
        "producer request_transformer must be re-bound onto consumer proxy with valid PluginAssociation"
    );

    // 7. Dual-port Service (8080 + 9090): GAMMA route attached ONLY to 8080
    //    must still ride on a strict Sidecar importing ONLY port 8080, while
    //    the translator-generated pass-through rule for uncovered port 9090 is
    //    withheld.
    let dual_port_svc = object(
        "Service",
        "v1",
        DEFAULT_NAMESPACE,
        "reviews",
        json!({
            "selector": {"app": "reviews"},
            "clusterIP": "10.96.0.20",
            "ports": [
                {"name": "http", "port": 8080, "protocol": "TCP"},
                {"name": "http-alt", "port": 9090, "protocol": "TCP"}
            ]
        }),
    );
    let mut dual_port_cfg = translated_config(&[
        dual_port_svc,
        k8s_service(DEFAULT_NAMESPACE, "ratings"),
        gamma_route(DEFAULT_NAMESPACE, DEFAULT_NAMESPACE, DEFAULT_NAMESPACE),
    ]);
    let dual_mesh = dual_port_cfg.mesh.as_mut().expect("mesh");
    if let Some(reviews_svc) = dual_mesh.services.iter_mut().find(|s| s.name == "reviews") {
        reviews_svc
            .ports
            .push(ferrum_edge::modes::mesh::config::ServicePort {
                name: Some("http-alt".to_string()),
                port: 9090,
                protocol: ferrum_edge::modes::mesh::config::AppProtocol::Http,
                target_port: Some(ferrum_edge::modes::mesh::config::ServiceTargetPort::Number(
                    9090,
                )),
            });
    }
    dual_mesh
        .sidecars
        .push(ferrum_edge::modes::mesh::config::MeshSidecar {
            name: "clients-only-8080".to_string(),
            namespace: "clients".to_string(),
            workload_selector: None,
            egress: vec![ferrum_edge::modes::mesh::config::MeshSidecarEgress {
                hosts: vec![
                    "default/reviews.default.svc.cluster.local".to_string(),
                    "default/ratings.default.svc.cluster.local".to_string(),
                ],
                port: Some(8080),
            }],
            ingress: Vec::new(),
            ingress_declared: false,
            outbound_traffic_policy: None,
            egress_inherits_defaults: false,
        });
    let dual_slice = slice_for(&dual_port_cfg, &strict_clients_runtime);
    assert_eq!(
        carried_ids(&dual_slice.http_routes.proxies).len(),
        1,
        "attached port 8080 route must still ride when uncovered port 9090 is excluded by Sidecar"
    );
    let dual_dispatch = dual_slice
        .http_routes
        .plugin_configs
        .iter()
        .find(|p| p.get("plugin_name").and_then(Value::as_str) == Some("mesh_route_dispatch"))
        .expect("dual-port dispatch");
    let dual_rules = dual_dispatch["config"]["rules"]
        .as_array()
        .expect("dual rules");
    assert!(
        dual_rules
            .iter()
            .all(|rule| rule["match"]["port"] != json!(9090)),
        "excluded port 9090 pass-through rule must be withheld: {dual_rules:?}"
    );

    // 8. Consumer GAMMA route targeting ONLY local backends while `sidecar_enforced`
    //    is false: the CP filter AND slice builder retain a metadata-only
    //    (endpoint-free) parent `MeshService` for `default/reviews` so outbound
    //    VIP routing (`mesh_http_egress_by_vip`) still indexes its ClusterIP
    //    without leaking foreign pod endpoints, while respecting CP scope and
    //    bearer ceilings.
    let mut local_only_consumer = translated_config(&[
        k8s_service(DEFAULT_NAMESPACE, "reviews"),
        k8s_service("clients", "reviews"),
        k8s_service("clients", "ratings"),
        gamma_route("clients", DEFAULT_NAMESPACE, "clients"),
    ]);
    let clients_reviews_wl =
        workload_for("reviews", "clients", [("app", "reviews")], ["10.0.2.11"]);
    let clients_ratings_wl =
        workload_for("ratings", "clients", [("app", "ratings")], ["10.0.2.12"]);
    let local_mesh = local_only_consumer.mesh.as_mut().expect("mesh");
    local_mesh
        .services
        .iter_mut()
        .find(|s| s.namespace == DEFAULT_NAMESPACE && s.name == "reviews")
        .expect("default/reviews service")
        .cluster_ips = vec!["10.96.0.20".to_string()];
    local_mesh
        .services
        .push(service_for("reviews", "clients", &[&clients_reviews_wl]));
    local_mesh
        .services
        .push(service_for("ratings", "clients", &[&clients_ratings_wl]));
    local_mesh.workloads.push(clients_reviews_wl);
    local_mesh.workloads.push(clients_ratings_wl);
    local_only_consumer.normalize_fields();
    local_only_consumer.normalize_mesh_fields();

    let mut unenforced_clients = runtime_for_topology(MeshTopology::Sidecar);
    unenforced_clients.namespace = "clients".to_string();
    let unenforced_req = unenforced_clients.mesh_slice_request();
    let both_ns: std::collections::HashSet<String> =
        [DEFAULT_NAMESPACE.to_string(), "clients".to_string()].into();
    let clients_only: std::collections::HashSet<String> = ["clients".to_string()].into();

    // Narrow CP scope or bearer ceiling excluding `default` must NOT retain
    // `default/reviews` metadata.
    let denied_parent_cp = ferrum_edge::_test_support::filter_config_to_mesh_request_for_test(
        &local_only_consumer,
        &unenforced_req,
        &ferrum_edge::grpc::cp_server::CpScope::Set(clients_only.clone()),
        Some(&both_ns),
    );
    assert!(
        MeshSlice::from_gateway_config(&denied_parent_cp, unenforced_req.clone())
            .services
            .iter()
            .all(|s| !(s.namespace == DEFAULT_NAMESPACE && s.name == "reviews")),
        "CP scope excluding parent namespace must not leak parent Service metadata"
    );
    let denied_parent_bearer = ferrum_edge::_test_support::filter_config_to_mesh_request_for_test(
        &local_only_consumer,
        &unenforced_req,
        &ferrum_edge::grpc::cp_server::CpScope::Set(both_ns.clone()),
        Some(&clients_only),
    );
    assert!(
        MeshSlice::from_gateway_config(&denied_parent_bearer, unenforced_req.clone())
            .services
            .iter()
            .all(|s| !(s.namespace == DEFAULT_NAMESPACE && s.name == "reviews")),
        "bearer ceiling excluding parent namespace must not leak parent Service metadata"
    );

    let cp_filtered_local_only = ferrum_edge::_test_support::filter_config_to_mesh_request_for_test(
        &local_only_consumer,
        &unenforced_req,
        &ferrum_edge::grpc::cp_server::CpScope::Set(both_ns),
        None,
    );
    let local_only_slice = MeshSlice::from_gateway_config(&cp_filtered_local_only, unenforced_req);
    let parent_meta = local_only_slice
        .services
        .iter()
        .find(|s| s.namespace == DEFAULT_NAMESPACE && s.name == "reviews")
        .expect("CP-filtered slice retains metadata-only parent Service for VIP indexing");
    assert!(
        parent_meta.workloads.is_empty(),
        "metadata-only parent Service must not leak foreign workloads"
    );
    assert_eq!(parent_meta.cluster_ips, vec!["10.96.0.20".to_string()]);
    let local_only_prepared =
        prepare_gateway_config_from_mesh_slice(&local_only_slice, &unenforced_clients)
            .expect("CP-filtered local-only consumer GAMMA slice materializes");
    let local_only_router = RouterCache::new(&local_only_prepared, 1024);
    let vip_proxy_id = local_only_router
        .mesh_http_egress_by_vip_proxy_id_for_test("10.96.0.20:8080".parse().expect("vip"))
        .expect("CP-filtered local-only consumer GAMMA route must be indexed by parent ClusterIP");
    assert!(
        vip_proxy_id.starts_with("istio-vs-gamma_"),
        "expected consumer GAMMA proxy on parent VIP 10.96.0.20:8080, got {vip_proxy_id}"
    );
}

/// Phase 2 (#7538): when merging a consumer GAMMA route (60 splits, valid on
/// its own) and a producer GAMMA route (5 splits, valid on its own) on a shared
/// `NodeWaypoint` would exceed `MAX_WEIGHTED_SPLITS` (64), reconciliation
/// withholds the unmergeable consumer override and transplants the standalone
/// producer cleanly. Also verifies the mixed-split branch overflow case: 60
/// flattened local consumer splits over 2 local Services + 1 producer split
/// expanding into 4 cross-namespace legs (61 <= 64 splits, but 65 > 64 authz
/// entries including the proxy placeholder) preserves the standalone producer.
#[test]
fn node_waypoint_gamma_merge_preserves_producer_when_combined_splits_exceed_limit() {
    let split_count = 60usize;
    let consumer_rules: Vec<Value> = (0..split_count)
        .map(|idx| {
            let w1 = 1 + idx as u64;
            let w2 = 200 - w1;
            json!({
                "matches": [{"path": {"type": "PathPrefix", "value": format!("/c-{idx}")}}],
                "backendRefs": [
                    {"name": "reviews", "namespace": DEFAULT_NAMESPACE, "port": 8080, "weight": w1},
                    {"name": "ratings", "namespace": DEFAULT_NAMESPACE, "port": 8080, "weight": w2}
                ]
            })
        })
        .collect();
    let producer_five_splits = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-producer-splits",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "port": 8080}],
            "rules": (0..5usize).map(|idx| {
                let path = if idx == 0 { "/api".to_string() } else { format!("/api-v{}", idx + 1) };
                let w1 = 10 + (idx as u64) * 15;
                json!({
                    "matches": [{"path": {"type": "PathPrefix", "value": path}}],
                    "backendRefs": [
                        {"name": "reviews", "namespace": DEFAULT_NAMESPACE, "port": 8080, "weight": w1},
                        {"name": "ratings", "namespace": DEFAULT_NAMESPACE, "port": 8080, "weight": 100 - w1}
                    ]
                })
            }).collect::<Vec<_>>()
        }),
    );
    let big_consumer = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        "clients",
        "reviews-60-splits",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "namespace": DEFAULT_NAMESPACE, "port": 8080}],
            "rules": consumer_rules
        }),
    );
    let mut combined = translated_config(&[
        k8s_service(DEFAULT_NAMESPACE, "reviews"),
        k8s_service(DEFAULT_NAMESPACE, "ratings"),
        producer_five_splits,
        big_consumer,
    ]);
    combined
        .mesh
        .as_mut()
        .expect("mesh")
        .sidecars
        .push(sidecar_importing(
            "clients",
            "clients-imports-default",
            &["./*", "default/*"],
        ));

    let mut clients_nw_runtime = runtime_for_topology(MeshTopology::NodeWaypoint);
    clients_nw_runtime.namespace = "clients".to_string();
    clients_nw_runtime.sidecar_enforced = true;
    let nw_slice = slice_for(&combined, &clients_nw_runtime);
    assert_eq!(
        nw_slice.http_routes.proxies.len(),
        1,
        "standalone producer GAMMA route must survive when consumer+producer merge exceeds MAX_WEIGHTED_SPLITS"
    );
    let nw_dispatch = nw_slice
        .http_routes
        .plugin_configs
        .iter()
        .find(|p| p.get("plugin_name").and_then(Value::as_str) == Some("mesh_route_dispatch"))
        .expect("surviving producer dispatch plugin");
    assert!(
        nw_dispatch.to_string().contains("/api"),
        "standalone producer /api rule must survive unconsumed: {nw_dispatch}"
    );
    assert!(
        !rule_matches_path_prefix(nw_dispatch, "/c-0"),
        "oversized consumer merge must be withheld rather than merged into 65 splits: {nw_dispatch}"
    );
    let prepared = prepare_gateway_config_from_mesh_slice(&nw_slice, &clients_nw_runtime)
        .expect("surviving standalone producer GAMMA route materializes cleanly on NodeWaypoint");
    assert!(
        prepared
            .proxies
            .iter()
            .any(|p| p.id.starts_with("istio-vs-gamma_")),
        "standalone producer GAMMA proxy must pass data-plane admission"
    );

    // Mixed-split branch overflow: 60 flattened local consumer splits over two
    // local Services + 1 producer split expanding into 4 cross-namespace legs
    // (61 <= 64 splits, but 65 > 64 NodeWaypoint authz entries including the
    // proxy placeholder). Must withhold the consumer override and keep the
    // standalone producer intact.
    let mixed_consumer_rules: Vec<Value> = (0..60usize)
        .map(|idx| {
            let w1 = 1 + idx as u64;
            let w2 = 200 - w1;
            json!({
                "matches": [{"path": {"type": "PathPrefix", "value": format!("/ml-{idx}")}}],
                "backendRefs": [
                    {"name": "local-a", "namespace": "clients", "port": 8080, "weight": w1},
                    {"name": "local-b", "namespace": "clients", "port": 8080, "weight": w2}
                ]
            })
        })
        .collect();
    let mixed_producer = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-mixed-producer",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "port": 8080}],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/mixed-prod"}}],
                "backendRefs": [
                    {"name": "xns-leg-0", "namespace": DEFAULT_NAMESPACE, "port": 8080, "weight": 25},
                    {"name": "xns-leg-1", "namespace": DEFAULT_NAMESPACE, "port": 8080, "weight": 25},
                    {"name": "xns-leg-2", "namespace": DEFAULT_NAMESPACE, "port": 8080, "weight": 25},
                    {"name": "xns-leg-3", "namespace": DEFAULT_NAMESPACE, "port": 8080, "weight": 25}
                ]
            }]
        }),
    );
    let mixed_consumer = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        "clients",
        "reviews-mixed-consumer",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "namespace": DEFAULT_NAMESPACE, "port": 8080}],
            "rules": mixed_consumer_rules
        }),
    );
    let mut mixed_cfg = translated_config(&[
        k8s_service(DEFAULT_NAMESPACE, "reviews"),
        k8s_service(DEFAULT_NAMESPACE, "xns-leg-0"),
        k8s_service(DEFAULT_NAMESPACE, "xns-leg-1"),
        k8s_service(DEFAULT_NAMESPACE, "xns-leg-2"),
        k8s_service(DEFAULT_NAMESPACE, "xns-leg-3"),
        k8s_service("clients", "local-a"),
        k8s_service("clients", "local-b"),
        mixed_producer,
        mixed_consumer,
    ]);
    let mixed_mesh = mixed_cfg.mesh.as_mut().expect("mesh");
    for (idx, name) in ["xns-leg-0", "xns-leg-1", "xns-leg-2", "xns-leg-3"]
        .into_iter()
        .enumerate()
    {
        let ip = format!("10.0.60.{}", idx + 1);
        let wl = workload_with_owned_ip(name, DEFAULT_NAMESPACE, &ip);
        mixed_mesh
            .services
            .push(service_for(name, DEFAULT_NAMESPACE, &[&wl]));
        mixed_mesh.workloads.push(wl);
    }
    for (idx, name) in ["local-a", "local-b"].into_iter().enumerate() {
        let ip = format!("10.0.61.{}", idx + 1);
        let wl = workload_with_owned_ip(name, "clients", &ip);
        mixed_mesh
            .services
            .push(service_for(name, "clients", &[&wl]));
        mixed_mesh.workloads.push(wl);
    }
    mixed_mesh.sidecars.push(sidecar_importing(
        "clients",
        "clients-imports-default",
        &["./*", "default/*"],
    ));
    mixed_cfg.normalize_fields();
    mixed_cfg.normalize_mesh_fields();

    let mixed_slice = slice_for(&mixed_cfg, &clients_nw_runtime);
    assert_eq!(
        mixed_slice.http_routes.proxies.len(),
        1,
        "mixed flattened+expanded split overflow (61 splits, 65 authz entries) must preserve standalone producer"
    );
    let mixed_dispatch = mixed_slice
        .http_routes
        .plugin_configs
        .iter()
        .find(|p| p.get("plugin_name").and_then(Value::as_str) == Some("mesh_route_dispatch"))
        .expect("surviving mixed producer dispatch");
    assert!(
        rule_matches_path_prefix(mixed_dispatch, "/mixed-prod"),
        "standalone producer /mixed-prod must survive unconsumed: {mixed_dispatch}"
    );
    assert!(
        !rule_matches_path_prefix(mixed_dispatch, "/ml-0"),
        "mixed-split consumer override must be withheld rather than overflowing NodeWaypoint authz table"
    );
    let mixed_prepared = prepare_gateway_config_from_mesh_slice(&mixed_slice, &clients_nw_runtime)
        .expect("surviving standalone producer materializes cleanly");
    assert!(
        mixed_prepared
            .proxies
            .iter()
            .any(|p| p.id.starts_with("istio-vs-gamma_"))
    );

    // Positive exact 64-entry boundary: a standalone NodeWaypoint route with
    // 63 flattened local weighted splits over two local Services and no
    // DestinationRule needs exactly 64 authz entries (1 proxy placeholder + 63
    // flattened split IDs) and MUST still be admitted and materialized cleanly.
    let local_63_rules: Vec<Value> = (0..63usize)
        .map(|idx| {
            let w1 = 1 + idx as u64;
            let w2 = 200 - w1;
            json!({
                "matches": [{"path": {"type": "PathPrefix", "value": format!("/ok-{idx}")}}],
                "backendRefs": [
                    {"name": "reviews", "namespace": DEFAULT_NAMESPACE, "port": 8080, "weight": w1},
                    {"name": "ratings", "namespace": DEFAULT_NAMESPACE, "port": 8080, "weight": w2}
                ]
            })
        })
        .collect();
    let ok_63_route = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-63-local-splits",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "port": 8080}],
            "rules": local_63_rules
        }),
    );
    let ok_63_cfg = translated_config(&[
        k8s_service(DEFAULT_NAMESPACE, "reviews"),
        k8s_service(DEFAULT_NAMESPACE, "ratings"),
        ok_63_route,
    ]);
    let default_nw_runtime = runtime_for_topology(MeshTopology::NodeWaypoint);
    let ok_63_slice = slice_for(&ok_63_cfg, &default_nw_runtime);
    assert_eq!(
        ok_63_slice.http_routes.proxies.len(),
        1,
        "63 flattened local splits + proxy placeholder (= 64 authz entries) must be admitted"
    );
    let ok_63_prepared = prepare_gateway_config_from_mesh_slice(&ok_63_slice, &default_nw_runtime)
        .expect("63 flattened local splits materialize cleanly on NodeWaypoint");
    assert!(
        ok_63_prepared
            .proxies
            .iter()
            .any(|p| p.id.starts_with("istio-vs-gamma_"))
    );
    let authz_plugin = ok_63_prepared
        .plugin_configs
        .iter()
        .find(|p| p.plugin_name == "mesh_authz")
        .expect("NodeWaypoint mesh_authz plugin");
    let route_tables = authz_plugin.config["node_waypoint_route_branches"]
        .as_array()
        .expect("node_waypoint_route_branches table");
    assert!(
        route_tables.iter().any(|entry| {
            entry["proxy_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("istio-vs-gamma_"))
                && entry["destinations"]
                    .as_array()
                    .is_some_and(|d| d.len() == 64)
        }),
        "63-split GAMMA route must populate a 64-entry NodeWaypoint authz branch table: {route_tables:?}"
    );
}

/// Phase 2 (#7538): the data plane enforces `MAX_NODE_WAYPOINT_ROUTE_BRANCHES`
/// (64) for direct-backend routes as well as weighted splits. When a consumer
/// with 33 distinct direct backends and a producer with 33 distinct direct
/// backends would combine to 66 > 64 on a `NodeWaypoint`, withhold the
/// consumer override and keep the standalone producer intact.
#[test]
fn node_waypoint_gamma_merge_preserves_producer_when_direct_backends_exceed_branch_limit() {
    let mut k8s_objs = vec![k8s_service(DEFAULT_NAMESPACE, "reviews")];
    let mut consumer_rules = Vec::new();
    let mut producer_rules = Vec::new();
    for idx in 0..33usize {
        let c_name = format!("c-svc-{idx}");
        let p_name = format!("p-svc-{idx}");
        k8s_objs.push(k8s_service(DEFAULT_NAMESPACE, &c_name));
        k8s_objs.push(k8s_service(DEFAULT_NAMESPACE, &p_name));
        consumer_rules.push(json!({
            "matches": [{"path": {"type": "PathPrefix", "value": format!("/cd-{idx}")}}],
            "backendRefs": [{"name": c_name, "namespace": DEFAULT_NAMESPACE, "port": 8080}]
        }));
        producer_rules.push(json!({
            "matches": [{"path": {"type": "PathPrefix", "value": format!("/pd-{idx}")}}],
            "backendRefs": [{"name": p_name, "namespace": DEFAULT_NAMESPACE, "port": 8080}]
        }));
    }
    k8s_objs.push(object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-producer-33",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "port": 8080}],
            "rules": producer_rules
        }),
    ));
    k8s_objs.push(object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        "clients",
        "reviews-consumer-33",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "namespace": DEFAULT_NAMESPACE, "port": 8080}],
            "rules": consumer_rules
        }),
    ));

    let mut combined = translated_config(&k8s_objs);
    let mesh = combined.mesh.as_mut().expect("mesh");
    for idx in 0..33usize {
        for (prefix, octet) in [("c-svc", 30u8), ("p-svc", 40u8)] {
            let name = format!("{prefix}-{idx}");
            let ip = format!("10.0.{octet}.{}", idx + 1);
            let wl = workload_with_owned_ip(&name, DEFAULT_NAMESPACE, &ip);
            mesh.services
                .push(service_for(&name, DEFAULT_NAMESPACE, &[&wl]));
            mesh.workloads.push(wl);
        }
    }
    mesh.sidecars.push(sidecar_importing(
        "clients",
        "clients-imports-default",
        &["./*", "default/*"],
    ));
    combined.normalize_fields();
    combined.normalize_mesh_fields();

    let mut clients_nw_runtime = runtime_for_topology(MeshTopology::NodeWaypoint);
    clients_nw_runtime.namespace = "clients".to_string();
    clients_nw_runtime.sidecar_enforced = true;
    let nw_slice = slice_for(&combined, &clients_nw_runtime);
    assert_eq!(
        nw_slice.http_routes.proxies.len(),
        1,
        "standalone producer GAMMA route must survive when combined direct backends exceed 64"
    );
    let nw_dispatch = nw_slice
        .http_routes
        .plugin_configs
        .iter()
        .find(|p| p.get("plugin_name").and_then(Value::as_str) == Some("mesh_route_dispatch"))
        .expect("surviving producer dispatch plugin");
    assert!(
        rule_matches_path_prefix(nw_dispatch, "/pd-0"),
        "standalone producer direct-backend rules must survive unconsumed"
    );
    assert!(
        !rule_matches_path_prefix(nw_dispatch, "/cd-0"),
        "consumer direct-backend rules must not merge past MAX_NODE_WAYPOINT_ROUTE_BRANCHES"
    );
    let prepared = prepare_gateway_config_from_mesh_slice(&nw_slice, &clients_nw_runtime)
        .expect("standalone 33-branch producer GAMMA route materializes cleanly on NodeWaypoint");
    assert!(
        prepared
            .proxies
            .iter()
            .any(|p| p.id.starts_with("istio-vs-gamma_"))
    );

    // Exact boundary check: a single consumer GAMMA route with 64 distinct
    // direct backends plus its own `GAMMA_NO_FORWARD_HOST` placeholder yields
    // 65 authorization entries (> 64) and must be withheld in Pass 1 BEFORE
    // consumer-vs-producer precedence so the producer still rides cleanly on
    // Sidecar as well.
    let mut boundary_objs = vec![
        k8s_service(DEFAULT_NAMESPACE, "reviews"),
        k8s_service(DEFAULT_NAMESPACE, "ratings"),
    ];
    let mut consumer_64_rules = Vec::new();
    for idx in 0..64usize {
        let name = format!("b-svc-{idx}");
        boundary_objs.push(k8s_service(DEFAULT_NAMESPACE, &name));
        consumer_64_rules.push(json!({
            "matches": [{"path": {"type": "PathPrefix", "value": format!("/b-{idx}")}}],
            "backendRefs": [{"name": name, "namespace": DEFAULT_NAMESPACE, "port": 8080}]
        }));
    }
    boundary_objs.push(gamma_route(
        DEFAULT_NAMESPACE,
        DEFAULT_NAMESPACE,
        DEFAULT_NAMESPACE,
    ));
    boundary_objs.push(object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        "clients",
        "reviews-consumer-64-direct",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "namespace": DEFAULT_NAMESPACE, "port": 8080}],
            "rules": consumer_64_rules
        }),
    ));
    let mut boundary_cfg = translated_config(&boundary_objs);
    let b_mesh = boundary_cfg.mesh.as_mut().expect("mesh");
    for idx in 0..64usize {
        let name = format!("b-svc-{idx}");
        let ip = format!("10.0.50.{}", idx + 1);
        let wl = workload_with_owned_ip(&name, DEFAULT_NAMESPACE, &ip);
        b_mesh
            .services
            .push(service_for(&name, DEFAULT_NAMESPACE, &[&wl]));
        b_mesh.workloads.push(wl);
    }
    b_mesh.sidecars.push(sidecar_importing(
        "clients",
        "clients-imports-default",
        &["./*", "default/*"],
    ));
    boundary_cfg.normalize_fields();
    boundary_cfg.normalize_mesh_fields();

    let mut sidecar_rt = runtime_for_topology(MeshTopology::Sidecar);
    sidecar_rt.namespace = "clients".to_string();
    sidecar_rt.sidecar_enforced = true;
    let boundary_slice = slice_for(&boundary_cfg, &sidecar_rt);
    assert_eq!(boundary_slice.http_routes.proxies.len(), 1);
    let boundary_dispatch = boundary_slice
        .http_routes
        .plugin_configs
        .iter()
        .find(|p| p.get("plugin_name").and_then(Value::as_str) == Some("mesh_route_dispatch"))
        .expect("producer dispatch survives 64+own=65 direct-backend consumer withholding");
    assert!(
        boundary_dispatch.to_string().contains("/api"),
        "producer /api route must survive when consumer has 64 direct backends + own placeholder (= 65 > 64): {boundary_dispatch}"
    );
    assert!(
        !rule_matches_path_prefix(boundary_dispatch, "/b-0"),
        "64-direct-backend (+ own placeholder = 65) consumer must be withheld before precedence"
    );
}

/// Phase 2 (#7538, GEP-1294 port semantics): on a dual-port Service (8080 + 9090),
/// a consumer GAMMA route attached ONLY to port 8080 must NOT suppress a producer
/// GAMMA route attached to port 9090 — on either Sidecar or NodeWaypoint.
#[test]
fn port_scoped_consumer_override_preserves_producer_on_other_ports_for_sidecar_and_node_waypoint() {
    let dual_port_reviews = object(
        "Service",
        "v1",
        DEFAULT_NAMESPACE,
        "reviews",
        json!({
            "selector": {"app": "reviews"},
            "clusterIP": "10.96.0.20",
            "ports": [
                {"name": "http", "port": 8080, "protocol": "TCP"},
                {"name": "http-alt", "port": 9090, "protocol": "TCP"}
            ]
        }),
    );
    let producer_9090 = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-prod-9090",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "port": 9090}],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/prod-9090"}}],
                "backendRefs": [{"name": "ratings", "namespace": DEFAULT_NAMESPACE, "port": 8080}]
            }]
        }),
    );
    let consumer_8080 = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        "clients",
        "reviews-cons-8080",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "namespace": DEFAULT_NAMESPACE, "port": 8080}],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/cons-8080"}}],
                "backendRefs": [{"name": "reviews", "namespace": DEFAULT_NAMESPACE, "port": 8080}]
            }]
        }),
    );
    let mut cfg = translated_config(&[
        dual_port_reviews,
        k8s_service(DEFAULT_NAMESPACE, "ratings"),
        producer_9090,
        consumer_8080,
    ]);
    let mesh = cfg.mesh.as_mut().expect("mesh");
    if let Some(reviews_svc) = mesh
        .services
        .iter_mut()
        .find(|s| s.namespace == DEFAULT_NAMESPACE && s.name == "reviews")
    {
        reviews_svc
            .ports
            .push(ferrum_edge::modes::mesh::config::ServicePort {
                name: Some("http-alt".to_string()),
                port: 9090,
                protocol: ferrum_edge::modes::mesh::config::AppProtocol::Http,
                target_port: Some(ferrum_edge::modes::mesh::config::ServiceTargetPort::Number(
                    9090,
                )),
            });
    }
    mesh.sidecars.push(sidecar_importing(
        "clients",
        "clients-imports-default",
        &["./*", "default/*"],
    ));
    cfg.normalize_fields();
    cfg.normalize_mesh_fields();

    // 1. Sidecar: port 8080 uses consumer rule + port-8080 404 barrier; port
    //    9090 keeps producer `/prod-9090` rule with NO shadowing 9090 pass-through.
    let mut sidecar_rt = runtime_for_topology(MeshTopology::Sidecar);
    sidecar_rt.namespace = "clients".to_string();
    sidecar_rt.sidecar_enforced = true;
    let sc_slice = slice_for(&cfg, &sidecar_rt);
    assert_eq!(sc_slice.http_routes.proxies.len(), 1);
    let sc_dispatch = sc_slice
        .http_routes
        .plugin_configs
        .iter()
        .find(|p| p.get("plugin_name").and_then(Value::as_str) == Some("mesh_route_dispatch"))
        .expect("Sidecar merged dispatch");
    let sc_rules = sc_dispatch["config"]["rules"].as_array().expect("rules");
    assert_eq!(sc_rules[0]["match"]["port"], json!(8080));
    assert!(rule_matches_path_prefix(&sc_rules[0], "/cons-8080"));
    assert_eq!(sc_rules[1]["match"]["port"], json!(8080));
    assert_eq!(sc_rules[1]["fault"]["abort"]["status_code"], json!(404));
    assert!(
        sc_rules[2..].iter().any(|r| {
            r["match"]["port"] == json!(9090) && rule_matches_path_prefix(r, "/prod-9090")
        }),
        "Sidecar must preserve producer /prod-9090 rule on disjoint port 9090: {sc_rules:?}"
    );
    prepare_gateway_config_from_mesh_slice(&sc_slice, &sidecar_rt)
        .expect("Sidecar disjoint-port GAMMA merge materializes cleanly");

    // 2. NodeWaypoint: consumer 8080 rule AND 404 barrier are scoped to BOTH
    //    `source_namespace: "clients"` AND `port: 8080`; port 9090 reaches
    //    producer `/prod-9090` for every namespace (including `clients`) with
    //    no consumer pass-through shadowing it.
    let mut nw_rt = runtime_for_topology(MeshTopology::NodeWaypoint);
    nw_rt.namespace = "clients".to_string();
    nw_rt.sidecar_enforced = true;
    let nw_slice = slice_for(&cfg, &nw_rt);
    assert_eq!(nw_slice.http_routes.proxies.len(), 1);
    let nw_dispatch = nw_slice
        .http_routes
        .plugin_configs
        .iter()
        .find(|p| p.get("plugin_name").and_then(Value::as_str) == Some("mesh_route_dispatch"))
        .expect("NodeWaypoint merged dispatch");
    let nw_rules = nw_dispatch["config"]["rules"].as_array().expect("rules");
    assert_eq!(nw_rules[0]["match"]["source_namespace"], json!("clients"));
    assert_eq!(nw_rules[0]["match"]["port"], json!(8080));
    assert!(rule_matches_path_prefix(&nw_rules[0], "/cons-8080"));
    assert_eq!(nw_rules[1]["match"]["source_namespace"], json!("clients"));
    assert_eq!(nw_rules[1]["match"]["port"], json!(8080));
    assert_eq!(nw_rules[1]["fault"]["abort"]["status_code"], json!(404));
    assert!(
        nw_rules[2..].iter().any(|r| {
            r["match"]["source_namespace"].is_null()
                && r["match"]["port"] == json!(9090)
                && rule_matches_path_prefix(r, "/prod-9090")
        }),
        "NodeWaypoint must preserve producer /prod-9090 for all namespaces: {nw_rules:?}"
    );
    // Ensure no consumer 9090 pass-through appears BEFORE `/prod-9090`.
    let prod_idx = nw_rules
        .iter()
        .position(|r| rule_matches_path_prefix(r, "/prod-9090"))
        .expect("producer 9090 rule index");
    assert!(
        nw_rules[..prod_idx]
            .iter()
            .all(|r| r["match"]["port"] != json!(9090)),
        "no consumer pass-through rule for 9090 may precede producer /prod-9090: {nw_rules:?}"
    );
    prepare_gateway_config_from_mesh_slice(&nw_slice, &nw_rt)
        .expect("NodeWaypoint disjoint-port GAMMA merge materializes cleanly");
}

/// Phase 2 (#7538): a producer GAMMA route with a `ReferenceGrant` into a third
/// namespace projects and materializes on both Sidecar and bound ServiceWaypoint
/// slices, and passes through `cp_filter_config_to_mesh_request_for_test`.
#[test]
fn producer_gamma_route_with_reference_grant_projects_and_materializes_cross_namespace_target() {
    let third_ns_route = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-to-clients-proxy",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "port": 8080}],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/third-ns"}}],
                "backendRefs": [{"name": "proxy", "namespace": "clients", "port": 8080}]
            }]
        }),
    );
    let grant = object(
        "ReferenceGrant",
        "gateway.networking.k8s.io/v1beta1",
        "clients",
        "allow-default-reviews",
        json!({
            "from": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": DEFAULT_NAMESPACE}],
            "to": [{"group": "", "kind": "Service"}]
        }),
    );
    let mut config = translated_config(&[
        k8s_service(DEFAULT_NAMESPACE, "reviews"),
        k8s_service("clients", "proxy"),
        third_ns_route,
        grant,
    ]);
    let proxy_wl = workload_for("proxy", "clients", [("app", "proxy")], ["10.0.1.20"]);
    let mesh = config.mesh.as_mut().expect("mesh");
    mesh.services
        .push(service_for("proxy", "clients", &[&proxy_wl]));
    mesh.workloads.push(proxy_wl);
    mesh.sidecars.push(sidecar_importing(
        DEFAULT_NAMESPACE,
        "default-imports-clients",
        &["./*", "clients/*"],
    ));
    mesh.waypoint_bindings
        .push(ferrum_edge::modes::mesh::config::MeshWaypointBinding {
            name: "waypoint-sw".to_string(),
            namespace: DEFAULT_NAMESPACE.to_string(),
            waypoint_for: "service".to_string(),
            gateway_class_name: None,
            services: vec![ferrum_edge::modes::mesh::config::MeshWaypointServiceRef {
                namespace: DEFAULT_NAMESPACE.to_string(),
                name: "reviews".to_string(),
            }],
        });
    config.normalize_fields();
    config.normalize_mesh_fields();

    let mut sidecar_runtime = runtime_for_topology(MeshTopology::Sidecar);
    sidecar_runtime.sidecar_enforced = true;
    let sidecar_req = sidecar_runtime.mesh_slice_request();
    let both_ns: std::collections::HashSet<String> =
        [DEFAULT_NAMESPACE.to_string(), "clients".to_string()].into();
    let default_only: std::collections::HashSet<String> = [DEFAULT_NAMESPACE.to_string()].into();

    // Narrow CP scope or bearer ceiling excluding `clients` MUST withhold the
    // third-namespace ReferenceGrant GAMMA route.
    let denied_cp = ferrum_edge::_test_support::filter_config_to_mesh_request_for_test(
        &config,
        &sidecar_req,
        &ferrum_edge::grpc::cp_server::CpScope::Set(default_only.clone()),
        Some(&both_ns),
    );
    assert!(
        MeshSlice::from_gateway_config(&denied_cp, sidecar_req.clone())
            .http_routes
            .proxies
            .is_empty(),
        "CP scope excluding backend namespace must withhold cross-ns GAMMA route"
    );
    let denied_bearer = ferrum_edge::_test_support::filter_config_to_mesh_request_for_test(
        &config,
        &sidecar_req,
        &ferrum_edge::grpc::cp_server::CpScope::Set(both_ns.clone()),
        Some(&default_only),
    );
    assert!(
        MeshSlice::from_gateway_config(&denied_bearer, sidecar_req.clone())
            .http_routes
            .proxies
            .is_empty(),
        "bearer ceiling excluding backend namespace must withhold cross-ns GAMMA route"
    );

    let sidecar_filtered = ferrum_edge::_test_support::filter_config_to_mesh_request_for_test(
        &config,
        &sidecar_req,
        &ferrum_edge::grpc::cp_server::CpScope::Set(both_ns),
        None,
    );
    let sidecar_slice = MeshSlice::from_gateway_config(&sidecar_filtered, sidecar_req);
    assert_eq!(carried_ids(&sidecar_slice.http_routes.proxies).len(), 1);
    let sidecar_prepared = prepare_gateway_config_from_mesh_slice(&sidecar_slice, &sidecar_runtime)
        .expect("ReferenceGrant producer GAMMA route materializes on Sidecar");
    assert!(
        sidecar_prepared
            .proxies
            .iter()
            .any(|p| p.id.starts_with("istio-vs-gamma_"))
    );

    let mut sw_runtime = runtime_for_topology(MeshTopology::ServiceWaypoint);
    sw_runtime.waypoint_name = Some("waypoint-sw".to_string());
    let sw_req = sw_runtime.mesh_slice_request();
    let sw_filtered =
        ferrum_edge::_test_support::cp_filter_config_to_mesh_request_for_test(&config, &sw_req);
    let sw_slice = MeshSlice::from_gateway_config(&sw_filtered, sw_req);
    assert_eq!(carried_ids(&sw_slice.http_routes.proxies).len(), 1);
    let sw_prepared = prepare_gateway_config_from_mesh_slice(&sw_slice, &sw_runtime)
        .expect("ReferenceGrant producer GAMMA route materializes on ServiceWaypoint");
    assert!(
        sw_prepared
            .proxies
            .iter()
            .any(|p| p.id.starts_with("istio-vs-gamma_"))
    );
}

#[test]
fn a_consumer_route_rides_only_its_own_namespace() {
    let config = translated_config(&[
        k8s_service(DEFAULT_NAMESPACE, "reviews"),
        k8s_service(DEFAULT_NAMESPACE, "ratings"),
        k8s_service("clients", "reviews"),
        k8s_service("clients", "ratings"),
        // A consumer route in `clients` for `default/reviews`, routing to the
        // `clients` namespace's own Services.
        gamma_route("clients", DEFAULT_NAMESPACE, "clients"),
    ]);
    let mesh = config.mesh.as_ref().expect("mesh block");
    let binding = mesh
        .virtual_service_http_routes
        .iter()
        .find(|binding| binding.name == "gamma_default_reviews")
        .expect("consumer binding");
    assert_eq!(binding.namespace, "clients");
    assert!(binding.export_to.is_empty(), "namespace-local");

    let node_waypoint = runtime_for_topology(MeshTopology::NodeWaypoint);
    assert!(
        slice_for(&config, &node_waypoint).http_routes.is_empty(),
        "a consumer route never reaches the Service namespace's clients"
    );
    let clients = MeshSliceRequest {
        namespace: "clients".to_string(),
        ..node_waypoint.mesh_slice_request()
    };
    assert!(
        !MeshSlice::from_gateway_config(&config, clients)
            .http_routes
            .is_empty(),
        "it rides to clients in its own namespace"
    );
}

#[test]
fn gamma_routes_round_trip_over_native_json_and_the_xds_carrier() {
    let config = producer_config();
    let slice = slice_for(&config, &runtime_for_topology(MeshTopology::Sidecar));
    assert!(!slice.http_routes.is_empty());
    let native: MeshSlice =
        serde_json::from_value(serde_json::to_value(&slice).expect("serialize"))
            .expect("native slice JSON decodes");
    assert!(native.content_eq(&slice));
    let carrier = build_slice_carriers(&slice)
        .into_iter()
        .find(|carrier| matches!(carrier, MeshSliceCarrier::HttpRoutes(_)))
        .expect("the existing HTTP route carrier carries GAMMA routes");
    let bytes = carrier.encode_value().expect("encode");
    assert_eq!(
        MeshSliceCarrier::decode(carrier.type_url(), &bytes)
            .expect("decode")
            .expect("recognized carrier"),
        MeshSliceCarrier::HttpRoutes(slice.http_routes.clone())
    );
}

#[test]
fn node_waypoint_data_plane_materializes_gamma_routes() {
    let config = producer_config();
    let runtime = runtime_for_topology(MeshTopology::NodeWaypoint);
    let slice = slice_for(&config, &runtime);
    let prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime)
        .expect("the data plane accepts the GAMMA route set");
    for id in carried_ids(&slice.http_routes.proxies) {
        assert!(
            prepared.proxies.iter().any(|proxy| proxy.id == id),
            "{id} materializes (the data-plane binding did not refuse it)"
        );
    }
    let dispatch_count = prepared
        .plugin_configs
        .iter()
        .filter(|plugin| {
            plugin.plugin_name == "mesh_route_dispatch"
                && plugin
                    .proxy_id
                    .as_deref()
                    .is_some_and(|id| id.starts_with("istio-vs-gamma_"))
        })
        .count();
    assert_eq!(dispatch_count, 1, "the Service's one dispatch instance");
}

#[test]
fn sidecar_serves_gamma_routes_on_outbound_capture_only() {
    let config = producer_config();
    let runtime = runtime_for_topology(MeshTopology::Sidecar);
    let slice = slice_for(&config, &runtime);
    let prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime)
        .expect("the data plane accepts the GAMMA route set");
    let gamma_id = carried_ids(&slice.http_routes.proxies).remove(0);
    assert!(
        prepared.proxies.iter().any(|proxy| proxy.id == gamma_id),
        "the Sidecar binding keeps the GAMMA route"
    );

    // Every path of the Service host reaches the GAMMA route on outbound
    // capture: its dispatch instance serves the matching rule or rejects the
    // request, so no path falls through to the plain Service route.
    for path in ["/api/items", "/other"] {
        assert_eq!(
            routed_proxy_id(&prepared, path, Some(MeshTrafficDirection::Outbound)),
            Some(gamma_id.clone()),
            "{path}"
        );
        assert!(
            routed_proxy_id(&prepared, path, Some(MeshTrafficDirection::Inbound))
                .is_none_or(|id| !id.starts_with("istio-vs-")),
            "an inbound mesh listener never serves a carried GAMMA route ({path})"
        );
    }
}

#[test]
fn restrictive_sidecar_egress_keeps_gamma_route_despite_no_forward_placeholder() {
    let mut config = producer_config();
    let mesh = config.mesh.as_mut().expect("mesh");
    mesh.sidecars
        .push(ferrum_edge::modes::mesh::config::MeshSidecar {
            name: "strict".to_string(),
            namespace: DEFAULT_NAMESPACE.to_string(),
            workload_selector: None,
            egress: vec![ferrum_edge::modes::mesh::config::MeshSidecarEgress {
                hosts: vec![
                    "./reviews.default.svc.cluster.local".to_string(),
                    "./ratings.default.svc.cluster.local".to_string(),
                ],
                port: None,
            }],
            ingress: Vec::new(),
            ingress_declared: false,
            outbound_traffic_policy: None,
            egress_inherits_defaults: false,
        });
    let runtime = MeshRuntimeConfig {
        sidecar_enforced: true,
        ..runtime_for_topology(MeshTopology::Sidecar)
    };
    let slice = slice_for(&config, &runtime);
    assert_eq!(
        carried_ids(&slice.http_routes.proxies).len(),
        1,
        "strict Sidecar importing parent and backends keeps the GAMMA route"
    );
}

#[test]
fn unavailable_canary_backend_fails_only_its_rule_and_keeps_gamma_dispatch() {
    let route = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-canary",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "port": 8080}],
            "rules": [
                {
                    "matches": [{"path": {"type": "PathPrefix", "value": "/canary"}}],
                    "backendRefs": [{"name": "ratings", "port": 8080}]
                },
                {
                    "matches": [{"path": {"type": "PathPrefix", "value": "/stable"}}],
                    "backendRefs": [{"name": "reviews", "port": 8080}]
                }
            ]
        }),
    );
    let mut config = translated_config(&[
        k8s_service(DEFAULT_NAMESPACE, "reviews"),
        k8s_service(DEFAULT_NAMESPACE, "ratings"),
        route,
    ]);
    // Scale `ratings` to zero endpoints while `reviews` remains healthy.
    let mesh = config.mesh.as_mut().expect("mesh");
    mesh.workloads.retain(|w| w.service_name != "ratings");
    for svc in &mut mesh.services {
        if svc.name == "ratings" {
            svc.workloads.clear();
        }
    }
    let runtime = runtime_for_topology(MeshTopology::NodeWaypoint);
    let slice = slice_for(&config, &runtime);
    let prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime)
        .expect("GAMMA slice materializes with scaled-to-zero canary backend");
    let gamma_id = carried_ids(&slice.http_routes.proxies).remove(0);
    assert!(
        prepared.proxies.iter().any(|proxy| proxy.id == gamma_id),
        "GAMMA proxy remains materialized when one rule backend has zero endpoints"
    );
    let dispatch = prepared
        .plugin_configs
        .iter()
        .find(|plugin| {
            plugin.plugin_name == "mesh_route_dispatch"
                && plugin.proxy_id.as_deref() == Some(gamma_id.as_str())
        })
        .expect("GAMMA dispatch plugin");
    assert_eq!(
        dispatch.config["reject_unmatched"],
        json!(true),
        "unmatched paths still return 404 rather than falling through to plain Service"
    );
    let rules = dispatch.config["rules"].as_array().expect("rules array");
    let canary = rules
        .iter()
        .find(|rule| rule["match"]["uri"]["regex"] == json!("/canary(/.*)?"))
        .expect("canary rule preserved");
    assert_eq!(
        canary["fault"]["abort"]["status_code"],
        json!(503),
        "unavailable canary rule fails closed with 503"
    );
    assert!(
        canary["destination"].get("upstream_id").is_none(),
        "unavailable canary rule has no dangling upstream_id"
    );
    let stable = rules
        .iter()
        .find(|rule| rule["match"]["uri"]["regex"] == json!("/stable(/.*)?"))
        .expect("stable rule preserved");
    assert_eq!(
        stable["destination"]["upstream_id"],
        json!("__mesh-out-upstream-default-reviews-8080"),
        "healthy rule keeps routing to its mesh Service upstream"
    );
    assert!(
        stable.get("fault").is_none(),
        "healthy rule has no abort fault"
    );
}

#[test]
fn weighted_split_with_scaled_to_zero_backend_fails_proportionally_with_503() {
    let route = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-weighted-canary",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "port": 8080}],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/api"}}],
                "backendRefs": [
                    {"name": "reviews", "port": 8080, "weight": 90},
                    {"name": "ratings", "port": 8080, "weight": 10}
                ]
            }]
        }),
    );
    let mut config = translated_config(&[
        k8s_service(DEFAULT_NAMESPACE, "reviews"),
        k8s_service(DEFAULT_NAMESPACE, "ratings"),
        route,
    ]);
    // Scale only the 10% canary backend (`ratings`) to zero endpoints.
    let mesh = config.mesh.as_mut().expect("mesh");
    mesh.workloads.retain(|w| w.service_name != "ratings");
    for svc in &mut mesh.services {
        if svc.name == "ratings" {
            svc.workloads.clear();
        }
    }
    let runtime = runtime_for_topology(MeshTopology::NodeWaypoint);
    let slice = slice_for(&config, &runtime);
    let prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime)
        .expect("weighted GAMMA split materializes when one leg has zero endpoints");
    let gamma_id = carried_ids(&slice.http_routes.proxies).remove(0);
    assert!(
        prepared.proxies.iter().any(|proxy| proxy.id == gamma_id),
        "GAMMA proxy remains materialized"
    );
    let dispatch = prepared
        .plugin_configs
        .iter()
        .find(|plugin| {
            plugin.plugin_name == "mesh_route_dispatch"
                && plugin.proxy_id.as_deref() == Some(gamma_id.as_str())
        })
        .expect("GAMMA dispatch plugin");
    let rules = dispatch.config["rules"].as_array().expect("rules array");
    let rule = &rules[0];
    let split_upstream_id = rule["destination"]["upstream_id"]
        .as_str()
        .expect("healthy share keeps routing through the rebound split upstream");
    let split_upstream = prepared
        .upstreams
        .iter()
        .find(|upstream| upstream.id == split_upstream_id)
        .expect("rebound split upstream exists");
    assert!(
        !split_upstream.targets.is_empty(),
        "rebound split upstream keeps healthy targets"
    );
    assert!(
        split_upstream.targets.iter().all(|target| {
            target
                .tags
                .get(ferrum_edge::config::types::UPSTREAM_TARGET_SERVICE_NAME_TAG)
                .map(String::as_str)
                == Some("reviews")
        }),
        "surviving split targets must point only to healthy reviews, got {:?}",
        split_upstream.targets
    );
    assert_eq!(rule["fault"]["abort"]["status_code"], json!(503));
    let pct = rule["fault"]["abort"]["percentage"]
        .as_f64()
        .expect("proportional 503 percentage");
    assert!(
        (pct - 10.0).abs() < 1e-6,
        "10% unavailable weight produces 10% 503 abort, got {pct}"
    );
}

#[test]
fn weighted_split_preserves_distinct_500_invalid_and_503_unavailable_shares() {
    let route = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-mixed-invalid-and-scaled-zero",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "port": 8080}],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/mix"}}],
                "backendRefs": [
                    {"name": "reviews", "port": 8080, "weight": 80},
                    {"name": "ratings", "port": 8080, "weight": 10},
                    {"name": "missing-svc", "port": 8080, "weight": 10}
                ]
            }]
        }),
    );
    let mut config = translated_config(&[
        k8s_service(DEFAULT_NAMESPACE, "reviews"),
        k8s_service(DEFAULT_NAMESPACE, "ratings"),
        route,
    ]);
    // Scale only the 10% valid canary (`ratings`) to zero endpoints; the 10%
    // invalid `missing-svc` backendRef already carries a 10% 500 abort.
    let mesh = config.mesh.as_mut().expect("mesh");
    mesh.workloads.retain(|w| w.service_name != "ratings");
    for svc in &mut mesh.services {
        if svc.name == "ratings" {
            svc.workloads.clear();
        }
    }
    let runtime = runtime_for_topology(MeshTopology::NodeWaypoint);
    let slice = slice_for(&config, &runtime);
    let prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime)
        .expect("mixed 500 + 503 GAMMA split materializes");
    let gamma_id = carried_ids(&slice.http_routes.proxies).remove(0);
    let dispatch = prepared
        .plugin_configs
        .iter()
        .find(|plugin| {
            plugin.plugin_name == "mesh_route_dispatch"
                && plugin.proxy_id.as_deref() == Some(gamma_id.as_str())
        })
        .expect("GAMMA dispatch plugin");
    ferrum_edge::plugins::mesh_route_dispatch::MeshRouteDispatchConfig::from_value_normalized(
        &dispatch.config,
    )
    .expect("emitted secondary_abort dispatch config passes validation");
    let rule = &dispatch.config["rules"].as_array().expect("rules array")[0];
    let split_upstream_id = rule["destination"]["upstream_id"]
        .as_str()
        .expect("healthy 80% share routes through rebound split upstream");
    let split_upstream = prepared
        .upstreams
        .iter()
        .find(|upstream| upstream.id == split_upstream_id)
        .expect("rebound split upstream");
    assert!(
        !split_upstream.targets.is_empty()
            && split_upstream.targets.iter().all(|target| {
                target
                    .tags
                    .get(ferrum_edge::config::types::UPSTREAM_TARGET_SERVICE_NAME_TAG)
                    .map(String::as_str)
                    == Some("reviews")
            }),
        "surviving targets must belong only to healthy reviews, got {:?}",
        split_upstream.targets
    );
    assert_eq!(rule["fault"]["abort"]["status_code"], json!(500));
    let pct_500 = rule["fault"]["abort"]["percentage"]
        .as_f64()
        .expect("500 pct");
    assert!(
        (pct_500 - 10.0).abs() < 1e-6,
        "invalid backendRef keeps 10% 500 share, got {pct_500}"
    );
    assert_eq!(rule["fault"]["secondary_abort"]["status_code"], json!(503));
    let pct_503_cond = rule["fault"]["secondary_abort"]["percentage"]
        .as_f64()
        .expect("conditional 503 pct");
    let expected_cond = 10.0 / 90.0 * 100.0;
    assert!(
        (pct_503_cond - expected_cond).abs() < 1e-6,
        "10% unavailable share of 90% valid share = {expected_cond}%, got {pct_503_cond}"
    );

    // When ALL valid legs scale to zero, 10% still returns 500 and the remaining
    // 90% returns 503 (secondary_abort 100%) without overwriting the 500 share.
    let mesh = config.mesh.as_mut().expect("mesh");
    mesh.workloads.retain(|w| w.service_name != "reviews");
    for svc in &mut mesh.services {
        if svc.name == "reviews" {
            svc.workloads.clear();
        }
    }
    let slice_all_zero = slice_for(&config, &runtime);
    let prepared_all_zero = prepare_gateway_config_from_mesh_slice(&slice_all_zero, &runtime)
        .expect("all-valid-zero + invalid split materializes");
    let dispatch_all_zero = prepared_all_zero
        .plugin_configs
        .iter()
        .find(|plugin| {
            plugin.plugin_name == "mesh_route_dispatch"
                && plugin.proxy_id.as_deref() == Some(gamma_id.as_str())
        })
        .expect("GAMMA dispatch plugin");
    ferrum_edge::plugins::mesh_route_dispatch::MeshRouteDispatchConfig::from_value_normalized(
        &dispatch_all_zero.config,
    )
    .expect("emitted all-zero secondary_abort config passes validation");
    let rule_all_zero = &dispatch_all_zero.config["rules"]
        .as_array()
        .expect("rules array")[0];
    assert_eq!(rule_all_zero["fault"]["abort"]["status_code"], json!(500));
    assert!(
        (rule_all_zero["fault"]["abort"]["percentage"]
            .as_f64()
            .unwrap()
            - 10.0)
            .abs()
            < 1e-6
    );
    assert_eq!(
        rule_all_zero["fault"]["secondary_abort"]["status_code"],
        json!(503)
    );
    assert_eq!(
        rule_all_zero["fault"]["secondary_abort"]["percentage"],
        json!(100.0)
    );
}

#[test]
fn wildcard_destination_rule_does_not_drop_gamma_dispatch() {
    let route = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-with-terminal-rule",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "port": 8080}],
            "rules": [
                {
                    "matches": [{"path": {"type": "PathPrefix", "value": "/broken"}}],
                    "backendRefs": [{"name": "missing-svc", "port": 8080}]
                },
                {
                    "matches": [{"path": {"type": "PathPrefix", "value": "/ok"}}],
                    "backendRefs": [{"name": "reviews", "port": 8080}]
                }
            ]
        }),
    );
    let mut config = translated_config(&[k8s_service(DEFAULT_NAMESPACE, "reviews"), route]);
    let mesh = config.mesh.as_mut().expect("mesh");
    mesh.destination_rules
        .push(ferrum_edge::modes::mesh::config::MeshDestinationRule {
            name: "mesh-wide-wildcard".to_string(),
            namespace: DEFAULT_NAMESPACE.to_string(),
            host: "*".to_string(),
            export_to: vec!["*".to_string()],
            traffic_policy: None,
            port_level_settings: std::collections::HashMap::new(),
            subsets: Vec::new(),
        });
    let runtime = runtime_for_topology(MeshTopology::NodeWaypoint);
    let slice = slice_for(&config, &runtime);
    assert!(
        slice
            .destination_rules
            .iter()
            .any(|dr| dr.name == "mesh-wide-wildcard" && dr.host == "*"),
        "wildcard DestinationRule must survive slice projection"
    );
    let prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime)
        .expect("GAMMA slice materializes under wildcard DestinationRule");
    let gamma_id = carried_ids(&slice.http_routes.proxies).remove(0);
    assert!(
        prepared.proxies.iter().any(|proxy| proxy.id == gamma_id),
        "visible wildcard DestinationRule must not drop GAMMA dispatch proxy or its 100%-abort rule"
    );

    // Negative control: a non-terminal placeholder rule (`redirect: null`, no
    // 100% abort) targeting the placeholder host MUST still be rejected by the
    // visible wildcard DestinationRule.
    let mut non_terminal_slice = slice;
    let mut mutated_broken_rule = false;
    for plugin in &mut non_terminal_slice.http_routes.plugin_configs {
        if plugin.get("plugin_name").and_then(Value::as_str) == Some("mesh_route_dispatch")
            && let Some(rules) = plugin
                .get_mut("config")
                .and_then(|cfg| cfg.get_mut("rules"))
                .and_then(Value::as_array_mut)
        {
            for rule in rules {
                let is_broken = rule
                    .pointer("/match/uri/regex")
                    .and_then(Value::as_str)
                    .is_some_and(|re| re.starts_with("/broken"));
                if is_broken && let Some(rule_obj) = rule.as_object_mut() {
                    rule_obj.remove("fault");
                    rule_obj.insert("redirect".to_string(), Value::Null);
                    mutated_broken_rule = true;
                }
            }
        }
    }
    assert!(
        mutated_broken_rule,
        "negative control must locate and mutate the /broken GAMMA dispatch rule"
    );
    let non_terminal_prepared =
        prepare_gateway_config_from_mesh_slice(&non_terminal_slice, &runtime)
            .expect("slice prepares when non-terminal placeholder GAMMA route is dropped");
    assert!(
        !non_terminal_prepared
            .proxies
            .iter()
            .any(|proxy| proxy.id == gamma_id),
        "non-terminal placeholder rule with `redirect: null` must be dropped under wildcard DR"
    );
}

/// Phase 2 (#7538): when DestinationRule-expanded weighted splits share the
/// same external destinations across multiple splits, the data plane creates a
/// distinct per-split residual upstream (`{split_id}-external-{index}`) for
/// each external leg of each split. Three expanded splits sharing 22 external
/// destinations therefore materialize 66 residual upstreams (+ proxy
/// placeholder = 67 > 64) and MUST be withheld rather than suppressing a valid
/// producer GAMMA route.
#[test]
fn expanded_external_splits_count_per_split_residual_upstreams_against_branch_limit() {
    let consumer_rules: Vec<Value> = (0..3usize)
        .map(|idx| {
            json!({
                "matches": [{"path": {"type": "PathPrefix", "value": format!("/ext-split-{idx}")}}],
                "backendRefs": [
                    {"name": "local-a", "namespace": "clients", "port": 8080, "weight": 50 + idx as u64},
                    {"name": "local-b", "namespace": "clients", "port": 8080, "weight": 50 - idx as u64}
                ]
            })
        })
        .collect();
    let consumer_route = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        "clients",
        "reviews-3-expanded-external-splits",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "namespace": DEFAULT_NAMESPACE, "port": 8080}],
            "rules": consumer_rules
        }),
    );
    let producer_route = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-producer-survives",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "port": 8080}],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/prod-ok"}}],
                "backendRefs": [{"name": "reviews", "port": 8080}]
            }]
        }),
    );
    let mut cfg = translated_config(&[
        k8s_service(DEFAULT_NAMESPACE, "reviews"),
        k8s_service("clients", "local-a"),
        k8s_service("clients", "local-b"),
        producer_route,
        consumer_route,
    ]);
    let mut rewritten_splits = 0usize;
    for upstream in &mut cfg.upstreams {
        if upstream.namespace == "clients"
            && upstream.id.starts_with("istio-vs-upstream-gamma_")
            && let Some(template) = upstream.targets.first().cloned()
        {
            upstream.targets = (0..22usize)
                .map(|j| {
                    let mut target = template.clone();
                    target.host = format!("ext-{j}.example.com");
                    target.port = 80;
                    target.weight = 1;
                    target
                })
                .collect();
            rewritten_splits += 1;
        }
    }
    assert_eq!(
        rewritten_splits, 3,
        "fixture must rewrite all 3 consumer GAMMA weighted splits to 22 shared external hosts"
    );
    let mesh = cfg.mesh.as_mut().expect("mesh");
    for (idx, name) in ["local-a", "local-b"].into_iter().enumerate() {
        let ip = format!("10.0.62.{}", idx + 1);
        let wl = workload_with_owned_ip(name, "clients", &ip);
        mesh.services.push(service_for(name, "clients", &[&wl]));
        mesh.workloads.push(wl);
    }
    mesh.destination_rules
        .push(ferrum_edge::modes::mesh::config::MeshDestinationRule {
            name: "ext-0-dr".to_string(),
            namespace: "clients".to_string(),
            host: "ext-0.example.com".to_string(),
            export_to: vec!["*".to_string()],
            traffic_policy: None,
            port_level_settings: std::collections::HashMap::new(),
            subsets: Vec::new(),
        });
    mesh.sidecars.push(sidecar_importing(
        "clients",
        "clients-imports-default",
        &["./*", "default/*"],
    ));
    cfg.normalize_fields();
    cfg.normalize_mesh_fields();

    let mut clients_nw_runtime = runtime_for_topology(MeshTopology::NodeWaypoint);
    clients_nw_runtime.namespace = "clients".to_string();
    clients_nw_runtime.sidecar_enforced = true;
    let slice = slice_for(&cfg, &clients_nw_runtime);
    assert_eq!(
        slice.http_routes.proxies.len(),
        1,
        "overflowing consumer with 3*22=66 expanded external residual upstreams must leave producer intact"
    );
    let dispatch = slice
        .http_routes
        .plugin_configs
        .iter()
        .find(|p| p.get("plugin_name").and_then(Value::as_str) == Some("mesh_route_dispatch"))
        .expect("surviving producer dispatch");
    assert!(
        rule_matches_path_prefix(dispatch, "/prod-ok"),
        "standalone producer /prod-ok must survive: {dispatch}"
    );
    assert!(
        !rule_matches_path_prefix(dispatch, "/ext-split-0"),
        "consumer route with 66 per-split residual external branches must be withheld: {dispatch}"
    );
    let prepared = prepare_gateway_config_from_mesh_slice(&slice, &clients_nw_runtime)
        .expect("surviving producer route materializes cleanly");
    assert!(
        prepared
            .proxies
            .iter()
            .any(|p| p.id.starts_with("istio-vs-gamma_"))
    );
}

/// Phase 2 (#7538): 63 reachable direct backends + 1 scaled-to-zero direct
/// backend + proxy placeholder materialize to exactly 64 branches on the data
/// plane (because the scaled-to-zero rule rewrites to the shared
/// `GAMMA_NO_FORWARD_HOST:65535` 503 destination). Slice projection must admit
/// the route rather than overcounting to 65.
#[test]
fn gamma_route_with_63_reachable_and_1_scaled_to_zero_direct_backend_is_admitted() {
    let mut k8s_objs = vec![k8s_service(DEFAULT_NAMESPACE, "reviews")];
    let mut rules = Vec::new();
    for idx in 0..64usize {
        let svc_name = format!("direct-b-{idx}");
        k8s_objs.push(k8s_service(DEFAULT_NAMESPACE, &svc_name));
        rules.push(json!({
            "matches": [{"path": {"type": "PathPrefix", "value": format!("/d-{idx}")}}],
            "backendRefs": [{"name": svc_name, "namespace": DEFAULT_NAMESPACE, "port": 8080}]
        }));
    }
    k8s_objs.push(object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-63-live-1-scaled-zero",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "port": 8080}],
            "rules": rules
        }),
    ));
    let mut cfg = translated_config(&k8s_objs);
    let mesh = cfg.mesh.as_mut().expect("mesh");
    // Populate 63 reachable direct backends and 1 scaled-to-zero backend
    // (`direct-b-63` with zero workloads) in the mesh inventory.
    for idx in 0..63usize {
        let name = format!("direct-b-{idx}");
        let ip = format!("10.0.63.{}", idx + 1);
        let wl = workload_with_owned_ip(&name, DEFAULT_NAMESPACE, &ip);
        mesh.services
            .push(service_for(&name, DEFAULT_NAMESPACE, &[&wl]));
        mesh.workloads.push(wl);
    }
    mesh.services
        .push(service_for("direct-b-63", DEFAULT_NAMESPACE, &[]));
    cfg.normalize_fields();
    cfg.normalize_mesh_fields();
    let runtime = runtime_for_topology(MeshTopology::NodeWaypoint);
    let slice = slice_for(&cfg, &runtime);
    assert_eq!(
        slice.http_routes.proxies.len(),
        1,
        "63 reachable + 1 scaled-to-zero direct backend + placeholder = 64 materialized branches must be admitted"
    );
    let prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime)
        .expect("63 reachable + 1 scaled-to-zero direct backend route materializes cleanly");
    assert!(
        prepared
            .proxies
            .iter()
            .any(|p| p.id.starts_with("istio-vs-gamma_"))
    );
    let authz_plugin = prepared
        .plugin_configs
        .iter()
        .find(|p| p.plugin_name == "mesh_authz")
        .expect("NodeWaypoint mesh_authz plugin");
    let route_tables = authz_plugin.config["node_waypoint_route_branches"]
        .as_array()
        .expect("node_waypoint_route_branches table");
    assert!(
        route_tables.iter().any(|entry| {
            entry["proxy_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("istio-vs-gamma_"))
                && entry["destinations"]
                    .as_array()
                    .is_some_and(|d| d.len() == 64)
        }),
        "63 reachable + 1 scaled-to-zero direct backend route must populate a 64-entry authz table: {route_tables:?}"
    );
}

/// Phase 2 (#7538): `REGISTRY_ONLY` outbound registry must admit valid Service
/// IPv4, IPv6, and IPv4-mapped IPv6 ClusterIP literals on admitted Service
/// ports so VIP-routed GAMMA traffic is not rejected before dispatch.
#[tokio::test]
async fn build_known_destinations_includes_service_ipv4_and_ipv6_cluster_ips() {
    let mut cfg = producer_config();
    let mesh = cfg.mesh.as_mut().expect("mesh");
    for svc in &mut mesh.services {
        if svc.namespace == DEFAULT_NAMESPACE && svc.name == "reviews" {
            svc.cluster_ips = vec![
                "10.96.0.20".to_string(),
                "fd00::20".to_string(),
                "None".to_string(),
            ];
        }
    }
    let slice = slice_for(&cfg, &runtime_for_topology(MeshTopology::Sidecar));
    let known = slice.build_known_destinations("cluster.local");
    assert!(
        known.iter().any(|entry| entry == "10.96.0.20:8080"),
        "IPv4 ClusterIP:port must be admitted by REGISTRY_ONLY: {known:?}"
    );
    assert!(
        known.iter().any(|entry| entry == "[fd00::20]:8080"),
        "IPv6 ClusterIP:port must be bracketed and admitted by REGISTRY_ONLY: {known:?}"
    );
    assert!(
        !known.iter().any(|entry| entry.eq_ignore_ascii_case("none")),
        "headless 'None' sentinel must not enter known_destinations: {known:?}"
    );
    let registry = ferrum_edge::plugins::create_plugin(
        "mesh_outbound_registry",
        &json!({ "registry": known }),
    )
    .expect("construct mesh_outbound_registry")
    .expect("enabled mesh_outbound_registry");
    for host in [
        "10.96.0.20:8080",
        "[fd00::20]:8080",
        "[::ffff:10.96.0.20]:8080",
    ] {
        let mut ctx =
            ferrum_edge::plugins::RequestContext::new("127.0.0.1".into(), "GET".into(), "/".into());
        ctx.headers.insert("host".into(), host.into());
        assert!(
            matches!(
                registry.on_request_received(&mut ctx).await,
                ferrum_edge::plugins::PluginResult::Continue
            ),
            "REGISTRY_ONLY must admit Service ClusterIP literal {host}"
        );
    }
}

/// Phase 2 (#7538): on a cross-namespace ServiceWaypoint, VirtualService-over-GAMMA
/// precedence is enforced per partition AFTER backend binding on the data plane:
/// - when the waypoint-namespace VirtualService survives backend binding, ONLY
///   the VirtualService serves in the bound Service's L7 partition (never both);
/// - when that VirtualService's backend scales to zero and the data plane drops
///   the VirtualService, the valid producer GAMMA route continues to serve.
#[test]
fn service_waypoint_l7_partition_prefers_surviving_vs_and_keeps_gamma_when_vs_unavailable() {
    let vs = object(
        "VirtualService",
        "networking.istio.io/v1",
        "clients",
        "wp-reviews-vs",
        json!({
            "hosts": ["reviews.default.svc.cluster.local"],
            "exportTo": ["default"],
            "http": [{
                "match": [{"uri": {"prefix": "/vs"}}],
                "route": [{"destination": {"host": "wp-backend.clients.svc.cluster.local", "port": {"number": 8080}}}]
            }]
        }),
    );
    let gamma = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-gamma-producer",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "port": 8080}],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/gamma"}}],
                "backendRefs": [{"name": "reviews", "port": 8080}]
            }]
        }),
    );
    let mut cfg = translated_config(&[
        k8s_service(DEFAULT_NAMESPACE, "reviews"),
        k8s_service("clients", "wp-backend"),
        vs,
        gamma,
    ]);
    let wp_wl = workload_with_owned_ip("wp-backend", "clients", "10.0.64.10");
    let mesh = cfg.mesh.as_mut().expect("mesh");
    mesh.services
        .push(service_for("wp-backend", "clients", &[&wp_wl]));
    mesh.workloads.push(wp_wl);
    mesh.waypoint_bindings
        .push(ferrum_edge::modes::mesh::config::MeshWaypointBinding {
            name: "shared-wp".to_string(),
            namespace: "clients".to_string(),
            waypoint_for: "service".to_string(),
            gateway_class_name: None,
            services: vec![
                ferrum_edge::modes::mesh::config::MeshWaypointServiceRef {
                    namespace: DEFAULT_NAMESPACE.to_string(),
                    name: "reviews".to_string(),
                },
                ferrum_edge::modes::mesh::config::MeshWaypointServiceRef {
                    namespace: "clients".to_string(),
                    name: "wp-backend".to_string(),
                },
            ],
        });
    cfg.normalize_fields();
    cfg.normalize_mesh_fields();

    let mut sw_runtime = runtime_for_topology(MeshTopology::ServiceWaypoint);
    sw_runtime.namespace = "clients".to_string();
    sw_runtime.waypoint_name = Some("shared-wp".to_string());
    let target = ferrum_edge::modes::mesh::service_waypoint_l7::ServiceWaypointL7Target {
        namespace: DEFAULT_NAMESPACE.to_string(),
        service: "reviews".to_string(),
        service_port: 8080,
    };

    // Case A: healthy `wp-backend` -> VS survives backend binding and suppresses
    // GAMMA inside the `default/reviews` partition (never serves both).
    let slice_live = slice_for(&cfg, &sw_runtime);
    let prepared_live = prepare_gateway_config_from_mesh_slice(&slice_live, &sw_runtime)
        .expect("ServiceWaypoint config with healthy VS backend materializes");
    let routes_live = ferrum_edge::modes::mesh::service_waypoint_l7::ServiceWaypointL7Routes::build(
        &prepared_live,
    );
    let partition_live = routes_live
        .partition(&target)
        .expect("default/reviews L7 partition");
    let vs_match = partition_live
        .resolve("reviews.default.svc.cluster.local", "/vs")
        .expect("surviving VS matches /vs");
    assert!(
        !vs_match.proxy.id.starts_with("istio-vs-gamma_"),
        "surviving VirtualService must win on /vs, got {}",
        vs_match.proxy.id
    );
    let gamma_path_under_vs = partition_live.resolve("reviews.default.svc.cluster.local", "/gamma");
    assert!(
        gamma_path_under_vs
            .as_ref()
            .is_none_or(|rm| !rm.proxy.id.starts_with("istio-vs-gamma_")),
        "partition must never serve GAMMA alongside a surviving VirtualService: {:?}",
        gamma_path_under_vs.map(|rm| rm.proxy.id.clone())
    );

    // Case B: `wp-backend` scales to zero -> DP drops the unbindable VS and the
    // valid producer GAMMA route continues to serve on `/gamma`.
    let mesh_zero = cfg.mesh.as_mut().expect("mesh");
    mesh_zero
        .workloads
        .retain(|w| !(w.namespace == "clients" && w.service_name == "wp-backend"));
    for svc in &mut mesh_zero.services {
        if svc.namespace == "clients" && svc.name == "wp-backend" {
            svc.workloads.clear();
        }
    }
    let slice_zero = slice_for(&cfg, &sw_runtime);
    let prepared_zero = prepare_gateway_config_from_mesh_slice(&slice_zero, &sw_runtime)
        .expect("ServiceWaypoint config with scaled-to-zero VS backend materializes");
    let routes_zero = ferrum_edge::modes::mesh::service_waypoint_l7::ServiceWaypointL7Routes::build(
        &prepared_zero,
    );
    let partition_zero = routes_zero
        .partition(&target)
        .expect("default/reviews L7 partition when VS backend is scaled to zero");
    let gamma_match = partition_zero
        .resolve("reviews.default.svc.cluster.local", "/gamma")
        .expect("GAMMA route must still serve when competing VS backend is unavailable");
    assert!(
        gamma_match.proxy.id.starts_with("istio-vs-gamma_"),
        "surviving GAMMA route must handle /gamma, got {}",
        gamma_match.proxy.id
    );
}

/// Phase 2 (#7538):
/// 1. Adding a GAMMA route on an excluded Sidecar port (9090) must NOT disable
///    routing on an imported port (8080) of the same Service; only the excluded
///    port's rules are stripped.
/// 2. On Sidecar/NodeWaypoint, a client-local VirtualService whose backend has
///    zero endpoints must NOT suppress a healthy cross-namespace producer GAMMA
///    route after data-plane backend binding drops the dead VirtualService.
#[test]
fn sidecar_excluded_gamma_port_preserves_imported_port_and_dead_local_vs_preserves_gamma() {
    // Part 1: multi-port Service (8080 + 9090) with Sidecar importing ONLY 8080.
    let multi_svc = object(
        "Service",
        "v1",
        DEFAULT_NAMESPACE,
        "reviews",
        json!({
            "selector": {"app": "reviews"},
            "ports": [
                {"name": "http", "port": 8080, "protocol": "TCP"},
                {"name": "http-admin", "port": 9090, "protocol": "TCP"}
            ]
        }),
    );
    let route_8080 = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-8080",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "port": 8080}],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/p8080"}}],
                "backendRefs": [{"name": "reviews", "port": 8080}]
            }]
        }),
    );
    let route_9090 = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-9090",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "port": 9090}],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/p9090"}}],
                "backendRefs": [{"name": "ratings", "port": 8080}]
            }]
        }),
    );
    let mut cfg = translated_config(&[
        multi_svc,
        k8s_service(DEFAULT_NAMESPACE, "ratings"),
        route_8080,
        route_9090,
    ]);
    let mesh = cfg.mesh.as_mut().expect("mesh");
    for svc in &mut mesh.services {
        if svc.namespace == DEFAULT_NAMESPACE && svc.name == "reviews" {
            svc.ports
                .push(ferrum_edge::modes::mesh::config::ServicePort {
                    name: Some("http-admin".to_string()),
                    port: 9090,
                    protocol: ferrum_edge::modes::mesh::config::AppProtocol::Http,
                    target_port: Some(ferrum_edge::modes::mesh::config::ServiceTargetPort::Number(
                        9090,
                    )),
                });
        }
    }
    // Sidecar in `clients` imports ONLY port 8080 of `default/reviews`.
    let mut sc_port_8080 = sidecar_importing(
        "clients",
        "clients-port-8080-only",
        &["default/reviews.default.svc.cluster.local", "./*"],
    );
    sc_port_8080.egress[0].port = Some(8080);
    mesh.sidecars.push(sc_port_8080);
    cfg.normalize_fields();
    cfg.normalize_mesh_fields();

    let mut sc_rt = runtime_for_topology(MeshTopology::Sidecar);
    sc_rt.namespace = "clients".to_string();
    sc_rt.sidecar_enforced = true;
    let sc_slice = slice_for(&cfg, &sc_rt);
    assert_eq!(
        sc_slice.http_routes.proxies.len(),
        1,
        "adding a GAMMA attachment on excluded port 9090 must not disable imported port 8080"
    );
    let sc_dispatch = sc_slice
        .http_routes
        .plugin_configs
        .iter()
        .find(|p| p.get("plugin_name").and_then(Value::as_str) == Some("mesh_route_dispatch"))
        .expect("Sidecar GAMMA dispatch");
    assert!(
        sc_dispatch.to_string().contains("/p8080"),
        "imported port 8080 rule must survive: {sc_dispatch}"
    );
    assert!(
        !sc_dispatch.to_string().contains("/p9090"),
        "excluded port 9090 rule must be stripped from Sidecar slice: {sc_dispatch}"
    );
    prepare_gateway_config_from_mesh_slice(&sc_slice, &sc_rt)
        .expect("port-filtered Sidecar GAMMA slice materializes cleanly");

    // Part 2: dead client-local VirtualService (scaled-to-zero backend) must
    // NOT suppress healthy producer GAMMA route after DP backend binding.
    let dead_vs = object(
        "VirtualService",
        "networking.istio.io/v1",
        "clients",
        "dead-reviews-vs",
        json!({
            "hosts": ["reviews.default.svc.cluster.local"],
            "http": [{
                "match": [{"uri": {"prefix": "/dead-vs"}}],
                "route": [{"destination": {"host": "dead-backend.clients.svc.cluster.local", "port": {"number": 8080}}}]
            }]
        }),
    );
    let producer = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-live-producer",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews", "port": 8080}],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/live-gamma"}}],
                "backendRefs": [{"name": "reviews", "port": 8080}]
            }]
        }),
    );
    let mut cfg2 = translated_config(&[
        k8s_service(DEFAULT_NAMESPACE, "reviews"),
        k8s_service("clients", "dead-backend"),
        dead_vs,
        producer,
    ]);
    let mesh2 = cfg2.mesh.as_mut().expect("mesh");
    // `dead-backend` exists as a Service with ZERO workloads (scaled to zero).
    mesh2
        .services
        .push(service_for("dead-backend", "clients", &[]));
    mesh2.sidecars.push(sidecar_importing(
        "clients",
        "clients-imports-default",
        &["./*", "default/*"],
    ));
    cfg2.normalize_fields();
    cfg2.normalize_mesh_fields();

    let slice2 = slice_for(&cfg2, &sc_rt);
    let prepared2 = prepare_gateway_config_from_mesh_slice(&slice2, &sc_rt)
        .expect("dead local VS drops while healthy producer GAMMA survives");
    assert!(
        prepared2
            .proxies
            .iter()
            .any(|p| p.id.starts_with("istio-vs-gamma_")),
        "healthy producer GAMMA route must survive when client-local VS fails backend binding"
    );
    assert!(
        !prepared2
            .proxies
            .iter()
            .any(|p| p.id.starts_with("istio-vs-") && !p.id.starts_with("istio-vs-gamma_")),
        "dead client-local VS must be dropped by backend binding"
    );

    // Part 3: Sidecar imports BOTH frontend ports 8080 and 9090 of
    // `default/reviews`, while port 9090 routes to `ratings` (NOT imported by
    // the Sidecar). Only port 9090 is withheld; port 8080 stays active.
    let mut cfg3 = cfg.clone();
    let mesh3 = cfg3.mesh.as_mut().expect("mesh");
    mesh3.sidecars.clear();
    mesh3.sidecars.push(sidecar_importing(
        "clients",
        "clients-reviews-only",
        &["default/reviews.default.svc.cluster.local", "./*"],
    ));
    cfg3.normalize_fields();
    cfg3.normalize_mesh_fields();
    let slice3 = slice_for(&cfg3, &sc_rt);
    assert_eq!(
        slice3.http_routes.proxies.len(),
        1,
        "invisible backend on port 9090 must not drop healthy port 8080 rule"
    );
    let dispatch3 = slice3
        .http_routes
        .plugin_configs
        .iter()
        .find(|p| p.get("plugin_name").and_then(Value::as_str) == Some("mesh_route_dispatch"))
        .expect("Sidecar GAMMA dispatch with port 9090 stripped");
    assert!(
        dispatch3.to_string().contains("/p8080"),
        "healthy port 8080 rule must survive: {dispatch3}"
    );
    assert!(
        !dispatch3.to_string().contains("/p9090"),
        "port 9090 rule targeting excluded ratings backend must be stripped: {dispatch3}"
    );
    prepare_gateway_config_from_mesh_slice(&slice3, &sc_rt)
        .expect("per-port invisible-backend filtered slice materializes cleanly");
}

/// Phase 2 (#7538):
/// 1. When a surviving source-namespace-scoped non-root VirtualService (e.g. `/admin`)
///    exists alongside a producer GAMMA route on `/` for the same Service on a
///    NodeWaypoint, GAMMA is dropped so `mesh_http_egress_by_vip` does not shadow
///    `/admin` on captured ClusterIP traffic.
/// 2. When a root VirtualService mixes a `sourceNamespace`-scoped rule with an
///    unscoped fallback (`reject_unmatched: false`), GAMMA is suppressed rather
///    than dropping the unscoped fallback.
/// 3. When a purely `sourceNamespace`-scoped root VirtualService (`reject_unmatched: true`,
///    no non-root sibling) coexists with producer GAMMA on a NodeWaypoint, its rules
///    merge onto the GAMMA proxy (preserving `istio-vs-gamma_` VIP indexing).
#[test]
fn node_waypoint_vip_does_not_shadow_specific_vs_and_respects_unscoped_fallback() {
    let reviews_with_vip = object(
        "Service",
        "v1",
        DEFAULT_NAMESPACE,
        "reviews",
        json!({
            "clusterIP": "10.96.0.20",
            "selector": {"app": "reviews"},
            "ports": [{"name": "http", "port": 8080, "protocol": "TCP"}]
        }),
    );
    let gamma_route = object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-gamma",
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": "reviews"}],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/gamma"}}],
                "backendRefs": [{"name": "ratings", "port": 8080}]
            }]
        }),
    );

    // Case 1: source-namespace-scoped `/admin` VirtualService must not be
    // shadowed on captured ClusterIP `10.96.0.20:8080` by a GAMMA root route.
    let admin_vs = object(
        "VirtualService",
        "networking.istio.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-admin-vs",
        json!({
            "hosts": [HOST],
            "exportTo": ["."],
            "http": [{
                "match": [{"sourceNamespace": "clients", "uri": {"prefix": "/admin"}}],
                "route": [{"destination": {"host": "ratings.default.svc.cluster.local", "port": {"number": 8080}}}]
            }]
        }),
    );
    let mut cfg_admin = translated_config(&[
        reviews_with_vip.clone(),
        k8s_service(DEFAULT_NAMESPACE, "ratings"),
        admin_vs,
        gamma_route.clone(),
    ]);
    for svc in &mut cfg_admin.mesh.as_mut().expect("mesh").services {
        if svc.namespace == DEFAULT_NAMESPACE && svc.name == "reviews" {
            svc.cluster_ips = vec!["10.96.0.20".to_string()];
        }
    }
    cfg_admin.normalize_fields();
    cfg_admin.normalize_mesh_fields();

    let nw_rt = runtime_for_topology(MeshTopology::NodeWaypoint);
    let slice_admin = slice_for(&cfg_admin, &nw_rt);
    let prepared_admin = prepare_gateway_config_from_mesh_slice(&slice_admin, &nw_rt)
        .expect("NodeWaypoint config with /admin VS materializes cleanly");
    prepared_admin
        .validate_unique_listen_paths()
        .expect("prepared NodeWaypoint config must have unique listen paths");
    let admin_routed = routed_proxy_id(
        &prepared_admin,
        "/admin",
        Some(MeshTrafficDirection::Outbound),
    )
    .expect("/admin must route to the surviving VirtualService proxy");
    assert!(
        admin_routed.starts_with("istio-vs-") && !admin_routed.starts_with("istio-vs-gamma_"),
        "expected /admin to match VirtualService proxy, got {admin_routed}"
    );
    let router_admin = RouterCache::new(&prepared_admin, 1024);
    if let Some(vip_proxy_id) =
        router_admin.mesh_http_egress_by_vip_proxy_id_for_test("10.96.0.20:8080".parse().unwrap())
    {
        assert!(
            !vip_proxy_id.starts_with("istio-vs-gamma_"),
            "GAMMA root must not stay indexed on VIP 10.96.0.20:8080 when /admin VS survives, got {vip_proxy_id}"
        );
    }

    // Case 1b: surviving `/admin` VirtualService whose ONLY host is the
    // Service's IPv4 ClusterIP (`10.96.0.20`) must ALSO suppress GAMMA so
    // captured VIP traffic with IP-literal authority is not shadowed by GAMMA.
    let admin_vip_vs = object(
        "VirtualService",
        "networking.istio.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-admin-vip-vs",
        json!({
            "hosts": ["10.96.0.20"],
            "exportTo": ["."],
            "http": [{
                "match": [{"sourceNamespace": "clients", "uri": {"prefix": "/admin"}}],
                "route": [{"destination": {"host": "ratings.default.svc.cluster.local", "port": {"number": 8080}}}]
            }]
        }),
    );
    let mut cfg_admin_vip = translated_config(&[
        reviews_with_vip.clone(),
        k8s_service(DEFAULT_NAMESPACE, "ratings"),
        admin_vip_vs,
        gamma_route.clone(),
    ]);
    for svc in &mut cfg_admin_vip.mesh.as_mut().expect("mesh").services {
        if svc.namespace == DEFAULT_NAMESPACE && svc.name == "reviews" {
            svc.cluster_ips = vec!["10.96.0.20".to_string()];
        }
    }
    cfg_admin_vip.normalize_fields();
    cfg_admin_vip.normalize_mesh_fields();
    let slice_admin_vip = slice_for(&cfg_admin_vip, &nw_rt);
    // Verify GAMMA actually reached the slice before binding so suppression is
    // genuinely exercised.
    assert!(
        slice_admin_vip.http_routes.proxies.iter().any(|p| {
            p.get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| id.starts_with("istio-vs-gamma_"))
        }),
        "GAMMA proxy must be carried on the slice prior to DP binding"
    );
    let prepared_admin_vip = prepare_gateway_config_from_mesh_slice(&slice_admin_vip, &nw_rt)
        .expect("NodeWaypoint config with IP-literal /admin VS materializes cleanly");
    prepared_admin_vip
        .validate_unique_listen_paths()
        .expect("prepared IP-literal /admin config must have unique listen paths");
    let router_admin_vip = RouterCache::new(&prepared_admin_vip, 1024);
    let orig_dst: std::net::SocketAddr = "10.96.0.20:8080".parse().unwrap();
    let vip_proxy_id = router_admin_vip
        .mesh_http_egress_by_vip_proxy_id_for_test(orig_dst)
        .expect("ClusterIP 10.96.0.20:8080 must remain indexed for plain Service egress");
    assert!(
        !vip_proxy_id.starts_with("istio-vs-gamma_"),
        "GAMMA root must not stay indexed on VIP 10.96.0.20:8080 when IP-literal /admin VS survives, got {vip_proxy_id}"
    );
    // Exercise combined production outbound selection (host/path + captured VIP
    // precedence) with orig_dst=10.96.0.20:8080, Host=10.96.0.20, path=/admin.
    let combined_winner = router_admin_vip
        .resolve_mesh_outbound_with_orig_dst_for_test(Some("10.96.0.20"), "/admin", orig_dst)
        .expect("captured VIP outbound request to 10.96.0.20/admin must route");
    assert!(
        combined_winner.starts_with("istio-vs-") && !combined_winner.starts_with("istio-vs-gamma_"),
        "expected /admin VirtualService to win under captured VIP precedence for 10.96.0.20:8080, got {combined_winner}"
    );

    // Case 2: single root (`/`) VirtualService proxy collapsing a
    // `sourceNamespace`-scoped `/` branch with an unscoped fallback
    // (`reject_unmatched: false`) must suppress GAMMA rather than merging.
    let fallback_vs = object(
        "VirtualService",
        "networking.istio.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-fallback-vs",
        json!({
            "hosts": [HOST],
            "exportTo": ["."],
            "http": [
                {
                    "match": [{"sourceNamespace": "clients", "uri": {"prefix": "/"}}],
                    "route": [{"destination": {"host": "ratings.default.svc.cluster.local", "port": {"number": 8080}}}]
                },
                {
                    "route": [{"destination": {"host": HOST, "port": {"number": 8080}}}]
                }
            ]
        }),
    );
    let mut cfg_fallback = translated_config(&[
        reviews_with_vip.clone(),
        k8s_service(DEFAULT_NAMESPACE, "ratings"),
        fallback_vs,
        gamma_route.clone(),
    ]);
    for svc in &mut cfg_fallback.mesh.as_mut().expect("mesh").services {
        if svc.namespace == DEFAULT_NAMESPACE && svc.name == "reviews" {
            svc.cluster_ips = vec!["10.96.0.20".to_string()];
        }
    }
    cfg_fallback.normalize_fields();
    cfg_fallback.normalize_mesh_fields();
    let slice_fallback = slice_for(&cfg_fallback, &nw_rt);
    // Verify preconditions BEFORE data-plane binding so this regression truly
    // exercises the `reject_unmatched: false` classification guard:
    assert!(
        slice_fallback.http_routes.proxies.iter().any(|p| {
            p.get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| id.starts_with("istio-vs-gamma_"))
        }),
        "GAMMA proxy must be carried on the slice prior to DP binding"
    );
    let carried_vs_ids: Vec<&str> = slice_fallback
        .http_routes
        .proxies
        .iter()
        .filter_map(|p| p.get("id").and_then(Value::as_str))
        .filter(|id| id.starts_with("istio-vs-") && !id.starts_with("istio-vs-gamma_"))
        .collect();
    assert_eq!(
        carried_vs_ids.len(),
        1,
        "scoped `/` branch and fallback must collapse into one root VS proxy: {carried_vs_ids:?}"
    );
    let carried_vs_dispatch = slice_fallback
        .http_routes
        .plugin_configs
        .iter()
        .find(|p| {
            p.get("plugin_name").and_then(Value::as_str) == Some("mesh_route_dispatch")
                && p.get("proxy_id").and_then(Value::as_str) == Some(carried_vs_ids[0])
        })
        .expect("carried root VS proxy must have mesh_route_dispatch");
    assert_eq!(
        carried_vs_dispatch
            .pointer("/config/reject_unmatched")
            .and_then(Value::as_bool),
        Some(false),
        "collapsed fallback VS must carry reject_unmatched: false"
    );
    let carried_vs_rules = carried_vs_dispatch
        .pointer("/config/rules")
        .and_then(Value::as_array)
        .expect("carried VS dispatch rules");
    assert!(
        !carried_vs_rules.is_empty()
            && carried_vs_rules.iter().all(|r| {
                r.pointer("/match/source_namespace")
                    .and_then(Value::as_str)
                    .is_some_and(|ns| !ns.is_empty())
            }),
        "carried VS rules must be non-empty and entirely source_namespace-scoped: {carried_vs_rules:?}"
    );

    let prepared_fallback = prepare_gateway_config_from_mesh_slice(&slice_fallback, &nw_rt)
        .expect("NodeWaypoint config with fallback VS materializes cleanly");
    prepared_fallback
        .validate_unique_listen_paths()
        .expect("prepared fallback config must have unique listen paths");
    assert!(
        prepared_fallback
            .proxies
            .iter()
            .any(|p| p.id == carried_vs_ids[0]),
        "root fallback VirtualService must survive"
    );
    assert!(
        !prepared_fallback
            .proxies
            .iter()
            .any(|p| p.id.starts_with("istio-vs-gamma_")),
        "VS with unscoped default fallback must suppress GAMMA rather than merging"
    );

    // Case 3: purely sourceNamespace-scoped root VirtualService (`reject_unmatched: true`)
    // merges onto the GAMMA proxy while preserving `istio-vs-gamma_` VIP indexing.
    let scoped_root_vs = object(
        "VirtualService",
        "networking.istio.io/v1",
        DEFAULT_NAMESPACE,
        "reviews-scoped-root-vs",
        json!({
            "hosts": [HOST],
            "exportTo": ["."],
            "http": [{
                "match": [{"sourceNamespace": "clients", "uri": {"prefix": "/"}}],
                "route": [{"destination": {"host": "ratings.default.svc.cluster.local", "port": {"number": 8080}}}]
            }]
        }),
    );
    let mut cfg_scoped = translated_config(&[
        reviews_with_vip,
        k8s_service(DEFAULT_NAMESPACE, "ratings"),
        scoped_root_vs,
        gamma_route,
    ]);
    for svc in &mut cfg_scoped.mesh.as_mut().expect("mesh").services {
        if svc.namespace == DEFAULT_NAMESPACE && svc.name == "reviews" {
            svc.cluster_ips = vec!["10.96.0.20".to_string()];
        }
    }
    cfg_scoped.normalize_fields();
    cfg_scoped.normalize_mesh_fields();
    let slice_scoped = slice_for(&cfg_scoped, &nw_rt);
    let prepared_scoped = prepare_gateway_config_from_mesh_slice(&slice_scoped, &nw_rt)
        .expect("NodeWaypoint config with purely source-scoped root VS materializes cleanly");
    prepared_scoped
        .validate_unique_listen_paths()
        .expect("prepared merged config must have unique listen paths");
    let router_scoped = RouterCache::new(&prepared_scoped, 1024);
    let merged_vip_id = router_scoped
        .mesh_http_egress_by_vip_proxy_id_for_test("10.96.0.20:8080".parse().unwrap())
        .expect("merged scoped-VS + GAMMA root proxy must retain VIP indexing");
    assert!(
        merged_vip_id.starts_with("istio-vs-gamma_"),
        "merged proxy must retain istio-vs-gamma_ ID, got {merged_vip_id}"
    );
    let merged_dispatch = prepared_scoped
        .plugin_configs
        .iter()
        .find(|p| {
            p.plugin_name == "mesh_route_dispatch"
                && p.proxy_id.as_deref() == Some(merged_vip_id.as_str())
        })
        .expect("merged GAMMA proxy dispatch plugin");
    let merged_rules = merged_dispatch.config["rules"]
        .as_array()
        .expect("merged dispatch rules");
    assert_eq!(
        merged_rules[0]["match"]["source_namespace"],
        json!("clients"),
        "VS source_namespace rule must precede GAMMA producer rules"
    );
    assert!(
        merged_rules
            .iter()
            .any(|r| r["match"]["source_namespace"].is_null() && r.to_string().contains("/gamma")),
        "GAMMA producer rule must remain reachable for other namespaces: {merged_rules:?}"
    );
}
