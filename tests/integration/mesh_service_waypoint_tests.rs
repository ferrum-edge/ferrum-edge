//! Integration coverage for the GAMMA Service-Waypoint topology
//! (`MeshTopology::ServiceWaypoint`). Verifies:
//!
//! - The Kubernetes translator builds `MeshConfig.waypoint_bindings` from
//!   `Gateway` resources with `gatewayClassName: istio-waypoint` plus
//!   `Service` objects labeled or annotated with `istio.io/use-waypoint`.
//! - The slice builder narrows `services` / `service_entries` /
//!   `destination_rules` / `workloads` to the bound set when the request
//!   carries `waypoint_name`.
//! - `enabled: false` style opt-out (`waypoint_for: none`) yields an empty
//!   admitted set.
//! - The slice builder preserves admit behavior for unrelated topologies
//!   (no `waypoint_name`) — no regression for existing Sidecar/Ambient.

// ServiceWaypoint VirtualService `http[]` route projection and materialization
// (issue #7500). A submodule so the existing `mesh-protocols` integration shard
// filter (`integration::mesh_service_waypoint_tests`) selects it.
mod http_routes;

use std::collections::HashMap;

use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects,
};
use ferrum_edge::identity::SpiffeId;
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::modes::mesh::config::{
    MeshConfig, MeshDestinationRule, MeshService, MeshWaypointBinding, MeshWaypointServiceRef,
    ServiceEntry, ServicePort, Workload, WorkloadRef,
};
use ferrum_edge::modes::mesh::slice::{MeshSlice, MeshSliceRequest};

fn translation_options() -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        "default".to_string(),
        TrustDomain::new("cluster.local").expect("trust domain"),
    )
    .with_pod_discovery_enabled(true)
}

fn meta(name: &str, annotations: HashMap<String, String>) -> K8sMetadata {
    meta_in_namespace("default", name, annotations)
}

fn meta_with_labels(name: &str, labels: HashMap<String, String>) -> K8sMetadata {
    meta_in_namespace_with_labels("default", name, labels)
}

fn meta_in_namespace(
    namespace: &str,
    name: &str,
    annotations: HashMap<String, String>,
) -> K8sMetadata {
    meta_full(namespace, name, HashMap::new(), annotations)
}

fn meta_in_namespace_with_labels(
    namespace: &str,
    name: &str,
    labels: HashMap<String, String>,
) -> K8sMetadata {
    meta_full(namespace, name, labels, HashMap::new())
}

fn meta_full(
    namespace: &str,
    name: &str,
    labels: HashMap<String, String>,
    annotations: HashMap<String, String>,
) -> K8sMetadata {
    K8sMetadata {
        name: name.to_string(),
        uid: String::new(),
        namespace: namespace.to_string(),
        generation: None,
        labels,
        annotations,
        creation_timestamp: None,
        deletion_timestamp: None,
    }
}

fn k8s_object(
    api_version: &str,
    kind: &str,
    meta: K8sMetadata,
    spec: serde_json::Value,
) -> K8sObject {
    K8sObject {
        api_version: api_version.to_string(),
        kind: kind.to_string(),
        metadata: meta,
        spec,
        status: serde_json::Value::Object(serde_json::Map::new()),
    }
}

fn waypoint_gateway(name: &str, annotations: HashMap<String, String>) -> K8sObject {
    k8s_object(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        meta(name, annotations),
        serde_json::json!({
            "gatewayClassName": "istio-waypoint",
            "listeners": [
                {"name": "mesh", "port": 15008, "protocol": "HBONE"}
            ]
        }),
    )
}

fn waypoint_gateway_with_labels(name: &str, labels: HashMap<String, String>) -> K8sObject {
    k8s_object(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        meta_with_labels(name, labels),
        serde_json::json!({
            "gatewayClassName": "istio-waypoint",
            "listeners": [
                {"name": "mesh", "port": 15008, "protocol": "HBONE"}
            ]
        }),
    )
}

fn service_with_use_waypoint(name: &str, waypoint: &str) -> K8sObject {
    let mut annotations = HashMap::new();
    annotations.insert("istio.io/use-waypoint".to_string(), waypoint.to_string());
    k8s_object(
        "v1",
        "Service",
        meta(name, annotations),
        serde_json::json!({
            "ports": [
                {"name": "http", "port": 8080, "protocol": "TCP", "targetPort": 8080}
            ]
        }),
    )
}

fn service_with_use_waypoint_label(name: &str, waypoint: &str) -> K8sObject {
    let mut labels = HashMap::new();
    labels.insert("istio.io/use-waypoint".to_string(), waypoint.to_string());
    k8s_object(
        "v1",
        "Service",
        meta_with_labels(name, labels),
        serde_json::json!({
            "ports": [
                {"name": "http", "port": 8080, "protocol": "TCP", "targetPort": 8080}
            ]
        }),
    )
}

fn translate_objects(objects: Vec<K8sObject>) -> GatewayConfig {
    translate_k8s_objects(&objects, translation_options())
        .expect("translation succeeds")
        .config
}

#[test]
fn k8s_translator_records_waypoint_binding_from_gateway_and_service_labels() {
    let mut waypoint_labels = HashMap::new();
    waypoint_labels.insert("istio.io/waypoint-for".to_string(), "workload".to_string());

    let cfg = translate_objects(vec![
        waypoint_gateway_with_labels("api-waypoint", waypoint_labels),
        service_with_use_waypoint_label("reviews", "api-waypoint"),
        service_with_use_waypoint_label("ratings", "api-waypoint"),
    ]);

    let mesh = cfg.mesh.as_ref().expect("mesh config emitted");
    let binding = mesh
        .waypoint_bindings
        .iter()
        .find(|b| b.name == "api-waypoint")
        .expect("api-waypoint binding present");
    assert_eq!(binding.namespace, "default");
    assert_eq!(binding.waypoint_for, "workload");
    let mut bound: Vec<&str> = binding.services.iter().map(|s| s.name.as_str()).collect();
    bound.sort_unstable();
    assert_eq!(bound, vec!["ratings", "reviews"]);
}

#[test]
fn k8s_translator_records_waypoint_binding_from_gateway_and_service_annotations() {
    let cfg = translate_objects(vec![
        waypoint_gateway("api-waypoint", HashMap::new()),
        service_with_use_waypoint("reviews", "api-waypoint"),
        service_with_use_waypoint("ratings", "api-waypoint"),
    ]);

    let mesh = cfg.mesh.as_ref().expect("mesh config emitted");
    let binding = mesh
        .waypoint_bindings
        .iter()
        .find(|b| b.name == "api-waypoint")
        .expect("api-waypoint binding present");
    assert_eq!(binding.namespace, "default");
    assert_eq!(binding.waypoint_for, "service");
    let mut bound: Vec<&str> = binding.services.iter().map(|s| s.name.as_str()).collect();
    bound.sort_unstable();
    assert_eq!(bound, vec!["ratings", "reviews"]);
}

#[test]
fn k8s_translator_honors_waypoint_for_annotation_on_gateway() {
    let mut annotations = HashMap::new();
    annotations.insert("istio.io/waypoint-for".to_string(), "workload".to_string());
    let cfg = translate_objects(vec![
        waypoint_gateway("api-waypoint", annotations),
        service_with_use_waypoint("reviews", "api-waypoint"),
    ]);

    let mesh = cfg.mesh.as_ref().expect("mesh config emitted");
    let binding = mesh
        .waypoint_bindings
        .iter()
        .find(|b| b.name == "api-waypoint")
        .expect("binding present");
    assert_eq!(binding.waypoint_for, "workload");
}

#[test]
fn k8s_translator_honors_use_waypoint_namespace_annotation() {
    let mut service_annotations = HashMap::new();
    service_annotations.insert(
        "istio.io/use-waypoint".to_string(),
        "shared-waypoint".to_string(),
    );
    service_annotations.insert(
        "istio.io/use-waypoint-namespace".to_string(),
        "infra".to_string(),
    );

    let cfg = translate_objects(vec![
        k8s_object(
            "gateway.networking.k8s.io/v1",
            "Gateway",
            meta_in_namespace("infra", "shared-waypoint", HashMap::new()),
            serde_json::json!({
                "gatewayClassName": "istio-waypoint",
                "listeners": [
                    {"name": "mesh", "port": 15008, "protocol": "HBONE"}
                ]
            }),
        ),
        k8s_object(
            "v1",
            "Service",
            meta("reviews", service_annotations),
            serde_json::json!({
                "ports": [
                    {"name": "http", "port": 8080, "protocol": "TCP", "targetPort": 8080}
                ]
            }),
        ),
    ]);

    let mesh = cfg.mesh.as_ref().expect("mesh config emitted");
    let binding = mesh
        .waypoint_bindings
        .iter()
        .find(|b| b.name == "shared-waypoint" && b.namespace == "infra")
        .expect("cross-namespace waypoint binding present");
    assert_eq!(binding.services.len(), 1);
    assert_eq!(binding.services[0].namespace, "default");
    assert_eq!(binding.services[0].name, "reviews");
}

#[test]
fn k8s_translator_honors_use_waypoint_namespace_label() {
    let mut service_labels = HashMap::new();
    service_labels.insert(
        "istio.io/use-waypoint".to_string(),
        "shared-waypoint".to_string(),
    );
    service_labels.insert(
        "istio.io/use-waypoint-namespace".to_string(),
        "infra".to_string(),
    );

    let cfg = translate_objects(vec![
        k8s_object(
            "gateway.networking.k8s.io/v1",
            "Gateway",
            meta_in_namespace_with_labels("infra", "shared-waypoint", HashMap::new()),
            serde_json::json!({
                "gatewayClassName": "istio-waypoint",
                "listeners": [
                    {"name": "mesh", "port": 15008, "protocol": "HBONE"}
                ]
            }),
        ),
        k8s_object(
            "v1",
            "Service",
            meta_with_labels("reviews", service_labels),
            serde_json::json!({
                "ports": [
                    {"name": "http", "port": 8080, "protocol": "TCP", "targetPort": 8080}
                ]
            }),
        ),
    ]);

    let mesh = cfg.mesh.as_ref().expect("mesh config emitted");
    let binding = mesh
        .waypoint_bindings
        .iter()
        .find(|b| b.name == "shared-waypoint" && b.namespace == "infra")
        .expect("cross-namespace waypoint binding present");
    assert_eq!(binding.services.len(), 1);
    assert_eq!(binding.services[0].namespace, "default");
    assert_eq!(binding.services[0].name, "reviews");
}

#[test]
fn k8s_translator_skips_non_waypoint_gateways() {
    let cfg = translate_objects(vec![k8s_object(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        meta("regular-gateway", HashMap::new()),
        serde_json::json!({
            "gatewayClassName": "istio",
            "listeners": [{"name": "http", "port": 80, "protocol": "HTTP"}]
        }),
    )]);
    assert!(
        cfg.mesh
            .as_ref()
            .is_none_or(|mesh| mesh.waypoint_bindings.is_empty()),
        "non-waypoint Gateway must not create waypoint bindings"
    );
}

fn destination_rule(name: &str, host: &str) -> MeshDestinationRule {
    destination_rule_in_namespace("default", name, host)
}

fn destination_rule_in_namespace(namespace: &str, name: &str, host: &str) -> MeshDestinationRule {
    MeshDestinationRule {
        name: name.to_string(),
        namespace: namespace.to_string(),
        host: host.to_string(),
        traffic_policy: None,
        port_level_settings: HashMap::new(),
        subsets: Vec::new(),
        export_to: vec!["*".to_string()],
    }
}

fn service_entry_in_namespace(
    namespace: &str,
    name: &str,
    hosts: Vec<&str>,
    export_to: Vec<&str>,
) -> ServiceEntry {
    ServiceEntry {
        name: name.to_string(),
        namespace: namespace.to_string(),
        hosts: hosts.into_iter().map(ToString::to_string).collect(),
        endpoints: Vec::new(),
        resolution: Default::default(),
        location: Default::default(),
        ports: vec![ServicePort {
            port: 8080,
            protocol: Default::default(),
            name: Some("http".to_string()),
            target_port: None,
        }],
        export_to: export_to.into_iter().map(ToString::to_string).collect(),
        workload_selector: None,
    }
}

#[test]
fn k8s_translator_ignores_use_waypoint_none_annotation() {
    let cfg = translate_objects(vec![
        waypoint_gateway("api-waypoint", HashMap::new()),
        service_with_use_waypoint("opt-out", "None"),
    ]);
    let mesh = cfg.mesh.expect("mesh");
    let binding = mesh
        .waypoint_bindings
        .iter()
        .find(|b| b.name == "api-waypoint")
        .expect("gateway-only binding");
    assert!(
        binding.services.is_empty(),
        "Service with use-waypoint=None must not bind"
    );
}

// ── Slice filter ─────────────────────────────────────────────────────────

fn service(name: &str, port: u16, workloads: Vec<&str>) -> MeshService {
    service_in_namespace("default", name, port, workloads)
}

fn service_in_namespace(
    namespace: &str,
    name: &str,
    port: u16,
    workloads: Vec<&str>,
) -> MeshService {
    MeshService {
        cluster_ips: Vec::new(),
        name: name.to_string(),
        namespace: namespace.to_string(),
        ports: vec![ServicePort {
            port,
            protocol: Default::default(),
            name: Some("http".to_string()),
            target_port: None,
        }],
        workloads: workloads
            .into_iter()
            .map(|sid| WorkloadRef {
                spiffe_id: SpiffeId::new(sid).expect("valid spiffe"),
            })
            .collect(),
        protocol_overrides: HashMap::new(),
        uid: None,
        allow_path_parameters: false,
    }
}

fn workload(spiffe: &str) -> Workload {
    workload_in_namespace("default", spiffe)
}

fn workload_in_namespace(namespace: &str, spiffe: &str) -> Workload {
    Workload {
        spiffe_id: SpiffeId::new(spiffe).expect("valid spiffe"),
        selector: Default::default(),
        service_name: String::new(),
        service_namespace: None,
        addresses: Vec::new(),
        ports: Vec::new(),
        trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
        namespace: namespace.to_string(),
        network: None,
        cluster: None,
        weight: None,
        locality: None,
        service_account: None,
        pod_uid: None,
        node_waypoint: None,
        remote_provenance: false,
        mesh_transport: None,
    }
}

fn config_with_mesh(mesh: MeshConfig) -> GatewayConfig {
    GatewayConfig {
        mesh: Some(Box::new(mesh)),
        ..GatewayConfig::default()
    }
}

#[test]
fn slice_filter_narrows_services_to_waypoint_binding() {
    let reviews_sa = "spiffe://cluster.local/ns/default/sa/reviews";
    let billing_sa = "spiffe://cluster.local/ns/default/sa/billing";
    let mesh = MeshConfig {
        services: vec![
            service("reviews", 8080, vec![reviews_sa]),
            service("ratings", 8081, vec![reviews_sa]),
            service("billing", 9090, vec![billing_sa]),
        ],
        workloads: vec![workload(reviews_sa), workload(billing_sa)],
        waypoint_bindings: vec![MeshWaypointBinding {
            name: "api-waypoint".to_string(),
            namespace: "default".to_string(),
            waypoint_for: "service".to_string(),
            gateway_class_name: None,
            services: vec![
                MeshWaypointServiceRef {
                    namespace: "default".to_string(),
                    name: "reviews".to_string(),
                },
                MeshWaypointServiceRef {
                    namespace: "default".to_string(),
                    name: "ratings".to_string(),
                },
            ],
        }],
        ..MeshConfig::default()
    };
    let cfg = config_with_mesh(mesh);

    let request = MeshSliceRequest {
        namespace: "default".to_string(),
        ..Default::default()
    }
    .with_waypoint_name(Some("api-waypoint".to_string()));
    let slice = MeshSlice::from_gateway_config(&cfg, request);

    let mut names: Vec<&str> = slice.services.iter().map(|s| s.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        vec!["ratings", "reviews"],
        "service-waypoint slice must drop billing (unbound)"
    );
    assert_eq!(
        slice.workloads.len(),
        1,
        "only the reviews workload SPIFFE identity is referenced by an admitted service"
    );
    assert_eq!(slice.waypoint_name.as_deref(), Some("api-waypoint"));
    assert_eq!(
        slice.service_waypoint_bound_services,
        vec![
            MeshWaypointServiceRef {
                namespace: "default".to_string(),
                name: "reviews".to_string(),
            },
            MeshWaypointServiceRef {
                namespace: "default".to_string(),
                name: "ratings".to_string(),
            },
        ],
        "the matching service-terminating binding must stamp exact bound-service refs for the inbound relay"
    );
}

#[test]
fn slice_filter_matches_waypoint_binding_in_request_namespace() {
    let mesh = MeshConfig {
        services: vec![
            service(
                "reviews",
                8080,
                vec!["spiffe://cluster.local/ns/default/sa/reviews"],
            ),
            service(
                "billing",
                9090,
                vec!["spiffe://cluster.local/ns/default/sa/billing"],
            ),
        ],
        waypoint_bindings: vec![
            MeshWaypointBinding {
                name: "shared-name".to_string(),
                namespace: "other".to_string(),
                waypoint_for: "service".to_string(),
                gateway_class_name: None,
                services: vec![MeshWaypointServiceRef {
                    namespace: "default".to_string(),
                    name: "billing".to_string(),
                }],
            },
            MeshWaypointBinding {
                name: "shared-name".to_string(),
                namespace: "default".to_string(),
                waypoint_for: "service".to_string(),
                gateway_class_name: None,
                services: vec![MeshWaypointServiceRef {
                    namespace: "default".to_string(),
                    name: "reviews".to_string(),
                }],
            },
        ],
        ..MeshConfig::default()
    };
    let cfg = config_with_mesh(mesh);

    let request = MeshSliceRequest {
        namespace: "default".to_string(),
        ..Default::default()
    }
    .with_waypoint_name(Some("shared-name".to_string()));
    let slice = MeshSlice::from_gateway_config(&cfg, request);

    assert_eq!(slice.services.len(), 1);
    assert_eq!(slice.services[0].name, "reviews");
}

#[test]
fn slice_filter_cross_namespace_waypoint_binding_admits_bound_services() {
    let reviews_sa = "spiffe://cluster.local/ns/default/sa/reviews";
    let local_sa = "spiffe://cluster.local/ns/infra/sa/local";
    let mesh = MeshConfig {
        services: vec![
            service_in_namespace("default", "reviews", 8080, vec![reviews_sa]),
            service_in_namespace("infra", "local", 9090, vec![local_sa]),
        ],
        workloads: vec![
            workload_in_namespace("default", reviews_sa),
            workload_in_namespace("infra", local_sa),
        ],
        service_entries: vec![
            service_entry_in_namespace(
                "default",
                "reviews-exported",
                vec!["reviews.default.svc.cluster.local"],
                vec!["infra"],
            ),
            service_entry_in_namespace(
                "default",
                "reviews-private",
                vec!["reviews.default.svc.cluster.local"],
                vec!["."],
            ),
        ],
        destination_rules: vec![
            destination_rule_in_namespace(
                "default",
                "reviews",
                "reviews.default.svc.cluster.local",
            ),
            destination_rule_in_namespace("infra", "local", "local.infra.svc.cluster.local"),
        ],
        waypoint_bindings: vec![MeshWaypointBinding {
            name: "shared-waypoint".to_string(),
            namespace: "infra".to_string(),
            waypoint_for: "service".to_string(),
            gateway_class_name: None,
            services: vec![MeshWaypointServiceRef {
                namespace: "default".to_string(),
                name: "reviews".to_string(),
            }],
        }],
        ..MeshConfig::default()
    };
    let cfg = config_with_mesh(mesh);

    let request = MeshSliceRequest {
        namespace: "infra".to_string(),
        ..Default::default()
    }
    .with_waypoint_name(Some("shared-waypoint".to_string()));
    let slice = MeshSlice::from_gateway_config(&cfg, request);

    assert_eq!(slice.services.len(), 1);
    assert_eq!(slice.services[0].namespace, "default");
    assert_eq!(slice.services[0].name, "reviews");
    assert_eq!(slice.workloads.len(), 1);
    assert_eq!(slice.workloads[0].namespace, "default");
    assert_eq!(slice.workloads[0].spiffe_id.as_str(), reviews_sa);
    assert_eq!(slice.service_entries.len(), 1);
    assert_eq!(slice.service_entries[0].namespace, "default");
    assert_eq!(slice.service_entries[0].name, "reviews-exported");
    assert_eq!(slice.destination_rules.len(), 1);
    assert_eq!(slice.destination_rules[0].namespace, "default");
    assert_eq!(slice.destination_rules[0].name, "reviews");
}

#[test]
fn slice_filter_cross_namespace_waypoint_resolves_short_destination_rule_hosts_by_rule_namespace() {
    let reviews_sa = "spiffe://cluster.local/ns/default/sa/reviews";
    let mesh = MeshConfig {
        services: vec![service_in_namespace(
            "default",
            "reviews",
            8080,
            vec![reviews_sa],
        )],
        workloads: vec![workload_in_namespace("default", reviews_sa)],
        destination_rules: vec![
            destination_rule_in_namespace("default", "reviews-short", "reviews"),
            destination_rule_in_namespace("infra", "wrong-short", "reviews"),
        ],
        waypoint_bindings: vec![MeshWaypointBinding {
            name: "shared-waypoint".to_string(),
            namespace: "infra".to_string(),
            waypoint_for: "service".to_string(),
            gateway_class_name: None,
            services: vec![MeshWaypointServiceRef {
                namespace: "default".to_string(),
                name: "reviews".to_string(),
            }],
        }],
        ..MeshConfig::default()
    };
    let cfg = config_with_mesh(mesh);

    let request = MeshSliceRequest {
        namespace: "infra".to_string(),
        ..Default::default()
    }
    .with_waypoint_name(Some("shared-waypoint".to_string()));
    let slice = MeshSlice::from_gateway_config(&cfg, request);

    assert_eq!(slice.destination_rules.len(), 1);
    assert_eq!(slice.destination_rules[0].namespace, "default");
    assert_eq!(slice.destination_rules[0].name, "reviews-short");
}

#[test]
fn slice_filter_cross_namespace_waypoint_rejects_peer_namespace_destination_rule_for_target_service()
 {
    let reviews_sa = "spiffe://cluster.local/ns/default/sa/reviews";
    let mesh = MeshConfig {
        services: vec![service_in_namespace(
            "default",
            "reviews",
            8080,
            vec![reviews_sa],
        )],
        workloads: vec![workload_in_namespace("default", reviews_sa)],
        destination_rules: vec![
            destination_rule_in_namespace(
                "default",
                "reviews",
                "reviews.default.svc.cluster.local",
            ),
            destination_rule_in_namespace(
                "evil",
                "steal-reviews",
                "reviews.default.svc.cluster.local",
            ),
        ],
        waypoint_bindings: vec![MeshWaypointBinding {
            name: "shared-waypoint".to_string(),
            namespace: "infra".to_string(),
            waypoint_for: "service".to_string(),
            gateway_class_name: None,
            services: vec![
                MeshWaypointServiceRef {
                    namespace: "default".to_string(),
                    name: "reviews".to_string(),
                },
                MeshWaypointServiceRef {
                    namespace: "evil".to_string(),
                    name: "decoy".to_string(),
                },
            ],
        }],
        ..MeshConfig::default()
    };
    let cfg = config_with_mesh(mesh);

    let request = MeshSliceRequest {
        namespace: "infra".to_string(),
        ..Default::default()
    }
    .with_waypoint_name(Some("shared-waypoint".to_string()));
    let slice = MeshSlice::from_gateway_config(&cfg, request);

    assert_eq!(slice.destination_rules.len(), 1);
    assert_eq!(slice.destination_rules[0].namespace, "default");
    assert_eq!(slice.destination_rules[0].name, "reviews");
}

/// Issue #7395: the service waypoint narrowing selects DestinationRules
/// through the ONE host matcher, so wildcard rules survive it (it used to keep
/// exact aliases only and drop every wildcard after admission). The tier is
/// re-derived from the MATCHED Service: the Service's own namespace, the
/// waypoint's namespace and the root namespace qualify; a wildcard from an
/// unrelated namespace, or one naming no bound Service, does not.
#[test]
fn slice_filter_service_waypoint_keeps_wildcard_destination_rules_for_bound_services() {
    let reviews_sa = "spiffe://cluster.local/ns/default/sa/reviews";
    let mesh = MeshConfig {
        istio_root_namespace: "istio-system".to_string(),
        services: vec![service_in_namespace(
            "default",
            "reviews",
            8080,
            vec![reviews_sa],
        )],
        workloads: vec![workload_in_namespace("default", reviews_sa)],
        destination_rules: vec![
            destination_rule_in_namespace(
                "default",
                "owner-wildcard",
                "*.default.svc.cluster.local",
            ),
            destination_rule_in_namespace("infra", "waypoint-wildcard", "*.svc.cluster.local"),
            destination_rule_in_namespace("istio-system", "mesh-default", "*"),
            destination_rule_in_namespace("evil", "steal-wildcard", "*.svc.cluster.local"),
            destination_rule_in_namespace("default", "unrelated-wildcard", "*.other.example"),
        ],
        waypoint_bindings: vec![MeshWaypointBinding {
            name: "shared-waypoint".to_string(),
            namespace: "infra".to_string(),
            waypoint_for: "service".to_string(),
            gateway_class_name: None,
            services: vec![MeshWaypointServiceRef {
                namespace: "default".to_string(),
                name: "reviews".to_string(),
            }],
        }],
        ..MeshConfig::default()
    };
    let cfg = config_with_mesh(mesh);

    let request = MeshSliceRequest {
        namespace: "infra".to_string(),
        ..Default::default()
    }
    .with_waypoint_name(Some("shared-waypoint".to_string()));
    let slice = MeshSlice::from_gateway_config(&cfg, request);

    let mut admitted: Vec<&str> = slice
        .destination_rules
        .iter()
        .map(|rule| rule.name.as_str())
        .collect();
    admitted.sort_unstable();
    assert_eq!(
        admitted,
        vec!["mesh-default", "owner-wildcard", "waypoint-wildcard"],
        "wildcards naming the bound Service from its lookup path survive; an \
         unrelated namespace's wildcard and a wildcard naming no bound Service do not"
    );
}

#[test]
fn slice_filter_does_not_prefix_match_unrelated_destination_rule_hosts() {
    let mesh = MeshConfig {
        services: vec![service(
            "reviews",
            8080,
            vec!["spiffe://cluster.local/ns/default/sa/reviews"],
        )],
        destination_rules: vec![
            destination_rule("reviews", "reviews.default.svc.cluster.local"),
            destination_rule("reviews-shadow", "reviews.defaultx.svc.cluster.local"),
            destination_rule("reviews-external", "reviews.default.external.example.com"),
        ],
        waypoint_bindings: vec![MeshWaypointBinding {
            name: "api-waypoint".to_string(),
            namespace: "default".to_string(),
            waypoint_for: "service".to_string(),
            gateway_class_name: None,
            services: vec![MeshWaypointServiceRef {
                namespace: "default".to_string(),
                name: "reviews".to_string(),
            }],
        }],
        ..MeshConfig::default()
    };
    let cfg = config_with_mesh(mesh);

    let request = MeshSliceRequest {
        namespace: "default".to_string(),
        ..Default::default()
    }
    .with_waypoint_name(Some("api-waypoint".to_string()));
    let slice = MeshSlice::from_gateway_config(&cfg, request);

    assert_eq!(slice.destination_rules.len(), 1);
    assert_eq!(slice.destination_rules[0].name, "reviews");
}

#[test]
fn slice_filter_without_waypoint_name_preserves_full_visibility() {
    let mesh = MeshConfig {
        services: vec![
            service(
                "reviews",
                8080,
                vec!["spiffe://cluster.local/ns/default/sa/r"],
            ),
            service(
                "billing",
                9090,
                vec!["spiffe://cluster.local/ns/default/sa/b"],
            ),
        ],
        waypoint_bindings: vec![MeshWaypointBinding {
            name: "api-waypoint".to_string(),
            namespace: "default".to_string(),
            waypoint_for: "service".to_string(),
            gateway_class_name: None,
            services: vec![MeshWaypointServiceRef {
                namespace: "default".to_string(),
                name: "reviews".to_string(),
            }],
        }],
        ..MeshConfig::default()
    };
    let cfg = config_with_mesh(mesh);

    let request = MeshSliceRequest {
        namespace: "default".to_string(),
        ..Default::default()
    };
    let slice = MeshSlice::from_gateway_config(&cfg, request);
    assert_eq!(
        slice.services.len(),
        2,
        "Sidecar/Ambient topology (no waypoint_name) must see every visible service"
    );
    assert!(slice.waypoint_name.is_none());
}

#[test]
fn slice_filter_without_waypoint_name_preserves_service_entry_export_scope() {
    let mesh = MeshConfig {
        service_entries: vec![
            service_entry_in_namespace("default", "visible", vec!["visible.example.com"], vec![]),
            service_entry_in_namespace(
                "default",
                "hidden",
                vec!["hidden.example.com"],
                vec!["other"],
            ),
        ],
        ..MeshConfig::default()
    };
    let cfg = config_with_mesh(mesh);

    let request = MeshSliceRequest {
        namespace: "default".to_string(),
        ..Default::default()
    };
    let slice = MeshSlice::from_gateway_config(&cfg, request);

    assert_eq!(slice.service_entries.len(), 1);
    assert_eq!(slice.service_entries[0].name, "visible");
}

#[test]
fn slice_filter_unknown_waypoint_name_falls_open() {
    // Fail-open: operator flipped FERRUM_MESH_TOPOLOGY before the matching
    // Gateway lands. The slice must keep serving rather than going empty so
    // the rollout isn't a flag-day outage.
    let mesh = MeshConfig {
        services: vec![service(
            "reviews",
            8080,
            vec!["spiffe://cluster.local/ns/default/sa/r"],
        )],
        ..MeshConfig::default()
    };
    let cfg = config_with_mesh(mesh);

    let request = MeshSliceRequest {
        namespace: "default".to_string(),
        ..Default::default()
    }
    .with_waypoint_name(Some("missing-binding".to_string()));
    let slice = MeshSlice::from_gateway_config(&cfg, request);
    assert_eq!(slice.services.len(), 1);
    assert_eq!(slice.waypoint_name.as_deref(), Some("missing-binding"));
    assert!(
        slice.service_waypoint_bound_services.is_empty(),
        "routing fail-open must not stamp inbound-relay binding evidence"
    );
}

#[test]
fn slice_filter_honors_waypoint_for_none_as_opt_out() {
    let mesh = MeshConfig {
        services: vec![service(
            "reviews",
            8080,
            vec!["spiffe://cluster.local/ns/default/sa/r"],
        )],
        waypoint_bindings: vec![MeshWaypointBinding {
            name: "api-waypoint".to_string(),
            namespace: "default".to_string(),
            waypoint_for: "none".to_string(),
            gateway_class_name: None,
            services: vec![MeshWaypointServiceRef {
                namespace: "default".to_string(),
                name: "reviews".to_string(),
            }],
        }],
        ..MeshConfig::default()
    };
    let cfg = config_with_mesh(mesh);

    let request = MeshSliceRequest {
        namespace: "default".to_string(),
        ..Default::default()
    }
    .with_waypoint_name(Some("api-waypoint".to_string()));
    let slice = MeshSlice::from_gateway_config(&cfg, request);
    assert!(
        slice.services.is_empty() && slice.workloads.is_empty(),
        "waypoint_for=none must produce an empty admitted set"
    );
    assert!(
        slice.service_waypoint_bound_services.is_empty(),
        "waypoint_for=none must not stamp inbound-relay binding evidence"
    );
}

fn waypoint_slice_for(waypoint_for: &str) -> MeshSlice {
    let mesh = MeshConfig {
        services: vec![service(
            "reviews",
            8080,
            vec!["spiffe://cluster.local/ns/default/sa/r"],
        )],
        waypoint_bindings: vec![MeshWaypointBinding {
            name: "api-waypoint".to_string(),
            namespace: "default".to_string(),
            waypoint_for: waypoint_for.to_string(),
            gateway_class_name: None,
            services: vec![MeshWaypointServiceRef {
                namespace: "default".to_string(),
                name: "reviews".to_string(),
            }],
        }],
        ..MeshConfig::default()
    };
    let cfg = config_with_mesh(mesh);
    let request = MeshSliceRequest {
        namespace: "default".to_string(),
        ..Default::default()
    }
    .with_waypoint_name(Some("api-waypoint".to_string()));
    MeshSlice::from_gateway_config(&cfg, request)
}

#[test]
fn slice_filter_stamps_service_binding_evidence_for_waypoint_for_all() {
    let slice = waypoint_slice_for("all");
    assert_eq!(
        slice
            .services
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>(),
        vec!["reviews"],
        "waypoint_for=all must keep the bound Service on the routing view"
    );
    assert_eq!(
        slice.service_waypoint_bound_services,
        vec![MeshWaypointServiceRef {
            namespace: "default".to_string(),
            name: "reviews".to_string(),
        }],
        "waypoint_for=all must stamp exact bound-service refs for the inbound relay"
    );
}

#[test]
fn slice_filter_does_not_stamp_service_binding_evidence_for_waypoint_for_workload() {
    let slice = waypoint_slice_for("workload");
    assert_eq!(
        slice
            .services
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>(),
        vec!["reviews"],
        "waypoint_for=workload must keep the existing routing-view narrowing"
    );
    assert!(
        slice.service_waypoint_bound_services.is_empty(),
        "waypoint_for=workload must not stamp inbound-relay service binding evidence"
    );
}

#[test]
fn slice_filter_does_not_stamp_service_binding_evidence_for_unknown_waypoint_for() {
    let slice = waypoint_slice_for("direct");
    assert!(
        slice.service_waypoint_bound_services.is_empty(),
        "unknown waypoint_for must not stamp inbound-relay service binding evidence"
    );
}

/// A root-namespace policy targeting `GatewayClass istio-waypoint` with `action`.
fn class_wide_policy(
    action: ferrum_edge::modes::mesh::config::PolicyAction,
) -> ferrum_edge::modes::mesh::config::MeshPolicy {
    ferrum_edge::modes::mesh::config::MeshPolicy {
        name: "class-wide".to_string(),
        namespace: "istio-system".to_string(),
        scope: ferrum_edge::modes::mesh::config::PolicyScope::TargetRefs {
            attachments: vec![
                ferrum_edge::modes::mesh::config::PolicyTargetAttachment::GatewayClass {
                    name: "istio-waypoint".to_string(),
                },
            ],
        },
        rules: vec![ferrum_edge::modes::mesh::config::MeshRule {
            action,
            ..ferrum_edge::modes::mesh::config::MeshRule::default()
        }],
    }
}

/// The `api-waypoint` slice built from translated objects plus `policy`.
fn translated_waypoint_slice_with_policy(
    objects: Vec<K8sObject>,
    policy: ferrum_edge::modes::mesh::config::MeshPolicy,
) -> MeshSlice {
    let mut cfg = translate_objects(objects);
    cfg.mesh
        .as_mut()
        .expect("mesh config emitted")
        .mesh_policies
        .push(policy);
    let request = MeshSliceRequest {
        namespace: "default".to_string(),
        ..Default::default()
    }
    .with_waypoint_name(Some("api-waypoint".to_string()));
    MeshSlice::from_gateway_config(&cfg, request)
}

/// A Service naming its waypoint with `istio.io/use-waypoint` while no
/// waypoint-class Gateway of that name is translated yields a binding with the
/// Service bound and no class. The waypoint serves that Service, so an
/// enforcing GatewayClass-targeted policy rides its slice and `mesh_authz`
/// refuses the generation until the Gateway records the class.
#[test]
fn k8s_service_only_waypoint_binding_carries_an_enforcing_class_policy_and_is_refused() {
    use ferrum_edge::modes::mesh::config::PolicyAction;

    let cfg = translate_objects(vec![service_with_use_waypoint("reviews", "api-waypoint")]);
    let binding = cfg
        .mesh
        .as_ref()
        .expect("mesh config emitted")
        .waypoint_bindings
        .iter()
        .find(|b| b.name == "api-waypoint")
        .expect("Service-only binding present");
    assert_eq!(binding.gateway_class_name, None);
    assert_eq!(
        binding.services,
        vec![MeshWaypointServiceRef {
            namespace: "default".to_string(),
            name: "reviews".to_string(),
        }]
    );

    for action in [
        PolicyAction::Deny,
        PolicyAction::Allow,
        PolicyAction::Custom {
            provider: "ext-authz".to_string(),
        },
    ] {
        let slice = translated_waypoint_slice_with_policy(
            vec![service_with_use_waypoint("reviews", "api-waypoint")],
            class_wide_policy(action.clone()),
        );
        assert_eq!(slice.waypoint_gateway_class, None);
        assert_eq!(
            slice
                .mesh_policies
                .iter()
                .map(|policy| policy.name.as_str())
                .collect::<Vec<_>>(),
            vec!["class-wide"],
            "{action:?}: the enforcing class policy must ride the Service-only binding's slice"
        );
        let error = ferrum_edge::plugins::mesh::authz::MeshAuthz::new(
            &serde_json::json!({ "mesh_slice": slice }),
        )
        .err()
        .unwrap_or_else(|| panic!("{action:?}: the Service-only binding's slice must be refused"));
        assert!(
            error.contains("no authoritative waypoint gateway class"),
            "{action:?}: unexpected refusal: {error}"
        );
    }

    // Once the waypoint-class Gateway is translated, the binding records the
    // class and the policy attaches through it.
    let slice = translated_waypoint_slice_with_policy(
        vec![
            waypoint_gateway("api-waypoint", HashMap::new()),
            service_with_use_waypoint("reviews", "api-waypoint"),
        ],
        class_wide_policy(PolicyAction::Deny),
    );
    assert_eq!(
        slice.waypoint_gateway_class.as_deref(),
        Some("istio-waypoint")
    );
    assert_eq!(
        slice
            .mesh_policies
            .iter()
            .map(|policy| policy.name.as_str())
            .collect::<Vec<_>>(),
        vec!["class-wide"]
    );
}

/// ServiceWaypoint L7 termination on HBONE `:15008` over real tunnels
/// (issue #7501).
mod l7_termination;
