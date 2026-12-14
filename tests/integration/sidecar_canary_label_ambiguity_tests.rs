//! A canary that changes only a `version` label must not take the Service's
//! inbound routes down (issue #7861).
//!
//! With `FERRUM_MESH_WORKLOAD_LABELS` unset (the injector default) and two label
//! sets under one service account, the slice's labels are only the intersection
//! of those sets (`labels_ambiguous`). The exact label match rejected every
//! workload, so no sidecar of the Service, old or new, built an inbound route,
//! and every request answered 404. Ambiguous labels now identify the local
//! Service when every candidate backs that one Service, resolves each Service
//! port to the same container port, and selects the same Sidecar; anything
//! else still materializes nothing.

use std::collections::HashMap;

use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::identity::spiffe::{SpiffeId, TrustDomain};
use ferrum_edge::modes::mesh::config::{
    AppProtocol, MeshConfig, MeshService, MeshSidecar, MeshSidecarEgress, MultiClusterConfig,
    OutboundTrafficPolicy, ServicePort, ServiceTargetPort, Workload, WorkloadPort, WorkloadRef,
    WorkloadSelector,
};
use ferrum_edge::modes::mesh::slice::MeshSlice;
use ferrum_edge::modes::mesh::{
    MeshRuntimeConfig, MeshTopology, prepare_gateway_config_from_mesh_slice,
    prepare_gateway_config_via_mesh_slice,
};

use super::mesh_test_support::default_mesh_runtime;

const NAMESPACE: &str = "shop";
const SPIFFE: &str = "spiffe://cluster.local/ns/shop/sa/web";
const APP_PORT: u16 = 8080;

fn pod(service: &str, version: &str, uid: &str, ip: &str, app_port: u16) -> Workload {
    Workload {
        spiffe_id: SpiffeId::new(SPIFFE).expect("spiffe"),
        selector: WorkloadSelector {
            labels: HashMap::from([
                ("app".to_string(), "web".to_string()),
                ("version".to_string(), version.to_string()),
            ]),
            namespace: Some(NAMESPACE.to_string()),
        },
        service_name: service.to_string(),
        service_namespace: None,
        addresses: vec![ip.to_string()],
        ports: vec![WorkloadPort {
            port: app_port,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
        }],
        trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
        namespace: NAMESPACE.to_string(),
        network: None,
        cluster: None,
        weight: None,
        locality: None,
        service_account: Some("web".to_string()),
        pod_uid: Some(uid.to_string()),
        node_waypoint: None,
        remote_provenance: false,
        mesh_transport: None,
    }
}

fn service(name: &str) -> MeshService {
    MeshService {
        name: name.to_string(),
        namespace: NAMESPACE.to_string(),
        ports: vec![ServicePort {
            port: 80,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
            target_port: Some(ServiceTargetPort::Name("http".to_string())),
        }],
        workloads: vec![WorkloadRef {
            spiffe_id: SpiffeId::new(SPIFFE).expect("spiffe"),
        }],
        protocol_overrides: HashMap::new(),
        cluster_ips: Vec::new(),
        uid: None,
        allow_path_parameters: false,
    }
}

fn stable_pods() -> Vec<Workload> {
    vec![
        pod("web", "v1", "uid-web-v1", "10.244.0.11", APP_PORT),
        pod("web", "v1", "uid-web-r2", "10.244.0.12", APP_PORT),
    ]
}

fn namespace_sidecar() -> MeshSidecar {
    MeshSidecar {
        name: "default".to_string(),
        namespace: NAMESPACE.to_string(),
        workload_selector: None,
        egress_inherits_defaults: false,
        egress: vec![MeshSidecarEgress {
            hosts: vec!["./*".to_string()],
            port: None,
        }],
        ingress_declared: false,
        ingress: Vec::new(),
        outbound_traffic_policy: None,
    }
}

fn config(workloads: Vec<Workload>, services: Vec<MeshService>, sidecars: bool) -> GatewayConfig {
    GatewayConfig {
        mesh: Some(Box::new(MeshConfig {
            workloads,
            services,
            sidecars: if sidecars {
                vec![namespace_sidecar()]
            } else {
                Vec::new()
            },
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    }
}

/// A Sidecar-topology runtime with the injector's default: no explicit labels.
fn runtime(sidecar_enforced: bool) -> MeshRuntimeConfig {
    let mut runtime = default_mesh_runtime();
    runtime.namespace = NAMESPACE.to_string();
    runtime.topology = MeshTopology::Sidecar;
    runtime.workload_spiffe_id = Some(SPIFFE.to_string());
    runtime.workload_labels = Default::default();
    runtime.sidecar_enforced = sidecar_enforced;
    runtime
}

/// `(proxy id, backend port)` of every materialized inbound route.
fn routes_of(prepared: &GatewayConfig) -> Vec<(String, u16)> {
    prepared
        .proxies
        .iter()
        .filter(|proxy| proxy.id.starts_with("__mesh-inbound-"))
        .map(|proxy| (proxy.id.clone(), proxy.backend_port))
        .collect()
}

fn canary_sidecar_with_empty_ingress() -> MeshSidecar {
    MeshSidecar {
        name: "canary".to_string(),
        namespace: NAMESPACE.to_string(),
        workload_selector: Some(WorkloadSelector {
            labels: HashMap::from([("version".to_string(), "v2".to_string())]),
            namespace: Some(NAMESPACE.to_string()),
        }),
        egress_inherits_defaults: true,
        egress: Vec::new(),
        ingress_declared: true,
        ingress: Vec::new(),
        outbound_traffic_policy: None,
    }
}

fn inbound_routes(
    workloads: Vec<Workload>,
    services: Vec<MeshService>,
    sidecars: bool,
) -> Vec<(String, u16)> {
    let prepared = prepare_gateway_config_via_mesh_slice(
        config(workloads, services, sidecars),
        &runtime(sidecars),
    )
    .expect("prepare");
    routes_of(&prepared)
}

fn web_route() -> Vec<(String, u16)> {
    vec![("__mesh-inbound-shop-web-80".to_string(), APP_PORT)]
}

#[test]
fn stable_replicas_keep_their_inbound_route() {
    assert_eq!(
        inbound_routes(stable_pods(), vec![service("web")], false),
        web_route()
    );
}

#[test]
fn a_version_canary_keeps_the_inbound_route_on_every_pod() {
    let mut pods = stable_pods();
    pods.push(pod("web", "v2", "uid-web-v2", "10.244.0.13", APP_PORT));

    // The premise: no explicit labels, divergent label sets, so the slice only
    // knows the intersection.
    let slice = MeshSlice::from_gateway_config(
        &config(pods.clone(), vec![service("web")], false),
        runtime(false).mesh_slice_request(),
    );
    assert!(
        slice.labels_ambiguous,
        "divergent label sets must mark the slice ambiguous"
    );
    assert_eq!(
        slice.labels.get("app").map(String::as_str),
        Some("web"),
        "the inferred labels are the intersection"
    );
    assert!(!slice.labels.contains_key("version"));
    // The control plane publishes the authoritative local view even without a
    // Sidecar resource, so a data plane never resolves the ambiguous identity
    // over its own narrowed workload view.
    assert_eq!(
        slice
            .local_inbound_workloads
            .as_ref()
            .map(|workloads| workloads.len()),
        Some(3),
        "every candidate is part of the authoritative local view"
    );

    // Before the fix this was empty: every request to `web` answered 404.
    assert_eq!(
        inbound_routes(pods, vec![service("web")], false),
        web_route()
    );
}

#[test]
fn a_version_canary_keeps_the_inbound_route_under_a_sidecar_resource() {
    // A Sidecar resource makes the control plane resolve the local-inbound
    // view, which the data plane then treats as authoritative.
    let mut pods = stable_pods();
    pods.push(pod("web", "v2", "uid-web-v2", "10.244.0.13", APP_PORT));
    let slice = MeshSlice::from_gateway_config(
        &config(pods.clone(), vec![service("web")], true),
        runtime(true).mesh_slice_request(),
    );
    assert!(slice.labels_ambiguous);
    assert_eq!(
        slice
            .local_inbound_services
            .iter()
            .map(|service| service.name.as_str())
            .collect::<Vec<_>>(),
        vec!["web"],
        "the control plane anchors the local Service under ambiguous labels"
    );
    assert_eq!(
        inbound_routes(pods, vec![service("web")], true),
        web_route()
    );
}

#[test]
fn ambiguous_candidates_backing_different_services_still_materialize_nothing() {
    // Same service account, divergent labels, and the candidates back two
    // different Services: this pod could be either, so no inbound route is
    // safe. The pre-existing shared-SPIFFE guard keeps refusing.
    let pods = vec![
        pod("web", "v1", "uid-web-v1", "10.244.0.11", APP_PORT),
        pod("web-admin", "v2", "uid-admin", "10.244.0.14", APP_PORT),
    ];
    assert!(inbound_routes(pods, vec![service("web"), service("web-admin")], false).is_empty());
}

#[test]
fn ambiguous_candidates_with_different_container_ports_materialize_nothing() {
    // The canary moved its app to another container port. The named
    // `targetPort` resolves differently per candidate, and the sidecar cannot
    // tell which candidate it is, so it does not guess a local app port.
    let mut pods = stable_pods();
    pods.push(pod("web", "v2", "uid-web-v2", "10.244.0.13", 9090));
    assert!(inbound_routes(pods, vec![service("web")], false).is_empty());
}

#[test]
fn a_data_plane_with_its_own_labels_recovers_its_route_when_candidate_ports_differ() {
    // An xDS data plane never sends its labels, so the control plane sees the
    // ambiguity even when the pod sets `FERRUM_MESH_WORKLOAD_LABELS`. The
    // control plane must publish the candidates rather than an empty view:
    // the data plane merges its own labels onto the intersection, clears
    // `labels_ambiguous`, and resolves exactly its own record.
    let mut pods = stable_pods();
    pods.push(pod("web", "v2", "uid-web-v2", "10.244.0.13", 9090));
    let mut slice = MeshSlice::from_gateway_config(
        &config(pods, vec![service("web")], false),
        runtime(false).mesh_slice_request(),
    );
    assert!(slice.labels_ambiguous);
    assert_eq!(
        slice.local_inbound_workloads.as_ref().map(Vec::len),
        Some(3),
        "the control plane publishes every candidate, not an empty view"
    );

    let own_labels = [
        ("app".to_string(), "web".to_string()),
        ("version".to_string(), "v2".to_string()),
    ];
    // What the xDS data plane does with a local label set
    // (`pick_recovered_labels` / `recovered_labels_are_authoritative`).
    slice.labels.extend(own_labels.iter().cloned());
    slice.labels_ambiguous = false;
    let mut runtime = runtime(false);
    runtime.workload_labels = own_labels.into_iter().collect();
    let prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("prepare");
    assert_eq!(
        routes_of(&prepared),
        vec![("__mesh-inbound-shop-web-80".to_string(), 9090)]
    );
}

#[test]
fn a_foreign_cluster_record_does_not_count_as_a_canary() {
    // A same-identity record from another cluster is never a local candidate,
    // so a Sidecar that only it would select cannot suppress the local route.
    let mut foreign = pod("web", "v2", "uid-east-v2", "10.250.0.13", APP_PORT);
    foreign.cluster = Some("east".to_string());
    let mut pods = stable_pods();
    pods.push(foreign);
    let config = GatewayConfig {
        mesh: Some(Box::new(MeshConfig {
            workloads: pods,
            services: vec![service("web")],
            sidecars: vec![namespace_sidecar(), canary_sidecar_with_empty_ingress()],
            multi_cluster: Some(MultiClusterConfig {
                local_cluster: Some("west".to_string()),
                ..MultiClusterConfig::default()
            }),
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    let prepared = prepare_gateway_config_via_mesh_slice(config, &runtime(true)).expect("prepare");
    assert_eq!(routes_of(&prepared), web_route());
}

#[test]
fn an_extra_unrelated_container_port_on_the_canary_keeps_the_route() {
    // The canary also declares a metrics port. Every candidate still resolves
    // the Service's `http` targetPort to the same container port, so the
    // choice of candidate does not matter.
    let mut pods = stable_pods();
    let mut canary = pod("web", "v2", "uid-web-v2", "10.244.0.13", APP_PORT);
    canary.ports.push(WorkloadPort {
        port: 9091,
        protocol: AppProtocol::Http,
        name: Some("metrics".to_string()),
    });
    pods.push(canary);
    assert_eq!(
        inbound_routes(pods, vec![service("web")], false),
        web_route()
    );
}

#[test]
fn a_canary_with_its_own_sidecar_ingress_is_not_routed_from_the_intersection() {
    // A workload-selected Sidecar declares `ingress: []` for the canary only:
    // the canary must serve no inbound port. The intersection `{app: web}`
    // does not select that Sidecar, so routes resolved from it could expose
    // the canary. Candidates that select different Sidecars stay unresolved.
    let mut pods = stable_pods();
    pods.push(pod("web", "v2", "uid-web-v2", "10.244.0.13", APP_PORT));
    let canary_sidecar = canary_sidecar_with_empty_ingress();
    let config = GatewayConfig {
        mesh: Some(Box::new(MeshConfig {
            workloads: pods,
            services: vec![service("web")],
            sidecars: vec![namespace_sidecar(), canary_sidecar],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    let slice = MeshSlice::from_gateway_config(&config, runtime(true).mesh_slice_request());
    assert!(slice.labels_ambiguous);
    assert_eq!(
        slice.local_inbound_workloads.as_ref().map(Vec::len),
        Some(0),
        "the authoritative local view is empty: materialize nothing"
    );
    let prepared = prepare_gateway_config_via_mesh_slice(config, &runtime(true)).expect("prepare");
    assert!(
        !prepared
            .proxies
            .iter()
            .any(|proxy| proxy.id.starts_with("__mesh-inbound-")),
        "no inbound route may be built from the intersection"
    );
}

#[test]
fn explicit_labels_keep_the_exact_identity_rule() {
    // A pod that pins its labels is never ambiguous; the canary pod resolves
    // exactly its own record.
    let mut pods = stable_pods();
    pods.push(pod("web", "v2", "uid-web-v2", "10.244.0.13", 9090));
    let mut runtime = runtime(false);
    runtime.workload_labels = [
        ("app".to_string(), "web".to_string()),
        ("version".to_string(), "v2".to_string()),
    ]
    .into_iter()
    .collect();
    let prepared =
        prepare_gateway_config_via_mesh_slice(config(pods, vec![service("web")], false), &runtime)
            .expect("prepare");
    assert_eq!(
        routes_of(&prepared),
        vec![("__mesh-inbound-shop-web-80".to_string(), 9090)]
    );
}

fn label_selected_sidecar(name: &str, key: &str, value: &str) -> MeshSidecar {
    MeshSidecar {
        name: name.to_string(),
        namespace: NAMESPACE.to_string(),
        workload_selector: Some(WorkloadSelector {
            labels: HashMap::from([(key.to_string(), value.to_string())]),
            namespace: Some(NAMESPACE.to_string()),
        }),
        egress_inherits_defaults: true,
        egress: Vec::new(),
        ingress_declared: false,
        ingress: Vec::new(),
        outbound_traffic_policy: None,
    }
}

#[test]
fn a_canary_sidecar_that_changes_only_outbound_policy_keeps_the_route() {
    // The canary's own Sidecar sets only `outboundTrafficPolicy`: no ingress
    // is declared on either side, so inbound serving is the same whichever
    // candidate this pod is.
    let mut pods = stable_pods();
    pods.push(pod("web", "v2", "uid-web-v2", "10.244.0.13", APP_PORT));
    let mut canary = label_selected_sidecar("canary", "version", "v2");
    canary.outbound_traffic_policy = Some(OutboundTrafficPolicy::RegistryOnly);
    let config = GatewayConfig {
        mesh: Some(Box::new(MeshConfig {
            workloads: pods,
            services: vec![service("web")],
            sidecars: vec![canary],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    let prepared = prepare_gateway_config_via_mesh_slice(config, &runtime(true)).expect("prepare");
    assert_eq!(routes_of(&prepared), web_route());
}

#[test]
fn a_foreign_record_narrowing_the_intersection_does_not_drop_local_routes() {
    // A same-identity record in another cluster with a different `app` label
    // can narrow the inferred labels so they no longer select the Sidecar the
    // local replicas share. That Sidecar declares no ingress, so the local
    // replicas still serve the default route.
    let mut foreign = pod("web", "v1", "uid-east-v1", "10.250.0.11", APP_PORT);
    foreign.cluster = Some("east".to_string());
    foreign
        .selector
        .labels
        .insert("app".to_string(), "other".to_string());
    let mut pods = stable_pods();
    pods.push(foreign);
    let config = GatewayConfig {
        mesh: Some(Box::new(MeshConfig {
            workloads: pods,
            services: vec![service("web")],
            sidecars: vec![label_selected_sidecar("web", "app", "web")],
            multi_cluster: Some(MultiClusterConfig {
                local_cluster: Some("west".to_string()),
                ..MultiClusterConfig::default()
            }),
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    let prepared = prepare_gateway_config_via_mesh_slice(config, &runtime(true)).expect("prepare");
    assert_eq!(routes_of(&prepared), web_route());
}
