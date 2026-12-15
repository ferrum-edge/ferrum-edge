//! The egress-scope diagnostics report the addresses the live registry admits
//! (issue #7841).
//!
//! With Sidecar enforcement and identity narrowing on, the live slice keeps
//! only the workloads of services the Sidecar admits, and the `REGISTRY_ONLY`
//! registry is built from that narrowed slice. `GET /mesh/egress-scope` and
//! `POST /mesh/egress-scope/test` read `MeshSlice.sidecar_egress_scope`, which
//! must apply the same narrowing, or a workload address the registry refuses is
//! reported as admitted. The dry-run preview must show the same result
//! enforcement would.

use std::collections::HashMap;

use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::identity::spiffe::{SpiffeId, TrustDomain};
use ferrum_edge::modes::mesh::config::{
    AppProtocol, MeshConfig, MeshService, MeshSidecar, MeshSidecarEgress, OutboundTrafficPolicy,
    ServicePort, Workload, WorkloadPort, WorkloadRef, WorkloadSelector,
};
use ferrum_edge::modes::mesh::slice::{MeshSlice, MeshSliceRequest};

const CLUSTER_DOMAIN: &str = "cluster.local";
/// Workload of `payments`, which the client's Sidecar does not admit.
const OUT_OF_SCOPE_ADDRESS: &str = "10.1.2.3";
/// Workload of `reviews`, which it does.
const IN_SCOPE_ADDRESS: &str = "10.1.2.4";

fn spiffe(service_account: &str) -> SpiffeId {
    SpiffeId::new(format!(
        "spiffe://{CLUSTER_DOMAIN}/ns/default/sa/{service_account}"
    ))
    .expect("spiffe")
}

fn workload(service: &str, address: &str) -> Workload {
    Workload {
        spiffe_id: spiffe(service),
        selector: WorkloadSelector {
            labels: HashMap::from([("app".to_string(), service.to_string())]),
            namespace: Some("default".to_string()),
        },
        service_name: service.to_string(),
        service_namespace: None,
        addresses: vec![address.to_string()],
        ports: vec![WorkloadPort {
            port: 8080,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
        }],
        trust_domain: TrustDomain::new(CLUSTER_DOMAIN).expect("trust domain"),
        namespace: "default".to_string(),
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

fn service(name: &str) -> MeshService {
    MeshService {
        name: name.to_string(),
        namespace: "default".to_string(),
        ports: vec![ServicePort {
            port: 8080,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
            target_port: None,
        }],
        workloads: vec![WorkloadRef {
            spiffe_id: spiffe(name),
        }],
        protocol_overrides: HashMap::new(),
        cluster_ips: Vec::new(),
        uid: None,
        allow_path_parameters: false,
    }
}

fn config() -> GatewayConfig {
    GatewayConfig {
        mesh: Some(Box::new(MeshConfig {
            outbound_traffic_policy: Some(OutboundTrafficPolicy::RegistryOnly),
            workloads: vec![
                workload("client", "10.1.2.2"),
                workload("payments", OUT_OF_SCOPE_ADDRESS),
                workload("reviews", IN_SCOPE_ADDRESS),
            ],
            services: vec![service("client"), service("payments"), service("reviews")],
            sidecars: vec![MeshSidecar {
                name: "client".to_string(),
                namespace: "default".to_string(),
                workload_selector: Some(WorkloadSelector {
                    labels: HashMap::from([("app".to_string(), "client".to_string())]),
                    namespace: Some("default".to_string()),
                }),
                egress_inherits_defaults: false,
                egress: vec![MeshSidecarEgress {
                    hosts: vec![format!("default/reviews.default.svc.{CLUSTER_DOMAIN}")],
                    port: None,
                }],
                ingress_declared: false,
                ingress: Vec::new(),
                outbound_traffic_policy: None,
            }],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    }
}

fn request(dry_run: bool, identity_narrowing: bool) -> MeshSliceRequest {
    MeshSliceRequest {
        node_id: "client-node".to_string(),
        namespace: "default".to_string(),
        labels: [("app".to_string(), "client".to_string())]
            .into_iter()
            .collect(),
        enforce_sidecar_egress: !dry_run,
        sidecar_egress_dry_run: dry_run,
        ..MeshSliceRequest::default()
    }
    .with_enforce_sidecar_identity_narrowing(identity_narrowing)
}

fn names_address(destinations: &[String], address: &str) -> bool {
    destinations.iter().any(|destination| {
        destination.starts_with(&format!("{address}:")) || destination == address
    })
}

fn scope_destinations(slice: &MeshSlice) -> &[String] {
    &slice
        .sidecar_egress_scope
        .as_ref()
        .expect("a resolved Sidecar publishes the egress-scope snapshot")
        .known_destinations
}

#[test]
fn the_snapshot_reports_the_narrowed_registry_under_enforcement() {
    let slice = MeshSlice::from_gateway_config(&config(), request(false, true));
    let live = slice.build_known_destinations(CLUSTER_DOMAIN);
    assert!(
        names_address(&live, IN_SCOPE_ADDRESS),
        "fixture: the admitted service's workload is reachable: {live:?}"
    );
    assert!(
        !names_address(&live, OUT_OF_SCOPE_ADDRESS),
        "fixture: identity narrowing removes the out-of-scope workload: {live:?}"
    );

    let reported = scope_destinations(&slice);
    assert!(names_address(reported, IN_SCOPE_ADDRESS), "{reported:?}");
    assert!(
        !names_address(reported, OUT_OF_SCOPE_ADDRESS),
        "the diagnostics must not admit an address the live registry refuses: {reported:?}"
    );
}

#[test]
fn the_dry_run_preview_shows_the_narrowing_enforcement_would_apply() {
    let preview = MeshSlice::from_gateway_config(&config(), request(true, true));
    let reported = scope_destinations(&preview);
    assert!(names_address(reported, IN_SCOPE_ADDRESS), "{reported:?}");
    assert!(
        !names_address(reported, OUT_OF_SCOPE_ADDRESS),
        "dry-run previews the address enforcement will refuse: {reported:?}"
    );
    // Dry-run changes nothing: the live slice keeps every workload.
    let live = preview.build_known_destinations(CLUSTER_DOMAIN);
    assert!(names_address(&live, OUT_OF_SCOPE_ADDRESS), "{live:?}");
}

#[test]
fn without_identity_narrowing_both_keep_the_workload_address() {
    let slice = MeshSlice::from_gateway_config(&config(), request(false, false));
    let live = slice.build_known_destinations(CLUSTER_DOMAIN);
    assert!(names_address(&live, OUT_OF_SCOPE_ADDRESS), "{live:?}");
    let reported = scope_destinations(&slice);
    assert!(
        names_address(reported, OUT_OF_SCOPE_ADDRESS),
        "{reported:?}"
    );
}
