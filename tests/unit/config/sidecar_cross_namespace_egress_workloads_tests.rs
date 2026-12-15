//! A Sidecar slice carries the workloads of the Services its egress admits in
//! other namespaces (issue #7859).
//!
//! The data plane builds an outbound route for a Service port only from
//! `MeshSlice.workloads`. The slice used to carry the admitted Service of
//! another namespace but none of its workloads, so every cross-namespace
//! request was answered 404 by the client's own capture listener.

use std::collections::HashMap;

use ferrum_edge::_test_support::cp_filter_config_to_mesh_request_for_test;
use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::identity::spiffe::{SpiffeId, TrustDomain};
use ferrum_edge::modes::mesh::config::{
    AppProtocol, MeshConfig, MeshService, MeshSidecar, MeshSidecarEgress, ServicePort, Workload,
    WorkloadPort, WorkloadRef, WorkloadSelector,
};
use ferrum_edge::modes::mesh::slice::{MeshSlice, MeshSliceRequest};

const CLUSTER_DOMAIN: &str = "cluster.local";
const CLIENT_ADDRESS: &str = "10.1.0.1";
const SERVER_ADDRESS: &str = "10.2.0.1";
const OTHER_ADDRESS: &str = "10.2.0.2";
/// A `WorkloadEntry` in a third namespace attached to `backend/server`.
const ATTACHED_ADDRESS: &str = "10.3.0.1";

fn workload(name: &str, namespace: &str, address: &str) -> Workload {
    Workload {
        spiffe_id: SpiffeId::new(format!(
            "spiffe://{CLUSTER_DOMAIN}/ns/{namespace}/sa/{name}"
        ))
        .expect("spiffe"),
        selector: WorkloadSelector {
            labels: HashMap::from([("app".to_string(), name.to_string())]),
            namespace: Some(namespace.to_string()),
        },
        service_name: name.to_string(),
        service_namespace: None,
        addresses: vec![address.to_string()],
        ports: vec![WorkloadPort {
            port: 8080,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
        }],
        trust_domain: TrustDomain::new(CLUSTER_DOMAIN).expect("trust domain"),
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

fn service(name: &str, namespace: &str, backers: &[&Workload]) -> MeshService {
    MeshService {
        name: name.to_string(),
        namespace: namespace.to_string(),
        ports: vec![ServicePort {
            port: 80,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
            target_port: None,
        }],
        workloads: backers
            .iter()
            .map(|backer| WorkloadRef {
                spiffe_id: backer.spiffe_id.clone(),
            })
            .collect(),
        protocol_overrides: HashMap::new(),
        cluster_ips: Vec::new(),
        uid: None,
        allow_path_parameters: false,
    }
}

/// `default/client` with a namespace-default Sidecar admitting `egress_hosts`;
/// `backend/server` (also backed by an attached third-namespace
/// WorkloadEntry) and `backend/other`.
fn config(egress_hosts: &[&str]) -> GatewayConfig {
    let client = workload("client", "default", CLIENT_ADDRESS);
    let server = workload("server", "backend", SERVER_ADDRESS);
    let other = workload("other", "backend", OTHER_ADDRESS);
    let mut attached = workload("vm", "third", ATTACHED_ADDRESS);
    attached.service_name = "server".to_string();
    attached.service_namespace = Some("backend".to_string());
    let services = vec![
        service("client", "default", &[&client]),
        service("server", "backend", &[&server, &attached]),
        service("other", "backend", &[&other]),
    ];
    GatewayConfig {
        mesh: Some(Box::new(MeshConfig {
            workloads: vec![client, server, other, attached],
            services,
            sidecars: vec![MeshSidecar {
                name: "default".to_string(),
                namespace: "default".to_string(),
                workload_selector: None,
                egress_inherits_defaults: false,
                egress: vec![MeshSidecarEgress {
                    hosts: egress_hosts.iter().map(|host| host.to_string()).collect(),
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

fn request(enforced: bool, dry_run: bool, identity_narrowing: bool) -> MeshSliceRequest {
    MeshSliceRequest {
        node_id: "client-node".to_string(),
        namespace: "default".to_string(),
        workload_spiffe_id: Some(format!("spiffe://{CLUSTER_DOMAIN}/ns/default/sa/client")),
        labels: [("app".to_string(), "client".to_string())]
            .into_iter()
            .collect(),
        cluster_domain: CLUSTER_DOMAIN.to_string(),
        enforce_sidecar_egress: enforced,
        sidecar_egress_dry_run: dry_run,
        ..MeshSliceRequest::default()
    }
    .with_enforce_sidecar_identity_narrowing(identity_narrowing)
    // A current Sidecar data plane asks for the import.
    .with_egress_admitted_workload_import(true)
}

fn workload_addresses(slice: &MeshSlice) -> Vec<&str> {
    let mut addresses: Vec<&str> = slice
        .workloads
        .iter()
        .flat_map(|workload| workload.addresses.iter().map(String::as_str))
        .collect();
    addresses.sort_unstable();
    addresses
}

fn names_address(destinations: &[String], address: &str) -> bool {
    destinations.iter().any(|destination| {
        destination.starts_with(&format!("{address}:")) || destination == address
    })
}

#[test]
fn an_admitted_service_of_another_namespace_carries_its_own_workloads() {
    for identity_narrowing in [true, false] {
        let slice = MeshSlice::from_gateway_config(
            &config(&["*/*"]),
            request(true, false, identity_narrowing),
        );
        assert!(
            slice
                .services
                .iter()
                .any(|service| service.namespace == "backend" && service.name == "server"),
            "fixture: the Sidecar admits backend/server"
        );
        let addresses = workload_addresses(&slice);
        assert!(addresses.contains(&SERVER_ADDRESS), "{addresses:?}");
        assert!(addresses.contains(&OTHER_ADDRESS), "{addresses:?}");
        assert!(
            !addresses.contains(&ATTACHED_ADDRESS),
            "a third-namespace attachment is not imported: {addresses:?}"
        );
        // No grant-only marker: these are ordinary routing records.
        assert!(
            slice
                .http_routes
                .cross_namespace_destination_workloads
                .is_empty()
        );
        let live = slice.build_known_destinations(CLUSTER_DOMAIN);
        assert!(names_address(&live, SERVER_ADDRESS), "{live:?}");
    }
}

#[test]
fn only_the_admitted_services_workloads_are_imported() {
    let slice = MeshSlice::from_gateway_config(
        &config(&[&format!("backend/server.backend.svc.{CLUSTER_DOMAIN}")]),
        request(true, false, false),
    );
    let addresses = workload_addresses(&slice);
    assert!(addresses.contains(&SERVER_ADDRESS), "{addresses:?}");
    assert!(
        !addresses.contains(&OTHER_ADDRESS),
        "a Service the Sidecar does not admit stays out: {addresses:?}"
    );
}

#[test]
fn a_namespace_local_scope_or_no_enforcement_imports_nothing() {
    for (hosts, enforced) in [(&["./*"][..], true), (&["*/*"][..], false)] {
        let slice = MeshSlice::from_gateway_config(&config(hosts), request(enforced, false, false));
        assert!(
            slice
                .workloads
                .iter()
                .all(|workload| workload.namespace == "default"),
            "{hosts:?} enforced={enforced}: {:?}",
            workload_addresses(&slice)
        );
    }
}

#[test]
fn the_egress_scope_snapshot_reports_the_imported_workloads() {
    let slice = MeshSlice::from_gateway_config(&config(&["*/*"]), request(true, false, true));
    let reported = &slice
        .sidecar_egress_scope
        .as_ref()
        .expect("a resolved Sidecar publishes the egress-scope snapshot")
        .known_destinations;
    assert!(names_address(reported, SERVER_ADDRESS), "{reported:?}");
    assert!(!names_address(reported, ATTACHED_ADDRESS), "{reported:?}");

    // The dry-run preview shows what enforcement would serve, and the live
    // slice stays namespace-local.
    let preview = MeshSlice::from_gateway_config(&config(&["*/*"]), request(false, true, true));
    let reported = &preview
        .sidecar_egress_scope
        .as_ref()
        .expect("dry-run publishes the egress-scope snapshot")
        .known_destinations;
    assert!(names_address(reported, SERVER_ADDRESS), "{reported:?}");
    assert!(
        preview
            .workloads
            .iter()
            .all(|workload| workload.namespace == "default")
    );
}

#[test]
fn the_control_plane_serves_the_imported_workloads() {
    // The served path: the CP filter for the subscription, then the slice.
    let config = config(&["*/*"]);
    let request = request(true, false, true);
    let filtered = cp_filter_config_to_mesh_request_for_test(&config, &request);
    let slice = MeshSlice::from_gateway_config(&filtered, request);
    let addresses = workload_addresses(&slice);
    assert!(addresses.contains(&SERVER_ADDRESS), "{addresses:?}");
    assert!(addresses.contains(&OTHER_ADDRESS), "{addresses:?}");
    assert!(!addresses.contains(&ATTACHED_ADDRESS), "{addresses:?}");
}

#[test]
fn a_waypoint_that_judges_the_destination_policy_imports_nothing() {
    // A NodeWaypoint (or ServiceWaypoint) enforces the destination namespace's
    // policy itself, which this slice does not carry for an egress import, so
    // it must not route to imported workloads.
    let mut node_waypoint = request(true, false, false);
    node_waypoint.node_waypoint_capture_scoping = true;
    let mut l7_waypoint = request(true, false, false);
    l7_waypoint.service_waypoint_l7_termination = true;
    for request in [node_waypoint, l7_waypoint] {
        let slice = MeshSlice::from_gateway_config(&config(&["*/*"]), request);
        assert!(
            slice
                .workloads
                .iter()
                .all(|workload| workload.namespace == "default"),
            "{:?}",
            workload_addresses(&slice)
        );
    }
}

#[test]
fn a_subscriber_that_does_not_ask_for_the_import_stays_namespace_local() {
    // An older Sidecar data plane (and every gateway topology) never sets the
    // capability: an older one would claim the bare short name for an imported
    // Service and could capture traffic meant for a same-named local Service.
    for request in [
        request(true, false, false).with_egress_admitted_workload_import(false),
        request(true, false, true).with_egress_admitted_workload_import(false),
    ] {
        let config = config(&["*/*"]);
        let filtered = cp_filter_config_to_mesh_request_for_test(&config, &request);
        let slice = MeshSlice::from_gateway_config(&filtered, request);
        assert!(
            slice
                .services
                .iter()
                .any(|service| service.namespace == "backend" && service.name == "server"),
            "the admitted Service itself is still carried, as before #7859"
        );
        assert!(
            slice
                .workloads
                .iter()
                .all(|workload| workload.namespace == "default"),
            "{:?}",
            workload_addresses(&slice)
        );
        let reported = &slice
            .sidecar_egress_scope
            .as_ref()
            .expect("a resolved Sidecar publishes the egress-scope snapshot")
            .known_destinations;
        assert!(!names_address(reported, SERVER_ADDRESS), "{reported:?}");
    }
}

#[test]
fn a_workload_sharing_the_subscribers_identity_is_never_imported() {
    // A native or file config may give `backend/server` the client's own
    // SPIFFE identity. The data plane finds its own replicas by that identity
    // (source locality and labels), so an imported record with it would pose
    // as one of them.
    let mut config = config(&["*/*"]);
    let mesh = config.mesh.as_mut().expect("mesh");
    let client_identity =
        SpiffeId::new(format!("spiffe://{CLUSTER_DOMAIN}/ns/default/sa/client")).expect("spiffe");
    let shared = mesh
        .workloads
        .iter_mut()
        .find(|workload| workload.addresses == [SERVER_ADDRESS])
        .expect("backend/server workload");
    let original = std::mem::replace(&mut shared.spiffe_id, client_identity.clone());
    for reference in mesh
        .services
        .iter_mut()
        .filter(|service| service.namespace == "backend" && service.name == "server")
        .flat_map(|service| service.workloads.iter_mut())
        .filter(|reference| reference.spiffe_id == original)
    {
        reference.spiffe_id = client_identity.clone();
    }
    for identity_narrowing in [true, false] {
        let request = request(true, false, identity_narrowing);
        let slice = MeshSlice::from_gateway_config(&config, request);
        let addresses = workload_addresses(&slice);
        assert!(!addresses.contains(&SERVER_ADDRESS), "{addresses:?}");
        assert!(addresses.contains(&OTHER_ADDRESS), "{addresses:?}");
        let own_replicas: Vec<_> = slice
            .workloads
            .iter()
            .filter(|workload| workload.spiffe_id == client_identity)
            .map(|workload| workload.namespace.as_str())
            .collect();
        assert_eq!(own_replicas, ["default"]);
        let reported = &slice
            .sidecar_egress_scope
            .as_ref()
            .expect("a resolved Sidecar publishes the egress-scope snapshot")
            .known_destinations;
        assert!(!names_address(reported, SERVER_ADDRESS), "{reported:?}");
    }
}
