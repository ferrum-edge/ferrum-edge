//! Issue #7822: a mesh data plane publishes the namespace it serves in
//! `GatewayConfig::known_namespaces`, which backs the admin namespace registry
//! (`GET /namespaces`, `GET /namespaces/{name}`) when there is no database.
//!
//! Every mesh config source (native `MeshSubscribe`, xDS, file) converges on
//! `prepare_gateway_config_from_mesh_slice`, so pinning it here covers all of
//! them. Before the fix the list was empty and the served namespace 404'd,
//! although `/health` reported it as `namespace.active`.

use ferrum_edge::modes::mesh::prepare_gateway_config_from_mesh_slice;

use super::mesh_test_support::{default_mesh_runtime, mesh_slice_with, service_for, workload_for};

#[test]
fn mesh_slice_config_lists_the_served_namespace() {
    let mut runtime = default_mesh_runtime();
    runtime.namespace = "payments".to_string();
    let workload = workload_for("svc", "payments", [("app", "svc")], ["10.0.0.5"]);
    let service = service_for("svc", "payments", &[&workload]);
    let slice = mesh_slice_with(&runtime, vec![workload], vec![service], Vec::new());
    assert_eq!(slice.namespace, "payments");

    let prepared =
        prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice prepares");

    assert_eq!(prepared.known_namespaces, vec!["payments".to_string()]);
}
