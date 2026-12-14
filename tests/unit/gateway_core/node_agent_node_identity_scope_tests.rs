//! Only the Ambient topology resolves and publishes the node's Kubernetes UID
//! (issue #7820). NodeWaypoint publishes the pod registry too, but the chart
//! grants it no `get nodes`, so a lookup there could only fail every tick.

use super::*;
use crate::modes::mesh::MeshTopology;

#[test]
fn only_ambient_with_a_published_registry_looks_up_the_node_uid() {
    for topology in [
        MeshTopology::Sidecar,
        MeshTopology::NodeWaypoint,
        MeshTopology::ServiceWaypoint,
        MeshTopology::EastWestGateway,
        MeshTopology::EgressGateway,
    ] {
        assert!(
            !node_identity_lookup_enabled_for(true, Ok(topology)),
            "{topology:?}"
        );
    }
    assert!(node_identity_lookup_enabled_for(
        true,
        Ok(MeshTopology::Ambient)
    ));
    assert!(!node_identity_lookup_enabled_for(
        false,
        Ok(MeshTopology::Ambient)
    ));
    assert!(!node_identity_lookup_enabled_for(
        true,
        Err("bad".to_string())
    ));
}

/// Both lookup sites (startup and the maintenance-tick revalidation) use the
/// gate, and the non-Ambient startup branch retracts a stale identity without
/// calling the Node API.
#[test]
fn both_lookup_sites_are_gated() {
    let source = include_str!("../../../src/modes/node_agent.rs");
    // Code only: drop `//` comment lines, then all whitespace.
    let compact: String = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(str::split_whitespace)
        .collect();
    assert!(compact.contains(
        "Some(registry_dir)ifnode_identity_lookup_enabled(config)=>{publish_node_identity(&client,"
    ));
    let retract_branch = compact
        .find("Some(registry_dir)=>{ifletErr(error)=crate::proxy::udp_placement_migration::clear_registry_sync_marker(registry_dir)")
        .expect("non-Ambient startup branch clears the registry-sync proof first");
    let identity = compact[retract_branch..]
        .find("crate::proxy::udp_placement_migration::retract_node_identity(registry_dir)")
        .expect("then retracts the identity");
    assert!(
        identity < 1_000,
        "both retractions belong to the same branch"
    );
    assert!(compact.contains(
        "ifnode_uid_lookup.is_none()&&node_identity_lookup_enabled&&letSome(client)=kube_client.as_ref()"
    ));
    assert_eq!(
        compact
            .matches("resolve_this_node_uid(&client,&node_name)")
            .count(),
        1
    );
}
