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
/// gate, and the non-Ambient startup branch retracts a predecessor's
/// publications without calling the Node API, retrying on failure.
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
    assert!(compact.contains(
        "Some(registry_dir)=>{if!retract_stale_ambient_node_publications(registry_dir){STALE_AMBIENT_NODE_PUBLICATIONS_PENDING.store(true,Ordering::Relaxed);}None}"
    ));
    // The maintenance tick retries a failed retraction until it succeeds.
    assert!(compact.contains(
        "ifSTALE_AMBIENT_NODE_PUBLICATIONS_PENDING.load(Ordering::Relaxed)&&letSome(registry_dir)=config.node_waypoint_pod_registry_dir.as_deref()&&retract_stale_ambient_node_publications(registry_dir){STALE_AMBIENT_NODE_PUBLICATIONS_PENDING.store(false,Ordering::Relaxed);}"
    ));
    // Registry-sync proof first, then the identity.
    let helper = &compact[compact
        .find("fnretract_stale_ambient_node_publications(")
        .expect("helper")..];
    let marker = helper
        .find("clear_registry_sync_marker(registry_dir)")
        .unwrap();
    let identity = helper.find("retract_node_identity(registry_dir)").unwrap();
    assert!(marker < identity);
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

#[test]
fn stale_ambient_publications_are_removed_and_a_failure_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    // Nothing to remove is success.
    assert!(retract_stale_ambient_node_publications(dir.path()));

    std::fs::write(dir.path().join(".udp-registry-synced"), b"stale").unwrap();
    std::fs::write(dir.path().join(".node-identity-v1.json"), b"{}").unwrap();
    assert!(retract_stale_ambient_node_publications(dir.path()));
    assert!(!dir.path().join(".udp-registry-synced").exists());
    assert!(!dir.path().join(".node-identity-v1.json").exists());

    // A marker path that cannot be removed (a non-empty directory) reports
    // failure, so the caller keeps retrying; the identity is still removed.
    let blocked = dir.path().join(".udp-registry-synced");
    std::fs::create_dir(&blocked).unwrap();
    std::fs::write(blocked.join("keep"), b"x").unwrap();
    std::fs::write(dir.path().join(".node-identity-v1.json"), b"{}").unwrap();
    let (retracted, logs) =
        crate::modes::tests::capture_logs(|| retract_stale_ambient_node_publications(dir.path()));
    assert!(!retracted);
    assert!(
        logs.contains("retrying on the maintenance cadence"),
        "{logs}"
    );
    assert!(!dir.path().join(".node-identity-v1.json").exists());
}
