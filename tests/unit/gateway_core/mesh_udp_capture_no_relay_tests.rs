//! `FERRUM_MESH_CAPTURE_UDP_ENABLED=true` on a topology with no UDP relay logs
//! its documented one-time warning at mesh startup (issue #7786).

use super::*;

const WARNING: &str = "FERRUM_MESH_CAPTURE_UDP_ENABLED is set but UDP egress is only supported";

#[test]
fn every_topology_without_a_udp_relay_warns_when_udp_capture_is_enabled() {
    for topology in [
        MeshTopology::EgressGateway,
        MeshTopology::EastWestGateway,
        MeshTopology::ServiceWaypoint,
        MeshTopology::NodeWaypoint,
    ] {
        let (warned, logs) =
            crate::modes::tests::capture_logs(|| warn_if_udp_capture_has_no_relay(topology, true));
        assert!(warned, "{topology:?}");
        let lines: Vec<_> = logs.lines().filter(|l| l.contains(WARNING)).collect();
        assert_eq!(lines.len(), 1, "{topology:?}:\n{logs}");
        assert!(lines[0].trim_start().starts_with("WARN"), "{logs}");
        assert!(lines[0].contains(topology.as_str()), "{logs}");
    }
}

#[test]
fn relaying_topologies_and_a_disabled_flag_stay_silent() {
    let mut cases = vec![(MeshTopology::Sidecar, true), (MeshTopology::Ambient, true)];
    for topology in [
        MeshTopology::Sidecar,
        MeshTopology::Ambient,
        MeshTopology::EgressGateway,
        MeshTopology::NodeWaypoint,
    ] {
        cases.push((topology, false));
    }
    for (topology, enabled) in cases {
        let (warned, logs) = crate::modes::tests::capture_logs(|| {
            warn_if_udp_capture_has_no_relay(topology, enabled)
        });
        assert!(!warned, "{topology:?} enabled={enabled}");
        assert!(!logs.contains(WARNING), "{logs}");
    }
}

/// The serving path calls the warning once, right after the UDP capture
/// settings are validated, and the listener helper no longer holds a copy of it
/// (that copy was unreachable for every topology it applied to).
#[test]
fn mesh_startup_owns_the_warning() {
    let source = include_str!("../../../src/modes/mesh/mod.rs");
    let compact: String = source.split_whitespace().collect();
    assert!(compact.contains(
        "validate_udp_host_netns_placement(runtime.topology,&udp_capture_settings).map_err(|e|anyhow::anyhow!(\"InvalidmeshUDPcapturesettings:{e}\"))?;warn_if_udp_capture_has_no_relay(runtime.topology,udp_capture_settings.udp_capture_enabled);"
    ));
    assert_eq!(
        source
            .matches("FERRUM_MESH_CAPTURE_UDP_ENABLED is set but")
            .count(),
        1
    );
}
