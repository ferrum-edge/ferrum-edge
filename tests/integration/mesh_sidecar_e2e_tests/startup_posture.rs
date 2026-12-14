//! A Sidecar without PeerAuthentication TLS reload adopts, once, the stricter
//! inbound posture its own workload's policies select, when its startup slice
//! lacked that workload.
//!
//! An injected pod is published to the mesh only once Ready, and its sidecar
//! must start first, so the sidecar's startup slice usually lacks its own
//! workload: selector-scoped PeerAuthentications and the pod's app ports are
//! missing from it. The first slice that publishes the workload is applied
//! once through the reload path when the posture it selects is no weaker on
//! any port than the one in force (tighten-only). A relaxing posture is left
//! for a restart or live reload, as before. The apply-loop behaviour itself is
//! covered by the inline `start_mesh_slice_apply_task` tests in
//! `src/modes/mesh/mod.rs`; this file pins the two pure predicates.

use std::collections::{BTreeMap, HashMap};

use ferrum_edge::modes::mesh::config::{
    MtlsMode, PeerAuthentication, PolicyScope, WorkloadSelector,
};
use ferrum_edge::modes::mesh::slice::MeshSlice;
use ferrum_edge::modes::mesh::{
    MeshRuntimeConfig, MeshTopology, adopts_local_workload_inbound_posture_for_test,
    local_workload_inbound_posture_tightens_for_test,
};
use ferrum_edge::proxy::MeshInboundTlsPolicy;

use super::super::mesh_test_support::{
    DEFAULT_NAMESPACE, DEFAULT_TRUST_DOMAIN, mesh_slice_with, runtime_for_topology, service_for,
    workload_for,
};

fn reviews_spiffe() -> String {
    format!("spiffe://{DEFAULT_TRUST_DOMAIN}/ns/{DEFAULT_NAMESPACE}/sa/reviews")
}

fn sidecar_runtime(topology: MeshTopology) -> MeshRuntimeConfig {
    MeshRuntimeConfig {
        workload_spiffe_id: Some(reviews_spiffe()),
        ..runtime_for_topology(topology)
    }
}

/// A slice without the sidecar's own workload: only a neighbour is published.
fn slice_without_own_workload(runtime: &MeshRuntimeConfig) -> MeshSlice {
    let ratings = workload_for(
        "ratings",
        DEFAULT_NAMESPACE,
        [("app", "ratings")],
        ["10.0.0.6"],
    );
    let service = service_for("ratings", DEFAULT_NAMESPACE, &[&ratings]);
    mesh_slice_with(runtime, vec![ratings], vec![service], Vec::new())
}

/// A slice that carries the sidecar's own workload.
fn slice_with_own_workload(runtime: &MeshRuntimeConfig) -> MeshSlice {
    let reviews = workload_for(
        "reviews",
        DEFAULT_NAMESPACE,
        [("app", "reviews")],
        ["10.0.0.5"],
    );
    let service = service_for("reviews", DEFAULT_NAMESPACE, &[&reviews]);
    mesh_slice_with(runtime, vec![reviews], vec![service], Vec::new())
}

#[test]
fn a_sidecar_started_without_its_workload_adopts_the_posture_once_it_arrives() {
    let runtime = sidecar_runtime(MeshTopology::Sidecar);
    let startup = slice_without_own_workload(&runtime);
    let next = slice_with_own_workload(&runtime);

    assert!(
        adopts_local_workload_inbound_posture_for_test(Some(&startup), &next, &runtime, false),
        "the first slice that resolves the sidecar's own workload must set its posture"
    );
    assert!(
        adopts_local_workload_inbound_posture_for_test(None, &next, &runtime, false),
        "a sidecar that started without any slice adopts the same way"
    );
    assert!(
        !adopts_local_workload_inbound_posture_for_test(
            Some(&startup),
            &slice_without_own_workload(&runtime),
            &runtime,
            false,
        ),
        "a later slice that still lacks the workload cannot set the posture"
    );
}

#[test]
fn a_sidecar_whose_startup_slice_had_its_workload_keeps_the_fixed_posture() {
    let runtime = sidecar_runtime(MeshTopology::Sidecar);
    let startup = slice_with_own_workload(&runtime);
    let next = slice_with_own_workload(&runtime);

    assert!(
        !adopts_local_workload_inbound_posture_for_test(Some(&startup), &next, &runtime, false),
        "a posture resolved from the sidecar's own workload stays fixed without live reload"
    );
}

#[test]
fn posture_adoption_is_not_used_where_it_does_not_apply() {
    let runtime = sidecar_runtime(MeshTopology::Sidecar);
    let startup = slice_without_own_workload(&runtime);
    let next = slice_with_own_workload(&runtime);
    assert!(
        !adopts_local_workload_inbound_posture_for_test(Some(&startup), &next, &runtime, true),
        "with live reload every slice already sets the posture"
    );

    let anonymous = MeshRuntimeConfig {
        workload_spiffe_id: None,
        ..runtime.clone()
    };
    assert!(
        !adopts_local_workload_inbound_posture_for_test(Some(&startup), &next, &anonymous, false),
        "a sidecar without a workload identity has no own workload to wait for"
    );

    for topology in [
        MeshTopology::NodeWaypoint,
        MeshTopology::ServiceWaypoint,
        MeshTopology::EastWestGateway,
    ] {
        let runtime = sidecar_runtime(topology);
        assert!(
            !adopts_local_workload_inbound_posture_for_test(
                Some(&slice_without_own_workload(&runtime)),
                &slice_with_own_workload(&runtime),
                &runtime,
                false,
            ),
            "{topology:?} is not a per-pod sidecar"
        );
    }
}

fn labelled_sidecar_runtime() -> MeshRuntimeConfig {
    MeshRuntimeConfig {
        workload_labels: HashMap::from([("app".to_string(), "reviews".to_string())]),
        ..sidecar_runtime(MeshTopology::Sidecar)
    }
}

/// A selector PeerAuthentication for the `reviews` workload.
fn reviews_peer_auth(mode: MtlsMode, port_overrides: &[(u16, MtlsMode)]) -> PeerAuthentication {
    PeerAuthentication {
        name: "reviews".to_string(),
        namespace: DEFAULT_NAMESPACE.to_string(),
        scope: PolicyScope::WorkloadSelector {
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "reviews".to_string())]),
                namespace: Some(DEFAULT_NAMESPACE.to_string()),
            },
        },
        mtls_mode: mode,
        port_overrides: port_overrides.iter().copied().collect(),
    }
}

fn own_workload_slice_with(
    runtime: &MeshRuntimeConfig,
    peer_authentications: Vec<PeerAuthentication>,
) -> MeshSlice {
    MeshSlice {
        peer_authentications,
        ..slice_with_own_workload(runtime)
    }
}

fn in_force(default_mode: MtlsMode, modes_by_port: &[(u16, MtlsMode)]) -> MeshInboundTlsPolicy {
    MeshInboundTlsPolicy {
        default_mode,
        modes_by_port: modes_by_port.iter().copied().collect::<BTreeMap<_, _>>(),
        ..MeshInboundTlsPolicy::default()
    }
}

#[test]
fn adoption_only_tightens_the_listener_default() {
    let runtime = labelled_sidecar_runtime();
    let strict = own_workload_slice_with(&runtime, vec![reviews_peer_auth(MtlsMode::Strict, &[])]);
    let permissive =
        own_workload_slice_with(&runtime, vec![reviews_peer_auth(MtlsMode::Permissive, &[])]);
    let disable =
        own_workload_slice_with(&runtime, vec![reviews_peer_auth(MtlsMode::Disable, &[])]);

    for (in_force_mode, slice, tightens) in [
        (MtlsMode::Permissive, &strict, true),
        (MtlsMode::Disable, &permissive, true),
        (MtlsMode::Strict, &strict, true),
        (MtlsMode::Strict, &permissive, false),
        (MtlsMode::Permissive, &disable, false),
        (MtlsMode::Strict, &disable, false),
    ] {
        assert_eq!(
            local_workload_inbound_posture_tightens_for_test(
                &in_force(in_force_mode, &[]),
                slice,
                &runtime,
            ),
            tightens,
            "in force {in_force_mode:?}, candidate {:?}",
            slice.peer_authentications[0].mtls_mode
        );
    }
}

#[test]
fn adoption_compares_every_port_either_side_names() {
    let runtime = labelled_sidecar_runtime();

    // A port only the candidate names, weaker than the default in force.
    let relaxed_port = own_workload_slice_with(
        &runtime,
        vec![reviews_peer_auth(
            MtlsMode::Strict,
            &[(8080, MtlsMode::Permissive)],
        )],
    );
    assert!(
        !local_workload_inbound_posture_tightens_for_test(
            &in_force(MtlsMode::Strict, &[]),
            &relaxed_port,
            &runtime,
        ),
        "a port newly served below the listener default in force is weaker"
    );

    // A port only the candidate names, stricter than the default in force.
    let strict_port = own_workload_slice_with(
        &runtime,
        vec![reviews_peer_auth(
            MtlsMode::Permissive,
            &[(8080, MtlsMode::Strict)],
        )],
    );
    assert!(local_workload_inbound_posture_tightens_for_test(
        &in_force(MtlsMode::Permissive, &[]),
        &strict_port,
        &runtime,
    ));

    // A port only the posture in force names: the candidate falls back to its
    // own default there, which must be no weaker.
    let strict_default =
        own_workload_slice_with(&runtime, vec![reviews_peer_auth(MtlsMode::Strict, &[])]);
    assert!(local_workload_inbound_posture_tightens_for_test(
        &in_force(MtlsMode::Permissive, &[(8080, MtlsMode::Strict)]),
        &strict_default,
        &runtime,
    ));
    let permissive_default =
        own_workload_slice_with(&runtime, vec![reviews_peer_auth(MtlsMode::Permissive, &[])]);
    assert!(
        !local_workload_inbound_posture_tightens_for_test(
            &in_force(MtlsMode::Permissive, &[(8080, MtlsMode::Strict)]),
            &permissive_default,
            &runtime,
        ),
        "dropping a STRICT port override back to a PERMISSIVE default is weaker"
    );
}
