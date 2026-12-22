//! Every resource the Gateway API and Istio controllers watch must be granted
//! by the chart's control-plane ClusterRole.
//!
//! A watched-but-ungranted kind is not a quiet degradation: the watcher starts
//! unconditionally once the CRD group is discovered, the API server rejects
//! each list `403`, and the reflector retries for the life of the process. That
//! retry pressure competes with every other scope's relist generation, and a
//! reflector store that cannot finish relisting keeps serving its previous
//! object set — including a `Namespace` set whose labels predate the operator's
//! last edit, which silently denies `allowedRoutes.namespaces.from: Selector`
//! attachments.
//!
//! Static `include_str!` / const inspection only — no Kubernetes runtime.

use ferrum_edge::k8s_controller::watcher::{
    GATEWAY_API_CRDS, ISTIO_CORE_RESOURCES, ISTIO_CRDS, ISTIO_GATEWAY_CRD, K8S_NAMESPACE_RESOURCES,
    WatcherSelection,
};

const CONTROL_PLANE_RBAC: &str =
    include_str!("../../../charts/ferrum-mesh/templates/control-plane-rbac.yaml");

/// Plurals whose `status` subresource the Gateway API status writer patches.
/// `ServiceImport` is read-only (GEP-1748 backendRef resolution).
const STATUS_WRITTEN_PLURALS: &[&str] = &[
    "gatewayclasses",
    "gateways",
    "httproutes",
    "grpcroutes",
    "tlsroutes",
    "tcproutes",
    "udproutes",
    "backendtlspolicies",
    "backendlbpolicies",
    "xbackendtrafficpolicies",
    "listenersets",
    "udpresponseamplificationpolicies",
];

fn rule_grants(group: &str, plural: &str) -> bool {
    let expected_group = format!("[\"{group}\"]");
    CONTROL_PLANE_RBAC
        .split("  - apiGroups: ")
        .skip(1)
        .any(|rule| {
            let Some((declared_group, body)) = rule.split_once('\n') else {
                return false;
            };
            declared_group.trim() == expected_group
                && body.lines().any(|line| {
                    line.trim()
                        .strip_prefix("- ")
                        .is_some_and(|resource| resource == plural)
                })
        })
}

fn watch_rule_grants_in(rbac: &str, group: &str, plural: &str) -> bool {
    let expected_group = format!("[\"{group}\"]");
    rbac.split("  - apiGroups: ").skip(1).any(|rule| {
        let Some((declared_group, body)) = rule.split_once('\n') else {
            return false;
        };
        declared_group.trim() == expected_group
            && body
                .lines()
                .any(|line| line.trim() == format!("- {plural}"))
            && body
                .lines()
                .any(|line| line.trim() == "verbs: [\"get\", \"list\", \"watch\"]")
    })
}

fn istio_rbac() -> &'static str {
    CONTROL_PLANE_RBAC
        .split_once("{{- if .Values.controlPlane.rbac.istio }}")
        .and_then(|(_, remainder)| remainder.split_once("{{- end }}"))
        .map(|(block, _)| block)
        .expect("control-plane RBAC must contain a bounded Istio block")
}

/// The Istio watches include the Istio `Gateway`, which is only read: it has no
/// place in `ISTIO_CRDS`, whose kinds are translated and given a status.
#[test]
fn every_watched_istio_crd_is_granted_by_the_istio_rbac_toggle() {
    let watched = |watch_istio: bool| {
        WatcherSelection {
            watch_istio,
            watch_gateway_api: !watch_istio,
            watch_core: false,
            watch_gateway_api_data_plane_service: false,
            watch_node_locality: false,
            watch_mesh_config: false,
        }
        .crd_specs()
    };
    let istio = watched(true);
    assert_eq!(istio.len(), ISTIO_CRDS.len() + 1);
    for crd in &istio {
        assert!(
            watch_rule_grants_in(istio_rbac(), crd.group, crd.plural),
            "the Istio RBAC toggle must grant list/watch on {} ({}) or its watcher 403-loops",
            crd.plural,
            crd.group
        );
    }

    let is_istio_gateway = |group: &str, plural: &str| {
        group == ISTIO_GATEWAY_CRD.group && plural == ISTIO_GATEWAY_CRD.plural
    };
    assert!(
        istio
            .iter()
            .any(|crd| is_istio_gateway(crd.group, crd.plural))
    );
    assert!(
        !watched(false)
            .iter()
            .any(|crd| is_istio_gateway(crd.group, crd.plural)),
        "the Istio Gateway is watched with the Istio CRDs only"
    );
    assert!(
        !rule_grants(ISTIO_GATEWAY_CRD.group, "gateways/status"),
        "no status is written to an Istio Gateway, so none may be granted"
    );
}

#[test]
fn every_istio_core_watch_is_granted_by_the_istio_rbac_toggle() {
    let istio_rbac = istio_rbac();

    for resource in ISTIO_CORE_RESOURCES {
        assert!(
            watch_rule_grants_in(istio_rbac, resource.group, resource.plural),
            "the Istio RBAC toggle must grant list/watch on {} ({}) or its watcher 403-loops",
            resource.plural,
            resource.group
        );
    }
}

#[test]
fn every_watched_gateway_api_crd_is_granted_by_the_control_plane_cluster_role() {
    for crd in GATEWAY_API_CRDS {
        assert!(
            rule_grants(crd.group, crd.plural),
            "chart RBAC must grant list/watch on {} ({}) or its watcher 403-loops for the \
             life of the control plane",
            crd.plural,
            crd.group
        );
    }
}

#[test]
fn every_status_written_gateway_api_kind_is_granted_its_status_subresource() {
    for plural in STATUS_WRITTEN_PLURALS {
        let crd = GATEWAY_API_CRDS
            .iter()
            .find(|crd| crd.plural == *plural)
            .unwrap_or_else(|| panic!("{plural} is claimed as status-written but is not watched"));
        assert!(
            rule_grants(crd.group, &format!("{plural}/status")),
            "chart RBAC must grant the {plural} status subresource under apiGroup {}",
            crd.group
        );
    }
}

/// `allowedRoutes.namespaces.from: Selector` is evaluated against the labels of
/// the route's own `Namespace` object, so the cluster-scoped Namespace watch is
/// part of the Gateway API authorization boundary rather than an optimization.
#[test]
fn the_namespace_watch_backing_allowed_routes_selectors_is_granted() {
    assert!(
        K8S_NAMESPACE_RESOURCES
            .iter()
            .any(|resource| resource.kind == "Namespace" && !resource.namespaced),
        "the Namespace watch must stay cluster-scoped"
    );
    assert!(
        rule_grants("", "namespaces"),
        "chart RBAC must grant the cluster-scoped Namespace watch that \
         allowedRoutes namespace selectors resolve against"
    );
}
