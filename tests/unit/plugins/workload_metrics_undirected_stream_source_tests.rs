//! Source attribution on undirected stream connections (issue #7830).
//!
//! Stream listeners that are neither mesh capture nor mesh inbound (the
//! EgressGateway stream egress listeners, east-west passthrough, NodeWaypoint
//! UDP, client-side VirtualService L4 routes) reach `on_stream_connect` with
//! no `mesh_direction`. A verified peer is the source there on every
//! topology; a gateway, a waypoint, or a listener bound to a named gateway
//! never reports itself as the source of a stream it accepted.

use std::sync::Arc;

use ferrum_edge::ConsumerIndex;
use ferrum_edge::config::types::BackendScheme;
use ferrum_edge::plugins::mesh::workload_metrics::WorkloadMetrics;
use ferrum_edge::plugins::{Plugin, PluginResult, StreamConnectionContext};
use serde_json::json;

const GATEWAY_ID: &str = "spiffe://cluster.local/ns/istio-egress/sa/egress-gateway";
const CLIENT_ID: &str = "spiffe://cluster.local/ns/shop/sa/client";

const GATEWAY_TOPOLOGIES: [&str; 4] = [
    "egress_gateway",
    "east_west_gateway",
    "node_waypoint",
    "service_waypoint",
];

fn plugin(topology: Option<&str>) -> WorkloadMetrics {
    let mut config = json!({
        "namespace": "istio-egress",
        "workload_spiffe_id": GATEWAY_ID,
        "labels": {"app": "egress-gateway"},
    });
    if let Some(topology) = topology {
        config["topology"] = json!(topology);
    }
    WorkloadMetrics::new(&config).expect("workload_metrics config")
}

fn stream(peer: Option<&str>) -> StreamConnectionContext {
    let mut ctx = StreamConnectionContext::new(
        "10.0.0.9".to_string(),
        "10.0.0.9".to_string(),
        "__mesh-egress-stream".to_string(),
        Some("external-db".to_string()),
        5432,
        BackendScheme::Tcp,
        Arc::new(ConsumerIndex::new(&[])),
    );
    assert!(
        ctx.mesh_direction.is_none(),
        "the listener stamps no direction"
    );
    if let Some(peer) = peer {
        ctx.authenticated_identity = Some(peer.to_string());
        ctx.tls_client_cert_der = Some(Arc::new(vec![1, 2, 3]));
    }
    ctx
}

async fn labels(plugin: &WorkloadMetrics, peer: Option<&str>) -> StreamConnectionContext {
    let mut ctx = stream(peer);
    assert!(matches!(
        plugin.on_stream_connect(&mut ctx).await,
        PluginResult::Continue
    ));
    ctx
}

fn get<'a>(ctx: &'a StreamConnectionContext, key: &str) -> Option<&'a str> {
    ctx.metadata
        .as_ref()
        .and_then(|metadata| metadata.get(key))
        .map(String::as_str)
}

fn assert_destination_is_the_route(ctx: &StreamConnectionContext, case: &str) {
    for key in [
        "mesh.destination.workload",
        "mesh.destination.app",
        "mesh.destination.service",
    ] {
        assert_eq!(get(ctx, key), Some("external-db"), "{case}: {key}");
    }
}

#[tokio::test]
async fn an_authenticated_client_is_the_source_on_every_topology() {
    let topologies = GATEWAY_TOPOLOGIES.iter().copied().map(Some).chain([
        Some("sidecar"),
        Some("ambient"),
        None,
    ]);
    for topology in topologies {
        let ctx = labels(&plugin(topology), Some(CLIENT_ID)).await;
        let case = format!("{topology:?}");
        assert_eq!(
            get(&ctx, "mesh.source.principal"),
            Some(CLIENT_ID),
            "{case}"
        );
        assert_eq!(get(&ctx, "mesh.source.namespace"), Some("shop"), "{case}");
        assert_eq!(
            get(&ctx, "mesh.source.service_account"),
            Some("client"),
            "{case}"
        );
        // One record names one source workload: the client's, never the
        // gateway's own labels beside the client's principal.
        for key in [
            "mesh.source.workload",
            "mesh.source.app",
            "mesh.source.service",
        ] {
            assert_eq!(get(&ctx, key), Some("client"), "{case}: {key}");
        }
        assert_eq!(
            get(&ctx, "mesh.connection_security_policy"),
            Some("mutual_tls"),
            "{case}"
        );
        assert_destination_is_the_route(&ctx, &case);
    }
}

#[tokio::test]
async fn a_gateway_never_asserts_its_own_identity_for_an_anonymous_client() {
    for topology in GATEWAY_TOPOLOGIES {
        let ctx = labels(&plugin(Some(topology)), None).await;
        assert_eq!(
            get(&ctx, "mesh.connection_security_policy"),
            Some("none"),
            "{topology}"
        );
        for key in [
            "mesh.source.principal",
            "mesh.source.trust_domain",
            "mesh.source.namespace",
            "mesh.source.service_account",
        ] {
            assert_eq!(get(&ctx, key), None, "{topology}: {key} names nobody");
        }
        for key in [
            "mesh.source.workload",
            "mesh.source.app",
            "mesh.source.service",
        ] {
            assert_eq!(get(&ctx, key), Some("unknown"), "{topology}: {key}");
        }
        assert_destination_is_the_route(&ctx, topology);
    }
}

#[tokio::test]
async fn an_application_workload_keeps_its_own_undirected_streams() {
    // Sidecar / Ambient: an undirected stream without a peer is the local
    // workload's own traffic (for example a client-side VirtualService L4
    // route), and a peer presenting this workload's own identity is too.
    for topology in [Some("sidecar"), Some("ambient"), None] {
        for peer in [None, Some(GATEWAY_ID)] {
            let ctx = labels(&plugin(topology), peer).await;
            let case = format!("{topology:?} peer={peer:?}");
            assert_eq!(
                get(&ctx, "mesh.source.principal"),
                Some(GATEWAY_ID),
                "{case}"
            );
            assert_eq!(
                get(&ctx, "mesh.source.namespace"),
                Some("istio-egress"),
                "{case}"
            );
            assert_eq!(
                get(&ctx, "mesh.source.workload"),
                Some("egress-gateway"),
                "{case}"
            );
            assert_eq!(
                get(&ctx, "mesh.source.app"),
                Some("egress-gateway"),
                "{case}"
            );
            assert_destination_is_the_route(&ctx, &case);
        }
    }
    // A gateway's own identity on the peer side is still this workload.
    let ctx = labels(&plugin(Some("egress_gateway")), Some(GATEWAY_ID)).await;
    assert_eq!(get(&ctx, "mesh.source.workload"), Some("egress-gateway"));
}

fn assert_anonymous_source(ctx: &StreamConnectionContext, case: &str) {
    for key in [
        "mesh.source.principal",
        "mesh.source.trust_domain",
        "mesh.source.namespace",
        "mesh.source.service_account",
    ] {
        assert_eq!(get(ctx, key), None, "{case}: {key} names nobody");
    }
    for key in [
        "mesh.source.workload",
        "mesh.source.app",
        "mesh.source.service",
    ] {
        assert_eq!(get(ctx, key), Some("unknown"), "{case}: {key}");
    }
}

/// A Sidecar or Ambient process whose stream listener is bound to a named
/// gateway (`FERRUM_STREAM_GATEWAY_REF=edge/ingress`) serves remote clients:
/// an anonymous one is `unknown`, not this workload. The implicit `mesh`
/// binding is the workload's own client-side routes and keeps local
/// attribution.
#[tokio::test]
async fn a_named_gateway_listener_never_attributes_anonymous_clients_to_itself() {
    for topology in [Some("sidecar"), Some("ambient"), None] {
        let plugin = plugin(topology);
        let mut named = stream(None);
        named.trusted_gateway_ref = Some(Arc::from("edge/ingress"));
        assert!(matches!(
            plugin.on_stream_connect(&mut named).await,
            PluginResult::Continue
        ));
        let case = format!("{topology:?} edge/ingress");
        assert_anonymous_source(&named, &case);
        assert_destination_is_the_route(&named, &case);

        let mut mesh = stream(None);
        mesh.trusted_gateway_ref = Some(Arc::from("mesh"));
        assert!(matches!(
            plugin.on_stream_connect(&mut mesh).await,
            PluginResult::Continue
        ));
        assert_eq!(
            get(&mesh, "mesh.source.principal"),
            Some(GATEWAY_ID),
            "{topology:?} mesh"
        );
        assert_eq!(
            get(&mesh, "mesh.source.workload"),
            Some("egress-gateway"),
            "{topology:?} mesh"
        );
    }
}

/// Two effective instances, one with a gateway topology and one with none:
/// whichever runs first, the anonymous client stays `unknown` with no source
/// principal. A gateway instance clears the principal an earlier
/// topology-unset instance stamped, and a later topology-unset instance keeps
/// the gateway instance's attribution instead of restoring its own.
#[tokio::test]
async fn a_gateway_instance_decides_anonymous_attribution_in_either_order() {
    let unset = plugin(None);
    for topology in GATEWAY_TOPOLOGIES {
        let gateway = plugin(Some(topology));
        for (order, instances) in [
            ("unset first", [&unset, &gateway]),
            ("gateway first", [&gateway, &unset]),
        ] {
            let mut ctx = stream(None);
            for instance in instances {
                assert!(matches!(
                    instance.on_stream_connect(&mut ctx).await,
                    PluginResult::Continue
                ));
            }
            assert_anonymous_source(&ctx, &format!("{topology} {order}"));
        }
    }
}
