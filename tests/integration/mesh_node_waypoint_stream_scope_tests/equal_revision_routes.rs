//! VirtualService routes on mesh slices and the Kubernetes config revision.
//!
//! A mesh data plane accepts one content per config revision and ends the
//! stream of a control plane that sends another. A route edit changes no mesh
//! resource, only the route's own proxy, upstream and plugin configs, so these
//! have to be bound to the revision too. The tests publish translations the way
//! the Kubernetes controller does, project the slice of a NodeWaypoint from the
//! result, and install it through the data plane's revision gate.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use arc_swap::ArcSwap;
use ferrum_edge::_test_support::{
    CpPublicationGate, K8sOverlaySlot, compose_db_with_k8s_overlay,
    cp_filter_config_to_mesh_request_for_test, empty_k8s_overlay_slot, publish_k8s_reconcile,
};
use ferrum_edge::config::types::{GatewayConfig, K8sMeshOverlay, Proxy};
use ferrum_edge::config_sources::k8s::K8sObject;
use ferrum_edge::grpc::cp_server::{CpScope, DpNodeRegistry, NamespaceBroadcasts};
use ferrum_edge::grpc::mesh_registry::MeshNodeRegistry;
use ferrum_edge::grpc::mesh_server::MeshConfigBroadcast;
use ferrum_edge::k8s_controller::revision::K8sConfigRevisionTracker;
use ferrum_edge::modes::mesh::revision::MeshConfigRevision;
use ferrum_edge::modes::mesh::runtime::MeshRuntimeState;
use ferrum_edge::modes::mesh::slice::MeshSlice;
use ferrum_edge::time_compat::UtcTimestamp;
use serde_json::{Value, json};
use tokio::sync::broadcast;

use super::super::mesh_test_support::DEFAULT_NAMESPACE;
use super::http_routes::{node_waypoint_runtime, translated_config, virtual_service};

/// A route on `/api` that sends `ratings_weight` percent of the requests with
/// `x-version: v2` to `ratings`, and a TCP route to `tcp_host`.
fn objects(ratings_weight: u32, tcp_host: &str) -> Vec<K8sObject> {
    let destination = |name: &str, weight: u32| {
        json!({
            "destination": {
                "host": format!("{name}.default.svc.cluster.local"),
                "port": {"number": 8080}
            },
            "weight": weight
        })
    };
    vec![
        virtual_service(
            "split",
            json!({
                "hosts": ["reviews.default.svc.cluster.local"],
                "http": [{
                    "match": [{
                        "uri": {"prefix": "/api"},
                        "headers": {"x-version": {"exact": "v2"}}
                    }],
                    "route": [
                        destination("reviews", 100 - ratings_weight),
                        destination("ratings", ratings_weight)
                    ]
                }]
            }),
        ),
        virtual_service(
            "database",
            json!({
                "hosts": ["db.example.com"],
                "tcp": [{
                    "match": [{"port": 3306, "gateways": ["mesh"]}],
                    "route": [{"destination": {"host": tcp_host, "port": {"number": 3306}}}]
                }]
            }),
        ),
    ]
}

const MYSQL: &str = "mysql.default.svc.cluster.local";
const OTHER_NAMESPACE: &str = "other";

/// Translate `objects` as if the translator had run at `at`.
fn translate_at(objects: &[K8sObject], at: &str) -> GatewayConfig {
    let at: UtcTimestamp = serde_json::from_value(json!(at)).expect("timestamp");
    let mut config = translated_config(objects);
    config.k8s_mesh_overlay = K8sMeshOverlay::authoritative_translation();
    for proxy in &mut config.proxies {
        (proxy.created_at, proxy.updated_at) = (at, at);
    }
    for upstream in &mut config.upstreams {
        (upstream.created_at, upstream.updated_at) = (at, at);
    }
    for plugin in &mut config.plugin_configs {
        (plugin.created_at, plugin.updated_at) = (at, at);
    }
    config
}

/// `config` with the same routes in a second namespace, after its own.
fn in_two_namespaces(mut config: GatewayConfig) -> GatewayConfig {
    let other = || OTHER_NAMESPACE.to_string();
    let mut copy = config.clone();
    for proxy in &mut copy.proxies {
        proxy.namespace = other();
    }
    for upstream in &mut copy.upstreams {
        upstream.namespace = other();
    }
    for plugin in &mut copy.plugin_configs {
        plugin.namespace = other();
    }
    config.proxies.extend(copy.proxies);
    config.upstreams.extend(copy.upstreams);
    config.plugin_configs.extend(copy.plugin_configs);
    let bindings = &mut config
        .mesh
        .as_mut()
        .expect("mesh block")
        .virtual_service_http_routes;
    for mut binding in bindings.clone() {
        binding.namespace = other();
        bindings.push(binding);
    }
    config
}

fn gateway_proxy(id: &str) -> Proxy {
    serde_json::from_value(json!({
        "id": id,
        "namespace": DEFAULT_NAMESPACE,
        "hosts": ["api.example.com"],
        "listen_path": "/api",
        "backend_scheme": "http",
        "backend_host": format!("{id}.backend"),
        "backend_port": 8080,
    }))
    .expect("proxy fixture")
}

struct ControlPlane {
    gate: CpPublicationGate,
    config_arc: Arc<ArcSwap<GatewayConfig>>,
    overlay_slot: K8sOverlaySlot,
    broadcasts: NamespaceBroadcasts,
    dp_registry: DpNodeRegistry,
    mesh_tx: broadcast::Sender<MeshConfigBroadcast>,
    mesh_registry: MeshNodeRegistry,
    tracker: K8sConfigRevisionTracker,
}

impl ControlPlane {
    /// Starts from a database-authored proxy on `api.example.com/api`.
    fn new() -> Self {
        let mut active = GatewayConfig {
            proxies: vec![gateway_proxy("db-api")],
            ..GatewayConfig::default()
        };
        active.normalize_fields();
        let (mesh_tx, _) = broadcast::channel(16);
        Self {
            gate: CpPublicationGate::new(),
            config_arc: Arc::new(ArcSwap::from_pointee(active)),
            overlay_slot: empty_k8s_overlay_slot(),
            broadcasts: NamespaceBroadcasts::new(16),
            dp_registry: DpNodeRegistry::new(),
            mesh_tx,
            mesh_registry: MeshNodeRegistry::new(),
            tracker: K8sConfigRevisionTracker::new(Some("k8s".to_string())),
        }
    }

    /// Publish at `sequence`. Returns the namespaces that were held.
    fn publish(&self, translation: &GatewayConfig, sequence: u64) -> BTreeSet<String> {
        publish_k8s_reconcile(
            &self.gate,
            self.config_arc.as_ref(),
            &self.overlay_slot,
            translation,
            &BTreeSet::from([DEFAULT_NAMESPACE.to_string(), OTHER_NAMESPACE.to_string()]),
            DEFAULT_NAMESPACE,
            &self.broadcasts,
            &self.dp_registry,
            &CpScope::Set(HashSet::from([DEFAULT_NAMESPACE.to_string()])),
            &self.mesh_tx,
            &self.mesh_registry,
            Some(&MeshConfigRevision::new("k8s", sequence)),
            Some(&self.tracker),
        )
        .held_namespaces
    }

    /// The slice a NodeWaypoint of the namespace gets from `config`, through
    /// the control plane's own subscriber filter.
    fn slice_of(config: &GatewayConfig) -> MeshSlice {
        let request = node_waypoint_runtime().mesh_slice_request();
        let filtered = cp_filter_config_to_mesh_request_for_test(config, &request);
        MeshSlice::from_gateway_config(&filtered, request)
    }

    fn slice(&self) -> MeshSlice {
        Self::slice_of(&self.config_arc.load_full())
    }

    fn evidence_refreshes(&self) -> u64 {
        self.tracker.stats().evidence_refresh_requests
    }
}

fn target_weights(upstream: &Value) -> Vec<u64> {
    let mut weights: Vec<u64> = upstream["targets"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|target| target["weight"].as_u64())
        .collect();
    weights.sort_unstable();
    weights
}

fn carried_weights(slice: &MeshSlice) -> Vec<u64> {
    let [upstream] = slice.http_routes.upstreams.as_slice() else {
        panic!("one weighted upstream: {:?}", slice.http_routes.upstreams);
    };
    target_weights(upstream)
}

fn carried_tcp_hosts(slice: &MeshSlice) -> Vec<&str> {
    slice
        .virtual_service_l4_proxies
        .iter()
        .filter_map(|proxy| proxy["backend_host"].as_str())
        .collect()
}

/// The weights a gateway data plane of the namespace serves the split with.
fn gateway_weights(config: &GatewayConfig) -> Vec<u64> {
    let upstream = config
        .upstreams
        .iter()
        .find(|upstream| upstream.id.starts_with("istio-vs-upstream-"))
        .expect("weighted upstream");
    target_weights(&serde_json::to_value(upstream).expect("upstream serializes"))
}

#[test]
fn a_route_edit_reaches_mesh_slices_with_the_next_revision() {
    let control_plane = ControlPlane::new();
    let data_plane = MeshRuntimeState::new();
    let before = translate_at(&objects(50, MYSQL), "2026-01-01T00:00:00Z");
    let after = translate_at(&objects(10, MYSQL), "2026-01-01T00:01:00Z");

    assert!(control_plane.publish(&before, 7).is_empty());
    let first = control_plane.slice();
    assert_eq!(carried_weights(&first), [50, 50]);
    assert_eq!(carried_tcp_hosts(&first), [MYSQL]);
    assert!(data_plane.install_slice(first.clone()).installed());

    // Kubernetes has not confirmed a newer revision yet.
    for refreshes in 1..=2 {
        assert!(control_plane.publish(&after, 7).is_empty());
        let withheld = control_plane.slice();
        assert!(withheld.content_eq(&first));
        assert!(
            data_plane.install_slice(withheld).installed(),
            "the data plane must not see a second content for one revision"
        );
        assert_eq!(
            control_plane.evidence_refreshes(),
            refreshes,
            "withheld content must ask for a newer revision"
        );
    }
    let live = control_plane.config_arc.load_full();
    assert_eq!(
        gateway_weights(&live),
        [10, 90],
        "data planes outside the mesh do not wait for the revision"
    );
    let live_ids: HashSet<&str> = live.proxies.iter().map(|proxy| proxy.id.as_str()).collect();
    assert_eq!(live_ids.len(), live.proxies.len(), "no proxy is duplicated");

    // A database reload rebuilds the snapshot from the accepted overlay.
    let reloaded =
        compose_db_with_k8s_overlay(&GatewayConfig::default(), &control_plane.overlay_slot);
    assert!(ControlPlane::slice_of(&reloaded).content_eq(&first));
    assert_eq!(gateway_weights(&reloaded), [10, 90]);

    assert!(control_plane.publish(&after, 8).is_empty());
    let released = control_plane.slice();
    assert_eq!(carried_weights(&released), [10, 90]);
    assert!(data_plane.install_slice(released).installed());
    assert_eq!(control_plane.evidence_refreshes(), 2);
}

#[test]
fn a_tcp_route_edit_reaches_mesh_slices_with_the_next_revision() {
    const REPLICA: &str = "mysql-replica.default.svc.cluster.local";
    let control_plane = ControlPlane::new();
    let before = translate_at(&objects(50, MYSQL), "2026-01-01T00:00:00Z");
    let after = translate_at(&objects(50, REPLICA), "2026-01-01T00:01:00Z");

    assert!(control_plane.publish(&before, 7).is_empty());
    assert!(control_plane.publish(&after, 7).is_empty());
    assert_eq!(carried_tcp_hosts(&control_plane.slice()), [MYSQL]);
    let live = control_plane.config_arc.load_full();
    let live_tcp_hosts: Vec<&str> = live
        .proxies
        .iter()
        .filter(|proxy| proxy.listen_port == Some(3306))
        .map(|proxy| proxy.backend_host.as_str())
        .collect();
    assert_eq!(live_tcp_hosts, [REPLICA]);

    assert!(control_plane.publish(&after, 8).is_empty());
    assert_eq!(carried_tcp_hosts(&control_plane.slice()), [REPLICA]);
}

/// The translator stamps every record with the time of its pass.
#[test]
fn translating_unchanged_routes_again_is_no_new_content() {
    let objects = objects(50, MYSQL);
    let morning = translate_at(&objects, "2026-01-01T08:00:00Z");
    let evening = translate_at(&objects, "2026-01-01T20:00:00Z");

    let first_replica = ControlPlane::new();
    first_replica.publish(&morning, 7);
    first_replica.publish(&evening, 7);
    assert_eq!(first_replica.evidence_refreshes(), 0);

    let second_replica = ControlPlane::new();
    second_replica.publish(&evening, 7);
    let (first, second) = (first_replica.slice(), second_replica.slice());
    assert_ne!(
        first.http_routes.proxies[0]["updated_at"], second.http_routes.proxies[0]["updated_at"],
        "the replicas translated at different times"
    );
    assert_ne!(
        first.virtual_service_l4_proxies[0]["updated_at"],
        second.virtual_service_l4_proxies[0]["updated_at"]
    );
    assert!(first.content_eq(&second));

    // A data plane that moves from one replica to the other keeps its stream.
    let data_plane = MeshRuntimeState::new();
    assert!(data_plane.install_slice(first).installed());
    assert!(data_plane.install_slice(second).installed());
}

/// A held namespace serves its last accepted routes, so what the slices carry
/// does not change, and no newer revision is needed for it.
#[test]
fn a_held_route_edit_asks_for_no_newer_revision() {
    let control_plane = ControlPlane::new();
    let before = translate_at(&objects(50, MYSQL), "2026-01-01T00:00:00Z");
    assert!(
        control_plane
            .publish(&in_two_namespaces(before), 7)
            .is_empty()
    );
    let first = control_plane.slice();

    // Only the first namespace is edited.
    let mut colliding =
        in_two_namespaces(translate_at(&objects(50, MYSQL), "2026-01-01T00:01:00Z"));
    let edited = translate_at(&objects(10, MYSQL), "2026-01-01T00:01:00Z");
    colliding
        .upstreams
        .retain(|upstream| upstream.namespace != DEFAULT_NAMESPACE);
    colliding.upstreams.extend(edited.upstreams);
    colliding
        .proxies
        .push(gateway_proxy("istio-vs-default-conflict-0"));
    assert_eq!(
        control_plane.publish(&colliding, 7),
        BTreeSet::from([DEFAULT_NAMESPACE.to_string()])
    );
    assert!(control_plane.slice().content_eq(&first));
    assert_eq!(control_plane.evidence_refreshes(), 0);
}
