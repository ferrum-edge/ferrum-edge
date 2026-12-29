//! Status of routes whose namespace the publication gate held back (#8102).
//!
//! `publish_k8s_reconcile` keeps a namespace on its last accepted Kubernetes
//! resources when a data plane would refuse the current ones. Route status is
//! planned from the translation, which does not know that, so a held route
//! used to report `Programmed=True` / `FerrumAccepted=True` for configuration
//! no data plane serves. The defect was established by code inspection: the
//! gate's outcome never reached the status planners.

use std::collections::{BTreeSet, HashMap, HashSet};

use arc_swap::ArcSwap;
use ferrum_edge::_test_support::{
    CpPublicationGate, K8sOverlaySlot, K8sPublication, empty_k8s_overlay_slot,
    publish_k8s_reconcile,
};
use ferrum_edge::config::types::{GatewayConfig, Proxy};
use ferrum_edge::config_sources::k8s::{
    ISTIO_GATEWAY_KIND, K8sMetadata, K8sObject, K8sTranslation, K8sTranslationOptions,
    translate_k8s_objects_collecting_skips,
};
use ferrum_edge::grpc::cp_server::{CpScope, DpNodeRegistry, NamespaceBroadcasts};
use ferrum_edge::grpc::mesh_registry::MeshNodeRegistry;
use ferrum_edge::grpc::mesh_server::MeshConfigBroadcast;
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::k8s_controller::istio_status::plan_istio_status_updates_budgeted;
use ferrum_edge::k8s_controller::status::{
    FERRUM_GATEWAY_CONTROLLER_NAME, StatusTranslationReuse,
    plan_gateway_api_status_updates_budgeted,
};
use ferrum_edge::k8s_controller::status_plan::StatusPlanBudget;
use serde_json::{Value, json};
use tokio::sync::broadcast;

const GATEWAY_API: &str = "gateway.networking.k8s.io/v1";
const ISTIO_API: &str = "networking.istio.io/v1beta1";
const NAMESPACES: [&str; 3] = ["team-a", "team-b", "infra"];

/// Planned status updates, as `(kind, namespace, name) -> status`.
type Statuses = HashMap<(String, String, String), Value>;

fn options() -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        "team-a".to_string(),
        TrustDomain::new("cluster.local").expect("test trust domain"),
    )
    .with_source_namespaces(NAMESPACES.map(str::to_string).to_vec())
}

fn object(api_version: &str, kind: &str, namespace: &str, name: &str, spec: Value) -> K8sObject {
    K8sObject {
        api_version: api_version.to_string(),
        kind: kind.to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: format!("uid-{namespace}-{name}"),
            namespace: namespace.to_string(),
            generation: Some(1),
            labels: HashMap::new(),
            annotations: HashMap::new(),
            creation_timestamp: Some("2026-01-01T00:00:00Z".to_string()),
            deletion_timestamp: None,
        },
        spec,
        status: Value::Object(serde_json::Map::new()),
    }
}

fn gateway_class() -> K8sObject {
    object(
        GATEWAY_API,
        "GatewayClass",
        "",
        "ferrum",
        json!({"controllerName": FERRUM_GATEWAY_CONTROLLER_NAME}),
    )
}

fn gateway(namespace: &str) -> K8sObject {
    object(
        GATEWAY_API,
        "Gateway",
        namespace,
        "edge",
        json!({
            "gatewayClassName": "ferrum",
            "allowedListeners": {"namespaces": {"from": "All"}},
            "listeners": [{
                "name": "http",
                "port": 80,
                "protocol": "HTTP",
                "allowedRoutes": {"namespaces": {"from": "All"}}
            }]
        }),
    )
}

fn service(namespace: &str, name: &str) -> K8sObject {
    object(
        "v1",
        "Service",
        namespace,
        name,
        json!({
            "selector": {"app": name},
            "clusterIP": "10.96.0.10",
            "ports": [{"name": "http", "port": 8080, "protocol": "TCP"}]
        }),
    )
}

fn http_route(namespace: &str, name: &str, parent_refs: Value) -> K8sObject {
    object(
        GATEWAY_API,
        "HTTPRoute",
        namespace,
        name,
        json!({
            "parentRefs": parent_refs,
            "hostnames": [format!("{name}.example.com")],
            "rules": [{"backendRefs": [{"name": "api", "port": 8080}]}]
        }),
    )
}

fn translate(objects: &[K8sObject]) -> K8sTranslation {
    let (translation, errors) =
        translate_k8s_objects_collecting_skips(objects, options()).expect("translation");
    assert!(errors.is_empty(), "every fixture translates: {errors:?}");
    translation
}

/// Every status update planned for `objects` while the publication gate holds
/// `held` back.
fn planned_statuses(objects: &[K8sObject], held: &[&str]) -> Statuses {
    let held: BTreeSet<String> = held.iter().map(|name| (*name).to_string()).collect();
    let reuse = StatusTranslationReuse::from_owned(translate(objects), HashMap::new())
        .with_held_namespaces(held);
    plan(objects, &reuse)
}

fn plan(objects: &[K8sObject], reuse: &StatusTranslationReuse) -> Statuses {
    let gateway_api = plan_gateway_api_status_updates_budgeted(
        objects,
        options(),
        &reuse.translation.route_conflicts,
        Default::default(),
        reuse,
        StatusPlanBudget::unlimited(0),
    )
    .updates
    .into_iter()
    .map(|update| ((update.kind, update.namespace, update.name), update.status));
    let istio = plan_istio_status_updates_budgeted(
        objects,
        options(),
        reuse,
        StatusPlanBudget::unlimited(0),
    )
    .updates
    .into_iter()
    .map(|update| {
        let mut status = update.status;
        status["ferrum"] = update.ferrum_detail.unwrap_or_default();
        ((update.kind, update.namespace, update.name), status)
    });
    gateway_api.chain(istio).collect()
}

/// Publishes translations and plans their status as the reconciler does.
struct Publisher {
    gate: CpPublicationGate,
    config: ArcSwap<GatewayConfig>,
    overlay: K8sOverlaySlot,
    broadcasts: NamespaceBroadcasts,
    dp_registry: DpNodeRegistry,
    mesh_tx: broadcast::Sender<MeshConfigBroadcast>,
    mesh_registry: MeshNodeRegistry,
}

impl Publisher {
    fn new() -> Self {
        let (mesh_tx, _) = broadcast::channel(64);
        Self {
            gate: CpPublicationGate::new(),
            config: ArcSwap::from_pointee(GatewayConfig::default()),
            overlay: empty_k8s_overlay_slot(),
            broadcasts: NamespaceBroadcasts::new(64),
            dp_registry: DpNodeRegistry::new(),
            mesh_tx,
            mesh_registry: MeshNodeRegistry::new(),
        }
    }

    /// Reconcile `objects`, and `route` if there is one, a route proxy beside
    /// theirs.
    fn reconcile(&self, objects: &[K8sObject], route: Option<Proxy>) -> (K8sPublication, Statuses) {
        let (mut translation, errors) =
            translate_k8s_objects_collecting_skips(objects, options()).expect("translation");
        translation.config.proxies.extend(route);
        let publication = publish_k8s_reconcile(
            &self.gate,
            &self.config,
            &self.overlay,
            &translation.config,
            &BTreeSet::from(NAMESPACES.map(str::to_string)),
            "team-a",
            &self.broadcasts,
            &self.dp_registry,
            &CpScope::Set(HashSet::from(NAMESPACES.map(str::to_string))),
            &self.mesh_tx,
            &self.mesh_registry,
            None,
            None,
        );
        let reuse = StatusTranslationReuse::from_owned(translation, errors)
            .with_held_namespaces(publication.held_namespaces.clone())
            .with_held_virtual_services(publication.held_virtual_services.clone())
            .with_held_listener_services(publication.held_listener_services.clone())
            .with_refused_route_proxies(&publication.refused_route_proxies);
        let statuses = plan(objects, &reuse);
        (publication, statuses)
    }

    /// Replace the published proxies, as a change in the database can.
    fn set_proxies(&self, proxies: Vec<Proxy>) {
        let mut config = GatewayConfig::clone(&self.config.load());
        config.proxies = proxies;
        config.normalize_fields();
        self.config.store(config.into());
    }

    fn serves_port(&self, namespace: &str, port: u16) -> bool {
        self.config
            .load()
            .proxies
            .iter()
            .any(|proxy| proxy.namespace == namespace && proxy.listen_port == Some(port))
    }
}

/// A proxy on `api.example.com/api`. Two of them cannot be in one namespace.
fn api_proxy(id: &str, namespace: &str) -> Proxy {
    serde_json::from_value(json!({
        "id": id,
        "namespace": namespace,
        "hosts": ["api.example.com"],
        "listen_path": "/api",
        "backend_scheme": "http",
        "backend_host": format!("{id}.backend"),
        "backend_port": 8080,
    }))
    .expect("proxy fixture")
}

fn status_of<'a>(statuses: &'a Statuses, kind: &str, namespace: &str, name: &str) -> &'a Value {
    statuses
        .get(&(kind.to_string(), namespace.to_string(), name.to_string()))
        .unwrap_or_else(|| panic!("{kind} {namespace}/{name} gets a status: {statuses:?}"))
}

/// `(status, reason, message)` of one condition in `holder["conditions"]`.
fn condition<'a>(holder: &'a Value, condition_type: &str) -> (&'a str, &'a str, &'a str) {
    let condition = holder["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|condition| condition["type"] == condition_type)
        .unwrap_or_else(|| panic!("{condition_type} condition: {holder}"));
    let field = |name: &str| condition[name].as_str().unwrap_or_default();
    (field("status"), field("reason"), field("message"))
}

fn assert_programmed(holder: &Value) {
    let (status, reason, _) = condition(holder, "Programmed");
    assert_eq!((status, reason), ("True", "Programmed"), "{holder}");
}

/// `holder` is valid but waits on `namespace`.
fn assert_held(holder: &Value, namespace: &str) {
    let (accepted, _, _) = condition(holder, "Accepted");
    assert_eq!(accepted, "True", "a held object stays accepted: {holder}");
    let (status, reason, message) = condition(holder, "Programmed");
    assert_eq!((status, reason), ("False", "NamespaceHeld"), "{holder}");
    assert!(
        message.contains(&format!("namespace {namespace:?}")),
        "the message names the held namespace: {message}"
    );
}

#[test]
fn a_route_waits_on_the_namespace_of_each_gateway_it_attaches_to() {
    let objects = vec![
        gateway_class(),
        gateway("infra"),
        gateway("team-a"),
        service("team-a", "api"),
        http_route(
            "team-a",
            "shared",
            json!([
                {"name": "edge", "namespace": "infra"},
                {"name": "edge", "namespace": "team-a"}
            ]),
        ),
        http_route("team-a", "local", json!([{"name": "edge"}])),
    ];

    let statuses = planned_statuses(&objects, &["infra"]);
    let shared = status_of(&statuses, "HTTPRoute", "team-a", "shared");
    for parent in shared["parents"].as_array().expect("parents") {
        if parent["parentRef"]["namespace"] == "infra" {
            assert_held(parent, "infra");
            let (_, _, accepted_message) = condition(parent, "Accepted");
            assert!(
                !accepted_message.contains("programmed this route"),
                "Accepted must not claim the route is programmed: {accepted_message}"
            );
        } else {
            assert_programmed(parent);
        }
    }
    assert_programmed(&status_of(&statuses, "HTTPRoute", "team-a", "local")["parents"][0]);

    // The Gateway and its listener serve the same held snapshot.
    let held_gateway = status_of(&statuses, "Gateway", "infra", "edge");
    assert_held(held_gateway, "infra");
    assert_held(&held_gateway["listeners"][0], "infra");
    let live_gateway = status_of(&statuses, "Gateway", "team-a", "edge");
    assert_programmed(live_gateway);
    assert_programmed(&live_gateway["listeners"][0]);
}

#[test]
fn a_held_status_is_stable_and_clears_when_the_namespace_publishes() {
    let mut objects = vec![
        gateway_class(),
        gateway("infra"),
        service("team-a", "api"),
        http_route(
            "team-a",
            "shared",
            json!([{"name": "edge", "namespace": "infra"}]),
        ),
    ];
    for (key, status) in planned_statuses(&objects, &["infra"]) {
        let object = objects
            .iter_mut()
            .find(|object| object.kind == key.0 && object.metadata.name == key.2)
            .expect("status belongs to a fixture");
        object.status = status;
    }

    // The gate reports the same namespace on every reconcile until it clears,
    // and that must not rewrite any status.
    let unchanged = planned_statuses(&objects, &["infra"]);
    assert!(unchanged.is_empty(), "{unchanged:?}");

    let cleared = planned_statuses(&objects, &[]);
    assert_programmed(&status_of(&cleared, "HTTPRoute", "team-a", "shared")["parents"][0]);
    assert_programmed(status_of(&cleared, "Gateway", "infra", "edge"));
}

#[test]
fn a_listenerset_route_waits_on_the_parent_gateway_namespace() {
    let listener_set = object(
        GATEWAY_API,
        "ListenerSet",
        "team-b",
        "extra",
        json!({
            "parentRef": {
                "group": "gateway.networking.k8s.io",
                "kind": "Gateway",
                "namespace": "infra",
                "name": "edge"
            },
            "listeners": [{
                "name": "extra-http",
                "port": 8081,
                "protocol": "HTTP",
                "allowedRoutes": {"namespaces": {"from": "Same"}}
            }]
        }),
    );
    let objects = vec![
        gateway_class(),
        gateway("infra"),
        listener_set,
        service("team-b", "api"),
        http_route(
            "team-b",
            "extra-route",
            json!([{"kind": "ListenerSet", "name": "extra"}]),
        ),
    ];

    // The ListenerSet's own namespace carries none of its routes.
    let own = planned_statuses(&objects, &["team-b"]);
    assert_programmed(&status_of(&own, "HTTPRoute", "team-b", "extra-route")["parents"][0]);
    assert_programmed(status_of(&own, "ListenerSet", "team-b", "extra"));

    let parent = planned_statuses(&objects, &["infra"]);
    assert_held(
        &status_of(&parent, "HTTPRoute", "team-b", "extra-route")["parents"][0],
        "infra",
    );
    let held_set = status_of(&parent, "ListenerSet", "team-b", "extra");
    assert_held(held_set, "infra");
    assert_held(&held_set["listeners"][0], "infra");
}

#[test]
fn a_service_parent_waits_on_the_route_namespace() {
    let objects = vec![
        service("team-a", "api"),
        http_route(
            "team-a",
            "mesh-route",
            json!([{"group": "", "kind": "Service", "name": "api"}]),
        ),
    ];
    let live = planned_statuses(&objects, &["team-b"]);
    assert_programmed(&status_of(&live, "HTTPRoute", "team-a", "mesh-route")["parents"][0]);
    let held = planned_statuses(&objects, &["team-a"]);
    assert_held(
        &status_of(&held, "HTTPRoute", "team-a", "mesh-route")["parents"][0],
        "team-a",
    );
}

#[test]
fn a_virtual_service_waits_on_every_namespace_its_routes_reach() {
    // The L4 route serves its own namespace and, through a gateway there,
    // `team-b`.
    let public = object(
        ISTIO_API,
        "VirtualService",
        "team-a",
        "db-public",
        json!({
            "hosts": ["db-public.example.com"],
            "gateways": ["mesh", "team-b/edge"],
            "tcp": [{
                "route": [{"destination": {"host": "mysql", "port": {"number": 3306}}}]
            }]
        }),
    );
    let private = object(
        ISTIO_API,
        "VirtualService",
        "team-a",
        "web-private",
        json!({
            "hosts": ["web.example.com"],
            "exportTo": ["."],
            "http": [{
                "route": [{"destination": {"host": "web", "port": {"number": 8080}}}]
            }]
        }),
    );
    let edge = object(
        ISTIO_API,
        ISTIO_GATEWAY_KIND,
        "team-b",
        "edge",
        json!({
            "servers": [{
                "port": {"number": 3306, "name": "tcp-db", "protocol": "TCP"},
                "hosts": ["team-a/db-public.example.com"]
            }]
        }),
    );
    let objects = vec![service("team-b", "other"), edge, public, private];

    let accepted = |statuses: &HashMap<(String, String, String), Value>, name: &str| {
        let status = status_of(statuses, "VirtualService", "team-a", name);
        let (status, reason, message) = condition(status, "FerrumAccepted");
        (status.to_string(), reason.to_string(), message.to_string())
    };

    let live = planned_statuses(&objects, &["infra"]);
    for name in ["db-public", "web-private"] {
        let (status, reason, _) = accepted(&live, name);
        assert_eq!((status.as_str(), reason.as_str()), ("True", "Accepted"));
    }

    let projected = planned_statuses(&objects, &["team-b"]);
    let (status, reason, message) = accepted(&projected, "db-public");
    assert_eq!(
        (status.as_str(), reason.as_str()),
        ("False", "NamespaceHeld")
    );
    assert!(message.contains("namespace \"team-b\""), "{message}");
    let (status, _, _) = accepted(&projected, "web-private");
    assert_eq!(status, "True", "its route never reaches team-b");

    let own = planned_statuses(&objects, &["team-a"]);
    for name in ["db-public", "web-private"] {
        let (status, reason, message) = accepted(&own, name);
        assert_eq!(
            (status.as_str(), reason.as_str()),
            ("False", "NamespaceHeld")
        );
        assert!(message.contains("namespace \"team-a\""), "{message}");
    }
}

/// The `edge` Gateway of `team-b`, for TCP routes of `team-a` on port 3306.
fn database_gateway() -> K8sObject {
    object(
        ISTIO_API,
        ISTIO_GATEWAY_KIND,
        "team-b",
        "edge",
        json!({
            "servers": [{
                "port": {"number": 3306, "name": "tcp-db", "protocol": "TCP"},
                "hosts": ["team-a/db.example.com"]
            }]
        }),
    )
}

/// A VirtualService of `team-a` with one TCP route on port 3306.
fn database_virtual_service(gateways: Value, export_to: Value) -> K8sObject {
    object(
        ISTIO_API,
        "VirtualService",
        "team-a",
        "db",
        json!({
            "hosts": ["db.example.com"],
            "gateways": gateways,
            "exportTo": export_to,
            "tcp": [{
                "route": [{"destination": {"host": "mysql", "port": {"number": 3306}}}]
            }]
        }),
    )
}

/// `(status, reason, message)` of the `FerrumAccepted` condition of that
/// VirtualService.
fn database_accepted(statuses: &Statuses) -> (&str, &str, &str) {
    condition(
        status_of(statuses, "VirtualService", "team-a", "db"),
        "FerrumAccepted",
    )
}

/// Established by code inspection: the namespace of a VirtualService counted as
/// one it serves in, also when all of its routes are on a gateway elsewhere.
#[test]
fn a_virtual_service_does_not_wait_on_its_own_namespace_without_a_route_there() {
    let objects = [
        database_gateway(),
        database_virtual_service(json!(["team-b/edge"]), json!(["team-b"])),
    ];

    let own = planned_statuses(&objects, &["team-a"]);
    let (status, reason, _) = database_accepted(&own);
    assert_eq!((status, reason), ("True", "Accepted"));

    let served = planned_statuses(&objects, &["team-a", "team-b"]);
    let (status, reason, message) = database_accepted(&served);
    assert_eq!((status, reason), ("False", "NamespaceHeld"));
    assert!(message.contains("namespace \"team-b\""), "{message}");
}

/// Established by code inspection: status knew only the namespaces the current
/// VirtualService serves in, not the one where its removed route still ran.
#[test]
fn a_virtual_service_waits_while_a_held_namespace_serves_its_removed_route() {
    let on_gateways = |gateways: Value| {
        [
            database_gateway(),
            database_virtual_service(gateways, json!(["*"])),
        ]
    };
    let publisher = Publisher::new();
    publisher.set_proxies(vec![api_proxy("db-api", "team-b")]);

    let (_, statuses) = publisher.reconcile(&on_gateways(json!(["mesh", "team-b/edge"])), None);
    let (status, reason, _) = database_accepted(&statuses);
    assert_eq!((status, reason), ("True", "Accepted"));
    assert!(publisher.serves_port("team-b", 3306));

    // The route leaves the gateway while `team-b` is held. The second reconcile
    // reads the overlay the first one contained.
    let mesh_only = on_gateways(json!(["mesh"]));
    for _ in 0..2 {
        let conflict = api_proxy("istio-vs-team-b-conflict-0", "team-b");
        let (publication, statuses) = publisher.reconcile(&mesh_only, Some(conflict));
        assert_eq!(
            publication.held_namespaces,
            BTreeSet::from(["team-b".to_string()])
        );
        assert!(publisher.serves_port("team-b", 3306));
        let (status, reason, message) = database_accepted(&statuses);
        assert_eq!((status, reason), ("False", "NamespaceHeld"));
        assert!(message.contains("namespace \"team-b\""), "{message}");
    }

    let (publication, statuses) = publisher.reconcile(&mesh_only, None);
    assert!(publication.held_namespaces.is_empty());
    assert!(!publisher.serves_port("team-b", 3306));
    let (status, reason, _) = database_accepted(&statuses);
    assert_eq!((status, reason), ("True", "Accepted"));
}

/// A refused VirtualService reports its hosts as closed once the routes that
/// close them are published. Until then its namespace serves them as before.
#[test]
fn a_refused_virtual_service_closes_its_hosts_when_its_namespace_publishes() {
    let entry = |action: &str, value: Value| {
        [object(
            ISTIO_API,
            "VirtualService",
            "team-a",
            "web",
            json!({"hosts": ["web.example.com"], "http": [{action: value}]}),
        )]
    };
    let forwarding = entry(
        "route",
        json!([{"destination": {"host": "web", "port": {"number": 8080}}}]),
    );
    let refused = entry("directResponse", json!({"status": 403}));
    let publisher = Publisher::new();
    publisher.set_proxies(vec![api_proxy("db-api", "team-a")]);
    let web_route = || {
        let config = publisher.config.load();
        let mut routes = config.proxies.iter().filter(|proxy| {
            let host = proxy.hosts.first().map(String::as_str);
            host == Some("web.example.com")
        });
        routes.next().map(|proxy| proxy.id.clone())
    };

    publisher.reconcile(&forwarding, None);
    let before = web_route().expect("the forwarding route is published");

    let conflict = api_proxy("istio-vs-team-a-conflict-0", "team-a");
    for (route, held) in [(Some(conflict), true), (None, false)] {
        let (publication, statuses) = publisher.reconcile(&refused, route);
        assert_eq!(publication.held_namespaces.contains("team-a"), held);
        assert_eq!(web_route().as_ref() == Some(&before), held);

        let status = status_of(&statuses, "VirtualService", "team-a", "web");
        let (accepted, _, message) = condition(status, "FerrumAccepted");
        assert_eq!(accepted, "False");
        assert_eq!(
            message.contains("served as before: namespace"),
            held,
            "{message}"
        );
        assert_eq!(message.contains("with 500"), !held, "{message}");
        let translation = &status["ferrum"]["translation"];
        let enforcement = translation["enforcement"].as_str();
        assert_eq!(enforcement == Some("fail_closed"), !held, "{translation}");
        assert_eq!(translation["closed_hosts"].is_null(), held, "{translation}");
    }
}

/// Established by code inspection: a ListenerSet's ports are published in its
/// own namespace, but its status followed only the parent Gateway's.
#[test]
fn a_listenerset_waits_when_its_new_ports_are_refused() {
    let listener_set = |name: &str, ports: &[u16]| {
        let listeners: Vec<Value> = ports
            .iter()
            .enumerate()
            .map(|(index, port)| {
                json!({"name": format!("http-{index}"), "port": port, "protocol": "HTTP"})
            })
            .collect();
        object(
            GATEWAY_API,
            "ListenerSet",
            "team-b",
            name,
            json!({
                "parentRef": {
                    "group": "gateway.networking.k8s.io",
                    "kind": "Gateway",
                    "namespace": "infra",
                    "name": "edge"
                },
                "listeners": listeners
            }),
        )
    };
    let objects = |ports: &[u16]| {
        [
            gateway_class(),
            gateway("infra"),
            listener_set("extra", ports),
            // Its name starts with that of the other one.
            listener_set("extra-http", &[9090]),
        ]
    };
    let route = || Some(api_proxy("istio-vs-team-a-api-0", "team-a"));

    // `(new ports, whether data planes have the first listener as it is now)`
    for (ports, first_is_live) in [(&[8082, 8083][..], false), (&[8081][..], true)] {
        let publisher = Publisher::new();
        let (_, statuses) = publisher.reconcile(&objects(&[8081, 8083]), route());
        assert_programmed(status_of(&statuses, "ListenerSet", "team-b", "extra"));

        // The route of `team-a` now collides with a proxy of the database, both
        // as it is and as it was last accepted, so nothing is published.
        publisher.set_proxies(vec![api_proxy("db-api", "team-a")]);
        let (publication, statuses) = publisher.reconcile(&objects(ports), route());
        assert!(publication.config.is_none());
        assert_eq!(
            publication.held_namespaces,
            BTreeSet::from(["team-a".to_string(), "team-b".to_string()])
        );

        let changed = status_of(&statuses, "ListenerSet", "team-b", "extra");
        assert_held(changed, "team-b");
        if first_is_live {
            assert_programmed(&changed["listeners"][0]);
        } else {
            assert_held(&changed["listeners"][0], "team-b");
            assert_programmed(&changed["listeners"][1]);
        }
        let unchanged = status_of(&statuses, "ListenerSet", "team-b", "extra-http");
        assert_programmed(unchanged);
        assert_programmed(&unchanged["listeners"][0]);
        assert_programmed(status_of(&statuses, "Gateway", "infra", "edge"));
    }
}
