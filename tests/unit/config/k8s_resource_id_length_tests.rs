//! Ids the Kubernetes translator generates from object names always fit the
//! resource id limit.
//!
//! A namespace can have 63 characters and an object name 253, so an id that
//! joins both can pass the 254 characters a resource id may have. Such an id
//! is shortened and ends in a digest of the full identity; an id that fits
//! keeps its exact form. An id that is invalid all the same refuses the object
//! that owns it and nothing else.
//!
//! How the defect was established: by reading the VirtualService and L4 route
//! translators, which joined the names without a length check, against
//! `GatewayConfig::validate_resource_ids`. These tests pin it.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use arc_swap::ArcSwap;
use ferrum_edge::_test_support::{
    CpPublicationGate, K8sOverlaySlot, empty_k8s_overlay_slot, publish_k8s_reconcile,
};
use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects_collecting_skips,
};
use ferrum_edge::grpc::cp_server::{CpScope, DpNodeRegistry, NamespaceBroadcasts};
use ferrum_edge::grpc::mesh_registry::MeshNodeRegistry;
use ferrum_edge::grpc::mesh_server::MeshConfigBroadcast;
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::k8s_controller::status::FERRUM_GATEWAY_CONTROLLER_NAME;
use serde_json::{Value, json};
use tokio::sync::broadcast;

/// The longest resource id a data plane accepts.
const MAX_ID_LENGTH: usize = 254;

/// Every prefix the translator puts before an HTTP route's proxy id to name a
/// plugin config of that route.
const ROUTE_PLUGIN_ID_PREFIXES: [&str; 6] = [
    "istio-vs-cors-",
    "istio-vs-mirror-",
    "istio-vs-mrd-",
    "istio-vs-req-xform-",
    "istio-vs-resp-xform-",
    "istio-vs-rt-",
];

/// A namespace of the greatest length Kubernetes allows.
fn long_namespace() -> String {
    "n".repeat(63)
}

/// An object name of the greatest length Kubernetes allows (253). Two of them
/// differ in the last nine characters only.
fn long_name(tail: &str) -> String {
    let label = "v".repeat(60);
    let name = format!("{label}.{label}.{label}.{label}.{tail:0>9}");
    assert_eq!(name.len(), 253);
    name
}

fn object(kind: &str, namespace: &str, name: &str, spec: Value) -> K8sObject {
    let api_version = match kind {
        "VirtualService" => "networking.istio.io/v1",
        "TCPRoute" | "UDPRoute" => "gateway.networking.k8s.io/v1alpha2",
        _ => "gateway.networking.k8s.io/v1",
    };
    K8sObject {
        api_version: api_version.to_string(),
        kind: kind.to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: format!("uid-{namespace}-{kind}-{name}"),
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

fn weighted(service: &str, port: u16, weight: u32) -> Value {
    json!({"destination": {"host": service, "port": {"number": port}}, "weight": weight})
}

/// A VirtualService whose routes make the translator generate every kind of
/// id it has for one: five `http[]` proxies with all six kinds of route
/// plugin, two `tcp[]` proxies, one `tls[]` proxy, and an HTTP and an L4
/// upstream. It listens on `first_port` and the two ports after it.
fn virtual_service_with_every_id(
    namespace: &str,
    name: &str,
    host: &str,
    first_port: u16,
) -> K8sObject {
    let api = json!([weighted("api", 8080, 100)]);
    object(
        "VirtualService",
        namespace,
        name,
        json!({
            "hosts": [host],
            "http": [
                {
                    "match": [{"uri": {"prefix": "/split"}}],
                    "route": [weighted("api-v1", 8080, 50), weighted("api-v2", 8080, 50)]
                },
                {
                    "match": [{"uri": {"prefix": "/headers"}}],
                    "headers": {
                        "request": {"set": {"x-request": "1"}},
                        "response": {"set": {"x-response": "1"}}
                    },
                    "route": api
                },
                {
                    "match": [{"uri": {"prefix": "/mirror"}}],
                    "mirror": {"host": "127.0.0.1", "port": {"number": 9000}},
                    "route": api
                },
                {
                    "match": [{"uri": {"prefix": "/cors"}}],
                    "corsPolicy": {
                        "allowOrigins": [{"exact": "https://app.example.com"}],
                        "allowMethods": ["GET"]
                    },
                    "route": api
                },
                {
                    "match": [{"uri": {"prefix": "/refused"}, "method": {"unknown": "GET"}}],
                    "route": api
                }
            ],
            "tcp": [{
                "match": [{"port": first_port}, {"port": first_port + 1}],
                "route": [weighted("db-v1", 5432, 50), weighted("db-v2", 5432, 50)]
            }],
            "tls": [{
                "match": [{"port": first_port + 2, "sniHosts": [host]}],
                "route": [weighted("db", 5432, 100)]
            }]
        }),
    )
}

/// A public VirtualService with one `http[]` route on `path` of `host`.
fn http_virtual_service(namespace: &str, name: &str, host: &str, path: &str) -> K8sObject {
    object(
        "VirtualService",
        namespace,
        name,
        json!({
            "hosts": [host],
            "http": [{
                "match": [{"uri": {"prefix": path}}],
                "route": [weighted("api", 8080, 100)]
            }]
        }),
    )
}

/// A public VirtualService whose one `tcp[]` route listens on `port` in every
/// known namespace.
fn tcp_virtual_service(namespace: &str, name: &str, port: u16, destinations: Value) -> K8sObject {
    object(
        "VirtualService",
        namespace,
        name,
        json!({
            "hosts": ["db.example.com"],
            "tcp": [{"match": [{"port": port}], "route": destinations}]
        }),
    )
}

fn gateway_class() -> K8sObject {
    object(
        "GatewayClass",
        "",
        "ferrum",
        json!({"controllerName": FERRUM_GATEWAY_CONTROLLER_NAME}),
    )
}

/// A Gateway with one TCP listener on 9000 and one UDP listener on 9053.
fn l4_gateway(namespace: &str) -> K8sObject {
    object(
        "Gateway",
        namespace,
        "edge",
        json!({
            "gatewayClassName": "ferrum",
            "listeners": [
                {
                    "name": "tcp",
                    "port": 9000,
                    "protocol": "TCP",
                    "allowedRoutes": {"kinds": [{"kind": "TCPRoute"}]}
                },
                {
                    "name": "udp",
                    "port": 9053,
                    "protocol": "UDP",
                    "allowedRoutes": {"kinds": [{"kind": "UDPRoute"}]}
                }
            ]
        }),
    )
}

/// A TCPRoute or UDPRoute with two weighted backends on listener `section`. A
/// TCPRoute dials the first one directly; a UDPRoute balances over both, so
/// only a UDPRoute has an upstream.
fn l4_route(kind: &str, namespace: &str, name: &str, section: &str) -> K8sObject {
    object(
        kind,
        namespace,
        name,
        json!({
            "parentRefs": [{"name": "edge", "sectionName": section}],
            "rules": [{"backendRefs": [
                {"name": "backend-a", "port": 5353, "weight": 1},
                {"name": "backend-b", "port": 5353, "weight": 1}
            ]}]
        }),
    )
}

/// The configuration translated from `objects`, and why each refused object
/// was refused, keyed `Kind/namespace/name`.
fn translate(objects: &[K8sObject]) -> (GatewayConfig, HashMap<String, String>) {
    let options = K8sTranslationOptions::new(
        "team-a".to_string(),
        TrustDomain::new("cluster.local").expect("trust domain"),
    )
    .with_source_namespaces(vec![
        "team-a".to_string(),
        "team-b".to_string(),
        long_namespace(),
    ]);
    let (translation, skipped) =
        translate_k8s_objects_collecting_skips(objects, options).expect("translation converges");
    let refused = skipped
        .into_iter()
        .map(|(key, error)| {
            (
                format!("{}/{}/{}", key.kind, key.namespace, key.name),
                error.to_string(),
            )
        })
        .collect();
    (translation.config, refused)
}

fn proxy_ids(config: &GatewayConfig) -> BTreeSet<String> {
    config
        .proxies
        .iter()
        .map(|proxy| proxy.id.clone())
        .collect()
}

fn upstream_ids(config: &GatewayConfig) -> BTreeSet<String> {
    config
        .upstreams
        .iter()
        .map(|upstream| upstream.id.clone())
        .collect()
}

/// The prefix each route plugin config puts before the id of its proxy. A data
/// plane only accepts a carried plugin config whose id is exactly that.
fn plugin_id_prefixes(config: &GatewayConfig) -> BTreeSet<&str> {
    config
        .plugin_configs
        .iter()
        .map(|plugin| {
            let proxy_id = plugin.proxy_id.as_deref().expect("a route plugin config");
            plugin
                .id
                .strip_suffix(proxy_id)
                .unwrap_or_else(|| panic!("{:?} must end in its proxy id", plugin.id))
        })
        .collect()
}

fn assert_ids_accepted(config: &GatewayConfig) {
    assert_eq!(config.validate_resource_ids(), Ok(()));
    assert_eq!(config.validate_unique_resource_ids(), Ok(()));
}

#[test]
fn every_id_of_a_long_named_virtual_service_fits() {
    let namespace = long_namespace();
    let (config, refused) = translate(&[virtual_service_with_every_id(
        &namespace,
        &long_name("a"),
        "a.example.com",
        7000,
    )]);
    assert_eq!(refused, HashMap::new());

    // Every kind of id was generated.
    let proxies = proxy_ids(&config);
    let starting_with = |ids: &BTreeSet<String>, prefix: &str| {
        ids.iter().filter(|id| id.starts_with(prefix)).count()
    };
    assert_eq!(
        starting_with(&proxies, &format!("istio-vs-{namespace}-v")),
        5
    );
    assert_eq!(
        starting_with(&proxies, &format!("istio-vs-l4_tcp__{namespace}__v")),
        2
    );
    assert_eq!(
        starting_with(&proxies, &format!("istio-vs-l4_tls__{namespace}__v")),
        1
    );
    let upstreams = upstream_ids(&config);
    assert_eq!(
        starting_with(&upstreams, &format!("istio-vs-upstream-{namespace}-v")),
        1
    );
    assert_eq!(
        starting_with(
            &upstreams,
            &format!("istio-vs-l4-upstream-tcp__{namespace}__v")
        ),
        1
    );
    assert_eq!(
        plugin_id_prefixes(&config),
        BTreeSet::from(ROUTE_PLUGIN_ID_PREFIXES)
    );

    assert_ids_accepted(&config);
}

#[test]
fn long_names_that_differ_after_the_cut_keep_their_own_ids() {
    let namespace = long_namespace();
    let (config, refused) = translate(&[
        virtual_service_with_every_id(&namespace, &long_name("a"), "a.example.com", 7000),
        virtual_service_with_every_id(&namespace, &long_name("b"), "b.example.com", 7100),
    ]);
    assert_eq!(refused, HashMap::new());
    assert_ids_accepted(&config);

    let proxies = proxy_ids(&config);
    assert_eq!(proxies.len(), 16, "eight per VirtualService: {proxies:?}");
    assert_eq!(upstream_ids(&config).len(), 4);
    // Only the digest tells the HTTP proxies of both apart.
    let readable: BTreeSet<&str> = proxies
        .iter()
        .filter(|id| !id.starts_with("istio-vs-l4_"))
        .map(|id| id.rsplit_once("__").expect("a digest-bound id").0)
        .collect();
    assert_eq!(readable.len(), 1, "{readable:?}");
}

#[test]
fn short_names_keep_their_exact_ids() {
    let (config, refused) = translate(&[virtual_service_with_every_id(
        "team-a",
        "shop",
        "shop.example.com",
        7000,
    )]);
    assert_eq!(refused, HashMap::new());
    assert_eq!(
        proxy_ids(&config),
        BTreeSet::from(
            [
                "istio-vs-l4_tcp__team-a__shop__0-0",
                "istio-vs-l4_tcp__team-a__shop__0-1",
                "istio-vs-l4_tls__team-a__shop__0-0",
                "istio-vs-team-a-shop-0",
                "istio-vs-team-a-shop-1",
                "istio-vs-team-a-shop-2",
                "istio-vs-team-a-shop-3",
                "istio-vs-team-a-shop-4",
            ]
            .map(str::to_string)
        )
    );
    assert_eq!(
        upstream_ids(&config),
        BTreeSet::from(
            [
                "istio-vs-l4-upstream-tcp__team-a__shop__0__8af0070874223a5a",
                "istio-vs-upstream-team-a-shop-0",
            ]
            .map(str::to_string)
        )
    );
    assert_eq!(
        plugin_id_prefixes(&config),
        BTreeSet::from(ROUTE_PLUGIN_ID_PREFIXES)
    );
}

#[test]
fn an_id_changes_only_past_its_budget() {
    // An HTTP proxy id leaves room for the longest plugin id prefix.
    let http_budget = MAX_ID_LENGTH - "istio-vs-resp-xform-".len();
    for (prefix, suffix, budget) in [
        ("istio-vs-team-a-", "-0", http_budget),
        ("istio-vs-l4_tcp__team-a__", "__0-0", MAX_ID_LENGTH),
        ("istio-vs-upstream-team-a-", "-0", MAX_ID_LENGTH),
    ] {
        let ids = |name: &str| {
            let (config, refused) = translate(&[object(
                "VirtualService",
                "team-a",
                name,
                json!({
                    "hosts": ["app.example.com"],
                    "http": [{
                        "route": [weighted("api-v1", 8080, 50), weighted("api-v2", 8080, 50)]
                    }],
                    "tcp": [{"route": [weighted("db", 5432, 100)]}]
                }),
            )]);
            assert_eq!(refused, HashMap::new());
            assert_ids_accepted(&config);
            let mut ids = proxy_ids(&config);
            ids.extend(upstream_ids(&config));
            ids
        };

        let longest = "a".repeat(budget - prefix.len() - suffix.len());
        let plain = format!("{prefix}{longest}{suffix}");
        assert_eq!(plain.len(), budget);
        assert!(ids(&longest).contains(&plain), "{plain:?} fits as it is");

        let too_long = format!("{longest}a");
        let ids = ids(&too_long);
        assert!(!ids.contains(&format!("{prefix}{too_long}{suffix}")));
        let bounded: Vec<&str> = ids
            .iter()
            .filter(|id| id.starts_with(prefix))
            .map(String::as_str)
            .collect();
        assert_eq!(bounded.len(), 1, "{ids:?}");
        assert_eq!(bounded[0].len(), budget);
        let (readable, digest) = bounded[0].rsplit_once("__").expect("a digest-bound id");
        assert!(format!("{prefix}{too_long}{suffix}").starts_with(readable));
        assert_eq!(digest.len(), 16);
        assert!(digest.chars().all(|digit| digit.is_ascii_hexdigit()));
    }
}

#[test]
fn every_id_of_a_long_named_l4_route_fits() {
    let namespace = long_namespace();
    let (config, refused) = translate(&[
        gateway_class(),
        l4_gateway(&namespace),
        l4_route("TCPRoute", &namespace, &long_name("a"), "tcp"),
        l4_route("UDPRoute", &namespace, &long_name("a"), "udp"),
    ]);
    assert_eq!(refused, HashMap::new());

    let ports: BTreeSet<Option<u16>> = config.proxies.iter().map(|p| p.listen_port).collect();
    assert_eq!(ports, BTreeSet::from([Some(9000), Some(9053)]));
    let (proxies, upstreams) = (proxy_ids(&config), upstream_ids(&config));
    assert_eq!((proxies.len(), upstreams.len()), (2, 1));
    assert!(
        proxies
            .iter()
            .all(|id| id.starts_with(&format!("gwapi-l4-{namespace}-v"))),
        "{proxies:?}"
    );
    assert!(
        upstreams
            .iter()
            .all(|id| id.starts_with(&format!("gwapi-l4-upstream-{namespace}-v"))),
        "{upstreams:?}"
    );
    assert_ids_accepted(&config);
}

#[test]
fn short_named_l4_routes_of_two_kinds_keep_their_exact_ids() {
    let (config, refused) = translate(&[
        gateway_class(),
        l4_gateway("team-a"),
        l4_route("TCPRoute", "team-a", "dns", "tcp"),
        l4_route("UDPRoute", "team-a", "dns", "udp"),
    ]);
    assert_eq!(refused, HashMap::new());
    assert_eq!(
        proxy_ids(&config),
        BTreeSet::from(
            [
                "gwapi-l4-team-a-dns-tcproute-0",
                "gwapi-l4-team-a-dns-udproute-0",
            ]
            .map(str::to_string)
        )
    );
    assert_eq!(
        upstream_ids(&config),
        BTreeSet::from(["gwapi-l4-upstream-team-a-dns-udproute-0".to_string()])
    );
    assert_ids_accepted(&config);
}

/// Kubernetes admits no name with a space, so this name stands in for a
/// translator that generates an id no data plane accepts.
#[test]
fn an_invalid_generated_id_refuses_only_the_object_that_owns_it() {
    const BAD: &str = "bad name";
    let mut cors = http_virtual_service("team-a", BAD, "bad.example.com", "/");
    cors.spec["http"][0]["corsPolicy"] = json!({
        "allowOrigins": [{"exact": "https://app.example.com"}],
        "allowMethods": ["GET"]
    });
    let split = json!([weighted("db-v1", 5432, 50), weighted("db-v2", 5432, 50)]);

    for (bad, reason) in [
        (
            tcp_virtual_service("team-a", BAD, 7000, json!([weighted("db", 5432, 100)])),
            "the routes derived from this VirtualService are not valid: \
             ID \"istio-vs-l4_tcp__team-a__bad name__0-0\" is invalid",
        ),
        (
            tcp_virtual_service("team-a", BAD, 7000, split),
            "the routes derived from this VirtualService are not valid: \
             ID \"istio-vs-l4_tcp__team-a__bad name__0-0\" is invalid",
        ),
        (
            cors,
            "the routes derived from this VirtualService are not valid: \
             ID \"istio-vs-team-a-bad name-0\" is invalid",
        ),
        (
            l4_route("TCPRoute", "team-a", BAD, "tcp"),
            "Proxy ID: ID \"gwapi-l4-team-a-bad name-tcproute-0\" is invalid",
        ),
        (
            l4_route("UDPRoute", "team-a", BAD, "udp"),
            "an upstream generated from this route has an invalid id",
        ),
    ] {
        let owner = format!("{}/team-a/{BAD}", bad.kind);
        let (config, refused) = translate(&[
            gateway_class(),
            l4_gateway("team-a"),
            bad,
            http_virtual_service("team-a", "api", "api.example.com", "/"),
            http_virtual_service("team-b", "api", "api.example.com", "/"),
        ]);
        assert_eq!(
            refused.keys().collect::<Vec<_>>(),
            vec![&owner],
            "only the owner is refused: {refused:?}"
        );
        assert!(
            refused[&owner].contains(reason),
            "{owner}: {}",
            refused[&owner]
        );
        assert_eq!(
            proxy_ids(&config),
            BTreeSet::from(["istio-vs-team-a-api-0", "istio-vs-team-b-api-0"].map(str::to_string))
        );
        assert_ids_accepted(&config);
    }
}

/// The controller's publication step, starting from an empty configuration.
struct Controller {
    gate: CpPublicationGate,
    live: ArcSwap<GatewayConfig>,
    overlay_slot: K8sOverlaySlot,
    broadcasts: NamespaceBroadcasts,
    dp_registry: DpNodeRegistry,
    cp_scope: CpScope,
    mesh_tx: broadcast::Sender<MeshConfigBroadcast>,
    mesh_registry: MeshNodeRegistry,
    managed: BTreeSet<String>,
}

impl Controller {
    fn new() -> Self {
        let namespaces = ["team-a".to_string(), "team-b".to_string()];
        Self {
            gate: CpPublicationGate::new(),
            live: ArcSwap::from_pointee(GatewayConfig::default()),
            overlay_slot: empty_k8s_overlay_slot(),
            broadcasts: NamespaceBroadcasts::new(64),
            dp_registry: DpNodeRegistry::new(),
            cp_scope: CpScope::Set(HashSet::from(namespaces.clone())),
            mesh_tx: broadcast::channel(64).0,
            mesh_registry: MeshNodeRegistry::new(),
            managed: BTreeSet::from(namespaces),
        }
    }

    /// Translate and publish `objects`; returns the objects it refused.
    fn reconcile(&self, objects: &[K8sObject]) -> HashMap<String, String> {
        let (translation, refused) = translate(objects);
        let published = publish_k8s_reconcile(
            &self.gate,
            &self.live,
            &self.overlay_slot,
            &translation,
            &self.managed,
            "team-a",
            &self.broadcasts,
            &self.dp_registry,
            &self.cp_scope,
            &self.mesh_tx,
            &self.mesh_registry,
            None,
            None,
        );
        assert!(
            published.is_some(),
            "the reconcile changes the configuration"
        );
        refused
    }

    fn live(&self) -> Arc<GatewayConfig> {
        self.live.load_full()
    }

    /// The path the `api` VirtualService of `namespace` serves.
    fn api_path(&self, namespace: &str) -> Option<String> {
        let id = format!("istio-vs-{namespace}-api-0");
        let live = self.live();
        let proxy = live.proxies.iter().find(|proxy| proxy.id == id)?;
        proxy.listen_path.clone()
    }

    /// The namespaces with a listener on `port`.
    fn namespaces_on_port(&self, port: u16) -> BTreeSet<String> {
        self.live()
            .proxies
            .iter()
            .filter(|proxy| proxy.listen_port == Some(port))
            .map(|proxy| proxy.namespace.clone())
            .collect()
    }
}

#[test]
fn a_long_named_route_is_published_like_any_other() {
    let controller = Controller::new();
    let api = |path: &str| {
        ["team-a", "team-b"]
            .map(|namespace| http_virtual_service(namespace, "api", "api.example.com", path))
            .to_vec()
    };
    assert_eq!(controller.reconcile(&api("/v1")), HashMap::new());
    for namespace in ["team-a", "team-b"] {
        assert_eq!(controller.api_path(namespace).as_deref(), Some("/v1"));
    }

    // The long-named route is copied into both namespaces.
    let split = json!([weighted("db-v1", 5432, 50), weighted("db-v2", 5432, 50)]);
    let mut objects = api("/v2");
    objects.push(tcp_virtual_service(
        "team-a",
        &long_name("a"),
        7000,
        split.clone(),
    ));
    assert_eq!(controller.reconcile(&objects), HashMap::new());
    for namespace in ["team-a", "team-b"] {
        assert_eq!(controller.api_path(namespace).as_deref(), Some("/v2"));
    }
    let both = BTreeSet::from(["team-a".to_string(), "team-b".to_string()]);
    assert_eq!(controller.namespaces_on_port(7000), both);
    assert_ids_accepted(&controller.live());

    // An object whose ids are invalid is refused alone.
    let mut objects = api("/v3");
    objects.push(tcp_virtual_service("team-a", "bad name", 7000, split));
    let refused = controller.reconcile(&objects);
    assert_eq!(
        refused.keys().collect::<Vec<_>>(),
        vec!["VirtualService/team-a/bad name"]
    );
    for namespace in ["team-a", "team-b"] {
        assert_eq!(controller.api_path(namespace).as_deref(), Some("/v3"));
    }
    // The previous VirtualService is gone, and its listeners with it.
    assert_eq!(controller.namespaces_on_port(7000), BTreeSet::new());
    assert_ids_accepted(&controller.live());
}
