//! A namespace held on its last accepted Kubernetes resources follows the
//! current `ReferenceGrant`s.
//!
//! The publication gate keeps the last accepted resources of a namespace whose
//! new view a data plane would refuse (issue #8052). Those resources can hold
//! references into other namespaces, and each of them needs a grant for as long
//! as it is served. These tests translate real objects, publish them, and then
//! publish a second translation that a database-authored proxy collides with,
//! so the namespace is held while the grant is withdrawn or kept.

use std::cell::Cell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use arc_swap::ArcSwap;
use base64::Engine as _;
use ferrum_edge::_test_support::{
    CpPublicationGate, K8sOverlaySlot, empty_k8s_overlay_slot, publish_k8s_reconcile,
};
use ferrum_edge::config::types::{
    BackendScheme, GatewayConfig, MAX_PLUGIN_CONFIG_SIZE, PluginConfig, Proxy,
};
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects_collecting_skips,
};
use ferrum_edge::grpc::cp_server::{CpScope, DpNodeRegistry, NamespaceBroadcasts};
use ferrum_edge::grpc::mesh_registry::MeshNodeRegistry;
use ferrum_edge::grpc::mesh_server::MeshConfigBroadcast;
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::plugins::mesh_route_dispatch::MeshRouteDispatch;
use ferrum_edge::plugins::{Plugin, PluginResult, RequestContext};
use ferrum_edge::udp_amplification::DEFAULT_UDP_AMPLIFICATION_FACTOR;
use serde_json::{Value, json};
use tokio::sync::broadcast;

const CONFLICT_ROUTE: &str = "istio-vs-ferrum-conflict-0";
const MARKER_ROUTE: &str = "istio-vs-team-b-marker-0";
pub(super) const NO_BACKEND: (&str, u16) = ("ferrum-zero-weight.invalid.", 65535);
const GATEWAY_GROUP: &str = "gateway.networking.k8s.io";

fn proxy(id: &str, namespace: &str, host: &str, listen_path: &str) -> Proxy {
    serde_json::from_value(json!({
        "id": id,
        "namespace": namespace,
        "hosts": [host],
        "listen_path": listen_path,
        "backend_scheme": "http",
        "backend_host": format!("{id}.backend"),
        "backend_port": 8080,
    }))
    .expect("proxy fixture")
}

pub(super) fn object(kind: &str, namespace: &str, name: &str, spec: Value) -> K8sObject {
    let api_version = match kind {
        "Namespace" | "Secret" | "Service" => "v1",
        "ReferenceGrant" => "gateway.networking.k8s.io/v1beta1",
        "TCPRoute" | "TLSRoute" | "UDPRoute" => "gateway.networking.k8s.io/v1alpha2",
        "UDPResponseAmplificationPolicy" => "gateway.ferrum.io/v1alpha1",
        "VirtualService" => "networking.istio.io/v1",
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
            creation_timestamp: None,
            deletion_timestamp: None,
        },
        spec,
        status: Value::Object(serde_json::Map::new()),
    }
}

pub(super) fn gateway(listeners: Value) -> K8sObject {
    object(
        "Gateway",
        "ferrum",
        "edge",
        json!({"gatewayClassName": "ferrum", "listeners": listeners}),
    )
}

fn http_gateway() -> K8sObject {
    gateway(json!([{
        "name": "http",
        "port": 8080,
        "protocol": "HTTP",
        "allowedRoutes": {"namespaces": {"from": "All"}}
    }]))
}

/// An HTTPRoute on the `edge` Gateway of `ferrum` for `web.example.com`.
pub(super) fn http_route(namespace: &str, name: &str, rules: Value) -> K8sObject {
    object(
        "HTTPRoute",
        namespace,
        name,
        json!({
            "parentRefs": [{"name": "edge", "namespace": "ferrum"}],
            "hostnames": ["web.example.com"],
            "rules": rules
        }),
    )
}

/// Matches `path`, and `x-variant: <variant>` when one is given.
pub(super) fn route_match(path: &str, variant: Option<&str>) -> Value {
    let mut entry = json!({"path": {"type": "PathPrefix", "value": path}});
    if let Some(variant) = variant {
        entry["headers"] = json!([{"name": "x-variant", "value": variant}]);
    }
    entry
}

pub(super) fn local_backend() -> Value {
    json!({"name": "local", "port": 8080})
}

/// A backendRef to a Service in `team-b`.
fn team_b_backend(name: &str) -> Value {
    json!({"name": name, "namespace": "team-b", "port": 8080})
}

fn grant(name: &str, namespace: &str, from: (&str, &str, &str), to: Value) -> K8sObject {
    let (group, kind, from_namespace) = from;
    object(
        "ReferenceGrant",
        namespace,
        name,
        json!({
            "from": [{"group": group, "kind": kind, "namespace": from_namespace}],
            "to": [to]
        }),
    )
}

/// Lets routes of `kind` in `from_namespace` use every Service of `team-b`.
fn team_b_services_grant(kind: &str, from_namespace: &str) -> K8sObject {
    grant(
        &format!("from-{from_namespace}"),
        "team-b",
        (GATEWAY_GROUP, kind, from_namespace),
        json!({"group": "", "kind": "Service"}),
    )
}

fn options() -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        "ferrum".to_string(),
        TrustDomain::new("cluster.local").expect("trust domain"),
    )
    .with_source_namespaces(Vec::new())
}

fn translate_with(objects: &[K8sObject], options: K8sTranslationOptions) -> GatewayConfig {
    let mut snapshot = vec![object(
        "GatewayClass",
        "",
        "ferrum",
        json!({"controllerName": "ferrum.io/gateway-controller"}),
    )];
    snapshot.extend_from_slice(objects);
    let (translation, _) =
        translate_k8s_objects_collecting_skips(&snapshot, options).expect("translation runs");
    translation.config
}

pub(super) struct Harness {
    options: K8sTranslationOptions,
    gate: CpPublicationGate,
    config_arc: Arc<ArcSwap<GatewayConfig>>,
    overlay_slot: K8sOverlaySlot,
    broadcasts: Arc<NamespaceBroadcasts>,
    dp_registry: Arc<DpNodeRegistry>,
    cp_scope: CpScope,
    mesh_tx: broadcast::Sender<MeshConfigBroadcast>,
    mesh_registry: Arc<MeshNodeRegistry>,
    managed: BTreeSet<String>,
    publications: Cell<u32>,
}

impl Harness {
    pub(super) fn new() -> Self {
        Self::with_options(options())
    }

    /// Starts from a database-authored proxy on `api.example.com/api` in
    /// `ferrum`.
    fn with_options(options: K8sTranslationOptions) -> Self {
        let mut active = GatewayConfig {
            proxies: vec![proxy("db-api", "ferrum", "api.example.com", "/api")],
            ..GatewayConfig::default()
        };
        active.normalize_fields();
        let namespaces = ["ferrum".to_string(), "team-b".to_string()];
        let (mesh_tx, _) = broadcast::channel(64);
        Self {
            options,
            gate: CpPublicationGate::new(),
            config_arc: Arc::new(ArcSwap::from_pointee(active)),
            overlay_slot: empty_k8s_overlay_slot(),
            broadcasts: Arc::new(NamespaceBroadcasts::new(64)),
            dp_registry: Arc::new(DpNodeRegistry::new()),
            cp_scope: CpScope::Set(HashSet::from(namespaces.clone())),
            mesh_tx,
            mesh_registry: Arc::new(MeshNodeRegistry::new()),
            managed: BTreeSet::from(namespaces),
            publications: Cell::new(0),
        }
    }

    /// Publish `translation` and require that it went live. A route in `team-b`
    /// that changes with every publication shows it did.
    fn publish(&self, mut translation: GatewayConfig) {
        self.publications.set(self.publications.get() + 1);
        let marker = format!("/publication-{}", self.publications.get());
        translation
            .proxies
            .push(proxy(MARKER_ROUTE, "team-b", "marker.example.com", &marker));
        let _ = publish_k8s_reconcile(
            &self.gate,
            self.config_arc.as_ref(),
            &self.overlay_slot,
            &translation,
            &self.managed,
            "ferrum",
            self.broadcasts.as_ref(),
            self.dp_registry.as_ref(),
            &self.cp_scope,
            &self.mesh_tx,
            self.mesh_registry.as_ref(),
            None,
            None,
        );
        let live = self.live();
        let live_marker = live
            .proxies
            .iter()
            .find(|proxy| proxy.id == MARKER_ROUTE)
            .and_then(|proxy| proxy.listen_path.as_deref());
        assert_eq!(
            live_marker,
            Some(marker.as_str()),
            "the translation must be published"
        );
    }

    /// Publish `objects` as they are.
    pub(super) fn serve(&self, objects: &[K8sObject]) {
        self.publish(translate_with(objects, self.options.clone()));
    }

    /// Publish `objects` beside a route in `ferrum` that collides with the
    /// database proxy, so `ferrum` is held on its last accepted resources.
    pub(super) fn hold(&self, objects: &[K8sObject]) {
        let mut translation = translate_with(objects, self.options.clone());
        translation
            .proxies
            .push(proxy(CONFLICT_ROUTE, "ferrum", "api.example.com", "/api"));
        self.publish(translation);
        assert!(
            self.live()
                .proxies
                .iter()
                .all(|proxy| proxy.id != CONFLICT_ROUTE),
            "`ferrum` must be held"
        );
    }

    pub(super) fn live(&self) -> Arc<GatewayConfig> {
        self.config_arc.load_full()
    }

    pub(super) fn route_proxy(&self, listen_path: &str) -> Proxy {
        let live = self.live();
        let mut proxies = live
            .proxies
            .iter()
            .filter(|proxy| {
                proxy.namespace == "ferrum" && proxy.listen_path.as_deref() == Some(listen_path)
            })
            .cloned();
        let proxy = proxies
            .next()
            .unwrap_or_else(|| panic!("no proxy on {listen_path}"));
        assert!(proxies.next().is_none(), "one proxy on {listen_path}");
        proxy
    }

    pub(super) fn stream_proxy(&self, port: u16) -> Proxy {
        self.live()
            .proxies
            .iter()
            .find(|proxy| proxy.namespace == "ferrum" && proxy.listen_port == Some(port))
            .cloned()
            .unwrap_or_else(|| panic!("no proxy on port {port}"))
    }

    pub(super) fn dispatch_plugin(&self, proxy: &Proxy) -> Option<PluginConfig> {
        self.live()
            .plugin_configs
            .iter()
            .find(|plugin| {
                plugin.plugin_name == "mesh_route_dispatch"
                    && plugin.namespace == proxy.namespace
                    && plugin.proxy_id.as_deref() == Some(proxy.id.as_str())
            })
            .cloned()
    }

    fn upstream_targets(&self, id: &str) -> Vec<(String, u16, u32)> {
        let live = self.live();
        let upstream = live
            .upstreams
            .iter()
            .find(|upstream| upstream.namespace == "ferrum" && upstream.id == id)
            .unwrap_or_else(|| panic!("no upstream {id}"));
        let mut targets: Vec<_> = upstream
            .targets
            .iter()
            .map(|target| (target.host.clone(), target.port, target.weight))
            .collect();
        targets.sort();
        targets
    }

    /// Where a request on `listen_path` with these headers goes, decided by the
    /// proxy's published dispatch plugin.
    pub(super) async fn answer(&self, listen_path: &str, variant: Option<&str>) -> Answer {
        self.answer_for(&self.route_proxy(listen_path), "x-variant", variant)
            .await
    }

    async fn answer_for(&self, proxy: &Proxy, header: &str, value: Option<&str>) -> Answer {
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            proxy.listen_path.clone().unwrap_or_else(|| "/".to_string()),
        );
        let mut headers: HashMap<String, String> = value
            .map(|value| (header.to_string(), value.to_string()))
            .into_iter()
            .collect();
        if let Some(plugin) = self.dispatch_plugin(proxy) {
            assert!(
                proxy
                    .plugins
                    .iter()
                    .any(|association| association.plugin_config_id == plugin.id),
                "the dispatch plugin must run on its proxy"
            );
            let dispatch = MeshRouteDispatch::new(&plugin.config).expect("dispatch plugin");
            match dispatch.before_proxy(&mut ctx, &mut headers).await {
                PluginResult::Continue => {}
                PluginResult::Reject {
                    status_code, body, ..
                } => return Answer::Status(status_code, body),
                other => panic!("unexpected result {other:?}"),
            }
        }
        if let Some(host) = ctx.route_override_backend_host.clone() {
            return Answer::Backend(host, ctx.route_override_backend_port.unwrap_or_default());
        }
        let upstream = ctx
            .route_override_upstream_id
            .clone()
            .or_else(|| proxy.upstream_id.clone());
        match upstream {
            Some(id) => Answer::Upstream(self.upstream_targets(&id)),
            None => Answer::Backend(proxy.backend_host.clone(), proxy.backend_port),
        }
    }
}

#[derive(Debug, PartialEq)]
pub(super) enum Answer {
    Backend(String, u16),
    Upstream(Vec<(String, u16, u32)>),
    Status(u16, String),
}

pub(super) fn service_host(name: &str, namespace: &str) -> String {
    format!("{name}.{namespace}.svc.cluster.local")
}

pub(super) fn team_b(name: &str) -> Answer {
    Answer::Backend(service_host(name, "team-b"), 8080)
}

pub(super) fn local() -> Answer {
    Answer::Backend(service_host("local", "ferrum"), 8080)
}

/// The answer translation gives a rule whose backendRef has no grant.
fn not_permitted() -> Answer {
    Answer::Status(
        500,
        json!({"error": "Gateway API backendRef is not permitted by ReferenceGrant"}).to_string(),
    )
}

#[tokio::test]
async fn a_held_route_keeps_its_granted_backend() {
    let harness = Harness::new();
    let objects = [
        http_gateway(),
        http_route(
            "ferrum",
            "web",
            json!([{"matches": [route_match("/web", None)], "backendRefs": [team_b_backend("api")]}]),
        ),
        team_b_services_grant("HTTPRoute", "ferrum"),
    ];
    harness.serve(&objects);
    assert_eq!(harness.answer("/web", None).await, team_b("api"));
    for _ in 0..2 {
        harness.hold(&objects);
        assert_eq!(harness.answer("/web", None).await, team_b("api"));
    }
}

#[tokio::test]
async fn a_held_route_loses_its_default_backend_with_the_grant() {
    let harness = Harness::new();
    let route = http_route(
        "ferrum",
        "web",
        json!([
            {"matches": [route_match("/web", None)], "backendRefs": [team_b_backend("api")]},
            {"matches": [route_match("/own", None)], "backendRefs": [local_backend()]}
        ]),
    );
    let granted = [
        http_gateway(),
        route.clone(),
        team_b_services_grant("HTTPRoute", "ferrum"),
    ];
    harness.serve(&granted);
    assert_eq!(harness.answer("/web", None).await, team_b("api"));

    let revoked = [http_gateway(), route];
    harness.hold(&revoked);
    assert_eq!(harness.answer("/web", None).await, not_permitted());
    let proxy = harness.route_proxy("/web");
    assert_eq!(
        (proxy.backend_host.as_str(), proxy.backend_port),
        NO_BACKEND
    );
    assert_eq!(
        harness.answer("/own", None).await,
        local(),
        "a backend in the route's own namespace needs no grant"
    );

    // Held again, with and without the grant: the backend does not come back
    // while the namespace keeps the resources it was withdrawn from.
    harness.hold(&revoked);
    assert_eq!(harness.answer("/web", None).await, not_permitted());
    harness.hold(&granted);
    assert_eq!(harness.answer("/web", None).await, not_permitted());

    // The next accepted translation serves it again.
    harness.serve(&granted);
    assert_eq!(harness.answer("/web", None).await, team_b("api"));
}

#[tokio::test]
async fn a_held_route_loses_only_the_rule_whose_grant_is_gone() {
    let harness = Harness::new();
    let route = http_route(
        "ferrum",
        "web",
        json!([
            {"matches": [route_match("/web", Some("a"))], "backendRefs": [team_b_backend("api")]},
            {"matches": [route_match("/web", Some("b"))], "backendRefs": [team_b_backend("other")]}
        ]),
    );
    harness.serve(&[
        http_gateway(),
        route.clone(),
        team_b_services_grant("HTTPRoute", "ferrum"),
    ]);
    assert_eq!(harness.answer("/web", Some("a")).await, team_b("api"));
    assert_eq!(harness.answer("/web", Some("b")).await, team_b("other"));

    // The grant now names one of the two Services.
    let narrowed = grant(
        "from-ferrum",
        "team-b",
        (GATEWAY_GROUP, "HTTPRoute", "ferrum"),
        json!({"group": "", "kind": "Service", "name": "other"}),
    );
    harness.hold(&[http_gateway(), route, narrowed]);
    assert_eq!(harness.answer("/web", Some("a")).await, not_permitted());
    assert_eq!(harness.answer("/web", Some("b")).await, team_b("other"));
    assert!(
        matches!(harness.answer("/web", None).await, Answer::Status(404, _)),
        "a request no rule matches keeps its 404"
    );
}

#[tokio::test]
async fn a_held_split_loses_only_the_share_whose_grant_is_gone() {
    let harness = Harness::new();
    let route = http_route(
        "ferrum",
        "web",
        json!([{
            "matches": [route_match("/web", None)],
            "backendRefs": [
                {"name": "local", "port": 8080, "weight": 3},
                {"name": "api", "namespace": "team-b", "port": 8080, "weight": 1}
            ]
        }]),
    );
    harness.serve(&[
        http_gateway(),
        route.clone(),
        team_b_services_grant("HTTPRoute", "ferrum"),
    ]);
    assert_eq!(
        harness.answer("/web", None).await,
        Answer::Upstream(vec![
            (service_host("api", "team-b"), 8080, 1),
            (service_host("local", "ferrum"), 8080, 3),
        ])
    );

    harness.hold(&[http_gateway(), route]);
    assert_eq!(
        harness.answer("/web", None).await,
        Answer::Upstream(vec![
            (NO_BACKEND.0.to_string(), NO_BACKEND.1, 1),
            (service_host("local", "ferrum"), 8080, 3),
        ]),
        "the share fails instead of moving to the other backend"
    );
}

#[tokio::test]
async fn a_held_split_with_no_backend_left_refuses_its_requests() {
    let harness = Harness::new();
    let backends = json!([team_b_backend("api"), team_b_backend("other")]);
    let route = http_route(
        "ferrum",
        "web",
        json!([
            {"matches": [route_match("/web", None)], "backendRefs": backends},
            {"matches": [route_match("/variant", Some("a"))], "backendRefs": backends}
        ]),
    );
    harness.serve(&[
        http_gateway(),
        route.clone(),
        team_b_services_grant("HTTPRoute", "ferrum"),
    ]);
    let both = || {
        Answer::Upstream(vec![
            (service_host("api", "team-b"), 8080, 1),
            (service_host("other", "team-b"), 8080, 1),
        ])
    };
    assert_eq!(harness.answer("/web", None).await, both());
    assert_eq!(harness.answer("/variant", Some("a")).await, both());

    harness.hold(&[http_gateway(), route]);
    assert_eq!(harness.answer("/web", None).await, not_permitted());
    assert_eq!(harness.answer("/variant", Some("a")).await, not_permitted());
    for upstream in &harness.live().upstreams {
        assert!(
            upstream
                .targets
                .iter()
                .all(|target| target.host == NO_BACKEND.0),
            "{:?} still names a revoked backend",
            upstream.id
        );
    }
}

/// Routes of one kind on one listener share a proxy, so a grant has to follow
/// the route that contributed each rule and the default backend.
#[tokio::test]
async fn routes_sharing_a_proxy_are_checked_against_their_own_grants() {
    // `first` owns the proxy id; `second` merges into it.
    for (first_variant, second_variant) in [(Some("a"), None), (None, Some("a"))] {
        let harness = Harness::new();
        let routes = [
            http_gateway(),
            http_route(
                "ferrum",
                "first",
                json!([{"matches": [route_match("/m", first_variant)], "backendRefs": [team_b_backend("api")]}]),
            ),
            http_route(
                "team-c",
                "second",
                json!([{"matches": [route_match("/m", second_variant)], "backendRefs": [team_b_backend("api")]}]),
            ),
        ];
        let first_grant = team_b_services_grant("HTTPRoute", "ferrum");
        let second_grant = team_b_services_grant("HTTPRoute", "team-c");
        let with = |grants: &[&K8sObject]| {
            let mut objects = routes.to_vec();
            objects.extend(grants.iter().copied().cloned());
            objects
        };

        harness.serve(&with(&[&first_grant, &second_grant]));
        assert_eq!(harness.answer("/m", first_variant).await, team_b("api"));
        assert_eq!(harness.answer("/m", second_variant).await, team_b("api"));

        harness.hold(&with(&[&first_grant]));
        assert_eq!(harness.answer("/m", first_variant).await, team_b("api"));
        assert_eq!(harness.answer("/m", second_variant).await, not_permitted());

        harness.hold(&with(&[]));
        assert_eq!(harness.answer("/m", first_variant).await, not_permitted());
        assert_eq!(harness.answer("/m", second_variant).await, not_permitted());
    }
}

/// The edits add to the dispatch configuration. One that no longer fits the
/// plugin size limit would make a data plane refuse the held namespace, so the
/// whole proxy refuses its requests instead.
#[tokio::test]
async fn a_dispatch_configuration_that_outgrows_the_limit_refuses_every_request() {
    const RULES: usize = 16;
    const MATCHES: usize = 64;
    let route = |padding: usize| {
        let padding = "a".repeat(padding);
        let rules: Vec<Value> = (0..RULES)
            .map(|rule| {
                let matches: Vec<Value> = (0..MATCHES)
                    .map(|entry| {
                        json!({
                            "path": {"type": "PathPrefix", "value": "/big"},
                            "headers": [{"name": format!("x-big-{rule}-{entry}"), "value": padding}]
                        })
                    })
                    .collect();
                json!({"matches": matches, "backendRefs": [team_b_backend("api")]})
            })
            .collect();
        http_route("ferrum", "big", Value::Array(rules))
    };
    let dispatch_size = |harness: &Harness| {
        let plugin = harness
            .dispatch_plugin(&harness.route_proxy("/big"))
            .expect("dispatch plugin");
        serde_json::to_string(&plugin.config).expect("json").len()
    };

    // Pad the rules so the accepted configuration fits by less than the
    // refusals add.
    let probe = Harness::new();
    let grant = team_b_services_grant("HTTPRoute", "ferrum");
    probe.serve(&[http_gateway(), route(1), grant.clone()]);
    let padding = (1_000_000 - dispatch_size(&probe)) / (RULES * MATCHES);

    let harness = Harness::new();
    let route = route(padding);
    harness.serve(&[http_gateway(), route.clone(), grant]);
    let accepted = dispatch_size(&harness);
    assert!(
        (990_000..=MAX_PLUGIN_CONFIG_SIZE).contains(&accepted),
        "fixture size {accepted}"
    );
    let value = "a".repeat(padding);
    let proxy = harness.route_proxy("/big");
    assert_eq!(
        harness.answer_for(&proxy, "x-big-3-7", Some(&value)).await,
        team_b("api")
    );

    harness.hold(&[http_gateway(), route]);
    assert!(dispatch_size(&harness) <= MAX_PLUGIN_CONFIG_SIZE);
    let proxy = harness.route_proxy("/big");
    assert_eq!(
        harness.answer_for(&proxy, "x-big-3-7", Some(&value)).await,
        not_permitted()
    );
}

/// A data plane that would refuse the held namespace with the withdrawals gets
/// its last accepted resources as they are, and the other namespaces still
/// publish.
#[tokio::test]
async fn a_withdrawal_a_data_plane_would_refuse_holds_back_no_other_namespace() {
    let harness = Harness::new();
    let route = http_route(
        "ferrum",
        "web",
        json!([{"matches": [route_match("/web", None)], "backendRefs": [team_b_backend("api")]}]),
    );
    let mut granted = translate_with(
        &[
            http_gateway(),
            route.clone(),
            team_b_services_grant("HTTPRoute", "ferrum"),
        ],
        options(),
    );
    // Another plugin has the id of the one the withdrawal adds to the proxy.
    let proxy = granted
        .proxies
        .iter_mut()
        .find(|proxy| proxy.listen_path.as_deref() == Some("/web"))
        .expect("route proxy");
    let plugin_id = format!("istio-vs-mrd-{}", proxy.id);
    proxy.plugins.push(
        serde_json::from_value(json!({"plugin_config_id": plugin_id})).expect("plugin association"),
    );
    let plugin: PluginConfig = serde_json::from_value(json!({
        "id": plugin_id,
        "namespace": "ferrum",
        "plugin_name": "cors",
        "config": {"allowed_origins": ["https://app.example.com"]},
        "scope": "proxy",
        "proxy_id": proxy.id,
        "enabled": true,
    }))
    .expect("plugin fixture");
    granted.plugin_configs.push(plugin);
    harness.publish(granted);
    assert_eq!(harness.answer("/web", None).await, team_b("api"));

    let revoked = [http_gateway(), route];
    for _ in 0..2 {
        harness.hold(&revoked);
        assert_eq!(harness.answer("/web", None).await, team_b("api"));
    }
    harness.serve(&revoked);
    assert_eq!(harness.answer("/web", None).await, not_permitted());
}

#[test]
fn held_stream_routes_stop_dialing_a_revoked_backend() {
    let harness = Harness::new();
    let gateway = gateway(json!([
        {
            "name": "db",
            "port": 15432,
            "protocol": "TCP",
            "allowedRoutes": {"kinds": [{"kind": "TCPRoute"}]}
        },
        {
            "name": "dns",
            "port": 15353,
            "protocol": "UDP",
            "allowedRoutes": {"kinds": [{"kind": "UDPRoute"}]}
        }
    ]));
    let route = |kind: &str, section: &str| {
        object(
            kind,
            "ferrum",
            section,
            json!({
                "parentRefs": [{"name": "edge", "sectionName": section}],
                "rules": [{"backendRefs": [team_b_backend(section)]}]
            }),
        )
    };
    let routes = [gateway, route("TCPRoute", "db"), route("UDPRoute", "dns")];
    let tcp_grant = grant(
        "tcp",
        "team-b",
        (GATEWAY_GROUP, "TCPRoute", "ferrum"),
        json!({"group": "", "kind": "Service"}),
    );
    let udp_grant = grant(
        "udp",
        "team-b",
        (GATEWAY_GROUP, "UDPRoute", "ferrum"),
        json!({"group": "", "kind": "Service"}),
    );
    let destination = |port: u16| -> Vec<(String, u16)> {
        let proxy = harness.stream_proxy(port);
        match proxy.upstream_id.as_deref() {
            Some(id) => harness
                .upstream_targets(id)
                .into_iter()
                .map(|(host, port, _)| (host, port))
                .collect(),
            None => vec![(proxy.backend_host.clone(), proxy.backend_port)],
        }
    };
    let team_b = |name: &str| vec![(service_host(name, "team-b"), 8080)];
    let none = vec![(NO_BACKEND.0.to_string(), NO_BACKEND.1)];

    let mut objects = routes.to_vec();
    objects.extend([tcp_grant.clone(), udp_grant]);
    harness.serve(&objects);
    assert_eq!(destination(15432), team_b("db"));
    assert_eq!(destination(15353), team_b("dns"));

    let mut objects = routes.to_vec();
    objects.push(tcp_grant);
    harness.hold(&objects);
    assert_eq!(destination(15432), team_b("db"));
    assert_eq!(destination(15353), none);

    harness.hold(&routes);
    assert_eq!(destination(15432), none);
    assert_eq!(destination(15353), none);
    for port in [15432, 15353] {
        assert!(
            harness
                .dispatch_plugin(&harness.stream_proxy(port))
                .is_none(),
            "an HTTP plugin does not belong on a stream proxy"
        );
    }
}

/// A mesh-bound VirtualService needs the grant on its Gateway leg too, which
/// dials the destination by name.
#[tokio::test]
async fn a_held_virtual_service_stops_dialing_a_revoked_destination() {
    let harness = Harness::with_options(
        options()
            .with_pod_discovery_enabled(true)
            .with_mesh_overlay_authority(true),
    );
    let service = |name: &str, namespace: &str| {
        object(
            "Service",
            namespace,
            name,
            json!({
                "selector": {"app": name},
                "ports": [{"name": "http", "port": 8080, "targetPort": 8080}]
            }),
        )
    };
    let objects = [
        service("reviews", "ferrum"),
        service("ratings", "team-b"),
        object(
            "VirtualService",
            "ferrum",
            "direct",
            json!({
                "gateways": ["mesh", "ferrum/edge"],
                "hosts": ["reviews.ferrum.svc.cluster.local"],
                "http": [{"route": [{"destination": {
                    "host": "Ratings.team-b.svc.cluster.local",
                    "port": {"number": 8080}
                }}]}]
            }),
        ),
    ];
    let virtual_service_grant = grant(
        "from-ferrum",
        "team-b",
        ("networking.istio.io", "VirtualService", "ferrum"),
        json!({"group": "", "kind": "Service", "name": "ratings"}),
    );
    let mut granted = objects.to_vec();
    granted.push(virtual_service_grant);
    let direct = || {
        harness
            .live()
            .proxies
            .iter()
            .find(|proxy| proxy.id.starts_with("istio-vs-ferrum-") && proxy.id.contains("direct"))
            .cloned()
            .expect("VirtualService route proxy")
    };
    let mesh_targets = || {
        harness
            .live()
            .mesh
            .as_ref()
            .and_then(|mesh| {
                mesh.virtual_service_http_routes
                    .iter()
                    .find(|binding| binding.name == "direct")
                    .map(|binding| binding.authorized_cross_namespace_targets.len())
            })
            .expect("mesh binding")
    };

    harness.serve(&granted);
    harness.hold(&granted);
    assert_eq!(
        harness.answer_for(&direct(), "x-variant", None).await,
        team_b("ratings")
    );
    assert_eq!(mesh_targets(), 1);

    harness.hold(&objects);
    assert_eq!(
        harness.answer_for(&direct(), "x-variant", None).await,
        not_permitted()
    );
    assert_eq!(mesh_targets(), 0);
}

#[test]
fn a_held_listener_stops_serving_a_certificate_whose_grant_is_gone() {
    let secret = |namespace: &str, name: &str| {
        let encode = base64::engine::general_purpose::STANDARD;
        object(
            "Secret",
            namespace,
            name,
            json!({
                "type": "kubernetes.io/tls",
                "data": {
                    "tls.crt": encode.encode(include_str!("../../certs/server.crt")),
                    "tls.key": encode.encode(include_str!("../../certs/server.key")),
                }
            }),
        )
    };
    let listener = |name: &str, port: u16, secrets: Value| {
        json!({
            "name": name,
            "port": port,
            "protocol": "HTTPS",
            "hostname": format!("{name}.example.com"),
            "tls": {"certificateRefs": secrets},
            "allowedRoutes": {"namespaces": {"from": "Same"}}
        })
    };
    let route = |section: &str| {
        object(
            "HTTPRoute",
            "ferrum",
            section,
            json!({
                "parentRefs": [{"name": "edge", "sectionName": section}],
                "rules": [{
                    "matches": [route_match(&format!("/{section}"), None)],
                    "backendRefs": [local_backend()]
                }]
            }),
        )
    };
    let objects = [
        gateway(json!([
            // One reference of the listener is local. Without the other the
            // listener has an incomplete certificate set and is not served.
            listener(
                "borrowed",
                8443,
                json!([{"name": "own"}, {"name": "shared", "namespace": "team-b"}])
            ),
            listener("local", 8444, json!([{"name": "own"}])),
        ])),
        secret("ferrum", "own"),
        secret("team-b", "shared"),
        route("borrowed"),
        route("local"),
    ];
    let mut granted = objects.to_vec();
    granted.push(grant(
        "from-ferrum",
        "team-b",
        (GATEWAY_GROUP, "Gateway", "ferrum"),
        json!({"group": "", "kind": "Secret", "name": "shared"}),
    ));

    let harness = Harness::new();
    let listeners = || {
        let live = harness.live();
        let mut listeners: Vec<String> = live
            .frontend_tls_certificate_sources
            .iter()
            .map(|source| source.listener.clone())
            .collect();
        listeners.sort();
        listeners
    };
    harness.serve(&granted);
    harness.hold(&granted);
    assert_eq!(listeners(), ["borrowed", "borrowed", "local"]);

    harness.hold(&objects);
    assert_eq!(listeners(), ["local"]);
    let live = harness.live();
    assert!(
        live.frontend_tls_cert_path
            .as_deref()
            .is_some_and(|path| path.starts_with("k8s://ferrum/own#")),
        "the fallback certificate comes from a listener that is still served"
    );
    assert!(
        live.http_tls_listen_ports
            .contains(&("ferrum".to_string(), 8443)),
        "the listener's routes must not become reachable in plaintext"
    );
    assert_eq!(harness.route_proxy("/borrowed").listen_port, Some(8443));
}

#[test]
fn a_held_udp_route_loses_the_limit_a_policy_in_another_namespace_raised() {
    let route = [
        gateway(json!([{
            "name": "dns",
            "port": 15353,
            "protocol": "UDP",
            "allowedRoutes": {"kinds": [{"kind": "UDPRoute"}]}
        }])),
        object(
            "UDPRoute",
            "ferrum",
            "dns",
            json!({
                "parentRefs": [{"name": "edge", "sectionName": "dns"}],
                "rules": [{"backendRefs": [local_backend()]}]
            }),
        ),
    ];
    let policy_grant = grant(
        "from-team-b",
        "ferrum",
        (
            "gateway.ferrum.io",
            "UDPResponseAmplificationPolicy",
            "team-b",
        ),
        json!({"group": GATEWAY_GROUP, "kind": "UDPRoute", "name": "dns"}),
    );
    // `(policy, factor while granted, factor after)`. `0` means unlimited.
    let cases = [
        (
            json!({"mode": "Unlimited", "acknowledgeUnsafeAmplification": true}),
            0.0,
            DEFAULT_UDP_AMPLIFICATION_FACTOR,
        ),
        (
            json!({"mode": "Finite", "maxResponseAmplificationFactor": 64.0}),
            64.0,
            DEFAULT_UDP_AMPLIFICATION_FACTOR,
        ),
        (
            json!({"mode": "Finite", "maxResponseAmplificationFactor": 2.0}),
            2.0,
            2.0,
        ),
    ];
    for (mut spec, granted_factor, revoked_factor) in cases {
        spec["targetRefs"] = json!([{
            "group": GATEWAY_GROUP,
            "kind": "UDPRoute",
            "name": "dns",
            "namespace": "ferrum"
        }]);
        let mut objects = route.to_vec();
        objects.push(object(
            "UDPResponseAmplificationPolicy",
            "team-b",
            "limit",
            spec,
        ));
        let mut granted = objects.clone();
        granted.push(policy_grant.clone());

        let harness = Harness::new();
        let factor = || {
            let proxy = harness.stream_proxy(15353);
            assert_eq!(proxy.backend_scheme, Some(BackendScheme::Udp));
            proxy.udp_max_response_amplification_factor
        };
        harness.serve(&granted);
        harness.hold(&granted);
        assert_eq!(factor(), Some(granted_factor));

        harness.hold(&objects);
        assert_eq!(factor(), Some(revoked_factor));
    }
}
