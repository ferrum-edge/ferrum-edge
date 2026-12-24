//! A plugin configuration generated from one route never costs another route
//! its updates.
//!
//! A data plane refuses a namespace's whole snapshot when one plugin config in
//! it cannot be constructed. Three layers keep that from happening:
//!
//! 1. the translators apply the generated plugin's own rules to the values they
//!    copy into it;
//! 2. every route's generated configs run through the plugin construction gate
//!    before they join the translation, and a failure refuses that route only;
//! 3. when a generated config still fails at publication, only its route proxy
//!    is taken out of service, with or without a previously accepted overlay.
//!
//! The defect was established by code inspection: layer 2 did not exist, two
//! rules of layer 1 were missing, and layer 3 kept the whole namespace on its
//! last accepted configuration (none at all, after a restart).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use arc_swap::ArcSwap;
use ferrum_edge::_test_support::{
    CpPublicationGate, K8sOverlaySlot, K8sPublication, count_generated_plugin_checks,
    empty_k8s_overlay_slot, publish_k8s_reconcile,
};
use ferrum_edge::config::types::{GatewayConfig, PluginConfig, Proxy};
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sResourceKey, K8sTranslateError, K8sTranslation,
    K8sTranslationOptions, translate_k8s_objects_collecting_skips,
    translate_k8s_objects_collecting_skips_with_pass_count,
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
use ferrum_edge::plugins::mesh_route_dispatch::MeshRouteDispatch;
use ferrum_edge::plugins::{Plugin, PluginResult, RequestContext};
use serde_json::{Value, json};
use tokio::sync::broadcast;

const GATEWAY_API: &str = "gateway.networking.k8s.io/v1";
const NAMESPACES: [&str; 3] = ["infra", "team-a", "team-b"];
const REFUSED_REASON: &str = "RouteConfigurationRefused";

fn options() -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        "infra".to_string(),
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

/// A Gateway in `infra` that every namespace may attach to.
fn shared_gateway() -> Vec<K8sObject> {
    vec![
        object(
            GATEWAY_API,
            "GatewayClass",
            "",
            "ferrum",
            json!({"controllerName": FERRUM_GATEWAY_CONTROLLER_NAME}),
        ),
        object(
            GATEWAY_API,
            "Gateway",
            "infra",
            "edge",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "http",
                    "port": 80,
                    "protocol": "HTTP",
                    "allowedRoutes": {"namespaces": {"from": "All"}}
                }]
            }),
        ),
    ]
}

fn service(namespace: &str, name: &str) -> K8sObject {
    // Any address works as long as no other Service of the snapshot has it.
    let host = namespace
        .bytes()
        .chain(name.bytes())
        .fold(0u8, u8::wrapping_add);
    object(
        "v1",
        "Service",
        namespace,
        name,
        json!({
            "selector": {"app": name},
            "clusterIP": format!("10.96.1.{host}"),
            "ports": [{"name": "http", "port": 8080, "protocol": "TCP"}]
        }),
    )
}

/// An HTTPRoute on the shared Gateway for `<name>.example.com`.
fn gateway_route(namespace: &str, name: &str, rule: Value) -> K8sObject {
    gateway_route_on_host(namespace, name, &format!("{name}.example.com"), rule)
}

fn gateway_route_on_host(namespace: &str, name: &str, host: &str, rule: Value) -> K8sObject {
    object(
        GATEWAY_API,
        "HTTPRoute",
        namespace,
        name,
        json!({
            "parentRefs": [{"name": "edge", "namespace": "infra"}],
            "hostnames": [host],
            "rules": [rule]
        }),
    )
}

/// An HTTPRoute attached to a mesh Service (GAMMA).
fn service_route(namespace: &str, name: &str, service: &str, rule: Value) -> K8sObject {
    object(
        GATEWAY_API,
        "HTTPRoute",
        namespace,
        name,
        json!({
            "parentRefs": [{"group": "", "kind": "Service", "name": service}],
            "rules": [rule]
        }),
    )
}

fn virtual_service(namespace: &str, name: &str, http: Value) -> K8sObject {
    object(
        "networking.istio.io/v1beta1",
        "VirtualService",
        namespace,
        name,
        json!({
            "hosts": [format!("{name}.{namespace}.svc.cluster.local")],
            "http": [http]
        }),
    )
}

fn rule_with_filter(filter: Value) -> Value {
    json!({
        "backendRefs": [{"name": "api", "port": 8080}],
        "filters": [filter]
    })
}

/// A rule every layer accepts. `version` shows which edit of it is live.
fn healthy_rule(version: &str) -> Value {
    json!({
        "matches": [{"headers": [{"name": "x-version", "value": version}]}],
        "backendRefs": [{"name": "api", "port": 8080}]
    })
}

/// A rule only the generated plugin refuses: the API server enforces the
/// method list, and no translator checks it again.
fn rule_the_plugin_refuses() -> Value {
    json!({
        "matches": [{"method": "GE T"}],
        "backendRefs": [{"name": "api", "port": 8080}]
    })
}

fn healthy_virtual_service_route() -> Value {
    json!({
        "match": [{"uri": {"prefix": "/"}, "method": {"exact": "GET"}}],
        "route": [{"destination": {"host": "api", "port": {"number": 8080}}}]
    })
}

fn virtual_service_route_with(field: &str, value: Value) -> Value {
    let mut route = healthy_virtual_service_route();
    route[field] = value;
    route
}

type Skipped = HashMap<K8sResourceKey, K8sTranslateError>;

fn translate(objects: &[K8sObject]) -> (K8sTranslation, Skipped) {
    translate_k8s_objects_collecting_skips(objects, options()).expect("snapshot translates")
}

fn skipped_names(skipped: &Skipped) -> BTreeSet<String> {
    skipped
        .keys()
        .map(|key| format!("{}/{}", key.namespace, key.name))
        .collect()
}

fn names(expected: &[&str]) -> BTreeSet<String> {
    expected.iter().map(|name| (*name).to_string()).collect()
}

fn assert_every_plugin_constructs(config: &GatewayConfig) {
    for plugin in &config.plugin_configs {
        ferrum_edge::plugins::validate_plugin_config(&plugin.plugin_name, &plugin.config)
            .unwrap_or_else(|error| panic!("{}: {error}", plugin.id));
    }
}

fn dispatch_plugin<'a>(config: &'a GatewayConfig, proxy: &Proxy) -> &'a PluginConfig {
    config
        .plugin_configs
        .iter()
        .find(|plugin| {
            plugin.plugin_name == "mesh_route_dispatch"
                && plugin.namespace == proxy.namespace
                && plugin.proxy_id.as_deref() == Some(proxy.id.as_str())
        })
        .unwrap_or_else(|| panic!("no dispatch plugin on {}", proxy.id))
}

/// The one proxy that serves `host`.
fn proxy_for_host<'a>(config: &'a GatewayConfig, host: &str) -> &'a Proxy {
    let mut proxies = config
        .proxies
        .iter()
        .filter(|proxy| proxy.hosts.iter().any(|candidate| candidate == host));
    let proxy = proxies.next().unwrap_or_else(|| panic!("no proxy: {host}"));
    assert!(proxies.next().is_none(), "one proxy serves {host}");
    proxy
}

/// Make the generated dispatch plugin of `host` one no data plane constructs,
/// as a translator defect would.
fn corrupt_dispatch_plugin(config: &mut GatewayConfig, host: &str) -> (String, String) {
    let proxy = proxy_for_host(config, host).clone();
    let id = dispatch_plugin(config, &proxy).id.clone();
    let plugin = config
        .plugin_configs
        .iter_mut()
        .find(|plugin| plugin.id == id && plugin.namespace == proxy.namespace)
        .expect("plugin found above");
    plugin.config["rules"][0]["match"] = json!({"methods": [{"exact": "GE T"}]});
    (proxy.namespace, proxy.id)
}

struct Harness {
    gate: CpPublicationGate,
    config_arc: Arc<ArcSwap<GatewayConfig>>,
    overlay_slot: K8sOverlaySlot,
    broadcasts: Arc<NamespaceBroadcasts>,
    dp_registry: Arc<DpNodeRegistry>,
    cp_scope: CpScope,
    mesh_tx: broadcast::Sender<MeshConfigBroadcast>,
    mesh_registry: Arc<MeshNodeRegistry>,
    managed: BTreeSet<String>,
}

impl Harness {
    fn new(active: GatewayConfig) -> Self {
        let (mesh_tx, _) = broadcast::channel(64);
        Self {
            gate: CpPublicationGate::new(),
            config_arc: Arc::new(ArcSwap::from_pointee(active)),
            overlay_slot: empty_k8s_overlay_slot(),
            broadcasts: Arc::new(NamespaceBroadcasts::new(64)),
            dp_registry: Arc::new(DpNodeRegistry::new()),
            cp_scope: CpScope::Set(HashSet::from(NAMESPACES.map(str::to_string))),
            mesh_tx,
            mesh_registry: Arc::new(MeshNodeRegistry::new()),
            managed: BTreeSet::from(NAMESPACES.map(str::to_string)),
        }
    }

    fn publish(&self, translation: &GatewayConfig) -> K8sPublication {
        publish_k8s_reconcile(
            &self.gate,
            self.config_arc.as_ref(),
            &self.overlay_slot,
            translation,
            &self.managed,
            "infra",
            self.broadcasts.as_ref(),
            self.dp_registry.as_ref(),
            &self.cp_scope,
            &self.mesh_tx,
            self.mesh_registry.as_ref(),
            None,
            None,
        )
    }

    fn live(&self) -> Arc<GatewayConfig> {
        self.config_arc.load_full()
    }

    /// The published dispatch rules of `host`, as text.
    fn live_rules(&self, host: &str) -> String {
        let live = self.live();
        dispatch_plugin(&live, proxy_for_host(&live, host))
            .config
            .to_string()
    }

    /// What the published dispatch plugin of `host` answers, or `None` when it
    /// lets the request through to a backend.
    async fn rejection(&self, host: &str, headers: &[(&str, &str)]) -> Option<(u16, String)> {
        let live = self.live();
        let proxy = proxy_for_host(&live, host);
        let plugin = dispatch_plugin(&live, proxy);
        assert!(
            proxy
                .plugins
                .iter()
                .any(|association| association.plugin_config_id == plugin.id),
            "the dispatch plugin must run on its proxy"
        );
        let dispatch = MeshRouteDispatch::new(&plugin.config).expect("dispatch plugin constructs");
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/anything".to_string(),
        );
        let mut headers: HashMap<String, String> = headers
            .iter()
            .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
            .collect();
        match dispatch.before_proxy(&mut ctx, &mut headers).await {
            PluginResult::Continue => None,
            PluginResult::Reject {
                status_code, body, ..
            } => Some((status_code, body)),
            other => panic!("unexpected result {other:?}"),
        }
    }
}

type Statuses = HashMap<(String, String, String), Value>;

fn statuses(
    objects: &[K8sObject],
    translation: K8sTranslation,
    skipped: Skipped,
    publication: &K8sPublication,
) -> Statuses {
    let route_conflicts = translation.route_conflicts.clone();
    let reuse = StatusTranslationReuse::from_owned(translation, skipped)
        .with_held_namespaces(publication.held_namespaces.clone())
        .with_held_virtual_services(publication.held_virtual_services.clone())
        .with_held_listener_services(publication.held_listener_services.clone())
        .with_refused_route_proxies(&publication.refused_route_proxies);
    let gateway_api = plan_gateway_api_status_updates_budgeted(
        objects,
        options(),
        &route_conflicts,
        Default::default(),
        &reuse,
        StatusPlanBudget::unlimited(0),
    )
    .updates
    .into_iter()
    .map(|update| ((update.kind, update.namespace, update.name), update.status));
    let istio = plan_istio_status_updates_budgeted(
        objects,
        options(),
        &reuse,
        StatusPlanBudget::unlimited(0),
    )
    .updates
    .into_iter()
    .map(|update| ((update.kind, update.namespace, update.name), update.status));
    gateway_api.chain(istio).collect()
}

/// `(status, reason, message)` of a condition of one object. The condition of
/// a route is read from its `parent`th parent.
fn condition(
    statuses: &Statuses,
    kind: &str,
    name: (&str, &str),
    parent: usize,
    condition_type: &str,
) -> (String, String, String) {
    let status = statuses
        .get(&(kind.to_string(), name.0.to_string(), name.1.to_string()))
        .unwrap_or_else(|| panic!("{kind} {name:?} gets a status"));
    let holder = if kind == "VirtualService" {
        status
    } else {
        &status["parents"][parent]
    };
    let condition = holder["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|condition| condition["type"] == condition_type)
        .unwrap_or_else(|| panic!("{condition_type} condition of {kind} {name:?}: {status}"));
    let field = |field: &str| condition[field].as_str().unwrap_or_default().to_string();
    (field("status"), field("reason"), field("message"))
}

fn assert_condition(
    statuses: &Statuses,
    kind: &str,
    name: (&str, &str),
    condition_type: &str,
    expected: (&str, &str),
) {
    let (status, reason, message) = condition(statuses, kind, name, 0, condition_type);
    assert_eq!(
        (status.as_str(), reason.as_str()),
        expected,
        "{condition_type} of {kind} {name:?}: {message}"
    );
}

// ---------------------------------------------------------------------------
// The translators apply the generated plugin's rules
// ---------------------------------------------------------------------------

#[test]
fn a_filter_value_the_dispatch_plugin_refuses_refuses_only_its_route() {
    let redirect = |path: Value| {
        json!({
            "type": "RequestRedirect",
            "requestRedirect": {"path": path, "statusCode": 302}
        })
    };
    let modifier = |modifier: Value| json!({"type": "RequestHeaderModifier", "requestHeaderModifier": modifier});
    let full = |path: &str| json!({"type": "ReplaceFullPath", "replaceFullPath": path});
    let prefix = |path: &str| json!({"type": "ReplacePrefixMatch", "replacePrefixMatch": path});
    for (filter, reason) in [
        (redirect(full("/caf\u{e9}")), "Invalid"),
        (redirect(full("/two words")), "Invalid"),
        (redirect(prefix("/caf\u{e9}")), "Invalid"),
        (redirect(prefix("/two words")), "Invalid"),
        (
            modifier(json!({"set": [{"name": "X-Ferrum-Hops", "value": "0"}]})),
            "UnsupportedValue",
        ),
        (
            modifier(json!({"add": [{"name": "x-ferrum-hops", "value": "0"}]})),
            "UnsupportedValue",
        ),
        (
            modifier(json!({"set": [{"name": "x_ferrum_hops", "value": "0"}]})),
            "UnsupportedValue",
        ),
        (
            modifier(json!({"remove": ["X-Ferrum-Hops"]})),
            "UnsupportedValue",
        ),
    ] {
        // A redirect answers the request itself, so it takes no backendRef.
        let mut rule = rule_with_filter(filter.clone());
        if filter["type"] == "RequestRedirect"
            && let Some(rule) = rule.as_object_mut()
        {
            rule.remove("backendRefs");
        }
        rule["matches"] = json!([{"path": {"type": "PathPrefix", "value": "/"}}]);
        let mut objects = shared_gateway();
        objects.extend([
            service("team-a", "api"),
            service("team-b", "api"),
            gateway_route("team-a", "broken", rule),
            gateway_route("team-b", "tenant", healthy_rule("v1")),
        ]);

        // No configuration was ever accepted, as after a restart.
        let harness = Harness::new(GatewayConfig::default());
        let (translation, skipped) = translate(&objects);
        assert_eq!(
            skipped_names(&skipped),
            names(&["team-a/broken"]),
            "{filter}"
        );
        assert_every_plugin_constructs(&translation.config);
        let publication = harness.publish(&translation.config);
        assert!(publication.held_namespaces.is_empty(), "{filter}");
        assert!(publication.refused_route_proxies.is_empty(), "{filter}");
        assert!(harness.live_rules("tenant.example.com").contains("v1"));
        let statuses = statuses(&objects, translation, skipped, &publication);
        assert_condition(
            &statuses,
            "HTTPRoute",
            ("team-a", "broken"),
            "Accepted",
            ("False", reason),
        );
        assert_condition(
            &statuses,
            "HTTPRoute",
            ("team-b", "tenant"),
            "Programmed",
            ("True", "Programmed"),
        );

        // A later change of the other route is published too.
        *objects.last_mut().expect("tenant route") =
            gateway_route("team-b", "tenant", healthy_rule("v2"));
        assert!(
            harness
                .publish(&translate(&objects).0.config)
                .config
                .is_some()
        );
        assert!(harness.live_rules("tenant.example.com").contains("v2"));
    }
}

#[test]
fn an_ordinary_redirect_path_and_response_header_stay_admitted() {
    let mut objects = shared_gateway();
    objects.extend([
        service("team-a", "api"),
        gateway_route(
            "team-a",
            "redirect",
            json!({
                "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                "filters": [{
                    "type": "RequestRedirect",
                    "requestRedirect": {
                        "path": {"type": "ReplaceFullPath", "replaceFullPath": "/moved/to_here-1.html"}
                    }
                }]
            }),
        ),
        // The hop count is a request header: a response header of that name is
        // the route's own.
        gateway_route(
            "team-a",
            "response",
            rule_with_filter(json!({
                "type": "ResponseHeaderModifier",
                "responseHeaderModifier": {"remove": ["X-Ferrum-Hops"]}
            })),
        ),
    ]);
    let (translation, skipped) = translate(&objects);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_every_plugin_constructs(&translation.config);
}

#[test]
fn a_virtual_service_value_a_generated_plugin_refuses_refuses_only_its_object() {
    let long_name = "a".repeat(300);
    let cases = [
        (
            "hop count set",
            virtual_service_route_with(
                "headers",
                json!({"request": {"set": {"x-ferrum-hops": "0"}}}),
            ),
        ),
        (
            "hop count removed",
            virtual_service_route_with(
                "headers",
                json!({"request": {"remove": ["X-Ferrum-Hops"]}}),
            ),
        ),
        (
            "rewrite path",
            virtual_service_route_with("rewrite", json!({"uri": "relative"})),
        ),
        (
            "redirect scheme",
            json!({
                "match": [{"uri": {"prefix": "/"}}],
                "redirect": {"uri": "/moved", "scheme": "ftp"}
            }),
        ),
        (
            "upstream target host",
            virtual_service_route_with(
                "route",
                json!([
                    {"destination": {"host": "api", "port": {"number": 8080}}, "weight": 50},
                    {"destination": {"host": long_name, "port": {"number": 8080}}, "weight": 50}
                ]),
            ),
        ),
        (
            "credentialed CORS origin",
            virtual_service_route_with(
                "corsPolicy",
                json!({
                    "allowOrigins": [{"regex": "^https://[a-z]{2,}\\.com$"}],
                    "allowCredentials": true
                }),
            ),
        ),
    ];
    for (label, http) in cases {
        let objects = vec![
            service("team-a", "api"),
            virtual_service("team-a", "broken", http),
            virtual_service("team-a", "sibling", healthy_virtual_service_route()),
        ];
        let harness = Harness::new(GatewayConfig::default());
        let (translation, skipped) = translate(&objects);
        assert_eq!(
            skipped_names(&skipped),
            names(&["team-a/broken"]),
            "{label}: {skipped:?}"
        );
        assert_every_plugin_constructs(&translation.config);
        let publication = harness.publish(&translation.config);
        assert!(publication.held_namespaces.is_empty(), "{label}");
        assert!(
            harness
                .live_rules("sibling.team-a.svc.cluster.local")
                .contains("GET"),
            "{label}: the sibling is served"
        );
        let statuses = statuses(&objects, translation, skipped, &publication);
        assert_condition(
            &statuses,
            "VirtualService",
            ("team-a", "broken"),
            "FerrumAccepted",
            ("False", "Invalid"),
        );
        assert_condition(
            &statuses,
            "VirtualService",
            ("team-a", "sibling"),
            "FerrumAccepted",
            ("True", "Accepted"),
        );
    }
}

/// A match predicate that cannot be evaluated keeps failing closed on its own
/// path. It must do so with plugins that construct.
#[test]
fn a_virtual_service_predicate_the_dispatch_plugin_refuses_never_reaches_it() {
    for predicate in [
        json!({"uri": {"prefix": "/"}, "method": {"exact": "GE T"}}),
        json!({"uri": {"prefix": "/"}, "method": {"regex": "("}}),
        json!({"uri": {"prefix": "/"}, "headers": {"x-tier": {"regex": "("}}}),
        json!({"uri": {"prefix": "/"}, "headers": {"bad name": {"exact": "a"}}}),
        json!({"uri": {"prefix": "/"}, "authority": {"regex": "("}}),
        json!({"uri": {"prefix": "/"}, "authority": {"exact": ""}}),
        json!({"uri": {"prefix": ""}, "ignoreUriCase": true, "method": {"exact": "GET"}}),
    ] {
        let objects = vec![
            service("team-a", "api"),
            virtual_service(
                "team-a",
                "predicate",
                virtual_service_route_with("match", json!([predicate])),
            ),
            virtual_service("team-a", "sibling", healthy_virtual_service_route()),
        ];
        let (translation, skipped) = translate(&objects);
        assert!(
            !skipped_names(&skipped).contains("team-a/sibling"),
            "{predicate}: {skipped:?}"
        );
        assert_every_plugin_constructs(&translation.config);
        let publication = Harness::new(GatewayConfig::default()).publish(&translation.config);
        assert!(publication.held_namespaces.is_empty(), "{predicate}");
        assert!(publication.refused_route_proxies.is_empty(), "{predicate}");
    }
}

// ---------------------------------------------------------------------------
// Every route's generated configs run through the construction gate
// ---------------------------------------------------------------------------

#[test]
fn a_generated_config_no_translator_rule_covers_refuses_only_its_route() {
    let mut objects = shared_gateway();
    objects.extend([
        service("team-a", "api"),
        service("team-a", "reviews"),
        gateway_route("team-a", "broken", rule_the_plugin_refuses()),
        gateway_route("team-a", "sibling", healthy_rule("v1")),
        service_route("team-a", "mesh-broken", "api", rule_the_plugin_refuses()),
        service_route("team-a", "mesh-sibling", "api", healthy_rule("v1")),
    ]);
    let (translation, skipped) = translate(&objects);
    assert_eq!(
        skipped_names(&skipped),
        names(&["team-a/broken", "team-a/mesh-broken"]),
        "{skipped:?}"
    );
    assert_every_plugin_constructs(&translation.config);
    let harness = Harness::new(GatewayConfig::default());
    let publication = harness.publish(&translation.config);
    assert!(publication.held_namespaces.is_empty());

    let statuses = statuses(&objects, translation, skipped, &publication);
    for broken in ["broken", "mesh-broken"] {
        let (status, reason, message) =
            condition(&statuses, "HTTPRoute", ("team-a", broken), 0, "Accepted");
        assert_eq!(
            (status.as_str(), reason.as_str()),
            ("False", "UnsupportedValue"),
            "{message}"
        );
        assert!(message.contains("method"), "names the value: {message}");
    }
    for sibling in ["sibling", "mesh-sibling"] {
        assert_condition(
            &statuses,
            "HTTPRoute",
            ("team-a", sibling),
            "Programmed",
            ("True", "Programmed"),
        );
    }
}

#[test]
fn every_refused_route_is_found_in_one_pass_and_no_config_is_checked_twice() {
    let healthy = |objects: &mut Vec<K8sObject>| {
        for index in 0..4 {
            objects.push(gateway_route(
                "team-b",
                &format!("healthy-{index}"),
                healthy_rule("v1"),
            ));
            objects.push(virtual_service(
                "team-b",
                &format!("healthy-vs-{index}"),
                healthy_virtual_service_route(),
            ));
        }
    };
    let broken = |objects: &mut Vec<K8sObject>| {
        for index in 0..4 {
            objects.push(gateway_route(
                "team-a",
                &format!("broken-{index}"),
                rule_the_plugin_refuses(),
            ));
            objects.push(virtual_service(
                "team-a",
                &format!("broken-vs-{index}"),
                virtual_service_route_with("rewrite", json!({"uri": "relative"})),
            ));
        }
    };
    let base = || {
        let mut objects = shared_gateway();
        objects.extend([service("team-a", "api"), service("team-b", "api")]);
        objects
    };
    let checks = |objects: &[K8sObject]| {
        let (translated, checks) = count_generated_plugin_checks(|| {
            translate_k8s_objects_collecting_skips_with_pass_count(objects, options())
        });
        let (_, skipped, passes) = translated.expect("snapshot translates");
        (skipped.len(), passes, checks)
    };

    let mut only_healthy = base();
    healthy(&mut only_healthy);
    let (skipped, passes, healthy_checks) = checks(&only_healthy);
    assert_eq!((skipped, passes), (0, 1));
    assert!(healthy_checks >= 8, "every generated config is checked");

    let mut only_broken = base();
    broken(&mut only_broken);
    let (skipped, passes, broken_checks) = checks(&only_broken);
    assert_eq!((skipped, passes), (8, 2), "one pass finds all of them");

    let mut both = base();
    broken(&mut both);
    healthy(&mut both);
    let (skipped, passes, both_checks) = checks(&both);
    assert_eq!((skipped, passes), (8, 2));
    assert_eq!(
        both_checks,
        healthy_checks + broken_checks,
        "the second pass checks nothing again"
    );
}

// ---------------------------------------------------------------------------
// The publication gate takes only the failing route proxy out of service
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_failing_generated_config_takes_only_its_route_proxy_out_of_service() {
    let snapshot = |version: &str| {
        let mut objects = shared_gateway();
        objects.extend([
            service("team-a", "api"),
            service("team-b", "api"),
            gateway_route("team-a", "failing", healthy_rule("v1")),
            gateway_route("team-b", "tenant", healthy_rule(version)),
        ]);
        objects
    };
    // Both route proxies live in the Gateway's namespace. Nothing was accepted
    // before, so there is no earlier state to fall back to.
    let harness = Harness::new(GatewayConfig::default());
    let objects = snapshot("v1");
    let (mut translation, skipped) = translate(&objects);
    assert!(skipped.is_empty(), "{skipped:?}");
    let failing = corrupt_dispatch_plugin(&mut translation.config, "failing.example.com");

    let publication = harness.publish(&translation.config);
    assert!(publication.config.is_some());
    assert!(publication.held_namespaces.is_empty());
    assert_eq!(
        publication.refused_route_proxies,
        BTreeSet::from([failing.clone()])
    );
    let live = harness.live();
    assert_every_plugin_constructs(&live);
    let refused = proxy_for_host(&live, "failing.example.com");
    assert_eq!(
        refused.plugins.len(),
        1,
        "only the refusing plugin is left on it"
    );
    let requests: [&[(&str, &str)]; 2] = [&[], &[("x-version", "v1")]];
    for headers in requests {
        let (status, body) = harness
            .rejection("failing.example.com", headers)
            .await
            .expect("every request is refused");
        assert_eq!(status, 500);
        assert!(body.contains("configuration"), "{body}");
    }
    assert_eq!(
        harness
            .rejection("tenant.example.com", &[("x-version", "v1")])
            .await,
        None,
        "the other tenant is served"
    );

    let statuses = statuses(&objects, translation.clone(), HashMap::new(), &publication);
    assert_condition(
        &statuses,
        "HTTPRoute",
        ("team-a", "failing"),
        "Accepted",
        ("True", "Accepted"),
    );
    assert_condition(
        &statuses,
        "HTTPRoute",
        ("team-a", "failing"),
        "Programmed",
        ("False", REFUSED_REASON),
    );
    assert_condition(
        &statuses,
        "HTTPRoute",
        ("team-b", "tenant"),
        "Programmed",
        ("True", "Programmed"),
    );

    // Nothing changed: nothing is published, and status keeps saying why.
    let unchanged = harness.publish(&translation.config);
    assert!(unchanged.config.is_none());
    assert_eq!(
        unchanged.refused_route_proxies,
        BTreeSet::from([failing.clone()])
    );

    // The other tenant's next change is published.
    let (mut changed, _) = translate(&snapshot("v2"));
    corrupt_dispatch_plugin(&mut changed.config, "failing.example.com");
    let publication = harness.publish(&changed.config);
    assert!(publication.held_namespaces.is_empty());
    assert_eq!(publication.refused_route_proxies, BTreeSet::from([failing]));
    assert!(harness.live_rules("tenant.example.com").contains("v2"));

    // Once its configuration constructs, the route serves again.
    let publication = harness.publish(&translate(&snapshot("v2")).0.config);
    assert!(publication.refused_route_proxies.is_empty());
    assert_eq!(
        harness
            .rejection("failing.example.com", &[("x-version", "v1")])
            .await,
        None
    );
}

#[tokio::test]
async fn a_service_route_proxy_that_fails_refuses_its_requests_and_stays_bound() {
    let mut objects = shared_gateway();
    objects.extend([
        service("team-a", "api"),
        service("team-a", "reviews"),
        service_route("team-a", "mesh-failing", "api", healthy_rule("v1")),
        service_route("team-a", "mesh-healthy", "reviews", healthy_rule("v1")),
        gateway_route("team-a", "ingress", healthy_rule("v1")),
    ]);
    let (mut translation, skipped) = translate(&objects);
    assert!(skipped.is_empty(), "{skipped:?}");
    let bindings = translation
        .config
        .mesh
        .as_ref()
        .map(|mesh| mesh.virtual_service_http_routes.clone())
        .expect("GAMMA routes bind the mesh");
    let failing = corrupt_dispatch_plugin(&mut translation.config, "api.team-a.svc.cluster.local");

    let harness = Harness::new(GatewayConfig::default());
    let publication = harness.publish(&translation.config);
    assert!(publication.held_namespaces.is_empty());
    assert_eq!(publication.refused_route_proxies, BTreeSet::from([failing]));
    let live = harness.live();
    assert_every_plugin_constructs(&live);
    assert_eq!(
        live.mesh
            .as_ref()
            .map(|mesh| mesh.virtual_service_http_routes.clone()),
        Some(bindings),
        "a dropped binding would send mesh clients around the route"
    );
    let refusing = dispatch_plugin(&live, proxy_for_host(&live, "api.team-a.svc.cluster.local"));
    assert_eq!(
        refusing.config["reject_unmatched"],
        json!(true),
        "mesh data planes rely on it"
    );
    assert_eq!(
        harness
            .rejection("api.team-a.svc.cluster.local", &[("x-version", "v1")])
            .await
            .map(|(status, _)| status),
        Some(500)
    );

    let statuses = statuses(&objects, translation, HashMap::new(), &publication);
    assert_condition(
        &statuses,
        "HTTPRoute",
        ("team-a", "mesh-failing"),
        "Programmed",
        ("False", REFUSED_REASON),
    );
    for healthy in ["mesh-healthy", "ingress"] {
        assert_condition(
            &statuses,
            "HTTPRoute",
            ("team-a", healthy),
            "Programmed",
            ("True", "Programmed"),
        );
    }
}

#[test]
fn every_route_behind_a_failing_proxy_reports_it() {
    // Two routes share a host and path, so they are merged into one proxy.
    let mut objects = shared_gateway();
    objects.extend([
        service("team-a", "api"),
        gateway_route_on_host("team-a", "first", "shared.example.com", healthy_rule("v1")),
        gateway_route_on_host("team-a", "second", "shared.example.com", healthy_rule("v2")),
        gateway_route("team-a", "alone", healthy_rule("v1")),
        virtual_service("team-b", "failing-vs", healthy_virtual_service_route()),
        virtual_service("team-b", "healthy-vs", healthy_virtual_service_route()),
        service("team-b", "api"),
    ]);
    let (mut translation, skipped) = translate(&objects);
    assert!(skipped.is_empty(), "{skipped:?}");
    let expected = BTreeSet::from([
        corrupt_dispatch_plugin(&mut translation.config, "shared.example.com"),
        corrupt_dispatch_plugin(
            &mut translation.config,
            "failing-vs.team-b.svc.cluster.local",
        ),
    ]);

    let publication = Harness::new(GatewayConfig::default()).publish(&translation.config);
    assert!(publication.held_namespaces.is_empty());
    assert_eq!(publication.refused_route_proxies, expected);
    let statuses = statuses(&objects, translation, HashMap::new(), &publication);
    for refused in ["first", "second"] {
        assert_condition(
            &statuses,
            "HTTPRoute",
            ("team-a", refused),
            "Programmed",
            ("False", REFUSED_REASON),
        );
    }
    assert_condition(
        &statuses,
        "HTTPRoute",
        ("team-a", "alone"),
        "Programmed",
        ("True", "Programmed"),
    );
    assert_condition(
        &statuses,
        "VirtualService",
        ("team-b", "failing-vs"),
        "FerrumAccepted",
        ("False", REFUSED_REASON),
    );
    assert_condition(
        &statuses,
        "VirtualService",
        ("team-b", "healthy-vs"),
        "FerrumAccepted",
        ("True", "Accepted"),
    );
}

#[test]
fn a_namespace_that_fails_for_another_reason_too_keeps_its_last_accepted_state() {
    const CLASH_HOST: &str = "clash.team-a.svc.cluster.local";
    let mut active = GatewayConfig {
        proxies: vec![
            serde_json::from_value(json!({
                "id": "db-clash",
                "namespace": "team-a",
                "hosts": [CLASH_HOST],
                "listen_path": "/owned",
                "backend_scheme": "http",
                "backend_host": "db.backend",
                "backend_port": 8080
            }))
            .expect("proxy fixture"),
        ],
        ..GatewayConfig::default()
    };
    active.normalize_fields();
    let route = |path: &str, version: &str| {
        json!({
            "match": [{
                "uri": {"prefix": path},
                "headers": {"x-version": {"exact": version}}
            }],
            "route": [{"destination": {"host": "api", "port": {"number": 8080}}}]
        })
    };
    let snapshot = |clash_path: &str, version: &str| {
        vec![
            service("team-a", "api"),
            service("team-b", "api"),
            virtual_service("team-a", "clash", route(clash_path, version)),
            virtual_service("team-a", "failing", route("/", version)),
            virtual_service("team-b", "failing", route("/", version)),
            virtual_service("team-b", "sibling", route("/", version)),
        ]
    };
    let harness = Harness::new(active);
    let (accepted, skipped) = translate(&snapshot("/free", "v1"));
    assert!(skipped.is_empty(), "{skipped:?}");
    assert!(harness.publish(&accepted.config).held_namespaces.is_empty());

    // `team-a` fails for its plugin config and for the path a database proxy
    // owns; `team-b` fails for its plugin config alone.
    let (mut translation, skipped) = translate(&snapshot("/owned", "v2"));
    assert!(skipped.is_empty(), "{skipped:?}");
    corrupt_dispatch_plugin(&mut translation.config, "failing.team-a.svc.cluster.local");
    let team_b =
        corrupt_dispatch_plugin(&mut translation.config, "failing.team-b.svc.cluster.local");
    let publication = harness.publish(&translation.config);
    assert_eq!(
        publication.held_namespaces,
        BTreeSet::from(["team-a".to_string()])
    );
    assert_eq!(
        publication.refused_route_proxies,
        BTreeSet::from([team_b]),
        "a held namespace serves its last accepted routes instead"
    );
    assert_every_plugin_constructs(&harness.live());
    assert!(
        harness
            .live_rules("failing.team-a.svc.cluster.local")
            .contains("v1")
    );
    assert!(
        harness
            .live_rules("sibling.team-b.svc.cluster.local")
            .contains("v2")
    );
}
