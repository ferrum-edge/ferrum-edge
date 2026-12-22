//! A hostname HTTPRoute and a hostless HTTPRoute on the same path of one
//! Gateway port must never both be published.
//!
//! The data plane's `validate_unique_listen_paths` treats a catch-all-host
//! proxy and a specific-host proxy on the same `(namespace, listen_port,
//! listen_path)` as an `Overlapping host+listen_path` conflict and refuses the
//! WHOLE snapshot. The translator's route-slot model only compared host lists
//! for equality, so both routes were published and reported `Programmed=True`
//! while every data plane froze on its last good snapshot.
//!
//! Gateway API route conflict resolution now applies the data plane's own
//! overlap predicate to that physical route-table domain: the older route
//! (creationTimestamp, then namespace/name) keeps the slot and the newer one is
//! refused on it with `Conflicted`, so the published snapshot is one every data
//! plane accepts.

use std::collections::HashMap;

use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, gateway_api_route_conflicts,
    translate_k8s_objects,
};
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::k8s_controller::status::plan_gateway_api_status_updates;
use serde_json::{Value, json};

fn options() -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        "infra".to_string(),
        TrustDomain::new("cluster.local").expect("test trust domain"),
    )
    .with_source_namespaces(vec![
        "infra".to_string(),
        "team-a".to_string(),
        "team-b".to_string(),
    ])
}

fn object(kind: &str, namespace: &str, name: &str, created: &str, spec: Value) -> K8sObject {
    K8sObject {
        api_version: "gateway.networking.k8s.io/v1".to_string(),
        kind: kind.to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: String::new(),
            namespace: namespace.to_string(),
            generation: None,
            labels: HashMap::new(),
            creation_timestamp: Some(created.to_string()),
            deletion_timestamp: None,
            annotations: HashMap::new(),
        },
        spec,
        status: Value::Object(serde_json::Map::new()),
    }
}

fn gateway_class() -> K8sObject {
    object(
        "GatewayClass",
        "",
        "ferrum",
        "2026-01-01T00:00:00Z",
        json!({"controllerName": "ferrum.io/gateway-controller"}),
    )
}

fn edge_gateway(listeners: Value) -> K8sObject {
    object(
        "Gateway",
        "infra",
        "edge",
        "2026-01-01T00:00:00Z",
        json!({"gatewayClassName": "ferrum", "listeners": listeners}),
    )
}

fn hostless_http_listener() -> Value {
    json!([{
        "name": "http",
        "port": 80,
        "protocol": "HTTP",
        "allowedRoutes": {"namespaces": {"from": "All"}}
    }])
}

fn route(
    namespace: &str,
    name: &str,
    created: &str,
    hostnames: &[&str],
    rules: Value,
) -> K8sObject {
    let mut spec = json!({
        "parentRefs": [{"name": "edge", "namespace": "infra"}],
        "rules": rules
    });
    if !hostnames.is_empty() {
        spec["hostnames"] = json!(hostnames);
    }
    object("HTTPRoute", namespace, name, created, spec)
}

fn default_rules(service: &str) -> Value {
    json!([{"backendRefs": [{"name": service, "port": 80}]}])
}

fn assert_data_plane_accepts(config: &GatewayConfig) {
    for proxy in &config.proxies {
        if let Err(errors) = proxy.validate_fields() {
            panic!("data plane refuses proxy {:?}: {errors:?}", proxy.id);
        }
    }
    config
        .validate_unique_listen_paths()
        .expect("data plane listen_path uniqueness validation");
}

fn conditions(objects: &[K8sObject], namespace: &str, name: &str) -> Vec<Value> {
    let conflicts = gateway_api_route_conflicts(objects, &options());
    let updates = plan_gateway_api_status_updates(objects, options(), &conflicts);
    let update = updates
        .iter()
        .find(|update| {
            update.kind == "HTTPRoute" && update.namespace == namespace && update.name == name
        })
        .unwrap_or_else(|| panic!("expected status for {namespace}/{name}: {updates:?}"));
    update.status["parents"][0]["conditions"]
        .as_array()
        .expect("parent conditions")
        .clone()
}

fn condition<'a>(conditions: &'a [Value], kind: &str) -> &'a Value {
    conditions
        .iter()
        .find(|condition| condition["type"] == kind)
        .unwrap_or_else(|| panic!("missing {kind} in {conditions:?}"))
}

fn served_hosts(config: &GatewayConfig) -> Vec<Vec<String>> {
    let mut hosts: Vec<Vec<String>> = config.proxies.iter().map(|p| p.hosts.clone()).collect();
    hosts.sort();
    hosts
}

#[test]
fn newer_hostname_route_on_a_hostless_default_route_path_is_conflicted_not_published() {
    let objects = vec![
        gateway_class(),
        edge_gateway(hostless_http_listener()),
        route(
            "team-b",
            "default-site",
            "2026-01-02T00:00:00Z",
            &[],
            default_rules("svc-b"),
        ),
        route(
            "team-a",
            "shop",
            "2026-01-03T00:00:00Z",
            &["shop.example.com"],
            default_rules("svc-a"),
        ),
    ];
    let translation = translate_k8s_objects(&objects, options()).expect("translation");
    assert_data_plane_accepts(&translation.config);
    assert_eq!(
        served_hosts(&translation.config),
        vec![Vec::<String>::new()],
        "only the older default route keeps the `/` slot"
    );

    let older = conditions(&objects, "team-b", "default-site");
    assert_eq!(condition(&older, "Accepted")["status"], "True");
    assert_eq!(condition(&older, "Programmed")["status"], "True");
    assert_eq!(condition(&older, "Conflicted")["status"], "False");
    let newer = conditions(&objects, "team-a", "shop");
    assert_eq!(condition(&newer, "Conflicted")["status"], "True");
    assert_eq!(condition(&newer, "Programmed")["status"], "False");
    assert_eq!(condition(&newer, "Accepted")["status"], "False");
}

#[test]
fn newer_hostless_route_cannot_take_an_existing_hostname_route_path() {
    // The reverse order: a newer hostless route on a path an older hostname
    // route already serves.
    let objects = vec![
        gateway_class(),
        edge_gateway(hostless_http_listener()),
        route(
            "team-a",
            "fresh",
            "2026-01-02T00:00:00Z",
            &["a.example.com"],
            json!([{
                "matches": [{"path": {"type": "PathPrefix", "value": "/fresh"}}],
                "backendRefs": [{"name": "svc-a", "port": 80}]
            }]),
        ),
        route(
            "team-b",
            "squatter",
            "2026-01-03T00:00:00Z",
            &[],
            json!([
                {
                    "matches": [{"path": {"type": "PathPrefix", "value": "/fresh"}}],
                    "backendRefs": [{"name": "svc-b", "port": 80}]
                },
                {
                    "matches": [{"path": {"type": "PathPrefix", "value": "/own"}}],
                    "backendRefs": [{"name": "svc-b", "port": 80}]
                }
            ]),
        ),
    ];
    let translation = translate_k8s_objects(&objects, options()).expect("translation");
    assert_data_plane_accepts(&translation.config);
    let fresh: Vec<_> = translation
        .config
        .proxies
        .iter()
        .filter(|proxy| proxy.listen_path.as_deref() == Some("/fresh"))
        .collect();
    assert_eq!(fresh.len(), 1, "{fresh:?}");
    assert_eq!(fresh[0].hosts, vec!["a.example.com".to_string()]);
    assert!(
        translation
            .config
            .proxies
            .iter()
            .any(|proxy| proxy.listen_path.as_deref() == Some("/own")),
        "the squatter's non-overlapping rule still serves"
    );

    let victim = conditions(&objects, "team-a", "fresh");
    assert_eq!(condition(&victim, "Programmed")["status"], "True");
    assert_eq!(condition(&victim, "Conflicted")["status"], "False");
    let squatter = conditions(&objects, "team-b", "squatter");
    assert_eq!(condition(&squatter, "Conflicted")["status"], "True");
    // One of its two claims still serves, so the route stays accepted.
    assert_eq!(condition(&squatter, "Accepted")["status"], "True");
}

#[test]
fn overlap_resolution_is_independent_of_object_order() {
    let a = route(
        "team-b",
        "default-site",
        "2026-01-02T00:00:00Z",
        &[],
        default_rules("svc-b"),
    );
    let b = route(
        "team-a",
        "shop",
        "2026-01-03T00:00:00Z",
        &["shop.example.com"],
        default_rules("svc-a"),
    );
    let forward = translate_k8s_objects(
        &[
            gateway_class(),
            edge_gateway(hostless_http_listener()),
            a.clone(),
            b.clone(),
        ],
        options(),
    )
    .expect("translation");
    let reverse = translate_k8s_objects(
        &[
            b,
            a,
            edge_gateway(hostless_http_listener()),
            gateway_class(),
        ],
        options(),
    )
    .expect("translation");
    assert_eq!(served_hosts(&forward.config), served_hosts(&reverse.config));
    assert_data_plane_accepts(&reverse.config);
}

#[test]
fn distinct_hostnames_on_one_path_still_coexist() {
    // Two specific hostnames never overlap; both keep serving `/`.
    let objects = vec![
        gateway_class(),
        edge_gateway(hostless_http_listener()),
        route(
            "team-a",
            "a",
            "2026-01-02T00:00:00Z",
            &["a.example.com"],
            default_rules("svc-a"),
        ),
        route(
            "team-b",
            "b",
            "2026-01-03T00:00:00Z",
            &["b.example.com"],
            default_rules("svc-b"),
        ),
        // An exact host beside a wildcard host is deterministic in the router.
        route(
            "team-b",
            "w",
            "2026-01-04T00:00:00Z",
            &["*.example.com"],
            default_rules("svc-b"),
        ),
    ];
    let translation = translate_k8s_objects(&objects, options()).expect("translation");
    assert_data_plane_accepts(&translation.config);
    assert_eq!(translation.config.proxies.len(), 3);
    for (namespace, name) in [("team-a", "a"), ("team-b", "b"), ("team-b", "w")] {
        let route = conditions(&objects, namespace, name);
        assert_eq!(condition(&route, "Programmed")["status"], "True", "{name}");
        assert_eq!(condition(&route, "Conflicted")["status"], "False", "{name}");
    }
}

#[test]
fn hostless_and_hostname_routes_on_sibling_listeners_sharing_a_port_are_arbitrated() {
    // Two listeners on one port materialize into one data-plane route table.
    let objects = vec![
        gateway_class(),
        edge_gateway(json!([
            {
                "name": "default",
                "port": 80,
                "protocol": "HTTP",
                "allowedRoutes": {"namespaces": {"from": "All"}}
            },
            {
                "name": "shop",
                "port": 80,
                "protocol": "HTTP",
                "hostname": "shop.example.com",
                "allowedRoutes": {"namespaces": {"from": "All"}}
            }
        ])),
        object(
            "HTTPRoute",
            "team-b",
            "default-site",
            "2026-01-02T00:00:00Z",
            json!({
                "parentRefs": [{"name": "edge", "namespace": "infra", "sectionName": "default"}],
                "rules": default_rules("svc-b")
            }),
        ),
        object(
            "HTTPRoute",
            "team-a",
            "shop",
            "2026-01-03T00:00:00Z",
            json!({
                "parentRefs": [{"name": "edge", "namespace": "infra", "sectionName": "shop"}],
                "rules": default_rules("svc-a")
            }),
        ),
    ];
    let translation = translate_k8s_objects(&objects, options()).expect("translation");
    assert_data_plane_accepts(&translation.config);
    let shop = conditions(&objects, "team-a", "shop");
    assert_eq!(condition(&shop, "Conflicted")["status"], "True");
}

#[test]
fn one_route_with_overlapping_wildcard_hostnames_publishes_an_accepted_snapshot() {
    // One route, two overlapping wildcards on one path: the data plane would
    // refuse the two proxies together, so the route keeps one claim.
    let objects = vec![
        gateway_class(),
        edge_gateway(hostless_http_listener()),
        route(
            "team-a",
            "wild",
            "2026-01-02T00:00:00Z",
            &["*.example.com", "*.shop.example.com"],
            default_rules("svc-a"),
        ),
    ];
    let translation = translate_k8s_objects(&objects, options()).expect("translation");
    assert_data_plane_accepts(&translation.config);
    assert_eq!(
        translation.config.proxies.len(),
        1,
        "{:?}",
        translation.config.proxies
    );
    let wild = conditions(&objects, "team-a", "wild");
    assert_eq!(condition(&wild, "Conflicted")["status"], "True");
    // One claim still serves, so the route stays accepted.
    assert_eq!(condition(&wild, "Accepted")["status"], "True");
}

#[test]
fn one_route_on_hostless_and_hostname_listeners_sharing_a_port_publishes_an_accepted_snapshot() {
    let objects = vec![
        gateway_class(),
        edge_gateway(json!([
            {
                "name": "default",
                "port": 80,
                "protocol": "HTTP",
                "allowedRoutes": {"namespaces": {"from": "All"}}
            },
            {
                "name": "shop",
                "port": 80,
                "protocol": "HTTP",
                "hostname": "shop.example.com",
                "allowedRoutes": {"namespaces": {"from": "All"}}
            }
        ])),
        object(
            "HTTPRoute",
            "team-a",
            "both",
            "2026-01-02T00:00:00Z",
            json!({
                "parentRefs": [
                    {"name": "edge", "namespace": "infra", "sectionName": "default"},
                    {"name": "edge", "namespace": "infra", "sectionName": "shop"}
                ],
                "rules": default_rules("svc-a")
            }),
        ),
    ];
    let translation = translate_k8s_objects(&objects, options()).expect("translation");
    assert_data_plane_accepts(&translation.config);
}

fn on_gateway(mut route: K8sObject, gateway: &str) -> K8sObject {
    route.spec["parentRefs"] = json!([{"name": gateway, "namespace": "infra"}]);
    route
}

#[test]
fn claims_refused_for_listener_ambiguity_do_not_take_the_slot_from_a_hostless_route() {
    // Two Gateways in one namespace share port 80. Identical-host claims from
    // both are refused at materialization (one slot, two listeners), so they
    // must not also displace the hostless route that main kept serving.
    let mut second_gateway = edge_gateway(hostless_http_listener());
    second_gateway.metadata.name = "edge-2".to_string();
    let objects = vec![
        gateway_class(),
        edge_gateway(hostless_http_listener()),
        second_gateway,
        route(
            "team-a",
            "app-on-edge",
            "2026-01-02T00:00:00Z",
            &["app.example.com"],
            default_rules("svc-a"),
        ),
        on_gateway(
            route(
                "team-a",
                "app-on-edge-2",
                "2026-01-02T00:00:01Z",
                &["app.example.com"],
                default_rules("svc-a2"),
            ),
            "edge-2",
        ),
        route(
            "team-b",
            "default-site",
            "2026-01-03T00:00:00Z",
            &[],
            default_rules("svc-b"),
        ),
    ];
    let translation = translate_k8s_objects(&objects, options()).expect("translation");
    assert_data_plane_accepts(&translation.config);
    assert_eq!(
        served_hosts(&translation.config),
        vec![Vec::<String>::new()],
        "the hostless route keeps serving: {:?}",
        translation.config.proxies
    );
    let default_site = conditions(&objects, "team-b", "default-site");
    assert_eq!(condition(&default_site, "Accepted")["status"], "True");
}

/// `mixed` loses the listener to the older GRPCRoute (cross-kind arbitration
/// is whole-route on a listener), so it is not on that listener at all and
/// its identical `*.example.org` claim cannot keep `org` off it (issue #7845).
/// `org` serves, and as the older route it keeps the overlapping nested
/// wildcard from `shop`: every slot is lost only to a route that is served.
#[test]
fn a_cross_kind_loser_does_not_keep_its_identical_claim_from_another_route() {
    let grpc = {
        let mut route = route(
            "team-a",
            "grpc",
            "2026-01-02T00:00:00Z",
            &["grpc.example.com"],
            default_rules("svc-grpc"),
        );
        route.kind = "GRPCRoute".to_string();
        route
    };
    let objects = vec![
        gateway_class(),
        edge_gateway(hostless_http_listener()),
        grpc,
        route(
            "team-a",
            "mixed",
            "2026-01-03T00:00:00Z",
            &["grpc.example.com", "*.example.org"],
            default_rules("svc-mixed"),
        ),
        route(
            "team-a",
            "org",
            "2026-01-04T00:00:00Z",
            &["*.example.org"],
            default_rules("svc-org"),
        ),
        route(
            "team-b",
            "shop",
            "2026-01-05T00:00:00Z",
            &["*.shop.example.org"],
            default_rules("svc-shop"),
        ),
    ];
    let translation = translate_k8s_objects(&objects, options()).expect("translation");
    assert_data_plane_accepts(&translation.config);
    let conflicts = gateway_api_route_conflicts(&objects, &options());
    assert!(
        !conflicts
            .iter()
            .any(|conflict| conflict.loser.name == "org"),
        "a cross-kind loser cannot keep `org` off the listener: {conflicts:?}"
    );
    assert!(
        served_hosts(&translation.config).contains(&vec!["*.example.org".to_string()]),
        "`org` serves *.example.org: {:?}",
        translation.config.proxies
    );
    assert!(
        conflicts
            .iter()
            .filter(|conflict| conflict.loser.name == "shop")
            .all(|conflict| conflict.winner.name == "org"),
        "`shop` loses its slot only to the served, older `org`: {conflicts:?}"
    );
}

#[test]
fn a_rule_that_publishes_no_proxy_cannot_take_the_slot() {
    // `rules: [{}]` has no backend and no action: materialization skips it,
    // so it must not displace a newer route that does publish.
    let objects = vec![
        gateway_class(),
        edge_gateway(hostless_http_listener()),
        route(
            "team-b",
            "empty-default",
            "2026-01-02T00:00:00Z",
            &[],
            json!([{}]),
        ),
        route(
            "team-a",
            "shop",
            "2026-01-03T00:00:00Z",
            &["shop.example.com"],
            default_rules("svc-a"),
        ),
    ];
    let translation = translate_k8s_objects(&objects, options()).expect("translation");
    assert_data_plane_accepts(&translation.config);
    assert_eq!(
        served_hosts(&translation.config),
        vec![vec!["shop.example.com".to_string()]]
    );
    let shop = conditions(&objects, "team-a", "shop");
    assert_eq!(condition(&shop, "Accepted")["status"], "True");
}

#[test]
fn a_gamma_service_route_does_not_take_a_gateway_route_table_slot() {
    let service = K8sObject {
        api_version: "v1".to_string(),
        kind: "Service".to_string(),
        spec: json!({
            "selector": {"app": "reviews"},
            "ports": [{"name": "http", "port": 8080, "protocol": "TCP"}],
            "clusterIP": "10.96.0.10"
        }),
        ..object(
            "Service",
            "team-a",
            "reviews",
            "2026-01-01T00:00:00Z",
            json!({}),
        )
    };
    let mut mesh = route(
        "team-a",
        "mesh",
        "2026-01-02T00:00:00Z",
        &[],
        json!([{
            "matches": [{"path": {"type": "PathPrefix", "value": "/api"}}],
            "backendRefs": [{"name": "reviews", "port": 8080}]
        }]),
    );
    mesh.spec["parentRefs"] = json!([{"group": "", "kind": "Service", "name": "reviews"}]);
    let mut shop = route(
        "team-a",
        "shop",
        "2026-01-03T00:00:00Z",
        &["shop.example.com"],
        json!([{
            "matches": [{"path": {"type": "PathPrefix", "value": "/api"}}],
            "backendRefs": [{"name": "svc-a", "port": 80}]
        }]),
    );
    shop.spec.as_object_mut().unwrap().remove("parentRefs");
    let objects = vec![gateway_class(), service, mesh, shop];
    let conflicts = gateway_api_route_conflicts(&objects, &options());
    assert!(
        !conflicts
            .iter()
            .any(|conflict| conflict.loser.name == "shop" && conflict.winner.name == "mesh"),
        "a GAMMA Service route compiles into its own dispatch proxy: {conflicts:?}"
    );
}

fn parent_conditions(
    objects: &[K8sObject],
    namespace: &str,
    name: &str,
    parent_name: &str,
) -> Vec<Value> {
    let conflicts = gateway_api_route_conflicts(objects, &options());
    let updates = plan_gateway_api_status_updates(objects, options(), &conflicts);
    let update = updates
        .iter()
        .find(|update| {
            update.kind == "HTTPRoute" && update.namespace == namespace && update.name == name
        })
        .unwrap_or_else(|| panic!("expected status for {namespace}/{name}: {updates:?}"));
    update.status["parents"]
        .as_array()
        .expect("route parents")
        .iter()
        .find(|parent| parent["parentRef"]["name"] == parent_name)
        .unwrap_or_else(|| panic!("no {parent_name} parent for {namespace}/{name}"))["conditions"]
        .as_array()
        .expect("parent conditions")
        .clone()
}

#[test]
fn hostless_route_whose_parents_span_namespaces_is_arbitrated_per_serving_namespace() {
    // The shared Gateway in `infra` serves a hostless default listener and a
    // hostname listener on one port; an older default-site route owns `/` on
    // the hostless one. A newer hostless route attaches both to a hostless
    // listener of its own Gateway in `team-a` and to the shared hostname
    // listener. Across both parents its effective hostnames collapse to
    // catch-all, but in `infra` it materializes a `shop.example.com` proxy on
    // `/` port 80 beside the default site's hostless proxy: the claim must be
    // derived and arbitrated per serving namespace, or every data plane
    // refuses the snapshot.
    let tenant_gateway = object(
        "Gateway",
        "team-a",
        "own",
        "2026-01-01T00:00:00Z",
        json!({
            "gatewayClassName": "ferrum",
            "listeners": [{
                "name": "http",
                "port": 80,
                "protocol": "HTTP",
                "allowedRoutes": {"namespaces": {"from": "Same"}}
            }]
        }),
    );
    let shared_gateway = edge_gateway(json!([
        {
            "name": "default",
            "port": 80,
            "protocol": "HTTP",
            "allowedRoutes": {"namespaces": {"from": "All"}}
        },
        {
            "name": "shop",
            "port": 80,
            "protocol": "HTTP",
            "hostname": "shop.example.com",
            "allowedRoutes": {"namespaces": {"from": "All"}}
        }
    ]));
    let default_site = object(
        "HTTPRoute",
        "team-b",
        "default-site",
        "2026-01-02T00:00:00Z",
        json!({
            "parentRefs": [{"name": "edge", "namespace": "infra", "sectionName": "default"}],
            "rules": default_rules("svc-b")
        }),
    );
    let spanning = object(
        "HTTPRoute",
        "team-a",
        "spanning",
        "2026-01-03T00:00:00Z",
        json!({
            "parentRefs": [
                {"name": "own", "namespace": "team-a"},
                {"name": "edge", "namespace": "infra", "sectionName": "shop"}
            ],
            "rules": default_rules("svc-a")
        }),
    );
    let objects = vec![
        gateway_class(),
        shared_gateway.clone(),
        tenant_gateway.clone(),
        default_site.clone(),
        spanning.clone(),
    ];

    let translation = translate_k8s_objects(&objects, options()).expect("translation");
    assert_data_plane_accepts(&translation.config);
    let hosts_in = |config: &GatewayConfig, namespace: &str| -> Vec<Vec<String>> {
        let mut hosts: Vec<Vec<String>> = config
            .proxies
            .iter()
            .filter(|proxy| proxy.namespace == namespace)
            .map(|proxy| proxy.hosts.clone())
            .collect();
        hosts.sort();
        hosts
    };
    assert_eq!(
        hosts_in(&translation.config, "infra"),
        vec![Vec::<String>::new()],
        "only the older default site keeps `/` on the shared port: {:?}",
        translation.config.proxies
    );
    assert_eq!(
        hosts_in(&translation.config, "team-a"),
        vec![Vec::<String>::new()],
        "the newer route still serves on its own Gateway"
    );

    let conflicts = gateway_api_route_conflicts(&objects, &options());
    assert!(
        conflicts
            .iter()
            .any(|conflict| conflict.loser.name == "spanning"
                && conflict.winner.name == "default-site"
                && conflict.key.hostname == "shop.example.com"),
        "the per-namespace claim is arbitrated: {conflicts:?}"
    );
    let shared_parent = parent_conditions(&objects, "team-a", "spanning", "edge");
    assert_eq!(condition(&shared_parent, "Conflicted")["status"], "True");
    let own_parent = parent_conditions(&objects, "team-a", "spanning", "own");
    assert_eq!(condition(&own_parent, "Conflicted")["status"], "False");
    let victim = parent_conditions(&objects, "team-b", "default-site", "edge");
    assert_eq!(condition(&victim, "Programmed")["status"], "True");
    assert_eq!(condition(&victim, "Conflicted")["status"], "False");

    // Object order does not change the outcome.
    let reversed = translate_k8s_objects(
        &[
            spanning,
            default_site,
            tenant_gateway,
            shared_gateway,
            gateway_class(),
        ],
        options(),
    )
    .expect("translation");
    assert_data_plane_accepts(&reversed.config);
    assert_eq!(
        hosts_in(&reversed.config, "infra"),
        hosts_in(&translation.config, "infra")
    );
}

#[test]
fn an_inert_rule_on_a_second_gateway_cannot_exempt_a_hostname_claim_from_arbitration() {
    // `edge` and `edge-2` share port 80 in `infra`. A rule that publishes
    // nothing (`request: 0s` disables the timeout, and there is no backend)
    // must not count as a second listener's claim on `shop.example.com`: that
    // would exempt the real `shop.example.com` claim on `edge` from host
    // arbitration while it still publishes beside the hostless default site.
    let mut second_gateway = edge_gateway(hostless_http_listener());
    second_gateway.metadata.name = "edge-2".to_string();
    let objects = vec![
        gateway_class(),
        edge_gateway(hostless_http_listener()),
        second_gateway,
        route(
            "team-a",
            "shop",
            "2026-01-02T00:00:00Z",
            &["shop.example.com"],
            default_rules("svc-a"),
        ),
        route(
            "team-b",
            "default-site",
            "2026-01-03T00:00:00Z",
            &[],
            default_rules("svc-b"),
        ),
        on_gateway(
            route(
                "team-b",
                "inert",
                "2026-01-04T00:00:00Z",
                &["shop.example.com"],
                json!([{"timeouts": {"request": "0s"}}]),
            ),
            "edge-2",
        ),
    ];
    let translation = translate_k8s_objects(&objects, options()).expect("translation");
    assert_data_plane_accepts(&translation.config);
    assert_eq!(
        served_hosts(&translation.config),
        vec![vec!["shop.example.com".to_string()]],
        "the older hostname route keeps `/`: {:?}",
        translation.config.proxies
    );
}

#[test]
fn a_hostname_spelled_differently_from_its_proxy_is_still_arbitrated() {
    // Conflict keys and proxies must name one hostname spelling, or the loss
    // recorded on the key misses the proxy materialization publishes.
    let objects = vec![
        gateway_class(),
        edge_gateway(hostless_http_listener()),
        route(
            "team-b",
            "default-site",
            "2026-01-02T00:00:00Z",
            &[],
            default_rules("svc-b"),
        ),
        route(
            "team-a",
            "shop",
            "2026-01-03T00:00:00Z",
            &["Shop.Example.com."],
            default_rules("svc-a"),
        ),
    ];
    let translation = translate_k8s_objects(&objects, options()).expect("translation");
    assert_data_plane_accepts(&translation.config);
    assert_eq!(
        served_hosts(&translation.config),
        vec![Vec::<String>::new()]
    );
}

#[test]
fn a_route_proxy_overlapping_a_virtual_service_proxy_is_refused_not_published() {
    // A parentless hostless HTTPRoute and a VirtualService for one hostname in
    // the same namespace both publish port-agnostic proxies on `/`. Gateway
    // API arbitration never sees the VirtualService, so the materialization
    // backstop must refuse the route proxy instead of publishing a pair every
    // data plane refuses.
    let virtual_service = K8sObject {
        api_version: "networking.istio.io/v1".to_string(),
        ..object(
            "VirtualService",
            "team-a",
            "shop",
            "2026-01-01T00:00:00Z",
            json!({
                "hosts": ["shop.example.com"],
                "http": [{
                    "match": [{"uri": {"prefix": "/"}}],
                    "route": [{"destination": {"host": "svc-a", "port": {"number": 80}}}]
                }]
            }),
        )
    };
    let mut legacy = route(
        "team-a",
        "legacy",
        "2026-01-02T00:00:00Z",
        &[],
        default_rules("svc-b"),
    );
    legacy
        .spec
        .as_object_mut()
        .expect("route spec")
        .remove("parentRefs");
    let objects = vec![gateway_class(), virtual_service, legacy];
    let translation = translate_k8s_objects(&objects, options()).expect("translation");
    assert_data_plane_accepts(&translation.config);
    assert!(
        translation
            .config
            .proxies
            .iter()
            .any(|proxy| proxy.hosts == vec!["shop.example.com".to_string()]),
        "the VirtualService keeps serving: {:?}",
        translation.config.proxies
    );
}

#[test]
fn a_hostname_differing_only_in_case_from_a_virtual_service_host_is_refused() {
    // Hosts are lowercased when the translation is finalized, so the backstop
    // must compare them as published, not as declared.
    let virtual_service = K8sObject {
        api_version: "networking.istio.io/v1".to_string(),
        ..object(
            "VirtualService",
            "team-a",
            "shop",
            "2026-01-01T00:00:00Z",
            json!({
                "hosts": ["Shop.Example.com"],
                "http": [{
                    "match": [{"uri": {"prefix": "/"}}],
                    "route": [{"destination": {"host": "svc-a", "port": {"number": 80}}}]
                }]
            }),
        )
    };
    let mut legacy = route(
        "team-a",
        "legacy",
        "2026-01-02T00:00:00Z",
        &["shop.example.com"],
        default_rules("svc-b"),
    );
    legacy
        .spec
        .as_object_mut()
        .expect("route spec")
        .remove("parentRefs");
    let objects = vec![gateway_class(), virtual_service, legacy];
    let translation = translate_k8s_objects(&objects, options()).expect("translation");
    assert_data_plane_accepts(&translation.config);
}

#[test]
fn a_gamma_route_does_not_publish_beside_a_hostless_route_in_its_namespace() {
    // A GAMMA route compiles into its Service's `/` dispatch proxy, which the
    // data plane refuses beside a hostless proxy on `/` in the same namespace.
    let service = K8sObject {
        api_version: "v1".to_string(),
        kind: "Service".to_string(),
        spec: json!({
            "selector": {"app": "reviews"},
            "ports": [{"name": "http", "port": 8080, "protocol": "TCP"}],
            "clusterIP": "10.96.0.10"
        }),
        ..object(
            "Service",
            "team-a",
            "reviews",
            "2026-01-01T00:00:00Z",
            json!({}),
        )
    };
    let mut legacy = route(
        "team-a",
        "legacy",
        "2026-01-02T00:00:00Z",
        &[],
        default_rules("svc-b"),
    );
    legacy
        .spec
        .as_object_mut()
        .expect("route spec")
        .remove("parentRefs");
    let mut mesh = route(
        "team-a",
        "mesh",
        "2026-01-03T00:00:00Z",
        &[],
        json!([{"backendRefs": [{"name": "reviews", "port": 8080}]}]),
    );
    mesh.spec["parentRefs"] = json!([{"group": "", "kind": "Service", "name": "reviews"}]);
    let objects = vec![gateway_class(), service, legacy, mesh];
    let translation = translate_k8s_objects(&objects, options()).expect("translation");
    assert_data_plane_accepts(&translation.config);
    assert!(
        translation
            .config
            .proxies
            .iter()
            .any(|proxy| proxy.hosts.is_empty()),
        "the hostless route keeps serving: {:?}",
        translation.config.proxies
    );
}

#[test]
fn an_inert_match_beside_a_match_that_lost_its_slot_cannot_take_the_path() {
    // `default-b`'s GET loses to the identical (inert) GET of `default-a`, and
    // its POST rule publishes nothing, so neither hostless route serves `/`
    // and the newer hostname route must keep it.
    let get = json!({"path": {"type": "PathPrefix", "value": "/"}, "method": "GET"});
    let post = json!({"path": {"type": "PathPrefix", "value": "/"}, "method": "POST"});
    let objects = vec![
        gateway_class(),
        edge_gateway(hostless_http_listener()),
        route(
            "team-b",
            "default-a",
            "2026-01-02T00:00:00Z",
            &[],
            json!([{"matches": [get.clone()]}]),
        ),
        route(
            "team-b",
            "default-b",
            "2026-01-03T00:00:00Z",
            &[],
            json!([
                {"matches": [get], "backendRefs": [{"name": "svc-b", "port": 80}]},
                {"matches": [post]}
            ]),
        ),
        route(
            "team-a",
            "shop",
            "2026-01-04T00:00:00Z",
            &["shop.example.com"],
            default_rules("svc-a"),
        ),
    ];
    let translation = translate_k8s_objects(&objects, options()).expect("translation");
    assert_data_plane_accepts(&translation.config);
    assert_eq!(
        served_hosts(&translation.config),
        vec![vec!["shop.example.com".to_string()]],
        "{:?}",
        translation.config.proxies
    );
}

fn gateway(name: &str, listeners: Value) -> K8sObject {
    let mut gateway = edge_gateway(listeners);
    gateway.metadata.name = name.to_string();
    gateway
}

fn http_listener(name: &str, port: u16, hostname: Option<&str>) -> Value {
    let mut listener = json!({
        "name": name,
        "port": port,
        "protocol": "HTTP",
        "allowedRoutes": {"namespaces": {"from": "All"}}
    });
    if let Some(hostname) = hostname {
        listener["hostname"] = json!(hostname);
    }
    listener
}

fn path_rule(path: &str, service: &str) -> Value {
    json!({
        "matches": [{"path": {"type": "PathPrefix", "value": path}}],
        "backendRefs": [{"name": service, "port": 80}]
    })
}

fn grpc_route(name: &str, created: &str, gateway: &str, section: Option<&str>) -> K8sObject {
    let mut parent = json!({"name": gateway, "namespace": "infra"});
    if let Some(section) = section {
        parent["sectionName"] = json!(section);
    }
    object(
        "GRPCRoute",
        "team-b",
        name,
        created,
        json!({
            "parentRefs": [parent],
            "rules": [{
                "matches": [{"method": {"service": "demo.Echo", "method": "Call"}}],
                "backendRefs": [{"name": "svc-grpc", "port": 80}]
            }]
        }),
    )
}

/// `(status, message)` of one condition of a route with a single parentRef.
fn route_condition(
    objects: &[K8sObject],
    kind: &str,
    name: &str,
    wanted: &str,
) -> (String, String) {
    let conflicts = gateway_api_route_conflicts(objects, &options());
    let updates = plan_gateway_api_status_updates(objects, options(), &conflicts);
    let update = updates
        .iter()
        .find(|update| update.kind == kind && update.name == name)
        .unwrap_or_else(|| panic!("expected status for {kind} {name}: {updates:?}"));
    let conditions = update.status["parents"][0]["conditions"]
        .as_array()
        .expect("parent conditions");
    let found = condition(conditions, wanted);
    (
        found["status"].as_str().unwrap_or_default().to_string(),
        found["message"].as_str().unwrap_or_default().to_string(),
    )
}

/// Gateway A serves port 8095 without a hostname. Gateway B serves port 8096
/// without one and `app.example.com` on port 8095, so both share one route
/// table on 8095. `mid-hostless` reaches B's 8095 listener as
/// `app.example.com` and loses `/hn` there to `old-catchall`.
fn withdrawn_http_claim_objects() -> Vec<K8sObject> {
    vec![
        gateway_class(),
        gateway("gw-a", json!([http_listener("all", 8095, None)])),
        gateway(
            "gw-b",
            json!([
                http_listener("all", 8096, None),
                http_listener("app", 8095, Some("app.example.com"))
            ]),
        ),
        on_gateway(
            route(
                "team-a",
                "old-catchall",
                "2026-01-02T00:00:00Z",
                &[],
                json!([path_rule("/hn", "svc-old")]),
            ),
            "gw-a",
        ),
        on_gateway(
            route(
                "team-a",
                "mid-hostless",
                "2026-01-03T00:00:00Z",
                &[],
                json!([path_rule("/hn", "svc-mid")]),
            ),
            "gw-b",
        ),
        grpc_route("new-grpc", "2026-01-04T00:00:00Z", "gw-b", Some("app")),
    ]
}

/// Issue #8091: an HTTPRoute that lost its only claim on a listener to an older
/// route on another Gateway serves nothing there, so it must not keep a
/// GRPCRoute off that listener.
#[test]
fn a_route_withdrawn_from_a_listener_does_not_keep_the_other_kind_off_it() {
    let objects = withdrawn_http_claim_objects();
    let translation = translate_k8s_objects(&objects, options()).expect("translation");
    assert_data_plane_accepts(&translation.config);
    let on_shared_port: Vec<_> = translation
        .config
        .proxies
        .iter()
        .filter(|proxy| proxy.listen_port == Some(8095))
        .map(|proxy| (proxy.hosts.clone(), proxy.listen_path.clone()))
        .collect();
    assert_eq!(on_shared_port.len(), 2, "{on_shared_port:?}");
    assert!(
        on_shared_port.contains(&(Vec::new(), Some("/hn".to_string()))),
        "the oldest route keeps its path: {on_shared_port:?}"
    );
    assert!(
        on_shared_port
            .iter()
            .any(|(hosts, _)| hosts == &["app.example.com".to_string()]),
        "the GRPCRoute serves the listener nothing else serves: {on_shared_port:?}"
    );

    for (kind, name, conflicted) in [
        ("HTTPRoute", "old-catchall", "False"),
        // It still serves `/hn` on port 8096.
        ("HTTPRoute", "mid-hostless", "True"),
        ("GRPCRoute", "new-grpc", "False"),
    ] {
        assert_eq!(
            route_condition(&objects, kind, name, "Conflicted").0,
            conflicted,
            "{name}"
        );
        assert_eq!(
            route_condition(&objects, kind, name, "Programmed").0,
            "True",
            "{name}"
        );
    }
}

/// The claim that comes back is a full claim: it takes the listener from a
/// newer HTTPRoute, which is the only route it beats there.
#[test]
fn a_route_that_keeps_its_listener_after_all_wins_it_from_newer_routes() {
    let mut objects = withdrawn_http_claim_objects();
    let mut late = on_gateway(
        route(
            "team-a",
            "late",
            "2026-01-05T00:00:00Z",
            &[],
            json!([path_rule("/late", "svc-late")]),
        ),
        "gw-b",
    );
    late.spec["parentRefs"][0]["sectionName"] = json!("app");
    objects.push(late);

    for reversed in [false, true] {
        if reversed {
            objects.reverse();
        }
        let translation = translate_k8s_objects(&objects, options()).expect("translation");
        assert_data_plane_accepts(&translation.config);
        let conflicts: Vec<(&str, &str)> = translation
            .route_conflicts
            .iter()
            .map(|conflict| (conflict.loser.name.as_str(), conflict.winner.name.as_str()))
            .collect();
        assert_eq!(
            conflicts,
            vec![("late", "new-grpc"), ("mid-hostless", "old-catchall")]
        );
        assert!(
            !translation
                .config
                .proxies
                .iter()
                .any(|proxy| proxy.listen_path.as_deref() == Some("/late")),
            "{:?}",
            translation.config.proxies
        );
    }
}

/// Two HTTPRoutes on one route-table slot from two listeners are both refused
/// when they materialize, so neither keeps a GRPCRoute off its listener.
#[test]
fn a_claim_refused_for_listener_ambiguity_does_not_keep_the_other_kind_off_its_listener() {
    let on_section = |name: &str, created: &str, section: &str| {
        let mut route = route(
            "team-a",
            name,
            created,
            &["app.example.com"],
            json!([path_rule("/shared", "svc-a")]),
        );
        route.spec["parentRefs"][0]["sectionName"] = json!(section);
        route
    };
    let objects = vec![
        gateway_class(),
        edge_gateway(json!([
            http_listener("wild", 80, Some("*.example.com")),
            http_listener("app", 80, Some("app.example.com"))
        ])),
        on_section("on-wild", "2026-01-02T00:00:00Z", "wild"),
        on_section("on-app", "2026-01-03T00:00:00Z", "app"),
        grpc_route("new-grpc", "2026-01-04T00:00:00Z", "edge", Some("app")),
    ];
    let translation = translate_k8s_objects(&objects, options()).expect("translation");
    assert_data_plane_accepts(&translation.config);
    assert!(
        !translation
            .config
            .proxies
            .iter()
            .any(|proxy| proxy.listen_path.as_deref() == Some("/shared")),
        "the ambiguous slot stays refused: {:?}",
        translation.config.proxies
    );
    assert_eq!(
        served_hosts(&translation.config),
        vec![vec!["app.example.com".to_string()]],
        "{:?}",
        translation.config.proxies
    );
    assert_eq!(
        route_condition(&objects, "GRPCRoute", "new-grpc", "Programmed").0,
        "True"
    );
}

/// Over many generated snapshots: every data plane accepts the result, it does
/// not depend on object order, and a claim is only ever lost to a route that is
/// served.
#[test]
fn every_withdrawn_claim_lost_to_a_route_that_is_served() {
    let mut seed = 0x9e37_79b9u32;
    let mut pick = move |choices: usize| {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (seed >> 16) as usize % choices
    };
    let mut lost_claims = 0usize;
    for snapshot in 0..80 {
        // No two listeners can claim one route-table slot here: on port 8095
        // only `gw-b` serves `app.example.com`, and nothing else.
        let mut objects = vec![
            gateway_class(),
            gateway("gw-a", json!([http_listener("all", 8095, None)])),
            gateway(
                "gw-b",
                json!([
                    http_listener("all", 8096, None),
                    http_listener("app", 8095, Some("app.example.com"))
                ]),
            ),
        ];
        for index in 0..9 {
            let name = format!("route-{index}");
            let created = format!("2026-01-02T00:00:0{}Z", pick(6));
            let parents = pick(3);
            let hostnames: &[&str] = match (parents, pick(3)) {
                (0, 1) => &["other.example.com"],
                (0, 2) => &["*.other.example.com"],
                (1, 1 | 2) => &["app.example.com"],
                _ => &[],
            };
            let mut route = if pick(2) == 0 {
                let first = ["/a", "/b"][pick(2)];
                let second = ["/c", "/d"][pick(2)];
                route(
                    "team-a",
                    &name,
                    &created,
                    hostnames,
                    json!([path_rule(first, "svc-a"), path_rule(second, "svc-b")]),
                )
            } else {
                let mut route = grpc_route(&name, &created, "gw-a", None);
                if !hostnames.is_empty() {
                    route.spec["hostnames"] = json!(hostnames);
                }
                route
            };
            route.spec["parentRefs"] = match parents {
                0 => json!([{"name": "gw-a", "namespace": "infra"}]),
                1 => json!([{"name": "gw-b", "namespace": "infra"}]),
                _ => json!([
                    {"name": "gw-a", "namespace": "infra"},
                    {"name": "gw-b", "namespace": "infra"}
                ]),
            };
            objects.push(route);
        }

        let translation = translate_k8s_objects(&objects, options()).expect("translation");
        assert_data_plane_accepts(&translation.config);
        for conflict in &translation.route_conflicts {
            assert!(
                translation
                    .materialized_route_parents
                    .iter()
                    .any(|parent| parent.route == conflict.winner),
                "snapshot {snapshot}: {:?} lost to a route that serves nothing: {conflict:?}",
                conflict.loser
            );
        }
        lost_claims += translation.route_conflicts.len();

        objects.reverse();
        let reversed = translate_k8s_objects(&objects, options()).expect("translation");
        assert_data_plane_accepts(&reversed.config);
        assert_eq!(
            translation.route_conflicts, reversed.route_conflicts,
            "snapshot {snapshot}"
        );
    }
    assert!(lost_claims > 0, "the generated snapshots must conflict");
}
