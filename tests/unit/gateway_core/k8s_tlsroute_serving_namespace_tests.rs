//! `TLSRoute` SNI claims are arbitrated per serving namespace.
//!
//! A data plane loads one namespace and applies `validate_stream_proxies()` to
//! that namespace's proxies only. Two TLSRoutes compete for an SNI hostname
//! when they materialize in one namespace, whatever Gateway or ListenerSet they
//! attach through, and never when they materialize in different ones.

use std::collections::HashMap;

use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslation, K8sTranslationOptions, translate_k8s_objects,
};
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::k8s_controller::status::plan_gateway_api_status_updates;
use serde_json::{Value, json};

const TLS_PORT: u16 = 9443;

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
            uid: format!("{namespace}-{kind}-{name}"),
            namespace: namespace.to_string(),
            generation: Some(1),
            labels: HashMap::new(),
            annotations: HashMap::new(),
            creation_timestamp: Some(created.to_string()),
            deletion_timestamp: None,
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

/// One TLS Passthrough listener named `tls` on [`TLS_PORT`].
fn passthrough_listener(hostname: Option<&str>) -> Value {
    let mut listener = json!({
        "name": "tls",
        "port": TLS_PORT,
        "protocol": "TLS",
        "tls": {"mode": "Passthrough"},
        "allowedRoutes": {"namespaces": {"from": "All"}}
    });
    if let Some(hostname) = hostname {
        listener["hostname"] = json!(hostname);
    }
    listener
}

fn gateway(namespace: &str, listener_hostname: Option<&str>) -> K8sObject {
    named_gateway(namespace, "edge", listener_hostname)
}

fn named_gateway(namespace: &str, name: &str, listener_hostname: Option<&str>) -> K8sObject {
    object(
        "Gateway",
        namespace,
        name,
        "2026-01-01T00:00:00Z",
        json!({
            "gatewayClassName": "ferrum",
            "allowedListeners": {"namespaces": {"from": "All"}},
            "listeners": [passthrough_listener(listener_hostname)]
        }),
    )
}

fn gateway_parent(namespace: &str) -> Value {
    json!({"name": "edge", "namespace": namespace, "sectionName": "tls"})
}

fn tls_route(
    namespace: &str,
    name: &str,
    created: &str,
    parent_refs: Value,
    hostnames: &[&str],
) -> K8sObject {
    let mut spec = json!({
        "parentRefs": parent_refs,
        "rules": [{"backendRefs": [{"name": format!("svc-{name}"), "port": 9001}]}]
    });
    if !hostnames.is_empty() {
        spec["hostnames"] = json!(hostnames);
    }
    object("TLSRoute", namespace, name, created, spec)
}

/// The published proxies as sorted `(namespace, SNI hosts, backend)` rows.
fn served(translation: &K8sTranslation) -> Vec<(String, Vec<String>, String)> {
    let mut rows: Vec<(String, Vec<String>, String)> = translation
        .config
        .proxies
        .iter()
        .map(|proxy| {
            assert_eq!(proxy.listen_port, Some(TLS_PORT), "{:?}", proxy.id);
            (
                proxy.namespace.clone(),
                proxy.hosts.clone(),
                proxy.backend_host.clone(),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn row(namespace: &str, hosts: &[&str], backend: &str) -> (String, Vec<String>, String) {
    (
        namespace.to_string(),
        hosts.iter().map(|host| host.to_string()).collect(),
        format!("{backend}.svc.cluster.local"),
    )
}

/// One condition of the route parent in `parent_namespace`, as
/// `"{status}/{reason}"`: a route that never attached is not programmed either,
/// and only the reason tells it from one that lost a conflict.
fn parent_condition(
    objects: &[K8sObject],
    translation: &K8sTranslation,
    (namespace, name): (&str, &str),
    parent_namespace: &str,
    condition_type: &str,
) -> String {
    let updates = plan_gateway_api_status_updates(objects, options(), &translation.route_conflicts);
    let update = updates
        .iter()
        .find(|update| {
            update.kind == "TLSRoute" && update.namespace == namespace && update.name == name
        })
        .unwrap_or_else(|| panic!("no status for {namespace}/{name}: {updates:?}"));
    let parents = update.status["parents"].as_array().expect("route parents");
    let parent = parents
        .iter()
        .find(|parent| parent["parentRef"]["namespace"] == parent_namespace)
        .unwrap_or_else(|| panic!("no parent in {parent_namespace}: {parents:?}"));
    let conditions = parent["conditions"].as_array().expect("parent conditions");
    let condition = conditions
        .iter()
        .find(|condition| condition["type"] == condition_type)
        .unwrap_or_else(|| panic!("no {condition_type} in {conditions:?}"));
    let field = |name: &str| {
        condition[name]
            .as_str()
            .unwrap_or_else(|| panic!("no {name} in {condition:?}"))
    };
    format!("{}/{}", field("status"), field("reason"))
}

fn reversed(objects: &[K8sObject]) -> Vec<K8sObject> {
    objects.iter().rev().cloned().collect()
}

#[test]
fn tls_routes_of_two_serving_namespaces_keep_the_same_port_and_hostname() {
    // Each namespace has its own Gateway, and its own data plane, on one port
    // number. The second case makes the newer route's listener the more
    // specific one, which would win the hostname inside one namespace.
    for (label, newer_listener_hostname, hostnames) in [
        ("same hostname", None, &["db.example.com"][..]),
        (
            "more specific listener",
            Some("db.example.com"),
            &["db.example.com"][..],
        ),
        ("wildcard hostname", None, &["*.example.com"][..]),
        ("catch-all", None, &[][..]),
    ] {
        let objects = vec![
            gateway_class(),
            gateway("team-a", None),
            gateway("team-b", newer_listener_hostname),
            tls_route(
                "team-a",
                "older",
                "2026-01-02T00:00:00Z",
                json!([gateway_parent("team-a")]),
                hostnames,
            ),
            tls_route(
                "team-b",
                "newer",
                "2026-01-03T00:00:00Z",
                json!([gateway_parent("team-b")]),
                hostnames,
            ),
        ];

        for (order, objects) in [
            ("forward", objects.clone()),
            ("reversed", reversed(&objects)),
        ] {
            let translation = translate_k8s_objects(&objects, options()).expect("translation");
            assert_eq!(
                served(&translation),
                vec![
                    row("team-a", hostnames, "svc-older.team-a"),
                    row("team-b", hostnames, "svc-newer.team-b"),
                ],
                "{label}, {order}: both data planes serve their own route"
            );
            assert!(
                translation.route_conflicts.is_empty(),
                "{label}, {order}: {:?}",
                translation.route_conflicts
            );
            for route in [("team-a", "older"), ("team-b", "newer")] {
                assert_eq!(
                    parent_condition(&objects, &translation, route, route.0, "Programmed"),
                    "True/Programmed",
                    "{label}, {order}: {route:?}"
                );
            }
        }
    }
}

#[test]
fn a_tls_route_that_loses_in_one_serving_namespace_keeps_the_other() {
    // `spanning` attaches to its own Gateway and to the shared one. The older
    // route owns the hostname on the shared Gateway only.
    let objects = vec![
        gateway_class(),
        gateway("infra", None),
        gateway("team-b", None),
        tls_route(
            "team-a",
            "older",
            "2026-01-02T00:00:00Z",
            json!([gateway_parent("infra")]),
            &["db.example.com"],
        ),
        tls_route(
            "team-b",
            "spanning",
            "2026-01-03T00:00:00Z",
            json!([gateway_parent("team-b"), gateway_parent("infra")]),
            &["db.example.com"],
        ),
    ];

    for (order, objects) in [
        ("forward", objects.clone()),
        ("reversed", reversed(&objects)),
    ] {
        let translation = translate_k8s_objects(&objects, options()).expect("translation");
        assert_eq!(
            served(&translation),
            vec![
                row("infra", &["db.example.com"], "svc-older.team-a"),
                row("team-b", &["db.example.com"], "svc-spanning.team-b"),
            ],
            "{order}"
        );
        let spanning = ("team-b", "spanning");
        for (parent, programmed, conflicted) in [
            ("team-b", "True/Programmed", "False/NoConflicts"),
            ("infra", "False/Conflicted", "True/Conflicted"),
        ] {
            assert_eq!(
                parent_condition(&objects, &translation, spanning, parent, "Programmed"),
                programmed,
                "{order}: {parent}"
            );
            assert_eq!(
                parent_condition(&objects, &translation, spanning, parent, "Conflicted"),
                conflicted,
                "{order}: {parent}"
            );
        }
    }
}

#[test]
fn a_listenerset_tls_route_still_competes_in_its_gateways_namespace() {
    // The ListenerSet lives in `team-a`, but a Gateway in `infra` serves its
    // listener, so its route shares that data plane's port with a route of
    // another `infra` Gateway. It has to be another Gateway: a ListenerSet
    // listener that overlaps its own parent Gateway's hostname is refused with
    // `HostnameConflict`, and its routes never attach.
    let listenerset = object(
        "ListenerSet",
        "team-a",
        "extra",
        "2026-01-01T00:00:00Z",
        json!({
            "parentRef": {
                "group": "gateway.networking.k8s.io",
                "kind": "Gateway",
                "name": "shared",
                "namespace": "infra"
            },
            "listeners": [passthrough_listener(Some("*.example.com"))]
        }),
    );
    let without_rival = vec![
        gateway_class(),
        gateway("infra", Some("db.example.com")),
        named_gateway("infra", "shared", Some("shared.example.net")),
        listenerset,
        tls_route(
            "team-a",
            "set-route",
            "2026-01-02T00:00:00Z",
            json!([{
                "group": "gateway.networking.k8s.io",
                "kind": "ListenerSet",
                "name": "extra",
                "namespace": "team-a",
                "sectionName": "tls"
            }]),
            &["db.example.com"],
        ),
    ];
    let set_route = ("team-a", "set-route");

    // On its own, the route is attached and served by `infra`.
    let translation = translate_k8s_objects(&without_rival, options()).expect("translation");
    assert_eq!(
        served(&translation),
        vec![row("infra", &["db.example.com"], "svc-set-route.team-a")]
    );
    assert_eq!(
        parent_condition(
            &without_rival,
            &translation,
            set_route,
            "team-a",
            "Programmed"
        ),
        "True/Programmed"
    );

    let mut objects = without_rival;
    objects.push(tls_route(
        "infra",
        "gateway-route",
        "2026-01-03T00:00:00Z",
        json!([gateway_parent("infra")]),
        &["db.example.com"],
    ));
    for (order, objects) in [
        ("forward", objects.clone()),
        ("reversed", reversed(&objects)),
    ] {
        let translation = translate_k8s_objects(&objects, options()).expect("translation");
        // The more specific listener wins, although its route is newer.
        assert_eq!(
            served(&translation),
            vec![row("infra", &["db.example.com"], "svc-gateway-route.infra")],
            "{order}"
        );
        assert_eq!(translation.config.validate_stream_proxies(), Ok(()));
        for (route, parent, programmed, conflicted) in [
            (
                ("infra", "gateway-route"),
                "infra",
                "True/Programmed",
                "False/NoConflicts",
            ),
            (set_route, "team-a", "False/Conflicted", "True/Conflicted"),
        ] {
            assert_eq!(
                parent_condition(&objects, &translation, route, parent, "Programmed"),
                programmed,
                "{order}: {route:?}"
            );
            assert_eq!(
                parent_condition(&objects, &translation, route, parent, "Conflicted"),
                conflicted,
                "{order}: {route:?}"
            );
        }
    }
}
