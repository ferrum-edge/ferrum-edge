//! A namespace held on its last accepted Kubernetes resources follows what its
//! Gateway listeners admit now.
//!
//! `allowedRoutes` of a listener decides which routes attach to it, and the
//! owner of the Gateway may narrow it while the namespace is held. These tests
//! publish and hold translations the way `k8s_contained_reference_grant_tests`
//! does, with a route from another namespace on the held Gateway.

use serde_json::{Value, json};

use super::k8s_contained_reference_grant_tests::{
    Answer, Harness, NO_BACKEND, gateway, http_route, local, local_backend, object, route_match,
    service_host, team_b,
};
use ferrum_edge::config_sources::k8s::K8sObject;

/// The answer to a request whose route the Gateway does not admit any more.
fn not_admitted() -> Answer {
    Answer::Status(
        500,
        json!({"error": "Gateway API route is not admitted by the Gateway"}).to_string(),
    )
}

/// The `edge` Gateway with one HTTP listener.
fn http_gateway(listener: &str, allowed_routes: Value) -> K8sObject {
    gateway(json!([{
        "name": listener,
        "port": 8080,
        "protocol": "HTTP",
        "allowedRoutes": allowed_routes
    }]))
}

fn from(namespaces: &str) -> Value {
    json!({"namespaces": {"from": namespaces}})
}

/// A route of `team-b` on `/web`, and one of `ferrum` on everything else.
fn guest_and_own_route() -> [K8sObject; 2] {
    [
        http_route(
            "team-b",
            "guest",
            json!([{"matches": [route_match("/web", None)], "backendRefs": [local_backend()]}]),
        ),
        http_route(
            "ferrum",
            "own",
            json!([{"matches": [route_match("/", None)], "backendRefs": [local_backend()]}]),
        ),
    ]
}

fn with_gateway(gateway: K8sObject, routes: &[K8sObject]) -> Vec<K8sObject> {
    let mut objects = vec![gateway];
    objects.extend_from_slice(routes);
    objects
}

#[tokio::test]
async fn a_held_route_is_refused_once_its_namespace_may_not_attach() {
    let harness = Harness::new();
    let routes = guest_and_own_route();
    let open = with_gateway(http_gateway("http", from("All")), &routes);
    let closed = with_gateway(http_gateway("http", from("Same")), &routes);

    harness.serve(&open);
    harness.hold(&open);
    assert_eq!(harness.answer("/web", None).await, team_b("local"));

    harness.hold(&closed);
    assert_eq!(harness.answer("/web", None).await, not_admitted());
    let proxy = harness.route_proxy("/web");
    assert_eq!(
        (proxy.backend_host.as_str(), proxy.backend_port),
        NO_BACKEND
    );
    assert_eq!(
        harness.answer("/", None).await,
        local(),
        "a route of the Gateway's own namespace stays"
    );

    // Held again, with the route admitted or not: it does not come back while
    // the namespace keeps the resources it was withdrawn from.
    for objects in [&closed, &open] {
        harness.hold(objects);
        assert_eq!(harness.answer("/web", None).await, not_admitted());
    }

    // The next accepted translation serves it again.
    harness.serve(&open);
    assert_eq!(harness.answer("/web", None).await, team_b("local"));
}

/// A rule can answer or change a request without naming a backend.
#[tokio::test]
async fn a_held_route_loses_its_redirects_and_splits_too() {
    let harness = Harness::new();
    let route = http_route(
        "team-b",
        "guest",
        json!([
            {
                "matches": [route_match("/old", None)],
                "filters": [{
                    "type": "RequestRedirect",
                    "requestRedirect": {
                        "path": {"type": "ReplaceFullPath", "replaceFullPath": "/new"},
                        "statusCode": 302
                    }
                }]
            },
            {
                "matches": [route_match("/split", None)],
                "backendRefs": [local_backend(), {"name": "other", "port": 8080}]
            },
            {
                "matches": [route_match("/split", Some("a"))],
                "backendRefs": [local_backend(), {"name": "other", "port": 8080}]
            }
        ]),
    );
    let routes = [route];
    harness.serve(&with_gateway(http_gateway("http", from("All")), &routes));
    assert!(matches!(
        harness.answer("/old", None).await,
        Answer::Status(302, _)
    ));
    for variant in [None, Some("a")] {
        assert_eq!(
            harness.answer("/split", variant).await,
            Answer::Upstream(vec![
                (service_host("local", "team-b"), 8080, 1),
                (service_host("other", "team-b"), 8080, 1),
            ])
        );
    }

    harness.hold(&with_gateway(http_gateway("http", from("Same")), &routes));
    assert_eq!(harness.answer("/old", None).await, not_admitted());
    for variant in [None, Some("a")] {
        assert_eq!(harness.answer("/split", variant).await, not_admitted());
    }
    assert_eq!(harness.route_proxy("/split").upstream_id, None);
}

/// Routes of one kind on one listener share a proxy, and only the rules and
/// the default backend of the withdrawn route go.
#[tokio::test]
async fn a_route_sharing_the_proxy_of_a_withdrawn_one_stays() {
    for (own_variant, guest_variant) in [(Some("a"), None), (None, Some("a"))] {
        let harness = Harness::new();
        let route = |namespace: &str, name: &str, variant: Option<&str>| {
            http_route(
                namespace,
                name,
                json!([{"matches": [route_match("/m", variant)], "backendRefs": [local_backend()]}]),
            )
        };
        let routes = [
            route("ferrum", "own", own_variant),
            route("team-b", "guest", guest_variant),
        ];
        harness.serve(&with_gateway(http_gateway("http", from("All")), &routes));
        assert_eq!(harness.answer("/m", own_variant).await, local());
        assert_eq!(harness.answer("/m", guest_variant).await, team_b("local"));

        harness.hold(&with_gateway(http_gateway("http", from("Same")), &routes));
        assert_eq!(harness.answer("/m", own_variant).await, local());
        assert_eq!(harness.answer("/m", guest_variant).await, not_admitted());
    }
}

#[tokio::test]
async fn a_held_route_follows_the_labels_of_its_namespace() {
    let harness = Harness::new();
    let routes = guest_and_own_route();
    let snapshot = |label: Option<&str>| {
        let mut namespace = object("Namespace", "", "team-b", json!({}));
        if let Some(label) = label {
            namespace
                .metadata
                .labels
                .insert("edge".to_string(), label.to_string());
        }
        let selector = json!({
            "namespaces": {"from": "Selector", "selector": {"matchLabels": {"edge": "shared"}}}
        });
        let mut objects = with_gateway(http_gateway("http", selector), &routes);
        objects.push(namespace);
        objects
    };
    harness.serve(&snapshot(Some("shared")));
    harness.hold(&snapshot(Some("shared")));
    assert_eq!(harness.answer("/web", None).await, team_b("local"));

    for label in [Some("private"), None] {
        harness.serve(&snapshot(Some("shared")));
        harness.hold(&snapshot(label));
        assert_eq!(harness.answer("/web", None).await, not_admitted());
    }
}

#[tokio::test]
async fn a_held_route_follows_changes_of_its_listener() {
    let routes = guest_and_own_route();
    let admitted = [
        // A listener without `kinds` takes the routes of its protocol.
        http_gateway("http", from("All")),
        // The owner renamed the listener and still admits the route.
        http_gateway("web", from("All")),
    ];
    let refused = [
        Some(http_gateway("web", from("Same"))),
        Some(http_gateway(
            "http",
            json!({"namespaces": {"from": "All"}, "kinds": [{"kind": "GRPCRoute"}]}),
        )),
        // The Gateway is gone.
        None,
    ];
    let cases = admitted
        .into_iter()
        .map(|gateway| (Some(gateway), team_b("local")))
        .chain(refused.into_iter().map(|gateway| (gateway, not_admitted())));
    for (gateway, expected) in cases {
        let harness = Harness::new();
        harness.serve(&with_gateway(http_gateway("http", from("All")), &routes));
        let context = format!("{gateway:?}");
        let mut objects: Vec<K8sObject> = gateway.into_iter().collect();
        objects.extend_from_slice(&routes);
        harness.hold(&objects);
        assert_eq!(harness.answer("/web", None).await, expected, "{context}");
    }
}

/// A connection has no response to refuse it with, so the proxy keeps its port
/// and dials nothing.
#[test]
fn held_stream_routes_that_are_not_admitted_keep_their_port_and_dial_nothing() {
    let listeners = |plain: &str, second_sni: &str| {
        gateway(json!([
            {
                "name": "db",
                "port": 15432,
                "protocol": "TCP",
                "allowedRoutes": {"namespaces": {"from": plain}, "kinds": [{"kind": "TCPRoute"}]}
            },
            {
                "name": "dns",
                "port": 15353,
                "protocol": "UDP",
                "allowedRoutes": {"namespaces": {"from": plain}, "kinds": [{"kind": "UDPRoute"}]}
            },
            {
                "name": "sni-a",
                "port": 15443,
                "protocol": "TLS",
                "hostname": "a.example.com",
                "tls": {"mode": "Passthrough"},
                "allowedRoutes": {"namespaces": {"from": "All"}, "kinds": [{"kind": "TLSRoute"}]}
            },
            {
                "name": "sni-b",
                "port": 15443,
                "protocol": "TLS",
                "hostname": "b.example.com",
                "tls": {"mode": "Passthrough"},
                "allowedRoutes": {
                    "namespaces": {"from": second_sni},
                    "kinds": [{"kind": "TLSRoute"}]
                }
            }
        ]))
    };
    let routes = [
        object(
            "TCPRoute",
            "team-b",
            "db",
            json!({
                "parentRefs": [{"name": "edge", "namespace": "ferrum", "sectionName": "db"}],
                "rules": [{"backendRefs": [local_backend()]}]
            }),
        ),
        // Of the stream routes, only a UDPRoute spreads over several backends.
        object(
            "UDPRoute",
            "team-b",
            "dns",
            json!({
                "parentRefs": [{"name": "edge", "namespace": "ferrum", "sectionName": "dns"}],
                "rules": [{"backendRefs": [local_backend(), {"name": "other", "port": 8080}]}]
            }),
        ),
        object(
            "TLSRoute",
            "team-b",
            "sni",
            json!({
                "parentRefs": [
                    {"name": "edge", "namespace": "ferrum", "sectionName": "sni-a"},
                    {"name": "edge", "namespace": "ferrum", "sectionName": "sni-b"}
                ],
                "hostnames": ["a.example.com", "b.example.com"],
                "rules": [{"backendRefs": [local_backend()]}]
            }),
        ),
    ];
    let harness = Harness::new();
    let served = |port: u16| {
        let proxy = harness.stream_proxy(port);
        assert!(
            harness.dispatch_plugin(&proxy).is_none(),
            "an HTTP plugin does not belong on a stream proxy"
        );
        proxy.upstream_id.is_some()
            || (proxy.backend_host.as_str(), proxy.backend_port) != NO_BACKEND
    };
    let all_served = || [15432, 15353, 15443].map(served);

    let open = with_gateway(listeners("All", "All"), &routes);
    harness.serve(&open);
    harness.hold(&open);
    assert_eq!(all_served(), [true, true, true]);
    assert!(harness.stream_proxy(15353).upstream_id.is_some());

    harness.hold(&with_gateway(listeners("Same", "All"), &routes));
    assert_eq!(all_served(), [false, false, true]);

    // The proxy answers for the SNI names of both listeners.
    harness.serve(&open);
    harness.hold(&with_gateway(listeners("All", "Same"), &routes));
    assert_eq!(all_served(), [true, true, false]);
    assert_eq!(
        harness.stream_proxy(15443).hosts,
        ["a.example.com", "b.example.com"]
    );
}

/// Withdrawing a route does not touch what the namespace serves without a
/// listener.
#[tokio::test]
async fn a_held_virtual_service_needs_no_listener() {
    let harness = Harness::new();
    let route = object(
        "VirtualService",
        "ferrum",
        "direct",
        json!({
            "gateways": ["ferrum/edge"],
            "hosts": ["direct.example.com"],
            "http": [{
                "match": [{"uri": {"prefix": "/direct"}}],
                "route": [{"destination": {
                    "host": "local.ferrum.svc.cluster.local",
                    "port": {"number": 8080}
                }}]
            }]
        }),
    );
    let routes = [route];
    harness.serve(&with_gateway(http_gateway("http", from("All")), &routes));
    assert_eq!(harness.answer("/direct", None).await, local());
    harness.hold(&routes);
    assert_eq!(harness.answer("/direct", None).await, local());
}
