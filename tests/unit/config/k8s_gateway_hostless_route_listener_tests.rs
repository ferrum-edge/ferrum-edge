//! Regression tests for issue #7845: a hostless HTTPRoute attaches to EVERY
//! listener of its parent Gateway, and each listener must materialize it with
//! that listener's own effective hostname.
//!
//! Before the fix the translator computed one hostname set per parentRef and
//! collapsed it to catch-all as soon as one listener was hostname-less, so the
//! route was materialized only on the hostname-less listener(s). Adding an
//! unrelated plain listener next to a hostnamed one silently withdrew the route
//! from the hostnamed listener while status still counted it attached.

use std::collections::HashMap;

use ferrum_edge::config::types::Proxy;
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects,
};
use ferrum_edge::identity::spiffe::TrustDomain;
use serde_json::{Value, json};

fn options() -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        "default".to_string(),
        TrustDomain::new("cluster.local").expect("test trust domain"),
    )
}

fn object(kind: &str, name: &str, spec: Value) -> K8sObject {
    K8sObject {
        api_version: "gateway.networking.k8s.io/v1".to_string(),
        kind: kind.to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: String::new(),
            namespace: "default".to_string(),
            generation: None,
            labels: HashMap::new(),
            creation_timestamp: None,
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
        "ferrum",
        json!({"controllerName": "ferrum.io/gateway-controller"}),
    )
}

fn listener(name: &str, port: u16, hostname: Option<&str>) -> Value {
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

fn gateway(listeners: Vec<Value>) -> K8sObject {
    object(
        "Gateway",
        "edge",
        json!({"gatewayClassName": "ferrum", "listeners": listeners}),
    )
}

fn hostless_route() -> K8sObject {
    object(
        "HTTPRoute",
        "web",
        json!({
            "parentRefs": [{"name": "edge"}],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/hn"}}],
                "backendRefs": [{"name": "echo", "port": 80}]
            }]
        }),
    )
}

fn route_proxies(objects: &[K8sObject]) -> Vec<Proxy> {
    let result = translate_k8s_objects(objects, options()).expect("translation succeeds");
    result
        .config
        .proxies
        .into_iter()
        .filter(|proxy| proxy.id.starts_with("gwapi-route-"))
        .collect()
}

/// `(listen_port, hosts)` for every materialized route proxy, sorted.
fn slots(proxies: &[Proxy]) -> Vec<(Option<u16>, Vec<String>)> {
    let mut slots: Vec<(Option<u16>, Vec<String>)> = proxies
        .iter()
        .map(|proxy| (proxy.listen_port, proxy.hosts.clone()))
        .collect();
    slots.sort();
    slots
}

#[test]
fn hostless_route_on_only_hostnamed_listener_serves_that_hostname() {
    let objects = vec![
        gateway_class(),
        gateway(vec![listener("http-host", 8095, Some("h.example.test"))]),
        hostless_route(),
    ];
    assert_eq!(
        slots(&route_proxies(&objects)),
        vec![(Some(8095), vec!["h.example.test".to_string()])],
    );
}

#[test]
fn adding_hostname_less_listener_keeps_hostless_route_on_hostnamed_listener() {
    let objects = vec![
        gateway_class(),
        gateway(vec![
            listener("http-host", 8095, Some("h.example.test")),
            listener("plain", 8096, None),
        ]),
        hostless_route(),
    ];
    assert_eq!(
        slots(&route_proxies(&objects)),
        vec![
            (Some(8095), vec!["h.example.test".to_string()]),
            (Some(8096), Vec::new()),
        ],
        "the hostless route must be served on BOTH listeners it attaches to, each with \
         that listener's own effective hostname"
    );
}

#[test]
fn hostless_route_serves_every_hostnamed_listener_beside_a_catch_all_listener() {
    let objects = vec![
        gateway_class(),
        gateway(vec![
            listener("plain", 8080, None),
            listener("exact", 8443, Some("h.example.test")),
            listener("wild", 9443, Some("*.wild.example.test")),
        ]),
        hostless_route(),
    ];
    let proxies = route_proxies(&objects);
    assert_eq!(
        slots(&proxies),
        vec![
            (Some(8080), Vec::new()),
            (Some(8443), vec!["h.example.test".to_string()]),
            (Some(9443), vec!["*.wild.example.test".to_string()]),
        ],
    );
    let mut ids: Vec<&str> = proxies.iter().map(|proxy| proxy.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 3, "each listener claim needs its own proxy id");
}

#[test]
fn hostless_route_keeps_one_catch_all_claim_when_listeners_share_a_port() {
    // On a shared port the catch-all proxy already answers the hostnamed
    // listener's hostname on the same socket. Emitting a hostnamed proxy next
    // to it would be an ambiguous catch-all/specific claim on one
    // `(port, path)` slot that config validation refuses, so the route keeps
    // the single catch-all claim it always had there.
    let objects = vec![
        gateway_class(),
        gateway(vec![
            listener("plain", 8080, None),
            listener("named", 8080, Some("h.example.test")),
        ]),
        hostless_route(),
    ];
    let result = translate_k8s_objects(&objects, options()).expect("translation succeeds");
    let proxies: Vec<Proxy> = result
        .config
        .proxies
        .iter()
        .filter(|proxy| proxy.id.starts_with("gwapi-route-"))
        .cloned()
        .collect();
    assert_eq!(slots(&proxies), vec![(Some(8080), Vec::new())]);
    assert!(
        result.route_conflicts.is_empty(),
        "one route must not conflict with itself across sibling listeners: {:?}",
        result.route_conflicts
    );
}
