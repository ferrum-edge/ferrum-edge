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
    K8sMetadata, K8sObject, K8sTranslation, K8sTranslationOptions, translate_k8s_objects,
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
    route("web", json!([{"name": "edge"}]), None)
}

fn named_gateway(name: &str, listeners: Vec<Value>) -> K8sObject {
    object(
        "Gateway",
        name,
        json!({"gatewayClassName": "ferrum", "listeners": listeners}),
    )
}

/// A hostless HTTPRoute on path `/hn` with the given parentRefs and an
/// optional `creationTimestamp` (Gateway API conflict order: oldest wins).
fn route(name: &str, parent_refs: Value, created: Option<&str>) -> K8sObject {
    let mut route = object(
        "HTTPRoute",
        name,
        json!({
            "parentRefs": parent_refs,
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/hn"}}],
                "backendRefs": [{"name": "echo", "port": 80}]
            }]
        }),
    );
    route.metadata.creation_timestamp = created.map(str::to_string);
    route
}

const OLDER: Option<&str> = Some("2026-01-01T00:00:00Z");
const YOUNGER: Option<&str> = Some("2026-06-01T00:00:00Z");

/// Translate, and require that no data plane would refuse the snapshot as a
/// whole for an ambiguous host+path pair (`validate_unique_listen_paths`).
fn translate_admissible(objects: &[K8sObject]) -> K8sTranslation {
    let result = translate_k8s_objects(objects, options()).expect("translation succeeds");
    if let Err(errors) = result.config.validate_unique_listen_paths() {
        panic!("translation holds proxies a data plane refuses as a whole snapshot: {errors:?}");
    }
    result
}

fn gwapi_route_proxies(result: &K8sTranslation) -> Vec<Proxy> {
    result
        .config
        .proxies
        .iter()
        .filter(|proxy| proxy.id.starts_with("gwapi-route-"))
        .cloned()
        .collect()
}

/// `route on listener` for every refused route attachment, sorted.
fn refused(result: &K8sTranslation) -> Vec<String> {
    let mut refused: Vec<String> = result
        .refused_route_attachments
        .iter()
        .map(|attachment| {
            let listener = attachment
                .listener
                .as_ref()
                .map_or_else(|| "<unresolved>".to_string(), ToString::to_string);
            format!("{} on {listener}", attachment.route.name)
        })
        .collect();
    refused.sort();
    refused.dedup();
    refused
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

// The per-listener claims a hostless route now makes can meet another claim
// on the same `(namespace, port, path)`. Each case below used to be able to
// leave a catch-all/specific or identical-host pair in the snapshot, which a
// data plane refuses as a whole. Per-claim arbitration must instead keep one
// claim per slot (oldest route first) and leave the rest of the config
// serving.

#[test]
fn hostless_route_and_section_name_route_on_one_listener_keep_one_claim_each_order() {
    for (whole_gateway_age, section_age) in [(OLDER, YOUNGER), (YOUNGER, OLDER)] {
        let objects = vec![
            gateway_class(),
            gateway(vec![
                listener("http-host", 8095, Some("h.example.test")),
                listener("plain", 8096, None),
            ]),
            route("web", json!([{"name": "edge"}]), whole_gateway_age),
            route(
                "named",
                json!([{"name": "edge", "sectionName": "http-host"}]),
                section_age,
            ),
        ];
        let result = translate_admissible(&objects);
        let proxies = gwapi_route_proxies(&result);
        let on_named_port: Vec<&Proxy> = proxies
            .iter()
            .filter(|proxy| proxy.listen_port == Some(8095))
            .collect();
        assert_eq!(
            on_named_port.len(),
            1,
            "exactly one claim keeps h.example.test/hn on 8095: {on_named_port:?}"
        );
        assert_eq!(on_named_port[0].hosts, vec!["h.example.test".to_string()]);
        assert!(
            proxies
                .iter()
                .any(|proxy| proxy.listen_port == Some(8096) && proxy.hosts.is_empty()),
            "the whole-Gateway route keeps serving the plain listener: {proxies:?}"
        );
        let older = if whole_gateway_age == OLDER {
            "web"
        } else {
            "named"
        };
        assert!(
            !refused(&result)
                .iter()
                .any(|entry| entry.starts_with(&format!("{older} on "))),
            "the older route keeps its claims: {:?}",
            refused(&result)
        );
    }
}

#[test]
fn hostless_route_on_nested_wildcard_listeners_stays_admissible() {
    let objects = vec![
        gateway_class(),
        gateway(vec![
            listener("plain", 8080, None),
            listener("wild", 8443, Some("*.example.test")),
            listener("sub-wild", 8443, Some("*.sub.example.test")),
        ]),
        hostless_route(),
    ];
    let result = translate_admissible(&objects);
    let proxies = gwapi_route_proxies(&result);
    assert!(
        proxies
            .iter()
            .any(|proxy| proxy.listen_port == Some(8080) && proxy.hosts.is_empty()),
        "the plain listener keeps the catch-all claim: {proxies:?}"
    );
    assert!(
        proxies
            .iter()
            .any(|proxy| proxy.listen_port == Some(8443) && !proxy.hosts.is_empty()),
        "the wildcard listeners' port is served: {proxies:?}"
    );
}

#[test]
fn hostnamed_claim_beside_another_gateways_catch_all_on_one_port_stays_admissible() {
    for (web_age, site_age) in [(OLDER, YOUNGER), (YOUNGER, OLDER)] {
        let objects = vec![
            gateway_class(),
            named_gateway(
                "edge",
                vec![
                    listener("http-host", 8095, Some("h.example.test")),
                    listener("plain", 8096, None),
                ],
            ),
            named_gateway("other", vec![listener("plain", 8095, None)]),
            route("web", json!([{"name": "edge"}]), web_age),
            route("site", json!([{"name": "other"}]), site_age),
        ];
        let result = translate_admissible(&objects);
        let proxies = gwapi_route_proxies(&result);
        assert!(
            proxies
                .iter()
                .any(|proxy| proxy.listen_port == Some(8096) && proxy.hosts.is_empty()),
            "web keeps its own plain listener whatever happens on 8095: {proxies:?}"
        );
        let on_shared_port = proxies
            .iter()
            .filter(|proxy| proxy.listen_port == Some(8095))
            .count();
        assert_eq!(
            on_shared_port, 1,
            "the oldest claim keeps the contested (8095, /hn) slot: {proxies:?}"
        );
    }
}

#[test]
fn refusing_the_catch_all_proxy_also_refuses_the_hostnamed_listener_it_served() {
    // `edge` has a plain and a hostnamed listener on 8080, so the route's
    // single catch-all proxy there also answers `h.example.test` for the
    // hostnamed listener. `other` has a plain listener on the same port, so
    // the route's two catch-all claims come from two different listeners on
    // one physical slot and both are refused. Status must then report the
    // hostnamed listener's claim refused too, not served.
    let objects = vec![
        gateway_class(),
        named_gateway(
            "edge",
            vec![
                listener("plain", 8080, None),
                listener("named", 8080, Some("h.example.test")),
            ],
        ),
        named_gateway("other", vec![listener("plain", 8080, None)]),
        route("web", json!([{"name": "edge"}, {"name": "other"}]), None),
    ];
    let result = translate_admissible(&objects);
    assert!(
        gwapi_route_proxies(&result)
            .iter()
            .all(|proxy| proxy.listen_port != Some(8080)),
        "both catch-all claims on the ambiguous slot are withdrawn"
    );
    let refused = refused(&result);
    for expected in [
        "web on Gateway/default/edge#plain",
        "web on Gateway/default/edge#named",
        "web on Gateway/default/other#plain",
    ] {
        assert!(
            refused.iter().any(|entry| entry == expected),
            "missing refused claim {expected:?} in {refused:?}"
        );
    }
}
