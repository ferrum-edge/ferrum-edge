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

/// Same hostless `/hn` route as [`route`], but with a request header filter
/// and its own backend, so it emits a dispatch plugin a same-listener sibling
/// could merge into.
fn filtered_route(name: &str, parent_refs: Value, created: Option<&str>) -> K8sObject {
    let mut route = route(name, parent_refs, created);
    route.spec["rules"][0]["filters"] = json!([{
        "type": "RequestHeaderModifier",
        "requestHeaderModifier": {"set": [{"name": "x-route", "value": name}]}
    }]);
    route.spec["rules"][0]["backendRefs"] = json!([{"name": format!("{name}-svc"), "port": 80}]);
    route
}

fn route_proxy_ids_for(proxies: &[Proxy], route_name: &str) -> Vec<String> {
    let marker = format!("-{route_name}-");
    proxies
        .iter()
        .filter(|proxy| proxy.id.contains(&marker))
        .map(|proxy| proxy.id.clone())
        .collect()
}

#[test]
fn whole_gateway_and_section_name_routes_contend_for_one_listener_by_age() {
    // `alpha` references the whole Gateway, `bravo` only `http-host`. Both make
    // the same path-only match on `http-host`, so they collide there whatever
    // their parentRef spelling: the older keeps it, the younger is reported
    // Conflicted on it and its rules are never merged into the older's proxy.
    for filtered in [false, true] {
        for (alpha_age, bravo_age) in [(OLDER, YOUNGER), (YOUNGER, OLDER)] {
            let build = if filtered { filtered_route } else { route };
            let objects = vec![
                gateway_class(),
                gateway(vec![
                    listener("http-host", 8095, Some("h.example.test")),
                    listener("plain", 8096, None),
                ]),
                build("alpha", json!([{"name": "edge"}]), alpha_age),
                build(
                    "bravo",
                    json!([{"name": "edge", "sectionName": "http-host"}]),
                    bravo_age,
                ),
            ];
            let (older, younger) = if alpha_age == OLDER {
                ("alpha", "bravo")
            } else {
                ("bravo", "alpha")
            };
            let result = translate_admissible(&objects);
            let proxies = gwapi_route_proxies(&result);
            let on_named_port: Vec<Proxy> = proxies
                .iter()
                .filter(|proxy| proxy.listen_port == Some(8095))
                .cloned()
                .collect();
            assert_eq!(
                on_named_port.len(),
                1,
                "exactly one claim keeps h.example.test/hn on 8095 (filtered={filtered}): \
                 {on_named_port:?}"
            );
            assert_eq!(on_named_port[0].hosts, vec!["h.example.test".to_string()]);
            assert_eq!(
                route_proxy_ids_for(&on_named_port, older).len(),
                1,
                "the older route {older:?} serves 8095 (filtered={filtered}): {on_named_port:?}"
            );
            if filtered {
                let rules_mention_younger = result.config.plugin_configs.iter().any(|plugin| {
                    plugin.proxy_id.as_deref() == Some(on_named_port[0].id.as_str())
                        && plugin
                            .config
                            .to_string()
                            .contains(&format!("{younger}-svc"))
                });
                assert!(
                    !rules_mention_younger,
                    "the younger route's rules must not be merged into the older route's proxy"
                );
            }
            assert!(
                proxies
                    .iter()
                    .any(|proxy| proxy.listen_port == Some(8096) && proxy.hosts.is_empty()),
                "alpha keeps serving the plain listener: {proxies:?}"
            );
            let conflicts: Vec<(String, String, String)> = result
                .route_conflicts
                .iter()
                .map(|conflict| {
                    (
                        conflict.loser.name.clone(),
                        conflict.winner.name.clone(),
                        conflict
                            .key
                            .listener
                            .as_ref()
                            .map_or_else(String::new, ToString::to_string),
                    )
                })
                .collect();
            assert!(
                conflicts.contains(&(
                    younger.to_string(),
                    older.to_string(),
                    "Gateway/default/edge#http-host".to_string()
                )),
                "the younger route loses http-host to the older one (filtered={filtered}): \
                 {conflicts:?}"
            );
            assert!(
                conflicts.iter().all(|(loser, _, _)| loser == younger),
                "only the younger route loses anything: {conflicts:?}"
            );
        }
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

fn grpc_route(name: &str, section: &str, created: Option<&str>) -> K8sObject {
    let mut grpc = object(
        "GRPCRoute",
        name,
        json!({
            "parentRefs": [{"name": "edge", "sectionName": section}],
            "rules": [{
                "matches": [{"method": {"service": "example.Echo", "method": "Get"}}],
                "backendRefs": [{"name": "grpc-api", "port": 50051}]
            }]
        }),
    );
    grpc.metadata.creation_timestamp = created.map(str::to_string);
    grpc
}

fn shared_port_gateway() -> K8sObject {
    gateway(vec![
        listener("plain", 8080, None),
        listener("named", 8080, Some("h.example.test")),
    ])
}

fn losers(result: &K8sTranslation) -> Vec<(String, String)> {
    let mut losers: Vec<(String, String)> = result
        .route_conflicts
        .iter()
        .map(|conflict| {
            (
                conflict.loser.name.clone(),
                conflict
                    .key
                    .listener
                    .as_ref()
                    .map_or_else(String::new, |listener| listener.listener.clone()),
            )
        })
        .collect();
    losers.sort();
    losers.dedup();
    losers
}

#[test]
fn covered_claim_carries_no_cross_kind_weight_of_its_own() {
    // `plain` and `named` share 8080, so the hostless HTTPRoute's claim on
    // `named` rides its catch-all proxy, which keeps answering
    // `h.example.test` on that socket whatever happens on `named`. The covered
    // claim therefore neither takes `named` from a GRPCRoute nor loses it to
    // one: status must match what the shared socket actually serves.
    for (web_age, rpc_age) in [(OLDER, YOUNGER), (YOUNGER, OLDER)] {
        let objects = vec![
            gateway_class(),
            shared_port_gateway(),
            route("web", json!([{"name": "edge"}]), web_age),
            grpc_route("rpc", "named", rpc_age),
        ];
        let result = translate_admissible(&objects);
        assert!(
            result.route_conflicts.is_empty(),
            "no route loses anything here: {:?}",
            losers(&result)
        );
        let proxies = gwapi_route_proxies(&result);
        assert!(
            proxies.iter().any(|proxy| proxy.id.contains("-web-")
                && proxy.listen_port == Some(8080)
                && proxy.hosts.is_empty()),
            "web serves its catch-all on 8080: {proxies:?}"
        );
        assert!(
            proxies.iter().any(|proxy| proxy.id.contains("-rpc-")
                && proxy.listen_port == Some(8080)
                && proxy.hosts == vec!["h.example.test".to_string()]),
            "rpc serves its method on `named`: {proxies:?}"
        );
    }
}

#[test]
fn covered_claim_does_not_block_a_route_after_its_catch_all_claim_loses() {
    // The oldest GRPCRoute takes `plain` from the hostless HTTPRoute `web`
    // (cross-kind), so `web` publishes nothing on 8080 and its covered claim
    // on `named` is lost with it. That dead claim must not keep the younger
    // HTTPRoute `named-route` (same `/hn` match, pinned to `named`) off
    // `named`: it is the only route left that can serve `h.example.test/hn`.
    let objects = vec![
        gateway_class(),
        shared_port_gateway(),
        grpc_route("rpc", "plain", OLDER),
        route(
            "web",
            json!([{"name": "edge"}]),
            Some("2026-03-01T00:00:00Z"),
        ),
        route(
            "named-route",
            json!([{"name": "edge", "sectionName": "named"}]),
            YOUNGER,
        ),
    ];
    let result = translate_admissible(&objects);
    let losers = losers(&result);
    assert!(
        losers.contains(&("web".to_string(), "plain".to_string()))
            && losers.contains(&("web".to_string(), "named".to_string())),
        "web loses `plain` and, with it, the claim on `named` it covered: {losers:?}"
    );
    assert!(
        losers.iter().all(|(loser, _)| loser == "web"),
        "only web loses anything: {losers:?}"
    );
    let proxies = gwapi_route_proxies(&result);
    assert!(
        proxies
            .iter()
            .any(|proxy| proxy.id.contains("-named-route-")
                && proxy.listen_port == Some(8080)
                && proxy.hosts == vec!["h.example.test".to_string()]),
        "named-route serves h.example.test/hn on 8080: {proxies:?}"
    );
    assert!(
        proxies.iter().all(|proxy| !proxy.id.contains("-web-")),
        "web publishes nothing: {proxies:?}"
    );
}

#[test]
fn covered_hostnamed_claim_loses_with_the_catch_all_claim_serving_it() {
    // The hostless route `web` attaches to `edge` (plain 8080, named 8090) and
    // to `other` (hostnamed 8080). `other#named` shares 8080 with
    // `edge#plain`, so `web`'s claim there rides its catch-all proxy. An older
    // route owning `hb.example.test/hn` on 8080 takes that slot from the
    // catch-all, and with it the only thing that served `other#named`: status
    // must report `web` conflicted on `other`, not programmed.
    let mut owner = route("owner", json!([{"name": "other"}]), OLDER);
    owner.spec["hostnames"] = json!(["hb.example.test"]);
    let objects = vec![
        gateway_class(),
        named_gateway(
            "edge",
            vec![
                listener("plain", 8080, None),
                listener("named", 8090, Some("ha.example.test")),
            ],
        ),
        named_gateway(
            "other",
            vec![listener("named", 8080, Some("hb.example.test"))],
        ),
        route("web", json!([{"name": "edge"}, {"name": "other"}]), YOUNGER),
        owner,
    ];
    let result = translate_admissible(&objects);
    let lost_listeners: Vec<String> = result
        .route_conflicts
        .iter()
        .filter(|conflict| conflict.loser.name == "web")
        .filter_map(|conflict| conflict.key.listener.as_ref().map(ToString::to_string))
        .collect();
    for expected in ["Gateway/default/edge#plain", "Gateway/default/other#named"] {
        assert!(
            lost_listeners.iter().any(|listener| listener == expected),
            "`web` must be reported conflicted on {expected:?}: {lost_listeners:?}"
        );
    }
    assert!(
        !lost_listeners
            .iter()
            .any(|listener| listener == "Gateway/default/edge#named"),
        "`web` keeps `edge#named` on 8090: {lost_listeners:?}"
    );
    let proxies = gwapi_route_proxies(&result);
    assert!(
        proxies.iter().any(|proxy| proxy.listen_port == Some(8090)
            && proxy.hosts == vec!["ha.example.test".to_string()]),
        "`web` still serves edge#named: {proxies:?}"
    );
    assert!(
        route_proxy_ids_for(&proxies, "web").iter().all(|id| proxies
            .iter()
            .any(|proxy| &proxy.id == id && proxy.listen_port == Some(8090))),
        "`web` publishes nothing on 8080: {proxies:?}"
    );
}

#[test]
fn long_route_name_with_per_listener_suffix_stays_within_the_id_limit() {
    // A valid 200-character route name fits a single-scope proxy id, but the
    // per-listener suffix a mixed Gateway now adds would push the plain id
    // past `MAX_ID_LENGTH` (254), which a data plane refuses as a whole
    // snapshot. Such ids fall back to the length-bounded digest form.
    let label = "a".repeat(50);
    let name = format!("{label}.{label}.{label}.{}", "a".repeat(47));
    assert_eq!(name.len(), 200);
    let objects = vec![
        gateway_class(),
        gateway(vec![
            listener("http-host", 8095, Some("h.example.test")),
            listener("plain", 8096, None),
        ]),
        route(&name, json!([{"name": "edge"}]), None),
    ];
    let result = translate_admissible(&objects);
    assert_eq!(
        slots(&gwapi_route_proxies(&result)),
        vec![
            (Some(8095), vec!["h.example.test".to_string()]),
            (Some(8096), Vec::new()),
        ],
    );
    let ids = result
        .config
        .proxies
        .iter()
        .map(|proxy| proxy.id.as_str())
        .chain(
            result
                .config
                .upstreams
                .iter()
                .map(|upstream| upstream.id.as_str()),
        )
        .chain(
            result
                .config
                .plugin_configs
                .iter()
                .map(|plugin| plugin.id.as_str()),
        );
    for id in ids {
        assert!(id.len() <= 254, "id longer than 254 characters: {id:?}");
    }
}

#[test]
fn a_cross_kind_loser_does_not_keep_a_same_kind_route_off_the_listener() {
    // `multi` (whole Gateway, a + b) loses the single listener to the older
    // GRPCRoute on `a.example.test` (cross-kind arbitration is whole-route on
    // a listener). It is then not on that listener at all, so its `b` claim
    // must not keep the younger `bravo` (same `b` match, pinned by
    // sectionName) off it.
    let mut rpc = object(
        "GRPCRoute",
        "rpc",
        json!({
            "parentRefs": [{"name": "edge"}],
            "hostnames": ["a.example.test"],
            "rules": [{
                "matches": [{"method": {"service": "example.Echo", "method": "Get"}}],
                "backendRefs": [{"name": "grpc-api", "port": 50051}]
            }]
        }),
    );
    rpc.metadata.creation_timestamp = OLDER.map(str::to_string);
    let mut multi = route(
        "multi",
        json!([{"name": "edge"}]),
        Some("2026-03-01T00:00:00Z"),
    );
    multi.spec["hostnames"] = json!(["a.example.test", "b.example.test"]);
    let mut bravo = route(
        "bravo",
        json!([{"name": "edge", "sectionName": "plain"}]),
        YOUNGER,
    );
    bravo.spec["hostnames"] = json!(["b.example.test"]);
    let objects = vec![
        gateway_class(),
        gateway(vec![listener("plain", 8080, None)]),
        rpc,
        multi,
        bravo,
    ];
    let result = translate_admissible(&objects);
    let losers = losers(&result);
    assert!(
        losers.iter().all(|(loser, _)| loser == "multi"),
        "only `multi` loses anything: {losers:?}"
    );
    let proxies = gwapi_route_proxies(&result);
    assert!(
        proxies.iter().any(|proxy| proxy.id.contains("-bravo-")
            && proxy.listen_port == Some(8080)
            && proxy.hosts == vec!["b.example.test".to_string()]),
        "`bravo` serves b.example.test/hn: {proxies:?}"
    );
    assert!(
        proxies.iter().all(|proxy| !proxy.id.contains("-multi-")),
        "`multi` publishes nothing on the listener it lost: {proxies:?}"
    );
}

#[test]
fn gateway_and_listenerset_listeners_with_one_name_get_distinct_proxy_ids() {
    // A Gateway and a ListenerSet named `edge` in one namespace both have a
    // listener `named`. The hostless route attaches to both of them and to the
    // Gateway's `plain`, so it materializes one proxy per listener; the two
    // `named` listeners must not derive the same proxy id.
    let mut edge = gateway(vec![
        listener("plain", 8080, None),
        listener("named", 8095, Some("h.example.test")),
    ]);
    edge.spec["allowedListeners"] = json!({"namespaces": {"from": "Same"}});
    let listener_set = object(
        "ListenerSet",
        "edge",
        json!({
            "parentRef": {
                "group": "gateway.networking.k8s.io",
                "kind": "Gateway",
                "name": "edge",
                "namespace": "default"
            },
            "listeners": [listener("named", 9095, Some("h.example.test"))]
        }),
    );
    let objects = vec![
        gateway_class(),
        edge,
        listener_set,
        route(
            "web",
            json!([
                {"name": "edge"},
                {"group": "gateway.networking.k8s.io", "kind": "ListenerSet", "name": "edge"}
            ]),
            None,
        ),
    ];
    let result = translate_admissible(&objects);
    let proxies = gwapi_route_proxies(&result);
    assert_eq!(
        slots(&proxies),
        vec![
            (Some(8080), Vec::new()),
            (Some(8095), vec!["h.example.test".to_string()]),
            (Some(9095), vec!["h.example.test".to_string()]),
        ],
    );
    let mut ids: Vec<&str> = proxies.iter().map(|proxy| proxy.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 3, "each listener claim needs its own proxy id");
}

#[test]
fn redirect_without_port_keeps_the_port_of_each_listener_it_serves() {
    // With no `port` and no `scheme`, a redirect keeps the port of the
    // listener the request arrived on. The hostless route now serves two
    // listeners on different ports, so each proxy carries its own.
    let objects = vec![
        gateway_class(),
        gateway(vec![
            listener("plain", 8080, None),
            listener("named", 8095, Some("h.example.test")),
        ]),
        object(
            "HTTPRoute",
            "moved",
            json!({
                "parentRefs": [{"name": "edge"}],
                "rules": [{
                    "matches": [{"path": {"type": "PathPrefix", "value": "/hn"}}],
                    "filters": [{
                        "type": "RequestRedirect",
                        "requestRedirect": {"hostname": "new.example.test"}
                    }]
                }]
            }),
        ),
    ];
    let result = translate_admissible(&objects);
    let proxies = gwapi_route_proxies(&result);
    for port in [8080_u16, 8095] {
        let proxy = proxies
            .iter()
            .find(|proxy| proxy.listen_port == Some(port))
            .unwrap_or_else(|| panic!("no route proxy on {port}: {proxies:?}"));
        let configs: Vec<String> = result
            .config
            .plugin_configs
            .iter()
            .filter(|plugin| plugin.proxy_id.as_deref() == Some(proxy.id.as_str()))
            .map(|plugin| plugin.config.to_string())
            .collect();
        assert!(
            configs
                .iter()
                .any(|config| config.contains(&format!("\"port\":{port}"))),
            "the redirect on {port} must keep port {port}: {configs:?}"
        );
    }
}
