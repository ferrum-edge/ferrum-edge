//! the report: a Kubernetes route whose match materializes a
//! `listen_path` every data plane refuses must be refused per object, not
//! published.
//!
//! The pinned Gateway API CRD admits a `path.value` of up to 1024 characters,
//! any `RegularExpression` dialect, percent-escapes and `;`. A data plane
//! refuses the WHOLE configuration snapshot when one proxy carries a
//! `listen_path` longer than `MAX_LISTEN_PATH_LENGTH` (500, counting the `=` /
//! `~` prefix), a regex its engine cannot compile, a non-canonical path, or a
//! `;` path parameter. Publishing such a route froze every tenant's config on
//! the shared Gateway and, past the stale bound, fenced the data planes.
//!
//! These tests pin the per-object refusal (HTTPRoute and GRPCRoute), the
//! resulting `Accepted=False` / `UnsupportedValue` route status, and that
//! every surviving proxy passes the data plane's own snapshot validators.

use std::collections::HashMap;

use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sResourceKey, K8sTranslateError, K8sTranslationOptions,
    translate_k8s_objects, translate_k8s_objects_collecting_skips,
};
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::k8s_controller::status::plan_gateway_api_status_updates;
use serde_json::{Value, json};

fn options() -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        "default".to_string(),
        TrustDomain::new("cluster.local").expect("test trust domain"),
    )
}

fn object(api_version: &str, kind: &str, name: &str, spec: Value) -> K8sObject {
    K8sObject {
        api_version: api_version.to_string(),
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

fn gateway_api(kind: &str, name: &str, spec: Value) -> K8sObject {
    object("gateway.networking.k8s.io/v1", kind, name, spec)
}

fn gateway_class() -> K8sObject {
    gateway_api(
        "GatewayClass",
        "ferrum",
        json!({"controllerName": "ferrum.io/gateway-controller"}),
    )
}

fn shared_gateway() -> K8sObject {
    gateway_api(
        "Gateway",
        "shared",
        json!({
            "gatewayClassName": "ferrum",
            "listeners": [{
                "name": "http",
                "port": 80,
                "protocol": "HTTP",
                "allowedRoutes": {"namespaces": {"from": "All"}}
            }]
        }),
    )
}

fn http_route(name: &str, hostname: &str, path: Value) -> K8sObject {
    gateway_api(
        "HTTPRoute",
        name,
        json!({
            "parentRefs": [{"name": "shared"}],
            "hostnames": [hostname],
            "rules": [{
                "matches": [{"path": path}],
                "backendRefs": [{"name": "svc", "port": 80}]
            }]
        }),
    )
}

fn route_key(kind: &str, name: &str) -> K8sResourceKey {
    K8sResourceKey {
        api_version: "gateway.networking.k8s.io/v1".to_string(),
        kind: kind.to_string(),
        namespace: "default".to_string(),
        name: name.to_string(),
    }
}

/// Run the per-proxy and whole-snapshot validators a data plane runs before it
/// accepts a FULL_SNAPSHOT (`dp_client`), so "the translation is publishable"
/// means exactly "no data plane refuses it".
fn assert_data_plane_accepts(config: &GatewayConfig) {
    for proxy in &config.proxies {
        if let Err(errors) = proxy.validate_fields() {
            panic!("data plane refuses proxy {:?}: {errors:?}", proxy.id);
        }
    }
    config
        .validate_regex_listen_paths()
        .expect("data plane regex listen_path validation");
    config
        .validate_listen_path_encodings()
        .expect("data plane listen_path encoding validation");
    config
        .validate_unique_listen_paths()
        .expect("data plane listen_path uniqueness validation");
}

fn condition<'a>(conditions: &'a [Value], kind: &str) -> &'a Value {
    conditions
        .iter()
        .find(|condition| condition["type"] == kind)
        .unwrap_or_else(|| panic!("missing {kind} condition in {conditions:?}"))
}

fn route_parent_conditions(objects: &[K8sObject], kind: &str, name: &str) -> Vec<Value> {
    let updates = plan_gateway_api_status_updates(objects, options(), &[]);
    let update = updates
        .iter()
        .find(|update| update.kind == kind && update.name == name)
        .unwrap_or_else(|| panic!("expected a status update for {kind}/{name}: {updates:?}"));
    update.status["parents"][0]["conditions"]
        .as_array()
        .expect("parent conditions")
        .clone()
}

fn refusal_message(
    skipped: &HashMap<K8sResourceKey, K8sTranslateError>,
    kind: &str,
    name: &str,
) -> String {
    match skipped.get(&route_key(kind, name)) {
        Some(K8sTranslateError::InvalidResource { message, .. }) => message.clone(),
        other => panic!("{kind}/{name} must be refused as an invalid resource: {other:?}"),
    }
}

#[test]
fn oversized_path_refuses_only_the_offending_route_and_never_reaches_the_data_plane() {
    let poison_path = format!("/{}", "x".repeat(600));
    let objects = vec![
        gateway_class(),
        shared_gateway(),
        http_route(
            "route-a",
            "a.example.com",
            json!({"type": "PathPrefix", "value": "/fresh2"}),
        ),
        http_route(
            "poison",
            "b.example.com",
            json!({"type": "PathPrefix", "value": poison_path}),
        ),
    ];

    let (translation, skipped) = translate_k8s_objects_collecting_skips(&objects, options())
        .expect("translation converges with the poison route skipped");
    let message = refusal_message(&skipped, "HTTPRoute", "poison");
    assert!(
        message.contains("listen_path must not exceed 500 bytes (UTF-8) (got 601 bytes)"),
        "{message}"
    );
    assert!(
        !message.contains(&poison_path),
        "the refusal must not echo the tenant-controlled path: {message}"
    );
    assert_eq!(
        skipped.len(),
        1,
        "only the poison route is refused: {skipped:?}"
    );

    let config = translation.config;
    assert!(
        config
            .proxies
            .iter()
            .any(|proxy| proxy.listen_path.as_deref() == Some("/fresh2")),
        "the healthy tenant route keeps publishing: {:?}",
        config.proxies
    );
    assert!(
        config.proxies.iter().all(|proxy| {
            proxy
                .listen_path
                .as_deref()
                .is_none_or(|path| path.len() <= 500)
        }),
        "no oversized listen_path may be published"
    );
    assert_data_plane_accepts(&config);

    // Status: the poison route is refused on its own, the healthy route is
    // still programmed.
    let poison = route_parent_conditions(&objects, "HTTPRoute", "poison");
    assert_eq!(condition(&poison, "Accepted")["status"], "False");
    assert_eq!(condition(&poison, "Accepted")["reason"], "UnsupportedValue");
    assert_eq!(condition(&poison, "Programmed")["status"], "False");
    let healthy = route_parent_conditions(&objects, "HTTPRoute", "route-a");
    assert_eq!(condition(&healthy, "Accepted")["status"], "True");
    assert_eq!(condition(&healthy, "Programmed")["status"], "True");
}

#[test]
fn every_path_shape_the_data_plane_refuses_is_refused_per_route() {
    let refused = [
        // 601-character prefix (the report reproduction).
        json!({"type": "PathPrefix", "value": format!("/{}", "x".repeat(600))}),
        // Exact paths materialize as `=` + path: 500 characters become 501.
        json!({"type": "Exact", "value": format!("/{}", "x".repeat(499))}),
        // Regex paths materialize as `~` + pattern.
        json!({"type": "RegularExpression", "value": format!("/{}", "x".repeat(1001))}),
        // A lookahead the data plane's regex engine cannot compile.
        json!({"type": "RegularExpression", "value": "/(?=x)la"}),
        // CRD-valid percent-escape: not a canonical policy path.
        json!({"type": "PathPrefix", "value": "/%41pi"}),
    ];
    for path in refused {
        let objects = vec![
            gateway_class(),
            shared_gateway(),
            http_route("tenant", "t.example.com", path.clone()),
        ];
        let error = translate_k8s_objects(&objects, options())
            .expect_err(&format!("route with path {path} must be refused"));
        let message = format!("{error}");
        assert!(
            message.contains("is not implemented by Ferrum")
                && message.contains("the data plane would refuse its listen path"),
            "{path}: {message}"
        );
    }

    let accepted = [
        // Exactly at the limit.
        json!({"type": "PathPrefix", "value": format!("/{}", "x".repeat(499))}),
        json!({"type": "Exact", "value": format!("/{}", "x".repeat(498))}),
        json!({"type": "RegularExpression", "value": "/v[0-9]+/items"}),
        // A literal `;` opts the translated proxy into path parameters, so
        // the data plane accepts it; admission must agree.
        json!({"type": "PathPrefix", "value": "/a;b"}),
    ];
    for path in accepted {
        let objects = vec![
            gateway_class(),
            shared_gateway(),
            http_route("tenant", "t.example.com", path.clone()),
        ];
        let translation = translate_k8s_objects(&objects, options())
            .unwrap_or_else(|error| panic!("route with path {path} must translate: {error}"));
        assert_eq!(translation.config.proxies.len(), 1, "{path}");
        assert_data_plane_accepts(&translation.config);
    }
}

#[test]
fn oversized_grpc_route_listen_path_is_refused_per_route() {
    let objects = vec![
        gateway_class(),
        shared_gateway(),
        gateway_api(
            "GRPCRoute",
            "grpc-tenant",
            json!({
                "parentRefs": [{"name": "shared"}],
                "hostnames": ["grpc.example.com"],
                "rules": [{
                    "matches": [{"method": {"service": "x".repeat(600), "method": "Get"}}],
                    "backendRefs": [{"name": "svc", "port": 50051}]
                }]
            }),
        ),
    ];
    let (translation, skipped) = translate_k8s_objects_collecting_skips(&objects, options())
        .expect("translation converges with the GRPCRoute skipped");
    let message = refusal_message(&skipped, "GRPCRoute", "grpc-tenant");
    assert!(message.contains("must not exceed 500 bytes"), "{message}");
    assert!(translation.config.proxies.is_empty());
}

/// A route this Gateway does not materialize (no listener hostname
/// intersects the route's hostnames) publishes no listen path, so it is never
/// refused for one.
#[test]
fn a_route_that_materializes_no_proxy_is_not_refused_for_its_path() {
    let gateway = gateway_api(
        "Gateway",
        "shared",
        json!({
            "gatewayClassName": "ferrum",
            "listeners": [{
                "name": "http",
                "port": 80,
                "protocol": "HTTP",
                "hostname": "only.example.com",
                "allowedRoutes": {"namespaces": {"from": "All"}}
            }]
        }),
    );
    let objects = vec![
        gateway_class(),
        gateway,
        http_route(
            "elsewhere",
            "other.example.com",
            json!({"type": "PathPrefix", "value": format!("/{}", "x".repeat(600))}),
        ),
    ];
    let (translation, skipped) =
        translate_k8s_objects_collecting_skips(&objects, options()).expect("translation converges");
    assert!(
        !skipped.contains_key(&route_key("HTTPRoute", "elsewhere")),
        "a route that publishes no proxy must not be refused for its path: {skipped:?}"
    );
    assert!(translation.config.proxies.is_empty());
}

/// A rule with no backends and no actions publishes no proxy, so its path
/// cannot refuse the route's other, valid rules.
#[test]
fn a_rule_that_publishes_no_proxy_does_not_refuse_the_route() {
    let route = gateway_api(
        "HTTPRoute",
        "partial",
        json!({
            "parentRefs": [{"name": "shared"}],
            "hostnames": ["app.example.com"],
            "rules": [
                {
                    "matches": [{"path": {"type": "PathPrefix", "value": "/api"}}],
                    "backendRefs": [{"name": "svc", "port": 80}]
                },
                {
                    "matches": [{"path": {
                        "type": "PathPrefix",
                        "value": format!("/{}", "x".repeat(600))
                    }}]
                }
            ]
        }),
    );
    let objects = vec![gateway_class(), shared_gateway(), route];
    let (translation, skipped) =
        translate_k8s_objects_collecting_skips(&objects, options()).expect("translation converges");
    assert!(
        !skipped.contains_key(&route_key("HTTPRoute", "partial")),
        "{skipped:?}"
    );
    assert_data_plane_accepts(&translation.config);
    let paths: Vec<_> = translation
        .config
        .proxies
        .iter()
        .filter_map(|proxy| proxy.listen_path.clone())
        .collect();
    assert_eq!(paths, vec!["/api".to_string()]);
}

/// A Gateway parent that resolves no listener publishes no proxy, so an
/// over-long path cannot withdraw the route's independent GAMMA Service
/// attachment, which compiles matches into dispatch rules instead.
#[test]
fn an_unresolved_gateway_parent_does_not_refuse_a_gamma_route_for_its_path() {
    let service = object(
        "v1",
        "Service",
        "reviews",
        json!({
            "selector": {"app": "reviews"},
            "ports": [{"name": "http", "port": 8080, "protocol": "TCP"}],
            "clusterIP": "10.96.0.10"
        }),
    );
    let route = gateway_api(
        "HTTPRoute",
        "mesh-and-missing-gateway",
        json!({
            "parentRefs": [
                {"group": "", "kind": "Service", "name": "reviews"},
                {"name": "missing"}
            ],
            "rules": [{
                "matches": [{"path": {
                    "type": "Exact",
                    "value": format!("/{}", "x".repeat(599))
                }}],
                "backendRefs": [{"name": "reviews", "port": 8080}]
            }]
        }),
    );
    let objects = vec![gateway_class(), shared_gateway(), service, route];
    let (translation, skipped) =
        translate_k8s_objects_collecting_skips(&objects, options()).expect("translation converges");
    assert!(
        !skipped.contains_key(&route_key("HTTPRoute", "mesh-and-missing-gateway")),
        "{skipped:?}"
    );
    assert_data_plane_accepts(&translation.config);
}

/// A rule whose proxy id is already owned by another route is never built,
/// so its path cannot refuse the route's other, valid rules.
#[test]
fn a_claim_that_loses_its_proxy_id_does_not_refuse_the_route() {
    let owner = http_route(
        "api-v1",
        "one.example.com",
        json!({"type": "PathPrefix", "value": "/v1"}),
    );
    let collider = gateway_api(
        "HTTPRoute",
        "api.v1",
        json!({
            "parentRefs": [{"name": "shared"}],
            "hostnames": ["two.example.com"],
            "rules": [
                {
                    "matches": [{"path": {
                        "type": "PathPrefix",
                        "value": format!("/{}", "x".repeat(600))
                    }}],
                    "backendRefs": [{"name": "svc", "port": 80}]
                },
                {
                    "matches": [{"path": {"type": "PathPrefix", "value": "/health"}}],
                    "backendRefs": [{"name": "svc", "port": 80}]
                }
            ]
        }),
    );
    let objects = vec![gateway_class(), shared_gateway(), owner, collider];
    let (translation, skipped) =
        translate_k8s_objects_collecting_skips(&objects, options()).expect("translation converges");
    assert!(
        !skipped.contains_key(&route_key("HTTPRoute", "api.v1")),
        "{skipped:?}"
    );
    assert_data_plane_accepts(&translation.config);
    assert!(
        translation
            .config
            .proxies
            .iter()
            .any(|proxy| proxy.listen_path.as_deref() == Some("/health")),
        "{:?}",
        translation.config.proxies
    );
}
