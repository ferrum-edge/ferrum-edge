//! Status of routes whose namespace the publication gate held back (#8102).
//!
//! `publish_k8s_reconcile` keeps a namespace on its last accepted Kubernetes
//! resources when a data plane would refuse the current ones. Route status is
//! planned from the translation, which does not know that, so a held route
//! used to report `Programmed=True` / `FerrumAccepted=True` for configuration
//! no data plane serves. The defect was established by code inspection: the
//! gate's outcome never reached the status planners.

use std::collections::{BTreeSet, HashMap};

use ferrum_edge::config_sources::k8s::{
    ISTIO_GATEWAY_KIND, K8sMetadata, K8sObject, K8sTranslationOptions,
    translate_k8s_objects_collecting_skips,
};
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::k8s_controller::istio_status::plan_istio_status_updates_budgeted;
use ferrum_edge::k8s_controller::status::{
    FERRUM_GATEWAY_CONTROLLER_NAME, StatusTranslationReuse,
    plan_gateway_api_status_updates_budgeted,
};
use ferrum_edge::k8s_controller::status_plan::StatusPlanBudget;
use serde_json::{Value, json};

const GATEWAY_API: &str = "gateway.networking.k8s.io/v1";
const ISTIO_API: &str = "networking.istio.io/v1beta1";

fn options() -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        "team-a".to_string(),
        TrustDomain::new("cluster.local").expect("test trust domain"),
    )
    .with_source_namespaces(vec![
        "team-a".to_string(),
        "team-b".to_string(),
        "infra".to_string(),
    ])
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

fn gateway_class() -> K8sObject {
    object(
        GATEWAY_API,
        "GatewayClass",
        "",
        "ferrum",
        json!({"controllerName": FERRUM_GATEWAY_CONTROLLER_NAME}),
    )
}

fn gateway(namespace: &str) -> K8sObject {
    object(
        GATEWAY_API,
        "Gateway",
        namespace,
        "edge",
        json!({
            "gatewayClassName": "ferrum",
            "allowedListeners": {"namespaces": {"from": "All"}},
            "listeners": [{
                "name": "http",
                "port": 80,
                "protocol": "HTTP",
                "allowedRoutes": {"namespaces": {"from": "All"}}
            }]
        }),
    )
}

fn service(namespace: &str, name: &str) -> K8sObject {
    object(
        "v1",
        "Service",
        namespace,
        name,
        json!({
            "selector": {"app": name},
            "clusterIP": "10.96.0.10",
            "ports": [{"name": "http", "port": 8080, "protocol": "TCP"}]
        }),
    )
}

fn http_route(namespace: &str, name: &str, parent_refs: Value) -> K8sObject {
    object(
        GATEWAY_API,
        "HTTPRoute",
        namespace,
        name,
        json!({
            "parentRefs": parent_refs,
            "hostnames": [format!("{name}.example.com")],
            "rules": [{"backendRefs": [{"name": "api", "port": 8080}]}]
        }),
    )
}

/// Every status update planned for `objects` while the publication gate holds
/// `held` back, as `(kind, namespace, name) -> status`.
fn planned_statuses(
    objects: &[K8sObject],
    held: &[&str],
) -> HashMap<(String, String, String), Value> {
    let (translation, errors) =
        translate_k8s_objects_collecting_skips(objects, options()).expect("translation");
    assert!(errors.is_empty(), "every fixture translates: {errors:?}");
    let route_conflicts = translation.route_conflicts.clone();
    let held: BTreeSet<String> = held.iter().map(|name| (*name).to_string()).collect();
    let reuse = StatusTranslationReuse::from_owned(translation, errors).with_held_namespaces(held);
    let gateway_api = plan_gateway_api_status_updates_budgeted(
        objects,
        options(),
        &route_conflicts,
        Default::default(),
        Some(&reuse),
        StatusPlanBudget::unlimited(0),
    )
    .updates
    .into_iter()
    .map(|update| ((update.kind, update.namespace, update.name), update.status));
    let istio = plan_istio_status_updates_budgeted(
        objects,
        options(),
        Some(&reuse),
        StatusPlanBudget::unlimited(0),
    )
    .updates
    .into_iter()
    .map(|update| ((update.kind, update.namespace, update.name), update.status));
    gateway_api.chain(istio).collect()
}

fn status_of<'a>(
    statuses: &'a HashMap<(String, String, String), Value>,
    kind: &str,
    namespace: &str,
    name: &str,
) -> &'a Value {
    statuses
        .get(&(kind.to_string(), namespace.to_string(), name.to_string()))
        .unwrap_or_else(|| panic!("{kind} {namespace}/{name} gets a status: {statuses:?}"))
}

/// `(status, reason, message)` of one condition in `holder["conditions"]`.
fn condition<'a>(holder: &'a Value, condition_type: &str) -> (&'a str, &'a str, &'a str) {
    let condition = holder["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|condition| condition["type"] == condition_type)
        .unwrap_or_else(|| panic!("{condition_type} condition: {holder}"));
    let field = |name: &str| condition[name].as_str().unwrap_or_default();
    (field("status"), field("reason"), field("message"))
}

fn assert_programmed(holder: &Value) {
    let (status, reason, _) = condition(holder, "Programmed");
    assert_eq!((status, reason), ("True", "Programmed"), "{holder}");
}

/// `holder` is valid but waits on `namespace`.
fn assert_held(holder: &Value, namespace: &str) {
    let (accepted, _, _) = condition(holder, "Accepted");
    assert_eq!(accepted, "True", "a held object stays accepted: {holder}");
    let (status, reason, message) = condition(holder, "Programmed");
    assert_eq!((status, reason), ("False", "NamespaceHeld"), "{holder}");
    assert!(
        message.contains(&format!("namespace {namespace:?}")),
        "the message names the held namespace: {message}"
    );
}

#[test]
fn a_route_waits_on_the_namespace_of_each_gateway_it_attaches_to() {
    let objects = vec![
        gateway_class(),
        gateway("infra"),
        gateway("team-a"),
        service("team-a", "api"),
        http_route(
            "team-a",
            "shared",
            json!([
                {"name": "edge", "namespace": "infra"},
                {"name": "edge", "namespace": "team-a"}
            ]),
        ),
        http_route("team-a", "local", json!([{"name": "edge"}])),
    ];

    let statuses = planned_statuses(&objects, &["infra"]);
    let shared = status_of(&statuses, "HTTPRoute", "team-a", "shared");
    for parent in shared["parents"].as_array().expect("parents") {
        if parent["parentRef"]["namespace"] == "infra" {
            assert_held(parent, "infra");
            let (_, _, accepted_message) = condition(parent, "Accepted");
            assert!(
                !accepted_message.contains("programmed this route"),
                "Accepted must not claim the route is programmed: {accepted_message}"
            );
        } else {
            assert_programmed(parent);
        }
    }
    assert_programmed(&status_of(&statuses, "HTTPRoute", "team-a", "local")["parents"][0]);

    // The Gateway and its listener serve the same held snapshot.
    let held_gateway = status_of(&statuses, "Gateway", "infra", "edge");
    assert_held(held_gateway, "infra");
    assert_held(&held_gateway["listeners"][0], "infra");
    let live_gateway = status_of(&statuses, "Gateway", "team-a", "edge");
    assert_programmed(live_gateway);
    assert_programmed(&live_gateway["listeners"][0]);
}

#[test]
fn a_held_status_is_stable_and_clears_when_the_namespace_publishes() {
    let mut objects = vec![
        gateway_class(),
        gateway("infra"),
        service("team-a", "api"),
        http_route(
            "team-a",
            "shared",
            json!([{"name": "edge", "namespace": "infra"}]),
        ),
    ];
    for (key, status) in planned_statuses(&objects, &["infra"]) {
        let object = objects
            .iter_mut()
            .find(|object| object.kind == key.0 && object.metadata.name == key.2)
            .expect("status belongs to a fixture");
        object.status = status;
    }

    // The gate reports the same namespace on every reconcile until it clears,
    // and that must not rewrite any status.
    let unchanged = planned_statuses(&objects, &["infra"]);
    assert!(unchanged.is_empty(), "{unchanged:?}");

    let cleared = planned_statuses(&objects, &[]);
    assert_programmed(&status_of(&cleared, "HTTPRoute", "team-a", "shared")["parents"][0]);
    assert_programmed(status_of(&cleared, "Gateway", "infra", "edge"));
}

#[test]
fn a_listenerset_route_waits_on_the_parent_gateway_namespace() {
    let listener_set = object(
        GATEWAY_API,
        "ListenerSet",
        "team-b",
        "extra",
        json!({
            "parentRef": {
                "group": "gateway.networking.k8s.io",
                "kind": "Gateway",
                "namespace": "infra",
                "name": "edge"
            },
            "listeners": [{
                "name": "extra-http",
                "port": 8081,
                "protocol": "HTTP",
                "allowedRoutes": {"namespaces": {"from": "Same"}}
            }]
        }),
    );
    let objects = vec![
        gateway_class(),
        gateway("infra"),
        listener_set,
        service("team-b", "api"),
        http_route(
            "team-b",
            "extra-route",
            json!([{"kind": "ListenerSet", "name": "extra"}]),
        ),
    ];

    // The ListenerSet's own namespace carries none of its routes.
    let own = planned_statuses(&objects, &["team-b"]);
    assert_programmed(&status_of(&own, "HTTPRoute", "team-b", "extra-route")["parents"][0]);
    assert_programmed(status_of(&own, "ListenerSet", "team-b", "extra"));

    let parent = planned_statuses(&objects, &["infra"]);
    assert_held(
        &status_of(&parent, "HTTPRoute", "team-b", "extra-route")["parents"][0],
        "infra",
    );
    let held_set = status_of(&parent, "ListenerSet", "team-b", "extra");
    assert_held(held_set, "infra");
    assert_held(&held_set["listeners"][0], "infra");
}

#[test]
fn a_service_parent_waits_on_the_route_namespace() {
    let objects = vec![
        service("team-a", "api"),
        http_route(
            "team-a",
            "mesh-route",
            json!([{"group": "", "kind": "Service", "name": "api"}]),
        ),
    ];
    let live = planned_statuses(&objects, &["team-b"]);
    assert_programmed(&status_of(&live, "HTTPRoute", "team-a", "mesh-route")["parents"][0]);
    let held = planned_statuses(&objects, &["team-a"]);
    assert_held(
        &status_of(&held, "HTTPRoute", "team-a", "mesh-route")["parents"][0],
        "team-a",
    );
}

#[test]
fn a_virtual_service_waits_on_every_namespace_its_routes_reach() {
    // The L4 route serves its own namespace and, through a gateway there,
    // `team-b`.
    let public = object(
        ISTIO_API,
        "VirtualService",
        "team-a",
        "db-public",
        json!({
            "hosts": ["db-public.example.com"],
            "gateways": ["mesh", "team-b/edge"],
            "tcp": [{
                "route": [{"destination": {"host": "mysql", "port": {"number": 3306}}}]
            }]
        }),
    );
    let private = object(
        ISTIO_API,
        "VirtualService",
        "team-a",
        "web-private",
        json!({
            "hosts": ["web.example.com"],
            "exportTo": ["."],
            "http": [{
                "route": [{"destination": {"host": "web", "port": {"number": 8080}}}]
            }]
        }),
    );
    let edge = object(
        ISTIO_API,
        ISTIO_GATEWAY_KIND,
        "team-b",
        "edge",
        json!({
            "servers": [{
                "port": {"number": 3306, "name": "tcp-db", "protocol": "TCP"},
                "hosts": ["team-a/db-public.example.com"]
            }]
        }),
    );
    let objects = vec![service("team-b", "other"), edge, public, private];

    let accepted = |statuses: &HashMap<(String, String, String), Value>, name: &str| {
        let status = status_of(statuses, "VirtualService", "team-a", name);
        let (status, reason, message) = condition(status, "FerrumAccepted");
        (status.to_string(), reason.to_string(), message.to_string())
    };

    let live = planned_statuses(&objects, &["infra"]);
    for name in ["db-public", "web-private"] {
        let (status, reason, _) = accepted(&live, name);
        assert_eq!((status.as_str(), reason.as_str()), ("True", "Accepted"));
    }

    let projected = planned_statuses(&objects, &["team-b"]);
    let (status, reason, message) = accepted(&projected, "db-public");
    assert_eq!(
        (status.as_str(), reason.as_str()),
        ("False", "NamespaceHeld")
    );
    assert!(message.contains("namespace \"team-b\""), "{message}");
    let (status, _, _) = accepted(&projected, "web-private");
    assert_eq!(status, "True", "its route never reaches team-b");

    let own = planned_statuses(&objects, &["team-a"]);
    for name in ["db-public", "web-private"] {
        let (status, reason, message) = accepted(&own, name);
        assert_eq!(
            (status.as_str(), reason.as_str()),
            ("False", "NamespaceHeld")
        );
        assert!(message.contains("namespace \"team-a\""), "{message}");
    }
}
