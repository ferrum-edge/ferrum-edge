//! The Kubernetes translation never publishes a route table a data plane
//! refuses (issue #8052).
//!
//! Every ConfigSync data plane runs `validate_unique_listen_paths` and
//! `validate_stream_proxies` on its namespace's snapshot and refuses the WHOLE
//! snapshot when either fails, freezing the namespace on its last accepted
//! configuration. Before this change the translator published, among others:
//!
//! - two Istio VirtualServices sharing a host and an `http` path;
//! - a VirtualService whose host the data plane refuses outright (a literal
//!   `*`, or more hosts than a proxy admits);
//! - a VirtualService `tcp[]` route and another VirtualService's `tls[]`
//!   passthrough route on one port (also when one reaches the other's
//!   namespace through a gateway there);
//! - two TCPRoutes attached to one TCP Gateway listener (from the Gateway's
//!   namespace or from another namespace the listener admits), and later two
//!   on one port of two Gateways (issue #8085);
//! - one TCPRoute with two rules on a Gateway listener;
//! - a VirtualService `tls[]` route and a TCPRoute on one port.
//!
//! Each case now resolves to the OLDER resource (creationTimestamp, then
//! namespace/name), except that a VirtualService serving in another namespace
//! never outranks that namespace's own routes: a newer VirtualService or
//! Gateway API route is refused as a whole (`FerrumAccepted=False` / `Accepted=False`), a newer TCPRoute on a
//! shared listener stays attached but unprogrammed (`Conflicted`), and every
//! translated snapshot passes the data plane's own validators.
//!
//! How the defect was established: by reading the translation and publication
//! paths (no host or port arbitration between VirtualServices, `route_conflicts`
//! never collected TCPRoute, the publish step ran only the duplicate-id and
//! FIPS checks) against the data plane's validators. These tests pin it.

use std::collections::HashMap;

use ferrum_edge::_test_support::{
    compare_route_table_admission_against_naive_for_test,
    route_table_admission_unresolvable_warnings_for_test, with_route_table_admission_stats,
};
use ferrum_edge::config::types::{BackendScheme, GatewayConfig, Proxy};
use ferrum_edge::config_sources::k8s::{
    ISTIO_GATEWAY_KIND, K8sMetadata, K8sObject, K8sResourceKey, K8sTranslateError, K8sTranslation,
    K8sTranslationOptions, translate_k8s_objects, translate_k8s_objects_collecting_skips,
};
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::k8s_controller::status::{
    FERRUM_GATEWAY_CONTROLLER_NAME, GatewayApiStatusUpdate, plan_gateway_api_status_updates,
};
use ferrum_edge::modes::mesh::config::MeshVirtualServiceHttpRoutes;
use serde_json::{Value, json};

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

fn object(
    api_version: &str,
    kind: &str,
    namespace: &str,
    name: &str,
    created: &str,
    spec: Value,
) -> K8sObject {
    K8sObject {
        api_version: api_version.to_string(),
        kind: kind.to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: format!("uid-{namespace}-{name}"),
            namespace: namespace.to_string(),
            generation: Some(1),
            labels: HashMap::new(),
            creation_timestamp: Some(created.to_string()),
            deletion_timestamp: None,
            annotations: HashMap::new(),
        },
        spec,
        status: Value::Object(serde_json::Map::new()),
    }
}

fn virtual_service(namespace: &str, name: &str, created: &str, spec: Value) -> K8sObject {
    object(
        "networking.istio.io/v1beta1",
        "VirtualService",
        namespace,
        name,
        created,
        spec,
    )
}

/// A VirtualService with one matchless `http` route (listen path `/`).
fn http_virtual_service(name: &str, created: &str, hosts: &[&str], backend: &str) -> K8sObject {
    virtual_service(
        "team-a",
        name,
        created,
        json!({
            "hosts": hosts,
            "http": [{
                "route": [{"destination": {"host": backend, "port": {"number": 8080}}}]
            }]
        }),
    )
}

/// A VirtualService with one matchless `tcp` route: it listens on the
/// destination port 3306. `export_to` `None` keeps Istio's public default.
fn tcp_virtual_service(
    namespace: &str,
    name: &str,
    created: &str,
    backend: &str,
    export_to: Option<&[&str]>,
) -> K8sObject {
    let mut spec = json!({
        "hosts": [format!("{name}.example.com")],
        "tcp": [{
            "route": [{"destination": {"host": backend, "port": {"number": 3306}}}]
        }]
    });
    if let Some(export_to) = export_to {
        spec["exportTo"] = json!(export_to);
    }
    virtual_service(namespace, name, created, spec)
}

/// A VirtualService with one `tls` route: an SNI passthrough listener on
/// port 3306.
fn tls_virtual_service(
    namespace: &str,
    name: &str,
    created: &str,
    backend: &str,
    export_to: Option<&[&str]>,
) -> K8sObject {
    let host = format!("{name}.example.com");
    let mut spec = json!({
        "hosts": [host.clone()],
        "tls": [{
            "match": [{"sniHosts": [host], "port": 3306}],
            "route": [{"destination": {"host": backend, "port": {"number": 3306}}}]
        }]
    });
    if let Some(export_to) = export_to {
        spec["exportTo"] = json!(export_to);
    }
    virtual_service(namespace, name, created, spec)
}

const LOCAL: Option<&[&str]> = Some(&["."]);

/// The Istio Gateway `team-b/edge`. It admits `tcp[]` and `tls[]` routes of
/// every namespace on the ports these tests use.
fn istio_gateway() -> K8sObject {
    let servers: Vec<Value> = [3306, 4306]
        .into_iter()
        .flat_map(|port| {
            [
                json!({"port": {"number": port, "protocol": "TCP"}, "hosts": ["*"]}),
                json!({
                    "port": {"number": port, "protocol": "TLS"},
                    "tls": {"mode": "PASSTHROUGH"},
                    "hosts": ["*"]
                }),
            ]
        })
        .collect();
    object(
        "networking.istio.io/v1",
        ISTIO_GATEWAY_KIND,
        "team-b",
        "edge",
        "2026-01-01T00:00:00Z",
        json!({"servers": servers}),
    )
}

/// Bind a VirtualService to `gateways` instead of the mesh default. A named
/// gateway of another namespace takes its L4 routes there.
fn bound_to(mut virtual_service: K8sObject, gateways: &[&str]) -> K8sObject {
    virtual_service.spec["gateways"] = json!(gateways);
    virtual_service
}

fn backends_on_port(config: &GatewayConfig, namespace: &str, port: u16) -> Vec<String> {
    let mut hosts: Vec<String> = config
        .proxies
        .iter()
        .filter(|proxy| proxy.namespace == namespace && proxy.listen_port == Some(port))
        .map(|proxy| proxy.backend_host.clone())
        .collect();
    hosts.sort();
    hosts
}

fn gateway_class() -> K8sObject {
    object(
        "gateway.networking.k8s.io/v1",
        "GatewayClass",
        "",
        "ferrum",
        "2026-01-01T00:00:00Z",
        json!({"controllerName": FERRUM_GATEWAY_CONTROLLER_NAME}),
    )
}

/// Gateway `infra/edge` with one TCP listener `db` on `port`, admitting
/// TCPRoutes from every namespace.
fn tcp_gateway(port: u16) -> K8sObject {
    object(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        "infra",
        "edge",
        "2026-01-01T00:00:00Z",
        json!({
            "gatewayClassName": "ferrum",
            "listeners": [{
                "name": "db",
                "port": port,
                "protocol": "TCP",
                "allowedRoutes": {
                    "kinds": [{"kind": "TCPRoute"}],
                    "namespaces": {"from": "All"}
                }
            }]
        }),
    )
}

fn tcp_route(namespace: &str, name: &str, created: &str, rules: Value) -> K8sObject {
    object(
        "gateway.networking.k8s.io/v1alpha2",
        "TCPRoute",
        namespace,
        name,
        created,
        json!({
            "parentRefs": [{"name": "edge", "namespace": "infra", "sectionName": "db"}],
            "rules": rules
        }),
    )
}

fn single_rule(backend: &str) -> Value {
    json!([{"backendRefs": [{"name": backend, "port": 5432}]}])
}

/// Translate the way the reconciler does: objects whose translation fails
/// are skipped and reported, the rest publish.
fn translate(objects: &[K8sObject]) -> (K8sTranslation, HashMap<String, K8sTranslateError>) {
    let (translation, skipped) =
        translate_k8s_objects_collecting_skips(objects, options()).expect("translation converges");
    let skipped = skipped
        .into_iter()
        .map(|(key, error)| {
            (
                format!("{}/{}/{}", key.kind, key.namespace, key.name),
                error,
            )
        })
        .collect();
    (translation, skipped)
}

/// Every namespace of the published snapshot passes the data plane's own
/// route-table validators, exactly as a ConfigSync data plane runs them.
fn assert_data_plane_accepts(config: &GatewayConfig) {
    let mut namespaces: Vec<String> = config
        .proxies
        .iter()
        .map(|proxy| proxy.namespace.clone())
        .collect();
    namespaces.sort();
    namespaces.dedup();
    for namespace in namespaces {
        let mut view = GatewayConfig {
            proxies: config
                .proxies
                .iter()
                .filter(|proxy| proxy.namespace == namespace)
                .cloned()
                .collect(),
            mesh: config.mesh.clone(),
            ..GatewayConfig::default()
        };
        view.normalize_fields();
        assert_eq!(
            view.validate_unique_listen_paths(),
            Ok(()),
            "a data plane of namespace {namespace:?} would refuse the listen paths"
        );
        assert_eq!(
            view.validate_stream_proxies(),
            Ok(()),
            "a data plane of namespace {namespace:?} would refuse the stream proxies"
        );
    }
}

fn backend_hosts(config: &GatewayConfig) -> Vec<String> {
    let mut hosts: Vec<String> = config
        .proxies
        .iter()
        .map(|proxy| proxy.backend_host.clone())
        .collect();
    hosts.sort();
    hosts
}

fn route_condition(
    updates: &[GatewayApiStatusUpdate],
    kind: &str,
    name: &str,
    condition: &str,
) -> Option<(String, String)> {
    let update = updates
        .iter()
        .find(|update| update.kind == kind && update.name == name)?;
    update
        .status
        .get("parents")?
        .as_array()?
        .iter()
        .filter_map(|parent| parent.get("conditions")?.as_array())
        .flatten()
        .find(|entry| entry.get("type").and_then(Value::as_str) == Some(condition))
        .map(|entry| {
            (
                entry
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                entry
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
            )
        })
}

#[test]
fn newer_virtual_service_sharing_a_host_and_path_is_refused_not_published() {
    let older = http_virtual_service("a", "2026-01-01T00:00:00Z", &["api.example.com"], "svc-a");
    let newer = http_virtual_service("b", "2026-02-01T00:00:00Z", &["api.example.com"], "svc-b");

    for objects in [
        vec![older.clone(), newer.clone()],
        vec![newer.clone(), older.clone()],
    ] {
        let (translation, skipped) = translate(&objects);

        let error = skipped
            .get("VirtualService/team-a/b")
            .expect("the newer VirtualService is refused");
        let message = error.to_string();
        assert!(
            message.contains("VirtualService \"team-a\"/\"a\""),
            "the refusal names the older VirtualService: {message}"
        );
        assert!(
            !skipped.contains_key("VirtualService/team-a/a"),
            "the older VirtualService keeps its routes: {skipped:?}"
        );
        assert!(
            translation
                .config
                .proxies
                .iter()
                .all(|proxy| !proxy.backend_host.starts_with("svc-b")),
            "nothing of the refused VirtualService is published: {:?}",
            backend_hosts(&translation.config)
        );
        assert!(
            translation
                .config
                .proxies
                .iter()
                .any(|proxy| proxy.backend_host.starts_with("svc-a")),
            "the older VirtualService is published: {:?}",
            backend_hosts(&translation.config)
        );
        assert_data_plane_accepts(&translation.config);
    }
}

#[test]
fn many_virtual_services_on_one_host_and_path_keep_only_the_oldest() {
    // One pass refuses every newer VirtualService together; the loop does not
    // retranslate once per refusal.
    let mut objects: Vec<K8sObject> = (0..40)
        .map(|index| {
            http_virtual_service(
                &format!("vs-{index:02}"),
                &format!("2026-01-01T00:{index:02}:00Z"),
                &["api.example.com"],
                &format!("svc-{index:02}"),
            )
        })
        .collect();
    objects.reverse();

    let (translation, skipped) = translate(&objects);

    assert!(!skipped.contains_key("VirtualService/team-a/vs-00"));
    for index in 1..40 {
        let key = format!("VirtualService/team-a/vs-{index:02}");
        let message = skipped
            .get(&key)
            .map(ToString::to_string)
            .unwrap_or_default();
        assert!(
            message.contains("VirtualService \"team-a\"/\"vs-00\""),
            "{key} is refused against the oldest: {message:?}"
        );
    }
    assert!(
        translation
            .config
            .proxies
            .iter()
            .filter(|proxy| proxy.backend_host.starts_with("svc-"))
            .all(|proxy| proxy.backend_host.starts_with("svc-00")),
        "{:?}",
        backend_hosts(&translation.config)
    );
    assert_data_plane_accepts(&translation.config);
}

#[test]
fn a_virtual_service_host_the_data_plane_refuses_is_refused_alone() {
    // A literal `*` is not a host a data plane accepts (`validate_hosts`), so
    // the VirtualService carrying it is refused instead of freezing the
    // namespace; the other VirtualService still publishes.
    let specific = http_virtual_service(
        "specific",
        "2026-02-01T00:00:00Z",
        &["api.example.com"],
        "svc-a",
    );
    let star = http_virtual_service("star", "2026-01-01T00:00:00Z", &["*"], "svc-b");
    let (translation, skipped) = translate(&[star, specific]);
    let message = skipped
        .get("VirtualService/team-a/star")
        .expect("the VirtualService with a `*` host is refused")
        .to_string();
    assert!(
        message.contains("fail the data plane's checks"),
        "the refusal names the failed check: {message}"
    );
    assert!(!skipped.contains_key("VirtualService/team-a/specific"));
    assert!(
        translation
            .config
            .proxies
            .iter()
            .any(|proxy| proxy.backend_host.starts_with("svc-a")),
        "{:?}",
        backend_hosts(&translation.config)
    );
    assert_data_plane_accepts(&translation.config);
}

#[test]
fn a_virtual_service_with_more_hosts_than_a_proxy_admits_is_refused() {
    let hosts: Vec<String> = (0..101)
        .map(|index| format!("h{index}.example.com"))
        .collect();
    let host_refs: Vec<&str> = hosts.iter().map(String::as_str).collect();
    let wide = http_virtual_service("wide", "2026-01-01T00:00:00Z", &host_refs, "svc-a");
    let (translation, skipped) = translate(&[wide]);
    assert!(
        skipped.contains_key("VirtualService/team-a/wide"),
        "every data plane refuses a proxy with more than 100 hosts: {skipped:?}"
    );
    assert_data_plane_accepts(&translation.config);
}

#[test]
fn virtual_services_with_distinct_hosts_on_one_path_both_publish() {
    let a = http_virtual_service("a", "2026-01-01T00:00:00Z", &["a.example.com"], "svc-a");
    let b = http_virtual_service("b", "2026-02-01T00:00:00Z", &["b.example.com"], "svc-b");
    let (translation, skipped) = translate(&[a, b]);
    assert!(skipped.is_empty(), "nothing is refused: {skipped:?}");
    assert!(
        translation
            .config
            .proxies
            .iter()
            .any(|proxy| proxy.backend_host.starts_with("svc-a"))
            && translation
                .config
                .proxies
                .iter()
                .any(|proxy| proxy.backend_host.starts_with("svc-b")),
        "both VirtualServices publish: {:?}",
        backend_hosts(&translation.config)
    );
    assert_data_plane_accepts(&translation.config);
}

#[test]
fn newer_virtual_service_tls_route_on_a_port_a_tcp_route_holds_is_refused() {
    // A plain `tcp` listener and an SNI passthrough listener cannot share one
    // port: the data plane builds the shared socket from one candidate before
    // any route is chosen, so it refuses the pair.
    let older = tcp_virtual_service("team-a", "db-a", "2026-01-01T00:00:00Z", "mysql-a", LOCAL);
    let newer = tls_virtual_service("team-a", "db-b", "2026-02-01T00:00:00Z", "mysql-b", LOCAL);

    for objects in [
        vec![older.clone(), newer.clone()],
        vec![newer.clone(), older.clone()],
    ] {
        let (translation, skipped) = translate(&objects);
        let message = skipped
            .get("VirtualService/team-a/db-b")
            .expect("the newer VirtualService is refused")
            .to_string();
        assert!(
            message.contains("VirtualService \"team-a\"/\"db-a\""),
            "the refusal names the older VirtualService: {message}"
        );
        assert!(!skipped.contains_key("VirtualService/team-a/db-a"));
        let on_port = backends_on_port(&translation.config, "team-a", 3306);
        assert!(!on_port.is_empty(), "the older route keeps the port");
        assert!(
            on_port.iter().all(|host| host.starts_with("mysql-a")),
            "only the older VirtualService listens on the port: {on_port:?}"
        );
        assert_data_plane_accepts(&translation.config);
    }
}

#[test]
fn virtual_service_tcp_routes_sharing_a_port_form_one_match_group_and_both_publish() {
    // VirtualService `tcp[]` routes always carry their gateway binding (the
    // mesh by default) as an L4 match, so several on one port form an
    // ordered match group the data plane accepts. Neither is refused.
    let a = tcp_virtual_service("team-a", "db-a", "2026-01-01T00:00:00Z", "mysql-a", LOCAL);
    let b = tcp_virtual_service("team-a", "db-b", "2026-02-01T00:00:00Z", "mysql-b", LOCAL);
    let (translation, skipped) = translate(&[b, a]);
    assert!(skipped.is_empty(), "nothing is refused: {skipped:?}");
    let on_port = backends_on_port(&translation.config, "team-a", 3306);
    assert!(
        on_port.iter().any(|host| host.starts_with("mysql-a"))
            && on_port.iter().any(|host| host.starts_with("mysql-b")),
        "both VirtualServices publish: {on_port:?}"
    );
    assert_data_plane_accepts(&translation.config);
}

#[test]
fn conflicting_virtual_service_l4_routes_in_different_namespaces_both_publish() {
    // A data plane only ever sees its own namespace, so the same port in two
    // namespaces is not a conflict.
    let a = tcp_virtual_service("team-a", "db-a", "2026-01-01T00:00:00Z", "mysql-a", LOCAL);
    let b = tls_virtual_service("team-b", "db-b", "2026-02-01T00:00:00Z", "mysql-b", LOCAL);
    let (translation, skipped) = translate(&[a, b]);
    assert!(skipped.is_empty(), "nothing is refused: {skipped:?}");
    assert!(!backends_on_port(&translation.config, "team-a", 3306).is_empty());
    assert!(!backends_on_port(&translation.config, "team-b", 3306).is_empty());
    assert_data_plane_accepts(&translation.config);
}

#[test]
fn a_public_mesh_l4_route_does_not_meet_another_namespaces_routes() {
    // A mesh L4 route opens a listener in the data planes it reaches, so even a
    // public one stays in its own namespace and conflicts with nothing in
    // another.
    let public = tcp_virtual_service("team-a", "db-a", "2026-01-01T00:00:00Z", "mysql-a", None);
    let newer = tls_virtual_service("team-b", "db-b", "2026-02-01T00:00:00Z", "mysql-b", LOCAL);
    let (translation, skipped) = translate(&[newer, public]);
    assert!(skipped.is_empty(), "nothing is refused: {skipped:?}");
    for (namespace, backend) in [("team-a", "mysql-a"), ("team-b", "mysql-b")] {
        let on_port = backends_on_port(&translation.config, namespace, 3306);
        assert!(!on_port.is_empty(), "{namespace} keeps its route");
        assert!(
            on_port.iter().all(|host| host.starts_with(backend)),
            "{namespace}: {on_port:?}"
        );
    }
    assert_data_plane_accepts(&translation.config);
}

#[test]
fn a_virtual_service_bound_to_another_namespaces_gateway_never_displaces_its_routes() {
    // The older `team-a/db-a` reaches `team-b` through the gateway there and
    // cannot share the port with `team-b`'s own newer route. Age does not
    // decide: the namespace's own route stays.
    let foreign = bound_to(
        tcp_virtual_service("team-a", "db-a", "2026-01-01T00:00:00Z", "mysql-a", None),
        &["team-b/edge"],
    );
    let own = tls_virtual_service("team-b", "db-b", "2026-02-01T00:00:00Z", "mysql-b", LOCAL);
    for objects in [
        vec![foreign.clone(), own.clone(), istio_gateway()],
        vec![istio_gateway(), own.clone(), foreign.clone()],
    ] {
        let (translation, skipped) = translate(&objects);
        assert_eq!(skipped.len(), 1, "only one is refused: {skipped:?}");
        let message = skipped
            .get("VirtualService/team-a/db-a")
            .expect("the VirtualService from the other namespace is refused")
            .to_string();
        assert!(
            message.contains("VirtualService \"team-b\"/\"db-b\"")
                && message.contains("serves in another namespace ranks after"),
            "the refusal says why the newer route stays: {message}"
        );
        let in_team_b = backends_on_port(&translation.config, "team-b", 3306);
        assert!(!in_team_b.is_empty(), "team-b keeps its route");
        assert!(
            in_team_b.iter().all(|host| host.starts_with("mysql-b")),
            "{in_team_b:?}"
        );
        assert_data_plane_accepts(&translation.config);
    }

    // Without a conflict the same route is served there.
    let (translation, skipped) = translate(&[foreign, istio_gateway()]);
    assert!(skipped.is_empty(), "nothing is refused: {skipped:?}");
    assert!(
        backends_on_port(&translation.config, "team-b", 3306)
            .iter()
            .any(|host| host.starts_with("mysql-a"))
    );
}

#[test]
fn a_projected_virtual_service_is_judged_in_one_order_across_namespaces() {
    // `team-a/edge` serves in `team-a` (mesh) and, through a gateway, in
    // `team-b`. Whatever its age it ranks after `team-b/db-b` and `team-a/db-a`,
    // so it is refused once, and `db-a` is not refused because `edge` was
    // considered in `team-a` first.
    let in_team_b = tcp_virtual_service("team-b", "db-b", "2026-02-01T00:00:00Z", "mysql-a", LOCAL);
    let in_team_a = tcp_virtual_service("team-a", "db-a", "2026-04-01T00:00:00Z", "mysql-c", LOCAL);
    for created in ["2026-01-01T00:00:00Z", "2026-03-01T00:00:00Z"] {
        let edge = bound_to(
            tls_virtual_service("team-a", "edge", created, "mysql-b", None),
            &["mesh", "team-b/edge"],
        );
        for objects in [
            vec![
                in_team_b.clone(),
                edge.clone(),
                in_team_a.clone(),
                istio_gateway(),
            ],
            vec![
                istio_gateway(),
                in_team_a.clone(),
                edge.clone(),
                in_team_b.clone(),
            ],
        ] {
            let (translation, skipped) = translate(&objects);
            assert!(
                skipped.contains_key("VirtualService/team-a/edge"),
                "the VirtualService that serves in both namespaces is refused: {skipped:?}"
            );
            assert_eq!(skipped.len(), 1, "only it is refused: {skipped:?}");
            assert_data_plane_accepts(&translation.config);
        }
    }
}

#[test]
fn newer_tcproute_on_a_shared_listener_is_conflicted_and_opens_nothing() {
    let older = tcp_route(
        "infra",
        "db-old",
        "2026-01-01T00:00:00Z",
        single_rule("pg-a"),
    );
    let newer = tcp_route(
        "infra",
        "db-new",
        "2026-02-01T00:00:00Z",
        single_rule("pg-b"),
    );

    for objects in [
        vec![
            gateway_class(),
            tcp_gateway(15432),
            older.clone(),
            newer.clone(),
        ],
        vec![
            gateway_class(),
            tcp_gateway(15432),
            newer.clone(),
            older.clone(),
        ],
    ] {
        let translation = translate_k8s_objects(&objects, options()).expect("translation");
        let on_port: Vec<&str> = translation
            .config
            .proxies
            .iter()
            .filter(|proxy| proxy.listen_port == Some(15432))
            .map(|proxy| proxy.backend_host.as_str())
            .collect();
        assert_eq!(
            on_port.len(),
            1,
            "one TCPRoute owns the listener: {on_port:?}"
        );
        assert!(
            on_port[0].starts_with("pg-a"),
            "the older route wins: {on_port:?}"
        );
        assert!(
            translation.route_conflicts.iter().any(|conflict| {
                conflict.loser.kind == "TCPRoute"
                    && conflict.loser.name == "db-new"
                    && conflict.winner.name == "db-old"
            }),
            "the conflict is recorded: {:?}",
            translation.route_conflicts
        );
        assert_data_plane_accepts(&translation.config);

        let updates =
            plan_gateway_api_status_updates(&objects, options(), &translation.route_conflicts);
        assert_eq!(
            route_condition(&updates, "TCPRoute", "db-old", "Programmed"),
            Some(("True".to_string(), "Programmed".to_string()))
        );
        assert_eq!(
            route_condition(&updates, "TCPRoute", "db-new", "Accepted"),
            Some(("True".to_string(), "Accepted".to_string())),
            "the newer route stays attached"
        );
        assert_eq!(
            route_condition(&updates, "TCPRoute", "db-new", "Programmed"),
            Some(("False".to_string(), "Conflicted".to_string()))
        );
        assert_eq!(
            route_condition(&updates, "TCPRoute", "db-new", "Conflicted").map(|(status, _)| status),
            Some("True".to_string())
        );
    }
}

/// `(sectionName, status, reason, message)` of one condition per parentRef.
fn parent_conditions(
    updates: &[GatewayApiStatusUpdate],
    kind: &str,
    name: &str,
    condition: &str,
) -> Vec<(String, String, String, String)> {
    let update = updates
        .iter()
        .find(|update| update.kind == kind && update.name == name)
        .unwrap_or_else(|| panic!("expected status for {kind} {name}: {updates:?}"));
    let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
    let mut found: Vec<(String, String, String, String)> = update.status["parents"]
        .as_array()
        .expect("route parents")
        .iter()
        .map(|parent| {
            let entry = parent["conditions"]
                .as_array()
                .expect("parent conditions")
                .iter()
                .find(|entry| entry["type"] == condition)
                .unwrap_or_else(|| panic!("missing {condition} in {parent}"));
            (
                text(&parent["parentRef"]["sectionName"]),
                text(&entry["status"]),
                text(&entry["reason"]),
                text(&entry["message"]),
            )
        })
        .collect();
    found.sort();
    found
}

fn tcp_listener(name: &str, port: u16) -> Value {
    json!({
        "name": name,
        "port": port,
        "protocol": "TCP",
        "allowedRoutes": {
            "kinds": [{"kind": "TCPRoute"}],
            "namespaces": {"from": "All"}
        }
    })
}

/// Issue #8085: two Gateways of one serving namespace declare a TCP listener on
/// port 9000. The newer route loses that port and nothing else.
#[test]
fn newer_tcproute_loses_only_the_port_another_gateway_listener_shares() {
    let gateway = |name: &str, listeners: Value| {
        let mut gateway = tcp_gateway(9000);
        gateway.metadata.name = name.to_string();
        gateway.spec["listeners"] = listeners;
        gateway
    };
    let attached = |name: &str, created: &str, backend: &str, parents: Value| {
        let mut route = tcp_route("infra", name, created, single_rule(backend));
        route.spec["parentRefs"] = parents;
        route
    };
    let older = attached(
        "tcp-a",
        "2026-01-01T00:00:00Z",
        "pg-a",
        json!([{"name": "first", "namespace": "infra", "sectionName": "db"}]),
    );
    let newer = attached(
        "tcp-b",
        "2026-02-01T00:00:00Z",
        "pg-b",
        json!([
            {"name": "second", "namespace": "infra", "sectionName": "db"},
            {"name": "second", "namespace": "infra", "sectionName": "own"}
        ]),
    );
    let mut objects = vec![
        gateway_class(),
        gateway("first", json!([tcp_listener("db", 9000)])),
        gateway(
            "second",
            json!([tcp_listener("db", 9000), tcp_listener("own", 9001)]),
        ),
        older,
        newer,
    ];

    for reversed in [false, true] {
        if reversed {
            objects.reverse();
        }
        let (translation, skipped) = translate(&objects);
        assert!(skipped.is_empty(), "no route is refused: {skipped:?}");
        assert_data_plane_accepts(&translation.config);
        let mut served: Vec<(Option<u16>, bool)> = translation
            .config
            .proxies
            .iter()
            .map(|proxy| (proxy.listen_port, proxy.backend_host.starts_with("pg-b")))
            .collect();
        served.sort();
        assert_eq!(
            served,
            vec![(Some(9000), false), (Some(9001), true)],
            "{:?}",
            translation.config.proxies
        );
        let conflicts: Vec<(&str, &str, Option<u16>)> = translation
            .route_conflicts
            .iter()
            .map(|conflict| {
                (
                    conflict.loser.name.as_str(),
                    conflict.winner.name.as_str(),
                    conflict.key.listen_port,
                )
            })
            .collect();
        assert_eq!(conflicts, vec![("tcp-b", "tcp-a", Some(9000))]);

        let updates =
            plan_gateway_api_status_updates(&objects, options(), &translation.route_conflicts);
        let statuses = |condition: &str| -> Vec<(String, String, String)> {
            parent_conditions(&updates, "TCPRoute", "tcp-b", condition)
                .into_iter()
                .map(|(section, status, reason, _)| (section, status, reason))
                .collect()
        };
        let expected = |values: [(&str, &str, &str); 2]| {
            values
                .map(|(section, status, reason)| {
                    (section.to_string(), status.to_string(), reason.to_string())
                })
                .to_vec()
        };
        assert_eq!(
            statuses("Accepted"),
            expected([("db", "True", "Accepted"), ("own", "True", "Accepted")])
        );
        assert_eq!(
            statuses("Programmed"),
            expected([("db", "False", "Conflicted"), ("own", "True", "Programmed")])
        );
        let conflicted = parent_conditions(&updates, "TCPRoute", "tcp-b", "Conflicted");
        assert_eq!(conflicted[0].1, "True", "{conflicted:?}");
        assert!(
            conflicted[0].3.contains("TCP port 9000") && conflicted[0].3.contains("infra/tcp-a"),
            "the message names the port and the winner: {conflicted:?}"
        );
        assert_eq!(conflicted[1].1, "False", "{conflicted:?}");
    }
}

/// The port is only contended within one serving namespace: each namespace is
/// its own data plane.
#[test]
fn tcproutes_on_one_port_of_two_serving_namespaces_both_publish() {
    let mut other_gateway = tcp_gateway(9000);
    other_gateway.metadata.namespace = "team-b".to_string();
    let mut other_route = tcp_route(
        "team-b",
        "tcp-b",
        "2026-02-01T00:00:00Z",
        single_rule("pg-b"),
    );
    other_route.spec["parentRefs"][0]["namespace"] = json!("team-b");
    let objects = vec![
        gateway_class(),
        tcp_gateway(9000),
        other_gateway,
        tcp_route(
            "infra",
            "tcp-a",
            "2026-01-01T00:00:00Z",
            single_rule("pg-a"),
        ),
        other_route,
    ];
    let (translation, skipped) = translate(&objects);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert!(
        translation.route_conflicts.is_empty(),
        "{:?}",
        translation.route_conflicts
    );
    assert_data_plane_accepts(&translation.config);
    assert_eq!(translation.config.proxies.len(), 2);
}

#[test]
fn a_tcproute_from_another_namespace_cannot_take_an_attached_listener() {
    let owner = tcp_route("infra", "db", "2026-01-01T00:00:00Z", single_rule("pg-a"));
    let intruder = tcp_route("team-b", "db", "2026-02-01T00:00:00Z", single_rule("pg-b"));
    let objects = vec![gateway_class(), tcp_gateway(15432), intruder, owner];

    let translation = translate_k8s_objects(&objects, options()).expect("translation");
    let on_port: Vec<&str> = translation
        .config
        .proxies
        .iter()
        .filter(|proxy| proxy.listen_port == Some(15432))
        .map(|proxy| proxy.backend_host.as_str())
        .collect();
    assert_eq!(
        on_port.len(),
        1,
        "one TCPRoute owns the listener: {on_port:?}"
    );
    assert!(on_port[0].starts_with("pg-a"), "{on_port:?}");
    assert!(
        translation.route_conflicts.iter().any(|conflict| {
            conflict.loser.namespace == "team-b" && conflict.winner.namespace == "infra"
        }),
        "{:?}",
        translation.route_conflicts
    );
    assert_data_plane_accepts(&translation.config);
}

#[test]
fn a_tcproute_with_two_rules_on_a_gateway_listener_is_refused_as_unsupported() {
    let route = tcp_route(
        "infra",
        "db",
        "2026-01-01T00:00:00Z",
        json!([
            {"backendRefs": [{"name": "pg-a", "port": 5432}]},
            {"backendRefs": [{"name": "pg-b", "port": 5432}]}
        ]),
    );
    let objects = vec![gateway_class(), tcp_gateway(15432), route];

    let error = translate_k8s_objects(&objects, options())
        .expect_err("two rules on one listener cannot both be served");
    assert!(
        error.to_string().contains("is not implemented by Ferrum"),
        "{error}"
    );
    let (translation, skipped) = translate(&objects);
    assert!(skipped.contains_key("TCPRoute/infra/db"), "{skipped:?}");
    assert!(
        translation
            .config
            .proxies
            .iter()
            .all(|proxy| proxy.listen_port != Some(15432)),
        "nothing opens on the listener"
    );

    let updates = plan_gateway_api_status_updates(&objects, options(), &[]);
    assert_eq!(
        route_condition(&updates, "TCPRoute", "db", "Accepted"),
        Some(("False".to_string(), "UnsupportedValue".to_string()))
    );
}

#[test]
fn a_virtual_service_tls_route_and_a_tcproute_on_one_port_resolve_to_the_older() {
    // The Gateway listens on 3306 in `infra`; a VirtualService `tls[]` route
    // in `infra` opens an SNI passthrough listener on 3306 too.
    let gateway_route = tcp_route("infra", "db", "2026-02-01T00:00:00Z", single_rule("pg-a"));
    let older_vs = tls_virtual_service("infra", "mysql", "2026-01-01T00:00:00Z", "mysql-a", LOCAL);
    let objects = vec![
        gateway_class(),
        tcp_gateway(3306),
        gateway_route.clone(),
        older_vs,
    ];
    let (translation, skipped) = translate(&objects);
    assert!(
        skipped.contains_key("TCPRoute/infra/db"),
        "the newer TCPRoute is refused: {skipped:?}"
    );
    assert!(!skipped.contains_key("VirtualService/infra/mysql"));
    assert_data_plane_accepts(&translation.config);

    let newer_vs = tls_virtual_service("infra", "mysql", "2026-03-01T00:00:00Z", "mysql-a", LOCAL);
    let objects = vec![gateway_class(), tcp_gateway(3306), newer_vs, gateway_route];
    let (translation, skipped) = translate(&objects);
    assert!(
        skipped.contains_key("VirtualService/infra/mysql"),
        "the newer VirtualService is refused: {skipped:?}"
    );
    assert!(!skipped.contains_key("TCPRoute/infra/db"));
    assert_data_plane_accepts(&translation.config);
}

fn raw_http_proxy(id: &str, namespace: &str, hosts: &[&str], listen_path: Option<&str>) -> Proxy {
    let mut value = json!({
        "id": id,
        "namespace": namespace,
        "hosts": hosts,
        "backend_scheme": "http",
        "backend_host": format!("{id}.backend"),
        "backend_port": 8080,
    });
    if let Some(path) = listen_path {
        value["listen_path"] = json!(path);
    }
    serde_json::from_value(value).expect("http proxy fixture")
}

fn raw_stream_proxy(
    id: &str,
    namespace: &str,
    port: Option<u16>,
    passthrough: bool,
    hosts: &[&str],
    stream_match_ns: Option<&str>,
    proxy_protocol: Option<bool>,
) -> Proxy {
    let mut value = json!({
        "id": id,
        "namespace": namespace,
        "hosts": hosts,
        "backend_scheme": "tcp",
        "backend_host": format!("{id}.backend"),
        "backend_port": 3306,
        "passthrough": passthrough,
    });
    if let Some(port) = port {
        value["listen_port"] = json!(port);
    }
    if let Some(source_ns) = stream_match_ns {
        value["stream_match"] = json!({
            "arms": [{"source_namespace": source_ns}]
        });
    }
    if let Some(pp) = proxy_protocol {
        value["stream_proxy_protocol"] = json!(pp);
    }
    serde_json::from_value(value).expect("stream proxy fixture")
}

#[test]
fn incremental_admission_matches_naive_oracle_across_mixed_conflict_shapes() {
    // Exercise every validator family and conflict interaction in one multi-
    // namespace table and verify that incremental admission produces the exact
    // same refused owner set, conflict order, reasons, and unresolvable
    // namespaces as the full greedy oracle.
    let vs_host_old = http_virtual_service(
        "host-old",
        "2026-01-01T00:00:00Z",
        &["api.example.com"],
        "svc-a",
    );
    let vs_host_new = http_virtual_service(
        "host-new",
        "2026-01-02T00:00:00Z",
        &["api.example.com"],
        "svc-b",
    );
    let vs_wc_old = http_virtual_service(
        "wc-old",
        "2026-01-03T00:00:00Z",
        &["*.example.com"],
        "svc-wc-a",
    );
    let vs_wc_new = http_virtual_service(
        "wc-new",
        "2026-01-04T00:00:00Z",
        &["*.sub.example.com"],
        "svc-wc-b",
    );
    let vs_gamma_private = http_virtual_service(
        "gamma-priv",
        "2026-01-05T00:00:00Z",
        &["payments.team-a.svc.cluster.local"],
        "svc-gp",
    );
    let vs_id_old = http_virtual_service(
        "id-old",
        "2026-01-06T00:00:00Z",
        &["id-a.example.com"],
        "svc-id-a",
    );
    let vs_id_new = http_virtual_service(
        "id-new",
        "2026-01-07T00:00:00Z",
        &["id-b.example.com"],
        "svc-id-b",
    );
    let vs_invalid_host =
        http_virtual_service("invalid-host", "2026-01-08T00:00:00Z", &["*"], "svc-bad-h");
    let vs_too_many_hosts = http_virtual_service(
        "too-many-hosts",
        "2026-01-08T00:30:00Z",
        &["many.example.com"],
        "svc-bad-m",
    );
    let vs_invalid_regex = http_virtual_service(
        "invalid-regex",
        "2026-01-09T00:00:00Z",
        &["re.example.com"],
        "svc-bad-r",
    );
    let vs_invalid_enc = http_virtual_service(
        "invalid-enc",
        "2026-01-10T00:00:00Z",
        &["enc.example.com"],
        "svc-bad-e",
    );
    let vs_invalid_stream = tcp_virtual_service(
        "team-a",
        "invalid-stream",
        "2026-01-11T00:00:00Z",
        "svc-bad-s",
        LOCAL,
    );
    let vs_unowned_clash = http_virtual_service(
        "unowned-clash",
        "2026-01-12T00:00:00Z",
        &["gen.example.com"],
        "svc-u",
    );

    // Cross-namespace projection: `team-a/proj-pub` also serves in `team-b`, so
    // it ranks after `team-b/proj-oldest` and `team-a/proj-newest` although it
    // is older than both, and each of them keeps port 4306.
    let vs_proj_oldest = tcp_virtual_service(
        "team-b",
        "proj-oldest",
        "2026-01-01T00:00:00Z",
        "svc-po",
        LOCAL,
    );
    let vs_proj_pub =
        tls_virtual_service("team-a", "proj-pub", "2025-12-31T00:00:00Z", "svc-pp", None);
    let vs_proj_newest = tcp_virtual_service(
        "team-a",
        "proj-newest",
        "2026-01-03T00:00:00Z",
        "svc-pn",
        LOCAL,
    );

    // Stream port shapes in `team-a`:
    // - 3306: plain tcp vs tls passthrough (newer refused)
    // - 8443: SNI host overlap on passthrough port (newer refused)
    // - 9443: mixed stream_proxy_protocol on passthrough port (newer refused)
    // - 6443: 3-way catch-all conflict (two stream_match proxies + one opaque hosts proxy)
    // - 7443: valid stream_match group (both admitted)
    let vs_tcp_3306 = tcp_virtual_service(
        "team-a",
        "tcp-3306",
        "2026-01-13T00:00:00Z",
        "svc-3306a",
        LOCAL,
    );
    let vs_tls_3306 = tls_virtual_service(
        "team-a",
        "tls-3306",
        "2026-01-14T00:00:00Z",
        "svc-3306b",
        LOCAL,
    );
    let vs_sni_old = tls_virtual_service(
        "team-a",
        "sni-old",
        "2026-01-15T00:00:00Z",
        "svc-sni-a",
        LOCAL,
    );
    let vs_sni_new = tls_virtual_service(
        "team-a",
        "sni-new",
        "2026-01-16T00:00:00Z",
        "svc-sni-b",
        LOCAL,
    );
    let vs_pp_old = tls_virtual_service(
        "team-a",
        "pp-old",
        "2026-01-17T00:00:00Z",
        "svc-pp-a",
        LOCAL,
    );
    let vs_pp_new = tls_virtual_service(
        "team-a",
        "pp-new",
        "2026-01-18T00:00:00Z",
        "svc-pp-b",
        LOCAL,
    );
    let vs_tri_a = tcp_virtual_service(
        "team-a",
        "tri-a",
        "2026-01-19T00:00:00Z",
        "svc-tri-a",
        LOCAL,
    );
    let vs_tri_b = tcp_virtual_service(
        "team-a",
        "tri-b",
        "2026-01-20T00:00:00Z",
        "svc-tri-b",
        LOCAL,
    );
    let vs_tri_c = tcp_virtual_service(
        "team-a",
        "tri-c",
        "2026-01-21T00:00:00Z",
        "svc-tri-c",
        LOCAL,
    );
    let vs_ok_match_a = tcp_virtual_service(
        "team-a",
        "ok-match-a",
        "2026-01-22T00:00:00Z",
        "svc-ma",
        LOCAL,
    );
    let vs_ok_match_b = tcp_virtual_service(
        "team-a",
        "ok-match-b",
        "2026-01-23T00:00:00Z",
        "svc-mb",
        LOCAL,
    );

    // Host-only overlap (`listen_path: None`): exact vs wildcard.
    let vs_ho_old = http_virtual_service(
        "ho-old",
        "2026-01-24T00:00:00Z",
        &["*.ho.example.com"],
        "svc-ho-a",
    );
    let vs_ho_new = http_virtual_service(
        "ho-new",
        "2026-01-25T00:00:00Z",
        &["api.ho.example.com"],
        "svc-ho-b",
    );

    // Clean owner in an unresolvable namespace (`team-c` has an invalid unowned proxy).
    let vs_team_c = virtual_service("team-c", "clean-c", "2026-01-01T00:00:00Z", json!({}));

    let objects = vec![
        vs_host_old.clone(),
        vs_host_new.clone(),
        vs_wc_old.clone(),
        vs_wc_new.clone(),
        vs_gamma_private.clone(),
        vs_id_old.clone(),
        vs_id_new.clone(),
        vs_invalid_host.clone(),
        vs_too_many_hosts.clone(),
        vs_invalid_regex.clone(),
        vs_invalid_enc.clone(),
        vs_invalid_stream.clone(),
        vs_unowned_clash.clone(),
        vs_proj_oldest.clone(),
        vs_proj_pub.clone(),
        vs_proj_newest.clone(),
        vs_tcp_3306.clone(),
        vs_tls_3306.clone(),
        vs_sni_old.clone(),
        vs_sni_new.clone(),
        vs_pp_old.clone(),
        vs_pp_new.clone(),
        vs_tri_a.clone(),
        vs_tri_b.clone(),
        vs_tri_c.clone(),
        vs_ok_match_a.clone(),
        vs_ok_match_b.clone(),
        vs_ho_old.clone(),
        vs_ho_new.clone(),
        vs_team_c.clone(),
    ];

    let owner = |obj: &K8sObject| Some(K8sResourceKey::from_object(obj));
    let proxies_with_owners = vec![
        // Unowned generated proxy in team-a (conflicts with `vs_unowned_clash`).
        (
            raw_http_proxy("gen-unowned", "team-a", &["gen.example.com"], Some("/")),
            None,
        ),
        // Producer GAMMA unowned proxy + private VirtualService on `/` (EXEMPT pair).
        (
            raw_http_proxy(
                "istio-vs-gamma_team-a_payments-0",
                "team-a",
                &["payments.team-a.svc.cluster.local"],
                Some("/"),
            ),
            None,
        ),
        (
            raw_http_proxy(
                "istio-vs-team-a-gamma-priv-0",
                "team-a",
                &["payments.team-a.svc.cluster.local"],
                Some("/"),
            ),
            owner(&vs_gamma_private),
        ),
        // Exact host/path duplicate.
        (
            raw_http_proxy("p-host-old", "team-a", &["api.example.com"], Some("/")),
            owner(&vs_host_old),
        ),
        (
            raw_http_proxy("p-host-new", "team-a", &["api.example.com"], Some("/")),
            owner(&vs_host_new),
        ),
        // Nested wildcard overlap on `/`.
        (
            raw_http_proxy("p-wc-old", "team-a", &["*.example.com"], Some("/")),
            owner(&vs_wc_old),
        ),
        (
            raw_http_proxy("p-wc-new", "team-a", &["*.sub.example.com"], Some("/")),
            owner(&vs_wc_new),
        ),
        // Duplicate proxy ID across two distinct owners in `team-a`.
        (
            raw_http_proxy(
                "shared-proxy-id",
                "team-a",
                &["id-a.example.com"],
                Some("/id-a"),
            ),
            owner(&vs_id_old),
        ),
        (
            raw_http_proxy(
                "shared-proxy-id",
                "team-a",
                &["id-b.example.com"],
                Some("/id-b"),
            ),
            owner(&vs_id_new),
        ),
        // Per-proxy field/host/regex/encoding/stream failures.
        (
            raw_http_proxy("p-bad-host", "team-a", &["*"], Some("/bad-h")),
            owner(&vs_invalid_host),
        ),
        (
            {
                let many_hosts: Vec<String> =
                    (0..101).map(|i| format!("m{i}.example.com")).collect();
                let refs: Vec<&str> = many_hosts.iter().map(String::as_str).collect();
                raw_http_proxy("p-too-many", "team-a", &refs, Some("/bad-m"))
            },
            owner(&vs_too_many_hosts),
        ),
        (
            raw_http_proxy(
                "p-bad-re",
                "team-a",
                &["re.example.com"],
                Some("~[unclosed"),
            ),
            owner(&vs_invalid_regex),
        ),
        (
            raw_http_proxy(
                "p-bad-enc",
                "team-a",
                &["enc.example.com"],
                Some("/api%2Fadmin"),
            ),
            owner(&vs_invalid_enc),
        ),
        (
            raw_stream_proxy("p-bad-stream", "team-a", None, false, &[], None, None),
            owner(&vs_invalid_stream),
        ),
        // Conflict against unowned proxy.
        (
            raw_http_proxy("p-unowned-clash", "team-a", &["gen.example.com"], Some("/")),
            owner(&vs_unowned_clash),
        ),
        // Cross-namespace projection on port 4306.
        (
            raw_stream_proxy(
                "p-proj-oldest-b",
                "team-b",
                Some(4306),
                false,
                &[],
                Some("team-b"),
                None,
            ),
            owner(&vs_proj_oldest),
        ),
        (
            raw_stream_proxy(
                "p-proj-pub-a",
                "team-a",
                Some(4306),
                true,
                &["pub.example.com"],
                None,
                None,
            ),
            owner(&vs_proj_pub),
        ),
        (
            raw_stream_proxy(
                "p-proj-pub-b",
                "team-b",
                Some(4306),
                true,
                &["pub.example.com"],
                None,
                None,
            ),
            owner(&vs_proj_pub),
        ),
        (
            raw_stream_proxy(
                "p-proj-newest-a",
                "team-a",
                Some(4306),
                false,
                &[],
                Some("team-a"),
                None,
            ),
            owner(&vs_proj_newest),
        ),
        // Stream port 3306: tcp vs tls passthrough.
        (
            raw_stream_proxy(
                "p-tcp-3306",
                "team-a",
                Some(3306),
                false,
                &[],
                Some("team-a"),
                None,
            ),
            owner(&vs_tcp_3306),
        ),
        (
            raw_stream_proxy(
                "p-tls-3306",
                "team-a",
                Some(3306),
                true,
                &["db.example.com"],
                None,
                None,
            ),
            owner(&vs_tls_3306),
        ),
        // Stream port 8443: SNI wildcard nesting conflict.
        (
            raw_stream_proxy(
                "p-sni-old",
                "team-a",
                Some(8443),
                true,
                &["*.sni.example.com"],
                None,
                None,
            ),
            owner(&vs_sni_old),
        ),
        (
            raw_stream_proxy(
                "p-sni-new",
                "team-a",
                Some(8443),
                true,
                &["*.a.sni.example.com"],
                None,
                None,
            ),
            owner(&vs_sni_new),
        ),
        // Stream port 9443: mixed stream_proxy_protocol.
        (
            raw_stream_proxy(
                "p-pp-old",
                "team-a",
                Some(9443),
                true,
                &["pp1.example.com"],
                None,
                Some(true),
            ),
            owner(&vs_pp_old),
        ),
        (
            raw_stream_proxy(
                "p-pp-new",
                "team-a",
                Some(9443),
                true,
                &["pp2.example.com"],
                None,
                Some(false),
            ),
            owner(&vs_pp_new),
        ),
        // Stream port 6443: 3-way catch-all conflict (passes any pair, fails as a triple).
        (
            raw_stream_proxy(
                "p-tri-a",
                "team-a",
                Some(6443),
                false,
                &[],
                Some("team-a"),
                None,
            ),
            owner(&vs_tri_a),
        ),
        (
            raw_stream_proxy(
                "p-tri-b",
                "team-a",
                Some(6443),
                false,
                &[],
                Some("team-b"),
                None,
            ),
            owner(&vs_tri_b),
        ),
        (
            raw_stream_proxy(
                "p-tri-c",
                "team-a",
                Some(6443),
                false,
                &["tri.example.com"],
                None,
                None,
            ),
            owner(&vs_tri_c),
        ),
        // Stream port 7443: valid stream_match group.
        (
            raw_stream_proxy(
                "p-ok-ma",
                "team-a",
                Some(7443),
                false,
                &[],
                Some("team-a"),
                None,
            ),
            owner(&vs_ok_match_a),
        ),
        (
            raw_stream_proxy(
                "p-ok-mb",
                "team-a",
                Some(7443),
                false,
                &[],
                Some("team-b"),
                None,
            ),
            owner(&vs_ok_match_b),
        ),
        // Host-only overlap (`listen_path: None`).
        (
            raw_http_proxy("p-ho-old", "team-a", &["*.ho.example.com"], None),
            owner(&vs_ho_old),
        ),
        (
            raw_http_proxy("p-ho-new", "team-a", &["api.ho.example.com"], None),
            owner(&vs_ho_new),
        ),
        // Unresolvable namespace `team-c`.
        (
            raw_http_proxy("unowned-bad-c", "team-c", &["*"], Some("/")),
            None,
        ),
        (
            raw_http_proxy("p-clean-c", "team-c", &["ok.example.com"], Some("/ok")),
            owner(&vs_team_c),
        ),
    ];

    let mesh_routes: Vec<MeshVirtualServiceHttpRoutes> = vec![
        serde_json::from_value(json!({
            "name": "gamma_team-a_payments",
            "namespace": "team-a",
            "export_to": ["*"],
            "proxy_ids": ["istio-vs-gamma_team-a_payments-0"],
        }))
        .expect("gamma binding"),
        serde_json::from_value(json!({
            "name": "gamma-priv",
            "namespace": "team-a",
            "export_to": ["."],
            "proxy_ids": ["istio-vs-team-a-gamma-priv-0"],
        }))
        .expect("private vs binding"),
    ];

    let mut reversed_proxies = proxies_with_owners.clone();
    reversed_proxies.reverse();
    let mut reversed_objects = objects.clone();
    reversed_objects.reverse();

    for (case_proxies, case_objects) in [
        (&proxies_with_owners, &objects),
        (&reversed_proxies, &reversed_objects),
    ] {
        let report = compare_route_table_admission_against_naive_for_test(
            case_proxies,
            &mesh_routes,
            case_objects,
            "cluster.local",
        );
        assert_eq!(
            report.incremental_refusals, report.naive_refusals,
            "incremental and naive admission must refuse the exact same set with identical reasons"
        );
        assert_eq!(
            report.incremental_unresolvable, report.naive_unresolvable,
            "incremental and naive admission must report the exact same unresolvable namespaces"
        );
        assert_eq!(report.incremental_unresolvable, vec!["team-c".to_string()]);

        let refused_map: HashMap<&str, &str> = report
            .incremental_refusals
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        // Verify every expected refusal is present and healthy/exempt owners survive.
        for expected_refused in [
            "VirtualService/team-a/host-new",
            "VirtualService/team-a/wc-new",
            "VirtualService/team-a/id-new",
            "VirtualService/team-a/invalid-host",
            "VirtualService/team-a/too-many-hosts",
            "VirtualService/team-a/invalid-regex",
            "VirtualService/team-a/invalid-enc",
            "VirtualService/team-a/invalid-stream",
            "VirtualService/team-a/unowned-clash",
            "VirtualService/team-a/proj-pub",
            "VirtualService/team-a/tls-3306",
            "VirtualService/team-a/sni-new",
            "VirtualService/team-a/pp-new",
            "VirtualService/team-a/tri-c",
            "VirtualService/team-a/ho-new",
        ] {
            assert!(
                refused_map.contains_key(expected_refused),
                "expected {expected_refused} to be refused: {refused_map:?}"
            );
        }
        assert!(!refused_map.contains_key("VirtualService/team-a/gamma-priv"));
        assert!(!refused_map.contains_key("VirtualService/team-a/proj-newest"));
        assert!(!refused_map.contains_key("VirtualService/team-b/proj-oldest"));
        assert!(!refused_map.contains_key("VirtualService/team-a/ok-match-b"));
        assert!(
            refused_map["VirtualService/team-a/id-new"]
                .contains("VirtualService \"team-a\"/\"id-old\""),
            "duplicate proxy ID names older owner: {}",
            refused_map["VirtualService/team-a/id-new"]
        );
        assert!(
            refused_map["VirtualService/team-a/unowned-clash"]
                .contains("routes the controller generates for that namespace"),
            "unowned conflict reason: {}",
            refused_map["VirtualService/team-a/unowned-clash"]
        );
        assert!(
            refused_map["VirtualService/team-a/tri-c"].contains(
                "conflict on port 6443 with the combined stream routes of several older resources"
            ),
            "a conflict no single older resource causes says so: {}",
            refused_map["VirtualService/team-a/tri-c"]
        );
    }
}

#[test]
fn mixed_conflict_shapes_end_to_end_translation_refuses_exact_set() {
    let tcp_vs_on_port = |ns: &str,
                          name: &str,
                          created: &str,
                          backend: &str,
                          port: u16,
                          export_to: Option<&[&str]>| {
        let mut spec = json!({
            "hosts": [format!("{name}.example.com")],
            "tcp": [{
                "route": [{"destination": {"host": backend, "port": {"number": port}}}]
            }]
        });
        if let Some(export_to) = export_to {
            spec["exportTo"] = json!(export_to);
        }
        virtual_service(ns, name, created, spec)
    };
    let tls_vs_on_port = |ns: &str,
                          name: &str,
                          created: &str,
                          backend: &str,
                          port: u16,
                          export_to: Option<&[&str]>| {
        let host = format!("{name}.example.com");
        let mut spec = json!({
            "hosts": [host.clone()],
            "tls": [{
                "match": [{"sniHosts": [host], "port": port}],
                "route": [{"destination": {"host": backend, "port": {"number": port}}}]
            }]
        });
        if let Some(export_to) = export_to {
            spec["exportTo"] = json!(export_to);
        }
        virtual_service(ns, name, created, spec)
    };

    let objects = vec![
        // Duplicate host/path.
        http_virtual_service(
            "host-a",
            "2026-01-01T00:00:00Z",
            &["dup.example.com"],
            "svc-ha",
        ),
        http_virtual_service(
            "host-b",
            "2026-01-02T00:00:00Z",
            &["dup.example.com"],
            "svc-hb",
        ),
        // Duplicate stream port (tcp vs tls passthrough on 3306).
        tcp_virtual_service("team-a", "db-tcp", "2026-01-01T00:00:00Z", "mysql-a", LOCAL),
        tls_virtual_service("team-a", "db-tls", "2026-01-02T00:00:00Z", "mysql-b", LOCAL),
        // Duplicate derived proxy ID (`my.app` and `my-app` derive the same id).
        http_virtual_service(
            "my.app",
            "2026-01-01T00:00:00Z",
            &["id1.example.com"],
            "svc-id1",
        ),
        http_virtual_service(
            "my-app",
            "2026-01-02T00:00:00Z",
            &["id2.example.com"],
            "svc-id2",
        ),
        // Invalid field (`*` host).
        http_virtual_service("star", "2026-01-01T00:00:00Z", &["*"], "svc-star"),
        istio_gateway(),
        // Cross-namespace projection on port 4306: `proj-pub` also serves in
        // team-b, so `proj-old` there and `proj-new` in team-a both keep theirs.
        tcp_vs_on_port(
            "team-b",
            "proj-old",
            "2026-01-01T00:00:00Z",
            "mysql-old",
            4306,
            LOCAL,
        ),
        bound_to(
            tls_vs_on_port(
                "team-a",
                "proj-pub",
                "2026-01-02T00:00:00Z",
                "mysql-pub",
                4306,
                None,
            ),
            &["mesh", "team-b/edge"],
        ),
        tcp_vs_on_port(
            "team-a",
            "proj-new",
            "2026-01-03T00:00:00Z",
            "mysql-new",
            4306,
            LOCAL,
        ),
    ];

    let (translation, skipped) = translate(&objects);
    assert!(skipped.contains_key("VirtualService/team-a/host-b"));
    assert!(skipped.contains_key("VirtualService/team-a/db-tls"));
    assert!(skipped.contains_key("VirtualService/team-a/my-app"));
    assert!(skipped.contains_key("VirtualService/team-a/star"));
    assert!(skipped.contains_key("VirtualService/team-a/proj-pub"));
    assert!(
        skipped["VirtualService/team-a/proj-pub"]
            .to_string()
            .contains("serves in another namespace ranks after the routes that do not"),
        "projected VirtualService refusal says why it lost: {}",
        skipped["VirtualService/team-a/proj-pub"]
    );
    assert!(!skipped.contains_key("VirtualService/team-a/host-a"));
    assert!(!skipped.contains_key("VirtualService/team-a/db-tcp"));
    assert!(!skipped.contains_key("VirtualService/team-a/my.app"));
    assert!(!skipped.contains_key("VirtualService/team-b/proj-old"));
    assert!(!skipped.contains_key("VirtualService/team-a/proj-new"));
    assert_data_plane_accepts(&translation.config);
}

#[test]
fn two_thousand_distinct_virtual_services_plus_one_duplicate_stays_linear() {
    // Failure scenario: a tenant namespace with ~2,000 distinct VirtualServices
    // on path `/` plus one duplicate host/path. Route-table admission must stay
    // O(N) in proxy clones and per-proxy field validations, and O(1) in full-
    // namespace validation calls, instead of re-cloning and re-validating the
    // whole admitted table per owner.
    const DISTINCT_OWNERS: usize = 2_000;
    let mut objects: Vec<K8sObject> = (0..DISTINCT_OWNERS)
        .map(|index| {
            let secs = index % 60;
            let mins = (index / 60) % 60;
            let hours = index / 3_600;
            http_virtual_service(
                &format!("vs-{index:04}"),
                &format!("2026-01-01T{hours:02}:{mins:02}:{secs:02}Z"),
                &[&format!("svc-{index:04}.example.com")],
                &format!("backend-{index:04}"),
            )
        })
        .collect();
    objects.push(http_virtual_service(
        "vs-duplicate",
        "2026-01-02T00:00:00Z",
        &["svc-0000.example.com"],
        "backend-dup",
    ));
    let total_owners = objects.len();

    let ((translation, skipped), stats) = with_route_table_admission_stats(|| translate(&objects));

    assert_eq!(
        skipped.len(),
        1,
        "only the duplicate is refused: {skipped:?}"
    );
    let message = skipped
        .get("VirtualService/team-a/vs-duplicate")
        .expect("the duplicate VirtualService is refused")
        .to_string();
    assert!(
        message.contains("VirtualService \"team-a\"/\"vs-0000\""),
        "refusal names the older VirtualService: {message}"
    );
    assert_eq!(
        translation
            .config
            .proxies
            .iter()
            .filter(|proxy| proxy.namespace == "team-a")
            .count(),
        DISTINCT_OWNERS
    );
    assert_data_plane_accepts(&translation.config);

    // One initial + one final full validation on the failing pass, plus one on
    // the clean retranslation pass = 3 (vs > 2,000 with per-candidate full
    // validation).
    assert!(
        stats.full_namespace_validations <= 4,
        "full-namespace validations must be O(1), got {stats:?}"
    );
    // Clones and per-proxy field validations must remain strictly O(N) (vs
    // ~N^2/2 = ~2,000,000 with per-candidate table cloning).
    assert!(
        stats.proxy_clones <= 3 * total_owners,
        "proxy clones must be O(N) for {total_owners} owners, got {stats:?}"
    );
    assert!(
        stats.single_proxy_field_validations <= 4 * total_owners,
        "single-proxy field validations must be O(N) for {total_owners} owners, got {stats:?}"
    );
}

/// One owner per `(name, proxies)` entry, oldest first.
fn owned_stream_table(
    owners: Vec<(String, Vec<Proxy>)>,
) -> (Vec<(Proxy, Option<K8sResourceKey>)>, Vec<K8sObject>) {
    let mut table = Vec::new();
    let mut objects = Vec::new();
    for (index, (name, proxies)) in owners.into_iter().enumerate() {
        let object = virtual_service(
            "team-a",
            &name,
            &format!(
                "2026-01-01T{:02}:{:02}:{:02}Z",
                index / 3_600,
                (index / 60) % 60,
                index % 60
            ),
            json!({}),
        );
        for proxy in proxies {
            table.push((proxy, Some(K8sResourceKey::from_object(&object))));
        }
        objects.push(object);
    }
    (table, objects)
}

#[test]
fn a_stream_conflict_names_its_owner_however_many_older_owners_share_the_port() {
    // 70 older owners each match one source namespace, and the 71st is the
    // port's catch-all. A second catch-all conflicts with that one alone.
    let mut owners: Vec<(String, Vec<Proxy>)> = (0..70)
        .map(|index| {
            let source = format!("client-{index}");
            (
                format!("match-{index:02}"),
                vec![raw_stream_proxy(
                    &format!("p-match-{index:02}"),
                    "team-a",
                    Some(5432),
                    false,
                    &[],
                    Some(&source),
                    None,
                )],
            )
        })
        .collect();
    for name in ["catch-all-old", "catch-all-new"] {
        owners.push((
            name.to_string(),
            vec![raw_stream_proxy(
                &format!("p-{name}"),
                "team-a",
                Some(5432),
                false,
                &[],
                None,
                None,
            )],
        ));
    }
    let (table, objects) = owned_stream_table(owners);

    let report = compare_route_table_admission_against_naive_for_test(
        &table,
        &[],
        &objects,
        "cluster.local",
    );
    assert_eq!(report.incremental_refusals, report.naive_refusals);
    assert_eq!(report.incremental_refusals.len(), 1, "{report:?}");
    let (refused, message) = &report.incremental_refusals[0];
    assert_eq!(refused, "VirtualService/team-a/catch-all-new");
    assert!(
        message.contains("the older VirtualService \"team-a\"/\"catch-all-old\""),
        "refusal names the conflicting owner: {message}"
    );
}

#[test]
fn naming_a_stream_conflict_owner_does_not_scan_the_port() {
    const DISTINCT: usize = 200;
    const REFUSED: usize = 10;
    let sni = |id: String, host: String| {
        raw_stream_proxy(
            &id,
            "team-a",
            Some(8443),
            true,
            &[host.as_str()],
            None,
            None,
        )
    };
    let mut owners: Vec<(String, Vec<Proxy>)> = (0..DISTINCT)
        .map(|index| {
            (
                format!("sni-{index:03}"),
                vec![sni(
                    format!("p-sni-{index:03}"),
                    format!("s{index:03}.example.com"),
                )],
            )
        })
        .collect();
    // Each duplicate conflicts with one of the youngest distinct owners.
    for index in 0..REFUSED {
        let taken = DISTINCT - 1 - index;
        owners.push((
            format!("dup-{index:03}"),
            vec![sni(
                format!("p-dup-{index:03}"),
                format!("s{taken:03}.example.com"),
            )],
        ));
    }
    let (table, objects) = owned_stream_table(owners);

    let (report, stats) = with_route_table_admission_stats(|| {
        compare_route_table_admission_against_naive_for_test(&table, &[], &objects, "cluster.local")
    });
    assert_eq!(report.incremental_refusals, report.naive_refusals);
    assert_eq!(report.incremental_refusals.len(), REFUSED, "{report:?}");
    for (index, (_, message)) in report.incremental_refusals.iter().enumerate() {
        let taken = DISTINCT - 1 - index;
        assert!(
            message.contains(&format!("\"sni-{taken:03}\"")),
            "refusal {index} names its owner: {message}"
        );
    }
    // Every owner on this port has one shape, so each refusal compares the
    // oldest owner and the one its SNI host hits.
    assert!(
        stats.stream_port_conflict_owner_checks <= 2 * REFUSED,
        "owner checks must not grow with the port: {stats:?}"
    );
}

#[test]
fn stream_admission_matches_the_naive_oracle_over_generated_ports() {
    // Fixed-seed generator: every run judges the same tables.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = |bound: usize| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((state >> 33) as usize) % bound
    };
    const HOSTS: [&[&str]; 6] = [
        &[],
        &[],
        &["a.example.com"],
        &["b.example.com"],
        &["*.example.com"],
        &["*.sub.example.com", "c.example.com"],
    ];
    const SOURCES: [Option<&str>; 4] = [None, None, Some("client-a"), Some("client-b")];

    let mut refused = 0usize;
    for case in 0..400 {
        // Most owners on a real port share one listener kind. Drawing each
        // proxy from the port's main kind three times in four keeps enough
        // tables admissible for conflicts between admitted owners to matter.
        let main_kind = next(4);
        let mut owners: Vec<(String, Vec<Proxy>)> = Vec::new();
        for owner_index in 0..(3 + next(6)) {
            let proxies = (0..(1 + next(5) / 4))
                .map(|proxy_index| {
                    let kind = if next(4) == 0 { next(4) } else { main_kind };
                    let mut proxy = raw_stream_proxy(
                        &format!("p-{case}-{owner_index}-{proxy_index}"),
                        "team-a",
                        Some(7000),
                        kind == 0,
                        HOSTS[next(HOSTS.len())],
                        if kind == 0 {
                            None
                        } else {
                            SOURCES[next(SOURCES.len())]
                        },
                        (next(8) == 0).then_some(true),
                    );
                    proxy.frontend_tls = kind == 2;
                    if kind == 3 {
                        proxy.backend_scheme = Some(BackendScheme::Tcps);
                    }
                    proxy
                })
                .collect();
            owners.push((format!("owner-{owner_index}"), proxies));
        }
        let (mut table, objects) = owned_stream_table(owners);
        if next(3) == 0 {
            // A proxy no route object owns is judged before every owner.
            table[0].1 = None;
        }

        let report = compare_route_table_admission_against_naive_for_test(
            &table,
            &[],
            &objects,
            "cluster.local",
        );
        assert_eq!(
            report.incremental_refusals, report.naive_refusals,
            "case {case} refuses the same owners for the same reasons"
        );
        assert_eq!(
            report.incremental_unresolvable, report.naive_unresolvable,
            "case {case} leaves the same namespaces unresolved"
        );
        refused += report.incremental_refusals.len();
    }
    assert!(refused > 100, "the generator must produce conflicts");
}

#[test]
fn a_rejected_admitted_table_is_not_blamed_on_unowned_routes() {
    let (unowned, rejected) = route_table_admission_unresolvable_warnings_for_test(
        "team-a",
        "Duplicate listen_port \"7000\"",
    );
    assert!(unowned.contains("that no route object owns"), "{unowned}");
    assert!(!rejected.contains("no route object owns"), "{rejected}");
    for detail in ["\"team-a\"", "Duplicate listen_port", "controller defect"] {
        assert!(rejected.contains(detail), "{rejected}");
    }
}
