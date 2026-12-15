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
//!   passthrough route on one port (also when one is projected into the
//!   other's namespace by a public `exportTo`);
//! - two TCPRoutes attached to one TCP Gateway listener (from the Gateway's
//!   namespace or from another namespace the listener admits);
//! - one TCPRoute with two rules on a Gateway listener;
//! - a VirtualService `tls[]` route and a TCPRoute on one port.
//!
//! Each case now resolves to the OLDER resource (creationTimestamp, then
//! namespace/name): a newer VirtualService or Gateway API route is refused as
//! a whole (`FerrumAccepted=False` / `Accepted=False`), a newer TCPRoute on a
//! shared listener stays attached but unprogrammed (`Conflicted`), and every
//! translated snapshot passes the data plane's own validators.
//!
//! How the defect was established: by reading the translation and publication
//! paths (no host or port arbitration between VirtualServices, `route_conflicts`
//! never collected TCPRoute, the publish step ran only the duplicate-id and
//! FIPS checks) against the data plane's validators. These tests pin it.

use std::collections::HashMap;

use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslateError, K8sTranslation, K8sTranslationOptions,
    translate_k8s_objects, translate_k8s_objects_collecting_skips,
};
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::k8s_controller::status::{
    FERRUM_GATEWAY_CONTROLLER_NAME, GatewayApiStatusUpdate, plan_gateway_api_status_updates,
};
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
/// destination port 3306. `export_to` `None` keeps Istio's public default,
/// which projects the route into every observed namespace.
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
fn a_public_virtual_service_l4_route_is_arbitrated_in_every_namespace_it_reaches() {
    // A VirtualService without `exportTo` projects its L4 route into every
    // namespace, so it can conflict with a route of another namespace there.
    let public = tcp_virtual_service("team-a", "db-a", "2026-01-01T00:00:00Z", "mysql-a", None);
    let newer = tls_virtual_service("team-b", "db-b", "2026-02-01T00:00:00Z", "mysql-b", LOCAL);
    let (translation, skipped) = translate(&[newer, public]);
    assert!(
        skipped.contains_key("VirtualService/team-b/db-b"),
        "the newer VirtualService is refused: {skipped:?}"
    );
    assert!(!skipped.contains_key("VirtualService/team-a/db-a"));
    // The refused object was the only one in `team-b`; the namespace stays
    // known, so the older public route still reaches it.
    let in_team_b = backends_on_port(&translation.config, "team-b", 3306);
    assert!(!in_team_b.is_empty(), "the winner still serves team-b");
    assert!(
        in_team_b.iter().all(|host| host.starts_with("mysql-a")),
        "{in_team_b:?}"
    );
    assert_data_plane_accepts(&translation.config);
}

#[test]
fn a_projected_virtual_service_is_judged_in_one_order_across_namespaces() {
    // `team-b/db-old` is the oldest, the public `team-a/edge` (projected into
    // `team-b` too) is next, and `team-a/db-new` is the newest. `edge` loses
    // to `db-old` in `team-b`, so it is refused; `db-new` then conflicts with
    // nothing and must not be refused because `edge` was considered in
    // `team-a` first.
    let oldest = tcp_virtual_service("team-b", "db-old", "2026-01-01T00:00:00Z", "mysql-a", LOCAL);
    let public = tls_virtual_service("team-a", "edge", "2026-02-01T00:00:00Z", "mysql-b", None);
    let newest = tcp_virtual_service("team-a", "db-new", "2026-03-01T00:00:00Z", "mysql-c", LOCAL);
    for objects in [
        vec![oldest.clone(), public.clone(), newest.clone()],
        vec![newest.clone(), public.clone(), oldest.clone()],
    ] {
        let (translation, skipped) = translate(&objects);
        assert!(
            skipped.contains_key("VirtualService/team-a/edge"),
            "the projected VirtualService loses to the older route: {skipped:?}"
        );
        assert_eq!(skipped.len(), 1, "only it is refused: {skipped:?}");
        assert_data_plane_accepts(&translation.config);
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
