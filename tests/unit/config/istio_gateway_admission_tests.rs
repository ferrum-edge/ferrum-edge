//! An Istio `Gateway` decides which VirtualService `tcp[]` / `tls[]` routes the
//! data planes of that gateway serve.
//!
//! Such a route opens a listening port there. It used to be served on the word
//! of the VirtualService alone, from any namespace and on any port: the
//! translator read `spec.gateways` and `spec.exportTo`, both written by the
//! VirtualService, and nothing of the Gateway. That was established by reading
//! the translator; these tests pin the rule that replaced it.

use std::collections::{BTreeSet, HashMap};

use ferrum_edge::config_sources::k8s::{
    GatewayRouteRefusalReason, ISTIO_GATEWAY_KIND, K8sMetadata, K8sObject, K8sResourceKey,
    K8sTranslation, K8sTranslationOptions, k8s_object_kind, translate_k8s_objects,
};
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::k8s_controller::convert::dynamic_object_to_k8s_object;
use serde_json::{Value, json};

fn options() -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        "apps".to_string(),
        TrustDomain::new("cluster.local").expect("test trust domain"),
    )
    .with_source_namespaces(Vec::new())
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
            creation_timestamp: None,
            deletion_timestamp: None,
        },
        spec,
        status: Value::Object(serde_json::Map::new()),
    }
}

fn gateway(namespace: &str, name: &str, servers: Value) -> K8sObject {
    object(
        "networking.istio.io/v1",
        ISTIO_GATEWAY_KIND,
        namespace,
        name,
        json!({"selector": {"istio": "ingressgateway"}, "servers": servers}),
    )
}

/// The Gateway `infra/edge`.
fn edge(servers: Value) -> K8sObject {
    gateway("infra", "edge", servers)
}

fn tcp_server(port: u16, hosts: Value) -> Value {
    json!({
        "port": {"number": port, "name": format!("tcp-{port}"), "protocol": "TCP"},
        "hosts": hosts
    })
}

fn passthrough_server(port: u16, hosts: Value) -> Value {
    json!({
        "port": {"number": port, "name": format!("tls-{port}"), "protocol": "TLS"},
        "tls": {"mode": "PASSTHROUGH"},
        "hosts": hosts
    })
}

fn route_to(port: u16) -> Value {
    json!([{"destination": {"host": "db", "port": {"number": port}}}])
}

/// `apps/vs` with one `tcp[]` route on port 5432, bound to `gateways`.
fn tcp_vs(host: &str, gateways: &[&str]) -> K8sObject {
    object(
        "networking.istio.io/v1",
        "VirtualService",
        "apps",
        "vs",
        json!({
            "hosts": [host],
            "gateways": gateways,
            "tcp": [{"match": [{"port": 5432}], "route": route_to(5432)}]
        }),
    )
}

/// `apps/vs` with one `tls[]` route on port 8443, bound to `infra/edge`.
fn tls_vs(vs_host: &str, sni_hosts: &[&str]) -> K8sObject {
    object(
        "networking.istio.io/v1",
        "VirtualService",
        "apps",
        "vs",
        json!({
            "hosts": [vs_host],
            "gateways": ["infra/edge"],
            "tls": [{"match": [{"port": 8443, "sniHosts": sni_hosts}], "route": route_to(8443)}]
        }),
    )
}

fn translate(objects: &[K8sObject]) -> K8sTranslation {
    translate_k8s_objects(objects, options()).expect("translation succeeds")
}

/// `(namespace, listen port, gateways of the route)` of every L4 route served.
fn served(translation: &K8sTranslation) -> BTreeSet<(String, u16, Vec<String>)> {
    translation
        .config
        .proxies
        .iter()
        .filter_map(|proxy| {
            let arms = &proxy.stream_match.as_ref()?.arms;
            Some((
                proxy.namespace.clone(),
                proxy.listen_port?,
                arms.iter().flat_map(|arm| arm.gateways.clone()).collect(),
            ))
        })
        .collect()
}

/// `(gateway, port, reason)` of each binding that is not served.
type Refusals = Vec<(String, u16, GatewayRouteRefusalReason)>;

/// The bindings of `apps/vs` that are not served.
fn refused(translation: &K8sTranslation) -> Refusals {
    let key = K8sResourceKey {
        api_version: "networking.istio.io/v1".to_string(),
        kind: "VirtualService".to_string(),
        namespace: "apps".to_string(),
        name: "vs".to_string(),
    };
    translation
        .virtual_service_gateway_refusals
        .get(&key)
        .into_iter()
        .flat_map(|refused| &refused.refusals)
        .map(|refusal| (refusal.gateway.clone(), refusal.port, refusal.reason))
        .collect()
}

/// Asserts that `infra/edge` serves `virtual_service` (`None`), or that it does
/// not, for `reason`, and that then nothing of the route reaches a data plane.
fn assert_admission(
    case: &str,
    virtual_service: K8sObject,
    edge: K8sObject,
    port: u16,
    reason: Option<GatewayRouteRefusalReason>,
) {
    // The answer must not depend on the order of the snapshot.
    for objects in [
        vec![virtual_service.clone(), edge.clone()],
        vec![edge.clone(), virtual_service.clone()],
    ] {
        let translation = translate(&objects);
        match reason {
            None => {
                assert_eq!(refused(&translation), Refusals::new(), "{case}");
                assert_eq!(
                    served(&translation),
                    BTreeSet::from([("infra".to_string(), port, vec!["infra/edge".to_string()])]),
                    "{case}"
                );
            }
            Some(reason) => {
                assert_eq!(
                    refused(&translation),
                    vec![("infra/edge".to_string(), port, reason)],
                    "{case}"
                );
                assert!(translation.config.proxies.is_empty(), "{case}");
                assert!(translation.config.upstreams.is_empty(), "{case}");
                assert!(
                    translation
                        .warnings
                        .iter()
                        .any(|warning| warning.contains("\"infra/edge\"")
                            && warning.contains(reason.message())),
                    "{case}: the refusal is logged: {:?}",
                    translation.warnings
                );
            }
        }
    }
}

#[test]
fn a_tcp_route_is_served_where_a_server_declares_its_port() {
    use GatewayRouteRefusalReason::{NotPermitted, PortNotDeclared, ServerMismatch};

    let vs = || tcp_vs("db.example.com", &["infra/edge"]);
    let with = |field: &str, value: Value| {
        let mut server = tcp_server(5432, json!(["*"]));
        server[field] = value;
        server
    };
    let protocol = |protocol: &str| with("port", json!({"number": 5432, "protocol": protocol}));
    for (case, servers, reason) in [
        ("the port", json!([tcp_server(5432, json!(["*"]))]), None),
        ("a protocol over TCP", json!([protocol("mongo")]), None),
        (
            "one server of several",
            json!([
                tcp_server(5433, json!(["*"])),
                tcp_server(5432, json!(["*"]))
            ]),
            None,
        ),
        (
            "every address",
            json!([with("bind", json!("0.0.0.0"))]),
            None,
        ),
        (
            "another port",
            json!([tcp_server(5433, json!(["*"]))]),
            Some(PortNotDeclared),
        ),
        ("no servers", json!([]), Some(NotPermitted)),
        (
            "a malformed list",
            json!({"port": {"number": 5432}}),
            Some(NotPermitted),
        ),
        (
            "no hosts",
            json!([tcp_server(5432, json!([]))]),
            Some(NotPermitted),
        ),
        (
            "a port outside the range",
            json!([with("port", json!({"number": 70968, "protocol": "TCP"}))]),
            Some(NotPermitted),
        ),
        ("HTTP", json!([protocol("HTTP")]), Some(ServerMismatch)),
        ("UDP", json!([protocol("UDP")]), Some(ServerMismatch)),
        (
            "no protocol",
            json!([with("port", json!({"number": 5432}))]),
            Some(ServerMismatch),
        ),
        // Ferrum forwards the bytes of a `tcp[]` route as they are, so a server
        // that promises TLS termination cannot carry it.
        (
            "TLS termination",
            json!([with(
                "tls",
                json!({"mode": "SIMPLE", "credentialName": "db"})
            )]),
            Some(ServerMismatch),
        ),
        (
            "TLS passthrough",
            json!([passthrough_server(5432, json!(["*"]))]),
            Some(ServerMismatch),
        ),
        (
            "one address",
            json!([with("bind", json!("127.0.0.1"))]),
            Some(ServerMismatch),
        ),
    ] {
        assert_admission(case, vs(), edge(servers), 5432, reason);
    }
}

#[test]
fn a_host_prefix_selects_the_namespaces_a_server_admits() {
    use GatewayRouteRefusalReason::{NotPermitted, PortNotDeclared, ServerMismatch};

    for (case, servers, reason) in [
        (
            "no prefix is every namespace",
            json!([tcp_server(5432, json!(["db.example.com"]))]),
            None,
        ),
        (
            "every namespace",
            json!([tcp_server(5432, json!(["*/db.example.com"]))]),
            None,
        ),
        (
            "this namespace",
            json!([tcp_server(5432, json!(["other/*", "apps/*"]))]),
            None,
        ),
        (
            "another namespace",
            json!([tcp_server(5432, json!(["other/*"]))]),
            Some(NotPermitted),
        ),
        (
            "the Gateway's own namespace",
            json!([tcp_server(5432, json!(["./*"]))]),
            Some(NotPermitted),
        ),
        // Admission on one port, or for one kind of route, is not admission on
        // another.
        (
            "this namespace on another port",
            json!([
                tcp_server(5432, json!(["other/*"])),
                tcp_server(5433, json!(["apps/*"]))
            ]),
            Some(PortNotDeclared),
        ),
        (
            "this namespace for TLS only",
            json!([
                tcp_server(5432, json!(["other/*"])),
                passthrough_server(5432, json!(["apps/*"]))
            ]),
            Some(ServerMismatch),
        ),
    ] {
        assert_admission(
            case,
            tcp_vs("db.example.com", &["infra/edge"]),
            edge(servers),
            5432,
            reason,
        );
    }
}

#[test]
fn a_tcp_route_needs_a_host_that_overlaps_a_server_host() {
    use GatewayRouteRefusalReason::HostNotAdmitted;

    for (vs_host, server_host, reason) in [
        ("db.example.com", "db.example.com", None),
        ("db.example.com", "DB.Example.com", None),
        ("db.example.com", "*.example.com", None),
        ("*.example.com", "db.example.com", None),
        ("*.eu.example.com", "*.example.com", None),
        ("*.example.com", "*.eu.example.com", None),
        ("*", "db.example.com", None),
        ("10.0.0.7", "*", None),
        // A single-label host is a Service of the VirtualService's namespace.
        ("db", "db.apps.svc.cluster.local", None),
        ("db", "*.apps.svc.cluster.local", None),
        ("db", "db.infra.svc.cluster.local", Some(HostNotAdmitted)),
        ("db.example.com", "web.example.com", Some(HostNotAdmitted)),
        ("db.example.com", "*.ample.com", Some(HostNotAdmitted)),
        ("*.example.com", "db.badexample.com", Some(HostNotAdmitted)),
        // The host is admitted, but from another namespace.
        (
            "db.example.com",
            "other/db.example.com",
            Some(HostNotAdmitted),
        ),
    ] {
        assert_admission(
            &format!("{vs_host} on {server_host}"),
            tcp_vs(vs_host, &["infra/edge"]),
            edge(json!([tcp_server(
                5432,
                json!([server_host, "apps/unrelated.example.net"])
            )])),
            5432,
            reason,
        );
    }
}

#[test]
fn a_tls_route_needs_every_sni_host_covered_by_a_passthrough_server() {
    use GatewayRouteRefusalReason::{HostNotAdmitted, NotPermitted, ServerMismatch};

    let server = |field: &str, value: Value| {
        let mut server = passthrough_server(8443, json!(["*"]));
        server[field] = value;
        json!([server])
    };
    for (case, sni_hosts, servers, reason) in [
        (
            "exact",
            vec!["db.example.com"],
            json!([passthrough_server(8443, json!(["db.example.com"]))]),
            None,
        ),
        (
            "under a wildcard",
            vec!["*.example.com"],
            json!([passthrough_server(8443, json!(["apps/*.example.com"]))]),
            None,
        ),
        // The servers of one port count together.
        (
            "one server each",
            vec!["a.example.com", "b.example.com"],
            json!([
                passthrough_server(8443, json!(["a.example.com"])),
                passthrough_server(8443, json!(["b.example.com"]))
            ]),
            None,
        ),
        (
            "mode omitted",
            vec!["db.example.com"],
            server("tls", json!({})),
            None,
        ),
        (
            "HTTPS passthrough",
            vec!["db.example.com"],
            server("port", json!({"number": 8443, "protocol": "HTTPS"})),
            None,
        ),
        // Overlap is not enough: the route would take names the Gateway does
        // not offer.
        (
            "wider than the server",
            vec!["*.example.com"],
            json!([passthrough_server(8443, json!(["db.example.com"]))]),
            Some(HostNotAdmitted),
        ),
        (
            "one name too many",
            vec!["a.example.com", "b.example.com"],
            json!([passthrough_server(8443, json!(["a.example.com"]))]),
            Some(HostNotAdmitted),
        ),
        (
            "one name for another namespace",
            vec!["a.example.com", "b.example.com"],
            json!([passthrough_server(
                8443,
                json!(["apps/a.example.com", "other/b.example.com"])
            )]),
            Some(HostNotAdmitted),
        ),
        (
            "another namespace",
            vec!["a.example.com"],
            json!([passthrough_server(8443, json!(["other/*"]))]),
            Some(NotPermitted),
        ),
        (
            "TLS termination",
            vec!["a.example.com"],
            server("tls", json!({"mode": "SIMPLE"})),
            Some(ServerMismatch),
        ),
        (
            "AUTO_PASSTHROUGH",
            vec!["a.example.com"],
            server("tls", json!({"mode": "AUTO_PASSTHROUGH"})),
            Some(ServerMismatch),
        ),
        (
            "opaque TCP",
            vec!["a.example.com"],
            json!([tcp_server(8443, json!(["*"]))]),
            Some(ServerMismatch),
        ),
    ] {
        assert_admission(
            case,
            tls_vs("*.example.com", &sni_hosts),
            edge(servers),
            8443,
            reason,
        );
    }
}

/// A Gateway that does not exist serves nothing, in another namespace or in the
/// VirtualService's own, and only an Istio Gateway counts.
#[test]
fn a_missing_gateway_serves_nothing() {
    let gateway_api = object(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        "infra",
        "edge",
        json!({
            "gatewayClassName": "ferrum",
            "listeners": [{"name": "db", "port": 5432, "protocol": "TCP"}]
        }),
    );
    for (case, bound, others) in [
        ("another namespace", "infra/edge", vec![]),
        ("the own namespace", "apps/edge", vec![]),
        ("a Gateway API Gateway", "infra/edge", vec![gateway_api]),
        (
            "a Gateway of another name",
            "infra/edge",
            vec![gateway(
                "infra",
                "other",
                json!([tcp_server(5432, json!(["*"]))]),
            )],
        ),
        (
            "a Gateway of the same name elsewhere",
            "infra/edge",
            vec![gateway(
                "apps",
                "edge",
                json!([tcp_server(5432, json!(["*"]))]),
            )],
        ),
    ] {
        let mut objects = vec![tcp_vs("db.example.com", &[bound])];
        objects.extend(others);
        let translation = translate(&objects);
        assert_eq!(served(&translation), BTreeSet::new(), "{case}");
        assert_eq!(
            refused(&translation),
            vec![(
                bound.to_string(),
                5432,
                GatewayRouteRefusalReason::NotPermitted
            )],
            "{case}"
        );
    }

    // A Gateway outside the watched namespaces is not in the snapshot a
    // data plane's configuration may come from.
    let translation = translate_k8s_objects(
        &[
            tcp_vs("db.example.com", &["infra/edge"]),
            edge(json!([tcp_server(5432, json!(["*"]))])),
        ],
        options().with_source_namespaces(vec!["apps".to_string()]),
    )
    .expect("translation succeeds");
    assert_eq!(served(&translation), BTreeSet::new());
    assert_eq!(refused(&translation).len(), 1);
}

/// Each binding is decided on its own: a gateway that does not serve the route
/// takes nothing from the mesh, nor from a gateway that does.
#[test]
fn a_refused_gateway_leaves_the_other_bindings_in_place() {
    let translation = translate(&[
        tcp_vs(
            "db.example.com",
            &["mesh", "infra/edge", "infra/internal", "edge"],
        ),
        edge(json!([tcp_server(5432, json!(["other/*"]))])),
        gateway(
            "infra",
            "internal",
            json!([tcp_server(5432, json!(["apps/*"]))]),
        ),
        gateway("apps", "edge", json!([tcp_server(5432, json!(["./*"]))])),
    ]);
    assert_eq!(
        served(&translation),
        BTreeSet::from([
            (
                "apps".to_string(),
                5432,
                vec!["mesh".to_string(), "apps/edge".to_string()]
            ),
            (
                "infra".to_string(),
                5432,
                vec!["infra/internal".to_string()]
            ),
        ])
    );
    assert_eq!(
        refused(&translation),
        vec![(
            "infra/edge".to_string(),
            5432,
            GatewayRouteRefusalReason::NotPermitted
        )]
    );
}

/// `exportTo` still narrows, and a binding it takes away is reported too.
#[test]
fn a_binding_that_export_to_takes_away_is_reported() {
    let mut virtual_service = tcp_vs("db.example.com", &["infra/edge"]);
    virtual_service.spec["exportTo"] = json!(["."]);
    assert_admission(
        "exportTo names only the own namespace",
        virtual_service,
        edge(json!([tcp_server(5432, json!(["*"]))])),
        5432,
        Some(GatewayRouteRefusalReason::NotExported),
    );
}

/// A route without `match.port` listens on its destination port, so that is the
/// port the Gateway has to declare.
#[test]
fn a_route_without_a_match_port_is_admitted_by_its_destination_port() {
    let mut virtual_service = tcp_vs("db.example.com", &["infra/edge"]);
    virtual_service.spec["tcp"] = json!([{"route": route_to(5432)}]);
    for (port, reason) in [
        (5432, None),
        (15432, Some(GatewayRouteRefusalReason::PortNotDeclared)),
    ] {
        assert_admission(
            "destination port",
            virtual_service.clone(),
            edge(json!([tcp_server(port, json!(["*"]))])),
            5432,
            reason,
        );
    }
}

/// Istio and the Gateway API both have a kind named `Gateway`. An Istio one is
/// known by another name after conversion, so that it is never read as a
/// Gateway API resource, and it produces nothing itself.
#[test]
fn an_istio_gateway_is_not_a_gateway_api_gateway() {
    for (api_version, kind, expected) in [
        ("networking.istio.io/v1", "Gateway", ISTIO_GATEWAY_KIND),
        ("networking.istio.io/v1beta1", "Gateway", ISTIO_GATEWAY_KIND),
        ("gateway.networking.k8s.io/v1", "Gateway", "Gateway"),
        ("networking.istio.io/v1", "VirtualService", "VirtualService"),
        ("v1", "Service", "Service"),
    ] {
        assert_eq!(k8s_object_kind(api_version, kind), expected);

        // What the watch stores hand to the translator.
        let watched: kube::api::DynamicObject = serde_json::from_value(json!({
            "metadata": {"name": "edge", "namespace": "infra"},
            "spec": {"servers": []}
        }))
        .expect("a Kubernetes object");
        let converted = dynamic_object_to_k8s_object(&watched, api_version, kind);
        assert_eq!(converted.kind, expected);
        assert_eq!(converted.api_version, api_version);
        assert_eq!(converted.metadata.namespace, "infra");
        assert_eq!(converted.spec, json!({"servers": []}));
    }

    let translation = translate(&[edge(json!([tcp_server(5432, json!(["*"]))]))]);
    assert!(translation.config.proxies.is_empty());
    assert!(translation.config.mesh.is_none());
    assert_eq!(translation.warnings, Vec::<String>::new());
}
