//! Which ServiceEntry supplies an external host, TCP port or UDP destination
//! that several of them declare.
//!
//! An EgressGateway has one route per HTTP host, one listener per TCP port and
//! one entry per UDP `(host, port)`. The oldest ServiceEntry supplies it,
//! whatever its namespace is called, unless the gateway's own namespace or the
//! mesh root namespace declares it too. The same entry's namespace owns the
//! host's DestinationRules, and the other entries report the conflict in their
//! status. These tests drive the reconciler's translation, build the slices
//! data planes subscribe to, and prepare them as a data plane does.

use ferrum_edge::config::types::{BackendScheme, GatewayConfig, Proxy, Upstream};
use ferrum_edge::config::{EnvConfig, OperatingMode};
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects_collecting_skips,
};
use ferrum_edge::identity::spiffe::{SpiffeId, TrustDomain};
use ferrum_edge::k8s_controller::istio_status::{IstioStatusUpdate, plan_istio_status_updates};
use ferrum_edge::modes::mesh::config::MeshConfig;
use ferrum_edge::modes::mesh::slice::MeshSlice;
use ferrum_edge::modes::mesh::{
    MeshEgressGatewayEndpoint, MeshRuntimeConfig, MeshTopology,
    prepare_gateway_config_from_mesh_slice,
};
use serde_json::{Value, json};

use crate::unit::env_lock::EnvGuard;

const OLDER: &str = "2026-01-01T00:00:00Z";
const NEWER: &str = "2026-06-01T00:00:00Z";
const GATEWAY_NAMESPACE: &str = "istio-egress";
const ROOT_NAMESPACE: &str = "istio-system";
/// One namespace that sorts before the owner's and one that sorts after it.
const OTHER_NAMESPACES: [&str; 2] = ["apps-dev", "zz-dev"];

const OWNER_ENDPOINT: &str = "192.0.2.10";
const OTHER_ENDPOINT: &str = "203.0.113.9";

fn options() -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        "default".to_string(),
        TrustDomain::new("cluster.local").expect("test trust domain"),
    )
    .with_source_namespaces(Vec::new())
}

fn object(kind: &str, namespace: &str, name: &str, created: &str, spec: Value) -> K8sObject {
    K8sObject {
        api_version: "networking.istio.io/v1".to_string(),
        kind: kind.to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: format!("uid-{kind}-{namespace}-{name}"),
            namespace: namespace.to_string(),
            generation: Some(1),
            creation_timestamp: Some(created.to_string()),
            ..K8sMetadata::default()
        },
        spec,
        status: Value::Object(serde_json::Map::new()),
    }
}

/// A STATIC external ServiceEntry named `api` with one port and one endpoint.
fn service_entry(
    namespace: &str,
    created: &str,
    host: &str,
    (port, protocol): (u16, &str),
    endpoint: &str,
) -> K8sObject {
    object(
        "ServiceEntry",
        namespace,
        "api",
        created,
        json!({
            "hosts": [host],
            "location": "MESH_EXTERNAL",
            "resolution": "STATIC",
            "ports": [{"number": port, "name": "main", "protocol": protocol}],
            "endpoints": [{"address": endpoint}]
        }),
    )
}

/// Translate the objects in the order the watch store lists them.
fn translate(mut objects: Vec<K8sObject>) -> GatewayConfig {
    objects.sort_by(|left, right| {
        (&left.kind, &left.metadata.namespace, &left.metadata.name).cmp(&(
            &right.kind,
            &right.metadata.namespace,
            &right.metadata.name,
        ))
    });
    let (translation, skipped) =
        translate_k8s_objects_collecting_skips(&objects, options()).expect("translation completes");
    assert!(
        skipped.is_empty(),
        "every object is accepted: {:?}",
        skipped.keys()
    );
    translation.config
}

/// Runtime of one data plane. The caller holds the environment lock.
fn runtime(topology: MeshTopology, namespace: &str) -> MeshRuntimeConfig {
    let mut runtime = MeshRuntimeConfig::from_env_config(&EnvConfig {
        mode: OperatingMode::Mesh,
        dp_cp_grpc_urls: vec!["http://127.0.0.1:1".to_string()],
        ..EnvConfig::default()
    })
    .expect("mesh runtime");
    runtime.topology = topology;
    runtime.namespace = namespace.to_string();
    runtime.egress_stream_enabled = true;
    runtime
}

fn prepare(config: &GatewayConfig, runtime: &MeshRuntimeConfig) -> GatewayConfig {
    let slice = MeshSlice::from_gateway_config(config, runtime.mesh_slice_request());
    prepare_gateway_config_from_mesh_slice(&slice, runtime)
        .unwrap_or_else(|error| panic!("the data plane must accept its slice: {error}"))
}

fn egress_gateway(objects: Vec<K8sObject>) -> GatewayConfig {
    prepare(
        &translate(objects),
        &runtime(MeshTopology::EgressGateway, GATEWAY_NAMESPACE),
    )
}

fn mesh(config: &GatewayConfig) -> &MeshConfig {
    config.mesh.as_deref().expect("mesh is published")
}

/// The only host-routed proxy that serves `host`.
fn proxy_for_host<'a>(config: &'a GatewayConfig, host: &str) -> &'a Proxy {
    let serving: Vec<&Proxy> = config
        .proxies
        .iter()
        .filter(|proxy| {
            proxy.listen_port.is_none() && proxy.hosts.iter().any(|candidate| candidate == host)
        })
        .collect();
    assert_eq!(serving.len(), 1, "one route serves {host}");
    serving[0]
}

fn target_hosts(config: &GatewayConfig, proxy: &Proxy) -> Vec<String> {
    let id = proxy.upstream_id.as_deref().expect("upstream-backed proxy");
    let upstream: &Upstream = config
        .upstreams
        .iter()
        .find(|upstream| upstream.id == id)
        .expect("the proxy's upstream exists");
    upstream
        .targets
        .iter()
        .map(|target| target.host.clone())
        .collect()
}

#[test]
fn the_older_service_entry_keeps_its_external_host() {
    let _env = EnvGuard::new(&[]);
    let host = "pay.example.com";
    for other in OTHER_NAMESPACES {
        // One host has one route whatever the port, so a plaintext declaration
        // on another port competes with the owner's TLS one.
        let gateway = egress_gateway(vec![
            service_entry("payments", OLDER, host, (443, "HTTPS"), OWNER_ENDPOINT),
            service_entry(other, NEWER, host, (80, "HTTP"), OTHER_ENDPOINT),
        ]);
        let proxy = proxy_for_host(&gateway, host);
        assert_eq!(
            target_hosts(&gateway, proxy),
            vec![OWNER_ENDPOINT.to_string()],
            "a newer ServiceEntry in {other}"
        );
        assert_eq!(proxy.backend_scheme, Some(BackendScheme::Https));

        // Age decides, not the namespace: with the ages swapped, so is the
        // result.
        let swapped = egress_gateway(vec![
            service_entry("payments", NEWER, host, (443, "HTTPS"), OWNER_ENDPOINT),
            service_entry(other, OLDER, host, (80, "HTTP"), OTHER_ENDPOINT),
        ]);
        assert_eq!(
            target_hosts(&swapped, proxy_for_host(&swapped, host)),
            vec![OTHER_ENDPOINT.to_string()],
            "an older ServiceEntry in {other}"
        );
    }
}

#[test]
fn the_older_service_entry_keeps_its_tcp_port() {
    let _env = EnvGuard::new(&[]);
    for other in OTHER_NAMESPACES {
        let gateway = egress_gateway(vec![
            service_entry(
                "payments",
                OLDER,
                "db.payments.example.com",
                (5432, "TCP"),
                OWNER_ENDPOINT,
            ),
            service_entry(
                other,
                NEWER,
                "db.other.example.com",
                (5432, "TCP"),
                OTHER_ENDPOINT,
            ),
        ]);
        let listeners: Vec<&Proxy> = gateway
            .proxies
            .iter()
            .filter(|proxy| proxy.listen_port == Some(5432))
            .collect();
        assert_eq!(listeners.len(), 1, "one listener per TCP port");
        assert_eq!(
            target_hosts(&gateway, listeners[0]),
            vec![OWNER_ENDPOINT.to_string()],
            "a newer ServiceEntry in {other}"
        );
    }
}

#[test]
fn the_older_service_entry_keeps_its_udp_destination_on_both_halves() {
    let _env = EnvGuard::new(&[]);
    let host = "resolver.example.com";
    for other in OTHER_NAMESPACES {
        let mut newer = service_entry(other, NEWER, host, (5353, "UDP"), OTHER_ENDPOINT);
        newer.spec["endpoints"] = json!([{"address": OWNER_ENDPOINT}, {"address": OTHER_ENDPOINT}]);
        let config = translate(vec![
            service_entry("payments", OLDER, host, (5353, "UDP"), OWNER_ENDPOINT),
            newer,
        ]);

        let gateway = prepare(
            &config,
            &runtime(MeshTopology::EgressGateway, GATEWAY_NAMESPACE),
        );
        let destination = mesh(&gateway)
            .egress_udp_destinations
            .iter()
            .find(|destination| destination.host == host)
            .expect("the host is admitted");
        assert_eq!(destination.namespace, "payments", "newer entry in {other}");
        assert_eq!(
            destination
                .dial_endpoints
                .iter()
                .map(|endpoint| endpoint.host.as_str())
                .collect::<Vec<_>>(),
            vec![OWNER_ENDPOINT]
        );

        let mut source_runtime = runtime(MeshTopology::Sidecar, "web");
        source_runtime.egress_gateway = Some(MeshEgressGatewayEndpoint {
            host: "egress.istio-egress.svc.cluster.local".to_string(),
            port: 15090,
            spiffe_id: SpiffeId::new("spiffe://cluster.local/ns/istio-egress/sa/egress")
                .expect("gateway identity"),
        });
        let source = prepare(&config, &source_runtime);
        let mut routes: Vec<(&str, &str)> = mesh(&source)
            .external_udp_egress_routes
            .iter()
            .map(|route| (route.dest_ip.as_str(), route.namespace.as_str()))
            .collect();
        routes.sort_unstable();
        assert_eq!(
            routes,
            vec![(OWNER_ENDPOINT, "payments"), (OTHER_ENDPOINT, other)],
            "a contested address belongs to the older entry, the rest is served"
        );
    }
}

#[test]
fn the_gateway_and_root_namespaces_come_before_older_service_entries() {
    let _env = EnvGuard::new(&[]);
    let host = "shared.example.com";
    let gateway_endpoint = "198.51.100.1";
    let root_endpoint = "198.51.100.2";
    let older = service_entry("apps-dev", OLDER, host, (443, "HTTPS"), OTHER_ENDPOINT);
    let root = service_entry(ROOT_NAMESPACE, NEWER, host, (443, "HTTPS"), root_endpoint);
    let own = service_entry(
        GATEWAY_NAMESPACE,
        NEWER,
        host,
        (443, "HTTPS"),
        gateway_endpoint,
    );

    let with_root = egress_gateway(vec![older.clone(), root.clone()]);
    assert_eq!(
        target_hosts(&with_root, proxy_for_host(&with_root, host)),
        vec![root_endpoint.to_string()]
    );
    let with_both = egress_gateway(vec![older, root, own]);
    assert_eq!(
        target_hosts(&with_both, proxy_for_host(&with_both, host)),
        vec![gateway_endpoint.to_string()]
    );
}

/// The namespace whose entry supplies the route also owns the host's policy,
/// so a later declaration neither switches the owner's rule off nor brings its
/// own.
#[test]
fn the_owners_destination_rule_stays_in_force_on_a_contested_host() {
    let _env = EnvGuard::new(&[]);
    let host = "pay.example.com";
    let rule = |namespace: &str, timeout: &str| {
        object(
            "DestinationRule",
            namespace,
            "api",
            OLDER,
            json!({
                "host": host,
                "exportTo": ["*"],
                "trafficPolicy": {
                    "connectionPool": {"tcp": {"connectTimeout": timeout}}
                }
            }),
        )
    };
    for other in OTHER_NAMESPACES {
        let gateway = egress_gateway(vec![
            service_entry("payments", OLDER, host, (443, "HTTPS"), OWNER_ENDPOINT),
            service_entry(other, NEWER, host, (443, "HTTPS"), OTHER_ENDPOINT),
            rule("payments", "7s"),
            rule(other, "2s"),
        ]);
        let proxy = proxy_for_host(&gateway, host);
        assert_eq!(
            target_hosts(&gateway, proxy),
            vec![OWNER_ENDPOINT.to_string()]
        );
        assert_eq!(
            proxy.backend_connect_timeout_ms, 7_000,
            "a newer ServiceEntry and DestinationRule in {other}"
        );
    }
}

fn status_for<'a>(updates: &'a [IstioStatusUpdate], namespace: &str) -> &'a IstioStatusUpdate {
    updates
        .iter()
        .find(|update| update.namespace == namespace)
        .unwrap_or_else(|| panic!("status for {namespace}"))
}

fn accepted_condition(update: &IstioStatusUpdate) -> (&str, &str, &str) {
    let condition = update.status["conditions"]
        .as_array()
        .expect("conditions")
        .iter()
        .find(|condition| condition["type"] == "FerrumAccepted")
        .expect("FerrumAccepted condition");
    (
        condition["status"].as_str().unwrap_or_default(),
        condition["reason"].as_str().unwrap_or_default(),
        condition["message"].as_str().unwrap_or_default(),
    )
}

#[test]
fn a_service_entry_reports_the_declarations_another_one_supplies() {
    let owner = service_entry(
        "payments",
        OLDER,
        "pay.example.com",
        (443, "HTTPS"),
        OWNER_ENDPOINT,
    );
    let mut newer = service_entry(
        "apps-dev",
        NEWER,
        "Pay.Example.com",
        (80, "HTTP"),
        OTHER_ENDPOINT,
    );
    newer.spec["hosts"] = json!(["Pay.Example.com", "free.example.com"]);
    // Declares the same host for its own namespace only, where nobody else
    // does. `payments` is public, so its entry is visible there as well and
    // still comes first.
    let mut private = service_entry(
        "tools",
        NEWER,
        "pay.example.com",
        (443, "HTTPS"),
        OTHER_ENDPOINT,
    );
    private.spec["exportTo"] = json!(["."]);
    // Two private entries never meet in one namespace.
    let mut left = service_entry(
        "left",
        OLDER,
        "private.example.com",
        (443, "HTTPS"),
        OTHER_ENDPOINT,
    );
    left.spec["exportTo"] = json!(["."]);
    let mut right = service_entry(
        "right",
        NEWER,
        "private.example.com",
        (443, "HTTPS"),
        OTHER_ENDPOINT,
    );
    right.spec["exportTo"] = json!(["."]);

    let updates = plan_istio_status_updates(&[newer, left, owner, right, private], options());

    for namespace in ["apps-dev", "tools"] {
        let update = status_for(&updates, namespace);
        let (status, reason, message) = accepted_condition(update);
        assert_eq!((status, reason), ("True", "Conflicted"), "{message}");
        assert!(message.contains("payments/api"), "{message}");
        let detail = update.ferrum_detail.as_ref().expect("translation detail");
        assert_eq!(detail["translation"]["conflict_count"], 1);
        assert_eq!(
            detail["translation"]["conflicts"],
            json!([{"claim": "HTTP host pay.example.com", "service_entry": "payments/api"}]),
            "{namespace}: only the contested host is reported"
        );
    }
    for namespace in ["payments", "left", "right"] {
        let update = status_for(&updates, namespace);
        let (status, reason, message) = accepted_condition(update);
        assert_eq!((status, reason), ("True", "Accepted"), "{message}");
        let detail = update.ferrum_detail.as_ref().expect("translation detail");
        assert!(detail["translation"].get("conflicts").is_none());
    }
}

/// An entry at the sizes the Istio CRD allows, with `exportTo` at its limit of
/// 64 names: `<namespace>-1` to `<namespace>-63` and `last_export`.
///
/// None of its first 249 HTTP ports resolves on an endpoint, so its hosts are
/// served from the last one.
fn large_service_entry(namespace: &str, created: &str, last_export: &str) -> K8sObject {
    let hosts: Vec<String> = (0..256).map(|n| format!("h{n}.example.com")).collect();
    let mut ports: Vec<Value> = (1..250)
        .map(|n| json!({"number": n, "name": format!("unmapped-{n}"), "protocol": "HTTP"}))
        .collect();
    ports.push(json!({"number": 443, "name": "web", "protocol": "HTTPS"}));
    ports.push(json!({"number": 5432, "name": "db", "protocol": "TCP"}));
    ports.extend(
        (5001..5006).map(|n| json!({"number": n, "name": format!("udp-{n}"), "protocol": "UDP"})),
    );
    let endpoints: Vec<Value> = (0..4096)
        .map(|n| {
            json!({
                "address": format!("10.0.{}.{}", n / 256, n % 256),
                "ports": {"web": 8443, "db": 5432}
            })
        })
        .collect();
    let mut export_to: Vec<String> = (1..64).map(|n| format!("{namespace}-{n}")).collect();
    export_to.push(last_export.to_string());
    object(
        "ServiceEntry",
        namespace,
        "api",
        created,
        json!({
            "hosts": hosts,
            "location": "MESH_EXTERNAL",
            "resolution": "STATIC",
            "ports": ports,
            "endpoints": endpoints,
            "exportTo": export_to
        }),
    )
}

/// The report runs on the control plane over every namespace's entries, so
/// its cost must not multiply an entry's lists with each other. The counts
/// below show how much one entry can claim: 256 hosts on 5 UDP ports and 4096
/// endpoint addresses are still at most the 256 destinations a gateway admits.
#[test]
fn large_service_entries_report_their_conflicts() {
    let mut small = service_entry(
        "small",
        NEWER,
        "h255.example.com",
        (443, "HTTPS"),
        OTHER_ENDPOINT,
    );
    small.spec["hosts"] = json!(["h255.example.com", "free.example.com"]);
    small.spec["ports"] = json!([
        {"number": 443, "name": "web", "protocol": "HTTPS"},
        {"number": 5432, "name": "db", "protocol": "TCP"},
        {"number": 5001, "name": "udp-first", "protocol": "UDP"},
        {"number": 5005, "name": "udp-last", "protocol": "UDP"}
    ]);
    small.spec["exportTo"] = json!([GATEWAY_NAMESPACE]);

    let updates = plan_istio_status_updates(
        &[
            large_service_entry("payments", OLDER, GATEWAY_NAMESPACE),
            large_service_entry("apps-dev", NEWER, GATEWAY_NAMESPACE),
            // The same declarations where no namespace sees the others.
            large_service_entry("apart", NEWER, "elsewhere"),
            small,
        ],
        options(),
    );

    let apps = status_for(&updates, "apps-dev");
    let (status, reason, message) = accepted_condition(apps);
    assert_eq!((status, reason), ("True", "Conflicted"), "{message}");
    let detail = apps.ferrum_detail.as_ref().expect("translation detail");
    assert_eq!(
        detail["translation"]["conflict_count"],
        256 + 1 + 256,
        "every HTTP host, the TCP port and the UDP destinations a gateway admits"
    );
    assert!(
        detail["translation"]["conflicts"]
            .as_array()
            .expect("conflicts")
            .iter()
            .all(|conflict| conflict["service_entry"] == "payments/api")
    );

    // The large entry's UDP destinations are used up by its first UDP port.
    let small = status_for(&updates, "small");
    let detail = small.ferrum_detail.as_ref().expect("translation detail");
    assert_eq!(
        detail["translation"]["conflicts"],
        json!([
            {"claim": "HTTP host h255.example.com", "service_entry": "payments/api"},
            {"claim": "TCP port 5432", "service_entry": "payments/api"},
            {"claim": "UDP destination h255.example.com port 5001", "service_entry": "payments/api"}
        ])
    );

    for namespace in ["payments", "apart"] {
        let (status, reason, message) = accepted_condition(status_for(&updates, namespace));
        assert_eq!((status, reason), ("True", "Accepted"), "{message}");
    }
}

/// What the gateway skips in the older entry it takes from the newer one, so
/// the newer entry has no conflict to report.
#[test]
fn a_declaration_the_gateway_skips_holds_nothing() {
    let _env = EnvGuard::new(&[]);
    let host = "pay.example.com";
    let accepted = |objects: &[K8sObject], case: &str| {
        let updates = plan_istio_status_updates(objects, options());
        let (status, reason, message) = accepted_condition(status_for(&updates, "apps-dev"));
        assert_eq!((status, reason), ("True", "Accepted"), "{case}: {message}");
    };

    // No endpoint maps the port's name.
    let mut unresolved = service_entry("payments", OLDER, host, (443, "HTTPS"), OWNER_ENDPOINT);
    unresolved.spec["endpoints"] = json!([{"address": OWNER_ENDPOINT, "ports": {"other": 8443}}]);
    // The generated proxy and upstream ids would be too long.
    let mut long_name = service_entry("payments", OLDER, host, (443, "HTTPS"), OWNER_ENDPOINT);
    long_name.metadata.name = "a".repeat(240);
    for (older, case) in [(unresolved, "unresolved port"), (long_name, "long name")] {
        let objects = vec![
            older,
            service_entry("apps-dev", NEWER, host, (443, "HTTPS"), OTHER_ENDPOINT),
        ];
        accepted(&objects, case);
        let gateway = egress_gateway(objects);
        assert_eq!(
            target_hosts(&gateway, proxy_for_host(&gateway, host)),
            vec![OTHER_ENDPOINT.to_string()],
            "{case}"
        );
    }

    // A UDP destination dials at most 64 endpoints, so the 65th address is
    // still free.
    let mut many = service_entry("payments", OLDER, host, (5353, "UDP"), OWNER_ENDPOINT);
    many.spec["endpoints"] = (1..=65)
        .map(|n| json!({"address": format!("198.51.100.{n}")}))
        .collect();
    let objects = vec![
        many,
        service_entry(
            "apps-dev",
            NEWER,
            "resolver.example.com",
            (5353, "UDP"),
            "198.51.100.65",
        ),
    ];
    accepted(&objects, "address past the endpoint limit");
    let gateway = egress_gateway(objects);
    let destination = mesh(&gateway)
        .egress_udp_destinations
        .iter()
        .find(|destination| destination.host == "198.51.100.65")
        .expect("the address is admitted");
    assert_eq!(destination.namespace, "apps-dev");
}

/// A `DNS` entry with `endpoints[]` dials those instead of its host, so it
/// holds a host, port or destination only when an endpoint serves it. The
/// addresses are not destinations of their own, as those of a `STATIC` entry
/// are.
#[test]
fn a_dns_entry_holds_what_its_endpoints_serve() {
    let _env = EnvGuard::new(&[]);
    let host = "pay.example.com";
    let backend = "backend.example.net";
    let entry = |namespace: &str, created: &str, resolution: &str, endpoints: Value| {
        object(
            "ServiceEntry",
            namespace,
            "api",
            created,
            json!({
                "hosts": [host],
                "location": "MESH_EXTERNAL",
                "resolution": resolution,
                "ports": [
                    {"number": 443, "name": "web", "protocol": "HTTPS"},
                    {"number": 5432, "name": "db", "protocol": "TCP"},
                    {"number": 5353, "name": "dns", "protocol": "UDP"}
                ],
                "endpoints": endpoints
            }),
        )
    };
    let http = "HTTP host pay.example.com";
    let tcp = "TCP port 5432";
    let udp = "UDP destination pay.example.com port 5353";

    // The older entry's endpoints, and the claims it holds with them.
    let cases = [
        (
            json!([{"address": backend}, {"address": OTHER_ENDPOINT}]),
            vec![http, tcp, udp],
        ),
        (json!([{"address": backend, "weight": 0}]), vec![]),
        // HTTP and TCP skip an endpoint whose map lacks the port's name; UDP
        // dials the service port.
        (
            json!([{"address": backend, "ports": {"other": 8443}}]),
            vec![udp],
        ),
    ];
    for (endpoints, held) in cases {
        let case = endpoints.to_string();
        let objects = vec![
            entry("payments", OLDER, "DNS", endpoints),
            entry(
                "apps-dev",
                NEWER,
                "STATIC",
                json!([{"address": OTHER_ENDPOINT}]),
            ),
        ];

        let updates = plan_istio_status_updates(&objects, options());
        let detail = status_for(&updates, "apps-dev")
            .ferrum_detail
            .as_ref()
            .expect("translation detail");
        let expected = if held.is_empty() {
            Value::Null
        } else {
            held.iter()
                .map(|claim| json!({"claim": claim, "service_entry": "payments/api"}))
                .collect()
        };
        assert_eq!(detail["translation"]["conflicts"], expected, "{case}");

        // The gateway serves exactly the held declarations from the older
        // entry.
        let gateway = egress_gateway(objects);
        let from_older = |proxy: &Proxy| {
            target_hosts(&gateway, proxy)
                .iter()
                .any(|target| target == backend)
        };
        assert_eq!(
            from_older(proxy_for_host(&gateway, host)),
            held.contains(&http),
            "{case}"
        );
        let listener = gateway
            .proxies
            .iter()
            .find(|proxy| proxy.listen_port == Some(5432))
            .expect("one entry supplies the TCP port");
        assert_eq!(from_older(listener), held.contains(&tcp), "{case}");
        let udp_owner = |destination_host: &str| {
            mesh(&gateway)
                .egress_udp_destinations
                .iter()
                .find(|destination| destination.host == destination_host)
                .map(|destination| destination.namespace.as_str())
        };
        assert_eq!(
            udp_owner(host) == Some("payments"),
            held.contains(&udp),
            "{case}"
        );
        assert_eq!(udp_owner(OTHER_ENDPOINT), Some("apps-dev"), "{case}");
    }
}
