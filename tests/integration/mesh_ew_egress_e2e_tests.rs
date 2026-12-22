//! East-West gateway + Egress gateway materialization coverage.
//!
//! Locks in the cold-path proxy/upstream materialization that
//! `prepare_gateway_config_via_mesh_slice` performs only on the relevant
//! topology:
//!
//! - `EastWestGateway`: SNI-passthrough TCP proxies from
//!   `MultiClusterConfig.east_west_gateways` AND per-service
//!   passthrough proxies for local mesh services.
//! - `EgressGateway`: HTTP-family proxies AND stream-family TCP proxies
//!   (T5-A) from `ServiceEntry` resources with `location: MESH_EXTERNAL`.
//!
//! The materialisation is topology-gated — running on any other
//! topology must be a no-op so a flag flip doesn't accidentally double-
//! bind. The tests also verify the materialisation correctly skips
//! resources that should not be projected (wrong location, empty
//! hosts, no exported scope, no reachable workloads).

use std::collections::HashMap;

use ferrum_edge::config::types::{GatewayConfig, LoadBalancerAlgorithm, Proxy, Upstream};
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects,
};
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::modes::mesh::config::{
    AppProtocol, EastWestGateway, MeshDestinationRule, MeshLoadBalancer, MeshOutlierDetection,
    MeshSimpleLb, MeshSubset, MeshTrafficPolicy, MeshTrafficPolicyTls, MtlsMode,
    MultiClusterConfig, Resolution, ServiceEntry, ServiceEntryLocation, ServicePort,
    ServiceTargetPort, WorkloadPort,
};
use ferrum_edge::modes::mesh::{MeshTopology, runtime::MeshRuntimeState};
use ferrum_edge::modes::mesh::{
    prepare_gateway_config_from_mesh_slice, prepare_gateway_config_via_mesh_slice,
};

use super::mesh_test_support::{
    DEFAULT_NAMESPACE, default_mesh_runtime, gateway_config_with_mesh, mesh_config_with,
    mesh_slice_with, runtime_for_topology, service_for, workload_for,
};

// ── East-West gateway materialization ─────────────────────────────────────

fn east_west_gateway(name: &str, sni_hosts: Vec<&str>) -> EastWestGateway {
    EastWestGateway {
        name: name.to_string(),
        namespace: DEFAULT_NAMESPACE.to_string(),
        host: "10.0.0.42".to_string(),
        port: 15443,
        sni_hosts: sni_hosts.into_iter().map(String::from).collect(),
        trust_domain: Some(TrustDomain::new("cluster.local").expect("td")),
        network: Some("network-1".to_string()),
    }
}

fn east_west_runtime() -> ferrum_edge::modes::mesh::MeshRuntimeConfig {
    let mut runtime = runtime_for_topology(MeshTopology::EastWestGateway);
    runtime.namespace = DEFAULT_NAMESPACE.to_string();
    runtime.east_west_listen_port = 15443;
    runtime
}

#[test]
fn east_west_gateway_materializes_sni_passthrough_proxy_from_remote_gateway_config() {
    // Explicit EastWestGateway entry in MultiClusterConfig produces a
    // passthrough TCP proxy on the east-west listen port. This is the
    // "remote gateway backend" flow — operators declare a remote
    // cluster's external east-west gateway and we materialise a
    // passthrough proxy that fronts it.
    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    mesh.multi_cluster = Some(MultiClusterConfig {
        local_cluster: Some("cluster-1".to_string()),
        federation_endpoint: None,
        remote_clusters: Vec::new(),
        east_west_gateways: vec![east_west_gateway(
            "remote-cluster-gw",
            vec!["remote-svc.default.svc.cluster.local"],
        )],
    });
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared = prepare_gateway_config_via_mesh_slice(config, &east_west_runtime())
        .expect("east-west prepared");
    let proxy = prepared
        .proxies
        .iter()
        .find(|p| p.id.starts_with("__mesh-east-west-"))
        .expect("east-west gateway proxy materialised");
    assert_eq!(
        proxy.listen_port,
        Some(15443),
        "proxy must bind east-west listen port"
    );
    assert!(
        proxy.passthrough,
        "east-west proxy is SNI passthrough (no TLS termination)"
    );
    assert_eq!(
        proxy.hosts,
        vec!["remote-svc.default.svc.cluster.local".to_string()],
        "SNI hosts copied onto the proxy.hosts list"
    );
    assert_eq!(proxy.backend_host, "10.0.0.42");
    assert_eq!(proxy.backend_port, 15443);
}

#[test]
fn east_west_gateway_materializes_local_service_proxies_for_sni_routing() {
    // Workloads + services in the mesh slice produce per-service
    // passthrough proxies so inbound cross-cluster traffic SNI-routes
    // to the right local workload. The SNI host is the port's
    // `p<port>.<fqdn>` alias, exactly as for a multi-port service.
    let workload = workload_for(
        "reviews",
        DEFAULT_NAMESPACE,
        [("app", "reviews")],
        ["10.0.0.5", "10.0.0.6"],
    );
    let service = service_for("reviews", DEFAULT_NAMESPACE, &[&workload]);
    let mesh = mesh_config_with(vec![workload], vec![service], Vec::new());
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared = prepare_gateway_config_via_mesh_slice(config, &east_west_runtime())
        .expect("east-west prepared");

    // One proxy per service port, materialised with the per-port alias SNI.
    let service_proxy = prepared
        .proxies
        .iter()
        .find(|p| {
            p.hosts
                .iter()
                .any(|h| h == "p8080.reviews.default.svc.cluster.local")
        })
        .expect("east-west service proxy materialised");
    assert!(service_proxy.passthrough);
    assert_eq!(service_proxy.listen_port, Some(15443));
    assert_eq!(service_proxy.id, "__mesh-ew-svc-default-reviews.p8080");
    // No auto proxy routes on the bare base FQDN, even for a single-port
    // service.
    assert!(!prepared.proxies.iter().any(|proxy| {
        proxy
            .hosts
            .iter()
            .any(|host| host == "reviews.default.svc.cluster.local")
    }));

    // One upstream per service with the workload addresses as targets.
    let upstream = prepared
        .upstreams
        .iter()
        .find(|u| u.id.contains("reviews"))
        .expect("east-west upstream materialised");
    assert!(
        upstream.targets.len() >= 2,
        "upstream must carry both workload addresses, got {:?}",
        upstream.targets.iter().map(|t| &t.host).collect::<Vec<_>>()
    );
}

/// The proxies of an east-west gateway and the stream proxies of an egress
/// gateway dial their targets directly, whatever labels the endpoints carry.
#[test]
fn gateway_stream_proxies_hold_only_targets_they_can_dial() {
    let transport_label = [("mesh.hbone", "true")];
    let workload = workload_for("reviews", DEFAULT_NAMESPACE, transport_label, ["10.0.0.5"]);
    let service = service_for("reviews", DEFAULT_NAMESPACE, &[&workload]);
    let east_west = gateway_config_with_mesh(
        Vec::new(),
        Vec::new(),
        mesh_config_with(vec![workload], vec![service], Vec::new()),
    );

    let mut entry =
        external_stream_service_entry("redis-ext", "redis.external.io", 6379, AppProtocol::Redis);
    entry.resolution = Resolution::Static;
    entry.endpoints = vec![
        serde_json::from_value(serde_json::json!({
            "address": "192.0.2.7", "labels": { "mesh.hbone": "true" }
        }))
        .expect("endpoint"),
    ];
    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    mesh.service_entries.push(entry);
    let egress = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);

    for (config, runtime, expected) in [
        (east_west, east_west_runtime(), "10.0.0.5:8080"),
        (egress, egress_runtime(), "192.0.2.7:6379"),
    ] {
        let prepared = prepare_gateway_config_via_mesh_slice(config, &runtime).expect("prepared");
        let targets = ferrum_edge::_test_support::stream_proxy_targets_for_test(&prepared);
        let [(target, refusal)] = &targets[..] else {
            panic!("one stream proxy with one target: {targets:?}");
        };
        assert!(target.ends_with(expected), "{target}");
        assert_eq!(*refusal, None, "{target}");
    }
}

/// Multi-port east-west (issue #2010 phase 3): a service with two HTTP ports
/// materializes ONE SNI-passthrough proxy PER port, each on its deterministic
/// `p<port>.<fqdn>` alias and backed by that port's container port. This is the
/// gateway (destination) side of the per-port SNI scheme the client
/// materializers dial.
#[test]
fn east_west_gateway_materializes_per_port_proxies_for_multiport_service() {
    let workload = workload_for(
        "reviews",
        DEFAULT_NAMESPACE,
        [("app", "reviews")],
        ["10.0.0.5"],
    );
    let mut service = service_for("reviews", DEFAULT_NAMESPACE, &[&workload]);
    service.ports = vec![
        ServicePort {
            port: 8080,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
            target_port: None,
        },
        ServicePort {
            port: 9090,
            protocol: AppProtocol::Http,
            name: Some("http-alt".to_string()),
            target_port: None,
        },
    ];
    let mesh = mesh_config_with(vec![workload], vec![service], Vec::new());
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared = prepare_gateway_config_via_mesh_slice(config, &east_west_runtime())
        .expect("east-west prepared");

    // Multi-port service (codex #2040 Finding A): the lowest port routes on its
    // EXPLICIT `p8080.<fqdn>` alias, not the bare base FQDN.
    let first = prepared
        .proxies
        .iter()
        .find(|p| {
            p.hosts
                .iter()
                .any(|h| h == "p8080.reviews.default.svc.cluster.local")
        })
        .expect("first-port east-west proxy (p8080 alias) must materialise");
    assert!(first.passthrough);
    assert_eq!(first.listen_port, Some(15443));
    let first_upstream = prepared
        .upstreams
        .iter()
        .find(|u| Some(&u.id) == first.upstream_id.as_ref())
        .expect("first-port upstream");
    assert!(
        first_upstream.targets.iter().all(|t| t.port == 8080),
        "first-port upstream backends the 8080 container port, got {:?}",
        first_upstream
            .targets
            .iter()
            .map(|t| t.port)
            .collect::<Vec<_>>()
    );

    // Second port → `p9090.<fqdn>` alias passthrough proxy → container port 9090.
    let second = prepared
        .proxies
        .iter()
        .find(|p| {
            p.hosts
                .iter()
                .any(|h| h == "p9090.reviews.default.svc.cluster.local")
        })
        .expect("second-port east-west proxy (p9090 alias) must materialise");
    assert!(second.passthrough);
    assert_eq!(second.listen_port, Some(15443));
    let second_upstream = prepared
        .upstreams
        .iter()
        .find(|u| Some(&u.id) == second.upstream_id.as_ref())
        .expect("second-port upstream");
    assert!(
        second_upstream.targets.iter().all(|t| t.port == 9090),
        "second-port upstream backends the 9090 container port, got {:?}",
        second_upstream
            .targets
            .iter()
            .map(|t| t.port)
            .collect::<Vec<_>>()
    );

    // The two ports are DISTINCT proxies (distinct ids, distinct SNI hosts) on the
    // shared east-west listen port.
    assert_ne!(first.id, second.id);

    // No auto proxy claims the bare base FQDN for a multi-port service — the base
    // FQDN routes to NO port, so a peer cluster with a different port set cannot
    // cross-wire onto it (codex #2040 Finding A). (An operator MAY still add an
    // explicit gateway on the base FQDN; that is a separate opt-in path.)
    assert!(
        !prepared
            .proxies
            .iter()
            .any(|p| p.id.starts_with("__mesh-ew-svc-")
                && p.hosts
                    .iter()
                    .any(|h| h == "reviews.default.svc.cluster.local")),
        "no auto east-west proxy may claim the bare base FQDN for a multi-port service, got {:?}",
        prepared
            .proxies
            .iter()
            .map(|p| (&p.id, &p.hosts))
            .collect::<Vec<_>>()
    );
}

#[test]
fn east_west_gateway_materializes_raw_tcp_and_udp_per_port_sni_relays() {
    let mut workload = workload_for(
        "l4-service",
        DEFAULT_NAMESPACE,
        [("app", "l4-service")],
        ["10.0.0.8"],
    );
    workload.ports = vec![
        WorkloadPort {
            port: 7070,
            protocol: AppProtocol::Tcp,
            name: Some("tcp".to_string()),
        },
        WorkloadPort {
            port: 5353,
            protocol: AppProtocol::Udp,
            name: Some("udp".to_string()),
        },
    ];
    let mut service = service_for("l4-service", DEFAULT_NAMESPACE, &[&workload]);
    service.ports = vec![
        ServicePort {
            port: 7070,
            protocol: AppProtocol::Tcp,
            name: Some("tcp".to_string()),
            target_port: None,
        },
        ServicePort {
            port: 5353,
            protocol: AppProtocol::Udp,
            name: Some("udp".to_string()),
            target_port: None,
        },
    ];
    let config = gateway_config_with_mesh(
        Vec::new(),
        Vec::new(),
        mesh_config_with(vec![workload], vec![service], Vec::new()),
    );
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &east_west_runtime()).expect("prepared");

    for (alias, port) in [
        ("p7070.l4-service.default.svc.cluster.local", 7070),
        ("p5353-udp.l4-service.default.svc.cluster.local", 5353),
    ] {
        let proxy = prepared
            .proxies
            .iter()
            .find(|proxy| proxy.hosts.iter().any(|host| host == alias))
            .expect("L4 alias proxy");
        assert!(proxy.passthrough);
        assert_eq!(proxy.listen_port, Some(15443));
        let upstream = prepared
            .upstreams
            .iter()
            .find(|upstream| Some(&upstream.id) == proxy.upstream_id.as_ref())
            .expect("L4 alias upstream");
        assert!(upstream.targets.iter().all(|target| target.port == port));
    }
}

#[test]
fn east_west_alias_depends_only_on_port_number_and_transport() {
    // HTTP :8080 and UDP :8080 share a number but not a transport: HTTP keeps
    // the bare p8080 alias and UDP takes p8080-udp. Neither alias changes when
    // the service also declares other ports.
    let workload = workload_for("mixed", DEFAULT_NAMESPACE, [("app", "mixed")], ["10.0.0.9"]);
    let mut service = service_for("mixed", DEFAULT_NAMESPACE, &[&workload]);
    service.ports = vec![
        ServicePort {
            port: 8080,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
            target_port: None,
        },
        ServicePort {
            port: 8080,
            protocol: AppProtocol::Udp,
            name: Some("udp".to_string()),
            target_port: None,
        },
        ServicePort {
            port: 9090,
            protocol: AppProtocol::Tcp,
            name: Some("tcp".to_string()),
            target_port: None,
        },
    ];
    let prepared = prepare_gateway_config_via_mesh_slice(
        gateway_config_with_mesh(
            Vec::new(),
            Vec::new(),
            mesh_config_with(vec![workload], vec![service], Vec::new()),
        ),
        &east_west_runtime(),
    )
    .expect("prepared");

    for (alias, upstream_id) in [
        (
            "p8080.mixed.default.svc.cluster.local",
            "__mesh-ew-upstream-default-mixed.p8080",
        ),
        (
            "p8080-udp.mixed.default.svc.cluster.local",
            "__mesh-ew-upstream-default-mixed.p8080-udp",
        ),
        (
            "p9090.mixed.default.svc.cluster.local",
            "__mesh-ew-upstream-default-mixed.p9090",
        ),
    ] {
        let proxy = prepared
            .proxies
            .iter()
            .find(|proxy| proxy.hosts.iter().any(|host| host == alias))
            .unwrap_or_else(|| panic!("east-west passthrough for {alias}"));
        assert_eq!(proxy.upstream_id.as_deref(), Some(upstream_id));
    }
}

/// The east-west aliases (passthrough proxy SNI hosts) the destination
/// materializes for a `mixed` service declaring `ports` and
/// `protocol_overrides`.
fn east_west_aliases_for(
    ports: Vec<ServicePort>,
    protocol_overrides: HashMap<u16, AppProtocol>,
) -> Vec<String> {
    let workload = workload_for("mixed", DEFAULT_NAMESPACE, [("app", "mixed")], ["10.0.0.9"]);
    let mut service = service_for("mixed", DEFAULT_NAMESPACE, &[&workload]);
    service.ports = ports;
    service.protocol_overrides = protocol_overrides;
    let prepared = prepare_gateway_config_via_mesh_slice(
        gateway_config_with_mesh(
            Vec::new(),
            Vec::new(),
            mesh_config_with(vec![workload], vec![service], Vec::new()),
        ),
        &east_west_runtime(),
    )
    .expect("prepared");
    let mut aliases: Vec<String> = prepared
        .proxies
        .iter()
        .flat_map(|proxy| proxy.hosts.iter())
        .filter(|host| host.ends_with(".mixed.default.svc.cluster.local"))
        .cloned()
        .collect();
    aliases.sort();
    aliases
}

fn service_port(port: u16, protocol: AppProtocol, name: &str) -> ServicePort {
    ServicePort {
        port,
        protocol,
        name: Some(name.to_string()),
        target_port: None,
    }
}

#[test]
fn east_west_refuses_http_and_raw_tcp_sharing_a_port_number() {
    // An HTTP port and a raw-TCP port on one number would share the p8080
    // alias, so the destination refuses both rather than pick one. The
    // service's unambiguous port still routes.
    let aliases = east_west_aliases_for(
        vec![
            service_port(8080, AppProtocol::Http, "http"),
            service_port(8080, AppProtocol::Tcp, "tcp"),
            service_port(9090, AppProtocol::Http, "http-alt"),
        ],
        HashMap::new(),
    );
    assert_eq!(aliases, vec!["p9090.mixed.default.svc.cluster.local"]);
}

#[test]
fn east_west_refuses_tcp_and_sctp_sharing_a_port_number() {
    // A Diameter-style `3868/TCP` + `3868/SCTP` pair: the K8s translator models
    // SCTP as `Unknown`, which is not UDP, so both entries map to p3868. Only
    // that number is skipped cross-cluster; the other port still routes.
    let aliases = east_west_aliases_for(
        vec![
            service_port(3868, AppProtocol::Tcp, "tcp-diameter"),
            service_port(3868, AppProtocol::Unknown, "sctp-diameter"),
            service_port(9090, AppProtocol::Http, "http"),
        ],
        HashMap::new(),
    );
    assert_eq!(aliases, vec!["p9090.mixed.default.svc.cluster.local"]);
}

#[test]
fn east_west_refuses_duplicate_port_entries() {
    // Two entries of the same class on one number (duplicate native entries)
    // are as ambiguous as a mixed pair: the upsert would be last-wins.
    let mut second = service_port(8080, AppProtocol::Http, "http-b");
    second.target_port = Some(ServiceTargetPort::Number(18080));
    let aliases = east_west_aliases_for(
        vec![
            service_port(8080, AppProtocol::Http, "http-a"),
            second,
            service_port(9090, AppProtocol::Http, "http-alt"),
        ],
        HashMap::new(),
    );
    assert_eq!(aliases, vec!["p9090.mixed.default.svc.cluster.local"]);
}

#[test]
fn east_west_protocol_override_never_moves_a_port_across_transports() {
    // `protocol_overrides` is keyed by port NUMBER, so it applies to both the
    // TCP and the UDP entry on 5353. The alias follows each entry's DECLARED
    // transport, so neither override collapses the pair onto one alias.
    for override_protocol in [AppProtocol::Http, AppProtocol::Udp] {
        let aliases = east_west_aliases_for(
            vec![
                service_port(5353, AppProtocol::Tcp, "tcp-dns"),
                service_port(5353, AppProtocol::Udp, "udp-dns"),
            ],
            HashMap::from([(5353, override_protocol)]),
        );
        assert_eq!(
            aliases,
            vec![
                "p5353-udp.mixed.default.svc.cluster.local",
                "p5353.mixed.default.svc.cluster.local",
            ],
            "override {override_protocol:?} must not move either entry onto the other's alias"
        );
    }
}

/// A Kubernetes object in the default namespace.
fn k8s_object(kind: &str, name: &str, spec: serde_json::Value) -> K8sObject {
    let api_version = if kind == "EndpointSlice" {
        "discovery.k8s.io/v1"
    } else {
        "v1"
    };
    K8sObject {
        api_version: api_version.to_string(),
        kind: kind.to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: format!("uid-{name}"),
            namespace: DEFAULT_NAMESPACE.to_string(),
            generation: None,
            labels: HashMap::new(),
            annotations: HashMap::new(),
            creation_timestamp: None,
            deletion_timestamp: None,
        },
        spec,
        status: serde_json::Value::Object(serde_json::Map::new()),
    }
}

/// A Diameter-style Service declaring `3868/TCP` and `3868/SCTP` (legal in
/// Kubernetes) plus an HTTP port, with one ready backing pod.
fn diameter_k8s_objects() -> Vec<K8sObject> {
    let service = k8s_object(
        "Service",
        "diameter",
        serde_json::json!({
            "clusterIP": "10.96.0.38",
            "ports": [
                {"name": "tcp-diameter", "port": 3868, "protocol": "TCP"},
                {"name": "sctp-diameter", "port": 3868, "protocol": "SCTP"},
                {"name": "http", "port": 9090, "protocol": "TCP", "appProtocol": "http"}
            ]
        }),
    );
    let mut pod = k8s_object(
        "Pod",
        "diameter-0",
        serde_json::json!({
            "serviceAccountName": "diameter",
            "nodeName": "node-a",
            "containers": [{
                "ports": [
                    {"name": "tcp-diameter", "containerPort": 3868, "protocol": "TCP"},
                    {"name": "sctp-diameter", "containerPort": 3868, "protocol": "SCTP"},
                    {"name": "http", "containerPort": 9090, "protocol": "TCP"}
                ]
            }]
        }),
    );
    pod.metadata
        .labels
        .insert("app".to_string(), "diameter".to_string());
    pod.status = serde_json::json!({
        "phase": "Running",
        "podIP": "10.1.0.38",
        "conditions": [{"type": "Ready", "status": "True"}]
    });
    let mut slice = k8s_object(
        "EndpointSlice",
        "diameter-abc",
        serde_json::json!({
            "addressType": "IPv4",
            "endpoints": [{
                "addresses": ["10.1.0.38"],
                "targetRef": {"kind": "Pod", "name": "diameter-0", "namespace": "default"},
                "conditions": {"ready": true}
            }],
            "ports": [
                {"name": "tcp-diameter", "port": 3868, "protocol": "TCP"},
                {"name": "sctp-diameter", "port": 3868, "protocol": "SCTP"},
                {"name": "http", "port": 9090, "protocol": "TCP"}
            ]
        }),
    );
    slice.metadata.labels.insert(
        "kubernetes.io/service-name".to_string(),
        "diameter".to_string(),
    );
    vec![service, pod, slice]
}

/// A Kubernetes Service declaring `3868/TCP` + `3868/SCTP` translates in full
/// and routes in-cluster; only the ambiguous 3868 east-west alias is skipped
/// for cross-cluster routing, while its other port keeps its alias.
#[test]
fn k8s_tcp_and_sctp_service_translates_and_routes_in_cluster() {
    let options = K8sTranslationOptions::new(
        "ferrum-system".to_string(),
        TrustDomain::new("cluster.local").expect("trust domain"),
    )
    .with_source_namespaces(Vec::new())
    .with_pod_discovery_enabled(true);
    let translation =
        translate_k8s_objects(&diameter_k8s_objects(), options).expect("K8s translation succeeds");
    let mesh = translation.config.mesh.expect("mesh config");
    let service = mesh
        .services
        .iter()
        .find(|service| service.name == "diameter")
        .expect("the TCP+SCTP Service translates");
    let ports: Vec<u16> = service.ports.iter().map(|port| port.port).collect();
    assert_eq!(ports, vec![3868, 3868, 9090]);
    assert!(
        !service.workloads.is_empty(),
        "the ready pod backs the Service"
    );
    let translated_mesh = mesh_config_with(mesh.workloads.clone(), mesh.services.clone(), vec![]);

    // In-cluster: a Sidecar client routes to the pod on 3868.
    let mut client = default_mesh_runtime();
    client.workload_spiffe_id = Some("spiffe://cluster.local/ns/default/sa/client".to_string());
    let in_cluster = prepare_gateway_config_via_mesh_slice(
        gateway_config_with_mesh(Vec::new(), Vec::new(), translated_mesh.clone()),
        &client,
    )
    .expect("sidecar config prepared");
    assert!(
        in_cluster
            .upstreams
            .iter()
            .flat_map(|upstream| upstream.targets.iter())
            .any(|target| target.host == "10.1.0.38" && target.port == 3868),
        "in-cluster egress to the Diameter port must still route to the pod"
    );

    // Cross-cluster: the destination skips only the ambiguous 3868 alias.
    let destination = prepare_gateway_config_via_mesh_slice(
        gateway_config_with_mesh(Vec::new(), Vec::new(), translated_mesh),
        &east_west_runtime(),
    )
    .expect("east-west config prepared");
    let aliases: Vec<&str> = destination
        .proxies
        .iter()
        .flat_map(|proxy| proxy.hosts.iter())
        .map(String::as_str)
        .filter(|host| host.ends_with(".diameter.default.svc.cluster.local"))
        .collect();
    assert_eq!(aliases, vec!["p9090.diameter.default.svc.cluster.local"]);
}

/// codex #2040 Finding B (id collision): a MULTI-port service `foo` (ports 8080,
/// 9090) and a DISTINCT single-port service literally named `foo-p8080` must NOT
/// clobber each other in the materializer's id-keyed upsert map. The per-port id
/// separator is `.` (a character a DNS-1035/1123 k8s service name cannot
/// contain, and the name encoder never emits), so `foo`'s :8080 alias id is
/// `__mesh-ew-svc-default-foo.p8080` while `foo-p8080`'s :8080 alias id is
/// `__mesh-ew-svc-default-foo_dash_p8080.p8080` — distinct. A `-p8080` marker
/// would have produced the SAME id for both.
#[test]
fn east_west_per_port_ids_do_not_collide_with_literal_p_marker_service_name() {
    let foo_wl = workload_for("foo", DEFAULT_NAMESPACE, [("app", "foo")], ["10.0.0.1"]);
    let mut foo = service_for("foo", DEFAULT_NAMESPACE, &[&foo_wl]);
    foo.ports = vec![
        ServicePort {
            port: 8080,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
            target_port: None,
        },
        ServicePort {
            port: 9090,
            protocol: AppProtocol::Http,
            name: Some("http-alt".to_string()),
            target_port: None,
        },
    ];

    // A distinct service literally named `foo-p8080` — the id-space collision a
    // `-p<port>` marker would be vulnerable to.
    let collide_wl = workload_for(
        "foo-p8080",
        DEFAULT_NAMESPACE,
        [("app", "foo-p8080")],
        ["10.0.0.2"],
    );
    let collide = service_for("foo-p8080", DEFAULT_NAMESPACE, &[&collide_wl]);

    let mesh = mesh_config_with(vec![foo_wl, collide_wl], vec![foo, collide], Vec::new());
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &east_west_runtime()).expect("prepared");

    let has_proxy = |id: &str| prepared.proxies.iter().any(|p| p.id == id);
    let has_upstream = |id: &str| prepared.upstreams.iter().any(|u| u.id == id);

    // `foo`'s two per-port aliases use the `.p<port>` marker.
    assert!(
        has_proxy("__mesh-ew-svc-default-foo.p8080"),
        "foo :8080 alias proxy must exist with the dotted `.p8080` id, got {:?}",
        prepared.proxies.iter().map(|p| &p.id).collect::<Vec<_>>()
    );
    assert!(has_proxy("__mesh-ew-svc-default-foo.p9090"));
    assert!(has_upstream("__mesh-ew-upstream-default-foo.p8080"));
    assert!(has_upstream("__mesh-ew-upstream-default-foo.p9090"));

    // `foo-p8080`'s alias id carries the encoded `_dash_p8080` name — a
    // DIFFERENT string from foo's `.p8080` alias, so neither was overwritten.
    assert!(
        has_proxy("__mesh-ew-svc-default-foo_dash_p8080.p8080"),
        "the distinct `foo-p8080` service's proxy must survive (not clobbered), got {:?}",
        prepared.proxies.iter().map(|p| &p.id).collect::<Vec<_>>()
    );
    assert!(has_upstream(
        "__mesh-ew-upstream-default-foo_dash_p8080.p8080"
    ));

    // Both services keep their own backend: foo's alias backends 8080/9090,
    // foo-p8080's upstream backends its 8080 workload port — no cross-wiring.
    let foo_8080 = prepared
        .upstreams
        .iter()
        .find(|u| u.id == "__mesh-ew-upstream-default-foo.p8080")
        .expect("foo :8080 upstream");
    assert!(foo_8080.targets.iter().all(|t| t.host == "10.0.0.1"));
    let collide_up = prepared
        .upstreams
        .iter()
        .find(|u| u.id == "__mesh-ew-upstream-default-foo_dash_p8080.p8080")
        .expect("foo-p8080 upstream");
    assert!(collide_up.targets.iter().all(|t| t.host == "10.0.0.2"));
}

/// Issue #7235: every east-west service proxy/upstream is stamped with the
/// GATEWAY's namespace, so a slice spanning namespaces puts services from all of
/// them in one id space. `a`/`b-c` and `a-b`/`c` dash-join to the same string;
/// the namespace and name are encoded injectively so neither overwrites the
/// other's SNI passthrough route.
#[test]
fn east_west_service_ids_stay_distinct_across_dash_joined_namespaces() {
    let runtime = east_west_runtime();
    let first_wl = workload_for("b-c", "a", [("app", "b-c")], ["10.0.0.1"]);
    let second_wl = workload_for("c", "a-b", [("app", "c")], ["10.0.0.2"]);
    let first = service_for("b-c", "a", &[&first_wl]);
    let second = service_for("c", "a-b", &[&second_wl]);
    let slice = mesh_slice_with(
        &runtime,
        vec![first_wl, second_wl],
        vec![first, second],
        Vec::new(),
    );

    let prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("prepared");

    let route_for = |sni: &str| {
        prepared
            .proxies
            .iter()
            .find(|proxy| proxy.hosts.iter().any(|host| host == sni))
            .unwrap_or_else(|| {
                panic!(
                    "east-west route for {sni} must survive, got {:?}",
                    prepared.proxies.iter().map(|p| &p.id).collect::<Vec<_>>()
                )
            })
    };
    let first_route = route_for("p8080.b-c.a.svc.cluster.local");
    let second_route = route_for("p8080.c.a-b.svc.cluster.local");
    assert_ne!(first_route.id, second_route.id);
    assert_ne!(first_route.upstream_id, second_route.upstream_id);
    let targets_of = |proxy: &ferrum_edge::config::types::Proxy| {
        let upstream_id = proxy.upstream_id.as_deref().expect("upstream-backed");
        prepared
            .upstreams
            .iter()
            .find(|upstream| upstream.id == upstream_id)
            .expect("upstream materialized")
            .targets
            .iter()
            .map(|target| target.host.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(targets_of(first_route), vec!["10.0.0.1".to_string()]);
    assert_eq!(targets_of(second_route), vec!["10.0.0.2".to_string()]);
}

#[test]
fn east_west_materialisation_is_a_no_op_on_other_topologies() {
    // Sidecar topology should NOT materialise the east-west gateway
    // even if the MultiClusterConfig is present — verifies the
    // topology-gated short-circuit.
    let mut runtime = default_mesh_runtime();
    runtime.namespace = DEFAULT_NAMESPACE.to_string();
    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    mesh.multi_cluster = Some(MultiClusterConfig {
        local_cluster: Some("cluster-1".to_string()),
        federation_endpoint: None,
        remote_clusters: Vec::new(),
        east_west_gateways: vec![east_west_gateway("ghost-gw", vec!["a.example.com"])],
    });
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &runtime).expect("sidecar prepared");
    assert!(
        prepared
            .proxies
            .iter()
            .all(|p| !p.id.starts_with("__mesh-east-west-")),
        "east-west proxies must not be materialised under non-EW topology, got {:?}",
        prepared.proxies.iter().map(|p| &p.id).collect::<Vec<_>>()
    );
}

#[test]
fn east_west_gateway_skips_remote_gateway_from_other_namespace() {
    // An EastWestGateway whose namespace doesn't match the runtime
    // namespace must be ignored — operators rely on this for
    // namespace isolation across federated clusters.
    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    let mut foreign_gw = east_west_gateway("foreign", vec!["foreign.example.com"]);
    foreign_gw.namespace = "other-ns".to_string();
    mesh.multi_cluster = Some(MultiClusterConfig {
        local_cluster: Some("cluster-1".to_string()),
        federation_endpoint: None,
        remote_clusters: Vec::new(),
        east_west_gateways: vec![foreign_gw],
    });
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &east_west_runtime()).expect("prepared");
    assert!(
        prepared.proxies.iter().all(|p| !p.id.contains("foreign")),
        "foreign-namespace east-west gateway must be filtered out"
    );
}

#[test]
fn east_west_explicit_sni_override_suppresses_auto_local_service_proxy() {
    // An explicit EastWestGateway that owns a local service port's SNI alias
    // must win over the automatic local-service proxy: materializing both
    // would emit two passthrough proxies claiming the same SNI on the shared
    // listen port, which `validate_stream_proxies` rejects as overlapping —
    // silently dropping the operator's explicit route. The auto proxy for the
    // overlapping alias is suppressed so exactly one (the explicit) survives.
    let workload = workload_for(
        "reviews",
        DEFAULT_NAMESPACE,
        [("app", "reviews")],
        ["10.0.0.5"],
    );
    let service = service_for("reviews", DEFAULT_NAMESPACE, &[&workload]);
    let mut mesh = mesh_config_with(vec![workload], vec![service], Vec::new());
    mesh.multi_cluster = Some(MultiClusterConfig {
        local_cluster: Some("cluster-1".to_string()),
        federation_endpoint: None,
        remote_clusters: Vec::new(),
        east_west_gateways: vec![east_west_gateway(
            "explicit-reviews",
            vec!["p8080.reviews.default.svc.cluster.local"],
        )],
    });
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &east_west_runtime()).expect("prepared");

    // The explicit gateway proxy is present...
    assert!(
        prepared
            .proxies
            .iter()
            .any(|p| p.id.starts_with("__mesh-east-west-")
                && p.hosts
                    .iter()
                    .any(|h| h == "p8080.reviews.default.svc.cluster.local")),
        "explicit east-west gateway proxy must own the reviews SNI"
    );
    // ...and the auto local-service proxy for the same alias is suppressed, so
    // only one proxy claims that SNI on the shared listen port.
    let claimants = prepared
        .proxies
        .iter()
        .filter(|p| {
            p.listen_port == Some(15443)
                && p.hosts
                    .iter()
                    .any(|h| h == "p8080.reviews.default.svc.cluster.local")
        })
        .count();
    assert_eq!(
        claimants, 1,
        "explicit override must suppress the auto proxy so exactly one proxy claims the SNI"
    );
}

/// Multi-port explicit override — per-alias suppression keeps aliases routable
/// (issue #2010 phase 3, codex #2040): an explicit `EastWestGateway.sni_hosts`
/// entry that lists ONLY a service's BASE FQDN suppresses just the base auto
/// proxy (the direct SNI overlap); the per-port `p<port>` alias auto proxies stay
/// materialized so those ports remain routable to the local workload. Suppressing
/// the aliases too — without the explicit route owning them — would fail every
/// non-base port closed (no destination SNI match). A partial explicit override
/// SPLITS the service (base ⇒ explicit backend, aliases ⇒ local auto route).
#[test]
fn east_west_explicit_base_fqdn_keeps_per_port_aliases_routable() {
    let workload = workload_for(
        "reviews",
        DEFAULT_NAMESPACE,
        [("app", "reviews")],
        ["10.0.0.5"],
    );
    let mut service = service_for("reviews", DEFAULT_NAMESPACE, &[&workload]);
    service.ports = vec![
        ServicePort {
            port: 8080,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
            target_port: None,
        },
        ServicePort {
            port: 9090,
            protocol: AppProtocol::Http,
            name: Some("http-alt".to_string()),
            target_port: None,
        },
    ];
    let mut mesh = mesh_config_with(vec![workload], vec![service], Vec::new());
    // Explicit gateway claims ONLY the base FQDN — not the p9090 alias.
    mesh.multi_cluster = Some(MultiClusterConfig {
        local_cluster: Some("cluster-1".to_string()),
        federation_endpoint: None,
        remote_clusters: Vec::new(),
        east_west_gateways: vec![east_west_gateway(
            "explicit-reviews",
            vec!["reviews.default.svc.cluster.local"],
        )],
    });
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &east_west_runtime()).expect("prepared");

    // A multi-port service aliases EVERY port (p8080, p9090) and materializes NO
    // auto proxy on the bare base FQDN (codex #2040 Finding A), so the explicit
    // base-FQDN gateway is the ONLY proxy claiming the base FQDN — it suppresses
    // nothing (there is no base auto proxy to suppress).
    let base_claimants = prepared
        .proxies
        .iter()
        .filter(|p| {
            p.hosts
                .iter()
                .any(|h| h == "reviews.default.svc.cluster.local")
        })
        .count();
    assert_eq!(
        base_claimants, 1,
        "exactly one proxy (the explicit) may claim the base FQDN"
    );
    assert!(
        prepared
            .proxies
            .iter()
            .any(|p| p.id.starts_with("__mesh-east-west-")
                && p.hosts
                    .iter()
                    .any(|h| h == "reviews.default.svc.cluster.local")),
        "the surviving base claimant is the explicit east-west gateway proxy"
    );

    // BOTH per-port alias auto proxies (p8080 AND p9090) survive — the explicit
    // base-FQDN entry does not overlap either alias, so every port stays routable
    // to the local workload (never fails closed).
    for alias in [
        "p8080.reviews.default.svc.cluster.local",
        "p9090.reviews.default.svc.cluster.local",
    ] {
        assert!(
            prepared
                .proxies
                .iter()
                .any(|p| p.id.starts_with("__mesh-ew-svc-") && p.hosts.iter().any(|h| h == alias)),
            "the {alias} alias auto proxy must survive so that port stays routable"
        );
    }
}

#[test]
fn east_west_overwritten_duplicate_gateway_does_not_suppress_auto_proxy() {
    // Two EastWestGateway entries in the same namespace that reuse the same
    // `name` collapse onto one generated proxy id (last wins). The override
    // set must reflect only the surviving gateway's SNI hosts: an overwritten
    // entry that claimed `p8080.reviews.default.svc.cluster.local` must NOT
    // suppress the auto local-service proxy for `reviews`, or that service
    // silently disappears from east-west routing. The surviving entry claims
    // `ratings`.
    let reviews_wl = workload_for(
        "reviews",
        DEFAULT_NAMESPACE,
        [("app", "reviews")],
        ["10.0.0.5"],
    );
    let reviews_svc = service_for("reviews", DEFAULT_NAMESPACE, &[&reviews_wl]);
    let mut mesh = mesh_config_with(vec![reviews_wl], vec![reviews_svc], Vec::new());
    // Both gateways share name "dup" → same generated proxy id; only the last
    // (claiming `ratings`) materializes a proxy. The first (claiming `reviews`)
    // is overwritten and owns no surviving explicit proxy.
    mesh.multi_cluster = Some(MultiClusterConfig {
        local_cluster: Some("cluster-1".to_string()),
        federation_endpoint: None,
        remote_clusters: Vec::new(),
        east_west_gateways: vec![
            east_west_gateway("dup", vec!["p8080.reviews.default.svc.cluster.local"]),
            east_west_gateway("dup", vec!["p8080.ratings.default.svc.cluster.local"]),
        ],
    });
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &east_west_runtime()).expect("prepared");

    // The auto local-service proxy for `reviews` must still be materialized
    // because the overwritten duplicate-name entry never produced a surviving
    // explicit proxy that owns the SNI.
    assert!(
        prepared
            .proxies
            .iter()
            .any(|p| p.id.starts_with("__mesh-ew-svc-")
                && p.hosts
                    .iter()
                    .any(|h| h == "p8080.reviews.default.svc.cluster.local")),
        "auto local-service proxy for reviews must survive when only an overwritten duplicate-name gateway claimed it, got {:?}",
        prepared
            .proxies
            .iter()
            .map(|p| (&p.id, &p.hosts))
            .collect::<Vec<_>>()
    );
}

// ── Egress gateway materialization ────────────────────────────────────────

fn egress_runtime() -> ferrum_edge::modes::mesh::MeshRuntimeConfig {
    let mut runtime = runtime_for_topology(MeshTopology::EgressGateway);
    runtime.namespace = DEFAULT_NAMESPACE.to_string();
    runtime.egress_stream_enabled = true;
    runtime
}

/// An external ServiceEntry with one `HTTP` port (`AppProtocol::Http`) on
/// `port`, whatever its number.
fn external_service_entry(name: &str, host: &str, port: u16) -> ServiceEntry {
    ServiceEntry {
        name: name.to_string(),
        namespace: DEFAULT_NAMESPACE.to_string(),
        hosts: vec![host.to_string()],
        endpoints: Vec::new(),
        resolution: Resolution::Dns,
        location: ServiceEntryLocation::MeshExternal,
        ports: vec![ServicePort {
            port,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
            target_port: None,
        }],
        export_to: vec![".".to_string()],
        workload_selector: None,
    }
}

#[test]
fn egress_gateway_materializes_proxy_for_external_service_entry() {
    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    mesh.service_entries.push(external_service_entry(
        "payments",
        "payments.example.com",
        443,
    ));
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &egress_runtime()).expect("egress prepared");
    let proxy = prepared
        .proxies
        .iter()
        .find(|p| p.hosts.iter().any(|h| h.contains("payments.example.com")))
        .expect("egress proxy materialised for payments.example.com");
    assert!(
        !proxy.passthrough,
        "egress proxy terminates HTTP, not passthrough"
    );
    let upstream = prepared
        .upstreams
        .iter()
        .find(|u| u.id.contains("payments"))
        .expect("egress upstream materialised");
    assert!(
        !upstream.targets.is_empty(),
        "egress upstream must carry at least one target"
    );
}

#[test]
fn egress_gateway_skips_mesh_internal_service_entries() {
    // MESH_INTERNAL ServiceEntries are used for VM workload
    // registration, NOT egress targets. Materialisation must skip
    // them.
    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    let mut internal_entry = external_service_entry("vm-app", "vm.internal.example.com", 80);
    internal_entry.location = ServiceEntryLocation::MeshInternal;
    mesh.service_entries.push(internal_entry);
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &egress_runtime()).expect("egress prepared");
    assert!(
        prepared
            .proxies
            .iter()
            .all(|p| !p.hosts.iter().any(|h| h.contains("vm.internal"))),
        "MESH_INTERNAL ServiceEntry must not produce an egress proxy"
    );
}

#[test]
fn egress_gateway_skips_service_entries_without_export_scope_for_namespace() {
    // A ServiceEntry whose namespace doesn't match and whose export
    // doesn't include `*` or our namespace must not produce a proxy.
    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    let mut entry = external_service_entry("blocked", "blocked.example.com", 443);
    entry.namespace = "private-ns".to_string();
    entry.export_to = vec!["private-ns".to_string()];
    mesh.service_entries.push(entry);
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &egress_runtime()).expect("egress prepared");
    assert!(
        prepared
            .proxies
            .iter()
            .all(|p| !p.hosts.iter().any(|h| h.contains("blocked.example.com"))),
        "non-exported ServiceEntry must not produce an egress proxy"
    );
}

#[test]
fn egress_materialisation_is_a_no_op_on_other_topologies() {
    let mut runtime = default_mesh_runtime();
    runtime.namespace = DEFAULT_NAMESPACE.to_string();
    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    mesh.service_entries
        .push(external_service_entry("ghost", "ghost.example.com", 443));
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &runtime).expect("sidecar prepared");
    assert!(
        prepared
            .proxies
            .iter()
            .all(|p| !p.hosts.iter().any(|h| h.contains("ghost.example.com"))),
        "egress proxies must not be materialised under non-egress topology"
    );
}

#[test]
fn egress_gateway_materialises_distinct_proxies_per_external_entry() {
    // Multiple ServiceEntries → multiple proxies. Verify each gets a
    // distinct proxy/upstream.
    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    mesh.service_entries
        .push(external_service_entry("a", "a.example.com", 443));
    mesh.service_entries
        .push(external_service_entry("b", "b.example.com", 443));
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &egress_runtime()).expect("prepared");
    let a_proxy = prepared
        .proxies
        .iter()
        .find(|p| p.hosts.iter().any(|h| h.contains("a.example.com")))
        .expect("a proxy");
    let b_proxy = prepared
        .proxies
        .iter()
        .find(|p| p.hosts.iter().any(|h| h.contains("b.example.com")))
        .expect("b proxy");
    assert_ne!(a_proxy.id, b_proxy.id, "distinct proxy IDs per entry");
}

/// A DNS-valid external host (four 60-character labels) whose generated
/// EgressGateway ids exceed the 254-character resource id bound once the
/// injective id encoder expands each `.`.
fn overlong_egress_host() -> String {
    let label = |c: char| std::iter::repeat_n(c, 60).collect::<String>();
    format!(
        "{}.{}.{}.{}.com",
        label('a'),
        label('b'),
        label('c'),
        label('d')
    )
}

fn assert_ids_fit_the_resource_id_bound(prepared: &ferrum_edge::config::types::GatewayConfig) {
    for id in prepared
        .proxies
        .iter()
        .map(|proxy| proxy.id.as_str())
        .chain(
            prepared
                .upstreams
                .iter()
                .map(|upstream| upstream.id.as_str()),
        )
    {
        assert!(id.len() <= 254, "id {id:?} exceeds the resource id bound");
    }
}

#[test]
fn egress_gateway_skips_a_service_entry_whose_ids_would_be_overlong() {
    // Issue #7234: one ServiceEntry with a long host used to produce ids the
    // runtime validator rejects, failing the whole slice apply. It is skipped
    // instead, and the other entries still materialize.
    let long_host = overlong_egress_host();
    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    mesh.service_entries
        .push(external_service_entry("long", &long_host, 443));
    mesh.service_entries.push(external_service_entry(
        "payments",
        "payments.example.com",
        443,
    ));
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);

    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &egress_runtime()).expect("prepared");

    assert_ids_fit_the_resource_id_bound(&prepared);
    assert!(
        prepared
            .proxies
            .iter()
            .all(|proxy| !proxy.hosts.contains(&long_host)),
        "the over-long entry must not materialize"
    );
    assert!(
        prepared.proxies.iter().any(|proxy| proxy
            .hosts
            .iter()
            .any(|host| host == "payments.example.com")),
        "other ServiceEntries still materialize"
    );
}

#[test]
fn egress_gateway_skips_an_overlong_stream_entry_without_claiming_its_port() {
    // The skipped stream entry must not consume its listen_port: a valid
    // ServiceEntry on the same port still gets the listener.
    let long_host = overlong_egress_host();
    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    mesh.service_entries.push(external_stream_service_entry(
        "a-long",
        &long_host,
        5432,
        AppProtocol::Tcp,
    ));
    mesh.service_entries.push(external_stream_service_entry(
        "b-db",
        "db.example.com",
        5432,
        AppProtocol::Tcp,
    ));
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);

    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &egress_runtime()).expect("prepared");

    assert_ids_fit_the_resource_id_bound(&prepared);
    let stream_proxies: Vec<&str> = prepared
        .proxies
        .iter()
        .filter(|proxy| proxy.listen_port == Some(5432))
        .map(|proxy| proxy.id.as_str())
        .collect();
    assert_eq!(stream_proxies.len(), 1, "got {stream_proxies:?}");
    assert!(
        stream_proxies[0].contains("db_dot_example_dot_com"),
        "the valid entry owns the port, got {stream_proxies:?}"
    );
}

// ── T5-A: stream-family egress materialization ───────────────────────────

fn external_stream_service_entry(
    name: &str,
    host: &str,
    port: u16,
    protocol: AppProtocol,
) -> ServiceEntry {
    ServiceEntry {
        name: name.to_string(),
        namespace: DEFAULT_NAMESPACE.to_string(),
        hosts: vec![host.to_string()],
        endpoints: Vec::new(),
        resolution: Resolution::Dns,
        location: ServiceEntryLocation::MeshExternal,
        ports: vec![ServicePort {
            port,
            protocol,
            name: Some("stream".to_string()),
            target_port: None,
        }],
        export_to: vec![".".to_string()],
        workload_selector: None,
    }
}

#[test]
fn egress_gateway_materialises_tcp_stream_proxy_for_external_tcp_service_entry() {
    // T5-A: a `ServiceEntry` for `redis.external.io:6379/TCP` admitted under
    // `location: mesh_external` materializes a TCP stream proxy on the egress
    // gateway. The proxy listens on the SE's own port (6379) and routes by
    // listen_port, not hosts.
    use ferrum_edge::config::types::BackendScheme;

    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    mesh.service_entries.push(external_stream_service_entry(
        "redis-ext",
        "redis.external.io",
        6379,
        AppProtocol::Redis,
    ));
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &egress_runtime()).expect("egress prepared");

    let stream_proxy = prepared
        .proxies
        .iter()
        .find(|p| p.listen_port == Some(6379))
        .expect("stream egress proxy materialised on the SE's port");
    assert!(
        stream_proxy.hosts.is_empty(),
        "stream proxies route by listen_port, not host"
    );
    assert!(stream_proxy.listen_path.is_none());
    assert_eq!(stream_proxy.backend_scheme, Some(BackendScheme::Tcp));
    assert!(!stream_proxy.passthrough, "egress is NOT SNI passthrough");
    assert!(
        stream_proxy.dispatch_kind.is_stream(),
        "dispatch_kind must resolve to a stream variant"
    );

    let upstream = prepared
        .upstreams
        .iter()
        // The SE name "redis-ext" is encoded into the egress id with the
        // injective, `-`-free scheme (#1727), so its `-` becomes the `_dash_`
        // token and the name segment is "redis_dash_ext".
        .find(|u| u.id.contains("redis_dash_ext"))
        .expect("stream egress upstream materialised");
    assert!(
        !upstream.targets.is_empty(),
        "stream egress upstream must carry at least one target"
    );
    assert_eq!(upstream.targets[0].host, "redis.external.io");
    assert_eq!(upstream.targets[0].port, 6379);
}

#[test]
fn egress_gateway_materialises_database_protocols_as_tcp_stream_proxies() {
    // All five TCP-based AppProtocols (Tcp, Mongo, Redis, Mysql, Postgres)
    // produce TCP stream proxies. Protocol-aware mediation is T5-C.
    use ferrum_edge::config::types::BackendScheme;

    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    mesh.service_entries.push(external_stream_service_entry(
        "ext-mongo",
        "mongo.external.io",
        27017,
        AppProtocol::Mongo,
    ));
    mesh.service_entries.push(external_stream_service_entry(
        "ext-pg",
        "pg.external.io",
        5432,
        AppProtocol::Postgres,
    ));
    mesh.service_entries.push(external_stream_service_entry(
        "ext-mysql",
        "mysql.external.io",
        3306,
        AppProtocol::Mysql,
    ));
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &egress_runtime()).expect("egress prepared");

    for (host, port) in [
        ("mongo.external.io", 27017_u16),
        ("pg.external.io", 5432),
        ("mysql.external.io", 3306),
    ] {
        let proxy = prepared
            .proxies
            .iter()
            .find(|p| p.listen_port == Some(port))
            .unwrap_or_else(|| panic!("stream proxy for {host}:{port} should exist"));
        assert_eq!(proxy.backend_scheme, Some(BackendScheme::Tcp));
        let upstream = prepared
            .upstreams
            .iter()
            .find(|u| u.targets.iter().any(|t| t.host == host && t.port == port))
            .unwrap_or_else(|| panic!("upstream for {host}:{port} should exist"));
        assert!(!upstream.targets.is_empty());
    }
}

#[test]
fn egress_gateway_materialises_http_and_stream_entries_side_by_side() {
    // Mixed manifest: an HTTP SE (port 443, plaintext unless a DestinationRule
    // originates TLS) and a TCP SE coexist. HTTP-family uses the host-routed
    // listener at 15090; stream-family binds its own listen_port.
    // Both must materialize without interference.
    use ferrum_edge::config::types::BackendScheme;

    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    mesh.service_entries
        .push(external_service_entry("ext-api", "api.example.com", 443));
    mesh.service_entries.push(external_stream_service_entry(
        "ext-postgres",
        "pg.example.com",
        5432,
        AppProtocol::Postgres,
    ));
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &egress_runtime()).expect("egress prepared");

    // HTTP-family: host-routed, listen_port is None.
    let http_proxy = prepared
        .proxies
        .iter()
        .find(|p| p.hosts.iter().any(|h| h == "api.example.com"))
        .expect("http egress proxy materialized");
    assert!(http_proxy.listen_port.is_none());
    assert!(http_proxy.dispatch_kind.is_http_family());

    // Stream-family: port-routed, hosts is empty.
    let stream_proxy = prepared
        .proxies
        .iter()
        .find(|p| p.listen_port == Some(5432))
        .expect("stream egress proxy materialized");
    assert!(stream_proxy.hosts.is_empty());
    assert_eq!(stream_proxy.backend_scheme, Some(BackendScheme::Tcp));
}

#[test]
fn egress_gateway_skips_stream_service_entries_under_non_egress_topology() {
    // Topology gate must apply to stream-family materialization the same
    // way it applies to HTTP-family materialization.
    let mut runtime = default_mesh_runtime();
    runtime.namespace = DEFAULT_NAMESPACE.to_string();

    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    mesh.service_entries.push(external_stream_service_entry(
        "ghost-tcp",
        "ghost.example.com",
        9000,
        AppProtocol::Tcp,
    ));
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &runtime).expect("sidecar prepared");

    assert!(
        prepared.proxies.iter().all(|p| p.listen_port != Some(9000)),
        "stream egress proxies must not materialize under non-egress topology"
    );
}

#[test]
fn egress_gateway_stream_port_collision_skips_second_entry() {
    // Two SEs requesting the same listen_port: the materializer must skip
    // the second one (only one stream proxy per port). Non-fatal — keeps
    // the first proxy live and emits a warning for the second.
    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    mesh.service_entries.push(external_stream_service_entry(
        "primary",
        "primary.example.com",
        6379,
        AppProtocol::Redis,
    ));
    mesh.service_entries.push(external_stream_service_entry(
        "secondary",
        "secondary.example.com",
        6379,
        AppProtocol::Redis,
    ));
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &egress_runtime()).expect("prepared");

    let stream_proxies: Vec<_> = prepared
        .proxies
        .iter()
        .filter(|p| p.listen_port == Some(6379))
        .collect();
    assert_eq!(
        stream_proxies.len(),
        1,
        "port-collision policy: only the first SE wins on the same listen_port"
    );

    // The first SE in config order must be the surviving one.
    let primary_upstream = prepared
        .upstreams
        .iter()
        .find(|u| u.targets.iter().any(|t| t.host == "primary.example.com"))
        .expect("primary upstream materialized");
    assert!(!primary_upstream.targets.is_empty());
}

#[test]
fn egress_gateway_stream_skips_service_entries_that_collide_with_egress_listener_port() {
    // A ServiceEntry whose port matches the egress gateway's own mTLS-
    // termination listener (`egress_listen_addr.port()`) would fail to bind
    // at runtime (EADDRINUSE on the listener manager reconcile). The
    // materializer skips these with a warning. Without the skip, the stream
    // listener would crash the slice apply pipeline rather than degrade
    // gracefully.
    let mut runtime = egress_runtime();
    runtime.egress_listen_addr = "127.0.0.1:15090".parse().expect("addr");

    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    mesh.service_entries.push(external_stream_service_entry(
        "colliding",
        "external.io",
        15090,
        AppProtocol::Tcp,
    ));
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared = prepare_gateway_config_via_mesh_slice(config, &runtime).expect("prepared");

    assert!(
        prepared
            .proxies
            .iter()
            .all(|p| p.listen_port != Some(15090)),
        "stream proxies must not collide with the egress gateway's own listener"
    );
}

// ── F6 §6.1: stream egress SVID-mTLS termination ─────────────────────────

#[test]
fn egress_gateway_stream_proxies_terminate_mtls_by_default() {
    // F6 §6.1: with stream egress enabled (and the plaintext opt-out NOT set),
    // every materialized per-port stream egress proxy is `frontend_tls: true`.
    // The stream listener then terminates SVID-mTLS using the shared mesh-
    // inbound `ServerConfig` and runs `__mesh_spiffe_identity` + `__mesh_authz`
    // at accept — parity with HTTP egress. (`egress_runtime()` sets
    // `egress_stream_enabled = true` and leaves `egress_stream_allow_plaintext`
    // at its secure default `false`.)
    let runtime = egress_runtime();
    assert!(
        !runtime.egress_stream_allow_plaintext,
        "default posture must keep plaintext disabled"
    );

    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    mesh.service_entries.push(external_stream_service_entry(
        "redis-ext",
        "redis.external.io",
        6379,
        AppProtocol::Redis,
    ));
    mesh.service_entries.push(external_stream_service_entry(
        "pg-ext",
        "pg.external.io",
        5432,
        AppProtocol::Postgres,
    ));
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &runtime).expect("egress prepared");

    let stream_proxies: Vec<_> = prepared
        .proxies
        .iter()
        .filter(|p| p.listen_port.is_some())
        .collect();
    assert_eq!(
        stream_proxies.len(),
        2,
        "both stream ServiceEntries should materialize a stream proxy"
    );
    for proxy in stream_proxies {
        assert!(
            proxy.frontend_tls,
            "stream egress proxy on port {:?} must terminate SVID-mTLS by default",
            proxy.listen_port
        );
        // mTLS termination is NOT raw SNI passthrough: the bytes flow through
        // the normal TCP pipeline so the on_stream_connect mesh_authz hook runs.
        assert!(
            !proxy.passthrough,
            "stream egress must terminate (not passthrough) so mesh_authz runs"
        );
    }
}

#[test]
fn egress_gateway_stream_proxies_allow_plaintext_opt_out() {
    // The explicit opt-out `FERRUM_MESH_EGRESS_STREAM_ALLOW_PLAINTEXT=true`
    // restores the legacy plaintext + unauthenticated listener
    // (`frontend_tls: false`) for operators who genuinely need it.
    let mut runtime = egress_runtime();
    runtime.egress_stream_allow_plaintext = true;

    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    mesh.service_entries.push(external_stream_service_entry(
        "redis-ext",
        "redis.external.io",
        6379,
        AppProtocol::Redis,
    ));
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &runtime).expect("egress prepared");

    let stream_proxy = prepared
        .proxies
        .iter()
        .find(|p| p.listen_port == Some(6379))
        .expect("stream egress proxy materialised");
    assert!(
        !stream_proxy.frontend_tls,
        "plaintext opt-out must produce a plaintext (frontend_tls: false) stream listener"
    );
}

#[test]
fn egress_gateway_stream_allow_plaintext_is_noop_without_stream_enabled() {
    // `egress_stream_allow_plaintext` only matters when stream egress is
    // enabled. With stream egress OFF, stream ServiceEntries are skipped
    // regardless of the plaintext flag, so HTTP egress alone materializes.
    let mut runtime = runtime_for_topology(MeshTopology::EgressGateway);
    runtime.namespace = DEFAULT_NAMESPACE.to_string();
    runtime.egress_stream_enabled = false;
    runtime.egress_stream_allow_plaintext = true;

    let mut mesh = mesh_config_with(Vec::new(), Vec::new(), Vec::new());
    mesh.service_entries.push(external_stream_service_entry(
        "redis-ext",
        "redis.external.io",
        6379,
        AppProtocol::Redis,
    ));
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let prepared =
        prepare_gateway_config_via_mesh_slice(config, &runtime).expect("egress prepared");

    assert!(
        prepared.proxies.iter().all(|p| p.listen_port.is_none()),
        "stream egress must not materialize when FERRUM_MESH_EGRESS_STREAM_ENABLED is off"
    );
}

// ── MeshRuntimeState smoke ────────────────────────────────────────────────

#[test]
fn mesh_runtime_state_install_and_snapshot_round_trip() {
    let state = MeshRuntimeState::new();
    assert!(
        !state.has_first_slice(),
        "fresh state has no installed slice"
    );
    let slice = ferrum_edge::modes::mesh::slice::MeshSlice {
        version: "v-test".to_string(),
        node_id: "node-1".to_string(),
        namespace: DEFAULT_NAMESPACE.to_string(),
        ..Default::default()
    };
    state.install_slice(slice);
    assert!(state.has_first_slice());
    let snapshot = state.snapshot();
    let slice_ref = snapshot.as_ref().as_ref().expect("snapshot has slice");
    assert_eq!(slice_ref.version, "v-test");
    assert_eq!(slice_ref.namespace, DEFAULT_NAMESPACE);
}

// ── DestinationRule on EastWestGateway SNI-passthrough legs (issue #7424) ──
//
// Istio's AUTO_PASSTHROUGH gateway looks the rule up by Service hostname and
// applies it in `SniDnatClusterMode` (`buildOutboundSniDnatClusters`,
// `pilot/pkg/networking/core/cluster.go`; `applyTrafficPolicy`,
// `pilot/pkg/networking/core/cluster_traffic_policy.go`): connection pool,
// outlier detection and load balancer apply; upstream TLS never does.

const EW_REVIEWS_UPSTREAM: &str = "__mesh-ew-upstream-default-reviews.p8080";
const EW_REVIEWS_PROXY: &str = "__mesh-ew-svc-default-reviews.p8080";

fn ew_rule(
    namespace: &str,
    name: &str,
    host: &str,
    traffic_policy: MeshTrafficPolicy,
) -> MeshDestinationRule {
    MeshDestinationRule {
        name: name.to_string(),
        namespace: namespace.to_string(),
        host: host.to_string(),
        traffic_policy: Some(traffic_policy),
        port_level_settings: HashMap::new(),
        subsets: Vec::new(),
        export_to: vec!["*".to_string()],
    }
}

fn ew_timeout_rule(namespace: &str, name: &str, host: &str, ms: u64) -> MeshDestinationRule {
    ew_rule(
        namespace,
        name,
        host,
        MeshTrafficPolicy {
            connect_timeout_ms: Some(ms),
            ..MeshTrafficPolicy::default()
        },
    )
}

/// A client TLS block that would originate TLS on any other upstream
/// (`SIMPLE` also names an origination SNI).
fn ew_tls_policy(mode: MtlsMode) -> MeshTrafficPolicyTls {
    MeshTrafficPolicyTls {
        mode,
        sni: (mode == MtlsMode::Simple).then(|| "origination.example.com".to_string()),
        ..MeshTrafficPolicyTls::default()
    }
}

/// The east-west gateway in `default` serving `reviews` (8080) through the
/// production control-plane admission and data-plane materialization.
fn prepare_east_west_with_rules(
    rules: Vec<MeshDestinationRule>,
) -> Result<GatewayConfig, anyhow::Error> {
    let workload = workload_for(
        "reviews",
        DEFAULT_NAMESPACE,
        [("app", "reviews")],
        ["10.0.0.5", "10.0.0.6"],
    );
    let service = service_for("reviews", DEFAULT_NAMESPACE, &[&workload]);
    let mut mesh = mesh_config_with(vec![workload], vec![service], Vec::new());
    mesh.destination_rules = rules;
    prepare_gateway_config_via_mesh_slice(
        gateway_config_with_mesh(Vec::new(), Vec::new(), mesh),
        &east_west_runtime(),
    )
}

fn ew_upstream<'a>(config: &'a GatewayConfig, id: &str) -> &'a Upstream {
    config
        .upstreams
        .iter()
        .find(|upstream| upstream.id == id)
        .unwrap_or_else(|| panic!("east-west upstream {id} materialized"))
}

fn ew_proxy<'a>(config: &'a GatewayConfig, id: &str) -> &'a Proxy {
    config
        .proxies
        .iter()
        .find(|proxy| proxy.id == id)
        .unwrap_or_else(|| panic!("east-west proxy {id} materialized"))
}

fn ew_connect_timeout(rules: Vec<MeshDestinationRule>) -> u64 {
    let prepared = prepare_east_west_with_rules(rules).expect("east-west prepared");
    ew_proxy(&prepared, EW_REVIEWS_PROXY).backend_connect_timeout_ms
}

/// Every backend TLS field of a passthrough upstream stays at its
/// materialized default: no rule TLS reached any scope.
fn assert_no_rule_tls(upstream: &Upstream) {
    assert_eq!(upstream.backend_tls_sni, None, "no origination SNI");
    assert_eq!(upstream.backend_tls_server_ca_cert_path, None);
    assert_eq!(upstream.backend_tls_client_cert_path, None);
    assert_eq!(upstream.backend_tls_client_key_path, None);
    assert!(!upstream.backend_tls_refused);
    assert!(upstream.resolved_subset_tls.is_empty());
    assert!(
        upstream
            .port_overrides
            .values()
            .all(|slot| slot.tls.is_none()),
        "no per-port TLS slot"
    );
}

#[test]
fn east_west_passthrough_upstream_is_named_by_its_service_host() {
    let prepared = prepare_east_west_with_rules(Vec::new()).expect("east-west prepared");
    assert_eq!(
        ew_upstream(&prepared, EW_REVIEWS_UPSTREAM).name.as_deref(),
        Some("reviews.default.svc.cluster.local")
    );
}

#[test]
fn an_exact_destination_rule_governs_the_east_west_passthrough_leg() {
    let prepared = prepare_east_west_with_rules(vec![ew_rule(
        DEFAULT_NAMESPACE,
        "reviews",
        "reviews",
        MeshTrafficPolicy {
            connect_timeout_ms: Some(1234),
            max_connections: Some(42),
            tcp_idle_timeout_seconds: Some(90),
            load_balancer: Some(MeshLoadBalancer::Simple(MeshSimpleLb::LeastRequest)),
            outlier_detection: Some(MeshOutlierDetection {
                consecutive_errors: Some(7),
                interval_seconds: None,
                base_ejection_seconds: None,
                max_ejection_percent: None,
                ..Default::default()
            }),
            ..MeshTrafficPolicy::default()
        },
    )])
    .expect("east-west prepared");

    let proxy = ew_proxy(&prepared, EW_REVIEWS_PROXY);
    assert_eq!(proxy.backend_connect_timeout_ms, 1234, "connectTimeout");
    assert_eq!(proxy.tcp_idle_timeout_seconds, Some(90), "tcp idleTimeout");
    assert_eq!(
        proxy.backend_scheme,
        Some(ferrum_edge::config::types::BackendScheme::Tcp)
    );
    assert!(proxy.passthrough);

    let upstream = ew_upstream(&prepared, EW_REVIEWS_UPSTREAM);
    assert_eq!(upstream.algorithm, LoadBalancerAlgorithm::LeastConnections);
    assert_eq!(
        upstream
            .port_overrides
            .get(&8080)
            .and_then(|slot| slot.max_connections),
        Some(42),
        "maxConnections lands on the Service port slot"
    );
    let passive = upstream
        .health_checks
        .as_ref()
        .and_then(|health| health.passive.as_ref())
        .expect("passive health");
    assert_eq!(passive.unhealthy_threshold, 7, "outlierDetection");
}

#[test]
fn a_wildcard_destination_rule_governs_the_east_west_passthrough_leg() {
    assert_eq!(
        ew_connect_timeout(vec![ew_timeout_rule(
            "istio-system",
            "mesh-default",
            "*",
            1111
        )]),
        1111,
        "a root catch-all names the Service host"
    );
    assert_eq!(
        ew_connect_timeout(vec![ew_timeout_rule(
            DEFAULT_NAMESPACE,
            "ns-wild",
            "*.default.svc.cluster.local",
            2222,
        )]),
        2222,
        "a namespace wildcard names the Service host"
    );
}

/// Istio precedence: lookup tier first (client, then service, then root),
/// then the most specific host within the winning tier.
#[test]
fn east_west_destination_rule_selection_follows_istio_precedence() {
    assert_eq!(
        ew_connect_timeout(vec![
            ew_timeout_rule("istio-system", "catch-all", "*", 1111),
            ew_timeout_rule("istio-system", "svc-wild", "*.svc.cluster.local", 2222),
        ]),
        2222,
        "a longer wildcard suffix beats a shorter one"
    );
    assert_eq!(
        ew_connect_timeout(vec![
            ew_timeout_rule("istio-system", "svc-wild", "*.svc.cluster.local", 2222),
            ew_timeout_rule(
                "istio-system",
                "exact",
                "reviews.default.svc.cluster.local",
                3333,
            ),
        ]),
        3333,
        "an exact host beats a wildcard in one tier"
    );
    assert_eq!(
        ew_connect_timeout(vec![
            ew_timeout_rule(
                "istio-system",
                "exact",
                "reviews.default.svc.cluster.local",
                3333,
            ),
            ew_timeout_rule(DEFAULT_NAMESPACE, "client-wild", "*.cluster.local", 4444),
        ]),
        4444,
        "the client tier wins before host specificity is compared"
    );
}

/// The DP half of the lookup with the gateway and the Service in different
/// namespaces: the Service namespace's exact rule beats the root default, the
/// gateway namespace's wildcard beats both, and an unrelated namespace's rule
/// is refused.
#[test]
fn east_west_destination_rule_service_tier_uses_the_services_namespace() {
    let timeout_for = |rules: Vec<MeshDestinationRule>| {
        let mut runtime = east_west_runtime();
        runtime.namespace = "gateways".to_string();
        let workload = workload_for("reviews", "bookinfo", [("app", "reviews")], ["10.0.0.5"]);
        let service = service_for("reviews", "bookinfo", &[&workload]);
        let mut slice = mesh_slice_with(&runtime, vec![workload], vec![service], Vec::new());
        slice.istio_root_namespace = "istio-system".to_string();
        slice.destination_rules = rules;
        let prepared =
            prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("east-west prepared");
        ew_proxy(&prepared, "__mesh-ew-svc-bookinfo-reviews.p8080").backend_connect_timeout_ms
    };
    assert_eq!(
        timeout_for(vec![
            ew_timeout_rule("istio-system", "mesh-default", "*", 1111),
            ew_timeout_rule("bookinfo", "reviews", "reviews", 2222),
        ]),
        2222,
        "the Service namespace's rule outranks the root default"
    );
    assert_eq!(
        timeout_for(vec![
            ew_timeout_rule("bookinfo", "reviews", "reviews", 2222),
            ew_timeout_rule("gateways", "gw-wild", "*.bookinfo.svc.cluster.local", 3333),
        ]),
        3333,
        "the gateway's own namespace is the client tier"
    );
    assert_eq!(
        timeout_for(vec![
            ew_timeout_rule("istio-system", "mesh-default", "*", 1111),
            ew_timeout_rule("evil", "hijack", "reviews.bookinfo.svc.cluster.local", 9999),
        ]),
        1111,
        "a namespace outside the lookup path never governs the leg"
    );
}

/// A mesh-wide `ISTIO_MUTUAL` default must not fail the gateway's slice
/// closed: this gateway has no SVID paths and no CA backend, which refuses
/// ISTIO_MUTUAL on every TLS-originating upstream, but the passthrough leg
/// never originates TLS. The rule's other fields still apply.
#[test]
fn a_mesh_wide_istio_mutual_rule_does_not_fail_the_passthrough_leg_closed() {
    let prepared = prepare_east_west_with_rules(vec![ew_rule(
        "istio-system",
        "mesh-mtls",
        "*.cluster.local",
        MeshTrafficPolicy {
            connect_timeout_ms: Some(2500),
            tls: Some(ew_tls_policy(MtlsMode::IstioMutual)),
            ..MeshTrafficPolicy::default()
        },
    )])
    .expect("an ISTIO_MUTUAL default must not reject the east-west slice");
    assert_eq!(
        ew_proxy(&prepared, EW_REVIEWS_PROXY).backend_connect_timeout_ms,
        2500
    );
    assert_no_rule_tls(ew_upstream(&prepared, EW_REVIEWS_UPSTREAM));
}

/// TLS origination never reaches the passthrough leg at any scope: top-level,
/// `portLevelSettings`, or subset. Subsets are not projected at all (the alias
/// SNI carries no subset), and the proxy stays plain TCP passthrough.
#[test]
fn destination_rule_tls_is_never_applied_on_the_passthrough_leg() {
    for mode in [MtlsMode::Simple, MtlsMode::IstioMutual] {
        let mut dr = ew_rule(
            DEFAULT_NAMESPACE,
            "reviews",
            "reviews.default.svc.cluster.local",
            MeshTrafficPolicy {
                tls: Some(ew_tls_policy(mode)),
                ..MeshTrafficPolicy::default()
            },
        );
        dr.port_level_settings.insert(
            8080,
            MeshTrafficPolicy {
                max_connections: Some(9),
                tls: Some(ew_tls_policy(mode)),
                ..MeshTrafficPolicy::default()
            },
        );
        dr.subsets = vec![MeshSubset {
            name: "v1".to_string(),
            labels: HashMap::from([("version".to_string(), "v1".to_string())]),
            traffic_policy: Some(MeshTrafficPolicy {
                tls: Some(ew_tls_policy(mode)),
                ..MeshTrafficPolicy::default()
            }),
        }];
        let prepared = prepare_east_west_with_rules(vec![dr])
            .unwrap_or_else(|error| panic!("{mode:?}: east-west prepared: {error}"));
        let upstream = ew_upstream(&prepared, EW_REVIEWS_UPSTREAM);
        assert_no_rule_tls(upstream);
        assert!(upstream.subsets.is_none(), "{mode:?}: no subsets projected");
        assert_eq!(
            upstream
                .port_overrides
                .get(&8080)
                .and_then(|slot| slot.max_connections),
            Some(9),
            "{mode:?}: the port entry's non-TLS fields still apply"
        );
        let proxy = ew_proxy(&prepared, EW_REVIEWS_PROXY);
        assert_eq!(
            proxy.backend_scheme,
            Some(ferrum_edge::config::types::BackendScheme::Tcp)
        );
        assert!(proxy.passthrough);
    }
}

/// Each per-port passthrough upstream takes only its own Service port's
/// `portLevelSettings` entry.
#[test]
fn east_west_port_level_settings_stay_on_their_own_port() {
    let mut workload = workload_for(
        "reviews",
        DEFAULT_NAMESPACE,
        [("app", "reviews")],
        ["10.0.0.5"],
    );
    workload.ports = vec![
        WorkloadPort {
            port: 8080,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
        },
        WorkloadPort {
            port: 9090,
            protocol: AppProtocol::Tcp,
            name: Some("tcp".to_string()),
        },
    ];
    let mut service = service_for("reviews", DEFAULT_NAMESPACE, &[&workload]);
    service.ports = vec![
        ServicePort {
            port: 8080,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
            target_port: None,
        },
        ServicePort {
            port: 9090,
            protocol: AppProtocol::Tcp,
            name: Some("tcp".to_string()),
            target_port: None,
        },
    ];
    let mut dr = ew_rule(
        DEFAULT_NAMESPACE,
        "reviews",
        "reviews",
        MeshTrafficPolicy::default(),
    );
    dr.port_level_settings.insert(
        9090,
        MeshTrafficPolicy {
            max_connections: Some(5),
            load_balancer: Some(MeshLoadBalancer::Simple(MeshSimpleLb::Random)),
            ..MeshTrafficPolicy::default()
        },
    );
    let mut mesh = mesh_config_with(vec![workload], vec![service], Vec::new());
    mesh.destination_rules = vec![dr];
    let prepared = prepare_gateway_config_via_mesh_slice(
        gateway_config_with_mesh(Vec::new(), Vec::new(), mesh),
        &east_west_runtime(),
    )
    .expect("east-west prepared");

    let tcp = ew_upstream(&prepared, "__mesh-ew-upstream-default-reviews.p9090");
    assert_eq!(
        tcp.port_overrides
            .get(&9090)
            .and_then(|slot| slot.max_connections),
        Some(5)
    );
    assert_eq!(
        tcp.algorithm,
        LoadBalancerAlgorithm::Random,
        "the owning port's selection-time policy governs its one-port upstream"
    );
    let http = ew_upstream(&prepared, EW_REVIEWS_UPSTREAM);
    assert!(
        http.port_overrides
            .values()
            .all(|slot| slot.max_connections.is_none()),
        "the 9090 entry must not leak onto the 8080 upstream"
    );
    assert_eq!(http.algorithm, LoadBalancerAlgorithm::RoundRobin);
}

/// Issue #7770: re-applying a mesh config must not log a field-validation
/// warning for Ferrum-generated proxies. The generated plaintext (`http` /
/// `tcp` / `udp`) proxies set `backend_tls_verify_server_cert: false` on
/// purpose (with it on, building their reqwest client would load the backend
/// CA bundle for a backend that never speaks TLS), so every re-apply logged
/// `Config field validation: Proxy "__mesh-…": backend_tls_verify_server_cert
/// cannot be set to false …` once per generated proxy, naming a field the
/// operator cannot change. An operator proxy with the same setting still gets
/// the warning.
mod generated_proxy_field_validation {
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::fmt::MakeWriter;

    use ferrum_edge::_test_support::publish_prepared_mesh_config_for_test;
    use ferrum_edge::config::types::GatewayConfig;
    use ferrum_edge::config::{EnvConfig, OperatingMode};
    use ferrum_edge::dns::{DnsCache, DnsConfig};
    use ferrum_edge::modes::mesh::config::{AppProtocol, ServicePort};
    use ferrum_edge::modes::mesh::{
        MeshRuntimeConfig, MeshTopology, prepare_gateway_config_via_mesh_slice,
    };
    use ferrum_edge::proxy::{ConfigApplyOutcome, ProxyState};

    use super::super::mesh_test_support::{
        default_mesh_runtime, gateway_config_with_mesh, http_proxy, mesh_config_with,
        runtime_for_topology, service_for, workload_for,
    };

    const REVIEWS_SPIFFE: &str = "spiffe://cluster.local/ns/default/sa/reviews";
    const OPERATOR_PROXY_ID: &str = "operator-plain";
    const VERIFY_FINDING: &str = "backend_tls_verify_server_cert cannot be set to false";

    #[derive(Clone, Default)]
    struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

    impl CapturedLogs {
        fn contents(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap_or_default()
        }
    }

    impl Write for CapturedLogs {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for CapturedLogs {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    fn prepared(runtime: &MeshRuntimeConfig) -> GatewayConfig {
        let reviews = workload_for("reviews", "default", [("app", "reviews")], ["127.0.0.1"]);
        let mut service = service_for("reviews", "default", &[&reviews]);
        service.cluster_ips = vec!["10.96.0.10".to_string()];
        service.ports.push(ServicePort {
            port: 9090,
            protocol: AppProtocol::Tcp,
            name: Some("tcp".to_string()),
            target_port: None,
        });
        prepare_gateway_config_via_mesh_slice(
            gateway_config_with_mesh(
                Vec::new(),
                Vec::new(),
                mesh_config_with(vec![reviews], vec![service], Vec::new()),
            ),
            runtime,
        )
        .expect("mesh config prepares")
    }

    fn proxy_state(config: GatewayConfig, namespace: &str) -> ProxyState {
        let env_config = EnvConfig {
            mode: OperatingMode::Mesh,
            log_level: "error".to_string(),
            proxy_http_port: 0,
            proxy_https_port: 0,
            admin_http_port: 0,
            admin_https_port: 0,
            shutdown_drain_seconds: 0,
            max_connections: 0,
            namespace: namespace.to_string(),
            ..EnvConfig::default()
        };
        ProxyState::new(
            config,
            DnsCache::new(DnsConfig::default()),
            env_config,
            None,
            None,
        )
        .expect("mesh proxy state")
        .0
    }

    /// Re-apply `config` (plus one operator plaintext proxy with the flag off)
    /// through the trusted mesh path and check which proxies the re-apply warns
    /// about.
    fn reapply_and_capture(runtime: &MeshRuntimeConfig, mut config: GatewayConfig, label: &str) {
        let generated_plaintext_opt_outs = config
            .proxies
            .iter()
            .filter(|proxy| {
                proxy.id.starts_with("__mesh")
                    && !proxy.backend_tls_verify_server_cert
                    && !proxy.effective_scheme().is_tls_backend()
            })
            .count();
        assert!(
            generated_plaintext_opt_outs > 0,
            "{label}: fixture has no generated plaintext proxy with the flag off"
        );

        let state = proxy_state(config.clone(), &runtime.namespace);

        let mut operator = http_proxy(OPERATOR_PROXY_ID, "operator.example", 9999);
        operator.namespace = runtime.namespace.clone();
        operator.backend_tls_verify_server_cert = false;
        config.proxies.push(operator);

        let logs = CapturedLogs::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_target(false)
            .without_time()
            .with_writer(logs.clone())
            .finish();
        crate::diagnostic_test_interest::ensure_interest_floor();
        let outcome = {
            let _guard = tracing::subscriber::set_default(subscriber);
            publish_prepared_mesh_config_for_test(&state, config)
        };
        assert_eq!(outcome, ConfigApplyOutcome::Applied, "{label}: re-apply");

        let logs = logs.contents();
        let findings: Vec<&str> = logs
            .lines()
            .filter(|line| line.contains(VERIFY_FINDING))
            .collect();
        assert!(
            findings
                .iter()
                .any(|line| line.contains(&format!("{OPERATOR_PROXY_ID:?}"))),
            "{label}: the operator proxy keeps its warning; captured: {logs}"
        );
        let generated: Vec<&&str> = findings
            .iter()
            .filter(|line| line.contains("__mesh"))
            .collect();
        assert!(
            generated.is_empty(),
            "{label}: re-apply warned about generated proxies: {generated:?}"
        );
    }

    #[tokio::test]
    async fn sidecar_reapply_does_not_warn_about_generated_proxies() {
        // Client side: outbound routes to `reviews`.
        let client = default_mesh_runtime();
        let config = prepared(&client);
        assert!(
            config
                .proxies
                .iter()
                .any(|proxy| proxy.id.starts_with("__mesh-outbound-")),
            "client materializes outbound routes"
        );
        reapply_and_capture(&client, config, "sidecar client");

        // Server side: the local service's inbound loopback routes.
        let mut server = default_mesh_runtime();
        server.workload_spiffe_id = Some(REVIEWS_SPIFFE.to_string());
        let config = prepared(&server);
        assert!(
            config
                .proxies
                .iter()
                .any(|proxy| proxy.id.starts_with("__mesh-inbound-")),
            "server materializes inbound routes"
        );
        reapply_and_capture(&server, config, "sidecar server");
    }

    #[tokio::test]
    async fn east_west_reapply_does_not_warn_about_generated_proxies() {
        let runtime = runtime_for_topology(MeshTopology::EastWestGateway);
        let config = prepared(&runtime);
        reapply_and_capture(&runtime, config, "east-west gateway");
    }

    #[test]
    fn the_generated_exemption_covers_only_the_selected_proxies() {
        let config = prepared(&default_mesh_runtime());
        let unrestricted = ferrum_edge::config::BackendEgressPolicy::unrestricted();

        // The plain validator still reports the generated opt-outs ...
        let all = config.validate_all_fields(30).err().unwrap_or_default();
        assert!(
            all.iter()
                .any(|e| e.contains("__mesh") && e.contains(VERIFY_FINDING)),
            "the unexempted validator reports generated opt-outs: {all:?}"
        );
        // ... and so does the exempting one when nothing is selected.
        let none = config
            .validate_all_fields_with_ip_policy_for_generated(30, &unrestricted, &|_| false)
            .err()
            .unwrap_or_default();
        assert_eq!(all, none);

        let exempted = config
            .validate_all_fields_with_ip_policy_for_generated(30, &unrestricted, &|proxy| {
                proxy.id.starts_with("__mesh")
            })
            .err()
            .unwrap_or_default();
        assert!(
            !exempted.iter().any(|e| e.contains(VERIFY_FINDING)),
            "selected proxies are exempt: {exempted:?}"
        );
    }
}
