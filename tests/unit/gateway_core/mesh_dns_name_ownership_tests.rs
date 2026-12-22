//! Which ServiceEntry the mesh DNS proxy answers a name from.
//!
//! A Service's name is answered only from the Service's own namespace (or by
//! the mesh root namespace), so another namespace's ServiceEntry leaves the
//! cluster's answer alone. An external host several namespaces declare is
//! answered from one of them. These tests translate Kubernetes objects, build
//! the slice of a workload's namespace, and ask a running proxy.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects,
};
use ferrum_edge::identity::spiffe::{SpiffeId, TrustDomain};
use ferrum_edge::k8s_controller::istio_status::plan_istio_status_updates;
use ferrum_edge::modes::mesh::config::{
    AppProtocol, MeshService, ServicePort, Workload, WorkloadPort, WorkloadRef, WorkloadSelector,
};
use ferrum_edge::modes::mesh::dns_proxy::{MeshDnsBoundSockets, MeshDnsProxy};
use ferrum_edge::modes::mesh::slice::{MeshSlice, MeshSliceRequest};
use serde_json::{Value, json};
use tokio::net::UdpSocket;
use tokio::sync::watch;

const CLIENT_NAMESPACE: &str = "frontend";
const ROOT_NAMESPACE: &str = "istio-system";
/// What the cluster's own resolver answers for every name.
const CLUSTER_ANSWER: Ipv4Addr = Ipv4Addr::new(10, 96, 0, 20);
const ENTRY_ANSWER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);

// ── A running mesh DNS proxy in front of a stub cluster resolver ─────────

struct MeshDns {
    proxy: Arc<MeshDnsProxy>,
    client: UdpSocket,
    _shutdown: watch::Sender<bool>,
}

impl MeshDns {
    async fn start() -> Self {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("stub resolver");
        let upstream_addr = upstream.local_addr().expect("stub resolver address");
        tokio::spawn(serve_cluster_dns(upstream));

        let (proxy, sockets, addr) = bind_proxy(upstream_addr).await;
        let (shutdown, shutdown_rx) = watch::channel(false);
        tokio::spawn(proxy.clone().run_bound(sockets, shutdown_rx));

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client socket");
        client.connect(addr).await.expect("connect to the proxy");
        Self {
            proxy,
            client,
            _shutdown: shutdown,
        }
    }

    /// Serve `namespace`'s view of `config`.
    fn serve(&self, config: &GatewayConfig, namespace: &str) {
        self.proxy
            .update_from_slice(&MeshSlice::from_gateway_config(
                config,
                MeshSliceRequest {
                    node_id: format!("{namespace}-sidecar"),
                    namespace: namespace.to_string(),
                    ..MeshSliceRequest::default()
                },
            ));
    }

    /// The A records for `name`, sorted.
    async fn ask(&self, name: &str) -> Vec<Ipv4Addr> {
        let mut query = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            query.push(u8::try_from(label.len()).expect("DNS label"));
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        self.client.send(&query).await.expect("send query");

        let mut response = [0_u8; 512];
        let len = tokio::time::timeout(Duration::from_secs(10), self.client.recv(&mut response))
            .await
            .unwrap_or_else(|_| panic!("no answer for {name}"))
            .expect("receive answer");
        let answers = usize::from(u16::from_be_bytes([response[6], response[7]]));
        // Each answer is a name pointer, ten fixed bytes and the address.
        let mut addresses: Vec<Ipv4Addr> = response[query.len()..len]
            .as_chunks::<16>()
            .0
            .iter()
            .take(answers)
            .map(|record| Ipv4Addr::new(record[12], record[13], record[14], record[15]))
            .collect();
        addresses.sort();
        addresses
    }
}

/// Bind the proxy to a free loopback port, for UDP and TCP alike.
async fn bind_proxy(upstream: SocketAddr) -> (Arc<MeshDnsProxy>, MeshDnsBoundSockets, SocketAddr) {
    for _ in 0..50 {
        let addr = {
            let probe = UdpSocket::bind("127.0.0.1:0").await.expect("probe socket");
            probe.local_addr().expect("probe address")
        };
        let proxy = Arc::new(MeshDnsProxy::new(
            addr,
            upstream,
            30,
            16,
            64,
            "cluster.local".to_string(),
            0,
        ));
        if let Ok(sockets) = proxy.bind().await {
            return (proxy, sockets, addr);
        }
    }
    panic!("no free loopback port for the mesh DNS proxy");
}

/// Answers every A query with [`CLUSTER_ANSWER`].
async fn serve_cluster_dns(socket: UdpSocket) {
    let mut query = [0_u8; 512];
    while let Ok((len, client)) = socket.recv_from(&mut query).await {
        let mut response = query[..2].to_vec();
        response.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        response.extend_from_slice(&query[12..len]);
        response.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
        response.extend_from_slice(&CLUSTER_ANSWER.octets());
        let _ = socket.send_to(&response, client).await;
    }
}

// ── Kubernetes objects ───────────────────────────────────────────────────

fn options() -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        "default".to_string(),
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
            uid: format!("uid-{kind}-{namespace}-{name}"),
            namespace: namespace.to_string(),
            generation: Some(1),
            creation_timestamp: Some("2026-03-01T00:00:00Z".to_string()),
            ..K8sMetadata::default()
        },
        spec,
        status: Value::Object(serde_json::Map::new()),
    }
}

fn payments_service() -> K8sObject {
    object(
        "v1",
        "Service",
        "bank",
        "payments",
        json!({"ports": [{"name": "http", "port": 80, "protocol": "TCP"}]}),
    )
}

fn service_entry(namespace: &str, name: &str, hosts: &[&str], address: Ipv4Addr) -> K8sObject {
    object(
        "networking.istio.io/v1",
        "ServiceEntry",
        namespace,
        name,
        json!({
            "hosts": hosts,
            "location": "MESH_EXTERNAL",
            "resolution": "STATIC",
            "ports": [{"number": 80, "name": "http", "protocol": "HTTP"}],
            "endpoints": [{"address": address.to_string()}]
        }),
    )
}

fn translate(objects: &[K8sObject]) -> GatewayConfig {
    translate_k8s_objects(objects, options())
        .expect("every object is accepted")
        .config
}

// ── Names in the cluster domain ──────────────────────────────────────────

/// A ServiceEntry host, and a name it covers.
const OTHER_NAMESPACE_NAMES: [(&str, &str); 11] = [
    (
        "payments.bank.svc.cluster.local",
        "payments.bank.svc.cluster.local",
    ),
    (
        "Payments.Bank.SVC.cluster.local",
        "payments.bank.svc.cluster.local",
    ),
    ("payments.bank.svc", "payments.bank.svc"),
    ("payments.bank", "payments.bank"),
    (
        "payments-0.payments.bank.svc.cluster.local",
        "payments-0.payments.bank.svc.cluster.local",
    ),
    (
        "10-1-0-20.bank.pod.cluster.local",
        "10-1-0-20.bank.pod.cluster.local",
    ),
    (
        "payments.bank.svc.clusterset.local",
        "payments.bank.svc.clusterset.local",
    ),
    (
        "*.bank.svc.cluster.local",
        "payments.bank.svc.cluster.local",
    ),
    ("*.bank", "payments.bank"),
    ("*.svc.cluster.local", "bank.svc.cluster.local"),
    (
        "api.example.com.cluster.local",
        "api.example.com.cluster.local",
    ),
];

#[tokio::test]
async fn another_namespaces_service_entry_does_not_answer_a_cluster_name() {
    let dns = MeshDns::start().await;
    for (host, name) in OTHER_NAMESPACE_NAMES {
        let config = translate(&[
            payments_service(),
            service_entry("apps", "api", &[host, "api.example.com"], ENTRY_ANSWER),
        ]);
        dns.serve(&config, CLIENT_NAMESPACE);
        assert_eq!(
            dns.ask(name).await,
            vec![CLUSTER_ANSWER],
            "{host} must leave {name} to the cluster resolver"
        );
        assert_eq!(
            dns.ask("api.example.com").await,
            vec![ENTRY_ANSWER],
            "{host}: the entry's external host is still answered"
        );
    }
}

#[tokio::test]
async fn the_owning_and_the_root_namespace_answer_a_cluster_name() {
    let dns = MeshDns::start().await;
    for namespace in ["bank", ROOT_NAMESPACE] {
        for host in [
            "payments.bank.svc.cluster.local",
            "payments.bank.svc",
            "payments.bank",
            "*.bank.svc.cluster.local",
        ] {
            let config = translate(&[
                payments_service(),
                service_entry(namespace, "api", &[host], ENTRY_ANSWER),
            ]);
            dns.serve(&config, CLIENT_NAMESPACE);
            let name = host.replace('*', "payments");
            assert_eq!(
                dns.ask(&name).await,
                vec![ENTRY_ANSWER],
                "{host} declared in {namespace}"
            );
        }
    }
}

#[tokio::test]
async fn a_service_in_the_slice_answers_with_its_own_addresses_only() {
    let dns = MeshDns::start().await;
    let workload_address = Ipv4Addr::new(10, 1, 0, 30);
    let identity = SpiffeId::new("spiffe://cluster.local/ns/frontend/sa/web").expect("identity");
    for namespace in ["apps", ROOT_NAMESPACE] {
        let mut config = translate(&[service_entry(
            namespace,
            "api",
            &["web.frontend.svc.cluster.local", "web.frontend"],
            ENTRY_ANSWER,
        )]);
        let mesh = config.mesh.as_deref_mut().expect("mesh is published");
        mesh.workloads.push(Workload {
            spiffe_id: identity.clone(),
            selector: WorkloadSelector::default(),
            service_name: "web".to_string(),
            service_namespace: None,
            addresses: vec![workload_address.to_string()],
            ports: vec![WorkloadPort {
                port: 8080,
                protocol: AppProtocol::Http,
                name: Some("http".to_string()),
            }],
            trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
            namespace: CLIENT_NAMESPACE.to_string(),
            network: None,
            cluster: None,
            weight: None,
            locality: None,
            service_account: None,
            pod_uid: None,
            node_waypoint: None,
            remote_provenance: false,
            mesh_transport: None,
        });
        mesh.services.push(MeshService {
            cluster_ips: Vec::new(),
            name: "web".to_string(),
            namespace: CLIENT_NAMESPACE.to_string(),
            ports: vec![ServicePort {
                port: 80,
                protocol: AppProtocol::Http,
                name: Some("http".to_string()),
                target_port: None,
            }],
            workloads: vec![WorkloadRef {
                spiffe_id: identity.clone(),
            }],
            protocol_overrides: HashMap::new(),
            uid: None,
            allow_path_parameters: false,
        });
        dns.serve(&config, CLIENT_NAMESPACE);
        for name in ["web.frontend.svc.cluster.local", "web.frontend"] {
            assert_eq!(
                dns.ask(name).await,
                vec![workload_address],
                "{name} with a ServiceEntry in {namespace}"
            );
        }
    }
}

/// `*.internal` may be an external zone, but it covers the Services of a
/// namespace called `internal` too.
#[tokio::test]
async fn a_single_label_wildcard_answers_its_own_namespace_only() {
    let dns = MeshDns::start().await;
    let config = translate(&[service_entry("apps", "api", &["*.internal"], ENTRY_ANSWER)]);
    dns.serve(&config, "apps");
    assert_eq!(dns.ask("db.internal").await, vec![ENTRY_ANSWER]);
    dns.serve(&config, CLIENT_NAMESPACE);
    assert_eq!(dns.ask("db.internal").await, vec![CLUSTER_ANSWER]);
}

// ── External hosts ───────────────────────────────────────────────────────

#[tokio::test]
async fn one_namespace_answers_an_external_host() {
    let dns = MeshDns::start().await;
    let owner_address = Ipv4Addr::new(192, 0, 2, 10);
    let second_owner_address = Ipv4Addr::new(192, 0, 2, 11);
    for host in ["pay.example.com", "*.example.com"] {
        for other in ["apps", "zz-apps"] {
            let entry = |namespace: &str, name: &str, address: Ipv4Addr, created: &str| {
                let mut entry = service_entry(namespace, name, &[host], address);
                entry.metadata.creation_timestamp = Some(created.to_string());
                entry
            };
            let objects = [
                entry(other, "api", ENTRY_ANSWER, "2026-06-01T00:00:00Z"),
                entry("payments", "api", owner_address, "2026-01-01T00:00:00Z"),
                entry(
                    "payments",
                    "api-2",
                    second_owner_address,
                    "2026-07-01T00:00:00Z",
                ),
            ];
            let config = translate(&objects);
            dns.serve(&config, CLIENT_NAMESPACE);
            assert_eq!(
                dns.ask("pay.example.com").await,
                vec![owner_address, second_owner_address],
                "{host}: the oldest entry's namespace answers, not {other}"
            );
            dns.serve(&config, other);
            assert_eq!(
                dns.ask("pay.example.com").await,
                vec![ENTRY_ANSWER],
                "{host}: {other} keeps its own entry for its own workloads"
            );
        }
    }
}

// ── Translation and status ───────────────────────────────────────────────

fn hosts_of(config: &GatewayConfig, namespace: &str) -> Vec<String> {
    config
        .mesh
        .as_deref()
        .expect("mesh is published")
        .service_entries
        .iter()
        .find(|entry| entry.namespace == namespace)
        .expect("translated ServiceEntry")
        .hosts
        .clone()
}

/// `payments.bank` is a Service because it exists; `example.com` is not one.
#[test]
fn a_two_label_service_name_is_written_out_in_full() {
    let hosts = [
        "payments.bank",
        "payments.bank.svc.cluster.local",
        "example.com",
        "orders.bank",
    ];
    let config = translate(&[
        payments_service(),
        service_entry("apps", "api", &hosts, ENTRY_ANSWER),
        service_entry("bank", "api", &hosts, ENTRY_ANSWER),
        service_entry(ROOT_NAMESPACE, "api", &hosts, ENTRY_ANSWER),
    ]);
    assert_eq!(
        hosts_of(&config, "apps"),
        vec![
            "payments.bank.svc.cluster.local",
            "example.com",
            "orders.bank"
        ]
    );
    for namespace in ["bank", ROOT_NAMESPACE] {
        assert_eq!(hosts_of(&config, namespace), hosts.to_vec());
    }
}

#[test]
fn a_service_entry_reports_the_hosts_mesh_dns_does_not_answer() {
    let deferred_fields = |namespace: &str, hosts: &[&str]| {
        let updates = plan_istio_status_updates(
            &[
                payments_service(),
                service_entry(namespace, "api", hosts, ENTRY_ANSWER),
            ],
            options(),
        );
        let update = updates
            .iter()
            .find(|update| update.namespace == namespace)
            .expect("ServiceEntry status");
        let detail = update.ferrum_detail.as_ref().expect("translation detail");
        detail["translation"]["deferred_fields"]
            .as_array()
            .expect("deferred fields")
            .iter()
            .map(|field| field.as_str().unwrap_or_default().to_string())
            .collect::<Vec<_>>()
    };

    for host in ["payments.bank.svc.cluster.local", "payments.bank"] {
        let reported = deferred_fields("apps", &["api.example.com", host]);
        assert!(
            reported
                .iter()
                .any(|field| field.contains("not answered by the mesh DNS proxy")),
            "{host}: {reported:?}"
        );
        for namespace in ["bank", ROOT_NAMESPACE] {
            assert!(
                deferred_fields(namespace, &["api.example.com", host]).is_empty(),
                "{host} in {namespace}"
            );
        }
    }
    let reported = deferred_fields("apps", &["*.bank"]);
    assert!(
        reported
            .iter()
            .any(|field| field.contains("only for workloads in this ServiceEntry's namespace")),
        "{reported:?}"
    );
}
