//! Concurrent ADS streams of one node keep their own wire contract
//! (issue #8088).
//!
//! An old and a new data plane can hold ADS streams under one
//! `(namespace, principal, Node.id)` at the same time: a rollout, a reconnect
//! that overlaps its predecessor, or SotW beside Delta. Every case here opens
//! two live streams of one node that declare different `Node.metadata` and
//! pushes config: what one stream declares must not change what the other is
//! served, whichever of them connected first or ends first.

use crate::scaffolding::port_registry::TestSocket;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use prost::Message;
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, Server};

use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::grpc::cp_server::DEFAULT_CP_DP_JWT_ISSUER;
use ferrum_edge::grpc::dp_client;
use ferrum_edge::grpc::proto::ConfigUpdate;
use ferrum_edge::identity::spiffe::{SpiffeId, TrustDomain};
use ferrum_edge::modes::mesh::config::{
    AppProtocol, MeshConfig, MeshService, MeshSidecar, MeshSidecarEgress, MeshWaypointBinding,
    MeshWaypointServiceRef, ServicePort, Workload, WorkloadPort, WorkloadRef, WorkloadSelector,
};
use ferrum_edge::time_compat::UtcTimestamp;
use ferrum_edge::xds::carrier::{
    MeshSliceCarrier, XdsNodeScoping, encode_node_metadata_with_scoping,
};
use ferrum_edge::xds::proto::aggregated_discovery_service_client::AggregatedDiscoveryServiceClient;
use ferrum_edge::xds::proto::{
    Any, Cluster, DeltaDiscoveryRequest, DeltaDiscoveryResponse, DiscoveryRequest,
    DiscoveryResponse, Node, TypedExtensionConfig,
};
use ferrum_edge::xds::{
    CDS_TYPE_URL, ECDS_TYPE_URL, LDS_TYPE_URL, XdsAdmissionController, XdsAdsServer,
};

const JWT_SECRET: &str = "xds-per-stream-capabilities-secret-000";
/// Shared by every stream: the `Node.id` and the JWT subject.
const NODE_ID: &str = "shared-node";
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);

// ── Control plane and streams ──────────────────────────────────────────────

struct ControlPlane {
    url: String,
    config: Arc<ArcSwap<GatewayConfig>>,
    updates: broadcast::Sender<ConfigUpdate>,
    admission: XdsAdmissionController,
}

impl ControlPlane {
    async fn start(namespace: &str, config: GatewayConfig) -> Self {
        let config = Arc::new(ArcSwap::from_pointee(config));
        let (updates, _) = broadcast::channel(16);
        let server = XdsAdsServer::with_sidecar_enforcement(
            Arc::clone(&config),
            updates.clone(),
            JWT_SECRET.to_string(),
            DEFAULT_CP_DP_JWT_ISSUER.to_string(),
            namespace.to_string(),
            32,
            true,
        );
        let admission = server.admission();
        let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
            .await
            .expect("bind ADS listener");
        let url = format!("http://{}", listener.local_addr().expect("ADS address"));
        tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(server.into_service())
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });
        Self {
            url,
            config,
            updates,
            admission,
        }
    }

    async fn client(&self) -> AggregatedDiscoveryServiceClient<Channel> {
        let channel = Channel::from_shared(self.url.clone())
            .expect("ADS url")
            .connect()
            .await
            .expect("connect to the ADS server");
        AggregatedDiscoveryServiceClient::new(channel)
    }

    fn push(&self, config: GatewayConfig) {
        let update = ConfigUpdate {
            config_json: serde_json::to_string(&config).expect("config serializes"),
            version: config.loaded_at.to_rfc3339(),
            ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
            ..ConfigUpdate::default()
        };
        self.config.store(Arc::new(config));
        self.updates
            .send(update)
            .expect("an ADS stream is subscribed to updates");
    }

    async fn wait_for_streams(&self, expected: usize) {
        let settled = tokio::time::timeout(RESPONSE_TIMEOUT, async {
            while self.admission.active_streams() != expected {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            settled.is_ok(),
            "active streams settled at {} instead of {expected}",
            self.admission.active_streams()
        );
    }
}

trait AdsResponse {
    fn type_url(&self) -> &str;
    fn payloads(&self) -> Vec<&Any>;
}

impl AdsResponse for DiscoveryResponse {
    fn type_url(&self) -> &str {
        &self.type_url
    }

    fn payloads(&self) -> Vec<&Any> {
        self.resources.iter().collect()
    }
}

impl AdsResponse for DeltaDiscoveryResponse {
    fn type_url(&self) -> &str {
        &self.type_url
    }

    fn payloads(&self) -> Vec<&Any> {
        self.resources
            .iter()
            .filter_map(|resource| resource.resource.as_ref())
            .collect()
    }
}

struct AdsStream<Req, Resp> {
    requests: mpsc::Sender<Req>,
    responses: tonic::Streaming<Resp>,
    /// Received while waiting for another type; the server does not order the
    /// types of one push.
    unclaimed: Vec<Resp>,
}

type SotwStream = AdsStream<DiscoveryRequest, DiscoveryResponse>;
type DeltaStream = AdsStream<DeltaDiscoveryRequest, DeltaDiscoveryResponse>;

impl<Req, Resp: AdsResponse> AdsStream<Req, Resp> {
    async fn next(&mut self, type_url: &str) -> Resp {
        if let Some(index) = self
            .unclaimed
            .iter()
            .position(|response| response.type_url() == type_url)
        {
            return self.unclaimed.remove(index);
        }
        loop {
            let response = tokio::time::timeout(RESPONSE_TIMEOUT, self.responses.message())
                .await
                .unwrap_or_else(|_| panic!("no {type_url} response arrived"))
                .expect("the ADS stream reports no error")
                .expect("the ADS stream stays open");
            if response.type_url() == type_url {
                return response;
            }
            self.unclaimed.push(response);
        }
    }

    async fn send(&self, request: Req) {
        assert!(
            self.requests.send(request).await.is_ok(),
            "the ADS request stream stays open"
        );
    }
}

impl SotwStream {
    /// Open a stream whose first request declares `metadata` and subscribes to
    /// `type_url`.
    async fn open(control_plane: &ControlPlane, metadata: &[u8], type_url: &str) -> Self {
        let (requests, receiver) = mpsc::channel(8);
        let first = DiscoveryRequest {
            node: Some(node(metadata)),
            type_url: type_url.to_string(),
            ..DiscoveryRequest::default()
        };
        assert!(requests.send(first).await.is_ok());
        let responses = control_plane
            .client()
            .await
            .stream_aggregated_resources(authorized(receiver))
            .await
            .expect("SotW stream admitted")
            .into_inner();
        Self {
            requests,
            responses,
            unclaimed: Vec::new(),
        }
    }

    /// ACK the way the data plane does: without `node`.
    async fn ack(&self, response: &DiscoveryResponse) {
        self.send(DiscoveryRequest {
            version_info: response.version_info.clone(),
            type_url: response.type_url.clone(),
            response_nonce: response.nonce.clone(),
            ..DiscoveryRequest::default()
        })
        .await;
    }
}

impl DeltaStream {
    /// Open a stream whose first request declares `metadata` and subscribes to
    /// `type_url`.
    async fn open(control_plane: &ControlPlane, metadata: &[u8], type_url: &str) -> Self {
        let (requests, receiver) = mpsc::channel(8);
        let first = DeltaDiscoveryRequest {
            node: Some(node(metadata)),
            type_url: type_url.to_string(),
            ..DeltaDiscoveryRequest::default()
        };
        assert!(requests.send(first).await.is_ok());
        let responses = control_plane
            .client()
            .await
            .delta_aggregated_resources(authorized(receiver))
            .await
            .expect("Delta stream admitted")
            .into_inner();
        Self {
            requests,
            responses,
            unclaimed: Vec::new(),
        }
    }

    async fn subscribe(&self, type_url: &str) {
        self.send(DeltaDiscoveryRequest {
            type_url: type_url.to_string(),
            ..DeltaDiscoveryRequest::default()
        })
        .await;
    }

    async fn ack(&self, response: &DeltaDiscoveryResponse) {
        self.send(DeltaDiscoveryRequest {
            type_url: response.type_url.clone(),
            response_nonce: response.nonce.clone(),
            ..DeltaDiscoveryRequest::default()
        })
        .await;
    }
}

fn node(metadata: &[u8]) -> Node {
    Node {
        id: NODE_ID.to_string(),
        cluster: "cluster".to_string(),
        metadata: metadata.to_vec(),
    }
}

fn authorized<T>(receiver: mpsc::Receiver<T>) -> tonic::Request<ReceiverStream<T>> {
    let token = dp_client::generate_dp_jwt(JWT_SECRET, NODE_ID).expect("mint a data plane JWT");
    let mut request = tonic::Request::new(ReceiverStream::new(receiver));
    request.metadata_mut().insert(
        "authorization",
        MetadataValue::try_from(format!("Bearer {token}")).expect("bearer header"),
    );
    request
}

/// Addresses in the slice's `workloads` carrier.
fn workload_addresses(response: &impl AdsResponse) -> Vec<String> {
    let mut addresses = Vec::new();
    for payload in response.payloads() {
        let extension =
            TypedExtensionConfig::decode(payload.value.as_slice()).expect("ECDS payload decodes");
        let config = extension.typed_config.expect("ECDS resource has a config");
        if let Some(MeshSliceCarrier::Workloads(workloads)) =
            MeshSliceCarrier::decode(&config.type_url, &config.value).expect("carrier decodes")
        {
            addresses.extend(
                workloads
                    .into_iter()
                    .flat_map(|workload| workload.addresses),
            );
        }
    }
    addresses.sort();
    addresses
}

fn cluster_names(response: &impl AdsResponse) -> Vec<String> {
    let mut names: Vec<String> = response
        .payloads()
        .into_iter()
        .map(|payload| {
            Cluster::decode(payload.value.as_slice())
                .expect("CDS payload decodes")
                .name
        })
        .collect();
    names.sort();
    names
}

// ── Configuration, one generation per push ─────────────────────────────────

fn gateway_config(generation: u8, mesh: MeshConfig) -> GatewayConfig {
    GatewayConfig {
        mesh: Some(Box::new(mesh)),
        loaded_at: format!("2026-12-21T12:00:{generation:02}Z")
            .parse::<UtcTimestamp>()
            .expect("timestamp"),
        ..GatewayConfig::default()
    }
}

fn spiffe_id(namespace: &str, name: &str) -> String {
    format!("spiffe://cluster.local/ns/{namespace}/sa/{name}")
}

fn workload(namespace: &str, name: &str, address: &str) -> Workload {
    Workload {
        spiffe_id: SpiffeId::new(spiffe_id(namespace, name)).expect("spiffe id"),
        selector: WorkloadSelector {
            labels: HashMap::from([("app".to_string(), name.to_string())]),
            namespace: Some(namespace.to_string()),
        },
        service_name: name.to_string(),
        service_namespace: None,
        addresses: vec![address.to_string()],
        ports: vec![WorkloadPort {
            port: 8080,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
        }],
        trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
        namespace: namespace.to_string(),
        network: None,
        cluster: None,
        weight: None,
        locality: None,
        service_account: None,
        pod_uid: None,
        node_waypoint: None,
        remote_provenance: false,
        mesh_transport: None,
    }
}

fn service(namespace: &str, name: &str, backers: &[&Workload]) -> MeshService {
    MeshService {
        name: name.to_string(),
        namespace: namespace.to_string(),
        ports: vec![ServicePort {
            port: 80,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
            target_port: None,
        }],
        workloads: backers
            .iter()
            .map(|backer| WorkloadRef {
                spiffe_id: backer.spiffe_id.clone(),
            })
            .collect(),
        protocol_overrides: HashMap::new(),
        cluster_ips: Vec::new(),
        uid: None,
        allow_path_parameters: false,
    }
}

/// A `default`-namespace Sidecar: for the workloads labelled `app`, or the
/// namespace default.
fn sidecar(name: &str, app: Option<&str>, hosts: Vec<String>) -> MeshSidecar {
    MeshSidecar {
        name: name.to_string(),
        namespace: "default".to_string(),
        workload_selector: app.map(|app| WorkloadSelector {
            labels: HashMap::from([("app".to_string(), app.to_string())]),
            namespace: None,
        }),
        egress_inherits_defaults: false,
        egress: vec![MeshSidecarEgress { hosts, port: None }],
        ingress_declared: false,
        ingress: Vec::new(),
        outbound_traffic_policy: None,
    }
}

/// `client-N` in `default` and `server-N` in `backend`, up to `generation` of
/// each. The Sidecar admits both namespaces, so whether the `backend` workloads
/// are served depends only on `egress_admitted_workload_import`.
fn egress_config(generation: u8) -> GatewayConfig {
    let mut mesh = MeshConfig {
        sidecars: vec![sidecar("default", None, vec!["*/*".to_string()])],
        ..MeshConfig::default()
    };
    for index in 1..=generation {
        for (namespace, name, address) in [
            (
                "default",
                format!("client-{index}"),
                format!("10.1.0.{index}"),
            ),
            (
                "backend",
                format!("server-{index}"),
                format!("10.2.0.{index}"),
            ),
        ] {
            let workload = workload(namespace, &name, &address);
            mesh.services.push(service(namespace, &name, &[&workload]));
            mesh.workloads.push(workload);
        }
    }
    gateway_config(generation, mesh)
}

/// What a data plane that does (`imports`) or does not know
/// `egress_admitted_workload_import` sends.
fn egress_metadata(imports: bool) -> Vec<u8> {
    encode_node_metadata_with_scoping(
        Some(&spiffe_id("default", "client-1")),
        None,
        XdsNodeScoping {
            egress_admitted_workload_import: imports,
            ..XdsNodeScoping::default()
        },
    )
}

/// The [`workload_addresses`] of [`egress_config`] such a data plane must get.
fn egress_addresses(imports: bool, generation: u8) -> Vec<String> {
    let mut addresses: Vec<String> = (1..=generation)
        .map(|index| format!("10.1.0.{index}"))
        .collect();
    if imports {
        addresses.extend((1..=generation).map(|index| format!("10.2.0.{index}")));
    }
    addresses
}

// ── SotW ───────────────────────────────────────────────────────────────────

/// What one stream declares, and what it must be served at each generation.
struct Contract<'a> {
    metadata: Vec<u8>,
    expected: &'a dyn Fn(u8) -> Vec<String>,
}

/// Two SotW streams of one node, in both connection orders: the initial sync, a
/// push while both are open, and a push after the first one ended.
async fn assert_sotw_streams_keep_their_contracts(
    namespace: &str,
    config: fn(u8) -> GatewayConfig,
    type_url: &str,
    served: fn(&DiscoveryResponse) -> Vec<String>,
    contracts: [Contract<'_>; 2],
) {
    for order in [[0, 1], [1, 0]] {
        let [first_contract, second_contract] = order.map(|index| &contracts[index]);
        let control_plane = ControlPlane::start(namespace, config(1)).await;

        let mut first = SotwStream::open(&control_plane, &first_contract.metadata, type_url).await;
        let first_initial = first.next(type_url).await;
        assert_eq!(
            served(&first_initial),
            (first_contract.expected)(1),
            "order {order:?}: first stream, initial sync"
        );
        let mut second =
            SotwStream::open(&control_plane, &second_contract.metadata, type_url).await;
        let second_initial = second.next(type_url).await;
        assert_eq!(
            served(&second_initial),
            (second_contract.expected)(1),
            "order {order:?}: second stream, initial sync"
        );
        assert_eq!(control_plane.admission.active_streams(), 2);
        assert_eq!(
            control_plane.admission.active_nodes(),
            1,
            "both streams belong to one node"
        );
        first.ack(&first_initial).await;
        second.ack(&second_initial).await;

        control_plane.push(config(2));
        assert_eq!(
            served(&first.next(type_url).await),
            (first_contract.expected)(2),
            "order {order:?}: first stream, push while both are open"
        );
        assert_eq!(
            served(&second.next(type_url).await),
            (second_contract.expected)(2),
            "order {order:?}: second stream, push while both are open"
        );

        drop(first);
        control_plane.wait_for_streams(1).await;
        control_plane.push(config(3));
        assert_eq!(
            served(&second.next(type_url).await),
            (second_contract.expected)(3),
            "order {order:?}: second stream, push after the first one ended"
        );

        drop(second);
        control_plane.wait_for_streams(0).await;
        assert_eq!(control_plane.admission.active_nodes(), 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sotw_streams_of_one_node_keep_their_own_capabilities() {
    assert_sotw_streams_keep_their_contracts(
        "default",
        egress_config,
        ECDS_TYPE_URL,
        workload_addresses,
        [
            Contract {
                metadata: egress_metadata(false),
                expected: &|generation| egress_addresses(false, generation),
            },
            Contract {
                metadata: egress_metadata(true),
                expected: &|generation| egress_addresses(true, generation),
            },
        ],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sotw_streams_of_one_node_keep_their_own_waypoint_name() {
    fn config(generation: u8) -> GatewayConfig {
        let mut mesh = MeshConfig::default();
        for waypoint in ["a", "b"] {
            let namespace = format!("tenant-{waypoint}");
            let services: Vec<MeshService> = (1..=generation)
                .map(|index| service(&namespace, &format!("svc-{index}"), &[]))
                .collect();
            mesh.waypoint_bindings.push(MeshWaypointBinding {
                name: format!("waypoint-{waypoint}"),
                namespace: "infra".to_string(),
                waypoint_for: "service".to_string(),
                gateway_class_name: None,
                services: services
                    .iter()
                    .map(|service| MeshWaypointServiceRef {
                        namespace: service.namespace.clone(),
                        name: service.name.clone(),
                    })
                    .collect(),
            });
            mesh.services.extend(services);
        }
        gateway_config(generation, mesh)
    }
    fn metadata(waypoint: &str) -> Vec<u8> {
        encode_node_metadata_with_scoping(None, Some(waypoint), XdsNodeScoping::default())
    }
    fn clusters(namespace: &str, generation: u8) -> Vec<String> {
        (1..=generation)
            .map(|index| format!("cluster/{namespace}/svc-{index}/80"))
            .collect()
    }

    assert_sotw_streams_keep_their_contracts(
        "infra",
        config,
        CDS_TYPE_URL,
        cluster_names,
        [
            Contract {
                metadata: metadata("waypoint-a"),
                expected: &|generation| clusters("tenant-a", generation),
            },
            Contract {
                metadata: metadata("waypoint-b"),
                expected: &|generation| clusters("tenant-b", generation),
            },
        ],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sotw_streams_of_one_node_keep_their_own_workload_identity() {
    /// Each workload's own Sidecar admits only its own Services.
    fn config(generation: u8) -> GatewayConfig {
        let mut mesh = MeshConfig::default();
        for (app, address) in [("alpha", "10.1.0.1"), ("beta", "10.1.0.2")] {
            let names: Vec<String> = (1..=generation)
                .map(|index| format!("{app}-{index}"))
                .collect();
            mesh.workloads.push(workload("default", app, address));
            mesh.services
                .extend(names.iter().map(|name| service("default", name, &[])));
            mesh.sidecars.push(sidecar(
                app,
                Some(app),
                names.iter().map(|name| format!("./{name}")).collect(),
            ));
        }
        gateway_config(generation, mesh)
    }
    fn metadata(app: &str) -> Vec<u8> {
        encode_node_metadata_with_scoping(
            Some(&spiffe_id("default", app)),
            None,
            XdsNodeScoping::default(),
        )
    }
    fn clusters(app: &str, generation: u8) -> Vec<String> {
        (1..=generation)
            .map(|index| format!("cluster/default/{app}-{index}/80"))
            .collect()
    }

    assert_sotw_streams_keep_their_contracts(
        "default",
        config,
        CDS_TYPE_URL,
        cluster_names,
        [
            Contract {
                metadata: metadata("alpha"),
                expected: &|generation| clusters("alpha", generation),
            },
            Contract {
                metadata: metadata("beta"),
                expected: &|generation| clusters("beta", generation),
            },
        ],
    )
    .await;
}

// ── Delta ──────────────────────────────────────────────────────────────────

/// Two Delta streams of one node, in both connection orders. Besides the
/// capabilities, each keeps its own ACK state: an ACK sent after the other
/// stream was sent a newer response of the same type still counts, so the next
/// push carries only what changed.
#[tokio::test(flavor = "multi_thread")]
async fn delta_streams_of_one_node_keep_their_own_capabilities_and_ack_state() {
    for new_connects_first in [false, true] {
        let control_plane = ControlPlane::start("default", egress_config(1)).await;

        let mut streams = Vec::new();
        for imports in [new_connects_first, !new_connects_first] {
            let mut stream =
                DeltaStream::open(&control_plane, &egress_metadata(imports), CDS_TYPE_URL).await;
            let clusters = stream.next(CDS_TYPE_URL).await;
            stream.subscribe(ECDS_TYPE_URL).await;
            let extensions = stream.next(ECDS_TYPE_URL).await;
            assert_eq!(
                cluster_names(&clusters),
                ["cluster/backend/server-1/80", "cluster/default/client-1/80"]
            );
            assert_eq!(
                workload_addresses(&extensions),
                egress_addresses(imports, 1),
                "new_connects_first={new_connects_first} imports={imports}: initial sync"
            );
            streams.push((imports, stream, [clusters, extensions]));
        }
        assert_eq!(control_plane.admission.active_streams(), 2);
        assert_eq!(control_plane.admission.active_nodes(), 1);

        for (_, stream, received) in &mut streams {
            for response in received.iter() {
                stream.ack(response).await;
            }
            // Requests are served in order: once this one is answered, the
            // ACKs queued before it have been recorded.
            stream.subscribe(LDS_TYPE_URL).await;
            stream.next(LDS_TYPE_URL).await;
        }

        control_plane.push(egress_config(2));
        for (imports, stream, _) in &mut streams {
            assert_eq!(
                cluster_names(&stream.next(CDS_TYPE_URL).await),
                ["cluster/backend/server-2/80", "cluster/default/client-2/80"],
                "new_connects_first={new_connects_first} imports={imports}: \
                 the acknowledged clusters are not sent again"
            );
            assert_eq!(
                workload_addresses(&stream.next(ECDS_TYPE_URL).await),
                egress_addresses(*imports, 2),
                "new_connects_first={new_connects_first} imports={imports}: push"
            );
        }

        drop(streams);
        control_plane.wait_for_streams(0).await;
        assert_eq!(control_plane.admission.active_nodes(), 0);
    }
}

// ── SotW beside Delta ──────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn sotw_and_delta_streams_of_one_node_keep_their_own_capabilities() {
    for sotw_imports in [false, true] {
        let control_plane = ControlPlane::start("default", egress_config(1)).await;
        let mut sotw = SotwStream::open(
            &control_plane,
            &egress_metadata(sotw_imports),
            ECDS_TYPE_URL,
        )
        .await;
        let sotw_initial = sotw.next(ECDS_TYPE_URL).await;
        let mut delta = DeltaStream::open(
            &control_plane,
            &egress_metadata(!sotw_imports),
            ECDS_TYPE_URL,
        )
        .await;
        let delta_initial = delta.next(ECDS_TYPE_URL).await;
        assert_eq!(control_plane.admission.active_nodes(), 1);
        assert_eq!(
            workload_addresses(&sotw_initial),
            egress_addresses(sotw_imports, 1)
        );
        assert_eq!(
            workload_addresses(&delta_initial),
            egress_addresses(!sotw_imports, 1)
        );
        sotw.ack(&sotw_initial).await;
        delta.ack(&delta_initial).await;

        control_plane.push(egress_config(2));
        assert_eq!(
            workload_addresses(&sotw.next(ECDS_TYPE_URL).await),
            egress_addresses(sotw_imports, 2),
            "sotw_imports={sotw_imports}: SotW stream, push"
        );
        assert_eq!(
            workload_addresses(&delta.next(ECDS_TYPE_URL).await),
            egress_addresses(!sotw_imports, 2),
            "sotw_imports={sotw_imports}: Delta stream, push"
        );
    }
}
