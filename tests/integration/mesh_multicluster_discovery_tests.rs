//! Integration coverage for Tier 3b cross-cluster endpoint discovery.
//!
//! Verifies the load-bearing behavior: remote-cluster endpoints discovered from
//! `RemoteCluster.control_plane_url` are aggregated into the local mesh registry
//! (tagged with remote locality), the `MeshServiceDiscoverer` resolves both
//! local and remote endpoints for a service, and the locality-aware priority
//! load balancer fails over local → remote at the endpoint level when the local
//! endpoints become unhealthy.
//!
//! The remote source is a mock (`RemoteServiceSource`) so the full
//! discovery → aggregation → failover path is exercised without a live remote
//! control plane.

use std::collections::HashMap;
use std::sync::Arc;

use ferrum_edge::config::types::{
    GatewayConfig, LoadBalancerAlgorithm, MeshSdTopology, Upstream, UpstreamLocalityLbSetting,
    UpstreamTarget,
};
use ferrum_edge::config_sources::k8s::{
    GatewayApiListenerParentKind, gateway_api_listener_mesh_service_name,
};
use ferrum_edge::consumer_index::ConsumerIndex;
use ferrum_edge::health_check::ActiveUnhealthyTargets;
use ferrum_edge::identity::spiffe::{SpiffeId, TrustDomain};
use ferrum_edge::load_balancer::{HealthContext, LoadBalancerCache};
use ferrum_edge::modes::mesh::config::{
    AppProtocol, MeshConfig, MeshService, MultiClusterConfig, RemoteCluster, ServicePort, Workload,
    WorkloadPort, WorkloadRef, WorkloadSelector,
};
use ferrum_edge::modes::mesh::multicluster::{
    RemoteClusterEndpoints, RemoteClusterEntry, RemoteEndpointSnapshot,
    merge_remote_endpoints_into_mesh,
};
use ferrum_edge::plugin_cache::PluginCache;
use ferrum_edge::request_epoch::RequestEpochStore;
use ferrum_edge::service_discovery::ServiceDiscoverer;
use ferrum_edge::service_discovery::mesh::MeshServiceDiscoverer;
use ferrum_edge::time_compat::UtcTimestamp;

fn td(raw: &str) -> TrustDomain {
    TrustDomain::new(raw).expect("trust domain")
}

fn spiffe(raw: &str) -> SpiffeId {
    SpiffeId::new(raw.to_string()).expect("spiffe id")
}

fn workload(spiffe_id: &str, service: &str, addr: &str, locality: Option<&str>) -> Workload {
    Workload {
        spiffe_id: spiffe(spiffe_id),
        selector: WorkloadSelector::default(),
        service_name: service.to_string(),
        service_namespace: None,
        addresses: vec![addr.to_string()],
        ports: vec![WorkloadPort {
            port: 8080,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
        }],
        trust_domain: td("cluster.local"),
        namespace: "default".to_string(),
        network: None,
        cluster: None,
        weight: None,
        locality: locality.map(str::to_string),
        service_account: None,
        pod_uid: None,
        node_waypoint: None,
        remote_provenance: false,
        mesh_transport: None,
    }
}

fn service(name: &str, refs: &[&str]) -> MeshService {
    MeshService {
        cluster_ips: Vec::new(),
        name: name.to_string(),
        namespace: "default".to_string(),
        ports: vec![ServicePort {
            port: 8080,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
            target_port: None,
        }],
        workloads: refs
            .iter()
            .map(|r| WorkloadRef {
                spiffe_id: spiffe(r),
            })
            .collect(),
        protocol_overrides: HashMap::new(),
        uid: None,
        allow_path_parameters: false,
    }
}

fn remote_snapshot(endpoints: RemoteClusterEndpoints) -> RemoteEndpointSnapshot {
    let mut clusters = HashMap::new();
    clusters.insert(
        "west".to_string(),
        Arc::new(RemoteClusterEntry::new(
            "west".to_string(),
            td("remote.local"),
            Some("net2".to_string()),
            // Matches `admitting_candidate`'s declared (normalized) URL so the
            // full-poll-identity merge filter admits these endpoints.
            Some("https://cp.remote.example:15010".to_string()),
            None,
            endpoints,
            1,
        )),
    );
    RemoteEndpointSnapshot { clusters }
}

/// Candidate `MultiClusterConfig` that admits the `remote_snapshot` cluster
/// identity (`west` / `remote.local` / `net2`) so the same-generation merge
/// filter passes — the slice-apply path always merges against the candidate
/// slice's `multi_cluster`.
fn admitting_candidate() -> MultiClusterConfig {
    MultiClusterConfig {
        remote_clusters: vec![RemoteCluster {
            name: "west".to_string(),
            trust_domain: td("remote.local"),
            network: Some("net2".to_string()),
            control_plane_url: Some("https://cp.remote.example:15010".to_string()),
            federation_endpoint: None,
            discovery_credential_ref: None,
        }],
        ..MultiClusterConfig::default()
    }
}

fn epoch_store(mesh: MeshConfig) -> Arc<RequestEpochStore> {
    let config = GatewayConfig {
        version: "1".to_string(),
        mesh: Some(Box::new(mesh)),
        ..GatewayConfig::default()
    };
    let plugin_cache = PluginCache::new(&config).expect("plugin cache");
    let consumer_index = ConsumerIndex::new(&config.consumers);
    let load_balancer_cache = LoadBalancerCache::new(&config);
    Arc::new(RequestEpochStore::from_runtime_parts(
        config,
        &plugin_cache,
        &consumer_index,
        &load_balancer_cache,
    ))
}

/// The production multicluster merge indexes local services by
/// `(namespace, name)`. Length-framed Gateway and ListenerSet identities must
/// keep adversarial hyphen joins distinct through that real index, not only in
/// the translator's source vector.
#[test]
fn gateway_listener_identities_survive_multicluster_service_keying() {
    let gateway_ab_c =
        gateway_api_listener_mesh_service_name(GatewayApiListenerParentKind::Gateway, "a-b", "c");
    let gateway_a_bc =
        gateway_api_listener_mesh_service_name(GatewayApiListenerParentKind::Gateway, "a", "b-c");
    let listenerset_ab_c = gateway_api_listener_mesh_service_name(
        GatewayApiListenerParentKind::ListenerSet,
        "a-b",
        "c",
    );
    let listenerset_a_bc = gateway_api_listener_mesh_service_name(
        GatewayApiListenerParentKind::ListenerSet,
        "a",
        "b-c",
    );

    let mut local_services = vec![
        service(&gateway_ab_c, &[]),
        service(&gateway_a_bc, &[]),
        service(&listenerset_ab_c, &[]),
        service(&listenerset_a_bc, &[]),
    ];
    for (service, port) in local_services
        .iter_mut()
        .zip([80_u16, 81_u16, 8080_u16, 8081_u16])
    {
        service.ports[0].port = port;
    }

    let gateway_remote_id = "spiffe://remote.local/ns/default/sa/gateway";
    let listenerset_remote_id = "spiffe://remote.local/ns/default/sa/listenerset";
    let snapshot = remote_snapshot(RemoteClusterEndpoints {
        workloads: Vec::new(),
        services: vec![
            service(&gateway_ab_c, &[gateway_remote_id]),
            service(&listenerset_ab_c, &[listenerset_remote_id]),
        ],
    });

    let (_, merged) = merge_remote_endpoints_into_mesh(
        &[],
        &local_services,
        &snapshot,
        Some(&admitting_candidate()),
        true,
    );

    let by_port = |port| {
        merged
            .iter()
            .find(|service| service.ports[0].port == port)
            .unwrap_or_else(|| panic!("service on port {port}"))
    };
    assert_eq!(by_port(80).name, gateway_ab_c);
    assert_eq!(by_port(81).name, gateway_a_bc);
    assert_eq!(by_port(8080).name, listenerset_ab_c);
    assert_eq!(by_port(8081).name, listenerset_a_bc);
    assert_eq!(
        by_port(80).workloads[0].spiffe_id,
        spiffe(gateway_remote_id),
        "the Gateway remote ref must merge into the exact parent/listener service"
    );
    assert!(
        by_port(81).workloads.is_empty(),
        "the adversarial Gateway sibling must not receive the other listener's ref"
    );
    assert_eq!(
        by_port(8080).workloads[0].spiffe_id,
        spiffe(listenerset_remote_id),
        "the ListenerSet remote ref must merge into the exact parent/listener service"
    );
    assert!(
        by_port(8081).workloads.is_empty(),
        "the adversarial ListenerSet sibling must not receive the other listener's ref"
    );
}

/// The discoverer resolves BOTH local and remote workloads for a service, and
/// the remote target carries its (remote) locality so it tiers below local.
#[tokio::test]
async fn mesh_multicluster_discoverer_resolves_local_and_remote_targets() {
    let local_id = "spiffe://cluster.local/ns/default/sa/local";
    let remote_id = "spiffe://remote.local/ns/default/sa/remote";

    // Local slice: one local workload of `reviews`.
    let local_workloads = vec![workload(
        local_id,
        "reviews",
        "10.1.0.1",
        Some("us-east-1/zone-a"),
    )];
    let local_services = vec![service("reviews", &[local_id])];

    // Remote cluster contributes another `reviews` endpoint, already tagged
    // with a remote locality (as the discovery poller would).
    let remote = RemoteClusterEndpoints {
        workloads: vec![workload(
            remote_id,
            "reviews",
            "10.2.0.1",
            Some("remote-west/net2"),
        )],
        services: vec![service("reviews", &[remote_id])],
    };
    let snapshot = remote_snapshot(remote);

    // Merge (as the slice-apply path does) then run the discoverer.
    let (workloads, services) = merge_remote_endpoints_into_mesh(
        &local_workloads,
        &local_services,
        &snapshot,
        Some(&admitting_candidate()),
        true,
    );
    let mesh = MeshConfig {
        workloads,
        services,
        ..MeshConfig::default()
    };
    let discoverer = MeshServiceDiscoverer::new(
        epoch_store(mesh),
        "reviews".to_string(),
        "default".to_string(),
        None,
        1,
        MeshSdTopology::Ambient,
    );

    let targets = discoverer.discover().await.expect("discover succeeds");
    assert_eq!(targets.len(), 2, "both local and remote endpoints resolved");

    let local_target = targets
        .iter()
        .find(|t| t.host == "10.1.0.1")
        .expect("local target");
    assert_eq!(local_target.locality.as_deref(), Some("us-east-1/zone-a"));

    let remote_target = targets
        .iter()
        .find(|t| t.host == "10.2.0.1")
        .expect("remote target");
    assert_eq!(
        remote_target.locality.as_deref(),
        Some("remote-west/net2"),
        "remote endpoint carries remote locality so it tiers below local"
    );
}

/// End-to-end failover: with local + remote endpoints in one upstream and a
/// source locality matching the local region, the LB sends traffic ONLY to the
/// local endpoint while it is healthy, and fails over to the remote endpoint
/// once the local endpoint is ejected.
#[tokio::test]
async fn mesh_multicluster_load_balancer_fails_over_local_to_remote() {
    let upstream_id = "reviews-mc";
    let now = UtcTimestamp::now();

    // Two targets: local (us-east-1) and remote (remote-west). Source locality
    // is us-east-1, so the local target is the preferred (same-region) tier and
    // the remote target is the fallback tier.
    let upstream = Upstream {
        labels: Default::default(),
        id: upstream_id.to_string(),
        name: None,
        namespace: "default".to_string(),
        algorithm: LoadBalancerAlgorithm::RoundRobin,
        targets: vec![
            UpstreamTarget {
                host: "10.1.0.1".to_string(),
                port: 8080,
                service_port_policy_key: None,
                weight: 1,
                tags: HashMap::new(),
                locality: Some("us-east-1/zone-a".to_string()),
                path: None,
            },
            UpstreamTarget {
                host: "10.2.0.1".to_string(),
                port: 8080,
                service_port_policy_key: None,
                weight: 1,
                tags: HashMap::new(),
                locality: Some("remote-west/net2".to_string()),
                path: None,
            },
        ],
        hash_on: None,
        hash_on_cookie_config: None,
        health_checks: None,
        service_discovery: None,
        subsets: None,
        port_overrides: HashMap::new(),
        source_locality: Some("us-east-1/zone-a".to_string()),
        source_labels: Default::default(),
        locality_lb_strict: false,
        locality_lb_setting: Some(UpstreamLocalityLbSetting::default()),
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        backend_tls_verify_server_cert: true,
        backend_tls_server_ca_cert_path: None,
        backend_tls_sni: None,
        backend_tls_san_allow_list: Vec::new(),
        resolved_subset_tls: HashMap::new(),
        backend_tls_refused: false,
        dispatch_port_override_fallback: None,
        api_spec_id: None,
        created_at: now,
        updated_at: now,
        k8s_service_uid: None,
        admission_upstream_id: None,
        pending_limit_scope: None,
    };

    let config = GatewayConfig {
        version: "1".to_string(),
        upstreams: vec![upstream],
        ..GatewayConfig::default()
    };
    let lb = LoadBalancerCache::new(&config);

    // All healthy: every selection lands on the local (same-region) endpoint.
    for i in 0..20 {
        let selection = LoadBalancerCache::select_target_from(
            &lb.load(),
            "default",
            upstream_id,
            &i.to_string(),
            None,
        )
        .expect("target");
        assert_eq!(
            selection.target.host, "10.1.0.1",
            "healthy local endpoint must win the same-region tier"
        );
    }

    // Eject the local endpoint (active unhealthy, keyed
    // `namespace|upstream_id::host:port` to match production identity).
    let active_unhealthy: ActiveUnhealthyTargets = ActiveUnhealthyTargets::new();
    let local_active_key = format!(
        "{}::10.1.0.1:8080",
        ferrum_edge::config::db_backend::namespaced_runtime_key("default", upstream_id)
    );
    active_unhealthy.insert(local_active_key, 1);
    let health = HealthContext {
        active_unhealthy: &active_unhealthy,
        proxy_passive: None,
        max_ejection_percent: None,
        min_health_percent: None,
    };

    // Failover: with the local endpoint ejected, the LB falls through to the
    // remote endpoint tier.
    for i in 0..20 {
        let selection = LoadBalancerCache::select_target_from(
            &lb.load(),
            "default",
            upstream_id,
            &i.to_string(),
            Some(&health),
        )
        .expect("failover target");
        assert_eq!(
            selection.target.host, "10.2.0.1",
            "remote endpoint must receive traffic once local is unhealthy"
        );
    }
}

// ── Remote-discovery JWT audience binding (issue #2475) ─────────────────────
//
// Clusters B and C deliberately share the SAME JWT secret and the SAME issuer:
// the deprecated-but-supported `FERRUM_CP_DP_GRPC_JWT_SECRET` fallback posture.
// Signature + issuer + expiry alone therefore cannot tell B's discovery token
// apart from a token minted for C, which is exactly the cross-cluster
// acceptance the `aud` binding exists to close. Every test below stands up the
// REAL `MeshGrpcServer` verifier on loopback and drives it with the REAL
// production dialer (`NativeRemoteSource`) or a hand-minted token, so the
// assertions cover the wire path rather than a helper in isolation.

mod audience_binding {
    use crate::scaffolding::port_registry::TestSocket;

    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;

    use arc_swap::ArcSwap;
    use ferrum_edge::config::types::GatewayConfig;
    use ferrum_edge::grpc::auth::{MESH_LOCAL_SUBSCRIBE_AUDIENCE, remote_discovery_audience};
    use ferrum_edge::grpc::dp_client::{GrpcJwtSecret, generate_dp_jwt_full};
    use ferrum_edge::grpc::mesh_server::MeshGrpcServer;
    use ferrum_edge::grpc::proto::MeshSubscribeRequest;
    use ferrum_edge::grpc::proto::mesh_config_sync_client::MeshConfigSyncClient;
    use ferrum_edge::identity::spiffe::TrustDomain;
    use ferrum_edge::modes::mesh::multicluster::{
        NativeRemoteSource, RemoteClusterPollContext, RemoteDiscoveryConfig,
        RemoteDiscoveryFailure, RemoteDiscoveryTlsConfig, RemoteServiceSource,
    };
    use ferrum_edge::modes::mesh::revision::{
        DEFAULT_FOREIGN_AUTHORITY_ADOPT_SECS, MeshRevisionGate,
    };
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use tokio_stream::wrappers::TcpListenerStream;
    use tonic::transport::{Channel, Server};

    /// Shared across BOTH clusters on purpose — this is the posture the
    /// audience binding has to defend.
    const SHARED_SECRET: &str = "shared-cross-cluster-secret-000000";
    const SHARED_ISSUER: &str = "ferrum-edge-cp-dp";
    const NAMESPACE: &str = "ferrum";
    const NODE_ID: &str = "dp-poller";
    const CLUSTER_B: &str = "cluster-b";
    const CLUSTER_C: &str = "cluster-c";

    struct ClusterCp {
        url: String,
        shutdown_tx: Option<oneshot::Sender<()>>,
        task: tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
    }

    impl ClusterCp {
        async fn shutdown(mut self) {
            if let Some(tx) = self.shutdown_tx.take() {
                let _ = tx.send(());
            }
            let _ = self.task.await;
        }
    }

    /// Stand up a real `MeshGrpcServer` on loopback for `cluster_audience`.
    /// `None` models a control plane with no `FERRUM_MESH_CLUSTER_AUDIENCE`.
    async fn start_cluster_cp(cluster_audience: Option<&str>) -> ClusterCp {
        let config = Arc::new(ArcSwap::new(Arc::new(GatewayConfig::default())));
        let (server, _tx) = MeshGrpcServer::builder(config, SHARED_SECRET.to_string())
            .expected_issuer(SHARED_ISSUER.to_string())
            .namespace(NAMESPACE.to_string())
            .cluster_audience(cluster_audience.map(str::to_string))
            .build();

        let listener = TcpListener::bind_test("127.0.0.1:0")
            .await
            .expect("bind CP");
        let addr = listener.local_addr().expect("CP addr");
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let incoming = TcpListenerStream::new(listener);
        let task = tokio::spawn(async move {
            Server::builder()
                .add_service(server.into_service())
                .serve_with_incoming_shutdown(incoming, async {
                    let _ = shutdown_rx.await;
                })
                .await
        });
        ClusterCp {
            url: format!("http://{addr}"),
            shutdown_tx: Some(shutdown_tx),
            task,
        }
    }

    /// A poll context declaring `cluster_name` (the target-cluster identifier)
    /// against `url`. The minted audience is derived from `cluster_name`, NOT
    /// from the URL — pointing a B-declared poll at C's endpoint is exactly the
    /// misrouted/replayed-token scenario.
    fn poll_ctx(cluster_name: &str, url: &str) -> RemoteClusterPollContext {
        RemoteClusterPollContext {
            cluster_name: cluster_name.to_string(),
            trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
            network: None,
            control_plane_url: url.to_string(),
            credential_ref: None,
            config: RemoteDiscoveryConfig {
                poll_interval: Duration::from_millis(50),
                request_timeout: Duration::from_secs(5),
                max_stale_age: None,
                revision_adopt_secs: DEFAULT_FOREIGN_AUTHORITY_ADOPT_SECS,
                production_mode: false,
                jwt_secret: Some(shared_secret()),
                node_id: NODE_ID.to_string(),
                namespace: NAMESPACE.to_string(),
                tls_config: RemoteDiscoveryTlsConfig::default(),
            },
            revision_gate: Arc::new(MeshRevisionGate::new()),
        }
    }

    fn shared_secret() -> GrpcJwtSecret {
        GrpcJwtSecret::with_issuer(SHARED_SECRET.to_string(), SHARED_ISSUER.to_string())
    }

    /// Drive `MeshSubscribe` with a caller-supplied bearer token, bypassing the
    /// production dialer so missing / wrong / malformed audiences can be put on
    /// the wire directly.
    async fn subscribe_with_token(
        url: &str,
        token: &str,
        remote_discovery: bool,
    ) -> Result<(), tonic::Status> {
        let channel = Channel::from_shared(url.to_string())
            .expect("channel")
            .connect()
            .await
            .expect("connect to CP");
        let bearer: tonic::metadata::MetadataValue<_> =
            format!("Bearer {token}").parse().expect("bearer metadata");
        #[allow(clippy::result_large_err)]
        let mut client =
            MeshConfigSyncClient::with_interceptor(channel, move |mut req: tonic::Request<()>| {
                req.metadata_mut().insert("authorization", bearer.clone());
                Ok(req)
            });
        let request = MeshSubscribeRequest {
            node_id: NODE_ID.to_string(),
            ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
            namespace: NAMESPACE.to_string(),
            workload_spiffe_id: String::new(),
            labels: HashMap::new(),
            waypoint_name: String::new(),
            ambient_udp_source_scoping: false,
            remote_discovery,
            node_waypoint_capture_scoping: false,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
        };
        client.mesh_subscribe(tonic::Request::new(request)).await?;
        Ok(())
    }

    /// Mint a discovery-shaped token with an arbitrary `aud`. Signed with the
    /// shared secret and shared issuer, so ONLY the audience distinguishes it.
    fn token_with_audience(audience: Option<&str>) -> String {
        generate_dp_jwt_full(
            SHARED_SECRET,
            NODE_ID,
            SHARED_ISSUER,
            Some(NAMESPACE),
            audience,
        )
        .expect("mint token")
    }

    /// Mint a token whose `aud` claim is an arbitrary JSON value, so malformed
    /// and multi-valued shapes can be exercised.
    fn token_with_raw_audience(audience: serde_json::Value) -> String {
        let now = ferrum_edge::time_compat::UtcTimestamp::now().unix_timestamp();
        let claims = serde_json::json!({
            "sub": NODE_ID,
            "iat": now,
            "exp": now + 600,
            "iss": SHARED_ISSUER,
            "role": "data_plane",
            "ns": NAMESPACE,
            "aud": audience,
        });
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(SHARED_SECRET.as_bytes()).unwrap(),
        )
        .expect("mint raw-audience token")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cluster_b_accepts_its_own_token_and_cluster_c_rejects_it() {
        let cp_b = start_cluster_cp(Some(CLUSTER_B)).await;
        let cp_c = start_cluster_cp(Some(CLUSTER_C)).await;

        // B's own discovery poll succeeds end to end through the production
        // dialer: the minted `aud` names B (derived from RemoteCluster.name,
        // not the endpoint URL) and B expects exactly that.
        let ctx_b = poll_ctx(CLUSTER_B, &cp_b.url);
        NativeRemoteSource::new(&ctx_b, shared_secret())
            .fetch()
            .await
            .expect("cluster B accepts a token minted for cluster B");

        // The SAME credential misrouted to C: same secret, same issuer, same
        // node/namespace — only the audience differs. C must refuse it.
        let ctx_b_at_c = poll_ctx(CLUSTER_B, &cp_c.url);
        let err = NativeRemoteSource::new(&ctx_b_at_c, shared_secret())
            .fetch()
            .await
            .expect_err("cluster C must refuse a token minted for cluster B");
        assert_eq!(
            err,
            RemoteDiscoveryFailure::SubscribeFailed,
            "the poll must fail at subscribe time, before any endpoint import"
        );

        // Control: C accepts a poll actually declared for C, proving the
        // rejection above is the audience and not the shared harness.
        let ctx_c = poll_ctx(CLUSTER_C, &cp_c.url);
        NativeRemoteSource::new(&ctx_c, shared_secret())
            .fetch()
            .await
            .expect("cluster C accepts a token minted for cluster C");

        cp_b.shutdown().await;
        cp_c.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn both_clusters_reject_missing_wrong_and_malformed_audiences() {
        let cp_b = start_cluster_cp(Some(CLUSTER_B)).await;
        let cp_c = start_cluster_cp(Some(CLUSTER_C)).await;

        let b_audience = remote_discovery_audience(CLUSTER_B);
        let c_audience = remote_discovery_audience(CLUSTER_C);

        // Cases that are wrong for BOTH clusters, so every CP must refuse them.
        // The wrong-cluster case is deliberately NOT here: each cluster ACCEPTS
        // its own audience (that is what
        // `cluster_b_accepts_its_own_token_and_cluster_c_rejects_it` asserts),
        // so it has to be paired with the peer that did not mint it.
        let cases: Vec<(&str, String)> = vec![
            // Missing: an ordinary CP↔DP-shaped token carries no `aud` at all.
            ("missing", token_with_audience(None)),
            // Unprefixed bare cluster name: not this surface's audience.
            ("unprefixed", token_with_audience(Some(CLUSTER_B))),
        ];
        let raw_cases: Vec<(&str, String)> = vec![
            (
                "empty string",
                token_with_raw_audience(serde_json::json!("")),
            ),
            (
                "empty array",
                token_with_raw_audience(serde_json::json!([])),
            ),
            ("non-string", token_with_raw_audience(serde_json::json!(42))),
            (
                "non-string array",
                token_with_raw_audience(serde_json::json!([1, 2])),
            ),
            (
                "object",
                token_with_raw_audience(serde_json::json!({"cluster": CLUSTER_B})),
            ),
            // Ambiguous: naming both clusters must not be honored by either.
            (
                "ambiguous",
                token_with_raw_audience(serde_json::json!([b_audience, c_audience])),
            ),
            (
                "multiple duplicate",
                token_with_raw_audience(serde_json::json!([
                    remote_discovery_audience(CLUSTER_B),
                    remote_discovery_audience(CLUSTER_B),
                ])),
            ),
        ];

        // Each cluster is additionally presented with the OTHER cluster's
        // audience — the misrouted/replayed token, in both directions.
        for (cp, wrong_label, wrong_audience) in [
            (&cp_b, "wrong (c at b)", c_audience.as_str()),
            (&cp_c, "wrong (b at c)", b_audience.as_str()),
        ] {
            let mut cp_cases = cases.clone();
            cp_cases.extend_from_slice(&raw_cases);
            cp_cases.push((wrong_label, token_with_audience(Some(wrong_audience))));
            for (label, token) in &cp_cases {
                let status = subscribe_with_token(&cp.url, token, true)
                    .await
                    .expect_err(&format!("{label} audience must be refused"));
                assert_eq!(
                    status.code(),
                    tonic::Code::Unauthenticated,
                    "{label} audience must fail authentication, not fall through"
                );
                assert!(
                    !status.message().contains(token.as_str()),
                    "{label}: the rejection must never echo the presented token"
                );
            }
        }

        cp_b.shutdown().await;
        cp_c.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unconfigured_control_plane_refuses_remote_discovery_and_requires_local_purpose() {
        // No FERRUM_MESH_CLUSTER_AUDIENCE: the CP cannot state which cluster it
        // is, so it must refuse every cross-cluster subscription rather than
        // accept an unbound one.
        let cp = start_cluster_cp(None).await;

        let status = subscribe_with_token(
            &cp.url,
            &token_with_audience(Some(&remote_discovery_audience(CLUSTER_B))),
            true,
        )
        .await
        .expect_err("an unconfigured CP must refuse cross-cluster discovery");
        assert_eq!(status.code(), tonic::Code::Unauthenticated);

        // Even a token with no audience at all is refused on this class.
        let status = subscribe_with_token(&cp.url, &token_with_audience(None), true)
            .await
            .expect_err("an unconfigured CP refuses discovery regardless of the token");
        assert_eq!(status.code(), tonic::Code::Unauthenticated);

        // The false/default class is no longer a legacy escape hatch. An old
        // local client or pre-#3202 remote poller sends no audience and must
        // fail authentication rather than being classified as an accepted
        // local subscription.
        let status = subscribe_with_token(&cp.url, &token_with_audience(None), false)
            .await
            .expect_err("false/default plus a missing audience must fail closed");
        assert_eq!(status.code(), tonic::Code::Unauthenticated);

        // A new local native client mints the distinct fixed local-purpose
        // audience and succeeds on the false/local branch.
        subscribe_with_token(
            &cp.url,
            &token_with_audience(Some(MESH_LOCAL_SUBSCRIBE_AUDIENCE)),
            false,
        )
        .await
        .expect("the new local mesh token succeeds on the local branch");

        cp.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mesh_subscribe_purpose_tokens_cannot_cross_classes() {
        // The `remote_discovery` flag is caller-supplied. Clearing it must not
        // launder a discovery token minted for B into a local subscription at
        // C (or anywhere else): the local branch refuses the reserved prefix.
        let cp_c = start_cluster_cp(Some(CLUSTER_C)).await;
        let b_token = token_with_audience(Some(&remote_discovery_audience(CLUSTER_B)));

        let status = subscribe_with_token(&cp_c.url, &b_token, false)
            .await
            .expect_err("a reserved discovery audience must not be honored as a local token");
        assert_eq!(status.code(), tonic::Code::Unauthenticated);

        // C's own discovery audience is likewise not a local-subscription
        // credential — the two purposes are separated, not merely scoped.
        let c_token = token_with_audience(Some(&remote_discovery_audience(CLUSTER_C)));
        let status = subscribe_with_token(&cp_c.url, &c_token, false)
            .await
            .expect_err("even this cluster's discovery audience is not a local token");
        assert_eq!(status.code(), tonic::Code::Unauthenticated);

        // The inverse substitution fails too: the fixed local-purpose token
        // cannot be upgraded into target-cluster discovery by setting the
        // caller-supplied flag.
        let local_token = token_with_audience(Some(MESH_LOCAL_SUBSCRIBE_AUDIENCE));
        let status = subscribe_with_token(&cp_c.url, &local_token, true)
            .await
            .expect_err("a local-purpose token is not a discovery credential");
        assert_eq!(status.code(), tonic::Code::Unauthenticated);

        cp_c.shutdown().await;
    }
}

/// `RemoteEndpointStore::remove` vs. an in-flight FIRST-SIGHT install.
///
/// `install` re-checks the cluster generation inside its `inner.rcu` closure
/// and then CASes against the snapshot pointer it read. When `remove` retires
/// the generation in that gap and has no cached entry to drop, it must still
/// publish a NEW snapshot pointer; otherwise the install's CAS succeeds and
/// commits endpoints for a retired cluster that nothing ever reaps. The CAS
/// window itself is not reachable from outside the store, so this pins the
/// observable half of the fix: retiring a registered-but-never-installed
/// cluster republishes the snapshot (mirroring `FederationStore`).
mod remove_fences_first_sight_install {
    use std::collections::{HashMap, HashSet};
    use std::sync::Arc;
    use std::time::Duration;

    use ferrum_edge::grpc::dp_client::GrpcJwtSecret;
    use ferrum_edge::identity::spiffe::TrustDomain;
    use ferrum_edge::modes::mesh::config::{MultiClusterConfig, RemoteCluster};
    use ferrum_edge::modes::mesh::multicluster::{
        RemoteClusterPollContext, RemoteDiscoveryCandidate, RemoteDiscoveryConfig,
        RemoteDiscoveryFailure, RemoteDiscoveryManager, RemoteDiscoveryTlsConfig,
        RemoteEndpointStore, RemoteServiceSource,
    };
    use ferrum_edge::modes::mesh::revision::DEFAULT_FOREIGN_AUTHORITY_ADOPT_SECS;

    const CREDENTIAL_REF: &str = "west-discovery";

    /// A poll that never completes: the cluster stays registered with no
    /// endpoints installed, which is exactly the first-sight state.
    struct NeverCompletes;

    #[async_trait::async_trait]
    impl RemoteServiceSource for NeverCompletes {
        async fn fetch(&self) -> Result<RemoteDiscoveryCandidate, RemoteDiscoveryFailure> {
            std::future::pending().await
        }
    }

    fn declared_west() -> MultiClusterConfig {
        MultiClusterConfig {
            remote_clusters: vec![RemoteCluster {
                name: "west".to_string(),
                trust_domain: TrustDomain::new("remote.local").expect("trust domain"),
                network: Some("net2".to_string()),
                control_plane_url: Some("https://cp.remote.example:15010".to_string()),
                federation_endpoint: None,
                discovery_credential_ref: Some(CREDENTIAL_REF.to_string()),
            }],
            ..MultiClusterConfig::default()
        }
    }

    #[tokio::test]
    async fn retiring_a_registered_cluster_without_endpoints_republishes_the_snapshot() {
        let store = RemoteEndpointStore::new();
        let config = RemoteDiscoveryConfig {
            poll_interval: Duration::from_secs(60),
            request_timeout: Duration::from_secs(5),
            max_stale_age: None,
            revision_adopt_secs: DEFAULT_FOREIGN_AUTHORITY_ADOPT_SECS,
            production_mode: false,
            // Filled per cluster from the resolved discovery credential.
            jwt_secret: None,
            node_id: "dp-poller".to_string(),
            namespace: "default".to_string(),
            tls_config: RemoteDiscoveryTlsConfig::default(),
        };
        let credentials = Arc::new(HashMap::from([(
            CREDENTIAL_REF.to_string(),
            GrpcJwtSecret::new("remote-discovery-test-secret-000000".to_string()),
        )]));
        let mut manager = RemoteDiscoveryManager::new(
            Some(config),
            store.clone(),
            |_ctx: &RemoteClusterPollContext| -> Arc<dyn RemoteServiceSource> {
                Arc::new(NeverCompletes)
            },
        )
        .with_credentials(credentials);
        let trust_domains: HashSet<TrustDomain> =
            HashSet::from([TrustDomain::new("remote.local").expect("trust domain")]);

        let before = store.snapshot();
        manager.reconcile(Some(&declared_west()), trust_domains.clone());
        assert!(
            Arc::ptr_eq(&before, &store.snapshot()),
            "registering a poller publishes no endpoints"
        );

        // Withdraw the cluster while its first poll is still in flight.
        manager.reconcile(Some(&MultiClusterConfig::default()), trust_domains);
        let after = store.snapshot();
        assert!(
            !Arc::ptr_eq(&before, &after),
            "retiring a generation must republish the snapshot so an in-flight first-sight \
             install's CAS against the old pointer fails and re-checks the retired generation"
        );
        assert!(after.clusters.is_empty());

        // A second removal of the now-untracked cluster is a true no-op.
        let untracked = store.snapshot();
        store.remove("west");
        assert!(Arc::ptr_eq(&untracked, &store.snapshot()));

        manager.shutdown();
    }
}

/// Issue #7769: reconciles run on every discovery poll, federation poll and
/// slice change, so a declared cluster that stays ineligible must be warned
/// about once, not on every reconcile. A changed judged value, or a cluster
/// that leaves the config and comes back, is warned about again.
mod refused_cluster_warnings {
    use std::collections::HashSet;
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tracing_subscriber::fmt::MakeWriter;

    use ferrum_edge::identity::spiffe::TrustDomain;
    use ferrum_edge::modes::mesh::config::{MultiClusterConfig, RemoteCluster};
    use ferrum_edge::modes::mesh::multicluster::{
        RemoteClusterPollContext, RemoteDiscoveryCandidate, RemoteDiscoveryConfig,
        RemoteDiscoveryFailure, RemoteDiscoveryManager, RemoteDiscoveryTlsConfig,
        RemoteEndpointStore, RemoteServiceSource,
    };
    use ferrum_edge::modes::mesh::revision::DEFAULT_FOREIGN_AUTHORITY_ADOPT_SECS;

    const NO_TRUST_WARNING: &str = "Skipping remote-cluster discovery: no federated trust bundle";
    const BAD_URL_WARNING: &str =
        "Dropping remote-cluster control_plane_url that failed validation";

    #[derive(Clone, Default)]
    struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

    impl CapturedLogs {
        fn warn_count(&self, message: &str) -> usize {
            String::from_utf8(self.0.lock().unwrap().clone())
                .unwrap_or_default()
                .lines()
                .filter(|line| line.contains("WARN") && line.contains(message))
                .count()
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

    /// Never polled: both declared clusters are refused before a poller starts.
    struct Unused;

    #[async_trait::async_trait]
    impl RemoteServiceSource for Unused {
        async fn fetch(&self) -> Result<RemoteDiscoveryCandidate, RemoteDiscoveryFailure> {
            std::future::pending().await
        }
    }

    fn cluster(name: &str, trust_domain: &str, url: &str) -> RemoteCluster {
        RemoteCluster {
            name: name.to_string(),
            trust_domain: TrustDomain::new(trust_domain).expect("trust domain"),
            network: Some("net2".to_string()),
            control_plane_url: Some(url.to_string()),
            federation_endpoint: None,
            discovery_credential_ref: None,
        }
    }

    fn declared(clusters: Vec<RemoteCluster>) -> MultiClusterConfig {
        MultiClusterConfig {
            remote_clusters: clusters,
            ..MultiClusterConfig::default()
        }
    }

    #[tokio::test]
    async fn a_persistent_refusal_is_warned_once() {
        let logs = CapturedLogs::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_target(false)
            .without_time()
            .with_writer(logs.clone())
            .finish();
        crate::diagnostic_test_interest::ensure_interest_floor();
        let _guard = tracing::subscriber::set_default(subscriber);

        let config = RemoteDiscoveryConfig {
            poll_interval: Duration::from_secs(60),
            request_timeout: Duration::from_secs(5),
            max_stale_age: None,
            revision_adopt_secs: DEFAULT_FOREIGN_AUTHORITY_ADOPT_SECS,
            // Production refuses a plaintext control_plane_url.
            production_mode: true,
            jwt_secret: None,
            node_id: "dp-poller".to_string(),
            namespace: "default".to_string(),
            tls_config: RemoteDiscoveryTlsConfig::default(),
        };
        let mut manager = RemoteDiscoveryManager::new(
            Some(config),
            RemoteEndpointStore::new(),
            |_ctx: &RemoteClusterPollContext| -> Arc<dyn RemoteServiceSource> { Arc::new(Unused) },
        );
        let trusted: HashSet<TrustDomain> =
            HashSet::from([TrustDomain::new("west.local").expect("trust domain")]);
        // `east` has no federated trust bundle; `west` is trusted but its
        // control_plane_url is plaintext.
        let refused = declared(vec![
            cluster("east", "east.local", "https://cp.east.example:15010"),
            cluster("west", "west.local", "http://cp.west.example:15010"),
        ]);

        for _ in 0..3 {
            manager.reconcile(Some(&refused), trusted.clone());
        }
        assert_eq!(logs.warn_count(NO_TRUST_WARNING), 1, "trust refusal");
        assert_eq!(logs.warn_count(BAD_URL_WARNING), 1, "URL refusal");

        // A changed judged value is a new refusal.
        let changed = declared(vec![
            cluster("east", "other.local", "https://cp.east.example:15010"),
            cluster("west", "west.local", "http://cp2.west.example:15010"),
        ]);
        manager.reconcile(Some(&changed), trusted.clone());
        manager.reconcile(Some(&changed), trusted.clone());
        assert_eq!(logs.warn_count(NO_TRUST_WARNING), 2, "changed trust domain");
        assert_eq!(logs.warn_count(BAD_URL_WARNING), 2, "changed URL");

        // A cluster that leaves the config and comes back is warned again.
        manager.reconcile(Some(&MultiClusterConfig::default()), trusted.clone());
        manager.reconcile(Some(&changed), trusted.clone());
        assert_eq!(logs.warn_count(NO_TRUST_WARNING), 3, "re-declared cluster");
        assert_eq!(logs.warn_count(BAD_URL_WARNING), 3, "re-declared cluster");

        // So is one whose trust arrives and is then withdrawn again.
        let both: HashSet<TrustDomain> = HashSet::from([
            TrustDomain::new("west.local").expect("trust domain"),
            TrustDomain::new("other.local").expect("trust domain"),
        ]);
        manager.reconcile(Some(&changed), both);
        manager.reconcile(Some(&changed), trusted);
        assert_eq!(
            logs.warn_count(NO_TRUST_WARNING),
            4,
            "trust withdrawn again"
        );

        manager.shutdown();
    }
}
