//! Tests for Control Plane / Data Plane gRPC communication.
//!
//! These tests verify that the DP client connects to the CP server,
//! receives initial config snapshots, and processes streaming config updates.

use crate::scaffolding::port_registry::TestSocket;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::LazyLock;
use std::time::Duration;

use arc_swap::ArcSwap;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use tokio::time::timeout;
use tonic::transport::server::ServerTlsConfig;
use tonic::transport::{Certificate, Identity, Server};

use ferrum_edge::config::db_loader::{IncrementalResult, NamespacedResourceId};
use ferrum_edge::config::gateway_trust::GatewayTrustPublication;
use ferrum_edge::config::types::{
    AuthMode, BackendScheme, Consumer, DispatchKind, GatewayConfig, LoadBalancerAlgorithm,
    PluginConfig, PluginScope, Proxy, Upstream, UpstreamTarget,
};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::grpc::auth::MESH_LOCAL_SUBSCRIBE_AUDIENCE;
use ferrum_edge::grpc::configsync_lifecycle::{
    CONFIG_SYNC_BUILD_MISMATCH_PREFIX, CONFIG_SYNC_PROTOCOL_REVISION, config_sync_build_identity,
};
use ferrum_edge::grpc::cp_server::{CpGrpcServer, CpScope};
use ferrum_edge::grpc::dp_client::{self, DpCpConnectionState, DpGrpcTlsConfig, GrpcJwtSecret};
use ferrum_edge::grpc::mesh_server::MeshGrpcServer;
use ferrum_edge::identity::{SpiffeId, TrustDomain};
use ferrum_edge::modes::mesh::config::{
    AppProtocol, MeshConfig, MeshService, MeshWaypointBinding, MeshWaypointServiceRef, ServicePort,
    TrustBundle, TrustBundleSet, Workload, WorkloadPort, WorkloadSelector,
};
use ferrum_edge::modes::mesh::config_consumer::native_client::{
    NativeMeshClientConfig, start_native_mesh_client_with_shutdown,
};
use ferrum_edge::modes::mesh::config_consumer::stream_lifecycle::MeshStreamTimings;
use ferrum_edge::modes::mesh::runtime::MeshRuntimeState;
use ferrum_edge::proxy::ProxyState;
use ferrum_edge::time_compat::UtcTimestamp;
use ferrum_edge::xds::{LDS_TYPE_URL, XdsAdsServer};

const TEST_JWT_SECRET: &str = "test-grpc-secret-key";

/// Wrap the test secret in `GrpcJwtSecret` for type-safe calls.
fn test_secret() -> GrpcJwtSecret {
    GrpcJwtSecret::new(TEST_JWT_SECRET.to_string())
}

fn generate_local_mesh_jwt(node_id: &str) -> String {
    dp_client::generate_dp_jwt_full(
        TEST_JWT_SECRET,
        node_id,
        TEST_DEFAULT_ISSUER,
        None,
        Some(MESH_LOCAL_SUBSCRIBE_AUDIENCE),
    )
    .expect("local mesh JWT should mint")
}

/// How far past its `exp` a near-expiry test token already is at mint time.
///
/// gRPC verification applies a mandatory 60s skew leeway
/// (`GRPC_JWT_LEEWAY_SECONDS` in `src/grpc/auth.rs`) to `exp`, and
/// `authorization_deadline_from_verified_claims` derives the stream's
/// authorization lease from `exp + 60 - now_wall` measured against the
/// monotonic admission instant. A token minted with `exp = now - 45` is
/// therefore still admissible for `60 - 45 = 15s`, and its lease fires ~15s
/// after the *mint*, independent of when admission happened: the `-(T - T0)`
/// the wall clock contributes to `remaining` cancels the `+(T - T0)` that
/// `admitted_at` contributes.
///
/// The offset trades admission grace against wall-clock cost, both inside the
/// same 60s leeway. Raising it shrinks the grace window the client has to
/// connect and establish the stream before the token stops being admissible at
/// all; lowering it makes the lease wait — and therefore the test's wall-clock
/// cost in the `mesh-protocols` integration shard — grow toward a minute.
const EXPIRED_TOKEN_OFFSET_SECONDS: i64 = 45;

/// Mint a test-only near-expiry gRPC bearer token.
///
/// The ordinary helpers (`dp_client::generate_dp_jwt_full*`) hard-code
/// `exp = now + DP_JWT_TTL_SECONDS` (3540s), which puts the authorization lease
/// about an hour out and makes `StreamAuthEndReason::Expired` unreachable in a
/// test. This mints the same claim set with `exp` already
/// [`EXPIRED_TOKEN_OFFSET_SECONDS`] in the past, so the token is admitted
/// inside the verification leeway and its lease expires shortly afterwards.
///
/// `audience` is passed only for the MeshSubscribe surface, whose local policy
/// is `Required(MESH_LOCAL_SUBSCRIBE_AUDIENCE)`; ConfigSync's policy forbids a
/// reserved audience, so its token must carry no `aud` at all.
fn generate_near_expiry_jwt(node_id: &str, audience: Option<&str>) -> String {
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use serde_json::json;

    let now = UtcTimestamp::now().unix_timestamp();
    let mut claims = json!({
        "sub": node_id,
        "iat": now,
        "exp": now - EXPIRED_TOKEN_OFFSET_SECONDS,
        "iss": TEST_DEFAULT_ISSUER,
        "role": "data_plane",
    });
    if let Some(audience) = audience {
        claims["aud"] = json!(audience);
    }
    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(TEST_JWT_SECRET.as_bytes()).unwrap(),
    )
    .expect("near-expiry test JWT should mint")
}

/// Create a test Proxy entry.
fn create_test_proxy(id: &str, listen_path: &str) -> Proxy {
    Proxy {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: Some(format!("Test Proxy {}", id)),
        hosts: vec![],
        listen_path: Some(listen_path.to_string()),
        backend_scheme: Some(BackendScheme::Http),
        dispatch_kind: DispatchKind::from(BackendScheme::Http),
        backend_host: "localhost".to_string(),
        backend_port: 3000,
        backend_path: None,
        strip_listen_path: true,
        preserve_host_header: false,
        backend_connect_timeout_ms: 5000,
        backend_read_timeout_ms: 30000,
        backend_write_timeout_ms: 30000,
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        backend_tls_verify_server_cert: true,
        backend_tls_server_ca_cert_path: None,
        resolved_tls: Default::default(),
        dispatch_port_overrides: None,
        dispatch_port_override_fallback: None,
        dns_override: None,
        dns_cache_ttl_seconds: None,
        auth_mode: AuthMode::Single,
        plugins: vec![],

        pool_idle_timeout_seconds: None,
        pool_enable_http_keep_alive: None,
        pool_enable_http2: None,
        pool_tcp_keepalive_seconds: None,
        pool_http2_keep_alive_interval_seconds: None,
        pool_http2_keep_alive_timeout_seconds: None,
        pool_http2_initial_stream_window_size: None,
        pool_http2_initial_connection_window_size: None,
        pool_http2_adaptive_window: None,
        pool_http2_max_frame_size: None,
        pool_http2_max_concurrent_streams: None,
        pool_http3_connections_per_backend: None,
        h2_upgrade_policy: None,
        pool_http1_max_pending_requests: None,
        upstream_id: None,
        upstream_subset: None,
        api_spec_id: None,
        circuit_breaker: None,
        retry: None,
        response_body_mode: Default::default(),
        listen_port: None,
        frontend_tls: false,
        passthrough: false,
        udp_idle_timeout_seconds: 60,
        tcp_idle_timeout_seconds: Some(300),
        websocket_idle_timeout_seconds: None,
        websocket_permessage_deflate: Default::default(),
        allow_path_parameters: false,
        allowed_methods: None,
        allowed_ws_origins: vec![],
        udp_max_response_amplification_factor: None,
        stream_proxy_protocol: None,
        backend_proxy_protocol: None,
        stream_match: None,
        compiled_stream_match: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
        pending_limit_scope: None,
    }
}

/// Build a TCP stream proxy (`dispatch_kind.is_stream()`) bound to `listen_port`.
/// Used to drive `StreamListenerManager::wait_until_started` timeout coverage.
fn create_test_tcp_stream_proxy(id: &str, listen_port: u16) -> Proxy {
    let mut proxy = create_test_proxy(id, "/unused");
    proxy.backend_scheme = Some(BackendScheme::Tcp);
    proxy.dispatch_kind = DispatchKind::from(BackendScheme::Tcp);
    proxy.listen_path = None;
    proxy.listen_port = Some(listen_port);
    proxy.hosts = vec![];
    proxy
}

/// Create a GatewayConfig with the given number of test proxies.
fn create_test_config(proxy_count: usize) -> GatewayConfig {
    let proxies: Vec<Proxy> = (0..proxy_count)
        .map(|i| create_test_proxy(&format!("proxy-{}", i), &format!("/api-{}", i)))
        .collect();
    GatewayConfig {
        version: "1".to_string(),
        proxies,
        consumers: vec![],
        plugin_configs: vec![],
        upstreams: vec![],
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        ..Default::default()
    }
}

fn create_test_trust_bundles() -> TrustBundleSet {
    TrustBundleSet {
        local: TrustBundle {
            trust_domain: TrustDomain::new("cluster.local").unwrap(),
            x509_authorities: vec![BASE64.encode(TEST_LOCAL_ROOT_DER.as_slice())],
            jwt_authorities: Vec::new(),
            refresh_hint_seconds: Some(300),
        },
        federated: vec![TrustBundle {
            trust_domain: TrustDomain::new("remote.local").unwrap(),
            x509_authorities: vec![BASE64.encode(TEST_REMOTE_ROOT_DER.as_slice())],
            jwt_authorities: Vec::new(),
            refresh_hint_seconds: None,
        }],
    }
}

static TEST_LOCAL_ROOT_DER: LazyLock<Vec<u8>> =
    LazyLock::new(|| test_root_ca_der("cp-dp-local-root"));
static TEST_REMOTE_ROOT_DER: LazyLock<Vec<u8>> =
    LazyLock::new(|| test_root_ca_der("cp-dp-remote-root"));

fn test_root_ca_der(common_name: &str) -> Vec<u8> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .expect("test CA key generates");
    let mut params =
        rcgen::CertificateParams::new(Vec::<String>::new()).expect("test CA params build");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    let cert = params.self_signed(&key).expect("test CA self-signs");
    cert.der().to_vec()
}

fn create_test_mesh_config() -> GatewayConfig {
    let trust_domain = TrustDomain::new("cluster.local").unwrap();
    let mut config = GatewayConfig {
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    config.mesh = Some(Box::new(MeshConfig {
        workloads: vec![Workload {
            spiffe_id: SpiffeId::new("spiffe://cluster.local/ns/ferrum/sa/api").unwrap(),
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "api".to_string())]),
                namespace: Some("ferrum".to_string()),
            },
            service_name: "api".to_string(),
            service_namespace: None,
            addresses: Vec::new(),
            ports: vec![WorkloadPort {
                port: 8080,
                protocol: AppProtocol::Http,
                name: Some("http".to_string()),
            }],
            trust_domain,
            namespace: "ferrum".to_string(),
            network: None,
            cluster: None,
            weight: None,
            locality: None,
            service_account: None,
            pod_uid: None,
            node_waypoint: None,
            remote_provenance: false,
            mesh_transport: None,
        }],
        services: vec![MeshService {
            cluster_ips: Vec::new(),
            name: "api".to_string(),
            namespace: "ferrum".to_string(),
            ports: vec![ServicePort {
                port: 8080,
                protocol: AppProtocol::Http,
                name: Some("http".to_string()),
                target_port: None,
            }],
            workloads: Vec::new(),
            protocol_overrides: HashMap::new(),
            uid: None,
            allow_path_parameters: false,
        }],
        ..MeshConfig::default()
    }));
    config
}

/// Create a minimal EnvConfig for testing (file mode with dummy path).
fn create_test_env_config() -> ferrum_edge::config::EnvConfig {
    ferrum_edge::config::EnvConfig {
        mode: ferrum_edge::config::env_config::OperatingMode::File,
        log_level: "info".into(),
        enable_streaming_latency_tracking: false,
        proxy_http_port: 8000,
        proxy_https_port: 8443,
        frontend_tls_cert_path: None,
        frontend_tls_key_path: None,
        proxy_bind_address: "0.0.0.0".into(),
        admin_http_port: 9000,
        admin_https_port: 9443,
        admin_tls_cert_path: None,
        admin_tls_key_path: None,
        admin_bind_address: "0.0.0.0".into(),
        allow_insecure_admin_http: false,
        admin_jwt_secret: None,
        db_type: None,
        db_url: None,
        db_poll_interval: 30,
        db_rejected_delta_backoff_initial_seconds: 1,
        db_rejected_delta_backoff_max_seconds: 30,
        db_rejected_delta_full_reload_threshold: 3,
        db_tls_mode: None,
        db_tls_ca_cert_path: None,
        db_tls_client_cert_path: None,
        db_tls_client_key_path: None,
        file_config_path: Some("/tmp/test-config.json".into()),
        db_config_backup_path: None,
        db_failover_urls: Vec::new(),
        db_read_replica_url: None,
        cp_grpc_listen_addr: None,
        cp_dp_grpc_jwt_secret: None,
        dp_cp_grpc_urls: Vec::new(),
        dp_cp_failover_primary_retry_secs: 300,
        cp_grpc_tls_cert_path: None,
        cp_grpc_tls_key_path: None,
        cp_grpc_tls_client_ca_path: None,
        dp_grpc_tls_ca_cert_path: None,
        dp_grpc_tls_client_cert_path: None,
        dp_grpc_tls_client_key_path: None,
        dp_grpc_tls_no_verify: false,
        max_header_size_bytes: 32768,
        max_single_header_size_bytes: 16384,
        max_request_body_size_bytes: 10_485_760,
        max_response_body_size_bytes: 10_485_760,
        response_buffer_cutoff_bytes: 65_536,
        h2_coalesce_target_bytes: 131_072,
        dns_ttl_override: None,
        dns_overrides: HashMap::new(),
        dns_resolver_address: None,
        dns_resolver_hosts_file: None,
        dns_order: None,
        dns_min_ttl: 5,
        dns_stale_ttl: 3600,
        dns_error_ttl: 1,
        dns_failed_retry_interval: 10,
        dns_warmup_concurrency: 500,
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        tls_ca_bundle_path: None,
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        frontend_tls_client_ca_bundle_path: None,
        admin_tls_client_ca_bundle_path: None,
        tls_no_verify: false,
        admin_read_only: false,
        admin_tls_no_verify: false,
        enable_http3: false,
        http3_idle_timeout: 30,
        http3_max_streams: 1000,
        http3_stream_receive_window: 8_388_608,
        http3_receive_window: 33_554_432,
        http3_send_window: 8_388_608,
        http3_connections_per_backend: 4,
        http3_pool_idle_timeout_seconds: 120,
        pool_cleanup_interval_seconds: 30,
        tcp_idle_timeout_seconds: 300,
        udp_max_sessions: 10_000,
        udp_cleanup_interval_seconds: 10,
        tls_min_version: "1.2".into(),
        tls_max_version: "1.3".into(),
        tls_cipher_suites: None,
        tls_prefer_server_cipher_order: true,
        tls_curves: None,
        tls_session_cache_size: 4096,
        stream_proxy_bind_address: "0.0.0.0".into(),
        admin_allowed_cidrs: String::new(),
        trusted_proxies: String::new(),
        dns_cache_max_size: 10_000,
        dns_slow_threshold_ms: None,
        real_ip_header: None,
        dtls_cert_path: None,
        dtls_key_path: None,
        dtls_client_ca_cert_path: None,
        plugin_http_slow_threshold_ms: 1000,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        migrate_action: "up".into(),
        migrate_dry_run: false,
        worker_threads: None,
        blocking_threads: None,
        max_connections: 0,
        tcp_listen_backlog: 2048,
        server_http2_max_concurrent_streams: 250,
        ..Default::default()
    }
}

/// Create a ProxyState with empty config for DP testing.
fn create_test_proxy_state() -> ProxyState {
    let dns_cache = DnsCache::new(DnsConfig {
        global_overrides: HashMap::new(),
        resolver_addresses: None,
        hosts_file_path: None,
        dns_order: None,
        ttl_override_seconds: None,
        min_ttl_seconds: 5,
        stale_ttl_seconds: 3600,
        error_ttl_seconds: 1,
        max_cache_size: 10_000,
        warmup_concurrency: 500,
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        slow_threshold_ms: None,
        refresh_threshold_percent: 90,
        failed_retry_interval_seconds: 10,
        try_tcp_on_error: true,
        num_concurrent_reqs: 3,
        max_active_requests: 512,
        max_concurrent_refreshes: 64,
        shard_amount: 0,
    });
    let env_config = create_test_env_config();
    let (state, _health_check_handles) =
        ProxyState::new(GatewayConfig::default(), dns_cache, env_config, None, None).unwrap();
    state
}

/// Start a CP gRPC server on a random port and return the address and broadcast sender.
async fn start_test_cp_server(
    config: GatewayConfig,
) -> (
    SocketAddr,
    tokio::sync::broadcast::Sender<ferrum_edge::grpc::proto::ConfigUpdate>,
    tokio::task::JoinHandle<()>,
) {
    let config_arc = Arc::new(ArcSwap::new(Arc::new(config)));
    let server = CpGrpcServer::builder(config_arc.clone(), TEST_JWT_SECRET.to_string()).build();
    let update_tx = server.broadcasts().sender_for("ferrum");
    let (mesh_server, _mesh_update_tx) =
        MeshGrpcServer::builder(config_arc, TEST_JWT_SECRET.to_string()).build();

    // Bind to port 0 to get a random available port
    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);

    let handle = tokio::spawn(async move {
        Server::builder()
            .add_service(server.into_service())
            .add_service(mesh_server.into_service())
            .serve_with_incoming(incoming)
            .await
            .expect("gRPC server failed");
    });

    // Give the server a moment to start
    tokio::time::sleep(Duration::from_millis(50)).await;

    (addr, update_tx, handle)
}

/// A CP gRPC server whose transport can actually be severed mid-stream.
///
/// `start_test_cp_server` runs tonic on the *test* runtime, and tonic spawns a
/// detached `tokio::spawn` task per accepted connection (`serve_connection` in
/// `tonic::transport::server`). Aborting the returned `JoinHandle` therefore
/// only drops the accept loop and its listener — every already-established
/// ConfigSync stream keeps being served forever. A DP connected to such a
/// "killed" CP never observes EOF, never fails over, and every assertion that
/// depends on failover silently becomes vacuous.
///
/// This variant owns a dedicated runtime instead. Shutting that runtime down
/// drops the accept loop *and* every per-connection task, closing their
/// sockets, so the DP sees the CP go away exactly as it would in production.
struct SeverableTestCpServer {
    addr: SocketAddr,
    /// Broadcast sender for this CP's `ferrum` namespace, so a test can push
    /// deltas from a CP it later severs.
    update_tx: tokio::sync::broadcast::Sender<ferrum_edge::grpc::proto::ConfigUpdate>,
    runtime: Option<tokio::runtime::Runtime>,
}

impl SeverableTestCpServer {
    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    /// Close the listener and every established stream on this CP.
    ///
    /// `shutdown_background` is used rather than dropping the runtime so this is
    /// safe to call from inside the test's async context.
    fn sever(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

impl Drop for SeverableTestCpServer {
    fn drop(&mut self) {
        self.sever();
    }
}

/// Start a CP whose established ConfigSync streams can be severed on demand.
///
/// See [`SeverableTestCpServer`] for why `start_test_cp_server` cannot do this.
async fn start_severable_test_cp_server(config: GatewayConfig) -> SeverableTestCpServer {
    let config_arc = Arc::new(ArcSwap::new(Arc::new(config)));
    let server = CpGrpcServer::builder(config_arc.clone(), TEST_JWT_SECRET.to_string()).build();
    let update_tx = server.broadcasts().sender_for("ferrum");
    let (mesh_server, _mesh_update_tx) =
        MeshGrpcServer::builder(config_arc, TEST_JWT_SECRET.to_string()).build();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("dedicated CP runtime should build");

    // The listener must be bound on the runtime that will serve it: a socket
    // registered with one reactor cannot be polled from another.
    let (addr_tx, addr_rx) = tokio::sync::oneshot::channel();
    runtime.spawn(async move {
        let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        if addr_tx.send(addr).is_err() {
            return;
        }
        // Never `expect` here: the future is dropped by `sever()`, and a
        // shutdown-time error is the expected outcome, not a test failure.
        let _ = Server::builder()
            .add_service(server.into_service())
            .add_service(mesh_server.into_service())
            .serve_with_incoming(incoming)
            .await;
    });

    let addr = addr_rx.await.expect("CP listener should bind");

    SeverableTestCpServer {
        addr,
        update_tx,
        runtime: Some(runtime),
    }
}

/// Start a CP with the supplied correlation/client-attribution ownership value.
async fn start_test_cp_server_with_real_ip_header(
    config: GatewayConfig,
    real_ip_header: &str,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let config_arc = Arc::new(ArcSwap::new(Arc::new(config)));
    let server = CpGrpcServer::builder(config_arc, TEST_JWT_SECRET.to_string())
        .real_ip_header(Some(real_ip_header.to_string()))
        .build();
    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let handle = tokio::spawn(async move {
        Server::builder()
            .add_service(server.into_service())
            .serve_with_incoming(incoming)
            .await
            .expect("gRPC server failed");
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    (addr, handle)
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_receives_initial_config_from_cp() {
    // Start CP server with 2 proxies
    let cp_config = create_test_config(2);
    let (addr, _update_tx, _server_handle) = start_test_cp_server(cp_config.clone()).await;

    // Create DP proxy state (starts empty)
    let proxy_state = create_test_proxy_state();
    assert_eq!(proxy_state.config.load().proxies.len(), 0);

    // Connect to CP and receive initial config (DP generates JWT from shared secret).
    //
    // `connect_and_subscribe` is a long-lived streaming subscription — it
    // only returns when the stream ends or errors. The previous
    // `timeout(5s, connect_and_subscribe(...))` therefore *always* burned
    // the full 5 s timeout window: the stream stays open, the timeout
    // fires, the test treats `Err(_)` as "success after we already saw
    // the config." Switching to spawn-and-poll drops this test from
    // ~5 s to under 100 ms.
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let node_id = "test-node-1";

    let ps = proxy_state.clone();
    let cp_url_clone = cp_url.clone();
    let secret = test_secret();
    let node_id_owned = node_id.to_string();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url_clone,
            &secret,
            &node_id_owned,
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    let received = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        received.is_ok(),
        "DP did not receive initial config within 5s"
    );

    let current_config = proxy_state.config.load();
    assert_eq!(
        current_config.proxies.len(),
        2,
        "DP should have received 2 proxies from CP"
    );
    assert_eq!(current_config.proxies[0].id, "proxy-0");
    assert_eq!(current_config.proxies[1].id, "proxy-1");

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_stores_gateway_trust_bundles_from_initial_snapshot() {
    let mut cp_config = create_test_config(1);
    cp_config.trust_bundles = Some(Box::new(create_test_trust_bundles()));
    let (addr, _update_tx, _server_handle) = start_test_cp_server(cp_config).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "trust-bundle-node-1",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    let received = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.gateway_trust_bundles.load().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        received.is_ok(),
        "DP should store CP-delivered gateway trust bundles"
    );

    let loaded = proxy_state.gateway_trust_bundles.load_full();
    let trust_bundles = loaded.as_ref().as_ref().expect("trust bundles stored");
    assert_eq!(trust_bundles.local.trust_domain.as_str(), "cluster.local");
    assert_eq!(
        trust_bundles.local.x509_authorities,
        vec![(*TEST_LOCAL_ROOT_DER).clone()]
    );
    assert_eq!(trust_bundles.federated.len(), 1);
    assert!(
        proxy_state.config.load().trust_bundles.is_none(),
        "DP-facing GatewayConfig JSON should not carry trust bundles"
    );
    assert!(proxy_state.gateway_svid_bundle.load().is_none());

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_stores_gateway_trust_bundles_from_delta_side_channel() {
    let cp_config = create_test_config(1);
    let (addr, update_tx, _server_handle) = start_test_cp_server(cp_config).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "trust-bundle-node-2",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    let received_initial = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(received_initial.is_ok(), "DP should receive initial config");

    let delta = IncrementalResult {
        added_or_modified_proxies: vec![],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };
    let trust_bundles = create_test_trust_bundles();
    let version = delta.poll_timestamp.to_rfc3339();
    CpGrpcServer::broadcast_delta_with_trust_bundles(
        &update_tx,
        &delta,
        &version,
        GatewayTrustPublication::Replace(&trust_bundles),
    );

    let received_trust =
        timeout(Duration::from_secs(5), async {
            loop {
                let loaded = proxy_state.gateway_trust_bundles.load();
                if loaded.as_ref().as_ref().is_some_and(|tb| {
                    tb.local.x509_authorities == vec![(*TEST_LOCAL_ROOT_DER).clone()]
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
    assert!(
        received_trust.is_ok(),
        "DP should apply gateway trust bundles from delta side-channel"
    );

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_trust_delta_terminates_without_mutating_last_known_good_generation() {
    let mut cp_config = create_test_config(1);
    cp_config.trust_bundles = Some(Box::new(create_test_trust_bundles()));
    let (addr, update_tx, _server_handle) = start_test_cp_server(cp_config).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "invalid-trust-delta-node",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 1
                && proxy_state.gateway_trust_bundles.load().is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("initial config and trust should become live");

    let config_before = proxy_state.config.load_full();
    let trust_before = proxy_state.gateway_trust_bundles.load_full();
    let epoch_before = proxy_state.request_epoch.load();
    let delta = IncrementalResult {
        added_or_modified_proxies: vec![create_test_proxy("must-not-apply", "/rejected")],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };
    let invalid_trust = TrustBundleSet {
        local: TrustBundle {
            trust_domain: TrustDomain::new("cluster.local").unwrap(),
            x509_authorities: vec![BASE64.encode(b"base64-valid-but-not-x509")],
            jwt_authorities: Vec::new(),
            refresh_hint_seconds: None,
        },
        federated: Vec::new(),
    };
    let update = ferrum_edge::grpc::proto::ConfigUpdate {
        update_type: 1,
        config_json: serde_json::to_string(&delta).expect("delta serializes"),
        version: delta.poll_timestamp.to_rfc3339(),
        timestamp: UtcTimestamp::now().unix_timestamp(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        trust_bundles_json: serde_json::to_string(&invalid_trust)
            .expect("invalid trust fixture serializes"),
        heartbeat: false,
        config_source_stale_ms: 0,
    };
    update_tx.send(update).expect("test subscriber is live");

    timeout(Duration::from_secs(5), client_handle)
        .await
        .expect("invalid trust should terminate the subscription")
        .expect("client task should join")
        .expect("invalid trust uses the bounded resync disposition");

    assert!(Arc::ptr_eq(&proxy_state.config.load_full(), &config_before));
    assert!(Arc::ptr_eq(
        &proxy_state.gateway_trust_bundles.load_full(),
        &trust_before
    ));
    assert!(Arc::ptr_eq(
        &proxy_state.request_epoch.load(),
        &epoch_before
    ));
    assert_eq!(proxy_state.config.load().proxies.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_rejects_gateway_trust_bundles_from_rejected_delta() {
    let cp_config = create_test_config(1);
    let (addr, update_tx, config_arc, _server_handle) =
        start_test_cp_server_with_capacity(cp_config, 16).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let connection_state = Arc::new(ArcSwap::new(Arc::new(
        DpCpConnectionState::new_disconnected(&cp_url),
    )));
    let client_connection_state = connection_state.clone();
    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_shutdown_and_startup_ready(
            vec![cp_url],
            test_secret(),
            ps,
            None,
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            Some(client_connection_state),
            None,
        )
        .await;
    });

    let received_initial = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(received_initial.is_ok(), "DP should receive initial config");

    let delta = IncrementalResult {
        added_or_modified_proxies: vec![
            create_test_proxy("proxy-missed", "/api-missed"),
            create_test_proxy("proxy-conflict", "/api-0"),
        ],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };
    let trust_bundles = create_test_trust_bundles();
    let version = delta.poll_timestamp.to_rfc3339();
    CpGrpcServer::broadcast_delta_with_trust_bundles(
        &update_tx,
        &delta,
        &version,
        GatewayTrustPublication::Replace(&trust_bundles),
    );

    // The CP fixes only the bad member in a later delta. Because the original
    // mixed batch was rejected atomically, the DP must not keep consuming that
    // stream and apply this partial fix against the wrong base. Its reconnect
    // must instead recover all three resources from the authoritative snapshot.
    let mut authoritative = create_test_config(1);
    authoritative
        .proxies
        .push(create_test_proxy("proxy-missed", "/api-missed"));
    authoritative
        .proxies
        .push(create_test_proxy("proxy-conflict", "/api-fixed"));
    authoritative.loaded_at = UtcTimestamp::now();
    config_arc.store(Arc::new(authoritative));
    let partial_fix = IncrementalResult {
        added_or_modified_proxies: vec![create_test_proxy("proxy-conflict", "/api-fixed")],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };
    let partial_version = partial_fix.poll_timestamp.to_rfc3339();
    CpGrpcServer::broadcast_delta(&update_tx, &partial_fix, &partial_version);

    let resubscribed = timeout(Duration::from_secs(5), async {
        loop {
            let state = connection_state.load();
            if state.config_divergence_recoveries_total >= 1
                && !state.config_diverged
                && proxy_state.config.load().proxies.len() == 3
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        resubscribed.is_ok(),
        "DP should terminate the rejected-delta stream and resubscribe"
    );
    assert!(
        proxy_state.gateway_trust_bundles.load().is_none(),
        "Trust side-channel from a rejected resource batch must not apply"
    );
    assert_eq!(
        proxy_state.config.load().proxies.len(),
        3,
        "Full-snapshot recovery must restore both members of the rejected mixed batch"
    );

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_clears_gateway_trust_bundles_from_explicit_side_channel_null() {
    let mut cp_config = create_test_config(1);
    cp_config.trust_bundles = Some(Box::new(create_test_trust_bundles()));
    let (addr, update_tx, _server_handle) = start_test_cp_server(cp_config).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "trust-bundle-node-3",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    let received_initial = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.gateway_trust_bundles.load().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        received_initial.is_ok(),
        "DP should receive initial gateway trust bundles"
    );

    let cleared_config = create_test_config(1);
    CpGrpcServer::broadcast_update(&update_tx, &cleared_config);

    let cleared = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.gateway_trust_bundles.load().is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        cleared.is_ok(),
        "DP should clear CP-delivered trust bundles when CP sends side-channel null"
    );

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_mesh_subscribe_receives_initial_mesh_slice() {
    let cp_config = create_test_mesh_config();
    let (addr, _update_tx, _server_handle) = start_test_cp_server(cp_config).await;
    let token = generate_local_mesh_jwt("mesh-node");
    let auth_header = format!("Bearer {token}");
    let channel =
        tonic::transport::Channel::from_shared(format!("http://127.0.0.1:{}", addr.port()))
            .unwrap()
            .connect()
            .await
            .unwrap();
    let mut client =
        ferrum_edge::grpc::proto::mesh_config_sync_client::MeshConfigSyncClient::with_interceptor(
            channel,
            move |mut req: tonic::Request<()>| {
                req.metadata_mut().insert(
                    "authorization",
                    tonic::metadata::MetadataValue::try_from(auth_header.as_str()).unwrap(),
                );
                Ok(req)
            },
        );

    let request = tonic::Request::new(ferrum_edge::grpc::proto::MeshSubscribeRequest {
        node_id: "mesh-node".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        namespace: "ferrum".to_string(),
        workload_spiffe_id: "spiffe://cluster.local/ns/ferrum/sa/api".to_string(),
        labels: HashMap::from([("app".to_string(), "api".to_string())]),
        waypoint_name: String::new(),
        ambient_udp_source_scoping: false,
        remote_discovery: false,
        node_waypoint_capture_scoping: false,
        sidecar_http_routes: false,
        service_waypoint_http_routes: false,
        service_waypoint_l7_termination: false,
        egress_admitted_workload_import: false,
    });
    let mut stream = client.mesh_subscribe(request).await.unwrap().into_inner();
    let update = stream.message().await.unwrap().unwrap();
    let slice: ferrum_edge::modes::mesh::slice::MeshSlice =
        serde_json::from_str(&update.mesh_slice_json).unwrap();

    assert_eq!(slice.node_id, "mesh-node");
    assert_eq!(slice.services.len(), 1);
    assert_eq!(slice.services[0].name, "api");
    assert_eq!(slice.workloads.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_mesh_subscribe_waypoint_name_narrows_initial_slice() {
    let mut cp_config = GatewayConfig {
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    cp_config.mesh = Some(Box::new(MeshConfig {
        services: vec![
            MeshService {
                cluster_ips: Vec::new(),
                name: "api".to_string(),
                namespace: "ferrum".to_string(),
                ports: vec![ServicePort {
                    port: 8080,
                    protocol: AppProtocol::Http,
                    name: Some("http".to_string()),
                    target_port: None,
                }],
                workloads: Vec::new(),
                protocol_overrides: HashMap::new(),
                uid: None,
                allow_path_parameters: false,
            },
            MeshService {
                cluster_ips: Vec::new(),
                name: "billing".to_string(),
                namespace: "ferrum".to_string(),
                ports: vec![ServicePort {
                    port: 9090,
                    protocol: AppProtocol::Http,
                    name: Some("http".to_string()),
                    target_port: None,
                }],
                workloads: Vec::new(),
                protocol_overrides: HashMap::new(),
                uid: None,
                allow_path_parameters: false,
            },
        ],
        waypoint_bindings: vec![MeshWaypointBinding {
            name: "api-waypoint".to_string(),
            namespace: "ferrum".to_string(),
            waypoint_for: "service".to_string(),
            gateway_class_name: None,
            services: vec![MeshWaypointServiceRef {
                namespace: "ferrum".to_string(),
                name: "api".to_string(),
            }],
        }],
        ..MeshConfig::default()
    }));

    let (addr, _update_tx, _server_handle) = start_test_cp_server(cp_config).await;
    let token = generate_local_mesh_jwt("mesh-node");
    let auth_header = format!("Bearer {token}");
    let channel =
        tonic::transport::Channel::from_shared(format!("http://127.0.0.1:{}", addr.port()))
            .unwrap()
            .connect()
            .await
            .unwrap();
    let mut client =
        ferrum_edge::grpc::proto::mesh_config_sync_client::MeshConfigSyncClient::with_interceptor(
            channel,
            move |mut req: tonic::Request<()>| {
                req.metadata_mut().insert(
                    "authorization",
                    tonic::metadata::MetadataValue::try_from(auth_header.as_str()).unwrap(),
                );
                Ok(req)
            },
        );

    let request = tonic::Request::new(ferrum_edge::grpc::proto::MeshSubscribeRequest {
        node_id: "mesh-node".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        namespace: "ferrum".to_string(),
        workload_spiffe_id: String::new(),
        labels: HashMap::new(),
        waypoint_name: "api-waypoint".to_string(),
        ambient_udp_source_scoping: false,
        remote_discovery: false,
        node_waypoint_capture_scoping: false,
        sidecar_http_routes: false,
        service_waypoint_http_routes: false,
        service_waypoint_l7_termination: false,
        egress_admitted_workload_import: false,
    });
    let mut stream = client.mesh_subscribe(request).await.unwrap().into_inner();
    let update = stream.message().await.unwrap().unwrap();
    let slice: ferrum_edge::modes::mesh::slice::MeshSlice =
        serde_json::from_str(&update.mesh_slice_json).unwrap();

    assert_eq!(slice.waypoint_name.as_deref(), Some("api-waypoint"));
    assert_eq!(slice.services.len(), 1);
    assert_eq!(slice.services[0].name, "api");
}

#[tokio::test(flavor = "multi_thread")]
async fn test_native_mesh_client_installs_mesh_slice_from_cp() {
    let cp_config = create_test_mesh_config();
    let (addr, _update_tx, _server_handle) = start_test_cp_server(cp_config).await;
    let state = MeshRuntimeState::new();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let client_config = NativeMeshClientConfig {
        node_id: "mesh-node".to_string(),
        namespace: "ferrum".to_string(),
        workload_spiffe_id: Some("spiffe://cluster.local/ns/ferrum/sa/api".to_string()),
        waypoint_name: None,
        labels: HashMap::from([("app".to_string(), "api".to_string())]),
        ambient_udp_source_scoping: false,
        node_waypoint_capture_scoping: false,
        sidecar_http_routes: false,
        service_waypoint_http_routes: false,
        service_waypoint_l7_termination: false,
        egress_admitted_workload_import: false,
        primary_retry_secs: 0,
        timings: MeshStreamTimings::production(),
    };
    let handle = tokio::spawn(start_native_mesh_client_with_shutdown(
        vec![format!("http://127.0.0.1:{}", addr.port())],
        test_secret(),
        client_config,
        state.clone(),
        shutdown_rx,
        None,
        None,
    ));

    timeout(Duration::from_secs(5), state.wait_for_first_slice())
        .await
        .expect("native mesh client should install first slice");
    let snapshot = state.snapshot();
    let slice = snapshot.as_ref().as_ref().expect("slice installed");
    assert_eq!(slice.node_id, "mesh-node");
    assert_eq!(slice.services.len(), 1);
    assert_eq!(slice.workloads.len(), 1);

    shutdown_tx.send(true).expect("shutdown signal sent");
    timeout(Duration::from_secs(2), handle)
        .await
        .expect("native mesh client should exit on shutdown")
        .expect("native mesh client task should not panic");
}

#[tokio::test(flavor = "multi_thread")]
async fn test_xds_ads_stream_returns_lds_snapshot() {
    let config_arc = Arc::new(ArcSwap::new(Arc::new(create_test_mesh_config())));
    let cp_server = CpGrpcServer::builder(config_arc.clone(), TEST_JWT_SECRET.to_string()).build();
    let update_tx = cp_server.broadcasts().sender_for("ferrum");
    let xds_server = XdsAdsServer::new(
        config_arc,
        update_tx,
        TEST_JWT_SECRET.to_string(),
        ferrum_edge::grpc::cp_server::DEFAULT_CP_DP_JWT_ISSUER.to_string(),
        "ferrum".to_string(),
        32,
    );

    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let _server_handle = tokio::spawn(async move {
        Server::builder()
            .add_service(xds_server.into_service())
            .serve_with_incoming(incoming)
            .await
            .expect("xDS server failed");
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let channel =
        tonic::transport::Channel::from_shared(format!("http://127.0.0.1:{}", addr.port()))
            .unwrap()
            .connect()
            .await
            .unwrap();
    let mut client =
        ferrum_edge::xds::proto::aggregated_discovery_service_client::AggregatedDiscoveryServiceClient::new(
            channel,
        );
    let token = dp_client::generate_dp_jwt(TEST_JWT_SECRET, "xds-node").unwrap();
    let requests = tokio_stream::iter(vec![ferrum_edge::xds::proto::DiscoveryRequest {
        version_info: String::new(),
        node: Some(ferrum_edge::xds::proto::Node {
            id: "xds-node".to_string(),
            cluster: String::new(),
            metadata: Vec::new(),
        }),
        resource_names: vec!["*".to_string()],
        type_url: LDS_TYPE_URL.to_string(),
        response_nonce: String::new(),
        error_detail: None,
    }]);
    let mut request = tonic::Request::new(requests);
    request.metadata_mut().insert(
        "authorization",
        tonic::metadata::MetadataValue::try_from(format!("Bearer {token}")).unwrap(),
    );

    let mut stream = client
        .stream_aggregated_resources(request)
        .await
        .unwrap()
        .into_inner();
    let response = stream.message().await.unwrap().unwrap();

    assert_eq!(response.type_url, LDS_TYPE_URL);
    assert_eq!(response.resources.len(), 1);
    assert!(!response.version_info.is_empty());
    assert!(!response.nonce.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn test_xds_ads_per_node_stream_cap_rejects_excess_streams() {
    use ferrum_edge::xds::proto::aggregated_discovery_service_client::AggregatedDiscoveryServiceClient;
    use ferrum_edge::xds::proto::{DiscoveryRequest, Node};

    let config_arc = Arc::new(ArcSwap::new(Arc::new(create_test_mesh_config())));
    let cp_server = CpGrpcServer::builder(config_arc.clone(), TEST_JWT_SECRET.to_string()).build();
    let update_tx = cp_server.broadcasts().sender_for("ferrum");
    // Cap concurrent ADS streams per node id at 1.
    let xds_server = XdsAdsServer::new(
        config_arc,
        update_tx,
        TEST_JWT_SECRET.to_string(),
        ferrum_edge::grpc::cp_server::DEFAULT_CP_DP_JWT_ISSUER.to_string(),
        "ferrum".to_string(),
        32,
    )
    .with_max_streams_per_node(1);

    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let _server_handle = tokio::spawn(async move {
        Server::builder()
            .add_service(xds_server.into_service())
            .serve_with_incoming(incoming)
            .await
            .expect("xDS server failed");
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let url = format!("http://127.0.0.1:{}", addr.port());
    let token = dp_client::generate_dp_jwt(TEST_JWT_SECRET, "capped-node").unwrap();
    let bearer =
        move || tonic::metadata::MetadataValue::try_from(format!("Bearer {token}")).unwrap();
    let lds_request = || DiscoveryRequest {
        version_info: String::new(),
        node: Some(Node {
            id: "capped-node".to_string(),
            cluster: String::new(),
            metadata: Vec::new(),
        }),
        resource_names: vec!["*".to_string()],
        type_url: LDS_TYPE_URL.to_string(),
        response_nonce: String::new(),
        error_detail: None,
    };

    // First stream: keep the request sender alive so the stream stays open.
    let channel_one = tonic::transport::Channel::from_shared(url.clone())
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client_one = AggregatedDiscoveryServiceClient::new(channel_one);
    let (req_tx_one, req_rx_one) = tokio::sync::mpsc::channel::<DiscoveryRequest>(4);
    req_tx_one.send(lds_request()).await.unwrap();
    let mut request_one =
        tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(req_rx_one));
    request_one.metadata_mut().insert("authorization", bearer());
    let mut stream_one = client_one
        .stream_aggregated_resources(request_one)
        .await
        .unwrap()
        .into_inner();
    // Drain the first response so the server has registered the node stream.
    let first = stream_one.message().await.unwrap().unwrap();
    assert_eq!(first.type_url, LDS_TYPE_URL);

    // Second concurrent stream for the SAME node id must be rejected once its
    // first request resolves the node id and trips the per-node ceiling.
    let channel_two = tonic::transport::Channel::from_shared(url)
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client_two = AggregatedDiscoveryServiceClient::new(channel_two);
    let (req_tx_two, req_rx_two) = tokio::sync::mpsc::channel::<DiscoveryRequest>(4);
    req_tx_two.send(lds_request()).await.unwrap();
    let mut request_two =
        tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(req_rx_two));
    request_two.metadata_mut().insert("authorization", bearer());
    let mut stream_two = client_two
        .stream_aggregated_resources(request_two)
        .await
        .unwrap()
        .into_inner();
    let rejection = timeout(Duration::from_secs(5), stream_two.message())
        .await
        .expect("second stream resolves quickly")
        .expect_err("second concurrent stream for the node must be rejected");
    assert_eq!(rejection.code(), tonic::Code::ResourceExhausted);
    assert!(
        rejection
            .message()
            .contains("per-node concurrent stream limit"),
        "unexpected rejection message: {}",
        rejection.message()
    );

    // Keep the first stream's sender alive until the assertion completes so the
    // ceiling is genuinely exercised against a live concurrent stream.
    drop(req_tx_one);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_receives_config_updates() {
    // Start CP server with initial config of 1 proxy
    let cp_config = create_test_config(1);
    let (addr, update_tx, _server_handle) = start_test_cp_server(cp_config).await;

    // Create DP proxy state (starts empty)
    let proxy_state = create_test_proxy_state();

    // Spawn the DP client in the background (DP generates JWT from shared secret)
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "test-node-2",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    // Wait for initial config to arrive
    let received_initial = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        received_initial.is_ok(),
        "DP should have received initial config with 1 proxy"
    );

    // Now broadcast an updated config with 3 proxies
    let updated_config = create_test_config(3);
    CpGrpcServer::broadcast_update(&update_tx, &updated_config);

    // Wait for the update to arrive
    let received_update = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        received_update.is_ok(),
        "DP should have received updated config with 3 proxies"
    );

    let current_config = proxy_state.config.load();
    assert_eq!(current_config.proxies.len(), 3);
    assert_eq!(current_config.proxies[2].id, "proxy-2");

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_rejects_invalid_token() {
    // Start CP server
    let cp_config = create_test_config(1);
    let (addr, _update_tx, _server_handle) = start_test_cp_server(cp_config).await;

    // DP uses a WRONG secret — the JWT it generates won't verify on the CP
    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());

    let result = timeout(
        Duration::from_secs(5),
        dp_client::connect_and_subscribe(
            &cp_url,
            &GrpcJwtSecret::new("wrong-secret-key".to_string()),
            "bad-node",
            &proxy_state,
            None,
            "ferrum",
        ),
    )
    .await;

    match result {
        Ok(Err(e)) => {
            // Should get an authentication error
            let err_msg = format!("{}", e);
            assert!(
                err_msg.contains("Unauthenticated")
                    || err_msg.contains("unauthenticated")
                    || err_msg.contains("token"),
                "Expected authentication error, got: {}",
                err_msg
            );
        }
        Ok(Ok(())) => panic!("Should have rejected invalid token"),
        Err(_) => panic!("Should have responded before timeout"),
    }

    // Verify proxy state was NOT updated
    assert_eq!(
        proxy_state.config.load().proxies.len(),
        0,
        "Config should remain empty after auth failure"
    );
}

/// Verify that the CP rejects correctly-signed JWTs that are missing required claims.
///
/// This uses a raw tonic client (bypassing `dp_client::connect_and_subscribe`) to
/// craft a token with the correct secret but missing `sub` and `iat` claims.
/// This exercises the CP's `verify_jwt_metadata()` defense-in-depth validation.
#[tokio::test(flavor = "multi_thread")]
async fn test_cp_rejects_token_missing_required_claims() {
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use serde_json::json;

    let cp_config = create_test_config(1);
    let (addr, _update_tx, _server_handle) = start_test_cp_server(cp_config).await;

    // Create a token signed with the correct secret but missing required claims (no sub, no iat)
    let now = UtcTimestamp::now().unix_timestamp();
    let minimal_claims = json!({"exp": now + 3600, "role": "data_plane"});
    let token_no_sub = encode(
        &Header::new(Algorithm::HS256),
        &minimal_claims,
        &EncodingKey::from_secret(TEST_JWT_SECRET.as_bytes()).unwrap(),
    )
    .unwrap();

    // Connect directly via tonic (bypassing dp_client which always generates valid tokens)
    let channel =
        tonic::transport::Channel::from_shared(format!("http://127.0.0.1:{}", addr.port()))
            .unwrap()
            .connect()
            .await
            .unwrap();

    let token_meta: tonic::metadata::MetadataValue<_> =
        format!("Bearer {}", token_no_sub).parse().unwrap();
    let mut client =
        ferrum_edge::grpc::proto::config_sync_client::ConfigSyncClient::with_interceptor(
            channel,
            move |mut req: tonic::Request<()>| {
                req.metadata_mut()
                    .insert("authorization", token_meta.clone());
                Ok(req)
            },
        );

    let request = tonic::Request::new(ferrum_edge::grpc::proto::SubscribeRequest {
        node_id: "missing-claims-node".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        namespace: "ferrum".to_string(),
        real_ip_header: Some(String::new()),
        backend_egress_policy: None,
    });

    let result = client.subscribe(request).await;
    assert!(
        result.is_err(),
        "CP should reject token missing required claims"
    );
    let status = result.unwrap_err();
    assert_eq!(
        status.code(),
        tonic::Code::Unauthenticated,
        "Expected Unauthenticated error, got: {}",
        status
    );
}

/// Helper: connect a tonic channel + interceptor that attaches `token` as the
/// bearer credential, and yield a `ConfigSyncClient` ready to issue calls. A
/// macro (rather than a fn returning `impl Future<Output = ConfigSyncClient<…>>`)
/// keeps the concrete client type local to each test, so clippy's
/// `type_complexity` rule does not fire on the function signature.
macro_rules! connect_client_with_token {
    ($bound_addr:expr, $token:expr) => {{
        let channel = tonic::transport::Channel::from_shared(format!(
            "http://127.0.0.1:{}",
            $bound_addr.port()
        ))
        .unwrap()
        .connect()
        .await
        .unwrap();
        let token_meta: tonic::metadata::MetadataValue<_> =
            format!("Bearer {}", $token).parse().unwrap();
        ferrum_edge::grpc::proto::config_sync_client::ConfigSyncClient::with_interceptor(
            channel,
            move |mut req: tonic::Request<()>| {
                req.metadata_mut()
                    .insert("authorization", token_meta.clone());
                Ok(req)
            },
        )
    }};
}

macro_rules! connect_mesh_client_with_token {
    ($bound_addr:expr, $token:expr) => {{
        let channel = tonic::transport::Channel::from_shared(format!(
            "http://127.0.0.1:{}",
            $bound_addr.port()
        ))
        .unwrap()
        .connect()
        .await
        .unwrap();
        let token_meta: tonic::metadata::MetadataValue<_> =
            format!("Bearer {}", $token).parse().unwrap();
        ferrum_edge::grpc::proto::mesh_config_sync_client::MeshConfigSyncClient::with_interceptor(
            channel,
            move |mut req: tonic::Request<()>| {
                req.metadata_mut()
                    .insert("authorization", token_meta.clone());
                Ok(req)
            },
        )
    }};
}

/// Default issuer used by `start_test_cp_server`'s default `CpGrpcServer::builder()` path.
const TEST_DEFAULT_ISSUER: &str = "ferrum-edge-cp-dp";

/// The verified `sub` names the data plane in the CP's registry, so a token
/// whose subject cannot name anyone must be refused before a stream is opened.
/// Everything else about these tokens is valid.
#[tokio::test(flavor = "multi_thread")]
async fn test_cp_rejects_token_whose_subject_names_no_one() {
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use serde_json::json;

    let (addr, _update_tx, _server_handle) = start_test_cp_server(create_test_config(1)).await;
    let now = UtcTimestamp::now().unix_timestamp();

    for (subject, refusal) in [
        (json!("dp-subject"), None),
        (json!(""), Some("subject claim must not be empty")),
        (json!(" \t"), Some("subject claim must not be empty")),
        // Refused while the claims are decoded, with a generic message.
        (json!(7), Some("Invalid token")),
        (json!(["dp-subject"]), Some("Invalid token")),
        (json!(null), Some("Invalid token")),
    ] {
        let token = encode(
            &Header::new(Algorithm::HS256),
            &json!({
                "sub": subject,
                "iss": TEST_DEFAULT_ISSUER,
                "iat": now,
                "exp": now + 3600,
                "role": "data_plane"
            }),
            &EncodingKey::from_secret(TEST_JWT_SECRET.as_bytes()).unwrap(),
        )
        .unwrap();
        let mut client = connect_client_with_token!(addr, token);
        let result = client
            .subscribe(tonic::Request::new(
                ferrum_edge::grpc::proto::SubscribeRequest {
                    node_id: "dp-subject".to_string(),
                    ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
                    config_sync_build: config_sync_build_identity().to_string(),
                    namespace: "ferrum".to_string(),
                    real_ip_header: Some(String::new()),
                    backend_egress_policy: None,
                },
            ))
            .await;
        match (result, refusal) {
            (Ok(_), None) => {}
            (Err(status), Some(needle)) => {
                assert_eq!(status.code(), tonic::Code::Unauthenticated, "{subject}");
                assert!(
                    status.message().contains(needle),
                    "{subject}: {}",
                    status.message()
                );
            }
            (Ok(_), Some(_)) => panic!("subject {subject} must be refused"),
            (Err(status), None) => panic!("subject {subject} must be accepted: {status}"),
        }
    }
}

/// Verify that the CP accepts a DP token whose `iss` claim matches the
/// configured expected issuer. Sanity check that the new issuer enforcement
/// does not break the happy path.
#[tokio::test(flavor = "multi_thread")]
async fn test_cp_accepts_token_with_matching_issuer() {
    let cp_config = create_test_config(1);
    let (addr, _update_tx, _server_handle) = start_test_cp_server(cp_config).await;

    // Mint a token with the default issuer that the test CP expects.
    let token =
        dp_client::generate_dp_jwt_with_issuer(TEST_JWT_SECRET, "iss-good", TEST_DEFAULT_ISSUER)
            .unwrap();
    let mut client = connect_client_with_token!(addr, token);

    let request = tonic::Request::new(ferrum_edge::grpc::proto::SubscribeRequest {
        node_id: "iss-good".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        namespace: "ferrum".to_string(),
        real_ip_header: Some(String::new()),
        backend_egress_policy: None,
    });

    let result = client.subscribe(request).await;
    assert!(
        result.is_ok(),
        "CP should accept token with matching issuer, got: {:?}",
        result.err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_cp_enforces_real_ip_header_ownership_contract_before_distribution() {
    let (addr, server_handle) =
        start_test_cp_server_with_real_ip_header(create_test_config(1), "cf-connecting-ip").await;
    let token = dp_client::generate_dp_jwt_with_issuer(
        TEST_JWT_SECRET,
        "real-ip-owner",
        TEST_DEFAULT_ISSUER,
    )
    .unwrap();
    let mut client = connect_client_with_token!(addr, token);

    for (advertised, expected_message) in [
        (None, "did not advertise"),
        (Some("x-real-ip"), "does not match"),
    ] {
        let request = tonic::Request::new(ferrum_edge::grpc::proto::SubscribeRequest {
            node_id: "real-ip-owner".to_string(),
            ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
            config_sync_build: config_sync_build_identity().to_string(),
            namespace: "ferrum".to_string(),
            real_ip_header: advertised.map(str::to_string),
            backend_egress_policy: None,
        });
        let status = client.subscribe(request).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert!(status.message().contains(expected_message), "got: {status}");
    }

    let full_config_status = client
        .get_full_config(tonic::Request::new(
            ferrum_edge::grpc::proto::FullConfigRequest {
                node_id: "real-ip-owner".to_string(),
                ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
                config_sync_build: config_sync_build_identity().to_string(),
                namespace: "ferrum".to_string(),
                real_ip_header: Some("x-real-ip".to_string()),
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(full_config_status.code(), tonic::Code::FailedPrecondition);
    assert!(full_config_status.message().contains("does not match"));

    let accepted = client
        .subscribe(tonic::Request::new(
            ferrum_edge::grpc::proto::SubscribeRequest {
                node_id: "real-ip-owner".to_string(),
                ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
                config_sync_build: config_sync_build_identity().to_string(),
                namespace: "ferrum".to_string(),
                real_ip_header: Some("CF-CONNECTING-IP".to_string()),
                backend_egress_policy: None,
            },
        ))
        .await;
    assert!(
        accepted.is_ok(),
        "case-insensitively matching DP ownership must be admitted: {:?}",
        accepted.err()
    );

    server_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_cp_treats_explicitly_empty_real_ip_header_as_unset() {
    let (addr, server_handle) =
        start_test_cp_server_with_real_ip_header(create_test_config(1), "").await;
    let token = dp_client::generate_dp_jwt_with_issuer(
        TEST_JWT_SECRET,
        "real-ip-unset",
        TEST_DEFAULT_ISSUER,
    )
    .unwrap();
    let mut client = connect_client_with_token!(addr, token);

    let missing_status = client
        .subscribe(tonic::Request::new(
            ferrum_edge::grpc::proto::SubscribeRequest {
                node_id: "real-ip-unset".to_string(),
                ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
                config_sync_build: config_sync_build_identity().to_string(),
                namespace: "ferrum".to_string(),
                real_ip_header: None,
                backend_egress_policy: None,
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(missing_status.code(), tonic::Code::FailedPrecondition);
    assert!(missing_status.message().contains("did not advertise"));

    let subscribed = client
        .subscribe(tonic::Request::new(
            ferrum_edge::grpc::proto::SubscribeRequest {
                node_id: "real-ip-unset".to_string(),
                ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
                config_sync_build: config_sync_build_identity().to_string(),
                namespace: "ferrum".to_string(),
                real_ip_header: Some(String::new()),
                backend_egress_policy: None,
            },
        ))
        .await;
    assert!(
        subscribed.is_ok(),
        "explicitly empty CP and DP ownership must both mean unset: {:?}",
        subscribed.err()
    );

    let full_config = client
        .get_full_config(tonic::Request::new(
            ferrum_edge::grpc::proto::FullConfigRequest {
                node_id: "real-ip-unset".to_string(),
                ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
                config_sync_build: config_sync_build_identity().to_string(),
                namespace: "ferrum".to_string(),
                real_ip_header: Some(String::new()),
            },
        ))
        .await;
    assert!(
        full_config.is_ok(),
        "unary config fetch must apply the same empty ownership normalization: {:?}",
        full_config.err()
    );

    server_handle.abort();
}

/// Verify that the CP rejects a DP token whose `iss` claim does not match
/// the configured expected issuer. This is the core security fix: a token
/// signed with the same shared secret but bearing a different `iss` (e.g.
/// from a sibling service that reused the secret) must NOT authenticate.
#[tokio::test(flavor = "multi_thread")]
async fn test_cp_rejects_token_with_wrong_issuer() {
    let cp_config = create_test_config(1);
    let (addr, _update_tx, server_handle) = start_test_cp_server(cp_config).await;

    // Mint a token signed with the correct secret but bearing a foreign issuer.
    let token =
        dp_client::generate_dp_jwt_with_issuer(TEST_JWT_SECRET, "iss-bad", "some-other-service")
            .unwrap();
    let mut client = connect_client_with_token!(addr, token);

    let request = tonic::Request::new(ferrum_edge::grpc::proto::SubscribeRequest {
        node_id: "iss-bad".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        namespace: "ferrum".to_string(),
        real_ip_header: Some(String::new()),
        backend_egress_policy: None,
    });

    let result = client.subscribe(request).await;
    assert!(
        result.is_err(),
        "CP should reject token with wrong issuer (cross-service replay)"
    );
    let status = result.unwrap_err();
    assert_eq!(
        status.code(),
        tonic::Code::Unauthenticated,
        "Expected Unauthenticated, got: {}",
        status
    );

    server_handle.abort();
}

/// `MeshSubscribe` shares the same CP/DP JWT security boundary as the
/// classic DP Subscribe stream. Cover it explicitly so mesh config cannot
/// accidentally drift into a weaker auth path.
#[tokio::test(flavor = "multi_thread")]
async fn test_mesh_subscribe_rejects_token_with_wrong_issuer() {
    let cp_config = create_test_mesh_config();
    let (addr, _update_tx, server_handle) = start_test_cp_server(cp_config).await;

    let token = dp_client::generate_dp_jwt_full(
        TEST_JWT_SECRET,
        "mesh-iss-bad",
        "some-other-service",
        None,
        Some(MESH_LOCAL_SUBSCRIBE_AUDIENCE),
    )
    .unwrap();
    let mut client = connect_mesh_client_with_token!(addr, token);

    let request = tonic::Request::new(ferrum_edge::grpc::proto::MeshSubscribeRequest {
        node_id: "mesh-iss-bad".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        namespace: "ferrum".to_string(),
        workload_spiffe_id: "spiffe://cluster.local/ns/ferrum/sa/api".to_string(),
        labels: HashMap::from([("app".to_string(), "api".to_string())]),
        waypoint_name: String::new(),
        ambient_udp_source_scoping: false,
        remote_discovery: false,
        node_waypoint_capture_scoping: false,
        sidecar_http_routes: false,
        service_waypoint_http_routes: false,
        service_waypoint_l7_termination: false,
        egress_admitted_workload_import: false,
    });

    let result = client.mesh_subscribe(request).await;
    assert!(
        result.is_err(),
        "CP should reject MeshSubscribe token with wrong issuer"
    );
    let status = result.unwrap_err();
    assert_eq!(
        status.code(),
        tonic::Code::Unauthenticated,
        "Expected Unauthenticated, got: {}",
        status
    );

    server_handle.abort();
}

/// Verify that the CP rejects a DP token that has no `iss` claim at all.
/// Pre-fix DPs (or any third-party token) without `iss` would have passed
/// the old `exp/iat/sub` check; now they must be rejected.
#[tokio::test(flavor = "multi_thread")]
async fn test_cp_rejects_token_with_no_issuer_claim() {
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use serde_json::json;

    let cp_config = create_test_config(1);
    let (addr, _update_tx, _server_handle) = start_test_cp_server(cp_config).await;

    // Hand-craft a token that has all OLD required claims (exp/iat/sub) but
    // no `iss` claim, signed with the correct shared secret.
    let now = UtcTimestamp::now().unix_timestamp();
    let claims = json!({
        "sub": "iss-missing",
        "iat": now,
        "exp": now + 3600,
        "role": "data_plane",
    });
    let token = encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(TEST_JWT_SECRET.as_bytes()).unwrap(),
    )
    .unwrap();

    let mut client = connect_client_with_token!(addr, token);

    let request = tonic::Request::new(ferrum_edge::grpc::proto::SubscribeRequest {
        node_id: "iss-missing".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        namespace: "ferrum".to_string(),
        real_ip_header: Some(String::new()),
        backend_egress_policy: None,
    });

    let result = client.subscribe(request).await;
    assert!(
        result.is_err(),
        "CP should reject token missing the `iss` claim"
    );
    let status = result.unwrap_err();
    assert_eq!(
        status.code(),
        tonic::Code::Unauthenticated,
        "Expected Unauthenticated, got: {}",
        status
    );
}

/// Verify that issuer enforcement does not weaken the existing wrong-secret
/// rejection: a token signed with the WRONG secret must still be rejected
/// even if it carries a correct `iss`. Regression-protects against an
/// implementation that, for example, validated `iss` first and ignored the
/// signature check on issuer mismatch.
#[tokio::test(flavor = "multi_thread")]
async fn test_cp_still_rejects_token_signed_with_wrong_secret() {
    let cp_config = create_test_config(1);
    let (addr, _update_tx, _server_handle) = start_test_cp_server(cp_config).await;

    // Token bearing the correct issuer but signed with a different secret.
    let token = dp_client::generate_dp_jwt_with_issuer(
        "totally-different-secret",
        "iss-wrong-key",
        TEST_DEFAULT_ISSUER,
    )
    .unwrap();
    let mut client = connect_client_with_token!(addr, token);

    let request = tonic::Request::new(ferrum_edge::grpc::proto::SubscribeRequest {
        node_id: "iss-wrong-key".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        namespace: "ferrum".to_string(),
        real_ip_header: Some(String::new()),
        backend_egress_policy: None,
    });

    let result = client.subscribe(request).await;
    assert!(
        result.is_err(),
        "CP must still reject tokens signed with the wrong secret"
    );
    let status = result.unwrap_err();
    assert_eq!(
        status.code(),
        tonic::Code::Unauthenticated,
        "Expected Unauthenticated, got: {}",
        status
    );
}

/// Verify that a CP configured with a non-default expected issuer accepts
/// tokens with the matching custom issuer and rejects tokens with the
/// default issuer. This exercises the builder's `expected_issuer` setter that
/// production uses to thread `FERRUM_CP_DP_GRPC_JWT_ISSUER` through.
#[tokio::test(flavor = "multi_thread")]
async fn test_cp_with_custom_issuer_accepts_only_matching_tokens() {
    use ferrum_edge::grpc::cp_server::{CpGrpcServer, DpNodeRegistry};

    const CUSTOM_ISSUER: &str = "my-fleet.cp-dp";

    let config = create_test_config(1);
    let config_arc = Arc::new(ArcSwap::new(Arc::new(config)));
    let server = CpGrpcServer::builder(config_arc, TEST_JWT_SECRET.to_string())
        .channel_capacity(128)
        .registry(Arc::new(DpNodeRegistry::new()))
        .expected_issuer(CUSTOM_ISSUER.to_string())
        .build();

    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let bound_addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        Server::builder()
            .add_service(server.into_service())
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Token with the custom issuer the CP expects: accepted.
    let good_token =
        dp_client::generate_dp_jwt_with_issuer(TEST_JWT_SECRET, "custom-good", CUSTOM_ISSUER)
            .unwrap();
    let mut good_client = connect_client_with_token!(bound_addr, good_token);
    let good_req = tonic::Request::new(ferrum_edge::grpc::proto::SubscribeRequest {
        node_id: "custom-good".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        namespace: "ferrum".to_string(),
        real_ip_header: Some(String::new()),
        backend_egress_policy: None,
    });
    assert!(
        good_client.subscribe(good_req).await.is_ok(),
        "CP with custom issuer should accept matching token"
    );

    // Token with the *default* issuer must now be rejected — this proves the
    // expected-issuer string was actually plumbed through the constructor.
    let stale_token =
        dp_client::generate_dp_jwt_with_issuer(TEST_JWT_SECRET, "custom-bad", TEST_DEFAULT_ISSUER)
            .unwrap();
    let mut stale_client = connect_client_with_token!(bound_addr, stale_token);
    let stale_req = tonic::Request::new(ferrum_edge::grpc::proto::SubscribeRequest {
        node_id: "custom-bad".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        namespace: "ferrum".to_string(),
        real_ip_header: Some(String::new()),
        backend_egress_policy: None,
    });
    let stale_result = stale_client.subscribe(stale_req).await;
    assert!(
        stale_result.is_err(),
        "CP with custom issuer must reject default-issuer tokens"
    );
    assert_eq!(
        stale_result.unwrap_err().code(),
        tonic::Code::Unauthenticated
    );

    server_handle.abort();
}

/// Subscribe a raw same-build client as `node_id`, sending `report` as its
/// backend egress policy, and keep the stream open.
async fn subscribe_with_egress_report(
    bound_addr: SocketAddr,
    node_id: &str,
    report: Option<ferrum_edge::grpc::proto::BackendEgressPolicyReport>,
) -> tonic::Streaming<ferrum_edge::grpc::proto::ConfigUpdate> {
    let token = dp_client::generate_dp_jwt(TEST_JWT_SECRET, node_id).unwrap();
    let mut client = connect_client_with_token!(bound_addr, token);
    let request = tonic::Request::new(ferrum_edge::grpc::proto::SubscribeRequest {
        node_id: node_id.to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        namespace: "ferrum".to_string(),
        real_ip_header: Some(String::new()),
        backend_egress_policy: report,
    });
    client.subscribe(request).await.unwrap().into_inner()
}

/// A real DP reports its loaded backend egress policy on Subscribe and the CP
/// records it per connected node. A same-build subscriber that sends no
/// report, or an unspecified/unrecognised mode, is recorded as unknown, and
/// the CP never treats the connected set as public-only while one is
/// connected (issue #6020).
#[tokio::test(flavor = "multi_thread")]
async fn test_cp_records_dp_backend_egress_policy_attestation() {
    use ferrum_edge::config::{BackendAllowIps, BackendEgressPolicy};
    use ferrum_edge::grpc::backend_egress_attestation::{
        DataPlaneEgressSummary, EgressMode, ReportedEgressPolicy,
    };
    use ferrum_edge::grpc::cp_server::DpNodeRegistry;
    use ferrum_edge::grpc::proto::BackendEgressPolicyReport;

    let registry = Arc::new(DpNodeRegistry::new());
    let config_arc = Arc::new(ArcSwap::new(Arc::new(create_test_config(0))));
    let server = CpGrpcServer::builder(config_arc, TEST_JWT_SECRET.to_string())
        .registry(registry.clone())
        .build();
    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let bound_addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        Server::builder()
            .add_service(server.into_service())
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    // A real DP whose loaded policy is public-only with a deny overlay. The
    // overlay's CIDR is never carried; only its presence is.
    let policy = BackendEgressPolicy::from_env(BackendAllowIps::Public, "", "10.0.0.0/8", true);
    let mut env_config = create_test_env_config();
    env_config.backend_allow_ips = policy.unwrap();
    let (proxy_state, _health_checks) = ProxyState::new(
        GatewayConfig::default(),
        DnsCache::new(DnsConfig::default()),
        env_config,
        None,
        None,
    )
    .unwrap();
    let cp_url = format!("http://127.0.0.1:{}", bound_addr.port());
    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(&cp_url, &test_secret(), "egress-dp", &ps, None, "ferrum")
            .await
    });
    let reported = ReportedEgressPolicy {
        mode: EgressMode::Public,
        dangerous_ranges_blocked: true,
        allow_cidr_overrides_present: false,
        deny_cidr_overrides_present: true,
    };
    let recorded = timeout(Duration::from_secs(5), async {
        loop {
            let snapshot = registry.snapshot();
            if let Some(node) = snapshot.iter().find(|node| node.node_id == "egress-dp") {
                return node.backend_egress_policy;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("DP should register within 5s");
    assert_eq!(recorded, Some(reported));
    let snapshot = registry.snapshot();
    let reports = snapshot.iter().map(|node| node.backend_egress_policy);
    let summary = DataPlaneEgressSummary::from_reports(reports);
    assert!(summary.weakest_policy_complete);
    assert!(summary.all_connected_public_only_guaranteed);

    // Absent report, UNSPECIFIED mode, and an out-of-vocabulary mode.
    let unspecified = BackendEgressPolicyReport {
        mode: 0,
        ..reported.to_report()
    };
    let unrecognised = BackendEgressPolicyReport {
        mode: 99,
        ..reported.to_report()
    };
    let silent = subscribe_with_egress_report(bound_addr, "silent-dp", None).await;
    let zero = subscribe_with_egress_report(bound_addr, "unspecified-dp", Some(unspecified)).await;
    let bogus = subscribe_with_egress_report(bound_addr, "bogus-dp", Some(unrecognised)).await;
    let snapshot = registry.snapshot();
    for node_id in ["silent-dp", "unspecified-dp", "bogus-dp"] {
        let node = snapshot
            .iter()
            .find(|node| node.node_id == node_id)
            .unwrap_or_else(|| panic!("{node_id} should be registered"));
        assert_eq!(node.backend_egress_policy, None, "{node_id}");
    }
    let reports = snapshot.iter().map(|node| node.backend_egress_policy);
    let summary = DataPlaneEgressSummary::from_reports(reports);
    assert_eq!(summary.connected_data_planes, 4);
    assert_eq!(summary.reporting_data_planes, 1);
    assert_eq!(summary.unknown_data_planes, 3);
    assert_eq!(summary.weakest_policy, Some(reported));
    assert!(!summary.weakest_policy_complete);
    assert!(!summary.all_connected_public_only_guaranteed);

    // Once the unknown subscribers disconnect, the reporting DP alone is
    // attested again.
    drop((silent, zero, bogus));
    let attested = timeout(Duration::from_secs(5), async {
        loop {
            let snapshot = registry.snapshot();
            if snapshot.len() == 1 {
                let reports = snapshot.iter().map(|node| node.backend_egress_policy);
                return DataPlaneEgressSummary::from_reports(reports);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("unknown subscribers should deregister within 5s");
    assert!(attested.all_connected_public_only_guaranteed);

    client_handle.abort();
    server_handle.abort();
}

/// Every live Subscribe stream is attested on its own, even when several share
/// one node id: a newer stream never hides an older one, and dropping the
/// newer stream first leaves the older one attested (issue #6020).
#[tokio::test(flavor = "multi_thread")]
async fn test_cp_attests_every_live_stream_of_one_node_id() {
    use ferrum_edge::grpc::backend_egress_attestation::{
        DataPlaneEgressSummary, EgressMode, ReportedEgressPolicy,
    };
    use ferrum_edge::grpc::cp_server::DpNodeRegistry;

    let registry = Arc::new(DpNodeRegistry::new());
    let config_arc = Arc::new(ArcSwap::new(Arc::new(create_test_config(0))));
    let server = CpGrpcServer::builder(config_arc, TEST_JWT_SECRET.to_string())
        .registry(registry.clone())
        .build();
    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let bound_addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        Server::builder()
            .add_service(server.into_service())
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    let policy = |mode: EgressMode| ReportedEgressPolicy {
        mode,
        dangerous_ranges_blocked: true,
        allow_cidr_overrides_present: false,
        deny_cidr_overrides_present: false,
    };
    let summary = || {
        let snapshot = registry.snapshot();
        let reports = snapshot.iter().map(|node| node.backend_egress_policy);
        DataPlaneEgressSummary::from_reports(reports)
    };

    // The old stream still serves `both` while a replacement stream for the
    // same node id reports `public`.
    let both = Some(policy(EgressMode::Both).to_report());
    let public = Some(policy(EgressMode::Public).to_report());
    let older = subscribe_with_egress_report(bound_addr, "shared-dp", both).await;
    let newer = subscribe_with_egress_report(bound_addr, "shared-dp", public).await;
    let attested = summary();
    assert_eq!(attested.connected_data_planes, 2);
    assert_eq!(attested.reporting_data_planes, 2);
    assert_eq!(attested.weakest_policy, Some(policy(EgressMode::Both)));
    assert!(attested.weakest_policy_complete);
    assert!(!attested.all_connected_public_only_guaranteed);

    // The newer stream drops first: the older stream stays attested.
    drop(newer);
    let remaining = timeout(Duration::from_secs(5), async {
        loop {
            if registry.len() == 1 {
                return summary();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the newer stream should deregister within 5s");
    assert_eq!(remaining.connected_data_planes, 1);
    assert_eq!(remaining.weakest_policy, Some(policy(EgressMode::Both)));
    assert!(!remaining.all_connected_public_only_guaranteed);

    drop(older);
    server_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_handles_malformed_config() {
    // Start CP server with valid initial config
    let cp_config = create_test_config(1);
    let (addr, update_tx, config_arc, _server_handle) =
        start_test_cp_server_with_capacity(cp_config, 16).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    // Spawn the production reconnect loop (DP generates JWT from shared secret).
    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_shutdown_and_startup_ready(
            vec![cp_url],
            test_secret(),
            ps,
            None,
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            None,
            None,
        )
        .await;
    });

    // Wait for initial config
    let received = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(received.is_ok(), "Should receive initial config");

    // Send a malformed config update (invalid JSON that can't deserialize to GatewayConfig)
    let malformed_update = ferrum_edge::grpc::proto::ConfigUpdate {
        update_type: 0,
        config_json: "{invalid json!!!}".to_string(),
        version: "bad".to_string(),
        timestamp: UtcTimestamp::now().unix_timestamp(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        trust_bundles_json: String::new(),
        heartbeat: false,
        config_source_stale_ms: 0,
    };
    let _ = update_tx.send(malformed_update);

    // Wait a bit then verify the config wasn't corrupted
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Config should still have the valid initial config (1 proxy)
    let current_config = proxy_state.config.load();
    assert_eq!(
        current_config.proxies.len(),
        1,
        "Config should remain unchanged after malformed update"
    );

    // Make the CP's authoritative snapshot valid before the DP reconnects.
    // Recovery must come from that new subscription base, not from continuing
    // to consume the rejected stream.
    let valid_config = create_test_config(2);
    config_arc.store(Arc::new(valid_config));

    let recovered = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        recovered.is_ok(),
        "Client should reconnect and recover from the authoritative full snapshot"
    );

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_rejects_snapshot_with_invalid_proxy_hosts() {
    let cp_config = create_test_config(1);
    let (addr, update_tx, config_arc, _server_handle) =
        start_test_cp_server_with_capacity(cp_config, 16).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_shutdown_and_startup_ready(
            vec![cp_url],
            test_secret(),
            ps,
            None,
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            None,
            None,
        )
        .await;
    });

    let received = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(received.is_ok(), "Should receive initial config");
    assert_eq!(proxy_state.config.load().proxies[0].id, "proxy-0");

    let mut invalid_config = create_test_config(1);
    invalid_config.proxies[0].id = "bad-host".to_string();
    invalid_config.proxies[0].hosts = vec!["api..example.com".to_string()];
    CpGrpcServer::broadcast_update(&update_tx, &invalid_config);

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        proxy_state.config.load().proxies[0].id,
        "proxy-0",
        "DP must keep the last valid config after an invalid host snapshot"
    );

    let valid_config = create_test_config(2);
    config_arc.store(Arc::new(valid_config));
    let recovered = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        recovered.is_ok(),
        "Client should reconnect and recover from a valid authoritative snapshot"
    );

    client_handle.abort();
}

/// Issue #7858: a proxy whose per-proxy backend TLS file is missing on this DP
/// (or whose certificate expired after the CP admitted it) is a node-local
/// problem. The DELTA path only warns about it, so a FULL_SNAPSHOT that carries
/// the same proxy must apply too: refusing it froze the DP after the next stream
/// rotation and kept a new DP from ever becoming ready.
#[tokio::test(flavor = "multi_thread")]
async fn test_dp_applies_snapshot_with_unreadable_per_proxy_backend_tls_file() {
    fn bad_tls_proxy() -> Proxy {
        let mut proxy = create_test_proxy("bad-tls", "/bad-tls");
        proxy.backend_scheme = Some(BackendScheme::Https);
        proxy.dispatch_kind = DispatchKind::from(BackendScheme::Https);
        proxy.backend_tls_server_ca_cert_path =
            Some("/nonexistent/ferrum-issue-7858/backend-ca.pem".to_string());
        proxy
    }

    let mut cp_config = create_test_config(1);
    cp_config.proxies.push(bad_tls_proxy());
    let (addr, update_tx, _config_arc, _server_handle) =
        start_test_cp_server_with_capacity(cp_config, 16).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_shutdown_and_startup_ready(
            vec![cp_url],
            test_secret(),
            ps,
            None,
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            None,
            None,
        )
        .await;
    });

    // The first snapshot is the subscription base: refusing it would leave
    // the DP with no config at all.
    assert!(
        wait_for_proxy_count(&proxy_state, 2, Duration::from_secs(5)).await,
        "DP must apply a first FULL_SNAPSHOT whose only problem is a backend TLS \
         file missing on this node"
    );
    assert!(wait_for_proxy_id(&proxy_state, "bad-tls", Duration::from_secs(1)).await);

    // A later snapshot that still carries the proxy (what the DP receives after
    // every stream rotation or CP failover) must keep applying, so new config
    // keeps reaching the DP.
    let mut next = create_test_config(3);
    next.proxies.push(bad_tls_proxy());
    assert!(
        CpGrpcServer::broadcast_update(&update_tx, &next),
        "the follow-up snapshot must reach the DP"
    );
    assert!(
        wait_for_proxy_count(&proxy_state, 4, Duration::from_secs(5)).await,
        "DP must keep applying FULL_SNAPSHOTs that carry the proxy with the bad TLS file"
    );

    client_handle.abort();
}

/// A CP snapshot carrying a keyauth key below the 16-character floor (a key
/// stored before the floor existed) is refused by the DP, which keeps its last
/// valid config (issue #6577). The upgrade guide therefore requires rotating
/// short keys before upgrading CP/DP deployments.
#[tokio::test(flavor = "multi_thread")]
async fn test_dp_keeps_last_good_snapshot_after_short_keyauth_key() {
    let cp_config = create_test_config(1);
    let (addr, update_tx, _config_arc, _server_handle) =
        start_test_cp_server_with_capacity(cp_config, 16).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_shutdown_and_startup_ready(
            vec![cp_url],
            test_secret(),
            ps,
            None,
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            None,
            None,
        )
        .await;
    });

    let received = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(received.is_ok(), "Should receive initial config");

    let mut short_key_config = create_test_config(2);
    short_key_config.consumers.push(
        serde_json::from_value(serde_json::json!({
            "id": "legacy-consumer",
            "username": "legacy-user",
            "namespace": "ferrum",
            "credentials": {"keyauth": [{"key": "short-key"}]}
        }))
        .expect("consumer fixture"),
    );
    assert!(
        CpGrpcServer::broadcast_update(&update_tx, &short_key_config),
        "the short-key snapshot must reach the DP"
    );

    // Give the DP ample time to process (and refuse) the snapshot.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let live = proxy_state.config.load();
    assert_eq!(
        live.proxies.len(),
        1,
        "DP must keep the last valid config after a short-key snapshot"
    );
    assert!(live.consumers.is_empty());

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_keeps_last_good_snapshot_after_case_ambiguous_mtls_dns_update() {
    let cp_config = create_test_config(1);
    let (addr, update_tx, config_arc, _server_handle) =
        start_test_cp_server_with_capacity(cp_config, 16).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_shutdown_and_startup_ready(
            vec![cp_url],
            test_secret(),
            ps,
            None,
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            None,
            None,
        )
        .await;
    });

    timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("DP should receive the initial snapshot");

    let mut upper = Consumer {
        labels: Default::default(),
        id: "upper".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        username: "alice".to_string(),
        custom_id: None,
        credentials: HashMap::new(),
        acl_groups: Vec::new(),
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    upper.credentials.insert(
        "mtls_auth".to_string(),
        serde_json::json!([{"identity": "API.Example.COM"}]),
    );
    let mut lower = upper.clone();
    lower.id = "lower".to_string();
    lower.username = "bob".to_string();
    lower.credentials.insert(
        "mtls_auth".to_string(),
        serde_json::json!([{"identity": "api.example.com"}]),
    );
    let mut invalid_config = create_test_config(2);
    invalid_config.consumers = vec![upper, lower];
    invalid_config.plugin_configs = vec![PluginConfig {
        labels: Default::default(),
        id: "dns-mtls".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "mtls_auth".to_string(),
        config: serde_json::json!({"cert_field": "san_dns"}),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }];
    CpGrpcServer::broadcast_update(&update_tx, &invalid_config);

    tokio::time::sleep(Duration::from_millis(200)).await;
    let retained = proxy_state.config.load();
    assert_eq!(retained.proxies.len(), 1);
    assert!(
        retained.consumers.is_empty(),
        "DP must not publish an ambiguous case-folded ConsumerIndex"
    );
    drop(retained);

    let valid_config = create_test_config(2);
    config_arc.store(Arc::new(valid_config));
    timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("DP should reconnect and recover after rejecting the ambiguous update");

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_preserves_config_after_cp_shutdown() {
    // This test verifies that when the CP goes down, the DP preserves its cached config
    // and the start_dp_client_with_shutdown loop keeps running (doesn't crash).
    //
    // The CP must be *severable*: aborting a `start_test_cp_server` handle only
    // drops tonic's accept loop, and the established ConfigSync stream keeps
    // being served by a detached per-connection task. The DP would never see the
    // CP go away, so "config is preserved after CP shutdown" would hold for the
    // trivial reason that no shutdown ever happened.

    // Start CP server with initial config
    let cp_config = create_test_config(2);
    let mut cp = start_severable_test_cp_server(cp_config).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = cp.url();
    let connection_state = Arc::new(ArcSwap::new(Arc::new(
        DpCpConnectionState::new_disconnected(&cp_url),
    )));

    // Use the DP client loop with auto-reconnect logic.
    let ps = proxy_state.clone();
    let cs = connection_state.clone();
    let url_clone = cp_url.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_shutdown_and_startup_ready(
            vec![url_clone],
            test_secret(),
            ps,
            None,
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            Some(cs),
            None,
        )
        .await;
    });

    // Wait for initial config
    let received = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        received.is_ok(),
        "Should receive initial config with 2 proxies"
    );
    assert!(
        wait_for_connected(&connection_state, Duration::from_secs(5)).await,
        "DP should report an established ConfigSync stream before the CP is severed"
    );

    // Shut down CP server — listener and every established stream.
    cp.sever();
    assert!(
        wait_for_disconnected(&connection_state, Duration::from_secs(30)).await,
        "DP must actually observe the CP going away — otherwise the preservation \
         assertions below hold vacuously"
    );

    // Verify cached config is preserved (the key behavior)
    assert_eq!(
        proxy_state.config.load().proxies.len(),
        2,
        "Cached config should be preserved after CP shutdown"
    );
    assert_eq!(proxy_state.config.load().proxies[0].id, "proxy-0");
    assert_eq!(proxy_state.config.load().proxies[1].id, "proxy-1");

    // Verify the client task is still alive (not crashed) — it should be retrying
    assert!(
        !client_handle.is_finished(),
        "DP client should still be running (retrying connection)"
    );

    client_handle.abort();
}

// ── TLS / mTLS tests ─────────────────────────────────────────────────────────

/// Generate a self-signed CA + leaf certificate for testing.
/// Returns (ca_cert_pem, server_cert_pem, server_key_pem).
fn generate_test_ca_and_server_cert() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());

    // Generate CA key pair and self-signed CA cert
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = rcgen::CertificateParams::new(vec!["Ferrum Test CA".to_string()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();
    let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

    // Generate server key pair and cert signed by the CA
    let server_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut server_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    server_params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::new(127, 0, 0, 1),
        )));
    let server_cert = server_params.signed_by(&server_key, &ca_issuer).unwrap();

    (
        ca_pem.into_bytes(),
        server_cert.pem().into_bytes(),
        server_key.serialize_pem().into_bytes(),
    )
}

/// Start a CP gRPC server with TLS on a random port.
async fn start_test_cp_server_with_tls(
    config: GatewayConfig,
    server_cert_pem: &[u8],
    server_key_pem: &[u8],
    client_ca_pem: Option<&[u8]>,
) -> (
    SocketAddr,
    tokio::sync::broadcast::Sender<ferrum_edge::grpc::proto::ConfigUpdate>,
    tokio::task::JoinHandle<()>,
) {
    let config_arc = Arc::new(ArcSwap::new(Arc::new(config)));
    let server = CpGrpcServer::builder(config_arc, TEST_JWT_SECRET.to_string()).build();
    let update_tx = server.broadcasts().sender_for("ferrum");

    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    let mut tls_config =
        ServerTlsConfig::new().identity(Identity::from_pem(server_cert_pem, server_key_pem));
    if let Some(ca_pem) = client_ca_pem {
        tls_config = tls_config.client_ca_root(Certificate::from_pem(ca_pem));
    }

    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let handle = tokio::spawn(async move {
        Server::builder()
            .tls_config(tls_config)
            .expect("Failed to configure TLS")
            .add_service(server.into_service())
            .serve_with_incoming(incoming)
            .await
            .expect("gRPC TLS server failed");
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    (addr, update_tx, handle)
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_connects_to_cp_with_tls() {
    // Generate CA + server cert
    let (ca_pem, server_cert_pem, server_key_pem) = generate_test_ca_and_server_cert();

    // Start CP server with TLS
    let cp_config = create_test_config(2);
    let (addr, _update_tx, _server_handle) =
        start_test_cp_server_with_tls(cp_config.clone(), &server_cert_pem, &server_key_pem, None)
            .await;

    // Create DP with TLS config (CA cert to verify server)
    let proxy_state = create_test_proxy_state();
    let cp_url = format!("https://127.0.0.1:{}", addr.port());

    let tls_config = DpGrpcTlsConfig {
        ca_cert_pem: Some(ca_pem),
        client_cert_pem: None,
        client_key_pem: None,
    };

    // See `test_dp_receives_initial_config_from_cp` for why this is
    // spawn-and-poll rather than `timeout(secs(5), connect_and_subscribe)`.
    let ps = proxy_state.clone();
    let cp_url_clone = cp_url.clone();
    let secret = test_secret();
    let tls = tls_config.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url_clone,
            &secret,
            "tls-node-1",
            &ps,
            Some(&tls),
            "ferrum",
        )
        .await
    });

    let received = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        received.is_ok(),
        "DP did not receive initial config over TLS within 5s"
    );

    let current_config = proxy_state.config.load();
    assert_eq!(
        current_config.proxies.len(),
        2,
        "DP should have received 2 proxies from CP over TLS"
    );

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_connects_to_cp_with_mtls() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());

    // Generate CA for both server and client certs
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = rcgen::CertificateParams::new(vec!["Ferrum Test CA".to_string()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem().into_bytes();
    let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

    // Generate server cert signed by CA
    let server_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut server_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    server_params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::new(127, 0, 0, 1),
        )));
    let server_cert = server_params.signed_by(&server_key, &ca_issuer).unwrap();
    let server_cert_pem = server_cert.pem().into_bytes();
    let server_key_pem = server_key.serialize_pem().into_bytes();

    // Generate client cert signed by the same CA
    let client_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let client_params = rcgen::CertificateParams::new(vec!["dp-client".to_string()]).unwrap();
    let client_cert = client_params.signed_by(&client_key, &ca_issuer).unwrap();
    let client_cert_pem = client_cert.pem().into_bytes();
    let client_key_pem = client_key.serialize_pem().into_bytes();

    // Start CP with mTLS (requires client certs verified against the CA)
    let cp_config = create_test_config(3);
    let (addr, _update_tx, _server_handle) = start_test_cp_server_with_tls(
        cp_config.clone(),
        &server_cert_pem,
        &server_key_pem,
        Some(&ca_pem),
    )
    .await;

    // Create DP with mTLS config (CA cert + client cert/key)
    let proxy_state = create_test_proxy_state();
    let cp_url = format!("https://127.0.0.1:{}", addr.port());

    let tls_config = DpGrpcTlsConfig {
        ca_cert_pem: Some(ca_pem),
        client_cert_pem: Some(client_cert_pem),
        client_key_pem: Some(client_key_pem),
    };

    // See `test_dp_receives_initial_config_from_cp` for why this is
    // spawn-and-poll rather than `timeout(secs(5), connect_and_subscribe)`.
    let ps = proxy_state.clone();
    let cp_url_clone = cp_url.clone();
    let secret = test_secret();
    let tls = tls_config.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url_clone,
            &secret,
            "mtls-node-1",
            &ps,
            Some(&tls),
            "ferrum",
        )
        .await
    });

    let received = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        received.is_ok(),
        "DP did not receive initial config over mTLS within 5s"
    );

    let current_config = proxy_state.config.load();
    assert_eq!(
        current_config.proxies.len(),
        3,
        "DP should have received 3 proxies from CP over mTLS"
    );

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_rejects_untrusted_cp_server_cert() {
    // Generate one CA for the server and a DIFFERENT CA for the client trust store
    let (_, server_cert_pem, server_key_pem) = generate_test_ca_and_server_cert();

    // Generate a different CA that the DP will trust (server cert NOT signed by this)
    let different_ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut different_ca_params =
        rcgen::CertificateParams::new(vec!["Different CA".to_string()]).unwrap();
    different_ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let different_ca_cert = different_ca_params.self_signed(&different_ca_key).unwrap();
    let different_ca_pem = different_ca_cert.pem().into_bytes();

    // Start CP server with its own cert
    let cp_config = create_test_config(1);
    let (addr, _update_tx, _server_handle) =
        start_test_cp_server_with_tls(cp_config, &server_cert_pem, &server_key_pem, None).await;

    // DP trusts the WRONG CA — should fail to connect
    let proxy_state = create_test_proxy_state();
    let cp_url = format!("https://127.0.0.1:{}", addr.port());

    let tls_config = DpGrpcTlsConfig {
        ca_cert_pem: Some(different_ca_pem),
        client_cert_pem: None,
        client_key_pem: None,
    };

    let result = timeout(
        Duration::from_secs(5),
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "untrusted-node",
            &proxy_state,
            Some(&tls_config),
            "ferrum",
        ),
    )
    .await;

    // Connection should fail due to certificate verification
    match result {
        Ok(Err(_)) => {} // Expected: TLS handshake failure
        Ok(Ok(())) => panic!("Should have failed with untrusted CA"),
        Err(_) => panic!("Should have failed fast, not timed out"),
    }

    // Config should remain empty
    assert_eq!(
        proxy_state.config.load().proxies.len(),
        0,
        "Config should remain empty when TLS verification fails"
    );
}

// ── Delta / Incremental update tests ─────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_applies_delta_update_adding_proxy() {
    // Start CP with initial config of 1 proxy
    let cp_config = create_test_config(1);
    let (addr, update_tx, _server_handle) = start_test_cp_server(cp_config).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    // Spawn DP client (DP generates JWT from shared secret)
    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "delta-node-1",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    // Wait for initial full snapshot
    let received = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        received.is_ok(),
        "Should receive initial config with 1 proxy"
    );

    // Now send a DELTA update that adds a new proxy
    let new_proxy = create_test_proxy("proxy-new", "/api-new");
    let delta = IncrementalResult {
        added_or_modified_proxies: vec![new_proxy],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };
    let version = delta.poll_timestamp.to_rfc3339();
    CpGrpcServer::broadcast_delta(&update_tx, &delta, &version);

    // Wait for the delta to be applied
    let received_delta = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        received_delta.is_ok(),
        "DP should have applied delta adding a proxy (expected 2 proxies)"
    );

    let config = proxy_state.config.load();
    assert_eq!(config.proxies.len(), 2);
    // Both original and new proxy should be present
    let ids: Vec<&str> = config.proxies.iter().map(|p| p.id.as_str()).collect();
    assert!(ids.contains(&"proxy-0"));
    assert!(ids.contains(&"proxy-new"));

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_applies_delta_update_removing_proxy() {
    // Start CP with initial config of 3 proxies
    let cp_config = create_test_config(3);
    let (addr, update_tx, _server_handle) = start_test_cp_server(cp_config).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());

    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "delta-node-2",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    // Wait for initial snapshot
    let received = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        received.is_ok(),
        "Should receive initial config with 3 proxies"
    );

    // Send a DELTA that removes proxy-1
    let delta = IncrementalResult {
        added_or_modified_proxies: vec![],
        removed_proxy_ids: vec![NamespacedResourceId::new("ferrum", "proxy-1")],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };
    let version = delta.poll_timestamp.to_rfc3339();
    CpGrpcServer::broadcast_delta(&update_tx, &delta, &version);

    // Wait for delta to be applied
    let received_delta = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        received_delta.is_ok(),
        "DP should have applied delta removing proxy-1 (expected 2 proxies)"
    );

    let config = proxy_state.config.load();
    assert_eq!(config.proxies.len(), 2);
    let ids: Vec<&str> = config.proxies.iter().map(|p| p.id.as_str()).collect();
    assert!(ids.contains(&"proxy-0"));
    assert!(!ids.contains(&"proxy-1")); // removed
    assert!(ids.contains(&"proxy-2"));

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_applies_delta_then_full_snapshot() {
    // Verify that a full snapshot after deltas produces the correct final state.
    let cp_config = create_test_config(2);
    let (addr, update_tx, _server_handle) = start_test_cp_server(cp_config).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());

    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "delta-node-3",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    // Wait for initial snapshot (2 proxies)
    let received = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(received.is_ok());

    // Send a delta that adds proxy-extra
    let delta = IncrementalResult {
        added_or_modified_proxies: vec![create_test_proxy("proxy-extra", "/api-extra")],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };
    let version = delta.poll_timestamp.to_rfc3339();
    CpGrpcServer::broadcast_delta(&update_tx, &delta, &version);

    // Wait for delta
    let received_delta = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(received_delta.is_ok(), "Should have 3 proxies after delta");

    // Now send a full snapshot with only 1 proxy — should replace everything
    let final_config = create_test_config(1);
    CpGrpcServer::broadcast_update(&update_tx, &final_config);

    let received_full = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        received_full.is_ok(),
        "Full snapshot should override to 1 proxy"
    );

    let config = proxy_state.config.load();
    assert_eq!(config.proxies.len(), 1);
    assert_eq!(config.proxies[0].id, "proxy-0");

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_keeps_last_good_config_after_unparseable_delta_shape() {
    // Verify that an unclassifiable delta body doesn't corrupt existing config:
    // a removal entry that is not a namespace-qualified key must fail closed.
    let cp_config = create_test_config(2);
    let (addr, update_tx, config_arc, _server_handle) =
        start_test_cp_server_with_capacity(cp_config, 16).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());

    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_shutdown_and_startup_ready(
            vec![cp_url],
            test_secret(),
            ps,
            None,
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            None,
            None,
        )
        .await;
    });

    // Wait for initial snapshot
    let received = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(received.is_ok());

    // A removal entry that is not a namespace-qualified key is unclassifiable.
    // It is valid JSON, so it must be rejected by the delta schema and fail
    // closed rather than partially applying.
    let mut malformed_delta = serde_json::to_value(IncrementalResult {
        added_or_modified_proxies: vec![],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    })
    .unwrap();
    malformed_delta["removed_consumer_ids"] = serde_json::json!([{"unexpected_key": 1}]);
    let malformed = ferrum_edge::grpc::proto::ConfigUpdate {
        update_type: 1, // DELTA
        config_json: serde_json::to_string(&malformed_delta).unwrap(),
        version: "bad".to_string(),
        timestamp: UtcTimestamp::now().unix_timestamp(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        trust_bundles_json: String::new(),
        heartbeat: false,
        config_source_stale_ms: 0,
    };
    let _ = update_tx.send(malformed);

    // Wait a bit, then verify config is unchanged
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        proxy_state.config.load().proxies.len(),
        2,
        "Config should remain unchanged after an unclassifiable delta"
    );

    // A later partial CP update would omit resources that were part of the
    // rejected batch, so recovery must instead re-establish an authoritative
    // full-snapshot base containing the complete current state.
    let mut recovered_config = create_test_config(2);
    recovered_config
        .proxies
        .push(create_test_proxy("proxy-after", "/api-after"));
    recovered_config.loaded_at = UtcTimestamp::now();
    config_arc.store(Arc::new(recovered_config));

    let recovered = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        recovered.is_ok(),
        "Client should reconnect and recover from the authoritative full snapshot"
    );

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_incremental_result_serde_roundtrip() {
    // Verify IncrementalResult survives JSON serialization/deserialization
    // (this is the wire format for DELTA updates).
    let original = IncrementalResult {
        added_or_modified_proxies: vec![
            create_test_proxy("proxy-a", "/api-a"),
            create_test_proxy("proxy-b", "/api-b"),
        ],
        removed_proxy_ids: vec![NamespacedResourceId::new("ferrum", "proxy-old")],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![NamespacedResourceId::new("ferrum", "consumer-gone")],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![NamespacedResourceId::new("ferrum", "upstream-x")],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };

    let json = serde_json::to_string(&original).expect("Failed to serialize IncrementalResult");
    let deserialized: IncrementalResult =
        serde_json::from_str(&json).expect("Failed to deserialize IncrementalResult");

    assert_eq!(deserialized.added_or_modified_proxies.len(), 2);
    assert_eq!(deserialized.added_or_modified_proxies[0].id, "proxy-a");
    assert_eq!(deserialized.added_or_modified_proxies[1].id, "proxy-b");
    assert_eq!(
        deserialized.removed_proxy_ids,
        vec![NamespacedResourceId::new("ferrum", "proxy-old")]
    );
    assert_eq!(
        deserialized.removed_consumer_ids,
        vec![NamespacedResourceId::new("ferrum", "consumer-gone")]
    );
    assert_eq!(
        deserialized.removed_upstream_ids,
        vec![NamespacedResourceId::new("ferrum", "upstream-x")]
    );
    assert!(deserialized.added_or_modified_consumers.is_empty());
    assert!(deserialized.added_or_modified_plugin_configs.is_empty());
    assert!(deserialized.added_or_modified_upstreams.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_applies_delta_modifying_proxy() {
    // Verify that a delta with a modified proxy (same ID, different fields)
    // correctly updates the existing proxy in-place.
    let cp_config = create_test_config(2);
    let (addr, update_tx, _server_handle) = start_test_cp_server(cp_config).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());

    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "delta-mod-node",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    // Wait for initial snapshot (2 proxies)
    let received = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(received.is_ok());

    // Verify initial backend port
    assert_eq!(proxy_state.config.load().proxies[0].backend_port, 3000);

    // Send delta that modifies proxy-0 (change backend_port)
    let mut modified_proxy = create_test_proxy("proxy-0", "/api-0");
    modified_proxy.backend_port = 9999;
    modified_proxy.updated_at = UtcTimestamp::now(); // newer timestamp

    let delta = IncrementalResult {
        added_or_modified_proxies: vec![modified_proxy],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };
    let version = delta.poll_timestamp.to_rfc3339();
    CpGrpcServer::broadcast_delta(&update_tx, &delta, &version);

    // Wait for delta — proxy count stays 2 but backend_port changes
    let received_delta = timeout(Duration::from_secs(5), async {
        loop {
            let config = proxy_state.config.load();
            if let Some(p) = config.proxies.iter().find(|p| p.id == "proxy-0")
                && p.backend_port == 9999
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        received_delta.is_ok(),
        "DP should have applied delta modifying proxy-0 backend_port to 9999"
    );

    // Verify total proxy count unchanged
    let config = proxy_state.config.load();
    assert_eq!(config.proxies.len(), 2);
    // Verify the modification stuck
    let proxy_0 = config.proxies.iter().find(|p| p.id == "proxy-0").unwrap();
    assert_eq!(proxy_0.backend_port, 9999);
    // Verify proxy-1 is untouched
    let proxy_1 = config.proxies.iter().find(|p| p.id == "proxy-1").unwrap();
    assert_eq!(proxy_1.backend_port, 3000);

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_applies_delta_with_mixed_operations() {
    // A single delta that simultaneously adds, modifies, and removes proxies.
    let cp_config = create_test_config(3); // proxy-0, proxy-1, proxy-2
    let (addr, update_tx, _server_handle) = start_test_cp_server(cp_config).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());

    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "delta-mixed-node",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    // Wait for initial snapshot (3 proxies)
    let received = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(received.is_ok());

    // Send a single delta that:
    // - Removes proxy-1
    // - Modifies proxy-0 (change backend_port)
    // - Adds proxy-new
    let mut modified = create_test_proxy("proxy-0", "/api-0");
    modified.backend_port = 5555;
    modified.updated_at = UtcTimestamp::now();

    let delta = IncrementalResult {
        added_or_modified_proxies: vec![modified, create_test_proxy("proxy-new", "/api-new")],
        removed_proxy_ids: vec![NamespacedResourceId::new("ferrum", "proxy-1")],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };
    let version = delta.poll_timestamp.to_rfc3339();
    CpGrpcServer::broadcast_delta(&update_tx, &delta, &version);

    // Wait for delta — should go from 3 to 3 (remove 1, add 1, modify 1)
    let received_delta = timeout(Duration::from_secs(5), async {
        loop {
            let config = proxy_state.config.load();
            let ids: Vec<&str> = config.proxies.iter().map(|p| p.id.as_str()).collect();
            if ids.contains(&"proxy-new") && !ids.contains(&"proxy-1") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        received_delta.is_ok(),
        "DP should have applied mixed delta (add + modify + remove)"
    );

    let config = proxy_state.config.load();
    assert_eq!(config.proxies.len(), 3); // -1 removed, +1 added = net 3

    let ids: Vec<&str> = config.proxies.iter().map(|p| p.id.as_str()).collect();
    assert!(ids.contains(&"proxy-0"));
    assert!(!ids.contains(&"proxy-1")); // removed
    assert!(ids.contains(&"proxy-2"));
    assert!(ids.contains(&"proxy-new")); // added

    // Verify modification
    let proxy_0 = config.proxies.iter().find(|p| p.id == "proxy-0").unwrap();
    assert_eq!(proxy_0.backend_port, 5555);

    client_handle.abort();
}

/// The CP refuses a DP that runs a different build, including one that shares
/// the crate version, and accepts the exact same build.
#[allow(clippy::result_large_err)]
#[tokio::test]
async fn test_cp_rejects_dp_with_different_build() {
    let config = create_test_config(1);
    let config_arc = Arc::new(ArcSwap::new(Arc::new(config)));

    let server = CpGrpcServer::builder(config_arc, TEST_JWT_SECRET.to_string()).build();

    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let listener = tokio::net::TcpListener::bind_test(addr).await.unwrap();
    let bound_addr = listener.local_addr().unwrap();

    let server_handle = tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        Server::builder()
            .add_service(server.into_service())
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    // Give the server a moment to start
    tokio::time::sleep(Duration::from_millis(100)).await;

    let generated_token = dp_client::generate_dp_jwt(TEST_JWT_SECRET, "test-dp").unwrap();
    let token_meta: tonic::metadata::MetadataValue<_> =
        format!("Bearer {}", generated_token).parse().unwrap();
    let channel = tonic::transport::Channel::from_shared(format!("http://{}", bound_addr))
        .unwrap()
        .connect()
        .await
        .unwrap();

    let mut client =
        ferrum_edge::grpc::proto::config_sync_client::ConfigSyncClient::with_interceptor(
            channel,
            move |mut req: tonic::Request<()>| {
                req.metadata_mut()
                    .insert("authorization", token_meta.clone());
                Ok(req)
            },
        );

    // Same crate version, different ConfigSync protocol revision: that is a
    // different build, so the CP must refuse it before streaming config.
    let revision = CONFIG_SYNC_PROTOCOL_REVISION + 1;
    let other_build = format!("{}+configsync.r{revision}", ferrum_edge::FERRUM_VERSION);
    let request = tonic::Request::new(ferrum_edge::grpc::proto::SubscribeRequest {
        node_id: "test-dp".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        namespace: "ferrum".to_string(),
        real_ip_header: Some(String::new()),
        backend_egress_policy: None,
        config_sync_build: other_build.clone(),
    });

    let result = client.subscribe(request).await;
    assert!(result.is_err(), "CP must refuse another build");
    let status = result.unwrap_err();
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    assert!(
        status
            .message()
            .starts_with(CONFIG_SYNC_BUILD_MISMATCH_PREFIX),
        "refusal should name the build mismatch, got: {}",
        status.message()
    );
    assert!(
        status.message().contains(config_sync_build_identity())
            && status.message().contains(&other_build),
        "refusal should name both builds, got: {}",
        status.message()
    );

    // GetFullConfig applies the same gate.
    let request = tonic::Request::new(ferrum_edge::grpc::proto::FullConfigRequest {
        node_id: "test-dp".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        namespace: "ferrum".to_string(),
        real_ip_header: Some(String::new()),
        config_sync_build: other_build,
    });

    let result = client.get_full_config(request).await;
    assert!(result.is_err());
    assert_eq!(result.unwrap_err().code(), tonic::Code::FailedPrecondition);

    // The exact same build is accepted, and every CP frame carries its build.
    let request = tonic::Request::new(ferrum_edge::grpc::proto::FullConfigRequest {
        node_id: "test-dp".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        namespace: "ferrum".to_string(),
        real_ip_header: Some(String::new()),
        config_sync_build: config_sync_build_identity().to_string(),
    });
    let response = client.get_full_config(request).await.unwrap();
    let response = response.into_inner();
    assert_eq!(response.config_sync_build, config_sync_build_identity());

    let request = tonic::Request::new(ferrum_edge::grpc::proto::SubscribeRequest {
        node_id: "test-dp".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        namespace: "ferrum".to_string(),
        real_ip_header: Some(String::new()),
        backend_egress_policy: None,
        config_sync_build: config_sync_build_identity().to_string(),
    });

    let result = client.subscribe(request).await;
    assert!(result.is_ok(), "CP must accept the same build");
    let mut stream = result.unwrap().into_inner();
    let initial = stream.message().await.unwrap().unwrap();
    assert_eq!(initial.config_sync_build, config_sync_build_identity());

    server_handle.abort();
}

/// The CP refuses a DP that reports no ConfigSync build identity.
#[allow(clippy::result_large_err)]
#[tokio::test]
async fn test_cp_rejects_dp_without_build_identity() {
    let config = create_test_config(1);
    let config_arc = Arc::new(ArcSwap::new(Arc::new(config)));

    let server = CpGrpcServer::builder(config_arc, TEST_JWT_SECRET.to_string()).build();

    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let listener = tokio::net::TcpListener::bind_test(addr).await.unwrap();
    let bound_addr = listener.local_addr().unwrap();

    let server_handle = tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        Server::builder()
            .add_service(server.into_service())
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    tokio::time::sleep(Duration::from_millis(100)).await;

    let generated_token = dp_client::generate_dp_jwt(TEST_JWT_SECRET, "test-dp").unwrap();
    let token_meta: tonic::metadata::MetadataValue<_> =
        format!("Bearer {}", generated_token).parse().unwrap();
    let channel = tonic::transport::Channel::from_shared(format!("http://{}", bound_addr))
        .unwrap()
        .connect()
        .await
        .unwrap();

    let mut client =
        ferrum_edge::grpc::proto::config_sync_client::ConfigSyncClient::with_interceptor(
            channel,
            move |mut req: tonic::Request<()>| {
                req.metadata_mut()
                    .insert("authorization", token_meta.clone());
                Ok(req)
            },
        );

    // A build that does not send the field is a different build.
    let request = tonic::Request::new(ferrum_edge::grpc::proto::SubscribeRequest {
        node_id: "test-dp".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        namespace: "ferrum".to_string(),
        real_ip_header: Some(String::new()),
        backend_egress_policy: None,
        config_sync_build: String::new(),
    });

    let result = client.subscribe(request).await;
    assert!(result.is_err(), "CP must refuse a missing build");
    let status = result.unwrap_err();
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    assert!(
        status.message().contains("reported no build identity"),
        "Error should mention the missing build identity, got: {}",
        status.message()
    );

    server_handle.abort();
}

// ─── Upstream delta tests ────────────────────────────────────────────────────

fn create_test_upstream(id: &str, hosts: &[(&str, u16)]) -> Upstream {
    Upstream {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: Some(format!("upstream-{}", id)),
        targets: hosts
            .iter()
            .map(|(h, p)| UpstreamTarget {
                host: h.to_string(),
                port: *p,
                service_port_policy_key: None,
                weight: 100,
                tags: HashMap::new(),
                locality: None,
                path: None,
            })
            .collect(),
        algorithm: LoadBalancerAlgorithm::RoundRobin,
        hash_on: None,
        hash_on_cookie_config: None,
        health_checks: None,
        service_discovery: None,
        subsets: None,
        port_overrides: HashMap::new(),
        source_locality: None,
        source_labels: Default::default(),
        locality_lb_strict: false,
        locality_lb_setting: None,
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
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
        k8s_service_uid: None,
        admission_upstream_id: None,
        pending_limit_scope: None,
    }
}

fn create_test_consumer(id: &str, username: &str) -> Consumer {
    Consumer {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        username: username.to_string(),
        custom_id: None,
        credentials: HashMap::new(),
        acl_groups: Vec::new(),
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_applies_delta_adding_upstream() {
    let initial = GatewayConfig::default();
    let (addr, update_tx, _server_handle) = start_test_cp_server(initial).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());

    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "upstream-add-node",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(200)).await;

    let delta = IncrementalResult {
        added_or_modified_proxies: vec![],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![create_test_upstream(
            "u1",
            &[("backend1.local", 8080), ("backend2.local", 8081)],
        )],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };
    let version = delta.poll_timestamp.to_rfc3339();
    CpGrpcServer::broadcast_delta(&update_tx, &delta, &version);

    let applied = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().upstreams.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(applied.is_ok(), "DP should apply upstream delta within 5s");

    let cfg = proxy_state.config.load();
    assert_eq!(cfg.upstreams[0].id, "u1");
    assert_eq!(cfg.upstreams[0].targets.len(), 2);

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_applies_delta_removing_upstream() {
    let initial = GatewayConfig {
        upstreams: vec![create_test_upstream("u1", &[("host1", 80)])],
        ..Default::default()
    };
    let (addr, update_tx, _server_handle) = start_test_cp_server(initial).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());

    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "upstream-rm-node",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    let applied = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().upstreams.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        applied.is_ok(),
        "DP should receive initial config with 1 upstream"
    );

    let delta = IncrementalResult {
        added_or_modified_proxies: vec![],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![NamespacedResourceId::new("ferrum", "u1")],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };
    let version = delta.poll_timestamp.to_rfc3339();
    CpGrpcServer::broadcast_delta(&update_tx, &delta, &version);

    let applied = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().upstreams.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(applied.is_ok(), "DP should remove upstream via delta");

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_applies_delta_modifying_upstream_targets() {
    let initial = GatewayConfig {
        upstreams: vec![create_test_upstream("u1", &[("old-host", 80)])],
        ..Default::default()
    };
    let (addr, update_tx, _server_handle) = start_test_cp_server(initial).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());

    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "upstream-mod-node",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    let applied = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().upstreams.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(applied.is_ok());

    let mut modified_upstream =
        create_test_upstream("u1", &[("new-host-a", 9090), ("new-host-b", 9091)]);
    modified_upstream.updated_at = UtcTimestamp::now()
        .checked_add(::time::SignedDuration::seconds(10))
        .unwrap();

    let delta = IncrementalResult {
        added_or_modified_proxies: vec![],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![modified_upstream],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };
    let version = delta.poll_timestamp.to_rfc3339();
    CpGrpcServer::broadcast_delta(&update_tx, &delta, &version);

    let applied = timeout(Duration::from_secs(5), async {
        loop {
            let cfg = proxy_state.config.load();
            if !cfg.upstreams.is_empty() && cfg.upstreams[0].targets.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(applied.is_ok(), "DP should apply modified upstream targets");

    let cfg = proxy_state.config.load();
    assert_eq!(cfg.upstreams[0].targets[0].host, "new-host-a");
    assert_eq!(cfg.upstreams[0].targets[1].host, "new-host-b");

    client_handle.abort();
}

// ─── Consumer delta tests ────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_applies_delta_adding_consumer() {
    let initial = GatewayConfig::default();
    let (addr, update_tx, _server_handle) = start_test_cp_server(initial).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());

    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "consumer-add-node",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(200)).await;

    let delta = IncrementalResult {
        added_or_modified_proxies: vec![],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![
            create_test_consumer("c1", "alice"),
            create_test_consumer("c2", "bob"),
        ],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };
    let version = delta.poll_timestamp.to_rfc3339();
    CpGrpcServer::broadcast_delta(&update_tx, &delta, &version);

    let applied = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().consumers.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(applied.is_ok(), "DP should apply consumer delta");

    let cfg = proxy_state.config.load();
    assert_eq!(cfg.consumers[0].username, "alice");
    assert_eq!(cfg.consumers[1].username, "bob");

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_applies_delta_removing_consumer() {
    let initial = GatewayConfig {
        consumers: vec![
            create_test_consumer("c1", "alice"),
            create_test_consumer("c2", "bob"),
        ],
        ..Default::default()
    };
    let (addr, update_tx, _server_handle) = start_test_cp_server(initial).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());

    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "consumer-rm-node",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    let applied = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().consumers.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(applied.is_ok());

    let delta = IncrementalResult {
        added_or_modified_proxies: vec![],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![NamespacedResourceId::new("ferrum", "c1")],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };
    let version = delta.poll_timestamp.to_rfc3339();
    CpGrpcServer::broadcast_delta(&update_tx, &delta, &version);

    let applied = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().consumers.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(applied.is_ok(), "DP should remove consumer via delta");

    let cfg = proxy_state.config.load();
    assert_eq!(cfg.consumers[0].username, "bob");

    client_handle.abort();
}

// ─── Multi-DP broadcast test ─────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn test_cp_broadcasts_delta_to_multiple_dps() {
    let initial = create_test_config(1);
    let (addr, update_tx, _server_handle) = start_test_cp_server(initial).await;

    let proxy_state_1 = create_test_proxy_state();
    let proxy_state_2 = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());

    let ps1 = proxy_state_1.clone();
    let url1 = cp_url.clone();

    let dp_handle_1 = tokio::spawn(async move {
        dp_client::connect_and_subscribe(&url1, &test_secret(), "multi-dp-1", &ps1, None, "ferrum")
            .await
    });

    let ps2 = proxy_state_2.clone();
    let url2 = cp_url.clone();

    let dp_handle_2 = tokio::spawn(async move {
        dp_client::connect_and_subscribe(&url2, &test_secret(), "multi-dp-2", &ps2, None, "ferrum")
            .await
    });

    // Wait for both DPs to receive initial config
    let both_ready = timeout(Duration::from_secs(5), async {
        loop {
            let c1 = proxy_state_1.config.load().proxies.len();
            let c2 = proxy_state_2.config.load().proxies.len();
            if c1 == 1 && c2 == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(both_ready.is_ok(), "Both DPs should receive initial config");

    // Broadcast delta adding a new proxy
    let new_proxy = create_test_proxy("proxy-new", "/new-route");
    let delta = IncrementalResult {
        added_or_modified_proxies: vec![new_proxy],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };
    let version = delta.poll_timestamp.to_rfc3339();
    CpGrpcServer::broadcast_delta(&update_tx, &delta, &version);

    // Both DPs should receive and apply the delta
    let both_applied = timeout(Duration::from_secs(5), async {
        loop {
            let c1 = proxy_state_1.config.load().proxies.len();
            let c2 = proxy_state_2.config.load().proxies.len();
            if c1 == 2 && c2 == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        both_applied.is_ok(),
        "Both DPs should apply the delta (DP1: {}, DP2: {})",
        proxy_state_1.config.load().proxies.len(),
        proxy_state_2.config.load().proxies.len()
    );

    let cfg1 = proxy_state_1.config.load();
    let cfg2 = proxy_state_2.config.load();
    assert_eq!(cfg1.proxies.len(), cfg2.proxies.len());

    dp_handle_1.abort();
    dp_handle_2.abort();
}

// ─── Mixed entity delta test ─────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_applies_delta_with_all_entity_types() {
    let initial = GatewayConfig {
        proxies: vec![create_test_proxy("p1", "/api")],
        consumers: vec![create_test_consumer("c1", "alice")],
        upstreams: vec![create_test_upstream("u1", &[("host1", 80)])],
        ..Default::default()
    };
    let (addr, update_tx, _server_handle) = start_test_cp_server(initial).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());

    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "mixed-delta-node",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    let ready = timeout(Duration::from_secs(5), async {
        loop {
            let cfg = proxy_state.config.load();
            if cfg.proxies.len() == 1 && cfg.consumers.len() == 1 && cfg.upstreams.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(ready.is_ok());

    // Send a mixed delta: add proxy, remove consumer, modify upstream
    let mut modified_upstream = create_test_upstream("u1", &[("new-host", 9090)]);
    modified_upstream.updated_at = UtcTimestamp::now()
        .checked_add(::time::SignedDuration::seconds(10))
        .unwrap();

    let delta = IncrementalResult {
        added_or_modified_proxies: vec![create_test_proxy("p2", "/new")],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![NamespacedResourceId::new("ferrum", "c1")],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![modified_upstream],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };
    let version = delta.poll_timestamp.to_rfc3339();
    CpGrpcServer::broadcast_delta(&update_tx, &delta, &version);

    let applied = timeout(Duration::from_secs(5), async {
        loop {
            let cfg = proxy_state.config.load();
            if cfg.proxies.len() == 2
                && cfg.consumers.is_empty()
                && cfg.upstreams.len() == 1
                && cfg.upstreams[0].targets[0].host == "new-host"
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        applied.is_ok(),
        "DP should apply mixed delta across all entity types"
    );

    client_handle.abort();
}

/// Start a CP gRPC server with a custom broadcast channel capacity.
/// Returns the config ArcSwap so the caller can update the config that
/// the lag-recovery snapshot reads from.
async fn start_test_cp_server_with_capacity(
    config: GatewayConfig,
    channel_capacity: usize,
) -> (
    SocketAddr,
    tokio::sync::broadcast::Sender<ferrum_edge::grpc::proto::ConfigUpdate>,
    Arc<ArcSwap<GatewayConfig>>,
    tokio::task::JoinHandle<()>,
) {
    let config_arc = Arc::new(ArcSwap::new(Arc::new(config)));
    let server = CpGrpcServer::builder(config_arc.clone(), TEST_JWT_SECRET.to_string())
        .channel_capacity(channel_capacity)
        .build();
    let update_tx = server.broadcasts().sender_for("ferrum");

    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);

    let handle = tokio::spawn(async move {
        Server::builder()
            .add_service(server.into_service())
            .serve_with_incoming(incoming)
            .await
            .expect("gRPC server failed");
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    (addr, update_tx, config_arc, handle)
}

/// Verify that when a DP lags behind the broadcast channel capacity, it
/// receives a full snapshot recovery instead of the missed deltas.
#[tokio::test(flavor = "multi_thread")]
async fn test_dp_recovers_from_broadcast_channel_overflow() {
    // Start CP with a very small channel capacity (2) so it's easy to overflow
    let initial_config = create_test_config(1);
    let (addr, update_tx, config_arc, _server_handle) =
        start_test_cp_server_with_capacity(initial_config, 2).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());

    // Connect DP and wait for initial config
    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "overflow-test-node",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    let received_initial = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        received_initial.is_ok(),
        "DP should receive initial config with 1 proxy"
    );

    // Update the CP's config to the final state (5 proxies).
    // When the DP's lag recovery triggers, it reads the *current* config
    // from this ArcSwap, so it should get 5 proxies.
    let final_config = create_test_config(5);
    config_arc.store(Arc::new(final_config.clone()));

    // Flood the broadcast channel with more updates than its capacity (2).
    // The DP won't be able to keep up, triggering a BroadcastStream::Lagged error
    // which causes the CP to send a full snapshot recovery.
    // All flood messages use the same config so the final state is deterministic.
    for _ in 0..10 {
        CpGrpcServer::broadcast_update(&update_tx, &final_config);
    }

    // Wait for the DP to settle — it should have 5 proxies regardless of
    // whether it got the recovery snapshot or a non-dropped broadcast (both
    // carry the same 5-proxy config). The key behavior: the DP doesn't crash
    // and ends up with the correct state.
    let recovered = timeout(Duration::from_secs(10), async {
        loop {
            let cfg = proxy_state.config.load();
            if cfg.proxies.len() == 5 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(
        recovered.is_ok(),
        "DP should recover to 5 proxies after broadcast channel overflow. Current: {}",
        proxy_state.config.load().proxies.len()
    );

    // Verify the DP can still process normal updates after recovery
    let post_recovery_config = create_test_config(7);
    config_arc.store(Arc::new(post_recovery_config.clone()));
    CpGrpcServer::broadcast_update(&update_tx, &post_recovery_config);

    let post_recovery = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 7 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        post_recovery.is_ok(),
        "DP should process updates normally after overflow recovery"
    );

    client_handle.abort();
}

/// Issue #6163: a lagged Subscribe receiver resumes at the oldest RETAINED
/// broadcast, so distinct deltas committed before the lag-recovery snapshot
/// can follow it. The DP's source-blind freshness fence refuses such a delta
/// and ends the stream. The CP must drop retained updates already folded into
/// the recovery snapshot so a genuinely new update still applies on the same
/// stream.
///
/// Runs on a current-thread runtime: the flood is sent without yielding, so
/// the CP stream task cannot drain the 2-slot channel and is guaranteed to
/// observe `Lagged` with older distinct deltas still retained.
#[tokio::test]
async fn lag_recovery_snapshot_is_not_followed_by_older_retained_deltas() {
    let base = UtcTimestamp::now();
    let mut initial_config = create_test_config(1);
    initial_config.loaded_at = base
        .checked_sub(::time::SignedDuration::seconds(60))
        .unwrap();
    let (addr, update_tx, config_arc, _server_handle) =
        start_test_cp_server_with_capacity(initial_config, 2).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "lag-cursor-node",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    let received_initial = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(received_initial.is_ok(), "DP should receive initial config");

    let flood_delta = |index: i64| IncrementalResult {
        added_or_modified_proxies: vec![create_test_proxy(
            &format!("flood-{index}"),
            &format!("/flood-{index}"),
        )],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: base
            .checked_sub(::time::SignedDuration::seconds(50 - index))
            .unwrap(),
    };

    // The CP has committed every flood delta (t1 < t2 < ...) and then a
    // newer full state t3; the recovery snapshot reads that state.
    let mut recovered_config = create_test_config(1);
    for index in 0..6 {
        recovered_config.proxies.push(create_test_proxy(
            &format!("flood-{index}"),
            &format!("/flood-{index}"),
        ));
    }
    recovered_config.loaded_at = base
        .checked_sub(::time::SignedDuration::seconds(30))
        .unwrap();
    config_arc.store(Arc::new(recovered_config));

    // No await between sends: the 2-slot channel overflows and the two newest
    // distinct deltas (both older than t3) stay retained.
    for index in 0..6 {
        let delta = flood_delta(index);
        let version = delta.poll_timestamp.to_rfc3339();
        CpGrpcServer::broadcast_delta(&update_tx, &delta, &version);
    }

    let recovered = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 7 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        recovered.is_ok(),
        "DP should apply the lag-recovery snapshot. Current: {}",
        proxy_state.config.load().proxies.len()
    );

    // A genuinely new update committed after the recovery snapshot.
    let fresh = IncrementalResult {
        added_or_modified_proxies: vec![create_test_proxy("after-recovery", "/after-recovery")],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: base
            .checked_sub(::time::SignedDuration::seconds(10))
            .unwrap(),
    };
    let fresh_version = fresh.poll_timestamp.to_rfc3339();
    let receivers = update_tx.receiver_count();
    assert!(receivers >= 1, "the DP stream must still be subscribed");
    CpGrpcServer::broadcast_delta(&update_tx, &fresh, &fresh_version);

    let applied = timeout(Duration::from_secs(5), async {
        loop {
            let has_fresh = proxy_state
                .config
                .load()
                .proxies
                .iter()
                .any(|proxy| proxy.id == "after-recovery");
            if has_fresh {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        applied.is_ok(),
        "a new delta after lag recovery must apply on the same stream; \
         stream ended: {}",
        client_handle.is_finished()
    );
    assert!(
        !client_handle.is_finished(),
        "an older retained delta must not terminate the stream after lag recovery"
    );
    assert_eq!(proxy_state.config.load().proxies.len(), 8);

    client_handle.abort();
}

/// Issue #6163 review: snapshot coverage must follow publication order, not
/// wall-clock stamps. A CP whose clock stepped backwards publishes a NEW
/// snapshot stamped earlier than the one this stream already sent. That
/// publication was never part of the earlier snapshot, so the CP must
/// deliver it, and the DP accepts it as a same-source snapshot.
#[tokio::test]
async fn snapshot_published_after_a_clock_step_back_is_still_delivered() {
    let base = UtcTimestamp::now();
    let mut initial_config = create_test_config(1);
    initial_config.loaded_at = base;
    let (addr, update_tx, config_arc, _server_handle) =
        start_test_cp_server_with_capacity(initial_config, 16).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "clock-step-node",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    assert!(
        wait_for_proxy_id(&proxy_state, "proxy-0", Duration::from_secs(5)).await,
        "DP should receive the initial snapshot"
    );
    assert_eq!(proxy_state.config.load().loaded_at, base);

    // The CP clock stepped back 10s before this reload committed changed
    // config, so its stamp is older than the stream's initial snapshot.
    let mut stepped = create_test_config(1);
    stepped
        .proxies
        .push(create_test_proxy("after-clock-step", "/after-clock-step"));
    stepped.loaded_at = base
        .checked_sub(::time::SignedDuration::seconds(10))
        .unwrap();
    config_arc.store(Arc::new(stepped.clone()));
    assert!(
        CpGrpcServer::broadcast_update(&update_tx, &stepped),
        "the stepped-back snapshot must be queued to the live subscription"
    );

    assert!(
        wait_for_proxy_id(&proxy_state, "after-clock-step", Duration::from_secs(5)).await,
        "a snapshot published after the stream's snapshot must be delivered \
         even when its stamp is older; stream ended: {}",
        client_handle.is_finished()
    );
    assert_eq!(proxy_state.config.load().proxies.len(), 2);
    assert!(
        !client_handle.is_finished(),
        "the same-source stepped-back snapshot must not end the stream"
    );

    client_handle.abort();
}

// ─── Cross-namespace rejection tests ─────────────────────────────────────────
//
// These tests cover the multi-tenant security gap where a DP started with
// `FERRUM_NAMESPACE=staging` against a CP serving `FERRUM_NAMESPACE=production`
// would silently inherit production config. The CP-side fix is explicit
// rejection with `failed_precondition`; the DP-side defense-in-depth filter
// strips cross-namespace resources from any snapshot/delta that slips
// through.

/// Start a CP gRPC server bound to a specific CP namespace.
async fn start_test_cp_server_with_namespace(
    config: GatewayConfig,
    cp_namespace: &str,
) -> (
    SocketAddr,
    tokio::sync::broadcast::Sender<ferrum_edge::grpc::proto::ConfigUpdate>,
    tokio::task::JoinHandle<()>,
) {
    let config_arc = Arc::new(ArcSwap::new(Arc::new(config)));
    let registry = Arc::new(ferrum_edge::grpc::cp_server::DpNodeRegistry::new());
    let server = CpGrpcServer::builder(config_arc.clone(), TEST_JWT_SECRET.to_string())
        .channel_capacity(128)
        .registry(registry)
        .scope(CpScope::Single(cp_namespace.to_string()))
        .build();
    let update_tx = server.broadcasts().sender_for(cp_namespace);
    let mesh_registry = Arc::new(ferrum_edge::grpc::mesh_registry::MeshNodeRegistry::new());
    let (mesh_server, _mesh_update_tx) =
        MeshGrpcServer::builder(config_arc, TEST_JWT_SECRET.to_string())
            .channel_capacity(128)
            .registry(mesh_registry)
            .expected_issuer(TEST_DEFAULT_ISSUER.to_string())
            .namespace(cp_namespace.to_string())
            .build();

    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);

    let handle = tokio::spawn(async move {
        Server::builder()
            .add_service(server.into_service())
            .add_service(mesh_server.into_service())
            .serve_with_incoming(incoming)
            .await
            .expect("gRPC server failed");
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    (addr, update_tx, handle)
}

/// CP serves `production`, DP requests `staging` → CP returns
/// `failed_precondition` and the error message includes both namespaces.
#[tokio::test(flavor = "multi_thread")]
async fn test_cp_rejects_dp_with_mismatched_namespace_subscribe() {
    let cp_config = create_test_config(2);
    let (addr, _update_tx, server_handle) =
        start_test_cp_server_with_namespace(cp_config, "production").await;

    let generated_token = dp_client::generate_dp_jwt(TEST_JWT_SECRET, "test-dp").unwrap();
    let token_meta: tonic::metadata::MetadataValue<_> =
        format!("Bearer {}", generated_token).parse().unwrap();
    let channel = tonic::transport::Channel::from_shared(format!("http://{}", addr))
        .unwrap()
        .connect()
        .await
        .unwrap();

    let mut client =
        ferrum_edge::grpc::proto::config_sync_client::ConfigSyncClient::with_interceptor(
            channel,
            move |mut req: tonic::Request<()>| {
                req.metadata_mut()
                    .insert("authorization", token_meta.clone());
                Ok(req)
            },
        );

    // DP advertises a different namespace than the CP serves.
    let request = tonic::Request::new(ferrum_edge::grpc::proto::SubscribeRequest {
        node_id: "test-dp".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        namespace: "staging".to_string(),
        real_ip_header: Some(String::new()),
        backend_egress_policy: None,
    });

    let result = client.subscribe(request).await;
    assert!(
        result.is_err(),
        "CP should reject DP with mismatched namespace"
    );
    let status = result.unwrap_err();
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    assert!(
        status.message().contains("staging"),
        "Error should mention DP namespace 'staging', got: {}",
        status.message()
    );
    assert!(
        status.message().contains("production"),
        "Error should mention CP namespace 'production', got: {}",
        status.message()
    );

    server_handle.abort();
}

/// Doc-contract guard for `docs/multi_region_ha.md` (issue #3610): a `us-east`
/// DP cannot treat a `us-west`-scoped CP as failover — the subscribe is rejected
/// with `FAILED_PRECONDITION` naming `FERRUM_CP_NAMESPACES`, not a transport error
/// that would imply healthy cross-region CP redundancy.
#[tokio::test(flavor = "multi_thread")]
async fn test_multi_region_ha_doc_cross_region_cp_failover_rejected() {
    let cp_config = create_test_config(2);
    let (addr, _update_tx, server_handle) =
        start_test_cp_server_with_namespace(cp_config, "us-west").await;

    let generated_token = dp_client::generate_dp_jwt(TEST_JWT_SECRET, "dp-east-1").unwrap();
    let token_meta: tonic::metadata::MetadataValue<_> =
        format!("Bearer {}", generated_token).parse().unwrap();
    let channel = tonic::transport::Channel::from_shared(format!("http://{}", addr))
        .unwrap()
        .connect()
        .await
        .unwrap();

    let mut client =
        ferrum_edge::grpc::proto::config_sync_client::ConfigSyncClient::with_interceptor(
            channel,
            move |mut req: tonic::Request<()>| {
                req.metadata_mut()
                    .insert("authorization", token_meta.clone());
                Ok(req)
            },
        );

    let request = tonic::Request::new(ferrum_edge::grpc::proto::SubscribeRequest {
        node_id: "dp-east-1".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        namespace: "us-east".to_string(),
        real_ip_header: Some(String::new()),
        backend_egress_policy: None,
    });

    let result = client.subscribe(request).await;
    assert!(
        result.is_err(),
        "us-west CP must reject us-east DP subscribe (doc's cross-region failover pattern)"
    );
    let status = result.unwrap_err();
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    assert!(
        status.message().contains("us-east"),
        "Error should mention DP namespace 'us-east', got: {}",
        status.message()
    );
    assert!(
        status.message().contains("us-west"),
        "Error should mention CP scope 'us-west', got: {}",
        status.message()
    );
    assert!(
        status.message().contains("FERRUM_CP_NAMESPACES"),
        "Error should steer operators toward CP scope configuration, got: {}",
        status.message()
    );

    server_handle.abort();
}

/// `MeshSubscribe` enforces the same namespace boundary as classic Subscribe:
/// a mesh node in `staging` must not receive a CP's `production` mesh slice.
#[tokio::test(flavor = "multi_thread")]
async fn test_cp_rejects_mesh_subscribe_with_mismatched_namespace() {
    let cp_config = create_test_mesh_config();
    let (addr, _update_tx, server_handle) =
        start_test_cp_server_with_namespace(cp_config, "production").await;

    let generated_token = generate_local_mesh_jwt("test-mesh-dp");
    let mut client = connect_mesh_client_with_token!(addr, generated_token);

    let request = tonic::Request::new(ferrum_edge::grpc::proto::MeshSubscribeRequest {
        node_id: "test-mesh-dp".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        namespace: "staging".to_string(),
        workload_spiffe_id: "spiffe://cluster.local/ns/staging/sa/api".to_string(),
        labels: HashMap::from([("app".to_string(), "api".to_string())]),
        waypoint_name: String::new(),
        ambient_udp_source_scoping: false,
        remote_discovery: false,
        node_waypoint_capture_scoping: false,
        sidecar_http_routes: false,
        service_waypoint_http_routes: false,
        service_waypoint_l7_termination: false,
        egress_admitted_workload_import: false,
    });

    let result = client.mesh_subscribe(request).await;
    assert!(
        result.is_err(),
        "CP should reject MeshSubscribe with mismatched namespace"
    );
    let status = result.unwrap_err();
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    assert!(
        status.message().contains("staging"),
        "Error should mention mesh node namespace 'staging', got: {}",
        status.message()
    );
    assert!(
        status.message().contains("production"),
        "Error should mention CP namespace 'production', got: {}",
        status.message()
    );

    server_handle.abort();
}

/// `GetFullConfig` enforces the same namespace check as `Subscribe`.
#[tokio::test(flavor = "multi_thread")]
async fn test_cp_rejects_dp_with_mismatched_namespace_get_full_config() {
    let cp_config = create_test_config(1);
    let (addr, _update_tx, server_handle) =
        start_test_cp_server_with_namespace(cp_config, "production").await;

    let generated_token = dp_client::generate_dp_jwt(TEST_JWT_SECRET, "test-dp").unwrap();
    let token_meta: tonic::metadata::MetadataValue<_> =
        format!("Bearer {}", generated_token).parse().unwrap();
    let channel = tonic::transport::Channel::from_shared(format!("http://{}", addr))
        .unwrap()
        .connect()
        .await
        .unwrap();

    let mut client =
        ferrum_edge::grpc::proto::config_sync_client::ConfigSyncClient::with_interceptor(
            channel,
            move |mut req: tonic::Request<()>| {
                req.metadata_mut()
                    .insert("authorization", token_meta.clone());
                Ok(req)
            },
        );

    let request = tonic::Request::new(ferrum_edge::grpc::proto::FullConfigRequest {
        node_id: "test-dp".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        namespace: "staging".to_string(),
        real_ip_header: Some(String::new()),
    });

    let result = client.get_full_config(request).await;
    assert!(result.is_err());
    let status = result.unwrap_err();
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    assert!(
        status.message().contains("staging") && status.message().contains("production"),
        "Error should mention both DP and CP namespaces, got: {}",
        status.message()
    );

    server_handle.abort();
}

/// `GetFullConfig` returns the same gateway trust-bundle side channel as the
/// Subscribe full snapshot while keeping trust material out of `config_json`.
#[tokio::test(flavor = "multi_thread")]
async fn test_get_full_config_returns_gateway_trust_bundles_side_channel() {
    let mut cp_config = create_test_config(1);
    cp_config.trust_bundles = Some(Box::new(create_test_trust_bundles()));
    let (addr, _update_tx, server_handle) =
        start_test_cp_server_with_namespace(cp_config, "ferrum").await;

    let generated_token = dp_client::generate_dp_jwt(TEST_JWT_SECRET, "test-dp").unwrap();
    let token_meta: tonic::metadata::MetadataValue<_> =
        format!("Bearer {}", generated_token).parse().unwrap();
    let channel = tonic::transport::Channel::from_shared(format!("http://{}", addr))
        .unwrap()
        .connect()
        .await
        .unwrap();

    let mut client =
        ferrum_edge::grpc::proto::config_sync_client::ConfigSyncClient::with_interceptor(
            channel,
            move |mut req: tonic::Request<()>| {
                req.metadata_mut()
                    .insert("authorization", token_meta.clone());
                Ok(req)
            },
        );

    let request = tonic::Request::new(ferrum_edge::grpc::proto::FullConfigRequest {
        node_id: "test-dp".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        namespace: "ferrum".to_string(),
        real_ip_header: Some(String::new()),
    });

    let response = client
        .get_full_config(request)
        .await
        .expect("GetFullConfig should succeed")
        .into_inner();

    let config_json: serde_json::Value =
        serde_json::from_str(&response.config_json).expect("config JSON should parse");
    assert!(config_json.get("trust_bundles").is_none());
    assert_ne!(response.trust_bundles_json, "null");
    assert!(response.trust_bundles_json.contains("cluster.local"));

    server_handle.abort();
}

/// DP advertises the same namespace the CP serves → subscribe succeeds and
/// the DP receives the initial config snapshot.
#[tokio::test(flavor = "multi_thread")]
async fn test_cp_accepts_dp_with_matching_namespace() {
    let mut cp_config = create_test_config(2);
    // T2-A: CP-side per-namespace partitioning filters the snapshot to the
    // requested namespace. Tag the test proxies so they land in the
    // CP/DP's "production" namespace, not the default "ferrum".
    for proxy in cp_config.proxies.iter_mut() {
        proxy.namespace = "production".to_string();
    }
    let (addr, _update_tx, server_handle) =
        start_test_cp_server_with_namespace(cp_config, "production").await;

    let generated_token = dp_client::generate_dp_jwt(TEST_JWT_SECRET, "test-dp").unwrap();
    let token_meta: tonic::metadata::MetadataValue<_> =
        format!("Bearer {}", generated_token).parse().unwrap();
    let channel = tonic::transport::Channel::from_shared(format!("http://{}", addr))
        .unwrap()
        .connect()
        .await
        .unwrap();

    let mut client =
        ferrum_edge::grpc::proto::config_sync_client::ConfigSyncClient::with_interceptor(
            channel,
            move |mut req: tonic::Request<()>| {
                req.metadata_mut()
                    .insert("authorization", token_meta.clone());
                Ok(req)
            },
        );

    let request = tonic::Request::new(ferrum_edge::grpc::proto::SubscribeRequest {
        node_id: "test-dp".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        namespace: "production".to_string(),
        real_ip_header: Some(String::new()),
        backend_egress_policy: None,
    });

    let mut stream = client
        .subscribe(request)
        .await
        .expect("CP should accept matching namespace")
        .into_inner();

    // Pull the first message — the initial FULL_SNAPSHOT.
    let first = timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("stream should yield within 5s")
        .expect("stream message should not error")
        .expect("stream should yield a snapshot");
    assert_eq!(
        first.update_type, 0,
        "first message should be FULL_SNAPSHOT"
    );

    let cfg: GatewayConfig =
        serde_json::from_str(&first.config_json).expect("snapshot config should deserialize");
    assert_eq!(cfg.proxies.len(), 2);

    server_handle.abort();
}

/// DP-side defense in depth: when the CP somehow regresses and ships a
/// snapshot containing resources from another namespace, the DP filters
/// them out before applying so the local `GatewayConfig` stays
/// single-namespace.
#[tokio::test(flavor = "multi_thread")]
async fn test_dp_filters_cross_namespace_resources_from_snapshot() {
    // Build a config that intentionally mixes two namespaces. We can't
    // get the CP to ship this in production (its `check_namespace` guard
    // would fire first), but the helper is designed precisely for this
    // kind of regression simulation — we connect with the same namespace
    // the CP advertises (so `Subscribe` succeeds) and then verify that
    // the DP-side filter still strips the cross-namespace pollution if
    // the CP-side filter were ever bypassed.
    //
    // The mechanic we're verifying lives in
    // `filter_config_to_namespace`. We exercise it via the real
    // `connect_and_subscribe` path so the integration is realistic.
    let mut mixed = create_test_config(0);
    // 2 proxies in `production` (this DP's namespace).
    let mut p_prod_a = create_test_proxy("prod-a", "/prod-a");
    p_prod_a.namespace = "production".to_string();
    let mut p_prod_b = create_test_proxy("prod-b", "/prod-b");
    p_prod_b.namespace = "production".to_string();
    // 1 proxy from another namespace that should be filtered out.
    let mut p_staging = create_test_proxy("staging-a", "/staging-a");
    p_staging.namespace = "staging".to_string();
    mixed.proxies.push(p_prod_a);
    mixed.proxies.push(p_prod_b);
    mixed.proxies.push(p_staging);

    // 1 upstream in production and 1 in staging — verify upstreams are
    // filtered too.
    let mut up_prod = create_test_upstream("up-prod", &[("prod.example.com", 443)]);
    up_prod.namespace = "production".to_string();
    let mut up_staging = create_test_upstream("up-staging", &[("staging.example.com", 443)]);
    up_staging.namespace = "staging".to_string();
    mixed.upstreams.push(up_prod);
    mixed.upstreams.push(up_staging);

    // Start the CP server in the `production` namespace so the DP's
    // `Subscribe` is accepted; the snapshot itself contains
    // cross-namespace pollution that the DP's filter must strip.
    let (addr, _update_tx, server_handle) =
        start_test_cp_server_with_namespace(mixed, "production").await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());

    let _ = timeout(
        Duration::from_secs(5),
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "test-dp",
            &proxy_state,
            None,
            "production",
        ),
    )
    .await;

    // Give the snapshot a moment to apply.
    tokio::time::sleep(Duration::from_millis(150)).await;

    let cfg = proxy_state.config.load();
    assert_eq!(
        cfg.proxies.len(),
        2,
        "DP should retain only the 2 production proxies, not the 1 staging proxy"
    );
    for p in cfg.proxies.iter() {
        assert_eq!(
            p.namespace, "production",
            "every retained proxy should be in the production namespace"
        );
    }
    assert_eq!(
        cfg.upstreams.len(),
        1,
        "DP should retain only the 1 production upstream, not the 1 staging upstream"
    );
    assert_eq!(cfg.upstreams[0].namespace, "production");

    server_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn wait_until_started_times_out_when_stream_listener_never_binds() {
    // #2971 production seam the DP relies on: after the first CP snapshot the DP
    // calls `stream_listener_manager.wait_until_started(...)` and only WARNS
    // (non-fatal in DP mode) when it times out. Place a stream proxy in the shared
    // config ArcSwap WITHOUT starting/reconciling any listener, so the desired
    // listener can never report started and the wait must return Err — the exact
    // timeout branch the DP snapshot path treats as a non-fatal warning.
    let proxy_state = create_test_proxy_state();
    let mut config = GatewayConfig::default();
    config
        .proxies
        .push(create_test_tcp_stream_proxy("tcp-1", 19071));
    proxy_state.config.store(Arc::new(config));

    let result = proxy_state
        .stream_listener_manager
        .wait_until_started(Duration::from_millis(50))
        .await;

    assert!(
        result.is_err(),
        "wait_until_started must time out when the stream listener never binds"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dp_consumes_heartbeat_without_applying_or_tearing_down_stream() {
    // ConfigSync heartbeats keep an otherwise-silent stream alive without being
    // treated as config. Prove both properties on a single subscription: a
    // heartbeat whose payload is a 5-proxy FULL_SNAPSHOT must NOT be applied
    // (config stays at 1), and the stream must survive it so a subsequent real
    // config still applies over the same stream.
    let cp_config = create_test_config(1);
    let (addr, update_tx, _server_handle) = start_test_cp_server(cp_config).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(&cp_url, &test_secret(), "hb-node", &ps, None, "ferrum")
            .await
    });

    // Wait for the initial snapshot (1 proxy).
    let received_initial = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        received_initial.is_ok(),
        "DP should receive the initial snapshot"
    );

    // A heartbeat carrying a would-be 5-proxy FULL_SNAPSHOT payload. If heartbeat
    // handling were broken, this would parse and apply to 5 proxies.
    let heartbeat_payload = serde_json::to_string(&create_test_config(5)).unwrap();
    let heartbeat = ferrum_edge::grpc::proto::ConfigUpdate {
        update_type: 0,
        config_json: heartbeat_payload,
        version: String::new(),
        timestamp: UtcTimestamp::now().unix_timestamp(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        trust_bundles_json: String::new(),
        heartbeat: true,
        config_source_stale_ms: 0,
    };
    update_tx
        .send(heartbeat)
        .expect("heartbeat should broadcast");

    // Give the DP time to consume the heartbeat; config must remain at 1 proxy.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        proxy_state.config.load().proxies.len(),
        1,
        "a heartbeat must not be applied as config"
    );

    // The stream must have survived the heartbeat: a real update still applies.
    CpGrpcServer::broadcast_update(&update_tx, &create_test_config(3));
    let applied = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        applied.is_ok(),
        "the stream must survive the heartbeat and apply the subsequent config"
    );

    client_handle.abort();
}

// ---------------------------------------------------------------------------
// ConfigSync lifecycle regressions driven through the real production entry
// points (issues #2967, #2969, #2970, #2971, #2972).
// ---------------------------------------------------------------------------

/// Copy one direction of a relayed TCP connection until the blackhole flips.
///
/// While blackholed the task holds both socket halves open and forwards
/// nothing, so the peer sees a healthy-looking but permanently silent
/// connection — the "CP host power loss / NAT idle timeout / partition without
/// RST" shape from issue #2967.
async fn relay_pipe(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    blackhole: Arc<std::sync::atomic::AtomicBool>,
) {
    use std::sync::atomic::Ordering;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut buf = vec![0u8; 16 * 1024];
    loop {
        if blackhole.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_millis(25)).await;
            continue;
        }
        // `read` is cancel-safe on a TcpStream, so the periodic tick can poll
        // the blackhole flag without losing buffered bytes.
        let read = tokio::select! {
            result = from.read(&mut buf) => result,
            _ = tokio::time::sleep(Duration::from_millis(25)) => continue,
        };
        match read {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if to.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// A TCP relay in front of a CP that can be flipped into a silent partition.
///
/// Established connections stay open but stop forwarding; new connections are
/// accepted and immediately dropped so a reconnect against the partitioned CP
/// fails fast instead of stalling the test on the connect timeout.
async fn spawn_blackhole_relay(
    upstream: SocketAddr,
) -> (
    SocketAddr,
    Arc<std::sync::atomic::AtomicBool>,
    tokio::task::JoinHandle<()>,
) {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::net::TcpStream;

    let blackhole = Arc::new(AtomicBool::new(false));
    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let flag = blackhole.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((inbound, _)) = listener.accept().await else {
                return;
            };
            if flag.load(Ordering::Relaxed) {
                drop(inbound);
                continue;
            }
            let Ok(outbound) = TcpStream::connect(upstream).await else {
                continue;
            };
            let (client_read, client_write) = inbound.into_split();
            let (server_read, server_write) = outbound.into_split();
            tokio::spawn(relay_pipe(client_read, server_write, flag.clone()));
            tokio::spawn(relay_pipe(server_read, client_write, flag.clone()));
        }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    (addr, blackhole, handle)
}

/// A TCP relay in front of a CP that can be told to refuse service.
///
/// While `broken`, it cuts every relayed connection and closes each new one as
/// soon as it accepts it: a load balancer or port forward that lost the CP
/// behind it. `closed` counts the connections it closed that way.
async fn spawn_closing_relay(
    upstream: SocketAddr,
) -> (
    SocketAddr,
    tokio::sync::watch::Sender<bool>,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpStream;

    let (broken_tx, broken_rx) = tokio::sync::watch::channel(false);
    let closed = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let closed_count = closed.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut inbound, _)) = listener.accept().await else {
                return;
            };
            if *broken_rx.borrow() {
                drop(inbound);
                closed_count.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let Ok(mut outbound) = TcpStream::connect(upstream).await else {
                continue;
            };
            let mut broken = broken_rx.clone();
            tokio::spawn(async move {
                let cut = async move {
                    let _ = broken.wait_for(|broken| *broken).await;
                };
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                    () = cut => {}
                }
            });
        }
    });
    (addr, broken_tx, closed, handle)
}

/// Wait until the DP's applied config holds exactly `count` proxies.
async fn wait_for_proxy_count(state: &ProxyState, count: usize, budget: Duration) -> bool {
    let deadline = std::time::Instant::now() + budget;
    loop {
        if state.config.load().proxies.len() == count {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Wait until a proxy with `id` is present in the DP's applied config.
async fn wait_for_proxy_id(state: &ProxyState, id: &str, budget: Duration) -> bool {
    let deadline = std::time::Instant::now() + budget;
    loop {
        if state.config.load().proxies.iter().any(|p| p.id == id) {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Wait until the DP's applied config holds `proxies` proxies and no upstreams.
async fn wait_for_proxy_count_without_upstreams(
    state: &ProxyState,
    proxies: usize,
    budget: Duration,
) -> bool {
    let deadline = std::time::Instant::now() + budget;
    loop {
        let config = state.config.load();
        if config.proxies.len() == proxies && config.upstreams.is_empty() {
            return true;
        }
        drop(config);
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Wait until an atomic readiness flag reads true.
async fn wait_for_flag(flag: &std::sync::atomic::AtomicBool, budget: Duration) -> bool {
    use std::sync::atomic::Ordering;

    let deadline = std::time::Instant::now() + budget;
    loop {
        if flag.load(Ordering::Acquire) {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Build a DELTA envelope carrying `body` as its config JSON.
///
/// `version` must be the RFC3339 encoding of the body's `poll_timestamp`
/// (same instant the production CP puts on the wire). A second `UtcTimestamp::now()`
/// here fails `reconcile_snapshot_version` and the DP refuses the delta.
fn delta_update(body: String, version: &str) -> ferrum_edge::grpc::proto::ConfigUpdate {
    ferrum_edge::grpc::proto::ConfigUpdate {
        update_type: 1,
        config_json: body,
        version: version.to_string(),
        timestamp: UtcTimestamp::now().unix_timestamp(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        trust_bundles_json: String::new(),
        heartbeat: false,
        config_source_stale_ms: 0,
    }
}

/// A delta that only adds `proxy`.
fn add_proxy_delta(proxy: Proxy) -> IncrementalResult {
    IncrementalResult {
        added_or_modified_proxies: vec![proxy],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 1,
        poll_timestamp: UtcTimestamp::now(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dp_blackholed_configsync_stream_fails_over_to_fallback_cp() {
    // Issue #2967 acceptance: an established ConfigSync transport that becomes
    // silently blackholed must be detected, torn down, and replaced by a
    // fallback CP within a bounded interval — not left pending forever on
    // `message().await` while `/cluster` keeps reporting "online".
    //
    // The production silence bound is 150s, so this drives the real DP entry
    // point with a compressed per-invocation `ConfigSyncStreamTimings`. That
    // policy is a plain stack argument with no global/env override, so the test
    // value cannot leak into a production DP.
    use std::sync::atomic::Ordering;

    let primary_config = create_test_config(1);
    let (primary_addr, _primary_tx, _primary_handle) = start_test_cp_server(primary_config).await;

    let mut fallback_config = create_test_config(3);
    fallback_config.loaded_at = UtcTimestamp::now();
    let (fallback_addr, _fallback_tx, _fallback_handle) =
        start_test_cp_server(fallback_config).await;

    let (relay_addr, blackhole, relay_handle) = spawn_blackhole_relay(primary_addr).await;

    let primary_url = format!("http://{}", relay_addr);
    let fallback_url = format!("http://{}", fallback_addr);
    let proxy_state = create_test_proxy_state();
    let connection_state = Arc::new(ArcSwap::new(Arc::new(
        DpCpConnectionState::new_disconnected(&primary_url),
    )));

    let ps = proxy_state.clone();
    let cs = connection_state.clone();
    let urls = vec![primary_url.clone(), fallback_url.clone()];
    let timings = ferrum_edge::grpc::configsync_lifecycle::ConfigSyncStreamTimings {
        max_silence: Duration::from_secs(2),
        ..ferrum_edge::grpc::configsync_lifecycle::ConfigSyncStreamTimings::production()
    };
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_stream_timings(
            urls,
            test_secret(),
            ps,
            None,
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            Some(cs),
            None,
            timings,
        )
        .await;
    });

    assert!(
        wait_for_proxy_count(&proxy_state, 1, Duration::from_secs(10)).await,
        "DP should apply the primary CP's snapshot first"
    );
    assert!(
        connection_state.load().connected,
        "DP should report connected to the primary CP"
    );

    // Silently partition the established stream: sockets stay open, bytes stop.
    blackhole.store(true, Ordering::Relaxed);

    assert!(
        wait_for_proxy_count(&proxy_state, 3, Duration::from_secs(45)).await,
        "DP must detect the silent partition and reach the fallback CP"
    );
    let state = connection_state.load();
    assert_eq!(
        state.cp_url, fallback_url,
        "DP must be attached to the fallback CP after the partition"
    );
    assert!(
        !state.is_primary,
        "the fallback CP must not be reported as primary"
    );

    client_handle.abort();
    relay_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn dp_fails_over_from_a_cp_that_never_answers_subscribe() {
    // The primary's path accepts TCP and then stays silent. The client side of
    // an HTTP/2 handshake does not wait for the peer, so the DP counts as
    // connected and waits for the Subscribe answer. Only that bound is
    // compressed: at its production value the stream-silence bound (150s), like
    // the HTTP/2 keepalive (40s), ends the wait after this test's budget.
    let silent = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let silent_url = format!("http://{}", silent.local_addr().unwrap());
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accepted_count = accepted.clone();
    let silent_handle = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = silent.accept().await {
            held.push(socket);
            accepted_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    });

    let (fallback_addr, _fallback_tx, _fallback_handle) =
        start_test_cp_server(create_test_config(3)).await;
    let fallback_url = format!("http://{fallback_addr}");

    let proxy_state = create_test_proxy_state();
    let connection_state = Arc::new(ArcSwap::new(Arc::new(
        DpCpConnectionState::new_disconnected(&silent_url),
    )));
    let ps = proxy_state.clone();
    let cs = connection_state.clone();
    let urls = vec![silent_url, fallback_url.clone()];
    let timings = ferrum_edge::grpc::configsync_lifecycle::ConfigSyncStreamTimings {
        subscribe_answer: Duration::from_secs(1),
        ..ferrum_edge::grpc::configsync_lifecycle::ConfigSyncStreamTimings::production()
    };
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_stream_timings(
            urls,
            test_secret(),
            ps,
            None,
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            Some(cs),
            None,
            timings,
        )
        .await;
    });

    assert!(
        wait_for_proxy_count(&proxy_state, 3, Duration::from_secs(25)).await,
        "an unanswered Subscribe must not keep the DP from the fallback CP"
    );
    assert_eq!(connection_state.load().cp_url, fallback_url);
    assert!(
        accepted.load(std::sync::atomic::Ordering::Relaxed) >= 1,
        "the DP must have tried the silent primary first"
    );

    client_handle.abort();
    silent_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn dp_reconnects_once_a_path_that_accepts_and_closes_heals() {
    // A single CP behind a path that breaks: the stream is cut, and each
    // reconnect is accepted and closed at once. Every such attempt must fail
    // promptly, so that the DP is back within its backoff once the path heals.
    // An attempt that hung would hold it for the Subscribe-answer bound, which
    // keeps its production value here, or longer.
    let (cp_addr, update_tx, _cp_handle) = start_test_cp_server(create_test_config(1)).await;
    let (relay_addr, broken, closed, relay_handle) = spawn_closing_relay(cp_addr).await;
    let cp_url = format!("http://{relay_addr}");

    let proxy_state = create_test_proxy_state();
    let connection_state = Arc::new(ArcSwap::new(Arc::new(
        DpCpConnectionState::new_disconnected(&cp_url),
    )));
    let ps = proxy_state.clone();
    let cs = connection_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_stream_timings(
            vec![cp_url],
            test_secret(),
            ps,
            None,
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            Some(cs),
            None,
            ferrum_edge::grpc::configsync_lifecycle::ConfigSyncStreamTimings::production(),
        )
        .await;
    });
    assert!(
        wait_for_proxy_count(&proxy_state, 1, Duration::from_secs(10)).await,
        "the DP applies the CP's snapshot through the relay"
    );

    broken.send_replace(true);
    let refused = timeout(Duration::from_secs(20), async {
        while closed.load(std::sync::atomic::Ordering::Relaxed) < 3
            || connection_state.load().connected
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(
        refused.is_ok(),
        "the DP must keep retrying a path that closes its connections, saw {} attempts",
        closed.load(std::sync::atomic::Ordering::Relaxed)
    );

    broken.send_replace(false);
    let healed = timeout(Duration::from_secs(25), async {
        while !connection_state.load().connected {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(healed.is_ok(), "the DP must reconnect once the path heals");

    // The new stream is live, not only accepted.
    let mut update = create_test_config(2);
    update.loaded_at = UtcTimestamp::now();
    CpGrpcServer::broadcast_update(&update_tx, &update);
    assert!(
        wait_for_proxy_count(&proxy_state, 2, Duration::from_secs(10)).await,
        "an update must reach the DP on the new stream"
    );

    client_handle.abort();
    relay_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn dp_snapshot_apply_is_never_detached_by_a_lifecycle_select_arm() {
    // Issue #2969 acceptance: a slow/in-flight FULL_SNAPSHOT apply must not be
    // detachable by a lifecycle select! arm. `update_config_off_thread_with_gateway_trust` is a
    // `spawn_blocking`, so cancelling the await would leave the swap running
    // detached and able to land after the DP has moved on — silently
    // overwriting a newer snapshot with an older one.
    //
    // Deterministic proof: race a large snapshot apply against the shutdown arm,
    // then assert the config observed when the DP client returns never changes
    // afterwards. A detached apply would land after that return.
    let (addr, update_tx, _server_handle) = start_test_cp_server(create_test_config(1)).await;

    let proxy_state = create_test_proxy_state();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let ps = proxy_state.clone();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_shutdown_and_startup_ready(
            vec![cp_url],
            test_secret(),
            ps,
            Some(shutdown_rx),
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            None,
            None,
        )
        .await;
    });

    assert!(
        wait_for_proxy_count(&proxy_state, 1, Duration::from_secs(10)).await,
        "DP should apply the initial snapshot"
    );

    // A deliberately large snapshot so the apply has real work to do, pushed
    // immediately before shutdown so both land in the same select! iteration.
    let mut large = create_test_config(400);
    large.loaded_at = UtcTimestamp::now();
    CpGrpcServer::broadcast_update(&update_tx, &large);
    let _ = shutdown_tx.send(true);

    let returned = timeout(Duration::from_secs(20), client_handle).await;
    assert!(
        returned.is_ok(),
        "DP client must observe shutdown and return"
    );

    // Whatever was committed must be a complete snapshot, never a torn mix.
    let at_return = proxy_state.config.load().proxies.len();
    assert!(
        at_return == 1 || at_return == 400,
        "config must only ever be a complete snapshot, saw {at_return} proxies"
    );

    // The decisive assertion: no apply may still be in flight once the client
    // has returned. A detached `spawn_blocking` would mutate the config here.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        proxy_state.config.load().proxies.len(),
        at_return,
        "no config apply may land after the DP client returned"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dp_failover_refuses_older_snapshot_and_preserves_newer_config() {
    // Issue #2970 acceptance: two CP sources, newer then older. On failover the
    // DP must refuse the older body, terminate that source's stream (so the
    // stale CP's next delta can never apply against newer config), and keep
    // serving the newer active config.
    let mut newer = create_test_config(3);
    newer.loaded_at = UtcTimestamp::now();
    // Severable: aborting a `start_test_cp_server` handle leaves the DP's
    // established stream alive, so the DP would never fail over and every
    // assertion below would hold vacuously.
    let mut newer_cp = start_severable_test_cp_server(newer).await;

    let mut older = create_test_config(1);
    older.loaded_at = UtcTimestamp::now()
        .checked_sub(::time::SignedDuration::hours(6))
        .unwrap();
    let (older_addr, older_tx, _older_handle) = start_test_cp_server(older).await;

    let proxy_state = create_test_proxy_state();
    let newer_url = newer_cp.url();
    let older_url = format!("http://127.0.0.1:{}", older_addr.port());
    let connection_state = Arc::new(ArcSwap::new(Arc::new(
        DpCpConnectionState::new_disconnected(&newer_url),
    )));

    let ps = proxy_state.clone();
    let cs = connection_state.clone();
    let urls = vec![newer_url, older_url.clone()];
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_shutdown_and_startup_ready(
            urls,
            test_secret(),
            ps,
            None,
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            Some(cs),
            None,
        )
        .await;
    });

    assert!(
        wait_for_proxy_count(&proxy_state, 3, Duration::from_secs(10)).await,
        "DP should apply the newer CP's snapshot"
    );
    // `wait_for_proxy_count` can win the race against `update_state_config_received`,
    // so wait for the stamp itself before baselining against it.
    assert!(
        wait_for_new_accepted_config(&connection_state, None).await,
        "the primary CP's accepted snapshot must be recorded before failover"
    );
    let accepted_at = connection_state.load().last_config_received_at;

    // Take the newer CP away so the DP fails over to the stale one.
    newer_cp.sever();
    assert!(
        wait_for_cp_url(&connection_state, &older_url, Duration::from_secs(30)).await,
        "the DP must actually reach the stale fallback CP — otherwise the \
         assertions below hold vacuously"
    );

    // Give the DP several failover cycles against the stale CP.
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(
        proxy_state.config.load().proxies.len(),
        3,
        "a stale fallback snapshot must never roll the applied config back"
    );
    assert_eq!(
        connection_state.load().last_config_received_at,
        accepted_at,
        "a fenced snapshot must not advance last_config_received_at"
    );

    // The fenced stream must be terminated, not merely skipped: a delta pushed
    // by the stale CP must never reach the DP's applied config.
    let stale_delta = add_proxy_delta(create_test_proxy("stale-injected", "/stale"));
    let version = stale_delta.poll_timestamp.to_rfc3339();
    let body = serde_json::to_string(&stale_delta).unwrap();
    let _ = older_tx.send(delta_update(body, &version));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let injected = proxy_state
        .config
        .load()
        .proxies
        .iter()
        .any(|proxy| proxy.id == "stale-injected");
    assert!(
        !injected,
        "a delta from the fenced stale CP must never apply against newer config"
    );

    client_handle.abort();
}

/// A delta that only adds `proxy`, stamped at `poll_timestamp`.
///
/// The freshness fence reads the body stamp, so tests that exercise it must be
/// able to place a delta before or after the applied watermark.
fn add_proxy_delta_at(proxy: Proxy, poll_timestamp: UtcTimestamp) -> IncrementalResult {
    IncrementalResult {
        poll_timestamp,
        ..add_proxy_delta(proxy)
    }
}

/// Broadcast `delta` as a DELTA envelope whose version matches its body stamp.
///
/// Returns the number of live ConfigSync subscriptions the frame was queued to.
/// A `0` means the DP was between attempts and the frame was dropped, so a
/// "the delta never applied" assertion would hold for the wrong reason.
fn send_delta(
    tx: &tokio::sync::broadcast::Sender<ferrum_edge::grpc::proto::ConfigUpdate>,
    delta: &IncrementalResult,
) -> usize {
    let version = delta.poll_timestamp.to_rfc3339();
    let body = serde_json::to_string(delta).unwrap();
    tx.send(delta_update(body, &version)).unwrap_or(0)
}

/// True once the DP has recorded a rejected non-empty DELTA.
///
/// Sticky divergence is cleared by the FULL_SNAPSHOT recovery that follows the
/// terminated stream, so the recovery counter must be checked too — otherwise a
/// fast reconnect can erase the only evidence that the fence fired.
fn delta_rejection_recorded(connection_state: &Arc<ArcSwap<DpCpConnectionState>>) -> bool {
    let state = connection_state.load();
    state.config_diverged || state.config_divergence_recoveries_total > 0
}

/// Wait until the DP reports an established ConfigSync stream.
async fn wait_for_connected(
    connection_state: &Arc<ArcSwap<DpCpConnectionState>>,
    timeout: Duration,
) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if connection_state.load().connected {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Wait until the DP reports that its ConfigSync stream is gone.
///
/// Proves a "CP goes away" test actually severed the transport: with tonic's
/// detached per-connection tasks an aborted accept loop leaves the DP happily
/// connected, and every post-shutdown assertion becomes vacuous.
async fn wait_for_disconnected(
    connection_state: &Arc<ArcSwap<DpCpConnectionState>>,
    timeout: Duration,
) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if !connection_state.load().connected {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Wait until the DP's reported CP endpoint is `expected`.
///
/// `cp_url` is rewritten on both connect and disconnect, so this proves the DP
/// actually *attempted* that endpoint. Failover tests need it: without a real
/// disconnect the DP stays pinned to the first CP and every post-failover
/// assertion passes vacuously.
async fn wait_for_cp_url(
    connection_state: &Arc<ArcSwap<DpCpConnectionState>>,
    expected: &str,
    timeout: Duration,
) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if connection_state.load().cp_url == expected {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Wait until the DP reports an accepted config other than `previous`.
///
/// Only an *accepted* update moves this stamp, so it distinguishes a failover
/// snapshot that established a delta base from one that was fenced.
async fn wait_for_new_accepted_config(
    connection_state: &Arc<ArcSwap<DpCpConnectionState>>,
    previous: Option<UtcTimestamp>,
) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        if connection_state.load().last_config_received_at != previous {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dp_refuses_stale_delta_after_equivalent_older_failover_snapshot_takes_the_base() {
    // ABA rollback acceptance, driven through the real DP ConfigSync call path
    // rather than the lifecycle helper alone:
    //
    //   A   primary CP publishes config at T0 with trust bundle X — applied,
    //       freshness watermark T0
    //   B   history the fallback CP never caught up with
    //   A'  fallback CP's snapshot is content-equivalent to the applied payload
    //       (same GatewayConfig content, same gateway-trust side channel) but
    //       stamped T0-6h, so the identical-payload exception admits it as a
    //       safe delta base while the watermark stays at T0
    //
    // Establishing that base must not authorize the fallback CP to replay a
    // DELTA from the B history: applying it would roll the DP back underneath
    // the config that superseded it. The delta must be refused before
    // `apply_incremental` and the stream terminated.
    let mut newer = create_test_config(3);
    newer.loaded_at = UtcTimestamp::now();
    newer.trust_bundles = Some(Box::new(create_test_trust_bundles()));
    let mut equivalent_older = newer.clone();
    equivalent_older.loaded_at = newer
        .loaded_at
        .checked_sub(::time::SignedDuration::hours(6))
        .unwrap();
    // Severable: the primary must genuinely go away. Aborting a
    // `start_test_cp_server` handle only drops tonic's accept loop — the
    // already-established ConfigSync stream is served by a detached
    // per-connection task and keeps running, so the DP would never fail over
    // and never evaluate the fallback CP's snapshot at all.
    let mut newer_cp = start_severable_test_cp_server(newer).await;
    let (older_addr, older_tx, _older_handle) = start_test_cp_server(equivalent_older).await;

    let proxy_state = create_test_proxy_state();
    let newer_url = newer_cp.url();
    let older_url = format!("http://127.0.0.1:{}", older_addr.port());
    let connection_state = Arc::new(ArcSwap::new(Arc::new(
        DpCpConnectionState::new_disconnected(&newer_url),
    )));

    let ps = proxy_state.clone();
    let cs = connection_state.clone();
    let urls = vec![newer_url, older_url.clone()];
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_shutdown_and_startup_ready(
            urls,
            test_secret(),
            ps,
            None,
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            Some(cs),
            None,
        )
        .await;
    });

    assert!(
        wait_for_proxy_count(&proxy_state, 3, Duration::from_secs(10)).await,
        "DP should apply the primary CP's snapshot"
    );
    let primary_watermark = proxy_state.config.load().loaded_at;
    // Baseline against a stamp that is actually recorded: `wait_for_proxy_count`
    // can win the race against `update_state_config_received`, and a `None`
    // baseline would let the primary's own stamp satisfy `base_taken` below.
    assert!(
        wait_for_new_accepted_config(&connection_state, None).await,
        "the primary CP's accepted snapshot must be recorded before failover"
    );
    let accepted_at = connection_state.load().last_config_received_at;

    // Fail over to the equivalent-but-older CP.
    newer_cp.sever();
    assert!(
        wait_for_cp_url(&connection_state, &older_url, Duration::from_secs(30)).await,
        "the DP must actually fail over to the fallback CP once the primary's \
         transport is severed"
    );
    let base_taken = wait_for_new_accepted_config(&connection_state, accepted_at).await;
    assert!(
        base_taken,
        "the equivalent older cross-source snapshot must be accepted as a delta base — \
         without that the rest of this test would prove nothing about deltas"
    );
    assert!(
        connection_state.load().cp_url == older_url,
        "DP must be attached to the fallback CP after failover"
    );
    // Equivalent older snapshots keep AppliedSnapshotAuthority monotonic at the
    // primary watermark, but update_config's Unchanged path still stores the
    // candidate body — so GatewayConfig.loaded_at may move backwards. Capture
    // that post-base stamp so the ABA candidate can be placed strictly between
    // body stamp and authority watermark (only evaluate_delta_authority stops it).
    let loaded_at_after_base = proxy_state.config.load().loaded_at;

    // The ABA delta: stamped inside the history the applied authority already
    // superseded, and structurally valid, so only the freshness fence stops it.
    let rollback = create_test_proxy("aba-rollback", "/aba");
    let stale = add_proxy_delta_at(
        rollback,
        UtcTimestamp::now()
            .checked_sub(::time::SignedDuration::hours(3))
            .unwrap(),
    );
    assert!(
        stale.poll_timestamp < primary_watermark,
        "ABA candidate must predate the monotonic authority watermark"
    );
    assert!(
        stale.poll_timestamp > loaded_at_after_base,
        "ABA candidate must postdate the older equivalent body stamp so only \
         evaluate_delta_authority (not GatewayConfig.loaded_at) can refuse it"
    );
    // Re-broadcast until the DP demonstrably processed and rejected the frame: a
    // delta sent while the DP is momentarily between attempts is dropped by the
    // broadcast channel, which would pass the negative assertions below for the
    // wrong reason. `delta_rejection_recorded` is the DP-side proof that the
    // fence actually ran — only a rejected non-empty DELTA raises divergence on
    // this path.
    assert!(
        !delta_rejection_recorded(&connection_state),
        "no DELTA has been rejected yet — the rejection signal below must come \
         from the ABA candidate, not from earlier failover activity"
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut queued_to_live_subscription = false;
    let mut fenced = false;
    while std::time::Instant::now() < deadline {
        if send_delta(&older_tx, &stale) > 0 {
            queued_to_live_subscription = true;
        }
        if delta_rejection_recorded(&connection_state) {
            fenced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        queued_to_live_subscription,
        "the stale DELTA must reach a live ConfigSync subscription — a dropped \
         broadcast would satisfy the assertions below vacuously"
    );
    assert!(
        fenced,
        "the DP must record a rejected DELTA — without that the assertions below \
         would also hold if the frame was never evaluated"
    );

    assert!(
        !wait_for_proxy_id(&proxy_state, "aba-rollback", Duration::from_secs(5)).await,
        "a DELTA older than the applied authority watermark must never apply"
    );
    assert_eq!(
        proxy_state.config.load().loaded_at,
        loaded_at_after_base,
        "a refused DELTA must not mutate the applied config's committed stamp"
    );

    client_handle.abort();
}

/// What the DP logs when it fences a stale cross-source FULL_SNAPSHOT.
const STALE_SNAPSHOT_FENCED_LOG: &str =
    "Refusing stale cross-source FULL_SNAPSHOT and terminating this ConfigSync stream";

/// The DP task's own tracing output, so a failover test can prove which
/// ConfigSync decision the DP made instead of inferring it from reconnects.
#[derive(Clone, Default)]
struct DpTaskLogs(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for DpTaskLogs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl DpTaskLogs {
    fn contents(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }

    fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync + 'static {
        let writer = self.clone();
        tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish()
    }
}

/// Run the production DP reconnect loop over `urls` with its own tracing
/// output captured.
fn spawn_logged_dp(
    urls: Vec<String>,
    proxy_state: &ProxyState,
    connection_state: &Arc<ArcSwap<DpCpConnectionState>>,
) -> (tokio::task::JoinHandle<()>, DpTaskLogs) {
    let ps = proxy_state.clone();
    let cs = connection_state.clone();
    crate::diagnostic_test_interest::ensure_interest_floor();
    let dp_logs = DpTaskLogs::default();
    let handle = tokio::spawn(tracing::instrument::WithSubscriber::with_subscriber(
        async move {
            dp_client::start_dp_client_with_shutdown_and_startup_ready(
                urls,
                test_secret(),
                ps,
                None,
                None,
                None,
                None,
                "ferrum".to_string(),
                0,
                Some(cs),
                None,
            )
            .await;
        },
        dp_logs.subscriber(),
    ));
    (handle, dp_logs)
}

/// Wait until the DP task has logged `needle`.
async fn wait_for_dp_log(logs: &DpTaskLogs, needle: &str, budget: Duration) -> bool {
    let deadline = std::time::Instant::now() + budget;
    while std::time::Instant::now() < deadline {
        if logs.contents().contains(needle) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    logs.contents().contains(needle)
}

/// A DP whose first snapshot was empty, built up by a primary-CP delta, and
/// now attached to a fallback CP — the issue #7571 failover shape.
struct EmptyFirstSnapshotFailover {
    proxy_state: ProxyState,
    connection_state: Arc<ArcSwap<DpCpConnectionState>>,
    primary_url: String,
    fallback_url: String,
    /// `last_config_received_at` once the primary's delta was accepted.
    accepted_before_failover: Option<UtcTimestamp>,
    /// Everything the DP task logged.
    dp_logs: DpTaskLogs,
    client_handle: tokio::task::JoinHandle<()>,
    _fallback_handle: tokio::task::JoinHandle<()>,
}

/// Issue #7571 setup: both CPs serve the same shared database.
///
/// The primary's first snapshot is empty (the DP joined before any resource
/// existed). A route is then created; the fallback CP's poll timer fires first,
/// so its snapshot carries an EARLIER stamp (`fallback_config.loaded_at`) than
/// the delta the DP later applies from the primary (`delta_at`). The primary is
/// then severed, so the DP's next FULL_SNAPSHOT is the fallback's: older than
/// the applied watermark and cross-source, which is exactly the case the
/// identical-payload exception decides.
async fn fail_over_after_empty_first_snapshot(
    route: Proxy,
    fallback_config: GatewayConfig,
    base_at: UtcTimestamp,
    delta_at: UtcTimestamp,
) -> EmptyFirstSnapshotFailover {
    let mut primary_base = create_test_config(0);
    primary_base.loaded_at = base_at;
    let mut primary = start_severable_test_cp_server(primary_base).await;
    let (fallback_addr, _fallback_tx, fallback_handle) =
        start_test_cp_server(fallback_config).await;

    let proxy_state = create_test_proxy_state();
    let primary_url = primary.url();
    let fallback_url = format!("http://127.0.0.1:{}", fallback_addr.port());
    let connection_state = Arc::new(ArcSwap::new(Arc::new(
        DpCpConnectionState::new_disconnected(&primary_url),
    )));

    let (client_handle, dp_logs) = spawn_logged_dp(
        vec![primary_url.clone(), fallback_url.clone()],
        &proxy_state,
        &connection_state,
    );

    assert!(
        wait_for_new_accepted_config(&connection_state, None).await,
        "the DP must accept the primary's empty first snapshot"
    );
    assert!(
        proxy_state.config.load().proxies.is_empty(),
        "the first snapshot must be empty for this scenario"
    );
    let after_base = connection_state.load().last_config_received_at;

    // The primary publishes the route it polled after the fallback did. Send
    // it exactly once to a live subscription (a frame sent while no stream is
    // subscribed is dropped), so no late duplicate can be accepted after the
    // timestamp sampled below.
    let delta = add_proxy_delta_at(route, delta_at);
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while send_delta(&primary.update_tx, &delta) == 0 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        wait_for_proxy_id(&proxy_state, "r1", Duration::from_secs(30)).await,
        "the DP must apply the primary's route delta"
    );
    assert!(
        wait_for_new_accepted_config(&connection_state, after_base).await,
        "the accepted delta must be recorded before failover"
    );
    let accepted_before_failover = connection_state.load().last_config_received_at;

    primary.sever();
    assert!(
        wait_for_cp_url(&connection_state, &fallback_url, Duration::from_secs(30)).await,
        "the DP must actually reach the fallback CP once the primary is severed"
    );

    EmptyFirstSnapshotFailover {
        proxy_state,
        connection_state,
        primary_url,
        fallback_url,
        accepted_before_failover,
        dp_logs,
        client_handle,
        _fallback_handle: fallback_handle,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dp_with_empty_first_snapshot_fails_over_to_current_fallback_that_polled_first() {
    // Issue #7571: the fallback CP holds exactly the applied configuration, but
    // stamped a little earlier because it polled the shared database first.
    // The DP must take it as its new base and stay connected, not fence it and
    // fail closed while a current CP is up.
    let now = UtcTimestamp::now();
    let base_at = now
        .checked_sub(::time::SignedDuration::minutes(10))
        .unwrap();
    let fallback_at = now.checked_sub(::time::SignedDuration::minutes(2)).unwrap();
    let delta_at = now.checked_sub(::time::SignedDuration::minutes(1)).unwrap();

    // One row, as both CPs read it from the shared database: the same
    // resource timestamps in the fallback snapshot and in the primary's delta.
    let route = create_test_proxy("r1", "/r1");
    let mut fallback = create_test_config(0);
    fallback.proxies = vec![route.clone()];
    fallback.loaded_at = fallback_at;

    let run = fail_over_after_empty_first_snapshot(route, fallback, base_at, delta_at).await;

    assert!(
        wait_for_new_accepted_config(&run.connection_state, run.accepted_before_failover).await,
        "a fallback CP whose complete payload matches the applied config must be \
         accepted even though it polled the last change before the primary did"
    );
    // Identify the fallback's snapshot directly: a re-broadcast primary delta
    // accepted before the sever also advances `last_config_received_at`.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while run.proxy_state.current_config().loaded_at != fallback_at
        && std::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        run.proxy_state.current_config().loaded_at,
        fallback_at,
        "the DP must have applied the fallback CP's own snapshot"
    );
    assert!(
        wait_for_connected(&run.connection_state, Duration::from_secs(10)).await,
        "the DP must stay connected to the current fallback CP"
    );
    assert_eq!(run.connection_state.load().cp_url, run.fallback_url);
    assert!(
        !run.dp_logs.contents().contains(STALE_SNAPSHOT_FENCED_LOG),
        "the current fallback's snapshot must not be fenced\n  DP log:\n{}",
        run.dp_logs.contents()
    );
    assert!(
        run.proxy_state
            .config
            .load()
            .proxies
            .iter()
            .any(|proxy| proxy.id == "r1"),
        "the applied route must survive the failover"
    );

    run.client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn dp_with_empty_first_snapshot_still_refuses_a_stale_fallback() {
    // Companion to the test above: the fix must not weaken the anti-rollback
    // fence. A fallback CP that never saw the route the DP applied — older
    // stamp, different content — must still be refused.
    let now = UtcTimestamp::now();
    let base_at = now
        .checked_sub(::time::SignedDuration::minutes(10))
        .unwrap();
    let fallback_at = now.checked_sub(::time::SignedDuration::minutes(2)).unwrap();
    let delta_at = now.checked_sub(::time::SignedDuration::minutes(1)).unwrap();

    let mut stale_fallback = create_test_config(0);
    stale_fallback.loaded_at = fallback_at;

    let run = fail_over_after_empty_first_snapshot(
        create_test_proxy("r1", "/r1"),
        stale_fallback,
        base_at,
        delta_at,
    )
    .await;

    // Positive evidence that this fixture delivered its snapshot and the DP
    // fenced it: the primary is severed, so the only CP that can hand the DP a
    // FULL_SNAPSHOT from here on is the stale fallback, and the DP logs the
    // refusal it makes before it ends that stream.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !run.dp_logs.contents().contains(STALE_SNAPSHOT_FENCED_LOG)
        && std::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        run.dp_logs.contents().contains(STALE_SNAPSHOT_FENCED_LOG),
        "the DP must receive the stale fallback snapshot and fence it\n  DP log:\n{}",
        run.dp_logs.contents()
    );
    // A DP that refused the stale snapshot ends that stream and cycles back to
    // the (severed) primary. One that merely skipped the frame would stay
    // attached to the fallback, so require the DP to leave it.
    assert!(
        wait_for_cp_url(
            &run.connection_state,
            &run.primary_url,
            Duration::from_secs(30)
        )
        .await,
        "the DP must terminate the stale fallback's stream and fail over again, \
         not stay subscribed to it"
    );
    assert!(
        wait_for_cp_url(
            &run.connection_state,
            &run.fallback_url,
            Duration::from_secs(30)
        )
        .await,
        "the DP keeps retrying the fallback CP"
    );
    // Give the DP further failover cycles against the stale CP.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        run.connection_state.load().last_config_received_at,
        run.accepted_before_failover,
        "a stale fallback snapshot must not be accepted"
    );
    assert!(
        run.proxy_state
            .config
            .load()
            .proxies
            .iter()
            .any(|proxy| proxy.id == "r1"),
        "a stale fallback snapshot must never roll the applied route back"
    );

    run.client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn resource_delta_carried_with_trust_still_advances_the_freshness_watermark() {
    // A DELTA may carry a non-empty resource body together with an explicit
    // gateway-trust update. Even when that body changes nothing the request
    // path serves, it is accepted as the new delta base, so its stamp must
    // advance the freshness watermark: an older snapshot from another CP,
    // stamped between the base and that delta, must still be fenced.
    let now = UtcTimestamp::now();
    let base_at = now
        .checked_sub(::time::SignedDuration::minutes(10))
        .unwrap();
    let fallback_at = now.checked_sub(::time::SignedDuration::minutes(2)).unwrap();
    let delta_at = now.checked_sub(::time::SignedDuration::minutes(1)).unwrap();

    let mut primary_base = create_test_config(1);
    primary_base.loaded_at = base_at;
    let row = primary_base.proxies[0].clone();
    let mut primary = start_severable_test_cp_server(primary_base).await;
    let mut stale_fallback = create_test_config(0);
    stale_fallback.loaded_at = fallback_at;
    let (fallback_addr, _fallback_tx, _fallback_handle) =
        start_test_cp_server(stale_fallback).await;

    let proxy_state = create_test_proxy_state();
    let primary_url = primary.url();
    let fallback_url = format!("http://127.0.0.1:{}", fallback_addr.port());
    let connection_state = Arc::new(ArcSwap::new(Arc::new(
        DpCpConnectionState::new_disconnected(&primary_url),
    )));
    let (client_handle, dp_logs) = spawn_logged_dp(
        vec![primary_url, fallback_url],
        &proxy_state,
        &connection_state,
    );
    assert!(
        wait_for_new_accepted_config(&connection_state, None).await,
        "the DP must accept the primary's first snapshot"
    );
    let row_id = row.id.clone();

    // Re-send the unchanged row with a trust replacement, stamped after the
    // fallback's snapshot. Re-broadcast until the DP holds the trust: a frame
    // sent between attempts is dropped by the broadcast channel.
    let delta = add_proxy_delta_at(row, delta_at);
    let trust = create_test_trust_bundles();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while proxy_state.gateway_trust_bundles.load().is_none() && std::time::Instant::now() < deadline
    {
        CpGrpcServer::broadcast_delta_with_trust_bundles(
            &primary.update_tx,
            &delta,
            &delta_at.to_rfc3339(),
            GatewayTrustPublication::Replace(&trust),
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        proxy_state.gateway_trust_bundles.load().is_some(),
        "the DP must apply the combined trust + resource delta"
    );
    assert_eq!(
        proxy_state.config.load().loaded_at,
        delta_at,
        "the accepted resource body is stored as the new delta base"
    );

    primary.sever();
    assert!(
        wait_for_dp_log(&dp_logs, STALE_SNAPSHOT_FENCED_LOG, Duration::from_secs(30)).await,
        "the fallback's older, different snapshot must be fenced\n  DP log:\n{}",
        dp_logs.contents()
    );
    assert!(
        wait_for_proxy_id(&proxy_state, &row_id, Duration::from_millis(100)).await,
        "the fenced snapshot must not roll the applied route back"
    );

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn dp_fences_a_stale_delta_then_still_applies_a_fresh_one() {
    // The freshness fence must be a floor, not a wedge. A stale DELTA is
    // refused and terminates the stream; the DP then reconnects, re-establishes
    // an authoritative base, and ordinary forward-progress deltas keep applying.
    // Without the second half, a fence that rejected everything would pass.
    let mut base = create_test_config(1);
    base.loaded_at = UtcTimestamp::now();
    let (addr, update_tx, _server_handle) = start_test_cp_server(base).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let connection_state = Arc::new(ArcSwap::new(Arc::new(
        DpCpConnectionState::new_disconnected(&cp_url),
    )));

    let ps = proxy_state.clone();
    let cs = connection_state.clone();
    let urls = vec![cp_url];
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_shutdown_and_startup_ready(
            urls,
            test_secret(),
            ps,
            None,
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            Some(cs),
            None,
        )
        .await;
    });

    assert!(
        wait_for_proxy_count(&proxy_state, 1, Duration::from_secs(10)).await,
        "DP should apply the initial snapshot"
    );
    let watermark = proxy_state.config.load().loaded_at;

    let rolled_back = create_test_proxy("stale-delta", "/stale-delta");
    let stale = add_proxy_delta_at(
        rolled_back,
        watermark
            .checked_sub(::time::SignedDuration::hours(1))
            .unwrap(),
    );
    // The accepted snapshot above proves a subscription is live, so this frame
    // must be queued to it; a dropped broadcast would make the negative
    // assertion below vacuous.
    assert!(
        send_delta(&update_tx, &stale) > 0,
        "the stale DELTA must reach the DP's established ConfigSync subscription"
    );
    assert!(
        !wait_for_proxy_id(&proxy_state, "stale-delta", Duration::from_secs(5)).await,
        "a DELTA stamped before the applied watermark must be refused before apply"
    );
    assert!(
        delta_rejection_recorded(&connection_state),
        "the fence must record a rejected DELTA (sticky divergence or its \
         FULL_SNAPSHOT recovery), proving the frame was evaluated and refused"
    );
    assert!(
        proxy_state.config.load().loaded_at >= watermark,
        "a refused DELTA must not roll the committed stamp backwards"
    );

    // The fence terminated the stream; the DP reconnects to the same CP and
    // re-establishes a base. Re-broadcast until a subscriber is back on the
    // stream — a broadcast sent while the DP is between attempts is dropped by
    // design, which is a reconnect race, not a fence outcome.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut applied = false;
    while std::time::Instant::now() < deadline {
        let forward = create_test_proxy("fresh-delta", "/fresh-delta");
        let fresh = add_proxy_delta_at(forward, UtcTimestamp::now());
        let _ = send_delta(&update_tx, &fresh);
        if wait_for_proxy_id(&proxy_state, "fresh-delta", Duration::from_millis(500)).await {
            applied = true;
            break;
        }
    }
    assert!(
        applied,
        "a DELTA at or after the watermark must still apply after a stale one was fenced"
    );

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn older_cross_source_payload_comparison_canonicalizes_the_candidate() {
    // The older-cross-source identical-payload exception compares a raw
    // CP-delivered snapshot against the DP's *applied* config. `update_config`
    // canonicalizes a snapshot before storing it (normalize, resolve upstream
    // TLS, quarantine invalid HMAC credentials, inject gateway
    // workload-metrics identity), so comparing the raw candidate reports a
    // spurious mismatch and fences an equivalent failover snapshot that should
    // have established a safe delta base.
    //
    // Hostname normalization is the cheapest deterministic proof of that skew:
    // the applied config holds the lowercased host, the raw candidate does not.
    use ferrum_edge::grpc::configsync_lifecycle::gateway_config_content_matches;

    let state = create_test_proxy_state();

    let mut raw = create_test_config(1);
    raw.proxies[0].backend_host = "UPPER.Example.Test".to_string();

    let outcome = state.update_config(raw.clone());
    assert_eq!(outcome, ferrum_edge::proxy::ConfigApplyOutcome::Applied);

    let applied = state.current_config();
    assert_eq!(
        applied.proxies[0].backend_host, "upper.example.test",
        "update_config must store the canonicalized snapshot"
    );

    assert!(
        !gateway_config_content_matches(applied.as_ref(), &raw),
        "raw candidate must not match the applied config; this is the skew being guarded"
    );

    let comparable = state.canonicalize_snapshot_for_comparison(&raw);
    assert!(
        gateway_config_content_matches(applied.as_ref(), &comparable),
        "canonicalized candidate must match the applied config so the \
         identical-payload exception is not silently inert"
    );
}

#[tokio::test]
async fn canonicalize_snapshot_for_comparison_matches_regardless_of_consumer_array_order() {
    use ferrum_edge::grpc::configsync_lifecycle::gateway_config_content_matches;

    let state = create_test_proxy_state();

    let consumer_a = Consumer {
        id: "consumer-a".to_string(),
        namespace: "ferrum".to_string(),
        username: "alice".to_string(),
        custom_id: None,
        credentials: Default::default(),
        acl_groups: vec![],
        labels: Default::default(),
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let consumer_b = Consumer {
        id: "consumer-b".to_string(),
        namespace: "ferrum".to_string(),
        username: "bob".to_string(),
        custom_id: None,
        credentials: Default::default(),
        acl_groups: vec![],
        labels: Default::default(),
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };

    let base_config = create_test_config(1);
    let mut applied_input = base_config.clone();
    applied_input.consumers = vec![consumer_a.clone(), consumer_b.clone()];
    let outcome = state.update_config(applied_input);
    assert_eq!(outcome, ferrum_edge::proxy::ConfigApplyOutcome::Applied);

    let applied = state.current_config();
    let mut reversed_cp_snapshot = base_config;
    reversed_cp_snapshot.consumers = vec![consumer_b, consumer_a];

    let comparable = state.canonicalize_snapshot_for_comparison(&reversed_cp_snapshot);
    assert!(
        gateway_config_content_matches(applied.as_ref(), &comparable),
        "equivalent CP snapshot with different consumer ordering must match applied DP config"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dp_becomes_ready_and_applies_delta_despite_unbindable_stream_port() {
    // Issue #2971 acceptance: a CP snapshot containing a stream proxy whose port
    // never binds on this node must still make the DP ready, must not tear down
    // the healthy ConfigSync stream (bind failures are non-fatal in DP mode),
    // and a subsequent delta must still apply on that same stream.
    let mut cp_config = create_test_config(1);
    let stream_proxy = create_test_tcp_stream_proxy("tcp-unbindable", 19087);
    cp_config.proxies.push(stream_proxy);
    let (addr, update_tx, _server_handle) = start_test_cp_server(cp_config).await;

    let proxy_state = create_test_proxy_state();
    let startup_ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let connection_state = Arc::new(ArcSwap::new(Arc::new(
        DpCpConnectionState::new_disconnected(&cp_url),
    )));

    let ps = proxy_state.clone();
    let ready = startup_ready.clone();
    let cs = connection_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_shutdown_and_startup_ready(
            vec![cp_url],
            test_secret(),
            ps,
            None,
            None,
            None,
            Some(ready),
            "ferrum".to_string(),
            0,
            Some(cs),
            None,
        )
        .await;
    });

    // The DP snapshot path waits up to 10s for stream listeners to start; the
    // unbindable one never will, and that must only produce a warning.
    assert!(
        wait_for_flag(&startup_ready, Duration::from_secs(40)).await,
        "one unbindable stream port must not block DP readiness"
    );
    assert!(
        connection_state.load().connected,
        "the ConfigSync stream must stay connected through a local bind failure"
    );

    // The same stream must still carry deltas.
    let delta = add_proxy_delta(create_test_proxy("after-bind-failure", "/after"));
    let version = delta.poll_timestamp.to_rfc3339();
    let body = serde_json::to_string(&delta).unwrap();
    let _ = update_tx.send(delta_update(body, &version));

    assert!(
        wait_for_proxy_id(&proxy_state, "after-bind-failure", Duration::from_secs(10)).await,
        "a delta after a local stream bind failure must still apply"
    );

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn dp_returns_promptly_on_shutdown_of_a_healthy_idle_stream() {
    // Issue #2972 acceptance: a DP parked on a healthy, idle ConfigSync stream
    // must observe shutdown and return promptly instead of burning the outer
    // five-second background drain in data_plane.rs.
    let (addr, _update_tx, _server_handle) = start_test_cp_server(create_test_config(2)).await;

    let proxy_state = create_test_proxy_state();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let ps = proxy_state.clone();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_shutdown_and_startup_ready(
            vec![cp_url],
            test_secret(),
            ps,
            Some(shutdown_rx),
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            None,
            None,
        )
        .await;
    });

    assert!(
        wait_for_proxy_count(&proxy_state, 2, Duration::from_secs(10)).await,
        "DP should apply the initial snapshot"
    );
    // The stream is now healthy and idle — exactly the state that used to park
    // the DP in `message().await` until the drain timeout expired.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let started = std::time::Instant::now();
    let _ = shutdown_tx.send(true);
    let returned = timeout(Duration::from_secs(3), client_handle).await;
    assert!(
        returned.is_ok(),
        "DP client must return on shutdown of an idle healthy stream"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "shutdown must not consume the outer 5s drain budget, took {:?}",
        started.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cp_initial_subscribe_update_is_a_full_snapshot_not_a_heartbeat() {
    // Heartbeats are always on. The first frame of every Subscribe stream is
    // still the authoritative FULL_SNAPSHOT, never a keepalive frame.
    let (addr, _update_tx, _server_handle) = start_test_cp_server(create_test_config(1)).await;

    let token =
        dp_client::generate_dp_jwt_with_issuer(TEST_JWT_SECRET, "hb-initial", TEST_DEFAULT_ISSUER)
            .unwrap();
    let mut client = connect_client_with_token!(addr, token);
    let request = tonic::Request::new(ferrum_edge::grpc::proto::SubscribeRequest {
        node_id: "hb-initial".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        namespace: "ferrum".to_string(),
        real_ip_header: Some(String::new()),
        backend_egress_policy: None,
    });
    let mut stream = client.subscribe(request).await.unwrap().into_inner();
    let initial = timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("initial update should arrive")
        .expect("stream ok")
        .expect("initial update present");

    assert!(
        !initial.heartbeat,
        "the initial update is a real FULL_SNAPSHOT, never a heartbeat"
    );
    assert_eq!(initial.update_type, 0, "must be FULL_SNAPSHOT");
}

#[tokio::test(flavor = "multi_thread")]
async fn dp_applies_namespace_qualified_removal_delta() {
    // The DELTA body carries every removal key as a `{namespace, id}` object.
    // The DP applies removals in its own subscription namespace end to end.
    let mut cp_config = create_test_config(2);
    let upstream = create_test_upstream("upstream-removed", &[("backend", 8080)]);
    cp_config.upstreams.push(upstream);
    let (addr, update_tx, _server_handle) = start_test_cp_server(cp_config).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::connect_and_subscribe(
            &cp_url,
            &test_secret(),
            "qualified-delta-node",
            &ps,
            None,
            "ferrum",
        )
        .await
    });

    assert!(
        wait_for_proxy_count(&proxy_state, 2, Duration::from_secs(10)).await,
        "DP should apply the initial snapshot"
    );

    // Envelope version must match the body's poll_timestamp instant
    // (production CP contract).
    let poll_timestamp = UtcTimestamp::now();
    let version = poll_timestamp.to_rfc3339();
    let qualified_body = serde_json::json!({
        "added_or_modified_proxies": [],
        "removed_proxy_ids": [{"namespace": "ferrum", "id": "proxy-1"}],
        "added_or_modified_consumers": [],
        "removed_consumer_ids": [],
        "added_or_modified_plugin_configs": [],
        "removed_plugin_config_ids": [],
        "added_or_modified_upstreams": [],
        "removed_upstream_ids": [{"namespace": "ferrum", "id": "upstream-removed"}],
        "sequence_cursor": 1,
        "poll_timestamp": version,
    });
    let body = serde_json::to_string(&qualified_body).unwrap();
    let _ = update_tx.send(delta_update(body, &version));

    assert!(
        wait_for_proxy_count_without_upstreams(&proxy_state, 1, Duration::from_secs(10)).await,
        "a namespace-qualified removal delta must apply in the subscription namespace"
    );
    assert_eq!(proxy_state.config.load().proxies[0].id, "proxy-0");

    client_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn delta_broadcast_body_carries_namespace_qualified_removal_keys() {
    // The DELTA body the CP puts on the wire carries every removal key as a
    // `{namespace, id}` object and emits no additive `removed_*_keys` arrays.
    let delta = IncrementalResult {
        added_or_modified_proxies: vec![create_test_proxy("proxy-new", "/new")],
        removed_proxy_ids: vec![NamespacedResourceId::new("ferrum", "proxy-gone")],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![NamespacedResourceId::new("ferrum", "consumer-gone")],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![NamespacedResourceId::new("ferrum", "plugin-gone")],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![NamespacedResourceId::new("ferrum", "upstream-gone")],
        sequence_cursor: 3,
        poll_timestamp: UtcTimestamp::now(),
    };
    let (_addr, update_tx, _server_handle) = start_test_cp_server(create_test_config(1)).await;
    let mut receiver = update_tx.subscribe();
    let version = delta.poll_timestamp.to_rfc3339();
    CpGrpcServer::broadcast_delta(&update_tx, &delta, &version);
    let broadcast = timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("delta should broadcast")
        .expect("broadcast payload");

    let body: serde_json::Value = serde_json::from_str(&broadcast.config_json).unwrap();
    for (field, id) in [
        ("removed_proxy_ids", "proxy-gone"),
        ("removed_consumer_ids", "consumer-gone"),
        ("removed_plugin_config_ids", "plugin-gone"),
        ("removed_upstream_ids", "upstream-gone"),
    ] {
        let expected = serde_json::json!([{"namespace": "ferrum", "id": id}]);
        assert_eq!(body[field], expected, "{field}");
    }
    for retired in [
        "removed_proxy_keys",
        "removed_plugin_config_keys",
        "removed_upstream_keys",
    ] {
        assert!(body.get(retired).is_none(), "{retired} is retired");
    }
    assert!(
        !broadcast.heartbeat,
        "a resource delta must never be flagged as a heartbeat"
    );
}

// ── Shared native CP gRPC admission (issue #4432) ─────────────────────────

#[derive(Clone, Copy)]
enum NativeAdmissionSurface {
    ConfigSync,
    MeshSubscribe,
}

struct NativeAdmissionHarness {
    addr: SocketAddr,
    admission: ferrum_edge::grpc::admission::CpGrpcAdmissionController,
    config_tx: tokio::sync::broadcast::Sender<ferrum_edge::grpc::proto::ConfigUpdate>,
    mesh_tx: tokio::sync::broadcast::Sender<ferrum_edge::grpc::mesh_server::MeshConfigBroadcast>,
    dp_registry: Arc<ferrum_edge::grpc::cp_server::DpNodeRegistry>,
    mesh_registry: Arc<ferrum_edge::grpc::mesh_registry::MeshNodeRegistry>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for NativeAdmissionHarness {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn start_native_admission_harness(
    limits: ferrum_edge::grpc::admission::CpGrpcAdmissionLimits,
    max_stream_lifetime: Duration,
) -> NativeAdmissionHarness {
    let config = Arc::new(ArcSwap::new(Arc::new(create_test_mesh_config())));
    let admission = ferrum_edge::grpc::admission::CpGrpcAdmissionController::new(limits);
    let dp_registry = Arc::new(ferrum_edge::grpc::cp_server::DpNodeRegistry::new());
    let mesh_registry = Arc::new(ferrum_edge::grpc::mesh_registry::MeshNodeRegistry::new());
    let cp_server = CpGrpcServer::builder(config.clone(), TEST_JWT_SECRET.to_string())
        .channel_capacity(1)
        .admission(admission.clone())
        .registry(dp_registry.clone())
        .max_stream_lifetime(max_stream_lifetime)
        .build();
    let config_tx = cp_server.broadcasts().sender_for("ferrum");
    let (mesh_server, mesh_tx) = MeshGrpcServer::builder(config, TEST_JWT_SECRET.to_string())
        .channel_capacity(1)
        .admission(admission.clone())
        .registry(mesh_registry.clone())
        .max_stream_lifetime(max_stream_lifetime)
        .build();
    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let handle = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(cp_server.into_service())
            .add_service(mesh_server.into_service())
            .serve_with_incoming(incoming)
            .await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    NativeAdmissionHarness {
        addr,
        admission,
        config_tx,
        mesh_tx,
        dp_registry,
        mesh_registry,
        handle,
    }
}

async fn request_native_admission(
    surface: NativeAdmissionSurface,
    addr: SocketAddr,
    subject: &str,
) -> Result<(), tonic::Status> {
    match surface {
        NativeAdmissionSurface::ConfigSync => {
            let token = dp_client::generate_dp_jwt_with_issuer(
                TEST_JWT_SECRET,
                subject,
                TEST_DEFAULT_ISSUER,
            )
            .unwrap();
            let mut client = connect_client_with_token!(addr, token);
            client
                .subscribe(tonic::Request::new(
                    ferrum_edge::grpc::proto::SubscribeRequest {
                        node_id: subject.to_string(),
                        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
                        config_sync_build: config_sync_build_identity().to_string(),
                        namespace: "ferrum".to_string(),
                        real_ip_header: Some(String::new()),
                        backend_egress_policy: None,
                    },
                ))
                .await
                .map(|_| ())
        }
        NativeAdmissionSurface::MeshSubscribe => {
            let token = generate_local_mesh_jwt(subject);
            let mut client = connect_mesh_client_with_token!(addr, token);
            client
                .mesh_subscribe(tonic::Request::new(
                    ferrum_edge::grpc::proto::MeshSubscribeRequest {
                        node_id: subject.to_string(),
                        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
                        namespace: "ferrum".to_string(),
                        workload_spiffe_id: String::new(),
                        labels: HashMap::new(),
                        waypoint_name: String::new(),
                        ambient_udp_source_scoping: false,
                        remote_discovery: false,
                        node_waypoint_capture_scoping: false,
                        sidecar_http_routes: false,
                        service_waypoint_http_routes: false,
                        service_waypoint_l7_termination: false,
                        egress_admitted_workload_import: false,
                    },
                ))
                .await
                .map(|_| ())
        }
    }
}

async fn open_configsync_stream(
    addr: SocketAddr,
    subject: &str,
) -> tonic::Streaming<ferrum_edge::grpc::proto::ConfigUpdate> {
    let token =
        dp_client::generate_dp_jwt_with_issuer(TEST_JWT_SECRET, subject, TEST_DEFAULT_ISSUER)
            .unwrap();
    open_configsync_stream_with_token(addr, subject, &token).await
}

/// `open_configsync_stream` with a caller-supplied bearer token, so a test can
/// admit a stream on something other than the ordinary long-lived DP token.
async fn open_configsync_stream_with_token(
    addr: SocketAddr,
    subject: &str,
    token: &str,
) -> tonic::Streaming<ferrum_edge::grpc::proto::ConfigUpdate> {
    let channel =
        tonic::transport::Channel::from_shared(format!("http://127.0.0.1:{}", addr.port()))
            .unwrap()
            .connect()
            .await
            .unwrap();
    let mut client = ferrum_edge::grpc::proto::config_sync_client::ConfigSyncClient::new(channel);
    let mut request = tonic::Request::new(ferrum_edge::grpc::proto::SubscribeRequest {
        node_id: subject.to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        namespace: "ferrum".to_string(),
        real_ip_header: Some(String::new()),
        backend_egress_policy: None,
    });
    request.metadata_mut().insert(
        "authorization",
        tonic::metadata::MetadataValue::try_from(format!("Bearer {token}")).unwrap(),
    );
    client.subscribe(request).await.unwrap().into_inner()
}

async fn open_mesh_subscribe_stream(
    addr: SocketAddr,
    subject: &str,
) -> tonic::Streaming<ferrum_edge::grpc::proto::MeshConfigUpdate> {
    let token = generate_local_mesh_jwt(subject);
    open_mesh_subscribe_stream_with_token(addr, subject, &token).await
}

/// `open_mesh_subscribe_stream` with a caller-supplied bearer token.
async fn open_mesh_subscribe_stream_with_token(
    addr: SocketAddr,
    subject: &str,
    token: &str,
) -> tonic::Streaming<ferrum_edge::grpc::proto::MeshConfigUpdate> {
    let channel =
        tonic::transport::Channel::from_shared(format!("http://127.0.0.1:{}", addr.port()))
            .unwrap()
            .connect()
            .await
            .unwrap();
    let mut client =
        ferrum_edge::grpc::proto::mesh_config_sync_client::MeshConfigSyncClient::new(channel);
    let mut request = tonic::Request::new(ferrum_edge::grpc::proto::MeshSubscribeRequest {
        node_id: subject.to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        namespace: "ferrum".to_string(),
        workload_spiffe_id: String::new(),
        labels: HashMap::new(),
        waypoint_name: String::new(),
        ambient_udp_source_scoping: false,
        remote_discovery: false,
        node_waypoint_capture_scoping: false,
        sidecar_http_routes: false,
        service_waypoint_http_routes: false,
        service_waypoint_l7_termination: false,
        egress_admitted_workload_import: false,
    });
    request.metadata_mut().insert(
        "authorization",
        tonic::metadata::MetadataValue::try_from(format!("Bearer {token}")).unwrap(),
    );
    client.mesh_subscribe(request).await.unwrap().into_inner()
}

fn native_limits_for(
    rejection: ferrum_edge::grpc::admission::CpGrpcAdmissionRejection,
) -> ferrum_edge::grpc::admission::CpGrpcAdmissionLimits {
    use ferrum_edge::grpc::admission::CpGrpcAdmissionRejection as Rejection;

    let mut limits = ferrum_edge::grpc::admission::CpGrpcAdmissionLimits {
        max_total_streams: 64,
        max_streams_per_namespace: 64,
        max_streams_per_principal: 64,
        max_streams_per_node: 64,
        max_active_nodes: 64,
        max_node_id_bytes: 253,
        first_request_timeout: Duration::from_secs(30),
    };
    match rejection {
        Rejection::TotalStreams => limits.max_total_streams = 1,
        Rejection::NamespaceStreams => limits.max_streams_per_namespace = 1,
        Rejection::PrincipalStreams => limits.max_streams_per_principal = 1,
        Rejection::NodeStreams => limits.max_streams_per_node = 1,
        Rejection::NodeCardinality => limits.max_active_nodes = 1,
        other => panic!("unsupported native boundary reason: {other:?}"),
    }
    limits
}

fn native_prefill(
    admission: &ferrum_edge::grpc::admission::CpGrpcAdmissionController,
    rejection: ferrum_edge::grpc::admission::CpGrpcAdmissionRejection,
) -> ferrum_edge::grpc::admission::CpGrpcStreamPermit {
    use ferrum_edge::grpc::admission::CpGrpcAdmissionRejection as Rejection;

    match rejection {
        Rejection::TotalStreams => admission
            .reserve_native_stream("other", "other", "other")
            .unwrap(),
        Rejection::NamespaceStreams => admission
            .reserve_native_stream("ferrum", "other", "other")
            .unwrap(),
        // The per-principal budget is keyed by (namespace, subject), so the
        // prefill must hold the same subject in the caller's namespace.
        Rejection::PrincipalStreams => admission
            .reserve_native_stream("ferrum", "native-node", "other")
            .unwrap(),
        Rejection::NodeStreams => admission
            .reserve_native_stream("ferrum", "native-node", "native-node")
            .unwrap(),
        Rejection::NodeCardinality => admission
            .reserve_native_stream("other", "other", "other")
            .unwrap(),
        other => panic!("unsupported native boundary reason: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn native_rpcs_enforce_every_layer_before_snapshot_or_stream_allocation() {
    use ferrum_edge::grpc::admission::CpGrpcAdmissionRejection as Rejection;

    for surface in [
        NativeAdmissionSurface::ConfigSync,
        NativeAdmissionSurface::MeshSubscribe,
    ] {
        for rejection in [
            Rejection::TotalStreams,
            Rejection::NamespaceStreams,
            Rejection::PrincipalStreams,
            Rejection::NodeStreams,
            Rejection::NodeCardinality,
        ] {
            let harness = start_native_admission_harness(
                native_limits_for(rejection),
                Duration::from_secs(30),
            )
            .await;
            let held = native_prefill(&harness.admission, rejection);
            let status = request_native_admission(surface, harness.addr, "native-node")
                .await
                .expect_err("the saturated native admission layer must reject");
            assert_eq!(status.code(), tonic::Code::ResourceExhausted);
            assert!(
                status.message().contains("FERRUM_XDS_"),
                "the enforcing shared budget should remain diagnosable: {status}"
            );
            assert_eq!(harness.admission.active_streams(), 1);
            assert_eq!(harness.config_tx.receiver_count(), 0);
            assert_eq!(harness.mesh_tx.receiver_count(), 0);
            assert!(harness.dp_registry.is_empty());
            assert!(harness.mesh_registry.is_empty());
            if rejection == Rejection::PrincipalStreams {
                // The same subject in another namespace is a different
                // principal and must not draw on the saturated budget.
                let other_namespace = harness
                    .admission
                    .reserve_native_stream("other", "native-node", "other")
                    .expect("a subject's principal budget must be scoped to its namespace");
                drop(other_namespace);
                wait_for_shared_active_streams(&harness.admission, 1).await;
            }
            drop(held);
            wait_for_shared_active_streams(&harness.admission, 0).await;
        }
    }
}

async fn wait_for_shared_active_streams(
    admission: &ferrum_edge::grpc::admission::CpGrpcAdmissionController,
    expected: usize,
) {
    timeout(Duration::from_secs(5), async {
        loop {
            if admission.active_streams() == expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("shared stream admission occupancy did not settle");
}

#[tokio::test(flavor = "multi_thread")]
async fn rejected_native_stream_flood_keeps_all_shared_state_bounded() {
    let harness = start_native_admission_harness(
        native_limits_for(ferrum_edge::grpc::admission::CpGrpcAdmissionRejection::TotalStreams),
        Duration::from_secs(30),
    )
    .await;
    let held = harness
        .admission
        .reserve_native_stream("ferrum", "holder", "holder")
        .unwrap();

    for index in 0..64usize {
        let surface = if index % 2 == 0 {
            NativeAdmissionSurface::ConfigSync
        } else {
            NativeAdmissionSurface::MeshSubscribe
        };
        let subject = format!("attempt-{index}");
        let status = request_native_admission(surface, harness.addr, &subject)
            .await
            .expect_err("the total budget must reject every excess attempt");
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
    }

    assert_eq!(harness.admission.active_streams(), 1);
    assert_eq!(harness.admission.active_nodes(), 1);
    assert_eq!(harness.admission.tracked_namespaces(), 1);
    assert_eq!(harness.admission.tracked_principals(), 1);
    assert_eq!(harness.config_tx.receiver_count(), 0);
    assert_eq!(harness.mesh_tx.receiver_count(), 0);
    assert!(harness.dp_registry.is_empty());
    assert!(harness.mesh_registry.is_empty());
    drop(held);
    wait_for_shared_active_streams(&harness.admission, 0).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn native_stream_permits_release_on_normal_close_and_transport_reset() {
    let harness = start_native_admission_harness(
        ferrum_edge::grpc::admission::CpGrpcAdmissionLimits::default(),
        Duration::from_secs(30),
    )
    .await;

    let mut config_stream = open_configsync_stream(harness.addr, "config-normal").await;
    assert!(config_stream.message().await.unwrap().is_some());
    assert_eq!(harness.admission.active_streams(), 1);
    drop(config_stream);
    wait_for_shared_active_streams(&harness.admission, 0).await;

    let mut mesh_stream = open_mesh_subscribe_stream(harness.addr, "mesh-normal").await;
    assert!(mesh_stream.message().await.unwrap().is_some());
    assert_eq!(harness.admission.active_streams(), 1);
    drop(mesh_stream);
    wait_for_shared_active_streams(&harness.admission, 0).await;

    // A second round on fresh HTTP/2 transports exercises the peer-reset path
    // after an established response, not only an unpolled response drop.
    let mut config_reset = open_configsync_stream(harness.addr, "config-reset").await;
    assert!(config_reset.message().await.unwrap().is_some());
    drop(config_reset);
    wait_for_shared_active_streams(&harness.admission, 0).await;

    let mut mesh_reset = open_mesh_subscribe_stream(harness.addr, "mesh-reset").await;
    assert!(mesh_reset.message().await.unwrap().is_some());
    drop(mesh_reset);
    wait_for_shared_active_streams(&harness.admission, 0).await;
    assert_eq!(harness.admission.active_nodes(), 0);
    assert_eq!(harness.admission.tracked_namespaces(), 0);
    assert_eq!(harness.admission.tracked_principals(), 0);
}

/// The server maximum stream lifetime used by the terminal-release test.
///
/// Only one of the two authorization terminals can be made short here. The
/// authorization lease deadline is derived from the bearer token's `exp`
/// (`DP_JWT_TTL_SECONDS`, 3540s) plus the mandatory 60s verification leeway, so
/// a stream minted by the *ordinary* DP/mesh token helpers cannot reach
/// `StreamAuthEndReason::Expired` inside a test. The bound this test measures
/// is therefore the server maximum lifetime, and the lease sits roughly an hour
/// above it — the wide separation issue #4490 asked for, in the only direction
/// the two bounds can actually be separated.
///
/// The opposite direction has its own test:
/// `native_stream_permits_release_on_authorization_lease_expiry` (issue #4500)
/// mints a near-expiry token with [`generate_near_expiry_jwt`] instead of
/// shortening a server bound, which puts the lease ~15s out and the server
/// maximum lifetime far above it.
///
/// The flake in #4490 was consequently not lease-versus-lifetime but
/// terminal-versus-establishment: at 150ms the bound could elapse before the
/// initial snapshot reached the client under `cargo llvm-cov`, so the *first*
/// `message()` returned the terminal `Status` and its `unwrap()` panicked. Three
/// seconds keeps the test fast while leaving a twenty-fold margin over the
/// establishment cost that lost that race.
const NATIVE_STREAM_MAX_LIFETIME: Duration = Duration::from_secs(3);

/// The `UNAUTHENTICATED` message produced by `StreamAuthEndReason::Expired`.
const AUTHORIZATION_LEASE_TERMINAL: &str = "Stream authorization expired";

/// The `UNAUTHENTICATED` message produced by
/// `StreamAuthEndReason::ServerMaxLifetime`.
const SERVER_MAX_LIFETIME_TERMINAL: &str = "Authenticated stream reached server maximum lifetime";

/// Unwrap a native stream's initial snapshot, naming the bound that fired when
/// a terminal `Status` beat establishment instead (issue #4490).
fn expect_initial_snapshot<T>(
    surface: &str,
    message: Result<Option<T>, tonic::Status>,
) -> Option<T> {
    match message {
        Ok(message) => message,
        Err(status) => panic!(
            "{surface} should deliver its initial snapshot before any stream bound fires; \
             the stream instead terminated with {:?}: {} ({})",
            status.code(),
            status.message(),
            name_stream_terminal(&status),
        ),
    }
}

/// Assert a native stream ended on the specific bound under test. Both
/// authorization terminals are `UNAUTHENTICATED`, so a code-only assertion
/// cannot tell them apart and a bound race reads as a pass.
fn assert_stream_terminal(surface: &str, status: &tonic::Status, expected: &str) {
    assert_eq!(
        status.code(),
        tonic::Code::Unauthenticated,
        "{surface} should end UNAUTHENTICATED on {expected:?}, got {:?}: {}",
        status.code(),
        status.message()
    );
    assert_eq!(
        status.message(),
        expected,
        "{surface} ended on the wrong bound: expected {expected:?}, got {} ({})",
        status.message(),
        name_stream_terminal(status)
    );
}

/// Human-readable name for whichever authorization bound produced `status`.
fn name_stream_terminal(status: &tonic::Status) -> &'static str {
    match status.message() {
        AUTHORIZATION_LEASE_TERMINAL => "the token-derived authorization lease",
        SERVER_MAX_LIFETIME_TERMINAL => "the server maximum stream lifetime",
        _ => "an unrelated terminal",
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn native_stream_permits_release_on_server_max_lifetime() {
    let harness = start_native_admission_harness(
        ferrum_edge::grpc::admission::CpGrpcAdmissionLimits::default(),
        NATIVE_STREAM_MAX_LIFETIME,
    )
    .await;

    let mut config_stream = open_configsync_stream(harness.addr, "config-expiry").await;
    assert!(expect_initial_snapshot("ConfigSync", config_stream.message().await).is_some());
    let config_status = timeout(
        NATIVE_STREAM_MAX_LIFETIME + Duration::from_secs(20),
        config_stream.message(),
    )
    .await
    .expect("ConfigSync should reach the server maximum stream lifetime")
    .expect_err("the ConfigSync lifetime bound should be terminal");
    assert_stream_terminal("ConfigSync", &config_status, SERVER_MAX_LIFETIME_TERMINAL);
    drop(config_stream);
    wait_for_shared_active_streams(&harness.admission, 0).await;

    let mut mesh_stream = open_mesh_subscribe_stream(harness.addr, "mesh-expiry").await;
    assert!(expect_initial_snapshot("MeshSubscribe", mesh_stream.message().await).is_some());
    let mesh_status = timeout(
        NATIVE_STREAM_MAX_LIFETIME + Duration::from_secs(20),
        mesh_stream.message(),
    )
    .await
    .expect("MeshSubscribe should reach the server maximum stream lifetime")
    .expect_err("the MeshSubscribe lifetime bound should be terminal");
    assert_stream_terminal("MeshSubscribe", &mesh_status, SERVER_MAX_LIFETIME_TERMINAL);
    drop(mesh_stream);
    wait_for_shared_active_streams(&harness.admission, 0).await;
    assert_eq!(harness.admission.active_nodes(), 0);
}

/// The other authorization terminal: the token-derived lease
/// (`StreamAuthEndReason::Expired`), which #4474 named a test after and #4490 /
/// #4499 proved that test never reached. Issue #4500 is this coverage.
///
/// The lease cannot be shortened by shortening a server bound — it is derived
/// from the token. So both streams are admitted on near-expiry tokens
/// ([`generate_near_expiry_jwt`], `exp = now - EXPIRED_TOKEN_OFFSET_SECONDS`):
/// verification's mandatory 60s leeway still admits them for
/// `60 - 45 = 15s`, and their lease fires ~15s after the mint. The server
/// maximum lifetime is set to 120s so it sits far above the lease and the two
/// bounds are separated in the direction under test — the inverse of
/// `native_stream_permits_release_on_server_max_lifetime`.
///
/// Both streams are opened before either terminal is awaited, so the two ~15s
/// waits overlap and the test costs ~15s of wall clock rather than ~30s.
///
/// Nothing else can fire first: the ConfigSync and MeshSubscribe application
/// heartbeats are both 60s, and `CpGrpcAdmissionLimits::first_request_timeout`
/// (30s by default) applies only to the xDS bidirectional loops, not to these
/// server-streaming surfaces.
#[tokio::test(flavor = "multi_thread")]
async fn native_stream_permits_release_on_authorization_lease_expiry() {
    let harness = start_native_admission_harness(
        ferrum_edge::grpc::admission::CpGrpcAdmissionLimits::default(),
        Duration::from_secs(120),
    )
    .await;

    // Generous relative to the ~15s lease so a loaded CI runner cannot turn a
    // slow terminal into a hang that reads as an unrelated failure.
    let terminal_timeout =
        Duration::from_secs(EXPIRED_TOKEN_OFFSET_SECONDS as u64) + Duration::from_secs(30);

    let config_token = generate_near_expiry_jwt("config-lease-expiry", None);
    let mut config_stream =
        open_configsync_stream_with_token(harness.addr, "config-lease-expiry", &config_token).await;
    assert!(expect_initial_snapshot("ConfigSync", config_stream.message().await).is_some());

    let mesh_token =
        generate_near_expiry_jwt("mesh-lease-expiry", Some(MESH_LOCAL_SUBSCRIBE_AUDIENCE));
    let mut mesh_stream =
        open_mesh_subscribe_stream_with_token(harness.addr, "mesh-lease-expiry", &mesh_token).await;
    assert!(expect_initial_snapshot("MeshSubscribe", mesh_stream.message().await).is_some());

    let config_status = timeout(terminal_timeout, config_stream.message())
        .await
        .expect("ConfigSync should reach the token-derived authorization lease")
        .expect_err("the ConfigSync authorization lease should be terminal");
    assert_stream_terminal("ConfigSync", &config_status, AUTHORIZATION_LEASE_TERMINAL);
    drop(config_stream);

    let mesh_status = timeout(terminal_timeout, mesh_stream.message())
        .await
        .expect("MeshSubscribe should reach the token-derived authorization lease")
        .expect_err("the MeshSubscribe authorization lease should be terminal");
    assert_stream_terminal("MeshSubscribe", &mesh_status, AUTHORIZATION_LEASE_TERMINAL);
    drop(mesh_stream);

    wait_for_shared_active_streams(&harness.admission, 0).await;
    assert_eq!(harness.admission.active_nodes(), 0);
    assert_eq!(harness.admission.tracked_principals(), 0);
}

struct SeverableNativeAdmissionServer {
    addr: SocketAddr,
    admission: ferrum_edge::grpc::admission::CpGrpcAdmissionController,
    runtime: Option<tokio::runtime::Runtime>,
}

impl SeverableNativeAdmissionServer {
    fn sever(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

impl Drop for SeverableNativeAdmissionServer {
    fn drop(&mut self) {
        self.sever();
    }
}

async fn start_severable_native_admission_server() -> SeverableNativeAdmissionServer {
    let config = Arc::new(ArcSwap::new(Arc::new(create_test_mesh_config())));
    let admission = ferrum_edge::grpc::admission::CpGrpcAdmissionController::new(
        ferrum_edge::grpc::admission::CpGrpcAdmissionLimits::default(),
    );
    let cp_server = CpGrpcServer::builder(config.clone(), TEST_JWT_SECRET.to_string())
        .admission(admission.clone())
        .build();
    let (mesh_server, _) = MeshGrpcServer::builder(config, TEST_JWT_SECRET.to_string())
        .admission(admission.clone())
        .build();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (addr_tx, addr_rx) = tokio::sync::oneshot::channel();
    runtime.spawn(async move {
        let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        if addr_tx.send(addr).is_err() {
            return;
        }
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let _ = Server::builder()
            .add_service(cp_server.into_service())
            .add_service(mesh_server.into_service())
            .serve_with_incoming(incoming)
            .await;
    });
    let addr = addr_rx.await.unwrap();
    SeverableNativeAdmissionServer {
        addr,
        admission,
        runtime: Some(runtime),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn native_stream_permits_release_when_the_server_runtime_shuts_down() {
    let mut server = start_severable_native_admission_server().await;
    let mut config_stream = open_configsync_stream(server.addr, "config-shutdown").await;
    let mut mesh_stream = open_mesh_subscribe_stream(server.addr, "mesh-shutdown").await;
    assert!(config_stream.message().await.unwrap().is_some());
    assert!(mesh_stream.message().await.unwrap().is_some());
    assert_eq!(server.admission.active_streams(), 2);
    assert_eq!(server.admission.active_nodes(), 2);

    server.sever();
    wait_for_shared_active_streams(&server.admission, 0).await;
    assert_eq!(server.admission.active_nodes(), 0);
    assert_eq!(server.admission.tracked_namespaces(), 0);
    assert_eq!(server.admission.tracked_principals(), 0);
    drop(config_stream);
    drop(mesh_stream);
}

#[tokio::test(flavor = "multi_thread")]
async fn native_stream_permits_survive_lag_recovery_then_release_on_close() {
    // Successful lag recovery must keep the RAII permit (the stream is still
    // live). Dropping the client afterwards must return occupancy to baseline.
    let harness = start_native_admission_harness(
        ferrum_edge::grpc::admission::CpGrpcAdmissionLimits::default(),
        Duration::from_secs(30),
    )
    .await;
    let snapshot = Arc::new(create_test_mesh_config());

    let mut config_stream = open_configsync_stream(harness.addr, "config-lag").await;
    assert!(config_stream.message().await.unwrap().is_some());
    assert_eq!(harness.admission.active_streams(), 1);
    for _ in 0..8 {
        CpGrpcServer::broadcast_update(&harness.config_tx, snapshot.as_ref());
    }
    let _ = timeout(Duration::from_secs(5), config_stream.message()).await;
    assert_eq!(harness.admission.active_streams(), 1);
    drop(config_stream);
    wait_for_shared_active_streams(&harness.admission, 0).await;

    let mut mesh_stream = open_mesh_subscribe_stream(harness.addr, "mesh-lag").await;
    assert!(mesh_stream.message().await.unwrap().is_some());
    assert_eq!(harness.admission.active_streams(), 1);
    for _ in 0..8 {
        let _ = harness
            .mesh_tx
            .send(ferrum_edge::grpc::mesh_server::MeshConfigBroadcast::Full(
                Arc::clone(&snapshot),
            ));
    }
    let _ = timeout(Duration::from_secs(5), mesh_stream.message()).await;
    assert_eq!(harness.admission.active_streams(), 1);
    drop(mesh_stream);
    wait_for_shared_active_streams(&harness.admission, 0).await;
    assert_eq!(harness.admission.active_nodes(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn native_configsync_rejects_unsafe_node_id_before_allocation() {
    let harness = start_native_admission_harness(
        ferrum_edge::grpc::admission::CpGrpcAdmissionLimits::default(),
        Duration::from_secs(30),
    )
    .await;
    let token =
        dp_client::generate_dp_jwt_with_issuer(TEST_JWT_SECRET, "dp", TEST_DEFAULT_ISSUER).unwrap();
    let mut client = connect_client_with_token!(harness.addr, token);
    let status = client
        .subscribe(tonic::Request::new(
            ferrum_edge::grpc::proto::SubscribeRequest {
                node_id: "node\ninjected".to_string(),
                ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
                config_sync_build: config_sync_build_identity().to_string(),
                namespace: "ferrum".to_string(),
                real_ip_header: Some(String::new()),
                backend_egress_policy: None,
            },
        ))
        .await
        .expect_err("unsafe node_id must fail closed before a stream exists");
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    assert!(
        !status.message().contains("injected"),
        "a rejection must never echo the client-supplied node_id: {status}"
    );
    assert_eq!(harness.admission.active_streams(), 0);
    assert_eq!(harness.config_tx.receiver_count(), 0);
    assert!(harness.dp_registry.is_empty());
}

// ── xDS ADS aggregate admission (issue #3741) ──────────────────────────────
//
// The per-node ceiling alone bounded nothing in aggregate: `Node.id` is chosen
// by the client, so cycling unique ids reset the allowance while each admitted
// stream still cost a task, a response channel, a filtered config snapshot, a
// broadcast receiver, and node-scoped state. These tests drive the real ADS
// service over the wire and assert that the aggregate budgets hold, that both
// ADS methods draw from ONE budget, and that every termination path returns the
// controller to baseline.

/// Start an ADS server with explicit admission budgets. Returns the listen URL
/// and the shared controller so occupancy can be observed from the test.
async fn start_test_xds_server_with_limits(
    limits: ferrum_edge::xds::XdsAdmissionLimits,
) -> (
    String,
    ferrum_edge::xds::XdsAdmissionController,
    tokio::task::JoinHandle<()>,
) {
    let config_arc = Arc::new(ArcSwap::new(Arc::new(create_test_mesh_config())));
    let cp_server = CpGrpcServer::builder(config_arc.clone(), TEST_JWT_SECRET.to_string()).build();
    let update_tx = cp_server.broadcasts().sender_for("ferrum");
    let xds_server = XdsAdsServer::new(
        config_arc,
        update_tx,
        TEST_JWT_SECRET.to_string(),
        ferrum_edge::grpc::cp_server::DEFAULT_CP_DP_JWT_ISSUER.to_string(),
        "ferrum".to_string(),
        32,
    )
    .with_admission_limits(limits);
    let admission = xds_server.admission();

    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let handle = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(xds_server.into_service())
            .serve_with_incoming(incoming)
            .await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    (
        format!("http://127.0.0.1:{}", addr.port()),
        admission,
        handle,
    )
}

fn ads_lds_request(node_id: &str) -> ferrum_edge::xds::proto::DiscoveryRequest {
    ferrum_edge::xds::proto::DiscoveryRequest {
        version_info: String::new(),
        node: Some(ferrum_edge::xds::proto::Node {
            id: node_id.to_string(),
            cluster: String::new(),
            metadata: Vec::new(),
        }),
        resource_names: vec!["*".to_string()],
        type_url: LDS_TYPE_URL.to_string(),
        response_nonce: String::new(),
        error_detail: None,
    }
}

fn ads_delta_lds_request(node_id: &str) -> ferrum_edge::xds::proto::DeltaDiscoveryRequest {
    ferrum_edge::xds::proto::DeltaDiscoveryRequest {
        node: Some(ferrum_edge::xds::proto::Node {
            id: node_id.to_string(),
            cluster: String::new(),
            metadata: Vec::new(),
        }),
        type_url: LDS_TYPE_URL.to_string(),
        resource_names_subscribe: vec!["*".to_string()],
        resource_names_unsubscribe: Vec::new(),
        initial_resource_versions: HashMap::new(),
        response_nonce: String::new(),
        error_detail: None,
    }
}

fn bearer_for(subject: &str) -> tonic::metadata::MetadataValue<tonic::metadata::Ascii> {
    let token = dp_client::generate_dp_jwt(TEST_JWT_SECRET, subject).unwrap();
    tonic::metadata::MetadataValue::try_from(format!("Bearer {token}")).unwrap()
}

async fn ads_client(
    url: &str,
) -> ferrum_edge::xds::proto::aggregated_discovery_service_client::AggregatedDiscoveryServiceClient<
    tonic::transport::Channel,
> {
    let channel = tonic::transport::Channel::from_shared(url.to_string())
        .unwrap()
        .connect()
        .await
        .unwrap();
    ferrum_edge::xds::proto::aggregated_discovery_service_client::AggregatedDiscoveryServiceClient::new(
        channel,
    )
}

/// Open one SotW ADS stream, drive it to its first response, and keep the
/// request sender alive so the stream stays established.
async fn open_established_sotw_stream(
    url: &str,
    subject: &str,
    node_id: &str,
) -> (
    tokio::sync::mpsc::Sender<ferrum_edge::xds::proto::DiscoveryRequest>,
    tonic::Streaming<ferrum_edge::xds::proto::DiscoveryResponse>,
) {
    let mut client = ads_client(url).await;
    let (req_tx, req_rx) = tokio::sync::mpsc::channel(4);
    req_tx.send(ads_lds_request(node_id)).await.unwrap();
    let mut request = tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(req_rx));
    request
        .metadata_mut()
        .insert("authorization", bearer_for(subject));
    let mut stream = client
        .stream_aggregated_resources(request)
        .await
        .expect("stream admitted")
        .into_inner();
    let first = timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("first response arrives")
        .expect("no transport error")
        .expect("a response is produced");
    assert_eq!(first.type_url, LDS_TYPE_URL);
    (req_tx, stream)
}

/// Open one Delta ADS stream, drive it to its first response, and keep the
/// request sender alive so the stream stays established.
async fn open_established_delta_stream(
    url: &str,
    subject: &str,
    node_id: &str,
) -> (
    tokio::sync::mpsc::Sender<ferrum_edge::xds::proto::DeltaDiscoveryRequest>,
    tonic::Streaming<ferrum_edge::xds::proto::DeltaDiscoveryResponse>,
) {
    let mut client = ads_client(url).await;
    let (req_tx, req_rx) = tokio::sync::mpsc::channel(4);
    req_tx.send(ads_delta_lds_request(node_id)).await.unwrap();
    let mut request = tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(req_rx));
    request
        .metadata_mut()
        .insert("authorization", bearer_for(subject));
    let mut stream = client
        .delta_aggregated_resources(request)
        .await
        .expect("stream admitted")
        .into_inner();
    let first = timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("first delta response arrives")
        .expect("no transport error")
        .expect("a delta response is produced");
    assert_eq!(first.type_url, LDS_TYPE_URL);
    (req_tx, stream)
}

async fn wait_for_active_streams(
    admission: &ferrum_edge::xds::XdsAdmissionController,
    expected: usize,
) {
    let settled = timeout(Duration::from_secs(5), async {
        loop {
            if admission.active_streams() == expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        settled.is_ok(),
        "active streams settled at {} instead of {expected}",
        admission.active_streams()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_xds_total_stream_budget_rejects_unique_node_id_flood() {
    // Two total streams, an effectively unlimited per-node ceiling, and a
    // client that never reuses a node id: exactly the bypass in issue #3741.
    let limits = ferrum_edge::xds::XdsAdmissionLimits {
        max_total_streams: 2,
        max_streams_per_namespace: 1_000,
        max_streams_per_principal: 1_000,
        max_streams_per_node: 1_000,
        max_active_nodes: 1_000,
        max_node_id_bytes: 253,
        first_request_timeout: Duration::from_secs(30),
    };
    let (url, admission, _handle) = start_test_xds_server_with_limits(limits).await;

    let (_tx_one, _stream_one) = open_established_sotw_stream(&url, "flooder", "node-1").await;
    let (_tx_two, _stream_two) = open_established_sotw_stream(&url, "flooder", "node-2").await;
    assert_eq!(admission.active_streams(), 2);

    // The third stream is refused by the TOTAL budget at the handler, before a
    // relay task, response channel, or filtered config snapshot is allocated —
    // so the refusal is the RPC's own error, not a stream-borne one.
    let mut client = ads_client(&url).await;
    let (req_tx, req_rx) = tokio::sync::mpsc::channel(4);
    req_tx.send(ads_lds_request("node-3")).await.unwrap();
    let mut request = tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(req_rx));
    request
        .metadata_mut()
        .insert("authorization", bearer_for("flooder"));
    let rejection = client
        .stream_aggregated_resources(request)
        .await
        .expect_err("the total ADS budget must refuse the third stream");
    assert_eq!(rejection.code(), tonic::Code::ResourceExhausted);
    assert!(
        rejection.message().contains("FERRUM_XDS_MAX_TOTAL_STREAMS"),
        "unexpected message: {}",
        rejection.message()
    );
    assert_eq!(
        admission.active_streams(),
        2,
        "a refused stream must not consume aggregate capacity"
    );
    drop(req_tx);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_xds_sotw_and_delta_share_one_aggregate_budget() {
    let limits = ferrum_edge::xds::XdsAdmissionLimits {
        max_total_streams: 1,
        max_streams_per_namespace: 100,
        max_streams_per_principal: 100,
        max_streams_per_node: 100,
        max_active_nodes: 100,
        max_node_id_bytes: 253,
        first_request_timeout: Duration::from_secs(30),
    };
    let (url, admission, _handle) = start_test_xds_server_with_limits(limits).await;

    // One SotW stream consumes the whole process budget...
    let (_tx, _stream) = open_established_sotw_stream(&url, "dp", "node-sotw").await;
    assert_eq!(admission.active_streams(), 1);

    // ...so a Delta stream on a fresh connection and a fresh node id is refused.
    let mut delta_client = ads_client(&url).await;
    let (req_tx, req_rx) = tokio::sync::mpsc::channel(4);
    req_tx
        .send(ads_delta_lds_request("node-delta"))
        .await
        .unwrap();
    let mut request = tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(req_rx));
    request
        .metadata_mut()
        .insert("authorization", bearer_for("dp"));
    let rejection = delta_client
        .delta_aggregated_resources(request)
        .await
        .expect_err("Delta ADS must draw from the same aggregate budget as SotW");
    assert_eq!(rejection.code(), tonic::Code::ResourceExhausted);
    drop(req_tx);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_xds_principal_budget_isolates_credentials() {
    let limits = ferrum_edge::xds::XdsAdmissionLimits {
        max_total_streams: 100,
        max_streams_per_namespace: 100,
        max_streams_per_principal: 1,
        max_streams_per_node: 100,
        max_active_nodes: 100,
        max_node_id_bytes: 253,
        first_request_timeout: Duration::from_secs(30),
    };
    let (url, admission, _handle) = start_test_xds_server_with_limits(limits).await;

    let (_tx, _stream) = open_established_sotw_stream(&url, "credential-a", "node-a").await;

    // The same credential is refused a second stream even under a new node id.
    let mut client = ads_client(&url).await;
    let (req_tx, req_rx) = tokio::sync::mpsc::channel(4);
    req_tx.send(ads_lds_request("node-b")).await.unwrap();
    let mut request = tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(req_rx));
    request
        .metadata_mut()
        .insert("authorization", bearer_for("credential-a"));
    let rejection = client
        .stream_aggregated_resources(request)
        .await
        .expect_err("one credential is bounded regardless of node id");
    assert_eq!(rejection.code(), tonic::Code::ResourceExhausted);
    assert!(
        rejection
            .message()
            .contains("FERRUM_XDS_MAX_STREAMS_PER_PRINCIPAL"),
        "unexpected message: {}",
        rejection.message()
    );
    drop(req_tx);

    // A DIFFERENT credential still gets its own budget.
    let (_tx_b, _stream_b) = open_established_sotw_stream(&url, "credential-b", "node-c").await;
    assert_eq!(admission.active_streams(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_xds_unrelated_principals_do_not_share_one_node_quota() {
    // A per-node ceiling of 1 with two DIFFERENT credentials choosing the SAME
    // Node.id: the state key binds the authenticated principal, so neither can
    // consume the other's quota or alias its mutable state.
    let limits = ferrum_edge::xds::XdsAdmissionLimits {
        max_total_streams: 100,
        max_streams_per_namespace: 100,
        max_streams_per_principal: 100,
        max_streams_per_node: 1,
        max_active_nodes: 100,
        max_node_id_bytes: 253,
        first_request_timeout: Duration::from_secs(30),
    };
    let (url, admission, _handle) = start_test_xds_server_with_limits(limits).await;

    let (_tx_a, _stream_a) = open_established_sotw_stream(&url, "alice", "shared-node").await;
    let (_tx_b, _stream_b) = open_established_sotw_stream(&url, "bob", "shared-node").await;

    assert_eq!(admission.active_streams(), 2);
    assert_eq!(
        admission.active_nodes(),
        2,
        "the same Node.id under two principals is two distinct state keys"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_xds_invalid_node_id_is_rejected_and_releases_capacity() {
    let limits = ferrum_edge::xds::XdsAdmissionLimits {
        max_total_streams: 4,
        max_streams_per_namespace: 100,
        max_streams_per_principal: 100,
        max_streams_per_node: 100,
        max_active_nodes: 100,
        max_node_id_bytes: 16,
        first_request_timeout: Duration::from_secs(30),
    };
    let (url, admission, _handle) = start_test_xds_server_with_limits(limits).await;

    for hostile in [String::new(), "a".repeat(17), "node\ninjected".to_string()] {
        let mut client = ads_client(&url).await;
        let (req_tx, req_rx) = tokio::sync::mpsc::channel(4);
        req_tx.send(ads_lds_request(&hostile)).await.unwrap();
        let mut request = tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(req_rx));
        request
            .metadata_mut()
            .insert("authorization", bearer_for("dp"));
        let mut stream = client
            .stream_aggregated_resources(request)
            .await
            .expect("aggregate capacity is available, so the stream is admitted")
            .into_inner();
        let rejection = timeout(Duration::from_secs(5), stream.message())
            .await
            .expect("the first message is rejected promptly")
            .expect_err("an invalid Node.id must fail the stream");
        assert_eq!(rejection.code(), tonic::Code::InvalidArgument);
        assert!(
            !rejection.message().contains("injected"),
            "a rejection must never echo the client-supplied Node.id: {}",
            rejection.message()
        );
        drop(req_tx);
        drop(stream);
    }

    // An id of EXACTLY the byte ceiling is admitted.
    let (_tx, _stream) = open_established_sotw_stream(&url, "dp", &"n".repeat(16)).await;

    // Every first-message failure released its permit, so the budget is intact.
    wait_for_active_streams(&admission, 1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn test_xds_stream_without_first_request_hits_the_initial_deadline() {
    let limits = ferrum_edge::xds::XdsAdmissionLimits {
        max_total_streams: 2,
        max_streams_per_namespace: 100,
        max_streams_per_principal: 100,
        max_streams_per_node: 100,
        max_active_nodes: 100,
        max_node_id_bytes: 253,
        first_request_timeout: Duration::from_millis(300),
    };
    let (url, admission, _handle) = start_test_xds_server_with_limits(limits).await;

    // Open a stream and never send a request. It must not park the permit.
    let mut client = ads_client(&url).await;
    let (req_tx, req_rx) =
        tokio::sync::mpsc::channel::<ferrum_edge::xds::proto::DiscoveryRequest>(4);
    let mut request = tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(req_rx));
    request
        .metadata_mut()
        .insert("authorization", bearer_for("stalled"));
    let mut stream = client
        .stream_aggregated_resources(request)
        .await
        .expect("stream admitted")
        .into_inner();

    let rejection = timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("the initial-request deadline fires")
        .expect_err("a stalled stream must be closed");
    assert_eq!(rejection.code(), tonic::Code::DeadlineExceeded);
    drop(req_tx);
    drop(stream);

    wait_for_active_streams(&admission, 0).await;
    assert_eq!(admission.active_nodes(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_xds_client_cancellation_releases_stream_and_node_occupancy() {
    // A real client cancellation over tonic/h2 releases BOTH transport halves.
    // That is deliberate, not incidental: tonic's response decoder owns the h2
    // `RecvStream` while the live request encoder owns the same stream's
    // `SendStream`, so dropping only the response `Streaming` sends no
    // RST_STREAM and the server observes no cancellation at all. This test
    // therefore models cancellation the way a client actually performs it —
    // drop the request sender and the response stream together — and asserts
    // that every admitted stream returns aggregate, namespace, principal, and
    // node occupancy to baseline afterwards, on both ADS methods.
    let limits = ferrum_edge::xds::XdsAdmissionLimits {
        max_total_streams: 3,
        max_streams_per_namespace: 100,
        max_streams_per_principal: 100,
        max_streams_per_node: 100,
        max_active_nodes: 100,
        max_node_id_bytes: 253,
        first_request_timeout: Duration::from_secs(30),
    };
    let (url, admission, _handle) = start_test_xds_server_with_limits(limits).await;

    let (req_tx, stream) = open_established_sotw_stream(&url, "cancelling", "node-sotw").await;
    assert_eq!(admission.active_streams(), 1);
    assert_eq!(admission.active_nodes(), 1);

    // Cancel: release both transport halves, which is what puts RST_STREAM on
    // the wire and lets the server observe the client going away.
    drop(req_tx);
    drop(stream);
    wait_for_active_streams(&admission, 0).await;
    assert_eq!(
        admission.active_nodes(),
        0,
        "node occupancy must return to baseline after a client cancellation"
    );
    assert_eq!(admission.tracked_namespaces(), 0);
    assert_eq!(admission.tracked_principals(), 0);

    // Delta ADS shares the same admission accounting and the same release path.
    let (delta_tx, delta_stream) =
        open_established_delta_stream(&url, "cancelling", "node-delta").await;
    assert_eq!(admission.active_streams(), 1);
    assert_eq!(admission.active_nodes(), 1);
    drop(delta_tx);
    drop(delta_stream);
    wait_for_active_streams(&admission, 0).await;
    assert_eq!(admission.active_nodes(), 0);
    assert_eq!(admission.tracked_namespaces(), 0);
    assert_eq!(admission.tracked_principals(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_xds_client_cancellation_rapid_churn_returns_to_baseline() {
    let limits = ferrum_edge::xds::XdsAdmissionLimits {
        max_total_streams: 3,
        max_streams_per_namespace: 100,
        max_streams_per_principal: 100,
        max_streams_per_node: 100,
        max_active_nodes: 100,
        max_node_id_bytes: 253,
        first_request_timeout: Duration::from_secs(30),
    };
    let (url, admission, _handle) = start_test_xds_server_with_limits(limits).await;

    // Rapid connect/cancel under unique node ids. `max_active_nodes` is the
    // scarce resource issue #3741 is about: if a cancelled stream leaked its
    // node registration, unique-id churn would exhaust the node budget even
    // though no stream is active.
    for index in 0..12u32 {
        let (req_tx, stream) =
            open_established_sotw_stream(&url, "churner", &format!("node-{index}")).await;
        // A real cancellation releases both transport halves together.
        drop(req_tx);
        drop(stream);
        wait_for_active_streams(&admission, 0).await;
        assert_eq!(admission.active_nodes(), 0);
    }

    assert_eq!(admission.active_streams(), 0);
    assert_eq!(admission.active_nodes(), 0);
    assert_eq!(admission.tracked_namespaces(), 0);
    assert_eq!(admission.tracked_principals(), 0);

    // The full budget is available again after the churn.
    let mut held = Vec::new();
    for index in 0..3u32 {
        held.push(open_established_sotw_stream(&url, "churner", &format!("fresh-{index}")).await);
    }
    assert_eq!(admission.active_streams(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_xds_omitted_node_on_first_message_counts_node_id_empty_rejection() {
    use ferrum_edge::plugins::mesh::prometheus_helpers::{
        xds_stream_admission_rejection_count, xds_streams_rejected_total,
    };
    use ferrum_edge::xds::XdsAdmissionRejection;

    let limits = ferrum_edge::xds::XdsAdmissionLimits {
        max_total_streams: 4,
        max_streams_per_namespace: 100,
        max_streams_per_principal: 100,
        max_streams_per_node: 100,
        max_active_nodes: 100,
        max_node_id_bytes: 253,
        first_request_timeout: Duration::from_secs(30),
    };
    let (url, admission, _handle) = start_test_xds_server_with_limits(limits).await;

    let reason = XdsAdmissionRejection::NodeIdEmpty.metric_reason();
    let before_reason = xds_stream_admission_rejection_count(reason);
    let before_total = xds_streams_rejected_total();

    // SotW: first message with Node omitted entirely.
    {
        let mut client = ads_client(&url).await;
        let (req_tx, req_rx) = tokio::sync::mpsc::channel(4);
        req_tx
            .send(ferrum_edge::xds::proto::DiscoveryRequest {
                version_info: String::new(),
                node: None,
                resource_names: vec!["*".to_string()],
                type_url: LDS_TYPE_URL.to_string(),
                response_nonce: String::new(),
                error_detail: None,
            })
            .await
            .unwrap();
        let mut request = tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(req_rx));
        request
            .metadata_mut()
            .insert("authorization", bearer_for("omit-sotw"));
        let mut stream = client
            .stream_aggregated_resources(request)
            .await
            .expect("aggregate capacity is available, so the stream is admitted")
            .into_inner();
        let rejection = timeout(Duration::from_secs(5), stream.message())
            .await
            .expect("omission is rejected promptly")
            .expect_err("first-message Node omission must fail the stream");
        assert_eq!(rejection.code(), tonic::Code::InvalidArgument);
        assert_eq!(
            rejection.message(),
            XdsAdmissionRejection::NodeIdEmpty.status_message()
        );
        drop(req_tx);
        drop(stream);
    }

    // Delta: same first-message omission path.
    {
        let mut client = ads_client(&url).await;
        let (req_tx, req_rx) = tokio::sync::mpsc::channel(4);
        req_tx
            .send(ferrum_edge::xds::proto::DeltaDiscoveryRequest {
                node: None,
                type_url: LDS_TYPE_URL.to_string(),
                resource_names_subscribe: vec!["*".to_string()],
                resource_names_unsubscribe: Vec::new(),
                initial_resource_versions: HashMap::new(),
                response_nonce: String::new(),
                error_detail: None,
            })
            .await
            .unwrap();
        let mut request = tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(req_rx));
        request
            .metadata_mut()
            .insert("authorization", bearer_for("omit-delta"));
        let mut stream = client
            .delta_aggregated_resources(request)
            .await
            .expect("aggregate capacity is available, so the stream is admitted")
            .into_inner();
        let rejection = timeout(Duration::from_secs(5), stream.message())
            .await
            .expect("omission is rejected promptly")
            .expect_err("first-message Node omission must fail the stream");
        assert_eq!(rejection.code(), tonic::Code::InvalidArgument);
        assert_eq!(
            rejection.message(),
            XdsAdmissionRejection::NodeIdEmpty.status_message()
        );
        drop(req_tx);
        drop(stream);
    }

    assert_eq!(
        xds_stream_admission_rejection_count(reason) - before_reason,
        2,
        "omission must advance ferrum_xds_stream_admission_rejections_total{{reason=\"node_id_empty\"}} once per method"
    );
    assert_eq!(
        xds_streams_rejected_total() - before_total,
        2,
        "omission must also advance the label-free aggregate rejection counter"
    );

    // Explicit empty id is a separate path that must still count exactly once
    // (never double-count with the omission branch above).
    let before_empty = xds_stream_admission_rejection_count(reason);
    let before_empty_total = xds_streams_rejected_total();
    {
        let mut client = ads_client(&url).await;
        let (req_tx, req_rx) = tokio::sync::mpsc::channel(4);
        req_tx.send(ads_lds_request("")).await.unwrap();
        let mut request = tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(req_rx));
        request
            .metadata_mut()
            .insert("authorization", bearer_for("empty-id"));
        let mut stream = client
            .stream_aggregated_resources(request)
            .await
            .expect("aggregate capacity is available, so the stream is admitted")
            .into_inner();
        let rejection = timeout(Duration::from_secs(5), stream.message())
            .await
            .expect("empty id is rejected promptly")
            .expect_err("explicit empty Node.id must fail the stream");
        assert_eq!(rejection.code(), tonic::Code::InvalidArgument);
        drop(req_tx);
        drop(stream);
    }
    assert_eq!(
        xds_stream_admission_rejection_count(reason) - before_empty,
        1,
        "explicit empty must count exactly once via requested_node_id, not double with resolve"
    );
    assert_eq!(xds_streams_rejected_total() - before_empty_total, 1);

    wait_for_active_streams(&admission, 0).await;
    assert_eq!(admission.active_nodes(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_xds_simultaneous_client_disconnect_releases_every_permit() {
    // Note: aborting the accept-loop task does NOT sever established tonic
    // streams (see `.claude/rules/testing.md`), so this exercises simultaneous
    // client disconnect. Forced *task* cancellation of a permit-holding task is
    // covered directly in `tests/unit/gateway_core/xds_admission_tests.rs`.
    let limits = ferrum_edge::xds::XdsAdmissionLimits {
        max_total_streams: 4,
        max_streams_per_namespace: 100,
        max_streams_per_principal: 100,
        max_streams_per_node: 100,
        max_active_nodes: 100,
        max_node_id_bytes: 253,
        first_request_timeout: Duration::from_secs(30),
    };
    let (url, admission, _handle) = start_test_xds_server_with_limits(limits).await;

    let mut held = Vec::new();
    for index in 0..3u32 {
        held.push(open_established_sotw_stream(&url, "dp", &format!("node-{index}")).await);
    }
    assert_eq!(admission.active_streams(), 3);
    assert_eq!(admission.active_nodes(), 3);

    drop(held);
    wait_for_active_streams(&admission, 0).await;
    assert_eq!(admission.active_nodes(), 0);
    assert_eq!(admission.tracked_principals(), 0);
}

/// Issue #4526: a `plugin_configs` row no serving mode can construct must be
/// refused by CP admission — and, if one ever reaches a data plane anyway, the
/// DP must report the rejection instead of silently freezing on
/// last-known-good with the CP still showing the fleet in sync.
#[tokio::test(flavor = "multi_thread")]
async fn test_cp_refuses_unconstructible_plugin_config_and_dp_reports_rejection() {
    let mut unconstructible = create_test_config(1);
    unconstructible.plugin_configs = vec![PluginConfig {
        labels: Default::default(),
        id: "rsl-typo".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "request_size_limiting".to_string(),
        // Closed config object: `max_bytez` is a typo the constructor rejects.
        // Plugin construction — not the JSON schema — is the real gate.
        config: serde_json::json!({"max_bytes": 1024, "max_bytez": 1}),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }];

    // 1) CP admission: the shared rejecting contract now runs the same
    //    construction gate the data plane runs, so this snapshot can never be
    //    accepted or broadcast in the first place.
    let admission_errors =
        ferrum_edge::_test_support::collect_rejecting_runtime_config_errors_for_test(
            &unconstructible,
        );
    assert!(
        admission_errors
            .iter()
            .any(|error| error.contains("request_size_limiting") && error.contains("rsl-typo")),
        "CP admission must refuse an unconstructible plugin config, naming the plugin and its \
         config id: {admission_errors:?}"
    );

    // 2) Defence in depth: push it to a live DP anyway (a CP running older
    //    code, or a direct broadcast). The DP must keep serving last-known-good
    //    AND raise sticky divergence — `ConfigSync.Subscribe` has no client
    //    acknowledgement, so this DP-side signal is the only in-band evidence
    //    that the data plane is frozen.
    let cp_config = create_test_config(1);
    let (addr, update_tx, _config_arc, _server_handle) =
        start_test_cp_server_with_capacity(cp_config, 16).await;

    let proxy_state = create_test_proxy_state();
    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let connection_state = Arc::new(ArcSwap::new(Arc::new(
        DpCpConnectionState::new_disconnected(&cp_url),
    )));
    let client_connection_state = connection_state.clone();
    let ps = proxy_state.clone();
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_shutdown_and_startup_ready(
            vec![cp_url],
            test_secret(),
            ps,
            None,
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            Some(client_connection_state),
            None,
        )
        .await;
    });

    let received_initial = timeout(Duration::from_secs(5), async {
        loop {
            if proxy_state.config.load().proxies.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(received_initial.is_ok(), "DP should receive initial config");
    assert!(
        wait_for_connected(&connection_state, Duration::from_secs(5)).await,
        "DP should establish a ConfigSync stream"
    );

    CpGrpcServer::broadcast_update(&update_tx, &unconstructible);

    let reported = timeout(Duration::from_secs(10), async {
        loop {
            if delta_rejection_recorded(&connection_state) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        reported.is_ok(),
        "an admitted FULL_SNAPSHOT that fails to apply must raise sticky config_diverged on \
         GET /cluster rather than freezing the DP silently"
    );
    assert_eq!(
        proxy_state.config.load().plugin_configs.len(),
        0,
        "the unconstructible plugin config must never reach the live generation"
    );

    client_handle.abort();
}

mod configsync_identity_binding {
    use super::*;
    use ferrum_edge::grpc::admission::{CpGrpcAdmissionController, CpGrpcAdmissionLimits};
    use ferrum_edge::grpc::cp_server::DpNodeRegistry;
    use ferrum_edge::grpc::proto::SubscribeRequest;
    use ferrum_edge::grpc::proto::config_sync_server::ConfigSync;
    use std::io::{self, Write};
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

    impl Write for CapturedLogs {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn request(subject: &str, node_id: &str) -> tonic::Request<SubscribeRequest> {
        let mut request = tonic::Request::new(SubscribeRequest {
            node_id: node_id.to_string(),
            ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
            config_sync_build: config_sync_build_identity().to_string(),
            namespace: "ferrum".to_string(),
            real_ip_header: Some(String::new()),
            backend_egress_policy: None,
        });
        request
            .metadata_mut()
            .insert("authorization", bearer_for(subject));
        request
    }

    #[tokio::test(flavor = "current_thread")]
    async fn configsync_rejects_and_audits_forged_node_without_replacing_live_registration() {
        let registry = Arc::new(DpNodeRegistry::new());
        let admission = CpGrpcAdmissionController::new(CpGrpcAdmissionLimits::default());
        let server = CpGrpcServer::builder(
            Arc::new(ArcSwap::from_pointee(create_test_config(1))),
            TEST_JWT_SECRET.to_string(),
        )
        .registry(registry.clone())
        .admission(admission.clone())
        .build();
        let tx = server.broadcasts().sender_for("ferrum");
        let logs = CapturedLogs::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        crate::diagnostic_test_interest::ensure_interest_floor();
        let _guard = tracing::subscriber::set_default(subscriber);

        // The matching identity is admitted and owns the cluster registry row.
        let stream = server
            .subscribe(request("victim-dp", "victim-dp"))
            .await
            .unwrap();
        let connected_at = registry.snapshot()[0].connected_at;
        assert_eq!(registry.snapshot()[0].node_id, "victim-dp");
        assert_eq!(tx.receiver_count(), 1);

        let status = match server.subscribe(request("other-dp", "victim-dp")).await {
            Ok(_) => panic!("a different subject must not claim the live node"),
            Err(status) => status,
        };
        assert_eq!(status.code(), tonic::Code::PermissionDenied);
        assert_eq!(admission.active_streams(), 1);
        assert_eq!(admission.active_nodes(), 1);
        assert_eq!(tx.receiver_count(), 1);
        assert_eq!(registry.len(), 1);
        assert_eq!(registry.snapshot()[0].connected_at, connected_at);

        let oversized_node_id = "x".repeat(16_384);
        let mut unauthenticated = tonic::Request::new(SubscribeRequest {
            node_id: oversized_node_id.clone(),
            ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
            config_sync_build: config_sync_build_identity().to_string(),
            namespace: oversized_node_id.clone(),
            real_ip_header: Some(String::new()),
            backend_egress_policy: None,
        });
        unauthenticated
            .metadata_mut()
            .insert("authorization", "Bearer invalid-token".parse().unwrap());
        let status = match server.subscribe(unauthenticated).await {
            Ok(_) => panic!("invalid credentials must be refused"),
            Err(status) => status,
        };
        assert_eq!(status.code(), tonic::Code::Unauthenticated);

        let captured = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        let failure = captured
            .lines()
            .find(|line| line.contains("result=\"failure\""))
            .expect("identity mismatch must produce a failure audit record");
        assert!(failure.contains("audit.event=\"tenant_subscription\""));
        assert!(failure.contains("surface=\"ConfigSync.Subscribe\""));
        assert!(failure.contains("node_id=\"other-dp\""));
        assert!(failure.contains("namespace=\"ferrum\""));
        assert!(failure.contains("node_id does not match authenticated subject"));
        assert!(!failure.contains("victim-dp"));
        // A non-JWS bearer fails header parsing; either fixed verifier reason
        // is acceptable, but the audit must keep one rather than "request refused".
        let bounded_rejection = captured
            .lines()
            .find(|line| {
                line.contains("Invalid token: authentication failed")
                    || line.contains("Invalid token: malformed JWS header")
            })
            .expect("bad-token audit should keep the fixed rejection reason");
        assert!(bounded_rejection.len() < 2_048);
        assert!(!bounded_rejection.contains(&"x".repeat(1_000)));

        drop(stream);
        assert!(registry.is_empty());
        assert_eq!(admission.active_streams(), 0);
        assert_eq!(tx.receiver_count(), 0);
    }

    /// Issue #7202: refusals that are not credential failures are audited
    /// with their own closed class instead of a shared "request refused",
    /// and the record never echoes the DP-supplied build identity.
    #[tokio::test(flavor = "current_thread")]
    async fn configsync_audits_build_and_real_ip_refusals_with_their_own_class() {
        let server = CpGrpcServer::builder(
            Arc::new(ArcSwap::from_pointee(create_test_config(1))),
            TEST_JWT_SECRET.to_string(),
        )
        .build();
        let logs = CapturedLogs::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        crate::diagnostic_test_interest::ensure_interest_floor();
        let _guard = tracing::subscriber::set_default(subscriber);

        let mut wrong_build = request("audit-class-dp", "audit-class-dp");
        wrong_build.get_mut().config_sync_build = "foreign-build-identity-7202".to_string();
        let status = match server.subscribe(wrong_build).await {
            Ok(_) => panic!("a different build must be refused"),
            Err(status) => status,
        };
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);

        let mut wrong_real_ip = request("audit-class-dp", "audit-class-dp");
        wrong_real_ip.get_mut().real_ip_header = None;
        let status = match server.subscribe(wrong_real_ip).await {
            Ok(_) => panic!("a missing real IP header advertisement must be refused"),
            Err(status) => status,
        };
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);

        let captured = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        let failures: Vec<&str> = captured
            .lines()
            .filter(|line| {
                line.contains("audit.event=\"tenant_subscription\"")
                    && line.contains("result=\"failure\"")
            })
            .collect();
        assert!(
            failures
                .iter()
                .any(|line| line.contains("reason=\"config_sync build identity mismatch\"")),
            "build mismatch must be audited with its own class: {captured}"
        );
        assert!(
            failures
                .iter()
                .any(|line| line.contains("reason=\"real IP header mismatch\"")),
            "real IP header mismatch must be audited with its own class: {captured}"
        );
        assert!(
            !failures.iter().any(|line| line.contains("request refused")),
            "no refusal may collapse into the generic class: {captured}"
        );
        assert!(
            !captured.contains("foreign-build-identity-7202"),
            "the audit must not echo the DP-supplied build identity: {captured}"
        );
    }
}

mod configsync_size_bounds {
    use super::*;
    use ferrum_edge::grpc::configsync_lifecycle::CONFIGSYNC_HEARTBEAT_INTERVAL_SECS;
    use ferrum_edge::grpc::cp_server::{CpScope, DpNodeInfo, DpNodeRegistry};
    use ferrum_edge::grpc::proto::config_sync_server::ConfigSync;
    use ferrum_edge::grpc::proto::{ConfigUpdate, FullConfigRequest, SubscribeRequest};
    use ferrum_edge::modes::mesh::config_consumer::common::MESH_CONFIG_GRPC_MAX_DECODING_MESSAGE_SIZE;
    use prost::Message;
    use std::io::{self, Write};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio_stream::StreamExt;

    const LIMIT: usize = MESH_CONFIG_GRPC_MAX_DECODING_MESSAGE_SIZE;

    #[derive(Clone, Default)]
    struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

    impl Write for CapturedLogs {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl CapturedLogs {
        fn contents(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }

        fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync + 'static {
            let writer = self.clone();
            tracing_subscriber::fmt()
                .without_time()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish()
        }
    }

    fn authenticated<T>(body: T) -> tonic::Request<T> {
        let mut request = tonic::Request::new(body);
        let token = dp_client::generate_dp_jwt(TEST_JWT_SECRET, "size-bound-dp").unwrap();
        request
            .metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        request
    }

    fn subscribe_request() -> tonic::Request<SubscribeRequest> {
        authenticated(SubscribeRequest {
            node_id: "size-bound-dp".to_string(),
            ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
            config_sync_build: config_sync_build_identity().to_string(),
            namespace: "ferrum".to_string(),
            real_ip_header: Some(String::new()),
            backend_egress_policy: None,
        })
    }

    /// A subscribe request whose token carries an `ns` claim, which the
    /// multi-namespace scopes require.
    fn ns_claimed_subscribe_request(namespace: &str) -> tonic::Request<SubscribeRequest> {
        let token = dp_client::generate_dp_jwt_with_issuer_and_namespace(
            TEST_JWT_SECRET,
            "size-bound-dp",
            ferrum_edge::grpc::cp_server::DEFAULT_CP_DP_JWT_ISSUER,
            Some(namespace),
        )
        .unwrap();
        let mut request = tonic::Request::new(SubscribeRequest {
            node_id: "size-bound-dp".to_string(),
            ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
            config_sync_build: config_sync_build_identity().to_string(),
            namespace: namespace.to_string(),
            real_ip_header: Some(String::new()),
            backend_egress_policy: None,
        });
        request
            .metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        request
    }

    /// Subscribe in-process, take the FULL_SNAPSHOT, then prove the CP sends
    /// a heartbeat on the idle stream once the heartbeat interval elapses.
    /// The DP arms its silence watchdog unconditionally, so a CP that stopped
    /// heartbeating would make every idle DP reconnect.
    async fn assert_idle_stream_heartbeats(
        server: &CpGrpcServer,
        request: tonic::Request<SubscribeRequest>,
    ) {
        let mut stream = server.subscribe(request).await.unwrap().into_inner();
        let snapshot = stream.next().await.unwrap().unwrap();
        assert!(!snapshot.heartbeat, "first frame is the snapshot");

        // Nothing arrives before the interval (paused time auto-advances).
        let interval = Duration::from_secs(CONFIGSYNC_HEARTBEAT_INTERVAL_SECS);
        let quiet = interval - Duration::from_secs(1);
        assert!(timeout(quiet, stream.next()).await.is_err());

        tokio::time::advance(Duration::from_secs(2)).await;
        let heartbeat = stream.next().await.unwrap().unwrap();
        assert!(heartbeat.heartbeat, "idle stream must heartbeat");
        assert!(heartbeat.config_json.is_empty());
        assert_eq!(heartbeat.ferrum_version, ferrum_edge::FERRUM_VERSION);
        assert_eq!(heartbeat.config_sync_build, config_sync_build_identity());
    }

    #[tokio::test(start_paused = true)]
    async fn cp_heartbeats_single_namespace_subscribe_stream() {
        let server = CpGrpcServer::builder(
            Arc::new(ArcSwap::from_pointee(create_test_config(1))),
            TEST_JWT_SECRET.to_string(),
        )
        .build();
        assert!(matches!(server.scope(), CpScope::Single(_)));
        assert_idle_stream_heartbeats(&server, subscribe_request()).await;
    }

    #[tokio::test(start_paused = true)]
    async fn cp_heartbeats_namespace_set_subscribe_stream() {
        let namespaces = ["ferrum".to_string(), "staging".to_string()];
        let server = CpGrpcServer::builder(
            Arc::new(ArcSwap::from_pointee(create_test_config(1))),
            TEST_JWT_SECRET.to_string(),
        )
        .scope(CpScope::Set(namespaces.into_iter().collect()))
        .build();
        assert_idle_stream_heartbeats(&server, ns_claimed_subscribe_request("ferrum")).await;
    }

    #[tokio::test(start_paused = true)]
    async fn cp_heartbeats_cluster_wide_subscribe_stream() {
        let server = CpGrpcServer::builder(
            Arc::new(ArcSwap::from_pointee(create_test_config(1))),
            TEST_JWT_SECRET.to_string(),
        )
        .scope(CpScope::All)
        .build();
        assert_idle_stream_heartbeats(&server, ns_claimed_subscribe_request("ferrum")).await;
    }

    fn delta(proxies: Vec<Proxy>) -> IncrementalResult {
        IncrementalResult {
            added_or_modified_proxies: proxies,
            removed_proxy_ids: vec![],
            added_or_modified_consumers: vec![],
            removed_consumer_ids: vec![],
            added_or_modified_plugin_configs: vec![],
            removed_plugin_config_ids: vec![],
            added_or_modified_upstreams: vec![],
            removed_upstream_ids: vec![],
            sequence_cursor: 0,
            poll_timestamp: UtcTimestamp::now(),
        }
    }

    fn oversized_config() -> GatewayConfig {
        let mut config = create_test_config(1);
        config.proxies[0].name = Some("configuration-canary".repeat(LIMIT / 19 + 1));
        assert!(serde_json::to_vec(&config).unwrap().len() > LIMIT);
        config
    }

    #[test]
    fn configsync_rejected_broadcasts_disconnect_subscribers_without_reporting_delivery() {
        let config = oversized_config();
        let server = CpGrpcServer::builder(
            Arc::new(ArcSwap::from_pointee(create_test_config(1))),
            TEST_JWT_SECRET.to_string(),
        )
        .build();
        let tx = server.broadcasts().sender_for("ferrum");
        let broadcasts = server.broadcasts();
        let mut rx = tx.subscribe();
        let registry = DpNodeRegistry::new();
        let before = UtcTimestamp::now()
            .checked_sub(::time::SignedDuration::seconds(60))
            .unwrap();
        registry.register_stream(
            "size-bound-dp",
            DpNodeInfo {
                node_id: "size-bound-dp".to_string(),
                version: ferrum_edge::FERRUM_VERSION.to_string(),
                namespace: "ferrum".to_string(),
                connected_at: before,
                last_update_at: before,
                backend_egress_policy: None,
            },
        );
        let logs = CapturedLogs::default();
        crate::diagnostic_test_interest::ensure_interest_floor();
        tracing::subscriber::with_default(logs.subscriber(), || {
            CpGrpcServer::broadcast_namespace_update(
                &broadcasts,
                "ferrum",
                &config,
                &registry,
                &CpScope::Single("ferrum".to_string()),
            );
            let oversized_delta = delta(config.proxies.clone());
            CpGrpcServer::broadcast_namespace_delta(
                &broadcasts,
                "ferrum",
                &oversized_delta,
                &oversized_delta.poll_timestamp.to_rfc3339(),
                &registry,
                GatewayTrustPublication::Unchanged,
                &CpScope::Single("ferrum".to_string()),
            );
        });
        // The stream-level size guard turns these publications into terminal
        // RESOURCE_EXHAUSTED errors. They must enter the channel first so an
        // established subscriber cannot remain healthy on heartbeats alone.
        assert!(rx.try_recv().unwrap().encoded_len() > LIMIT);
        assert!(rx.try_recv().unwrap().encoded_len() > LIMIT);
        assert_eq!(registry.snapshot()[0].last_update_at, before);
        let logs = logs.contents();
        assert_eq!(
            logs.matches("Refusing oversized ConfigSync message")
                .count(),
            2
        );
        assert!(logs.contains("namespace=\"ferrum\""));
        assert!(logs.contains("encoded_bytes="));
        assert!(logs.contains(&format!("max_bytes={LIMIT}")));
        assert!(!logs.contains("configuration-canary"));

        // A subsequent accepted publication remains deliverable to a receiver
        // that has not modeled tonic's terminal stream behavior.
        CpGrpcServer::broadcast_namespace_update(
            &broadcasts,
            "ferrum",
            &create_test_config(1),
            &registry,
            &CpScope::Single("ferrum".to_string()),
        );
        assert_eq!(rx.try_recv().unwrap().update_type, 0);
        assert!(registry.snapshot()[0].last_update_at > before);
    }

    #[tokio::test]
    async fn configsync_oversized_initial_unary_and_lag_recovery_are_refused() {
        let config = Arc::new(ArcSwap::from_pointee(oversized_config()));
        let registry = Arc::new(DpNodeRegistry::new());
        let server = CpGrpcServer::builder(config.clone(), TEST_JWT_SECRET.to_string())
            .channel_capacity(2)
            .registry(registry.clone())
            .build();
        let tx = server.broadcasts().sender_for("ferrum");
        let logs = CapturedLogs::default();
        crate::diagnostic_test_interest::ensure_interest_floor();
        let _guard = tracing::subscriber::set_default(logs.subscriber());
        let status = server.subscribe(subscribe_request()).await.err().unwrap();
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
        assert!(registry.is_empty());
        let status = server
            .get_full_config(authenticated(FullConfigRequest {
                node_id: "size-bound-dp".to_string(),
                ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
                config_sync_build: config_sync_build_identity().to_string(),
                namespace: "ferrum".to_string(),
                real_ip_header: Some(String::new()),
            }))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);

        let oversized = config.load_full();
        config.store(Arc::new(create_test_config(1)));
        let mut stream = server
            .subscribe(subscribe_request())
            .await
            .unwrap()
            .into_inner();
        assert!(stream.next().await.unwrap().is_ok());
        assert_eq!(registry.len(), 1);
        config.store(oversized);
        // The receiver is deliberately not polled until its capacity is
        // exceeded, forcing the actual full-snapshot recovery branch.
        for _ in 0..3 {
            assert_eq!(tx.send(ConfigUpdate::default()).unwrap(), 1);
        }
        let status = stream.next().await.unwrap().unwrap_err();
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
        drop(stream);
        assert!(registry.is_empty());
        let logs = logs.contents();
        assert_eq!(
            logs.matches("Refusing oversized ConfigSync message")
                .count(),
            3
        );
        assert!(logs.contains("namespace=\"ferrum\""));
        assert!(!logs.contains("configuration-canary"));
    }

    #[tokio::test]
    async fn configsync_exact_protobuf_bound_includes_trust_and_metadata() {
        let server = CpGrpcServer::builder(
            Arc::new(ArcSwap::from_pointee(create_test_config(1))),
            TEST_JWT_SECRET.to_string(),
        )
        .build();
        let tx = server.broadcasts().sender_for("ferrum");
        let mut stream = server
            .subscribe(subscribe_request())
            .await
            .unwrap()
            .into_inner();
        assert!(stream.next().await.unwrap().is_ok());
        // Individually both fields fit. Their sum and the protobuf length
        // prefixes/metadata must be accounted for, even for raw sender callers.
        let mut update = ConfigUpdate {
            config_json: "x".repeat(LIMIT / 2),
            trust_bundles_json: "y".repeat(LIMIT / 2),
            version: "size-bound-version".to_string(),
            ..Default::default()
        };
        let overhead = update.encoded_len() - LIMIT;
        update.trust_bundles_json.truncate(LIMIT / 2 - overhead);
        assert_eq!(update.encoded_len(), LIMIT);
        assert_eq!(tx.send(update.clone()).unwrap(), 1);
        assert_eq!(stream.next().await.unwrap().unwrap().encoded_len(), LIMIT);
        update.trust_bundles_json.push('y');
        assert_eq!(update.encoded_len(), LIMIT + 1);
        assert_eq!(tx.send(update).unwrap(), 1);
        assert_eq!(
            stream.next().await.unwrap().unwrap_err().code(),
            tonic::Code::ResourceExhausted
        );
    }

    /// The DP side of one live ConfigSync subscription, observed from outside
    /// so a failed wait says what happened instead of timing out bare
    /// (issue #5730).
    ///
    /// The DP runs the production reconnect loop
    /// (`start_dp_client_with_shutdown_and_startup_ready`), which never returns
    /// on its own, so a finished DP task (a panic) is terminal and is reported
    /// at once rather than after the rest of the budget. The report names the
    /// generation the DP serves,
    /// the task outcome, the connection state, whether the CP still holds the
    /// subscription, and the DP's own ConfigSync log, which records every
    /// update it received and why a refused one ended the stream.
    struct DpProbe<'a, T> {
        state: &'a ProxyState,
        connection: &'a ArcSwap<DpCpConnectionState>,
        tx: &'a tokio::sync::broadcast::Sender<ConfigUpdate>,
        logs: &'a CapturedLogs,
        dp_task: &'a mut tokio::task::JoinHandle<T>,
    }

    impl<T: std::fmt::Debug> DpProbe<'_, T> {
        /// Wait for the DP to serve `proxies` proxies after the CP published
        /// generation `version`.
        async fn wait_for(&mut self, stage: &str, proxies: usize, version: &str) {
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            loop {
                if self.state.config.load().proxies.len() == proxies {
                    return;
                }
                let finished = self.dp_task.is_finished();
                if finished || std::time::Instant::now() >= deadline {
                    let outcome = if finished {
                        format!("finished with {:?}", (&mut *self.dp_task).await)
                    } else {
                        "still running after 30s".to_string()
                    };
                    let serving = self.state.config.load();
                    panic!(
                        "{stage}: DP never served {proxies} proxies published as \
                         generation {version}\n  serving: {} proxies, generation {}\n  \
                         DP task: {outcome}\n  CP subscribers: {}\n  connection: {}\n  \
                         DP ConfigSync log:\n{}",
                        serving.proxies.len(),
                        serving.loaded_at.to_rfc3339(),
                        self.tx.receiver_count(),
                        serde_json::to_string(&**self.connection.load()).unwrap(),
                        self.logs.contents(),
                    );
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn configsync_large_cold_start_and_growth_reach_ready_and_serve() {
        use bytes::Bytes;
        use http_body_util::Full;
        use hyper::service::service_fn;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use tracing::instrument::WithSubscriber;

        let backend = tokio::net::TcpListener::bind_test("127.0.0.1:0")
            .await
            .unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            loop {
                let (socket, _) = backend.accept().await.unwrap();
                tokio::spawn(async move {
                    let service = service_fn(|_request| async {
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                            Bytes::from_static(b"configsync-size-proof"),
                        )))
                    });
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(socket), service)
                        .await;
                });
            }
        });
        // Size an ordinary many-proxy namespace to roughly 6 MiB. No gigantic
        // label, disabled plugin, or unknown JSON field stands in for config.
        let per_proxy = serde_json::to_vec(&create_test_proxy("proxy-0", "/api-0"))
            .unwrap()
            .len();
        let count = 6 * 1024 * 1024 / per_proxy;
        let make_config = |count| {
            let mut config = create_test_config(count);
            for proxy in &mut config.proxies {
                proxy.backend_host = "127.0.0.1".to_string();
                proxy.backend_port = backend_addr.port();
            }
            config
        };
        let initial = make_config(count);
        let bytes = serde_json::to_vec(&initial).unwrap().len();
        assert!(bytes > 4 * 1024 * 1024 && bytes < LIMIT);
        // The default capacity (128), plus the authoritative config slot the
        // CP serves subscribe and lag-recovery snapshots from.
        let (cp_addr, tx, cp_config, cp_task) =
            start_test_cp_server_with_capacity(initial, 128).await;
        let state = create_test_proxy_state();
        let ready = Arc::new(AtomicBool::new(false));
        let connection = Arc::new(ArcSwap::from_pointee(
            DpCpConnectionState::new_disconnected(&format!("http://{cp_addr}")),
        ));
        let dp_state = state.clone();
        let dp_ready = ready.clone();
        let dp_connection = connection.clone();
        // Capture the DP's own ConfigSync decisions so a failed wait can say
        // whether an update arrived, was refused, or ended the stream.
        crate::diagnostic_test_interest::ensure_interest_floor();
        let logs = CapturedLogs::default();
        let dp_subscriber = logs.subscriber();
        let mut dp_task = tokio::spawn(
            async move {
                dp_client::start_dp_client_with_shutdown_and_startup_ready(
                    vec![format!("http://{cp_addr}")],
                    test_secret(),
                    dp_state,
                    None,
                    None,
                    None,
                    Some(dp_ready),
                    "ferrum".to_string(),
                    0,
                    Some(dp_connection),
                    None,
                )
                .await
            }
            .with_subscriber(dp_subscriber),
        );
        timeout(Duration::from_secs(30), async {
            while !ready.load(Ordering::Acquire) {
                assert!(
                    !dp_task.is_finished(),
                    "DP terminated before accepting the large snapshot"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("large initial snapshot must reach DP readiness");
        assert_eq!(state.config.load().proxies.len(), count);
        assert!(connection.load().last_config_received_at.is_some());

        let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
            .await
            .unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let proxy_task = tokio::spawn(
            ferrum_edge::proxy::start_proxy_listener_with_bound_listener(
                listener,
                state.clone(),
                shutdown_rx,
                None,
            ),
        );
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let assert_serves = |index| {
            let client = &client;
            async move {
                let response = client
                    .get(format!("http://{proxy_addr}/api-{index}/"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), reqwest::StatusCode::OK);
                assert_eq!(response.text().await.unwrap(), "configsync-size-proof");
            }
        };
        assert_serves(count - 1).await;

        // Publish the way the CP runtime does: store the authoritative snapshot,
        // then broadcast it. A recovery snapshot (broadcast lag or resubscribe)
        // then carries this generation rather than the cold-start one.
        // `broadcast_update` reports false both for an over-limit message and
        // for a missing subscriber, so every publication is also proven to fit
        // the ConfigSync size bound and to reach the DP's subscription.
        let publish = |config: GatewayConfig| {
            let config = Arc::new(config);
            cp_config.store(Arc::clone(&config));
            assert!(
                CpGrpcServer::broadcast_update(&tx, &config),
                "publication refused or undelivered; CP subscribers: {}",
                tx.receiver_count()
            );
            config.loaded_at.to_rfc3339()
        };
        let mut probe = DpProbe {
            state: &state,
            connection: &connection,
            tx: &tx,
            logs: &logs,
            dp_task: &mut dp_task,
        };
        let shrunk = publish(make_config(1));
        probe.wait_for("shrink", 1, &shrunk).await;
        assert_serves(0).await;
        let grown = publish(make_config(count + 1));
        probe.wait_for("growth", count + 1, &grown).await;
        assert_serves(count).await;
        let grown_again = make_config(count + 2);
        let growth_delta = delta(grown_again.proxies.clone());
        let delta_version = growth_delta.poll_timestamp.to_rfc3339();
        assert!(serde_json::to_vec(&growth_delta).unwrap().len() > 4 * 1024 * 1024);
        cp_config.store(Arc::new(grown_again));
        assert!(CpGrpcServer::broadcast_delta_with_trust_bundles(
            &tx,
            &growth_delta,
            &delta_version,
            GatewayTrustPublication::Unchanged,
        ));
        probe.wait_for("delta", count + 2, &delta_version).await;
        assert_serves(count + 1).await;
        assert!(!connection.load().config_diverged);
        assert!(!dp_task.is_finished());
        shutdown_tx.send(true).unwrap();
        dp_task.abort();
        proxy_task.abort();
        cp_task.abort();
        backend_task.abort();
    }
}

/// Managed JWKS material in CP/DP mode (issue #7277). The record itself never
/// travels on ConfigSync: the CP distributes the `jwks_auth` config, which
/// carries only the `managed://jwks/<id>#jwks` reference, and the DP resolves
/// it from its own managed TLS store. CP and DP share one store volume — the
/// supported multi-node deployment — which this in-process test models with
/// the single process store. A rotation written on the CP side reaches the
/// running DP plugin on its re-read cadence without a config change, and a
/// deleted record withdraws the DP's keys.
mod managed_jwks_distribution {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ferrum_edge::plugins::utils::jwks_cache::cached_store;
    use ferrum_edge::plugins::utils::jwks_store::JwksTrustState;
    use ferrum_edge::tls::managed::ManagedTlsRecord;

    fn ec_jwks(kid: &str) -> String {
        let key_pair =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("P-256 key");
        let point = key_pair.public_key_raw();
        serde_json::json!({"keys": [{
            "kty": "EC",
            "crv": "P-256",
            "alg": "ES256",
            "use": "sig",
            "kid": kid,
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&point[33..]),
        }]})
        .to_string()
    }

    fn write_record(id: &str, document: String) {
        ferrum_edge::tls::managed::global_store()
            .expect("process managed store")
            .upsert(
                ManagedTlsRecord::new_jwks(id.to_string(), id.to_string(), None, document),
                true,
            )
            .expect("write managed JWKS");
    }

    async fn wait_for(description: &str, mut condition: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        while !condition() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {description}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn trusted_kids(source: &str) -> Vec<String> {
        let Some(store) = cached_store(source) else {
            return Vec::new();
        };
        let mut kids: Vec<String> = store
            .trusted_keys()
            .map(|keys| keys.keys().cloned().collect())
            .unwrap_or_default();
        kids.sort();
        kids
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dp_resolves_and_follows_a_managed_jwks_record_named_by_cp_config() {
        let record_id = format!("cpdp-{}", uuid::Uuid::new_v4().simple());
        let source = format!("managed://jwks/{record_id}#jwks");
        write_record(&record_id, ec_jwks("cp-first"));

        let mut cp_config = create_test_config(1);
        cp_config.plugin_configs = vec![PluginConfig {
            labels: Default::default(),
            id: "managed-jwks-auth".to_string(),
            namespace: ferrum_edge::config::types::default_namespace(),
            plugin_name: "jwks_auth".to_string(),
            config: serde_json::json!({
                "jwks_refresh_interval_secs": 1,
                "providers": [{
                    "issuer": "https://cpdp.idp.example",
                    "jwks_source": source,
                }]
            }),
            scope: PluginScope::Global,
            proxy_id: None,
            enabled: true,
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        }];
        let (addr, _update_tx, server_handle) = start_test_cp_server(cp_config).await;

        let proxy_state = create_test_proxy_state();
        let ps = proxy_state.clone();
        let cp_url = format!("http://127.0.0.1:{}", addr.port());
        let client_handle = tokio::spawn(async move {
            dp_client::connect_and_subscribe(
                &cp_url,
                &test_secret(),
                "managed-jwks-dp",
                &ps,
                None,
                "ferrum",
            )
            .await
        });

        // The DP applies the distributed config verbatim and its jwks_auth
        // reads the record from the node's managed store.
        wait_for("the DP to read the managed record", || {
            trusted_kids(&source) == vec!["cp-first".to_string()]
        })
        .await;
        let applied = proxy_state.config.load();
        assert_eq!(
            applied.plugin_configs[0].config["providers"][0]["jwks_source"],
            serde_json::json!(source),
            "ConfigSync carries the reference, never the material"
        );

        // Rotation written through the CP's store (shared volume): the DP
        // follows on its re-read cadence with no config change.
        write_record(&record_id, ec_jwks("cp-second"));
        wait_for("the DP to adopt the rotated key set", || {
            trusted_kids(&source) == vec!["cp-second".to_string()]
        })
        .await;

        // Deleting the record withdraws every key on the DP.
        ferrum_edge::tls::managed::global_store()
            .expect("process managed store")
            .delete(&record_id)
            .expect("delete record");
        wait_for("the DP to withdraw the key set", || {
            cached_store(&source)
                .is_some_and(|store| store.health_snapshot().trust_state == JwksTrustState::Expired)
        })
        .await;
        assert!(trusted_kids(&source).is_empty());

        client_handle.abort();
        server_handle.abort();
    }
}

/// End-to-end ConfigSync gRPC convergence for custom-domain producer GAMMA +
/// namespace-private VirtualService coexistence (issue #7538):
/// - DP1 connects BEFORE any incremental change.
/// - Adding the private VirtualService (post-commit projection check) pushes a
///   projected FULL_SNAPSHOT on DP1's existing stream (zero disconnect/divergence),
///   converging DP1 to the complete applied config of a fresh subscriber DP2,
///   while MeshSubscribe still receives the original unstripped delta.
/// - Removing the private VirtualService (pre-commit projection check) pushes a
///   projected FULL_SNAPSHOT restoring GAMMA on DP1's existing stream, converging
///   DP1 to the complete applied config of a fresh subscriber DP3, while
///   MeshSubscribe still receives the original removal delta.
#[tokio::test(flavor = "multi_thread")]
async fn configsync_connected_dp_converges_on_custom_domain_gamma_private_vs_add_and_remove() {
    use ferrum_edge::config::db_backend::{IncrementalResult, NamespacedResourceId};
    use ferrum_edge::grpc::cp_server::{CpScope, DpNodeRegistry};
    use ferrum_edge::grpc::mesh_registry::MeshNodeRegistry;
    use ferrum_edge::grpc::mesh_server::MeshConfigBroadcast;
    use ferrum_edge::k8s_controller::CpPublicationGate;
    use ferrum_edge::modes::mesh::config::{MeshConfig, MeshVirtualServiceHttpRoutes};
    use std::collections::HashMap;

    let base_loaded_at = UtcTimestamp::from_unix_timestamp(1_700_000_000).unwrap();
    let add_poll_ts = UtcTimestamp::from_unix_timestamp(1_700_000_010).unwrap();
    let remove_poll_ts = UtcTimestamp::from_unix_timestamp(1_700_000_020).unwrap();

    let mut gamma_proxy = create_test_proxy("istio-vs-gamma_service-reviews", "/");
    gamma_proxy.namespace = "ferrum".to_string();
    gamma_proxy.listen_port = None;
    gamma_proxy.hosts = vec!["reviews.ferrum.svc.example.org".to_string()];

    let mut private_vs_proxy = create_test_proxy("istio-vs-reviews-private", "/");
    private_vs_proxy.namespace = "ferrum".to_string();
    private_vs_proxy.listen_port = None;
    private_vs_proxy.hosts = vec!["reviews.ferrum.svc.example.org".to_string()];

    let base_config = GatewayConfig {
        version: "1".to_string(),
        proxies: vec![gamma_proxy.clone()],
        mesh: Some(Box::new(MeshConfig {
            virtual_service_http_routes: vec![
                MeshVirtualServiceHttpRoutes {
                    name: "gamma_ferrum_reviews".to_string(),
                    namespace: "ferrum".to_string(),
                    export_to: vec!["*".to_string()],
                    proxy_ids: vec![gamma_proxy.id.clone()],
                    authorized_cross_namespace_targets: Vec::new(),
                },
                MeshVirtualServiceHttpRoutes {
                    name: "reviews-private-vs".to_string(),
                    namespace: "ferrum".to_string(),
                    export_to: vec![".".to_string()],
                    proxy_ids: vec![private_vs_proxy.id.clone()],
                    authorized_cross_namespace_targets: Vec::new(),
                },
            ],
            ..Default::default()
        })),
        loaded_at: base_loaded_at,
        ..Default::default()
    };

    let config_arc = Arc::new(ArcSwap::from_pointee(base_config));
    let publication_gate = CpPublicationGate::new();
    let dp_registry = Arc::new(DpNodeRegistry::new());
    let server = CpGrpcServer::builder(config_arc.clone(), TEST_JWT_SECRET.to_string())
        .channel_capacity(16)
        .registry(dp_registry.clone())
        .publication_gate(publication_gate.clone())
        .scope(CpScope::All)
        .build();
    let broadcasts = server.broadcasts();

    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let server_handle = tokio::spawn(async move {
        Server::builder()
            .add_service(server.into_service())
            .serve_with_incoming(incoming)
            .await
            .expect("gRPC server failed");
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let cp_url = format!("http://127.0.0.1:{}", addr.port());
    let spawn_dp = |url: String| {
        let proxy_state = create_test_proxy_state();
        let conn_state = Arc::new(ArcSwap::new(Arc::new(
            DpCpConnectionState::new_disconnected(&url),
        )));
        let ps = proxy_state.clone();
        let cs = conn_state.clone();
        let handle = tokio::spawn(async move {
            dp_client::start_dp_client_with_shutdown_and_startup_ready(
                vec![url],
                test_secret(),
                ps,
                None,
                None,
                None,
                None,
                "ferrum".to_string(),
                0,
                Some(cs),
                None,
            )
            .await;
        });
        (proxy_state, conn_state, handle)
    };

    // Connect DP1 BEFORE publication and verify it starts with GAMMA.
    let (dp1_state, dp1_conn, dp1_handle) = spawn_dp(cp_url.clone());
    assert!(
        wait_for_connected(&dp1_conn, Duration::from_secs(5)).await,
        "DP1 must connect to CP"
    );
    timeout(Duration::from_secs(5), async {
        loop {
            if dp1_state
                .config
                .load()
                .proxies
                .iter()
                .any(|p| p.id == gamma_proxy.id)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("DP1 must apply initial GAMMA config");
    let dp1_initial_connected_since = dp1_conn
        .load()
        .connected_since
        .expect("DP1 connected_since recorded");

    let (mesh_update_tx, mut mesh_rx) = tokio::sync::broadcast::channel::<MeshConfigBroadcast>(16);
    let mesh_registry = MeshNodeRegistry::new();

    // Step A: add the namespace-private VirtualService (post-commit projection).
    let add_version = add_poll_ts.to_rfc3339();
    let add_vs_delta = IncrementalResult {
        added_or_modified_proxies: vec![private_vs_proxy.clone()],
        removed_proxy_ids: Vec::new(),
        added_or_modified_consumers: Vec::new(),
        removed_consumer_ids: Vec::new(),
        added_or_modified_plugin_configs: Vec::new(),
        removed_plugin_config_ids: Vec::new(),
        added_or_modified_upstreams: Vec::new(),
        removed_upstream_ids: Vec::new(),
        sequence_cursor: 1,
        poll_timestamp: add_poll_ts,
    };
    let add_partitions = HashMap::from([("ferrum".to_string(), add_vs_delta.clone())]);
    let (accepted_add, rejected_add) =
        ferrum_edge::_test_support::publish_cp_incremental_with_cluster_domain_for_test(
            &publication_gate,
            config_arc.as_ref(),
            &add_partitions,
            &add_version,
            1,
            add_poll_ts,
            broadcasts.as_ref(),
            dp_registry.as_ref(),
            &CpScope::All,
            &mesh_update_tx,
            &mesh_registry,
            "example.org",
        );
    assert_eq!(accepted_add, vec!["ferrum".to_string()]);
    assert!(rejected_add.is_empty());

    // Mesh channel receives the exact original unstripped add delta and version.
    match mesh_rx
        .try_recv()
        .expect("mesh channel must receive add-VS delta")
    {
        MeshConfigBroadcast::Delta { result, version } => {
            assert_eq!(version, add_version);
            assert_eq!(
                serde_json::to_value(result.as_ref()).expect("serialize received add delta"),
                serde_json::to_value(&add_vs_delta).expect("serialize expected add delta"),
                "mesh channel must receive the exact unstripped add IncrementalResult"
            );
        }
        MeshConfigBroadcast::Full(_) => {
            panic!("expected MeshConfigBroadcast::Delta for add-VS")
        }
    }

    // DP1 converges to private VS (without GAMMA) on its ORIGINAL stream.
    timeout(Duration::from_secs(5), async {
        loop {
            let cfg = dp1_state.config.load();
            if cfg.proxies.iter().any(|p| p.id == private_vs_proxy.id)
                && !cfg.proxies.iter().any(|p| p.id == gamma_proxy.id)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("DP1 must converge to projected VirtualService config");
    let dp1_snap_a = dp1_conn.load();
    assert!(dp1_snap_a.connected);
    assert_eq!(
        dp1_snap_a.connected_since,
        Some(dp1_initial_connected_since),
        "DP1 must stay on its original ConfigSync stream without reconnecting"
    );
    assert!(!dp1_snap_a.config_diverged);
    assert_eq!(dp1_snap_a.config_divergence_recoveries_total, 0);

    // Connect fresh DP2 after Step A and assert complete applied config equality
    // (including `loaded_at == add_poll_ts`).
    let (dp2_state, dp2_conn, dp2_handle) = spawn_dp(cp_url.clone());
    assert!(
        wait_for_connected(&dp2_conn, Duration::from_secs(5)).await,
        "DP2 must connect to CP"
    );
    timeout(Duration::from_secs(5), async {
        loop {
            if dp2_state
                .config
                .load()
                .proxies
                .iter()
                .any(|p| p.id == private_vs_proxy.id)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("DP2 must apply initial snapshot after Step A");
    let dp1_applied_a = dp1_state.config.load();
    let dp2_applied_a = dp2_state.config.load();
    assert_eq!(dp1_applied_a.loaded_at, add_poll_ts);
    assert_eq!(dp2_applied_a.loaded_at, add_poll_ts);
    assert_eq!(
        serde_json::to_value(dp1_applied_a.as_ref()).expect("serialize DP1 Step A config"),
        serde_json::to_value(dp2_applied_a.as_ref()).expect("serialize DP2 Step A config"),
        "connected DP1 must converge to the exact complete config of fresh subscriber DP2 after adding private VS"
    );
    dp2_handle.abort();

    // Step B: remove the namespace-private VirtualService (pre-commit projection).
    let remove_version = remove_poll_ts.to_rfc3339();
    let removed_vs_id = NamespacedResourceId::new(
        private_vs_proxy.namespace.clone(),
        private_vs_proxy.id.clone(),
    );
    let remove_vs_delta = IncrementalResult {
        added_or_modified_proxies: Vec::new(),
        removed_proxy_ids: vec![removed_vs_id],
        added_or_modified_consumers: Vec::new(),
        removed_consumer_ids: Vec::new(),
        added_or_modified_plugin_configs: Vec::new(),
        removed_plugin_config_ids: Vec::new(),
        added_or_modified_upstreams: Vec::new(),
        removed_upstream_ids: Vec::new(),
        sequence_cursor: 2,
        poll_timestamp: remove_poll_ts,
    };
    let remove_partitions = HashMap::from([("ferrum".to_string(), remove_vs_delta.clone())]);
    let (accepted_rem, rejected_rem) =
        ferrum_edge::_test_support::publish_cp_incremental_with_cluster_domain_for_test(
            &publication_gate,
            config_arc.as_ref(),
            &remove_partitions,
            &remove_version,
            2,
            remove_poll_ts,
            broadcasts.as_ref(),
            dp_registry.as_ref(),
            &CpScope::All,
            &mesh_update_tx,
            &mesh_registry,
            "example.org",
        );
    assert_eq!(accepted_rem, vec!["ferrum".to_string()]);
    assert!(rejected_rem.is_empty());

    // Mesh channel receives the exact original unstripped remove delta and version.
    match mesh_rx
        .try_recv()
        .expect("mesh channel must receive remove-VS delta")
    {
        MeshConfigBroadcast::Delta { result, version } => {
            assert_eq!(version, remove_version);
            assert_eq!(
                serde_json::to_value(result.as_ref()).expect("serialize received remove delta"),
                serde_json::to_value(&remove_vs_delta).expect("serialize expected remove delta"),
                "mesh channel must receive the exact unstripped remove IncrementalResult"
            );
        }
        MeshConfigBroadcast::Full(_) => {
            panic!("expected MeshConfigBroadcast::Delta for remove-VS")
        }
    }

    // DP1 restores GAMMA (and drops private VS) on its ORIGINAL stream.
    timeout(Duration::from_secs(5), async {
        loop {
            let cfg = dp1_state.config.load();
            if cfg.proxies.iter().any(|p| p.id == gamma_proxy.id)
                && !cfg.proxies.iter().any(|p| p.id == private_vs_proxy.id)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("DP1 must restore GAMMA config after private VS removal");
    let dp1_snap_b = dp1_conn.load();
    assert!(dp1_snap_b.connected);
    assert_eq!(
        dp1_snap_b.connected_since,
        Some(dp1_initial_connected_since),
        "DP1 must remain on its original stream across private VS removal"
    );
    assert!(!dp1_snap_b.config_diverged);
    assert_eq!(dp1_snap_b.config_divergence_recoveries_total, 0);

    // Connect fresh DP3 after Step B and assert complete applied config equality
    // (including `loaded_at == remove_poll_ts`).
    let (dp3_state, dp3_conn, dp3_handle) = spawn_dp(cp_url);
    assert!(
        wait_for_connected(&dp3_conn, Duration::from_secs(5)).await,
        "DP3 must connect to CP"
    );
    timeout(Duration::from_secs(5), async {
        loop {
            if dp3_state
                .config
                .load()
                .proxies
                .iter()
                .any(|p| p.id == gamma_proxy.id)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("DP3 must apply initial snapshot after Step B");
    let dp1_applied_b = dp1_state.config.load();
    let dp3_applied_b = dp3_state.config.load();
    assert_eq!(dp1_applied_b.loaded_at, remove_poll_ts);
    assert_eq!(dp3_applied_b.loaded_at, remove_poll_ts);
    assert_eq!(
        serde_json::to_value(dp1_applied_b.as_ref()).expect("serialize DP1 Step B config"),
        serde_json::to_value(dp3_applied_b.as_ref()).expect("serialize DP3 Step B config"),
        "connected DP1 must converge to the exact complete config of fresh subscriber DP3 after removing private VS"
    );

    dp3_handle.abort();
    dp1_handle.abort();
    server_handle.abort();
}

// ---------------------------------------------------------------------------
// Issue #7639: a CP that has lost its configuration source.
// ---------------------------------------------------------------------------

/// A CP whose `CpConfigSourceFreshness` reads `source_available`; `false`
/// simulates a CP whose database poll is failing (it keeps serving `config`
/// from its cache, as production does).
async fn start_test_cp_server_with_source(
    config: GatewayConfig,
    source_available: bool,
) -> (
    SocketAddr,
    Arc<std::sync::atomic::AtomicBool>,
    tokio::task::JoinHandle<()>,
) {
    let (addr, available, _update_tx, handle) =
        start_test_cp_server_with_source_and_sender(config, source_available).await;
    (addr, available, handle)
}

/// [`start_test_cp_server_with_source`] that also returns the CP's `ferrum`
/// broadcast sender, so a test can push frames on an established stream.
async fn start_test_cp_server_with_source_and_sender(
    config: GatewayConfig,
    source_available: bool,
) -> (
    SocketAddr,
    Arc<std::sync::atomic::AtomicBool>,
    tokio::sync::broadcast::Sender<ferrum_edge::grpc::proto::ConfigUpdate>,
    tokio::task::JoinHandle<()>,
) {
    let config_arc = Arc::new(ArcSwap::new(Arc::new(config)));
    let available = Arc::new(std::sync::atomic::AtomicBool::new(source_available));
    let freshness = Arc::new(
        ferrum_edge::grpc::configsync_lifecycle::CpConfigSourceFreshness::new(
            available.clone(),
            Duration::from_secs(30),
        ),
    );
    let server = CpGrpcServer::builder(config_arc, TEST_JWT_SECRET.to_string())
        .config_source_freshness(freshness)
        .build();
    let update_tx = server.broadcasts().sender_for("ferrum");
    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let handle = tokio::spawn(async move {
        Server::builder()
            .add_service(server.into_service())
            .serve_with_incoming(incoming)
            .await
            .expect("gRPC server failed");
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    (addr, available, update_tx, handle)
}

/// First frame a raw subscriber receives from `addr`.
async fn first_configsync_frame(addr: SocketAddr) -> ferrum_edge::grpc::proto::ConfigUpdate {
    let channel = tonic::transport::Channel::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let token = dp_client::generate_dp_jwt(TEST_JWT_SECRET, "source-probe").unwrap();
    let token_meta: tonic::metadata::MetadataValue<_> = format!("Bearer {token}").parse().unwrap();
    let mut client =
        ferrum_edge::grpc::proto::config_sync_client::ConfigSyncClient::with_interceptor(
            channel,
            move |mut req: tonic::Request<()>| {
                req.metadata_mut()
                    .insert("authorization", token_meta.clone());
                Ok(req)
            },
        );
    let request = tonic::Request::new(ferrum_edge::grpc::proto::SubscribeRequest {
        node_id: "source-probe".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        namespace: "ferrum".to_string(),
        real_ip_header: Some(String::new()),
        backend_egress_policy: None,
    });
    let mut stream = client.subscribe(request).await.unwrap().into_inner();
    timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("first frame")
        .expect("stream ok")
        .expect("a frame")
}

#[tokio::test(flavor = "multi_thread")]
async fn cp_stamps_its_config_source_staleness_on_every_frame() {
    let (healthy_addr, _healthy, _h1) =
        start_test_cp_server_with_source(create_test_config(1), true).await;
    let healthy = first_configsync_frame(healthy_addr).await;
    assert!(!healthy.heartbeat);
    assert_eq!(
        healthy.config_source_stale_ms, 0,
        "a CP whose source is reachable reports 0"
    );

    let (stale_addr, _stale, _h2) =
        start_test_cp_server_with_source(create_test_config(1), false).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    let stale = first_configsync_frame(stale_addr).await;
    assert!(
        stale.config_source_stale_ms >= 30,
        "a CP without its source reports how long since its last sync, got {}",
        stale.config_source_stale_ms
    );

    // A CP built without a source tracker (tests, pre-#7639 wiring) reports 0,
    // which every DP reads as today's behaviour.
    let (plain_addr, _tx, _h3) = start_test_cp_server(create_test_config(1)).await;
    assert_eq!(
        first_configsync_frame(plain_addr)
            .await
            .config_source_stale_ms,
        0
    );
}

/// The issue's multi-CP shape: the primary CP lost its database but keeps its
/// stream up and serves cached config; the fallback reaches the database. The
/// DP must end up on the fallback and apply its config, instead of staying
/// "connected" to the primary forever.
#[tokio::test(flavor = "multi_thread")]
async fn dp_fails_over_from_a_cp_without_its_source_to_one_with_it() {
    let primary_config = create_test_config(1);
    let (primary_addr, _primary_source, _primary_handle) =
        start_test_cp_server_with_source(primary_config, false).await;
    let mut fallback_config = create_test_config(3);
    fallback_config.loaded_at = UtcTimestamp::now();
    let (fallback_addr, _fallback_source, _fallback_handle) =
        start_test_cp_server_with_source(fallback_config, true).await;

    let primary_url = format!("http://{primary_addr}");
    let fallback_url = format!("http://{fallback_addr}");
    let proxy_state = create_test_proxy_state();
    let connection_state = Arc::new(ArcSwap::new(Arc::new(
        DpCpConnectionState::new_disconnected(&primary_url),
    )));
    let ps = proxy_state.clone();
    let cs = connection_state.clone();
    let urls = vec![primary_url.clone(), fallback_url.clone()];
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_stream_timings(
            urls,
            test_secret(),
            ps,
            None,
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            Some(cs),
            None,
            ferrum_edge::grpc::configsync_lifecycle::ConfigSyncStreamTimings::production(),
        )
        .await;
    });

    assert!(
        wait_for_cp_url(&connection_state, &fallback_url, Duration::from_secs(20)).await,
        "the DP must leave a CP that cannot reach its source for one that can"
    );
    assert!(
        wait_for_proxy_count(&proxy_state, 3, Duration::from_secs(20)).await,
        "the DP must apply the fallback CP's config"
    );
    // And stay there: the fallback's source is healthy, so nothing ends the
    // stream (the primary-retry timer is disabled here).
    tokio::time::sleep(Duration::from_secs(2)).await;
    let state = connection_state.load();
    assert_eq!(state.cp_url, fallback_url);
    assert!(state.connected, "the DP stays attached to the healthy CP");

    client_handle.abort();
}

/// With every CP lacking its source there is nothing better to prefer: the DP
/// tries each once, then stays attached to one (the stale bound, not churn,
/// governs) instead of cycling between them.
#[tokio::test(flavor = "multi_thread")]
async fn dp_stays_on_a_cp_when_every_cp_lacks_its_source() {
    let (a_addr, _a_source, _a_handle) =
        start_test_cp_server_with_source(create_test_config(1), false).await;
    let (b_addr, _b_source, _b_handle) =
        start_test_cp_server_with_source(create_test_config(1), false).await;
    let a_url = format!("http://{a_addr}");
    let b_url = format!("http://{b_addr}");
    let proxy_state = create_test_proxy_state();
    let connection_state = Arc::new(ArcSwap::new(Arc::new(
        DpCpConnectionState::new_disconnected(&a_url),
    )));
    let ps = proxy_state.clone();
    let cs = connection_state.clone();
    let urls = vec![a_url.clone(), b_url.clone()];
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_stream_timings(
            urls,
            test_secret(),
            ps,
            None,
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            Some(cs),
            None,
            ferrum_edge::grpc::configsync_lifecycle::ConfigSyncStreamTimings::production(),
        )
        .await;
    });

    assert!(
        wait_for_cp_url(&connection_state, &b_url, Duration::from_secs(20)).await,
        "the DP first leaves the primary in search of a CP with its source"
    );
    assert!(
        wait_for_proxy_count(&proxy_state, 1, Duration::from_secs(20)).await,
        "having found none, it keeps serving the cached config it is given"
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    let state = connection_state.load();
    assert_eq!(
        state.cp_url, b_url,
        "no churn while every CP lacks its source"
    );
    assert!(state.connected);

    client_handle.abort();
}

/// The issue's exact shape: the DP is already connected to a healthy primary
/// and idle when the primary loses its database. Nothing but heartbeats flows
/// on that stream, so the outage must reach the DP on a heartbeat, and the DP
/// must leave for the fallback whose source is reachable (review of #7639).
#[tokio::test(flavor = "multi_thread")]
async fn dp_leaves_an_established_cp_whose_source_goes_down() {
    let (primary_addr, primary_source, primary_tx, _primary_handle) =
        start_test_cp_server_with_source_and_sender(create_test_config(1), true).await;
    let mut fallback_config = create_test_config(3);
    fallback_config.loaded_at = UtcTimestamp::now();
    let (fallback_addr, _fallback_source, _fallback_handle) =
        start_test_cp_server_with_source(fallback_config, true).await;
    let primary_url = format!("http://{primary_addr}");
    let fallback_url = format!("http://{fallback_addr}");
    let proxy_state = create_test_proxy_state();
    let connection_state = Arc::new(ArcSwap::new(Arc::new(
        DpCpConnectionState::new_disconnected(&primary_url),
    )));
    let ps = proxy_state.clone();
    let cs = connection_state.clone();
    let urls = vec![primary_url.clone(), fallback_url.clone()];
    let client_handle = tokio::spawn(async move {
        dp_client::start_dp_client_with_stream_timings(
            urls,
            test_secret(),
            ps,
            None,
            None,
            None,
            None,
            "ferrum".to_string(),
            0,
            Some(cs),
            None,
            ferrum_edge::grpc::configsync_lifecycle::ConfigSyncStreamTimings::production(),
        )
        .await;
    });

    assert!(
        wait_for_proxy_count(&proxy_state, 1, Duration::from_secs(20)).await,
        "the DP applies the healthy primary's config"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(connection_state.load().cp_url, primary_url);

    // The primary's database goes away; it keeps the stream up. Its next
    // heartbeat carries the outage.
    primary_source.store(false, std::sync::atomic::Ordering::Relaxed);
    let heartbeat = ferrum_edge::grpc::proto::ConfigUpdate {
        update_type: 0,
        config_json: String::new(),
        version: String::new(),
        timestamp: UtcTimestamp::now().unix_timestamp(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        trust_bundles_json: String::new(),
        heartbeat: true,
        config_source_stale_ms: 0,
    };
    primary_tx
        .send(heartbeat)
        .expect("heartbeat should broadcast");

    assert!(
        wait_for_cp_url(&connection_state, &fallback_url, Duration::from_secs(20)).await,
        "a heartbeat reporting the primary's source down must move the DP"
    );
    assert!(
        wait_for_proxy_count(&proxy_state, 3, Duration::from_secs(20)).await,
        "the DP must apply the fallback CP's config"
    );

    client_handle.abort();
}
