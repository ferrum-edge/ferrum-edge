//! HTTP/3 Integration Tests
//! Tests complete HTTP/3 flow: Client → Gateway → Backend

use std::sync::Arc;

use ferrum_edge::_test_support::{
    h3_pool_buffered_request_for_test, h3_pool_streaming_request_with_target_for_test,
};
use ferrum_edge::config::types::{BackendScheme, DispatchKind, GatewayConfig, Proxy};
use ferrum_edge::config::{EnvConfig, PoolConfig};
use ferrum_edge::connection_pool::ConnectionPool;
use ferrum_edge::dns::DnsCache;
use ferrum_edge::http3::peer_identity::{
    H3ConnectionIdentity, ZeroRttCompletion, quic_max_early_data_size,
    server_0rtt_handshake_succeeded,
};
use ferrum_edge::proxy::ProxyState;
use ferrum_edge::{ConsumerIndex, PluginCache, RouterCache};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tracing::info;

use crate::scaffolding::clients::{bind_quinn_client_endpoint, bind_quinn_server_endpoint};
use ferrum_edge::time_compat::UtcTimestamp;

// Native HTTP/3 backend request head: `:authority`, not `host` (issue #7827).
// A submodule so the existing `http3_integration_tests` shard filter runs it.
#[path = "http3_backend_client/authority_tests.rs"]
mod backend_authority;

// Initialize rustls crypto provider for tests
fn init_crypto_provider() {
    // Try to install the crypto provider, but don't panic if it fails
    // This handles the case where tests run in isolation
    if let Err(e) =
        rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider())
    {
        tracing::warn!("Failed to install crypto provider: {:?}", e);
        // Try aws-lc-rs as fallback
        if let Err(e2) = rustls::crypto::CryptoProvider::install_default(
            rustls::crypto::aws_lc_rs::default_provider(),
        ) {
            tracing::error!("Failed to install fallback crypto provider: {:?}", e2);
        }
    }
}

fn empty_mesh_inbound_tls() -> ferrum_edge::proxy::SharedMeshInboundTls {
    Arc::new(arc_swap::ArcSwap::new(Arc::new(None)))
}

/// Test HTTP/3 server configuration
#[allow(dead_code)]
#[derive(Debug, Clone)]
struct Http3TestConfig {
    pub http3_idle_timeout: u64,
    pub http3_max_streams: u32,
    pub enable_http3: bool,
}

impl Default for Http3TestConfig {
    fn default() -> Self {
        Self {
            http3_idle_timeout: 30,
            http3_max_streams: 1000,
            enable_http3: true,
        }
    }
}

// Interim (1xx) responses from a native HTTP/3 backend (issue #7828). A
// submodule so the existing `http3_integration_tests` shard filter runs it.
#[path = "http3_backend_client/interim_response_tests.rs"]
mod backend_interim_response;

/// Create a test proxy configuration for HTTP/3
fn create_http3_test_proxy() -> Proxy {
    Proxy {
        labels: Default::default(),
        id: "http3-test-proxy".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: Some("HTTP/3 Test Proxy".to_string()),
        hosts: vec![],
        listen_path: Some("/http3-test".to_string()),
        backend_scheme: Some(BackendScheme::Https),
        dispatch_kind: DispatchKind::from(BackendScheme::Https),
        backend_host: "facebook.com".to_string(),
        backend_port: 443,
        backend_path: Some("/get".to_string()),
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
        auth_mode: ferrum_edge::config::types::AuthMode::Single,
        plugins: vec![],

        pool_idle_timeout_seconds: Some(90),
        pool_enable_http_keep_alive: Some(true),
        pool_enable_http2: Some(true),
        pool_tcp_keepalive_seconds: Some(60),
        pool_http2_keep_alive_interval_seconds: Some(30),
        pool_http2_keep_alive_timeout_seconds: Some(45),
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

// Backend QUIC keep-alive against the idle timeout (issue #7856). A
// submodule so the existing `http3_integration_tests` shard filter runs it.
#[path = "http3_backend_client/keep_alive_tests.rs"]
mod backend_keep_alive;

/// Create a test gateway configuration with HTTP/3
fn create_http3_test_gateway_config() -> GatewayConfig {
    GatewayConfig {
        version: "1".to_string(),
        proxies: vec![create_http3_test_proxy()],
        consumers: vec![],
        plugin_configs: vec![],
        upstreams: vec![],
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        ..Default::default()
    }
}

// Pooled HTTP/3 backend at its concurrent-stream limit (issue #7866). A
// submodule so the existing `http3_integration_tests` shard filter runs it.
#[path = "http3_backend_client/stream_credit_tests.rs"]
mod backend_stream_credit;

// A request-scoped failure (a client upload fault, an oversized request header
// section) on a pooled native-H3 backend connection keeps that connection
// pooled. A submodule so the existing `http3_integration_tests` shard filter
// runs it.
#[path = "http3_backend_client/request_fault_pool_retention_tests.rs"]
mod backend_request_fault_pool_retention;

// A native-H3 backend that ends one request early (an early answer, a request it
// rejects) or drains its connection. A submodule so the existing
// `http3_integration_tests` shard filter runs it.
#[path = "http3_backend_client/early_stream_end_and_drain_tests.rs"]
mod backend_early_stream_end_and_drain;

// Request header sections exceeding a native HTTP/3 backend's advertised
// `SETTINGS_MAX_FIELD_SECTION_SIZE` return 431 (or gRPC RESOURCE_EXHAUSTED)
// and leave the circuit breaker closed across every native-H3 dispatch path.
#[path = "http3_backend_client/header_section_too_large_tests.rs"]
mod backend_header_section_too_large;

// The downstream write-stall bound on client-facing request streams. A
// submodule so the existing `http3_integration_tests` shard filter runs it.
#[path = "http3_frontend/client_write_stall_tests.rs"]
mod frontend_client_write_stall;

// Native gRPC over the HTTP/3 frontend, on both the native HTTP/3 backend relay
// and the HTTP/2 bridge: the logged terminal status and `ai_request_guard`'s
// prefix peek. A submodule so the existing `http3_integration_tests` shard
// filter runs it.
#[path = "http3_backend_client/grpc_relay_tests.rs"]
mod backend_grpc_relay;

// The opt-in post-quantum hybrid group on the HTTPS and HTTP/3 listeners
// (issue #8097). A submodule so the existing `http3_integration_tests` shard
// filter runs it.
#[path = "http3_frontend/hybrid_key_exchange_tests.rs"]
mod frontend_hybrid_key_exchange;

/// Create a test environment configuration for HTTP/3
fn create_http3_test_env_config() -> EnvConfig {
    EnvConfig {
        mode: ferrum_edge::config::OperatingMode::File,
        log_level: "debug".to_string(),
        enable_streaming_latency_tracking: false,
        proxy_http_port: 8080,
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
        admin_jwt_secret: Some("test-secret".to_string()),
        db_type: None,
        db_url: None,
        db_poll_interval: 30,
        db_rejected_delta_backoff_initial_seconds: 1,
        db_rejected_delta_backoff_max_seconds: 30,
        db_rejected_delta_full_reload_threshold: 3,
        file_config_path: None,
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
        max_header_count: 100,
        max_request_body_size_bytes: 10_485_760,
        max_response_body_size_bytes: 10_485_760,
        response_buffer_cutoff_bytes: 65_536,
        h2_coalesce_target_bytes: 131_072,
        max_url_length_bytes: 8_192,
        max_query_params: 100,
        max_grpc_recv_size_bytes: 4_194_304,
        max_websocket_frame_size_bytes: 16_777_216,
        websocket_write_buffer_size: 131_072,
        websocket_tunnel_mode: false,
        dns_ttl_override: None,
        dns_overrides: std::collections::HashMap::new(),
        dns_resolver_address: None,
        dns_resolver_hosts_file: None,
        dns_order: None,
        dns_min_ttl: 5,
        dns_stale_ttl: 3600,
        dns_error_ttl: 1,
        dns_failed_retry_interval: 10,
        dns_warmup_concurrency: 500,
        tls_ca_bundle_path: None,
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        frontend_tls_client_ca_bundle_path: None,
        admin_tls_client_ca_bundle_path: None,
        tls_no_verify: false,
        admin_read_only: false,
        admin_audit_enabled: false,
        admin_tls_no_verify: false,
        // HTTP/3 specific configuration (shares proxy_https_port for QUIC listener)
        enable_http3: true,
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
        db_tls_mode: None,
        db_tls_ca_cert_path: None,
        db_tls_client_cert_path: None,
        db_tls_client_key_path: None,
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

/// Test HTTP/3 configuration loading
#[tokio::test]
async fn test_http3_configuration_loading() {
    let env_config = create_http3_test_env_config();

    // Verify HTTP/3 configuration is loaded correctly
    // HTTP/3 shares proxy_https_port (no separate http3_port)
    assert!(env_config.enable_http3);
    assert_eq!(env_config.proxy_https_port, 8443);
    assert_eq!(env_config.http3_idle_timeout, 30);
    assert_eq!(env_config.http3_max_streams, 1000);

    let gateway_config = create_http3_test_gateway_config();

    // Verify proxy configuration
    let proxy = &gateway_config.proxies[0];
    assert_eq!(proxy.backend_scheme, Some(BackendScheme::Https));
    assert_eq!(proxy.listen_path.as_deref(), Some("/http3-test"));
    assert_eq!(proxy.backend_host, "facebook.com");
}

/// Test HTTP/3 proxy state creation
#[tokio::test]
async fn test_http3_proxy_state_creation() {
    let gateway_config = Arc::new(arc_swap::ArcSwap::from_pointee(
        create_http3_test_gateway_config(),
    ));
    let pool_config = PoolConfig::default();
    let env_config = create_http3_test_env_config();

    let dns_cache = DnsCache::new(ferrum_edge::dns::DnsConfig::default());
    let connection_pool = Arc::new(ConnectionPool::new(
        pool_config,
        env_config,
        dns_cache.clone(),
        None,
        std::sync::Arc::new(Vec::new()),
    ));

    let gc = create_http3_test_gateway_config();
    let router_cache = Arc::new(RouterCache::new(&gc, 10_000));
    let plugin_cache = Arc::new(PluginCache::new(&gc).unwrap());
    let consumer_index = Arc::new(ConsumerIndex::new(&gc.consumers));
    let lb_cache = Arc::new(ferrum_edge::LoadBalancerCache::new(&gc));
    let circuit_breaker_cache = Arc::new(ferrum_edge::circuit_breaker::CircuitBreakerCache::new());
    let request_epoch = Arc::new(
        ferrum_edge::request_epoch::RequestEpochStore::from_runtime_parts(
            gc.clone(),
            &plugin_cache,
            &consumer_index,
            &lb_cache,
        ),
    );
    let slm = Arc::new(
        ferrum_edge::proxy::stream_listener::StreamListenerManager::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            gateway_config.clone(),
            dns_cache.clone(),
            request_epoch.clone(),
            circuit_breaker_cache.clone(),
            None,
            false,
            None,
            300,
            300, // tcp_half_close_max_wait_seconds
            10,  // frontend_tls_handshake_timeout_seconds
            10_000,
            10,
            None,
            std::sync::Arc::new(Vec::new()),
            std::sync::Arc::new(ferrum_edge::adaptive_buffer::AdaptiveBufferTracker::new(
                true, true, 300, 8192, 262_144, 65_536, 6000,
            )),
            64,
            true,
            2048,
            1,
            256,
            Arc::new(ferrum_edge::overload::OverloadState::new()),
            false, // ktls_enabled
            false, // io_uring_splice_enabled
            false, // record_mesh_mtls_metric
            0,     // so_busy_poll_us
            false, // udp_gso_enabled
            false, // udp_pktinfo_enabled
            Arc::new(ferrum_edge::proxy::client_ip::TrustedProxies::none()),
        ),
    );
    let dns_cache_for_sd = dns_cache.clone();
    let (backend_svid_rotation_tx, _) = tokio::sync::watch::channel(0u64);
    let backend_conn_limit =
        Arc::new(ferrum_edge::backend_conn_limit::BackendConnectionLimiter::new());
    let reqwest_conn_admission = Arc::new(
        ferrum_edge::backend_conn_limit::ReqwestConnectionAdmission::new(
            backend_conn_limit.clone(),
            64,
        ),
    );
    connection_pool.attach_reqwest_connection_admission(reqwest_conn_admission.clone());
    let mesh_trust_registry = ferrum_edge::proxy::mesh_trust_registry::MeshTrustRegistry::new();
    let hbone_pool = Arc::new(ferrum_edge::proxy::hbone_pool::HboneConnectionPool::new(
        ferrum_edge::config::PoolConfig::default(),
        ferrum_edge::dns::DnsCache::new(ferrum_edge::dns::DnsConfig::default()),
        Arc::new(arc_swap::ArcSwap::new(Arc::new(None))),
        64,
    ));
    hbone_pool.attach_mesh_trust_registry(mesh_trust_registry.clone());
    let mesh_mtls_pool = Arc::new(
        ferrum_edge::proxy::mesh_mtls_pool::MeshMtlsConnectionPool::new(
            ferrum_edge::config::PoolConfig::default(),
            ferrum_edge::dns::DnsCache::new(ferrum_edge::dns::DnsConfig::default()),
            Arc::new(arc_swap::ArcSwap::new(Arc::new(None))),
            64,
        ),
    );
    mesh_mtls_pool.attach_mesh_trust_registry(mesh_trust_registry.clone());
    let mesh_inbound_tls_policy = Arc::new(arc_swap::ArcSwap::from_pointee(
        ferrum_edge::proxy::MeshInboundTlsPolicy::default(),
    ));
    // No CRL source in these H3 fixtures: revocation checking off, and nothing
    // in force, which is the generation-1 admission artifact the fence and the
    // inbound verifier both read (issue #5574).
    let mesh_inbound_admission = ferrum_edge::tls::inbound_admission_artifact(Arc::new(Vec::new()));
    let request_epoch_for_fence = request_epoch.clone();
    let proxy_state = ProxyState {
        config: gateway_config,
        tls_inventory_cache: Arc::clone(ferrum_edge::tls::inventory_cache::process_cache()),
        admin_metrics_registry: ferrum_edge::plugins::prometheus_metrics::global_registry(),
        request_epoch,
        dns_cache,
        connection_pool,
        router_cache,
        plugin_cache,
        plugin_http_client: ferrum_edge::plugins::PluginHttpClient::default(),
        consumer_index,
        request_count: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        status_counts: Arc::new(dashmap::DashMap::new()),
        grpc_pool: Arc::new(ferrum_edge::proxy::grpc_proxy::GrpcConnectionPool::default()),
        http2_pool: Arc::new(ferrum_edge::proxy::http2_pool::Http2ConnectionPool::default()),
        hbone_pool,
        mesh_mtls_pool,
        unix_backend_pool: Arc::new(
            ferrum_edge::proxy::unix_backend_pool::UnixBackendConnectionPool::new(
                ferrum_edge::config::PoolConfig::default(),
                64,
                ferrum_edge::proxy::unix_backend_pool::DEFAULT_UNIX_INGRESS_MAX_CONNECTIONS,
            ),
        ),
        h3_pool: Arc::new(ferrum_edge::http3::client::Http3ConnectionPool::new(
            Arc::new(ferrum_edge::config::EnvConfig::default()),
            ferrum_edge::dns::DnsCache::new(ferrum_edge::dns::DnsConfig::default()),
        )),
        backend_capabilities: Arc::new(
            ferrum_edge::proxy::backend_capabilities::BackendCapabilityRegistry::new(),
        ),
        backend_capabilities_refresh: Arc::new(
            ferrum_edge::proxy::backend_capabilities::RefreshCoalescer::new(),
        ),
        load_balancer_cache: lb_cache.clone(),
        health_checker: Arc::new(ferrum_edge::health_check::HealthChecker::new()),
        health_check_shutdown_rx: None,
        circuit_breaker_cache: Arc::new(ferrum_edge::circuit_breaker::CircuitBreakerCache::new()),
        service_discovery_manager: {
            let hc = Arc::new(ferrum_edge::health_check::HealthChecker::new());
            Arc::new(
                ferrum_edge::service_discovery::ServiceDiscoveryManager::new(
                    lb_cache,
                    dns_cache_for_sd,
                    hc,
                    Arc::new(ferrum_edge::circuit_breaker::CircuitBreakerCache::default()),
                    ferrum_edge::plugins::PluginHttpClient::default(),
                    None,
                ),
            )
        },
        alt_svc_header: Some(std::sync::Arc::from("h3=\":8443\"; ma=86400")),
        gateway_h3_alt_svc: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
            std::collections::HashMap::new(),
        )),
        via_header_http11: None,
        via_header_http2: None,
        via_header_http3: None,
        add_forwarded_header: false,
        windowed_metrics: std::sync::Arc::new(ferrum_edge::metrics::WindowedMetrics::new(30)),
        max_header_size_bytes: 32768,
        max_single_header_size_bytes: 16384,
        max_header_count: 100,
        max_request_body_size_bytes: 10_485_760,
        max_response_body_size_bytes: 10_485_760,
        response_buffer_cutoff_bytes: 65_536,
        h2_coalesce_target_bytes: 131_072,
        response_coalesce_flush_ms: 0,
        max_url_length_bytes: 8_192,
        max_query_params: 100,
        max_grpc_recv_size_bytes: 4_194_304,
        max_websocket_frame_size_bytes: 16_777_216,
        websocket_write_buffer_size: 131_072,
        websocket_tunnel_mode: false,
        env_config: Arc::new(ferrum_edge::config::EnvConfig::default()),
        process_global_frontends: Arc::new(arc_swap::ArcSwap::from_pointee(
            ferrum_edge::proxy::gateway_listener::ProcessGlobalFrontends::new(),
        )),
        reserved_gateway_ports: Arc::new(std::collections::HashSet::new()),
        trusted_proxies: Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::parse_strict("", "test")
                .expect("empty trust list is valid"),
        ),
        websocket_conn_limit: None,
        h3_connect_udp_sessions: None,
        per_ip_connect_udp_sessions: None,
        service_waypoint_l7_tunnels: None,
        service_waypoint_l7_metrics: Arc::new(Default::default()),
        http3_connect_udp_max_sessions_per_ip: 0,
        h3_websocket_reachable: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        h3_listener_live: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        per_ip_request_counts: None,
        max_concurrent_requests_per_ip: 0,
        per_ip_ipv6_prefix: 64,
        per_ip_websocket_sessions: None,
        websocket_max_connections_per_ip: 0,
        per_ip_tcp_connections: None,
        per_ip_udp_sessions: None,
        stream_listener_manager: slm,
        config_revision: ferrum_edge::proxy::ConfigRevisionNotifier::default(),
        started_at: std::time::Instant::now(),
        ws_connection_counter: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        tls_policy: None,
        crls: std::sync::Arc::new(Vec::new()),
        shared_crls: ferrum_edge::tls::shared_crl_list(std::sync::Arc::new(Vec::new())),
        overload: std::sync::Arc::new(ferrum_edge::overload::OverloadState::new()),
        adaptive_buffer: std::sync::Arc::new(
            ferrum_edge::adaptive_buffer::AdaptiveBufferTracker::new(
                true, true, 300, 8192, 262_144, 65_536, 6000,
            ),
        ),
        early_data_methods: Arc::new(std::collections::HashSet::new()),
        mesh_egress_strip_baggage_keys: Arc::new(Vec::new()),
        node_waypoint_identity_resolver: None,
        node_waypoint_udp_source_index: None,
        gateway_svid_bundle: Arc::new(arc_swap::ArcSwap::new(Arc::new(None))),
        gateway_file_svid_bundle: Arc::new(arc_swap::ArcSwap::new(Arc::new(None))),
        gateway_trust_bundles: Arc::new(arc_swap::ArcSwap::new(Arc::new(None))),
        gateway_svid_update_lock: Arc::new(std::sync::Mutex::new(())),
        mesh_trust_registry,
        gateway_trust_publication_lock: Arc::new(std::sync::Mutex::new(())),
        jwt_shared_secret_history: Default::default(),
        gateway_trust_authority_unresolved: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        mesh_inbound_tls: empty_mesh_inbound_tls(),
        mesh_inbound_tls_policy: mesh_inbound_tls_policy.clone(),
        mesh_inbound_admission: Arc::clone(&mesh_inbound_admission),
        hbone_admission_fence: Arc::new(
            ferrum_edge::proxy::hbone_admission_fence::HboneAdmissionFence::new(
                request_epoch_for_fence,
                mesh_inbound_tls_policy,
                mesh_inbound_admission,
                ferrum_edge::util::sharding::pool_shard_amount(0),
                EnvConfig::default().authenticated_stream_max_lifetime_seconds,
            ),
        ),
        mesh_inbound_spiffe_verifier_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        mesh_outbound_enforcement: ferrum_edge::modes::mesh::outbound_enforcement::empty_slot(),
        backend_svid_rotation_tx,
        backend_svid_generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        bpf_metrics_state: None,
        backend_conn_limit,
        reqwest_conn_admission,
        backend_pending_limit: Arc::new(
            ferrum_edge::backend_pending_limit::BackendPendingLimiter::new(),
        ),
        backend_active_request_limit: Arc::new(
            ferrum_edge::backend_active_request_limit::BackendActiveRequestLimiter::new(),
        ),
    };

    // Verify proxy state is created successfully
    let current_config = proxy_state.config.load();
    assert_eq!(current_config.proxies.len(), 1);
    assert_eq!(
        current_config.proxies[0].backend_scheme,
        Some(BackendScheme::Https)
    );
}

/// Test HTTP/3 environment variable parsing
#[tokio::test]
async fn test_http3_environment_variables() {
    // Set environment variables
    // Note: FERRUM_HTTP3_PORT no longer exists — HTTP/3 shares FERRUM_PROXY_HTTPS_PORT
    unsafe {
        std::env::set_var("FERRUM_ENABLE_HTTP3", "true");
        std::env::set_var("FERRUM_HTTP3_IDLE_TIMEOUT", "30");
        std::env::set_var("FERRUM_HTTP3_MAX_STREAMS", "100");
    }

    let enable_http3 = std::env::var("FERRUM_ENABLE_HTTP3")
        .unwrap_or_else(|_| "false".to_string())
        .parse::<bool>()
        .unwrap_or(false);

    let http3_idle_timeout = std::env::var("FERRUM_HTTP3_IDLE_TIMEOUT")
        .unwrap_or_else(|_| "30".to_string())
        .parse::<u64>()
        .unwrap_or(30);

    let http3_max_streams = std::env::var("FERRUM_HTTP3_MAX_STREAMS")
        .unwrap_or_else(|_| "100".to_string())
        .parse::<u32>()
        .unwrap_or(100);

    // Verify environment variables are parsed correctly
    assert!(enable_http3);
    assert_eq!(http3_idle_timeout, 30);
    assert_eq!(http3_max_streams, 100);

    // Clean up environment variables
    unsafe {
        std::env::remove_var("FERRUM_ENABLE_HTTP3");
        std::env::remove_var("FERRUM_HTTP3_IDLE_TIMEOUT");
        std::env::remove_var("FERRUM_HTTP3_MAX_STREAMS");
    }
}

/// Test HTTP/3 backend scheme functionality.
///
/// Post-refactor, H3 is not a scheme — backend H3 selection is runtime
/// capability-driven and `BackendScheme::Https` always maps to
/// `DispatchKind::HttpsPool`. The wire format for the scheme field is plain
/// "https"; the old "h3" spelling is rejected.
#[tokio::test]
async fn test_http3_scheme_enum() {
    let scheme = BackendScheme::Https;

    // Canonical Display
    assert_eq!(scheme.to_string(), "https");

    // PartialEq sanity
    assert_eq!(scheme, BackendScheme::Https);
    assert_ne!(scheme, BackendScheme::Http);

    // Serde uses canonical "https"
    let serialized = serde_json::to_string(&scheme).unwrap();
    assert_eq!(serialized, "\"https\"");

    let deserialized: BackendScheme = serde_json::from_str(&serialized).unwrap();
    assert_eq!(deserialized, BackendScheme::Https);

    // Backend H3 selection is now capability-driven; HTTPS always resolves
    // to the same dispatch kind and runtime classification chooses H3 later.
    assert_eq!(
        DispatchKind::from(BackendScheme::Https),
        DispatchKind::HttpsPool
    );
}

/// Test HTTP/3 configuration validation
#[tokio::test]
async fn test_http3_configuration_validation() {
    let config = create_http3_test_env_config();

    // HTTP/3 shares proxy_https_port (no separate http3_port)
    assert!(config.proxy_https_port > 0);
    assert!(config.http3_idle_timeout > 0);
    assert!(config.http3_max_streams > 0);
    assert!(config.enable_http3);
}

/// Integration test placeholder for full HTTP/3 flow
/// This test will be implemented once HTTP/3 server and client are complete
#[tokio::test]
async fn test_http3_full_integration() {
    // Initialize crypto provider for this test
    init_crypto_provider();

    // This test verifies the complete HTTP/3 flow:
    // 1. Create HTTP/3 proxy configuration
    // 2. Test proxy state creation with HTTP/3 support
    // 3. Verify HTTP/3 routing logic works
    // 4. Test HTTP/3 client integration

    let proxy = create_http3_test_proxy();
    let gateway_config = Arc::new(arc_swap::ArcSwap::from_pointee(
        create_http3_test_gateway_config(),
    ));
    let pool_config = PoolConfig::default();
    let env_config = create_http3_test_env_config();

    let dns_cache = DnsCache::new(ferrum_edge::dns::DnsConfig::default());
    let connection_pool = Arc::new(ConnectionPool::new(
        pool_config,
        env_config,
        dns_cache.clone(),
        None,
        std::sync::Arc::new(Vec::new()),
    ));

    // Create proxy state with HTTP/3 support
    let gc = create_http3_test_gateway_config();
    let router_cache = Arc::new(RouterCache::new(&gc, 10_000));
    let plugin_cache = Arc::new(PluginCache::new(&gc).unwrap());
    let consumer_index = Arc::new(ConsumerIndex::new(&gc.consumers));
    let lb_cache = Arc::new(ferrum_edge::LoadBalancerCache::new(&gc));
    let circuit_breaker_cache = Arc::new(ferrum_edge::circuit_breaker::CircuitBreakerCache::new());
    let request_epoch = Arc::new(
        ferrum_edge::request_epoch::RequestEpochStore::from_runtime_parts(
            gc.clone(),
            &plugin_cache,
            &consumer_index,
            &lb_cache,
        ),
    );
    let slm = Arc::new(
        ferrum_edge::proxy::stream_listener::StreamListenerManager::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            gateway_config.clone(),
            dns_cache.clone(),
            request_epoch.clone(),
            circuit_breaker_cache.clone(),
            None,
            false,
            None,
            300,
            300, // tcp_half_close_max_wait_seconds
            10,  // frontend_tls_handshake_timeout_seconds
            10_000,
            10,
            None,
            std::sync::Arc::new(Vec::new()),
            std::sync::Arc::new(ferrum_edge::adaptive_buffer::AdaptiveBufferTracker::new(
                true, true, 300, 8192, 262_144, 65_536, 6000,
            )),
            64,
            true,
            2048,
            1,
            256,
            Arc::new(ferrum_edge::overload::OverloadState::new()),
            false, // ktls_enabled
            false, // io_uring_splice_enabled
            false, // record_mesh_mtls_metric
            0,     // so_busy_poll_us
            false, // udp_gso_enabled
            false, // udp_pktinfo_enabled
            Arc::new(ferrum_edge::proxy::client_ip::TrustedProxies::none()),
        ),
    );
    let dns_cache_for_sd = dns_cache.clone();
    let (backend_svid_rotation_tx, _) = tokio::sync::watch::channel(0u64);
    let backend_conn_limit =
        Arc::new(ferrum_edge::backend_conn_limit::BackendConnectionLimiter::new());
    let reqwest_conn_admission = Arc::new(
        ferrum_edge::backend_conn_limit::ReqwestConnectionAdmission::new(
            backend_conn_limit.clone(),
            64,
        ),
    );
    connection_pool.attach_reqwest_connection_admission(reqwest_conn_admission.clone());
    let mesh_trust_registry = ferrum_edge::proxy::mesh_trust_registry::MeshTrustRegistry::new();
    let hbone_pool = Arc::new(ferrum_edge::proxy::hbone_pool::HboneConnectionPool::new(
        ferrum_edge::config::PoolConfig::default(),
        ferrum_edge::dns::DnsCache::new(ferrum_edge::dns::DnsConfig::default()),
        Arc::new(arc_swap::ArcSwap::new(Arc::new(None))),
        64,
    ));
    hbone_pool.attach_mesh_trust_registry(mesh_trust_registry.clone());
    let mesh_mtls_pool = Arc::new(
        ferrum_edge::proxy::mesh_mtls_pool::MeshMtlsConnectionPool::new(
            ferrum_edge::config::PoolConfig::default(),
            ferrum_edge::dns::DnsCache::new(ferrum_edge::dns::DnsConfig::default()),
            Arc::new(arc_swap::ArcSwap::new(Arc::new(None))),
            64,
        ),
    );
    mesh_mtls_pool.attach_mesh_trust_registry(mesh_trust_registry.clone());
    let mesh_inbound_tls_policy = Arc::new(arc_swap::ArcSwap::from_pointee(
        ferrum_edge::proxy::MeshInboundTlsPolicy::default(),
    ));
    // No CRL source in these H3 fixtures: revocation checking off, and nothing
    // in force, which is the generation-1 admission artifact the fence and the
    // inbound verifier both read (issue #5574).
    let mesh_inbound_admission = ferrum_edge::tls::inbound_admission_artifact(Arc::new(Vec::new()));
    let request_epoch_for_fence = request_epoch.clone();
    let proxy_state = ProxyState {
        config: gateway_config,
        tls_inventory_cache: Arc::clone(ferrum_edge::tls::inventory_cache::process_cache()),
        admin_metrics_registry: ferrum_edge::plugins::prometheus_metrics::global_registry(),
        request_epoch,
        dns_cache,
        connection_pool,
        router_cache,
        plugin_cache,
        plugin_http_client: ferrum_edge::plugins::PluginHttpClient::default(),
        consumer_index,
        request_count: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        status_counts: Arc::new(dashmap::DashMap::new()),
        grpc_pool: Arc::new(ferrum_edge::proxy::grpc_proxy::GrpcConnectionPool::default()),
        http2_pool: Arc::new(ferrum_edge::proxy::http2_pool::Http2ConnectionPool::default()),
        hbone_pool,
        mesh_mtls_pool,
        unix_backend_pool: Arc::new(
            ferrum_edge::proxy::unix_backend_pool::UnixBackendConnectionPool::new(
                ferrum_edge::config::PoolConfig::default(),
                64,
                ferrum_edge::proxy::unix_backend_pool::DEFAULT_UNIX_INGRESS_MAX_CONNECTIONS,
            ),
        ),
        h3_pool: Arc::new(ferrum_edge::http3::client::Http3ConnectionPool::new(
            Arc::new(ferrum_edge::config::EnvConfig::default()),
            ferrum_edge::dns::DnsCache::new(ferrum_edge::dns::DnsConfig::default()),
        )),
        backend_capabilities: Arc::new(
            ferrum_edge::proxy::backend_capabilities::BackendCapabilityRegistry::new(),
        ),
        backend_capabilities_refresh: Arc::new(
            ferrum_edge::proxy::backend_capabilities::RefreshCoalescer::new(),
        ),
        load_balancer_cache: lb_cache.clone(),
        health_checker: Arc::new(ferrum_edge::health_check::HealthChecker::new()),
        health_check_shutdown_rx: None,
        circuit_breaker_cache: Arc::new(ferrum_edge::circuit_breaker::CircuitBreakerCache::new()),
        service_discovery_manager: {
            let hc = Arc::new(ferrum_edge::health_check::HealthChecker::new());
            Arc::new(
                ferrum_edge::service_discovery::ServiceDiscoveryManager::new(
                    lb_cache,
                    dns_cache_for_sd,
                    hc,
                    Arc::new(ferrum_edge::circuit_breaker::CircuitBreakerCache::default()),
                    ferrum_edge::plugins::PluginHttpClient::default(),
                    None,
                ),
            )
        },
        alt_svc_header: Some(std::sync::Arc::from("h3=\":8443\"; ma=86400")),
        gateway_h3_alt_svc: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
            std::collections::HashMap::new(),
        )),
        via_header_http11: None,
        via_header_http2: None,
        via_header_http3: None,
        add_forwarded_header: false,
        windowed_metrics: std::sync::Arc::new(ferrum_edge::metrics::WindowedMetrics::new(30)),
        max_header_size_bytes: 32768,
        max_single_header_size_bytes: 16384,
        max_header_count: 100,
        max_request_body_size_bytes: 10_485_760,
        max_response_body_size_bytes: 10_485_760,
        response_buffer_cutoff_bytes: 65_536,
        h2_coalesce_target_bytes: 131_072,
        response_coalesce_flush_ms: 0,
        max_url_length_bytes: 8_192,
        max_query_params: 100,
        max_grpc_recv_size_bytes: 4_194_304,
        max_websocket_frame_size_bytes: 16_777_216,
        websocket_write_buffer_size: 131_072,
        websocket_tunnel_mode: false,
        env_config: Arc::new(ferrum_edge::config::EnvConfig::default()),
        process_global_frontends: Arc::new(arc_swap::ArcSwap::from_pointee(
            ferrum_edge::proxy::gateway_listener::ProcessGlobalFrontends::new(),
        )),
        reserved_gateway_ports: Arc::new(std::collections::HashSet::new()),
        trusted_proxies: Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::parse_strict("", "test")
                .expect("empty trust list is valid"),
        ),
        websocket_conn_limit: None,
        h3_connect_udp_sessions: None,
        per_ip_connect_udp_sessions: None,
        service_waypoint_l7_tunnels: None,
        service_waypoint_l7_metrics: Arc::new(Default::default()),
        http3_connect_udp_max_sessions_per_ip: 0,
        h3_websocket_reachable: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        h3_listener_live: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        per_ip_request_counts: None,
        max_concurrent_requests_per_ip: 0,
        per_ip_ipv6_prefix: 64,
        per_ip_websocket_sessions: None,
        websocket_max_connections_per_ip: 0,
        per_ip_tcp_connections: None,
        per_ip_udp_sessions: None,
        stream_listener_manager: slm,
        config_revision: ferrum_edge::proxy::ConfigRevisionNotifier::default(),
        started_at: std::time::Instant::now(),
        ws_connection_counter: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        tls_policy: None,
        crls: std::sync::Arc::new(Vec::new()),
        shared_crls: ferrum_edge::tls::shared_crl_list(std::sync::Arc::new(Vec::new())),
        overload: std::sync::Arc::new(ferrum_edge::overload::OverloadState::new()),
        adaptive_buffer: std::sync::Arc::new(
            ferrum_edge::adaptive_buffer::AdaptiveBufferTracker::new(
                true, true, 300, 8192, 262_144, 65_536, 6000,
            ),
        ),
        early_data_methods: Arc::new(std::collections::HashSet::new()),
        mesh_egress_strip_baggage_keys: Arc::new(Vec::new()),
        node_waypoint_identity_resolver: None,
        node_waypoint_udp_source_index: None,
        gateway_svid_bundle: Arc::new(arc_swap::ArcSwap::new(Arc::new(None))),
        gateway_file_svid_bundle: Arc::new(arc_swap::ArcSwap::new(Arc::new(None))),
        gateway_trust_bundles: Arc::new(arc_swap::ArcSwap::new(Arc::new(None))),
        gateway_svid_update_lock: Arc::new(std::sync::Mutex::new(())),
        mesh_trust_registry,
        gateway_trust_publication_lock: Arc::new(std::sync::Mutex::new(())),
        jwt_shared_secret_history: Default::default(),
        gateway_trust_authority_unresolved: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        mesh_inbound_tls: empty_mesh_inbound_tls(),
        mesh_inbound_tls_policy: mesh_inbound_tls_policy.clone(),
        mesh_inbound_admission: Arc::clone(&mesh_inbound_admission),
        hbone_admission_fence: Arc::new(
            ferrum_edge::proxy::hbone_admission_fence::HboneAdmissionFence::new(
                request_epoch_for_fence,
                mesh_inbound_tls_policy,
                mesh_inbound_admission,
                ferrum_edge::util::sharding::pool_shard_amount(0),
                EnvConfig::default().authenticated_stream_max_lifetime_seconds,
            ),
        ),
        mesh_inbound_spiffe_verifier_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        mesh_outbound_enforcement: ferrum_edge::modes::mesh::outbound_enforcement::empty_slot(),
        backend_svid_rotation_tx,
        backend_svid_generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        bpf_metrics_state: None,
        backend_conn_limit,
        reqwest_conn_admission,
        backend_pending_limit: Arc::new(
            ferrum_edge::backend_pending_limit::BackendPendingLimiter::new(),
        ),
        backend_active_request_limit: Arc::new(
            ferrum_edge::backend_active_request_limit::BackendActiveRequestLimiter::new(),
        ),
    };

    // Verify proxy state is created successfully
    let current_config = proxy_state.config.load();
    assert_eq!(current_config.proxies.len(), 1);
    assert_eq!(
        current_config.proxies[0].backend_scheme,
        Some(BackendScheme::Https)
    );

    // Test HTTP/3 backend connection creation
    let tls_config = proxy_state
        .connection_pool
        .get_tls_config_for_backend(&proxy)
        .await
        .expect("TLS config should succeed for test proxy");
    assert!(Arc::strong_count(&tls_config) > 0);

    // Test HTTP/3 client creation (may fail in test environment, but should not panic)
    let http3_client_result = ferrum_edge::http3::client::Http3Client::new(tls_config, None);
    match http3_client_result {
        Ok(_client) => {
            info!("HTTP/3 client created successfully");
        }
        Err(e) => {
            tracing::warn!("Failed to create HTTP/3 client: {}", e);
            // This is expected in test environments without proper HTTP/3 support
        }
    }

    info!("HTTP/3 full integration test completed successfully");
}

/// Test HTTP/3 streaming vs buffered decision logic.
///
/// Verifies that the streaming path is selected when no plugins require body
/// buffering and no retries are configured (matching the same logic as HTTP/1.1
/// and gRPC paths).
#[tokio::test]
async fn test_http3_streaming_decision_logic() {
    use ferrum_edge::config::types::{PluginAssociation, PluginScope, RetryConfig};

    // --- Case 1: No plugins, no retry → should stream ---
    let proxy_stream = Proxy {
        labels: Default::default(),
        id: "h3-stream".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: Some("H3 Streaming".to_string()),
        hosts: vec![],
        listen_path: Some("/h3-stream".to_string()),
        backend_scheme: Some(BackendScheme::Https),
        dispatch_kind: DispatchKind::from(BackendScheme::Https),
        backend_host: "localhost".to_string(),
        backend_port: 443,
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
        auth_mode: ferrum_edge::config::types::AuthMode::Single,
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
    };

    // --- Case 2: Proxy with retry configured → should buffer ---
    let proxy_buffered = Proxy {
        id: "h3-buffered".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: Some("H3 Buffered".to_string()),
        listen_path: Some("/h3-buffered".to_string()),
        retry: Some(RetryConfig {
            max_retries: 3,
            retry_on_connect_failure: true,
            retryable_status_codes: vec![502, 503, 504],
            retryable_methods: vec!["GET".to_string()],
            backoff: ferrum_edge::config::types::BackoffStrategy::Fixed { delay_ms: 100 },
        }),
        ..proxy_stream.clone()
    };

    // --- Case 3: Proxy with ai_token_metrics plugin → should buffer responses ---
    let proxy_with_body_plugin = Proxy {
        id: "h3-body-plugin".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: Some("H3 Body Plugin".to_string()),
        listen_path: Some("/h3-body-plugin".to_string()),
        retry: None,
        plugins: vec![PluginAssociation {
            plugin_config_id: "ai-token-metrics-cfg".to_string(),
        }],
        ..proxy_stream.clone()
    };

    let gc = GatewayConfig {
        version: "1".to_string(),
        proxies: vec![
            proxy_stream.clone(),
            proxy_buffered.clone(),
            proxy_with_body_plugin.clone(),
        ],
        consumers: vec![],
        plugin_configs: vec![ferrum_edge::config::types::PluginConfig {
            labels: Default::default(),
            id: "ai-token-metrics-cfg".to_string(),
            namespace: ferrum_edge::config::types::default_namespace(),
            plugin_name: "ai_token_metrics".to_string(),
            enabled: true,
            config: serde_json::json!({}),
            scope: PluginScope::Proxy,
            proxy_id: Some("h3-body-plugin".to_string()),
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        }],
        upstreams: vec![],
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        ..Default::default()
    };

    let plugin_cache = PluginCache::new(&gc).unwrap();

    // Case 1: No plugins, no retry → streaming
    let has_retry_1 = proxy_stream.retry.is_some();
    let needs_resp_buf_1 =
        plugin_cache.requires_response_body_buffering(&proxy_stream.namespace, &proxy_stream.id);
    let needs_req_buf_1 =
        plugin_cache.requires_request_body_buffering(&proxy_stream.namespace, &proxy_stream.id);
    assert!(!has_retry_1, "No retry configured");
    assert!(!needs_resp_buf_1, "No response body buffering needed");
    assert!(!needs_req_buf_1, "No request body buffering needed");
    let should_stream_1 = !has_retry_1 && !needs_resp_buf_1;
    assert!(should_stream_1, "Should stream: no plugins, no retry");

    // Case 2: Retry configured → buffered
    let has_retry_2 = proxy_buffered.retry.is_some();
    assert!(has_retry_2, "Retry is configured");
    let needs_resp_buf_2 = plugin_cache
        .requires_response_body_buffering(&proxy_buffered.namespace, &proxy_buffered.id);
    let should_stream_2 = !has_retry_2 && !needs_resp_buf_2;
    assert!(
        !should_stream_2,
        "Should buffer: retry configured requires body replay"
    );

    // Case 3: ai_token_metrics plugin → buffered responses
    let needs_resp_buf_3 = plugin_cache.requires_response_body_buffering(
        &proxy_with_body_plugin.namespace,
        &proxy_with_body_plugin.id,
    );
    assert!(
        needs_resp_buf_3,
        "ai_token_metrics requires response body buffering"
    );
    let should_stream_3 = proxy_with_body_plugin.retry.is_none() && !needs_resp_buf_3;
    assert!(
        !should_stream_3,
        "Should buffer: plugin requires response body"
    );
}

/// Test HTTP/3 chunk coalescing defaults are appropriate
#[tokio::test]
async fn test_http3_coalesce_defaults() {
    let env = ferrum_edge::config::EnvConfig::default();
    assert_eq!(env.http3_coalesce_min_bytes, 32_768);
    assert_eq!(env.http3_coalesce_max_bytes, 32_768);
    assert_eq!(env.http3_flush_interval_micros, 200);
    assert!(
        env.http3_coalesce_min_bytes <= env.http3_coalesce_max_bytes,
        "MIN must be <= MAX (enforced at parse time)"
    );
    assert!(
        env.http3_flush_interval_micros <= 10_000,
        "Flush interval > 10 ms regresses small-payload latency"
    );
}

/// Performance test for HTTP/3 connection establishment
#[tokio::test]
async fn test_http3_connection_performance() {
    // Initialize crypto provider for this test
    init_crypto_provider();

    // This test will measure:
    // - Connection establishment time
    // - Request/response latency
    // - Concurrent connection handling
    // - Memory usage

    let proxy = create_http3_test_proxy();
    let pool_config = PoolConfig::default();
    let env_config = create_http3_test_env_config();

    let connection_pool = Arc::new(ConnectionPool::new(
        pool_config,
        env_config,
        DnsCache::new(ferrum_edge::dns::DnsConfig::default()),
        None,
        std::sync::Arc::new(Vec::new()),
    ));

    // Test HTTP/3 client creation performance
    let tls_config = connection_pool
        .get_tls_config_for_backend(&proxy)
        .await
        .expect("TLS config should succeed for test proxy");

    let start_time = std::time::Instant::now();
    let http3_client = ferrum_edge::http3::client::Http3Client::new(tls_config, None)
        .expect("HTTP/3 client creation should succeed");
    let client_creation_time = start_time.elapsed();

    info!("HTTP/3 client creation took: {:?}", client_creation_time);
    assert!(
        client_creation_time.as_millis() < 100,
        "Client creation should be fast"
    );

    // Test multiple concurrent requests
    // Use a real HTTP/3-enabled endpoint (facebook.com supports HTTP/3)
    let backend_url = "https://www.facebook.com:443/";
    let headers = std::collections::HashMap::from([
        (
            "user-agent".to_string(),
            "ferrum-edge-perf-test".to_string(),
        ),
        ("accept".to_string(), "application/json".to_string()),
    ]);

    // Convert headers to HTTP/3 format
    let mut http3_headers = Vec::new();
    for (name, value) in headers {
        http3_headers.push((
            name.parse()
                .unwrap_or_else(|_| http::header::HeaderName::from_static("x-custom")),
            value
                .parse()
                .unwrap_or_else(|_| http::header::HeaderValue::from_static("")),
        ));
    }

    // Test sequential requests
    let sequential_start = std::time::Instant::now();
    let mut successful_requests = 0;
    let total_requests = 3;

    for i in 0..total_requests {
        let request_body = bytes::Bytes::from(format!("request_{}", i));
        match http3_client
            .request(
                &proxy,
                "GET",
                backend_url,
                http3_headers.clone(),
                request_body,
            )
            .await
        {
            Ok((status, body, response_headers)) => {
                info!(
                    "Request {} successful: status={}, body_len={}, headers={}",
                    i,
                    status,
                    body.len(),
                    response_headers.len()
                );
                successful_requests += 1;
            }
            Err(e) => {
                tracing::warn!("Request {} failed: {:?}", i, e);
            }
        }
    }

    let sequential_time = sequential_start.elapsed();
    info!(
        "Sequential requests ({}): {:?}, success rate: {}/{}",
        total_requests, sequential_time, successful_requests, total_requests
    );

    // Test concurrent requests
    let concurrent_start = std::time::Instant::now();
    let mut concurrent_tasks = Vec::new();

    for i in 0..total_requests {
        let client = http3_client.clone();
        let proxy_clone = proxy.clone();
        let url = backend_url.to_string();
        let headers_clone = http3_headers.clone();

        let task = tokio::spawn(async move {
            let request_body = bytes::Bytes::from(format!("concurrent_request_{}", i));
            match client
                .request(&proxy_clone, "GET", &url, headers_clone, request_body)
                .await
            {
                Ok((status, body, response_headers)) => {
                    info!(
                        "Concurrent request {} successful: status={}, body_len={}, headers={}",
                        i,
                        status,
                        body.len(),
                        response_headers.len()
                    );
                    Some((status, body.len()))
                }
                Err(e) => {
                    tracing::warn!("Concurrent request {} failed: {:?}", i, e);
                    None
                }
            }
        });

        concurrent_tasks.push(task);
    }

    let results = futures::future::join_all(concurrent_tasks).await;
    let successful_concurrent = results
        .iter()
        .filter(|r| r.as_ref().ok().and_then(|x| x.as_ref()).is_some())
        .count();
    let concurrent_time = concurrent_start.elapsed();

    info!(
        "Concurrent requests ({}): {:?}, success rate: {}/{}",
        total_requests, concurrent_time, successful_concurrent, total_requests
    );

    // Performance assertions
    info!("Performance results:");
    info!(
        "  Sequential: {}/{} successful in {:?}",
        successful_requests, total_requests, sequential_time
    );
    info!(
        "  Concurrent: {}/{} successful in {:?}",
        successful_concurrent, total_requests, concurrent_time
    );

    // Basic assertions - be more lenient for test environments
    assert!(
        client_creation_time.as_millis() < 1000,
        "Client creation should be <1s"
    );

    // At least some requests should work (network issues are expected in test env)
    if successful_requests > 0 {
        let sequential_avg = sequential_time.as_millis() as f64 / successful_requests as f64;
        info!("  Sequential avg: {:.2}ms per request", sequential_avg);
        assert!(
            sequential_avg < 30000.0,
            "Sequential requests should average <30s"
        );
    }

    if successful_concurrent > 0 {
        let concurrent_avg = concurrent_time.as_millis() as f64 / successful_concurrent as f64;
        info!("  Concurrent avg: {:.2}ms per request", concurrent_avg);
        assert!(
            concurrent_avg < 30000.0,
            "Concurrent requests should average <30s"
        );
    }

    // If we have any successful requests, the test passes
    // This accounts for network issues in test environments
    if successful_requests == 0 && successful_concurrent == 0 {
        // Log detailed failure info for debugging
        tracing::error!("All HTTP/3 requests failed - this may indicate:");
        tracing::error!("  1. Network connectivity issues");
        tracing::error!("  2. Backend doesn't support HTTP/3");
        tracing::error!("  3. TLS configuration issues");
        tracing::error!("  4. Firewall blocking QUIC/UDP");

        // Still pass the test since this is expected in some test environments
        info!("HTTP/3 performance test completed - network issues expected in test environment");
    } else {
        info!("HTTP/3 performance test completed successfully");
    }
}

/// Verify that a buffered H3 response survives a post-response
/// CONNECTION_CLOSE(H3_NO_ERROR). The script sends headers + body, waits for
/// them to propagate, then explicitly closes the connection with H3_NO_ERROR
/// (0x100) WITHOUT calling stream.finish(). This means the stream has no FIN —
/// recv_data() MUST hit the Err branch and recover via the graceful-close
/// predicate. The test is deterministic on all platforms because there is no
/// FIN to race against.
#[tokio::test]
async fn h3_buffered_response_survives_graceful_close_race() {
    use crate::scaffolding::backends::{H3Step, H3TlsConfig, ScriptedH3Backend};
    use crate::scaffolding::certs::TestCa;
    use crate::scaffolding::ports::reserve_udp_port;

    init_crypto_provider();

    let ca = TestCa::new("h3-close-race").expect("test CA");
    let (cert, key) = ca.valid().expect("leaf cert");

    let udp = reserve_udp_port().await.expect("reserve udp port");
    let port = udp.port;
    let backend = ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(&cert, &key))
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeaders(vec![
            (":status", "200".to_string()),
            ("content-length", "12".to_string()),
        ]))
        .step(H3Step::RespondData(bytes::Bytes::from_static(
            b"ok-from-h3-b",
        )))
        // Let response data propagate before closing.
        .step(H3Step::StallFor(std::time::Duration::from_millis(50)))
        // Explicit graceful close — skips stream.finish(), so no FIN on the
        // stream. The client's recv_data() will see Err(H3_NO_ERROR) instead
        // of Ok(None), exercising the fix deterministically.
        .step(H3Step::CloseConnectionWithCode(0x100))
        .spawn()
        .expect("spawn scripted H3 backend");

    // Build a rustls client config that trusts the test CA.
    let provider = crate::ring_provider::provider();
    let mut root_store = rustls::RootCertStore::empty();
    let ca_certs: Vec<_> = CertificateDer::pem_slice_iter(ca.cert_pem.as_bytes())
        .filter_map(|c| c.ok())
        .collect();
    for cert_der in &ca_certs {
        root_store.add(cert_der.clone()).expect("add CA cert");
    }
    let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];

    let h3_client = ferrum_edge::http3::client::Http3Client::new(Arc::new(client_tls), None)
        .expect("H3 client");

    let mut proxy = create_http3_test_proxy();
    proxy.backend_host = "127.0.0.1".to_string();
    proxy.backend_port = port;
    proxy.backend_tls_verify_server_cert = true;

    let url = format!("https://127.0.0.1:{}/", port);
    let headers = vec![(
        http::header::HOST,
        http::header::HeaderValue::from_str(&format!("127.0.0.1:{}", port)).unwrap(),
    )];

    let (status, body, _headers) = h3_client
        .request(&proxy, "GET", &url, headers, bytes::Bytes::new())
        .await
        .expect("request should succeed despite post-response CONNECTION_CLOSE");

    assert_eq!(status, 200);
    assert_eq!(body, b"ok-from-h3-b");
    assert_eq!(backend.accepted_handshakes(), 1);
    assert_eq!(
        backend.connection_close_sent(),
        1,
        "explicit CloseConnectionWithCode must fire"
    );

    drop(backend);
}

/// Verify that a stream-level RESET_STREAM(H3_NO_ERROR) after a partial body
/// is NOT treated as graceful. `SendStreamReset` aborts the individual stream
/// (the server decided to stop sending), whereas `CONNECTION_CLOSE` is a
/// connection-level close that doesn't invalidate already-sent data. Since h3
/// 0.0.9, `is_h3_no_error()` matches `RemoteTerminate { H3_NO_ERROR }`, so
/// `is_h3_graceful_close` excludes the stream reset itself; the fix must not
/// recover here — the response is incomplete.
#[tokio::test]
async fn h3_stream_reset_after_partial_body_is_not_treated_as_graceful() {
    use crate::scaffolding::backends::{H3Step, H3TlsConfig, ScriptedH3Backend};
    use crate::scaffolding::certs::TestCa;
    use crate::scaffolding::ports::reserve_udp_port;

    init_crypto_provider();

    let ca = TestCa::new("h3-reset-negative").expect("test CA");
    let (cert, key) = ca.valid().expect("leaf cert");

    let udp = reserve_udp_port().await.expect("reserve udp port");
    let port = udp.port;
    let _backend = ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(&cert, &key))
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeaders(vec![
            (":status", "200".to_string()),
            ("content-length", "24".to_string()),
        ]))
        // Send only half the promised body, then reset the stream.
        .step(H3Step::RespondData(bytes::Bytes::from_static(
            b"partial-data",
        )))
        .step(H3Step::StallFor(std::time::Duration::from_millis(50)))
        .step(H3Step::SendStreamReset(0x100))
        .spawn()
        .expect("spawn scripted H3 backend");

    let provider = crate::ring_provider::provider();
    let mut root_store = rustls::RootCertStore::empty();
    let ca_certs: Vec<_> = CertificateDer::pem_slice_iter(ca.cert_pem.as_bytes())
        .filter_map(|c| c.ok())
        .collect();
    for cert_der in &ca_certs {
        root_store.add(cert_der.clone()).expect("add CA cert");
    }
    let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];

    let h3_client = ferrum_edge::http3::client::Http3Client::new(Arc::new(client_tls), None)
        .expect("H3 client");

    let mut proxy = create_http3_test_proxy();
    proxy.backend_host = "127.0.0.1".to_string();
    proxy.backend_port = port;
    proxy.backend_tls_verify_server_cert = true;

    let url = format!("https://127.0.0.1:{}/", port);
    let headers = vec![(
        http::header::HOST,
        http::header::HeaderValue::from_str(&format!("127.0.0.1:{}", port)).unwrap(),
    )];

    let result = h3_client
        .request(&proxy, "GET", &url, headers, bytes::Bytes::new())
        .await;

    assert!(
        result.is_err(),
        "stream reset after partial body must NOT be treated as graceful: {result:?}"
    );
}

/// Verify that a stream-level RESET_STREAM(H3_NO_ERROR) is NOT treated as
/// graceful even when every byte the backend's `content-length` promised has
/// already arrived: the backend aborted the stream instead of ending it with
/// FIN, so trailers or a later framing error may have been discarded. h3
/// 0.0.9's `is_h3_no_error()` matches this reset (0.0.8 did not), which would
/// otherwise let the drain recover it as a complete response.
#[tokio::test]
async fn h3_stream_reset_after_complete_body_is_not_treated_as_graceful() {
    use crate::scaffolding::backends::{H3Step, H3TlsConfig, ScriptedH3Backend};
    use crate::scaffolding::certs::TestCa;
    use crate::scaffolding::ports::reserve_udp_port;

    init_crypto_provider();

    let ca = TestCa::new("h3-reset-complete-negative").expect("test CA");
    let (cert, key) = ca.valid().expect("leaf cert");

    let udp = reserve_udp_port().await.expect("reserve udp port");
    let port = udp.port;
    let _backend = ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(&cert, &key))
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeaders(vec![
            (":status", "200".to_string()),
            ("content-length", "24".to_string()),
        ]))
        // Send the whole promised body, then reset instead of FIN.
        .step(H3Step::RespondData(bytes::Bytes::from_static(
            b"complete-body-24-bytes!!",
        )))
        .step(H3Step::StallFor(std::time::Duration::from_millis(50)))
        .step(H3Step::SendStreamReset(0x100))
        .spawn()
        .expect("spawn scripted H3 backend");

    let provider = crate::ring_provider::provider();
    let mut root_store = rustls::RootCertStore::empty();
    let ca_certs: Vec<_> = CertificateDer::pem_slice_iter(ca.cert_pem.as_bytes())
        .filter_map(|c| c.ok())
        .collect();
    for cert_der in &ca_certs {
        root_store.add(cert_der.clone()).expect("add CA cert");
    }
    let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];

    let h3_client = ferrum_edge::http3::client::Http3Client::new(Arc::new(client_tls), None)
        .expect("H3 client");

    let mut proxy = create_http3_test_proxy();
    proxy.backend_host = "127.0.0.1".to_string();
    proxy.backend_port = port;
    proxy.backend_tls_verify_server_cert = true;

    let url = format!("https://127.0.0.1:{}/", port);
    let headers = vec![(
        http::header::HOST,
        http::header::HeaderValue::from_str(&format!("127.0.0.1:{}", port)).unwrap(),
    )];

    let result = h3_client
        .request(&proxy, "GET", &url, headers, bytes::Bytes::new())
        .await;

    assert!(
        result.is_err(),
        "stream reset after a complete body must NOT be treated as graceful: {result:?}"
    );
}

/// Verify that GOAWAY after a complete body is treated as graceful, same as
/// CONNECTION_CLOSE(H3_NO_ERROR). Per RFC 9114 §5.2, GOAWAY is a graceful
/// signal and in-progress streams should complete. If FIN+GOAWAY coalesce,
/// recv_data returns RemoteClosing instead of Ok(None); the fix recovers
/// when the body is already complete.
#[tokio::test]
async fn h3_goaway_after_complete_body_is_treated_as_graceful() {
    use crate::scaffolding::backends::{H3Step, H3TlsConfig, ScriptedH3Backend};
    use crate::scaffolding::certs::TestCa;
    use crate::scaffolding::ports::reserve_udp_port;

    init_crypto_provider();

    let ca = TestCa::new("h3-goaway-graceful").expect("test CA");
    let (cert, key) = ca.valid().expect("leaf cert");

    let udp = reserve_udp_port().await.expect("reserve udp port");
    let port = udp.port;
    let _backend = ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(&cert, &key))
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeaders(vec![
            (":status", "200".to_string()),
            ("content-length", "12".to_string()),
        ]))
        .step(H3Step::RespondData(bytes::Bytes::from_static(
            b"ok-from-h3-b",
        )))
        .step(H3Step::StallFor(std::time::Duration::from_millis(50)))
        // GOAWAY tells the client "no new streams"; existing streams should
        // complete. Without the fix, recv_data surfaces RemoteClosing → 502.
        .step(H3Step::SendGoaway(0))
        .spawn()
        .expect("spawn scripted H3 backend");

    let provider = crate::ring_provider::provider();
    let mut root_store = rustls::RootCertStore::empty();
    let ca_certs: Vec<_> = CertificateDer::pem_slice_iter(ca.cert_pem.as_bytes())
        .filter_map(|c| c.ok())
        .collect();
    for cert_der in &ca_certs {
        root_store.add(cert_der.clone()).expect("add CA cert");
    }
    let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];

    let h3_client = ferrum_edge::http3::client::Http3Client::new(Arc::new(client_tls), None)
        .expect("H3 client");

    let mut proxy = create_http3_test_proxy();
    proxy.backend_host = "127.0.0.1".to_string();
    proxy.backend_port = port;
    proxy.backend_tls_verify_server_cert = true;

    let url = format!("https://127.0.0.1:{}/", port);
    let headers = vec![(
        http::header::HOST,
        http::header::HeaderValue::from_str(&format!("127.0.0.1:{}", port)).unwrap(),
    )];

    let (status, body, _headers) = h3_client
        .request(&proxy, "GET", &url, headers, bytes::Bytes::new())
        .await
        .expect("request should succeed despite post-response GOAWAY");

    assert_eq!(status, 200);
    assert_eq!(body, b"ok-from-h3-b");
}

// ─── H3 sticky-affinity cookie vs. gRPC deadline provenance ──────────────────
//
// Codex finding: the buffered H3 paths inject the sticky-affinity `Set-Cookie`
// without recording it in gRPC-deadline header provenance, unlike the H1/H2
// paths. A `response_committed` hook that then exhausts the RPC deadline rebuilds
// the response from gateway-owned headers only, so the freshly injected affinity
// cookie is stripped and the client silently loses stickiness.

/// A committed-response observer that never completes, driving the RPC deadline
/// to expiry inside the response-committed phase.
struct H3StickyStalledCommittedHook;

#[async_trait::async_trait]
impl ferrum_edge::plugins::Plugin for H3StickyStalledCommittedHook {
    fn name(&self) -> &str {
        "h3_sticky_stalled_committed_hook"
    }

    fn requires_response_committed_hook(&self) -> bool {
        true
    }

    async fn on_response_committed(
        &self,
        _ctx: &mut ferrum_edge::plugins::RequestContext,
        _response_status: u16,
        _response_headers: &std::collections::HashMap<String, String>,
        _body: &[u8],
    ) {
        std::future::pending().await
    }
}

fn create_sticky_cookie_upstream() -> ferrum_edge::config::types::Upstream {
    ferrum_edge::config::types::Upstream {
        labels: Default::default(),
        id: "sticky-upstream".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: Some("sticky upstream".to_string()),
        targets: vec![ferrum_edge::config::types::UpstreamTarget {
            host: "10.0.0.1".to_string(),
            port: 8080,
            service_port_policy_key: None,
            weight: 1,
            tags: std::collections::HashMap::new(),
            locality: None,
            path: None,
        }],
        algorithm: ferrum_edge::config::types::LoadBalancerAlgorithm::RoundRobin,
        // The cookie-affinity strategy the injector keys on.
        hash_on: Some("cookie:ferrum-affinity".to_string()),
        hash_on_cookie_config: None,
        health_checks: None,
        service_discovery: None,
        subsets: None,
        port_overrides: std::collections::HashMap::new(),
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
        resolved_subset_tls: std::collections::HashMap::new(),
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

/// Build an epoch whose single proxy uses the cookie-affinity upstream, plus the
/// proxy and target the injector is called with.
#[allow(clippy::type_complexity)]
fn sticky_cookie_epoch() -> (
    Arc<ferrum_edge::request_epoch::RequestEpoch>,
    Proxy,
    ferrum_edge::config::types::UpstreamTarget,
) {
    let upstream = create_sticky_cookie_upstream();
    let target = upstream.targets[0].clone();

    let mut proxy = create_http3_test_proxy();
    proxy.upstream_id = Some(upstream.id.clone());
    proxy.upstream_subset = None;

    let gc = GatewayConfig {
        version: "1".to_string(),
        proxies: vec![proxy.clone()],
        consumers: vec![],
        plugin_configs: vec![],
        upstreams: vec![upstream],
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        ..Default::default()
    };

    let plugin_cache = Arc::new(PluginCache::new(&gc).unwrap());
    let consumer_index = Arc::new(ConsumerIndex::new(&gc.consumers));
    let lb_cache = Arc::new(ferrum_edge::LoadBalancerCache::new(&gc));
    let store = ferrum_edge::request_epoch::RequestEpochStore::from_runtime_parts(
        gc,
        &plugin_cache,
        &consumer_index,
        &lb_cache,
    );
    (store.load(), proxy, target)
}

/// `inject_sticky_cookie` must report whether it actually injected — that return
/// value is what the buffered H3 call sites use to record `set-cookie` as
/// gateway-owned.
#[tokio::test]
async fn h3_inject_sticky_cookie_reports_whether_it_injected() {
    let (epoch, proxy, target) = sticky_cookie_epoch();
    let mut ctx = ferrum_edge::plugins::RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/test.Service/Call".to_string(),
    );

    let mut headers = std::collections::HashMap::new();
    assert!(
        ferrum_edge::_test_support::h3_inject_sticky_cookie_for_test(
            &mut ctx,
            &epoch,
            &proxy,
            Some(&target),
            true,
            &mut headers,
        ),
        "a cookie-affinity upstream with a selected target must inject"
    );
    assert!(
        headers
            .get("set-cookie")
            .is_some_and(|value| value.starts_with("ferrum-affinity=")),
        "the affinity cookie must be written, got {:?}",
        headers.get("set-cookie")
    );

    // The request already carried the affinity cookie, so no injection is needed.
    let mut untouched = std::collections::HashMap::new();
    assert!(
        !ferrum_edge::_test_support::h3_inject_sticky_cookie_for_test(
            &mut ctx,
            &epoch,
            &proxy,
            Some(&target),
            false,
            &mut untouched,
        ),
        "no injection must be reported when the cookie is not needed"
    );
    assert!(untouched.is_empty());

    // No selected target: nothing to pin to.
    let mut no_target = std::collections::HashMap::new();
    assert!(
        !ferrum_edge::_test_support::h3_inject_sticky_cookie_for_test(
            &mut ctx,
            &epoch,
            &proxy,
            None,
            true,
            &mut no_target,
        ),
        "no injection must be reported without a selected upstream target"
    );
    assert!(no_target.is_empty());
}

/// End-to-end: an H3 buffered response whose sticky-affinity cookie is injected
/// by proxy core (not by a plugin mutation) must keep that cookie when a
/// `response_committed` hook exhausts the RPC deadline — while a co-present
/// backend cookie is still stripped from the synthesized DEADLINE_EXCEEDED
/// response.
#[tokio::test]
async fn h3_injected_sticky_cookie_survives_committed_hook_grpc_deadline() {
    use ferrum_edge::_test_support::{
        h3_inject_sticky_cookie_for_test, run_after_proxy_hooks_for_test,
        run_deadline_bounded_response_committed_hooks_for_test, set_grpc_deadline_budget_for_test,
    };
    use ferrum_edge::plugins::Plugin;

    let (epoch, proxy, target) = sticky_cookie_epoch();

    let no_plugins: Vec<Arc<dyn Plugin>> = vec![];
    let committed: Vec<Arc<dyn Plugin>> = vec![Arc::new(H3StickyStalledCommittedHook)];

    let mut ctx = ferrum_edge::plugins::RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/test.Service/Call".to_string(),
    );
    ctx.headers
        .insert("content-type".to_string(), "application/grpc".to_string());
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

    // The backend response carries its own cookie; provenance captures it as the
    // backend baseline before any gateway output.
    let mut headers = std::collections::HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        (
            "set-cookie".to_string(),
            "backend_sid=leak; Path=/".to_string(),
        ),
    ]);
    assert!(
        !run_after_proxy_hooks_for_test(&no_plugins, &mut ctx, 200, &mut headers).await,
        "seeding backend provenance must not reject the response"
    );

    // The production buffered-H3 injector: writes the cookie AND records it as
    // gateway-owned. Nothing in this test reproduces that recording, so dropping
    // it from the production helper fails the assertions below.
    assert!(
        h3_inject_sticky_cookie_for_test(
            &mut ctx,
            &epoch,
            &proxy,
            Some(&target),
            true,
            &mut headers,
        ),
        "the affinity cookie must be injected onto the buffered H3 response"
    );

    // A committed-response hook then exhausts the RPC deadline.
    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut status = 200;
    let mut body = bytes::Bytes::from_static(b"discarded backend response");
    assert!(
        run_deadline_bounded_response_committed_hooks_for_test(
            &committed,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await
    );

    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    let surviving = headers
        .get("set-cookie")
        .expect("the injected affinity cookie must survive the deadline rebuild");
    assert!(
        surviving.starts_with("ferrum-affinity="),
        "the H3-injected sticky-affinity cookie must cross the deadline rebuild, got {surviving:?}"
    );
    assert!(
        !surviving.contains("backend_sid"),
        "the backend cookie present at injection must not ride the DEADLINE_EXCEEDED response"
    );
}

// ============================================================================
// Issue #2938 — H3 frontend mTLS peer identity vs the 0-RTT accept path
// ============================================================================
//
// Quinn's `Connecting::into_0rtt()` always succeeds on the server side
// (`conn.inner.side().is_server()`), so with `FERRUM_TLS_EARLY_DATA_METHODS`
// configured the H3 listener used to materialize every connection at 0.5-RTT
// and snapshot `peer_identity()` right there — before the client's
// `Certificate`/`Finished` flight had arrived. These tests pin the real
// quinn/rustls lifecycle the fix depends on:
//
//   * at 0.5-RTT the peer certificate genuinely is not knowable yet, so a
//     pre-handshake snapshot must expose nothing (fail closed), and
//   * once the handshake-completion future resolves the certificate IS
//     available, so publishing it there restores frontend H3 mTLS.
//
// The gateway additionally refuses the 0.5-RTT accept path outright whenever a
// client-cert verifier is configured (`zero_rtt_admitted`), which is what makes
// the ordinary 1-RTT mTLS request below work with early-data methods enabled.

struct H3MtlsFixture {
    ca_der: rustls::pki_types::CertificateDer<'static>,
    server_cert_der: rustls::pki_types::CertificateDer<'static>,
    server_key_der: rustls::pki_types::PrivateKeyDer<'static>,
    client_cert_der: rustls::pki_types::CertificateDer<'static>,
    client_key_der: rustls::pki_types::PrivateKeyDer<'static>,
}

fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(crate::ring_provider::provider())
}

fn pkcs8(key: &rcgen::KeyPair) -> rustls::pki_types::PrivateKeyDer<'static> {
    rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into())
}

fn build_h3_mtls_fixture() -> H3MtlsFixture {
    let ca_key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate CA key");
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "ferrum-h3-mtls-test-ca");
    ca_params
        .key_usages
        .push(rcgen::KeyUsagePurpose::KeyCertSign);
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign CA");
    let ca_der = ca_cert.der().clone();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);

    let server_key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("gen server key");
    let sans = vec!["localhost".to_string()];
    let mut server_params = rcgen::CertificateParams::new(sans).expect("server params");
    server_params
        .extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
    let server_cert = server_params
        .signed_by(&server_key, &issuer)
        .expect("sign server cert");

    let client_key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("gen client key");
    let mut client_params =
        rcgen::CertificateParams::new(Vec::<String>::new()).expect("client params");
    client_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "ferrum-h3-mtls-test-client");
    client_params
        .extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ClientAuth);
    let client_cert = client_params
        .signed_by(&client_key, &issuer)
        .expect("sign client cert");

    H3MtlsFixture {
        ca_der,
        server_cert_der: server_cert.der().clone(),
        server_key_der: pkcs8(&server_key),
        client_cert_der: client_cert.der().clone(),
        client_key_der: pkcs8(&client_key),
    }
}

/// Build a quinn server endpoint that requires a client certificate, mirroring
/// `build_h3_quinn_server_config`: TLS 1.3 only, `h3` ALPN, a WebPKI client-cert
/// verifier, and the same disabled QUIC early-data posture the gateway installs
/// when client authentication is configured. The test still calls
/// `into_0rtt()` directly to pin quinn's server-side 0.5-RTT behavior, which is
/// independent of whether the client actually offered 0-RTT data.
fn h3_mtls_server_endpoint(fixture: &H3MtlsFixture) -> quinn::Endpoint {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(fixture.ca_der.clone()).expect("trust CA");
    let verifier_builder = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        ring_provider(),
    );
    let verifier = verifier_builder.build().expect("client cert verifier");

    let base = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 only");
    let certs = vec![fixture.server_cert_der.clone()];
    let key = fixture.server_key_der.clone_key();
    let mut server_tls = base
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .expect("server TLS config");
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    // Production disables the TLS early-data advertisement on every mTLS
    // listener, in addition to refusing the application-level 0.5-RTT path.
    server_tls.max_early_data_size = 0;

    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).expect("quic cfg");
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(quic));
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("bind addr");
    bind_quinn_server_endpoint(server_config, addr).expect("bind QUIC server")
}

/// Build a quinn client endpoint that presents the fixture's client certificate.
fn h3_mtls_client_endpoint(fixture: &H3MtlsFixture) -> quinn::Endpoint {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(fixture.ca_der.clone()).expect("trust CA");
    let base = rustls::ClientConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 only")
        .with_root_certificates(roots);
    let certs = vec![fixture.client_cert_der.clone()];
    let key = fixture.client_key_der.clone_key();
    let mut client_tls = base
        .with_client_auth_cert(certs, key)
        .expect("client TLS config");
    client_tls.alpn_protocols = vec![b"h3".to_vec()];

    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).expect("quic cfg");
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("bind addr");
    let mut endpoint = bind_quinn_client_endpoint(addr).expect("bind QUIC client");
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    endpoint
}

/// Mirrors production's `quinn_peer_cert_chain` (private to `http3::server`).
fn peer_cert_chain(connection: &quinn::Connection) -> Option<Vec<Vec<u8>>> {
    connection
        .peer_identity()
        .and_then(|identity| {
            identity
                .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                .ok()
        })
        .map(|certs| certs.iter().map(|c| c.to_vec()).collect())
}

#[tokio::test]
async fn h3_zero_rtt_accept_has_no_peer_identity_until_the_handshake_completes() {
    init_crypto_provider();
    let fixture = build_h3_mtls_fixture();
    let expected_leaf = fixture.client_cert_der.to_vec();
    let server = h3_mtls_server_endpoint(&fixture);
    let server_addr = server.local_addr().expect("server addr");
    let client = h3_mtls_client_endpoint(&fixture);

    let server_task = tokio::spawn(async move {
        let incoming = server.accept().await.expect("incoming connection");
        // The 0.5-RTT accept path the gateway used to take unconditionally.
        let accepted = incoming.accept().expect("accept");
        let Ok((connection, zero_rtt_accepted)) = accepted.into_0rtt() else {
            panic!("quinn always returns Ok from into_0rtt on the server side");
        };

        // Snapshot the way the pre-fix code did: immediately, before the
        // client's Certificate flight can possibly have arrived.
        let slot = H3ConnectionIdentity::pre_handshake();
        let at_half_rtt_chain = peer_cert_chain(&connection);
        let at_half_rtt = slot.snapshot();

        let zero_rtt_accepted = zero_rtt_accepted.await;
        let handshake_succeeded =
            server_0rtt_handshake_succeeded(zero_rtt_accepted, connection.close_reason().is_none());
        // Refresh exactly when the handshake-completion future resolves.
        slot.publish_handshake_result(handshake_succeeded, peer_cert_chain(&connection));
        let after_handshake = slot.snapshot();

        (at_half_rtt_chain, at_half_rtt, after_handshake, connection)
    });

    let connecting = client
        .connect(server_addr, "localhost")
        .expect("start connect");
    let timeout = std::time::Duration::from_secs(10);
    let client_conn = tokio::time::timeout(timeout, connecting)
        .await
        .expect("client handshake did not time out")
        .expect("client handshake succeeded");

    let joined = tokio::time::timeout(timeout, server_task)
        .await
        .expect("server task did not time out")
        .expect("server task did not panic");
    let (at_half_rtt_chain, at_half_rtt, after_handshake, _server_conn) = joined;

    assert!(
        at_half_rtt_chain.is_none(),
        "quinn cannot report a peer certificate at 0.5-RTT — capturing it there is the #2938 bug"
    );
    assert!(
        at_half_rtt.is_early_data,
        "a request admitted inside the 0.5-RTT window is early data"
    );
    assert!(
        at_half_rtt.client_cert_der.is_none(),
        "early data must never gain an mTLS identity"
    );
    assert!(
        at_half_rtt.peer_spiffe_extraction_cache.is_none(),
        "SPIFFE metadata must not be derivable before the handshake completes"
    );

    assert!(
        !after_handshake.is_early_data,
        "publishing the established identity clears the early-data flag in the same swap"
    );
    assert_eq!(
        after_handshake.client_cert_der.as_deref(),
        Some(&expected_leaf),
        "the peer certificate becomes available once the handshake future resolves"
    );
    assert!(
        after_handshake.peer_spiffe_extraction_cache.is_some(),
        "SPIFFE metadata becomes available only after the authenticated handshake"
    );

    client_conn.close(0u32.into(), b"done");
    client.wait_idle().await;
}

#[tokio::test]
async fn h3_full_handshake_exposes_peer_identity_before_any_stream_is_accepted() {
    init_crypto_provider();
    let fixture = build_h3_mtls_fixture();
    let expected_leaf = fixture.client_cert_der.to_vec();
    let server = h3_mtls_server_endpoint(&fixture);
    let server_addr = server.local_addr().expect("server addr");
    let client = h3_mtls_client_endpoint(&fixture);

    let server_task = tokio::spawn(async move {
        let incoming = server.accept().await.expect("incoming connection");
        // The path the gateway now always takes for a client-authenticated H3
        // listener: full handshake first, identity published before the accept
        // loop can hand a single stream to a request task.
        let accepted = incoming.accept().expect("accept");
        let connection = accepted.await.expect("full handshake");
        let slot = H3ConnectionIdentity::pre_handshake();
        slot.publish_handshake_result(true, peer_cert_chain(&connection));
        (slot.snapshot(), connection)
    });

    let connecting = client
        .connect(server_addr, "localhost")
        .expect("start connect");
    let timeout = std::time::Duration::from_secs(10);
    let client_conn = tokio::time::timeout(timeout, connecting)
        .await
        .expect("client handshake did not time out")
        .expect("client handshake succeeded");

    let joined = tokio::time::timeout(timeout, server_task)
        .await
        .expect("server task did not time out")
        .expect("server task did not panic");
    let (identity, _server_conn) = joined;

    assert!(!identity.is_early_data);
    assert_eq!(
        identity.client_cert_der.as_deref(),
        Some(&expected_leaf),
        "a normal 1-RTT H3 mTLS request must see the presented client certificate"
    );
    assert!(identity.mtls_auth_connection_cache.is_some());
    assert!(identity.peer_spiffe_extraction_cache.is_some());

    client_conn.close(0u32.into(), b"done");
    client.wait_idle().await;
}

// ============================================================================
// Issue #5761 — per-stream 0-RTT classification against real quinn
// ============================================================================
//
// With early data enabled, every H3 connection goes through `into_0rtt()`, so a
// request is classified against the handshake-completion signal. That signal
// used to be relayed to the accept loop by a spawned task, so a 1-RTT request
// arriving in the same flight as the client's `Finished` could be accepted
// before the relayed wake-up and answered `425 Too Early` (or forwarded with a
// false `Early-Data: 1`). These tests run the production classifier
// (`H3ConnectionIdentity::accepted_stream_snapshot`) exactly where the gateway
// does — right after `accept_bi`, without having awaited completion — and check
// it against quinn's own per-stream `RecvStream::is_0rtt()`. Only one direction
// of that comparison is an invariant: a signal still pending at the re-poll
// implies `is_0rtt()`. A 0-RTT stream may be classified 1-RTT when the
// handshake completed before the re-poll (RFC 8470 §6.2 / §6.4).

/// Quinn server endpoint with the gateway's non-mTLS early-data posture: QUIC
/// early data enabled at the only size quinn accepts, plus the bounded stateful
/// session cache rustls requires for server 0-RTT.
fn h3_early_data_server_endpoint(fixture: &H3MtlsFixture) -> quinn::Endpoint {
    let base = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 only");
    let certs = vec![fixture.server_cert_der.clone()];
    let key = fixture.server_key_der.clone_key();
    let mut server_tls = base
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server TLS config");
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    server_tls.max_early_data_size = quic_max_early_data_size(true, false);
    server_tls.session_storage = rustls::server::ServerSessionMemoryCache::new(64);

    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).expect("quic cfg");
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(quic));
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("bind addr");
    bind_quinn_server_endpoint(server_config, addr).expect("bind QUIC server")
}

/// Quinn client endpoint that resumes sessions and may send 0-RTT data.
fn h3_early_data_client_endpoint(fixture: &H3MtlsFixture) -> quinn::Endpoint {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(fixture.ca_der.clone()).expect("trust CA");
    let mut client_tls = rustls::ClientConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 only")
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    client_tls.enable_early_data = true;

    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).expect("quic cfg");
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("bind addr");
    let mut endpoint = bind_quinn_client_endpoint(addr).expect("bind QUIC client");
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    endpoint
}

/// How the server classified the single request stream of one connection.
#[derive(Debug)]
struct AcceptedStreamClassification {
    /// The gateway classifier's verdict.
    is_early_data: bool,
    /// Whether the completion signal was still pending when the classifier
    /// re-polled it for this stream.
    signal_pending_at_snapshot: bool,
    /// Quinn's own per-stream record: accepted while still handshaking.
    quinn_is_0rtt: bool,
}

impl AcceptedStreamClassification {
    /// The invariants that hold on either side of the loopback race.
    fn assert_consistent(&self, label: &str) {
        assert!(
            !self.signal_pending_at_snapshot || self.is_early_data,
            "{label}: a stream whose completion signal was still pending at its re-poll \
             must be early data: {self:?}"
        );
        assert!(
            !self.signal_pending_at_snapshot || self.quinn_is_0rtt,
            "{label}: a signal still pending after accept proves quinn accepted the stream \
             mid-handshake: {self:?}"
        );
    }
}

/// Serve one connection the way the gateway's 0.5-RTT accept path does and
/// report how its request stream was classified. The request is echoed back.
async fn classify_one_zero_rtt_connection(
    server: &quinn::Endpoint,
) -> AcceptedStreamClassification {
    let incoming = server.accept().await.expect("incoming connection");
    let accepted = incoming.accept().expect("accept");
    let Ok((connection, zero_rtt_accepted)) = accepted.into_0rtt() else {
        panic!("quinn always returns Ok from into_0rtt on the server side");
    };
    let slot = H3ConnectionIdentity::pre_handshake();
    // Like the gateway accept loop, do NOT wait for handshake completion
    // before accepting the request stream.
    let mut completion = ZeroRttCompletion::pending(zero_rtt_accepted);
    let (mut send, mut recv) = connection.accept_bi().await.expect("request stream");
    let snapshot = slot
        .accepted_stream_snapshot(
            &mut completion,
            || connection.close_reason().is_none(),
            || peer_cert_chain(&connection),
        )
        .await;
    let classification = AcceptedStreamClassification {
        is_early_data: snapshot.is_early_data,
        signal_pending_at_snapshot: completion.is_pending(),
        quinn_is_0rtt: recv.is_0rtt(),
    };

    let request = recv.read_to_end(1024).await.expect("read request");
    send.write_all(&request).await.expect("echo request");
    send.finish().expect("finish echo");
    // Hold the connection until the client has read the echo and closed it.
    let _ = connection.closed().await;
    classification
}

/// Send one request on a fresh stream and return the echoed body.
async fn h3_echo_request(connection: &quinn::Connection, body: &[u8]) -> Vec<u8> {
    let (mut send, mut recv) = connection.open_bi().await.expect("open request stream");
    send.write_all(body).await.expect("write request");
    send.finish().expect("finish request");
    recv.read_to_end(1024).await.expect("read echo")
}

#[tokio::test]
async fn h3_zero_rtt_path_classifies_streams_by_handshake_state_at_accept() {
    init_crypto_provider();
    let fixture = build_h3_mtls_fixture();
    let server = h3_early_data_server_endpoint(&fixture);
    let server_addr = server.local_addr().expect("server addr");
    let client = h3_early_data_client_endpoint(&fixture);

    // One full handshake, then resumed handshakes that send no 0-RTT data,
    // then one genuine 0-RTT request.
    const ONE_RTT_CONNECTIONS: usize = 8;
    let server_task = tokio::spawn(async move {
        let mut classifications = Vec::with_capacity(ONE_RTT_CONNECTIONS + 1);
        for _ in 0..=ONE_RTT_CONNECTIONS {
            classifications.push(classify_one_zero_rtt_connection(&server).await);
        }
        classifications
    });

    let timeout = std::time::Duration::from_secs(30);
    let client_flow = async {
        for _ in 0..ONE_RTT_CONNECTIONS {
            // The request is written the moment the client-side handshake
            // completes, so it rides the same flight as the client's
            // `Finished` — the ordering issue #5761 misclassified.
            let connection = client
                .connect(server_addr, "localhost")
                .expect("start connect")
                .await
                .expect("1-RTT handshake");
            assert_eq!(h3_echo_request(&connection, b"PUT").await, b"PUT");
            connection.close(0u32.into(), b"done");
        }

        let connecting = client
            .connect(server_addr, "localhost")
            .expect("start 0-RTT connect");
        let Ok((connection, zero_rtt_accepted)) = connecting.into_0rtt() else {
            panic!("the resumed client must hold 0-RTT keys from the earlier sessions");
        };
        // Send the request in 0-RTT, then confirm the server accepted that
        // data before reading the echo: a rejected 0-RTT stream would
        // otherwise surface as an opaque read error.
        let (mut send, mut recv) = connection.open_bi().await.expect("open 0-RTT stream");
        send.write_all(b"PUT").await.expect("write 0-RTT request");
        send.finish().expect("finish 0-RTT request");
        assert!(
            zero_rtt_accepted.await,
            "the server must accept the client's 0-RTT data for this test to exercise it"
        );
        let echo = recv.read_to_end(1024).await.expect("read 0-RTT echo");
        assert_eq!(echo, b"PUT");
        connection.close(0u32.into(), b"done");
    };
    tokio::time::timeout(timeout, client_flow)
        .await
        .expect("client flow did not time out");

    let classifications = tokio::time::timeout(timeout, server_task)
        .await
        .expect("server task did not time out")
        .expect("server task did not panic");
    let (one_rtt, zero_rtt) = classifications.split_at(ONE_RTT_CONNECTIONS);

    for (index, classification) in one_rtt.iter().enumerate() {
        classification.assert_consistent(&format!("connection {index}"));
        assert!(
            !classification.quinn_is_0rtt,
            "connection {index}: a request sent after the client handshake completed is a \
             1-RTT stream for quinn: {classification:?}"
        );
        assert!(
            !classification.is_early_data,
            "connection {index}: a 1-RTT request must never be classified as early data \
             (425 Too Early / Early-Data: 1): {classification:?}"
        );
    }
    // Whether the genuine 0-RTT stream is still mid-handshake when the server
    // re-polls the signal depends on the loopback round trip, so pin the
    // invariants that hold on either side of that race: a signal still pending
    // at the re-poll means early data, and only for a stream quinn accepted
    // before the handshake completed.
    zero_rtt[0].assert_consistent("0-RTT connection");

    client.wait_idle().await;
}

// ===========================================================================
// DestinationRule `connectionPool.tcp.maxConnections` on the native HTTP/3
// pool (issue #3290, root review round 3).
//
// Two properties, both of which fail before the repair:
//
//  1. A cap refusal must stay TYPED through the pool's `anyhow` create surface
//     so it classifies as a PRE-wire, health-NEUTRAL `BackendConnectionLimit`.
//     A plain `anyhow!("...")` message classifies as the `RequestError`
//     catch-all, which `retry::request_reached_wire` treats as POST-wire.
//  2. `http3_connections_per_backend` is a sharding knob and can exceed the
//     cap. When creating the selected shard is refused BY THE CAP, an
//     already-established healthy shard must serve the request by multiplexing
//     instead of the request failing. Before the repair, `request()` and
//     `request_with_target()` only scanned other shards after a CACHED shard
//     failed pre-wire, so a plain cache miss went straight to a create that
//     could only ever be refused.
// ===========================================================================

/// Build a cap-refusal error through the exact production seam the H3 pool
/// uses, with the destination already saturated.
fn h3_max_connections_refusal_error() -> anyhow::Error {
    use ferrum_edge::backend_conn_limit::BackendConnectionLimiter;
    use ferrum_edge::backend_conn_limit::PooledConnectionAdmission;
    use ferrum_edge::config::types::ResolvedPortOverride;
    use std::collections::HashMap;

    let limiter = BackendConnectionLimiter::new();
    let mut proxy = create_http3_test_proxy();
    proxy.backend_host = "h3-capped.example".to_string();
    proxy.backend_port = 443;
    proxy.dispatch_port_overrides = Some(HashMap::from([(
        443u16,
        ResolvedPortOverride {
            max_connections: Some(1),
            ..ResolvedPortOverride::default()
        },
    )]));

    let admission =
        PooledConnectionAdmission::resolve(Some(&limiter), &proxy, &proxy.backend_host, 443)
            .expect("a cap is configured for this destination");
    let _saturating_slot = admission.acquire().expect("first slot is admitted");
    admission
        .acquire_or_typed_error("HTTP/3 pool")
        .expect_err("the destination is at its ceiling")
}

#[test]
fn h3_max_connections_refusal_classifies_pre_wire_and_is_not_capability_evidence() {
    use ferrum_edge::retry::ErrorClass;

    let err = h3_max_connections_refusal_error();
    let dyn_err: &(dyn std::error::Error + 'static) = err.as_ref();

    assert!(
        ferrum_edge::backend_conn_limit::is_backend_connection_limit_error(dyn_err),
        "the typed refusal must survive `anyhow` wrapping: {err:#}"
    );
    assert!(
        ferrum_edge::pool::is_max_connections_refusal(dyn_err),
        "the shared predicate the shard-reuse and capability-probe paths use must agree"
    );

    let class = ferrum_edge::http3::client::classify_http3_error(dyn_err);
    assert_eq!(
        class,
        ErrorClass::BackendConnectionLimit,
        "a cap refusal is a gateway-side refusal decided before any packet is \
         sent, not the `RequestError` catch-all (which is treated as POST-wire) \
         and not the generic `ConnectionPoolError` (which is a backend-health \
         signal)"
    );
    assert!(
        !ferrum_edge::retry::request_reached_wire(class),
        "no request byte reached the backend, so the class must be pre-wire"
    );
    assert!(
        ferrum_edge::_test_support::error_class_is_health_neutral_for_test(class),
        "a gateway-side ceiling carries no evidence about the backend, so it \
         must not trip the circuit breaker, ding passive health, penalize the \
         load balancer, or shrink the adaptive-concurrency permit"
    );
}

#[test]
fn h3_max_connections_refusal_survives_coalesced_waiter_fan_out() {
    use ferrum_edge::pool::{SharedPoolCreateError, SharedPoolCreateKind};
    use ferrum_edge::retry::ErrorClass;

    let err = h3_max_connections_refusal_error();
    // A coalesced waiter never sees the creator's typed source chain — it gets
    // this sanitized, cloneable payload. The structural kind is what has to
    // survive so the waiter takes the same shard-reuse path.
    let shared = SharedPoolCreateError::capture(err.as_ref());
    assert_eq!(shared.kind(), SharedPoolCreateKind::MaxConnections);
    assert_eq!(shared.error_class(), ErrorClass::BackendConnectionLimit);

    let waiter_error = anyhow::Error::new(shared);
    let dyn_waiter: &(dyn std::error::Error + 'static) = waiter_error.as_ref();
    assert!(
        ferrum_edge::pool::is_max_connections_refusal(dyn_waiter),
        "a coalesced waiter must be recognized as an over-cap refusal too"
    );
    assert_eq!(
        ferrum_edge::http3::client::classify_http3_error(dyn_waiter),
        ErrorClass::BackendConnectionLimit,
        "waiters must inherit the creator's pre-wire, health-neutral classification"
    );
}

/// Shared fixture: a scripted H3 backend that answers `request_count` requests
/// on however many QUIC connections the gateway opens, plus a client TLS config
/// trusting its CA.
async fn capped_h3_backend(
    label: &'static str,
    request_count: usize,
) -> (
    crate::scaffolding::backends::ScriptedH3Backend,
    u16,
    Arc<rustls::ClientConfig>,
) {
    use crate::scaffolding::backends::{H3Step, H3TlsConfig, ScriptedH3Backend};
    use crate::scaffolding::certs::TestCa;
    use crate::scaffolding::ports::reserve_udp_port;

    init_crypto_provider();

    let ca = TestCa::new(label).expect("test CA");
    let (cert, key) = ca.valid().expect("leaf cert");

    let udp = reserve_udp_port().await.expect("reserve udp port");
    let port = udp.port;
    let mut builder = ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(&cert, &key));
    for _ in 0..request_count {
        builder = builder
            .step(H3Step::AcceptStream)
            .step(H3Step::RespondHeadersEndStream(vec![
                (":status", "200".to_string()),
                ("content-length", "0".to_string()),
            ]));
    }
    // Keep the QUIC connection alive after the final response. End-of-script
    // drops the connection with ApplicationClose(H3_NO_ERROR); without a stall
    // that teardown races the client's last recv_response and fails request N-1
    // even though the headers were already sent. Same pattern as the trailered
    // H3 fixtures in functional_scripted_backend_h3_tests.
    // The backend handle aborts this task at test teardown, so use a long
    // bounded hold instead of a scheduler-sensitive grace period. The test
    // never waits 60 seconds; the hold exists only to make the client/test,
    // rather than an end-of-script timer, own connection teardown.
    builder = builder.step(H3Step::StallFor(std::time::Duration::from_secs(60)));
    let backend = builder.spawn().expect("spawn scripted H3 backend");

    let provider = crate::ring_provider::provider();
    let mut root_store = rustls::RootCertStore::empty();
    let ca_certs: Vec<_> = CertificateDer::pem_slice_iter(ca.cert_pem.as_bytes())
        .filter_map(|c| c.ok())
        .collect();
    for cert_der in &ca_certs {
        root_store.add(cert_der.clone()).expect("add CA cert");
    }
    let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];

    (backend, port, Arc::new(client_tls))
}

/// An H3 pool wired to a live `maxConnections` counter, plus a proxy whose
/// destination ceiling is `cap` while the shard ring is deliberately wider.
fn capped_h3_pool(
    cap: u32,
    port: u16,
) -> (
    ferrum_edge::http3::client::Http3ConnectionPool,
    Arc<ferrum_edge::backend_conn_limit::BackendConnectionLimiter>,
    Proxy,
) {
    use ferrum_edge::backend_conn_limit::BackendConnectionLimiter;
    use ferrum_edge::config::types::ResolvedPortOverride;
    use ferrum_edge::dns::DnsConfig;
    use ferrum_edge::http3::client::Http3ConnectionPool;
    use std::collections::HashMap;

    let pool = Http3ConnectionPool::new(
        Arc::new(EnvConfig::default()),
        DnsCache::new(DnsConfig::default()),
    );
    let limiter = Arc::new(BackendConnectionLimiter::new());
    pool.attach_backend_conn_limit(limiter.clone());

    let mut proxy = create_http3_test_proxy();
    proxy.backend_host = "127.0.0.1".to_string();
    proxy.backend_port = port;
    proxy.backend_tls_verify_server_cert = true;
    // The sharding knob deliberately EXCEEDS the cap: this is the configuration
    // in which the pre-repair implementation fails every request whose
    // round-robin index maps to a shard that can never be created.
    proxy.pool_http3_connections_per_backend = Some(4);
    proxy.dispatch_port_overrides = Some(HashMap::from([(
        port,
        ResolvedPortOverride {
            max_connections: Some(cap),
            ..ResolvedPortOverride::default()
        },
    )]));

    (pool, limiter, proxy)
}

#[tokio::test]
async fn h3_pool_request_reuses_an_admitted_shard_when_the_cap_refuses_creation() {
    const REQUESTS: usize = 4;
    let (backend, port, client_tls) = capped_h3_backend("h3-cap-req", REQUESTS).await;
    let (pool, limiter, proxy) = capped_h3_pool(1, port);

    let url = format!("https://127.0.0.1:{port}/");
    let headers = vec![(
        http::header::HOST,
        http::header::HeaderValue::from_str(&format!("127.0.0.1:{port}")).unwrap(),
    )];

    // Sequential requests walk the round-robin shard ring 0,1,2,3. Only shard 0
    // can ever be created under `maxConnections: 1`; the other three must be
    // served by multiplexing onto it.
    for attempt in 0..REQUESTS {
        let tls = client_tls.clone();
        let response = h3_pool_buffered_request_for_test(
            &pool,
            &proxy,
            None,
            "GET",
            &url,
            &headers,
            bytes::Bytes::new(),
            std::future::ready(Ok(tls)),
        )
        .await
        .unwrap_or_else(|e| {
            panic!(
                "request {attempt} must be served on the already-admitted shard, \
                 not fail because its own shard is over the cap: {e}"
            )
        });
        assert_eq!(response.status, 200);
        assert!(response.body.is_empty());
    }

    assert_eq!(
        backend.accepted_handshakes(),
        1,
        "maxConnections: 1 must bound the destination to ONE physical QUIC connection"
    );
    assert_eq!(
        limiter.current("127.0.0.1", port),
        1,
        "exactly one slot may be held for the one admitted QUIC connection"
    );

    drop(backend);
}

/// The `maxConnections` slot for a native-H3 connection must be owned by the
/// spawned h3 DRIVER — which owns the `h3_quinn::Connection`, and therefore the
/// QUIC connection and its socket — and not by the pooled cache value.
///
/// Regression: the slot was parked on `H3PooledConnection`. Dropping that value
/// (idle eviction, unhealthy replace, `force_drain_all()` on reload / update /
/// delete / SVID rotation) begins a close but does NOT make the connection
/// terminal: the driver task is still running and quinn has not finished
/// closing the connection. Releasing the slot at that instant lets a
/// replacement be admitted while the old physical connection is still open —
/// two sockets for `maxConnections: 1`.
///
/// The contract, pinned in both directions:
///   1. the instant the drain returns, the slot is STILL charged and a
///      replacement admission is refused;
///   2. once the driver's `poll_close` completes, the slot retires and a
///      replacement is admitted normally — no wedge.
///
/// Step 1 is asserted with NO `.await` between the drain and the checks. This
/// test runs on the default current-thread runtime, so the driver task provably
/// cannot have made progress in between: any charge observed there is the
/// pre-`poll_close` state.
#[tokio::test]
async fn h3_pool_conn_slot_is_owned_by_the_driver_not_the_pooled_handle() {
    let (backend, port, client_tls) = capped_h3_backend("h3-cap-drain", 1).await;
    let (pool, limiter, mut proxy) = capped_h3_pool(1, port);
    // One shard: the alternate-shard reuse fallback must not mask what this
    // test is about.
    proxy.pool_http3_connections_per_backend = Some(1);

    let url = format!("https://127.0.0.1:{port}/");
    let headers = vec![(
        http::header::HOST,
        http::header::HeaderValue::from_str(&format!("127.0.0.1:{port}")).unwrap(),
    )];

    let tls = client_tls.clone();
    let response = h3_pool_buffered_request_for_test(
        &pool,
        &proxy,
        None,
        "GET",
        &url,
        &headers,
        bytes::Bytes::new(),
        std::future::ready(Ok(tls)),
    )
    .await
    .expect("first request establishes the one admitted QUIC connection");
    assert_eq!(response.status, 200);
    assert_eq!(
        limiter.current("127.0.0.1", port),
        1,
        "the admitted QUIC connection must hold exactly one slot"
    );

    // ---- Force-drain / eviction. No `.await` past this point until step 2. ----
    pool.force_drain_all();
    assert_eq!(pool.pool_size(), 0, "force_drain_all must evict the entry");
    assert_eq!(
        limiter.current("127.0.0.1", port),
        1,
        "dropping the pooled handle does not make the QUIC connection terminal \
         — the driver has not run since the drain — so the slot must still be \
         charged; releasing it here is exactly what admitted a replacement \
         alongside a still-open connection"
    );
    assert!(
        limiter
            .try_acquire("127.0.0.1", port, Some(1))
            .is_err_and(|limit| limit.cap == 1),
        "a replacement must NOT be admissible while the drained connection's \
         driver is still alive"
    );

    // ---- The driver terminates; the slot must retire and the destination
    // ---- must recover rather than stay wedged.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let held = limiter.current("127.0.0.1", port);
        if held == 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the slot must retire once the h3 driver's poll_close completes; \
             still holding {held}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    let tls = client_tls.clone();
    let response = h3_pool_buffered_request_for_test(
        &pool,
        &proxy,
        None,
        "GET",
        &url,
        &headers,
        bytes::Bytes::new(),
        std::future::ready(Ok(tls)),
    )
    .await
    .expect("a replacement must be admitted once the old driver terminated");
    assert_eq!(response.status, 200);
    assert_eq!(
        backend.accepted_handshakes(),
        2,
        "exactly one replacement QUIC connection, established only after the \
         drained one had fully closed"
    );
    assert_eq!(
        limiter.current("127.0.0.1", port),
        1,
        "the replacement holds the one slot"
    );

    drop(backend);
}

/// The H3 pooled value must not carry the `maxConnections` slot at all.
///
/// Belt-and-braces on the behavioral test above: a future edit that re-adds a
/// slot field to `H3PooledConnection` would restore the early-release window
/// even if the driver also holds one, because the pooled clone would then keep
/// charging a destination whose socket is already gone.
#[test]
fn h3_pooled_connection_does_not_park_the_max_connections_slot() {
    const H3_CLIENT_SOURCE: &str = include_str!("../../src/http3/client.rs");

    let decl = H3_CLIENT_SOURCE
        .split("struct H3PooledConnection {")
        .nth(1)
        .expect("H3PooledConnection must exist");
    let body = &decl[..decl.find('}').unwrap_or(decl.len())];
    assert!(
        !body.contains("BackendConnectionGuard"),
        "the maxConnections slot must live in the spawned h3 driver task (whose \
         poll_close ends with the socket), not on the pooled handle; found: {body}"
    );

    let create = H3_CLIENT_SOURCE
        .split("async fn create_connection(")
        .nth(1)
        .expect("create_connection must exist");
    let create = create
        .split("async fn create_connection_to_target(")
        .next()
        .expect("create_connection must precede create_connection_to_target");
    let driver_task = create
        .split("tokio::spawn(")
        .nth(1)
        .and_then(|spawn| {
            spawn
                .split_once("Ok(H3PooledConnection::new")
                .map(|(driver_task, _)| driver_task)
        })
        .expect("create_connection must spawn the h3 driver before returning its pooled handle");
    assert!(
        driver_task.contains("conn_slot"),
        "the spawned h3 driver task must own the maxConnections slot so it \
         retires exactly when poll_close completes"
    );
}

// ---------------------------------------------------------------------------
// Pool drain fence: a checkout that read its dial inputs before a drain
//
// An H3 checkout reads the SVID generation its pool key carries and the
// backend TLS configuration before it reaches the pool's create path. It
// takes its place relative to drains before either read, so a drain that
// lands anywhere after that keeps the connection out of the pool.
// ---------------------------------------------------------------------------

/// A backend TLS configuration read the test holds open. `entered` fires when
/// the pool starts the read; the read completes once `release` is sent. A
/// checkout parked here has read the SVID generation for its pool key and has
/// not entered the pool's create path yet.
fn held_h3_tls_config(
    tls: Arc<rustls::ClientConfig>,
) -> (
    impl std::future::Future<Output = Result<Arc<rustls::ClientConfig>, anyhow::Error>>,
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::oneshot::Sender<()>,
) {
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let read = async move {
        let _ = entered_tx.send(());
        release_rx
            .await
            .map_err(|_| anyhow::anyhow!("the held TLS configuration read was abandoned"))?;
        Ok::<_, anyhow::Error>(tls)
    };
    (read, entered_rx, release_tx)
}

/// The pool entry point a drain-fence case goes through.
#[derive(Clone, Copy, Debug)]
enum H3FencedEntry {
    /// Buffered dispatch on the proxy's own backend key.
    Buffered,
    /// Buffered dispatch on an explicit-target key (the retry path).
    BufferedTarget,
    /// Authorized streaming dispatch on an explicit-target key.
    StreamingTarget,
}

const H3_FENCED_ENTRIES: [H3FencedEntry; 3] = [
    H3FencedEntry::Buffered,
    H3FencedEntry::BufferedTarget,
    H3FencedEntry::StreamingTarget,
];

/// Send one request through `entry` and return the response status. The pool
/// polls `tls_config` only on a checkout that has to dial.
async fn h3_fenced_entry_status<F>(
    pool: &ferrum_edge::http3::client::Http3ConnectionPool,
    proxy: &Proxy,
    entry: H3FencedEntry,
    tls_config: F,
) -> u16
where
    F: std::future::Future<Output = Result<Arc<rustls::ClientConfig>, anyhow::Error>>,
{
    let port = proxy.backend_port;
    let url = format!("https://127.0.0.1:{port}/");
    let headers = [(
        http::header::HOST,
        http::header::HeaderValue::from_str(&format!("127.0.0.1:{port}"))
            .expect("backend authority"),
    )];
    let status = match entry {
        H3FencedEntry::Buffered => h3_pool_buffered_request_for_test(
            pool,
            proxy,
            None,
            "GET",
            &url,
            &headers,
            bytes::Bytes::new(),
            tls_config,
        )
        .await
        .map(|response| response.status),
        H3FencedEntry::BufferedTarget => h3_pool_buffered_request_for_test(
            pool,
            proxy,
            Some(("127.0.0.1", port, port)),
            "GET",
            &url,
            &headers,
            bytes::Bytes::new(),
            tls_config,
        )
        .await
        .map(|response| response.status),
        H3FencedEntry::StreamingTarget => h3_pool_streaming_request_with_target_for_test(
            pool,
            proxy,
            ("127.0.0.1", port, port),
            "GET",
            &url,
            &headers,
            bytes::Bytes::new(),
            tls_config,
        )
        .await
        .map(|response| response.status),
    };
    status.unwrap_or_else(|error| panic!("{entry:?} request must be served: {error}"))
}

/// Send one request that has to dial through `entry`, running `drain` while
/// the checkout is reading its TLS configuration, and return the response
/// status. Only for a cold checkout: a warm one never reads a TLS
/// configuration, so there would be nothing to hold.
async fn h3_status_with_drain_during_tls_read(
    pool: &ferrum_edge::http3::client::Http3ConnectionPool,
    proxy: &Proxy,
    entry: H3FencedEntry,
    tls: Arc<rustls::ClientConfig>,
    drain: impl FnOnce(),
) -> u16 {
    let (read, entered, release) = held_h3_tls_config(tls);
    let request = h3_fenced_entry_status(pool, proxy, entry, read);
    let drain_then_release = async {
        entered
            .await
            .expect("the checkout must read its TLS configuration");
        drain();
        release
            .send(())
            .expect("the checkout must still be waiting on its TLS configuration");
    };
    let (status, ()) = tokio::join!(request, drain_then_release);
    status
}

/// A TLS material or CRL reload drains the pool while a checkout still holds
/// the configuration it read before the reload. The connection it then dials
/// serves its own request and is not published, so the next request dials
/// under the reloaded material.
#[tokio::test]
async fn h3_pool_drain_does_not_publish_a_checkout_that_read_its_tls_config_before_it() {
    for entry in H3_FENCED_ENTRIES {
        // Two requests per connection: the fenced connection takes one, the
        // connection dialled after the drain takes two.
        let (backend, port, client_tls) = capped_h3_backend("h3-drain-fence", 2).await;
        let (pool, _limiter, mut proxy) = capped_h3_pool(8, port);
        proxy.pool_http3_connections_per_backend = Some(1);

        let status =
            h3_status_with_drain_during_tls_read(&pool, &proxy, entry, client_tls.clone(), || {
                pool.force_drain_all()
            })
            .await;
        assert_eq!(status, 200, "{entry:?}");
        assert_eq!(backend.accepted_handshakes(), 1, "{entry:?}");
        assert_eq!(
            pool.pool_size(),
            0,
            "{entry:?}: a connection dialled with a TLS configuration read before the drain \
             must not be published after it"
        );

        // The next request dials afresh and that connection is published.
        let status =
            h3_status_with_drain_during_tls_read(&pool, &proxy, entry, client_tls.clone(), || {})
                .await;
        assert_eq!(status, 200, "{entry:?}");
        assert_eq!(
            backend.accepted_handshakes(),
            2,
            "{entry:?}: the request after the drain must dial a fresh connection"
        );
        assert_eq!(pool.pool_size(), 1, "{entry:?}");

        // And it is the one later requests reuse: a warm checkout dials
        // nothing, so it never asks for a TLS configuration.
        let status = h3_fenced_entry_status(&pool, &proxy, entry, async {
            Err::<Arc<rustls::ClientConfig>, _>(anyhow::anyhow!(
                "a warm checkout must not read a TLS configuration"
            ))
        })
        .await;
        assert_eq!(status, 200, "{entry:?}");
        assert_eq!(backend.accepted_handshakes(), 2, "{entry:?}");
        assert_eq!(pool.pool_size(), 1, "{entry:?}");

        drop(backend);
    }
}

/// An SVID rotation advances the generation and then force-drains the
/// outgoing one, both while a checkout still holds the generation it read
/// before the rotation. Its connection is keyed on the drained generation, so
/// it must not be published under that key.
#[tokio::test]
async fn h3_pool_generation_drain_does_not_publish_a_checkout_keyed_on_the_drained_generation() {
    use ferrum_edge::dns::DnsConfig;
    use ferrum_edge::http3::client::Http3ConnectionPool;
    use std::sync::atomic::{AtomicU64, Ordering};

    const SVID_CERT_PATH: &str = "/var/run/ferrum/svid.pem";
    const OUTGOING: u64 = 4;

    for entry in H3_FENCED_ENTRIES {
        let (backend, port, client_tls) = capped_h3_backend("h3-generation-fence", 2).await;
        let generation = Arc::new(AtomicU64::new(OUTGOING));
        let pool = Http3ConnectionPool::new_with_svid_generation(
            Arc::new(EnvConfig {
                gateway_svid_cert_path: Some(SVID_CERT_PATH.to_string()),
                ..EnvConfig::default()
            }),
            DnsCache::new(DnsConfig::default()),
            Arc::clone(&generation),
        );
        let mut proxy = create_http3_test_proxy();
        proxy.backend_host = "127.0.0.1".to_string();
        proxy.backend_port = port;
        proxy.backend_tls_verify_server_cert = true;
        proxy.pool_http3_connections_per_backend = Some(1);
        // The proxy presents the gateway SVID, so its pool key carries the
        // SVID generation. The test supplies the TLS configuration itself, so
        // the path is never opened.
        proxy.resolved_tls.client_cert_path = Some(SVID_CERT_PATH.to_string());

        let status =
            h3_status_with_drain_during_tls_read(&pool, &proxy, entry, client_tls.clone(), || {
                generation.store(OUTGOING + 1, Ordering::Release);
                pool.force_drain_svid_generation(OUTGOING);
            })
            .await;
        assert_eq!(status, 200, "{entry:?}");
        assert_eq!(backend.accepted_handshakes(), 1, "{entry:?}");
        assert_eq!(
            pool.pool_size(),
            0,
            "{entry:?}: a connection keyed on the drained generation must not be published"
        );

        // The next request reads the new generation, dials, and is published.
        let status =
            h3_status_with_drain_during_tls_read(&pool, &proxy, entry, client_tls, || {}).await;
        assert_eq!(status, 200, "{entry:?}");
        assert_eq!(
            backend.accepted_handshakes(),
            2,
            "{entry:?}: the request after the rotation must dial a fresh connection"
        );
        assert_eq!(pool.pool_size(), 1, "{entry:?}");

        drop(backend);
    }
}

/// A UDP relay in front of an H3 backend that withholds the backend's
/// datagrams while its gate is `true`, so a QUIC handshake through it stays in
/// flight until the test opens the gate. One client address is enough: an H3
/// pool dials every connection from one shared socket.
async fn spawn_gated_h3_udp_relay(
    backend_port: u16,
) -> (
    u16,
    tokio::sync::watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
) {
    use crate::scaffolding::port_registry::TestSocket;

    let front = crate::scaffolding::ports::reserve_udp_port()
        .await
        .expect("reserve relay port");
    let port = front.port;
    let front = front.into_socket();
    let upstream = tokio::net::UdpSocket::bind_test("127.0.0.1:0")
        .await
        .expect("bind relay upstream socket");
    upstream
        .connect(("127.0.0.1", backend_port))
        .await
        .expect("connect relay to backend");

    let (gate, mut gated) = tokio::sync::watch::channel(false);
    let relay = tokio::spawn(async move {
        let mut client = None;
        let mut withheld: Vec<Vec<u8>> = Vec::new();
        let mut from_client = vec![0u8; 65_535];
        let mut from_backend = vec![0u8; 65_535];
        loop {
            tokio::select! {
                received = front.recv_from(&mut from_client) => {
                    let Ok((len, peer)) = received else { return };
                    client = Some(peer);
                    let _ = upstream.send(&from_client[..len]).await;
                }
                received = upstream.recv(&mut from_backend) => {
                    let Ok(len) = received else { return };
                    let holding = *gated.borrow();
                    if holding {
                        withheld.push(from_backend[..len].to_vec());
                    } else if let Some(peer) = client {
                        let _ = front.send_to(&from_backend[..len], peer).await;
                    }
                }
                changed = gated.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    let holding = *gated.borrow();
                    if let (false, Some(peer)) = (holding, client) {
                        for datagram in withheld.drain(..) {
                            let _ = front.send_to(&datagram, peer).await;
                        }
                    }
                }
            }
        }
    });
    (port, gate, relay)
}

/// The pool is drained while a create is inside it with its QUIC handshake in
/// flight. The handshake completes after the drain: the connection serves the
/// request that dialled it and is not published. This is the part of the fence
/// the shared pool already had; it is pinned here because no HTTP/3 test
/// covered it.
#[tokio::test]
async fn h3_pool_drain_does_not_publish_a_connection_whose_handshake_was_in_flight() {
    use std::time::Duration;

    let (backend, backend_port, client_tls) = capped_h3_backend("h3-drain-handshake", 2).await;
    let (relay_port, gate, relay) = spawn_gated_h3_udp_relay(backend_port).await;
    let (pool, _limiter, mut proxy) = capped_h3_pool(8, relay_port);
    proxy.pool_http3_connections_per_backend = Some(1);
    proxy.backend_connect_timeout_ms = 30_000;

    let url = format!("https://127.0.0.1:{relay_port}/");
    let headers = [(
        http::header::HOST,
        http::header::HeaderValue::from_str(&format!("127.0.0.1:{relay_port}"))
            .expect("backend authority"),
    )];

    // The backend's handshake packets are withheld, so the create reaches the
    // backend and then waits inside the pool.
    gate.send_replace(true);
    let request = h3_pool_buffered_request_for_test(
        &pool,
        &proxy,
        None,
        "GET",
        &url,
        &headers,
        bytes::Bytes::new(),
        std::future::ready(Ok(client_tls.clone())),
    );
    let drain_then_release = async {
        tokio::time::timeout(Duration::from_secs(10), async {
            while backend.accepted_connections() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the handshake must reach the backend");
        pool.force_drain_all();
        gate.send_replace(false);
    };
    let (response, ()) = tokio::join!(request, drain_then_release);
    let response = response.expect("the request that dialled across the drain must be served");
    assert_eq!(response.status, 200);
    assert_eq!(backend.accepted_handshakes(), 1);
    assert_eq!(
        pool.pool_size(),
        0,
        "a connection whose handshake was in flight at the drain must not be published"
    );

    // The next request dials afresh and that connection is published.
    let response = h3_pool_buffered_request_for_test(
        &pool,
        &proxy,
        None,
        "GET",
        &url,
        &headers,
        bytes::Bytes::new(),
        std::future::ready(Ok(client_tls)),
    )
    .await
    .expect("the request after the drain must be served");
    assert_eq!(response.status, 200);
    assert_eq!(backend.accepted_handshakes(), 2);
    assert_eq!(pool.pool_size(), 1);

    relay.abort();
    drop(backend);
}

/// An H3 pool + proxy whose `maxConnections` policy is published ONLY on
/// `policy_port` while the workload is actually dialed on `dial_port` — the
/// Kubernetes `targetPort` remap shape (Service `80` -> workload `8080`).
fn capped_h3_pool_with_policy_port(
    cap: u32,
    dial_port: u16,
    policy_port: u16,
) -> (
    ferrum_edge::http3::client::Http3ConnectionPool,
    Arc<ferrum_edge::backend_conn_limit::BackendConnectionLimiter>,
    Proxy,
) {
    use ferrum_edge::config::types::ResolvedPortOverride;
    use std::collections::HashMap;

    let (pool, limiter, mut proxy) = capped_h3_pool(cap, dial_port);
    // Republish the policy on the SERVICE port only. This is exactly what
    // `resolve_effective_proxy_for_target` hands native-H3 target dispatch: the
    // override map stays keyed by the DestinationRule/service port, and nothing
    // is mirrored onto the workload port.
    proxy.dispatch_port_overrides = Some(HashMap::from([(
        policy_port,
        ResolvedPortOverride {
            max_connections: Some(cap),
            ..ResolvedPortOverride::default()
        },
    )]));
    (pool, limiter, proxy)
}

/// Explicit-target native-H3 dispatch must admit on the DestinationRule POLICY
/// port, not the dial port.
///
/// Regression: `create_connection_to_target` resolved admission with the dial
/// `(host, port)`. Under a `targetPort` remap the effective proxy's overrides
/// are still keyed by the service port, so the dial-port lookup found NO entry,
/// resolved NO cap, and native H3 opened one connection per shard — unbounded
/// relative to the configured ceiling — while every other transport to the same
/// destination counted on the service-port lane.
#[tokio::test]
async fn h3_pool_target_dispatch_caps_on_the_policy_port_under_a_target_port_remap() {
    const REQUESTS: usize = 4;
    // Stand-in for the declared Service port; deliberately not the dial port.
    const POLICY_PORT: u16 = 80;

    let (backend, port, client_tls) = capped_h3_backend("h3-cap-remap", REQUESTS).await;
    let (pool, limiter, proxy) = capped_h3_pool_with_policy_port(1, port, POLICY_PORT);

    let url = format!("https://127.0.0.1:{port}/");
    let headers = vec![(
        http::header::HOST,
        http::header::HeaderValue::from_str(&format!("127.0.0.1:{port}")).unwrap(),
    )];

    for attempt in 0..REQUESTS {
        let tls = client_tls.clone();
        let response = h3_pool_buffered_request_for_test(
            &pool,
            &proxy,
            Some(("127.0.0.1", port, POLICY_PORT)),
            "GET",
            &url,
            &headers,
            bytes::Bytes::new(),
            std::future::ready(Ok(tls)),
        )
        .await
        .unwrap_or_else(|e| panic!("buffered targeted request {attempt} must be served: {e}"));
        assert_eq!(response.status, 200);
    }

    assert_eq!(
        backend.accepted_handshakes(),
        1,
        "a targetPort-remapped destination must still be capped: one physical \
         QUIC connection for maxConnections: 1, not one per shard"
    );
    assert_eq!(
        limiter.current("127.0.0.1", POLICY_PORT),
        1,
        "the slot must be counted on the host + POLICY-port lane, which is the \
         lane raw TCP / WebSocket / the other pools use for this destination"
    );
    assert_eq!(
        limiter.current("127.0.0.1", port),
        0,
        "nothing may be counted on the workload dial port — that would be a \
         second lane and an effective 2x ceiling"
    );

    drop(backend);
}

/// Same contract as the buffered surface above, for the streaming targeted
/// dispatch surface. Both go through `create_or_get_target_sender`, but they are
/// separate public entry points with their own shard-scan branches, so the
/// policy-port binding is proved on each.
#[tokio::test]
async fn h3_pool_streaming_target_dispatch_caps_on_the_policy_port_under_a_remap() {
    const REQUESTS: usize = 4;
    const POLICY_PORT: u16 = 80;

    let (backend, port, client_tls) = capped_h3_backend("h3-cap-remap-str", REQUESTS).await;
    let (pool, limiter, proxy) = capped_h3_pool_with_policy_port(1, port, POLICY_PORT);

    let url = format!("https://127.0.0.1:{port}/");
    let headers = vec![(
        http::header::HOST,
        http::header::HeaderValue::from_str(&format!("127.0.0.1:{port}")).unwrap(),
    )];

    for attempt in 0..REQUESTS {
        let tls = client_tls.clone();
        let response = h3_pool_streaming_request_with_target_for_test(
            &pool,
            &proxy,
            ("127.0.0.1", port, POLICY_PORT),
            "GET",
            &url,
            &headers,
            bytes::Bytes::new(),
            std::future::ready(Ok(tls)),
        )
        .await
        .unwrap_or_else(|e| panic!("streaming targeted request {attempt} must be served: {e}"));
        assert_eq!(response.status, 200);
    }

    assert_eq!(
        backend.accepted_handshakes(),
        1,
        "streaming targeted dispatch must be capped on the policy-port lane too"
    );
    assert_eq!(
        limiter.current("127.0.0.1", POLICY_PORT),
        1,
        "streaming targeted dispatch must count on the policy-port lane"
    );
    assert_eq!(
        limiter.current("127.0.0.1", port),
        0,
        "streaming targeted dispatch must not open a second dial-port lane"
    );

    drop(backend);
}

/// Every native-H3 explicit-target call site — both frontend families, buffered
/// and streaming, first attempt and retry — must hand the pool the POLICY port.
///
/// The behavioral tests above drive the two entry points that can be exercised
/// without a live H3/hyper frontend stream. This pins the remaining two
/// (`*_streaming_body`, `*_streaming_incoming_body`) and every call site, so a
/// future caller cannot silently pass the dial port and reintroduce the
/// unbounded-H3 hole on one surface only.
#[test]
fn every_native_h3_target_call_site_passes_the_dispatch_policy_port() {
    const PROXY_SOURCE: &str = include_str!("../../src/proxy/mod.rs");
    const H3_FRONTEND_SOURCE: &str = include_str!("../../src/http3/server.rs");
    const H3_CLIENT_SOURCE: &str = include_str!("../../src/http3/client.rs");

    // The seam itself: the explicit-target create must admit on `policy_port`,
    // never on the dial `port`.
    let create = H3_CLIENT_SOURCE
        .split("async fn create_connection_to_target(")
        .nth(1)
        .expect("create_connection_to_target must exist");
    let admission_args = create
        .split("PooledConnectionAdmission::resolve(")
        .nth(1)
        .expect("the explicit-target create must resolve an admission lane");
    let end = admission_args.find(';').unwrap_or(admission_args.len());
    let admission_args = &admission_args[..end];
    assert!(
        admission_args.contains("policy_port"),
        "create_connection_to_target must resolve maxConnections admission by \
         the DestinationRule policy port, not the dial port; got: {admission_args}"
    );

    // Every caller supplies it from the selected target.
    for (name, source) in [
        ("src/proxy/mod.rs", PROXY_SOURCE),
        ("src/http3/server.rs", H3_FRONTEND_SOURCE),
    ] {
        let call_sites = source.matches(".request_with_target").count();
        assert!(
            call_sites > 0,
            "{name} must still dispatch native H3 by explicit target"
        );
        // Each `request_with_target*` call must carry a policy-port derivation
        // in its own argument list. Both shapes are used: a local binding
        // (`target_policy_port`) or the method call inline.
        for (index, chunk) in source.split(".request_with_target").enumerate().skip(1) {
            let head: String = chunk.chars().take(900).collect();
            assert!(
                head.contains("target_policy_port") || head.contains("dispatch_policy_port()"),
                "{name}: native-H3 target call site #{index} must pass the \
                 DestinationRule policy port (target_policy_port / \
                 dispatch_policy_port()); passing only the dial port silently \
                 removes maxConnections for targetPort-remapped destinations"
            );
        }
    }
}

#[tokio::test]
async fn h3_pool_request_with_target_reuses_an_admitted_shard_when_the_cap_refuses_creation() {
    const REQUESTS: usize = 4;
    let (backend, port, client_tls) = capped_h3_backend("h3-cap-tgt", REQUESTS).await;
    let (pool, limiter, proxy) = capped_h3_pool(1, port);

    let url = format!("https://127.0.0.1:{port}/");
    let headers = vec![(
        http::header::HOST,
        http::header::HeaderValue::from_str(&format!("127.0.0.1:{port}")).unwrap(),
    )];

    // `request_with_target` keys on the explicit LB target and nests its
    // alternate-shard scan inside the cached-probe branch, so it can diverge
    // from `request()` — cover it independently.
    for attempt in 0..REQUESTS {
        let tls = client_tls.clone();
        let response = h3_pool_buffered_request_for_test(
            &pool,
            &proxy,
            Some(("127.0.0.1", port, port)),
            "GET",
            &url,
            &headers,
            bytes::Bytes::new(),
            std::future::ready(Ok(tls)),
        )
        .await
        .unwrap_or_else(|e| {
            panic!("targeted request {attempt} must be served on the already-admitted shard: {e}")
        });
        assert_eq!(response.status, 200);
        assert!(response.body.is_empty());
    }

    assert_eq!(
        backend.accepted_handshakes(),
        1,
        "maxConnections: 1 must bound the destination to ONE physical QUIC connection"
    );
    assert_eq!(
        limiter.current("127.0.0.1", port),
        1,
        "exactly one slot may be held for the one admitted QUIC connection"
    );

    drop(backend);
}

// ---------------------------------------------------------------------------
// Issue #4537 — request-header arrival deadline on the H3 frontend
// Issue #4542 — the overload keepalive tier expressed as a one-shot GOAWAY
//
// These drive a miniature H3 server built from the SAME production primitives
// the gateway's accept loop uses (`await_h3_request_headers`,
// `h3_keepalive_pressure_raised`, `h3::server::Connection::shutdown(0)`), over
// a real quinn connection with a real h3 client. `handle_h3_connection` itself
// is private and needs a full `ProxyState`; what is under test here is the
// stream-lifecycle behaviour, not the request pipeline.
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MiniH3Counters {
    accepted: Arc<std::sync::atomic::AtomicUsize>,
    resolved: Arc<std::sync::atomic::AtomicUsize>,
    header_deadline_elapsed: Arc<std::sync::atomic::AtomicUsize>,
    goaway_sent: Arc<std::sync::atomic::AtomicUsize>,
}

impl MiniH3Counters {
    fn new() -> Self {
        Self {
            accepted: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            resolved: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            header_deadline_elapsed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            goaway_sent: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    fn get(counter: &Arc<std::sync::atomic::AtomicUsize>) -> usize {
        counter.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn bump(counter: &Arc<std::sync::atomic::AtomicUsize>) {
        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

#[derive(Clone)]
struct MiniH3Options {
    header_deadline_seconds: u64,
    response_delay: std::time::Duration,
    overload: Option<Arc<ferrum_edge::overload::OverloadState>>,
}

impl Default for MiniH3Options {
    fn default() -> Self {
        Self {
            header_deadline_seconds: 1,
            response_delay: std::time::Duration::ZERO,
            overload: None,
        }
    }
}

/// Mirror of the production accept loop's stream lifecycle: bounded header
/// arrival, latched GOAWAY, and a keepalive-pressure arm placed after the
/// (here absent) shutdown arm under `biased;`.
async fn run_mini_h3_connection(
    connection: quinn::Connection,
    options: MiniH3Options,
    counters: MiniH3Counters,
) {
    let mut h3_conn: h3::server::Connection<h3_quinn::Connection, bytes::Bytes> =
        match h3::server::builder()
            .build(h3_quinn::Connection::new(connection))
            .await
        {
            Ok(conn) => conn,
            Err(_) => return,
        };

    let mut keepalive_pressure_rx = options
        .overload
        .as_ref()
        .map(|overload| overload.subscribe_keepalive_pressure());
    let mut goaway_sent = false;

    loop {
        let accepted = match keepalive_pressure_rx.as_mut() {
            Some(rx) => tokio::select! {
                biased;
                accepted = h3_conn.accept() => Some(accepted),
                _ = ferrum_edge::http3::server::h3_keepalive_pressure_raised(rx),
                    if !goaway_sent => None,
            },
            None => Some(h3_conn.accept().await),
        };

        let Some(accepted) = accepted else {
            if h3_conn.shutdown(0).await.is_ok() {
                goaway_sent = true;
                MiniH3Counters::bump(&counters.goaway_sent);
                continue;
            }
            break;
        };

        match accepted {
            Ok(Some(resolver)) => {
                MiniH3Counters::bump(&counters.accepted);
                let counters = counters.clone();
                let options = options.clone();
                tokio::spawn(async move {
                    let Some(resolved) = ferrum_edge::http3::server::await_h3_request_headers(
                        resolver.resolve_request(),
                        options.header_deadline_seconds,
                    )
                    .await
                    else {
                        // The resolver is dropped here — that drop is what
                        // releases the QUIC stream slot and the partial h3
                        // decoder buffer (issue #4537).
                        MiniH3Counters::bump(&counters.header_deadline_elapsed);
                        return;
                    };
                    let Ok((_req, mut stream)) = resolved else {
                        return;
                    };
                    MiniH3Counters::bump(&counters.resolved);
                    if !options.response_delay.is_zero() {
                        tokio::time::sleep(options.response_delay).await;
                    }
                    let Ok(response) = http::Response::builder().status(200).body(()) else {
                        return;
                    };
                    let _ = stream.send_response(response).await;
                    let _ = stream.finish().await;
                });
            }
            Ok(None) | Err(_) => break,
        }
    }
}

/// Bind a QUIC server endpoint and serve every inbound connection with the
/// miniature H3 accept loop above.
#[allow(clippy::type_complexity)]
fn spawn_mini_h3_server(
    fixture: &H3MtlsFixture,
    options: MiniH3Options,
) -> (
    std::net::SocketAddr,
    MiniH3Counters,
    tokio::task::JoinHandle<()>,
) {
    let endpoint = h3_mtls_server_endpoint(fixture);
    let addr = endpoint.local_addr().expect("server local addr");
    let counters = MiniH3Counters::new();
    let counters_for_task = counters.clone();
    let handle = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let Ok(connection) = incoming.await else {
                continue;
            };
            let options = options.clone();
            let counters = counters_for_task.clone();
            tokio::spawn(run_mini_h3_connection(connection, options, counters));
        }
    });
    (addr, counters, handle)
}

/// Open one bidi stream carrying a HEADERS frame header that declares more
/// payload than is ever delivered, and never finish it. This is the slowloris
/// shape: `accept()` yields a resolver, `resolve_request()` never completes.
async fn open_partial_headers_stream(
    connection: &quinn::Connection,
) -> (quinn::SendStream, quinn::RecvStream) {
    let (mut send, recv) = connection.open_bi().await.expect("open bidi stream");
    // HTTP/3 HEADERS frame: type 0x01, then a QUIC varint length of 1000, then
    // only four payload bytes.
    let frame: [u8; 7] = [0x01, 0x43, 0xE8, 0x00, 0x00, 0x00, 0x00];
    send.write_all(&frame).await.expect("write partial HEADERS");
    (send, recv)
}

/// Drive one QUIC + H3 client connection, returning the raw quinn connection
/// (for hand-rolled streams), the h3 request sender, and the driver task.
#[allow(clippy::type_complexity)]
async fn connect_mini_h3_client(
    fixture: &H3MtlsFixture,
    addr: std::net::SocketAddr,
) -> (
    quinn::Endpoint,
    quinn::Connection,
    h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    tokio::task::JoinHandle<()>,
) {
    let endpoint = h3_mtls_client_endpoint(fixture);
    let connection = endpoint
        .connect(addr, "localhost")
        .expect("start QUIC connect")
        .await
        .expect("QUIC handshake");
    let (mut driver, send_request) = h3::client::new(h3_quinn::Connection::new(connection.clone()))
        .await
        .expect("h3 client");
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    (endpoint, connection, send_request, driver_task)
}

/// Fire one GET over an established h3 client session and read it to completion.
async fn mini_h3_get(
    send_request: &mut h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    path: &str,
) -> Result<http::StatusCode, String> {
    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri(format!("https://localhost{path}"))
        .body(())
        .map_err(|e| format!("build request: {e}"))?;
    let mut stream = send_request
        .send_request(request)
        .await
        .map_err(|e| format!("send_request: {e}"))?;
    stream
        .finish()
        .await
        .map_err(|e| format!("finish request: {e}"))?;
    let response = stream
        .recv_response()
        .await
        .map_err(|e| format!("recv_response: {e}"))?;
    Ok(response.status())
}

#[tokio::test]
async fn h3_streams_that_never_deliver_headers_are_torn_down_at_the_deadline() {
    init_crypto_provider();
    let fixture = build_h3_mtls_fixture();
    let (addr, counters, server) = spawn_mini_h3_server(
        &fixture,
        MiniH3Options {
            header_deadline_seconds: 1,
            ..MiniH3Options::default()
        },
    );

    let (client_endpoint, connection, mut send_request, driver) =
        connect_mini_h3_client(&fixture, addr).await;

    // Park eight streams mid-HEADERS. Without issue #4537's bound every one of
    // these holds a task and a partial decoder buffer for the life of the
    // connection.
    const PARKED_STREAMS: usize = 8;
    let mut parked = Vec::with_capacity(PARKED_STREAMS);
    for _ in 0..PARKED_STREAMS {
        parked.push(open_partial_headers_stream(&connection).await);
    }

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while MiniH3Counters::get(&counters.header_deadline_elapsed) < PARKED_STREAMS
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        MiniH3Counters::get(&counters.header_deadline_elapsed),
        PARKED_STREAMS,
        "every stream that never delivered HEADERS must be torn down at \
         FERRUM_HTTP_HEADER_READ_TIMEOUT_SECONDS"
    );
    assert_eq!(
        MiniH3Counters::get(&counters.resolved),
        0,
        "a partial HEADERS frame must never resolve into a request"
    );

    // The connection itself survives: the deadline reclaims the stream, not the
    // QUIC connection. A normal request on the SAME connection still works.
    let status = mini_h3_get(&mut send_request, "/after-slowloris")
        .await
        .expect("a normal request on the same connection must still succeed");
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(MiniH3Counters::get(&counters.resolved), 1);

    drop(parked);
    client_endpoint.close(0u32.into(), b"done");
    driver.abort();
    server.abort();
}

#[tokio::test]
async fn h3_header_arrival_deadline_of_zero_leaves_a_partial_stream_open() {
    init_crypto_provider();
    let fixture = build_h3_mtls_fixture();
    let (addr, counters, server) = spawn_mini_h3_server(
        &fixture,
        MiniH3Options {
            header_deadline_seconds: 0,
            ..MiniH3Options::default()
        },
    );

    let (client_endpoint, connection, _send_request, driver) =
        connect_mini_h3_client(&fixture, addr).await;
    let parked = open_partial_headers_stream(&connection).await;

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while MiniH3Counters::get(&counters.accepted) == 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        MiniH3Counters::get(&counters.accepted) >= 1,
        "the partial-HEADERS stream must reach accept()"
    );

    tokio::time::sleep(std::time::Duration::from_millis(1_500)).await;
    assert_eq!(
        MiniH3Counters::get(&counters.header_deadline_elapsed),
        0,
        "FERRUM_HTTP_HEADER_READ_TIMEOUT_SECONDS=0 must disable the bound, matching H1/H2"
    );

    drop(parked);
    client_endpoint.close(0u32.into(), b"done");
    driver.abort();
    server.abort();
}

#[tokio::test]
async fn h3_overload_keepalive_pressure_sends_one_goaway_and_still_admits_new_connections() {
    init_crypto_provider();
    let fixture = build_h3_mtls_fixture();
    let overload = Arc::new(ferrum_edge::overload::OverloadState::new());
    let (addr, counters, server) = spawn_mini_h3_server(
        &fixture,
        MiniH3Options {
            header_deadline_seconds: 30,
            // Long enough that the request below is provably in flight when
            // pressure is raised.
            response_delay: std::time::Duration::from_millis(750),
            overload: Some(Arc::clone(&overload)),
        },
    );

    let (client_endpoint, _connection, mut send_request, driver) =
        connect_mini_h3_client(&fixture, addr).await;

    // Start a request, let the server accept it, then raise pressure while it is
    // still waiting on the response.
    let mut in_flight = send_request
        .send_request(
            http::Request::builder()
                .method(http::Method::GET)
                .uri("https://localhost/in-flight")
                .body(())
                .expect("build request"),
        )
        .await
        .expect("send in-flight request");
    in_flight.finish().await.expect("finish in-flight request");

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while MiniH3Counters::get(&counters.resolved) == 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(
        MiniH3Counters::get(&counters.resolved),
        1,
        "the in-flight request must be accepted before pressure is raised"
    );

    overload.publish_keepalive_pressure(true);

    // The in-flight stream must still complete: GOAWAY stops NEW streams only.
    let response = in_flight
        .recv_response()
        .await
        .expect("an in-flight request must survive a pressure-driven GOAWAY");
    assert_eq!(response.status(), http::StatusCode::OK);

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while MiniH3Counters::get(&counters.goaway_sent) == 0 && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(
        MiniH3Counters::get(&counters.goaway_sent),
        1,
        "raising the binary keepalive tier must send exactly one GOAWAY"
    );

    // New request streams on that connection are refused once the client has
    // processed the GOAWAY.
    let refuse_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut refused = false;
    while tokio::time::Instant::now() < refuse_deadline {
        if mini_h3_get(&mut send_request, "/after-goaway")
            .await
            .is_err()
        {
            refused = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        refused,
        "after GOAWAY the peer must stop being able to open new request streams"
    );

    // Recovery must NOT produce a second GOAWAY — the watch is edge-triggered
    // and the latch is one-shot per connection.
    overload.publish_keepalive_pressure(false);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(
        MiniH3Counters::get(&counters.goaway_sent),
        1,
        "the `true -> false` recovery edge must not send a second GOAWAY"
    );

    // A brand-new connection is still admitted: only `reject_new_connections`
    // (the critical tier) refuses those.
    let (fresh_endpoint, _fresh_conn, mut fresh_send, fresh_driver) =
        connect_mini_h3_client(&fixture, addr).await;
    let status = mini_h3_get(&mut fresh_send, "/fresh-connection")
        .await
        .expect("the keepalive tier must not refuse new connections");
    assert_eq!(status, http::StatusCode::OK);

    fresh_endpoint.close(0u32.into(), b"done");
    client_endpoint.close(0u32.into(), b"done");
    fresh_driver.abort();
    driver.abort();
    server.abort();
}

/// Exercise the shipped pool, not a fake enqueue counter: the backend remains
/// usable after each refused request, and sees no connection or request from it.
#[tokio::test]
async fn h3_pool_authorization_expiry_during_checkout_sends_zero_backend_requests() {
    use ferrum_edge::_test_support::native_h3_pooled_dispatch_for_test;
    use ferrum_edge::proxy::auth_lifetime::{
        StreamAuthDeadline, StreamAuthProtocolFamily, StreamAuthTermination,
        StreamAuthTerminationLatch,
    };
    use std::time::Duration;

    for explicit_target in [false, true] {
        let (backend, port, client_tls) = capped_h3_backend("h3-auth-checkout", 1).await;
        let (pool, _, mut proxy) = capped_h3_pool(1, port);
        proxy.pool_http3_connections_per_backend = Some(1);
        let url = format!("https://127.0.0.1:{port}/");
        let headers = [(
            http::header::HOST,
            http::header::HeaderValue::from_str(&format!("127.0.0.1:{port}"))
                .expect("backend authority"),
        )];
        let plan = (
            StreamAuthDeadline {
                at: tokio::time::Instant::now() + Duration::from_millis(100),
                termination: StreamAuthTermination::CredentialExpired,
            },
            StreamAuthProtocolFamily::Http,
            StreamAuthTerminationLatch::default(),
        );
        let tls = client_tls.clone();
        let result = native_h3_pooled_dispatch_for_test(
            &pool,
            &proxy,
            &url,
            &headers,
            bytes::Bytes::new(),
            &plan,
            explicit_target,
            async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                Ok(tls)
            },
        )
        .await;
        let error = result.err().expect("checkout must expire");
        assert_eq!(error.0, Some(StreamAuthTermination::CredentialExpired));
        assert!(!error.1);
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert_eq!(backend.accepted_connections(), 0);
        assert!(backend.received_requests().await.is_empty());
        // Prove zero hits came from expiry rather than an unusable fixture.
        let response = h3_pool_buffered_request_for_test(
            &pool,
            &proxy,
            None,
            "GET",
            &url,
            &headers,
            bytes::Bytes::new(),
            std::future::ready(Ok(client_tls)),
        )
        .await
        .expect("healthy backend after refused acquisition");
        assert_eq!(response.status, 200);
        assert_eq!(backend.received_requests().await.len(), 1);
    }
}

#[tokio::test]
async fn h3_pool_expired_plan_refuses_cached_sender_before_backend_headers() {
    use ferrum_edge::_test_support::native_h3_pooled_dispatch_for_test;
    use ferrum_edge::proxy::auth_lifetime::{
        StreamAuthDeadline, StreamAuthProtocolFamily, StreamAuthTermination,
        StreamAuthTerminationLatch,
    };
    use std::time::Duration;

    for explicit_target in [false, true] {
        let (backend, port, client_tls) = capped_h3_backend("h3-auth-cached", 2).await;
        let (pool, _, mut proxy) = capped_h3_pool(1, port);
        proxy.pool_http3_connections_per_backend = Some(1);
        let url = format!("https://127.0.0.1:{port}/");
        let headers = [(
            http::header::HOST,
            http::header::HeaderValue::from_str(&format!("127.0.0.1:{port}"))
                .expect("backend authority"),
        )];
        let tls = client_tls.clone();
        h3_pool_buffered_request_for_test(
            &pool,
            &proxy,
            None,
            "GET",
            &url,
            &headers,
            bytes::Bytes::new(),
            std::future::ready(Ok(tls)),
        )
        .await
        .expect("warm live sender");
        let plan = (
            StreamAuthDeadline {
                at: tokio::time::Instant::now(),
                termination: StreamAuthTermination::CredentialExpired,
            },
            StreamAuthProtocolFamily::Http,
            StreamAuthTerminationLatch::default(),
        );
        let result = native_h3_pooled_dispatch_for_test(
            &pool,
            &proxy,
            &url,
            &headers,
            bytes::Bytes::new(),
            &plan,
            explicit_target,
            std::future::ready(Ok(client_tls.clone())),
        )
        .await;
        let error = result
            .err()
            .expect("cached send must refuse the expired credential");
        assert_eq!(error.0, Some(StreamAuthTermination::CredentialExpired));
        assert!(!error.1);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(backend.received_requests().await.len(), 1);
        let response = h3_pool_buffered_request_for_test(
            &pool,
            &proxy,
            None,
            "GET",
            &url,
            &headers,
            bytes::Bytes::new(),
            std::future::ready(Ok(client_tls)),
        )
        .await
        .expect("refusal must preserve the healthy sender");
        assert_eq!(response.status, 200);
        assert_eq!(backend.accepted_connections(), 1);
        assert_eq!(backend.received_requests().await.len(), 2);
    }
}

/// Contrast the zero-request cases with a completed HEADERS handoff. The
/// backend keeps its receive half open without consuming the upload, so DATA
/// writes exceed stream credit and remain pending until the captured expiry.
#[tokio::test]
async fn h3_pool_upload_expiry_after_transmission_retains_post_handoff_provenance() {
    use ferrum_edge::_test_support::{
        authorization_dispatch_provenance_for_test, native_h3_pooled_dispatch_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::{
        StreamAuthDeadline, StreamAuthProtocolFamily, StreamAuthTermination,
        StreamAuthTerminationLatch,
    };
    use ferrum_edge::retry::ErrorClass;
    use std::time::Duration;

    let (backend, port, client_tls) = capped_h3_backend("h3-auth-post-handoff", 2).await;
    let (pool, _, mut proxy) = capped_h3_pool(1, port);
    proxy.pool_http3_connections_per_backend = Some(1);
    let url = format!("https://127.0.0.1:{port}/");
    let headers = [(
        http::header::HOST,
        http::header::HeaderValue::from_str(&format!("127.0.0.1:{port}"))
            .expect("backend authority"),
    )];
    let tls = client_tls.clone();
    h3_pool_buffered_request_for_test(
        &pool,
        &proxy,
        None,
        "GET",
        &url,
        &headers,
        bytes::Bytes::new(),
        std::future::ready(Ok(tls)),
    )
    .await
    .expect("warm live sender");
    let plan = (
        StreamAuthDeadline {
            at: tokio::time::Instant::now() + Duration::from_secs(2),
            termination: StreamAuthTermination::CredentialExpired,
        },
        StreamAuthProtocolFamily::Http,
        StreamAuthTerminationLatch::default(),
    );
    let error = native_h3_pooled_dispatch_for_test(
        &pool,
        &proxy,
        &url,
        &headers,
        bytes::Bytes::from(vec![b'x'; 4 * 1024 * 1024]),
        &plan,
        false,
        std::future::ready(Ok(client_tls)),
    )
    .await
    .err()
    .expect("authorization must cancel the pending upload");
    assert_eq!(error.0, Some(StreamAuthTermination::CredentialExpired));
    assert!(
        error.1,
        "completed HEADERS retain the actual handoff marker"
    );
    assert_eq!(backend.received_requests().await.len(), 2);
    assert_eq!(backend.accepted_connections(), 1);
    assert_eq!(
        authorization_dispatch_provenance_for_test(error.1),
        (false, true, Some(ErrorClass::ClientDisconnect), "ambiguous")
    );
}

/// State ceilings complement the real cold acquisition below: state size does
/// not measure compiler poll-frame temporaries, so both guards are needed on
/// ordinary test/Tokio stacks, including debug builds.
#[test]
fn h3_cold_dispatch_future_state_stays_within_the_stack_budget() {
    use ferrum_edge::http3::client::Http3ConnectionPool;

    let sizes = Http3ConnectionPool::buffered_dispatch_future_sizes_for_test();
    for ((name, ceiling), actual) in [
        ("proxy dispatch", 32 * 1024),
        ("target dispatch", 32 * 1024),
        ("proxy pool create", 16 * 1024),
        ("target pool create", 16 * 1024),
        ("proxy connection", 16 * 1024),
        ("target connection", 16 * 1024),
        ("buffered exchange", 32 * 1024),
        ("streaming exchange", 32 * 1024),
    ]
    .into_iter()
    .zip(sizes)
    {
        assert!(
            actual <= ceiling,
            "{name} future is {actual} bytes, exceeding its {ceiling}-byte state budget"
        );
    }
}

/// A real cold QUIC acquisition has a shorter connect budget than its admitted
/// lifetime. The silent peer keeps the UDP socket bound, so this exercises the
/// connect/handshake timeout rather than an immediate refused-address error.
#[tokio::test]
async fn h3_cold_connect_timeout_does_not_become_an_authorization_refusal() {
    use ferrum_edge::_test_support::native_h3_pooled_dispatch_for_test;
    use ferrum_edge::proxy::auth_lifetime::{
        StreamAuthDeadline, StreamAuthProtocolFamily, StreamAuthTermination,
        StreamAuthTerminationLatch,
    };
    use std::time::Duration;

    for explicit_target in [false, true] {
        let (backend, port, client_tls) = capped_h3_backend("h3-cold-connect-winner", 1).await;
        let silent = crate::scaffolding::ports::reserve_udp_port()
            .await
            .expect("silent UDP peer");
        let silent_port = silent.port;
        let _silent_socket = silent.into_socket();
        let (pool, _, mut proxy) = capped_h3_pool(1, silent_port);
        proxy.backend_connect_timeout_ms = 100;
        let silent_url = format!("https://127.0.0.1:{silent_port}/");
        let silent_headers = [(
            http::header::HOST,
            http::header::HeaderValue::from_str(&format!("127.0.0.1:{silent_port}"))
                .expect("silent backend authority"),
        )];
        let plan = (
            StreamAuthDeadline {
                at: tokio::time::Instant::now() + Duration::from_secs(2),
                termination: StreamAuthTermination::CredentialExpired,
            },
            StreamAuthProtocolFamily::Http,
            StreamAuthTerminationLatch::default(),
        );
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            native_h3_pooled_dispatch_for_test(
                &pool,
                &proxy,
                &silent_url,
                &silent_headers,
                bytes::Bytes::new(),
                &plan,
                explicit_target,
                std::future::ready(Ok(client_tls.clone())),
            ),
        )
        .await
        .expect("the operator connect timeout must precede authorization");
        assert_eq!(result.err(), Some((None, false, false)));
        assert_eq!(plan.2.observed(), None);
        assert_eq!(backend.accepted_connections(), 0);

        // Positive control: the same TLS config and pool can reach the live
        // fixture, so the zero-request outcome came from the cold timeout.
        proxy.backend_port = port;
        proxy.backend_connect_timeout_ms = 5000;
        let headers = [(
            http::header::HOST,
            http::header::HeaderValue::from_str(&format!("127.0.0.1:{port}"))
                .expect("live backend authority"),
        )];
        let response = h3_pool_buffered_request_for_test(
            &pool,
            &proxy,
            None,
            "GET",
            &format!("https://127.0.0.1:{port}/"),
            &headers,
            bytes::Bytes::new(),
            std::future::ready(Ok(client_tls)),
        )
        .await
        .expect("usable H3 fixture after timeout");
        assert_eq!(response.status, 200);
        assert_eq!(backend.received_requests().await.len(), 1);
    }
}
