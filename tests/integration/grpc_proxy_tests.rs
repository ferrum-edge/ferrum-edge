//! Integration tests for gRPC reverse proxying through the gateway.
//!
//! These tests verify that:
//! - gRPC requests (application/grpc content-type) are routed through the gRPC proxy path
//! - HTTP/2 h2c (cleartext) works end-to-end
//! - gRPC trailers (grpc-status, grpc-message) are forwarded correctly
//! - gRPC error responses are properly formatted when backend is unavailable
//! - Auth plugins work with gRPC metadata (HTTP/2 headers)

use crate::scaffolding::port_registry::TestSocket;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http2::Builder as Http2ServerBuilder;
use hyper::service::service_fn;
use hyper::{Method, Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

use ferrum_edge::config::types::{
    AuthMode, BackendScheme, BackoffStrategy, Consumer, DispatchKind, GatewayConfig,
    LoadBalancerAlgorithm, PluginConfig, PluginScope, Proxy, ResponseBodyMode, RetryConfig,
    Upstream, UpstreamTarget,
};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::proxy::ProxyState;
use ferrum_edge::time_compat::UtcTimestamp;

/// Create a test proxy configured for gRPC backend.
fn create_grpc_proxy(id: &str, listen_path: &str, backend_port: u16) -> Proxy {
    Proxy {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: Some(format!("gRPC Test Proxy {}", id)),
        hosts: vec![],
        listen_path: Some(listen_path.to_string()),
        backend_scheme: Some(BackendScheme::Http),
        dispatch_kind: DispatchKind::from(BackendScheme::Http),
        backend_host: "127.0.0.1".to_string(),
        backend_port,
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

/// Create a test EnvConfig.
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
        file_config_path: Some("/tmp/test-grpc-config.json".into()),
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
        admin_audit_enabled: false,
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

/// Create a ProxyState configured with gRPC proxies.
fn create_test_proxy_state(proxies: Vec<Proxy>) -> ProxyState {
    create_test_proxy_state_with_env(proxies, create_test_env_config())
}

/// Like [`create_test_proxy_state`] but with caller-supplied plugin configs so
/// a test can attach response hooks (e.g. `response_transformer`).
fn create_test_proxy_state_with_plugins(
    proxies: Vec<Proxy>,
    plugin_configs: Vec<PluginConfig>,
) -> ProxyState {
    create_test_proxy_state_with_plugins_and_upstreams(proxies, plugin_configs, Vec::new())
}

fn create_test_proxy_state_with_plugins_and_upstreams(
    proxies: Vec<Proxy>,
    plugin_configs: Vec<PluginConfig>,
    upstreams: Vec<Upstream>,
) -> ProxyState {
    create_test_proxy_state_with_plugins_upstreams_and_consumers(
        proxies,
        plugin_configs,
        upstreams,
        Vec::new(),
    )
}

fn create_test_proxy_state_with_plugins_upstreams_and_consumers(
    proxies: Vec<Proxy>,
    plugin_configs: Vec<PluginConfig>,
    upstreams: Vec<Upstream>,
    consumers: Vec<Consumer>,
) -> ProxyState {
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
    let config = GatewayConfig {
        version: "1".to_string(),
        proxies,
        consumers,
        plugin_configs,
        upstreams,
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        ..Default::default()
    };
    let (state, _health_check_handles) =
        ProxyState::new(config, dns_cache, create_test_env_config(), None, None).unwrap();
    state
}

fn attach_grpc_web_deadline_plugins(
    proxy: &mut Proxy,
    deadline_config: serde_json::Value,
) -> Vec<PluginConfig> {
    let proxy_id = proxy.id.clone();
    proxy.plugins = vec![
        ferrum_edge::config::types::PluginAssociation {
            plugin_config_id: "grpc-web-bridge".to_string(),
        },
        ferrum_edge::config::types::PluginAssociation {
            plugin_config_id: "grpc-deadline".to_string(),
        },
    ];
    vec![
        PluginConfig {
            labels: Default::default(),
            id: "grpc-web-bridge".to_string(),
            namespace: ferrum_edge::config::types::default_namespace(),
            plugin_name: "grpc_web".to_string(),
            enabled: true,
            config: serde_json::json!({}),
            scope: PluginScope::Proxy,
            proxy_id: Some(proxy_id.clone()),
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        },
        PluginConfig {
            labels: Default::default(),
            id: "grpc-deadline".to_string(),
            namespace: ferrum_edge::config::types::default_namespace(),
            plugin_name: "grpc_deadline".to_string(),
            enabled: true,
            config: deadline_config,
            scope: PluginScope::Proxy,
            proxy_id: Some(proxy_id),
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        },
    ]
}

fn create_test_upstream(id: &str, targets: Vec<UpstreamTarget>) -> Upstream {
    Upstream {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: Some(format!("gRPC Test Upstream {id}")),
        targets,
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

fn security_headers_plugin(id: &str) -> PluginConfig {
    PluginConfig {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "security_headers".to_string(),
        enabled: true,
        config: serde_json::json!({
            "override_existing": false,
            "hsts": true,
            "set": { "X-Security-Policy": "gateway-enforced" },
            "remove": []
        }),
        scope: PluginScope::Global,
        proxy_id: None,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

/// Like [`create_test_proxy_state`] but with a caller-supplied `EnvConfig` so a
/// test can override runtime limits (e.g. `max_grpc_recv_size_bytes`).
fn create_test_proxy_state_with_env(
    proxies: Vec<Proxy>,
    env_config: ferrum_edge::config::EnvConfig,
) -> ProxyState {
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
    let config = GatewayConfig {
        version: "1".to_string(),
        proxies,
        consumers: vec![],
        plugin_configs: vec![],
        upstreams: vec![],
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        ..Default::default()
    };
    let (state, _health_check_handles) =
        ProxyState::new(config, dns_cache, env_config, None, None).unwrap();
    state
}

/// Start a mock gRPC backend (h2c HTTP/2 server) that echoes requests.
///
/// The backend responds with:
/// - `grpc-status: 0` (OK) as a trailer
/// - The request path echoed in a custom `x-echo-path` header
/// - The request body echoed back
async fn start_mock_grpc_backend() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(conn) => conn,
                Err(_) => break,
            };
            let _ = stream.set_nodelay(true);

            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let builder = Http2ServerBuilder::new(TokioExecutor::new());

                let service = service_fn(|req: Request<Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let method = req.method().to_string();

                    // Check for custom test behavior headers
                    let test_status = req
                        .headers()
                        .get("x-test-grpc-status")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse::<u32>().ok());
                    let test_message = req
                        .headers()
                        .get("x-test-grpc-message")
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string());

                    // Collect the request body
                    let body_bytes = req
                        .into_body()
                        .collect()
                        .await
                        .map(|c| c.to_bytes())
                        .unwrap_or_default();

                    let grpc_status = test_status.unwrap_or(0);
                    let grpc_message = test_message.unwrap_or_else(|| "OK".to_string());

                    // Build response with gRPC trailers packed into headers
                    // (Trailers-Only encoding for simplicity in tests)
                    let response = Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .header("grpc-status", grpc_status.to_string())
                        .header("grpc-message", &grpc_message)
                        .header("x-echo-path", &path)
                        .header("x-echo-method", &method)
                        .body(Full::new(body_bytes))
                        .unwrap();

                    Ok::<_, hyper::Error>(response)
                });

                if let Err(e) = builder.serve_connection(io, service).await {
                    eprintln!("Mock gRPC backend connection error: {}", e);
                }
            });
        }
    });

    // Give the server a moment to start
    tokio::time::sleep(Duration::from_millis(20)).await;
    (addr, handle)
}

/// h2c gRPC backend that echoes the inbound Host header and URI authority
/// (Hyper reconstructs the latter from `:authority`) so RFC 9113 §8.3.1
/// agreement can be asserted on the native-gRPC outbound path.
async fn start_host_echoing_grpc_backend() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(conn) => conn,
                Err(_) => break,
            };
            let _ = stream.set_nodelay(true);

            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let builder = Http2ServerBuilder::new(TokioExecutor::new());
                let service = service_fn(|req: Request<Incoming>| async move {
                    let host = req
                        .headers()
                        .get(hyper::header::HOST)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let authority = req
                        .uri()
                        .authority()
                        .map(|value| value.as_str().to_string())
                        .unwrap_or_default();
                    let body_bytes = req
                        .into_body()
                        .collect()
                        .await
                        .map(|collected| collected.to_bytes())
                        .unwrap_or_default();
                    Ok::<_, hyper::Error>(
                        Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .header("grpc-status", "0")
                            .header("x-echo-host", host)
                            .header("x-echo-authority", authority)
                            .body(Full::new(body_bytes))
                            .unwrap(),
                    )
                });
                if let Err(e) = builder.serve_connection(io, service).await {
                    eprintln!("Host-echo gRPC backend connection error: {}", e);
                }
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    (addr, handle)
}

/// Start an h2c gRPC echo backend and expose the number of requests that
/// reached its service. Prebuffer cancellation tests use the counter to prove
/// an incomplete frontend upload never dispatches a partial primary request.
async fn start_counting_grpc_echo_backend()
-> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let service_requests = Arc::clone(&requests);

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let connection_requests = Arc::clone(&service_requests);
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let request_count = Arc::clone(&connection_requests);
                    async move {
                        request_count.fetch_add(1, Ordering::SeqCst);
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map(|collected| collected.to_bytes())
                            .unwrap_or_default();
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .header("grpc-status", "0")
                                .body(Full::new(body))
                                .unwrap(),
                        )
                    }
                });
                let _ = Http2ServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    (addr, requests, handle)
}

async fn start_connection_counting_backend()
-> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connection_count = Arc::new(AtomicUsize::new(0));
    let task_count = Arc::clone(&connection_count);
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            task_count.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    (addr, connection_count, handle)
}

/// Start the gateway proxy listener and return the address.
///
/// Uses an internal listener approach to avoid port race conditions:
/// we accept connections ourselves and feed them to the gateway's handler.
async fn start_test_gateway(state: ProxyState) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let gateway_addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        loop {
            let (stream, remote_addr) = match listener.accept().await {
                Ok(conn) => conn,
                Err(_) => break,
            };
            let state = state.clone();
            tokio::spawn(async move {
                let _ = stream.set_nodelay(true);
                let io = TokioIo::new(stream);
                let mut builder =
                    hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                builder.http1().max_buf_size(state.max_header_size_bytes);
                builder
                    .http2()
                    .max_header_list_size(state.max_header_size_bytes as u32);

                let svc = service_fn(move |req: Request<Incoming>| {
                    let state = state.clone();
                    let addr = remote_addr;
                    async move {
                        ferrum_edge::proxy::handle_proxy_request(
                            req, state, addr, false, None, None,
                        )
                        .await
                    }
                });
                let _ = builder.serve_connection_with_upgrades(io, svc).await;
            });
        }
    });

    // Give the listener a moment to start
    tokio::time::sleep(Duration::from_millis(20)).await;

    (gateway_addr, handle)
}

/// Send a gRPC-like request through the gateway using hyper's HTTP/2 client.
///
/// The request target is absolute-form (`http://{gateway_addr}{path}`) so hyper
/// emits `:authority`. Since issue #4416 an HTTP/2 request carrying neither
/// `:authority` nor Host is rejected with 400 before routing, and the HMAC
/// signed-request regression binds that exact authority, so an origin-form
/// target here would fail every caller rather than exercise the gateway.
async fn send_grpc_request(
    gateway_addr: SocketAddr,
    path: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> Result<(u16, HashMap<String, String>, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
    use hyper::client::conn::http2;

    let stream = tokio::net::TcpStream::connect(gateway_addr).await?;
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);

    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), io).await?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            eprintln!("Client connection error: {}", e);
        }
    });

    let mut req_builder = Request::builder()
        .method("POST")
        .uri(format!("http://{gateway_addr}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers");

    for (k, v) in extra_headers {
        req_builder = req_builder.header(*k, *v);
    }

    let req = req_builder.body(Full::new(Bytes::from(body.to_vec())))?;
    let response = sender.send_request(req).await?;

    let status = response.status().as_u16();
    let mut headers = HashMap::new();
    for (k, v) in response.headers() {
        if let Ok(vs) = v.to_str() {
            headers.insert(k.as_str().to_string(), vs.to_string());
        }
    }

    // Collect body
    let body_bytes = response
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes().to_vec())
        .unwrap_or_default();

    Ok((status, headers, body_bytes))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TestHttpVersion {
    H1,
    H2,
}

async fn send_http_request(
    gateway_addr: SocketAddr,
    version: TestHttpVersion,
    method: Method,
    path: &str,
    content_type: &str,
) -> Result<(u16, HashMap<String, String>, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
    send_http_request_with_accept(gateway_addr, version, method, path, content_type, None).await
}

async fn send_http_request_with_accept(
    gateway_addr: SocketAddr,
    version: TestHttpVersion,
    method: Method,
    path: &str,
    content_type: &str,
    accept: Option<&str>,
) -> Result<(u16, HashMap<String, String>, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
    send_http_request_with_body_and_accept(
        gateway_addr,
        version,
        method,
        path,
        content_type,
        accept,
        Bytes::from_static(&[0u8, 0, 0, 0, 0]),
    )
    .await
}

async fn send_http_request_with_body_and_accept(
    gateway_addr: SocketAddr,
    version: TestHttpVersion,
    method: Method,
    path: &str,
    content_type: &str,
    accept: Option<&str>,
    body: Bytes,
) -> Result<(u16, HashMap<String, String>, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
    send_http_request_with_body_accept_and_encoding(
        gateway_addr,
        version,
        method,
        path,
        content_type,
        accept,
        None,
        body,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn send_http_request_with_body_accept_and_encoding(
    gateway_addr: SocketAddr,
    version: TestHttpVersion,
    method: Method,
    path: &str,
    content_type: &str,
    accept: Option<&str>,
    grpc_encoding: Option<&str>,
    body: Bytes,
) -> Result<(u16, HashMap<String, String>, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
    let stream = tokio::net::TcpStream::connect(gateway_addr).await?;
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "localhost")
        .header("content-type", content_type);
    if let Some(accept) = accept {
        request = request.header("accept", accept);
    }
    if let Some(grpc_encoding) = grpc_encoding {
        request = request.header("grpc-encoding", grpc_encoding);
    }
    let request = request.body(Full::new(body))?;

    let response = match version {
        TestHttpVersion::H1 => {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
            tokio::spawn(async move {
                if let Err(error) = conn.await {
                    eprintln!("HTTP/1 test client connection error: {error}");
                }
            });
            sender.send_request(request).await?
        }
        TestHttpVersion::H2 => {
            let (mut sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), io).await?;
            tokio::spawn(async move {
                if let Err(error) = conn.await {
                    eprintln!("HTTP/2 test client connection error: {error}");
                }
            });
            sender.send_request(request).await?
        }
    };

    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_string(), value.to_string()))
        })
        .collect();
    let body = response
        .into_body()
        .collect()
        .await
        .map(|collected| collected.to_bytes().to_vec())
        .unwrap_or_default();
    Ok((status, headers, body))
}

fn assert_integration_grpc_web_status(
    headers: &HashMap<String, String>,
    body: &[u8],
    text_mode: bool,
    expected_status: u32,
) {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let decoded;
    let framed = if text_mode {
        decoded = BASE64.decode(body).expect("gRPC-Web text response base64");
        decoded.as_slice()
    } else {
        body
    };
    let expected = format!("grpc-status: {expected_status}");
    assert!(
        framed
            .windows(expected.len())
            .any(|window| window == expected.as_bytes()),
        "missing {expected} in gRPC-Web body; headers={headers:?}, body={framed:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_accept_negotiates_h1_h2_success_and_rejection_paths() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let (backend_addr, _backend_handle) = start_grpc_backend_with_trailer_fixture().await;
    let mut proxy = create_grpc_proxy("grpc-web-accept", "/grpc-accept", backend_addr.port());
    proxy.response_body_mode = ResponseBodyMode::Buffer;
    attach_test_plugin(&mut proxy, "grpc-web-accept-plugin");
    let plugin = test_plugin_config(
        "grpc-web-accept-plugin",
        "grpc_web",
        "grpc-web-accept",
        serde_json::json!({}),
    );
    let state = create_test_proxy_state_with_plugins(vec![proxy], vec![plugin]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    for version in [TestHttpVersion::H1, TestHttpVersion::H2] {
        // Success-path backend exchanges can rarely blip under heavy parallel CI
        // load (mid-response reset before trailers). That correctly surfaces as a
        // gRPC-Web non-OK terminal frame (#2041) rather than the negotiated
        // success shape under test. Retry a bounded number of times — the same
        // pattern as `grpc_web_transformed_response_suppresses_native_trailers`
        // and `grpc_web_text_keeps_security_policy_in_initial_headers`. A genuine
        // Accept/transform regression fails every attempt, so retries cannot mask
        // one. Rejection paths below stay single-shot: they never reach the
        // backend.
        let mut text_ok = false;
        let mut last_text_status = 0u16;
        let mut last_text_ct: Option<String> = None;
        let mut last_text_vary: Option<String> = None;
        let mut last_text_body_len = 0usize;
        for _attempt in 0..5 {
            let (status, headers, encoded) = send_http_request_with_accept(
                gateway_addr,
                version,
                Method::POST,
                "/grpc-accept/my.Service/Unary",
                "application/grpc-web+json",
                // Non-`q` parameters still match type/subtype/suffix (issue #5137
                // narrower rule). charset after `q` is accept-ext and is also
                // ignored for selection; either placement must negotiate text+json.
                Some("text/html, Application/Grpc-Web-Text+Json; Q=0.8; charset=utf-8"),
            )
            .await
            .unwrap_or_else(|error| panic!("{version:?} text-negotiated request failed: {error}"));
            last_text_status = status;
            last_text_ct = headers.get("content-type").cloned();
            last_text_vary = headers.get("vary").cloned();
            last_text_body_len = encoded.len();
            if status == 200
                && last_text_ct.as_deref() == Some("application/grpc-web-text+json")
                && last_text_vary
                    .as_deref()
                    .is_some_and(|vary| vary.split(',').any(|token| token.trim() == "Accept"))
                && let Ok(decoded) = BASE64.decode(&encoded)
                && decoded
                    .windows(b"grpc-status: 0".len())
                    .any(|window| window == b"grpc-status: 0")
            {
                text_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            text_ok,
            "{version:?} text-negotiated success never embedded grpc-status: 0 \
             (last status={last_text_status}, content-type={last_text_ct:?}, \
             vary={last_text_vary:?}, {} body bytes)",
            last_text_body_len
        );

        // Issue #5137: a `q=0` refusal aimed at a parameterized variant must
        // not suppress the unparameterized representation the same list
        // explicitly accepted.
        let (status, headers, _body) = send_http_request_with_accept(
            gateway_addr,
            version,
            Method::POST,
            "/grpc-accept/my.Service/Unary",
            "application/grpc-web+proto",
            Some("application/grpc-web+proto;q=1, application/grpc-web+proto;version=2;q=0"),
        )
        .await
        .unwrap_or_else(|error| {
            panic!("{version:?} parameterized-refusal request failed: {error}")
        });
        assert_ne!(
            status, 406,
            "{version:?} a parameterized refusal must not veto an accepted representation"
        );
        assert_eq!(
            headers.get("content-type").map(String::as_str),
            Some("application/grpc-web+proto")
        );

        // A parameterized-only Accept still matches on type/subtype/suffix
        // (the H3 functional client and browsers send charset=utf-8 this way).
        let (status, headers, _body) = send_http_request_with_accept(
            gateway_addr,
            version,
            Method::POST,
            "/grpc-accept/my.Service/Unary",
            "application/grpc-web+proto",
            Some("application/grpc-web+proto;version=2"),
        )
        .await
        .unwrap_or_else(|error| panic!("{version:?} parameterized-only request failed: {error}"));
        assert_ne!(
            status, 406,
            "{version:?} a parameterized type match must not 406 on its own"
        );
        assert_eq!(
            headers.get("content-type").map(String::as_str),
            Some("application/grpc-web+proto")
        );

        let text_request = BASE64.encode([0u8, 0, 0, 0, 0]);
        let mut binary_ok = false;
        let mut last_binary_status = 0u16;
        let mut last_binary_ct: Option<String> = None;
        let mut last_binary_body_len = 0usize;
        for _attempt in 0..5 {
            let (status, headers, binary) = send_http_request_with_body_and_accept(
                gateway_addr,
                version,
                Method::POST,
                "/grpc-accept/my.Service/Unary",
                "application/grpc-web-text+custom",
                Some("application/grpc-web; q=1"),
                Bytes::from(text_request.clone()),
            )
            .await
            .unwrap_or_else(|error| {
                panic!("{version:?} binary-negotiated request failed: {error}")
            });
            last_binary_status = status;
            last_binary_ct = headers.get("content-type").cloned();
            last_binary_body_len = binary.len();
            if status == 200
                && last_binary_ct.as_deref() == Some("application/grpc-web+custom")
                && binary
                    .windows(b"grpc-status: 0".len())
                    .any(|window| window == b"grpc-status: 0")
            {
                binary_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            binary_ok,
            "{version:?} binary-negotiated success never embedded grpc-status: 0 \
             (last status={last_binary_status}, content-type={last_binary_ct:?}, \
             {} body bytes)",
            last_binary_body_len
        );

        for accept in [
            "text/html",
            "application/grpc-web;q=broken",
            // A parameterized range whose type/suffix does not match is still
            // Not Acceptable — parameters must not make an unrelated range win.
            "application/grpc-web-text+thrift;charset=utf-8",
        ] {
            let (status, headers, body) = send_http_request_with_accept(
                gateway_addr,
                version,
                Method::POST,
                "/grpc-accept/my.Service/Unary",
                "application/grpc-web+proto",
                Some(accept),
            )
            .await
            .unwrap_or_else(|error| panic!("{version:?} rejected request failed: {error}"));
            assert_eq!(status, 406, "{version:?} rejected Accept {accept}");
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/json")
            );
            assert_eq!(headers.get("vary").map(String::as_str), Some("Accept"));
            assert!(!headers.contains_key("x-ferrum-grpc-web-accept-rejected"));
            assert!(String::from_utf8_lossy(&body).contains("Not Acceptable"));
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_request_envelopes_are_validated_on_h1_and_h2_binary_and_text() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let (backend_addr, _backend_handle) = start_grpc_backend_with_trailer_fixture().await;
    let mut proxy = create_grpc_proxy("grpc-web-envelope", "/grpc-envelope", backend_addr.port());
    proxy.response_body_mode = ResponseBodyMode::Buffer;
    attach_test_plugin(&mut proxy, "grpc-web-envelope-plugin");
    let plugin = test_plugin_config(
        "grpc-web-envelope-plugin",
        "grpc_web",
        "grpc-web-envelope",
        serde_json::json!({}),
    );
    let state = create_test_proxy_state_with_plugins(vec![proxy], vec![plugin]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let mut compressed = vec![0x01, 0, 0, 0, 4];
    compressed.extend_from_slice(b"data");
    let mut complete_then_invalid = vec![0x00, 0, 0, 0, 0];
    complete_then_invalid.extend_from_slice(&[0x42, 0, 0, 0, 0]);
    let mut data_then_trailer = vec![0x00, 0, 0, 0, 0];
    data_then_trailer.extend_from_slice(&[0x80, 0, 0, 0, 0]);

    for version in [TestHttpVersion::H1, TestHttpVersion::H2] {
        for (content_type, text_mode) in [
            ("application/grpc-web+proto", false),
            ("application/grpc-web-text+proto", true),
        ] {
            let wire = if text_mode {
                Bytes::from(BASE64.encode(&compressed))
            } else {
                Bytes::from(compressed.clone())
            };
            let mut accepted = false;
            for _attempt in 0..5 {
                let (status, headers, body) = send_http_request_with_body_accept_and_encoding(
                    gateway_addr,
                    version,
                    Method::POST,
                    "/grpc-envelope/my.Service/Unary",
                    content_type,
                    None,
                    Some("gzip"),
                    wire.clone(),
                )
                .await
                .unwrap_or_else(|error| {
                    panic!("{version:?} compressed {content_type} request failed: {error}")
                });
                if status == 200 {
                    let decoded = text_mode
                        .then(|| BASE64.decode(&body).expect("text success response base64"));
                    let framed = decoded.as_deref().unwrap_or(&body);
                    if framed
                        .windows(b"grpc-status: 0".len())
                        .any(|window| window == b"grpc-status: 0")
                    {
                        accepted = true;
                        assert_eq!(
                            headers.get("content-type").map(String::as_str),
                            Some(content_type)
                        );
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                accepted,
                "{version:?} valid compressed {content_type} rejected"
            );

            let malformed = if text_mode {
                vec![
                    ("invalid base64", Bytes::from_static(b"not!base64")),
                    (
                        "truncated payload",
                        Bytes::from(BASE64.encode([0x00, 0, 0, 0, 5, b'x'])),
                    ),
                    (
                        "invalid later flag",
                        Bytes::from(BASE64.encode(&complete_then_invalid)),
                    ),
                    (
                        "request trailer after data",
                        Bytes::from(BASE64.encode(&data_then_trailer)),
                    ),
                ]
            } else {
                vec![
                    (
                        "truncated payload",
                        Bytes::from_static(&[0x00, 0, 0, 0, 5, b'x']),
                    ),
                    (
                        "invalid later flag",
                        Bytes::from(complete_then_invalid.clone()),
                    ),
                    (
                        "request trailer after data",
                        Bytes::from(data_then_trailer.clone()),
                    ),
                ]
            };
            for (case, wire) in malformed {
                let (status, headers, body) = send_http_request_with_body_and_accept(
                    gateway_addr,
                    version,
                    Method::POST,
                    "/grpc-envelope/my.Service/Unary",
                    content_type,
                    None,
                    wire,
                )
                .await
                .unwrap_or_else(|error| panic!("{version:?} {case} request failed: {error}"));
                assert_eq!(status, 200, "{version:?} {case}");
                assert_eq!(
                    headers.get("content-type").map(String::as_str),
                    Some(content_type),
                    "{version:?} {case}"
                );
                assert_integration_grpc_web_status(&headers, &body, text_mode, 3);
            }
        }
    }
}

/// gRPC backend that reports what it actually received on the wire: the
/// request-body byte count and the request TRAILERS block, echoed back as one
/// gRPC DATA message. That is the only way to prove the gateway converted a
/// gRPC-Web body trailer frame into native HTTP/2 request trailers rather than
/// forwarding it as message bytes or dropping it.
async fn start_grpc_backend_echoing_request_trailers() -> (SocketAddr, tokio::task::JoinHandle<()>)
{
    use http_body::Frame;
    use http_body_util::StreamBody;

    let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(conn) => conn,
                Err(_) => break,
            };
            let _ = stream.set_nodelay(true);

            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let builder = Http2ServerBuilder::new(TokioExecutor::new());

                let service = service_fn(move |req: Request<Incoming>| async move {
                    let collected = req.into_body().collect().await;
                    let (body_len, request_trailers) = match collected {
                        Ok(collected) => {
                            let trailers = collected.trailers().cloned();
                            (collected.to_bytes().len(), trailers)
                        }
                        Err(_) => (0, None),
                    };
                    let mut echoed: Vec<String> = Vec::new();
                    if let Some(trailers) = request_trailers {
                        for (name, value) in trailers.iter() {
                            echoed.push(format!(
                                "{}={}",
                                name.as_str(),
                                String::from_utf8_lossy(value.as_bytes())
                            ));
                        }
                    }
                    echoed.sort();
                    let payload = format!("body={body_len};trailers=[{}]", echoed.join(","));
                    let mut message = Vec::with_capacity(5 + payload.len());
                    message.push(0u8);
                    message.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                    message.extend_from_slice(payload.as_bytes());

                    let mut trailers = hyper::HeaderMap::new();
                    trailers.insert(
                        hyper::header::HeaderName::from_static("grpc-status"),
                        hyper::header::HeaderValue::from_static("0"),
                    );
                    let frames: Vec<Result<Frame<Bytes>, std::convert::Infallible>> = vec![
                        Ok(Frame::data(Bytes::from(message))),
                        Ok(Frame::trailers(trailers)),
                    ];

                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .body(StreamBody::new(tokio_stream::iter(frames)))
                            .unwrap(),
                    )
                });

                let _ = builder.serve_connection(io, service).await;
            });
        }
    });

    (addr, handle)
}

/// Send a gRPC-Web request whose body is delivered as several wire chunks, so
/// the trailer frame can be split across frame boundaries.
async fn send_grpc_web_request_in_chunks(
    gateway_addr: SocketAddr,
    version: TestHttpVersion,
    path: &str,
    content_type: &str,
    chunks: Vec<Bytes>,
) -> Result<(u16, HashMap<String, String>, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
    use http_body::Frame;
    use http_body_util::StreamBody;

    let stream = tokio::net::TcpStream::connect(gateway_addr).await?;
    stream.set_nodelay(true)?;
    let io = TokioIo::new(stream);

    let frames: Vec<Result<Frame<Bytes>, std::convert::Infallible>> = chunks
        .into_iter()
        .map(|chunk| Ok(Frame::data(chunk)))
        .collect();
    let request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("host", "localhost")
        .header("content-type", content_type)
        .body(StreamBody::new(tokio_stream::iter(frames)))?;

    let response = match version {
        TestHttpVersion::H1 => {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender.send_request(request).await?
        }
        TestHttpVersion::H2 => {
            let (mut sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), io).await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender.send_request(request).await?
        }
    };

    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_string(), value.to_string()))
        })
        .collect();
    let body = response
        .into_body()
        .collect()
        .await
        .map(|collected| collected.to_bytes().to_vec())
        .unwrap_or_default();
    Ok((status, headers, body))
}

/// Decode a gRPC-Web response body to its binary frame representation.
fn decode_grpc_web_response(body: &[u8], text_mode: bool) -> Vec<u8> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    if text_mode {
        BASE64
            .decode(body)
            .expect("gRPC-Web text response must be base64")
    } else {
        body.to_vec()
    }
}

fn body_contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// Build a `flag`-tagged length-prefixed gRPC frame.
fn grpc_request_frame(flag: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(flag);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_request_trailer_frames_become_native_grpc_trailers_on_h1_and_h2() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let (backend_addr, _backend_handle) = start_grpc_backend_echoing_request_trailers().await;
    let mut proxy = create_grpc_proxy("grpc-web-trailers", "/grpc-trailers", backend_addr.port());
    proxy.response_body_mode = ResponseBodyMode::Buffer;
    attach_test_plugin(&mut proxy, "grpc-web-trailers-plugin");
    let plugin = test_plugin_config(
        "grpc-web-trailers-plugin",
        "grpc_web",
        "grpc-web-trailers",
        serde_json::json!({}),
    );
    let state = create_test_proxy_state_with_plugins(vec![proxy], vec![plugin]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let message = grpc_request_frame(0x00, b"hello");
    let mut valid = message.clone();
    valid.extend_from_slice(&grpc_request_frame(
        0x80,
        b"x-app-id: 42\r\nx-trace-bin: AAEC\r\nx-app-id: 43\r\n",
    ));

    // Every rejected shape must fail closed BEFORE dispatch, so the backend
    // echo never appears in the response.
    let mut trailer_then_data = message.clone();
    trailer_then_data.extend_from_slice(&grpc_request_frame(0x80, b"x-app-id: 42\r\n"));
    trailer_then_data.extend_from_slice(&message);
    let mut two_trailers = message.clone();
    two_trailers.extend_from_slice(&grpc_request_frame(0x80, b"x-app-id: 42\r\n"));
    two_trailers.extend_from_slice(&grpc_request_frame(0x80, b"x-app-id: 43\r\n"));
    let mut compressed_trailer = message.clone();
    compressed_trailer.extend_from_slice(&grpc_request_frame(0x81, b"x-app-id: 42\r\n"));
    let mut forbidden_name = message.clone();
    forbidden_name.extend_from_slice(&grpc_request_frame(0x80, b"grpc-timeout: 1S\r\n"));
    let mut pseudo_header = message.clone();
    pseudo_header.extend_from_slice(&grpc_request_frame(0x80, b":method: DELETE\r\n"));
    let mut smuggled_value = message.clone();
    smuggled_value.extend_from_slice(&grpc_request_frame(
        0x80,
        b"x-app-id: 42\nauthorization: Bearer stolen\r\n",
    ));
    let mut unterminated = message.clone();
    unterminated.extend_from_slice(&grpc_request_frame(0x80, b"x-app-id: 42"));
    let trailer_only = grpc_request_frame(0x80, b"x-app-id: 42\r\n");
    let mut oversized = message.clone();
    let huge = format!(
        "x-app-id: {}\r\n",
        "a".repeat(ferrum_edge::_test_support::MAX_GRPC_WEB_REQUEST_TRAILER_BLOCK_BYTES)
    );
    oversized.extend_from_slice(&grpc_request_frame(0x80, huge.as_bytes()));
    let mut too_many = message.clone();
    let entries = (0..=ferrum_edge::_test_support::MAX_GRPC_WEB_REQUEST_TRAILER_ENTRIES)
        .map(|index| format!("x-app-{index}: v\r\n"))
        .collect::<String>();
    too_many.extend_from_slice(&grpc_request_frame(0x80, entries.as_bytes()));

    let rejected = [
        ("trailer then data", trailer_then_data),
        ("two trailer frames", two_trailers),
        ("compressed trailer frame", compressed_trailer),
        ("forbidden trailer name", forbidden_name),
        ("pseudo header trailer", pseudo_header),
        ("bare LF value smuggling", smuggled_value),
        ("unterminated trailer line", unterminated),
        ("trailer without message frame", trailer_only),
        ("oversized trailer block", oversized),
        ("too many trailer entries", too_many),
    ];

    for version in [TestHttpVersion::H1, TestHttpVersion::H2] {
        for (content_type, text_mode) in [
            ("application/grpc-web+proto", false),
            ("application/grpc-web-text+proto", true),
        ] {
            let wire = if text_mode {
                Bytes::from(BASE64.encode(&valid))
            } else {
                Bytes::from(valid.clone())
            };

            // Success path: the backend must observe the trailer metadata as
            // real HTTP/2 trailers, and the message stream must be exactly the
            // DATA frame — the trailer frame's bytes are gone from the body.
            let mut echoed = None;
            for _attempt in 0..5 {
                let (status, headers, body) = send_http_request_with_body_and_accept(
                    gateway_addr,
                    version,
                    Method::POST,
                    "/grpc-trailers/my.Service/Unary",
                    content_type,
                    None,
                    wire.clone(),
                )
                .await
                .unwrap_or_else(|error| {
                    panic!("{version:?} {content_type} trailer request failed: {error}")
                });
                if status == 200
                    && headers.get("content-type").map(String::as_str) == Some(content_type)
                {
                    let framed = decode_grpc_web_response(&body, text_mode);
                    if body_contains(&framed, "trailers=[") {
                        echoed = Some(framed);
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let framed = echoed
                .unwrap_or_else(|| panic!("{version:?} {content_type} never reached backend"));
            let rendered = String::from_utf8_lossy(&framed).into_owned();
            assert!(
                body_contains(&framed, "x-app-id=42"),
                "{version:?} {content_type} lost request trailer metadata: {rendered}"
            );
            assert!(
                body_contains(&framed, "x-app-id=43"),
                "{version:?} {content_type} dropped a duplicate trailer entry: {rendered}"
            );
            assert!(
                body_contains(&framed, "x-trace-bin=AAEC"),
                "{version:?} {content_type} lost binary trailer metadata: {rendered}"
            );
            assert!(
                body_contains(&framed, &format!("body={}", message.len())),
                "{version:?} {content_type} forwarded the trailer frame as message bytes: \
                 {rendered}"
            );
            assert_integration_grpc_web_status(&HashMap::new(), &framed, false, 0);

            for (case, body) in &rejected {
                let wire = if text_mode {
                    Bytes::from(BASE64.encode(body))
                } else {
                    Bytes::from(body.clone())
                };
                let (status, headers, body) = send_http_request_with_body_and_accept(
                    gateway_addr,
                    version,
                    Method::POST,
                    "/grpc-trailers/my.Service/Unary",
                    content_type,
                    None,
                    wire,
                )
                .await
                .unwrap_or_else(|error| panic!("{version:?} {case} request failed: {error}"));
                assert_eq!(status, 200, "{version:?} {case}");
                assert_eq!(
                    headers.get("content-type").map(String::as_str),
                    Some(content_type),
                    "{version:?} {case}"
                );
                let framed = decode_grpc_web_response(&body, text_mode);
                assert!(
                    !body_contains(&framed, "trailers=["),
                    "{version:?} {case} reached the backend instead of failing closed"
                );
                assert_integration_grpc_web_status(&headers, &body, text_mode, 3);
            }
        }

        // A trailer frame split across wire chunks must reassemble before
        // validation rather than being judged on a partial buffer.
        let split_at = valid.len() - 12;
        let mut split_ok = false;
        let mut last_split_body = Vec::new();
        for _attempt in 0..5 {
            let (status, headers, body) = send_grpc_web_request_in_chunks(
                gateway_addr,
                version,
                "/grpc-trailers/my.Service/Unary",
                "application/grpc-web+proto",
                vec![
                    Bytes::copy_from_slice(&valid[..split_at]),
                    Bytes::copy_from_slice(&valid[split_at..]),
                ],
            )
            .await
            .unwrap_or_else(|error| panic!("{version:?} split-frame request failed: {error}"));
            last_split_body = body;
            if status == 200
                && headers.get("content-type").map(String::as_str)
                    == Some("application/grpc-web+proto")
                && body_contains(&last_split_body, "x-app-id=42")
            {
                split_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            split_ok,
            "{version:?} split trailer frame lost request trailers: {}",
            String::from_utf8_lossy(&last_split_body)
        );
    }
}

fn test_plugin_config(
    id: &str,
    plugin_name: &str,
    proxy_id: &str,
    config: serde_json::Value,
) -> PluginConfig {
    PluginConfig {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: plugin_name.to_string(),
        enabled: true,
        config,
        scope: PluginScope::Proxy,
        proxy_id: Some(proxy_id.to_string()),
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

fn attach_test_plugin(proxy: &mut Proxy, plugin_config_id: &str) {
    proxy.plugins = vec![ferrum_edge::config::types::PluginAssociation {
        plugin_config_id: plugin_config_id.to_string(),
    }];
}

// --- Integration Tests ---

#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_early_rejects_are_browser_safe_on_h1_and_h2() {
    let backend_port = 9;

    let mut allowed = create_grpc_proxy("grpc-web-allowed", "/allowed", backend_port);
    allowed.allowed_methods = Some(vec!["POST".to_string()]);

    let non_post = create_grpc_proxy("grpc-web-non-post", "/non-post", backend_port);

    let mut terminated = create_grpc_proxy("grpc-web-terminated", "/terminated", backend_port);
    attach_test_plugin(&mut terminated, "grpc-web-termination");

    let mut authenticate =
        create_grpc_proxy("grpc-web-authenticate", "/authenticate", backend_port);
    attach_test_plugin(&mut authenticate, "grpc-web-key-auth");

    let mut authorize = create_grpc_proxy("grpc-web-authorize", "/authorize", backend_port);
    attach_test_plugin(&mut authorize, "grpc-web-access-control");

    let mut before_proxy =
        create_grpc_proxy("grpc-web-before-proxy", "/before-proxy", backend_port);
    attach_test_plugin(&mut before_proxy, "grpc-web-deadline");

    let plugins = vec![
        test_plugin_config(
            "grpc-web-termination",
            "request_termination",
            "grpc-web-terminated",
            serde_json::json!({"status_code": 503}),
        ),
        test_plugin_config(
            "grpc-web-key-auth",
            "key_auth",
            "grpc-web-authenticate",
            serde_json::json!({}),
        ),
        test_plugin_config(
            "grpc-web-access-control",
            "access_control",
            "grpc-web-authorize",
            serde_json::json!({"allowed_consumers": ["allowed"]}),
        ),
        test_plugin_config(
            "grpc-web-deadline",
            "grpc_deadline",
            "grpc-web-before-proxy",
            serde_json::json!({"reject_no_deadline": true}),
        ),
    ];
    let state = create_test_proxy_state_with_plugins(
        vec![
            allowed,
            non_post,
            terminated,
            authenticate,
            authorize,
            before_proxy,
        ],
        plugins,
    );
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let cases = [
        (
            Method::POST,
            "/missing/pkg.Service/Call",
            "route miss",
            12u32,
        ),
        (
            Method::PUT,
            "/allowed/pkg.Service/Call",
            "allowed methods",
            12,
        ),
        (Method::GET, "/non-post/pkg.Service/Call", "non-POST", 3),
        (
            Method::POST,
            "/terminated/pkg.Service/Call",
            "on_request_received",
            14,
        ),
        (
            Method::POST,
            "/authenticate/pkg.Service/Call",
            "authenticate",
            16,
        ),
        (Method::POST, "/authorize/pkg.Service/Call", "authorize", 16),
        (
            Method::POST,
            "/before-proxy/pkg.Service/Call",
            "initial before_proxy",
            3,
        ),
    ];

    for version in [TestHttpVersion::H1, TestHttpVersion::H2] {
        for (method, path, phase, grpc_status) in &cases {
            let (status, headers, body) = send_http_request(
                gateway_addr,
                version,
                method.clone(),
                path,
                "application/grpc-web+proto",
            )
            .await
            .unwrap_or_else(|error| panic!("{version:?} {phase} request failed: {error}"));
            assert_eq!(status, 200, "{version:?} {phase} HTTP status");
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/grpc-web+proto"),
                "{version:?} {phase} content type"
            );
            assert!(
                !headers.contains_key("grpc-status") && !headers.contains_key("grpc-message"),
                "{version:?} {phase} terminal gRPC metadata must remain body-only"
            );
            assert_eq!(
                body.first(),
                Some(&0x80),
                "{version:?} {phase} trailer flag"
            );
            let expected = format!("grpc-status: {grpc_status}\r\n");
            assert!(
                body.windows(expected.len())
                    .any(|window| window == expected.as_bytes()),
                "{version:?} {phase} trailer body must contain {expected:?}"
            );
        }
    }

    let (status, headers, _) = send_http_request(
        gateway_addr,
        TestHttpVersion::H2,
        Method::POST,
        "/missing/pkg.Service/Call",
        "application/grpc-website",
    )
    .await
    .expect("deceptive content-type request");
    assert_eq!(status, 404);
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("application/json")
    );

    let (status, headers, body) = send_http_request(
        gateway_addr,
        TestHttpVersion::H2,
        Method::POST,
        "/missing/pkg.Service/Call",
        "application/grpc",
    )
    .await
    .expect("native gRPC route-miss request");
    assert_eq!(status, 200);
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("application/grpc")
    );
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("12"));
    assert!(
        body.is_empty(),
        "native gRPC reject must remain trailers-only"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_deadline_preflight_precedes_method_policy_on_h1_and_h2() {
    let backend_port = 9;

    let mut method_policy = create_grpc_proxy(
        "grpc-method-before-deadline",
        "/method-policy",
        backend_port,
    );
    method_policy.plugins = ["method-policy-router", "method-policy-deadline"]
        .into_iter()
        .map(
            |plugin_config_id| ferrum_edge::config::types::PluginAssociation {
                plugin_config_id: plugin_config_id.to_string(),
            },
        )
        .collect();

    let mut deadline_only = create_grpc_proxy("grpc-deadline-only", "/deadline-only", backend_port);
    attach_test_plugin(&mut deadline_only, "deadline-only");

    let plugins = vec![
        test_plugin_config(
            "method-policy-router",
            "grpc_method_router",
            "grpc-method-before-deadline",
            serde_json::json!({
                "allow_methods": ["pkg.Service/Allowed", "pkg.Service/RateLimited"],
                "deny_methods": ["pkg.Service/Denied"],
                "method_rate_limits": {
                    "pkg.Service/RateLimited": {
                        "max_requests": 1,
                        "window_seconds": 60
                    }
                }
            }),
        ),
        test_plugin_config(
            "method-policy-deadline",
            "grpc_deadline",
            "grpc-method-before-deadline",
            serde_json::json!({"reject_no_deadline": true}),
        ),
        test_plugin_config(
            "deadline-only",
            "grpc_deadline",
            "grpc-deadline-only",
            serde_json::json!({"reject_no_deadline": true}),
        ),
    ];
    let state = create_test_proxy_state_with_plugins(vec![method_policy, deadline_only], plugins);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    for version in [TestHttpVersion::H1, TestHttpVersion::H2] {
        for (path, case) in [
            (
                "/method-policy/pkg.Service/Denied",
                "method denial hidden by phase-zero deadline policy",
            ),
            (
                "/deadline-only/pkg.Service/Allowed",
                "deadline-only control",
            ),
        ] {
            let (status, headers, body) = send_http_request(
                gateway_addr,
                version,
                Method::POST,
                path,
                "application/grpc-web+proto",
            )
            .await
            .unwrap_or_else(|error| panic!("{version:?} {case} request failed: {error}"));
            assert_eq!(status, 200, "{version:?} {case} HTTP status");
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/grpc-web+proto"),
                "{version:?} {case} content type"
            );
            let expected = "grpc-status: 3\r\n";
            assert!(
                body.windows(expected.len())
                    .any(|window| window == expected.as_bytes()),
                "{version:?} {case} must contain {expected:?}"
            );
        }
    }

    // Phase-zero deadline enforcement runs before stateful method policy, so
    // missing-deadline requests neither consume nor reveal the method bucket.
    for _ in 0..2 {
        let (status, _headers, body) = send_http_request(
            gateway_addr,
            TestHttpVersion::H2,
            Method::POST,
            "/method-policy/pkg.Service/RateLimited",
            "application/grpc-web+proto",
        )
        .await
        .expect("H2 rate/deadline ordering request");
        assert_eq!(status, 200);
        let expected = "grpc-status: 3\r\n";
        assert!(
            body.windows(expected.len())
                .any(|window| window == expected.as_bytes()),
            "rate/deadline ordering response must contain {expected:?}"
        );
    }

    let (status, headers, body) = send_http_request(
        gateway_addr,
        TestHttpVersion::H2,
        Method::POST,
        "/method-policy/pkg.Service/Denied",
        "application/grpc",
    )
    .await
    .expect("native H2 method/deadline ordering request");
    assert_eq!(status, 200);
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("3"));
    assert!(
        body.is_empty(),
        "native gRPC rejection must remain bodyless"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_grpc_unary_proxy_through_gateway() {
    // Start mock gRPC backend
    let (backend_addr, _backend_handle) = start_mock_grpc_backend().await;

    // Configure gateway with a gRPC proxy
    let proxy = create_grpc_proxy("grpc-1", "/grpc", backend_addr.port());
    let state = create_test_proxy_state(vec![proxy]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    // Send a gRPC request through the gateway
    let (status, headers, _body) = send_grpc_request(
        gateway_addr,
        "/grpc/my.Service/Echo",
        b"\x00\x00\x00\x00\x05hello",
        &[],
    )
    .await
    .expect("gRPC request should succeed");

    assert_eq!(status, 200, "gRPC responses use HTTP 200");
    assert_eq!(
        headers.get("content-type").map(|s| s.as_str()),
        Some("application/grpc"),
        "Response should have gRPC content type"
    );
    assert_eq!(
        headers.get("grpc-status").map(|s| s.as_str()),
        Some("0"),
        "gRPC status should be OK (0)"
    );
    assert_eq!(
        headers.get("x-echo-path").map(|s| s.as_str()),
        Some("/my.Service/Echo"),
        "Backend should receive stripped path"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_grpc_path_stripping() {
    let (backend_addr, _backend_handle) = start_mock_grpc_backend().await;

    let proxy = create_grpc_proxy("grpc-strip", "/api/grpc", backend_addr.port());
    let state = create_test_proxy_state(vec![proxy]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let (status, headers, _body) =
        send_grpc_request(gateway_addr, "/api/grpc/my.Service/Method", b"", &[])
            .await
            .expect("gRPC request should succeed");

    assert_eq!(status, 200);
    assert_eq!(
        headers.get("x-echo-path").map(|s| s.as_str()),
        Some("/my.Service/Method"),
        "Listen path should be stripped from backend request"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_grpc_no_strip_listen_path() {
    let (backend_addr, _backend_handle) = start_mock_grpc_backend().await;

    let mut proxy = create_grpc_proxy("grpc-nostrip", "/grpc", backend_addr.port());
    proxy.strip_listen_path = false;
    let state = create_test_proxy_state(vec![proxy]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let (status, headers, _body) =
        send_grpc_request(gateway_addr, "/grpc/my.Service/Method", b"", &[])
            .await
            .expect("gRPC request should succeed");

    assert_eq!(status, 200);
    assert_eq!(
        headers.get("x-echo-path").map(|s| s.as_str()),
        Some("/grpc/my.Service/Method"),
        "Full path including listen_path should be sent to backend"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_grpc_error_status_forwarding() {
    let (backend_addr, _backend_handle) = start_mock_grpc_backend().await;

    let proxy = create_grpc_proxy("grpc-err", "/grpc", backend_addr.port());
    let state = create_test_proxy_state(vec![proxy]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    // Tell the mock backend to return grpc-status 5 (NOT_FOUND)
    let (status, headers, _body) = send_grpc_request(
        gateway_addr,
        "/grpc/my.Service/Missing",
        b"",
        &[
            ("x-test-grpc-status", "5"),
            ("x-test-grpc-message", "method not found"),
        ],
    )
    .await
    .expect("gRPC request should succeed");

    assert_eq!(status, 200, "gRPC errors still use HTTP 200");
    assert_eq!(
        headers.get("grpc-status").map(|s| s.as_str()),
        Some("5"),
        "Backend grpc-status should be forwarded"
    );
    assert_eq!(
        headers.get("grpc-message").map(|s| s.as_str()),
        Some("method not found"),
        "Backend grpc-message should be forwarded"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_grpc_backend_unavailable() {
    // Configure a proxy pointing to a port with no backend
    let proxy = create_grpc_proxy("grpc-down", "/grpc", 19999);
    let state = create_test_proxy_state(vec![proxy]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let (status, headers, _body) =
        send_grpc_request(gateway_addr, "/grpc/my.Service/Echo", b"", &[])
            .await
            .expect("Request should complete even if backend is down");

    assert_eq!(status, 200, "gRPC errors use HTTP 200");
    assert_eq!(
        headers.get("grpc-status").map(|s| s.as_str()),
        Some("14"),
        "Backend unavailable should return grpc-status 14 (UNAVAILABLE)"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_grpc_metadata_forwarding() {
    let (backend_addr, _backend_handle) = start_mock_grpc_backend().await;

    let proxy = create_grpc_proxy("grpc-meta", "/grpc", backend_addr.port());
    let state = create_test_proxy_state(vec![proxy]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    // Send request with custom gRPC metadata headers
    let (status, headers, _body) = send_grpc_request(
        gateway_addr,
        "/grpc/my.Service/Echo",
        b"",
        &[
            ("x-custom-metadata", "test-value"),
            ("authorization", "Bearer test-token"),
        ],
    )
    .await
    .expect("gRPC request should succeed");

    assert_eq!(status, 200);
    assert_eq!(
        headers.get("grpc-status").map(|s| s.as_str()),
        Some("0"),
        "Request with metadata should succeed"
    );
    // Method should be POST (standard for gRPC)
    assert_eq!(
        headers.get("x-echo-method").map(|s| s.as_str()),
        Some("POST"),
        "gRPC uses POST method"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_grpc_body_forwarding() {
    let (backend_addr, _backend_handle) = start_mock_grpc_backend().await;

    let proxy = create_grpc_proxy("grpc-body", "/grpc", backend_addr.port());
    let state = create_test_proxy_state(vec![proxy]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    // gRPC messages are length-prefixed: [compressed:1byte][length:4bytes][message]
    let grpc_message = b"\x00\x00\x00\x00\x0bhello world";

    let (_status, _headers, body) =
        send_grpc_request(gateway_addr, "/grpc/my.Service/Echo", grpc_message, &[])
            .await
            .expect("gRPC request should succeed");

    assert_eq!(
        body, grpc_message,
        "Backend should echo the gRPC message body"
    );
}

fn assert_outbound_h2_host_matches_authority(
    backend_url: &str,
    preserve_host_header: bool,
    client_host: Option<&str>,
    expected: &str,
) {
    let (host, authority) = ferrum_edge::_test_support::outbound_h2_host_and_authority_for_test(
        backend_url,
        preserve_host_header,
        client_host,
    )
    .unwrap_or_else(|| panic!("expected authority for {backend_url}"));
    assert_eq!(host, expected, "Host for {backend_url}");
    assert_eq!(authority, expected, ":authority for {backend_url}");
    assert_eq!(
        host, authority,
        "RFC 9113 §8.3.1: Host and :authority must agree for {backend_url}"
    );
}

#[test]
fn native_grpc_outbound_host_matches_authority_including_non_default_port() {
    assert_outbound_h2_host_matches_authority(
        "http://127.0.0.1:21213/grpc.Service/Method",
        false,
        Some("client.example:8443"),
        "127.0.0.1:21213",
    );
    assert_outbound_h2_host_matches_authority(
        "http://127.0.0.1:80/grpc.Service/Method",
        false,
        None,
        "127.0.0.1",
    );
    assert_outbound_h2_host_matches_authority(
        "https://127.0.0.1:443/grpc.Service/Method",
        false,
        None,
        "127.0.0.1",
    );
    assert_outbound_h2_host_matches_authority(
        "http://[::1]:8443/grpc.Service/Method",
        false,
        None,
        "[::1]:8443",
    );
    assert_outbound_h2_host_matches_authority(
        "https://[::1]:443/grpc.Service/Method",
        false,
        None,
        "[::1]",
    );
    assert_outbound_h2_host_matches_authority(
        "http://127.0.0.1:21213/grpc.Service/Method",
        true,
        Some("api.example.com"),
        "api.example.com",
    );
    assert_outbound_h2_host_matches_authority(
        "http://127.0.0.1:21213/grpc.Service/Method",
        true,
        Some("  api.example.com  "),
        "api.example.com",
    );
    assert_outbound_h2_host_matches_authority(
        "https://127.0.0.1:8443/grpc.Service/Method",
        true,
        Some("[::1]:8443"),
        "[::1]:8443",
    );

    let fallback = "127.0.0.1:8443";
    let backend = "https://127.0.0.1:8443/grpc.Service/Method";
    for host in [
        "user@host",
        "user:pass@host:8443",
        "host/evil",
        "",
        "   ",
        "2001:db8::1",
        "[not-an-ip]:1",
    ] {
        assert_outbound_h2_host_matches_authority(backend, true, Some(host), fallback);
    }
}

#[test]
fn native_grpc_mesh_mtls_pinned_authority_wins_over_preserve_host() {
    let (host, authority) =
        ferrum_edge::_test_support::mesh_mtls_outbound_host_and_authority_for_test(
            true,
            Some("attacker.example:9000"),
            "reviews.default.svc",
            Some(9080),
            "10.0.0.5",
            15006,
        )
        .expect("pinned mesh-mTLS authority");
    assert_eq!(host, "reviews.default.svc:9080");
    assert_eq!(authority, "reviews.default.svc:9080");
    assert_eq!(
        host, authority,
        "RFC 9113 §8.3.1: mesh-mTLS Host and :authority must agree"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn native_grpc_backend_sees_matching_host_and_authority_on_non_default_port() {
    let (backend_addr, _backend_handle) = start_host_echoing_grpc_backend().await;
    let expected = format!("127.0.0.1:{}", backend_addr.port());

    let proxy = create_grpc_proxy("grpc-host-auth", "/grpc", backend_addr.port());
    let state = create_test_proxy_state(vec![proxy]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    // The client Host must AGREE with the `:authority` the helper emits from
    // `gateway_addr`: since issue #4416 the inbound guard rejects an H2
    // Host/`:authority` disagreement with 400 before routing, so a made-up
    // client Host would never reach backend dispatch. Sending the gateway's own
    // authority is what a conforming client does, and it still proves the
    // outbound side REPLACES it — `x-echo-host` below must be the backend
    // authority, not this one.
    let client_host = gateway_addr.to_string();
    let (status, headers, _body) = send_grpc_request(
        gateway_addr,
        "/grpc/my.Service/Echo",
        b"",
        &[("host", client_host.as_str())],
    )
    .await
    .expect("gRPC request should succeed");

    assert_eq!(status, 200);
    assert_eq!(
        headers.get("grpc-status").map(String::as_str),
        Some("0"),
        "native gRPC Host/:authority disagreement resets the stream"
    );
    assert_eq!(
        headers.get("x-echo-host").map(String::as_str),
        Some(expected.as_str()),
        "preserve_host_header=false: Host must include the non-default backend port"
    );
    assert_eq!(
        headers.get("x-echo-authority").map(String::as_str),
        Some(expected.as_str()),
        "Hyper :authority must include the same non-default port"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn hmac_auth_reuses_prebuffered_native_grpc_body_for_primary_dispatch() {
    let (backend_addr, _backend_handle) = start_mock_grpc_backend().await;
    let mut proxy = create_grpc_proxy("grpc-hmac", "/grpc-hmac", backend_addr.port());
    attach_test_plugin(&mut proxy, "grpc-hmac-auth");

    let secret = "0123456789abcdef0123456789abcdef";
    let consumer = Consumer {
        labels: Default::default(),
        id: "grpc-hmac-consumer".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        username: "grpc-hmac-user".to_string(),
        custom_id: None,
        credentials: HashMap::from([(
            "hmac_auth".to_string(),
            serde_json::json!([{ "secret": secret }]),
        )]),
        acl_groups: Vec::new(),
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let plugin = test_plugin_config(
        "grpc-hmac-auth",
        "hmac_auth",
        "grpc-hmac",
        serde_json::json!({
            "replay_scope": "process"
        }),
    );
    let state = create_test_proxy_state_with_plugins_upstreams_and_consumers(
        vec![proxy],
        vec![plugin],
        Vec::new(),
        vec![consumer],
    );
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let path = "/grpc-hmac/my.Service/Echo";
    let grpc_message = b"\x00\x00\x00\x00\x0bsigned body";
    let date = UtcTimestamp::now().to_rfc2822().unwrap();
    let digest = format!(
        "sha-256={}",
        base64::engine::general_purpose::STANDARD.encode(Sha256::digest(grpc_message))
    );
    let authorization = crate::common::hmac_v2_authorization(
        "POST",
        path,
        &date,
        "grpc-hmac-user",
        &gateway_addr.to_string(),
        secret,
        &digest,
    );

    let (status, headers, body) = send_grpc_request(
        gateway_addr,
        path,
        grpc_message,
        &[
            ("date", date.as_str()),
            ("digest", digest.as_str()),
            ("authorization", authorization.as_str()),
        ],
    )
    .await
    .expect("signed native gRPC request should reach the primary backend");

    assert_eq!(status, 200);
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("0"));
    assert_eq!(body, grpc_message);
}

#[tokio::test(flavor = "multi_thread")]
async fn hmac_auth_rfc9530_content_digest_preserves_grpc_body_and_rejects_ambiguous_headers() {
    let (backend_addr, _backend_handle) = start_mock_grpc_backend().await;
    let mut proxy = create_grpc_proxy("grpc-hmac-cd", "/grpc-hmac-cd", backend_addr.port());
    attach_test_plugin(&mut proxy, "grpc-hmac-cd-auth");

    let secret = "0123456789abcdef0123456789abcdef";
    let consumer = Consumer {
        labels: Default::default(),
        id: "grpc-hmac-cd-consumer".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        username: "grpc-hmac-cd-user".to_string(),
        custom_id: None,
        credentials: HashMap::from([(
            "hmac_auth".to_string(),
            serde_json::json!([{ "secret": secret }]),
        )]),
        acl_groups: Vec::new(),
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let plugin = test_plugin_config(
        "grpc-hmac-cd-auth",
        "hmac_auth",
        "grpc-hmac-cd",
        serde_json::json!({
            "replay_scope": "process"
        }),
    );
    let state = create_test_proxy_state_with_plugins_upstreams_and_consumers(
        vec![proxy],
        vec![plugin],
        Vec::new(),
        vec![consumer],
    );
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let path = "/grpc-hmac-cd/my.Service/Echo";
    let grpc_message = b"\x00\x00\x00\x00\x0bsigned body";
    let date = UtcTimestamp::now().to_rfc2822().unwrap();
    let digest = crate::common::content_digest_sha256_header(grpc_message);
    let authorization = crate::common::hmac_v2_authorization(
        "POST",
        path,
        &date,
        "grpc-hmac-cd-user",
        &gateway_addr.to_string(),
        secret,
        &digest,
    );

    let (status, headers, body) = send_grpc_request(
        gateway_addr,
        path,
        grpc_message,
        &[
            ("date", date.as_str()),
            ("content-digest", digest.as_str()),
            ("authorization", authorization.as_str()),
        ],
    )
    .await
    .expect("RFC 9530 Content-Digest gRPC request should reach the backend");

    assert_eq!(status, 200);
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("0"));
    assert_eq!(body, grpc_message);

    let empty_body: &[u8] = b"";
    let empty_date = UtcTimestamp::now().to_rfc2822().unwrap();
    let empty_digest = crate::common::content_digest_sha256_header(empty_body);
    let empty_authorization = crate::common::hmac_v2_authorization(
        "POST",
        path,
        &empty_date,
        "grpc-hmac-cd-user",
        &gateway_addr.to_string(),
        secret,
        &empty_digest,
    );
    let (empty_status, empty_headers, empty_response) = send_grpc_request(
        gateway_addr,
        path,
        empty_body,
        &[
            ("date", empty_date.as_str()),
            ("content-digest", empty_digest.as_str()),
            ("authorization", empty_authorization.as_str()),
        ],
    )
    .await
    .expect("empty-body Content-Digest gRPC request should complete");
    assert_eq!(empty_status, 200);
    assert_eq!(
        empty_headers.get("grpc-status").map(String::as_str),
        Some("0")
    );
    assert_eq!(empty_response, empty_body);

    let legacy = crate::common::empty_digest_header();
    let ambiguous_date = UtcTimestamp::now().to_rfc2822().unwrap();
    let ambiguous_authorization = crate::common::hmac_v2_authorization(
        "POST",
        path,
        &ambiguous_date,
        "grpc-hmac-cd-user",
        &gateway_addr.to_string(),
        secret,
        digest.as_str(),
    );
    let (ambiguous_status, ambiguous_headers, _) = send_grpc_request(
        gateway_addr,
        path,
        grpc_message,
        &[
            ("date", ambiguous_date.as_str()),
            ("content-digest", digest.as_str()),
            ("digest", legacy.as_str()),
            ("authorization", ambiguous_authorization.as_str()),
        ],
    )
    .await
    .expect("ambiguous digest headers should complete as a rejection");
    // A plugin reject on an `application/grpc` request is normalized to a
    // trailers-only gRPC error, NOT an HTTP 401: the transport status stays
    // 200 and the refusal is carried in `grpc-status`. Assert the trailer,
    // which also proves the reject reached the client as a well-formed gRPC
    // error rather than merely "not a success".
    assert_eq!(
        ambiguous_status, 200,
        "gRPC rejections are trailers-only; the HTTP status stays 200"
    );
    assert_eq!(
        ambiguous_headers.get("grpc-status").map(String::as_str),
        Some("16"),
        "sending both Digest and Content-Digest must fail closed as UNAUTHENTICATED"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn request_mirror_failure_does_not_block_prebuffered_native_grpc_primary() {
    let (backend_addr, _backend_handle) = start_mock_grpc_backend().await;
    let mut proxy = create_grpc_proxy("grpc-mirror", "/grpc-mirror", backend_addr.port());
    attach_test_plugin(&mut proxy, "grpc-request-mirror");
    let plugin = test_plugin_config(
        "grpc-request-mirror",
        "request_mirror",
        "grpc-mirror",
        serde_json::json!({
            "mirror_host": "127.0.0.1",
            "mirror_port": 9,
            "mirror_protocol": "http",
            "percentage": 100.0,
            "mirror_request_body": true
        }),
    );
    let state = create_test_proxy_state_with_plugins(vec![proxy], vec![plugin]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;
    let grpc_message = b"\x00\x00\x00\x00\x0bmirror body";

    let (status, headers, body) = send_grpc_request(
        gateway_addr,
        "/grpc-mirror/my.Service/Echo",
        grpc_message,
        &[],
    )
    .await
    .expect("a detached mirror failure must not affect native gRPC primary dispatch");

    assert_eq!(status, 200);
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("0"));
    assert_eq!(body, grpc_message);
}

#[tokio::test(flavor = "multi_thread")]
async fn request_mirror_prebuffer_enforces_native_grpc_receive_ceiling() {
    let (backend_addr, backend_requests, _backend_handle) =
        start_counting_grpc_echo_backend().await;
    let mut proxy = create_grpc_proxy("grpc-mirror-limit", "/grpc-limit", backend_addr.port());
    attach_test_plugin(&mut proxy, "grpc-request-mirror-limit");
    let plugin = test_plugin_config(
        "grpc-request-mirror-limit",
        "request_mirror",
        "grpc-mirror-limit",
        serde_json::json!({
            "mirror_host": "127.0.0.1",
            "mirror_port": 9,
            "mirror_protocol": "http",
            "percentage": 100.0,
            "mirror_request_body": true
        }),
    );
    let mut state = create_test_proxy_state_with_plugins(vec![proxy], vec![plugin]);
    state.max_request_body_size_bytes = 1024;
    state.max_grpc_recv_size_bytes = 8;
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let (status, headers, body) = send_grpc_request(
        gateway_addr,
        "/grpc-limit/my.Service/Echo",
        b"\x00\x00\x00\x00\x06abcdef",
        &[],
    )
    .await
    .expect("oversized native gRPC prebuffer should receive a protocol error");

    assert_eq!(status, 200, "native gRPC errors remain trailers-only");
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("8"));
    assert!(body.is_empty());
    assert_eq!(backend_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn request_mirror_prebuffer_handles_client_stream_and_cancellation_without_partial_dispatch()
{
    use std::convert::Infallible;

    use http_body::Frame;
    use http_body_util::StreamBody;
    use hyper::client::conn::http2;
    use tokio_stream::wrappers::ReceiverStream;

    let (backend_addr, backend_requests, _backend_handle) =
        start_counting_grpc_echo_backend().await;
    let mut proxy = create_grpc_proxy(
        "grpc-mirror-stream",
        "/grpc-mirror-stream",
        backend_addr.port(),
    );
    attach_test_plugin(&mut proxy, "grpc-request-mirror-stream");
    let plugin = test_plugin_config(
        "grpc-request-mirror-stream",
        "request_mirror",
        "grpc-mirror-stream",
        serde_json::json!({
            "mirror_host": "127.0.0.1",
            "mirror_port": 9,
            "mirror_protocol": "http",
            "percentage": 100.0,
            "mirror_request_body": true
        }),
    );
    let state = create_test_proxy_state_with_plugins(vec![proxy], vec![plugin]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
    let (mut sender, connection) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let (body_tx, body_rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(2);
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "http://{gateway_addr}/grpc-mirror-stream/my.Service/ClientStream"
        ))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(StreamBody::new(ReceiverStream::new(body_rx)))
        .unwrap();
    let response_task = tokio::spawn(async move {
        let response = sender
            .send_request(request)
            .await
            .map_err(|e| e.to_string())?;
        response
            .into_body()
            .collect()
            .await
            .map(|collected| collected.to_bytes().to_vec())
            .map_err(|e| e.to_string())
    });
    let first = Bytes::from_static(b"\x00\x00\x00\x00\x03one");
    let second = Bytes::from_static(b"\x00\x00\x00\x00\x03two");
    body_tx.send(Ok(Frame::data(first.clone()))).await.unwrap();
    body_tx.send(Ok(Frame::data(second.clone()))).await.unwrap();
    drop(body_tx);
    let echoed = response_task
        .await
        .expect("client-stream response task")
        .expect("client-stream response");
    assert_eq!(echoed, [first.as_ref(), second.as_ref()].concat());
    assert_eq!(backend_requests.load(Ordering::SeqCst), 1);

    let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
    let (mut sender, connection) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
        .await
        .unwrap();
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let (body_tx, body_rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(1);
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "http://{gateway_addr}/grpc-mirror-stream/my.Service/ClientStream"
        ))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(StreamBody::new(ReceiverStream::new(body_rx)))
        .unwrap();
    let response_task = tokio::spawn(async move { sender.send_request(request).await });
    body_tx
        .send(Ok(Frame::data(Bytes::from_static(
            b"\x00\x00\x00\x00\x03one",
        ))))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;
    response_task.abort();
    connection_task.abort();
    // abort() schedules cancellation; it does not wait for the body consumer
    // to stop. Closing the producer first can send a clean END_STREAM and
    // correctly dispatch the complete one-frame request instead of cancelling.
    let _ = response_task.await;
    let _ = connection_task.await;
    tokio::time::timeout(Duration::from_secs(5), body_tx.closed())
        .await
        .expect("cancelled HTTP/2 request must release its body receiver");
    drop(body_tx);
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert_eq!(
        backend_requests.load(Ordering::SeqCst),
        1,
        "a cancelled prebuffer must not dispatch a partial primary request"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_grpc_with_backend_path_prefix() {
    let (backend_addr, _backend_handle) = start_mock_grpc_backend().await;

    let mut proxy = create_grpc_proxy("grpc-prefix", "/grpc", backend_addr.port());
    proxy.backend_path = Some("/v2".to_string());
    let state = create_test_proxy_state(vec![proxy]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let (status, headers, _body) =
        send_grpc_request(gateway_addr, "/grpc/my.Service/Echo", b"", &[])
            .await
            .expect("gRPC request should succeed");

    assert_eq!(status, 200);
    assert_eq!(
        headers.get("x-echo-path").map(|s| s.as_str()),
        Some("/v2/my.Service/Echo"),
        "Backend path prefix should be prepended"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_non_grpc_request_to_grpc_proxy_falls_through() {
    // When a non-gRPC request (no application/grpc content-type) hits a gRPC proxy,
    // it should fall through to the standard HTTP proxy path
    let (backend_addr, _backend_handle) = start_mock_grpc_backend().await;

    let proxy = create_grpc_proxy("grpc-fallback", "/api", backend_addr.port());
    let state = create_test_proxy_state(vec![proxy]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    // Send a regular HTTP request (not gRPC) via HTTP/1.1
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://{}/api/health", gateway_addr))
        .header("content-type", "application/json")
        .send()
        .await
        .expect("HTTP request should succeed");

    // This will hit the standard HTTP proxy path and try to connect to the h2c backend
    // which will likely fail since it only speaks HTTP/2, but the point is it doesn't
    // go through the gRPC path (no application/grpc content-type)
    let _status = resp.status().as_u16();
    // We just verify we get a response (not a gRPC-formatted one)
    assert_ne!(
        resp.headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("0"),
        "Non-gRPC requests should not get gRPC-formatted responses"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_grpc_multiple_proxies() {
    // Test that multiple gRPC proxies on different paths work correctly
    let (backend_addr, _backend_handle) = start_mock_grpc_backend().await;

    let proxy1 = create_grpc_proxy("grpc-users", "/users", backend_addr.port());
    let proxy2 = create_grpc_proxy("grpc-orders", "/orders", backend_addr.port());
    let state = create_test_proxy_state(vec![proxy1, proxy2]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    // Request to first proxy
    let (status1, headers1, _) =
        send_grpc_request(gateway_addr, "/users/user.UserService/GetUser", b"", &[])
            .await
            .expect("First proxy request should succeed");

    assert_eq!(status1, 200);
    assert_eq!(
        headers1.get("x-echo-path").map(|s| s.as_str()),
        Some("/user.UserService/GetUser")
    );

    // Request to second proxy (reuse the h2 connection or make a new one)
    let (status2, headers2, _) = send_grpc_request(
        gateway_addr,
        "/orders/order.OrderService/CreateOrder",
        b"",
        &[],
    )
    .await
    .expect("Second proxy request should succeed");

    assert_eq!(status2, 200);
    assert_eq!(
        headers2.get("x-echo-path").map(|s| s.as_str()),
        Some("/order.OrderService/CreateOrder")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_grpc_unmatched_path_returns_grpc_error() {
    let (backend_addr, _backend_handle) = start_mock_grpc_backend().await;

    let proxy = create_grpc_proxy("grpc-specific", "/grpc", backend_addr.port());
    let state = create_test_proxy_state(vec![proxy]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    // Send to a path that doesn't match any proxy
    let (status, headers, _body) =
        send_grpc_request(gateway_addr, "/unknown/my.Service/Echo", b"", &[])
            .await
            .expect("Request should complete");

    // gRPC requests get trailers-only gRPC errors (HTTP 200 + grpc-status)
    // instead of raw HTTP 404, so gRPC clients can parse the error properly
    assert_eq!(
        status, 200,
        "gRPC route miss should return HTTP 200 with grpc-status"
    );
    let grpc_status = headers.get("grpc-status").expect("should have grpc-status");
    assert_eq!(
        grpc_status, "12",
        "Route miss should map to UNIMPLEMENTED (12) per gRPC HTTP mapping / GATEWAY-GRPC"
    );
}

// ─────────────────────────────────────────────────────────────────────────
// Fix 4 regression tests: gRPC server-streaming response with retry
// configured should NOT buffer the entire response body before emitting
// trailers. Before the fix, `grpc_should_stream = !grpc_has_retry && ...`
// forced buffering whenever any retry policy was present, which held
// `grpc-status` trailer behind the final data frame and produced the
// 500 KB p99 = 732 ms pattern observed in CI.
// ─────────────────────────────────────────────────────────────────────────

/// Mock gRPC backend that sends a configurable number of DATA frames with
/// a delay between each, then a trailers-only response. Used to exercise
/// the streaming-response path with a visible gap between body and trailer
/// arrival — if the gateway were buffering, the trailer wall-clock would
/// trail the first data frame by at least N × per-frame delay.
///
/// Implemented as a driven `mpsc` channel rather than `async_stream` since
/// the workspace does not depend on `async-stream`. A backend task sends
/// Frames into the channel with the configured delay; a tokio-stream
/// wrapper converts the Receiver into a Stream for `StreamBody`.
async fn start_streaming_grpc_backend(
    num_frames: usize,
    frame_size: usize,
    per_frame_delay: Duration,
    security_policy_trailer: bool,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use http_body::Frame;
    use http_body_util::StreamBody;

    let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(conn) => conn,
                Err(_) => break,
            };
            let _ = stream.set_nodelay(true);

            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let builder = Http2ServerBuilder::new(TokioExecutor::new());

                let service = service_fn(move |_req: Request<Incoming>| async move {
                    // Channel capacity = 1 so the sender blocks after each
                    // enqueued frame until the gateway actually consumes
                    // it — this is what makes the delay visible end-to-
                    // end. If the channel were unbounded, the sender
                    // would dump all frames into the buffer and the
                    // apparent spread would collapse.
                    let (tx, rx) = tokio::sync::mpsc::channel::<
                        Result<Frame<Bytes>, std::convert::Infallible>,
                    >(1);

                    tokio::spawn(async move {
                        for i in 0..num_frames {
                            if i > 0 {
                                tokio::time::sleep(per_frame_delay).await;
                            }
                            let bytes = vec![b'X'; frame_size];
                            if tx.send(Ok(Frame::data(Bytes::from(bytes)))).await.is_err() {
                                return;
                            }
                        }
                        // Terminal trailers frame.
                        let mut trailers = hyper::HeaderMap::new();
                        trailers.insert(
                            hyper::header::HeaderName::from_static("grpc-status"),
                            hyper::header::HeaderValue::from_static("0"),
                        );
                        trailers.insert(
                            hyper::header::HeaderName::from_static("grpc-message"),
                            hyper::header::HeaderValue::from_static("OK"),
                        );
                        if security_policy_trailer {
                            trailers.insert(
                                hyper::header::HeaderName::from_static("x-security-policy"),
                                hyper::header::HeaderValue::from_static("backend-trailer-value"),
                            );
                            trailers.insert(
                                hyper::header::HeaderName::from_static("x-application-trailer"),
                                hyper::header::HeaderValue::from_static("application-value"),
                            );
                        }
                        let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                    });

                    let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
                    let body = StreamBody::new(stream);

                    let response = Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .body(body)
                        .unwrap();

                    Ok::<_, hyper::Error>(response)
                });

                if let Err(e) = builder.serve_connection(io, service).await {
                    eprintln!("Streaming backend connection error: {}", e);
                }
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    (addr, handle)
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_buffered_non_empty_response_sends_status_as_trailer() {
    let (backend_addr, _backend_handle) =
        start_streaming_grpc_backend(1, 32, Duration::ZERO, false).await;

    let mut proxy = create_grpc_proxy("grpc-buffered-trailers", "/grpc", backend_addr.port());
    proxy.response_body_mode = ResponseBodyMode::Buffer;
    let state = create_test_proxy_state(vec![proxy]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method("POST")
        .uri(format!("http://{gateway_addr}/grpc/my.Service/Unary"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let response = sender.send_request(req).await.expect("request send failed");
    assert_eq!(response.status(), 200);
    assert!(
        response.headers().get("grpc-status").is_none(),
        "non-empty buffered gRPC responses must not send grpc-status as initial metadata"
    );

    let mut saw_data = false;
    let mut grpc_status = None;
    let mut grpc_message = None;
    let mut body = response.into_body();
    while let Some(frame_result) = body.frame().await {
        let frame = frame_result.expect("response frame");
        if let Some(data) = frame.data_ref()
            && !data.is_empty()
        {
            saw_data = true;
        }
        if let Some(trailers) = frame.trailers_ref() {
            grpc_status = trailers
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            grpc_message = trailers
                .get("grpc-message")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
        }
    }

    assert!(saw_data, "backend DATA frame was not forwarded");
    assert_eq!(grpc_status.as_deref(), Some("0"));
    assert_eq!(grpc_message.as_deref(), Some("OK"));
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_buffered_trailers_only_keeps_status_and_security_policy_initial() {
    let (backend_addr, _backend_handle) =
        start_streaming_grpc_backend(0, 0, Duration::ZERO, true).await;
    let mut proxy = create_grpc_proxy("grpc-trailers-only-policy", "/grpc", backend_addr.port());
    proxy.response_body_mode = ResponseBodyMode::Buffer;
    let state = create_test_proxy_state_with_plugins(
        vec![proxy],
        vec![security_headers_plugin("grpc-trailers-only-security")],
    );
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let (status, headers, body) =
        send_grpc_request(gateway_addr, "/grpc/my.Service/Unary", b"", &[])
            .await
            .expect("trailers-only gRPC response");

    assert_eq!(status, 200);
    assert!(body.is_empty());
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("0"));
    assert_eq!(headers.get("grpc-message").map(String::as_str), Some("OK"));
    assert_eq!(
        headers.get("x-security-policy").map(String::as_str),
        Some("gateway-enforced")
    );
    assert_eq!(
        headers.get("strict-transport-security").map(String::as_str),
        Some("max-age=31536000; includeSubDomains")
    );
    assert_eq!(
        headers.get("x-application-trailer").map(String::as_str),
        Some("application-value")
    );
}

/// Mock gRPC backend that sends a non-empty DATA frame plus a fixed trailer
/// fixture, with `x-dup-key` present in BOTH the initial headers
/// (`header-value`) and the trailers (`trailer-value`), an extra
/// `x-removed-trailer` trailer for a response hook to strip, an
/// `x-shadowed-removed` key duplicated across initial headers AND trailers
/// for a hook to strip from both, a trailer-only `set-cookie`, a shadowed
/// `x-powered-by`, and malformed duplicate `grpc-status` / `grpc-message`
/// initial headers (a non-Trailers-Only response must carry terminal status
/// only in the trailers).
async fn start_grpc_backend_with_trailer_fixture() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use http_body::Frame;
    use http_body_util::StreamBody;

    let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(conn) => conn,
                Err(_) => break,
            };
            let _ = stream.set_nodelay(true);

            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let builder = Http2ServerBuilder::new(TokioExecutor::new());

                let service = service_fn(move |_req: Request<Incoming>| async move {
                    let mut trailers = hyper::HeaderMap::new();
                    trailers.insert(
                        hyper::header::HeaderName::from_static("grpc-status"),
                        hyper::header::HeaderValue::from_static("0"),
                    );
                    trailers.insert(
                        hyper::header::HeaderName::from_static("grpc-message"),
                        hyper::header::HeaderValue::from_static("OK"),
                    );
                    trailers.insert(
                        hyper::header::HeaderName::from_static("x-dup-key"),
                        hyper::header::HeaderValue::from_static("trailer-value"),
                    );
                    trailers.insert(
                        hyper::header::HeaderName::from_static("x-removed-trailer"),
                        hyper::header::HeaderValue::from_static("should-not-reach-client"),
                    );
                    trailers.insert(
                        hyper::header::HeaderName::from_static("x-security-policy"),
                        hyper::header::HeaderValue::from_static("backend-trailer-value"),
                    );
                    trailers.insert(
                        hyper::header::HeaderName::from_static("x-shadowed-removed"),
                        hyper::header::HeaderValue::from_static("trailer-secret"),
                    );
                    trailers.insert(
                        hyper::header::SET_COOKIE,
                        hyper::header::HeaderValue::from_static("session=backend"),
                    );
                    trailers.insert(
                        hyper::header::HeaderName::from_static("x-powered-by"),
                        hyper::header::HeaderValue::from_static("backend-trailer"),
                    );
                    // Header-shadowed key that NO hook touches: the wire
                    // trailer must keep the backend's distinct trailing
                    // value, not be clobbered by the initial-header value.
                    trailers.insert(
                        hyper::header::HeaderName::from_static("x-dup-untouched"),
                        hyper::header::HeaderValue::from_static("trailer-untouched"),
                    );

                    // Deterministic frame delivery: a synchronous stream yields the
                    // DATA frame then the TRAILERS frame back-to-back. The previous
                    // spawned-task + mpsc body left a scheduling window between the
                    // two frames; under CI load that window could let the gateway's
                    // buffered gRPC collection observe stream completion before the
                    // trailers were flushed, which manifested as a flaky gateway
                    // gRPC error response (HTTP 200 + `application/grpc`) instead of
                    // the plugin-transformed response.
                    let frames: Vec<Result<Frame<Bytes>, std::convert::Infallible>> = vec![
                        // One valid uncompressed gRPC DATA message: flag 0x00,
                        // 12-byte big-endian payload length, then `grpc-payload`.
                        // Keeping this fixture protocol-correct lets gRPC-Web
                        // assertions parse through the data frame and count the
                        // terminal trailer frames appended after it.
                        Ok(Frame::data(Bytes::from_static(
                            b"\x00\x00\x00\x00\x0cgrpc-payload",
                        ))),
                        Ok(Frame::trailers(trailers)),
                    ];
                    let body = StreamBody::new(tokio_stream::iter(frames));

                    let response = Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .header("x-dup-key", "header-value")
                        .header("x-shadowed-removed", "header-secret")
                        .header("x-dup-untouched", "header-untouched")
                        .header("x-powered-by", "backend-header")
                        // Malformed duplicates: terminal status must only ride
                        // in the trailers for a non-empty response.
                        .header("grpc-status", "13")
                        .header("grpc-message", "bogus-initial-header-status")
                        .body(body)
                        .unwrap();

                    Ok::<_, hyper::Error>(response)
                });

                if let Err(e) = builder.serve_connection(io, service).await {
                    eprintln!("Trailer-fixture backend connection error: {}", e);
                }
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    (addr, handle)
}

/// gRPC backend that returns response HEADERS + one DATA frame, then ERRORS the
/// response body before any TRAILERS frame (no `grpc-status`). hyper resets the
/// response stream (RST_STREAM), so the gateway's buffered gRPC collection hits
/// a frame-read error mid-collection with no terminal status anywhere.
///
/// This forces, deterministically, the exact gateway backend-exchange failure
/// that issue #2041 hit intermittently under CI load ("stream completion
/// observed before the trailers were flushed"), which the gateway renders
/// through its gRPC backend-error arm.
async fn start_grpc_backend_that_errors_after_data_frame()
-> (SocketAddr, tokio::task::JoinHandle<()>) {
    use http_body::Frame;
    use http_body_util::StreamBody;

    let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(conn) => conn,
                Err(_) => break,
            };
            let _ = stream.set_nodelay(true);

            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let builder = Http2ServerBuilder::new(TokioExecutor::new());

                let service = service_fn(move |_req: Request<Incoming>| async move {
                    // One DATA frame, then a body error → hyper RST_STREAMs the
                    // response before any TRAILERS frame, so the gateway sees a
                    // frame-read error with no grpc-status collected.
                    let frames: Vec<Result<Frame<Bytes>, std::io::Error>> = vec![
                        Ok(Frame::data(Bytes::from_static(b"grpc-payload"))),
                        Err(std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            "backend reset before trailers",
                        )),
                    ];
                    let body = StreamBody::new(tokio_stream::iter(frames));

                    let response = Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .body(body)
                        .unwrap();
                    Ok::<_, hyper::Error>(response)
                });

                let _ = builder.serve_connection(io, service).await;
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    (addr, handle)
}

/// Buffered gRPC writeback reconciliation:
/// - a trailer key removed by a response hook (response_transformer `remove`)
///   must NOT be forwarded in the wire trailers;
/// - a header-shadowed key (sent by the backend in BOTH initial headers and
///   trailers) that a hook UPDATES must carry the sanitized value into both the
///   initial header and the wire TRAILERS frame (no unredacted trailer leak);
/// - a header-shadowed key that NO hook touches must keep the backend's distinct
///   trailing value on the wire (the header value must not clobber it);
/// - a header-shadowed key removed by a hook must be suppressed in BOTH the
///   initial headers and the wire trailers (no hidden trailer leak);
/// - malformed duplicate `grpc-status`/`grpc-message` initial headers are
///   stripped on the non-empty path: terminal status appears ONLY in the
///   trailers, with the backend's true trailing value.
#[tokio::test(flavor = "multi_thread")]
async fn grpc_buffered_trailer_writeback_honors_hook_removal_and_duplicate_keys() {
    let (backend_addr, _backend_handle) = start_grpc_backend_with_trailer_fixture().await;

    let mut proxy = create_grpc_proxy("grpc-trailer-writeback", "/grpc", backend_addr.port());
    proxy.response_body_mode = ResponseBodyMode::Buffer;
    proxy.plugins = vec![ferrum_edge::config::types::PluginAssociation {
        plugin_config_id: "rt-trailer-remove".to_string(),
    }];
    let plugin = PluginConfig {
        labels: Default::default(),
        id: "rt-trailer-remove".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "response_transformer".to_string(),
        enabled: true,
        config: serde_json::json!({
            "rules": [
                { "target": "header", "operation": "update", "key": "x-dup-key", "value": "redacted-by-hook" },
                { "target": "header", "operation": "remove", "key": "x-removed-trailer" },
                { "target": "header", "operation": "remove", "key": "x-shadowed-removed" }
            ]
        }),
        scope: PluginScope::Proxy,
        proxy_id: Some("grpc-trailer-writeback".to_string()),
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let state = create_test_proxy_state_with_plugins(vec![proxy], vec![plugin]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method("POST")
        .uri(format!("http://{gateway_addr}/grpc/my.Service/Unary"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let response = sender.send_request(req).await.expect("request send failed");
    assert_eq!(response.status(), 200);
    assert!(
        response.headers().get("grpc-status").is_none(),
        "grpc-status must not appear as initial metadata for non-empty responses, \
         even when a malformed backend duplicated it into the initial headers"
    );
    assert!(
        response.headers().get("grpc-message").is_none(),
        "grpc-message must not appear as initial metadata for non-empty responses"
    );
    assert_eq!(
        response
            .headers()
            .get("x-dup-key")
            .and_then(|v| v.to_str().ok()),
        Some("redacted-by-hook"),
        "hook-updated duplicate key must stay an initial header with the sanitized value"
    );
    assert_eq!(
        response
            .headers()
            .get("x-dup-untouched")
            .and_then(|v| v.to_str().ok()),
        Some("header-untouched"),
        "an untouched header-shadowed key must keep its initial-header value"
    );
    assert!(
        response.headers().get("x-removed-trailer").is_none(),
        "hook-removed key must not appear as an initial header"
    );
    assert!(
        response.headers().get("x-shadowed-removed").is_none(),
        "hook-removed shadowed key must not appear as an initial header"
    );

    let mut saw_data = false;
    let mut wire_trailers: Option<hyper::HeaderMap> = None;
    let mut body = response.into_body();
    while let Some(frame_result) = body.frame().await {
        let frame = frame_result.expect("response frame");
        if let Some(data) = frame.data_ref()
            && !data.is_empty()
        {
            saw_data = true;
        }
        if let Some(trailers) = frame.trailers_ref() {
            wire_trailers = Some(trailers.clone());
        }
    }

    assert!(saw_data, "backend DATA frame was not forwarded");
    let trailers = wire_trailers.expect("wire TRAILERS frame missing");
    assert_eq!(
        trailers.get("grpc-status").and_then(|v| v.to_str().ok()),
        Some("0"),
        "wire trailer must carry the backend's true trailing grpc-status, \
         not the malformed initial-header duplicate"
    );
    assert_eq!(
        trailers.get("grpc-message").and_then(|v| v.to_str().ok()),
        Some("OK"),
        "wire trailer must carry the backend's true trailing grpc-message"
    );
    assert_eq!(
        trailers.get("x-dup-key").and_then(|v| v.to_str().ok()),
        Some("redacted-by-hook"),
        "wire trailer must carry the hook-updated value for a header-shadowed key"
    );
    assert_eq!(
        trailers
            .get("x-dup-untouched")
            .and_then(|v| v.to_str().ok()),
        Some("trailer-untouched"),
        "an untouched header-shadowed key must keep the backend's true trailer \
         value on the wire, not be clobbered by the initial-header value"
    );
    assert!(
        trailers.get("x-removed-trailer").is_none(),
        "trailer removed by a response hook must not be forwarded to the client"
    );
    assert!(
        trailers.get("x-shadowed-removed").is_none(),
        "hook removal of a header-shadowed key must suppress the hidden trailer copy too"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_buffered_security_removal_wins_over_cookie_rehome_and_trailer_replay() {
    let (backend_addr, _backend_handle) = start_grpc_backend_with_trailer_fixture().await;

    let mut proxy = create_grpc_proxy("grpc-security-removal", "/grpc", backend_addr.port());
    proxy.response_body_mode = ResponseBodyMode::Buffer;
    let transformer = PluginConfig {
        labels: Default::default(),
        id: "grpc-cookie-transformer".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "response_transformer".to_string(),
        enabled: true,
        config: serde_json::json!({
            "rules": [{
                "target": "header",
                "operation": "update",
                "key": "Set-Cookie",
                "value": "session=mutated"
            }]
        }),
        scope: PluginScope::Global,
        proxy_id: None,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let mut security = security_headers_plugin("grpc-security-removal-policy");
    security.config["remove"] = serde_json::json!(["Set-Cookie", "X-Powered-By"]);
    let state = create_test_proxy_state_with_plugins(vec![proxy], vec![transformer, security]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let request = Request::builder()
        .method("POST")
        .uri(format!("http://{gateway_addr}/grpc/my.Service/Unary"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = sender
        .send_request(request)
        .await
        .expect("request send failed");

    assert_eq!(response.status(), 200);
    assert!(
        response.headers().get("set-cookie").is_none(),
        "a later security policy must suppress the transformed trailer cookie after rehoming"
    );
    assert!(
        response.headers().get("x-powered-by").is_none(),
        "a later security policy must suppress the shadowed initial header"
    );
    assert!(response.headers().get("grpc-status").is_none());

    let mut saw_data = false;
    let mut wire_trailers = None;
    let mut body = response.into_body();
    while let Some(frame_result) = body.frame().await {
        let frame = frame_result.expect("response frame");
        if let Some(data) = frame.data_ref()
            && !data.is_empty()
        {
            saw_data = true;
        }
        if let Some(trailers) = frame.trailers_ref() {
            wire_trailers = Some(trailers.clone());
        }
    }

    assert!(saw_data, "backend DATA frame was not forwarded");
    let trailers = wire_trailers.expect("wire TRAILERS frame missing");
    assert!(
        trailers.get("set-cookie").is_none(),
        "security removal must not leave the transformed cookie in trailers"
    );
    assert!(
        trailers.get("x-powered-by").is_none(),
        "security removal must not restore the shadowed application trailer"
    );
    assert_eq!(
        trailers
            .get("grpc-status")
            .and_then(|value| value.to_str().ok()),
        Some("0"),
        "terminal gRPC status must remain on the trailer channel"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_buffered_security_policy_stays_initial_without_relocating_trailers() {
    let (backend_addr, _backend_handle) = start_grpc_backend_with_trailer_fixture().await;
    let mut proxy = create_grpc_proxy("grpc-security-policy", "/grpc", backend_addr.port());
    proxy.response_body_mode = ResponseBodyMode::Buffer;
    let state = create_test_proxy_state_with_plugins(
        vec![proxy],
        vec![security_headers_plugin("grpc-security-headers")],
    );
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let request = Request::builder()
        .method("POST")
        .uri(format!("http://{gateway_addr}/grpc/my.Service/Unary"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = sender
        .send_request(request)
        .await
        .expect("request send failed");

    assert_eq!(
        response
            .headers()
            .get("x-security-policy")
            .and_then(|value| value.to_str().ok()),
        Some("gateway-enforced"),
        "security policy must be present in client-visible initial headers"
    );
    assert_eq!(
        response
            .headers()
            .get("strict-transport-security")
            .and_then(|value| value.to_str().ok()),
        Some("max-age=31536000; includeSubDomains")
    );
    assert!(response.headers().get("grpc-status").is_none());

    let mut trailers = None;
    let mut body = response.into_body();
    while let Some(frame_result) = body.frame().await {
        let frame = frame_result.expect("response frame");
        if let Some(frame_trailers) = frame.trailers_ref() {
            trailers = Some(frame_trailers.clone());
        }
    }
    let trailers = trailers.expect("native gRPC trailers");
    assert_eq!(
        trailers
            .get("x-security-policy")
            .and_then(|value| value.to_str().ok()),
        Some("backend-trailer-value"),
        "backend application trailer must remain on the trailer channel"
    );
    assert_eq!(
        trailers
            .get("x-dup-untouched")
            .and_then(|value| value.to_str().ok()),
        Some("trailer-untouched")
    );
    assert_eq!(
        trailers
            .get("grpc-status")
            .and_then(|value| value.to_str().ok()),
        Some("0")
    );
    assert_eq!(
        trailers
            .get("grpc-message")
            .and_then(|value| value.to_str().ok()),
        Some("OK")
    );
}

/// gRPC-Web transformed responses must NOT carry native H2 trailers: the
/// `grpc_web` plugin re-encodes terminal status as a gRPC-Web trailer frame
/// appended to the body and relabels the content-type, so also emitting the
/// reconciled native TRAILERS frame would double-signal terminal status.
fn count_grpc_web_trailer_frames(mut body: &[u8]) -> usize {
    let mut count = 0;
    while body.len() >= 5 {
        let flag = body[0];
        let payload_len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
        let Some(frame_len) = 5usize.checked_add(payload_len) else {
            break;
        };
        if body.len() < frame_len {
            break;
        }
        if flag & 0x80 != 0 {
            count += 1;
        }
        body = &body[frame_len..];
    }
    count
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_transformed_response_suppresses_native_trailers() {
    let (backend_addr, _backend_handle) = start_grpc_backend_with_trailer_fixture().await;

    let mut proxy = create_grpc_proxy("grpc-web-no-native-trailers", "/grpc", backend_addr.port());
    proxy.plugins = vec![
        ferrum_edge::config::types::PluginAssociation {
            plugin_config_id: "grpc-web-bridge".to_string(),
        },
        ferrum_edge::config::types::PluginAssociation {
            plugin_config_id: "grpc-web-bridge-sibling".to_string(),
        },
    ];
    let plugin = PluginConfig {
        labels: Default::default(),
        id: "grpc-web-bridge".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "grpc_web".to_string(),
        enabled: true,
        config: serde_json::json!({"expose_headers": ["x-grpc-web-owner"]}),
        scope: PluginScope::Proxy,
        proxy_id: Some("grpc-web-no-native-trailers".to_string()),
        priority_override: Some(250),
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let mut sibling = plugin.clone();
    sibling.id = "grpc-web-bridge-sibling".to_string();
    sibling.config = serde_json::json!({"expose_headers": ["x-grpc-web-sibling"]});
    sibling.priority_override = Some(270);
    let cookie_transformer = PluginConfig {
        labels: Default::default(),
        id: "grpc-web-cookie-transformer".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "response_transformer".to_string(),
        enabled: true,
        config: serde_json::json!({
            "rules": [{
                "target": "header",
                "operation": "update",
                "key": "Set-Cookie",
                "value": "session=mutated"
            }]
        }),
        scope: PluginScope::Global,
        proxy_id: None,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let mut security_headers = security_headers_plugin("grpc-web-security-headers");
    security_headers.config["override_existing"] = serde_json::json!(true);
    // This used to author `set: { Content-Length: "1" }` to prove the
    // transport-owned length wins over a policy replay. `security_headers.set`
    // now refuses protocol-managed framing destinations at CONSTRUCTION, so the
    // hostile config is unrepresentable and the plugin would fail to load. The
    // length assertion below still holds: the transformed gRPC-Web body length
    // is what reaches the client.
    security_headers.config["remove"] = serde_json::json!(["Set-Cookie", "X-Powered-By"]);
    let state = create_test_proxy_state_with_plugins(
        vec![proxy],
        vec![plugin, sibling, cookie_transformer, security_headers],
    );
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    // The backend exchange can very rarely blip under heavy parallel CI load (a
    // mid-response reset before the trailers reach the gateway). With the #2041
    // fix that now surfaces — correctly — as a gRPC-Web UNAVAILABLE error rather
    // than the success transform under test here, so retry a bounded number of
    // times to keep this success-path assertion deterministic. A genuine
    // transform regression fails on EVERY attempt (never embeds grpc-status: 0),
    // so the retry cannot mask one. The gateway-error SHAPE for the blip is
    // covered separately by `grpc_web_gateway_backend_error_is_grpc_web_shaped`.
    let mut succeeded = false;
    let mut status = 0u16;
    let mut content_type: Option<String> = None;
    let mut security_policy: Option<String> = None;
    let mut hsts: Option<String> = None;
    let mut expose_headers: Option<String> = None;
    let mut content_length: Option<usize> = None;
    let mut had_grpc_status_header = true;
    let mut had_set_cookie_header = true;
    let mut had_x_powered_by_header = true;
    let mut body_bytes: Vec<u8> = Vec::new();
    let mut saw_native_trailers = false;

    for _attempt in 0..5 {
        let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
        let _ = stream.set_nodelay(true);
        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        // Binary-mode gRPC-Web request: a single empty gRPC DATA frame
        // (flag 0x00 + 4-byte zero length) so framing is valid end-to-end.
        let req = Request::builder()
            .method("POST")
            .uri(format!("http://{gateway_addr}/grpc/my.Service/Unary"))
            .header("content-type", "application/grpc-web+proto")
            .body(Full::new(Bytes::from_static(&[0u8, 0, 0, 0, 0])))
            .unwrap();

        let response = sender.send_request(req).await.expect("request send failed");
        status = response.status().as_u16();
        content_type = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        security_policy = response
            .headers()
            .get("x-security-policy")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        hsts = response
            .headers()
            .get("strict-transport-security")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        expose_headers = response
            .headers()
            .get("access-control-expose-headers")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        content_length = response
            .headers()
            .get("content-length")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse().ok());
        had_grpc_status_header = response.headers().get("grpc-status").is_some();
        had_set_cookie_header = response.headers().get("set-cookie").is_some();
        had_x_powered_by_header = response.headers().get("x-powered-by").is_some();

        body_bytes = Vec::new();
        saw_native_trailers = false;
        let mut body = response.into_body();
        while let Some(frame_result) = body.frame().await {
            let frame = frame_result.expect("response frame");
            if let Some(data) = frame.data_ref() {
                body_bytes.extend_from_slice(data);
            }
            if frame.is_trailers() {
                saw_native_trailers = true;
            }
        }

        // A successful backend exchange embeds the backend's true grpc-status: 0.
        if body_bytes
            .windows(b"grpc-status: 0".len())
            .any(|w| w == b"grpc-status: 0")
        {
            succeeded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    assert!(
        succeeded,
        "backend exchange never succeeded within retries \
         (last content-type {content_type:?}, {} body bytes)",
        body_bytes.len()
    );
    assert_eq!(status, 200);
    assert_eq!(security_policy.as_deref(), Some("gateway-enforced"));
    assert_eq!(hsts.as_deref(), Some("max-age=31536000; includeSubDomains"));
    let expose_headers = expose_headers.expect("gRPC-Web expose headers");
    assert!(expose_headers.contains("x-grpc-web-owner"));
    assert!(expose_headers.contains("x-grpc-web-sibling"));
    assert_eq!(
        content_type.as_deref(),
        Some("application/grpc-web+proto"),
        "response content-type must be rewritten to the gRPC-Web variant"
    );
    assert_eq!(
        content_length,
        Some(body_bytes.len()),
        "late security policy replay must preserve the transformed body length"
    );
    assert!(
        !had_grpc_status_header,
        "terminal status must ride in the gRPC-Web body trailer frame, \
         not the initial headers"
    );
    assert!(
        !had_set_cookie_header,
        "later security removal must win after transformed trailer-cookie rehoming"
    );
    assert!(
        !had_x_powered_by_header,
        "later security removal must suppress the shadowed backend field"
    );
    assert!(
        !saw_native_trailers,
        "gRPC-Web transformed responses must not emit native H2 trailers \
         (status is already embedded as a gRPC-Web trailer frame in the body)"
    );
    // The appended gRPC-Web trailer frame is flagged 0x80.
    assert_eq!(
        count_grpc_web_trailer_frames(&body_bytes),
        1,
        "two effective grpc_web instances must emit one terminal frame"
    );
}

/// Backend that returns the acceptance-criteria trailer set for issue #2502:
/// `grpc-status`, one ASCII custom trailer, one `-bin` trailer, duplicate
/// metadata, a hop-by-hop trailer that must be filtered, and an initial-header
/// field that must not be copied into the gRPC-Web trailer frame.
async fn start_grpc_backend_with_custom_trailer_fixture()
-> (SocketAddr, tokio::task::JoinHandle<()>) {
    use http_body::Frame;
    use http_body_util::StreamBody;

    let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(conn) => conn,
                Err(_) => break,
            };
            let _ = stream.set_nodelay(true);

            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let builder = Http2ServerBuilder::new(TokioExecutor::new());

                let service = service_fn(move |_req: Request<Incoming>| async move {
                    let mut trailers = hyper::HeaderMap::new();
                    trailers.insert(
                        hyper::header::HeaderName::from_static("grpc-status"),
                        hyper::header::HeaderValue::from_static("0"),
                    );
                    trailers.insert(
                        hyper::header::HeaderName::from_static("request-id"),
                        hyper::header::HeaderValue::from_static("abc-123"),
                    );
                    trailers.append(
                        hyper::header::HeaderName::from_static("request-id"),
                        hyper::header::HeaderValue::from_static("abc-456"),
                    );
                    trailers.insert(
                        hyper::header::HeaderName::from_static("trace-proto-bin"),
                        hyper::header::HeaderValue::from_static("AQID"),
                    );
                    trailers.insert(
                        hyper::header::HeaderName::from_static("x-shared-meta"),
                        hyper::header::HeaderValue::from_static("trailer-value"),
                    );
                    trailers.insert(
                        hyper::header::HeaderName::from_static("proxy-authenticate"),
                        hyper::header::HeaderValue::from_static("Basic realm=backend"),
                    );

                    // Emit a length-prefixed gRPC DATA frame (not raw bytes).
                    // Unframed payloads make gRPC-Web trailer sync fail closed
                    // and accidentally hide discard-before-sync regressions that
                    // only surface on properly framed H3→H2 bridge bodies.
                    let mut data_frame = vec![0x00, 0x00, 0x00, 0x00, 0x0c];
                    data_frame.extend_from_slice(b"grpc-payload");
                    let frames: Vec<Result<Frame<Bytes>, std::convert::Infallible>> = vec![
                        Ok(Frame::data(Bytes::from(data_frame))),
                        Ok(Frame::trailers(trailers)),
                    ];
                    let body = StreamBody::new(tokio_stream::iter(frames));

                    let response = Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .header("x-powered-by", "initial-header-only")
                        .header("x-shared-meta", "initial-value")
                        .body(body)
                        .unwrap();

                    Ok::<_, hyper::Error>(response)
                });

                if let Err(e) = builder.serve_connection(io, service).await {
                    eprintln!("Custom-trailer backend connection error: {}", e);
                }
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    (addr, handle)
}

fn assert_grpc_web_custom_trailer_payload(payload: &str) {
    assert!(
        payload.contains("grpc-status: 0"),
        "missing grpc-status in {payload}"
    );
    assert!(
        payload.contains("request-id: abc-123"),
        "missing ASCII custom trailer in {payload}"
    );
    assert!(
        payload.contains("request-id: abc-456"),
        "missing duplicate ASCII custom trailer in {payload}"
    );
    assert!(
        payload.contains("trace-proto-bin: AQID"),
        "missing binary custom trailer in {payload}"
    );
    assert!(
        payload.contains("x-shared-meta: trailer-value"),
        "header-shadowed metadata must use the backend trailer value in {payload}"
    );
    assert!(
        !payload.contains("x-shared-meta: initial-value"),
        "initial-header value replaced the true trailer value in {payload}"
    );
    assert!(
        !payload.contains("proxy-authenticate"),
        "hop-by-hop trailer leaked into gRPC-Web frame: {payload}"
    );
    assert!(
        !payload.contains("x-powered-by"),
        "initial-header-only field leaked into gRPC-Web frame: {payload}"
    );
}

async fn start_grpc_web_cadence_backend() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use http_body::Frame;
    use http_body_util::StreamBody;
    use tokio_stream::wrappers::ReceiverStream;

    let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| async move {
                    let _ = req.into_body().collect().await;
                    let (tx, rx) = tokio::sync::mpsc::channel(4);
                    tokio::spawn(async move {
                        // An empty gRPC message is five wire bytes, so text mode
                        // must flush a padded base64 segment before EOF.
                        let first = Bytes::from_static(&[0, 0, 0, 0, 0]);
                        let second = Bytes::from_static(&[0, 0, 0, 0, 1, b'x']);
                        if tx
                            .send(Ok::<_, std::convert::Infallible>(Frame::data(first)))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        if tx.send(Ok(Frame::data(second))).await.is_err() {
                            return;
                        }
                        let mut trailers = hyper::HeaderMap::new();
                        trailers.insert("grpc-status", "0".parse().unwrap());
                        trailers.insert("grpc-message", "ok".parse().unwrap());
                        trailers.insert("x-stream-meta", "final".parse().unwrap());
                        let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                    });

                    Ok::<_, hyper::Error>(
                        Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .body(StreamBody::new(ReceiverStream::new(rx)))
                            .unwrap(),
                    )
                });
                let _ = Http2ServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    (addr, handle)
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_server_streaming_reaches_h1_and_h2_before_backend_eof() {
    use base64::engine::general_purpose::STANDARD as BASE64;
    use http_body::Frame;

    let (backend_addr, _backend_handle) = start_grpc_web_cadence_backend().await;
    let mut proxy = create_grpc_proxy("grpc-web-cadence", "/grpc", backend_addr.port());
    proxy.plugins = vec![ferrum_edge::config::types::PluginAssociation {
        plugin_config_id: "grpc-web-cadence".to_string(),
    }];
    let plugin = PluginConfig {
        labels: Default::default(),
        id: "grpc-web-cadence".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "grpc_web".to_string(),
        enabled: true,
        config: serde_json::json!({}),
        scope: PluginScope::Proxy,
        proxy_id: Some("grpc-web-cadence".to_string()),
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let state = create_test_proxy_state_with_plugins(vec![proxy], vec![plugin]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    for version in [TestHttpVersion::H1, TestHttpVersion::H2] {
        for (content_type, text_mode) in [
            ("application/grpc-web+proto", false),
            ("application/grpc-web-text+proto", true),
        ] {
            let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
            stream.set_nodelay(true).unwrap();
            let io = TokioIo::new(stream);
            let request_body = if text_mode {
                Bytes::from(BASE64.encode([0u8, 0, 0, 0, 0]))
            } else {
                Bytes::from_static(&[0u8, 0, 0, 0, 0])
            };
            let request = Request::builder()
                .method("POST")
                .uri("/grpc/echo.Echo/ServerStream")
                .header("host", "localhost")
                .header("content-type", content_type)
                .body(Full::new(request_body))
                .unwrap();
            let response = match version {
                TestHttpVersion::H1 => {
                    let (mut sender, conn) =
                        hyper::client::conn::http1::handshake(io).await.unwrap();
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    sender.send_request(request).await.expect("H1 send")
                }
                TestHttpVersion::H2 => {
                    let (mut sender, conn) =
                        hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                            .await
                            .unwrap();
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    sender.send_request(request).await.expect("H2 send")
                }
            };
            assert_eq!(response.status(), 200);
            assert_eq!(
                response
                    .headers()
                    .get("content-type")
                    .and_then(|value| value.to_str().ok()),
                Some(content_type)
            );
            assert!(
                !response.headers().contains_key("content-length"),
                "streaming translation owns the final representation length"
            );

            let mut body = response.into_body();
            let first = tokio::time::timeout(Duration::from_millis(700), body.frame())
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "{version:?} {content_type} withheld its first message until backend EOF"
                    )
                })
                .expect("first frame")
                .expect("first frame ok")
                .into_data()
                .expect("first DATA");
            let first = if text_mode {
                assert!(
                    first.ends_with(b"="),
                    "the five-byte first message must exercise a padded text flush"
                );
                BASE64.decode(first).expect("independent text segment")
            } else {
                first.to_vec()
            };
            assert_eq!(first, [0u8, 0, 0, 0, 0]);

            let mut tail = Vec::new();
            while let Some(frame) = tokio::time::timeout(Duration::from_secs(3), body.frame())
                .await
                .expect("stream must complete")
            {
                let frame: Frame<Bytes> = frame.expect("response frame");
                assert!(
                    frame.trailers_ref().is_none(),
                    "translated gRPC-Web must suppress native downstream trailers"
                );
                let Some(data) = frame.data_ref() else {
                    continue;
                };
                let decoded = if text_mode {
                    BASE64.decode(data).expect("independent text segment")
                } else {
                    data.to_vec()
                };
                tail.extend_from_slice(&decoded);
            }
            let second = [0u8, 0, 0, 0, 1, b'x'];
            assert!(
                tail.starts_with(&second),
                "{version:?} {content_type} lost the second message"
            );
            assert_eq!(
                count_grpc_web_trailer_frames(&tail[second.len()..]),
                1,
                "{version:?} {content_type} must emit exactly one terminal body frame"
            );
            let terminal = &tail[second.len()..];
            let payload = String::from_utf8_lossy(&terminal[5..]);
            assert!(payload.contains("grpc-status: 0\r\n"));
            assert!(payload.contains("grpc-message: ok\r\n"));
            assert!(payload.contains("x-stream-meta: final\r\n"));
        }
    }
}

async fn grpc_web_custom_trailer_exchange(
    gateway_addr: SocketAddr,
    version: TestHttpVersion,
    content_type: &str,
    body: Bytes,
) -> Vec<u8> {
    use base64::Engine;

    let mut last_body = Vec::new();
    for _attempt in 0..5 {
        let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
        let _ = stream.set_nodelay(true);
        let io = TokioIo::new(stream);
        let request = Request::builder()
            .method("POST")
            .uri("/grpc/my.Service/Unary")
            .header("host", "localhost")
            .header("content-type", content_type)
            .body(Full::new(body.clone()))
            .unwrap();
        let response = match version {
            TestHttpVersion::H1 => {
                let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                sender.send_request(request).await.expect("H1 send")
            }
            TestHttpVersion::H2 => {
                let (mut sender, conn) =
                    hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                        .await
                        .unwrap();
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                sender.send_request(request).await.expect("H2 send")
            }
        };
        assert_eq!(response.status(), 200);
        assert_eq!(
            response
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok()),
            Some(content_type)
        );
        last_body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec();
        let contains_success_trailer = if content_type.contains("grpc-web-text") {
            base64::engine::general_purpose::STANDARD
                .decode(&last_body)
                .is_ok_and(|decoded| {
                    decoded
                        .windows(b"grpc-status: 0".len())
                        .any(|window| window == b"grpc-status: 0")
                })
        } else {
            last_body
                .windows(b"grpc-status: 0".len())
                .any(|window| window == b"grpc-status: 0")
        };
        if contains_success_trailer {
            return last_body;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    last_body
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_preserves_ascii_custom_trailers_on_h1_and_h2_binary_and_text() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let (backend_addr, _backend_handle) = start_grpc_backend_with_custom_trailer_fixture().await;
    let mut proxy = create_grpc_proxy("grpc-web-custom-trailers", "/grpc", backend_addr.port());
    proxy.response_body_mode = ResponseBodyMode::Buffer;
    proxy.plugins = vec![ferrum_edge::config::types::PluginAssociation {
        plugin_config_id: "grpc-web-custom-trailers".to_string(),
    }];
    let plugin = PluginConfig {
        labels: Default::default(),
        id: "grpc-web-custom-trailers".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "grpc_web".to_string(),
        enabled: true,
        config: serde_json::json!({}),
        scope: PluginScope::Proxy,
        proxy_id: Some("grpc-web-custom-trailers".to_string()),
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let state = create_test_proxy_state_with_plugins(vec![proxy], vec![plugin]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let binary_body = Bytes::from_static(&[0u8, 0, 0, 0, 0]);
    for version in [TestHttpVersion::H1, TestHttpVersion::H2] {
        let body = grpc_web_custom_trailer_exchange(
            gateway_addr,
            version,
            "application/grpc-web+proto",
            binary_body.clone(),
        )
        .await;
        assert!(
            body.contains(&0x80),
            "{version:?} binary response missing trailer frame"
        );
        let flag_pos = body.iter().rposition(|b| *b == 0x80).expect("trailer flag");
        let payload = String::from_utf8_lossy(&body[flag_pos + 5..]);
        assert_grpc_web_custom_trailer_payload(&payload);
    }

    let text_body = Bytes::from(BASE64.encode([0u8, 0, 0, 0, 0]));
    for version in [TestHttpVersion::H1, TestHttpVersion::H2] {
        let body = grpc_web_custom_trailer_exchange(
            gateway_addr,
            version,
            "application/grpc-web-text+proto",
            text_body.clone(),
        )
        .await;
        let decoded = BASE64
            .decode(&body)
            .unwrap_or_else(|err| panic!("{version:?} text body not base64: {err}; raw={body:?}"));
        assert!(
            decoded.contains(&0x80),
            "{version:?} text response missing trailer frame"
        );
        let flag_pos = decoded
            .iter()
            .rposition(|b| *b == 0x80)
            .expect("trailer flag");
        let payload = String::from_utf8_lossy(&decoded[flag_pos + 5..]);
        assert_grpc_web_custom_trailer_payload(&payload);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_text_keeps_security_policy_in_initial_headers() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let (backend_addr, _backend_handle) = start_grpc_backend_with_trailer_fixture().await;
    let mut proxy = create_grpc_proxy("grpc-web-text-security", "/grpc", backend_addr.port());
    proxy.response_body_mode = ResponseBodyMode::Buffer;
    proxy.plugins = vec![
        ferrum_edge::config::types::PluginAssociation {
            plugin_config_id: "grpc-web-text-bridge".to_string(),
        },
        ferrum_edge::config::types::PluginAssociation {
            plugin_config_id: "grpc-web-text-bridge-sibling".to_string(),
        },
    ];
    let grpc_web = PluginConfig {
        labels: Default::default(),
        id: "grpc-web-text-bridge".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "grpc_web".to_string(),
        enabled: true,
        config: serde_json::json!({}),
        scope: PluginScope::Proxy,
        proxy_id: Some("grpc-web-text-security".to_string()),
        priority_override: Some(250),
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let mut grpc_web_sibling = grpc_web.clone();
    grpc_web_sibling.id = "grpc-web-text-bridge-sibling".to_string();
    grpc_web_sibling.priority_override = Some(270);
    let state = create_test_proxy_state_with_plugins(
        vec![proxy],
        vec![
            grpc_web,
            grpc_web_sibling,
            security_headers_plugin("grpc-web-text-security-headers"),
        ],
    );
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let request_body = BASE64.encode([0u8, 0, 0, 0, 0]);
    let mut succeeded = false;
    let mut last_body = Vec::new();
    for _attempt in 0..5 {
        let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
        let _ = stream.set_nodelay(true);
        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let request = Request::builder()
            .method("POST")
            .uri(format!("http://{gateway_addr}/grpc/my.Service/Unary"))
            .header("content-type", "application/grpc-web-text+proto")
            .body(Full::new(Bytes::copy_from_slice(request_body.as_bytes())))
            .unwrap();
        let response = sender
            .send_request(request)
            .await
            .expect("gRPC-Web text request");

        assert_eq!(response.status(), 200);
        assert_eq!(
            response
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok()),
            Some("application/grpc-web-text+proto")
        );
        assert_eq!(
            response
                .headers()
                .get("x-security-policy")
                .and_then(|value| value.to_str().ok()),
            Some("gateway-enforced")
        );
        assert_eq!(
            response
                .headers()
                .get("strict-transport-security")
                .and_then(|value| value.to_str().ok()),
            Some("max-age=31536000; includeSubDomains")
        );
        assert!(response.headers().get("grpc-status").is_none());

        let mut encoded_body = Vec::new();
        let mut saw_native_trailers = false;
        let mut body = response.into_body();
        while let Some(frame_result) = body.frame().await {
            let frame = frame_result.expect("response frame");
            if let Some(data) = frame.data_ref() {
                encoded_body.extend_from_slice(data);
            }
            if frame.is_trailers() {
                saw_native_trailers = true;
            }
        }
        assert!(!saw_native_trailers);
        last_body = BASE64.decode(&encoded_body).unwrap_or_default();
        if last_body
            .windows(b"grpc-status: 0".len())
            .any(|window| window == b"grpc-status: 0")
        {
            succeeded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    assert!(
        succeeded,
        "text response never carried successful terminal status ({} decoded bytes)",
        last_body.len()
    );
    assert_eq!(
        count_grpc_web_trailer_frames(&last_body),
        1,
        "text mode must be decoded and re-encoded exactly once"
    );
}

/// #2041 regression: when the backend exchange FAILS gateway-side for a
/// gRPC-Web request (here the backend resets mid-response, before any
/// `grpc-status` trailer), the gateway must still emit a gRPC-Web-SHAPED error —
/// `content-type: application/grpc-web+proto` with the terminal status in a
/// gRPC-Web trailer frame in the body — NOT a raw `application/grpc`
/// trailers-only response a browser client cannot read. Before the fix the
/// gateway's gRPC backend-error arm returned `200 + application/grpc`, bypassing
/// the `grpc_web` response transform; that was the intermittent `application/grpc`
/// a gRPC-Web caller observed under CI load, reproduced here deterministically.
#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_gateway_backend_error_is_grpc_web_shaped() {
    let (backend_addr, _backend_handle) = start_grpc_backend_that_errors_after_data_frame().await;

    let mut proxy = create_grpc_proxy("grpc-web-backend-error", "/grpc", backend_addr.port());
    proxy.response_body_mode = ResponseBodyMode::Buffer;
    proxy.plugins = vec![ferrum_edge::config::types::PluginAssociation {
        plugin_config_id: "grpc-web-bridge".to_string(),
    }];
    let plugin = PluginConfig {
        labels: Default::default(),
        id: "grpc-web-bridge".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "grpc_web".to_string(),
        enabled: true,
        config: serde_json::json!({}),
        scope: PluginScope::Proxy,
        proxy_id: Some("grpc-web-backend-error".to_string()),
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    // Protocol-managed `security_headers.set` destinations now fail closed at
    // construction and have dedicated exhaustive coverage. Keep this fixture
    // admissible so it reaches the gRPC-Web gateway-error behavior under test.
    let gateway_error_security = security_headers_plugin("grpc-web-backend-error-security");
    let state =
        create_test_proxy_state_with_plugins(vec![proxy], vec![plugin, gateway_error_security]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method("POST")
        .uri(format!("http://{gateway_addr}/grpc/my.Service/Unary"))
        .header("content-type", "application/grpc-web+proto")
        .body(Full::new(Bytes::from_static(&[0u8, 0, 0, 0, 0])))
        .unwrap();

    let response = sender.send_request(req).await.expect("request send failed");

    // gRPC errors ride HTTP 200.
    assert_eq!(response.status(), 200);
    // The regression assertion: a gateway gRPC error for a gRPC-Web request must
    // be rendered in the gRPC-Web content-type, not the raw backend value.
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/grpc-web+proto"),
        "a gateway gRPC error for a gRPC-Web request must use the gRPC-Web content-type, \
         not raw application/grpc"
    );
    assert_eq!(
        response
            .headers()
            .get("x-security-policy")
            .and_then(|value| value.to_str().ok()),
        Some("gateway-enforced"),
        "gateway-generated gRPC-Web errors must retain initial-header policy"
    );
    assert_eq!(
        response
            .headers()
            .get("strict-transport-security")
            .and_then(|value| value.to_str().ok()),
        Some("max-age=31536000; includeSubDomains")
    );
    for name in ["grpc-status", "grpc-message", "grpc-status-details-bin"] {
        assert!(
            response.headers().get(name).is_none(),
            "terminal {name} metadata must remain in the gRPC-Web body trailer frame"
        );
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        assert!(
            response.headers().get(name).is_none(),
            "hop-by-hop {name} header leaked from gateway policy"
        );
    }

    let body_bytes = response
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes().to_vec())
        .unwrap_or_default();
    // The terminal status rides in a gRPC-Web trailer frame (flag 0x80) in the body.
    assert!(
        body_bytes.contains(&0x80),
        "gRPC-Web error body must contain a trailer frame (flag 0x80)"
    );
    // UNAVAILABLE (14) is the gateway's gRPC status for a failed backend exchange.
    assert!(
        body_bytes
            .windows(b"grpc-status: 14".len())
            .any(|w| w == b"grpc-status: 14"),
        "gRPC-Web error body must embed the gateway's grpc-status: 14 (UNAVAILABLE)"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_deadline_preflight_reject_is_grpc_web_shaped() {
    let mut proxy = create_grpc_proxy("grpc-web-deadline-preflight", "/grpc", 9);
    let plugin_configs = attach_grpc_web_deadline_plugins(
        &mut proxy,
        serde_json::json!({"reject_no_deadline": true}),
    );
    let state = create_test_proxy_state_with_plugins(vec![proxy], plugin_configs);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let request = Request::builder()
        .method("POST")
        .uri(format!("http://{gateway_addr}/grpc/my.Service/Unary"))
        .header("content-type", "application/grpc-web+proto")
        .body(Full::new(Bytes::from_static(&[0, 0, 0, 0, 0])))
        .unwrap();
    let response = sender
        .send_request(request)
        .await
        .expect("deadline preflight response");

    assert_eq!(response.status(), 200);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/grpc-web+proto")
    );
    assert!(
        response.headers().get("grpc-status").is_none(),
        "gRPC-Web terminal status must ride in the body trailer frame"
    );
    let body = response
        .into_body()
        .collect()
        .await
        .expect("collect preflight response")
        .to_bytes();
    assert_eq!(body.first(), Some(&0x80));
    assert!(
        body.windows(b"grpc-status: 3".len())
            .any(|window| window == b"grpc-status: 3"),
        "missing-timeout preflight rejection must embed INVALID_ARGUMENT in a gRPC-Web trailer frame"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn buffered_grpc_upload_deadline_preserves_gateway_deadline_contract() {
    use http_body::Frame;
    use http_body_util::StreamBody;

    let mut proxy = create_grpc_proxy("grpc-buffered-upload-deadline", "/grpc", 9);
    // Retry requires replayable request bytes, so the direct gRPC path must
    // collect the upload before it can dial. This makes the stalled upload a
    // true pre-dispatch buffering case instead of racing a fast connection
    // refusal from the intentionally unavailable test backend.
    proxy.retry = Some(ferrum_edge::config::types::RetryConfig {
        max_retries: 1,
        retryable_status_codes: vec![502, 503],
        retryable_methods: vec!["POST".to_string()],
        backoff: Default::default(),
        retry_on_connect_failure: true,
    });
    let plugin_configs =
        attach_grpc_web_deadline_plugins(&mut proxy, serde_json::json!({"max_deadline_ms": 5_000}));
    let state = create_test_proxy_state_with_plugins(vec![proxy], plugin_configs);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let (_body_tx, body_rx) =
        tokio::sync::mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(1);
    let request_body = StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(body_rx));
    let request = Request::builder()
        .method("POST")
        .uri(format!(
            "http://{gateway_addr}/grpc/my.Service/ClientStreaming"
        ))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("grpc-timeout", "50m")
        .body(request_body)
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(2), sender.send_request(request))
        .await
        .expect("gateway must enforce the client RPC deadline")
        .expect("buffered upload deadline response");

    assert_eq!(response.status(), 200);
    assert_eq!(
        response
            .headers()
            .get("grpc-status")
            .and_then(|value| value.to_str().ok()),
        Some("4")
    );
    assert_eq!(
        response
            .headers()
            .get("grpc-message")
            .and_then(|value| value.to_str().ok()),
        Some("Deadline exceeded at gateway"),
        "client deadline expiry must not collapse into the operator upload-timeout message"
    );
}

/// A backend-effective method rejection happens after prefix stripping and
/// target selection, but gRPC-Web clients must still receive the browser-safe
/// trailer-frame representation instead of a native gRPC Trailers-Only reply.
#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_backend_path_policy_reject_is_grpc_web_shaped() {
    let (backend_addr, _backend_handle) = start_grpc_backend_with_trailer_fixture().await;

    let mut proxy = create_grpc_proxy("grpc-web-method-policy", "/grpc", backend_addr.port());
    proxy.plugins = vec![
        ferrum_edge::config::types::PluginAssociation {
            plugin_config_id: "grpc-web-method-policy-bridge".to_string(),
        },
        ferrum_edge::config::types::PluginAssociation {
            plugin_config_id: "grpc-web-method-policy-router".to_string(),
        },
    ];
    let grpc_web = PluginConfig {
        labels: Default::default(),
        id: "grpc-web-method-policy-bridge".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "grpc_web".to_string(),
        enabled: true,
        config: serde_json::json!({}),
        scope: PluginScope::Proxy,
        proxy_id: Some("grpc-web-method-policy".to_string()),
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let method_router = PluginConfig {
        labels: Default::default(),
        id: "grpc-web-method-policy-router".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "grpc_method_router".to_string(),
        enabled: true,
        config: serde_json::json!({
            "deny_methods": ["my.Service/Unary"]
        }),
        scope: PluginScope::Proxy,
        proxy_id: Some("grpc-web-method-policy".to_string()),
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let state = create_test_proxy_state_with_plugins(vec![proxy], vec![grpc_web, method_router]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let request = Request::builder()
        .method("POST")
        .uri(format!("http://{gateway_addr}/grpc/my.Service/Unary"))
        .header("content-type", "application/grpc-web+proto")
        .body(Full::new(Bytes::from_static(&[0u8, 0, 0, 0, 0])))
        .unwrap();
    let response = sender
        .send_request(request)
        .await
        .expect("method-policy request send failed");

    assert_eq!(response.status(), 200);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/grpc-web+proto")
    );
    assert!(!response.headers().contains_key("grpc-status"));
    assert!(!response.headers().contains_key("grpc-message"));
    let body = response
        .into_body()
        .collect()
        .await
        .map(|collected| collected.to_bytes().to_vec())
        .unwrap_or_default();
    assert!(
        body.contains(&0x80),
        "gRPC-Web reject must contain a trailer frame"
    );
    assert!(
        body.windows(b"grpc-status: 7".len())
            .any(|window| window == b"grpc-status: 7"),
        "method policy reject must embed PERMISSION_DENIED in the gRPC-Web body"
    );
}

/// A connect retry must not dial an alternate target whose effective path
/// would change the method authorized for the first target.
#[tokio::test(flavor = "multi_thread")]
async fn grpc_retry_does_not_dial_path_changing_target() {
    let (unavailable_addr, unavailable_connections, _unavailable_handle) =
        start_connection_counting_backend().await;
    let (path_changing_addr, path_changing_connections, _path_changing_handle) =
        start_connection_counting_backend().await;

    let mut proxy = create_grpc_proxy("grpc-retry-method-policy", "/grpc", unavailable_addr.port());
    proxy.upstream_id = Some("grpc-retry-method-policy-upstream".to_string());
    proxy.retry = Some(RetryConfig {
        max_retries: 1,
        retryable_status_codes: Vec::new(),
        retryable_methods: vec!["POST".to_string()],
        backoff: BackoffStrategy::Fixed { delay_ms: 1 },
        retry_on_connect_failure: true,
    });
    proxy.plugins = vec![ferrum_edge::config::types::PluginAssociation {
        plugin_config_id: "grpc-retry-method-policy-router".to_string(),
    }];

    let method_router = PluginConfig {
        labels: Default::default(),
        id: "grpc-retry-method-policy-router".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "grpc_method_router".to_string(),
        enabled: true,
        config: serde_json::json!({
            "allow_methods": ["/pkg.Service/Allowed"]
        }),
        scope: PluginScope::Proxy,
        proxy_id: Some("grpc-retry-method-policy".to_string()),
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let upstream = create_test_upstream(
        "grpc-retry-method-policy-upstream",
        vec![
            UpstreamTarget {
                host: "127.0.0.1".to_string(),
                port: unavailable_addr.port(),
                service_port_policy_key: None,
                weight: 100,
                tags: HashMap::new(),
                locality: None,
                path: Some("/pkg.Service".to_string()),
            },
            UpstreamTarget {
                host: "127.0.0.1".to_string(),
                port: path_changing_addr.port(),
                service_port_policy_key: None,
                weight: 100,
                tags: HashMap::new(),
                locality: None,
                path: Some("/admin.Service".to_string()),
            },
        ],
    );
    let state = create_test_proxy_state_with_plugins_and_upstreams(
        vec![proxy],
        vec![method_router],
        vec![upstream],
    );
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;
    let unavailable_before = unavailable_connections.load(Ordering::SeqCst);
    let path_changing_before = path_changing_connections.load(Ordering::SeqCst);

    let (status, headers, _body) = tokio::time::timeout(
        Duration::from_secs(5),
        send_grpc_request(gateway_addr, "/grpc/Allowed", b"", &[]),
    )
    .await
    .expect("gRPC retry request timed out")
    .expect("gRPC retry request failed");

    assert_eq!(status, 200);
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("14"));
    assert!(
        unavailable_connections.load(Ordering::SeqCst) > unavailable_before,
        "initial target must fail during the h2c connect handshake"
    );
    assert_eq!(
        path_changing_connections.load(Ordering::SeqCst),
        path_changing_before,
        "path-changing retry target must not be dialed"
    );
}

/// Fix 4: with retry configured, a gRPC server-streaming response with
/// multiple data frames separated by delays must still reach the client
/// incrementally — the `grpc-status` trailer must NOT be delayed by
/// having the entire body buffered gateway-side.
///
/// Assertion strategy: consume the response frame-by-frame on the client
/// side and record the timestamp each frame arrives. If the gateway is
/// buffering, the first frame cannot arrive until the whole backend body
/// is collected (~`(num_frames - 1) × per_frame_delay`). If streaming,
/// the first frame arrives after the backend sends its first chunk.
///
/// The observed frame *count* is deliberately not asserted: the response
/// rides `coalescing_h2_body_strip_hop_by_hop_trailers`, so frame boundaries are producer-timing
/// dependent. Byte totals, the trailer, and arrival timing are the
/// invariants (issue #4489).
#[tokio::test(flavor = "multi_thread")]
async fn grpc_retry_enabled_does_not_stall_trailers_behind_streaming_body() {
    use std::time::Instant;

    // 5 data frames × 100 ms = 400 ms before the last backend frame is
    // sent. If the gateway buffers, the first client frame cannot arrive
    // before that window elapses. If streaming, the first frame arrives
    // much sooner (one round-trip + first backend chunk).
    const NUM_FRAMES: usize = 5;
    const FRAME_SIZE: usize = 1024;
    const PER_FRAME_DELAY_MS: u64 = 100;

    let (backend_addr, _backend_handle) = start_streaming_grpc_backend(
        NUM_FRAMES,
        FRAME_SIZE,
        Duration::from_millis(PER_FRAME_DELAY_MS),
        false,
    )
    .await;

    let mut proxy = create_grpc_proxy("grpc-stream", "/grpc", backend_addr.port());
    // Configure retry — before Fix 4 this would force buffering.
    proxy.retry = Some(ferrum_edge::config::types::RetryConfig {
        max_retries: 2,
        retryable_status_codes: vec![502, 503],
        retryable_methods: vec!["POST".to_string()],
        backoff: Default::default(),
        retry_on_connect_failure: true,
    });
    let state = create_test_proxy_state_with_plugins(
        vec![proxy],
        vec![security_headers_plugin("grpc-stream-security")],
    );
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    // Send a request through the gateway using hyper's H2 client so we
    // can drive the response body frame-by-frame.
    use hyper::client::conn::http2;
    let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method("POST")
        .uri(format!(
            "http://{gateway_addr}/grpc/my.Service/StreamingEcho"
        ))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(Bytes::from_static(b"")))
        .unwrap();

    let t_start = Instant::now();
    let response = sender.send_request(req).await.expect("request send failed");
    assert_eq!(response.status(), 200);
    assert_eq!(
        response
            .headers()
            .get("x-security-policy")
            .and_then(|value| value.to_str().ok()),
        Some("gateway-enforced")
    );
    assert_eq!(
        response
            .headers()
            .get("strict-transport-security")
            .and_then(|value| value.to_str().ok()),
        Some("max-age=31536000; includeSubDomains")
    );

    // Drive the body frame-by-frame.
    let mut body = response.into_body();
    let mut arrival_times: Vec<Duration> = Vec::new();
    let mut body_bytes: usize = 0;
    let mut saw_trailer = false;
    while let Some(frame_result) = body.frame().await {
        let frame = frame_result.expect("frame error");
        let arrival = t_start.elapsed();
        arrival_times.push(arrival);
        if let Some(data) = frame.data_ref() {
            body_bytes += data.len();
        }
        if frame.is_trailers() {
            saw_trailer = true;
        }
    }

    assert!(saw_trailer, "client did not observe a trailers frame");

    // Do NOT assert on the number of DATA frames observed: the gRPC
    // response path deliberately runs through `coalescing_h2_body_strip_hop_by_hop_trailers`
    // (128 KiB target), so how many frames reach the client is a function
    // of producer timing and buffer occupancy, not a gateway contract.
    // Coalescing is byte-preserving, so assert on total body length
    // instead — that is what the client must always see intact.
    assert_eq!(
        body_bytes,
        NUM_FRAMES * FRAME_SIZE,
        "expected {} body bytes ({} backend frames × {} bytes), got {}",
        NUM_FRAMES * FRAME_SIZE,
        NUM_FRAMES,
        FRAME_SIZE,
        body_bytes
    );

    // The `spread` check below compares the first and last arrival, so it
    // is only meaningful with at least two frames. The coalescer can merge
    // every DATA frame into one, but trailers are always a separate frame,
    // so two is the floor the transport guarantees here.
    assert!(
        arrival_times.len() >= 2,
        "expected at least a data frame and a trailers frame, got {} frames",
        arrival_times.len()
    );

    let first = arrival_times.first().copied().unwrap();
    let last = arrival_times.last().copied().unwrap();
    let spread = last.saturating_sub(first);

    // Buffered mode cannot emit the first client frame until the whole
    // backend body is collected (~400 ms here). Streaming delivers the
    // first chunk as soon as the backend sends it (~100 ms observed).
    let full_buffer_window_ms = (NUM_FRAMES as u64 - 1) * PER_FRAME_DELAY_MS;
    assert!(
        (first.as_millis() as u64) < full_buffer_window_ms,
        "streamed-response trailer stall: first frame arrived at {} ms, \
         which is not before the {} ms full-buffer window expected for \
         {}-frame × {} ms delay (gateway appears to be buffering). \
         Raw timings: {:?}",
        first.as_millis(),
        full_buffer_window_ms,
        NUM_FRAMES,
        PER_FRAME_DELAY_MS,
        arrival_times
    );

    // Weak sanity: buffered mode collapses first/last arrivals together.
    assert!(
        spread.as_millis() > 0,
        "streamed-response trailer stall: arrival spread is 0 ms — \
         all frames landed together (gateway appears to be buffering). \
         Raw timings: {:?}",
        arrival_times
    );
}

/// Backend for the streaming circuit-breaker tests.
///
/// It (a) DRAINS the request body in a background task so request DATA frames
/// keep flowing — this grants gateway→backend flow-control window so the gateway
/// actually polls (and size-checks) the client's frames — and (b) streams a
/// response with the given HTTP `status` that stays OPEN (one data frame, then a
/// long hold before trailers) so the client can keep the request stream open and
/// observe breaker state *during* response-body streaming, after response headers
/// have already reached the client.
async fn start_streaming_response_backend(
    status: u16,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use http_body::Frame;
    use http_body_util::{BodyExt, StreamBody};

    let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(conn) => conn,
                Err(_) => break,
            };
            let _ = stream.set_nodelay(true);

            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let builder = Http2ServerBuilder::new(TokioExecutor::new());

                let service = service_fn(|req: Request<Incoming>| async move {
                    // (a) Drain the request body so the upload keeps advancing and
                    // the gateway polls the client's overflowing frame.
                    let mut req_body = req.into_body();
                    tokio::spawn(async move {
                        while let Some(frame) = req_body.frame().await {
                            if frame.is_err() {
                                break;
                            }
                        }
                    });

                    // (b) Stream a response that stays open well past the point
                    // where the client injects the overflow. Capacity 1 keeps the
                    // sender honest, but the long sleep is what holds it open.
                    let (tx, rx) = tokio::sync::mpsc::channel::<
                        Result<Frame<Bytes>, std::convert::Infallible>,
                    >(1);
                    tokio::spawn(async move {
                        // One gRPC data frame (5-byte length prefix + empty msg).
                        let _ = tx
                            .send(Ok(Frame::data(Bytes::from_static(&[0, 0, 0, 0, 0]))))
                            .await;
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        let mut trailers = hyper::HeaderMap::new();
                        trailers.insert(
                            hyper::header::HeaderName::from_static("grpc-status"),
                            hyper::header::HeaderValue::from_static("0"),
                        );
                        let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                    });

                    let body = StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx));
                    Ok::<_, hyper::Error>(
                        Response::builder()
                            .status(status)
                            .header("content-type", "application/grpc")
                            .body(body)
                            .unwrap(),
                    )
                });

                if let Err(e) = builder.serve_connection(io, service).await {
                    eprintln!("Streaming response backend connection error: {}", e);
                }
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    (addr, handle)
}

/// A representative clean gRPC streaming backend: 200 headers, one DATA frame,
/// then a real `grpc-status: 0` TRAILERS frame, with NO `content-length` — the
/// wire shape an actual gRPC server produces. Unlike `start_mock_grpc_backend`
/// (which packs `grpc-status` into the response *headers* with a fixed-length
/// `Full` body), this yields a trailers frame, so the gateway's response body
/// reaches a clean terminal (`ProxyBody::poll_frame` observes the trailers /
/// EOF) instead of being dropped after a satisfied `content-length`. The
/// #1649-item-3 deferred backend-dispatch outcome heals the breaker on that
/// clean terminal.
async fn start_clean_grpc_streaming_backend() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use http_body::Frame;
    use http_body_util::StreamBody;

    let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(conn) => conn,
                Err(_) => break,
            };
            let _ = stream.set_nodelay(true);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let builder = Http2ServerBuilder::new(TokioExecutor::new());
                let service = service_fn(|req: Request<Incoming>| async move {
                    let mut req_body = req.into_body();
                    tokio::spawn(async move {
                        while let Some(frame) = req_body.frame().await {
                            if frame.is_err() {
                                break;
                            }
                        }
                    });
                    let (tx, rx) = tokio::sync::mpsc::channel::<
                        Result<Frame<Bytes>, std::convert::Infallible>,
                    >(2);
                    tokio::spawn(async move {
                        // One empty gRPC data frame, then the grpc-status trailer.
                        let _ = tx
                            .send(Ok(Frame::data(Bytes::from_static(&[0, 0, 0, 0, 0]))))
                            .await;
                        let mut trailers = hyper::HeaderMap::new();
                        trailers.insert(
                            hyper::header::HeaderName::from_static("grpc-status"),
                            hyper::header::HeaderValue::from_static("0"),
                        );
                        let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                    });
                    let body = StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx));
                    Ok::<_, hyper::Error>(
                        Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .body(body)
                            .unwrap(),
                    )
                });
                if let Err(e) = builder.serve_connection(io, service).await {
                    eprintln!("Clean gRPC streaming backend connection error: {}", e);
                }
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    (addr, handle)
}

/// Issue #1412: a gRPC streaming client-upload overflow that trips DURING
/// response-body streaming (bidi / client-streaming) must record NEUTRAL for the
/// circuit breaker — it must NOT falsely heal a HALF_OPEN probe — and it must
/// release the probe slot at *upload* termination (not response completion).
///
/// This is the real end-to-end counterpart to the in-module
/// `grpc_streaming_cb_outcome` classification tests: it drives an actual H2
/// stream through the gateway so the deferred `GrpcStreamingProbeRecorder` path
/// (request-body `Drop` → breaker record) is exercised, not just the
/// `ProxyState`-free helper.
///
/// Before the fix the gateway sampled `request_body_exceeded` once at header
/// time (overflow not yet tripped) and recorded the backend 200 as a probe
/// success, healing the breaker to CLOSED.
#[tokio::test(flavor = "multi_thread")]
async fn grpc_streaming_late_upload_overflow_during_response_records_neutral() {
    use ferrum_edge::config::types::CircuitBreakerConfig;
    use http_body::Frame;
    use http_body_util::StreamBody;

    // Small recv limit so a single follow-up frame overflows comfortably.
    const MAX_GRPC_RECV: usize = 1024;

    let (backend_addr, _backend_handle) = start_streaming_response_backend(200).await;

    let mut proxy = create_grpc_proxy("grpc-late-overflow", "/grpc", backend_addr.port());
    proxy.circuit_breaker = Some(CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 1,
        timeout_seconds: 0, // OPEN -> HALF_OPEN immediately on next admission
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    });
    let cb_config = proxy.circuit_breaker.clone().unwrap();
    let backend_host = proxy.backend_host.clone();
    let backend_port = proxy.backend_port;
    let proxy_id = proxy.id.clone();

    let mut env = create_test_env_config();
    env.max_grpc_recv_size_bytes = MAX_GRPC_RECV;
    let state = create_test_proxy_state_with_env(vec![proxy], env);
    let inspect_state = state.clone();

    // Resolve the SAME breaker key the gateway uses (per-target for a single
    // backend proxy) and trip it to OPEN so the streaming request is admitted as
    // the sole HALF_OPEN probe.
    let cb_key = ferrum_edge::circuit_breaker::target_key(&backend_host, backend_port);
    let cb = inspect_state.circuit_breaker_cache.get_or_create(
        "ferrum",
        &proxy_id,
        Some(&cb_key),
        &cb_config,
    );
    cb.record_failure(500, false, false);
    assert_eq!(
        cb.state_name(),
        "open",
        "breaker should be OPEN after a single failure (failure_threshold = 1)"
    );

    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    // Open an H2 connection and send a request with a CHANNEL-backed body so we
    // can keep the request stream open and inject the overflow AFTER response
    // headers arrive (i.e. during response-body streaming).
    use hyper::client::conn::http2;
    let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let (body_tx, body_rx) =
        tokio::sync::mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(4);
    let req_body = StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(body_rx));
    let req = Request::builder()
        .method("POST")
        .uri(format!(
            "http://{gateway_addr}/grpc/my.Service/BidiOverflow"
        ))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(req_body)
        .unwrap();

    // Headers go on the wire immediately; the body streams from the channel.
    let response = sender.send_request(req).await.expect("send_request failed");
    assert_eq!(
        response.status(),
        200,
        "backend headers (200) must reach the client before the overflow"
    );

    // The probe was admitted and the gateway captured the 200 status, but the
    // upload has NOT terminated — nothing is recorded yet, so the probe slot is
    // still held and the breaker is still HALF_OPEN. (On the pre-fix path the
    // breaker would already have healed to CLOSED here.)
    assert_eq!(
        cb.state_name(),
        "half_open",
        "probe must be admitted (HALF_OPEN), not already healed, at header time"
    );
    assert_eq!(
        cb.half_open_in_flight(),
        1,
        "probe slot must still be held while the request upload is in flight"
    );

    // Now overflow the request body DURING response-body streaming.
    let overflow = Bytes::from(vec![b'X'; MAX_GRPC_RECV * 8]);
    let _ = body_tx.send(Ok(Frame::data(overflow))).await;
    // Drop the sender so the request stream terminates (END_STREAM) even if the
    // gateway has not already RST it for the overflow.
    drop(body_tx);

    // The gateway detects the overflow, RSTs the request, drops the streaming
    // request-body wrapper, and the deferred recorder fires NEUTRAL at upload
    // termination — releasing the probe slot. Poll until the slot is released.
    let mut released = false;
    for _ in 0..200 {
        if cb.half_open_in_flight() == 0 {
            released = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        released,
        "deferred recorder must release the HALF_OPEN probe slot at upload \
         termination (half_open_in_flight never returned to 0)"
    );

    // The probe slot must be released at UPLOAD termination, not held for the
    // full (5 s) response-stream lifetime — the poll above completed well inside
    // that window, proving the slot was not pinned to response completion.

    // Decisive assertion: a late client-upload overflow is gateway-side, so it
    // records NEUTRAL — the breaker must NOT heal to CLOSED.
    assert_eq!(
        cb.state_name(),
        "half_open",
        "a late client-upload overflow must record NEUTRAL and leave the breaker \
         HALF_OPEN (it must not falsely heal the probe)"
    );
}

/// Companion to the late-overflow test: a CLEAN streaming probe (no overflow)
/// must still heal a HALF_OPEN breaker. Since #1649 item 3 the recorder only
/// releases the probe slot (NEUTRAL) at request-upload termination; the
/// backend-health SUCCESS that heals the breaker is recorded by the deferred
/// backend-dispatch outcome when the response body reaches a clean terminal.
/// This guards against the deferral accidentally dropping the success
/// classification (acceptance criterion: "a clean upload + 2xx backend still
/// heals"). Uses a representative streaming backend (real `grpc-status: 0`
/// trailers, no `content-length`) so the gateway observes a clean body terminal.
#[tokio::test(flavor = "multi_thread")]
async fn grpc_streaming_clean_probe_heals_breaker_at_body_completion() {
    use ferrum_edge::config::types::CircuitBreakerConfig;

    let (backend_addr, _backend_handle) = start_clean_grpc_streaming_backend().await;

    let mut proxy = create_grpc_proxy("grpc-clean-heal", "/grpc", backend_addr.port());
    proxy.circuit_breaker = Some(CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 1,
        timeout_seconds: 0, // OPEN -> HALF_OPEN immediately on next admission
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    });
    let cb_config = proxy.circuit_breaker.clone().unwrap();
    let backend_host = proxy.backend_host.clone();
    let backend_port = proxy.backend_port;
    let proxy_id = proxy.id.clone();

    let state = create_test_proxy_state(vec![proxy]);
    let inspect_state = state.clone();

    let cb_key = ferrum_edge::circuit_breaker::target_key(&backend_host, backend_port);
    let cb = inspect_state.circuit_breaker_cache.get_or_create(
        "ferrum",
        &proxy_id,
        Some(&cb_key),
        &cb_config,
    );
    cb.record_failure(500, false, false);
    assert_eq!(
        cb.state_name(),
        "open",
        "breaker should be OPEN after a failure"
    );

    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    // A normal streaming probe: the backend replies 200 (grpc-status 0). This
    // still uses the streaming fast path (no retry, no body plugins), so the
    // deferred backend-dispatch outcome owns the CB result.
    let (status, _headers, _body) = send_grpc_request(
        gateway_addr,
        "/grpc/my.Service/Echo",
        b"\x00\x00\x00\x00\x05hello",
        &[],
    )
    .await
    .expect("request failed");
    assert_eq!(status, 200);

    // The recorder releases the probe slot (NEUTRAL) at upload termination; the
    // deferred backend-dispatch outcome then records the backend 200 success when
    // the response body completes cleanly → the breaker heals (success_threshold
    // = 1). `send_grpc_request` collects the full body + trailers, so the
    // gateway's response body reaches its clean terminal.
    let mut healed = false;
    for _ in 0..200 {
        if cb.state_name() == "closed" {
            healed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        healed,
        "a clean 2xx streaming probe must heal the breaker via the deferred \
         backend-dispatch outcome at body completion (state was {})",
        cb.state_name()
    );
    assert_eq!(
        cb.half_open_in_flight(),
        0,
        "healing must release the HALF_OPEN probe slot"
    );
}

/// Regression guard for the deferral scope: a CLOSED-state (non-probe) streaming
/// request whose backend returns a failure status must trip the breaker at
/// RESPONSE-HEADER time, NOT be withheld until the request upload terminates.
/// Otherwise a long/slow bidi upload would keep the breaker closed and admit more
/// traffic to a failing backend. The deferred recorder is intentionally scoped to
/// HALF_OPEN probes only.
///
/// The request stream is kept OPEN (no EOF / no overflow) while we assert the
/// breaker has already opened — proving the failure was recorded eagerly, since a
/// deferred record would not have fired yet.
#[tokio::test(flavor = "multi_thread")]
async fn grpc_streaming_closed_state_backend_failure_trips_breaker_at_header_time() {
    use ferrum_edge::config::types::CircuitBreakerConfig;
    use http_body::Frame;
    use http_body_util::StreamBody;

    // Backend returns HTTP 503 (a transport-level failure status) and holds the
    // stream open for 5 s.
    let (backend_addr, _backend_handle) = start_streaming_response_backend(503).await;

    let mut proxy = create_grpc_proxy("grpc-closed-fail", "/grpc", backend_addr.port());
    proxy.circuit_breaker = Some(CircuitBreakerConfig {
        failure_threshold: 1, // a single failure trips CLOSED -> OPEN
        success_threshold: 1,
        timeout_seconds: 60, // stays OPEN (no immediate HALF_OPEN); this is NOT a probe
        failure_status_codes: vec![503],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    });
    let cb_config = proxy.circuit_breaker.clone().unwrap();
    let backend_host = proxy.backend_host.clone();
    let backend_port = proxy.backend_port;
    let proxy_id = proxy.id.clone();

    // Breaker starts CLOSED (no pre-trip) — this request is a normal, non-probe
    // CLOSED-state request.
    let state = create_test_proxy_state(vec![proxy]);
    let inspect_state = state.clone();
    let cb_key = ferrum_edge::circuit_breaker::target_key(&backend_host, backend_port);
    let cb = inspect_state.circuit_breaker_cache.get_or_create(
        "ferrum",
        &proxy_id,
        Some(&cb_key),
        &cb_config,
    );
    assert_eq!(cb.state_name(), "closed", "breaker should start CLOSED");

    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    use hyper::client::conn::http2;
    let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Keep the request stream OPEN (channel body, no EOF) so the upload does not
    // terminate. A deferred record would therefore NOT fire.
    let (body_tx, body_rx) =
        tokio::sync::mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(4);
    let req_body = StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(body_rx));
    let req = Request::builder()
        .method("POST")
        .uri(format!("http://{gateway_addr}/grpc/my.Service/SlowUpload"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(req_body)
        .unwrap();

    let response = sender.send_request(req).await.expect("send_request failed");
    assert_eq!(
        response.status(),
        503,
        "backend failure status reaches client"
    );

    // The breaker must already be OPEN — the failure was recorded at header time,
    // not deferred to upload termination (the upload is still open below).
    assert_eq!(
        cb.state_name(),
        "open",
        "a CLOSED-state streaming backend failure must trip the breaker at header \
         time, not wait for the (still-open) upload to terminate"
    );

    // Clean up: closing the body now must not change the already-recorded outcome.
    drop(body_tx);
    assert_eq!(
        cb.state_name(),
        "open",
        "breaker must remain OPEN after the upload terminates (no double-record)"
    );
}

/// #2933: without the `grpc_deadline` plugin, a client `grpc-timeout` is still
/// receipt-anchored once. Connect-failure retries + backoff must terminate
/// within ~1× the budget (plus a small slack), not ~N× by re-arming the
/// relative header on every attempt.
#[tokio::test(flavor = "multi_thread")]
async fn grpc_timeout_without_deadline_plugin_is_one_anchored_budget_across_retries() {
    let mut proxy = create_grpc_proxy("grpc-timeout-anchored", "/grpc", 9);
    proxy.backend_connect_timeout_ms = 50;
    proxy.retry = Some(RetryConfig {
        max_retries: 3,
        retryable_status_codes: Vec::new(),
        retryable_methods: vec!["POST".to_string()],
        backoff: BackoffStrategy::Fixed { delay_ms: 200 },
        retry_on_connect_failure: true,
    });
    // Intentionally no grpc_deadline plugin — prepare_request_deadline still
    // anchors the client header at receipt.
    let state = create_test_proxy_state(vec![proxy]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let started = std::time::Instant::now();
    let (status, headers, _body) = tokio::time::timeout(
        Duration::from_secs(5),
        send_grpc_request(
            gateway_addr,
            "/grpc/pkg.Service/Method",
            b"",
            &[("grpc-timeout", "300m")],
        ),
    )
    .await
    .expect("anchored deadline request must finish")
    .expect("anchored deadline request failed");
    let elapsed = started.elapsed();

    assert_eq!(status, 200);
    let grpc_status = headers.get("grpc-status").map(String::as_str);
    assert!(
        matches!(grpc_status, Some("4") | Some("14")),
        "expected DEADLINE_EXCEEDED or UNAVAILABLE, got {grpc_status:?} headers={headers:?}"
    );
    // 300ms budget + one 200ms backoff + generous CI slack. A re-arming bug
    // would land near 4×300ms + 3×200ms ≈ 1.8s+.
    assert!(
        elapsed < Duration::from_millis(900),
        "anchored grpc-timeout must bound retries (~1× budget + slack); elapsed={elapsed:?}"
    );
}

/// #2934 structural guard: retry must clone the real HeaderMap, not rebuild
/// from stringified ctx.headers (which comma-joins duplicates / drops opaque).
#[test]
fn grpc_retry_loop_clones_real_header_map_not_string_rebuild() {
    let src = include_str!("../../src/proxy/mod.rs");
    assert!(
        src.contains("let mut grpc_replay_headers = hyper::HeaderMap::new();"),
        "the gRPC dispatch must reserve a real HeaderMap slot for retry replay"
    );
    assert!(
        src.contains("grpc_replay_headers = grpc_headers.clone();"),
        "the retry-capable dispatch branches must capture the collected \
         HeaderMap before it moves into attempt 1"
    );
    assert!(
        src.contains("let grpc_req_headers = grpc_replay_headers;"),
        "retry loop must reuse the captured HeaderMap"
    );
    assert!(
        src.contains("Retry attempts reuse the real collected HeaderMap"),
        "document why we keep the real HeaderMap across retries"
    );
    // The old rebuild loop turned ctx.headers entries back into HeaderValues,
    // comma-joining duplicates and dropping non-UTF-8 opaque values.
    assert!(
        !src.contains("let grpc_req_headers: hyper::HeaderMap = if grpc_has_retry {"),
        "must not rebuild retry headers from stringified ctx.headers"
    );
}

#[test]
fn grpc_retry_header_map_clone_preserves_duplicates_and_opaque_bytes() {
    // Mirrors the clone the retry loop now performs: duplicates stay as
    // separate field lines, and non-UTF-8 opaque values survive.
    let mut headers = hyper::HeaderMap::new();
    headers.append("x-md", hyper::header::HeaderValue::from_static("a"));
    headers.append("x-md", hyper::header::HeaderValue::from_static("b"));
    // obs-text (0x80-0xFF) is legal opaque field-value material; control
    // bytes like 0x01 are not and would fail HeaderValue construction.
    headers.insert(
        "x-bin",
        hyper::header::HeaderValue::from_bytes(&[0xff, 0xfe, 0x80]).unwrap(),
    );
    let cloned = headers.clone();
    let md: Vec<_> = cloned.get_all("x-md").iter().collect();
    assert_eq!(md.len(), 2);
    assert_eq!(md[0].as_bytes(), b"a");
    assert_eq!(md[1].as_bytes(), b"b");
    assert_eq!(cloned.get("x-bin").unwrap().as_bytes(), &[0xff, 0xfe, 0x80]);
}

// --- Buffered gRPC final authorization check ordering (#5993 / #5995) ---

/// Authenticates the request with a far credential deadline, then ends that
/// credential from inside the buffered `on_response_body` hook, recording every
/// committed observation and transaction summary the request produces.
///
/// The expiry does not race real time: dispatch and collection cannot outlive a
/// deadline five minutes out, and the hook shortens it to an instant that has
/// already elapsed, so the expiry lands in the response-hook phase on every run.
struct ExpiringCredentialResponseHookProbe {
    committed_grpc_statuses: Arc<std::sync::Mutex<Vec<Option<String>>>>,
    summaries: Arc<std::sync::Mutex<Vec<ferrum_edge::plugins::TransactionSummary>>>,
}

#[async_trait::async_trait]
impl ferrum_edge::plugins::Plugin for ExpiringCredentialResponseHookProbe {
    fn name(&self) -> &str {
        "test_expiring_credential_response_hook_probe"
    }

    fn supported_protocols(&self) -> &'static [ferrum_edge::plugins::ProxyProtocol] {
        ferrum_edge::plugins::HTTP_GRPC_PROTOCOLS
    }

    // The probe never rewrites the body. Without this declaration the default
    // `Undeclared` contract makes the normalize phase refuse the out-of-tree
    // plugin with the RESOURCE_EXHAUSTED capacity terminal before
    // `on_response_body` runs, so the credential would never expire.
    fn response_body_production(&self) -> ferrum_edge::plugins::ResponseBodyProduction {
        ferrum_edge::plugins::ResponseBodyProduction::Never
    }

    async fn on_request_received(
        &self,
        ctx: &mut ferrum_edge::plugins::RequestContext,
    ) -> ferrum_edge::plugins::PluginResult {
        ctx.authenticated_identity = Some("expiring-principal".to_string());
        let credential_deadline = tokio::time::Instant::now() + Duration::from_secs(300);
        ctx.observe_credential_deadline(Some(credential_deadline));
        ferrum_edge::plugins::PluginResult::Continue
    }

    async fn on_response_body(
        &self,
        ctx: &mut ferrum_edge::plugins::RequestContext,
        _response_status: u16,
        _response_headers: &mut HashMap<String, String>,
        _body: &[u8],
    ) -> ferrum_edge::plugins::PluginResult {
        // The credential ends now, while the response hooks are running.
        ctx.observe_credential_deadline(Some(tokio::time::Instant::now()));
        ferrum_edge::plugins::PluginResult::Continue
    }

    fn requires_response_committed_hook(&self) -> bool {
        true
    }

    async fn on_response_committed(
        &self,
        _ctx: &mut ferrum_edge::plugins::RequestContext,
        _response_status: u16,
        response_headers: &HashMap<String, String>,
        _body: &[u8],
    ) {
        self.committed_grpc_statuses
            .lock()
            .unwrap()
            .push(response_headers.get("grpc-status").cloned());
    }

    async fn log(&self, summary: &ferrum_edge::plugins::TransactionSummary) {
        self.summaries.lock().unwrap().push(summary.clone());
    }
}

/// A credential that expires while the buffered gRPC response hooks run ends
/// with exactly ONE transaction summary, carrying the `grpc-status: 16`
/// terminal the client receives. The final authorization check used to run
/// after the access log, so the request logged the protected response and then
/// a second rejection summary, and the committed observers could see a
/// response that was never sent.
#[tokio::test(flavor = "multi_thread")]
async fn buffered_grpc_expiry_during_response_hooks_logs_one_unauthenticated_summary() {
    let (backend_addr, _backend_handle) =
        start_streaming_grpc_backend(1, 32, Duration::ZERO, false).await;

    let proxy_id = "grpc-buffered-precommit-expiry";
    let mut proxy = create_grpc_proxy(proxy_id, "/grpc", backend_addr.port());
    proxy.response_body_mode = ResponseBodyMode::Buffer;
    let namespace = proxy.namespace.clone();
    let state = create_test_proxy_state(vec![proxy]);

    let committed_grpc_statuses = Arc::new(std::sync::Mutex::new(Vec::new()));
    let summaries = Arc::new(std::sync::Mutex::new(Vec::new()));
    // The credential outlives backend dispatch and collection, then expires
    // inside `on_response_body`.
    let probe = ExpiringCredentialResponseHookProbe {
        committed_grpc_statuses: Arc::clone(&committed_grpc_statuses),
        summaries: Arc::clone(&summaries),
    };
    ferrum_edge::_test_support::prepend_proxy_plugin_for_test(
        &state.plugin_cache,
        &namespace,
        proxy_id,
        Arc::new(probe),
    )
    .expect("attach the expiring-credential probe");
    state
        .request_epoch
        .republish_from_runtime_parts_for_test(
            (*state.config.load_full()).clone(),
            &state.plugin_cache,
            &state.consumer_index,
            &state.load_balancer_cache,
        )
        .expect("publish the probe into the request epoch");
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let path = "/grpc/my.Service/Unary";
    let response = send_grpc_request(gateway_addr, path, &[], &[]).await;
    let (status, headers, body) = response.expect("buffered gRPC request");
    assert_eq!(status, 200);
    assert_eq!(
        headers.get("grpc-status").map(String::as_str),
        Some("16"),
        "the client receives the fixed pre-commitment authorization terminal"
    );
    assert!(
        body.is_empty(),
        "no protected response bytes may reach the client"
    );

    // An authenticated request hands its summary to bounded detached delivery,
    // so wait for it. A second summary needs no extra wait: the old ordering
    // wrote both synchronously before the client saw the response.
    let wait_until = tokio::time::Instant::now() + Duration::from_secs(5);
    while summaries.lock().unwrap().is_empty() && tokio::time::Instant::now() < wait_until {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let summaries = summaries.lock().unwrap().clone();
    assert_eq!(
        summaries.len(),
        1,
        "exactly one transaction summary describes the request"
    );
    let summary = &summaries[0];
    assert_eq!(summary.response_status_code, 200);
    assert_eq!(
        summary.metadata.get("grpc_status").map(String::as_str),
        Some("16"),
        "the single summary records the terminal the client received"
    );
    assert_eq!(
        summary
            .metadata
            .get("authorization.termination_reason")
            .map(String::as_str),
        Some("credential_expired")
    );
    assert!(
        !summary.metadata.contains_key("rejection_phase"),
        "the terminal replaced the buffered response; it is not a second rejection record"
    );

    let committed = committed_grpc_statuses.lock().unwrap().clone();
    let unauthenticated = Some("16".to_string());
    assert!(
        committed.iter().all(|status| *status == unauthenticated),
        "committed observers must never see the protected response: {committed:?}"
    );
}

/// Start an h2c gRPC backend that records every raw request header line
/// `(lowercase_name, raw_bytes)` preserving multiplicity and returns a valid
/// Trailers-Only gRPC OK response.
async fn start_header_recording_grpc_backend() -> (
    SocketAddr,
    Arc<std::sync::Mutex<Vec<Vec<(String, Vec<u8>)>>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen);

    let handle = tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(conn) => conn,
                Err(_) => break,
            };
            let _ = stream.set_nodelay(true);
            let seen_conn = Arc::clone(&seen_clone);

            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let builder = Http2ServerBuilder::new(TokioExecutor::new());
                let service = service_fn(move |req: Request<Incoming>| {
                    let seen_req = Arc::clone(&seen_conn);
                    async move {
                        let mut recorded: Vec<(String, Vec<u8>)> = req
                            .headers()
                            .iter()
                            .map(|(name, value)| {
                                (name.as_str().to_string(), value.as_bytes().to_vec())
                            })
                            .collect();
                        recorded.sort();
                        let _ = req.into_body().collect().await;
                        seen_req.lock().unwrap().push(recorded);
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .header("grpc-status", "0")
                                .header("grpc-message", "OK")
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    }
                });
                let _ = builder.serve_connection(io, service).await;
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    (addr, seen, handle)
}

#[tokio::test(flavor = "multi_thread")]
async fn native_grpc_passthrough_and_retry_fallback_produce_identical_backend_headers() {
    let (backend_addr, seen, _backend_handle) = start_header_recording_grpc_backend().await;

    let consumer = Consumer {
        labels: Default::default(),
        id: "grpc-pt-consumer".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        username: "grpc-pt-alice".to_string(),
        custom_id: Some("cust-grpc-99".to_string()),
        credentials: HashMap::from([(
            "keyauth".to_string(),
            serde_json::json!([{ "key": "secret-grpc-key" }]),
        )]),
        acl_groups: vec!["grpc-allowed".to_string()],
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };

    let make_proxy_and_plugins = |proxy_id: &str, listen_path: &str, with_retry: bool| {
        let mut proxy = create_grpc_proxy(proxy_id, listen_path, backend_addr.port());
        let key_auth_id = format!("{proxy_id}-key-auth");
        let acl_id = format!("{proxy_id}-acl");
        proxy.plugins = vec![
            ferrum_edge::config::types::PluginAssociation {
                plugin_config_id: key_auth_id.clone(),
            },
            ferrum_edge::config::types::PluginAssociation {
                plugin_config_id: acl_id.clone(),
            },
        ];
        if with_retry {
            proxy.retry = Some(RetryConfig {
                max_retries: 1,
                retryable_status_codes: Vec::new(),
                retryable_methods: vec!["POST".to_string()],
                backoff: BackoffStrategy::Fixed { delay_ms: 10 },
                retry_on_connect_failure: true,
            });
        }
        let plugins = vec![
            test_plugin_config(
                &key_auth_id,
                "key_auth",
                proxy_id,
                serde_json::json!({
                    "key_location": "header:X-API-Key",
                    "hide_credentials": true
                }),
            ),
            test_plugin_config(
                &acl_id,
                "access_control",
                proxy_id,
                serde_json::json!({
                    "allowed_consumers": ["grpc-pt-alice"]
                }),
            ),
        ];
        (proxy, plugins)
    };

    let (streaming_proxy, mut plugins) =
        make_proxy_and_plugins("grpc-pt-stream", "/grpc-pt", false);
    let (retry_proxy, retry_plugins) = make_proxy_and_plugins("grpc-pt-retry", "/grpc-retry", true);
    plugins.extend(retry_plugins);

    let state = create_test_proxy_state_with_plugins_upstreams_and_consumers(
        vec![streaming_proxy, retry_proxy],
        plugins,
        vec![],
        vec![consumer],
    );
    let grpc_view = state.plugin_cache.request_view(
        &ferrum_edge::config::types::default_namespace(),
        "grpc-pt-stream",
        ferrum_edge::plugins::ProxyProtocol::Grpc,
    );
    assert!(
        grpc_view
            .capabilities()
            .has(ferrum_edge::PluginCapabilities::SUPPORTS_REQUEST_HEADER_PASSTHROUGH),
        "key_auth(header:X-API-Key, hide_credentials=true) + access_control must advertise SUPPORTS_REQUEST_HEADER_PASSTHROUGH on Grpc"
    );
    let (gateway_addr, _gateway_handle) = start_test_gateway(state.clone()).await;

    let extra_headers = [
        ("x-api-key", "secret-grpc-key"),
        ("x-forwarded-for", "1.2.3.4"),
        ("x_forwarded_for", "5.6.7.8"),
        ("x-real-ip", "9.9.9.9"),
        ("x-custom-meta", "grpc-pt-ok"),
        ("grpc-timeout", "5000m"),
    ];

    // 1. Direct streaming native gRPC (exercises build_direct_grpc_passthrough_headers).
    let (status_pt, headers_pt, _) =
        send_grpc_request(gateway_addr, "/grpc-pt/pkg.Svc/Call", &[], &extra_headers)
            .await
            .expect("passthrough gRPC request");
    assert_eq!(status_pt, 200, "headers={headers_pt:?}");
    assert_eq!(
        headers_pt.get("grpc-status").map(String::as_str),
        Some("0"),
        "headers={headers_pt:?}"
    );
    #[cfg(debug_assertions)]
    assert_eq!(
        ferrum_edge::_test_support::proxy_state_grpc_dispatch_mode_counts_for_test(&state),
        (1, 0),
        "direct streaming native gRPC must take the Prebuilt passthrough lane (not Materialized)"
    );

    // 2. Retry-enabled native gRPC (exercises late ctx.end_request_header_passthrough()).
    let (status_retry, headers_retry, _) = send_grpc_request(
        gateway_addr,
        "/grpc-retry/pkg.Svc/Call",
        &[],
        &extra_headers,
    )
    .await
    .expect("retry-fallback gRPC request");
    assert_eq!(status_retry, 200);
    assert_eq!(
        headers_retry.get("grpc-status").map(String::as_str),
        Some("0")
    );
    #[cfg(debug_assertions)]
    assert_eq!(
        ferrum_edge::_test_support::proxy_state_grpc_dispatch_mode_counts_for_test(&state),
        (1, 1),
        "retry-enabled gRPC request must exit passthrough and take the Materialized lane"
    );

    let recorded = seen.lock().unwrap().clone();
    assert_eq!(recorded.len(), 2, "both gRPC calls must reach backend");
    let normalize_dynamic_timeout = |entries: &[(String, Vec<u8>)]| -> Vec<(String, Vec<u8>)> {
        let mut out: Vec<(String, Vec<u8>)> = entries
            .iter()
            .map(|(k, v)| {
                if k == "grpc-timeout" {
                    (k.clone(), b"<dynamic-grpc-timeout>".to_vec())
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect();
        out.sort();
        out
    };
    assert_eq!(
        normalize_dynamic_timeout(&recorded[0]),
        normalize_dynamic_timeout(&recorded[1]),
        "direct streaming gRPC passthrough and materialized retry-fallback must emit identical complete header sets"
    );

    for (label, entries) in [
        ("passthrough streaming", &recorded[0]),
        ("retry fallback", &recorded[1]),
    ] {
        let has_name = |name: &str| entries.iter().any(|(k, _)| k == name);
        let has_pair = |name: &str, value: &[u8]| {
            entries
                .iter()
                .any(|(k, v)| k == name && v.as_slice() == value)
        };
        assert!(
            has_pair("content-type", b"application/grpc"),
            "{label}: native gRPC content-type must survive"
        );
        assert!(
            !has_name("x-api-key"),
            "{label}: hide_credentials must strip x-api-key"
        );
        assert!(
            !has_name("x-real-ip") && !has_name("x_forwarded_for"),
            "{label}: untrusted real-ip and underscore forwarding alias must be stripped"
        );
        assert!(
            has_pair("x-consumer-username", b"grpc-pt-alice"),
            "{label}: consumer username assertion must be injected"
        );
        assert!(
            has_pair("x-consumer-custom-id", b"cust-grpc-99"),
            "{label}: consumer custom_id assertion must be injected"
        );
        assert!(
            has_pair("x-forwarded-for", b"127.0.0.1"),
            "{label}: spoofed XFF must be replaced by peer IP"
        );
        assert!(
            has_pair("x-forwarded-proto", b"http"),
            "{label}: X-Forwarded-Proto must reflect frontend scheme"
        );
        assert!(
            has_name("x-forwarded-host"),
            "{label}: X-Forwarded-Host must be populated"
        );
        assert!(
            has_pair("te", b"trailers"),
            "{label}: te: trailers must be present"
        );
        assert!(
            has_pair("x-custom-meta", b"grpc-pt-ok"),
            "{label}: custom metadata must pass through"
        );
        assert!(
            has_name("grpc-timeout"),
            "{label}: remaining grpc-timeout must be forwarded"
        );
    }
}

/// Regression probe for native gRPC response-buffering ordering: a custom
/// plugin whose `should_buffer_response_body` inspects `x-forwarded-proto`
/// must observe the gateway-normalized scheme (written by
/// `apply_effective_backend_scheme_headers`) rather than an absent or spoofed
/// client header.
struct XfpSensitiveGrpcBufferProbe {
    saw_expected_xfp: Arc<std::sync::atomic::AtomicBool>,
    ran_on_response_body: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait::async_trait]
impl ferrum_edge::plugins::Plugin for XfpSensitiveGrpcBufferProbe {
    fn name(&self) -> &str {
        "xfp_sensitive_grpc_buffer_probe"
    }

    fn supported_protocols(&self) -> &'static [ferrum_edge::plugins::ProxyProtocol] {
        ferrum_edge::plugins::HTTP_GRPC_PROTOCOLS
    }

    fn response_body_production(&self) -> ferrum_edge::plugins::ResponseBodyProduction {
        ferrum_edge::plugins::ResponseBodyProduction::Never
    }

    fn requires_response_body_buffering(&self) -> bool {
        true
    }

    fn should_buffer_response_body(&self, ctx: &ferrum_edge::plugins::RequestContext) -> bool {
        let matched = ctx.headers.get("x-forwarded-proto").map(String::as_str) == Some("http");
        self.saw_expected_xfp
            .store(matched, std::sync::atomic::Ordering::SeqCst);
        matched
    }

    async fn on_response_body(
        &self,
        _ctx: &mut ferrum_edge::plugins::RequestContext,
        _status: u16,
        _headers: &mut HashMap<String, String>,
        _body: &[u8],
    ) -> ferrum_edge::plugins::PluginResult {
        self.ran_on_response_body
            .store(true, std::sync::atomic::Ordering::SeqCst);
        ferrum_edge::plugins::PluginResult::Continue
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn native_grpc_response_buffering_predicate_sees_normalized_forwarding_headers() {
    let (backend_addr, _backend_handle) =
        start_streaming_grpc_backend(1, 32, Duration::ZERO, false).await;

    let proxy_id = "grpc-xfp-buffer-order";
    let proxy = create_grpc_proxy(proxy_id, "/grpc-xfp", backend_addr.port());
    let namespace = proxy.namespace.clone();
    let state = create_test_proxy_state(vec![proxy]);

    let saw_expected_xfp = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ran_on_response_body = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let probe = XfpSensitiveGrpcBufferProbe {
        saw_expected_xfp: Arc::clone(&saw_expected_xfp),
        ran_on_response_body: Arc::clone(&ran_on_response_body),
    };
    ferrum_edge::_test_support::prepend_proxy_plugin_for_test(
        &state.plugin_cache,
        &namespace,
        proxy_id,
        Arc::new(probe),
    )
    .expect("attach xfp-sensitive buffer probe");
    state
        .request_epoch
        .republish_from_runtime_parts_for_test(
            (*state.config.load_full()).clone(),
            &state.plugin_cache,
            &state.consumer_index,
            &state.load_balancer_cache,
        )
        .expect("republish epoch");
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    // Client sends a spoofed `x-forwarded-proto: https` over plaintext HTTP/2;
    // gateway normalization overwrites it to `http` before evaluating
    // `should_buffer_response_body`.
    let (status, _headers, _body) = send_grpc_request(
        gateway_addr,
        "/grpc-xfp/pkg.Svc/Call",
        &[],
        &[("x-forwarded-proto", "https")],
    )
    .await
    .expect("grpc request with spoofed x-forwarded-proto");
    assert_eq!(status, 200);
    assert!(
        saw_expected_xfp.load(std::sync::atomic::Ordering::SeqCst),
        "should_buffer_response_body must see gateway-normalized x-forwarded-proto=http"
    );
    assert!(
        ran_on_response_body.load(std::sync::atomic::Ordering::SeqCst),
        "buffered response body hook must run when predicate matches normalized x-forwarded-proto"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn untrusted_grpc_with_rejected_host_real_ip_header_strips_authority_backfill() {
    let (backend_addr, seen, _backend_handle) = start_header_recording_grpc_backend().await;

    let mut proxy = create_grpc_proxy("grpc-real-ip-host", "/grpc-real-ip", backend_addr.port());
    proxy.preserve_host_header = true;
    let mut env = create_test_env_config();
    // Unusual but accepted configuration: `FERRUM_REAL_IP_HEADER=host` with no
    // trusted proxies rejects any inbound `Host` (including `:authority`
    // backfill) before forwarding-header regeneration and Host preservation.
    env.real_ip_header = Some("host".to_string());
    let state = create_test_proxy_state_with_env(vec![proxy], env);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let (status, headers, _) =
        send_grpc_request(gateway_addr, "/grpc-real-ip/pkg.Svc/Call", &[], &[])
            .await
            .expect("grpc request with rejected Host real-IP header");
    assert_eq!(status, 200, "headers={headers:?}");
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("0"));

    let recorded = seen.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1, "gRPC call must reach backend");
    assert!(
        !recorded[0].iter().any(|(k, _)| k == "x-forwarded-host"),
        "rejected FERRUM_REAL_IP_HEADER=host must strip authority-backfilled Host before X-Forwarded-Host generation: {:?}",
        recorded[0]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn ai_request_guard_streams_native_grpc_and_rejects_malformed_frames_and_unframed_json() {
    use std::convert::Infallible;

    use http_body::Frame;
    use http_body_util::StreamBody;
    use hyper::client::conn::http2;
    use tokio_stream::wrappers::ReceiverStream;

    fn native_frame(flag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(flag);
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn protobuf_uri_payload(prefix: &str, target_len: usize) -> Vec<u8> {
        let tail = [0x10u8, 0x01, 0x18, 0x07];
        let str_len = target_len - tail.len() - 2;
        assert!(str_len < 128 && str_len >= prefix.len());
        let mut payload = Vec::with_capacity(target_len);
        payload.push(0x0A);
        payload.push(str_len as u8);
        payload.extend_from_slice(prefix.as_bytes());
        payload.resize(2 + str_len, b'x');
        payload.extend_from_slice(&tail);
        assert_eq!(payload.len(), target_len);
        payload
    }

    // Bidi-capable H2C gRPC backend: echoes the first DATA frame immediately
    // (before the client closes its upload) so the test proves native gRPC is
    // not fully buffered, then drains remaining frames and emits grpc-status: 0.
    let backend_requests = Arc::new(AtomicUsize::new(0));
    let backend_requests_srv = Arc::clone(&backend_requests);
    let backend_listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let _backend_handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = backend_listener.accept().await else {
                break;
            };
            let _ = stream.set_nodelay(true);
            let backend_requests_conn = Arc::clone(&backend_requests_srv);
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let backend_requests_req = Arc::clone(&backend_requests_conn);
                    async move {
                        backend_requests_req.fetch_add(1, Ordering::SeqCst);
                        let mut req_body = req.into_body();
                        let (tx, rx) =
                            tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(8);
                        tokio::spawn(async move {
                            while let Some(frame) = req_body.frame().await {
                                match frame {
                                    Ok(frame) => {
                                        if let Some(data) = frame.data_ref()
                                            && !data.is_empty()
                                            && tx.send(Ok(Frame::data(data.clone()))).await.is_err()
                                        {
                                            return;
                                        }
                                    }
                                    Err(_) => return,
                                }
                            }
                            let mut trailers = hyper::HeaderMap::new();
                            trailers.insert(
                                hyper::header::HeaderName::from_static("grpc-status"),
                                hyper::header::HeaderValue::from_static("0"),
                            );
                            let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                        });
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(StreamBody::new(ReceiverStream::new(rx)))
                                .unwrap(),
                        )
                    }
                });
                let _ = Http2ServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let mut proxy = create_grpc_proxy("grpc-ai-guard", "/grpc-guard", backend_addr.port());
    attach_test_plugin(&mut proxy, "ai-guard-grpc");
    let plugin = test_plugin_config(
        "ai-guard-grpc",
        "ai_request_guard",
        "grpc-ai-guard",
        serde_json::json!({
            "blocked_models": ["evil"]
        }),
    );
    let state = create_test_proxy_state_with_plugins(vec![proxy], vec![plugin]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    // 1. True bidirectional streaming: send the 123-byte `gs://` protobuf frame
    // (`00 00 00 00 7B 0A 75 "gs://..."`) WITHOUT closing the client upload and
    // verify the backend echoes frame 1 before the client sends frame 2 / EOF.
    {
        let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
        let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let (body_tx, body_rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{gateway_addr}/grpc-guard/pkg.Svc/Bidi"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(StreamBody::new(ReceiverStream::new(body_rx)))
            .unwrap();
        let resp_fut = sender.send_request(req);
        let frame1 = Bytes::from(native_frame(
            0x00,
            &protobuf_uri_payload("gs://bucket/path", 123),
        ));
        assert_eq!(frame1[4], b'{');
        body_tx.send(Ok(Frame::data(frame1.clone()))).await.unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .expect("bidi response headers must arrive before client closes upload")
            .expect("bidi response");
        assert_eq!(resp.status(), 200);
        let mut resp_body = resp.into_body();
        let mut echoed1 = Vec::new();
        while echoed1.len() < frame1.len() {
            let next = tokio::time::timeout(Duration::from_secs(5), resp_body.frame())
                .await
                .expect("first echoed frame must arrive before client closes upload")
                .expect("response stream open")
                .expect("valid response frame");
            if let Some(data) = next.data_ref() {
                echoed1.extend_from_slice(data);
            }
        }
        assert_eq!(echoed1, frame1.as_ref());

        // Now send a second valid protobuf frame (91-byte `[`-length comma
        // payload) and close the upload; expect clean `grpc-status: 0`.
        let frame2 = Bytes::from(native_frame(
            0x00,
            &protobuf_uri_payload("alpha,beta,gamma", 91),
        ));
        assert_eq!(frame2[4], b'[');
        body_tx.send(Ok(Frame::data(frame2.clone()))).await.unwrap();
        drop(body_tx);

        let mut echoed2 = Vec::new();
        let mut grpc_status: Option<String> = None;
        while let Some(frame) = tokio::time::timeout(Duration::from_secs(5), resp_body.frame())
            .await
            .expect("second frame / trailers must arrive")
        {
            let frame = frame.expect("valid response frame");
            if let Some(data) = frame.data_ref() {
                echoed2.extend_from_slice(data);
            } else if let Some(trailers) = frame.trailers_ref()
                && let Some(status) = trailers.get("grpc-status").and_then(|v| v.to_str().ok())
            {
                grpc_status = Some(status.to_string());
            }
        }
        assert_eq!(echoed2, frame2.as_ref());
        assert_eq!(grpc_status.as_deref(), Some("0"));
    }

    // 2. Malformed later frame (invalid flag 0x02) and truncated later frame
    // must each end the stream with a gRPC error (INVALID_ARGUMENT) and never
    // hang.
    for (label, bad_frame2) in [
        (
            "invalid flag",
            Bytes::from_static(b"\x02\x00\x00\x00\x01\x08"),
        ),
        (
            "truncated payload",
            Bytes::from_static(b"\x00\x00\x00\x00\x05\x01\x02"),
        ),
    ] {
        let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
        let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let (body_tx, body_rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{gateway_addr}/grpc-guard/pkg.Svc/Bidi"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(StreamBody::new(ReceiverStream::new(body_rx)))
            .unwrap();
        let resp_fut = sender.send_request(req);
        let frame1 = Bytes::from(native_frame(0x00, b"\x08\x01"));
        body_tx.send(Ok(Frame::data(frame1))).await.unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .expect("response headers before bad frame 2")
            .expect("response");
        assert_eq!(resp.status(), 200);
        let mut resp_body = resp.into_body();
        // Wait for frame 1 echo so response headers are definitely committed.
        let _ = tokio::time::timeout(Duration::from_secs(5), resp_body.frame())
            .await
            .expect("frame 1 echo");

        body_tx.send(Ok(Frame::data(bad_frame2))).await.unwrap();
        drop(body_tx);

        let mut terminal_status: Option<String> = None;
        let mut saw_stream_error = false;
        while let Some(frame) = tokio::time::timeout(Duration::from_secs(5), resp_body.frame())
            .await
            .unwrap_or_else(|_| panic!("{label}: stream must terminate and never hang"))
        {
            match frame {
                Ok(frame) => {
                    if let Some(trailers) = frame.trailers_ref()
                        && let Some(status) =
                            trailers.get("grpc-status").and_then(|v| v.to_str().ok())
                    {
                        terminal_status = Some(status.to_string());
                    }
                }
                Err(_) => {
                    saw_stream_error = true;
                    break;
                }
            }
        }
        assert!(
            terminal_status.as_deref() == Some("3") || saw_stream_error,
            "{label}: expected gRPC INVALID_ARGUMENT (3) or stream error, got status={terminal_status:?}"
        );
        assert_ne!(
            terminal_status.as_deref(),
            Some("0"),
            "{label}: malformed later frame must never complete with grpc-status=0"
        );
    }

    // 3. Bare JSON, whitespace-led JSON, BOM-led JSON, and UTF-16LE/BE JSON
    // under `application/grpc` and `application/grpc+proto` are buffered by the
    // prefix check and refused before reaching the backend.
    let backend_count_before = backend_requests.load(Ordering::SeqCst);
    let utf16le_json: Vec<u8> =
        r#"{"model":"evil"}"#.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let utf16be_json: Vec<u8> =
        r#"{"model":"evil"}"#.encode_utf16().flat_map(u16::to_be_bytes).collect();
    for content_type in ["application/grpc", "application/grpc+proto"] {
        for (label, payload) in [
            ("bare JSON", br#"{"model":"evil","messages":[]}"#.as_slice()),
            (
                "whitespace JSON",
                br#"  {"model":"evil","messages":[]}"#.as_slice(),
            ),
            (
                "BOM JSON",
                b"\xEF\xBB\xBF{\"model\":\"evil\",\"messages\":[]}".as_slice(),
            ),
            ("UTF-16LE JSON", utf16le_json.as_slice()),
            ("UTF-16BE JSON", utf16be_json.as_slice()),
        ] {
            let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
            let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("http://{gateway_addr}/grpc-guard/pkg.Svc/Unary"))
                .header("content-type", content_type)
                .header("te", "trailers")
                .body(Full::new(Bytes::copy_from_slice(payload)))
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            assert_eq!(resp.status(), 200, "{content_type} / {label}");
            let header_status = resp
                .headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let collected = resp.into_body().collect().await.unwrap();
            let trailer_status = collected
                .trailers()
                .and_then(|t| t.get("grpc-status"))
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let grpc_status = header_status.or(trailer_status);
            assert_eq!(
                grpc_status.as_deref(),
                Some("3"),
                "{content_type} / {label}: expected gRPC INVALID_ARGUMENT (3)"
            );
        }
    }
    assert_eq!(
        backend_requests.load(Ordering::SeqCst),
        backend_count_before,
        "unframed JSON under native gRPC labels must be refused before reaching the backend"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_and_ai_request_guard_allow_benign_and_refuse_json_in_protobuf_label() {
    use base64::engine::general_purpose::STANDARD as BASE64;
    use http_body::Frame;
    use http_body_util::StreamBody;
    use std::convert::Infallible;

    let backend_requests = Arc::new(AtomicUsize::new(0));
    let backend_requests_srv = Arc::clone(&backend_requests);
    let backend_listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let _backend_handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = backend_listener.accept().await else {
                break;
            };
            let _ = stream.set_nodelay(true);
            let backend_requests_conn = Arc::clone(&backend_requests_srv);
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let backend_requests_req = Arc::clone(&backend_requests_conn);
                    async move {
                        backend_requests_req.fetch_add(1, Ordering::SeqCst);
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map(|collected| collected.to_bytes())
                            .unwrap_or_default();
                        let mut trailers = hyper::HeaderMap::new();
                        trailers.insert(
                            hyper::header::HeaderName::from_static("grpc-status"),
                            hyper::header::HeaderValue::from_static("0"),
                        );
                        let frames: Vec<Result<Frame<Bytes>, Infallible>> =
                            vec![Ok(Frame::data(body)), Ok(Frame::trailers(trailers))];
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(StreamBody::new(tokio_stream::iter(frames)))
                                .unwrap(),
                        )
                    }
                });
                let _ = Http2ServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let mut proxy = create_grpc_proxy("grpc-web-ai-guard", "/grpc-web-guard", backend_addr.port());
    proxy.plugins = vec![
        ferrum_edge::config::types::PluginAssociation {
            plugin_config_id: "grpc-web-plugin".to_string(),
        },
        ferrum_edge::config::types::PluginAssociation {
            plugin_config_id: "ai-guard-plugin".to_string(),
        },
    ];
    let plugins = vec![
        test_plugin_config(
            "grpc-web-plugin",
            "grpc_web",
            "grpc-web-ai-guard",
            serde_json::json!({}),
        ),
        test_plugin_config(
            "ai-guard-plugin",
            "ai_request_guard",
            "grpc-web-ai-guard",
            serde_json::json!({
                "blocked_models": ["evil"]
            }),
        ),
    ];
    let state = create_test_proxy_state_with_plugins(vec![proxy], plugins);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    let benign_native = b"\x00\x00\x00\x00\x05hello".to_vec();
    let mut framed_json_native = vec![0x00, 0x00, 0x00, 0x00, b'{'];
    framed_json_native.extend_from_slice(br#""model":"evil","pad":""#);
    while framed_json_native.len() < 5 + 123 - 2 {
        framed_json_native.push(b'a');
    }
    framed_json_native.extend_from_slice(br#""}"#);
    assert_eq!(framed_json_native.len(), 5 + 123);

    fn decode_grpc_web_body(body: &[u8], text_mode: bool) -> Vec<u8> {
        use base64::engine::general_purpose::STANDARD as BASE64;
        if !text_mode {
            return body.to_vec();
        }
        // Streaming gRPC-Web text responses may concatenate independently
        // padded base64 segments (DATA segment + terminal trailer segment).
        let mut out = Vec::new();
        let mut start = 0usize;
        while start < body.len() {
            let end = match body[start..].iter().position(|&b| b == b'=') {
                Some(eq_offset) => {
                    let mut end = start + eq_offset;
                    while end < body.len() && body[end] == b'=' {
                        end += 1;
                    }
                    end
                }
                None => body.len(),
            };
            let decoded = BASE64
                .decode(&body[start..end])
                .unwrap_or_else(|e| panic!("gRPC-Web text segment base64 decode failed: {e}"));
            out.extend_from_slice(&decoded);
            start = end;
        }
        out
    }

    for version in [TestHttpVersion::H1, TestHttpVersion::H2] {
        for (content_type, text_mode) in [
            ("application/grpc-web-text", true),
            ("application/grpc-web-text+proto", true),
            ("application/grpc-web", false),
            ("application/grpc-web+proto", false),
        ] {
            // Benign gRPC-Web request (text mode starts with base64 `A`, 0x41)
            // must pass through grpc_web + ai_request_guard to the backend.
            let benign_wire = if text_mode {
                Bytes::from(BASE64.encode(&benign_native))
            } else {
                Bytes::from(benign_native.clone())
            };
            let (status, headers, body) = send_http_request_with_body_and_accept(
                gateway_addr,
                version,
                Method::POST,
                "/grpc-web-guard/pkg.Svc/Echo",
                content_type,
                None,
                benign_wire,
            )
            .await
            .unwrap_or_else(|e| panic!("{version:?} {content_type} benign failed: {e}"));
            assert_eq!(status, 200, "{version:?} {content_type} benign");
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some(content_type),
                "{version:?} {content_type} benign"
            );
            let decoded = decode_grpc_web_body(&body, text_mode);
            assert!(
                decoded.starts_with(&benign_native),
                "{version:?} {content_type}: expected echoed benign frame, got {decoded:?}"
            );
            assert!(
                decoded
                    .windows(b"grpc-status: 0".len())
                    .any(|w| w == b"grpc-status: 0"),
                "{version:?} {content_type}: missing grpc-status: 0 in decoded response {decoded:?}"
            );

            // JSON-in-protobuf-label payloads (both validly framed strict JSON
            // and bare JSON) must be refused before reaching the backend.
            let backend_before = backend_requests.load(Ordering::SeqCst);
            for (label, raw_native) in [
                ("framed strict JSON", framed_json_native.as_slice()),
                ("bare JSON", br#"{"model":"evil","messages":[]}"#.as_slice()),
            ] {
                let wire = if text_mode {
                    Bytes::from(BASE64.encode(raw_native))
                } else {
                    Bytes::copy_from_slice(raw_native)
                };
                let (status, headers, body) = send_http_request_with_body_and_accept(
                    gateway_addr,
                    version,
                    Method::POST,
                    "/grpc-web-guard/pkg.Svc/Echo",
                    content_type,
                    None,
                    wire,
                )
                .await
                .unwrap_or_else(|e| panic!("{version:?} {content_type} {label} failed: {e}"));
                assert_eq!(status, 200, "{version:?} {content_type} {label}");
                assert_eq!(
                    headers.get("content-type").map(String::as_str),
                    Some(content_type),
                    "{version:?} {content_type} {label}"
                );
                let decoded = decode_grpc_web_body(&body, text_mode);
                assert!(
                    decoded
                        .windows(b"grpc-status: 3".len())
                        .any(|w| w == b"grpc-status: 3"),
                    "{version:?} {content_type} {label}: missing grpc-status: 3 in decoded response {decoded:?}"
                );
            }
            assert_eq!(
                backend_requests.load(Ordering::SeqCst),
                backend_before,
                "{version:?} {content_type}: refused JSON-in-protobuf-label requests must not reach backend"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn ai_request_guard_server_first_bidi_grpc_proceeds_after_grace_and_refuses_unframed_body() {
    use std::convert::Infallible;

    use http_body::Frame;
    use http_body_util::StreamBody;
    use hyper::client::conn::http2;
    use tokio_stream::wrappers::ReceiverStream;

    fn native_frame(flag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(flag);
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    let server_greeting = Bytes::from(native_frame(0x00, b"server-hello"));
    let server_greeting_srv = server_greeting.clone();
    let backend_received_bytes = Arc::new(AtomicUsize::new(0));
    let backend_received_bytes_srv = Arc::clone(&backend_received_bytes);

    // Server-first bidi backend: emits response HEADERS and `server_greeting`
    // immediately without waiting for any client DATA, then echoes client DATA.
    let backend_listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let _backend_handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = backend_listener.accept().await else {
                break;
            };
            let _ = stream.set_nodelay(true);
            let greeting_conn = server_greeting_srv.clone();
            let received_conn = Arc::clone(&backend_received_bytes_srv);
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let greeting_req = greeting_conn.clone();
                    let received_req = Arc::clone(&received_conn);
                    async move {
                        let mut req_body = req.into_body();
                        let (tx, rx) =
                            tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(8);
                        tokio::spawn(async move {
                            if tx.send(Ok(Frame::data(greeting_req))).await.is_err() {
                                return;
                            }
                            while let Some(frame) = req_body.frame().await {
                                match frame {
                                    Ok(frame) => {
                                        if let Some(data) = frame.data_ref()
                                            && !data.is_empty()
                                        {
                                            received_req.fetch_add(data.len(), Ordering::SeqCst);
                                            if tx.send(Ok(Frame::data(data.clone()))).await.is_err()
                                            {
                                                return;
                                            }
                                        }
                                    }
                                    Err(_) => return,
                                }
                            }
                            let mut trailers = hyper::HeaderMap::new();
                            trailers.insert(
                                hyper::header::HeaderName::from_static("grpc-status"),
                                hyper::header::HeaderValue::from_static("0"),
                            );
                            let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                        });
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(StreamBody::new(ReceiverStream::new(rx)))
                                .unwrap(),
                        )
                    }
                });
                let _ = Http2ServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let mut proxy = create_grpc_proxy("grpc-server-first", "/server-first", backend_addr.port());
    attach_test_plugin(&mut proxy, "ai-guard-server-first");
    let plugin = test_plugin_config(
        "ai-guard-server-first",
        "ai_request_guard",
        "grpc-server-first",
        serde_json::json!({
            "blocked_models": ["evil"]
        }),
    );
    let state = create_test_proxy_state_with_plugins(vec![proxy], vec![plugin]);
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    // 1. Genuine server-first bidi RPC: client sends no bytes until it receives
    // the server greeting (released after the 200 ms first-byte grace), then
    // sends a valid protobuf frame and completes with grpc-status: 0.
    {
        let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
        let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let (body_tx, body_rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{gateway_addr}/server-first/pkg.Svc/Bidi"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(StreamBody::new(ReceiverStream::new(body_rx)))
            .unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(3), sender.send_request(req))
            .await
            .expect("server-first bidi response headers must arrive after first-byte grace")
            .expect("bidi response");
        assert_eq!(resp.status(), 200);
        let mut resp_body = resp.into_body();

        let mut received_greeting = Vec::new();
        while received_greeting.len() < server_greeting.len() {
            let frame = tokio::time::timeout(Duration::from_secs(3), resp_body.frame())
                .await
                .expect("server greeting must arrive before client sends any bytes")
                .expect("response stream open")
                .expect("valid greeting frame");
            if let Some(data) = frame.data_ref() {
                received_greeting.extend_from_slice(data);
            }
        }
        assert_eq!(received_greeting, server_greeting.as_ref());

        let client_frame = Bytes::from(native_frame(0x00, b"client-reply"));
        body_tx
            .send(Ok(Frame::data(client_frame.clone())))
            .await
            .unwrap();
        drop(body_tx);

        let mut echoed = Vec::new();
        let mut grpc_status: Option<String> = None;
        while let Some(frame) = tokio::time::timeout(Duration::from_secs(3), resp_body.frame())
            .await
            .expect("echo and trailers must arrive")
        {
            let frame = frame.expect("valid response frame");
            if let Some(data) = frame.data_ref() {
                echoed.extend_from_slice(data);
            } else if let Some(trailers) = frame.trailers_ref()
                && let Some(status) = trailers.get("grpc-status").and_then(|v| v.to_str().ok())
            {
                grpc_status = Some(status.to_string());
            }
        }
        assert_eq!(echoed, client_frame.as_ref());
        assert_eq!(grpc_status.as_deref(), Some("0"));
    }

    // 2. Non-framed body sent after the grace must be refused with
    // INVALID_ARGUMENT before a single byte is forwarded to the backend.
    {
        let received_before = backend_received_bytes.load(Ordering::SeqCst);
        let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
        let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let (body_tx, body_rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{gateway_addr}/server-first/pkg.Svc/Bidi"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(StreamBody::new(ReceiverStream::new(body_rx)))
            .unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(3), sender.send_request(req))
            .await
            .expect("server-first headers")
            .expect("response");
        assert_eq!(resp.status(), 200);
        let mut resp_body = resp.into_body();
        let _ = tokio::time::timeout(Duration::from_secs(3), resp_body.frame())
            .await
            .expect("server greeting");

        // Send a 1-byte non-framed opener `{` followed by the rest of the JSON
        // body; the validator must reject on byte 0 before forwarding anything.
        body_tx
            .send(Ok(Frame::data(Bytes::from_static(b"{"))))
            .await
            .unwrap();
        let _ = body_tx
            .send(Ok(Frame::data(Bytes::from_static(br#""model":"evil"}"#))))
            .await;
        drop(body_tx);

        let mut terminal_status: Option<String> = None;
        let mut saw_stream_error = false;
        while let Some(frame) = tokio::time::timeout(Duration::from_secs(3), resp_body.frame())
            .await
            .expect("stream must terminate with INVALID_ARGUMENT")
        {
            match frame {
                Ok(frame) => {
                    if let Some(trailers) = frame.trailers_ref()
                        && let Some(status) =
                            trailers.get("grpc-status").and_then(|v| v.to_str().ok())
                    {
                        terminal_status = Some(status.to_string());
                    }
                }
                Err(_) => {
                    saw_stream_error = true;
                    break;
                }
            }
        }
        assert!(
            terminal_status.as_deref() == Some("3") || saw_stream_error,
            "expected gRPC INVALID_ARGUMENT (3) or stream error, got status={terminal_status:?}"
        );
        assert_ne!(terminal_status.as_deref(), Some("0"));
        assert_eq!(
            backend_received_bytes.load(Ordering::SeqCst),
            received_before,
            "non-framed bytes sent after first-byte grace must never reach backend"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn ai_request_guard_preserves_empty_peek_request_trailers_and_retry_prefix_body() {
    use std::convert::Infallible;

    use http_body::Frame;
    use http_body_util::StreamBody;
    use hyper::client::conn::http2;

    let (backend_addr, _backend_handle) = start_grpc_backend_echoing_request_trailers().await;

    // Route 1: streaming gRPC + ai_request_guard (exercises Empty peek with
    // request trailers on the streaming path).
    let mut streaming_proxy = create_grpc_proxy(
        "grpc-trailers-stream",
        "/grpc-trailers",
        backend_addr.port(),
    );
    attach_test_plugin(&mut streaming_proxy, "ai-guard-trailers");
    let streaming_guard = test_plugin_config(
        "ai-guard-trailers",
        "ai_request_guard",
        "grpc-trailers-stream",
        serde_json::json!({
            "blocked_models": ["evil"]
        }),
    );

    // Route 2: retry-enabled gRPC + ai_request_guard (exercises the H2
    // mixed/retry path's charged `prepend_native_grpc_prefix_to_grpc_bytes`).
    let mut retry_proxy =
        create_grpc_proxy("grpc-retry-prefix", "/grpc-retry", backend_addr.port());
    retry_proxy.retry = Some(RetryConfig {
        max_retries: 1,
        retryable_status_codes: vec![502, 503],
        retryable_methods: vec!["POST".to_string()],
        backoff: BackoffStrategy::default(),
        retry_on_connect_failure: true,
    });
    attach_test_plugin(&mut retry_proxy, "ai-guard-retry");
    let retry_guard = test_plugin_config(
        "ai-guard-retry",
        "ai_request_guard",
        "grpc-retry-prefix",
        serde_json::json!({
            "blocked_models": ["evil"]
        }),
    );

    let state = create_test_proxy_state_with_plugins(
        vec![streaming_proxy, retry_proxy],
        vec![streaming_guard, retry_guard],
    );
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    // 1. Empty DATA + request trailers seen during the peek must be forwarded
    // (and reserved gateway headers stripped) rather than dropped on Empty EOF.
    {
        let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
        let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut req_trailers = hyper::HeaderMap::new();
        req_trailers.insert(
            hyper::header::HeaderName::from_static("x-client-trailer"),
            hyper::header::HeaderValue::from_static("keep-me"),
        );
        req_trailers.insert(
            hyper::header::HeaderName::from_static("x-consumer-id"),
            hyper::header::HeaderValue::from_static("spoofed"),
        );
        let frames: Vec<Result<Frame<Bytes>, Infallible>> = vec![Ok(Frame::trailers(req_trailers))];
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{gateway_addr}/grpc-trailers/pkg.Svc/EmptyWithTrailers"
            ))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(StreamBody::new(tokio_stream::iter(frames)))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), 200);
        let collected = resp.into_body().collect().await.unwrap();
        let grpc_status = collected
            .trailers()
            .and_then(|t| t.get("grpc-status"))
            .and_then(|v| v.to_str().ok());
        assert_eq!(grpc_status, Some("0"));
        let bytes = collected.to_bytes();
        let payload = std::str::from_utf8(&bytes[5..]).unwrap();
        assert_eq!(payload, "body=0;trailers=[x-client-trailer=keep-me]");
    }

    // 2. Mixed/retry path combining a peeked prefix frame with a subsequent
    // frame through the charged request-buffer publication seam.
    {
        let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
        let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let frame1 = Bytes::from_static(b"\x00\x00\x00\x00\x05first");
        let frame2 = Bytes::from_static(b"\x00\x00\x00\x00\x06second");
        let expected_len = frame1.len() + frame2.len();
        let frames: Vec<Result<Frame<Bytes>, Infallible>> =
            vec![Ok(Frame::data(frame1)), Ok(Frame::data(frame2))];
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{gateway_addr}/grpc-retry/pkg.Svc/Unary"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(StreamBody::new(tokio_stream::iter(frames)))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), 200);
        let collected = resp.into_body().collect().await.unwrap();
        let grpc_status = collected
            .trailers()
            .and_then(|t| t.get("grpc-status"))
            .and_then(|v| v.to_str().ok());
        assert_eq!(grpc_status, Some("0"));
        let bytes = collected.to_bytes();
        let payload = std::str::from_utf8(&bytes[5..]).unwrap();
        assert_eq!(payload, format!("body={expected_len};trailers=[]"));
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn ai_request_guard_unix_h2c_fallthrough_validates_post_grace_framing_bidi_and_empty_trailers()
 {
    use std::convert::Infallible;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use ferrum_edge::proxy::unix_backend::{MESH_UNIX_SOCKET_H2C_TAG, MESH_UNIX_SOCKET_TAG};
    use http_body::Frame;
    use http_body_util::StreamBody;
    use hyper::client::conn::http2;
    use tokio::net::UnixListener;
    use tokio_stream::wrappers::ReceiverStream;

    fn native_frame(flag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(flag);
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    let temp_dir = tempfile::TempDir::new().expect("temp dir");
    std::fs::set_permissions(temp_dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700 temp dir");
    let root = temp_dir
        .path()
        .canonicalize()
        .expect("canonicalize temp dir");
    let uid = std::fs::metadata(&root).expect("stat temp dir").uid();
    let sock_path = root.join("grpc-guard-h2c.sock");
    let unix_listener = UnixListener::bind(&sock_path).expect("bind unix socket");
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod 0600 unix socket");

    let server_greeting = Bytes::from(native_frame(0x00, b"unix-server-hello"));
    let server_greeting_srv = server_greeting.clone();
    let backend_received_bytes = Arc::new(AtomicUsize::new(0));
    let backend_received_bytes_srv = Arc::clone(&backend_received_bytes);

    let _backend_handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = unix_listener.accept().await else {
                break;
            };
            let greeting_conn = server_greeting_srv.clone();
            let received_conn = Arc::clone(&backend_received_bytes_srv);
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let greeting_req = greeting_conn.clone();
                    let received_req = Arc::clone(&received_conn);
                    async move {
                        let path = req.uri().path().to_string();
                        if path.ends_with("/Bidi") {
                            // Server-first bidi: send headers + greeting immediately
                            // before any client DATA arrives, then echo client DATA.
                            let mut req_body = req.into_body();
                            let (tx, rx) =
                                tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(8);
                            tokio::spawn(async move {
                                if tx.send(Ok(Frame::data(greeting_req))).await.is_err() {
                                    return;
                                }
                                while let Some(frame) = req_body.frame().await {
                                    match frame {
                                        Ok(frame) => {
                                            if let Some(data) = frame.data_ref()
                                                && !data.is_empty()
                                            {
                                                received_req
                                                    .fetch_add(data.len(), Ordering::SeqCst);
                                                if tx
                                                    .send(Ok(Frame::data(data.clone())))
                                                    .await
                                                    .is_err()
                                                {
                                                    return;
                                                }
                                            }
                                        }
                                        Err(_) => return,
                                    }
                                }
                                let mut trailers = hyper::HeaderMap::new();
                                trailers.insert(
                                    hyper::header::HeaderName::from_static("grpc-status"),
                                    hyper::header::HeaderValue::from_static("0"),
                                );
                                let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                            });
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(200)
                                    .header("content-type", "application/grpc")
                                    .body(StreamBody::new(ReceiverStream::new(rx)))
                                    .unwrap(),
                            )
                        } else {
                            // Unary / EmptyWithTrailers: read client body and trailers
                            // before responding so pre-header upload resets are observable.
                            let mut req_body = req.into_body();
                            let mut body_len = 0usize;
                            let mut echoed_trailers: Vec<String> = Vec::new();
                            while let Some(frame) = req_body.frame().await {
                                match frame {
                                    Ok(frame) => {
                                        if let Some(data) = frame.data_ref()
                                            && !data.is_empty()
                                        {
                                            body_len += data.len();
                                            received_req.fetch_add(data.len(), Ordering::SeqCst);
                                        } else if let Some(trailers) = frame.trailers_ref() {
                                            for (name, value) in trailers.iter() {
                                                echoed_trailers.push(format!(
                                                    "{}={}",
                                                    name.as_str(),
                                                    String::from_utf8_lossy(value.as_bytes())
                                                ));
                                            }
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            echoed_trailers.sort();
                            let payload =
                                format!("body={body_len};trailers=[{}]", echoed_trailers.join(","));
                            let message = Bytes::from(native_frame(0x00, payload.as_bytes()));
                            let (tx, rx) =
                                tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
                            tokio::spawn(async move {
                                let _ = tx.send(Ok(Frame::data(message))).await;
                                let mut trailers = hyper::HeaderMap::new();
                                trailers.insert(
                                    hyper::header::HeaderName::from_static("grpc-status"),
                                    hyper::header::HeaderValue::from_static("0"),
                                );
                                let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                            });
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(200)
                                    .header("content-type", "application/grpc")
                                    .body(StreamBody::new(ReceiverStream::new(rx)))
                                    .unwrap(),
                            )
                        }
                    }
                });
                let _ = Http2ServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let placeholder_port = 50051;
    let upstream: Upstream = serde_json::from_value(serde_json::json!({
        "id": "unix-h2c-grpc-upstream",
        "namespace": ferrum_edge::config::types::default_namespace(),
        "targets": [{
            "host": "127.0.0.1",
            "port": placeholder_port,
            "weight": 100,
            "tags": {
                MESH_UNIX_SOCKET_TAG: sock_path.to_str().unwrap(),
                MESH_UNIX_SOCKET_H2C_TAG: "true"
            }
        }]
    }))
    .expect("valid unix-h2c upstream");

    let mut proxy = create_grpc_proxy("unix-h2c-grpc-guard", "/unix-grpc", placeholder_port);
    proxy.upstream_id = Some("unix-h2c-grpc-upstream".to_string());
    attach_test_plugin(&mut proxy, "ai-guard-unix-h2c");
    let plugin = test_plugin_config(
        "ai-guard-unix-h2c",
        "ai_request_guard",
        "unix-h2c-grpc-guard",
        serde_json::json!({
            "blocked_models": ["evil"]
        }),
    );

    let mut env_config = create_test_env_config();
    env_config.mesh_unix_socket_allowed_roots = vec![root.to_str().unwrap().to_string()];
    env_config.mesh_unix_socket_allowed_uids = vec![uid];

    let dns_cache = DnsCache::new(DnsConfig::default());
    let mut config = GatewayConfig {
        version: "1".to_string(),
        proxies: vec![proxy],
        plugin_configs: vec![plugin],
        upstreams: vec![upstream],
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        ..Default::default()
    };
    config.resolve_dispatch_kind();
    let (state, _hc) = ProxyState::new(config, dns_cache, env_config, None, None).unwrap();
    let (gateway_addr, _gateway_handle) = start_test_gateway(state).await;

    // 1. Wait past the 200 ms first-byte grace on a unary endpoint, then send a
    // bare JSON body under application/grpc: must be refused with
    // INVALID_ARGUMENT (3) and the Unix-socket h2c backend must receive 0 body bytes.
    {
        let received_before = backend_received_bytes.load(Ordering::SeqCst);
        let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
        let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let (body_tx, body_rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{gateway_addr}/unix-grpc/pkg.Svc/Unary"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(StreamBody::new(ReceiverStream::new(body_rx)))
            .unwrap();
        let send_fut = sender.send_request(req);
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            let _ = body_tx
                .send(Ok(Frame::data(Bytes::from_static(
                    br#"{"model":"evil","messages":[]}"#,
                ))))
                .await;
            drop(body_tx);
        });
        let resp = tokio::time::timeout(Duration::from_secs(3), send_fut)
            .await
            .expect("unary response after post-grace refusal")
            .expect("valid HTTP/2 response");
        let _ = writer.await;
        assert_eq!(resp.status(), 200);
        let header_status = resp
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let collected = resp.into_body().collect().await.unwrap();
        let trailer_status = collected
            .trailers()
            .and_then(|t| t.get("grpc-status"))
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let grpc_status = header_status.or(trailer_status);
        assert_eq!(
            grpc_status.as_deref(),
            Some("3"),
            "post-grace bare JSON on Unix-socket h2c must be refused with INVALID_ARGUMENT"
        );
        assert_eq!(
            backend_received_bytes.load(Ordering::SeqCst),
            received_before,
            "non-framed bytes sent after first-byte grace must never reach Unix-socket h2c backend"
        );
    }

    // 2. Genuine server-first bidi RPC over the same Unix-socket h2c route:
    // client waits for the server greeting (released after the 200 ms grace),
    // then sends a valid gRPC frame and finishes with grpc-status: 0.
    {
        let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
        let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let (body_tx, body_rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{gateway_addr}/unix-grpc/pkg.Svc/Bidi"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(StreamBody::new(ReceiverStream::new(body_rx)))
            .unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(3), sender.send_request(req))
            .await
            .expect("server-first bidi response headers over Unix-socket h2c")
            .expect("bidi response");
        assert_eq!(resp.status(), 200);
        let mut resp_body = resp.into_body();

        let mut received_greeting = Vec::new();
        while received_greeting.len() < server_greeting.len() {
            let frame = tokio::time::timeout(Duration::from_secs(3), resp_body.frame())
                .await
                .expect("server greeting must arrive before client sends any bytes")
                .expect("response stream open")
                .expect("valid greeting frame");
            if let Some(data) = frame.data_ref() {
                received_greeting.extend_from_slice(data);
            }
        }
        assert_eq!(received_greeting, server_greeting.as_ref());

        let client_frame = Bytes::from(native_frame(0x00, b"unix-client-reply"));
        body_tx
            .send(Ok(Frame::data(client_frame.clone())))
            .await
            .unwrap();
        drop(body_tx);

        let mut echoed = Vec::new();
        let mut grpc_status: Option<String> = None;
        while let Some(frame) = tokio::time::timeout(Duration::from_secs(3), resp_body.frame())
            .await
            .expect("echo and trailers must arrive")
        {
            let frame = frame.expect("valid response frame");
            if let Some(data) = frame.data_ref() {
                echoed.extend_from_slice(data);
            } else if let Some(trailers) = frame.trailers_ref()
                && let Some(status) = trailers.get("grpc-status").and_then(|v| v.to_str().ok())
            {
                grpc_status = Some(status.to_string());
            }
        }
        assert_eq!(echoed, client_frame.as_ref());
        assert_eq!(grpc_status.as_deref(), Some("0"));
    }

    // 3. Post-header non-framed body on server-first bidi over Unix-socket h2c:
    // refused with INVALID_ARGUMENT (or stream error) and 0 body bytes forwarded.
    {
        let received_before = backend_received_bytes.load(Ordering::SeqCst);
        let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
        let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let (body_tx, body_rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{gateway_addr}/unix-grpc/pkg.Svc/Bidi"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(StreamBody::new(ReceiverStream::new(body_rx)))
            .unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(3), sender.send_request(req))
            .await
            .expect("server-first bidi headers")
            .expect("response");
        assert_eq!(resp.status(), 200);
        let mut resp_body = resp.into_body();
        let _ = tokio::time::timeout(Duration::from_secs(3), resp_body.frame())
            .await
            .expect("server greeting");

        body_tx
            .send(Ok(Frame::data(Bytes::from_static(
                br#"{"model":"evil","messages":[]}"#,
            ))))
            .await
            .unwrap();
        drop(body_tx);

        let mut terminal_status: Option<String> = None;
        let mut saw_stream_error = false;
        while let Some(frame) = tokio::time::timeout(Duration::from_secs(3), resp_body.frame())
            .await
            .expect("stream must terminate on invalid framing")
        {
            match frame {
                Ok(frame) => {
                    if let Some(trailers) = frame.trailers_ref()
                        && let Some(status) =
                            trailers.get("grpc-status").and_then(|v| v.to_str().ok())
                    {
                        terminal_status = Some(status.to_string());
                    }
                }
                Err(_) => {
                    saw_stream_error = true;
                    break;
                }
            }
        }
        assert!(
            terminal_status.as_deref() == Some("3") || saw_stream_error,
            "expected gRPC INVALID_ARGUMENT (3) or stream error, got status={terminal_status:?}"
        );
        assert_ne!(terminal_status.as_deref(), Some("0"));
        assert_eq!(
            backend_received_bytes.load(Ordering::SeqCst),
            received_before,
            "post-header non-framed bytes must never reach Unix-socket h2c backend"
        );
    }

    // 4. Empty request body with request trailers on the Unix-socket h2c
    // fall-through path must stream and forward sanitized trailers instead of
    // being refused by buffered mesh intake.
    {
        let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
        let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut req_trailers = hyper::HeaderMap::new();
        req_trailers.insert(
            hyper::header::HeaderName::from_static("x-client-trailer"),
            hyper::header::HeaderValue::from_static("keep-me"),
        );
        req_trailers.insert(
            hyper::header::HeaderName::from_static("x-consumer-id"),
            hyper::header::HeaderValue::from_static("spoofed"),
        );
        let frames: Vec<Result<Frame<Bytes>, Infallible>> = vec![Ok(Frame::trailers(req_trailers))];
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{gateway_addr}/unix-grpc/pkg.Svc/EmptyWithTrailers"
            ))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(StreamBody::new(tokio_stream::iter(frames)))
            .unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(3), sender.send_request(req))
            .await
            .expect("empty-with-trailers response over Unix-socket h2c")
            .expect("response");
        assert_eq!(resp.status(), 200);
        let collected = resp.into_body().collect().await.unwrap();
        let grpc_status = collected
            .trailers()
            .and_then(|t| t.get("grpc-status"))
            .and_then(|v| v.to_str().ok());
        assert_eq!(grpc_status, Some("0"));
        let bytes = collected.to_bytes();
        let payload = std::str::from_utf8(&bytes[5..]).unwrap();
        assert_eq!(payload, "body=0;trailers=[x-client-trailer=keep-me]");
    }
}
