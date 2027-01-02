//! Admin API Cached Config Fallback Tests
//!
//! Tests that the admin API serves config from the in-memory cache when
//! the database is unavailable (resilience during data source outages).

use crate::scaffolding::port_registry::TestSocket;

use arc_swap::ArcSwap;
use ferrum_edge::admin::{
    AdminState,
    jwt_auth::{JwtConfig, JwtManager},
    serve_admin_on_listener,
};
use ferrum_edge::config::types::{
    AuthMode, BackendScheme, Consumer, DispatchKind, GatewayConfig, PluginConfig, PluginScope,
    Proxy, Upstream, UpstreamTarget,
};
use jsonwebtoken::{EncodingKey, Header, encode};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::scaffolding::ports;
use ferrum_edge::time_compat::UtcTimestamp;

/// Test configuration
#[derive(Clone)]
struct TestConfig {
    jwt_secret: String,
    jwt_issuer: String,
    max_ttl: u64,
}

impl Default for TestConfig {
    fn default() -> Self {
        Self {
            jwt_secret: "test-secret-key-for-admin-api".to_string(),
            jwt_issuer: "test-ferrum-edge".to_string(),
            max_ttl: 3600,
        }
    }
}

fn create_test_jwt_manager(config: &TestConfig) -> JwtManager {
    let jwt_config = JwtConfig {
        secret: config.jwt_secret.clone(),
        issuer: config.jwt_issuer.clone(),
        audience: None,
        max_ttl_seconds: config.max_ttl,
        algorithm: jsonwebtoken::Algorithm::HS256,
    };
    JwtManager::new(jwt_config)
}

fn generate_test_token(config: &TestConfig) -> String {
    let now = UtcTimestamp::now();
    let claims = json!({
        "iss": config.jwt_issuer,
        "sub": "test-user",
        "role": "admin",
        "iat": now.unix_timestamp(),
        "nbf": now.unix_timestamp(),
        "exp": (now.checked_add(::time::SignedDuration::seconds(config.max_ttl as i64)).unwrap()).unix_timestamp(),
        "jti": uuid::Uuid::new_v4().to_string()
    });
    let header = Header::new(jsonwebtoken::Algorithm::HS256);
    let key = EncodingKey::from_secret(config.jwt_secret.as_bytes()).unwrap();
    encode(&header, &claims, &key).unwrap()
}

fn generate_expired_test_token(config: &TestConfig) -> String {
    let now = UtcTimestamp::now();
    let claims = json!({
        "iss": config.jwt_issuer,
        "sub": "test-user",
        "role": "admin",
        "iat": (now.checked_sub(::time::SignedDuration::seconds(900)).unwrap()).unix_timestamp(),
        "nbf": (now.checked_sub(::time::SignedDuration::seconds(900)).unwrap()).unix_timestamp(),
        "exp": (now.checked_sub(::time::SignedDuration::seconds(300)).unwrap()).unix_timestamp(),
        "jti": uuid::Uuid::new_v4().to_string()
    });
    let header = Header::new(jsonwebtoken::Algorithm::HS256);
    let key = EncodingKey::from_secret(config.jwt_secret.as_bytes()).unwrap();
    encode(&header, &claims, &key).unwrap()
}

fn create_test_proxy(id: &str, listen_path: &str, host: &str, port: u16) -> Proxy {
    Proxy {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: Some(format!("Test Proxy {}", id)),
        hosts: vec![],
        listen_path: Some(listen_path.to_string()),
        backend_scheme: Some(BackendScheme::Http),
        dispatch_kind: DispatchKind::from(BackendScheme::Http),
        backend_host: host.to_string(),
        backend_port: port,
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

/// Create a sample GatewayConfig with known test data.
fn create_test_gateway_config() -> GatewayConfig {
    GatewayConfig {
        version: "1".to_string(),
        proxies: vec![
            create_test_proxy("proxy-1", "/api/v1", "backend1.example.com", 8080),
            create_test_proxy("proxy-2", "/api/v2", "backend2.example.com", 9090),
        ],
        consumers: vec![Consumer {
            labels: Default::default(),
            id: "consumer-1".to_string(),
            namespace: ferrum_edge::config::types::default_namespace(),
            username: "alice".to_string(),
            custom_id: Some("alice-custom".to_string()),
            credentials: HashMap::new(),
            acl_groups: Vec::new(),
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        }],
        plugin_configs: vec![PluginConfig {
            labels: Default::default(),
            id: "plugin-cfg-1".to_string(),
            namespace: ferrum_edge::config::types::default_namespace(),
            plugin_name: "rate_limiting".to_string(),
            config: json!({"limits": [{"scope": "default", "requests_per_minute": 100}]}),
            scope: PluginScope::Global,
            enabled: true,
            proxy_id: None,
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
    }
}

fn create_test_upstream(id: &str, name: &str) -> Upstream {
    Upstream {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: Some(name.to_string()),
        targets: vec![UpstreamTarget {
            host: "10.0.0.1".to_string(),
            port: 8080,
            service_port_policy_key: None,
            weight: 100,
            tags: HashMap::new(),
            locality: None,
            path: None,
        }],
        algorithm: Default::default(),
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

/// Create a GatewayConfig that includes upstreams for testing upstream cache fallback.
fn create_test_gateway_config_with_upstreams() -> GatewayConfig {
    let mut config = create_test_gateway_config();
    config.upstreams = vec![
        create_test_upstream("upstream-1", "backend-pool-1"),
        create_test_upstream("upstream-2", "backend-pool-2"),
    ];
    config
}

/// Start an admin server with the given state on a random port, returns the base URL.
///
/// Binds once and moves the pre-bound listener directly into the spawned
/// task — no `drop(listener)` + re-bind step that another process could
/// race under parallel test load. Readiness is detected with a TCP probe
/// rather than a fixed sleep so a slow startup also cannot race the first
/// request.
async fn start_test_admin(state: AdminState) -> (String, tokio::sync::watch::Sender<bool>) {
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let listener = tokio::net::TcpListener::bind_test(addr).await.unwrap();
    let actual_addr = listener.local_addr().unwrap();

    let state_clone = state.clone();
    let shutdown_rx_clone = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = serve_admin_on_listener(
            listener,
            state_clone,
            shutdown_rx_clone,
            None,
            ferrum_edge::admin::AdminConnLimiter::unlimited(),
        )
        .await;
    });

    wait_for_admin_ready(actual_addr).await;
    (format!("http://{}", actual_addr), shutdown_tx)
}

/// Poll until the admin listener accepts a TCP connection.
///
/// 200 attempts × 10 ms = 2 s budget, well above any realistic in-process
/// startup time but bounded so a stuck listener fails the test fast.
async fn wait_for_admin_ready(addr: SocketAddr) {
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("admin listener at {} never became ready", addr);
}

/// Helper: GET request to the admin API, returns (status, body, X-Data-Source header).
async fn admin_get(
    base_url: &str,
    path: &str,
    token: &str,
) -> (reqwest::StatusCode, Value, Option<String>) {
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{}{}", base_url, path))
        .header("authorization", format!("Bearer {}", token))
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let data_source = resp
        .headers()
        .get("X-Data-Source")
        .map(|v| v.to_str().unwrap().to_string());
    let body: Value = resp.json().await.unwrap();
    (status, body, data_source)
}

// ---- List endpoints fallback tests ----

#[tokio::test]
async fn test_list_proxies_falls_back_to_cached_config() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: Some(Arc::new(ArcSwap::new(Arc::new(
            create_test_gateway_config(),
        )))),
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, data_source) = admin_get(&base_url, "/proxies", &token).await;

    assert_eq!(status, 200);
    let proxies = body["data"]
        .as_array()
        .expect("Should return envelope data array of proxies");
    assert_eq!(proxies.len(), 2);
    assert_eq!(proxies[0]["id"], "proxy-1");
    assert_eq!(proxies[1]["id"], "proxy-2");
    assert_eq!(
        data_source.as_deref(),
        Some("cached"),
        "Should indicate data is from cache"
    );
}

#[tokio::test]
async fn test_list_consumers_falls_back_to_cached_config() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: Some(Arc::new(ArcSwap::new(Arc::new(
            create_test_gateway_config(),
        )))),
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, data_source) = admin_get(&base_url, "/consumers", &token).await;

    assert_eq!(status, 200);
    let consumers = body["data"]
        .as_array()
        .expect("Should return envelope data array of consumers");
    assert_eq!(consumers.len(), 1);
    assert_eq!(consumers[0]["username"], "alice");
    assert_eq!(data_source.as_deref(), Some("cached"));
}

#[tokio::test]
async fn test_list_plugin_configs_falls_back_to_cached_config() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: Some(Arc::new(ArcSwap::new(Arc::new(
            create_test_gateway_config(),
        )))),
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, data_source) = admin_get(&base_url, "/plugins/config", &token).await;

    assert_eq!(status, 200);
    let plugins = body["data"]
        .as_array()
        .expect("Should return envelope data array of plugin configs");
    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0]["plugin_name"], "rate_limiting");
    assert_eq!(data_source.as_deref(), Some("cached"));
}

// ---- Get-by-ID endpoint fallback tests ----

#[tokio::test]
async fn test_get_proxy_by_id_falls_back_to_cached_config() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: Some(Arc::new(ArcSwap::new(Arc::new(
            create_test_gateway_config(),
        )))),
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, data_source) = admin_get(&base_url, "/proxies/proxy-2", &token).await;

    assert_eq!(status, 200);
    assert_eq!(body["id"], "proxy-2");
    assert_eq!(body["listen_path"], "/api/v2");
    assert_eq!(data_source.as_deref(), Some("cached"));
}

#[tokio::test]
async fn test_get_proxy_not_found_in_cache() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: Some(Arc::new(ArcSwap::new(Arc::new(
            create_test_gateway_config(),
        )))),
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, data_source) = admin_get(&base_url, "/proxies/nonexistent", &token).await;

    // No database: the cache is the source of truth, so the miss stays an
    // ordinary authoritative 404 without the stale marker (issue #6143).
    assert_eq!(status, 404);
    assert_eq!(body, json!({"error": "Proxy not found"}));
    assert_eq!(data_source, None);
}

#[tokio::test]
async fn test_get_consumer_by_id_falls_back_to_cached_config() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: Some(Arc::new(ArcSwap::new(Arc::new(
            create_test_gateway_config(),
        )))),
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, data_source) = admin_get(&base_url, "/consumers/consumer-1", &token).await;

    assert_eq!(status, 200);
    assert_eq!(body["id"], "consumer-1");
    assert_eq!(body["username"], "alice");
    assert_eq!(data_source.as_deref(), Some("cached"));
}

#[tokio::test]
async fn test_get_consumer_not_found_in_cache() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: Some(Arc::new(ArcSwap::new(Arc::new(
            create_test_gateway_config(),
        )))),
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/consumers/nonexistent", &token).await;

    assert_eq!(status, 404);
    assert!(body["error"].as_str().unwrap().contains("not found"));
}

#[tokio::test]
async fn test_get_plugin_config_by_id_falls_back_to_cached_config() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: Some(Arc::new(ArcSwap::new(Arc::new(
            create_test_gateway_config(),
        )))),
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, data_source) =
        admin_get(&base_url, "/plugins/config/plugin-cfg-1", &token).await;

    assert_eq!(status, 200);
    assert_eq!(body["id"], "plugin-cfg-1");
    assert_eq!(body["plugin_name"], "rate_limiting");
    assert_eq!(data_source.as_deref(), Some("cached"));
}

#[tokio::test]
async fn test_get_plugin_config_not_found_in_cache() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: Some(Arc::new(ArcSwap::new(Arc::new(
            create_test_gateway_config(),
        )))),
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/plugins/config/nonexistent", &token).await;

    assert_eq!(status, 404);
    assert!(body["error"].as_str().unwrap().contains("not found"));
}

// ---- No cache and no DB: should return 503 ----

#[tokio::test]
async fn test_list_proxies_no_db_no_cache_returns_503() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/proxies", &token).await;

    assert_eq!(status, 503);
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("No database and no cached config")
    );
}

#[tokio::test]
async fn test_list_consumers_no_db_no_cache_returns_503() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/consumers", &token).await;

    assert_eq!(status, 503);
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("No database and no cached config")
    );
}

#[tokio::test]
async fn test_get_proxy_no_db_no_cache_returns_503() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/proxies/any-id", &token).await;

    assert_eq!(status, 503);
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("No database and no cached config")
    );
}

// ---- Health endpoint shows cached config status ----

#[tokio::test]
async fn test_health_endpoint_shows_cached_config_info() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: Some(Arc::new(ArcSwap::new(Arc::new(
            create_test_gateway_config(),
        )))),
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;

    // Liveness/readiness are unauthenticated, but the detailed cached_config
    // diagnostics require auth — present a valid admin token.
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{}/health", base_url))
        .header(
            "authorization",
            format!("Bearer {}", generate_test_token(&tc)),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "ok");
    assert_eq!(body["cached_config"]["available"], true);
    assert_eq!(body["cached_config"]["proxy_count"], 2);
    assert_eq!(body["cached_config"]["consumer_count"], 1);
    assert!(body["cached_config"]["loaded_at"].is_string());
}

#[tokio::test]
async fn test_health_endpoint_shows_no_cached_config() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{}/health", base_url))
        .header(
            "authorization",
            format!("Bearer {}", generate_test_token(&tc)),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["cached_config"]["available"], false);
}

#[tokio::test]
async fn test_health_endpoint_returns_503_until_startup_is_ready() {
    let tc = TestConfig::default();
    let startup_ready = Arc::new(AtomicBool::new(false));
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: Some(Arc::new(ArcSwap::new(Arc::new(
            create_test_gateway_config(),
        )))),
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: Some(startup_ready.clone()),
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{}/health", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 503);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "starting");
    assert_eq!(body["ready"], false);

    startup_ready.store(true, Ordering::Release);

    let resp = client
        .get(format!("{}/health", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "ok");
    assert_eq!(body["ready"], true);
}

fn stream_readiness_admin_state(
    tc: &TestConfig,
    proxy_state: Option<ferrum_edge::proxy::ProxyState>,
    mode: &str,
) -> AdminState {
    AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state,
        mode: mode.to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: Some(Arc::new(AtomicBool::new(true))),
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "127.0.0.1".to_string(),
        admin_allowed_cidrs: Arc::new(ferrum_edge::proxy::client_ip::TrustedProxies::none()),
        cached_db_health: Arc::new(ArcSwap::from_pointee(None)),
        db_health_refresh: Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    }
}

/// Exercise handle_admin_request_inner through the real HTTP server with a
/// full ProxyState. The held port makes the hard failure deterministic; soft
/// deferral must skip that same occupied port before the bind probe.
#[tokio::test]
async fn test_stream_listener_health_and_status_readiness_tiers() {
    use ferrum_edge::config::EnvConfig;
    use ferrum_edge::dns::{DnsCache, DnsConfig};
    use ferrum_edge::proxy::ProxyState;
    use ferrum_edge::proxy::stream_listener::StreamListenerDegradation;

    let tc = TestConfig::default();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    for (mode, frontend_tls) in [
        ("dp", Some(false)),
        ("dp", Some(true)),
        ("cp", None),
        ("node_agent", None),
    ] {
        let blocked = ports::reserve_port().await.unwrap();
        let (runtime_shutdown, runtime_shutdown_rx) = tokio::sync::watch::channel(false);
        let mut background_tasks = Vec::new();
        let mut manager = None;
        let proxy_state = if let Some(frontend_tls) = frontend_tls {
            let mut proxy = create_test_proxy("stream-readiness", "/", "127.0.0.1", 9999);
            proxy.listen_path = None;
            proxy.listen_port = Some(blocked.port);
            proxy.backend_scheme = Some(BackendScheme::Tcp);
            proxy.dispatch_kind = DispatchKind::from(BackendScheme::Tcp);
            proxy.frontend_tls = frontend_tls;
            let config = GatewayConfig {
                proxies: vec![proxy],
                ..GatewayConfig::default()
            };
            let env_config = EnvConfig {
                stream_proxy_bind_address: "127.0.0.1".to_string(),
                pool_warmup_enabled: false,
                ..EnvConfig::default()
            };
            let (proxy, tasks) = ProxyState::new(
                config,
                DnsCache::new(DnsConfig::default()),
                env_config,
                None,
                Some(runtime_shutdown_rx),
            )
            .expect("stream readiness proxy state");
            background_tasks = tasks;
            let listeners = proxy.stream_listener_manager.clone();
            let failures = listeners.reconcile().await;
            assert_eq!(failures.len(), usize::from(!frontend_tls));
            let snapshot = listeners.stream_bind_failures();
            assert_eq!(snapshot.len(), 1);
            assert!(matches!(
                (frontend_tls, snapshot[0].kind),
                (true, StreamListenerDegradation::FrontendTlsDeferred)
                    | (false, StreamListenerDegradation::BindFailed)
            ));
            manager = Some(listeners);
            Some(proxy)
        } else {
            None
        };
        let state = stream_readiness_admin_state(&tc, proxy_state, mode);
        let (base_url, admin_shutdown) = start_test_admin(state).await;
        let ready = frontend_tls != Some(false);
        let status = if frontend_tls.is_some() {
            "degraded"
        } else {
            "ok"
        };
        for path in ["/health", "/status"] {
            for detailed in [false, true] {
                let mut request = client.get(format!("{base_url}{path}"));
                if detailed {
                    request = request.bearer_auth(generate_test_token(&tc));
                }
                let response = request.send().await.unwrap();
                assert_eq!(response.status(), if ready { 200 } else { 503 });
                let body: Value = response.json().await.unwrap();
                assert_eq!(body["status"], status);
                assert_eq!(body["ready"], ready);
                if detailed {
                    assert_eq!(body["mode"], mode);
                } else {
                    assert_eq!(body, json!({"status": status, "ready": ready}));
                }
            }
        }
        admin_shutdown.send(true).unwrap();
        if let Some(manager) = manager {
            manager.shutdown_all().await;
        }
        let _ = runtime_shutdown.send(true);
        for task in background_tasks {
            task.abort();
            let _ = task.await;
        }
        drop(blocked);
    }
}

// ---- Config updates are reflected in cached reads ----

#[tokio::test]
async fn test_cached_config_reflects_live_updates() {
    let tc = TestConfig::default();
    let cached = Arc::new(ArcSwap::new(Arc::new(create_test_gateway_config())));
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: Some(cached.clone()),
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Initial read: 2 proxies
    let (status, body, _) = admin_get(&base_url, "/proxies", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["data"].as_array().unwrap().len(), 2);

    // Simulate config update (e.g., from a polling loop or gRPC push)
    let mut updated_config = create_test_gateway_config();
    updated_config.proxies.push(create_test_proxy(
        "proxy-3",
        "/api/v3",
        "backend3.example.com",
        7070,
    ));
    cached.store(Arc::new(updated_config));

    // Read again: should see 3 proxies now
    let (status, body, _) = admin_get(&base_url, "/proxies", &token).await;
    assert_eq!(status, 200);
    assert_eq!(
        body["data"].as_array().unwrap().len(),
        3,
        "Updated cached config should be reflected immediately"
    );
}

// ---- Pagination tests ----

/// Create a GatewayConfig with many proxies for pagination testing.
fn create_pagination_test_config() -> GatewayConfig {
    let mut proxies = Vec::new();
    let mut consumers = Vec::new();
    let mut plugin_configs = Vec::new();
    for i in 0..5 {
        proxies.push(create_test_proxy(
            &format!("proxy-{}", i),
            &format!("/api/v{}", i),
            "backend.example.com",
            8080,
        ));
        consumers.push(Consumer {
            labels: Default::default(),
            id: format!("consumer-{}", i),
            namespace: ferrum_edge::config::types::default_namespace(),
            username: format!("user-{}", i),
            custom_id: None,
            credentials: HashMap::new(),
            acl_groups: Vec::new(),
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        });
        plugin_configs.push(PluginConfig {
            labels: Default::default(),
            id: format!("plugin-cfg-{}", i),
            namespace: ferrum_edge::config::types::default_namespace(),
            plugin_name: "rate_limiting".to_string(),
            config: json!({"limits": [{"scope": "default", "requests_per_minute": 100}]}),
            scope: PluginScope::Global,
            enabled: true,
            proxy_id: None,
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        });
    }
    GatewayConfig {
        version: "1".to_string(),
        proxies,
        consumers,
        plugin_configs,
        upstreams: vec![],
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        ..Default::default()
    }
}

fn create_pagination_admin_state(tc: &TestConfig) -> AdminState {
    AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(tc),
        metrics_auth: Default::default(),
        cached_config: Some(Arc::new(ArcSwap::new(Arc::new(
            create_pagination_test_config(),
        )))),
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    }
}

#[tokio::test]
async fn test_charges_requires_admin_jwt() {
    let tc = TestConfig::default();
    let state = create_pagination_admin_state(&tc);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let client = reqwest::Client::new();

    let unauthenticated = client
        .get(format!("{}/charges", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(unauthenticated.status(), reqwest::StatusCode::UNAUTHORIZED);
    let body: Value = unauthenticated.json().await.unwrap();
    assert_eq!(body["error"], "Missing Authorization header");

    let token = generate_test_token(&tc);
    let authenticated_json = client
        .get(format!("{}/charges?format=json", base_url))
        .header("authorization", format!("Bearer {}", token))
        .send()
        .await
        .unwrap();
    assert_eq!(authenticated_json.status(), reqwest::StatusCode::OK);
    let body: Value = authenticated_json.json().await.unwrap();
    assert!(body["consumers"].is_object());

    let authenticated_prometheus = client
        .get(format!("{}/charges", base_url))
        .header("authorization", format!("Bearer {}", token))
        .send()
        .await
        .unwrap();
    assert_eq!(authenticated_prometheus.status(), reqwest::StatusCode::OK);
    let content_type = authenticated_prometheus
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    assert!(content_type.starts_with("text/plain"));
    let body = authenticated_prometheus.text().await.unwrap();
    assert!(body.contains("ferrum_api_chargeable_calls_total"));

    let invalid = client
        .get(format!("{}/charges", base_url))
        .header("authorization", "Bearer not.a.jwt")
        .send()
        .await
        .unwrap();
    assert_eq!(invalid.status(), reqwest::StatusCode::UNAUTHORIZED);

    let invalid_body: Value = invalid.json().await.unwrap();

    let expired_token = generate_expired_test_token(&tc);
    let expired = client
        .get(format!("{}/charges", base_url))
        .header("authorization", format!("Bearer {}", expired_token))
        .send()
        .await
        .unwrap();
    assert_eq!(expired.status(), reqwest::StatusCode::UNAUTHORIZED);
    let expired_body: Value = expired.json().await.unwrap();

    let wrong_secret = generate_test_token(&TestConfig {
        jwt_secret: "a-different-secret-key-for-admin-api".to_string(),
        ..TestConfig::default()
    });
    let bad_signature = client
        .get(format!("{}/charges", base_url))
        .header("authorization", format!("Bearer {}", wrong_secret))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_signature.status(), reqwest::StatusCode::UNAUTHORIZED);
    let bad_signature_body: Value = bad_signature.json().await.unwrap();

    let wrong_issuer = generate_test_token(&TestConfig {
        jwt_issuer: "some-other-issuer".to_string(),
        ..TestConfig::default()
    });
    let bad_issuer = client
        .get(format!("{}/charges", base_url))
        .header("authorization", format!("Bearer {}", wrong_issuer))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_issuer.status(), reqwest::StatusCode::UNAUTHORIZED);
    let bad_issuer_body: Value = bad_issuer.json().await.unwrap();

    // Every verification failure returns one static body, so an
    // unauthenticated caller cannot tell expiry from a bad signature,
    // issuer, or malformed token.
    let expected = json!({"error": "Token verification failed"});
    for body in [
        &invalid_body,
        &expired_body,
        &bad_signature_body,
        &bad_issuer_body,
    ] {
        assert_eq!(body, &expected);
    }
}

#[tokio::test]
async fn test_list_proxies_without_pagination_returns_envelope() {
    let tc = TestConfig::default();
    let state = create_pagination_admin_state(&tc);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/proxies", &token).await;
    assert_eq!(status, 200);
    assert!(body["data"].is_array(), "Should have data field");
    assert_eq!(body["data"].as_array().unwrap().len(), 5);
    assert_eq!(body["pagination"]["offset"], 0);
    // An omitted limit reports the server default (100), not the result count.
    assert_eq!(body["pagination"]["limit"], 100);
    assert_eq!(body["pagination"]["total"], 5);
}

#[tokio::test]
async fn test_list_proxies_with_limit_returns_paginated_envelope() {
    let tc = TestConfig::default();
    let state = create_pagination_admin_state(&tc);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/proxies?limit=2", &token).await;
    assert_eq!(status, 200);
    // With pagination params, should return envelope
    assert!(body["data"].is_array(), "Should have data field");
    assert_eq!(body["data"].as_array().unwrap().len(), 2);
    assert_eq!(body["pagination"]["offset"], 0);
    assert_eq!(body["pagination"]["limit"], 2);
    assert_eq!(body["pagination"]["total"], 5);
}

#[tokio::test]
async fn test_list_proxies_with_offset_and_limit() {
    let tc = TestConfig::default();
    let state = create_pagination_admin_state(&tc);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/proxies?offset=2&limit=2", &token).await;
    assert_eq!(status, 200);
    let data = body["data"].as_array().unwrap();
    assert_eq!(data.len(), 2);
    assert_eq!(data[0]["id"], "proxy-2");
    assert_eq!(data[1]["id"], "proxy-3");
    assert_eq!(body["pagination"]["offset"], 2);
    assert_eq!(body["pagination"]["limit"], 2);
    assert_eq!(body["pagination"]["total"], 5);
}

#[tokio::test]
async fn test_list_proxies_offset_beyond_total_returns_empty() {
    let tc = TestConfig::default();
    let state = create_pagination_admin_state(&tc);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/proxies?offset=100&limit=10", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["data"].as_array().unwrap().len(), 0);
    assert_eq!(body["pagination"]["total"], 5);
}

#[tokio::test]
async fn test_list_offset_width_is_independent_of_target_pointer_size() {
    let tc = TestConfig::default();
    let state = create_pagination_admin_state(&tc);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // One past u32::MAX must remain a valid backend-safe offset even on a
    // 32-bit target. An in-memory collection cannot reach it, so the explicit
    // policy is an empty page with the requested offset preserved.
    let (status, body, _) =
        admin_get(&base_url, "/proxies?offset=4294967296&limit=10", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["data"].as_array().unwrap().len(), 0);
    assert_eq!(body["pagination"]["offset"], 4_294_967_296u64);
    assert_eq!(body["pagination"]["limit"], 10);
    assert_eq!(body["pagination"]["total"], 5);
}

#[tokio::test]
async fn malformed_pagination_is_ignored_by_non_paginated_routes() {
    let tc = TestConfig::default();
    let state = create_pagination_admin_state(&tc);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/backup?limit=abc", &token).await;
    assert_eq!(status, 200, "backup must ignore limit: {body:?}");
    assert_eq!(body["counts"]["proxies"], 5);

    let (status, body, _) = admin_get(&base_url, "/cluster?offset=-1", &token).await;
    assert_eq!(status, 200, "cluster must ignore offset: {body:?}");
    assert_eq!(body["mode"], "test");
}

// ---- /namespaces pagination tests ----

/// Admin state backed by a real (SQLite) database seeded with one upstream
/// per namespace, so `GET /namespaces` takes the database-paginated path
/// instead of the cached-config fallback.
async fn create_seeded_db_admin_state(
    tc: &TestConfig,
    db_url: &str,
    namespaces: &[&str],
) -> AdminState {
    let store = ferrum_edge::config::db_loader::DatabaseStore::connect_with_pool_config(
        "sqlite",
        db_url,
        ferrum_edge::config::db_loader::DbPoolConfig::default(),
    )
    .await
    .expect("connect sqlite store");
    for namespace in namespaces {
        sqlx::query("INSERT INTO upstreams (id, namespace, name, targets) VALUES (?, ?, ?, '[]')")
            .bind(format!("{namespace}-upstream"))
            .bind(namespace)
            .bind(format!("{namespace}-name"))
            .execute(&store.pool())
            .await
            .unwrap();
    }
    AdminState {
        db: Some(Arc::new(store)),
        jwt_manager: create_test_jwt_manager(tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "database".to_string(),
        read_only: false,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    }
}

fn namespaces_db_url(dir: &tempfile::TempDir) -> String {
    let db_path = dir.path().join("namespaces.db");
    format!("sqlite:{}?mode=rwc", db_path.to_string_lossy())
}

#[tokio::test]
async fn test_list_namespaces_returns_paginated_envelope() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_url = namespaces_db_url(&temp_dir);
    let state = create_seeded_db_admin_state(&tc, &db_url, &["zeta", "alpha", "middle"]).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/namespaces", &token).await;
    assert_eq!(status, 200);
    let data = body["data"].as_array().expect("namespaces data array");
    let names: Vec<&str> = data.iter().filter_map(|v| v.as_str()).collect();
    assert_eq!(names, ["alpha", "ferrum", "middle", "zeta"]);
    assert_eq!(body["pagination"]["offset"], 0);
    assert_eq!(body["pagination"]["limit"], 100);
    assert_eq!(body["pagination"]["total"], 4);
}

#[tokio::test]
async fn test_list_namespaces_with_pagination() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_url = namespaces_db_url(&temp_dir);
    let state = create_seeded_db_admin_state(&tc, &db_url, &["zeta", "alpha", "middle"]).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/namespaces?limit=2&offset=2", &token).await;
    assert_eq!(status, 200);
    let data = body["data"].as_array().unwrap();
    assert_eq!(data.len(), 2);
    assert_eq!(data[0], "middle");
    assert_eq!(data[1], "zeta");
    assert_eq!(body["pagination"]["offset"], 2);
    assert_eq!(body["pagination"]["limit"], 2);
    assert_eq!(body["pagination"]["total"], 4);

    // An offset beyond the total is a valid empty page, not an error.
    let (status, body, _) = admin_get(&base_url, "/namespaces?offset=100&limit=10", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["data"].as_array().unwrap().len(), 0);
    assert_eq!(body["pagination"]["total"], 4);

    // `0` keeps the documented "server default" meaning.
    let (status, body, _) = admin_get(&base_url, "/namespaces?limit=0", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["pagination"]["limit"], 100);
    assert_eq!(body["data"].as_array().unwrap().len(), 4);
}

#[tokio::test]
async fn test_list_namespaces_malformed_pagination_rejected() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_url = namespaces_db_url(&temp_dir);
    let state = create_seeded_db_admin_state(&tc, &db_url, &["alpha"]).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/namespaces?limit=abc", &token).await;
    assert_eq!(status, 400, "malformed limit must be rejected: {body:?}");

    let (status, body, _) = admin_get(&base_url, "/namespaces?offset=-1", &token).await;
    assert_eq!(status, 400, "negative offset must be rejected: {body:?}");
}

#[tokio::test]
async fn test_list_namespaces_cached_config_branch_paginates_in_memory() {
    let tc = TestConfig::default();
    let mut config = create_pagination_test_config();
    config.known_namespaces = vec![
        "ferrum".to_string(),
        "prod".to_string(),
        "staging".to_string(),
    ];
    let mut state = create_pagination_admin_state(&tc);
    state.cached_config = Some(Arc::new(ArcSwap::new(Arc::new(config))));
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/namespaces?limit=2", &token).await;
    assert_eq!(status, 200);
    let data = body["data"].as_array().unwrap();
    assert_eq!(data.len(), 2);
    assert_eq!(body["pagination"]["limit"], 2);
    assert_eq!(body["pagination"]["total"], 3);

    let (status, body, _) = admin_get(&base_url, "/namespaces?limit=abc", &token).await;
    assert_eq!(
        status, 400,
        "the cached-config branch shares the route's pagination contract: {body:?}"
    );
}

#[tokio::test]
async fn test_list_consumers_with_pagination() {
    let tc = TestConfig::default();
    let state = create_pagination_admin_state(&tc);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/consumers?limit=3", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["data"].as_array().unwrap().len(), 3);
    assert_eq!(body["pagination"]["total"], 5);
}

#[tokio::test]
async fn test_list_plugin_configs_with_pagination() {
    let tc = TestConfig::default();
    let state = create_pagination_admin_state(&tc);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/plugins/config?limit=1&offset=4", &token).await;
    assert_eq!(status, 200);
    let data = body["data"].as_array().unwrap();
    assert_eq!(data.len(), 1);
    assert_eq!(data[0]["id"], "plugin-cfg-4");
    assert_eq!(body["pagination"]["total"], 5);
}

fn proxy_filter_plugin_config(
    id: &str,
    namespace: &str,
    scope: PluginScope,
    proxy_id: Option<&str>,
) -> PluginConfig {
    PluginConfig {
        labels: Default::default(),
        id: id.to_string(),
        namespace: namespace.to_string(),
        plugin_name: "rate_limiting".to_string(),
        config: json!({}),
        scope,
        enabled: true,
        proxy_id: proxy_id.map(String::from),
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

#[tokio::test]
async fn test_list_plugin_configs_filtered_by_proxy_id() {
    let tc = TestConfig::default();
    let mut state = create_pagination_admin_state(&tc);
    let default_ns = ferrum_edge::config::types::default_namespace();
    let other_ns = "other-ns";
    let config = GatewayConfig {
        version: "1".to_string(),
        proxies: vec![],
        consumers: vec![],
        plugin_configs: vec![
            proxy_filter_plugin_config("ctx-a-1", &default_ns, PluginScope::Proxy, Some("proxy-a")),
            proxy_filter_plugin_config("ctx-a-2", &default_ns, PluginScope::Proxy, Some("proxy-a")),
            proxy_filter_plugin_config("ctx-b-1", &default_ns, PluginScope::Proxy, Some("proxy-b")),
            proxy_filter_plugin_config("global-1", &default_ns, PluginScope::Global, None),
            proxy_filter_plugin_config("other-ns-1", other_ns, PluginScope::Proxy, Some("proxy-a")),
        ],
        upstreams: vec![],
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        ..Default::default()
    };
    state.cached_config = Some(Arc::new(ArcSwap::new(Arc::new(config))));
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/plugins/config?proxy_id=proxy-a", &token).await;
    assert_eq!(status, 200);
    let ids: Vec<String> = body["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids, vec!["ctx-a-1", "ctx-a-2"]);
    assert_eq!(body["pagination"]["total"], json!(2));

    // Pagination applies over the filtered set.
    let (status, body, _) = admin_get(
        &base_url,
        "/plugins/config?proxy_id=proxy-a&limit=1&offset=1",
        &token,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body["data"].as_array().unwrap().len(), 1);
    assert_eq!(body["data"][0]["id"], "ctx-a-2");
    assert_eq!(body["pagination"]["total"], json!(2));

    // A different proxy returns only its own configs.
    let (status, body, _) = admin_get(&base_url, "/plugins/config?proxy_id=proxy-b", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["data"].as_array().unwrap().len(), 1);
    assert_eq!(body["data"][0]["id"], "ctx-b-1");
    assert_eq!(body["pagination"]["total"], json!(1));

    // An unknown proxy id yields an empty page, not a 404.
    let (status, body, _) =
        admin_get(&base_url, "/plugins/config?proxy_id=no-such-proxy", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["data"].as_array().unwrap().len(), 0);
    assert_eq!(body["pagination"]["total"], json!(0));

    // An invalid proxy id is a 400 with the shared {"error": ...} shape.
    let (status, body, _) = admin_get(&base_url, "/plugins/config?proxy_id=bad%21id", &token).await;
    assert_eq!(status, 400);
    assert!(body["error"].as_str().unwrap().contains("is invalid"));
}

#[tokio::test]
async fn test_list_plugin_configs_rejects_duplicate_and_empty_proxy_id() {
    let tc = TestConfig::default();
    let state = create_pagination_admin_state(&tc);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) =
        admin_get(&base_url, "/plugins/config?proxy_id=a&proxy_id=b", &token).await;
    assert_eq!(status, 400);
    assert_eq!(
        body["error"],
        "proxy_id must not be supplied more than once"
    );

    let (status, body, _) = admin_get(&base_url, "/plugins/config?proxy_id=", &token).await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "ID must not be empty");
}

#[tokio::test]
async fn test_list_upstreams_with_pagination() {
    let tc = TestConfig::default();
    let state = create_pagination_admin_state(&tc);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Upstreams is empty, pagination should still work
    let (status, body, _) = admin_get(&base_url, "/upstreams?limit=10", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["data"].as_array().unwrap().len(), 0);
    assert_eq!(body["pagination"]["total"], 0);
}

#[tokio::test]
async fn test_pagination_limit_clamped_to_max() {
    let tc = TestConfig::default();
    let state = create_pagination_admin_state(&tc);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // limit=5000 exceeds MAX_PAGE_SIZE (1000), should be clamped
    let (status, body, _) = admin_get(&base_url, "/proxies?limit=5000", &token).await;
    assert_eq!(status, 200);
    // Should still return all 5 (since 5 < 1000)
    assert_eq!(body["data"].as_array().unwrap().len(), 5);
    assert_eq!(body["pagination"]["limit"], 1000);

    let (status, body, _) =
        admin_get(&base_url, "/proxies?limit=18446744073709551615", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["pagination"]["limit"], 1000);
}

#[tokio::test]
async fn test_malformed_pagination_is_rejected_with_400() {
    let tc = TestConfig::default();
    let state = create_pagination_admin_state(&tc);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    for (query, expected_message) in [
        (
            "/proxies?limit=abc",
            "Invalid limit pagination parameter: must be a non-negative integer",
        ),
        (
            "/proxies?limit=-1",
            "Invalid limit pagination parameter: must be a non-negative integer",
        ),
        (
            "/proxies?offset=abc",
            "Invalid offset pagination parameter: must be a non-negative integer",
        ),
        (
            "/proxies?offset=-1",
            "Invalid offset pagination parameter: must be a non-negative integer",
        ),
        (
            "/proxies?limit=18446744073709551616",
            "Invalid limit pagination parameter: exceeds the maximum supported value",
        ),
        // i64::MAX + 1 wrapped negative under the old `as i64` cast and became
        // an enormous MongoDB u64 skip.
        (
            "/proxies?offset=9223372036854775808",
            "Invalid offset pagination parameter: exceeds the maximum supported value",
        ),
    ] {
        let (status, body, _) = admin_get(&base_url, query, &token).await;
        assert_eq!(status, 400, "{query} must be rejected: {body:?}");
        assert_eq!(body["error"], expected_message, "wrong error for {query}");
    }
}

#[tokio::test]
async fn test_malformed_pagination_does_not_preempt_authentication() {
    let tc = TestConfig::default();
    let state = create_pagination_admin_state(&tc);
    let (base_url, _shutdown) = start_test_admin(state).await;

    // Pagination is validated only after the admin JWT gate, so an
    // unauthenticated caller still gets 401 rather than a 400 that would leak
    // input validation ahead of authentication.
    let (status, body, _) = admin_get(&base_url, "/proxies?limit=abc", "not-a-valid-token").await;
    assert_eq!(status, 401, "unauthenticated caller must get 401: {body:?}");
}

// ---- Batch endpoint tests ----

use ferrum_edge::config::db_loader::{DatabaseStore, DbPoolConfig};

async fn create_db_admin_state(tc: &TestConfig) -> (AdminState, tempfile::TempDir) {
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_batch.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");
    let state = db_admin_state(tc, db, None);
    (state, temp_dir)
}

#[tokio::test]
async fn file_admission_cases_match_admin_batch_and_sqlite_full_load() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../fixtures/file_admission_cases.json")).unwrap();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let tc = TestConfig::default();
        let (state, _dir) = create_db_admin_state(&tc).await;
        let db = state.db.as_ref().unwrap().clone();
        let (base_url, _shutdown) = start_test_admin(state).await;
        let token = generate_test_token(&tc);
        let mut batch = case["config"].clone();
        batch.as_object_mut().unwrap().remove("version");
        let (status, body) = admin_post(&base_url, "/batch", &token, &batch).await;
        let loaded = db.load_full_config("ferrum").await.unwrap();
        if let Some(expected) = case["expected_error"].as_str() {
            assert_eq!(status, 400, "{name}: {body}");
            assert!(body.to_string().contains(expected), "{name}: {body}");
            assert!(
                loaded.proxies.is_empty(),
                "{name}: rejected batch persisted"
            );
            assert!(
                loaded.plugin_configs.is_empty(),
                "{name}: rejected plugins persisted"
            );
        } else {
            assert_eq!(status, 201, "{name}: {body}");
            assert_eq!(loaded.proxies.len(), 1, "{name}");
            assert_eq!(
                loaded.plugin_configs.len(),
                batch["plugin_configs"].as_array().unwrap().len(),
                "{name}"
            );
        }
    }
}

fn db_admin_state(
    tc: &TestConfig,
    db: DatabaseStore,
    cached_config: Option<GatewayConfig>,
) -> AdminState {
    AdminState {
        db: Some(Arc::new(db)),
        jwt_manager: create_test_jwt_manager(tc),
        metrics_auth: Default::default(),
        cached_config: cached_config.map(|config| Arc::new(ArcSwap::new(Arc::new(config)))),
        proxy_state: None,
        mode: "database".to_string(),
        read_only: false,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    }
}

async fn admin_post(base_url: &str, path: &str, token: &str, body: &Value) -> (u16, Value) {
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}{}", base_url, path))
        .header("Authorization", format!("Bearer {}", token))
        .json(body)
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let body: Value = resp.json().await.unwrap();
    (status, body)
}

async fn admin_put(base_url: &str, path: &str, token: &str, body: &Value) -> (u16, Value) {
    let client = reqwest::Client::new();
    let resp = client
        .put(format!("{}{}", base_url, path))
        .header("Authorization", format!("Bearer {}", token))
        .json(body)
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let body: Value = resp.json().await.unwrap_or(json!({}));
    (status, body)
}

async fn admin_delete(base_url: &str, path: &str, token: &str) -> (u16, Value) {
    let client = reqwest::Client::new();
    let resp = client
        .delete(format!("{}{}", base_url, path))
        .header("Authorization", format!("Bearer {}", token))
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    // DELETE 204 may have empty body
    let body: Value = resp.json().await.unwrap_or(json!({}));
    (status, body)
}

#[tokio::test]
async fn transaction_log_schema_admin_rejects_unknown_closed_object_keys() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    for (id, config, expected_diagnostic) in [
        (
            "unknown-outer",
            json!({"schemas": {"audit": {}}, "strict": true}),
            "`config`: unknown configuration key(s): \"config.strict\"",
        ),
        (
            "unknown-derived",
            json!({
                "schemas": {"audit": {"derived_fields": [
                    {"name": "outcome", "kind": "outcome", "from": "status"}
                ]}}
            }),
            "unknown schema key \"from\" at `derived_fields[0]`",
        ),
        (
            "unknown-metadata",
            json!({
                "schemas": {"audit": {"metadata": {
                    "mode": "flatten", "on_collison": "overwrite"
                }}}
            }),
            "unknown schema key \"on_collison\" at `metadata`",
        ),
    ] {
        let plugin = json!({
            "id": id,
            "plugin_name": "transaction_log_schema",
            "scope": "global",
            "enabled": true,
            "config": config
        });
        let (status, body) = admin_post(&base_url, "/plugins/config", &token, &plugin).await;
        assert_eq!(status, 400, "unknown key was admitted: {body:?}");
        assert!(
            body["error"]
                .as_str()
                .expect("admin error string")
                .contains(expected_diagnostic),
            "error did not identify {expected_diagnostic}: {body:?}"
        );
    }
}

#[tokio::test]
async fn transaction_log_schema_crud_validates_the_prospective_database_graph() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let schema = json!({
        "id": "schema-owner",
        "plugin_name": "transaction_log_schema",
        "scope": "global",
        "enabled": true,
        "config": {"schemas": {"audit": {"summary_type": "both"}}}
    });
    let logger = json!({
        "id": "schema-consumer",
        "plugin_name": "stdout_logging",
        "scope": "global",
        "enabled": true,
        "config": {"schema_ref": "audit"}
    });

    let (status, body) = admin_post(&base_url, "/plugins/config", &token, &schema).await;
    assert_eq!(status, 201, "schema create failed: {body:?}");
    let (status, body) = admin_post(&base_url, "/plugins/config", &token, &logger).await;
    assert_eq!(
        status, 201,
        "the DB schema must resolve before any live-registry reload: {body:?}"
    );

    let duplicate = json!({
        "id": "duplicate-schema-owner",
        "plugin_name": "transaction_log_schema",
        "scope": "global",
        "enabled": true,
        "config": {"schemas": {"audit": {}}}
    });
    let (status, body) = admin_post(&base_url, "/plugins/config", &token, &duplicate).await;
    assert_eq!(status, 400, "duplicate schema name was admitted: {body:?}");
    assert!(body.to_string().contains("registered more than once"));

    let mut renamed = schema.clone();
    renamed["config"] = json!({"schemas": {"renamed": {}}});
    let (status, body) = admin_put(
        &base_url,
        "/plugins/config/schema-owner?expected_proxy_ids=",
        &token,
        &renamed,
    )
    .await;
    assert_eq!(status, 400, "dangling rename was admitted: {body:?}");
    assert!(body.to_string().contains(r#"unknown schema \"audit\""#));

    let (status, body) = admin_delete(
        &base_url,
        "/plugins/config/schema-owner?expected_proxy_ids=",
        &token,
    )
    .await;
    assert_eq!(status, 400, "dangling delete was admitted: {body:?}");
    assert!(body.to_string().contains(r#"unknown schema \"audit\""#));
}

/// A plugin config that names or defines a log schema gets the checks that every
/// other plugin config gets before it is stored, also while it is disabled.
#[tokio::test]
async fn log_schema_plugin_configs_get_the_definition_checks_of_every_other_one() {
    let row = |plugin_name: &str, config: Value| {
        json!({
            "plugin_name": plugin_name,
            "scope": "global",
            "enabled": false,
            "config": config,
        })
    };
    let kafka = |producer_config: Value| {
        row(
            "kafka_logging",
            json!({
                "broker_list": "localhost:9092",
                "topic": "logs",
                "producer_config": producer_config,
                "schema_ref": "any",
            }),
        )
    };
    let with_trigger = |mut row: Value, regex: &str| {
        row["trigger"] = json!({"when": {"match": {"header": {
            "name": "x-log", "value": {"regex": regex}
        }}}});
        row
    };
    let logger = row("stdout_logging", json!({"schema_ref": "any"}));
    let schemas = row("transaction_log_schema", json!({"schemas": {"any": {}}}));
    let cases = [
        (
            "kafka-native-key",
            kafka(json!({"linger.ms": "5"})),
            kafka(json!({"plugin.library.paths": "/tmp/x.so"})),
            "loads shared libraries into the gateway process",
        ),
        (
            "logger-trigger",
            with_trigger(logger.clone(), "^a$"),
            with_trigger(logger, "("),
            "trigger: `header.value` regex is invalid",
        ),
        (
            "schema-trigger",
            with_trigger(schemas.clone(), "^a$"),
            with_trigger(schemas, "("),
            "trigger: `header.value` regex is invalid",
        ),
    ];

    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    for (id, mut accepted, refused, expected) in cases {
        let stored_path = format!("/plugins/config/{id}");
        accepted["id"] = json!(id);
        let (status, body) = admin_post(&base_url, "/plugins/config", &token, &accepted).await;
        assert_eq!(status, 201, "{id}: {body}");
        let (_, stored, _) = admin_get(&base_url, &stored_path, &token).await;

        let mut replacement = refused.clone();
        replacement["id"] = json!(id);
        let mut addition = refused;
        addition["id"] = json!("added");
        let payload = json!({"plugin_configs": [addition]});
        for (path, body) in [
            ("/plugins/config", &addition),
            ("/batch", &payload),
            ("/restore?confirm=true", &payload),
            (&*format!("{stored_path}?expected_proxy_ids="), &replacement),
        ] {
            let (status, answer) = if path.starts_with(&stored_path) {
                admin_put(&base_url, path, &token, body).await
            } else {
                admin_post(&base_url, path, &token, body).await
            };
            assert_eq!(status, 400, "{id} {path}: {answer}");
            assert!(
                answer.to_string().contains(expected),
                "{id} {path}: {answer}"
            );
            let (status, after, _) = admin_get(&base_url, &stored_path, &token).await;
            assert_eq!(status, 200, "{id} {path}: {after}");
            assert_eq!(after, stored, "{id} {path} changed the stored row");
            let (status, _, _) = admin_get(&base_url, "/plugins/config/added", &token).await;
            assert_eq!(status, 404, "{id} {path} stored the refused row");
        }
    }
}

/// Stored rows that an optional plugin's constructor refuses are left out by a
/// serving load. Such a row must not block the repair of another one, while
/// everything a write submits is still checked in full.
#[tokio::test]
async fn refused_schema_ref_plugins_are_repaired_one_at_a_time() {
    fn row(id: &str, plugin_name: &str, config: Value) -> Value {
        json!({
            "id": id,
            "plugin_name": plugin_name,
            "scope": "global",
            "enabled": true,
            "config": config
        })
    }
    let refused = |schema: &str| json!({"schema_ref": schema, "filtr": {}});
    let put_path = |id: &str| format!("/plugins/config/{id}?expected_proxy_ids=");

    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let db = state.db.as_ref().unwrap().clone();
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    // The store does not construct plugins, so these writes stand in for rows
    // of an older release whose constructor was tightened later.
    for stored in [
        row(
            "audit-owner",
            "transaction_log_schema",
            json!({"schemas": {"audit": {}}}),
        ),
        row(
            "other-owner",
            "transaction_log_schema",
            json!({"schemas": {"other": {}}}),
        ),
        row("deleted", "transaction_debugger", refused("audit")),
        row("corrected", "transaction_debugger", refused("audit")),
        row("untouched", "transaction_debugger", refused("other")),
    ] {
        let stored: PluginConfig = serde_json::from_value(stored).expect("stored row");
        db.create_plugin_config(&stored).await.expect("store row");
    }

    // A submitted row is still refused, on create and on update.
    let added = row("added", "transaction_debugger", refused("audit"));
    let (status, body) = admin_post(&base_url, "/plugins/config", &token, &added).await;
    assert_eq!(status, 400, "a refused row was created: {body:?}");
    assert!(body.to_string().contains("filtr"), "{body:?}");
    let resubmitted = row("corrected", "transaction_debugger", refused("audit"));
    let path = put_path("corrected");
    let (status, body) = admin_put(&base_url, &path, &token, &resubmitted).await;
    assert_eq!(status, 400, "a refused row was updated: {body:?}");
    let batch = json!({"plugin_configs": [added]});
    let (status, body) = admin_post(&base_url, "/batch", &token, &batch).await;
    assert_eq!(status, 400, "a refused row was batched: {body:?}");

    // Each repair succeeds while other refused rows remain.
    let (status, body) = admin_delete(&base_url, &put_path("deleted"), &token).await;
    assert_eq!(status, 204, "delete beside refused rows: {body:?}");
    let corrected = row(
        "corrected",
        "transaction_debugger",
        json!({"schema_ref": "audit"}),
    );
    let (status, body) = admin_put(&base_url, &path, &token, &corrected).await;
    assert_eq!(status, 200, "correction beside a refused row: {body:?}");
    let loaded = db.load_full_config("ferrum").await.expect("serving load");
    let quarantined = &loaded.quarantined_plugin_configs;
    assert!(
        quarantined.len() == 1 && quarantined[0].contains("untouched"),
        "only the untouched row is left to repair: {quarantined:?}"
    );

    // A submitted definition answers for the rows that name its schemas.
    let path = put_path("audit-owner");
    let harmless = row(
        "audit-owner",
        "transaction_log_schema",
        json!({"schemas": {"audit": {}, "extra": {}}}),
    );
    let (status, body) = admin_put(&base_url, &path, &token, &harmless).await;
    assert_eq!(status, 200, "definition beside a refused row: {body:?}");
    let breaking = row(
        "audit-owner",
        "transaction_log_schema",
        json!({"schemas": {"audit": {"omit": ["request_user_agent"]}}}),
    );
    let (status, body) = admin_put(&base_url, &path, &token, &breaking).await;
    assert_eq!(status, 400, "a definition broke a stored row: {body:?}");
    assert!(body.to_string().contains("corrected"), "{body:?}");
}

#[tokio::test]
async fn disabled_schema_graph_plugins_defer_graph_validation_but_not_egress_screening() {
    let tc = TestConfig::default();
    let (mut state, _dir) = create_db_admin_state(&tc).await;
    state.backend_allow_ips = ferrum_edge::config::BackendEgressPolicy::from_env(
        ferrum_edge::config::BackendAllowIps::Both,
        "",
        "",
        true,
    )
    .expect("default deny policy is valid");
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let disabled = json!({
        "id": "disabled-schema-ref-crud",
        "plugin_name": "rate_limiting",
        "scope": "global",
        "enabled": false,
        "config": {
            "window_seconds": 60,
            "max_requests": 10,
            "sync_mode": "redis",
            "redis_url": "redis://127.0.0.1:6379/0",
            "schema_ref": "missing"
        }
    });

    let (status, body) = admin_post(&base_url, "/plugins/config", &token, &disabled).await;
    assert_eq!(
        status, 201,
        "disabled direct CRUD must defer construction and graph validation: {body:?}"
    );

    let mut batch_plugin = disabled;
    batch_plugin["id"] = json!("disabled-schema-ref-batch");
    let (status, body) = admin_post(
        &base_url,
        "/batch",
        &token,
        &json!({"plugin_configs": [batch_plugin]}),
    )
    .await;
    assert_eq!(
        status, 201,
        "disabled batch config must defer construction and graph validation: {body:?}"
    );

    let denied = json!({
        "id": "disabled-denied-egress-crud",
        "plugin_name": "rate_limiting",
        "scope": "global",
        "enabled": false,
        "config": {
            "window_seconds": 60,
            "max_requests": 10,
            "sync_mode": "redis",
            "redis_url": "redis://169.254.169.254:6379/0",
            "schema_ref": "missing"
        }
    });
    let (status, body) = admin_post(&base_url, "/plugins/config", &token, &denied).await;
    assert_eq!(
        status, 400,
        "disabled direct CRUD must retain literal egress screening: {body:?}"
    );
    assert!(
        body.to_string()
            .contains("redis_url IP 169.254.169.254 denied"),
        "unexpected direct CRUD denial: {body:?}"
    );

    let mut denied_batch = denied;
    denied_batch["id"] = json!("disabled-denied-egress-batch");
    let (status, body) = admin_post(
        &base_url,
        "/batch",
        &token,
        &json!({"plugin_configs": [denied_batch]}),
    )
    .await;
    assert_eq!(
        status, 400,
        "disabled batch config must retain literal egress screening: {body:?}"
    );
    assert!(
        body.to_string()
            .contains("redis_url IP 169.254.169.254 denied"),
        "unexpected batch denial: {body:?}"
    );
}

#[tokio::test]
async fn transaction_log_schema_batch_and_restore_are_definition_order_independent() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let logger = json!({
        "id": "ordered-logger",
        "plugin_name": "stdout_logging",
        "scope": "global",
        "enabled": true,
        "config": {"schema_ref": "ordered"}
    });
    let schema = json!({
        "id": "ordered-schema",
        "plugin_name": "transaction_log_schema",
        "scope": "global",
        "enabled": true,
        "config": {"schemas": {"ordered": {}}}
    });

    let (status, body) = admin_post(
        &base_url,
        "/batch",
        &token,
        &json!({"plugin_configs": [logger, schema]}),
    )
    .await;
    assert_eq!(status, 201, "definition-last batch failed: {body:?}");

    let restore_logger = json!({
        "id": "restore-logger",
        "plugin_name": "stdout_logging",
        "scope": "global",
        "enabled": true,
        "config": {"schema_ref": "restored"}
    });
    let restore_schema = json!({
        "id": "restore-schema",
        "plugin_name": "transaction_log_schema",
        "scope": "global",
        "enabled": true,
        "config": {"schemas": {"restored": {}}}
    });
    let (status, body) = admin_post(
        &base_url,
        "/restore?confirm=true",
        &token,
        &json!({"plugin_configs": [restore_logger, restore_schema]}),
    )
    .await;
    assert_eq!(status, 200, "definition-last restore failed: {body:?}");

    let invalid_restore = json!({
        "plugin_configs": [{
            "id": "dangling-restore-logger",
            "plugin_name": "stdout_logging",
            "scope": "global",
            "enabled": true,
            "config": {"schema_ref": "missing"}
        }]
    });
    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &invalid_restore).await;
    assert_eq!(status, 400, "dangling restore was admitted: {body:?}");
    assert!(body.to_string().contains(r#"unknown schema \"missing\""#));

    let (status, _, _) = admin_get(&base_url, "/plugins/config/restore-schema", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "invalid restore must leave the prior graph intact"
    );
}

/// Create admin state with real SQLite DB and configurable db_available flag.
async fn create_db_admin_state_with_availability(
    tc: &TestConfig,
    db_available: Option<Arc<AtomicBool>>,
) -> (AdminState, tempfile::TempDir) {
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_avail.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");
    let state = AdminState {
        db: Some(Arc::new(db)),
        jwt_manager: create_test_jwt_manager(tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "database".to_string(),
        read_only: false,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    (state, temp_dir)
}

#[tokio::test]
async fn test_batch_create_consumers_and_proxies() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let batch = json!({
        "consumers": [
            {"id": "c1", "username": "user1", "credentials": {}},
            {"id": "c2", "username": "user2", "credentials": {}},
            {"id": "c3", "username": "user3", "credentials": {}}
        ],
        "proxies": [
            {"id": "p1", "listen_path": "/a", "backend_scheme": "http", "backend_host": "localhost", "backend_port": 8080, "strip_listen_path": true},
            {"id": "p2", "listen_path": "/b", "backend_scheme": "http", "backend_host": "localhost", "backend_port": 8080, "strip_listen_path": true}
        ]
    });

    let (status, body) = admin_post(&base_url, "/batch", &token, &batch).await;
    assert_eq!(status, 201, "Batch create failed: {:?}", body);
    assert_eq!(body["created"]["consumers"], 3);
    assert_eq!(body["created"]["proxies"], 2);
    assert_eq!(body["created"]["plugin_configs"], 0);
    assert_eq!(body["created"]["upstreams"], 0);

    // Verify resources exist via individual GET
    let (status, _body, _) = admin_get(&base_url, "/consumers/c1", &token).await;
    assert_eq!(status, 200);

    let (status, _body, _) = admin_get(&base_url, "/proxies/p1", &token).await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn test_batch_create_rejects_hmac_secret_reused_by_persisted_consumer() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let shared_secret = "batch-shared-hmac-secret-at-least-32-characters";

    let existing = json!({
        "id": "existing-hmac-consumer",
        "username": "alice",
        "credentials": {"hmac_auth": [{"secret": shared_secret}]}
    });
    let (status, body) = admin_post(&base_url, "/consumers", &token, &existing).await;
    assert_eq!(status, 201, "consumer seed should succeed: {body:?}");

    let conflicting_batch = json!({
        "consumers": [{
            "id": "batch-hmac-consumer",
            "username": "bob",
            "credentials": {"hmac_auth": [{"secret": shared_secret}]}
        }]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &conflicting_batch).await;

    assert_eq!(status, 400, "batch HMAC reuse must be rejected: {body:?}");
    assert!(
        body["validation_errors"]
            .as_array()
            .is_some_and(|errors| errors.iter().any(|error| error
                .as_str()
                .is_some_and(|error| error.contains("Duplicate hmac_auth shared secret"))))
    );
    assert!(
        !body.to_string().contains(shared_secret),
        "validation response must not disclose the shared secret"
    );
}

#[tokio::test]
async fn non_hmac_credential_update_revalidates_retained_hmac_credentials() {
    let tc = TestConfig::default();
    let (state, temp_dir) = create_db_admin_state(&tc).await;
    let db_path = temp_dir.path().join("test_batch.db");
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let shared_secret = "retained-hmac-secret-at-least-32-characters";
    let owner = json!({
        "id": "retained-hmac-owner",
        "username": "alice",
        "credentials": {"hmac_auth": [{"secret": shared_secret}]}
    });
    let stale = json!({
        "id": "retained-hmac-stale",
        "username": "bob",
        "credentials": {"hmac_auth": [{
            "secret": "original-hmac-secret-at-least-32-characters"
        }]}
    });
    let (status, body) = admin_post(&base_url, "/consumers", &token, &owner).await;
    assert_eq!(status, 201, "HMAC owner seed failed: {body:?}");
    let (status, body) = admin_post(&base_url, "/consumers", &token, &stale).await;
    assert_eq!(status, 201, "stale consumer seed failed: {body:?}");

    // Simulate a legacy/out-of-band row whose HMAC credential no longer agrees
    // with its datastore index entry. A non-HMAC mutation still rewrites the
    // complete Consumer and must detect this collision before persistence.
    let db_url = format!("sqlite:{}?mode=rw", db_path.to_string_lossy());
    let pool = sqlx::SqlitePool::connect(&db_url)
        .await
        .expect("connect raw SQLite pool");
    sqlx::query("UPDATE consumers SET credentials = ? WHERE namespace = ? AND id = ?")
        .bind(json!({"hmac_auth": [{"secret": shared_secret}]}).to_string())
        .bind("ferrum")
        .bind("retained-hmac-stale")
        .execute(&pool)
        .await
        .expect("inject stale HMAC credential");

    let (status, body) = admin_put(
        &base_url,
        "/consumers/retained-hmac-stale/credentials/keyauth",
        &token,
        &json!([{"key": "new-keyauth-credential"}]),
    )
    .await;

    assert_eq!(
        status, 409,
        "retained HMAC collision was not rejected: {body:?}"
    );
    assert!(
        body.to_string()
            .contains("Duplicate hmac_auth shared secret"),
        "collision must be reported by candidate validation, not the datastore backstop: {body:?}"
    );
    assert!(
        !body.to_string().contains(shared_secret),
        "collision response must not disclose the HMAC secret"
    );
    let (status, consumer, _) =
        admin_get(&base_url, "/consumers/retained-hmac-stale", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert!(
        consumer["credentials"].get("keyauth").is_none(),
        "rejected non-HMAC mutation must not be persisted"
    );
}

#[tokio::test]
async fn test_batch_create_plugin_configs() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // First create a proxy for the plugin to reference
    let proxy_batch = json!({
        "proxies": [
            {"id": "bp1", "listen_path": "/bp1", "backend_scheme": "http", "backend_host": "localhost", "backend_port": 8080, "strip_listen_path": true}
        ]
    });
    let (status, _) = admin_post(&base_url, "/batch", &token, &proxy_batch).await;
    assert_eq!(status, 201);

    // Now batch create plugin configs
    let plugin_batch = json!({
        "plugin_configs": [
            {"id": "pc1", "plugin_name": "key_auth", "scope": "proxy", "proxy_id": "bp1", "enabled": true, "config": {"key_location": "header:X-API-Key"}},
            {"id": "pc2", "plugin_name": "rate_limiting", "scope": "global", "enabled": true, "config": {"limits": [{"scope": "default", "window_seconds": 60, "max_requests": 100}]}}
        ]
    });

    let (status, body) = admin_post(&base_url, "/batch", &token, &plugin_batch).await;
    assert_eq!(status, 201, "Batch plugin create failed: {:?}", body);
    assert_eq!(body["created"]["plugin_configs"], 2);

    let (status, proxy_body, _) = admin_get(&base_url, "/proxies/bp1", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(proxy_body["plugins"][0]["plugin_config_id"], "pc1");
}

#[tokio::test]
async fn prometheus_plugin_crud_rejects_a_second_enabled_registry_owner() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let first = json!({
        "id": "prometheus-owner",
        "plugin_name": "prometheus_metrics",
        "scope": "global",
        "enabled": true,
        "config": {}
    });

    let (status, body) = admin_post(&base_url, "/plugins/config", &token, &first).await;
    assert_eq!(status, 201, "first owner should be admitted: {body:?}");

    let (status, body) = admin_put(
        &base_url,
        "/plugins/config/prometheus-owner?expected_proxy_ids=",
        &token,
        &first,
    )
    .await;
    assert_eq!(
        status, 200,
        "in-place owner update should be admitted: {body:?}"
    );

    let disabled = json!({
        "id": "prometheus-disabled",
        "plugin_name": "prometheus_metrics",
        "scope": "global",
        "enabled": false,
        "config": {}
    });
    let (status, body) = admin_post(&base_url, "/plugins/config", &token, &disabled).await;
    assert_eq!(
        status, 201,
        "disabled config should not compete for ownership: {body:?}"
    );

    let mut enabled = disabled.clone();
    enabled["enabled"] = json!(true);
    let (status, body) = admin_put(
        &base_url,
        "/plugins/config/prometheus-disabled?expected_proxy_ids=",
        &token,
        &enabled,
    )
    .await;
    assert_eq!(
        status, 409,
        "enabling a second owner must conflict: {body:?}"
    );
    assert!(body["error"].as_str().unwrap_or("").contains("at most one"));

    let third = json!({
        "id": "prometheus-second-create",
        "plugin_name": "prometheus_metrics",
        "scope": "global",
        "enabled": true,
        "config": {}
    });
    let (status, body) = admin_post(&base_url, "/plugins/config", &token, &third).await;
    assert_eq!(
        status, 409,
        "creating a second owner must conflict: {body:?}"
    );

    let response = reqwest::Client::new()
        .post(format!("{base_url}/plugins/config"))
        .header("Authorization", format!("Bearer {token}"))
        .header("X-Ferrum-Namespace", "other-tenant")
        .json(&json!({
            "id": "prometheus-other-namespace",
            "plugin_name": "prometheus_metrics",
            "scope": "global",
            "enabled": true,
            "config": {}
        }))
        .send()
        .await
        .expect("cross-namespace create request");
    assert_eq!(
        response.status().as_u16(),
        409,
        "the process-wide registry owner must be unique across namespaces"
    );
}

#[tokio::test]
async fn prometheus_plugin_batch_rejects_duplicate_and_existing_owners() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let duplicate_batch = json!({
        "plugin_configs": [
            {"id": "prometheus-batch-a", "plugin_name": "prometheus_metrics", "scope": "global", "enabled": true, "config": {}},
            {"id": "prometheus-batch-b", "plugin_name": "prometheus_metrics", "scope": "global", "enabled": true, "config": {}}
        ]
    });

    let (status, body) = admin_post(&base_url, "/batch", &token, &duplicate_batch).await;
    assert_eq!(status, 400, "same-batch owners must be rejected: {body:?}");
    assert!(
        body["validation_errors"]
            .as_array()
            .is_some_and(|errors| errors.iter().any(|error| error
                .as_str()
                .is_some_and(|error| error.contains("at most one"))))
    );

    let owner = json!({
        "id": "prometheus-existing-owner",
        "plugin_name": "prometheus_metrics",
        "scope": "global",
        "enabled": true,
        "config": {}
    });
    let (status, body) = admin_post(&base_url, "/plugins/config", &token, &owner).await;
    assert_eq!(status, 201, "owner seed should succeed: {body:?}");

    let existing_conflict = json!({
        "plugin_configs": [
            {"id": "prometheus-batch-new", "plugin_name": "prometheus_metrics", "scope": "global", "enabled": true, "config": {}}
        ]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &existing_conflict).await;
    assert_eq!(
        status, 400,
        "batch must reject a persisted owner conflict: {body:?}"
    );
    assert!(
        body["validation_errors"]
            .as_array()
            .is_some_and(|errors| errors.iter().any(|error| error
                .as_str()
                .is_some_and(|error| error.contains("already owns"))))
    );
}

#[tokio::test]
async fn test_admin_create_rejects_unknown_jwt_auth_policy_keys() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    for (id, config, unknown_key) in [
        (
            "jwt-audience-typo",
            json!({"audience": ["payments-api"]}),
            "audience",
        ),
        (
            "jwt-issuer-typo",
            json!({"expected_issue": "https://issuer.example"}),
            "expected_issue",
        ),
    ] {
        let plugin = json!({
            "id": id,
            "plugin_name": "jwt_auth",
            "scope": "global",
            "enabled": true,
            "config": config
        });
        let (status, body) = admin_post(&base_url, "/plugins/config", &token, &plugin).await;

        assert_eq!(status, 400, "unknown jwt_auth key was admitted: {body}");
        assert!(
            body["error"]
                .as_str()
                .expect("admin error string")
                .contains(&format!(
                    "jwt_auth: `config`: unknown configuration key(s): {:?}",
                    format!("config.{unknown_key}")
                )),
            "unexpected admin validation response: {body}"
        );
    }
}

#[tokio::test]
async fn test_admin_create_rejects_unknown_load_testing_keys() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let plugin = json!({
        "id": "load-testing-typo",
        "plugin_name": "load_testing",
        "scope": "global",
        "enabled": true,
        "config": {
            "key": "test-load-key-0123456789abcdef!!",
            "concurrent_clients": 5,
            "duration_seconds": 10,
            "request_timeot_ms": 5000,
            "gateway_adresses": ["https://10.0.0.2:8443"]
        }
    });
    let (status, body) = admin_post(&base_url, "/plugins/config", &token, &plugin).await;

    assert_eq!(status, 400, "unknown load_testing key was admitted: {body}");
    let body_text = body.to_string();
    assert!(
        body_text.contains("unknown configuration key"),
        "unexpected admin validation response: {body}"
    );
    assert!(
        body_text.contains("config.gateway_adresses") || body_text.contains("gateway_adresses"),
        "admin response must name gateway_adresses: {body}"
    );
    assert!(
        body_text.contains("config.request_timeot_ms") || body_text.contains("request_timeot_ms"),
        "admin response must name request_timeot_ms: {body}"
    );
}

#[tokio::test]
async fn test_admin_create_rejects_unknown_compression_config_keys() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    for (id, config, needle) in [
        (
            "compression-length-typo",
            json!({"min_content_lenght": 4096}),
            "config.min_content_lenght",
        ),
        (
            "compression-gzip-typo",
            json!({"gzip_leveel": 1}),
            "config.gzip_leveel",
        ),
        (
            "compression-accept-typo",
            json!({"remove_accept_encodng": false}),
            "config.remove_accept_encodng",
        ),
    ] {
        let plugin = json!({
            "id": id,
            "plugin_name": "compression",
            "scope": "global",
            "enabled": true,
            "config": config
        });
        let (status, body) = admin_post(&base_url, "/plugins/config", &token, &plugin).await;

        assert_eq!(status, 400, "unknown compression key was admitted: {body}");
        assert!(
            body.to_string().contains(needle),
            "unexpected admin validation response: {body}"
        );
        assert!(
            body.to_string().contains("unknown configuration key"),
            "admin error must use unknown-key wording: {body}"
        );
    }
}

#[tokio::test]
async fn test_admin_create_rejects_unknown_proxy_alerts_keys() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    for (id, config, needle) in [
        (
            "proxy-alerts-enabled-typo",
            json!({
                "enabledd": false,
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
            "config.enabledd",
        ),
        (
            "proxy-alerts-rule-cross-variant",
            json!({
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "threshold_count": 10,
                    "channels": ["ops"]
                }]
            }),
            "rules[0].threshold_count",
        ),
        (
            "proxy-alerts-channel-typo",
            json!({
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x",
                        "channel_overide": "#alerts"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
            "channels.ops.channel_overide",
        ),
        (
            "proxy-alerts-enabled-wrong-type",
            json!({
                "enabled": "false",
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
            "`enabled` must be a boolean",
        ),
        (
            "proxy-alerts-max-concurrent-zero",
            json!({
                "max_concurrent_dispatches": 0,
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
            "`max_concurrent_dispatches` must be >= 1",
        ),
        (
            "proxy-alerts-min-request-count-wrong-type",
            json!({
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "min_request_count": "100",
                    "channels": ["ops"]
                }]
            }),
            "`min_request_count` must be an unsigned integer",
        ),
        (
            "proxy-alerts-quiet-hours-null",
            json!({
                "quiet_hours_utc": null,
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
            "`quiet_hours_utc` must be an array",
        ),
        (
            "proxy-alerts-unused-default-resolved-window-out-of-range",
            json!({
                "default_resolved_window_seconds": 4,
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"],
                    "recovery": {"resolved_window_seconds": 300}
                }]
            }),
            "`default_resolved_window_seconds` must be in [5, 86400]",
        ),
    ] {
        let plugin = json!({
            "id": id,
            "plugin_name": "proxy_alerts",
            "scope": "global",
            "enabled": true,
            "config": config
        });
        let (status, body) = admin_post(&base_url, "/plugins/config", &token, &plugin).await;

        assert_eq!(
            status, 400,
            "invalid proxy_alerts config was admitted: {body}"
        );
        assert!(
            body.to_string().contains(needle),
            "unexpected admin validation response for {needle}: {body}"
        );
    }
}

#[tokio::test]
async fn test_admin_create_rejects_unknown_mesh_route_dispatch_nested_policy_keys() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    for (id, config) in [
        (
            "mesh-route-reject-typo",
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"upstream_id": "api"}
                }],
                "reject_unmtached": true
            }),
        ),
        (
            "mesh-route-retry-typo",
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"upstream_id": "api"},
                    "retry": {"max_retry": 2}
                }]
            }),
        ),
        (
            "mesh-route-backend-tls-typo",
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {
                        "backend_host": "api.internal",
                        "backend_port": 443,
                        "backend_tls": {"client_certpath": "/tls/client.pem"}
                    }
                }]
            }),
        ),
    ] {
        let plugin = json!({
            "id": id,
            "plugin_name": "mesh_route_dispatch",
            "scope": "global",
            "enabled": true,
            "config": config
        });
        let (status, body) = admin_post(&base_url, "/plugins/config", &token, &plugin).await;

        assert_eq!(
            status, 400,
            "unknown mesh_route_dispatch nested key was admitted: {body}"
        );
        assert!(
            body.to_string().contains("unknown field"),
            "unexpected admin validation response: {body}"
        );
    }
}

#[tokio::test]
async fn test_admin_create_rejects_malformed_correlation_id_configs() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    for (id, config, expected_error) in [
        (
            "correlation-non-object",
            json!([]),
            "correlation_id: config must be a JSON object",
        ),
        (
            "correlation-unknown-key",
            json!({"echo_downsteam": false}),
            "correlation_id: `config`: unknown configuration key(s): \"config.echo_downsteam\"",
        ),
        (
            "correlation-managed-header",
            json!({"header_name": "Content-Length"}),
            "correlation_id: `header_name` is protocol-managed",
        ),
        (
            "correlation-internal-grpc-web-marker",
            json!({"header_name": "X-Grpc-Web-Mode"}),
            "correlation_id: `header_name` is protocol-managed",
        ),
        (
            "correlation-internal-compression-marker",
            json!({"header_name": "X-Ferrum-Original-Content-Encoding"}),
            "correlation_id: `header_name` is protocol-managed",
        ),
        (
            "correlation-early-data-marker",
            json!({"header_name": "Early-Data"}),
            "correlation_id: `header_name` is protocol-managed",
        ),
        (
            "correlation-traceparent",
            json!({"header_name": "Traceparent"}),
            "correlation_id: `header_name` is protocol-managed",
        ),
        (
            "correlation-tracestate",
            json!({"header_name": "Tracestate"}),
            "correlation_id: `header_name` is protocol-managed",
        ),
        (
            "correlation-credential-header",
            json!({"header_name": "Authorization"}),
            "correlation_id: `header_name` is protocol-managed or security-sensitive",
        ),
    ] {
        let plugin = json!({
            "id": id,
            "plugin_name": "correlation_id",
            "scope": "global",
            "enabled": true,
            "config": config
        });
        let (status, body) = admin_post(&base_url, "/plugins/config", &token, &plugin).await;

        assert_eq!(
            status, 400,
            "malformed correlation config was admitted: {body}"
        );
        assert!(
            body["error"]
                .as_str()
                .expect("admin error string")
                .contains(expected_error),
            "unexpected admin validation response: {body}"
        );
    }
}

#[tokio::test]
async fn batch_admission_rejects_duplicate_effective_correlation_headers() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let candidate = json!({
        "proxies": [{
            "id": "duplicate-correlation-proxy",
            "listen_path": "/duplicate-correlation",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true,
            "plugins": [
                {"plugin_config_id": "duplicate-correlation-first"},
                {"plugin_config_id": "duplicate-correlation-second"}
            ]
        }],
        "plugin_configs": [
            {
                "id": "duplicate-correlation-first",
                "plugin_name": "correlation_id",
                "scope": "proxy",
                "proxy_id": "duplicate-correlation-proxy",
                "enabled": true,
                "config": {}
            },
            {
                "id": "duplicate-correlation-second",
                "plugin_name": "correlation_id",
                "scope": "proxy",
                "proxy_id": "duplicate-correlation-proxy",
                "enabled": true,
                "priority_override": 75,
                "config": {"header_name": " X-Request-ID "}
            }
        ]
    });

    let (status, body) = admin_post(&base_url, "/batch", &token, &candidate).await;

    assert_eq!(
        status, 400,
        "duplicate correlation writers were admitted: {body}"
    );
    assert!(
        body.to_string().contains("duplicate effective header_name"),
        "unexpected duplicate-correlation admission response: {body}"
    );
}

#[tokio::test]
async fn batch_admission_rejects_equal_effective_correlation_priorities() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let candidate = json!({
        "proxies": [{
            "id": "equal-correlation-priority-proxy",
            "listen_path": "/equal-correlation-priority",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true,
            "plugins": [
                {"plugin_config_id": "equal-correlation-priority-first"},
                {"plugin_config_id": "equal-correlation-priority-second"}
            ]
        }],
        "plugin_configs": [
            {
                "id": "equal-correlation-priority-first",
                "plugin_name": "correlation_id",
                "scope": "proxy",
                "proxy_id": "equal-correlation-priority-proxy",
                "enabled": true,
                "config": {"header_name": "x-internal-request-id"}
            },
            {
                "id": "equal-correlation-priority-second",
                "plugin_name": "correlation_id",
                "scope": "proxy",
                "proxy_id": "equal-correlation-priority-proxy",
                "enabled": true,
                "config": {"header_name": "x-external-request-id"}
            }
        ]
    });

    let (status, body) = admin_post(&base_url, "/batch", &token, &candidate).await;

    assert_eq!(
        status, 400,
        "equal correlation priorities were admitted: {body}"
    );
    assert!(
        body.to_string()
            .contains(r#"duplicate effective priority \"50\""#),
        "unexpected correlation-priority admission response: {body}"
    );
}

#[tokio::test]
async fn test_admin_create_rejects_unknown_ai_prompt_compressor_policy_keys() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    for (index, (unknown_key, config)) in [
        ("compress_role", json!({"compress_role": ["system"]})),
        ("target_rato", json!({"target_rato": 0.9})),
        ("min_content_token", json!({"min_content_token": 10})),
        ("max_scan_byte", json!({"max_scan_byte": 4096})),
        ("preserve_tags", json!({"preserve_tags": "keep"})),
    ]
    .into_iter()
    .enumerate()
    {
        let plugin = json!({
            "id": format!("prompt-compressor-typo-{index}"),
            "plugin_name": "ai_prompt_compressor",
            "scope": "global",
            "enabled": true,
            "config": config
        });
        let (status, body) = admin_post(&base_url, "/plugins/config", &token, &plugin).await;

        assert_eq!(status, 400, "unknown compressor key was admitted: {body}");
        let error = body["error"].as_str().expect("admin error string");
        assert!(
            error.contains(&format!(
                "ai_prompt_compressor: `config`: unknown configuration key(s): {:?}",
                format!("config.{unknown_key}")
            )),
            "unexpected admin validation response: {body}"
        );
    }
}

#[tokio::test]
async fn test_admin_create_rejects_invalid_ai_stream_router_policy_config() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    for (id, config, expected) in [
        (
            "stream-router-enabled-typo",
            json!({
                "enabeld": false,
                "providers": [{
                    "name": "openai",
                    "provider_type": "openai",
                    "endpoint": "https://api.openai.com/v1/chat/completions",
                    "api_key": "sk-test",
                    "model_patterns": ["gpt-*"]
                }]
            }),
            &["unknown configuration key", "config.enabeld"][..],
        ),
        (
            "stream-router-provider-typo",
            json!({
                "providers": [{
                    "name": "openai",
                    "provider_type": "openai",
                    "endpoint": "https://api.openai.com/v1/chat/completions",
                    "api_key": "sk-test",
                    "model_patterns": ["gpt-*"],
                    "inherit_backend_tl": true
                }]
            }),
            &[
                "unknown configuration key",
                "config.providers[0].inherit_backend_tl",
            ][..],
        ),
        (
            "stream-router-fallback-block",
            json!({
                "providers": [{
                    "name": "openai",
                    "provider_type": "openai",
                    "endpoint": "https://api.openai.com/v1/chat/completions",
                    "api_key": "sk-test",
                    "model_patterns": ["gpt-*"]
                }],
                "fallback": {"max_attempts": 3}
            }),
            &[
                "unsupported field `fallback`",
                "provider fallback is not implemented",
            ][..],
        ),
    ] {
        let plugin = json!({
            "id": id,
            "plugin_name": "ai_stream_router",
            "scope": "global",
            "enabled": true,
            "config": config
        });
        let (status, body) = admin_post(&base_url, "/plugins/config", &token, &plugin).await;

        assert_eq!(
            status, 400,
            "unknown ai_stream_router key was admitted: {body}"
        );
        let body_text = body.to_string();
        assert!(
            expected.iter().all(|needle| body_text.contains(needle)),
            "unexpected admin validation response: {body_text}"
        );
    }
}

#[tokio::test]
async fn test_admin_create_rejects_unknown_adaptive_concurrency_policy_keys() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let plugin = json!({
        "id": "adaptive-limit-typo",
        "plugin_name": "adaptive_concurrency",
        "scope": "global",
        "enabled": true,
        "config": {"max_limt": 32}
    });

    let (status, body) = admin_post(&base_url, "/plugins/config", &token, &plugin).await;
    assert_eq!(status, 400, "unknown adaptive key was admitted: {body}");
    assert!(
        body["error"]
            .as_str()
            .expect("admin error string")
            .contains(
                "adaptive_concurrency: `config`: unknown configuration key(s): \"config.max_limt\""
            ),
        "unexpected admin validation response: {body}"
    );
}

#[tokio::test]
async fn test_batch_create_proxy_and_proxy_plugin_association_same_request() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let batch = json!({
        "proxies": [
            {
                "id": "assoc-proxy",
                "listen_path": "/assoc",
                "backend_scheme": "http",
                "backend_host": "localhost",
                "backend_port": 8080,
                "strip_listen_path": true,
                "plugins": [{"plugin_config_id": "assoc-pc"}]
            }
        ],
        "plugin_configs": [
            {
                "id": "assoc-pc",
                "plugin_name": "key_auth",
                "scope": "proxy",
                "proxy_id": "assoc-proxy",
                "enabled": true,
                "config": {"key_location": "header:X-API-Key"}
            }
        ]
    });

    let (status, body) = admin_post(&base_url, "/batch", &token, &batch).await;
    assert_eq!(status, 201, "Batch create failed: {:?}", body);
    assert_eq!(body["created"]["proxies"], 1);
    assert_eq!(body["created"]["plugin_configs"], 1);

    let (status, proxy_body, _) = admin_get(&base_url, "/proxies/assoc-proxy", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(proxy_body["plugins"][0]["plugin_config_id"], "assoc-pc");
}

#[tokio::test]
async fn test_batch_create_read_only_rejected() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let batch = json!({"consumers": [{"id": "c1", "username": "u1"}]});
    let (status, body) = admin_post(&base_url, "/batch", &token, &batch).await;
    assert_eq!(status, 403);
    assert!(body["error"].as_str().unwrap().contains("read-only"));
}

#[tokio::test]
async fn test_batch_create_empty_request() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Empty batch — all zero counts
    let (status, body) = admin_post(&base_url, "/batch", &token, &json!({})).await;
    assert_eq!(status, 201);
    assert_eq!(body["created"]["proxies"], 0);
    assert_eq!(body["created"]["consumers"], 0);
    assert_eq!(body["created"]["plugin_configs"], 0);
    assert_eq!(body["created"]["upstreams"], 0);
}

// ---- Backup & Restore Tests ----

#[tokio::test]
async fn test_backup_returns_full_config() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Seed some data via batch
    let seed = json!({
        "consumers": [
            {"id": "bc1", "username": "backup_user1", "credentials": {}},
            {"id": "bc2", "username": "backup_user2", "credentials": {}}
        ],
        "upstreams": [
            {"id": "bu1", "name": "backup_upstream", "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]}
        ],
        "proxies": [
            {"id": "bp1", "listen_path": "/backup1", "backend_scheme": "http", "backend_host": "localhost", "backend_port": 8080, "strip_listen_path": true, "upstream_id": "bu1"}
        ],
        "plugin_configs": [
            {"id": "bpc1", "plugin_name": "rate_limiting", "scope": "global", "enabled": true, "config": {"limits": [{"scope": "default", "window_seconds": 60, "max_requests": 100}]}}
        ]
    });
    let (status, _) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201);

    // Backup
    let (status, body, data_source) = admin_get(&base_url, "/backup", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(data_source.as_deref(), Some("database"));

    // Verify counts
    assert_eq!(body["counts"]["consumers"], 2);
    assert_eq!(body["counts"]["upstreams"], 1);
    assert_eq!(body["counts"]["proxies"], 1);
    assert_eq!(body["counts"]["plugin_configs"], 1);
    assert_eq!(body["counts"]["api_specs"], 0);
    assert_eq!(body["api_specs"]["section_version"], "2");
    assert!(body["api_specs"]["items"].as_array().unwrap().is_empty());

    // Verify actual data
    assert_eq!(body["proxies"].as_array().unwrap().len(), 1);
    assert_eq!(body["consumers"].as_array().unwrap().len(), 2);
    assert_eq!(body["upstreams"].as_array().unwrap().len(), 1);
    assert_eq!(body["plugin_configs"].as_array().unwrap().len(), 1);

    // Verify metadata
    assert!(body["exported_at"].is_string());
    assert_eq!(body["version"], "1");
}

#[tokio::test]
async fn test_backup_empty_config() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/backup", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(body["counts"]["proxies"], 0);
    assert_eq!(body["counts"]["consumers"], 0);
    assert_eq!(body["counts"]["plugin_configs"], 0);
    assert_eq!(body["counts"]["upstreams"], 0);
}

#[tokio::test]
async fn test_backup_resource_filter() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Seed data with all resource types
    let seed = json!({
        "consumers": [
            {"id": "fc1", "username": "filter_user", "credentials": {}}
        ],
        "upstreams": [
            {"id": "fu1", "name": "filter_upstream", "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]}
        ],
        "proxies": [
            {"id": "fp1", "listen_path": "/filter", "backend_scheme": "http", "backend_host": "localhost", "backend_port": 8080, "strip_listen_path": true}
        ],
        "plugin_configs": [
            {"id": "fpc1", "plugin_name": "rate_limiting", "scope": "global", "enabled": true, "config": {"limits": [{"scope": "default", "window_seconds": 60, "max_requests": 100}]}}
        ]
    });
    let (status, _) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201);

    // Backup only proxies and upstreams
    let (status, body, _) =
        admin_get(&base_url, "/backup?resources=proxies,upstreams", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(body["counts"]["proxies"], 1);
    assert_eq!(body["counts"]["upstreams"], 1);
    assert_eq!(body["counts"]["consumers"], 0);
    assert_eq!(body["counts"]["plugin_configs"], 0);
    assert!(body["proxies"].as_array().unwrap().len() == 1);
    assert!(body["consumers"].as_array().unwrap().is_empty());

    // Backup only consumers
    let (status, body, _) = admin_get(&base_url, "/backup?resources=consumers", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(body["counts"]["consumers"], 1);
    assert_eq!(body["counts"]["proxies"], 0);

    // api_specs without owning/generated resource classes must fail closed
    // with 400 before emitting a self-invalid backup artifact.
    let (status, body, _) = admin_get(&base_url, "/backup?resources=api_specs", &token).await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(
        body["error"].as_str(),
        Some(
            "Filtered backups that include api_specs must also include proxies, upstreams, and plugin_configs"
        )
    );
    assert!(body.get("proxies").is_none());
    assert!(body.get("api_specs").is_none());

    let (status, body, _) = admin_get(
        &base_url,
        "/backup?resources=api_specs,proxies,upstreams",
        &token,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(
        body["error"].as_str(),
        Some(
            "Filtered backups that include api_specs must also include proxies, upstreams, and plugin_configs"
        )
    );

    // Complete api_specs dependency set is allowed (consumers optional).
    let (status, body, _) = admin_get(
        &base_url,
        "/backup?resources=api_specs,proxies,upstreams,plugin_configs",
        &token,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(body["counts"]["proxies"], 1);
    assert_eq!(body["counts"]["upstreams"], 1);
    assert_eq!(body["counts"]["plugin_configs"], 1);
    assert_eq!(body["counts"]["consumers"], 0);
    assert_eq!(body["api_specs"]["section_version"], "2");
}

#[tokio::test]
async fn backup_with_api_specs_serializes_through_namespace_admission() {
    use std::time::Duration;

    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Hold the same local admission mutex the durable guard acquires first.
    let held = ferrum_edge::_test_support::lock_namespace_config_admission_for_test("ferrum").await;
    let client = reqwest::Client::new();
    let mut blocked = tokio::spawn({
        let base_url = base_url.clone();
        let token = token.clone();
        async move {
            client
                .get(format!("{base_url}/backup"))
                .header("Authorization", format!("Bearer {token}"))
                .send()
                .await
        }
    });

    assert!(
        tokio::time::timeout(Duration::from_millis(150), &mut blocked)
            .await
            .is_err(),
        "full backup that emits api_specs must wait on namespace config admission"
    );

    // Filtered omit of api_specs does not take the guard and must proceed.
    let (status, body, _) = admin_get(&base_url, "/backup?resources=proxies", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "filtered omit of api_specs must not require admission: {body:?}"
    );
    assert_eq!(body["source"], "database");
    assert_eq!(body["api_specs"]["items"].as_array().unwrap().len(), 0);

    drop(held);
    let response = tokio::time::timeout(Duration::from_secs(5), blocked)
        .await
        .expect("backup completes after admission release")
        .expect("backup task joins")
        .expect("backup HTTP succeeds");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: Value = response.json().await.expect("backup JSON");
    assert_eq!(body["source"], "database");
    assert_eq!(body["api_specs"]["section_version"], "2");
}

#[tokio::test]
async fn backup_api_specs_fails_closed_when_admission_lease_cannot_be_acquired() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("backup_admission.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("connect sqlite");
    let pool = db.pool();
    let state = db_admin_state(&tc, db, None);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Remove the durable lease table so acquisition fails closed (Err), rather
    // than contending (None → retry). Resource-filtered omit must still work.
    sqlx::query("DROP TABLE config_admission_locks")
        .execute(&pool)
        .await
        .expect("drop admission lease table");

    let (status, body, _) = admin_get(&base_url, "/backup", &token).await;
    assert_eq!(status, reqwest::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        body["error"].as_str(),
        Some("Backup aborted: config admission unavailable")
    );
    assert!(
        body.get("proxies").is_none(),
        "acquisition failure must not emit a backup body: {body:?}"
    );
    assert!(
        !body.to_string().contains("config_admission_locks")
            && !body.to_string().contains("sqlite")
            && !body.to_string().contains(&db_url),
        "admission failure must stay redacted: {body:?}"
    );

    let (status, body, _) = admin_get(&base_url, "/backup?resources=proxies", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "filtered omit of api_specs must not require the lease table: {body:?}"
    );
    assert_eq!(body["source"], "database");
}

#[tokio::test]
async fn backup_admission_lease_loss_is_observed_fail_closed() {
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("backup_loss.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("connect sqlite");
    let db: Arc<dyn ferrum_edge::config::db_backend::DatabaseBackend> = Arc::new(db);

    let guard = ferrum_edge::_test_support::lock_namespace_config_admission_db_for_test(
        db.clone(),
        "ferrum",
    )
    .await
    .expect("acquire admission for loss probe");

    // Loss after the export future completes must surface as Lost (the same
    // completion arm handle_backup maps to 503 without emitting the body).
    let completion = guard
        .run_to_completion_while_held(async {
            guard.force_lose();
            "assembled-backup-body"
        })
        .await
        .expect("observer runs");
    match completion {
        ferrum_edge::_test_support::TestNamespaceConfigAdmissionCompletion::Lost(body) => {
            assert_eq!(body, "assembled-backup-body");
        }
        ferrum_edge::_test_support::TestNamespaceConfigAdmissionCompletion::Held(_) => {
            panic!("forced lease loss must not report Held");
        }
    }

    // Loss before work starts fails closed without producing a body.
    let before = guard
        .run_to_completion_while_held(async { "should-not-run" })
        .await;
    assert!(
        before.is_err(),
        "lost lease before export must fail closed: {before:?}"
    );
}

/// Every kind of admin write that takes the namespace config admission lease:
/// two CRUD resources (proxies have their own error mapping), batch, and
/// restore with and without this namespace's registry row.
fn namespace_admission_writes(
    namespace: &str,
) -> Vec<(reqwest::Method, &'static str, Option<Value>)> {
    use reqwest::Method;

    let proxy = json!({
        "id": "lease-proxy",
        "listen_path": "/lease",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080
    });
    let upstream = json!({
        "id": "lease-upstream",
        "targets": [{"host": "localhost", "port": 8080, "weight": 1}]
    });
    let batch = json!({"proxies": [proxy.clone()]});
    let mut registry_restore = batch.clone();
    registry_restore["namespace_registry"] = json!({
        "section_version": "1",
        "name": namespace,
        "description": "restored"
    });
    vec![
        (Method::POST, "/proxies", Some(proxy.clone())),
        (Method::PUT, "/proxies/lease-proxy", Some(proxy)),
        (Method::DELETE, "/proxies/lease-proxy", None),
        (Method::POST, "/upstreams", Some(upstream.clone())),
        (Method::PUT, "/upstreams/lease-upstream", Some(upstream)),
        (Method::DELETE, "/upstreams/lease-upstream", None),
        (Method::POST, "/batch", Some(batch.clone())),
        (Method::POST, "/restore?confirm=true", Some(batch)),
        (
            Method::POST,
            "/restore?confirm=true",
            Some(registry_restore),
        ),
    ]
}

/// Send one admin write scoped to `namespace`; returns the status, the body,
/// and the `Retry-After` header.
async fn admin_write_in_namespace(
    base_url: &str,
    token: &str,
    namespace: &str,
    (method, path, body): (reqwest::Method, &str, Option<Value>),
) -> (u16, Value, Option<String>) {
    let mut request = reqwest::Client::new()
        .request(method, format!("{base_url}{path}"))
        .header("Authorization", format!("Bearer {token}"))
        .header("X-Ferrum-Namespace", namespace);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    let retry_after = response
        .headers()
        .get("Retry-After")
        .map(|value| value.to_str().unwrap().to_string());
    let body: Value = response.json().await.unwrap();
    (status, body, retry_after)
}

#[tokio::test]
async fn namespace_lease_contention_returns_the_retryable_admission_refusal() {
    // The shortened wait applies to this namespace in the whole test process,
    // so no other test may use the name.
    let namespace = "lease-contention-refusal";
    ferrum_edge::_test_support::set_namespace_config_admission_max_wait_for_test(
        namespace,
        std::time::Duration::ZERO,
    );
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let db = state.db.as_ref().unwrap().clone();
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Another process holds the durable lease.
    db.try_acquire_namespace_config_admission_lease(namespace, "other-writer")
        .await
        .expect("lease acquisition succeeds")
        .expect("lease is free");

    for write in namespace_admission_writes(namespace) {
        let label = format!("{} {}", write.0, write.1);
        let (status, body, retry_after) =
            admin_write_in_namespace(&base_url, &token, namespace, write).await;
        assert_eq!(status, 503, "{label}: {body}");
        assert_eq!(
            body,
            json!({"error": "Namespace mutation is temporarily unavailable; retry later"}),
            "{label} must report contention, not a database outage"
        );
        assert_eq!(retry_after.as_deref(), Some("1"), "{label}: {body}");
    }
}

#[tokio::test]
async fn namespace_lease_storage_failure_is_not_reported_as_contention() {
    let namespace = "lease-storage-failure";
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("lease_storage_failure.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("connect sqlite");
    let pool = db.pool();
    let state = db_admin_state(&tc, db, None);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Without its table the lease query itself fails, which is a datastore
    // failure and not another writer holding the lease.
    sqlx::query("DROP TABLE config_admission_locks")
        .execute(&pool)
        .await
        .expect("drop admission lease table");

    for write in namespace_admission_writes(namespace) {
        let label = format!("{} {}", write.0, write.1);
        let expected = match write.1 {
            "/batch" => json!({"error": "Config admission unavailable"}),
            "/restore?confirm=true" => json!({
                "error": "Restore aborted: config admission unavailable. Existing config was NOT deleted.",
                "failure_class": "connectivity"
            }),
            _ => json!({"error": "Database unavailable — operation failed"}),
        };
        let (status, body, retry_after) =
            admin_write_in_namespace(&base_url, &token, namespace, write).await;
        assert_eq!(status, 503, "{label}: {body}");
        assert_eq!(body, expected, "{label}");
        assert_eq!(retry_after, None, "{label}: {body}");
    }
}

#[tokio::test]
async fn test_restore_requires_confirm() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Without ?confirm=true
    let (status, body) = admin_post(&base_url, "/restore", &token, &json!({})).await;
    assert_eq!(status, 400);
    assert!(body["error"].as_str().unwrap().contains("confirm=true"));
}

#[tokio::test]
async fn test_restore_rejects_invalid_plugin_config_before_delete() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let seed = json!({
        "proxies": [
            {"id": "restore-keep", "listen_path": "/keep", "backend_scheme": "http", "backend_host": "localhost", "backend_port": 8080, "strip_listen_path": true}
        ]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201, "Seed failed: {:?}", body);

    let restore_payload = json!({
        "proxies": [
            {"id": "restore-new", "listen_path": "/new", "backend_scheme": "http", "backend_host": "localhost", "backend_port": 8080, "strip_listen_path": true}
        ],
        "plugin_configs": [{
            "id": "bad-mrd",
            "plugin_name": "mesh_route_dispatch",
            "scope": "proxy",
            "proxy_id": "restore-new",
            "enabled": true,
            "config": {
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {
                        "backend_tls": {"verify_server_cert": false}
                    }
                }]
            }
        }]
    });
    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &restore_payload).await;

    assert_eq!(
        status, 400,
        "Invalid plugin restore should fail: {:?}",
        body
    );
    let errors = body["validation_errors"]
        .as_array()
        .expect("validation errors");
    assert!(
        errors
            .iter()
            .any(|e| e.as_str().unwrap_or("").contains("mesh_route_dispatch")),
        "expected plugin validation error: {:?}",
        body
    );

    let (status, _, _) = admin_get(&base_url, "/proxies/restore-keep", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "restore validation must happen before destructive delete"
    );
}

/// Duplicate proxy/upstream names are refused by `POST /batch`, file mode, and
/// a unique `(namespace, name)` index in every backend. Restore must refuse
/// them too, before the namespace clear, or the payload wipes the namespace and
/// only then fails inside persistence (issue #4265).
#[tokio::test]
async fn restore_rejects_duplicate_proxy_and_upstream_names_before_delete() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let seed = json!({
        "proxies": [
            {"id": "dupname-keep", "listen_path": "/dupname-keep", "backend_scheme": "http", "backend_host": "localhost", "backend_port": 8080, "strip_listen_path": true}
        ]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201, "Seed failed: {body:?}");

    let restore_payload = json!({
        "upstreams": [
            {"id": "dupname-u1", "name": "shared_upstream", "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]},
            {"id": "dupname-u2", "name": "shared_upstream", "targets": [{"host": "10.0.0.2", "port": 8080, "weight": 100}]}
        ],
        "proxies": [
            {"id": "dupname-p1", "name": "shared_proxy", "listen_path": "/dupname-1", "backend_scheme": "http", "backend_host": "localhost", "backend_port": 8080, "strip_listen_path": true},
            {"id": "dupname-p2", "name": "shared_proxy", "listen_path": "/dupname-2", "backend_scheme": "http", "backend_host": "localhost", "backend_port": 8080, "strip_listen_path": true}
        ]
    });
    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &restore_payload).await;
    assert_eq!(status, 400, "duplicate names were admitted: {body:?}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("existing config was NOT deleted"),
        "restore must refuse before the clear: {body:?}"
    );
    let errors = body["validation_errors"].to_string();
    assert!(
        errors.contains(r#"Duplicate proxy name \"shared_proxy\""#),
        "expected the duplicate proxy-name diagnostic: {body:?}"
    );
    assert!(
        errors.contains(r#"Duplicate upstream name \"shared_upstream\""#),
        "expected the duplicate upstream-name diagnostic: {body:?}"
    );

    // The same payload is refused by batch, so the two admission paths stay pinned.
    let (status, body) = admin_post(&base_url, "/batch", &token, &restore_payload).await;
    assert_eq!(
        status, 400,
        "batch must refuse duplicate names too: {body:?}"
    );

    let (status, _, _) = admin_get(&base_url, "/proxies/dupname-keep", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "duplicate-name refusal must leave the namespace intact"
    );
}

/// An enabled `mtls_auth` instance on a stream proxy that terminates no TLS can
/// never receive a client certificate, so it rejects every connection with 401.
/// Restore was the only write path that could persist that shape (issue #4282).
#[tokio::test]
async fn restore_rejects_incompatible_stream_mtls_auth_before_delete() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let seed = json!({
        "proxies": [
            {"id": "mtls-compat-keep", "listen_path": "/mtls-compat-keep", "backend_scheme": "http", "backend_host": "localhost", "backend_port": 8080, "strip_listen_path": true}
        ]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201, "Seed failed: {body:?}");

    let incompatible = json!({
        "proxies": [{
            "id": "mtls-compat-stream",
            "backend_scheme": "tcp",
            "backend_host": "localhost",
            "backend_port": 5432,
            "listen_port": 19071,
            "frontend_tls": false,
            "plugins": [{"plugin_config_id": "mtls-compat-policy"}]
        }],
        "plugin_configs": [{
            "id": "mtls-compat-policy",
            "plugin_name": "mtls_auth",
            "scope": "proxy",
            "proxy_id": "mtls-compat-stream",
            "enabled": true,
            "config": {"cert_field": "san_dns"}
        }]
    });
    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &incompatible).await;
    assert_eq!(
        status, 400,
        "incompatible stream mTLS was admitted: {body:?}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("existing config was NOT deleted"),
        "restore must refuse before the clear: {body:?}"
    );
    assert!(
        body["validation_errors"]
            .to_string()
            .contains("cannot use `mtls_auth` PluginConfig"),
        "expected the mTLS transport-compatibility diagnostic: {body:?}"
    );

    let (status, body) = admin_post(&base_url, "/batch", &token, &incompatible).await;
    assert_eq!(status, 400, "batch must refuse the same shape: {body:?}");
    assert!(
        body.to_string()
            .contains("cannot use `mtls_auth` PluginConfig"),
        "batch and restore must share the mTLS compatibility contract: {body:?}"
    );

    let (status, _, _) = admin_get(&base_url, "/proxies/mtls-compat-keep", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "mTLS compatibility refusal must leave the namespace intact"
    );
}

/// A disabled plugin row skips the pipeline's `PluginConfigs` step, so restore
/// could persist a plugin_config the admin API can neither create nor ever
/// enable. Name and definition admission must be unconditional (issue #4283).
#[tokio::test]
async fn restore_rejects_disabled_plugin_config_with_unknown_name_before_delete() {
    let tc = TestConfig::default();
    let (mut state, _dir) = create_db_admin_state(&tc).await;
    state.backend_allow_ips = ferrum_edge::config::BackendEgressPolicy::from_env(
        ferrum_edge::config::BackendAllowIps::Both,
        "",
        "",
        true,
    )
    .expect("default deny policy is valid");
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let seed = json!({
        "proxies": [
            {"id": "disabled-plugin-keep", "listen_path": "/disabled-plugin-keep", "backend_scheme": "http", "backend_host": "localhost", "backend_port": 8080, "strip_listen_path": true}
        ]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201, "Seed failed: {body:?}");

    let unknown_disabled = json!({
        "plugin_configs": [{
            "id": "restore-unknown-disabled",
            "plugin_name": "does_not_exist",
            "scope": "global",
            "enabled": false,
            "config": {"staged": true}
        }]
    });
    let (status, body) = admin_post(
        &base_url,
        "/restore?confirm=true",
        &token,
        &unknown_disabled,
    )
    .await;
    assert_eq!(
        status, 400,
        "unknown disabled plugin was admitted: {body:?}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("existing config was NOT deleted"),
        "restore must refuse before the clear: {body:?}"
    );
    assert!(
        body["validation_errors"]
            .to_string()
            .contains("unknown plugin name 'does_not_exist'"),
        "expected the unknown plugin-name diagnostic: {body:?}"
    );

    // Batch already refuses this payload; the assertion keeps the two pinned.
    let (status, body) = admin_post(&base_url, "/batch", &token, &unknown_disabled).await;
    assert_eq!(
        status, 400,
        "batch must refuse the unknown disabled plugin: {body:?}"
    );
    // Issue #7216: the unknown name is reported once, not a second time by
    // the definition check as an "invalid config".
    let errors = body["validation_errors"].to_string();
    assert!(
        errors.contains("unknown plugin name 'does_not_exist'"),
        "{body:?}"
    );
    assert!(
        !errors.contains("invalid config: Unknown plugin name"),
        "unknown plugin name reported twice: {body:?}"
    );

    // A disabled config-graph participant keeps its policy screening on both
    // paths: the definition is admitted or refused identically.
    let denied_disabled = json!({
        "plugin_configs": [
            {
                "id": "restore-disabled-schema",
                "plugin_name": "transaction_log_schema",
                "scope": "global",
                "enabled": true,
                "config": {"schemas": {"staged": {}}}
            },
            {
                "id": "restore-disabled-denied",
                "plugin_name": "rate_limiting",
                "scope": "global",
                "enabled": false,
                "config": {
                    "window_seconds": 60,
                    "max_requests": 10,
                    "sync_mode": "redis",
                    "redis_url": "redis://169.254.169.254:6379/0",
                    "schema_ref": "staged"
                }
            }
        ]
    });
    let (restore_status, restore_body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &denied_disabled).await;
    let (batch_status, batch_body) =
        admin_post(&base_url, "/batch", &token, &denied_disabled).await;
    assert_eq!(
        batch_status, 400,
        "batch must screen a disabled graph participant: {batch_body:?}"
    );
    assert!(
        batch_body
            .to_string()
            .contains("redis_url IP 169.254.169.254 denied"),
        "expected batch egress denial diagnostic: {batch_body:?}"
    );
    assert_eq!(
        restore_status, 400,
        "restore must screen a disabled graph participant like batch does: {restore_body:?}"
    );
    assert!(
        restore_body
            .to_string()
            .contains("redis_url IP 169.254.169.254 denied"),
        "expected restore egress denial diagnostic: {restore_body:?}"
    );

    let (status, _, _) = admin_get(&base_url, "/proxies/disabled-plugin-keep", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "plugin admission refusal must leave the namespace intact"
    );
}

#[tokio::test]
async fn plugin_delete_rejects_revealing_global_body_transformer_beside_hmac() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let seed = json!({
        "proxies": [{
            "id": "delete-shadow-proxy",
            "listen_path": "/delete-shadow",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true,
            "plugins": [
                {"plugin_config_id": "delete-shadow-hmac"},
                {"plugin_config_id": "delete-shadow-scoped-transformer"}
            ]
        }],
        "plugin_configs": [
            {
                "id": "delete-shadow-global-transformer",
                "plugin_name": "request_transformer",
                "scope": "global",
                "enabled": true,
                "config": {"rules": [{
                    "operation": "add",
                    "target": "body",
                    "key": "gateway",
                    "value": "ferrum"
                }]}
            },
            {
                "id": "delete-shadow-scoped-transformer",
                "plugin_name": "request_transformer",
                "scope": "proxy",
                "proxy_id": "delete-shadow-proxy",
                "enabled": true,
                "config": {"rules": [{
                    "operation": "add",
                    "target": "header",
                    "key": "X-Gateway",
                    "value": "ferrum"
                }]}
            },
            {
                "id": "delete-shadow-hmac",
                "plugin_name": "hmac_auth",
                "scope": "proxy",
                "proxy_id": "delete-shadow-proxy",
                "enabled": true,
                "config": {"clock_skew_seconds": 300, "replay_scope": "process"}
            }
        ]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(
        status, 201,
        "safe shadowed composition seed failed: {body:?}"
    );

    let (status, body) = admin_delete(
        &base_url,
        "/plugins/config/delete-shadow-scoped-transformer?expected_proxy_ids=delete-shadow-proxy",
        &token,
    )
    .await;

    assert_eq!(status, 400, "unsafe plugin deletion was admitted: {body:?}");
    assert!(
        body.to_string()
            .contains("hmac_auth cannot be combined with request-body transformer"),
        "unexpected deletion validation response: {body:?}"
    );
    let (status, _, _) = admin_get(
        &base_url,
        "/plugins/config/delete-shadow-scoped-transformer",
        &token,
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "rejected deletion must retain the shadowing plugin"
    );
}

#[tokio::test]
async fn hmac_composition_admission_is_namespace_scoped() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let client = reqwest::Client::new();
    let tenant_a = client
        .post(format!("{base_url}/plugins/config"))
        .header("Authorization", format!("Bearer {token}"))
        .header("X-Ferrum-Namespace", "tenant-a")
        .json(&json!({
            "id": "tenant-a-global-hmac",
            "plugin_name": "hmac_auth",
            "scope": "global",
            "enabled": true,
            "config": {"clock_skew_seconds": 300, "replay_scope": "process"}
        }))
        .send()
        .await
        .expect("create tenant-a HMAC plugin");
    assert_eq!(tenant_a.status(), reqwest::StatusCode::CREATED);

    let tenant_b = client
        .post(format!("{base_url}/plugins/config"))
        .header("Authorization", format!("Bearer {token}"))
        .header("X-Ferrum-Namespace", "tenant-b")
        .json(&json!({
            "id": "tenant-b-global-transformer",
            "plugin_name": "request_transformer",
            "scope": "global",
            "enabled": true,
            "config": {"rules": [{
                "operation": "add",
                "target": "body",
                "key": "gateway",
                "value": "ferrum"
            }]}
        }))
        .send()
        .await
        .expect("create tenant-b request transformer");
    let status = tenant_b.status();
    let body: Value = tenant_b.json().await.expect("tenant-b response body");

    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "plugins in distinct runtime namespace slices must not conflict: {body:?}"
    );
}

#[tokio::test]
async fn admin_rejects_custom_request_body_transformer_beside_hmac() {
    if !ferrum_edge::custom_plugins::custom_plugin_names().contains(&"example_plugin") {
        return;
    }
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let batch = json!({
        "proxies": [{
            "id": "custom-transform-proxy",
            "listen_path": "/custom-transform",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true,
            "plugins": [
                {"plugin_config_id": "custom-transform-hmac"},
                {"plugin_config_id": "custom-transform-plugin"}
            ]
        }],
        "plugin_configs": [
            {
                "id": "custom-transform-hmac",
                "plugin_name": "hmac_auth",
                "scope": "proxy",
                "proxy_id": "custom-transform-proxy",
                "enabled": true,
                "config": {"clock_skew_seconds": 300, "replay_scope": "process"}
            },
            {
                "id": "custom-transform-plugin",
                "plugin_name": "example_plugin",
                "scope": "proxy",
                "proxy_id": "custom-transform-proxy",
                "enabled": true,
                "config": {"request_body_prefix": "custom:"}
            }
        ]
    });

    let (status, body) = admin_post(&base_url, "/batch", &token, &batch).await;

    assert_eq!(
        status, 400,
        "custom body transformer was admitted: {body:?}"
    );
    assert!(
        body.to_string().contains("example_plugin"),
        "composition error must identify the custom transformer: {body:?}"
    );
}

#[tokio::test]
async fn admin_rejects_custom_only_correlation_collision_before_persistence() {
    if !ferrum_edge::custom_plugins::custom_plugin_names().contains(&"example_plugin") {
        return;
    }
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let batch = json!({
        "proxies": [{
            "id": "custom-correlation-proxy",
            "listen_path": "/custom-correlation",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true,
            "plugins": [
                {"plugin_config_id": "custom-correlation-first"},
                {"plugin_config_id": "custom-correlation-second"}
            ]
        }],
        "plugin_configs": [
            {
                "id": "custom-correlation-first",
                "plugin_name": "example_plugin",
                "scope": "proxy",
                "proxy_id": "custom-correlation-proxy",
                "enabled": true,
                "config": {"correlation_header_name": "x-custom-correlation-id"}
            },
            {
                "id": "custom-correlation-second",
                "plugin_name": "example_plugin",
                "scope": "proxy",
                "proxy_id": "custom-correlation-proxy",
                "enabled": true,
                "priority_override": 5001,
                "config": {"correlation_header_name": " X-Custom-Correlation-ID "}
            }
        ]
    });

    let (status, body) = admin_post(&base_url, "/batch", &token, &batch).await;

    assert_eq!(
        status, 400,
        "custom correlation collision was admitted: {body:?}"
    );
    assert!(
        body["validation_errors"].as_array().is_some_and(|errors| {
            errors.iter().filter_map(Value::as_str).any(|error| {
                error.contains("duplicate effective header_name \"x-custom-correlation-id\"")
            })
        }),
        "unexpected custom correlation admission response: {body:?}"
    );
    for id in ["custom-correlation-first", "custom-correlation-second"] {
        let (status, _, _) = admin_get(&base_url, &format!("/plugins/config/{id}"), &token).await;
        assert_eq!(
            status,
            reqwest::StatusCode::NOT_FOUND,
            "rejected custom correlation config {id} was persisted"
        );
    }
    let (status, _, _) = admin_get(&base_url, "/proxies/custom-correlation-proxy", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::NOT_FOUND,
        "rejected custom correlation proxy was persisted"
    );
}

#[tokio::test]
async fn admin_rejects_reserved_custom_correlation_claim_before_persistence() {
    if !ferrum_edge::custom_plugins::custom_plugin_names().contains(&"example_plugin") {
        return;
    }
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let batch = json!({
        "proxies": [{
            "id": "reserved-custom-correlation-proxy",
            "listen_path": "/reserved-custom-correlation",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true,
            "plugins": [{"plugin_config_id": "reserved-custom-correlation"}]
        }],
        "plugin_configs": [{
            "id": "reserved-custom-correlation",
            "plugin_name": "example_plugin",
            "scope": "proxy",
            "proxy_id": "reserved-custom-correlation-proxy",
            "enabled": true,
            "config": {"correlation_header_name": " AuThOrIzAtIoN "}
        }]
    });

    let (status, body) = admin_post(&base_url, "/batch", &token, &batch).await;

    assert_eq!(status, 400, "reserved custom claim was admitted: {body:?}");
    assert!(
        body["validation_errors"].as_array().is_some_and(|errors| {
            errors.iter().filter_map(Value::as_str).any(|error| {
                error.contains("effective header_name \"authorization\"")
                    && error.contains("plugin \"example_plugin\"")
                    && error.contains("protocol Http")
                    && error.contains("reserved")
            })
        }),
        "unexpected reserved custom correlation admission response: {body:?}"
    );
    let (status, _, _) = admin_get(
        &base_url,
        "/plugins/config/reserved-custom-correlation",
        &token,
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::NOT_FOUND,
        "rejected reserved custom correlation config was persisted"
    );
    let (status, _, _) = admin_get(
        &base_url,
        "/proxies/reserved-custom-correlation-proxy",
        &token,
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::NOT_FOUND,
        "rejected reserved custom correlation proxy was persisted"
    );
}

#[tokio::test]
async fn admin_allows_custom_correlation_owners_on_disjoint_protocols() {
    if !ferrum_edge::custom_plugins::custom_plugin_names().contains(&"example_plugin") {
        return;
    }
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let batch = json!({
        "proxies": [{
            "id": "disjoint-correlation-proxy",
            "listen_path": "/disjoint-correlation",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true,
            "plugins": [
                {"plugin_config_id": "disjoint-correlation-http"},
                {"plugin_config_id": "disjoint-correlation-tcp"}
            ]
        }],
        "plugin_configs": [
            {
                "id": "disjoint-correlation-http",
                "plugin_name": "example_plugin",
                "scope": "proxy",
                "proxy_id": "disjoint-correlation-proxy",
                "enabled": true,
                "config": {"correlation_header_name": "x-custom-correlation-id"}
            },
            {
                "id": "disjoint-correlation-tcp",
                "plugin_name": "example_plugin",
                "scope": "proxy",
                "proxy_id": "disjoint-correlation-proxy",
                "enabled": true,
                "config": {
                    "correlation_header_name": " X-Custom-Correlation-ID ",
                    "protocol": "tcp"
                }
            }
        ]
    });

    let (status, body) = admin_post(&base_url, "/batch", &token, &batch).await;
    assert_eq!(
        status, 201,
        "disjoint custom correlation owners were rejected: {body:?}"
    );
    for id in ["disjoint-correlation-http", "disjoint-correlation-tcp"] {
        let (status, _, _) = admin_get(&base_url, &format!("/plugins/config/{id}"), &token).await;
        assert_eq!(
            status,
            reqwest::StatusCode::OK,
            "admitted custom correlation config {id} was not persisted"
        );
    }
    let (status, _, _) = admin_get(&base_url, "/proxies/disjoint-correlation-proxy", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "admitted custom correlation proxy was not persisted"
    );
}

#[tokio::test]
async fn restore_rejects_hmac_request_body_transformer_before_delete() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let seed = json!({
        "proxies": [{
            "id": "restore-composition-keep",
            "listen_path": "/restore-composition-keep",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true
        }]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201, "restore preservation seed failed: {body:?}");

    let restore_payload = json!({
        "proxies": [{
            "id": "restore-composition-new",
            "listen_path": "/restore-composition-new",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true,
            "plugins": [
                {"plugin_config_id": "restore-composition-hmac"},
                {"plugin_config_id": "restore-composition-transformer"}
            ]
        }],
        "plugin_configs": [
            {
                "id": "restore-composition-hmac",
                "plugin_name": "hmac_auth",
                "scope": "proxy",
                "proxy_id": "restore-composition-new",
                "enabled": true,
                "config": {"clock_skew_seconds": 300, "replay_scope": "process"}
            },
            {
                "id": "restore-composition-transformer",
                "plugin_name": "request_transformer",
                "scope": "proxy",
                "proxy_id": "restore-composition-new",
                "enabled": true,
                "config": {"rules": [{
                    "operation": "add",
                    "target": "body",
                    "key": "gateway",
                    "value": "ferrum"
                }]}
            }
        ]
    });
    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &restore_payload).await;

    assert_eq!(status, 400, "unsafe restore was admitted: {body:?}");
    assert!(
        body["validation_errors"]
            .as_array()
            .is_some_and(|errors| errors
                .iter()
                .any(|error| error.as_str().is_some_and(|error| error
                    .contains("hmac_auth cannot be combined with request-body transformer")))),
        "unexpected restore validation response: {body:?}"
    );
    let (status, _, _) = admin_get(&base_url, "/proxies/restore-composition-keep", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "restore validation must run before destructive deletion"
    );
}

#[tokio::test]
async fn restore_prometheus_owner_conflicts_only_with_other_namespaces() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let owner = json!({
        "id": "restore-prometheus-existing",
        "plugin_name": "prometheus_metrics",
        "scope": "global",
        "enabled": true,
        "config": {}
    });
    let (status, body) = admin_post(&base_url, "/plugins/config", &token, &owner).await;
    assert_eq!(status, 201, "owner seed should succeed: {body:?}");

    let restore_payload = json!({
        "plugin_configs": [{
            "id": "restore-prometheus-incoming",
            "plugin_name": "prometheus_metrics",
            "scope": "global",
            "enabled": true,
            "config": {}
        }]
    });
    let response = reqwest::Client::new()
        .post(format!("{base_url}/restore?confirm=true"))
        .header("Authorization", format!("Bearer {token}"))
        .header("X-Ferrum-Namespace", "restore-other-tenant")
        .json(&restore_payload)
        .send()
        .await
        .expect("cross-namespace restore request");
    assert_eq!(
        response.status().as_u16(),
        400,
        "restore must reject an owner in another namespace"
    );
    let body: Value = response.json().await.expect("restore conflict body");
    assert!(
        body["validation_errors"]
            .as_array()
            .is_some_and(|errors| errors.iter().any(|error| error
                .as_str()
                .is_some_and(|error| error.contains("another namespace"))))
    );

    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &restore_payload).await;
    assert_eq!(
        status, 200,
        "restoring the current namespace replaces its prior owner: {body:?}"
    );
}

#[tokio::test]
async fn test_restore_rolls_back_prior_config_after_mid_import_failure() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_restore_rollback.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");
    let pool = db.pool();
    let state = db_admin_state(&tc, db, None);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let seed = json!({
        "proxies": [{
            "id": "restore-keep",
            "listen_path": "/keep",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true
        }]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201, "Seed failed: {:?}", body);

    sqlx::query(
        "CREATE TRIGGER fail_restore_proxy BEFORE INSERT ON proxies \
         WHEN NEW.id = 'restore-fail' \
         BEGIN SELECT RAISE(FAIL, 'injected restore persistence failure'); END",
    )
    .execute(&pool)
    .await
    .expect("Failed to install restore fault-injection trigger");

    let restore_payload = json!({
        "consumers": [{
            "id": "restore-partial-consumer",
            "username": "partial-user",
            "credentials": {}
        }],
        "proxies": [{
            "id": "restore-fail",
            "listen_path": "/new",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true
        }]
    });
    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &restore_payload).await;

    assert_eq!(status, 500, "Failed restore response: {:?}", body);
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("prior config retained"),
        "rollback response must confirm retention: {:?}",
        body
    );

    let (status, _, _) = admin_get(&base_url, "/proxies/restore-keep", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the prior known-good proxy must survive a failed restore"
    );
    let (status, _, _) = admin_get(&base_url, "/consumers/restore-partial-consumer", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::NOT_FOUND,
        "resources committed before the injected failure must be removed"
    );
}

/// Current owner of the namespace's durable mTLS DNS restore fence, if any.
async fn mtls_dns_restore_owner(pool: &sqlx::AnyPool, namespace: &str) -> Option<String> {
    let owner: Option<Option<String>> = sqlx::query_scalar(
        "SELECT restore_owner FROM mtls_dns_admission_locks WHERE namespace = ?",
    )
    .bind(namespace)
    .fetch_optional(pool)
    .await
    .expect("Failed to inspect the mTLS DNS admission fence");
    owner.flatten()
}

/// Let any guard-drop cleanup task spawned by the finished request run, so a
/// retained fence is not observed only because its release is still pending.
async fn settle_guard_drop_cleanup() {
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
}

async fn restore_fence_test_server(
    db_name: &str,
) -> (
    tempfile::TempDir,
    sqlx::AnyPool,
    String,
    String,
    tokio::sync::watch::Sender<bool>,
) {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join(db_name);
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");
    let pool = db.pool();
    let state = db_admin_state(&tc, db, None);
    let (base_url, shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let seed = json!({
        "proxies": [{
            "id": "restore-keep",
            "listen_path": "/keep",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true
        }]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201, "Seed failed: {:?}", body);
    (temp_dir, pool, base_url, token, shutdown)
}

fn restore_fence_failing_import_payload() -> Value {
    json!({
        "consumers": [{
            "id": "restore-partial-consumer",
            "username": "partial-user",
            "credentials": {}
        }],
        "proxies": [{
            "id": "restore-fail",
            "listen_path": "/new",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true
        }]
    })
}

/// A restore payload whose `secure` route carries a proxy-scoped `key_auth`
/// plus a `proxy_group` `access_control` (attached only through the explicit
/// association list, not implied by a `proxy_id`), behind `fillers` routes
/// that each carry `key_auth`, plus one global plugin. Plugin configs are
/// listed in id order, as a backup lists them, so the `secure-*` and
/// `global-*` rows land after the first 1,000-row chunk.
fn restore_guarded_routes_payload(fillers: usize) -> Value {
    let route = |id: &str, path: String, plugins: &[String]| {
        json!({
            "id": id,
            "listen_path": path,
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true,
            "plugins": plugins
                .iter()
                .map(|plugin| json!({"plugin_config_id": plugin}))
                .collect::<Vec<_>>(),
        })
    };
    let key_auth = |id: &str, proxy_id: &str| {
        json!({
            "id": id,
            "plugin_name": "key_auth",
            "scope": "proxy",
            "proxy_id": proxy_id,
            "enabled": true,
            "config": {"key_location": "header:X-API-Key"}
        })
    };
    let mut proxies = vec![route(
        "secure",
        "/secure".to_string(),
        &["secure-keyauth".to_string(), "secure-acl".to_string()],
    )];
    let mut plugin_configs = vec![
        key_auth("secure-keyauth", "secure"),
        json!({
            "id": "secure-acl",
            "plugin_name": "access_control",
            "scope": "proxy_group",
            "enabled": true,
            "config": {"allowed_consumers": ["alice"]}
        }),
        json!({
            "id": "global-rate-limit",
            "plugin_name": "rate_limiting",
            "scope": "global",
            "enabled": true,
            "config": {
                "limits": [{"scope": "default", "window_seconds": 60, "max_requests": 100}]
            }
        }),
    ];
    for index in 0..fillers {
        let id = format!("filler-{index:05}");
        let plugin = format!("{id}-ka");
        proxies.push(route(
            &id,
            format!("/filler/{index}"),
            std::slice::from_ref(&plugin),
        ));
        plugin_configs.push(key_auth(&plugin, &id));
    }
    let by_id = |value: &Value| value["id"].as_str().unwrap_or_default().to_string();
    proxies.sort_by_key(by_id);
    plugin_configs.sort_by_key(by_id);
    json!({
        "consumers": [{
            "id": "alice",
            "username": "alice",
            "credentials": {"keyauth": [{"key": "alice-restore-test-key"}]}
        }],
        "proxies": proxies,
        "plugin_configs": plugin_configs,
    })
}

/// An unconditional restore must never commit a state in which a proxy is
/// visible without the plugins the backup attaches to it. A database-mode
/// poller or a control plane that reloads in such a window serves the route
/// without its authentication and access control until its next reload.
/// Every committed state the observer reads must hold either no route or the
/// route with its full plugin set, and no route without the global plugin.
#[tokio::test]
async fn unconditional_restore_never_commits_a_proxy_without_its_plugins() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_restore_guarded_routes.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");
    let pool = db.pool();
    let state = db_admin_state(&tc, db, None);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let payload = restore_guarded_routes_payload(1_500);
    let (status, body) = admin_post(&base_url, "/restore?confirm=true", &token, &payload).await;
    assert_eq!(status, 200, "seed restore failed: {body:?}");

    // One statement is one consistent read of committed state: proxies
    // missing an association, whether routes exist without the global
    // plugin, and how many proxies exist (zero only between the restore's
    // clear and its import, which proves the reads overlapped the restore).
    const UNGUARDED: &str = "SELECT \
         (SELECT COUNT(*) FROM proxies p \
           WHERE p.namespace = 'ferrum' \
             AND (SELECT COUNT(*) FROM proxy_plugins pp \
                  WHERE pp.namespace = p.namespace AND pp.proxy_id = p.id) \
                 < (CASE WHEN p.id = 'secure' THEN 2 ELSE 1 END)), \
         (CASE WHEN EXISTS (SELECT 1 FROM proxies WHERE namespace = 'ferrum') \
                AND NOT EXISTS (SELECT 1 FROM plugin_configs \
                                WHERE namespace = 'ferrum' AND id = 'global-rate-limit') \
               THEN 1 ELSE 0 END), \
         (SELECT COUNT(*) FROM proxies WHERE namespace = 'ferrum')";
    let stop = Arc::new(AtomicBool::new(false));
    let observer = {
        let pool = pool.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            let (mut saw_cleared, mut worst, mut without_global) = (false, 0i64, 0i64);
            while !stop.load(Ordering::Acquire) {
                let (unguarded, missing_global, proxies) =
                    sqlx::query_as::<_, (i64, i64, i64)>(UNGUARDED)
                        .fetch_one(&pool)
                        .await
                        .expect("observer read failed");
                saw_cleared |= proxies == 0;
                worst = worst.max(unguarded);
                without_global = without_global.max(missing_global);
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            (saw_cleared, worst, without_global)
        })
    };

    let (status, body) = admin_post(&base_url, "/restore?confirm=true", &token, &payload).await;
    stop.store(true, Ordering::Release);
    let (saw_cleared, worst, without_global) = observer.await.expect("observer task panicked");
    assert_eq!(status, 200, "restore failed: {body:?}");
    assert!(
        saw_cleared,
        "the observer must read committed state between the restore's clear and its import"
    );
    assert_eq!(
        worst, 0,
        "a committed intermediate state exposed {worst} proxies without their plugins"
    );
    assert_eq!(
        without_global, 0,
        "a committed intermediate state exposed routes without the global plugin"
    );

    let secure_plugins: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM proxy_plugins WHERE namespace = 'ferrum' AND proxy_id = 'secure'",
    )
    .fetch_one(&pool)
    .await
    .expect("Failed to count secure associations");
    assert_eq!(secure_plugins, 2, "the restored route keeps both plugins");
}

/// A store that cannot commit an unconditional restore atomically (standalone
/// MongoDB; simulated here on SQLite with the `test-support` fault) refuses
/// it with `409` before deleting anything, unless the caller passes
/// `confirm_non_atomic=true`. The opt-in path still writes global and
/// proxy-group plugin configs before any proxy: a trigger checks that at
/// every proxy insert.
#[tokio::test]
async fn unconditional_restore_on_a_non_atomic_store_requires_confirmation() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir
        .path()
        .join("test_restore_non_atomic_confirmation.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");
    db.set_atomic_batch_unsupported_for_test(true);
    let pool = db.pool();
    let state = db_admin_state(&tc, db, None);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let payload = restore_guarded_routes_payload(1_500);
    let (status, body) = admin_post(
        &base_url,
        "/restore?confirm=true&confirm_non_atomic=true",
        &token,
        &payload,
    )
    .await;
    assert_eq!(status, 200, "seed restore failed: {body:?}");

    let count_proxies = || async {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM proxies WHERE namespace = 'ferrum'")
            .fetch_one(&pool)
            .await
            .expect("Failed to count proxies")
    };
    assert_eq!(count_proxies().await, 1_501);

    // Without the opt-in (or with anything but `true`) the restore is refused
    // before the clear, and the error explains why.
    for path in [
        "/restore?confirm=true",
        "/restore?confirm=true&confirm_non_atomic=false",
        "/restore?confirm=true&confirm_non_atomic=true&confirm_non_atomic=false",
    ] {
        let (status, body) = admin_post(&base_url, path, &token, &json!({})).await;
        assert_eq!(status, 409, "{path} must be refused: {body:?}");
        assert_eq!(
            body["error"].as_str(),
            Some(ferrum_edge::_test_support::NON_ATOMIC_RESTORE_REFUSAL_MESSAGE),
            "{path}: {body:?}"
        );
        assert_eq!(
            body["confirmation_required"].as_str(),
            Some("confirm_non_atomic=true"),
            "{path}: {body:?}"
        );
        assert_eq!(
            count_proxies().await,
            1_501,
            "{path}: a refused restore deletes nothing"
        );
    }

    // The opt-in path. A trigger records, for every proxy row the import
    // inserts, whether the global and proxy-group plugin configs were already
    // there: the same check at every insert, independent of timing.
    sqlx::query(
        "CREATE TABLE proxy_insert_log (id TEXT NOT NULL, shared_present INTEGER NOT NULL)",
    )
    .execute(&pool)
    .await
    .expect("Failed to create the insert log");
    sqlx::query(
        "CREATE TRIGGER log_proxy_insert AFTER INSERT ON proxies \
         BEGIN INSERT INTO proxy_insert_log (id, shared_present) VALUES (NEW.id, \
           EXISTS (SELECT 1 FROM plugin_configs \
                   WHERE namespace = NEW.namespace AND id = 'global-rate-limit') \
           AND EXISTS (SELECT 1 FROM plugin_configs \
                       WHERE namespace = NEW.namespace AND id = 'secure-acl')); END",
    )
    .execute(&pool)
    .await
    .expect("Failed to install the insert-log trigger");
    let (status, body) = admin_post(
        &base_url,
        "/restore?confirm=true&confirm_non_atomic=true",
        &token,
        &payload,
    )
    .await;
    assert_eq!(status, 200, "opt-in restore failed: {body:?}");
    assert_eq!(body["restored"]["proxies"], 1_501, "{body:?}");
    assert_eq!(body["restored"]["plugin_configs"], 1_503, "{body:?}");
    let (logged, without_shared): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(1 - shared_present), 0) FROM proxy_insert_log",
    )
    .fetch_one(&pool)
    .await
    .expect("Failed to read the insert log");
    assert_eq!(logged, 1_501, "every imported proxy insert must be logged");
    assert_eq!(
        without_shared, 0,
        "{without_shared} proxies were inserted before the global or proxy-group plugin config"
    );
    let secure_plugins: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM proxy_plugins WHERE namespace = 'ferrum' AND proxy_id = 'secure'",
    )
    .fetch_one(&pool)
    .await
    .expect("Failed to count secure associations");
    assert_eq!(secure_plugins, 2, "the restored route keeps both plugins");
}

/// On a store without atomic batches, a failure writing the global and
/// proxy-group plugin configs stops the import before any proxy is written,
/// so the routes never exist without them; rollback then restores the
/// snapshot.
#[tokio::test]
async fn non_atomic_restore_writes_no_proxy_when_shared_plugins_fail() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir
        .path()
        .join("test_restore_non_atomic_shared_plugin_failure.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");
    db.set_atomic_batch_unsupported_for_test(true);
    let pool = db.pool();
    let state = db_admin_state(&tc, db, None);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body) = admin_post(
        &base_url,
        "/restore?confirm=true&confirm_non_atomic=true",
        &token,
        &restore_guarded_routes_payload(2),
    )
    .await;
    assert_eq!(status, 200, "seed restore failed: {body:?}");

    sqlx::query("CREATE TABLE new_route_inserts (id TEXT NOT NULL)")
        .execute(&pool)
        .await
        .expect("Failed to create the insert log");
    sqlx::query(
        "CREATE TRIGGER log_new_route AFTER INSERT ON proxies WHEN NEW.id = 'new-route' \
         BEGIN INSERT INTO new_route_inserts (id) VALUES (NEW.id); END",
    )
    .execute(&pool)
    .await
    .expect("Failed to install the insert-log trigger");
    sqlx::query(
        "CREATE TRIGGER fail_new_global BEFORE INSERT ON plugin_configs \
         WHEN NEW.id = 'new-global' \
         BEGIN SELECT RAISE(FAIL, 'injected shared plugin persistence failure'); END",
    )
    .execute(&pool)
    .await
    .expect("Failed to install the fault-injection trigger");

    let payload = json!({
        "proxies": [{
            "id": "new-route",
            "listen_path": "/new-route",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true,
            "plugins": [{"plugin_config_id": "new-route-ka"}]
        }],
        "plugin_configs": [
            {
                "id": "new-global",
                "plugin_name": "rate_limiting",
                "scope": "global",
                "enabled": true,
                "config": {
                    "limits": [{"scope": "default", "window_seconds": 60, "max_requests": 100}]
                }
            },
            {
                "id": "new-route-ka",
                "plugin_name": "key_auth",
                "scope": "proxy",
                "proxy_id": "new-route",
                "enabled": true,
                "config": {"key_location": "header:X-API-Key"}
            }
        ]
    });
    let (status, body) = admin_post(
        &base_url,
        "/restore?confirm=true&confirm_non_atomic=true",
        &token,
        &payload,
    )
    .await;
    assert_eq!(
        status, 500,
        "the injected failure must fail the restore: {body:?}"
    );
    assert_eq!(body["rollback"].as_str(), Some("completed"), "{body:?}");
    let inserted: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM new_route_inserts")
        .fetch_one(&pool)
        .await
        .expect("Failed to read the insert log");
    assert_eq!(
        inserted, 0,
        "no proxy may be written once the shared plugin configs failed"
    );
    let restored: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM proxies WHERE namespace = 'ferrum'")
            .fetch_one(&pool)
            .await
            .expect("Failed to count proxies");
    assert_eq!(restored, 3, "rollback restores the snapshot");
}

/// Issue #7032: clear, then an import with errors, then a compensating
/// rollback that fails. The production finalizer must keep the durable fence
/// (on the guard explicitly and on its Drop) instead of admitting writes over
/// the half-restored namespace.
#[tokio::test]
async fn mtls_dns_restore_failed_rollback_retains_fence() {
    let (_temp_dir, pool, base_url, token, _shutdown) =
        restore_fence_test_server("test_restore_failed_rollback_fence.db").await;

    // The import fails on `restore-fail`; the compensating replay then fails
    // on the snapshot proxy `restore-keep`.
    sqlx::query(
        "CREATE TRIGGER fail_restore_import BEFORE INSERT ON proxies \
         WHEN NEW.id = 'restore-fail' \
         BEGIN SELECT RAISE(FAIL, 'injected restore persistence failure'); END",
    )
    .execute(&pool)
    .await
    .expect("Failed to install import fault-injection trigger");
    sqlx::query(
        "CREATE TRIGGER fail_restore_rollback BEFORE INSERT ON proxies \
         WHEN NEW.id = 'restore-keep' \
         BEGIN SELECT RAISE(FAIL, 'injected rollback persistence failure'); END",
    )
    .execute(&pool)
    .await
    .expect("Failed to install rollback fault-injection trigger");

    let (status, body) = admin_post(
        &base_url,
        "/restore?confirm=true",
        &token,
        &restore_fence_failing_import_payload(),
    )
    .await;
    assert_eq!(status, 500, "Failed restore response: {:?}", body);
    assert_eq!(
        body["rollback"].as_str(),
        Some("incomplete"),
        "the injected replay failure must make rollback incomplete: {body:?}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("namespace admission guard was retained"),
        "the response must report the retained fence: {body:?}"
    );

    settle_guard_drop_cleanup().await;
    assert!(
        mtls_dns_restore_owner(&pool, "ferrum").await.is_some(),
        "a failed rollback must leave the half-restored namespace fenced"
    );
}

/// The restore phase drives the finalizer's release: a completed rollback and
/// a successful restore both clear the durable fence.
#[tokio::test]
async fn mtls_dns_restore_completed_rollback_and_success_release_fence() {
    let (_temp_dir, pool, base_url, token, _shutdown) =
        restore_fence_test_server("test_restore_completed_rollback_fence.db").await;

    sqlx::query(
        "CREATE TRIGGER fail_restore_import BEFORE INSERT ON proxies \
         WHEN NEW.id = 'restore-fail' \
         BEGIN SELECT RAISE(FAIL, 'injected restore persistence failure'); END",
    )
    .execute(&pool)
    .await
    .expect("Failed to install import fault-injection trigger");

    let (status, body) = admin_post(
        &base_url,
        "/restore?confirm=true",
        &token,
        &restore_fence_failing_import_payload(),
    )
    .await;
    assert_eq!(status, 500, "Failed restore response: {:?}", body);
    assert_eq!(body["rollback"].as_str(), Some("completed"), "{body:?}");
    settle_guard_drop_cleanup().await;
    assert!(
        mtls_dns_restore_owner(&pool, "ferrum").await.is_none(),
        "a completed rollback must release the fence"
    );

    let restore_payload = json!({
        "proxies": [{
            "id": "restore-new",
            "listen_path": "/new",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true
        }]
    });
    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &restore_payload).await;
    assert_eq!(status, 200, "Restore response: {:?}", body);
    settle_guard_drop_cleanup().await;
    assert!(
        mtls_dns_restore_owner(&pool, "ferrum").await.is_none(),
        "a successful restore must release the fence"
    );
}

/// Issue #7062: lost-lease recovery keeps the restore's original guard across
/// the namespace lease reacquisition. When that reacquisition is abandoned
/// (cancelled while another writer holds the lease, or failed), the dropped
/// guard leaves the half-restored namespace fenced, and a guarded write is
/// refused until the fence is cleared. Before the fix the recovery released
/// the old owner first, so nothing held the fence in that window.
#[tokio::test]
async fn mtls_dns_restore_abandoned_lost_lease_recovery_keeps_guarded_writes_refused() {
    for (after_import, db_name) in [
        (false, "test_restore_lost_clear_recovery_fence.db"),
        (true, "test_restore_lost_import_recovery_fence.db"),
    ] {
        let (temp_dir, pool, base_url, token, _shutdown) = restore_fence_test_server(db_name).await;
        let db_url = format!(
            "sqlite:{}?mode=rwc",
            temp_dir.path().join(db_name).to_string_lossy()
        );
        let recovery_db =
            DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
                .await
                .expect("Failed to connect the recovery store");
        let recovery_db: Arc<dyn ferrum_edge::config::db_backend::DatabaseBackend> =
            Arc::new(recovery_db);

        let abandoned_owner =
            ferrum_edge::_test_support::admin_abandon_restore_lost_lease_recovery_for_test(
                recovery_db,
                "ferrum",
                after_import,
            )
            .await
            .expect("model the abandoned recovery");
        settle_guard_drop_cleanup().await;
        assert_eq!(
            mtls_dns_restore_owner(&pool, "ferrum").await.as_deref(),
            Some(abandoned_owner.as_str()),
            "after_import={after_import}: the abandoned recovery must keep the original owner's fence"
        );

        let write = json!({
            "id": "write-after-abandoned-restore",
            "listen_path": "/after",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true
        });
        let (status, body) = admin_post(&base_url, "/proxies", &token, &write).await;
        assert_eq!(
            status, 503,
            "after_import={after_import}: a guarded write over the half-restored namespace must be refused: {body:?}"
        );

        // Control: the refusal is the fence's. Once an operator clears it, the
        // same write is admitted.
        sqlx::query(
            "UPDATE mtls_dns_admission_locks SET restore_owner = NULL, updated_at = ? \
             WHERE namespace = ?",
        )
        .bind(UtcTimestamp::now().to_rfc3339())
        .bind("ferrum")
        .execute(&pool)
        .await
        .expect("Failed to clear the mTLS DNS admission fence");
        let (status, body) = admin_post(&base_url, "/proxies", &token, &write).await;
        assert_eq!(
            status, 201,
            "after_import={after_import}: the write must succeed once the fence is cleared: {body:?}"
        );
    }
}

/// Rollback must faithfully replay the raw pre-restore snapshot even when it
/// contains a legacy/out-of-band mTLS DNS ambiguity. Normal admission rejects
/// this state, but applying that new validation to the compensating replay
/// would first delete the namespace and then make its prior state unrecoverable.
#[tokio::test]
async fn restore_rollback_replays_preexisting_ambiguous_mtls_dns_snapshot() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_restore_mtls_dns_rollback.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");
    let pool = db.pool();
    let state = db_admin_state(&tc, db, None);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let seed = json!({
        "consumers": [
            {
                "id": "restore-dns-upper",
                "username": "restore-dns-upper",
                "credentials": {
                    "mtls_auth": [{"identity": "API.Example.COM"}]
                }
            },
            {
                "id": "restore-dns-lower",
                "username": "restore-dns-lower",
                "credentials": {
                    "mtls_auth": [{"identity": "other.example.com"}]
                }
            }
        ],
        "plugin_configs": [{
            "id": "restore-dns-policy",
            "plugin_name": "mtls_auth",
            "scope": "global",
            "enabled": true,
            "config": {"cert_field": "san_dns"}
        }]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201, "mTLS DNS rollback seed failed: {body:?}");

    // Simulate a pre-fix or out-of-band row. Exact credential uniqueness still
    // permits this case variant; the active san_dns policy makes the resulting
    // runtime snapshot ambiguous. The restore snapshot intentionally uses the
    // raw, non-validating loader so it can preserve this prior durable state.
    let ambiguous_credentials = json!({
        "mtls_auth": [{"identity": "api.example.com"}]
    });
    sqlx::query("UPDATE consumers SET credentials = ? WHERE namespace = ? AND id = ?")
        .bind(ambiguous_credentials.to_string())
        .bind("ferrum")
        .bind("restore-dns-lower")
        .execute(&pool)
        .await
        .expect("Failed to inject the pre-existing DNS ambiguity");

    sqlx::query(
        "CREATE TRIGGER fail_restore_mtls_dns BEFORE INSERT ON proxies \
         WHEN NEW.id = 'restore-dns-fail' \
         BEGIN SELECT RAISE(FAIL, 'injected restore persistence failure'); END",
    )
    .execute(&pool)
    .await
    .expect("Failed to install mTLS DNS restore fault trigger");

    let restore_payload = json!({
        "proxies": [{
            "id": "restore-dns-fail",
            "listen_path": "/new",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true
        }]
    });
    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &restore_payload).await;
    assert_eq!(status, 500, "fault-injected restore unexpectedly succeeded");
    assert_eq!(
        body["rollback"].as_str(),
        Some("completed"),
        "raw ambiguous snapshot must remain rollback-capable: {body:?}"
    );

    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT id, credentials FROM consumers WHERE namespace = ? ORDER BY id")
            .bind("ferrum")
            .fetch_all(&pool)
            .await
            .expect("Failed to inspect replayed consumers");
    assert_eq!(rows.len(), 2);
    let restored_identities: Vec<String> = rows
        .iter()
        .map(|(_, credentials)| {
            serde_json::from_str::<Value>(credentials).unwrap()["mtls_auth"][0]["identity"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(
        restored_identities,
        vec!["api.example.com".to_string(), "API.Example.COM".to_string(),],
        "rollback must replay the exact prior credential casing"
    );
    let plugin_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM plugin_configs WHERE namespace = ? AND id = ?")
            .bind("ferrum")
            .bind("restore-dns-policy")
            .fetch_one(&pool)
            .await
            .expect("Failed to inspect replayed mTLS policy");
    assert_eq!(
        plugin_count, 1,
        "rollback must restore the active DNS policy"
    );
    let failed_proxy_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM proxies WHERE namespace = ? AND id = ?")
            .bind("ferrum")
            .bind("restore-dns-fail")
            .fetch_one(&pool)
            .await
            .expect("Failed to inspect partial restore cleanup");
    assert_eq!(failed_proxy_count, 0);
}

/// Restore must remain usable to REPAIR a namespace whose existing config is
/// already invalid/unloadable. The rollback snapshot is taken with a
/// NON-VALIDATING raw load (`load_namespace_snapshot`), so an invalid-but-present
/// config (here: a corrupt regex listen_path that the VALIDATING
/// `load_full_config` would reject) still snapshots successfully — the repair
/// proceeds AND rollback stays available. The restore succeeds, so rollback is
/// not exercised here; the point is that stricter `load_full_config` validation
/// no longer suppresses the snapshot. Contrast with
/// `test_restore_aborts_when_snapshot_cannot_be_loaded`, where a genuine DB
/// failure (not invalid content) aborts the restore.
#[tokio::test]
async fn test_restore_repairs_namespace_with_unloadable_prior_config() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_restore_repair.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");
    let pool = db.pool();
    let state = db_admin_state(&tc, db, None);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let seed = json!({
        "proxies": [{
            "id": "restore-corrupt",
            "listen_path": "/keep",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true
        }]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201, "Seed failed: {:?}", body);

    // Corrupt the existing config directly so the VALIDATING `load_full_config`
    // would reject it: an unbalanced character class is an invalid regex
    // listen_path, which that loader treats as fatal. The rollback snapshot now
    // uses the NON-VALIDATING `load_namespace_snapshot`, which tolerates this and
    // still captures the prior rows. Admin validation would never accept this, so
    // we inject it below the API.
    sqlx::query("UPDATE proxies SET listen_path = '~[unclosed' WHERE id = 'restore-corrupt'")
        .execute(&pool)
        .await
        .expect("Failed to corrupt existing proxy listen_path");

    // A valid replacement payload — restore should repair the namespace.
    let restore_payload = json!({
        "proxies": [{
            "id": "restore-repaired",
            "listen_path": "/repaired",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true
        }]
    });
    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &restore_payload).await;

    assert_eq!(
        status, 200,
        "restore must repair a namespace whose prior config could not be snapshotted: {:?}",
        body
    );

    // The corrupt proxy is gone and the repaired proxy is present.
    let (status, _, _) = admin_get(&base_url, "/proxies/restore-corrupt", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::NOT_FOUND,
        "the unloadable prior proxy must be replaced"
    );
    let (status, _, _) = admin_get(&base_url, "/proxies/restore-repaired", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the restored proxy must be present after a repair restore"
    );
}

/// A restore MUST NOT delete the prior config when it cannot even snapshot it
/// for rollback due to a genuine database failure (as opposed to an
/// invalid-but-present config, which still snapshots — see
/// `test_restore_repairs_namespace_with_unloadable_prior_config`). Here we
/// simulate a transient DB outage by closing the pool before restore runs: the
/// snapshot load fails, so the restore aborts with `503` and never issues the
/// destructive delete. The prior config survives intact.
#[tokio::test]
async fn test_restore_aborts_when_snapshot_cannot_be_loaded() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_restore_snapshot_fail.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");
    let pool = db.pool();
    let state = db_admin_state(&tc, db, None);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let seed = json!({
        "proxies": [{
            "id": "restore-survivor",
            "listen_path": "/survivor",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true
        }]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201, "Seed failed: {:?}", body);

    // Simulate a transient database outage: close the shared pool so every
    // subsequent query — including the rollback snapshot load — fails. This is a
    // genuine connectivity failure, NOT an invalid-but-present config.
    pool.close().await;

    let restore_payload = json!({
        "proxies": [{
            "id": "restore-should-not-apply",
            "listen_path": "/nope",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true
        }]
    });
    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &restore_payload).await;

    assert_eq!(
        status, 503,
        "restore must abort with 503 when the prior config cannot be snapshotted: {:?}",
        body
    );
    assert_eq!(body["failure_class"].as_str(), Some("connectivity"));
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("NOT be deleted")
            || body["error"]
                .as_str()
                .unwrap_or_default()
                .contains("NOT deleted"),
        "abort error must state the existing config was not deleted: {:?}",
        body
    );

    // Verify via a FRESH connection to the same SQLite file that the prior config
    // was NOT wiped — the destructive delete must never have run.
    let verify_db =
        DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
            .await
            .expect("Failed to reconnect for verification");
    let survivor = verify_db
        .get_proxy("ferrum", "restore-survivor")
        .await
        .expect("verification query failed");
    assert!(
        survivor.is_some(),
        "the prior proxy must survive an aborted restore (no delete ran)"
    );
    let should_not_exist = verify_db
        .get_proxy("ferrum", "restore-should-not-apply")
        .await
        .expect("verification query failed");
    assert!(
        should_not_exist.is_none(),
        "the restore payload must NOT have been applied when the restore aborted"
    );
}

const RESTORE_DATA_INTEGRITY_ERROR: &str = "Restore aborted: the prior configuration contains a data-integrity error and could not be snapshotted for rollback. Existing config was NOT deleted; repair the identified stored resource before retrying.";

/// A persisted row that cannot be decoded is a data-integrity failure, not a
/// transient database outage. Restore still fails closed before delete, but
/// operators receive a distinct status/class and the safe resource identity.
#[tokio::test]
async fn test_restore_surfaces_corrupt_snapshot_row_as_data_integrity() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_restore_snapshot_corrupt.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");
    let pool = db.pool();
    let state = db_admin_state(&tc, db, None);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let seed = json!({
        "proxies": [{
            "id": "restore-corrupt-row",
            "listen_path": "/survivor",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true
        }]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201, "Seed failed: {:?}", body);
    sqlx::query("UPDATE proxies SET hosts = 'not-json' WHERE id = 'restore-corrupt-row'")
        .execute(&pool)
        .await
        .expect("Failed to corrupt proxy row");

    let restore_payload = json!({
        "proxies": [{
            "id": "restore-should-not-apply",
            "listen_path": "/replacement",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true
        }]
    });
    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &restore_payload).await;

    assert_eq!(status, 500, "corrupt snapshot response: {:?}", body);
    assert_eq!(
        body,
        json!({
            "error": RESTORE_DATA_INTEGRITY_ERROR,
            "restore_errors": [
                "data-integrity failure decoding proxy resource \"restore-corrupt-row\""
            ],
            "restore_error_details": [
                {"resource_type": "proxy", "resource_id": "restore-corrupt-row"}
            ],
            "failure_class": "data_integrity",
        })
    );

    let corrupt_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM proxies WHERE id = 'restore-corrupt-row'")
            .fetch_one(&pool)
            .await
            .expect("Failed to verify retained corrupt row");
    let replacement_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM proxies WHERE id = 'restore-should-not-apply'")
            .fetch_one(&pool)
            .await
            .expect("Failed to verify replacement absence");
    assert_eq!(
        corrupt_count, 1,
        "snapshot failure must not delete prior rows"
    );
    assert_eq!(replacement_count, 0, "restore import must not start");

    // An id that is not text cannot be reported: the detail leaves it out.
    sqlx::query("UPDATE proxies SET id = x'00ff' WHERE id = 'restore-corrupt-row'")
        .execute(&pool)
        .await
        .expect("Failed to corrupt the proxy id");
    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &restore_payload).await;
    assert_eq!(status, 500, "unreadable id response: {:?}", body);
    assert_eq!(
        body,
        json!({
            "error": RESTORE_DATA_INTEGRITY_ERROR,
            "restore_errors": [
                "data-integrity failure decoding proxy resource (id unavailable)"
            ],
            "restore_error_details": [{"resource_type": "proxy"}],
            "failure_class": "data_integrity",
        })
    );
}

/// A stored trust bundle that cannot be decoded is named like every other
/// resource, without its stored material. A failed query on the same table is
/// an availability failure and stays a `503`.
#[tokio::test]
async fn test_restore_surfaces_corrupt_trust_bundle_as_data_integrity() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_restore_trust_corrupt.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");
    let pool = db.pool();
    let state = db_admin_state(&tc, db, None);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    sqlx::query(
        "INSERT INTO gateway_trust_bundles \
         (namespace, id, trust_domain, bundle, revision, created_at, updated_at) \
         VALUES ('ferrum', 'corrupt-roots', 'cluster.local', '{\"stored-secret-value\"', 1, \
                 '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
    )
    .execute(&pool)
    .await
    .expect("Failed to seed a corrupt trust bundle");
    let restore_payload = json!({
        "proxies": [{
            "id": "restore-should-not-apply",
            "listen_path": "/replacement",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true
        }]
    });

    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &restore_payload).await;
    assert_eq!(status, 500, "corrupt trust bundle response: {:?}", body);
    assert_eq!(
        body,
        json!({
            "error": RESTORE_DATA_INTEGRITY_ERROR,
            "restore_errors": [
                "data-integrity failure decoding gateway_trust_bundle resource \"corrupt-roots\""
            ],
            "restore_error_details": [
                {"resource_type": "gateway_trust_bundle", "resource_id": "corrupt-roots"}
            ],
            "failure_class": "data_integrity",
        })
    );

    sqlx::query("UPDATE gateway_trust_bundles SET id = x'00ff'")
        .execute(&pool)
        .await
        .expect("Failed to corrupt the trust bundle id");
    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &restore_payload).await;
    assert_eq!(status, 500, "unreadable id response: {:?}", body);
    assert_eq!(
        body,
        json!({
            "error": RESTORE_DATA_INTEGRITY_ERROR,
            "restore_errors": [
                "data-integrity failure decoding gateway_trust_bundle resource (id unavailable)"
            ],
            "restore_error_details": [{"resource_type": "gateway_trust_bundle"}],
            "failure_class": "data_integrity",
        })
    );

    sqlx::query("DROP TABLE gateway_trust_bundles")
        .execute(&pool)
        .await
        .expect("Failed to drop the trust bundle table");
    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &restore_payload).await;
    assert_eq!(status, 503, "failed query response: {:?}", body);
    assert_eq!(body["failure_class"], "connectivity");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|error| error.contains("could not be snapshotted for rollback")),
        "the snapshot read must be what failed: {body}"
    );
    assert!(body.get("restore_error_details").is_none());
}

/// Successful restore recreates API specs (and ownership) from the versioned
/// backup section — including JSON and YAML documents — instead of deleting
/// them.
#[tokio::test]
async fn test_backup_restore_roundtrip_preserves_api_specs_json_and_yaml() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_restore_apispec_roundtrip.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");

    for (spec_id, proxy_id, listen_path, format, raw) in [
        (
            "spec-json",
            "proxy-json",
            "/spec-json",
            ferrum_edge::config::types::SpecFormat::Json,
            // Every stored spec declares `x-ferrum-proxy` (submission requires
            // it), and restore re-runs that extension admission (issue #7532).
            br#"{"openapi":"3.1.0","info":{"title":"JSON API","version":"1.0.0"},"paths":{},"x-ferrum-proxy":{"id":"proxy-json","listen_path":"/spec-json","backend_host":"backend.example.com","backend_port":443}}"#
                .as_slice(),
        ),
        (
            "spec-yaml",
            "proxy-yaml",
            "/spec-yaml",
            ferrum_edge::config::types::SpecFormat::Yaml,
            b"openapi: \"3.0.3\"\ninfo:\n  title: YAML API\n  version: \"2.0.0\"\npaths: {}\nx-ferrum-proxy:\n  id: proxy-yaml\n  listen_path: /spec-yaml\n  backend_host: backend.example.com\n  backend_port: 443\n"
                .as_slice(),
        ),
    ] {
        // Ownership tags are server-managed; submit_api_spec_bundle stamps them.
        let proxy: Proxy = serde_json::from_value(json!({
            "id": proxy_id,
            "namespace": "ferrum",
            "backend_host": "backend.example.com",
            "backend_port": 443,
            "listen_path": listen_path
        }))
        .expect("proxy deserialization failed");
        let bundle = ferrum_edge::ExtractedBundle {
            proxy,
            upstream: None,
            plugins: vec![],
        };
        let spec = ferrum_edge::config::types::ApiSpec {
            id: spec_id.to_string(),
            namespace: "ferrum".to_string(),
            proxy_id: proxy_id.to_string(),
            spec_version: if matches!(format, ferrum_edge::config::types::SpecFormat::Json) {
                "3.1.0".to_string()
            } else {
                "3.0.3".to_string()
            },
            spec_format: format,
            spec_content: ferrum_edge::admin::spec_codec::compress_gzip(raw)
                .expect("compress failed"),
            content_encoding: "gzip".to_string(),
            uncompressed_size: raw.len() as u64,
            content_hash: ferrum_edge::admin::spec_codec::sha256_hex(raw),
            title: Some("API".to_string()),
            info_version: Some("1.0.0".to_string()),
            description: None,
            contact_name: None,
            contact_email: None,
            license_name: None,
            license_identifier: None,
            tags: vec![],
            server_urls: vec![],
            operation_count: 0,
            resource_hash: ferrum_edge::config::store_policy::store_canonical_resource_hash(
                &bundle,
            )
            .expect("bundle resource hash"),
            external_ref_snapshot: None,
            external_ref_digest: None,
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        };
        db.submit_api_spec_bundle(&bundle, &spec)
            .await
            .expect("Failed to seed api_spec bundle");
    }

    // Other-namespace spec must not leak into the default-namespace backup.
    {
        let proxy: Proxy = serde_json::from_value(json!({
            "id": "proxy-other-ns",
            "namespace": "tenant-b",
            "backend_host": "backend.example.com",
            "backend_port": 443,
            "listen_path": "/other"
        }))
        .expect("proxy deserialization failed");
        let bundle = ferrum_edge::ExtractedBundle {
            proxy,
            upstream: None,
            plugins: vec![],
        };
        let raw = br#"{"openapi":"3.1.0","info":{"title":"Other","version":"1"},"paths":{}}"#;
        let spec = ferrum_edge::config::types::ApiSpec {
            id: "spec-other-ns".to_string(),
            namespace: "tenant-b".to_string(),
            proxy_id: "proxy-other-ns".to_string(),
            spec_version: "3.1.0".to_string(),
            spec_format: ferrum_edge::config::types::SpecFormat::Json,
            spec_content: ferrum_edge::admin::spec_codec::compress_gzip(raw).expect("compress"),
            content_encoding: "gzip".to_string(),
            uncompressed_size: raw.len() as u64,
            content_hash: ferrum_edge::admin::spec_codec::sha256_hex(raw),
            title: Some("Other".to_string()),
            info_version: Some("1".to_string()),
            description: None,
            contact_name: None,
            contact_email: None,
            license_name: None,
            license_identifier: None,
            tags: vec![],
            server_urls: vec![],
            operation_count: 0,
            resource_hash: ferrum_edge::config::store_policy::store_canonical_resource_hash(
                &bundle,
            )
            .expect("bundle resource hash"),
            external_ref_snapshot: None,
            external_ref_digest: None,
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        };
        db.submit_api_spec_bundle(&bundle, &spec)
            .await
            .expect("Failed to seed other-namespace api_spec");
    }

    let state = db_admin_state(&tc, db, None);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, backup, _) = admin_get(&base_url, "/backup", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "backup failed: {:?}",
        backup
    );
    assert_eq!(backup["counts"]["api_specs"], 2);
    assert_eq!(backup["api_specs"]["section_version"], "2");
    assert_eq!(backup["api_specs"]["items"].as_array().unwrap().len(), 2);
    let backed_ids: Vec<&str> = backup["api_specs"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    assert!(
        !backed_ids.contains(&"spec-other-ns"),
        "backup must stay namespace-scoped: {:?}",
        backed_ids
    );

    let (status, restore_body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &backup).await;
    assert_eq!(status, 200, "restore failed: {:?}", restore_body);
    assert_eq!(restore_body["restored"]["api_specs"], 2);

    let (status, specs, _) = admin_get(&base_url, "/api-specs?limit=50", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let items = specs["items"].as_array().expect("api-specs items array");
    assert_eq!(
        items.len(),
        2,
        "both specs must survive round-trip: {:?}",
        specs
    );

    let (status, proxy, _) = admin_get(&base_url, "/proxies/proxy-json", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        proxy["api_spec_id"].as_str(),
        Some("spec-json"),
        "ownership tag must be preserved: {:?}",
        proxy
    );
}

/// A failed restore rolls API specs back from the recovery snapshot together
/// with config resources.
#[tokio::test]
async fn test_restore_rollback_restores_api_specs() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_restore_apispec_rollback.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");
    let pool = db.pool();

    // Ownership tags are server-managed; submit_api_spec_bundle stamps them.
    let proxy: Proxy = serde_json::from_value(json!({
        "id": "spec-proxy",
        "namespace": "ferrum",
        "backend_host": "backend.example.com",
        "backend_port": 443,
        "listen_path": "/spec-proxy"
    }))
    .expect("proxy deserialization failed");
    let bundle = ferrum_edge::ExtractedBundle {
        proxy,
        upstream: None,
        plugins: vec![],
    };
    let content = b"minimal owned spec";
    let spec = ferrum_edge::config::types::ApiSpec {
        id: "spec-1".to_string(),
        namespace: "ferrum".to_string(),
        proxy_id: "spec-proxy".to_string(),
        spec_version: "3.1.0".to_string(),
        spec_format: ferrum_edge::config::types::SpecFormat::Json,
        spec_content: ferrum_edge::admin::spec_codec::compress_gzip(content)
            .expect("compress failed"),
        content_encoding: "gzip".to_string(),
        uncompressed_size: content.len() as u64,
        content_hash: ferrum_edge::admin::spec_codec::sha256_hex(content),
        title: Some("Test API".to_string()),
        info_version: Some("1.0.0".to_string()),
        description: None,
        contact_name: None,
        contact_email: None,
        license_name: None,
        license_identifier: None,
        tags: vec![],
        server_urls: vec![],
        operation_count: 0,
        resource_hash: String::new(),
        external_ref_snapshot: None,
        external_ref_digest: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    db.submit_api_spec_bundle(&bundle, &spec)
        .await
        .expect("Failed to seed api_spec bundle");

    let state = db_admin_state(&tc, db, None);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    sqlx::query(
        "CREATE TRIGGER fail_restore_apispec BEFORE INSERT ON proxies \
         WHEN NEW.id = 'restore-fail' \
         BEGIN SELECT RAISE(FAIL, 'injected restore persistence failure'); END",
    )
    .execute(&pool)
    .await
    .expect("Failed to install restore fault-injection trigger");

    let restore_payload = json!({
        "proxies": [{
            "id": "restore-fail",
            "listen_path": "/new",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true
        }],
        "api_specs": {
            "section_version": "2",
            "items": []
        }
    });
    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &restore_payload).await;

    assert_eq!(status, 500, "Failed restore response: {:?}", body);
    assert_eq!(
        body["rollback"].as_str(),
        Some("completed"),
        "config rollback should complete: {:?}",
        body
    );
    assert!(
        body.get("api_specs_not_restored").is_none(),
        "completed rollback must restore api_specs: {:?}",
        body
    );

    let (status, _, _) = admin_get(&base_url, "/proxies/spec-proxy", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let (status, specs, _) = admin_get(&base_url, "/api-specs", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        specs["items"].as_array().map(|a| a.len()),
        Some(1),
        "api_spec must be restored by rollback: {:?}",
        specs
    );
}

/// Legacy backups that omit the api_specs section must not silently delete
/// existing specs: require an explicit confirmation flag.
#[tokio::test]
async fn test_restore_legacy_backup_requires_api_spec_deletion_confirmation() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_restore_apispec_preflight.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");

    // Ownership tags are server-managed; submit_api_spec_bundle stamps them.
    let proxy: Proxy = serde_json::from_value(json!({
        "id": "spec-proxy",
        "namespace": "ferrum",
        "backend_host": "backend.example.com",
        "backend_port": 443,
        "listen_path": "/spec-proxy"
    }))
    .expect("proxy deserialization failed");
    let bundle = ferrum_edge::ExtractedBundle {
        proxy,
        upstream: None,
        plugins: vec![],
    };
    let content = b"preflight owned spec";
    let spec = ferrum_edge::config::types::ApiSpec {
        id: "spec-1".to_string(),
        namespace: "ferrum".to_string(),
        proxy_id: "spec-proxy".to_string(),
        spec_version: "3.1.0".to_string(),
        spec_format: ferrum_edge::config::types::SpecFormat::Json,
        spec_content: ferrum_edge::admin::spec_codec::compress_gzip(content)
            .expect("compress failed"),
        content_encoding: "gzip".to_string(),
        uncompressed_size: content.len() as u64,
        content_hash: ferrum_edge::admin::spec_codec::sha256_hex(content),
        title: Some("Test API".to_string()),
        info_version: Some("1.0.0".to_string()),
        description: None,
        contact_name: None,
        contact_email: None,
        license_name: None,
        license_identifier: None,
        tags: vec![],
        server_urls: vec![],
        operation_count: 0,
        resource_hash: String::new(),
        external_ref_snapshot: None,
        external_ref_digest: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    db.submit_api_spec_bundle(&bundle, &spec)
        .await
        .expect("Failed to seed api_spec bundle");

    let state = db_admin_state(&tc, db, None);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let legacy_payload = json!({
        "proxies": [{
            "id": "legacy-proxy",
            "listen_path": "/legacy",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true
        }]
    });
    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &legacy_payload).await;
    assert_eq!(status, 409, "legacy restore must preflight: {:?}", body);
    assert_eq!(body["api_specs_at_risk"], 1);
    assert_eq!(
        body["confirmation_required"].as_str(),
        Some("confirm_api_spec_deletion=true")
    );

    let (status, specs, _) = admin_get(&base_url, "/api-specs", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        specs["items"].as_array().map(|a| a.len()),
        Some(1),
        "preflight must leave existing specs untouched: {:?}",
        specs
    );

    let (status, body) = admin_post(
        &base_url,
        "/restore?confirm=true&confirm_api_spec_deletion=true",
        &token,
        &legacy_payload,
    )
    .await;
    assert_eq!(status, 200, "confirmed legacy restore failed: {:?}", body);
    assert_eq!(body["restored"]["api_specs"], 0);

    let (status, specs, _) = admin_get(&base_url, "/api-specs", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        specs["items"].as_array().map(|a| a.len()),
        Some(0),
        "confirmed legacy restore may delete specs: {:?}",
        specs
    );
}

/// Crafted restore payloads must not bypass POST/PUT metadata/document
/// admission: forbidden tags and declared-format mismatches are rejected
/// before any durable delete, leaving the prior namespace intact.
#[tokio::test]
async fn test_restore_rejects_hostile_api_spec_metadata_before_delete() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_restore_apispec_hostile.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");

    let proxy: Proxy = serde_json::from_value(json!({
        "id": "kept-proxy",
        "namespace": "ferrum",
        "backend_host": "backend.example.com",
        "backend_port": 443,
        "listen_path": "/kept"
    }))
    .expect("proxy deserialization failed");
    let bundle = ferrum_edge::ExtractedBundle {
        proxy,
        upstream: None,
        plugins: vec![],
    };
    let kept_raw = br#"{"openapi":"3.1.0","info":{"title":"Kept","version":"1"},"paths":{}}"#;
    let kept_spec = ferrum_edge::config::types::ApiSpec {
        id: "kept-spec".to_string(),
        namespace: "ferrum".to_string(),
        proxy_id: "kept-proxy".to_string(),
        spec_version: "3.1.0".to_string(),
        spec_format: ferrum_edge::config::types::SpecFormat::Json,
        spec_content: ferrum_edge::admin::spec_codec::compress_gzip(kept_raw)
            .expect("compress failed"),
        content_encoding: "gzip".to_string(),
        uncompressed_size: kept_raw.len() as u64,
        content_hash: ferrum_edge::admin::spec_codec::sha256_hex(kept_raw),
        title: Some("Kept".to_string()),
        info_version: Some("1".to_string()),
        description: None,
        contact_name: None,
        contact_email: None,
        license_name: None,
        license_identifier: None,
        tags: vec!["public".to_string()],
        server_urls: vec![],
        operation_count: 0,
        resource_hash: String::new(),
        external_ref_snapshot: None,
        external_ref_digest: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    db.submit_api_spec_bundle(&bundle, &kept_spec)
        .await
        .expect("Failed to seed kept api_spec bundle");

    let state = db_admin_state(&tc, db, None);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let hostile_raw = br#"{"openapi":"3.1.0","info":{"title":"Hostile","version":"1"},"paths":{}}"#;
    let compressed =
        ferrum_edge::admin::spec_codec::compress_gzip(hostile_raw).expect("compress hostile");
    let hostile_b64 = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(&compressed)
    };
    let hostile_payload = json!({
        "proxies": [{
            "id": "hostile-proxy",
            "listen_path": "/hostile",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true,
            "api_spec_id": "hostile-spec"
        }],
        "api_specs": {
            "section_version": "2",
            "items": [{
                "id": "hostile-spec",
                "namespace": "ferrum",
                "proxy_id": "hostile-proxy",
                "spec_version": "3.1.0",
                "spec_format": "json",
                "spec_content_base64": hostile_b64,
                "content_encoding": "gzip",
                "uncompressed_size": hostile_raw.len() as u64,
                "content_hash": ferrum_edge::admin::spec_codec::sha256_hex(hostile_raw),
                "title": "Hostile",
                "info_version": "1",
                "tags": ["api_v1"],
                "server_urls": [],
                "operation_count": 0,
                "resource_hash": "a".repeat(64),
                "created_at": UtcTimestamp::now().to_rfc3339(),
                "updated_at": UtcTimestamp::now().to_rfc3339()
            }]
        }
    });

    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &hostile_payload).await;
    assert_eq!(
        status, 400,
        "hostile tag restore must be rejected: {:?}",
        body
    );
    let errors = body["validation_errors"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        errors.iter().any(|e| e
            .as_str()
            .is_some_and(|s| s.contains("tag contains forbidden character"))),
        "expected forbidden-tag validation error, got {:?}",
        body
    );
    assert!(
        body.to_string().contains("existing config was NOT deleted"),
        "rejection must advertise pre-delete failure: {:?}",
        body
    );

    let (status, specs, _) = admin_get(&base_url, "/api-specs", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        specs["items"].as_array().map(|a| a.len()),
        Some(1),
        "hostile restore must leave prior specs untouched: {:?}",
        specs
    );
    assert_eq!(specs["items"][0]["id"], "kept-spec");

    // Declared JSON with non-JSON body must also fail closed pre-delete.
    let yaml_raw = b"openapi: \"3.0.3\"\ninfo:\n  title: y\n  version: \"1\"\npaths: {}\n";
    let yaml_compressed =
        ferrum_edge::admin::spec_codec::compress_gzip(yaml_raw).expect("compress yaml");
    let mismatch_b64 = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(&yaml_compressed)
    };
    let mismatch_payload = json!({
        "proxies": [{
            "id": "mismatch-proxy",
            "listen_path": "/mismatch",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true,
            "api_spec_id": "mismatch-spec"
        }],
        "api_specs": {
            "section_version": "2",
            "items": [{
                "id": "mismatch-spec",
                "namespace": "ferrum",
                "proxy_id": "mismatch-proxy",
                "spec_version": "3.0.3",
                "spec_format": "json",
                "spec_content_base64": mismatch_b64,
                "content_encoding": "gzip",
                "uncompressed_size": yaml_raw.len() as u64,
                "content_hash": ferrum_edge::admin::spec_codec::sha256_hex(yaml_raw),
                "title": "y",
                "info_version": "1",
                "tags": [],
                "server_urls": [],
                "operation_count": 0,
                "resource_hash": "a".repeat(64),
                "created_at": UtcTimestamp::now().to_rfc3339(),
                "updated_at": UtcTimestamp::now().to_rfc3339()
            }]
        }
    });
    let (status, body) = admin_post(
        &base_url,
        "/restore?confirm=true",
        &token,
        &mismatch_payload,
    )
    .await;
    assert_eq!(
        status, 400,
        "format-mismatch restore must be rejected: {:?}",
        body
    );
    let errors = body["validation_errors"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        errors.iter().any(|e| e.as_str().is_some_and(|s| {
            s.contains("document is not valid JSON for declared spec_format")
        })),
        "expected declared-format validation error, got {:?}",
        body
    );

    let (status, specs, _) = admin_get(&base_url, "/api-specs", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        specs["items"].as_array().map(|a| a.len()),
        Some(1),
        "format-mismatch restore must leave prior specs untouched: {:?}",
        specs
    );
}

/// When `delete_all_resources` fails on an ATOMIC backend (SQL runs the clear in
/// one transaction), nothing was deleted, so the prior config is fully intact.
/// Restore must return `500` with `rollback: "not_needed"` and retain the prior
/// config WITHOUT invoking a second delete/import — a compensating re-clear would
/// be unnecessary and could delete `api_specs` or duplicate resources on a
/// transient error.
#[tokio::test]
async fn test_restore_atomic_delete_failure_retains_prior_config() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_restore_delete_fail.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");
    let pool = db.pool();
    let state = db_admin_state(&tc, db, None);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let seed = json!({
        "proxies": [{
            "id": "restore-keep",
            "listen_path": "/keep",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true
        }]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201, "Seed failed: {:?}", body);

    // Make the delete phase fail. On SQLite the clear is one transaction, so the
    // whole clear rolls back and the prior config is untouched.
    sqlx::query(
        "CREATE TRIGGER fail_restore_delete BEFORE DELETE ON proxies \
         WHEN OLD.id = 'restore-keep' \
         BEGIN SELECT RAISE(FAIL, 'injected delete failure'); END",
    )
    .execute(&pool)
    .await
    .expect("Failed to install delete fault-injection trigger");

    let restore_payload = json!({
        "proxies": [{
            "id": "restore-new",
            "listen_path": "/new",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true
        }]
    });
    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &restore_payload).await;

    assert_eq!(status, 500, "Failed restore response: {:?}", body);
    // Atomic clear failure => no rollback attempted; prior config retained.
    assert_eq!(
        body["rollback"].as_str(),
        Some("not_needed"),
        "atomic delete failure must not trigger a rollback re-import: {:?}",
        body
    );
    // A second delete/import was NOT invoked, so there are no rollback errors.
    assert!(
        body["rollback_errors"].is_null(),
        "atomic delete failure must not run a compensating clear (no rollback_errors): {:?}",
        body
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("prior config was retained"),
        "response must confirm the prior config was retained: {:?}",
        body
    );

    // The prior proxy survived because the delete transaction rolled back.
    let (status, _, _) = admin_get(&base_url, "/proxies/restore-keep", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the prior proxy must survive a failed atomic delete"
    );
    // The restore payload's proxy must NOT have been imported — the import phase
    // never ran because the clear failed and returned early.
    let (status, _, _) = admin_get(&base_url, "/proxies/restore-new", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::NOT_FOUND,
        "no import must occur when the atomic clear fails"
    );
}

#[tokio::test]
async fn test_restore_replaces_all_config() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Seed initial data
    let seed = json!({
        "consumers": [
            {"id": "old_c1", "username": "old_user", "credentials": {}},
        ],
        "proxies": [
            {"id": "old_p1", "listen_path": "/old", "backend_scheme": "http", "backend_host": "localhost", "backend_port": 8080, "strip_listen_path": true}
        ]
    });
    let (status, _) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201);

    // Restore with new data
    let restore_payload = json!({
        "consumers": [
            {"id": "new_c1", "username": "new_user1", "credentials": {}},
            {"id": "new_c2", "username": "new_user2", "credentials": {}}
        ],
        "proxies": [
            {"id": "new_p1", "listen_path": "/new1", "backend_scheme": "http", "backend_host": "localhost", "backend_port": 8080, "strip_listen_path": true},
            {"id": "new_p2", "listen_path": "/new2", "backend_scheme": "http", "backend_host": "localhost", "backend_port": 8080, "strip_listen_path": true}
        ]
    });
    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &restore_payload).await;
    assert_eq!(status, 200, "Restore failed: {:?}", body);
    assert_eq!(body["restored"]["consumers"], 2);
    assert_eq!(body["restored"]["proxies"], 2);

    // Verify old data is gone
    let (status, _, _) = admin_get(&base_url, "/consumers/old_c1", &token).await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    let (status, _, _) = admin_get(&base_url, "/proxies/old_p1", &token).await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);

    // Verify new data exists
    let (status, _, _) = admin_get(&base_url, "/consumers/new_c1", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let (status, _, _) = admin_get(&base_url, "/proxies/new_p1", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
}

#[tokio::test]
async fn test_backup_then_restore_roundtrip() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Seed data
    let seed = json!({
        "consumers": [
            {"id": "rt_c1", "username": "roundtrip_user", "credentials": {}},
        ],
        "upstreams": [
            {"id": "rt_u1", "name": "roundtrip_upstream", "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]}
        ],
        "proxies": [
            {"id": "rt_p1", "listen_path": "/roundtrip", "backend_scheme": "http", "backend_host": "localhost", "backend_port": 8080, "strip_listen_path": true}
        ],
        "plugin_configs": [
            {"id": "rt_pc1", "plugin_name": "rate_limiting", "scope": "global", "enabled": true, "config": {"limits": [{"scope": "default", "window_seconds": 60, "max_requests": 100}]}}
        ]
    });
    let (status, _) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201);

    // Backup
    let (status, backup, _) = admin_get(&base_url, "/backup", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);

    // Wipe by restoring empty config
    let (status, _) = admin_post(&base_url, "/restore?confirm=true", &token, &json!({})).await;
    assert_eq!(status, 200);

    // Verify wiped
    let (status, check, _) = admin_get(&base_url, "/backup", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(check["counts"]["proxies"], 0);

    // Restore from backup
    let (status, body) = admin_post(&base_url, "/restore?confirm=true", &token, &backup).await;
    assert_eq!(status, 200, "Roundtrip restore failed: {:?}", body);
    assert_eq!(body["restored"]["consumers"], 1);
    assert_eq!(body["restored"]["upstreams"], 1);
    assert_eq!(body["restored"]["proxies"], 1);
    assert_eq!(body["restored"]["plugin_configs"], 1);

    // Verify data is back
    let (status, _, _) = admin_get(&base_url, "/consumers/rt_c1", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let (status, _, _) = admin_get(&base_url, "/proxies/rt_p1", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
}

#[tokio::test]
async fn test_backup_then_restore_roundtrip_with_proxy_plugin_association() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let seed = json!({
        "proxies": [
            {
                "id": "assoc-rt-proxy",
                "listen_path": "/assoc-rt",
                "backend_scheme": "http",
                "backend_host": "localhost",
                "backend_port": 8080,
                "strip_listen_path": true,
                "plugins": [{"plugin_config_id": "assoc-rt-pc"}]
            }
        ],
        "plugin_configs": [
            {
                "id": "assoc-rt-pc",
                "plugin_name": "key_auth",
                "scope": "proxy",
                "proxy_id": "assoc-rt-proxy",
                "enabled": true,
                "config": {"key_location": "header:X-API-Key"}
            }
        ]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201, "Seed batch failed: {:?}", body);

    let (status, backup, _) = admin_get(&base_url, "/backup", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);

    let (status, body) = admin_post(&base_url, "/restore?confirm=true", &token, &backup).await;
    assert_eq!(status, 200, "Roundtrip restore failed: {:?}", body);
    assert_eq!(body["restored"]["proxies"], 1);
    assert_eq!(body["restored"]["plugin_configs"], 1);

    let (status, proxy_body, _) = admin_get(&base_url, "/proxies/assoc-rt-proxy", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(proxy_body["plugins"][0]["plugin_config_id"], "assoc-rt-pc");
}

#[tokio::test]
async fn test_restore_file_mode_returns_503_no_database() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "file".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body) = admin_post(&base_url, "/restore?confirm=true", &token, &json!({})).await;
    assert_eq!(
        status, 503,
        "file/DP restore must report no database, not read-only: {body:?}"
    );
    assert_eq!(body["error"], "No database");

    let (status, body) = admin_post(&base_url, "/batch", &token, &json!({"proxies": []})).await;
    assert_eq!(
        status, 403,
        "other file-mode writes must stay read-only 403: {body:?}"
    );
    assert!(
        body["error"].as_str().unwrap().contains("read-only"),
        "batch in file mode must keep the generic RO body: {body:?}"
    );
}

#[tokio::test]
async fn test_restore_read_only_with_database_still_forbidden() {
    let tc = TestConfig::default();
    let (mut state, _dir) = create_db_admin_state(&tc).await;
    state.read_only = true;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body) = admin_post(
        &base_url,
        "/restore?confirm=true",
        &token,
        &json!({
            "proxies": [{
                "id": "should-not-land",
                "listen_path": "/nope",
                "backend_scheme": "http",
                "backend_host": "localhost",
                "backend_port": 8080
            }]
        }),
    )
    .await;
    assert_eq!(
        status, 403,
        "database-mode read-only restore must not fall through to a write: {body:?}"
    );
    assert!(
        body["error"].as_str().unwrap().contains("read-only"),
        "genuine read-only restore must keep the 403 body: {body:?}"
    );
}

#[tokio::test]
async fn test_restore_rejects_omitted_resource_ids() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let seed = json!({
        "proxies": [{
            "id": "restore-keep",
            "listen_path": "/keep",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080
        }]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201, "seed failed: {body:?}");

    let (status, body) = admin_post(
        &base_url,
        "/restore?confirm=true",
        &token,
        &json!({
            "consumers": [{
                "username": "noid-user",
                "credentials": {"keyauth": [{"key": "k"}]}
            }]
        }),
    )
    .await;
    assert_eq!(status, 400, "restore without ids must 400: {body:?}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("existing config was NOT deleted"),
        "omitted-id restore must stay fail-safe: {body:?}"
    );
    let errors = body["validation_errors"]
        .as_array()
        .expect("validation_errors");
    assert!(
        errors
            .iter()
            .any(|e| e.as_str().unwrap_or("").contains("POST /restore does not")),
        "restore must explain that ids are required: {body:?}"
    );

    let (status, _, _) = admin_get(&base_url, "/proxies/restore-keep", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "omitted-id restore must not delete existing config"
    );
}

#[tokio::test]
async fn test_batch_rejects_unknown_envelope_keys() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body) = admin_post(
        &base_url,
        "/batch",
        &token,
        &json!({
            "updates": {"proxies": [{"id": "keep-a", "listen_path": "/keep-a-UPDATED"}]},
            "deletes": {"proxies": ["keep-a"]},
            "dry_run": true,
            "proxies": [{
                "id": "unk-created",
                "listen_path": "/unk",
                "backend_scheme": "http",
                "backend_host": "localhost",
                "backend_port": 8080
            }]
        }),
    )
    .await;
    assert_eq!(
        status, 400,
        "unknown batch envelope keys must 400: {body:?}"
    );
    let error = body["error"].as_str().unwrap_or("");
    assert!(
        error.contains("unknown field"),
        "batch must name the unknown field: {body:?}"
    );
    assert!(
        error.contains("updates") || error.contains("deletes") || error.contains("dry_run"),
        "batch must reject unimplemented mutation verbs: {body:?}"
    );

    let (status, _, _) = admin_get(&base_url, "/proxies/unk-created", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::NOT_FOUND,
        "rejected envelope must not persist the nested create"
    );
}

#[tokio::test]
async fn test_batch_accepts_backup_metadata_keys() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body) = admin_post(
        &base_url,
        "/batch",
        &token,
        &json!({
            "version": "1",
            "ferrum_version": "0.9.0",
            "exported_at": "2026-08-19T00:00:00Z",
            "source": "database",
            "counts": {
                "proxies": 1,
                "consumers": 0,
                "plugin_configs": 0,
                "upstreams": 0,
                "api_specs": 0,
                "gateway_trust_bundles": 0
            },
            "api_specs": {"section_version": "2", "items": []},
            "gateway_trust_bundles": [],
            "proxies": [{
                "id": "from-backup",
                "listen_path": "/from-backup",
                "backend_scheme": "http",
                "backend_host": "localhost",
                "backend_port": 8080
            }]
        }),
    )
    .await;
    assert_eq!(
        status, 201,
        "GET /backup metadata must still be a valid additive import: {body:?}"
    );
    assert_eq!(body["created"]["proxies"], 1);
}

#[tokio::test]
async fn test_batch_rejects_schema_invalid_metadata_shapes() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Same three shape mismatches restore now 400s, plus a valid backup
    // artifact that must still create. Parse failures use restore's
    // `{"error": "Invalid JSON body: …"}` envelope.
    for (label, payload) in [
        ("non-object counts", json!({"counts": []})),
        ("array api_specs", json!({"api_specs": []})),
        (
            "non-array gateway_trust_bundles",
            json!({"gateway_trust_bundles": {}}),
        ),
    ] {
        let (status, body) = admin_post(&base_url, "/batch", &token, &payload).await;
        assert_eq!(status, 400, "{label} must 400: {body:?}");
        let error = body["error"].as_str().unwrap_or("");
        assert!(
            error.starts_with("Invalid JSON body:"),
            "{label} must use restore's parse-error shape: {body:?}"
        );
        assert!(
            body.get("created").is_none(),
            "{label} must not report a created graph: {body:?}"
        );
    }

    let (status, body) = admin_post(
        &base_url,
        "/batch",
        &token,
        &json!({
            "version": "1",
            "ferrum_version": "0.9.5",
            "exported_at": "2026-09-16T00:00:00Z",
            "source": "database",
            "counts": {
                "proxies": 1,
                "consumers": 0,
                "plugin_configs": 0,
                "upstreams": 0,
                "api_specs": 0,
                "gateway_trust_bundles": 0
            },
            "api_specs": {"section_version": "2", "items": []},
            "gateway_trust_bundles": [],
            "proxies": [{
                "id": "from-typed-backup",
                "listen_path": "/from-typed-backup",
                "backend_scheme": "http",
                "backend_host": "localhost",
                "backend_port": 8080
            }]
        }),
    )
    .await;
    assert_eq!(
        status, 201,
        "a valid backup artifact must still round-trip through POST /batch: {body:?}"
    );
    assert_eq!(body["created"]["proxies"], 1);
}

#[tokio::test]
async fn test_proxy_and_batch_accept_upstream_id_without_backend_host() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body) = admin_post(
        &base_url,
        "/upstreams",
        &token,
        &json!({
            "id": "user-svc-upstream",
            "name": "user-service-pool",
            "algorithm": "round_robin",
            "targets": [
                {"host": "10.0.1.10", "port": 3000, "weight": 100}
            ]
        }),
    )
    .await;
    assert_eq!(status, 201, "upstream create failed: {body:?}");

    let (status, body) = admin_post(
        &base_url,
        "/proxies",
        &token,
        &json!({
            "id": "via-up",
            "listen_path": "/via-up",
            "backend_scheme": "http",
            "upstream_id": "user-svc-upstream"
        }),
    )
    .await;
    assert_eq!(
        status, 201,
        "POST /proxies with upstream_id and no host must succeed: {body:?}"
    );
    assert_eq!(body["backend_host"], "");
    assert_eq!(body["backend_port"], 0);
    assert_eq!(body["upstream_id"], "user-svc-upstream");

    let (status, body) = admin_post(
        &base_url,
        "/batch",
        &token,
        &json!({
            "upstreams": [{
                "id": "batch-up",
                "name": "batch-up-pool",
                "algorithm": "round_robin",
                "targets": [{"host": "10.0.1.11", "port": 3000, "weight": 100}]
            }],
            "proxies": [{
                "name": "user-service",
                "listen_path": "/api/users",
                "backend_scheme": "http",
                "upstream_id": "batch-up"
            }]
        }),
    )
    .await;
    assert_eq!(
        status, 201,
        "POST /batch load-balanced example without host must succeed: {body:?}"
    );
    assert_eq!(body["created"]["upstreams"], 1);
    assert_eq!(body["created"]["proxies"], 1);
}

#[tokio::test]
async fn test_batch_create_proxies_persists_hosts() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let batch = json!({
        "proxies": [
            {
                "id": "hosts_p1",
                "listen_path": "/hosts-test",
                "hosts": ["api.example.com", "*.staging.example.com"],
                "backend_scheme": "http",
                "backend_host": "localhost",
                "backend_port": 8080,
                "strip_listen_path": true
            }
        ]
    });

    let (status, body) = admin_post(&base_url, "/batch", &token, &batch).await;
    assert_eq!(status, 201, "Batch create failed: {:?}", body);
    assert_eq!(body["created"]["proxies"], 1);

    // Verify hosts field was persisted by reading the proxy back
    let (status, proxy_body, _) = admin_get(&base_url, "/proxies/hosts_p1", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let hosts = proxy_body["hosts"].as_array().unwrap();
    assert_eq!(hosts.len(), 2);
    assert_eq!(hosts[0], "api.example.com");
    assert_eq!(hosts[1], "*.staging.example.com");
}

#[tokio::test]
async fn test_batch_create_upstreams_persists_service_discovery() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let batch = json!({
        "upstreams": [
            {
                "id": "sd_u1",
                "name": "sd-upstream",
                "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}],
                "service_discovery": {
                    "provider": "dns_sd",
                    "dns_sd": {"service_name": "_http._tcp.local", "poll_interval_seconds": 60},
                    "default_weight": 5
                }
            }
        ]
    });

    let (status, body) = admin_post(&base_url, "/batch", &token, &batch).await;
    assert_eq!(status, 201, "Batch create failed: {:?}", body);
    assert_eq!(body["created"]["upstreams"], 1);

    // Verify service_discovery was persisted
    let (status, upstream_body, _) = admin_get(&base_url, "/upstreams/sd_u1", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let sd = &upstream_body["service_discovery"];
    assert!(!sd.is_null(), "service_discovery should be persisted");
    assert_eq!(sd["provider"], "dns_sd");
    assert_eq!(sd["dns_sd"]["service_name"], "_http._tcp.local");
    assert_eq!(sd["dns_sd"]["poll_interval_seconds"], 60);
    assert_eq!(sd["default_weight"], 5);
}

#[tokio::test]
async fn test_restore_persists_normalized_canonical_fields() {
    // Issue #2402: restore must normalize the actual payload before validation
    // and persist that same canonical instance. Raw SQL assertions are required
    // because get_* helpers re-normalize on read and would hide a write miss.
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_restore_normalization.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");
    let pool = db.pool();
    let state = db_admin_state(&tc, db, None);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let noncanonical = json!({
        "consumers": [{
            "id": "norm-consumer",
            "username": "norm_user",
            "custom_id": "   ",
            "credentials": {}
        }],
        "upstreams": [{
            "id": "norm-upstream",
            "name": "norm_upstream",
            "targets": [{"host": "Reviews.Mesh.Internal", "port": 8080, "weight": 100}],
            "backend_tls_sni": "Reviews.Mesh.Internal",
            "backend_tls_san_allow_list": [
                "Reviews.Mesh.Internal",
                "spiffe://Cluster.Local/ns/Default/sa/Reviews"
            ]
        }],
        "proxies": [{
            "id": "norm-proxy",
            "hosts": ["API.Example.COM"],
            "listen_path": "/norm",
            "backend_scheme": "http",
            "backend_host": "Backend.Example.COM",
            "backend_port": 8080,
            "strip_listen_path": true,
            "upstream_id": "norm-upstream"
        }],
        "plugin_configs": [{
            "id": "norm-plugin",
            "plugin_name": "rate_limiting",
            "scope": "global",
            "proxy_id": "",
            "enabled": true,
            "config": {
                "limits": [{"scope": "default", "window_seconds": 60, "max_requests": 100}]
            }
        }]
    });

    // CRUD/batch admission canonical form for parity assertions.
    let (status, body) = admin_post(&base_url, "/batch", &token, &noncanonical).await;
    assert_eq!(status, 201, "CRUD/batch seed failed: {body:?}");

    let crud_hosts: String =
        sqlx::query_scalar("SELECT hosts FROM proxies WHERE id = 'norm-proxy'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let crud_backend_host: String =
        sqlx::query_scalar("SELECT backend_host FROM proxies WHERE id = 'norm-proxy'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let crud_custom_id: Option<String> =
        sqlx::query_scalar("SELECT custom_id FROM consumers WHERE id = 'norm-consumer'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let crud_targets: String =
        sqlx::query_scalar("SELECT targets FROM upstreams WHERE id = 'norm-upstream'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let crud_sni: Option<String> =
        sqlx::query_scalar("SELECT backend_tls_sni FROM upstreams WHERE id = 'norm-upstream'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let crud_sans: Option<String> = sqlx::query_scalar(
        "SELECT backend_tls_san_allow_list FROM upstreams WHERE id = 'norm-upstream'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let crud_proxy_id: Option<String> =
        sqlx::query_scalar("SELECT proxy_id FROM plugin_configs WHERE id = 'norm-plugin'")
            .fetch_one(&pool)
            .await
            .unwrap();

    assert!(
        crud_hosts.contains("api.example.com") && !crud_hosts.contains("API.Example.COM"),
        "batch must persist lowercase hosts: {crud_hosts}"
    );
    assert_eq!(crud_backend_host, "backend.example.com");
    assert!(
        crud_custom_id.is_none(),
        "batch must normalize blank custom_id to NULL: {crud_custom_id:?}"
    );
    assert!(
        crud_targets.contains("reviews.mesh.internal")
            && !crud_targets.contains("Reviews.Mesh.Internal"),
        "batch must persist lowercase upstream hosts: {crud_targets}"
    );
    assert_eq!(crud_sni.as_deref(), Some("reviews.mesh.internal"));
    assert!(
        crud_sans
            .as_deref()
            .is_some_and(|value| value.contains("reviews.mesh.internal")
                && value.contains("spiffe://Cluster.Local/ns/Default/sa/Reviews")),
        "batch must lowercase DNS SANs only: {crud_sans:?}"
    );
    assert!(
        crud_proxy_id.is_none(),
        "batch must normalize blank plugin proxy_id to NULL: {crud_proxy_id:?}"
    );

    let (status, backup, _) = admin_get(&base_url, "/backup", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);

    // Wipe, then restore the original non-canonical wire form (not the backup).
    let (status, body) = admin_post(&base_url, "/restore?confirm=true", &token, &json!({})).await;
    assert_eq!(status, 200, "wipe restore failed: {body:?}");

    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &noncanonical).await;
    assert_eq!(status, 200, "canonicalizing restore failed: {body:?}");

    let restore_hosts: String =
        sqlx::query_scalar("SELECT hosts FROM proxies WHERE id = 'norm-proxy'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let restore_backend_host: String =
        sqlx::query_scalar("SELECT backend_host FROM proxies WHERE id = 'norm-proxy'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let restore_custom_id: Option<String> =
        sqlx::query_scalar("SELECT custom_id FROM consumers WHERE id = 'norm-consumer'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let restore_targets: String =
        sqlx::query_scalar("SELECT targets FROM upstreams WHERE id = 'norm-upstream'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let restore_sni: Option<String> =
        sqlx::query_scalar("SELECT backend_tls_sni FROM upstreams WHERE id = 'norm-upstream'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let restore_sans: Option<String> = sqlx::query_scalar(
        "SELECT backend_tls_san_allow_list FROM upstreams WHERE id = 'norm-upstream'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let restore_proxy_id: Option<String> =
        sqlx::query_scalar("SELECT proxy_id FROM plugin_configs WHERE id = 'norm-plugin'")
            .fetch_one(&pool)
            .await
            .unwrap();

    assert_eq!(restore_hosts, crud_hosts);
    assert_eq!(restore_backend_host, crud_backend_host);
    assert_eq!(restore_custom_id, crud_custom_id);
    assert_eq!(restore_targets, crud_targets);
    assert_eq!(restore_sni, crud_sni);
    assert_eq!(restore_sans, crud_sans);
    assert_eq!(restore_proxy_id, crud_proxy_id);

    // Admin GET / backup surfaces match the durable canonical form.
    let (status, proxy_body, _) = admin_get(&base_url, "/proxies/norm-proxy", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(proxy_body["hosts"][0], "api.example.com");
    assert_eq!(proxy_body["backend_host"], "backend.example.com");

    let (status, consumer_body, _) = admin_get(&base_url, "/consumers/norm-consumer", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert!(
        consumer_body.get("custom_id").is_none() || consumer_body["custom_id"].is_null(),
        "blank custom_id must be omitted after restore: {consumer_body:?}"
    );

    let (status, upstream_body, _) = admin_get(&base_url, "/upstreams/norm-upstream", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(upstream_body["targets"][0]["host"], "reviews.mesh.internal");
    assert_eq!(upstream_body["backend_tls_sni"], "reviews.mesh.internal");
    assert_eq!(
        upstream_body["backend_tls_san_allow_list"][0],
        "reviews.mesh.internal"
    );
    assert_eq!(
        upstream_body["backend_tls_san_allow_list"][1],
        "spiffe://Cluster.Local/ns/Default/sa/Reviews"
    );

    let (status, plugin_body, _) =
        admin_get(&base_url, "/plugins/config/norm-plugin", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert!(
        plugin_body.get("proxy_id").is_none() || plugin_body["proxy_id"].is_null(),
        "blank proxy_id must be omitted after restore: {plugin_body:?}"
    );

    let (status, restored_backup, _) = admin_get(&base_url, "/backup", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        restored_backup["proxies"][0]["hosts"],
        backup["proxies"][0]["hosts"]
    );
    assert_eq!(
        restored_backup["proxies"][0]["backend_host"],
        backup["proxies"][0]["backend_host"]
    );
    assert_eq!(
        restored_backup["upstreams"][0]["backend_tls_sni"],
        backup["upstreams"][0]["backend_tls_sni"]
    );
    assert_eq!(
        restored_backup["upstreams"][0]["backend_tls_san_allow_list"],
        backup["upstreams"][0]["backend_tls_san_allow_list"]
    );
}

#[tokio::test]
async fn test_restore_hashes_consumer_secrets() {
    // `hash_basic_auth_password` (in `src/config/types.rs`) reads
    // `FERRUM_BASIC_AUTH_HMAC_SECRET` from the environment via
    // `resolve_ferrum_var`. The previous single-process libtest run
    // happened to inherit this from whatever test happened to set it
    // first; under nextest's process-per-test model (now used by the
    // sharded `test-integration` job) every test starts with a clean
    // env, so the restore handler errors with the "must be set" message
    // and the assertion below trips on the bubbled-up error string.
    // Set it explicitly here — the value is irrelevant beyond being
    // ≥32 chars; we only assert that the plaintext password was hashed
    // out of the credential, not the hash value itself.
    //
    // SAFETY: this test owns its own admin server, started below after
    // the env var is in place, so no other thread is reading the
    // environment at the moment of mutation.
    unsafe {
        std::env::set_var(
            "FERRUM_BASIC_AUTH_HMAC_SECRET",
            "ferrum-test-basic-auth-hmac-secret-32chars-or-more-aaaaaaaaaa",
        );
    }

    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Restore with a consumer that has a plaintext basicauth password
    let restore_payload = json!({
        "consumers": [
            {
                "id": "hash_c1",
                "username": "hash_user",
                "credentials": {
                    "basicauth": [{
                        "password": "my_secret_password"
                    }]
                }
            }
        ]
    });

    let (status, body) =
        admin_post(&base_url, "/restore?confirm=true", &token, &restore_payload).await;
    assert_eq!(status, 200, "Restore failed: {:?}", body);
    assert_eq!(body["restored"]["consumers"], 1);

    // Read the consumer back and verify the password was hashed
    // (the plaintext "password" key should be removed, replaced by "password_hash")
    let (status, consumer_body, _) = admin_get(&base_url, "/consumers/hash_c1", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let creds = &consumer_body["credentials"]["basicauth"][0];
    // The API redacts password_hash, but the plaintext "password" key should NOT be present
    assert!(
        creds.get("password").is_none() || creds["password"].is_null(),
        "Plaintext password should be removed after hashing, got: {:?}",
        creds
    );
}

// ============================================================================
// Upstream Cached Config Fallback Tests
// ============================================================================

#[tokio::test]
async fn test_list_upstreams_falls_back_to_cached_config() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: Some(Arc::new(ArcSwap::new(Arc::new(
            create_test_gateway_config_with_upstreams(),
        )))),
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, data_source) = admin_get(&base_url, "/upstreams", &token).await;

    assert_eq!(status, 200);
    let upstreams = body["data"]
        .as_array()
        .expect("Should return envelope data array of upstreams");
    assert_eq!(upstreams.len(), 2);
    assert_eq!(upstreams[0]["id"], "upstream-1");
    assert_eq!(upstreams[1]["id"], "upstream-2");
    assert_eq!(
        data_source.as_deref(),
        Some("cached"),
        "Should indicate data is from cache"
    );
}

#[tokio::test]
async fn test_get_upstream_by_id_falls_back_to_cached_config() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: Some(Arc::new(ArcSwap::new(Arc::new(
            create_test_gateway_config_with_upstreams(),
        )))),
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, data_source) = admin_get(&base_url, "/upstreams/upstream-2", &token).await;

    assert_eq!(status, 200);
    assert_eq!(body["id"], "upstream-2");
    assert_eq!(body["name"], "backend-pool-2");
    assert_eq!(data_source.as_deref(), Some("cached"));
}

#[tokio::test]
async fn test_get_upstream_not_found_in_cache() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: Some(Arc::new(ArcSwap::new(Arc::new(
            create_test_gateway_config_with_upstreams(),
        )))),
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, data_source) = admin_get(&base_url, "/upstreams/nonexistent", &token).await;

    assert_eq!(status, 404);
    assert!(body["error"].as_str().unwrap().contains("not found"));
    assert_eq!(data_source, None);
}

// ---- Cached fallback after a database read error (issue #6143) ----

/// A database-mode admin whose store fails every read (closed pool) while its
/// cached snapshot still holds proxies, a consumer, a plugin config and
/// upstreams.
async fn start_failed_store_admin_with_cache(
    tc: &TestConfig,
) -> (String, tokio::sync::watch::Sender<bool>, tempfile::TempDir) {
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_failed_store.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");
    db.pool().close().await;
    let state = db_admin_state(tc, db, Some(create_test_gateway_config_with_upstreams()));
    let (base_url, shutdown) = start_test_admin(state).await;
    (base_url, shutdown, temp_dir)
}

#[tokio::test]
async fn cached_fallback_miss_after_db_error_is_503_with_stale_marker() {
    let tc = TestConfig::default();
    let (base_url, _shutdown, _dir) = start_failed_store_admin_with_cache(&tc).await;
    let token = generate_test_token(&tc);

    // The cached snapshot may predate a resource the database holds, so a
    // miss must never read as Edge's authoritative not-found answer.
    for path in [
        "/proxies/created-after-snapshot",
        "/consumers/created-after-snapshot",
        "/plugins/config/created-after-snapshot",
        "/upstreams/created-after-snapshot",
    ] {
        let (status, body, data_source) = admin_get(&base_url, path, &token).await;
        assert_eq!(status, 503, "{path}: {body}");
        assert_eq!(
            body,
            json!({"error": ferrum_edge::admin::CACHED_FALLBACK_MISS_MESSAGE}),
            "{path}"
        );
        assert_eq!(data_source.as_deref(), Some("cached"), "{path}");
    }
}

#[tokio::test]
async fn cached_fallback_hit_after_db_error_stays_200_with_stale_marker() {
    let tc = TestConfig::default();
    let (base_url, _shutdown, _dir) = start_failed_store_admin_with_cache(&tc).await;
    let token = generate_test_token(&tc);

    for (path, id) in [
        ("/proxies/proxy-1", "proxy-1"),
        ("/consumers/consumer-1", "consumer-1"),
        ("/plugins/config/plugin-cfg-1", "plugin-cfg-1"),
        ("/upstreams/upstream-2", "upstream-2"),
    ] {
        let (status, body, data_source) = admin_get(&base_url, path, &token).await;
        assert_eq!(status, 200, "{path}: {body}");
        assert_eq!(body["id"], id, "{path}");
        assert_eq!(data_source.as_deref(), Some("cached"), "{path}");
    }

    // A list served from the cache after the same failure is marked stale too.
    for path in ["/proxies", "/consumers", "/plugins/config", "/upstreams"] {
        let (status, body, data_source) = admin_get(&base_url, path, &token).await;
        assert_eq!(status, 200, "{path}: {body}");
        assert!(body["data"].is_array(), "{path}: {body}");
        assert_eq!(data_source.as_deref(), Some("cached"), "{path}");
    }
}

#[tokio::test]
async fn test_list_upstreams_no_db_no_cache_returns_503() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/upstreams", &token).await;

    assert_eq!(status, 503);
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("No database and no cached config")
    );
}

#[tokio::test]
async fn test_get_upstream_no_db_no_cache_returns_503() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/upstreams/any-id", &token).await;

    assert_eq!(status, 503);
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("No database and no cached config")
    );
}

// ============================================================================
// Upstream CRUD with Real SQLite DB
// ============================================================================

#[tokio::test]
async fn test_upstream_crud_create_and_read() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let upstream = json!({
        "id": "crud-u1",
        "name": "test-upstream",
        "targets": [
            {"host": "10.0.0.1", "port": 8080, "weight": 100},
            {"host": "10.0.0.2", "port": 8080, "weight": 50}
        ],
        "algorithm": "round_robin"
    });

    let (status, body) = admin_post(&base_url, "/upstreams", &token, &upstream).await;
    assert_eq!(status, 201, "Create upstream failed: {:?}", body);

    // Read it back
    let (status, body, _) = admin_get(&base_url, "/upstreams/crud-u1", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["id"], "crud-u1");
    assert_eq!(body["name"], "test-upstream");
    let targets = body["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 2);
    assert_eq!(targets[0]["host"], "10.0.0.1");
    assert_eq!(targets[1]["host"], "10.0.0.2");

    // List should include it
    let (status, body, _) = admin_get(&base_url, "/upstreams", &token).await;
    assert_eq!(status, 200);
    let upstreams = body["data"].as_array().unwrap();
    assert_eq!(upstreams.len(), 1);
    assert_eq!(upstreams[0]["id"], "crud-u1");
}

#[tokio::test]
async fn test_upstream_crud_update() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Create
    let upstream = json!({
        "id": "upd-u1",
        "name": "original-upstream",
        "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]
    });
    let (status, _) = admin_post(&base_url, "/upstreams", &token, &upstream).await;
    assert_eq!(status, 201);

    // Update with new targets and name
    let updated = json!({
        "id": "upd-u1",
        "name": "updated-upstream",
        "targets": [
            {"host": "10.0.0.5", "port": 9090, "weight": 200},
            {"host": "10.0.0.6", "port": 9090, "weight": 300}
        ],
        "algorithm": "least_connections"
    });
    let (status, body) = admin_put(&base_url, "/upstreams/upd-u1", &token, &updated).await;
    assert_eq!(status, 200, "Update upstream failed: {:?}", body);

    // Verify update
    let (status, body, _) = admin_get(&base_url, "/upstreams/upd-u1", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["name"], "updated-upstream");
    let targets = body["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 2);
    assert_eq!(targets[0]["host"], "10.0.0.5");
}

#[tokio::test]
async fn test_upstream_crud_delete() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Create
    let upstream = json!({
        "id": "del-u1",
        "name": "delete-me",
        "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]
    });
    let (status, _) = admin_post(&base_url, "/upstreams", &token, &upstream).await;
    assert_eq!(status, 201);

    // Delete
    let (status, _) = admin_delete(&base_url, "/upstreams/del-u1", &token).await;
    assert_eq!(status, 204);

    // Verify gone
    let (status, _, _) = admin_get(&base_url, "/upstreams/del-u1", &token).await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn test_upstream_delete_referenced_by_proxy_returns_409() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Create upstream
    let upstream = json!({
        "id": "ref-u1",
        "name": "referenced-upstream",
        "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]
    });
    let (status, _) = admin_post(&base_url, "/upstreams", &token, &upstream).await;
    assert_eq!(status, 201);

    // Create proxy referencing the upstream
    let proxy = json!({
        "id": "ref-p1",
        "listen_path": "/ref-test",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080,
        "strip_listen_path": true,
        "upstream_id": "ref-u1"
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy).await;
    assert_eq!(status, 201, "Create proxy failed: {:?}", body);

    // Attempt to delete upstream — should be blocked with 409
    let (status, body) = admin_delete(&base_url, "/upstreams/ref-u1", &token).await;
    assert_eq!(
        status, 409,
        "Should return 409 CONFLICT when upstream is referenced by proxy: {:?}",
        body
    );
    assert!(
        body["error"].as_str().unwrap_or("").contains("referenced"),
        "Error should mention upstream is referenced: {:?}",
        body
    );
}

#[tokio::test]
async fn test_upstream_delete_referenced_by_mesh_route_dispatch_returns_409() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let upstream = json!({
        "id": "mrd-ref-u1",
        "name": "mrd-referenced-upstream",
        "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]
    });
    let (status, _) = admin_post(&base_url, "/upstreams", &token, &upstream).await;
    assert_eq!(status, 201);

    let proxy = json!({
        "id": "mrd-ref-p1",
        "listen_path": "/mrd-ref-test",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080,
        "strip_listen_path": true
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy).await;
    assert_eq!(status, 201, "Create proxy failed: {:?}", body);

    let plugin = json!({
        "id": "mrd-ref-plugin",
        "plugin_name": "mesh_route_dispatch",
        "scope": "proxy",
        "proxy_id": "mrd-ref-p1",
        "enabled": true,
        "config": {
            "rules": [{
                "match": {"methods": ["GET"]},
                "destination": {"upstream_id": "mrd-ref-u1"}
            }]
        }
    });
    let (status, body) = admin_post(&base_url, "/plugins/config", &token, &plugin).await;
    assert_eq!(status, 201, "Create plugin failed: {:?}", body);

    let (status, body) = admin_delete(&base_url, "/upstreams/mrd-ref-u1", &token).await;
    assert_eq!(
        status, 409,
        "Should return 409 CONFLICT when upstream is referenced by mesh_route_dispatch: {:?}",
        body
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or("")
            .contains("mesh_route_dispatch"),
        "Error should mention mesh_route_dispatch reference: {:?}",
        body
    );
}

#[tokio::test]
async fn test_consumer_delete_referenced_by_access_control_returns_409() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let consumer = json!({
        "id": "acl-cs",
        "username": "acluser",
        "credentials": {"keyauth": [{"key": "acl-key-1-0123456789"}]}
    });
    let (status, body) = admin_post(&base_url, "/consumers", &token, &consumer).await;
    assert_eq!(status, 201, "Create consumer failed: {:?}", body);

    let proxy = json!({
        "id": "acl-px",
        "listen_path": "/acl-cascade",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080,
        "strip_listen_path": true
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy).await;
    assert_eq!(status, 201, "Create proxy failed: {:?}", body);

    let plugin = json!({
        "id": "acl-pc",
        "plugin_name": "access_control",
        "scope": "proxy",
        "proxy_id": "acl-px",
        "enabled": true,
        "config": {"allowed_consumers": ["acluser"]}
    });
    let (status, body) = admin_post(&base_url, "/plugins/config", &token, &plugin).await;
    assert_eq!(status, 201, "Create plugin failed: {:?}", body);

    let (status, body) = admin_delete(&base_url, "/consumers/acl-cs", &token).await;
    assert_eq!(
        status, 409,
        "Should return 409 when access_control still names the username: {:?}",
        body
    );
    assert_eq!(
        body["error"].as_str().unwrap_or(""),
        "Consumer is referenced by one or more access_control plugin_configs and cannot be deleted",
        "409 body must use the documented error string: {:?}",
        body
    );

    let (status, _, _) = admin_get(&base_url, "/consumers/acl-cs", &token).await;
    assert_eq!(status, 200, "consumer must survive a refused delete");

    let (status, plugin_body, _) = admin_get(&base_url, "/plugins/config/acl-pc", &token).await;
    assert_eq!(status, 200);
    assert_eq!(
        plugin_body["config"]["allowed_consumers"],
        json!(["acluser"]),
        "refused delete must not rewrite the operator's plugin config: {:?}",
        plugin_body
    );

    let deny_only = json!({
        "id": "acl-pc",
        "plugin_name": "access_control",
        "scope": "proxy",
        "proxy_id": "acl-px",
        "enabled": true,
        "config": {"disallowed_consumers": ["acluser"]}
    });
    let (status, body) = admin_put(
        &base_url,
        "/plugins/config/acl-pc?expected_proxy_ids=",
        &token,
        &deny_only,
    )
    .await;
    assert_eq!(
        status, 200,
        "Updating access_control to a deny-list must succeed: {:?}",
        body
    );

    let (status, _) = admin_delete(&base_url, "/consumers/acl-cs", &token).await;
    assert_eq!(
        status, 204,
        "disallowed_consumers must not block consumer delete"
    );
    let (status, _, _) = admin_get(&base_url, "/consumers/acl-cs", &token).await;
    assert_eq!(status, 404);

    let (status, plugin_body, _) = admin_get(&base_url, "/plugins/config/acl-pc", &token).await;
    assert_eq!(status, 200);
    assert_eq!(
        plugin_body["config"]["disallowed_consumers"],
        json!(["acluser"]),
        "successful delete must not rewrite the operator's plugin config: {:?}",
        plugin_body
    );
}

/// A rename detaches every byte-for-byte `access_control` entry naming the old
/// username, so `PUT /consumers/{id}` that changes the username is refused with
/// `409` while one does — on the deny side as well as the allow side, because a
/// renamed principal would otherwise silently escape its revocation.
#[tokio::test]
async fn test_consumer_rename_referenced_by_access_control_returns_409() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let consumer = json!({
        "id": "acl-rename-cs",
        "username": "mallory"
    });
    let (status, body) = admin_post(&base_url, "/consumers", &token, &consumer).await;
    assert_eq!(status, 201, "Create consumer failed: {:?}", body);

    let proxy = json!({
        "id": "acl-rename-px",
        "listen_path": "/acl-rename",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080,
        "strip_listen_path": true
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy).await;
    assert_eq!(status, 201, "Create proxy failed: {:?}", body);

    let deny_only = json!({
        "id": "acl-rename-pc",
        "plugin_name": "access_control",
        "scope": "proxy",
        "proxy_id": "acl-rename-px",
        "enabled": true,
        "config": {"disallowed_consumers": ["mallory"]}
    });
    let (status, body) = admin_post(&base_url, "/plugins/config", &token, &deny_only).await;
    assert_eq!(status, 201, "Create plugin failed: {:?}", body);

    let renamed = json!({
        "id": "acl-rename-cs",
        "username": "m.reyes"
    });
    let (status, body) = admin_put(&base_url, "/consumers/acl-rename-cs", &token, &renamed).await;
    assert_eq!(
        status, 409,
        "a rename must be refused while disallowed_consumers names the old username: {:?}",
        body
    );
    assert_eq!(
        body["error"].as_str().unwrap_or(""),
        "Consumer is referenced by one or more access_control plugin_configs and cannot be renamed",
        "409 body must use the documented error string: {:?}",
        body
    );
    let (status, consumer_body, _) = admin_get(&base_url, "/consumers/acl-rename-cs", &token).await;
    assert_eq!(status, 200);
    assert_eq!(
        consumer_body["username"], "mallory",
        "a refused rename must leave the consumer unchanged: {:?}",
        consumer_body
    );

    // An update that keeps the username is unaffected by the guard.
    let regrouped = json!({
        "id": "acl-rename-cs",
        "username": "mallory",
        "acl_groups": ["contractors"]
    });
    let (status, body) = admin_put(&base_url, "/consumers/acl-rename-cs", &token, &regrouped).await;
    assert_eq!(status, 200, "a non-rename update must succeed: {:?}", body);

    // The allow side pins the username too.
    let allow_only = json!({
        "id": "acl-rename-pc",
        "plugin_name": "access_control",
        "scope": "proxy",
        "proxy_id": "acl-rename-px",
        "enabled": true,
        "config": {"allowed_consumers": ["mallory"]}
    });
    let (status, body) = admin_put(
        &base_url,
        "/plugins/config/acl-rename-pc?expected_proxy_ids=",
        &token,
        &allow_only,
    )
    .await;
    assert_eq!(status, 200, "Updating access_control failed: {:?}", body);
    let (status, body) = admin_put(&base_url, "/consumers/acl-rename-cs", &token, &renamed).await;
    assert_eq!(
        status, 409,
        "a rename must be refused while allowed_consumers names the old username: {:?}",
        body
    );

    // Once the policy names the new username, the rename succeeds.
    let retargeted = json!({
        "id": "acl-rename-pc",
        "plugin_name": "access_control",
        "scope": "proxy",
        "proxy_id": "acl-rename-px",
        "enabled": true,
        "config": {"allowed_consumers": ["m.reyes"]}
    });
    let (status, body) = admin_put(
        &base_url,
        "/plugins/config/acl-rename-pc?expected_proxy_ids=",
        &token,
        &retargeted,
    )
    .await;
    assert_eq!(status, 200, "Updating access_control failed: {:?}", body);
    let (status, body) = admin_put(&base_url, "/consumers/acl-rename-cs", &token, &renamed).await;
    assert_eq!(
        status, 200,
        "a rename of an unreferenced username must succeed: {:?}",
        body
    );
    let (status, consumer_body, _) = admin_get(&base_url, "/consumers/acl-rename-cs", &token).await;
    assert_eq!(status, 200);
    assert_eq!(consumer_body["username"], "m.reyes");
}

#[tokio::test]
async fn test_delete_hand_managed_proxy_orphan_cleans_last_referenced_hand_owned_upstream() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let upstream = json!({
        "id": "cas-up-hand",
        "name": "cas-up-hand",
        "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]
    });
    let (status, body) = admin_post(&base_url, "/upstreams", &token, &upstream).await;
    assert_eq!(status, 201, "Create upstream failed: {:?}", body);

    let shared = json!({
        "id": "cas-up-shared",
        "name": "cas-up-shared",
        "targets": [{"host": "10.0.0.2", "port": 8080, "weight": 100}]
    });
    let (status, body) = admin_post(&base_url, "/upstreams", &token, &shared).await;
    assert_eq!(status, 201, "Create shared upstream failed: {:?}", body);

    let sole = json!({
        "id": "cas-px-sole",
        "listen_path": "/cas-sole",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080,
        "strip_listen_path": true,
        "upstream_id": "cas-up-hand"
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &sole).await;
    assert_eq!(status, 201, "Create sole proxy failed: {:?}", body);

    let shared_a = json!({
        "id": "cas-px-shared-a",
        "listen_path": "/cas-shared-a",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080,
        "strip_listen_path": true,
        "upstream_id": "cas-up-shared"
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &shared_a).await;
    assert_eq!(status, 201, "Create shared proxy A failed: {:?}", body);

    let shared_b = json!({
        "id": "cas-px-shared-b",
        "listen_path": "/cas-shared-b",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080,
        "strip_listen_path": true,
        "upstream_id": "cas-up-shared"
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &shared_b).await;
    assert_eq!(status, 201, "Create shared proxy B failed: {:?}", body);

    let (status, _) = admin_delete(&base_url, "/proxies/cas-px-sole", &token).await;
    assert_eq!(status, 204);
    let (status, body, _) = admin_get(&base_url, "/upstreams/cas-up-hand", &token).await;
    assert_eq!(
        status, 404,
        "last-referenced hand-owned upstream must be orphan-cleaned: {:?}",
        body
    );

    let (status, _) = admin_delete(&base_url, "/proxies/cas-px-shared-a", &token).await;
    assert_eq!(status, 204);
    let (status, _, _) = admin_get(&base_url, "/upstreams/cas-up-shared", &token).await;
    assert_eq!(
        status, 200,
        "shared hand-owned upstream must survive while another proxy still references it"
    );

    let (status, _) = admin_delete(&base_url, "/proxies/cas-px-shared-b", &token).await;
    assert_eq!(status, 204);
    let (status, _, _) = admin_get(&base_url, "/upstreams/cas-up-shared", &token).await;
    assert_eq!(
        status, 404,
        "shared hand-owned upstream must be orphan-cleaned after the last proxy is deleted"
    );
}

#[tokio::test]
async fn test_delete_proxy_orphan_cleans_last_referenced_hand_owned_upstream_by_default() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let upstream = json!({
        "id": "orphan-up-default",
        "name": "orphan-up-default",
        "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]
    });
    let (status, body) = admin_post(&base_url, "/upstreams", &token, &upstream).await;
    assert_eq!(status, 201, "Create upstream failed: {:?}", body);

    let proxy = json!({
        "id": "orphan-px-default",
        "listen_path": "/orphan-default",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080,
        "strip_listen_path": true,
        "upstream_id": "orphan-up-default"
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy).await;
    assert_eq!(status, 201, "Create proxy failed: {:?}", body);

    let (status, _) = admin_delete(&base_url, "/proxies/orphan-px-default", &token).await;
    assert_eq!(status, 204);
    let (status, body, _) = admin_get(&base_url, "/upstreams/orphan-up-default", &token).await;
    assert_eq!(
        status, 404,
        "omitting cleanup_orphaned_upstream must keep today's orphan cleanup: {:?}",
        body
    );
}

#[tokio::test]
async fn test_delete_proxy_opt_out_preserves_last_referenced_hand_owned_upstream() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let upstream = json!({
        "id": "orphan-up-keep",
        "name": "orphan-up-keep",
        "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]
    });
    let (status, body) = admin_post(&base_url, "/upstreams", &token, &upstream).await;
    assert_eq!(status, 201, "Create upstream failed: {:?}", body);

    let proxy = json!({
        "id": "orphan-px-keep",
        "listen_path": "/orphan-keep",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080,
        "strip_listen_path": true,
        "upstream_id": "orphan-up-keep"
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy).await;
    assert_eq!(status, 201, "Create proxy failed: {:?}", body);

    let (status, body) = admin_delete(
        &base_url,
        "/proxies/orphan-px-keep?cleanup_orphaned_upstream=false",
        &token,
    )
    .await;
    assert_eq!(status, 204, "opt-out delete must succeed: {:?}", body);
    let (status, body, _) = admin_get(&base_url, "/upstreams/orphan-up-keep", &token).await;
    assert_eq!(
        status, 200,
        "cleanup_orphaned_upstream=false must leave the upstream queryable: {:?}",
        body
    );
    assert_eq!(body["id"].as_str().unwrap_or(""), "orphan-up-keep");
}

#[tokio::test]
async fn test_delete_proxy_explicit_true_orphan_cleans_last_referenced_upstream() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let upstream = json!({
        "id": "orphan-up-true",
        "name": "orphan-up-true",
        "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]
    });
    let (status, body) = admin_post(&base_url, "/upstreams", &token, &upstream).await;
    assert_eq!(status, 201, "Create upstream failed: {:?}", body);

    let proxy = json!({
        "id": "orphan-px-true",
        "listen_path": "/orphan-true",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080,
        "strip_listen_path": true,
        "upstream_id": "orphan-up-true"
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy).await;
    assert_eq!(status, 201, "Create proxy failed: {:?}", body);

    let (status, _) = admin_delete(
        &base_url,
        "/proxies/orphan-px-true?cleanup_orphaned_upstream=true",
        &token,
    )
    .await;
    assert_eq!(status, 204);
    let (status, _, _) = admin_get(&base_url, "/upstreams/orphan-up-true", &token).await;
    assert_eq!(
        status, 404,
        "cleanup_orphaned_upstream=true must orphan-clean the last-referenced upstream"
    );
}

#[tokio::test]
async fn test_delete_proxy_rejects_unrecognized_cleanup_orphaned_upstream_value() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let upstream = json!({
        "id": "orphan-up-badflag",
        "name": "orphan-up-badflag",
        "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]
    });
    let (status, body) = admin_post(&base_url, "/upstreams", &token, &upstream).await;
    assert_eq!(status, 201, "Create upstream failed: {:?}", body);

    let proxy = json!({
        "id": "orphan-px-badflag",
        "listen_path": "/orphan-badflag",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080,
        "strip_listen_path": true,
        "upstream_id": "orphan-up-badflag"
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy).await;
    assert_eq!(status, 201, "Create proxy failed: {:?}", body);

    let (status, body) = admin_delete(
        &base_url,
        "/proxies/orphan-px-badflag?cleanup_orphaned_upstream=yes",
        &token,
    )
    .await;
    assert_eq!(
        status, 400,
        "unrecognized cleanup_orphaned_upstream must 400, not guess: {:?}",
        body
    );
    let error = body["error"].as_str().unwrap_or("");
    assert!(
        error.contains("cleanup_orphaned_upstream") && error.contains("true"),
        "400 body must name the flag and accepted values: {:?}",
        body
    );

    let (status, body) = admin_delete(
        &base_url,
        "/proxies/orphan-px-badflag?cleanup_orphaned_upstream=false&cleanup_orphaned_upstream=false",
        &token,
    )
    .await;
    assert_eq!(
        status, 400,
        "duplicate cleanup_orphaned_upstream must fail closed even when values agree: {:?}",
        body
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or("")
            .contains("more than once"),
        "duplicate-value 400 must explain the ambiguity: {:?}",
        body
    );

    let (status, _, _) = admin_get(&base_url, "/proxies/orphan-px-badflag", &token).await;
    assert_eq!(status, 200, "invalid flag must not delete the proxy");
    let (status, _, _) = admin_get(&base_url, "/upstreams/orphan-up-badflag", &token).await;
    assert_eq!(status, 200, "invalid flag must not delete the upstream");
}

#[tokio::test]
async fn test_delete_proxy_still_referenced_upstream_survives_with_or_without_flag() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    for (suffix, query) in [
        ("default", ""),
        ("optout", "?cleanup_orphaned_upstream=false"),
        ("explicit", "?cleanup_orphaned_upstream=true"),
    ] {
        let upstream_id = format!("orphan-up-shared-{suffix}");
        let p1 = format!("orphan-px-shared-a-{suffix}");
        let p2 = format!("orphan-px-shared-b-{suffix}");
        let upstream = json!({
            "id": upstream_id,
            "name": upstream_id,
            "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]
        });
        let (status, body) = admin_post(&base_url, "/upstreams", &token, &upstream).await;
        assert_eq!(status, 201, "Create upstream failed: {:?}", body);

        let proxy_a = json!({
            "id": p1,
            "listen_path": format!("/orphan-shared-a-{suffix}"),
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true,
            "upstream_id": upstream_id
        });
        let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy_a).await;
        assert_eq!(status, 201, "Create proxy A failed: {:?}", body);

        let proxy_b = json!({
            "id": p2,
            "listen_path": format!("/orphan-shared-b-{suffix}"),
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true,
            "upstream_id": upstream_id
        });
        let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy_b).await;
        assert_eq!(status, 201, "Create proxy B failed: {:?}", body);

        let (status, body) =
            admin_delete(&base_url, &format!("/proxies/{p1}{query}"), &token).await;
        assert_eq!(status, 204, "delete proxy A must succeed: {:?}", body);
        let (status, _, _) =
            admin_get(&base_url, &format!("/upstreams/{upstream_id}"), &token).await;
        assert_eq!(
            status, 200,
            "shared upstream must survive deleting one referencer (query={query:?})"
        );
    }
}

#[tokio::test]
async fn test_upstream_update_rejects_removing_referenced_subset() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let upstream = json!({
        "id": "subset-u1",
        "name": "subset-upstream",
        "targets": [
            {"host": "10.0.0.1", "port": 8080, "weight": 100, "tags": {"version": "stable"}},
            {"host": "10.0.0.2", "port": 8080, "weight": 100, "tags": {"version": "canary"}}
        ],
        "subsets": [
            {"name": "stable", "labels": {"version": "stable"}},
            {"name": "canary", "labels": {"version": "canary"}}
        ]
    });
    let (status, body) = admin_post(&base_url, "/upstreams", &token, &upstream).await;
    assert_eq!(status, 201, "Create upstream failed: {:?}", body);

    let proxy = json!({
        "id": "subset-p1",
        "listen_path": "/subset-test",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080,
        "strip_listen_path": true,
        "upstream_id": "subset-u1",
        "upstream_subset": "canary"
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy).await;
    assert_eq!(status, 201, "Create proxy failed: {:?}", body);

    let updated = json!({
        "id": "subset-u1",
        "name": "subset-upstream",
        "targets": [
            {"host": "10.0.0.1", "port": 8080, "weight": 100, "tags": {"version": "stable"}},
            {"host": "10.0.0.2", "port": 8080, "weight": 100, "tags": {"version": "canary"}}
        ],
        "subsets": [
            {"name": "stable", "labels": {"version": "stable"}}
        ]
    });
    let (status, body) = admin_put(&base_url, "/upstreams/subset-u1", &token, &updated).await;
    assert_eq!(
        status, 400,
        "Should reject removing a subset referenced by a proxy: {:?}",
        body
    );
    let error = body["error"].as_str().unwrap_or("");
    assert!(
        error.contains("cannot remove subset 'canary'") && error.contains("subset-p1"),
        "Error should identify the referenced subset and proxy: {:?}",
        body
    );

    // An update that keeps every stored subset cannot strand a reference and
    // skips the proxy scan (issue #7209); it must still succeed.
    let kept = json!({
        "id": "subset-u1",
        "name": "subset-upstream",
        "targets": [
            {"host": "10.0.0.1", "port": 8080, "weight": 50, "tags": {"version": "stable"}},
            {"host": "10.0.0.2", "port": 8080, "weight": 100, "tags": {"version": "canary"}}
        ],
        "subsets": [
            {"name": "stable", "labels": {"version": "stable"}},
            {"name": "canary", "labels": {"version": "canary"}}
        ]
    });
    let (status, body) = admin_put(&base_url, "/upstreams/subset-u1", &token, &kept).await;
    assert_eq!(
        status, 200,
        "keeping every subset must not be refused: {:?}",
        body
    );
}

/// Store the upstream reference of an existing proxy behind the Admin API, which
/// refuses a reference to a missing upstream.
async fn point_proxy_at_missing_upstream(
    store: &DatabaseStore,
    proxy_id: &str,
    upstream_id: &str,
    subset: Option<&str>,
) {
    let mut conn = store.pool().acquire().await.unwrap();
    sqlx::query("PRAGMA foreign_keys = OFF")
        .execute(&mut *conn)
        .await
        .unwrap();
    let updated = sqlx::query(
        "UPDATE proxies SET upstream_id = ?, upstream_subset = ? \
         WHERE id = ? AND namespace = 'ferrum'",
    )
    .bind(upstream_id)
    .bind(subset)
    .bind(proxy_id)
    .execute(&mut *conn)
    .await
    .unwrap();
    assert_eq!(updated.rows_affected(), 1);
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&mut *conn)
        .await
        .unwrap();
}

/// A create asks the database only for the proxies that name the new upstream
/// together with a subset, instead of decoding every proxy of the namespace
/// (issue #8490). The refusal stays the same.
#[tokio::test]
async fn test_upstream_create_checks_only_proxies_that_reference_it() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("subset_create.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let store = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .unwrap();
    let (base_url, _shutdown) = start_test_admin(db_admin_state(&tc, store.clone(), None)).await;
    let token = generate_test_token(&tc);

    for id in ["ref-b", "ref-a", "ref-kept", "no-subset", "other", "broken"] {
        let proxy = json!({
            "id": id,
            "listen_path": format!("/{id}"),
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
        });
        let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy).await;
        assert_eq!(status, 201, "create proxy {id}: {body}");
    }
    for (id, upstream, subset) in [
        ("ref-b", "late", Some("canary")),
        ("ref-a", "late", Some("canary")),
        ("ref-kept", "late", Some("stable")),
        ("no-subset", "late", None),
        ("other", "elsewhere", Some("canary")),
    ] {
        point_proxy_at_missing_upstream(&store, id, upstream, subset).await;
    }
    // Another proxy of the namespace that cannot be decoded must not matter.
    sqlx::query("UPDATE proxies SET hosts = 'not json' WHERE id = 'broken'")
        .execute(&store.pool())
        .await
        .unwrap();
    assert!(
        store
            .list_proxies_paginated("ferrum", 100, 0)
            .await
            .is_err(),
        "the fixture must hold a proxy that a full listing cannot decode"
    );

    let references: Vec<(String, String)> = store
        .list_proxy_subset_references("ferrum", "late")
        .await
        .unwrap()
        .into_iter()
        .map(|reference| (reference.proxy_id, reference.subset))
        .collect();
    let expected = [
        ("ref-a", "canary"),
        ("ref-b", "canary"),
        ("ref-kept", "stable"),
    ]
    .map(|(id, subset)| (id.to_string(), subset.to_string()));
    assert_eq!(references, expected);
    assert!(
        store
            .list_proxy_subset_references("another-namespace", "late")
            .await
            .unwrap()
            .is_empty()
    );

    let upstream = |id: &str, subsets: Value| {
        json!({
            "id": id,
            "targets": [
                {"host": "10.0.0.1", "port": 8080, "tags": {"version": "stable"}},
                {"host": "10.0.0.2", "port": 8080, "tags": {"version": "canary"}}
            ],
            "subsets": subsets,
        })
    };
    let stable = json!({"name": "stable", "labels": {"version": "stable"}});
    let canary = json!({"name": "canary", "labels": {"version": "canary"}});

    let refused = upstream("late", json!([stable]));
    let (status, body) = admin_post(&base_url, "/upstreams", &token, &refused).await;
    assert_eq!(status, 400, "a referenced subset is missing: {body}");
    let error = body["error"].as_str().unwrap_or("");
    for proxy in ["ref-a", "ref-b"] {
        assert!(
            error.contains(&format!(
                "upstream 'late' cannot remove subset 'canary' while proxy '{proxy}' references it"
            )),
            "{body}"
        );
    }
    for proxy in ["ref-kept", "no-subset", "other"] {
        assert!(!error.contains(proxy), "{proxy} is not stranded: {body}");
    }

    let unrelated = upstream("fresh", json!([stable]));
    let (status, body) = admin_post(&base_url, "/upstreams", &token, &unrelated).await;
    assert_eq!(status, 201, "nothing names this upstream: {body}");

    let complete = upstream("late", json!([stable, canary]));
    let (status, body) = admin_post(&base_url, "/upstreams", &token, &complete).await;
    assert_eq!(status, 201, "every referenced subset exists: {body}");
}

// ============================================================================
// DB Outage Write Blocking Tests (503 via db_available flag)
// ============================================================================

#[tokio::test]
async fn test_create_proxy_returns_503_when_db_unavailable() {
    let tc = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(false));
    let (state, _dir) = create_db_admin_state_with_availability(&tc, Some(db_flag)).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let proxy = json!({
        "listen_path": "/blocked",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080,
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy).await;
    assert_eq!(
        status, 503,
        "Should return 503 when DB unavailable: {:?}",
        body
    );
}

#[tokio::test]
async fn test_create_consumer_returns_503_when_db_unavailable() {
    let tc = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(false));
    let (state, _dir) = create_db_admin_state_with_availability(&tc, Some(db_flag)).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let consumer = json!({"username": "blocked-user"});
    let (status, body) = admin_post(&base_url, "/consumers", &token, &consumer).await;
    assert_eq!(
        status, 503,
        "Should return 503 when DB unavailable: {:?}",
        body
    );
}

#[tokio::test]
async fn test_create_upstream_returns_503_when_db_unavailable() {
    let tc = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(false));
    let (state, _dir) = create_db_admin_state_with_availability(&tc, Some(db_flag)).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let upstream = json!({
        "name": "blocked-upstream",
        "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]
    });
    let (status, body) = admin_post(&base_url, "/upstreams", &token, &upstream).await;
    assert_eq!(
        status, 503,
        "Should return 503 when DB unavailable: {:?}",
        body
    );
}

#[tokio::test]
async fn test_create_plugin_config_returns_503_when_db_unavailable() {
    let tc = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(false));
    let (state, _dir) = create_db_admin_state_with_availability(&tc, Some(db_flag)).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let plugin = json!({
        "plugin_name": "rate_limiting",
        "scope": "global",
        "enabled": true,
        "config": {"limits": [{"scope": "default", "requests_per_minute": 100}]}
    });
    let (status, body) = admin_post(&base_url, "/plugins/config", &token, &plugin).await;
    assert_eq!(
        status, 503,
        "Should return 503 when DB unavailable: {:?}",
        body
    );
}

#[tokio::test]
async fn test_update_proxy_returns_503_when_db_unavailable() {
    let tc = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(false));
    let (state, _dir) = create_db_admin_state_with_availability(&tc, Some(db_flag)).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let proxy = json!({
        "id": "any-id",
        "listen_path": "/any",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080,
    });
    let (status, body) = admin_put(&base_url, "/proxies/any-id", &token, &proxy).await;
    assert_eq!(
        status, 503,
        "Should return 503 when DB unavailable: {:?}",
        body
    );
}

#[tokio::test]
async fn test_delete_upstream_returns_503_when_db_unavailable() {
    let tc = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(false));
    let (state, _dir) = create_db_admin_state_with_availability(&tc, Some(db_flag)).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body) = admin_delete(&base_url, "/upstreams/any-id", &token).await;
    assert_eq!(
        status, 503,
        "Should return 503 when DB unavailable: {:?}",
        body
    );
}

// ============================================================================
// Config-Validation Rejection Classification (issue #2158)
// ============================================================================

#[tokio::test]
async fn test_config_rejection_keeps_admin_writable_and_marks_health_degraded() {
    // A reachable backend that serves a validation-rejected snapshot must NOT
    // lock the admin API read-only: db_available stays true and admin writes
    // are the in-band repair path. The condition surfaces on authenticated
    // /health as config_rejected + degraded, and clears on the next good load.
    let tc = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(true));
    let cfg_rejected = Arc::new(AtomicBool::new(true));
    let (mut state, _dir) = create_db_admin_state_with_availability(&tc, Some(db_flag)).await;
    state.config_rejected = Some(cfg_rejected.clone());
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // (a) Admin write succeeds despite the standing validation rejection.
    let proxy = json!({
        "listen_path": "/repair-2158",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080,
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy).await;
    assert!(
        (200..300).contains(&status),
        "config_rejected must not lock admin read-only (got {status}): {body:?}"
    );

    // Authenticated /health detail surfaces the degraded status + flag.
    let (health_status, health, _) = admin_get(&base_url, "/health", &token).await;
    assert_eq!(health_status, reqwest::StatusCode::OK);
    assert_eq!(health["status"], "degraded");
    assert_eq!(health["config_rejected"], true);
    assert_eq!(health["admin_writes_enabled"], true);

    // Tiering: the boolean detail must NOT leak to unauthenticated probes.
    let client = reqwest::Client::new();
    let unauth: Value = client
        .get(format!("{}/health", base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        unauth.get("config_rejected").is_none(),
        "config_rejected detail must be authenticated-only: {unauth:?}"
    );

    // (c) Lifecycle: an accepted load clears the flag and drops the detail.
    cfg_rejected.store(false, Ordering::Relaxed);
    let (_, health2, _) = admin_get(&base_url, "/health", &token).await;
    assert!(
        health2.get("config_rejected").is_none(),
        "config_rejected must clear once the rejection resolves: {health2:?}"
    );
    assert_eq!(health2["admin_writes_enabled"], true);
}

#[tokio::test]
async fn test_connectivity_failure_still_blocks_admin_writes_2158() {
    // Contrast with the validation-rejection case: a genuine connectivity
    // outage (db_available=false, no validation rejection) must still flip the
    // admin API read-only, preserving the fail-closed behavior.
    let tc = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(false));
    let (state, _dir) = create_db_admin_state_with_availability(&tc, Some(db_flag)).await;
    // config_rejected stays None — this is an outage, not a validation rejection.
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let proxy = json!({
        "listen_path": "/outage-2158",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080,
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy).await;
    assert_eq!(
        status, 503,
        "connectivity failure must still block admin writes: {body:?}"
    );
}

#[tokio::test]
async fn test_config_rejected_detail_suppressed_during_connectivity_outage_2158() {
    // Finding 3 (issue #2158): the stored config_rejected flag is deliberately
    // sticky and clears only on an accepted authoritative full reload. But once a
    // later connectivity outage sets db_available=false, admin writes are blocked
    // (admin_writes_enabled=false), so the writable in-band repair path that
    // config_rejected advertises no longer exists. The authenticated /health
    // detail must therefore SUPPRESS config_rejected while db_available=false —
    // keeping the two authenticated details mutually honest — without clearing
    // the sticky stored flag.
    let tc = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(false)); // connectivity outage
    let cfg_rejected = Arc::new(AtomicBool::new(true)); // sticky prior rejection
    let (mut state, _dir) =
        create_db_admin_state_with_availability(&tc, Some(db_flag.clone())).await;
    state.config_rejected = Some(cfg_rejected.clone());
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (health_status, health, _) = admin_get(&base_url, "/health", &token).await;
    assert_eq!(health_status, reqwest::StatusCode::OK);
    assert_eq!(
        health["admin_writes_enabled"], false,
        "a connectivity outage must block admin writes: {health:?}"
    );
    assert!(
        health.get("config_rejected").is_none(),
        "config_rejected detail must be suppressed while db_available=false: {health:?}"
    );

    // The stored flag is only suppressed, not cleared: once the backend is
    // reachable again the detail re-appears (writes are back, repair path valid).
    db_flag.store(true, Ordering::Relaxed);
    let (_, health2, _) = admin_get(&base_url, "/health", &token).await;
    assert_eq!(health2["admin_writes_enabled"], true);
    assert_eq!(
        health2["config_rejected"], true,
        "the sticky rejection detail must re-surface once the backend is reachable: {health2:?}"
    );
}

// ============================================================================
// Backup Cached Config Fallback Tests
// ============================================================================

#[tokio::test]
async fn test_backup_falls_back_to_cached_config_when_no_db() {
    let tc = TestConfig::default();
    let audit_fallback = tempfile::TempDir::new().unwrap();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: Some(Arc::new(ArcSwap::new(Arc::new(
            create_test_gateway_config_with_upstreams(),
        )))),
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(audit_fallback.path().to_path_buf()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, data_source) = admin_get(&base_url, "/backup", &token).await;

    assert_eq!(status, 200);
    assert_eq!(body["source"], "cached");
    assert_eq!(
        data_source.as_deref(),
        Some("cached"),
        "X-Data-Source header should be 'cached'"
    );
    assert_eq!(body["counts"]["proxies"], 2);
    assert_eq!(body["counts"]["consumers"], 1);
    assert_eq!(body["counts"]["upstreams"], 2);
    assert_eq!(body["counts"]["plugin_configs"], 1);
}

#[tokio::test]
async fn test_backup_no_db_no_cache_returns_503() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/backup", &token).await;

    assert_eq!(status, 503);
    assert!(
        body["error"].as_str().unwrap().contains("No database"),
        "Error should mention no database: {:?}",
        body
    );
}

// ============================================================================
// Write Operations with No DB Returns 503
// ============================================================================

#[tokio::test]
async fn test_create_proxy_returns_503_when_no_db() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "database".to_string(),
        read_only: false,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let proxy = json!({
        "listen_path": "/no-db",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080,
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy).await;
    assert_eq!(status, 503, "Should return 503 when no DB: {:?}", body);
    assert!(body["error"].as_str().unwrap().contains("No database"));
}

#[tokio::test]
async fn test_create_upstream_returns_503_when_no_db() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "database".to_string(),
        read_only: false,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let upstream = json!({
        "name": "no-db-upstream",
        "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]
    });
    let (status, body) = admin_post(&base_url, "/upstreams", &token, &upstream).await;
    assert_eq!(status, 503, "Should return 503 when no DB: {:?}", body);
    assert!(body["error"].as_str().unwrap().contains("No database"));
}

// ============================================================================
// DB Recovery Transition Test
// ============================================================================

#[tokio::test]
async fn test_db_recovery_allows_writes_after_outage() {
    let tc = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(false));
    let (state, _dir) = create_db_admin_state_with_availability(&tc, Some(db_flag.clone())).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // DB is down — writes should be blocked
    let proxy = json!({
        "id": "recovery-p1",
        "listen_path": "/recovery",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080,
        "strip_listen_path": true,
    });
    let (status, _) = admin_post(&base_url, "/proxies", &token, &proxy).await;
    assert_eq!(status, 503, "Writes should be blocked while DB is down");

    // Simulate DB recovery
    db_flag.store(true, Ordering::Relaxed);

    // Writes should now succeed
    let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy).await;
    assert_eq!(
        status, 201,
        "Writes should work after DB recovery: {:?}",
        body
    );

    // Verify the proxy was created
    let (status, body, _) = admin_get(&base_url, "/proxies/recovery-p1", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["id"], "recovery-p1");
}

// ============================================================================
// Cached config reflects upstream updates
// ============================================================================

#[tokio::test]
async fn test_cached_config_reflects_upstream_updates() {
    let tc = TestConfig::default();
    let cached = Arc::new(ArcSwap::new(Arc::new(
        create_test_gateway_config_with_upstreams(),
    )));
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: Some(cached.clone()),
        proxy_state: None,
        mode: "test".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Initial read: 2 upstreams
    let (status, body, _) = admin_get(&base_url, "/upstreams", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["data"].as_array().unwrap().len(), 2);

    // Simulate config update (e.g., from polling loop)
    let mut updated_config = create_test_gateway_config_with_upstreams();
    updated_config
        .upstreams
        .push(create_test_upstream("upstream-3", "backend-pool-3"));
    cached.store(Arc::new(updated_config));

    // Read again: should see 3 upstreams now
    let (status, body, _) = admin_get(&base_url, "/upstreams", &token).await;
    assert_eq!(status, 200);
    assert_eq!(
        body["data"].as_array().unwrap().len(),
        3,
        "Updated cached config should be reflected immediately"
    );
}

// ============================================================================
// Proxy & Consumer CRUD with Real SQLite DB (extended coverage)
// ============================================================================

#[tokio::test]
async fn test_proxy_invalid_association_does_not_fall_back_and_put_repairs() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("invalid_assoc.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");
    let ts = UtcTimestamp::now().to_rfc3339();
    let pool = db.pool();

    sqlx::query(
        "INSERT INTO proxies \
         (id, namespace, name, hosts, listen_path, backend_scheme, backend_host, backend_port, created_at, updated_at) \
         VALUES ('proxy-1', 'ferrum', 'db proxy', '[]', '/api/v1', 'http', 'db.example.com', 8080, ?, ?)",
    )
    .bind(&ts)
    .bind(&ts)
    .execute(&pool)
    .await
    .expect("proxy insert must succeed");
    // Only the proxy association is corrupt. The global CORS configuration
    // itself must be valid so clearing that association repairs the candidate.
    sqlx::query(
        "INSERT INTO plugin_configs \
         (id, namespace, plugin_name, config, scope, proxy_id, enabled, created_at, updated_at) \
         VALUES ('global-invalid', 'ferrum', 'cors', ?, 'global', NULL, 1, ?, ?)",
    )
    .bind(json!({"allowed_origins": ["*"]}).to_string())
    .bind(&ts)
    .bind(&ts)
    .execute(&pool)
    .await
    .expect("global plugin insert must succeed");
    sqlx::query(
        "INSERT INTO proxy_plugins (namespace, proxy_id, plugin_config_id) \
         VALUES ('ferrum', 'proxy-1', 'global-invalid')",
    )
    .execute(&pool)
    .await
    .expect("invalid association insert must succeed");

    let state = db_admin_state(&tc, db, Some(create_test_gateway_config()));
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, data_source) = admin_get(&base_url, "/proxies/proxy-1", &token).await;
    assert_eq!(
        status, 503,
        "invalid association should not fall back to cached proxy: {body:?}"
    );
    assert_eq!(data_source, None);
    assert_eq!(
        body["error"].as_str(),
        Some("Database unavailable — operation failed")
    );

    // Issue #4532: an ABSENT `plugins` key on PUT now preserves the stored
    // associations (including the invalid one, which is then rejected), so the
    // repair must clear them explicitly with an empty list.
    let repaired = json!({
        "id": "proxy-1",
        "name": "repaired proxy",
        "listen_path": "/api/v1",
        "backend_scheme": "http",
        "backend_host": "repaired.example.com",
        "backend_port": 8081,
        "strip_listen_path": true,
        "plugins": []
    });
    let (status, body) = admin_put(&base_url, "/proxies/proxy-1", &token, &repaired).await;
    assert_eq!(
        status, 200,
        "PUT with an explicit empty plugins list should repair proxy_plugins: {body:?}"
    );

    let (status, body, data_source) = admin_get(&base_url, "/proxies/proxy-1", &token).await;
    assert_eq!(status, 200, "repaired proxy should read from DB: {body:?}");
    assert_eq!(data_source, None);
    assert_eq!(body["backend_host"], "repaired.example.com");
    assert_eq!(
        body["plugins"].as_array().map(|plugins| plugins.len()),
        Some(0)
    );
}

#[tokio::test]
async fn test_proxy_get_namespace_miss_does_not_validate_other_namespace_associations() {
    let tc = TestConfig::default();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("namespace_miss_invalid_assoc.db");
    let db_url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    let db = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("Failed to connect to test database");
    let ts = UtcTimestamp::now().to_rfc3339();
    let pool = db.pool();

    sqlx::query(
        "INSERT INTO proxies \
         (id, namespace, name, hosts, listen_path, backend_scheme, backend_host, backend_port, created_at, updated_at) \
         VALUES ('other-proxy', 'other', 'other proxy', '[]', '/api/v1', 'http', 'other.example.com', 8080, ?, ?)",
    )
    .bind(&ts)
    .bind(&ts)
    .execute(&pool)
    .await
    .expect("other namespace proxy insert must succeed");
    sqlx::query(
        "INSERT INTO plugin_configs \
         (id, namespace, plugin_name, config, scope, proxy_id, enabled, created_at, updated_at) \
         VALUES ('other-global-invalid', 'other', 'cors', '{}', 'global', NULL, 1, ?, ?)",
    )
    .bind(&ts)
    .bind(&ts)
    .execute(&pool)
    .await
    .expect("other namespace global plugin insert must succeed");
    sqlx::query(
        "INSERT INTO proxy_plugins (namespace, proxy_id, plugin_config_id) \
         VALUES ('other', 'other-proxy', 'other-global-invalid')",
    )
    .execute(&pool)
    .await
    .expect("invalid other namespace association insert must succeed");

    let state = db_admin_state(&tc, db, None);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, data_source) = admin_get(&base_url, "/proxies/other-proxy", &token).await;
    assert_eq!(
        status, 404,
        "default namespace GET should not validate a proxy from another namespace: {body:?}"
    );
    assert_eq!(data_source, None);
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|message| message.contains("not found")),
        "namespace miss should be reported as not found, got: {body:?}"
    );
}

#[tokio::test]
async fn test_proxy_crud_create_update_delete() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Create
    let proxy = json!({
        "id": "crud-proxy-1",
        "name": "My Proxy",
        "listen_path": "/crud-proxy",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 9999,
        "strip_listen_path": true,
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy).await;
    assert_eq!(status, 201, "Create proxy failed: {:?}", body);

    // Read
    let (status, body, _) = admin_get(&base_url, "/proxies/crud-proxy-1", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["name"], "My Proxy");
    assert_eq!(body["listen_path"], "/crud-proxy");

    // Update
    let updated = json!({
        "id": "crud-proxy-1",
        "name": "Updated Proxy",
        "listen_path": "/crud-proxy-updated",
        "backend_scheme": "http",
        "backend_host": "new-host.example.com",
        "backend_port": 7777,
        "strip_listen_path": false,
    });
    let (status, body) = admin_put(&base_url, "/proxies/crud-proxy-1", &token, &updated).await;
    assert_eq!(status, 200, "Update proxy failed: {:?}", body);

    // Verify update
    let (status, body, _) = admin_get(&base_url, "/proxies/crud-proxy-1", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["name"], "Updated Proxy");
    assert_eq!(body["listen_path"], "/crud-proxy-updated");
    assert_eq!(body["backend_host"], "new-host.example.com");
    assert_eq!(body["backend_port"], 7777);

    // Delete
    let (status, _) = admin_delete(&base_url, "/proxies/crud-proxy-1", &token).await;
    assert_eq!(status, 204);

    // Verify gone
    let (status, _, _) = admin_get(&base_url, "/proxies/crud-proxy-1", &token).await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn test_consumer_crud_create_update_delete() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // Create
    let consumer = json!({
        "id": "crud-consumer-1",
        "username": "crud_user",
        "custom_id": "crud-custom-1",
    });
    let (status, body) = admin_post(&base_url, "/consumers", &token, &consumer).await;
    assert_eq!(status, 201, "Create consumer failed: {:?}", body);

    // Read
    let (status, body, _) = admin_get(&base_url, "/consumers/crud-consumer-1", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["username"], "crud_user");
    assert_eq!(body["custom_id"], "crud-custom-1");

    // Update
    let updated = json!({
        "id": "crud-consumer-1",
        "username": "updated_user",
        "custom_id": "updated-custom-1",
    });
    let (status, body) = admin_put(&base_url, "/consumers/crud-consumer-1", &token, &updated).await;
    assert_eq!(status, 200, "Update consumer failed: {:?}", body);

    // Verify update
    let (status, body, _) = admin_get(&base_url, "/consumers/crud-consumer-1", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["username"], "updated_user");

    // Delete
    let (status, _) = admin_delete(&base_url, "/consumers/crud-consumer-1", &token).await;
    assert_eq!(status, 204);

    // Verify gone
    let (status, _, _) = admin_get(&base_url, "/consumers/crud-consumer-1", &token).await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn test_consumer_put_preserves_basic_credentials_omitted_from_get_response() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let password_hash = format!("hmac_sha256:{}", "a".repeat(64));

    let consumer = json!({
        "id": "basic-roundtrip-consumer",
        "username": "basic_roundtrip_user",
        "credentials": {
            "basicauth": [{"password_hash": password_hash.clone()}]
        }
    });
    let (status, body) = admin_post(&base_url, "/consumers", &token, &consumer).await;
    assert_eq!(status, 201, "Create consumer failed: {:?}", body);

    let (status, mut roundtrip, _) =
        admin_get(&base_url, "/consumers/basic-roundtrip-consumer", &token).await;
    assert_eq!(status, 200);
    assert!(roundtrip["credentials"].get("basicauth").is_none());

    roundtrip["custom_id"] = json!("basic-roundtrip-custom-id");
    let (status, body) = admin_put(
        &base_url,
        "/consumers/basic-roundtrip-consumer",
        &token,
        &roundtrip,
    )
    .await;
    assert_eq!(status, 200, "Round-trip update failed: {:?}", body);

    let (status, backup, _) = admin_get(&base_url, "/backup?resources=consumers", &token).await;
    assert_eq!(status, 200);
    let stored = backup["consumers"]
        .as_array()
        .expect("backup consumers array")
        .iter()
        .find(|consumer| consumer["id"] == "basic-roundtrip-consumer")
        .expect("updated consumer in backup");
    assert_eq!(
        stored["credentials"]["basicauth"][0]["password_hash"].as_str(),
        Some(password_hash.as_str())
    );
}

#[tokio::test]
async fn test_create_consumer_rejects_custom_id_collision_with_existing_username() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let alice = json!({
        "id": "collision-c1",
        "username": "alice"
    });
    let (status, body) = admin_post(&base_url, "/consumers", &token, &alice).await;
    assert_eq!(status, 201, "Create consumer failed: {:?}", body);

    let colliding = json!({
        "id": "collision-c2",
        "username": "bob",
        "custom_id": "alice"
    });
    let (status, body) = admin_post(&base_url, "/consumers", &token, &colliding).await;
    assert_eq!(status, 409, "Expected conflict, got: {:?}", body);
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("conflicts with username")
    );
}

#[tokio::test]
async fn test_update_consumer_rejects_empty_username() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let consumer = json!({
        "id": "empty-user-c1",
        "username": "valid-user"
    });
    let (status, body) = admin_post(&base_url, "/consumers", &token, &consumer).await;
    assert_eq!(status, 201, "Create consumer failed: {:?}", body);

    let updated = json!({
        "id": "empty-user-c1",
        "username": "   "
    });
    let (status, body) = admin_put(&base_url, "/consumers/empty-user-c1", &token, &updated).await;
    assert_eq!(status, 400, "Expected validation error, got: {:?}", body);
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("username must not be empty")
    );
}

#[tokio::test]
async fn test_stream_proxy_admin_shape_preserved_across_get_and_backup() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let proxy = json!({
        "id": "stream-shape-proxy",
        "backend_scheme": "tcp",
        "backend_host": "localhost",
        "backend_port": 5432,
        "listen_port": 19010,
        "response_body_mode": "stream"
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy).await;
    assert_eq!(status, 201, "Create stream proxy failed: {:?}", body);

    let (status, proxy_body, _) = admin_get(&base_url, "/proxies/stream-shape-proxy", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    // Stream proxies MUST NOT have listen_path set — the admin API serializes
    // Option<String> None as null.
    assert!(
        proxy_body["listen_path"].is_null(),
        "Stream proxy listen_path should be null, got {:?}",
        proxy_body["listen_path"]
    );

    let (status, backup, _) = admin_get(&base_url, "/backup", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let proxy_entry = backup["proxies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|proxy| proxy["id"] == "stream-shape-proxy")
        .unwrap();
    assert!(
        proxy_entry["listen_path"].is_null(),
        "Backup stream proxy listen_path should be null, got {:?}",
        proxy_entry["listen_path"]
    );
}

#[tokio::test]
async fn test_stream_proxy_admin_persists_only_valid_shared_sni_listener_groups() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let tenant_a = json!({
        "id": "shared-sni-tenant-a",
        "backend_scheme": "tcp",
        "backend_host": "tenant-a.internal",
        "backend_port": 443,
        "listen_port": 19013,
        "hosts": ["tenant-a.example.com"]
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &tenant_a).await;
    assert_eq!(status, 201, "Create first SNI route failed: {body:?}");

    let tenant_b = json!({
        "id": "shared-sni-tenant-b",
        "backend_scheme": "tcp",
        "backend_host": "tenant-b.internal",
        "backend_port": 443,
        "listen_port": 19013,
        "hosts": ["tenant-b.example.com"]
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &tenant_b).await;
    assert_eq!(
        status, 201,
        "A validated SNI group must survive Admin admission and SQL persistence: {body:?}"
    );

    let duplicate_owner = json!({
        "id": "shared-sni-duplicate-owner",
        "backend_scheme": "tcp",
        "backend_host": "attacker.internal",
        "backend_port": 443,
        "listen_port": 19013,
        "hosts": ["tenant-a.example.com"]
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &duplicate_owner).await;
    assert_eq!(
        status, 409,
        "An ambiguous SNI owner was persisted: {body:?}"
    );
    assert!(
        body.to_string().contains("overlapping hosts"),
        "Expected the canonical listener-group conflict diagnostic: {body:?}"
    );
}

#[tokio::test]
async fn batch_rejects_stream_port_conflict_with_persisted_proxy() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let existing = json!({
        "id": "batch-port-existing",
        "backend_scheme": "tcp",
        "backend_host": "existing.internal",
        "backend_port": 5432,
        "listen_port": 19014
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &existing).await;
    assert_eq!(status, 201, "stream proxy seed failed: {body:?}");

    let conflicting_batch = json!({
        "proxies": [{
            "id": "batch-port-conflict",
            "backend_scheme": "tcp",
            "backend_host": "conflict.internal",
            "backend_port": 5432,
            "listen_port": 19014
        }]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &conflicting_batch).await;

    assert_eq!(
        status, 400,
        "batch persisted a conflicting stream port: {body:?}"
    );
    assert!(
        body.to_string()
            .contains(r#"Duplicate listen_port \"19014\""#),
        "expected the canonical listener-group conflict diagnostic: {body:?}"
    );
    let (status, _, _) = admin_get(&base_url, "/proxies/batch-port-conflict", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::NOT_FOUND,
        "rejected stream proxy must not be persisted"
    );
}

/// Issue #7214: `POST /batch` refuses a stream listener on a reserved gateway
/// port, as `POST /proxies` does, instead of persisting it for the listener
/// reconcile to fail on.
#[tokio::test]
async fn batch_rejects_stream_proxy_on_reserved_gateway_port() {
    let tc = TestConfig::default();
    let (mut state, _dir) = create_db_admin_state(&tc).await;
    state.reserved_ports = std::collections::HashSet::from([9000u16]);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let stream_proxy = json!({
        "id": "batch-reserved-port",
        "backend_scheme": "tcp",
        "backend_host": "reserved.internal",
        "backend_port": 5432,
        "listen_port": 9000
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &stream_proxy).await;
    assert_eq!(status, 409, "single write must refuse it: {body:?}");

    let batch = json!({"proxies": [stream_proxy]});
    let (status, body) = admin_post(&base_url, "/batch", &token, &batch).await;
    assert_eq!(status, 400, "batch persisted a reserved port: {body:?}");
    assert!(
        body["validation_errors"]
            .to_string()
            .contains("listen_port 9000 conflicts with a gateway reserved port"),
        "expected the reserved-port diagnostic: {body:?}"
    );
    let (status, _, _) = admin_get(&base_url, "/proxies/batch-reserved-port", &token).await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
}

/// Issue #7214: `POST /batch` runs the same OS bind probe as `POST /proxies`
/// for a new stream port, so a port another process already holds is refused.
#[tokio::test]
async fn batch_rejects_stream_proxy_on_unbindable_port() {
    let tc = TestConfig::default();
    let (mut state, _dir) = create_db_admin_state(&tc).await;
    // Held for the whole test so the probe on the same interface fails.
    let held = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let occupied_port = held.local_addr().unwrap().port();
    state.stream_proxy_bind_address = "127.0.0.1".to_string();
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let batch = json!({
        "proxies": [{
            "id": "batch-occupied-port",
            "backend_scheme": "tcp",
            "backend_host": "occupied.internal",
            "backend_port": 5432,
            "listen_port": occupied_port
        }]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &batch).await;
    assert_eq!(status, 400, "batch persisted an unbindable port: {body:?}");
    assert!(
        body["validation_errors"]
            .to_string()
            .contains("is not available on the host"),
        "expected the bind-probe diagnostic: {body:?}"
    );
    let (status, _, _) = admin_get(&base_url, "/proxies/batch-occupied-port", &token).await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    drop(held);
}

/// Issue #7214: `POST /batch` runs the single-write API-spec ownership and
/// `openapi_validator` admission checks: a batch proxy cannot attach a
/// spec-owned upstream, and an `openapi_validator` row needs a persisted proxy
/// with an attached API spec (a batch-created proxy never carries one).
#[tokio::test]
async fn batch_runs_api_spec_ownership_and_openapi_validator_checks() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let spec = json!({
        "openapi": "3.0.3", "info": {"title": "Owned", "version": "1"},
        "paths": {"/items": {"get": {"responses": {"200": {"description": "OK"}}}}},
        "x-ferrum-proxy": {"id": "spec-proxy", "listen_path": "/spec-proxy",
            "backend_host": "backend.example.com", "backend_port": 8080},
        "x-ferrum-upstream": {"id": "owned-upstream", "name": "owned-upstream",
            "targets": [{"host": "backend.example.com", "port": 8080}]}
    });
    let (status, body) = admin_post(&base_url, "/api-specs", &token, &spec).await;
    assert_eq!(status, 201, "spec import failed: {body:?}");
    let hand_proxy = json!({
        "id": "hand-proxy",
        "listen_path": "/hand-proxy",
        "backend_host": "backend.example.com",
        "backend_port": 8080
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &hand_proxy).await;
    assert_eq!(status, 201, "hand proxy create failed: {body:?}");

    // A hand-managed proxy cannot attach a spec-owned upstream, as with
    // `POST /proxies`.
    let attach = json!({
        "id": "batch-attach",
        "listen_path": "/batch-attach",
        "backend_scheme": "http",
        "upstream_id": "owned-upstream"
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &attach).await;
    assert_eq!(status, 400, "single write must refuse it: {body:?}");
    let (status, body) =
        admin_post(&base_url, "/batch", &token, &json!({"proxies": [attach]})).await;
    assert_eq!(
        status, 400,
        "batch attached a spec-owned upstream: {body:?}"
    );
    assert!(
        body["validation_errors"].to_string().contains(
            "Proxy 'batch-attach' references upstream_id 'owned-upstream' that is owned by api_spec"
        ),
        "expected the ownership diagnostic: {body:?}"
    );
    let (status, _, _) = admin_get(&base_url, "/proxies/batch-attach", &token).await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);

    let validator = |id: &str, proxy_id: &str| {
        json!({
            "id": id,
            "plugin_name": "openapi_validator",
            "scope": "proxy",
            "proxy_id": proxy_id,
            "enabled": true,
            "config": {}
        })
    };

    // Persisted target without an attached API spec.
    let (status, body) = admin_post(
        &base_url,
        "/batch",
        &token,
        &json!({"plugin_configs": [validator("validator-hand", "hand-proxy")]}),
    )
    .await;
    assert_eq!(status, 400, "batch admitted openapi_validator: {body:?}");
    assert!(
        body["validation_errors"].to_string().contains(
            "PluginConfig 'validator-hand': openapi_validator requires a proxy with an attached api_spec"
        ),
        "expected the precondition diagnostic: {body:?}"
    );

    // Target created by the same batch.
    let (status, body) = admin_post(
        &base_url,
        "/batch",
        &token,
        &json!({
            "proxies": [{
                "id": "batch-new",
                "listen_path": "/batch-new",
                "backend_host": "backend.example.com",
                "backend_port": 8080
            }],
            "plugin_configs": [validator("validator-new", "batch-new")]
        }),
    )
    .await;
    assert_eq!(status, 400, "batch admitted openapi_validator: {body:?}");
    assert!(
        body["validation_errors"]
            .to_string()
            .contains("proxy 'batch-new' is created by this batch and cannot carry one"),
        "expected the batch-created-target diagnostic: {body:?}"
    );
    let (status, _, _) = admin_get(&base_url, "/proxies/batch-new", &token).await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
}

/// A batch that joins an existing, valid shared-SNI listener group must be
/// admitted: the port-bucket candidate is re-projected (`resolve_upstream_tls`)
/// and limited to the ports the batch touches, so neither a half-projected
/// peer nor an unrelated legacy conflict elsewhere in the namespace can turn a
/// valid group into a rejection.
#[tokio::test]
async fn batch_admits_stream_proxy_joining_valid_shared_sni_group() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let tenant_a = json!({
        "id": "batch-sni-tenant-a",
        "backend_scheme": "tcp",
        "backend_host": "tenant-a.internal",
        "backend_port": 443,
        "listen_port": 19015,
        "hosts": ["tenant-a.example.com"]
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &tenant_a).await;
    assert_eq!(status, 201, "stream proxy seed failed: {body:?}");

    let joining_batch = json!({
        "proxies": [{
            "id": "batch-sni-tenant-b",
            "backend_scheme": "tcp",
            "backend_host": "tenant-b.internal",
            "backend_port": 443,
            "listen_port": 19015,
            "hosts": ["tenant-b.example.com"]
        }]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &joining_batch).await;
    assert_eq!(
        status, 201,
        "a valid shared-SNI group must survive batch admission: {body:?}"
    );
    let (status, _, _) = admin_get(&base_url, "/proxies/batch-sni-tenant-b", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
}

/// An L4 `stream_match` group of `tcps` proxies is a shape the shared-port
/// validator explicitly admits, so Admin admission must admit it too.
///
/// `Proxy.resolved_tls` is a `#[serde(skip)]` derived projection: the namespace
/// snapshot arrives with it resolved while the incoming resource has only run
/// `Proxy::normalize_fields()`. If the candidate bucket is validated
/// half-projected, the shared-`tcps` backend-TLS agreement check compares a
/// resolved peer (`verify_server_cert: true`) against a defaulted candidate
/// (`false`) and rejects an identical, valid group.
#[tokio::test]
async fn test_stream_proxy_admin_persists_shared_tcps_l4_match_group() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let constrained = json!({
        "id": "shared-tcps-constrained",
        "backend_scheme": "tcps",
        "backend_host": "constrained.internal",
        "backend_port": 8443,
        "listen_port": 19016,
        "stream_match": {"arms": [{"source_subnets": ["10.0.0.0/8"]}]}
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &constrained).await;
    assert_eq!(status, 201, "First tcps route create failed: {body:?}");

    let catch_all = json!({
        "id": "shared-tcps-catch-all",
        "backend_scheme": "tcps",
        "backend_host": "catch-all.internal",
        "backend_port": 8443,
        "listen_port": 19016
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &catch_all).await;
    assert_eq!(
        status, 201,
        "A validated L4 stream_match group of identical tcps candidates must be admitted, \
         not rejected as mixing backend TLS listener settings: {body:?}"
    );

    // The group rule itself must still bite: a second unconstrained candidate
    // makes OR selection ambiguous and stays fail-closed.
    let second_catch_all = json!({
        "id": "shared-tcps-second-catch-all",
        "backend_scheme": "tcps",
        "backend_host": "other.internal",
        "backend_port": 8443,
        "listen_port": 19016
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &second_catch_all).await;
    assert_eq!(
        status, 409,
        "A second unconstrained L4 candidate was persisted: {body:?}"
    );
    assert!(
        body.to_string().contains("catch-all"),
        "Expected the canonical L4 catch-all conflict diagnostic: {body:?}"
    );
}

#[tokio::test]
async fn tcp_connection_throttle_admin_rejects_udp_attachment_before_persistence() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let proxy = json!({
        "id": "udp-throttle-admin-proxy",
        "backend_scheme": "udp",
        "backend_host": "localhost",
        "backend_port": 5353,
        "listen_port": 19011
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy).await;
    assert_eq!(status, 201, "Create UDP proxy failed: {body:?}");

    // Since issue #4611 a proxy-scoped `POST /plugins/config` also writes the
    // proxy association, so the definition is never "dormant": the unsupported
    // attachment is rejected at the create, before anything is persisted.
    // (This used to return 201 and only fail on the follow-up
    // `PUT /proxies/{id}` that attached it.)
    let plugin = json!({
        "id": "udp-throttle-admin-plugin",
        "plugin_name": "tcp_connection_throttle",
        "scope": "proxy",
        "proxy_id": "udp-throttle-admin-proxy",
        "enabled": true,
        "config": {"max_connections_per_key": 1}
    });
    let (status, body) = admin_post(&base_url, "/plugins/config", &token, &plugin).await;
    assert_eq!(
        status, 400,
        "UDP throttle attachment was persisted: {body:?}"
    );
    assert!(body.to_string().contains("only TCP/TCP+TLS is supported"));

    let (status, persisted, _) =
        admin_get(&base_url, "/proxies/udp-throttle-admin-proxy", &token).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert!(
        persisted["plugins"]
            .as_array()
            .is_some_and(|plugins| plugins.is_empty()),
        "rejected attachment changed the persisted proxy: {persisted:?}"
    );

    let (status, _, _) = admin_get(
        &base_url,
        "/plugins/config/udp-throttle-admin-plugin",
        &token,
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::NOT_FOUND,
        "the rejected throttle config must not be persisted"
    );
}

#[tokio::test]
async fn tcp_connection_throttle_batch_rejects_udp_attachment() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let batch = json!({
        "proxies": [{
            "id": "udp-throttle-batch-proxy",
            "backend_scheme": "udp",
            "backend_host": "localhost",
            "backend_port": 5354,
            "listen_port": 19012,
            "plugins": [{"plugin_config_id": "udp-throttle-batch-plugin"}]
        }],
        "plugin_configs": [{
            "id": "udp-throttle-batch-plugin",
            "plugin_name": "tcp_connection_throttle",
            "scope": "proxy",
            "proxy_id": "udp-throttle-batch-proxy",
            "enabled": true,
            "config": {"max_connections_per_key": 1}
        }]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &batch).await;
    assert_eq!(status, 400, "UDP throttle batch was persisted: {body:?}");
    assert!(body.to_string().contains("only TCP/TCP+TLS is supported"));
}

// ============================================================================
// Health Endpoint with DB Availability Info
// ============================================================================

#[tokio::test]
async fn test_health_endpoint_shows_db_availability() {
    let tc = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(true));
    let cached = Arc::new(ArcSwap::new(Arc::new(create_test_gateway_config())));
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: Some(cached),
        proxy_state: None,
        mode: "database".to_string(),
        read_only: false,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: Some(db_flag.clone()),
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{}/health", base_url))
        .header(
            "authorization",
            format!("Bearer {}", generate_test_token(&tc)),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "ok");
    assert_eq!(body["cached_config"]["available"], true);

    // Simulate DB going down
    db_flag.store(false, Ordering::Relaxed);

    let resp = client
        .get(format!("{}/health", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    // Health returns 200 but status is "degraded" when DB is unavailable
    assert_eq!(
        body["status"], "degraded",
        "Status should be 'degraded' when DB is down but gateway is operational"
    );
}

// ============================================================================
// Batch Operations During DB Outage
// ============================================================================

#[tokio::test]
async fn test_batch_create_returns_503_when_db_unavailable() {
    let tc = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(false));
    let (state, _dir) = create_db_admin_state_with_availability(&tc, Some(db_flag)).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let batch = json!({
        "proxies": [
            {"id": "batch-blocked", "listen_path": "/blocked", "backend_scheme": "http", "backend_host": "localhost", "backend_port": 8080, "strip_listen_path": true}
        ]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &batch).await;
    assert_eq!(
        status, 503,
        "Batch should be blocked when DB unavailable: {:?}",
        body
    );
}

#[tokio::test]
async fn test_restore_returns_503_when_db_unavailable() {
    let tc = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(false));
    let (state, _dir) = create_db_admin_state_with_availability(&tc, Some(db_flag)).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body) = admin_post(
        &base_url,
        "/restore?confirm=true",
        &token,
        &json!({"proxies": []}),
    )
    .await;
    assert_eq!(
        status, 503,
        "Restore should be blocked when DB unavailable: {:?}",
        body
    );
}

// ============================================================================
// Upstream Duplicate ID and Name Uniqueness Tests
// ============================================================================

#[tokio::test]
async fn test_upstream_duplicate_id_returns_409() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let upstream = json!({
        "id": "dup-u1",
        "name": "first",
        "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]
    });
    let (status, _) = admin_post(&base_url, "/upstreams", &token, &upstream).await;
    assert_eq!(status, 201);

    // Same ID again
    let upstream2 = json!({
        "id": "dup-u1",
        "name": "second",
        "targets": [{"host": "10.0.0.2", "port": 8080, "weight": 100}]
    });
    let (status, body) = admin_post(&base_url, "/upstreams", &token, &upstream2).await;
    assert_eq!(status, 409, "Duplicate ID should return 409: {:?}", body);
}

#[tokio::test]
async fn test_upstream_duplicate_name_returns_409() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let upstream = json!({
        "id": "name-u1",
        "name": "same-name",
        "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]
    });
    let (status, _) = admin_post(&base_url, "/upstreams", &token, &upstream).await;
    assert_eq!(status, 201);

    // Different ID but same name
    let upstream2 = json!({
        "id": "name-u2",
        "name": "same-name",
        "targets": [{"host": "10.0.0.2", "port": 8080, "weight": 100}]
    });
    let (status, body) = admin_post(&base_url, "/upstreams", &token, &upstream2).await;
    assert_eq!(status, 409, "Duplicate name should return 409: {:?}", body);
}

#[tokio::test]
async fn concurrent_upstream_create_same_name_one_succeeds_one_409() {
    // Issue #2999: with namespace admission serialization + the durable
    // (namespace, name) unique index, raced POSTs must not both commit.
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let upstream_a = json!({
        "id": "race-u-a",
        "name": "raced-admin-name",
        "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]
    });
    let upstream_b = json!({
        "id": "race-u-b",
        "name": "raced-admin-name",
        "targets": [{"host": "10.0.0.2", "port": 8080, "weight": 100}]
    });

    let (result_a, result_b) = tokio::join!(
        admin_post(&base_url, "/upstreams", &token, &upstream_a),
        admin_post(&base_url, "/upstreams", &token, &upstream_b),
    );

    let statuses = [result_a.0, result_b.0];
    let bodies = [&result_a.1, &result_b.1];
    let created = statuses.iter().filter(|&&s| s == 201).count();
    let conflicts = statuses.iter().filter(|&&s| s == 409).count();
    assert_eq!(
        created, 1,
        "exactly one POST must return 201; statuses={statuses:?}, bodies={bodies:?}"
    );
    assert_eq!(
        conflicts, 1,
        "exactly one POST must return 409; statuses={statuses:?}, bodies={bodies:?}"
    );

    let (list_status, list_body, _) = admin_get(&base_url, "/upstreams", &token).await;
    assert_eq!(list_status, 200);
    let items = list_body["data"]
        .as_array()
        .expect("upstream list must expose data array");
    let named: Vec<_> = items
        .iter()
        .filter(|item| item["name"].as_str() == Some("raced-admin-name"))
        .collect();
    assert_eq!(
        named.len(),
        1,
        "exactly one upstream with the raced name must remain: {list_body:?}"
    );
}

#[tokio::test]
async fn update_upstream_keeping_own_name_returns_200() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let upstream = json!({
        "id": "keep-name-u1",
        "name": "stable-name",
        "targets": [{"host": "10.0.0.1", "port": 8080, "weight": 100}]
    });
    let (status, _) = admin_post(&base_url, "/upstreams", &token, &upstream).await;
    assert_eq!(status, 201);

    let updated = json!({
        "id": "keep-name-u1",
        "name": "stable-name",
        "targets": [{"host": "10.0.0.1", "port": 9090, "weight": 100}]
    });
    let (status, body) = admin_put(&base_url, "/upstreams/keep-name-u1", &token, &updated).await;
    assert_eq!(
        status, 200,
        "PUT keeping the same name must succeed: {:?}",
        body
    );
    assert_eq!(body["name"], "stable-name");
    assert_eq!(body["targets"][0]["port"], 9090);
}

// ---- Cluster Status Endpoint Tests ----

#[tokio::test]
async fn test_cluster_endpoint_requires_auth() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "cp".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;

    // No auth header -> 401
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{}/cluster", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn test_cluster_endpoint_reports_authenticated_configsync_subscription() {
    use ferrum_edge::grpc::configsync_lifecycle::config_sync_build_identity;
    use ferrum_edge::grpc::cp_server::{CpGrpcServer, DpNodeRegistry};
    use ferrum_edge::grpc::dp_client::generate_dp_jwt;
    use ferrum_edge::grpc::proto::SubscribeRequest;
    use ferrum_edge::grpc::proto::config_sync_server::ConfigSync;

    let tc = TestConfig::default();
    let registry = Arc::new(DpNodeRegistry::new());
    let mut state = create_pagination_admin_state(&tc);
    state.mode = "cp".to_string();
    state.dp_registry = Some(registry.clone());
    let secret = "test-cluster-configsync-secret";
    let server = CpGrpcServer::builder(
        Arc::new(ArcSwap::from_pointee(GatewayConfig::default())),
        secret.to_string(),
    )
    .registry(registry)
    .build();
    let mut request = tonic::Request::new(SubscribeRequest {
        node_id: "cluster-dp".to_string(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        config_sync_build: config_sync_build_identity().to_string(),
        namespace: "ferrum".to_string(),
        real_ip_header: Some(String::new()),
        backend_egress_policy: None,
    });
    let dp_token = generate_dp_jwt(secret, "cluster-dp").unwrap();
    request.metadata_mut().insert(
        "authorization",
        format!("Bearer {dp_token}").parse().unwrap(),
    );
    let stream = server.subscribe(request).await.unwrap();
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/cluster", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["connected_data_planes"], 1);
    assert_eq!(body["data_planes"][0]["node_id"], "cluster-dp");
    assert_eq!(body["data_planes"][0]["status"], "online");

    drop(stream);
    let (status, body, _) = admin_get(&base_url, "/cluster", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["connected_data_planes"], 0);
}

#[tokio::test]
async fn test_cluster_endpoint_cp_mode_empty_registry() {
    let tc = TestConfig::default();
    let registry = std::sync::Arc::new(ferrum_edge::grpc::cp_server::DpNodeRegistry::new());
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "cp".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: Some(registry),
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/cluster", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["mode"], "cp");
    assert_eq!(body["connected_data_planes"], 0);
    assert!(body["data_planes"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn test_cluster_endpoint_cp_mode_with_connected_dps() {
    let tc = TestConfig::default();
    let registry = std::sync::Arc::new(ferrum_edge::grpc::cp_server::DpNodeRegistry::new());

    // Simulate two connected DPs
    registry.register_stream(
        "dp-node-1",
        ferrum_edge::grpc::cp_server::DpNodeInfo {
            node_id: "dp-node-1".to_string(),
            version: "0.9.0".to_string(),
            namespace: "ferrum".to_string(),
            connected_at: UtcTimestamp::now(),
            last_update_at: UtcTimestamp::now(),
            backend_egress_policy: None,
        },
    );
    registry.register_stream(
        "dp-node-2",
        ferrum_edge::grpc::cp_server::DpNodeInfo {
            node_id: "dp-node-2".to_string(),
            version: "0.9.0".to_string(),
            namespace: "staging".to_string(),
            connected_at: UtcTimestamp::now(),
            last_update_at: UtcTimestamp::now(),
            backend_egress_policy: None,
        },
    );

    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "cp".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: Some(registry),
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/cluster", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["mode"], "cp");
    assert_eq!(body["connected_data_planes"], 2);
    let dps = body["data_planes"].as_array().unwrap();
    assert_eq!(dps.len(), 2);
    // Each DP should have expected fields
    for dp in dps {
        assert!(dp["node_id"].is_string());
        assert_eq!(dp["status"], "online");
        assert!(dp["connected_at"].is_string());
        assert!(dp["last_sync_at"].is_string());
    }
}

#[tokio::test]
async fn test_cluster_endpoint_cp_mode_with_connected_mesh_nodes() {
    let tc = TestConfig::default();
    let registry = std::sync::Arc::new(ferrum_edge::grpc::mesh_registry::MeshNodeRegistry::new());
    let connected_at = UtcTimestamp::now();
    let last_heartbeat_at = connected_at
        .checked_add(::time::SignedDuration::seconds(30))
        .unwrap();
    let last_update_at = connected_at
        .checked_add(::time::SignedDuration::seconds(60))
        .unwrap();

    registry.insert(ferrum_edge::grpc::mesh_registry::MeshNodeInfo {
        node_id: "mesh-node-1".to_string(),
        version: "0.9.0".to_string(),
        namespace: "ferrum".to_string(),
        connected_at,
        last_heartbeat_at,
        last_update_at,
    });

    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "cp".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: Some(registry),
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/cluster", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["mode"], "cp");
    assert_eq!(body["connected_mesh_nodes"], 1);
    let mesh_nodes = body["mesh_nodes"].as_array().unwrap();
    assert_eq!(mesh_nodes.len(), 1);
    assert_eq!(mesh_nodes[0]["node_id"], "mesh-node-1");
    assert_eq!(
        mesh_nodes[0]["last_heartbeat_at"],
        last_heartbeat_at.to_rfc3339()
    );
    assert_eq!(mesh_nodes[0]["last_sync_at"], last_update_at.to_rfc3339());
}

#[tokio::test]
async fn test_cluster_endpoint_dp_mode_connected() {
    let tc = TestConfig::default();
    let now = UtcTimestamp::now();
    let conn_state = std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(
        ferrum_edge::grpc::dp_client::DpCpConnectionState {
            connected: true,
            cp_url: "http://cp:50051".to_string(),
            is_primary: true,
            last_config_received_at: Some(now),
            connected_since: Some(now),
            config_diverged: false,
            config_diverged_since: None,
            config_divergence_recoveries_total: 0,
        },
    )));
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "dp".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: Some(conn_state),
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/cluster", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["mode"], "dp");
    assert_eq!(body["control_plane"]["status"], "online");
    assert_eq!(body["control_plane"]["url"], "http://cp:50051");
    assert!(body["control_plane"]["connected_since"].is_string());
    assert!(body["control_plane"]["last_config_received_at"].is_string());
    assert_eq!(body["control_plane"]["config_diverged"], false);
    assert!(body["control_plane"]["config_diverged_since"].is_null());
    assert_eq!(
        body["control_plane"]["config_divergence_recoveries_total"],
        0
    );
}

#[tokio::test]
async fn test_cluster_endpoint_dp_mode_disconnected() {
    let tc = TestConfig::default();
    let conn_state = std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(
        ferrum_edge::grpc::dp_client::DpCpConnectionState::new_disconnected("http://cp:50051"),
    )));
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "dp".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: Some(conn_state),
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/cluster", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["mode"], "dp");
    assert_eq!(body["control_plane"]["status"], "offline");
    assert!(body["control_plane"]["connected_since"].is_null());
    assert!(body["control_plane"]["last_config_received_at"].is_null());
    assert_eq!(body["control_plane"]["config_diverged"], false);
    assert_eq!(
        body["control_plane"]["config_divergence_recoveries_total"],
        0
    );
}

#[tokio::test]
async fn test_cluster_endpoint_database_mode() {
    let tc = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&tc),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "database".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::common::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        reserved_ports: std::collections::HashSet::new(),
        stream_proxy_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: std::sync::Arc::new(
            ferrum_edge::proxy::client_ip::TrustedProxies::none(),
        ),
        cached_db_health: std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(None))),
        db_health_refresh: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: 10,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: 10,
        admin_request_limits: Default::default(),
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        external_ref_policy: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: std::sync::Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body, _) = admin_get(&base_url, "/cluster", &token).await;
    assert_eq!(status, 200);
    assert_eq!(body["mode"], "database");
    assert!(body["message"].is_string());
}

// ---- Pagination is validated before the shared request-body read ----

fn generate_test_token_with_role(config: &TestConfig, role: &str) -> String {
    let now = UtcTimestamp::now();
    let claims = json!({
        "iss": config.jwt_issuer,
        "sub": "test-user",
        "role": role,
        "iat": now.unix_timestamp(),
        "nbf": now.unix_timestamp(),
        "exp": (now.checked_add(::time::SignedDuration::seconds(config.max_ttl as i64)).unwrap()).unix_timestamp(),
        "jti": uuid::Uuid::new_v4().to_string()
    });
    let header = Header::new(jsonwebtoken::Algorithm::HS256);
    let key = EncodingKey::from_secret(config.jwt_secret.as_bytes()).unwrap();
    encode(&header, &claims, &key).unwrap()
}

/// Send a request carrying `body_len` bytes, past the admin 1 MiB body cap.
async fn admin_request_with_body(
    method: reqwest::Method,
    base_url: &str,
    path: &str,
    token: Option<&str>,
    body_len: usize,
) -> (reqwest::StatusCode, Value) {
    let client = reqwest::Client::new();
    let mut req = client
        .request(method, format!("{}{}", base_url, path))
        .body(vec![b'x'; body_len]);
    if let Some(token) = token {
        req = req.header("authorization", format!("Bearer {}", token));
    }
    let resp = req.send().await.unwrap();
    let status = resp.status();
    let body: Value = resp.json().await.unwrap_or(json!(null));
    (status, body)
}

const OVERSIZED_BODY: usize = 2 * 1024 * 1024;

/// A paginated GET must resolve `limit`/`offset` from the request line before
/// the shared body read. Otherwise an oversized (and wholly unused) GET body
/// turns the documented malformed-pagination `400` into a `413`, after
/// buffering up to the cap on a read endpoint. Issue #2404 additionally stopped
/// read routes from having their body collected at all, so this gate is now
/// defence in depth for GETs — but it still decides the status on the mutation
/// routes below, whose bodies *are* collected.
#[tokio::test]
async fn malformed_pagination_on_get_list_precedes_body_buffering() {
    let tc = TestConfig::default();
    let state = create_pagination_admin_state(&tc);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    for path in [
        "/proxies?limit=abc",
        "/consumers?offset=-1",
        "/plugins/config?limit=1.5",
        "/upstreams?offset=18446744073709551616",
    ] {
        let (status, body) = admin_request_with_body(
            reqwest::Method::GET,
            &base_url,
            path,
            Some(&token),
            OVERSIZED_BODY,
        )
        .await;
        assert_eq!(
            status, 400,
            "{path} must return the pagination 400 without buffering the body: {body:?}"
        );
        assert!(
            body["error"]
                .as_str()
                .unwrap_or_default()
                .contains("must be")
                || body["error"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("maximum supported value"),
            "{path} must report the pagination error, not a body error: {body:?}"
        );
    }

    // Well-formed pagination on the same route still succeeds; only the
    // malformed case short-circuits ahead of the body read.
    let (status, body, _) = admin_get(&base_url, "/proxies?limit=2", &token).await;
    assert_eq!(status, 200, "valid pagination unaffected: {body:?}");
    assert_eq!(body["data"].as_array().unwrap().len(), 2);

    // Body handling for mutation routes is unchanged: an oversized POST body is
    // still rejected with 413 by the shared reader.
    let (status, body) = admin_request_with_body(
        reqwest::Method::POST,
        &base_url,
        "/proxies?limit=abc",
        Some(&token),
        OVERSIZED_BODY,
    )
    .await;
    assert_eq!(
        status, 413,
        "mutation routes keep the shared body cap: {body:?}"
    );
}

/// `/audit` narrows the shared `i64` offset to the audit store's `u32`. That
/// route-specific ceiling has to be replayed in the pre-body gate too, or an
/// offset the handler would reject with `400` is answered by some later stage
/// instead of the documented pagination error.
#[tokio::test]
async fn audit_offset_ceiling_precedes_body_buffering() {
    let tc = TestConfig::default();
    let state = create_pagination_admin_state(&tc);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    // u32::MAX + 1: inside the shared parser's range, outside the audit store's.
    let (status, body) = admin_request_with_body(
        reqwest::Method::GET,
        &base_url,
        "/audit?offset=4294967296",
        Some(&token),
        OVERSIZED_BODY,
    )
    .await;
    assert_eq!(
        status, 400,
        "audit offset ceiling must precede the body read: {body:?}"
    );
    assert_eq!(
        body["error"], "Audit offset exceeds supported range",
        "pre-body rejection must reuse the handler's message: {body:?}"
    );

    // Without a body the same request reports the identical error, so the two
    // paths through `audit_pagination_offset` cannot diverge.
    let (status, body, _) = admin_get(&base_url, "/audit?offset=4294967296", &token).await;
    assert_eq!(status, 400, "no-body audit offset: {body:?}");
    assert_eq!(body["error"], "Audit offset exceeds supported range");

    // The bound is exact: `u32::MAX` is still accepted, so the request runs on
    // to the handler and reports the handler's own `503 No database` — proving
    // the `400` above came from the ceiling, not from a blanket rejection of
    // the route. `GET /audit` does not consume a request body, so per issue
    // #2404 the oversized body is never buffered and can no longer be the
    // witness here; the handler's status is.
    let (status, body) = admin_request_with_body(
        reqwest::Method::GET,
        &base_url,
        "/audit?offset=4294967295",
        Some(&token),
        OVERSIZED_BODY,
    )
    .await;
    assert_eq!(
        status, 503,
        "u32::MAX offset is in range and must not be pre-rejected: {body:?}"
    );
    assert_eq!(
        body["error"], "No database",
        "the in-range offset must reach the handler, not any earlier gate: {body:?}"
    );

    // Unrelated list routes keep the wider `i64` contract: the same offset is a
    // valid request beyond the collection, not a `400`.
    let (status, body, _) = admin_get(&base_url, "/proxies?offset=4294967296", &token).await;
    assert_eq!(
        status, 200,
        "the audit ceiling must not narrow other routes: {body:?}"
    );
    assert!(
        body["data"].as_array().unwrap().is_empty(),
        "offset beyond the collection returns an empty page: {body:?}"
    );
}

/// The pre-body pagination gate must not reorder the security checks ahead of
/// it: an unauthenticated caller still gets `401` and an under-privileged one
/// still gets `403`, even when the pagination is malformed.
#[tokio::test]
async fn pre_body_pagination_never_preempts_authentication_or_rbac() {
    let tc = TestConfig::default();
    let state = create_pagination_admin_state(&tc);
    let (base_url, _shutdown) = start_test_admin(state).await;
    let viewer = generate_test_token_with_role(&tc, "viewer");

    // No credentials at all -> 401, never the pagination 400.
    let (status, body) = admin_request_with_body(
        reqwest::Method::GET,
        &base_url,
        "/proxies?limit=abc",
        None,
        OVERSIZED_BODY,
    )
    .await;
    assert_eq!(
        status, 401,
        "unauthenticated malformed pagination must stay 401: {body:?}"
    );

    // Authenticated but under-privileged on routes whose arm gates on a role
    // before parsing pagination -> 403, never the pagination 400.
    for path in [
        "/audit?limit=abc",
        "/admin/tls/inventory?limit=abc",
        "/admin/tls/certificates?offset=-1",
    ] {
        let (status, body) = admin_request_with_body(
            reqwest::Method::GET,
            &base_url,
            path,
            Some(&viewer),
            OVERSIZED_BODY,
        )
        .await;
        assert_eq!(
            status, 403,
            "{path} must return 403 before pagination validation: {body:?}"
        );
    }

    // `/live` stays unauthenticated and minimal regardless of query garbage.
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{}/live?limit=abc", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body, json!({"status": "ok"}));
}

// ---- PUT full-replace presence semantics (issue #4532) ----
//
// `PUT` deserializes into a fresh struct, so a key the body omits is filled
// from its serde default. For `PluginConfig.enabled` (`default_true`) and
// `Proxy.plugins` (`default`) that silently flips security state on a `200`.
// `PUT` now demands `enabled` explicitly and preserves an absent `plugins`.

#[tokio::test]
async fn plugin_config_put_without_enabled_is_rejected_and_row_stays_disabled() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body) = admin_post(
        &base_url,
        "/proxies",
        &token,
        &json!({
            "id": "put-presence-proxy",
            "listen_path": "/put-presence",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "strip_listen_path": true,
        }),
    )
    .await;
    assert_eq!(status, 201, "seed proxy failed: {body:?}");

    // A POST that omits `enabled` still defaults it — create has no prior
    // state to overwrite, so the defaulting behaviour is unchanged.
    let (status, body) = admin_post(
        &base_url,
        "/plugins/config",
        &token,
        &json!({
            "id": "put-presence-pc",
            "plugin_name": "key_auth",
            "scope": "proxy",
            "proxy_id": "put-presence-proxy",
            "enabled": false,
            "config": {"key_location": "header:X-API-Key"},
        }),
    )
    .await;
    assert_eq!(status, 201, "seed plugin config failed: {body:?}");

    let (status, body) = admin_put(
        &base_url,
        "/plugins/config/put-presence-pc?expected_proxy_ids=",
        &token,
        &json!({
            "plugin_name": "key_auth",
            "scope": "proxy",
            "proxy_id": "put-presence-proxy",
            "config": {"key_location": "header:X-API-Key"},
        }),
    )
    .await;
    assert_eq!(
        status, 400,
        "a PUT omitting `enabled` must not silently re-enable the row: {body:?}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("'enabled' is required"),
        "rejection must name the missing field: {body:?}"
    );

    let (status, stored, _) = admin_get(&base_url, "/plugins/config/put-presence-pc", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "read back failed: {stored:?}"
    );
    assert_eq!(
        stored["enabled"], false,
        "the deliberately disabled row must survive the rejected PUT: {stored:?}"
    );
}

#[tokio::test]
async fn plugin_config_post_without_enabled_is_still_accepted() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body) = admin_post(
        &base_url,
        "/plugins/config",
        &token,
        &json!({
            "id": "post-presence-pc",
            "plugin_name": "key_auth",
            "scope": "global",
            "config": {"key_location": "header:X-API-Key"},
        }),
    )
    .await;
    assert_eq!(
        status, 201,
        "POST must keep defaulting `enabled`; the presence rule is PUT-only: {body:?}"
    );
    assert_eq!(
        body["enabled"], true,
        "POST default must stay true: {body:?}"
    );
}

#[tokio::test]
async fn proxy_put_omitting_plugins_preserves_associations_and_empty_array_clears_them() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);

    let (status, body) = admin_post(
        &base_url,
        "/batch",
        &token,
        &json!({
            "proxies": [{
                "id": "put-plugins-proxy",
                "listen_path": "/put-plugins",
                "backend_scheme": "http",
                "backend_host": "localhost",
                "backend_port": 8080,
                "strip_listen_path": true,
                "plugins": [{"plugin_config_id": "put-plugins-auth"}],
            }],
            "plugin_configs": [{
                "id": "put-plugins-auth",
                "plugin_name": "key_auth",
                "scope": "proxy",
                "proxy_id": "put-plugins-proxy",
                "enabled": true,
                "config": {"key_location": "header:X-API-Key"},
            }],
        }),
    )
    .await;
    assert_eq!(status, 201, "batch seed failed: {body:?}");

    let replacement = json!({
        "listen_path": "/put-plugins-renamed",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": 8080,
        "strip_listen_path": true,
    });
    let (status, body) = admin_put(
        &base_url,
        "/proxies/put-plugins-proxy",
        &token,
        &replacement,
    )
    .await;
    assert_eq!(
        status, 200,
        "a PUT omitting `plugins` must succeed, not 400: {body:?}"
    );

    let (status, stored, _) = admin_get(&base_url, "/proxies/put-plugins-proxy", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "read back failed: {stored:?}"
    );
    assert_eq!(
        stored["listen_path"], "/put-plugins-renamed",
        "the rest of the body must still replace: {stored:?}"
    );
    assert_eq!(
        stored["plugins"][0]["plugin_config_id"], "put-plugins-auth",
        "an absent `plugins` key must not detach the auth association: {stored:?}"
    );

    // An explicit empty array is still a deliberate clear.
    let mut cleared = replacement.clone();
    cleared["plugins"] = json!([]);
    let (status, body) = admin_put(&base_url, "/proxies/put-plugins-proxy", &token, &cleared).await;
    assert_eq!(status, 200, "explicit clear must succeed: {body:?}");

    let (status, stored, _) = admin_get(&base_url, "/proxies/put-plugins-proxy", &token).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "read back failed: {stored:?}"
    );
    assert_eq!(
        stored["plugins"],
        json!([]),
        "an explicit `\"plugins\": []` must clear the associations: {stored:?}"
    );
}

#[tokio::test]
async fn test_admin_rejects_second_effective_load_testing_before_persistence() {
    let tc = TestConfig::default();
    let (state, _dir) = create_db_admin_state(&tc).await;
    let db = Arc::clone(state.db.as_ref().unwrap());
    let (base_url, _shutdown) = start_test_admin(state).await;
    let token = generate_test_token(&tc);
    let proxy = json!({
        "id": "load-owner", "listen_path": "/load-owner",
        "backend_scheme": "http", "backend_host": "localhost", "backend_port": 8080
    });
    let (status, body) = admin_post(&base_url, "/proxies", &token, &proxy).await;
    assert_eq!(status, 201, "proxy creation failed: {body}");
    let plugin = |id| {
        json!({
            "id": id, "plugin_name": "load_testing", "scope": "proxy",
            "proxy_id": "load-owner", "enabled": true,
            "config": {"key": "test-load-key-0123456789abcdef!!",
                "concurrent_clients": 1, "duration_seconds": 1, "gateway_port": 8000}
        })
    };
    let (status, body) =
        admin_post(&base_url, "/plugins/config", &token, &plugin("load-first")).await;
    assert_eq!(status, 201, "first valid instance must commit: {body}");
    let before = db.get_proxy("ferrum", "load-owner").await.unwrap().unwrap();
    assert_eq!(before.plugins.len(), 1);
    assert_eq!(before.plugins[0].plugin_config_id, "load-first");

    let (status, body) =
        admin_post(&base_url, "/plugins/config", &token, &plugin("load-second")).await;
    assert_eq!(
        status, 400,
        "second effective instance was persisted: {body}"
    );
    assert!(
        body.to_string().contains("at most one effective instance"),
        "{body}"
    );
    assert!(
        db.get_plugin_config("ferrum", "load-second")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        db.get_plugin_config("ferrum", "load-first")
            .await
            .unwrap()
            .is_some()
    );
    let after = db.get_proxy("ferrum", "load-owner").await.unwrap().unwrap();
    assert_eq!(after.plugins.len(), 1);
    assert_eq!(after.plugins[0].plugin_config_id, "load-first");
    assert_eq!(
        after.updated_at, before.updated_at,
        "rejected write touched the proxy"
    );
}

/// A payload whose routes the database cannot store must be refused before the
/// namespace is cleared, not found out by the import.
#[tokio::test]
async fn restore_refuses_unstorable_routes_before_the_clear() {
    let (_temp_dir, pool, base_url, token, _shutdown) =
        restore_fence_test_server("test_restore_unstorable_routes.db").await;
    sqlx::query("CREATE TABLE proxy_deletes (id TEXT NOT NULL)")
        .execute(&pool)
        .await
        .expect("Failed to create the delete log");
    sqlx::query(
        "CREATE TRIGGER log_proxy_deletes AFTER DELETE ON proxies \
         BEGIN INSERT INTO proxy_deletes (id) VALUES (OLD.id); END",
    )
    .execute(&pool)
    .await
    .expect("Failed to install the delete-log trigger");

    let route = |id: &str, host: &str| {
        json!({
            "id": id,
            "hosts": [host],
            "listen_path": "/api",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080
        })
    };
    let payload = json!({
        "proxies": [route("exact", "api.example.com"), route("wildcard", "*.example.com")]
    });
    let (status, body) = admin_post(&base_url, "/restore?confirm=true", &token, &payload).await;
    assert_eq!(status, 400, "{body:?}");
    assert!(body.to_string().contains("config database"), "{body:?}");
    let deleted: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM proxy_deletes")
        .fetch_one(&pool)
        .await
        .expect("Failed to read the delete log");
    assert_eq!(deleted, 0, "nothing may be cleared");
}

/// Restore is how an operator repairs a namespace whose routes conflict. When
/// the import fails, the rollback must put exactly those routes back.
#[tokio::test]
async fn restore_rollback_replays_routes_that_already_conflicted() {
    let (_temp_dir, pool, base_url, token, _shutdown) =
        restore_fence_test_server("test_restore_rollback_conflicting_routes.db").await;
    let twin = json!({
        "proxies": [{
            "id": "restore-twin",
            "listen_path": "/twin",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080
        }]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &twin).await;
    assert_eq!(status, 201, "{body:?}");
    // The Admin API refuses this state, so store it behind its back.
    sqlx::query("UPDATE proxies SET listen_path = '/keep' WHERE id = 'restore-twin'")
        .execute(&pool)
        .await
        .expect("Failed to store the conflicting route");
    sqlx::query(
        "CREATE TRIGGER fail_restore_import BEFORE INSERT ON proxies \
         WHEN NEW.id = 'restore-fail' \
         BEGIN SELECT RAISE(FAIL, 'injected restore persistence failure'); END",
    )
    .execute(&pool)
    .await
    .expect("Failed to install import fault-injection trigger");

    let (status, body) = admin_post(
        &base_url,
        "/restore?confirm=true",
        &token,
        &restore_fence_failing_import_payload(),
    )
    .await;
    assert_eq!(status, 500, "{body:?}");
    assert_eq!(body["rollback"].as_str(), Some("completed"), "{body:?}");
    let restored: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM proxies WHERE listen_path = '/keep'")
            .fetch_one(&pool)
            .await
            .expect("Failed to count proxies");
    assert_eq!(restored, 2, "both conflicting routes are back");
    settle_guard_drop_cleanup().await;
    assert!(
        mtls_dns_restore_owner(&pool, "ferrum").await.is_none(),
        "a completed rollback must release the fence"
    );
}

/// A rollback that cannot write the upstreams must not write the proxies that
/// reference them: every later load of the namespace would refuse that state.
#[tokio::test]
async fn restore_rollback_writes_no_proxies_without_their_upstreams() {
    let (_temp_dir, pool, base_url, token, _shutdown) =
        restore_fence_test_server("test_restore_rollback_upstreams.db").await;
    let graph = |upstream: &str, proxy: &str, path: &str| {
        json!({
            "upstreams": [{
                "id": upstream,
                "targets": [{"host": "localhost", "port": 8080}]
            }],
            "proxies": [{
                "id": proxy,
                "listen_path": path,
                "backend_scheme": "http",
                "backend_host": "localhost",
                "backend_port": 8080,
                "upstream_id": upstream
            }]
        })
    };
    let seed = graph("kept-upstream", "kept-proxy", "/upstream");
    let (status, body) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201, "{body:?}");
    sqlx::query(
        "CREATE TRIGGER fail_upstreams BEFORE INSERT ON upstreams \
         BEGIN SELECT RAISE(FAIL, 'injected upstream persistence failure'); END",
    )
    .execute(&pool)
    .await
    .expect("Failed to install upstream fault-injection trigger");

    let payload = graph("new-upstream", "new-proxy", "/new");
    let (status, body) = admin_post(&base_url, "/restore?confirm=true", &token, &payload).await;
    assert_eq!(status, 500, "{body:?}");
    assert_eq!(body["rollback"].as_str(), Some("incomplete"), "{body:?}");
    assert!(
        body["rollback_errors"]
            .to_string()
            .contains("proxies and plugin_configs: not written"),
        "{body:?}"
    );
    let proxies: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM proxies")
        .fetch_one(&pool)
        .await
        .expect("Failed to count proxies");
    assert_eq!(proxies, 0);
}

/// Fail a restore and then the second upstream chunk of its rollback, so that
/// of 1,001 upstreams only `up-1000` is missing. The namespace has one proxy
/// on `up-0000` with a `mesh_route_dispatch` plugin that routes to
/// `dispatch_upstream`. Returns the response and the number of proxies stored.
async fn rollback_with_last_upstream_missing(
    db_name: &str,
    dispatch_upstream: &str,
) -> (Value, i64) {
    let (_temp_dir, pool, base_url, token, _shutdown) = restore_fence_test_server(db_name).await;
    let upstreams: Vec<Value> = (0..=1000)
        .map(|i| {
            json!({
                "id": format!("up-{i:04}"),
                "targets": [{"host": "localhost", "port": 8080}]
            })
        })
        .collect();
    let seed = json!({
        "upstreams": upstreams,
        "proxies": [{
            "id": "uses-first",
            "listen_path": "/first",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 8080,
            "upstream_id": "up-0000",
            "plugins": [{"plugin_config_id": "dispatch"}]
        }],
        "plugin_configs": [{
            "id": "dispatch",
            "plugin_name": "mesh_route_dispatch",
            "scope": "proxy",
            "proxy_id": "uses-first",
            "enabled": true,
            "config": {
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"upstream_id": dispatch_upstream}
                }]
            }
        }]
    });
    let (status, body) = admin_post(&base_url, "/batch", &token, &seed).await;
    assert_eq!(status, 201, "{body:?}");
    for (table, id) in [("proxies", "restore-fail"), ("upstreams", "up-1000")] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE TRIGGER fail_{table} BEFORE INSERT ON {table} WHEN NEW.id = '{id}' \
             BEGIN SELECT RAISE(FAIL, 'injected persistence failure'); END"
        )))
        .execute(&pool)
        .await
        .expect("Failed to install fault-injection trigger");
    }

    let payload = restore_fence_failing_import_payload();
    let (status, body) = admin_post(&base_url, "/restore?confirm=true", &token, &payload).await;
    assert_eq!(status, 500, "{body:?}");
    assert_eq!(body["rollback"].as_str(), Some("incomplete"), "{body:?}");
    let upstreams: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM upstreams")
        .fetch_one(&pool)
        .await
        .expect("Failed to count upstreams");
    assert_eq!(upstreams, 1000, "only the last chunk is missing");
    let proxies: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM proxies WHERE id IN ('uses-first', 'restore-keep')",
    )
    .fetch_one(&pool)
    .await
    .expect("Failed to count proxies");
    (body, proxies)
}

/// Upstreams are stored in chunks of 1,000. When a later chunk fails, the
/// proxies whose upstreams are all in an earlier one are still put back.
#[tokio::test]
async fn restore_rollback_writes_proxies_whose_upstreams_were_stored() {
    let (body, proxies) = rollback_with_last_upstream_missing(
        "test_restore_rollback_partial_upstreams.db",
        "up-0001",
    )
    .await;
    assert_eq!(proxies, 2, "{body:?}");
}

/// A `mesh_route_dispatch` plugin references upstreams as a proxy does: a load
/// refuses the namespace when one of them is missing.
#[tokio::test]
async fn restore_rollback_blocks_a_dispatch_plugin_without_its_upstream() {
    let (body, proxies) =
        rollback_with_last_upstream_missing("test_restore_rollback_dispatch.db", "up-1000").await;
    assert_eq!(proxies, 0, "{body:?}");
    assert!(
        body["rollback_errors"]
            .to_string()
            .contains("proxies and plugin_configs: not written"),
        "{body:?}"
    );
}
