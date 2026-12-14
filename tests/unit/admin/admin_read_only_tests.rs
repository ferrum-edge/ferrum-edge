//! Admin Read-Only Mode Tests
//!
//! Tests for the Admin API read-only mode functionality

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};

use ferrum_edge::admin::{
    AdminState,
    jwt_auth::{JwtConfig, JwtManager},
};
use ferrum_edge::time_compat::UtcTimestamp;
use jsonwebtoken::{EncodingKey, Header, encode};
use serde_json::json;

/// Test configuration for admin API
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

/// Create a test JWT manager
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

/// Create a test admin state with specified read-only mode
fn create_test_admin_state(config: &TestConfig, read_only: bool) -> AdminState {
    AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(config),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "test".to_string(),
        read_only,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::isolated_audit_fallback_dir()),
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

/// Generate a valid JWT token for testing
fn generate_test_token(config: &TestConfig, subject: &str) -> String {
    let now = UtcTimestamp::now();
    let claims = json!({
        "iss": config.jwt_issuer,
        "sub": subject,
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

#[tokio::test]
async fn test_admin_state_read_only_field() {
    let config = TestConfig::default();

    // Test read-only state
    let admin_state_read_only = create_test_admin_state(&config, true);
    assert!(
        admin_state_read_only.read_only,
        "Admin state should be read-only"
    );

    // Test read-write state
    let admin_state_read_write = create_test_admin_state(&config, false);
    assert!(
        !admin_state_read_write.read_only,
        "Admin state should not be read-only"
    );
}

#[tokio::test]
async fn test_jwt_token_validation() {
    let config = TestConfig::default();
    let jwt_manager = create_test_jwt_manager(&config);

    // Test valid token
    let valid_token = generate_test_token(&config, "test-user");
    let result = jwt_manager.verify_token(&valid_token);
    assert!(result.is_ok(), "Valid token should pass verification");

    // Test invalid token (wrong secret)
    let wrong_config = TestConfig {
        jwt_secret: "wrong-secret".to_string(),
        jwt_issuer: config.jwt_issuer.clone(),
        max_ttl: config.max_ttl,
    };
    let invalid_token = generate_test_token(&wrong_config, "test-user");
    let result = jwt_manager.verify_token(&invalid_token);
    assert!(result.is_err(), "Invalid token should fail verification");
}

#[tokio::test]
async fn test_admin_api_integration() {
    let config = TestConfig::default();
    let admin_state = create_test_admin_state(&config, false);

    // Test that admin API is properly initialized
    assert_eq!(admin_state.mode, "test");
    assert!(
        !admin_state.read_only,
        "Default admin state should not be read-only"
    );

    // Test basic functionality
    let token = generate_test_token(&config, "test-user");
    let result = admin_state.jwt_manager.verify_token(&token);
    assert!(result.is_ok(), "Generated token should be valid");
}

#[tokio::test]
async fn test_admin_read_only_mode_configuration() {
    let config = TestConfig::default();

    // Test read-only mode configuration
    let admin_state_read_only = create_test_admin_state(&config, true);
    assert!(
        admin_state_read_only.read_only,
        "Read-only mode should be enabled"
    );

    // Test read-write mode configuration
    let admin_state_read_write = create_test_admin_state(&config, false);
    assert!(
        !admin_state_read_write.read_only,
        "Read-write mode should not be read-only"
    );
}

#[tokio::test]
async fn test_admin_state_mode_field() {
    let config = TestConfig::default();
    let admin_state = create_test_admin_state(&config, false);

    // Test mode field is set correctly
    assert_eq!(admin_state.mode, "test");

    // Test mode field can be different
    let admin_state_prod = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&config),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "production".to_string(),
        read_only: false,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::isolated_audit_fallback_dir()),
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
    assert_eq!(admin_state_prod.mode, "production");
}

#[tokio::test]
async fn test_admin_state_jwt_manager() {
    let config = TestConfig::default();
    let admin_state = create_test_admin_state(&config, false);

    // Test JWT manager is properly initialized
    let token = generate_test_token(&config, "test-user");
    let result = admin_state.jwt_manager.verify_token(&token);
    assert!(result.is_ok(), "JWT manager should work correctly");
}

#[tokio::test]
async fn test_check_write_allowed_permits_when_db_available() {
    let config = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(true));
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&config),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "database".to_string(),
        read_only: false,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: Some(db_flag),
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
    assert!(
        state.check_write_allowed().is_none(),
        "Writes should be allowed when db_available=true and read_only=false"
    );
}

#[tokio::test]
async fn test_check_write_allowed_blocks_when_db_unavailable() {
    let config = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(false));
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&config),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "database".to_string(),
        read_only: false,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: Some(db_flag),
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
    let resp = state.check_write_allowed();
    assert!(
        resp.is_some(),
        "Writes should be blocked when db_available=false"
    );
    let resp = resp.unwrap();
    assert_eq!(
        resp.status(),
        hyper::StatusCode::SERVICE_UNAVAILABLE,
        "Should return 503 when DB is unavailable"
    );
    // Issue #7719: the gate carries the same retryable class restore reports
    // for its own connectivity aborts, for the whole outage.
    let body = http_body_util::BodyExt::collect(resp.into_body())
        .await
        .unwrap()
        .to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "error": "Database is currently unavailable — admin API is temporarily read-only",
            "failure_class": "connectivity",
        })
    );
}

#[tokio::test]
async fn test_check_write_allowed_blocks_when_read_only() {
    let config = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(true));
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&config),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "database".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: Some(db_flag),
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
    let resp = state.check_write_allowed();
    assert!(
        resp.is_some(),
        "Writes should be blocked when read_only=true"
    );
    assert_eq!(
        resp.unwrap().status(),
        hyper::StatusCode::FORBIDDEN,
        "Should return 403 when read_only"
    );
}

#[tokio::test]
async fn test_check_write_allowed_permits_when_no_db_flag() {
    let config = TestConfig::default();
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&config),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "file".to_string(),
        read_only: false,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::isolated_audit_fallback_dir()),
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
    assert!(
        state.check_write_allowed().is_none(),
        "Writes should be allowed when db_available is None and read_only=false"
    );
}

#[tokio::test]
async fn test_db_available_flag_transitions() {
    let config = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(true));
    let state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&config),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "database".to_string(),
        read_only: false,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::isolated_audit_fallback_dir()),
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

    // Initially available
    assert!(state.check_write_allowed().is_none());

    // Simulate DB going down
    db_flag.store(false, Ordering::Relaxed);
    assert!(state.check_write_allowed().is_some());

    // Simulate DB recovery
    db_flag.store(true, Ordering::Relaxed);
    assert!(state.check_write_allowed().is_none());
}

#[tokio::test]
async fn test_check_write_allowed_blocks_on_failover_without_opt_in() {
    use ferrum_edge::_test_support::DbPoolConfig;
    use ferrum_edge::config::db_backend::DatabaseBackend;
    use ferrum_edge::config::db_loader::DatabaseStore;

    let temp_dir = tempfile::TempDir::new().unwrap();
    let primary_path = temp_dir.path().join("primary.db");
    let failover_path = temp_dir.path().join("failover.db");
    let primary_rw_url = format!("sqlite:{}?mode=rw", primary_path.to_string_lossy());
    let failover_url = format!("sqlite:{}?mode=rwc", failover_path.to_string_lossy());

    let store = DatabaseStore::connect_with_failover(
        "sqlite",
        &primary_rw_url,
        std::slice::from_ref(&failover_url),
        DbPoolConfig::default(),
    )
    .await
    .unwrap();
    assert!(!store.failover_topology_status().primary_active);

    let config = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(true));
    let db: Arc<dyn ferrum_edge::config::db_backend::DatabaseBackend> = Arc::new(store);
    let state = AdminState {
        db: Some(db),
        jwt_manager: create_test_jwt_manager(&config),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "database".to_string(),
        read_only: false,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: Some(db_flag),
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

    assert!(
        state.admin_writes_currently_blocked(),
        "observe-only gate must report writes blocked on failover"
    );
    let resp = state.check_write_allowed();
    assert!(resp.is_some(), "mutations must fail closed on failover");
    assert_eq!(
        resp.unwrap().status(),
        hyper::StatusCode::SERVICE_UNAVAILABLE
    );
    // Observe-only and mutation gates must not diverge on the default fail-closed path.
    assert!(state.admin_writes_currently_blocked());
}

#[tokio::test]
async fn test_check_write_allowed_opt_in_is_policy_pure() {
    use ferrum_edge::_test_support::DbPoolConfig;
    use ferrum_edge::config::db_backend::DatabaseBackend;
    use ferrum_edge::config::db_loader::DatabaseStore;

    let temp_dir = tempfile::TempDir::new().unwrap();
    let primary_path = temp_dir.path().join("primary.db");
    let failover_path = temp_dir.path().join("failover.db");
    let primary_rw_url = format!("sqlite:{}?mode=rw", primary_path.to_string_lossy());
    let failover_url = format!("sqlite:{}?mode=rwc", failover_path.to_string_lossy());

    let mut store = DatabaseStore::connect_with_failover(
        "sqlite",
        &primary_rw_url,
        std::slice::from_ref(&failover_url),
        DbPoolConfig::default(),
    )
    .await
    .unwrap();
    store.set_failover_allow_writes(true);

    let config = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(true));
    let db: Arc<dyn ferrum_edge::config::db_backend::DatabaseBackend> = Arc::new(store);
    let state = AdminState {
        db: Some(db.clone()),
        jwt_manager: create_test_jwt_manager(&config),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "database".to_string(),
        read_only: false,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: Some(db_flag),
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

    assert!(
        !state.admin_writes_currently_blocked(),
        "opt-in must leave observe-only gate open"
    );
    let before = db.failover_topology_status();
    assert!(before.allow_writes);
    assert!(
        before.opt_in_writes_enabled_during_window,
        "store opt-in enablement records the window risk marker"
    );
    assert!(
        state.check_write_allowed().is_none(),
        "opt-in must admit mutations on failover"
    );
    let after = db.failover_topology_status();
    assert_eq!(
        before, after,
        "check_write_allowed must be observationally pure (no mutation counters)"
    );
    // Rejected/invalid requests never reach persistence; the public health
    // surface must not claim "accepted" writes from gate admission alone.
    assert!(
        state.check_write_allowed().is_none() && state.check_write_allowed().is_none(),
        "repeated gate checks must stay pure"
    );
    assert_eq!(db.failover_topology_status(), after);
}

#[tokio::test]
async fn test_admit_write_pins_and_blocks_on_failover_without_opt_in() {
    use ferrum_edge::_test_support::DbPoolConfig;
    use ferrum_edge::config::db_backend::DatabaseBackend;
    use ferrum_edge::config::db_loader::DatabaseStore;

    let temp_dir = tempfile::TempDir::new().unwrap();
    let primary_path = temp_dir.path().join("primary.db");
    let failover_path = temp_dir.path().join("failover.db");
    let primary_rw_url = format!("sqlite:{}?mode=rw", primary_path.to_string_lossy());
    let failover_url = format!("sqlite:{}?mode=rwc", failover_path.to_string_lossy());

    let store = DatabaseStore::connect_with_failover(
        "sqlite",
        &primary_rw_url,
        std::slice::from_ref(&failover_url),
        DbPoolConfig::default(),
    )
    .await
    .unwrap();
    assert!(!store.failover_topology_status().primary_active);

    let config = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(true));
    let db: Arc<dyn ferrum_edge::config::db_backend::DatabaseBackend> = Arc::new(store);
    let state = AdminState {
        db: Some(db),
        jwt_manager: create_test_jwt_manager(&config),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "database".to_string(),
        read_only: false,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: Some(db_flag),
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

    let Err(err) = state.admit_write().await else {
        panic!("admit_write must fail closed on failover without opt-in");
    };
    assert_eq!(err.status(), hyper::StatusCode::SERVICE_UNAVAILABLE);

    // Independent TLS/ACME stores must not inherit sticky DB failover policy.
    state
        .admit_non_config_db_write()
        .await
        .expect("admit_non_config_db_write must ignore failover topology");
}

// This test drives read-only/db-unavailable refusals through `admit_non_config_db_write`,
// which increments the same process-global rejection counter the observability tests below
// reset and assert on; it shares their serialization key.
#[tokio::test]
#[serial_test::serial(admin_read_only_rejection_observability_lock)]
async fn test_admit_non_config_db_write_keeps_read_only_and_db_unavailable_gates() {
    let config = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(false));
    let read_only_state = AdminState {
        db: None,
        jwt_manager: create_test_jwt_manager(&config),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "database".to_string(),
        read_only: true,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: Some(Arc::new(AtomicBool::new(true))),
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
    let Err(read_only_err) = read_only_state.admit_non_config_db_write().await else {
        panic!("admit_non_config_db_write must honor read-only mode");
    };
    assert_eq!(read_only_err.status(), hyper::StatusCode::FORBIDDEN);

    let unavailable_state = AdminState {
        read_only: false,
        db_available: Some(db_flag),
        runtime_config_apply: None,
        ..read_only_state
    };
    let Err(unavailable_err) = unavailable_state.admit_non_config_db_write().await else {
        panic!("admit_non_config_db_write must honor database-unavailable");
    };
    assert_eq!(
        unavailable_err.status(),
        hyper::StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn test_admit_write_retains_pin_for_mutation_lifetime_on_primary() {
    use ferrum_edge::_test_support::{
        DbPoolConfig, SqlReconnectTopology, SqlReconnectTransitionTestHooks,
        database_store_reconnect_as_failover_for_test,
        database_store_set_reconnect_transition_hooks_for_test,
    };
    use ferrum_edge::config::db_backend::DatabaseBackend;
    use ferrum_edge::config::db_loader::DatabaseStore;
    use std::sync::Mutex as StdMutex;
    use tokio::sync::oneshot;

    let temp_dir = tempfile::TempDir::new().unwrap();
    let primary_path = temp_dir.path().join("primary.db");
    let failover_path = temp_dir.path().join("failover.db");
    let primary_url = format!("sqlite:{}?mode=rwc", primary_path.to_string_lossy());
    let failover_url = format!("sqlite:{}?mode=rwc", failover_path.to_string_lossy());

    let store =
        DatabaseStore::connect_with_pool_config("sqlite", &primary_url, DbPoolConfig::default())
            .await
            .unwrap();
    assert!(store.failover_topology_status().primary_active);

    let config = TestConfig::default();
    let db_flag = Arc::new(AtomicBool::new(true));
    let db: Arc<dyn ferrum_edge::config::db_backend::DatabaseBackend> = Arc::new(store.clone());
    let state = AdminState {
        db: Some(db),
        jwt_manager: create_test_jwt_manager(&config),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "database".to_string(),
        read_only: false,
        admin_audit_enabled: false,
        admin_audit_fallback_dir: Some(crate::isolated_audit_fallback_dir()),
        admin_require_namespace_claim: false,
        startup_ready: None,
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: Some(db_flag),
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

    let permit = state
        .admit_write()
        .await
        .expect("primary admit_write must succeed");
    assert!(
        permit.is_pinned(),
        "admit_write must return a live topology pin for SQL backends"
    );

    let (before_lock_tx, before_lock_rx) = oneshot::channel::<()>();
    let holding = Arc::new(AtomicBool::new(false));
    let before_lock_tx = Arc::new(StdMutex::new(Some(before_lock_tx)));
    database_store_set_reconnect_transition_hooks_for_test(
        &store,
        Some(SqlReconnectTransitionTestHooks {
            before_lock: Some(Arc::new({
                let before_lock_tx = Arc::clone(&before_lock_tx);
                move |topology| {
                    let before_lock_tx = Arc::clone(&before_lock_tx);
                    Box::pin(async move {
                        if topology != SqlReconnectTopology::Failover {
                            return;
                        }
                        if let Some(tx) = before_lock_tx.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                    })
                }
            })),
            while_holding: Some(Arc::new({
                let holding = Arc::clone(&holding);
                move |topology| {
                    let holding = Arc::clone(&holding);
                    Box::pin(async move {
                        if topology == SqlReconnectTopology::Failover {
                            holding.store(true, Ordering::SeqCst);
                        }
                    })
                }
            })),
        }),
    );

    let failover_store = store.clone();
    let failover_url_task = failover_url.clone();
    let failover_task = tokio::spawn(async move {
        database_store_reconnect_as_failover_for_test(&failover_store, &failover_url_task).await
    });
    before_lock_rx
        .await
        .expect("failover must reach write lock while admit pin is held");
    assert!(
        !holding.load(Ordering::SeqCst),
        "reconnect must wait for the full mutation permit lifetime"
    );
    assert!(store.failover_topology_status().primary_active);

    drop(permit);
    failover_task
        .await
        .expect("join failover")
        .expect("failover reconnect");
    database_store_set_reconnect_transition_hooks_for_test(&store, None);
    assert!(!store.failover_topology_status().primary_active);
}

/// Config-database Admin mutation paths must call `admit_write()` (topology
/// pin). Managed TLS/ACME handlers mutate independent stores and must call
/// `admit_non_config_db_write()` instead. The sync `check_write_allowed()`
/// remains observe-only for `/health` and policy tests.
#[test]
fn admin_mutation_handlers_use_admit_write_not_sync_gate_alone() {
    let config_db_sources = [
        ("mod.rs", include_str!("../../../src/admin/mod.rs")),
        ("crud.rs", include_str!("../../../src/admin/crud.rs")),
        (
            "api_specs/handlers.rs",
            include_str!("../../../src/admin/api_specs/handlers.rs"),
        ),
        (
            "conditional_snapshots.rs",
            include_str!("../../../src/admin/conditional_snapshots.rs"),
        ),
    ];
    let tls_source = include_str!("../../../src/admin/tls_management.rs");

    let joined = config_db_sources
        .iter()
        .map(|(_, src)| *src)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        joined.contains("admit_write().await"),
        "config-database mutation handlers must call admit_write"
    );
    assert!(
        tls_source.contains("admit_non_config_db_write().await"),
        "managed TLS/ACME handlers must call admit_non_config_db_write"
    );
    assert!(
        tls_source.contains("admit_audited_operation().await"),
        "audited TLS rotation must take the durable audit handoff before running"
    );
    assert!(
        !tls_source.contains("admit_write().await"),
        "managed TLS/ACME handlers must not pin sticky config-DB failover topology"
    );

    let admin_source = include_str!("../../../src/admin/mod.rs");
    let config_admission = admin_source
        .split("pub async fn admit_write")
        .nth(1)
        .and_then(|tail| tail.split("async fn prepare_audit_intent").next())
        .expect("config-database admission method remains inspectable");
    assert!(
        config_admission.contains("admit_read_only_gate")
            && config_admission.contains("evaluate_db_unavailable_gate")
            && config_admission.contains("prepare_audit_intent().await")
            && !config_admission.contains("evaluate_non_topology_write_gate"),
        "mutation admission must re-attempt durable prepare so fail-closed recovers after transient spool errors"
    );
    let independent_admission = admin_source
        .split("pub async fn admit_non_config_db_write")
        .nth(1)
        .and_then(|tail| {
            tail.split("pub(super) async fn admit_audited_operation")
                .next()
        })
        .expect("independent-store admission method remains inspectable");
    assert!(
        independent_admission.contains("admit_read_only_gate")
            && independent_admission.contains("evaluate_db_unavailable_gate"),
        "managed TLS/ACME admission must retain read-only and database-availability gates"
    );
    assert!(
        independent_admission.contains("prepare_audit_intent().await")
            && !independent_admission.contains("evaluate_non_topology_write_gate"),
        "managed TLS/ACME audit events must be durably prepared before their independent-store mutation"
    );

    assert!(
        admin_source.contains("fn note_read_only_rejection")
            && admin_source.contains("audit::read_only_rejection_log_context"),
        "read-only admission must emit bounded structured logs from sanitized request context"
    );
    assert!(
        admin_source.contains("record_admin_read_only_rejection"),
        "read-only admission must increment the Prometheus counter"
    );

    // Config-DB handler call sites must not use the sync gate alone.
    for (name, src) in config_db_sources {
        for (idx, line) in src.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.contains("check_write_allowed()")
                && !trimmed.starts_with("//")
                && !trimmed.starts_with("*")
                && !trimmed.contains("fn check_write_allowed")
                && !trimmed.contains("[`Self::check_write_allowed`]")
                && !trimmed.contains("Self::check_write_allowed")
            {
                // Allow the method definition body reference only inside
                // evaluate_write_gate / docs — any `state.check_write_allowed()`
                // call in handlers is a regression of the check-to-use race.
                assert!(
                    !trimmed.contains("state.check_write_allowed()"),
                    "{name}:{} still calls state.check_write_allowed(); mutations must use admit_write:\n{trimmed}",
                    idx + 1
                );
            }
        }
    }

    // TLS/ACME must not regress to the sync observe-only gate either.
    for (idx, line) in tls_source.lines().enumerate() {
        let trimmed = line.trim();
        assert!(
            !trimmed.contains("state.check_write_allowed()"),
            "tls_management.rs:{} must not call check_write_allowed; use admit_non_config_db_write:\n{trimmed}",
            idx + 1
        );
    }
}

/// A top-level `fn` header (optionally `pub`/`async`); captures the function name.
static FUNCTION_HEADER: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?m)^(?:pub(?:\([^)]*\))? )?(?:async )?fn ([a-zA-Z_][a-zA-Z0-9_]*)")
        .unwrap()
});

/// Config-database mutation handlers must capture the covering sequence under
/// the write-topology pin, then release pins before the coordinator wait.
#[test]
fn live_apply_handlers_capture_sequence_before_releasing_pins() {
    use std::collections::BTreeMap;

    let config_db_sources = [
        ("mod.rs", include_str!("../../../src/admin/mod.rs")),
        ("crud.rs", include_str!("../../../src/admin/crud.rs")),
        (
            "api_specs/handlers.rs",
            include_str!("../../../src/admin/api_specs/handlers.rs"),
        ),
        (
            "conditional_snapshots.rs",
            include_str!("../../../src/admin/conditional_snapshots.rs"),
        ),
    ];
    let joined = config_db_sources
        .iter()
        .map(|(_, source)| *source)
        .collect::<Vec<_>>()
        .join("\n");

    assert!(
        !joined.contains("finish_live_config_mutation(")
            && !joined.contains("await_live_apply_after_commit("),
        "the post-drop sequence re-query helpers must not exist"
    );
    // Inventory the handlers and their pin responsibilities, rather than a
    // total that could hide a missing path behind an unrelated new caller.
    // Restore and generic DELETE each have two independently wired paths.
    let topology = "_write_permit";
    let namespace_and_topology = "(namespace_config_admission_guard,_write_permit)";
    let expected = BTreeMap::from([
        (("mod.rs", "handle_update_credentials"), (1, topology)),
        (("mod.rs", "handle_delete_credentials"), (1, topology)),
        (("mod.rs", "handle_append_credential"), (1, topology)),
        (
            ("mod.rs", "handle_delete_credential_by_index"),
            (1, topology),
        ),
        (
            ("mod.rs", "handle_batch_create"),
            (1, namespace_and_topology),
        ),
        (("mod.rs", "handle_restore"), (2, namespace_and_topology)),
        (
            ("mod.rs", "complete_namespace_registry_mutation"),
            (1, "pins"),
        ),
        (("crud.rs", "handle_delete"), (2, topology)),
        (("crud.rs", "handle_write"), (1, topology)),
        (
            ("api_specs/handlers.rs", "handle_post_api_spec"),
            (1, topology),
        ),
        (
            ("api_specs/handlers.rs", "handle_put_api_spec"),
            (1, topology),
        ),
        (
            ("api_specs/handlers.rs", "handle_delete_api_spec"),
            (1, topology),
        ),
    ]);
    let call = "complete_live_config_mutation_after_commit_boxed(";
    let mut observed = BTreeMap::new();
    for (file, source) in config_db_sources {
        let functions: Vec<_> = FUNCTION_HEADER
            .captures_iter(source)
            .map(|capture| {
                let start = capture.get(0).unwrap().start();
                let name = capture.get(1).unwrap().as_str();
                (start, name)
            })
            .collect();
        let mut accounted = 0;
        for (index, (start, name)) in functions.iter().enumerate() {
            let end = functions
                .get(index + 1)
                .map_or(source.len(), |(start, _)| *start);
            let body = &source[*start..end];
            let count = body.matches(call).count();
            if count == 0 {
                continue;
            }
            let (_, pins) = expected
                .get(&(file, *name))
                .unwrap_or_else(|| panic!("unexpected completion caller {file}::{name}"));
            for (position, _) in body.match_indices(call) {
                let arguments: String = body[position + call.len()..]
                    .chars()
                    .filter(|character| !character.is_whitespace())
                    .take(100)
                    .collect();
                assert!(
                    arguments.starts_with(&format!("namespace,{pins},")),
                    "{file}::{name} must retain {pins} through sequence capture"
                );
            }
            observed.insert((file, *name), count);
            accounted += count;
        }
        assert_eq!(
            accounted,
            source.matches(call).count(),
            "every completion in {file} must belong to an inventoried handler"
        );
    }
    let expected_counts: BTreeMap<_, _> = expected
        .iter()
        .map(|(handler, (count, _))| (*handler, *count))
        .collect();
    assert_eq!(observed, expected_counts);
    // The inner async helper must have exactly one caller — the factory. Any
    // handler awaiting it directly would put the whole future back into that
    // handler's coroutine frame, which is what overflowed the stack in the
    // admin-api coverage shard at opt-level 0.
    assert_eq!(
        joined
            .matches("Box::pin(self.complete_live_config_mutation_after_commit(")
            .count(),
        1,
        "only the inline(never) factory may construct the completion future"
    );
    assert!(
        !joined.contains("drop(_write_permit)"),
        "write-topology permits must be released by the two-phase helper, not dropped before capture"
    );

    let admin_source = include_str!("../../../src/admin/mod.rs");
    let prepare = admin_source
        .split("pub async fn prepare_live_apply_after_commit")
        .nth(1)
        .and_then(|tail| tail.split("pub async fn await_prepared_live_apply").next())
        .expect("prepare_live_apply_after_commit remains inspectable");
    assert!(
        prepare.contains("latest_change_sequence"),
        "covering watermark must be read in prepare, while pins are still held"
    );

    let await_phase = admin_source
        .split("pub async fn await_prepared_live_apply")
        .nth(1)
        .and_then(|tail| {
            tail.split("pub async fn complete_live_config_mutation_after_commit")
                .next()
        })
        .expect("await/finish phase remains inspectable");
    assert!(
        !await_phase.contains("latest_change_sequence"),
        "await/finish must not re-query latest_change_sequence after pin release"
    );

    let complete = admin_source
        .split("pub async fn complete_live_config_mutation_after_commit")
        .nth(1)
        .and_then(|tail| tail.split("pub async fn admit_write").next())
        .expect("complete_live_config_mutation_after_commit remains inspectable");
    let success_path = complete
        .split("let topology_epoch = pins.topology_epoch();")
        .nth(1)
        .expect("successful mutations capture under their topology pin");
    let capture = success_path
        .find(".prepare_live_apply_after_commit(")
        .expect("sequence captured while pins remain held");
    let drop_pins = success_path
        .find("drop(pins)")
        .expect("pins dropped after capture");
    let finish = success_path
        .find("finish_prepared_live_apply")
        .expect("wait runs after pin release");
    assert!(capture < drop_pins);
    assert!(
        drop_pins < finish,
        "topology/namespace pins must drop before the coordinator wait"
    );

    let batch = admin_source
        .split("async fn handle_batch_create")
        .nth(1)
        .and_then(|tail| tail.split("// ---- Backup & Restore ----").next())
        .expect("batch create remains inspectable");
    assert!(
        batch.contains("(namespace_config_admission_guard, _write_permit)"),
        "batch must capture the covering sequence before releasing the namespace guard"
    );

    let restore = admin_source
        .split("async fn handle_restore")
        .nth(1)
        .and_then(|tail| tail.split("fn parse_audit_filter").next())
        .expect("restore remains inspectable");
    assert!(
        restore.contains("(namespace_config_admission_guard, _write_permit)"),
        "restore must capture the covering sequence before releasing the namespace guard"
    );
    let conditional_restore = restore
        .split("let response = conditional_snapshots::restore(")
        .nth(1)
        .and_then(|tail| {
            tail.split("// Snapshot the namespace before deletion")
                .next()
        })
        .expect("conditional restore completion remains inspectable");
    assert_eq!(conditional_restore.matches(call).count(), 1);
    let success = conditional_restore
        .find("if response.status().is_success() {")
        .expect("failed preconditions must skip live apply");
    let completion = conditional_restore.find(call).unwrap();
    let failed_response = conditional_restore.rfind("return Ok(response);").unwrap();
    assert!(success < completion && completion < failed_response);

    // Conditional reads expose credentials and restore replaces the entire
    // namespace. All three routes retain the Admin gate before dispatch.
    for (route, dispatch) in [
        (
            "(Method::GET, [\"consumers\", id, \"verification\"]) => {",
            "conditional_snapshots::consumer_verification(",
        ),
        ("(Method::GET, [\"backup\"]) => {", "handle_backup("),
        ("(Method::POST, [\"restore\"]) => {", "handle_restore("),
    ] {
        let arm = admin_source
            .split(route)
            .nth(1)
            .and_then(|tail| tail.split("\n        (Method::").next())
            .unwrap_or_else(|| panic!("route remains inspectable: {route}"));
        let role = arm
            .find("require_admin_role(&auth, AdminRole::Admin)")
            .unwrap_or_else(|| panic!("{route} must require Admin"));
        assert!(role < arm.find(dispatch).expect("route dispatch"));
    }
}

/// The aggregate admin route future must stay off the request worker stack.
/// Instrumented, unoptimized coverage builds make the dispatcher large enough
/// to overflow the same two-MiB default used by production Tokio workers.
#[test]
fn admin_route_dispatch_future_stays_behind_heap_factory() {
    let admin_source = include_str!("../../../src/admin/mod.rs");
    assert!(
        admin_source.contains("#[inline(never)]\nfn boxed_handle_admin_request_inner("),
        "the dispatcher factory must remain non-inlined"
    );
    assert_eq!(
        admin_source
            .matches("Box::pin(handle_admin_request_inner(req, state, client_ip))")
            .count(),
        1,
        "only the non-inlined factory may construct the aggregate dispatcher future"
    );
    assert!(
        admin_source.contains(
            "Arc::clone(&slot),\n        boxed_handle_admin_request_inner(req, state, client_ip),"
        ),
        "the audit scope must retain only the boxed dispatcher pointer"
    );
}

// These tests reset/mutate the process-global read-only rejection observability
// counter; serialize them for parallel `cargo test` runs.
#[tokio::test]
#[serial_test::serial(admin_read_only_rejection_observability_lock)]
async fn test_admit_write_increments_read_only_rejection_counter() {
    ferrum_edge::admin::reset_read_only_rejection_observability_for_test();
    let config = TestConfig::default();
    let state = create_test_admin_state(&config, true);
    let registry = ferrum_edge::plugins::prometheus_metrics::global_registry();

    let Err(err) = state.admit_write().await else {
        panic!("admit_write must fail closed in read-only mode");
    };
    assert_eq!(err.status(), hyper::StatusCode::FORBIDDEN);
    assert_eq!(registry.admin_read_only_rejected_mutations_total(), 1);
}

#[tokio::test]
#[serial_test::serial(admin_read_only_rejection_observability_lock)]
async fn test_check_write_allowed_does_not_increment_read_only_rejection_counter() {
    ferrum_edge::admin::reset_read_only_rejection_observability_for_test();
    let config = TestConfig::default();
    let state = create_test_admin_state(&config, true);
    let registry = ferrum_edge::plugins::prometheus_metrics::global_registry();

    assert!(state.check_write_allowed().is_some());
    assert_eq!(registry.admin_read_only_rejected_mutations_total(), 0);
}

#[tokio::test]
#[serial_test::serial(admin_read_only_rejection_observability_lock)]
async fn test_admit_non_config_db_write_increments_read_only_rejection_counter() {
    ferrum_edge::admin::reset_read_only_rejection_observability_for_test();
    let config = TestConfig::default();
    let state = create_test_admin_state(&config, true);
    let registry = ferrum_edge::plugins::prometheus_metrics::global_registry();

    let Err(err) = state.admit_non_config_db_write().await else {
        panic!("admit_non_config_db_write must fail closed in read-only mode");
    };
    assert_eq!(err.status(), hyper::StatusCode::FORBIDDEN);
    assert_eq!(registry.admin_read_only_rejected_mutations_total(), 1);
}

#[tokio::test]
async fn test_read_only_rejection_log_context_uses_request_slot() {
    use ferrum_edge::admin::audit;
    use std::sync::Arc;

    let slot = audit::new_request_slot("POST", "/proxies", "staging");
    let observed = audit::scope_request(Arc::clone(&slot), async {
        audit::read_only_rejection_log_context()
    })
    .await;
    assert_eq!(
        observed,
        Some((
            "POST".to_string(),
            "/proxies".to_string(),
            "staging".to_string()
        ))
    );
}

#[test]
#[serial_test::serial(admin_read_only_rejection_observability_lock)]
fn test_read_only_rejection_metric_renders_on_prometheus_scrape() {
    ferrum_edge::admin::reset_read_only_rejection_observability_for_test();
    let registry = ferrum_edge::plugins::prometheus_metrics::MetricsRegistry::new();
    registry.configure(60, 3600, 0, 10_000, "test-ns");
    registry.record_admin_read_only_rejection();
    let output = registry.render_uncached();
    assert!(
        output.contains("ferrum_admin_read_only_rejected_mutations_total"),
        "read-only rejection counter must be in /metrics exposition"
    );
    assert!(
        output.contains("ferrum_admin_read_only_rejected_mutations_total{namespace=\"test-ns\"} 1"),
        "counter must include namespace label and incremented value"
    );
}

#[test]
fn mesh_config_revision_reset_bypasses_read_only_via_admit_audited_operation() {
    let admin_source = include_str!("../../../src/admin/mod.rs");
    let reset_handler = admin_source
        .split("async fn handle_mesh_config_revision_reset")
        .nth(1)
        .and_then(|tail| {
            tail.split("fn mesh_config_revision_reset_audit_diff")
                .next()
        })
        .expect("mesh config-revision reset handler remains inspectable");
    assert!(
        reset_handler.contains("admit_audited_operation().await"),
        "mesh reset must take the audited-operation admission path"
    );
    assert!(
        !reset_handler.contains("admit_read_only_gate")
            && !reset_handler.contains("admit_write().await"),
        "mesh reset must not be blocked by read-only or config-db write topology gates"
    );
}
