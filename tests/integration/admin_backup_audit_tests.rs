//! Integration coverage for GET /backup security audit (#2422).

use crate::scaffolding::port_registry::TestSocket;

use arc_swap::ArcSwap;
use ferrum_edge::admin::audit::{self, list_local_fallback_events};
use ferrum_edge::admin::{
    AdminState,
    jwt_auth::{JwtConfig, JwtManager},
    serve_admin_on_listener,
};
use ferrum_edge::config::db_loader::{DatabaseStore, DbPoolConfig};
use ferrum_edge::config::types::{
    AuthMode, BackendScheme, Consumer, DispatchKind, GatewayConfig, Proxy,
};
use ferrum_edge::time_compat::UtcTimestamp;
use jsonwebtoken::{EncodingKey, Header, encode};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tracing_subscriber::fmt::MakeWriter;

const JWT_SECRET: &str = "test-secret-key-for-backup-audit-32chars!!";
const JWT_ISSUER: &str = "test-ferrum-edge";
const JWT_CANARY: &str = "backup-jwt-canary-secret-value-32chars";
const COOKIE_CANARY: &str = "session=backup-cookie-canary-never-in-logs";
const RESOURCES_CANARY: &str = "canary-secret-token-never-in-audit-or-logs";
const PAYLOAD_FRAGMENT_CANARY: &str = "secret-user";

/// In-memory tracing sink mirroring the admin SharedAdminLogWriter pattern so
/// backup-path diagnostics can be asserted without production test helpers.
#[derive(Clone, Default)]
struct SharedBackupAuditLogWriter(Arc<Mutex<Vec<u8>>>);

impl SharedBackupAuditLogWriter {
    fn contents(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap_or_default()
    }
}

impl Write for SharedBackupAuditLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for SharedBackupAuditLogWriter {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn capture_backup_audit_logs() -> (
    SharedBackupAuditLogWriter,
    tracing::subscriber::DefaultGuard,
) {
    let writer = SharedBackupAuditLogWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_target(false)
        .without_time()
        .with_writer(writer.clone())
        .finish();
    crate::diagnostic_test_interest::ensure_interest_floor();
    (writer, tracing::subscriber::set_default(subscriber))
}

fn assert_logs_omit_hostile_canaries(logs: &str, extra: &[&str]) {
    let mut canaries = vec![
        JWT_CANARY,
        COOKIE_CANARY,
        RESOURCES_CANARY,
        PAYLOAD_FRAGMENT_CANARY,
        "Bearer ",
        "Cookie:",
        "eyJhbGciOi",
    ];
    canaries.extend_from_slice(extra);
    for canary in canaries {
        assert!(
            !logs.contains(canary),
            "backup audit path leaked canary {canary:?} into tracing output:\n{logs}"
        );
    }
}

fn jwt_manager() -> JwtManager {
    JwtManager::new(JwtConfig {
        secret: JWT_SECRET.to_string(),
        issuer: JWT_ISSUER.to_string(),
        audience: None,
        max_ttl_seconds: 3600,
        algorithm: jsonwebtoken::Algorithm::HS256,
    })
}

fn token(subject: &str, role: Option<&str>) -> String {
    let now = UtcTimestamp::now();
    let mut claims = json!({
        "iss": JWT_ISSUER,
        "sub": subject,
        "iat": now.unix_timestamp(),
        "nbf": now.unix_timestamp(),
        "exp": (now.checked_add(::time::SignedDuration::seconds(3600)).unwrap()).unix_timestamp(),
        "jti": uuid::Uuid::new_v4().to_string(),
    });
    if let Some(role) = role {
        claims["role"] = json!(role);
    }
    encode(
        &Header::new(jsonwebtoken::Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(JWT_SECRET.as_bytes()).unwrap(),
    )
    .unwrap()
}

/// Mint an admin token carrying an `ns` claim so the namespace-claim gate can
/// be exercised without touching process-global environment state.
fn token_with_ns(subject: &str, ns: &str) -> String {
    let now = UtcTimestamp::now();
    let claims = json!({
        "iss": JWT_ISSUER,
        "sub": subject,
        "role": "admin",
        "ns": ns,
        "iat": now.unix_timestamp(),
        "nbf": now.unix_timestamp(),
        "exp": (now.checked_add(::time::SignedDuration::seconds(3600)).unwrap()).unix_timestamp(),
        "jti": uuid::Uuid::new_v4().to_string(),
    });
    encode(
        &Header::new(jsonwebtoken::Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(JWT_SECRET.as_bytes()).unwrap(),
    )
    .unwrap()
}

fn test_pool_config() -> DbPoolConfig {
    DbPoolConfig {
        max_connections: 2,
        min_connections: 0,
        acquire_timeout_seconds: 5,
        idle_timeout_seconds: 60,
        max_lifetime_seconds: 300,
        connect_timeout_seconds: 5,
        statement_timeout_seconds: 0,
    }
}

async fn make_store(dir: &TempDir) -> DatabaseStore {
    let db_path = dir
        .path()
        .join(format!("backup-audit-{}.db", uuid::Uuid::new_v4()));
    let url = format!("sqlite:{}?mode=rwc", db_path.to_string_lossy());
    DatabaseStore::connect_with_pool_config("sqlite", &url, test_pool_config())
        .await
        .expect("connect sqlite store")
}

fn base_admin_state() -> AdminState {
    AdminState {
        db: None,
        jwt_manager: jwt_manager(),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "database".to_string(),
        read_only: false,
        // Mutation audit remains off by default; backup security auditing is
        // unconditional and must still admit records in this configuration.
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
        admin_allowed_cidrs: Arc::new(ferrum_edge::proxy::client_ip::TrustedProxies::none()),
        cached_db_health: Arc::new(ArcSwap::new(Arc::new(None))),
        db_health_refresh: Arc::new(tokio::sync::Mutex::new(())),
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

fn admin_state(db: DatabaseStore) -> AdminState {
    let mut state = base_admin_state();
    state.db = Some(Arc::new(db));
    state
}

fn create_test_proxy(id: &str, listen_path: &str) -> Proxy {
    Proxy {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: Some(format!("Test Proxy {id}")),
        hosts: vec![],
        listen_path: Some(listen_path.to_string()),
        backend_scheme: Some(BackendScheme::Http),
        dispatch_kind: DispatchKind::from(BackendScheme::Http),
        backend_host: "127.0.0.1".to_string(),
        backend_port: 8080,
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

fn sample_cached_config() -> GatewayConfig {
    let mut credentials = HashMap::new();
    credentials.insert("jwt".to_string(), json!([{ "secret": JWT_CANARY }]));
    GatewayConfig {
        version: "1".to_string(),
        proxies: vec![create_test_proxy("p1", "/cached")],
        consumers: vec![Consumer {
            labels: Default::default(),
            id: "c1".to_string(),
            namespace: ferrum_edge::config::types::default_namespace(),
            username: "secret-user".to_string(),
            custom_id: None,
            credentials,
            acl_groups: Vec::new(),
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        }],
        plugin_configs: vec![],
        upstreams: vec![],
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        ..Default::default()
    }
}

fn cached_only_state(config: GatewayConfig) -> AdminState {
    let mut state = base_admin_state();
    state.mode = "file".to_string();
    state.read_only = true;
    state.cached_config = Some(Arc::new(ArcSwap::new(Arc::new(config))));
    state
}

async fn start_admin(state: AdminState) -> (String, tokio::sync::watch::Sender<bool>) {
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let listener = tokio::net::TcpListener::bind_test(addr).await.unwrap();
    let actual = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_admin_on_listener(
            listener,
            state,
            shutdown_rx,
            None,
            ferrum_edge::admin::AdminConnLimiter::unlimited(),
        )
        .await;
    });
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(actual).await.is_ok() {
            return (format!("http://{}", actual), shutdown_tx);
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("admin listener at {} never became ready", actual);
}

async fn get_backup(
    base: &str,
    path: &str,
    bearer: &str,
    request_id: Option<&str>,
) -> (u16, Value, Option<String>) {
    get_backup_with_cookie(base, path, bearer, request_id, None).await
}

async fn get_backup_with_cookie(
    base: &str,
    path: &str,
    bearer: &str,
    request_id: Option<&str>,
    cookie: Option<&str>,
) -> (u16, Value, Option<String>) {
    get_backup_with_headers(base, path, bearer, request_id, cookie, None).await
}

async fn get_backup_with_headers(
    base: &str,
    path: &str,
    bearer: &str,
    request_id: Option<&str>,
    cookie: Option<&str>,
    namespace: Option<&str>,
) -> (u16, Value, Option<String>) {
    let mut req = reqwest::Client::new()
        .get(format!("{base}{path}"))
        .bearer_auth(bearer);
    if let Some(request_id) = request_id {
        req = req.header("X-Request-Id", request_id);
    }
    if let Some(cookie) = cookie {
        req = req.header("Cookie", cookie);
    }
    if let Some(namespace) = namespace {
        req = req.header("X-Ferrum-Namespace", namespace);
    }
    let response = req.send().await.expect("GET backup");
    let status = response.status().as_u16();
    let data_source = response
        .headers()
        .get("x-data-source")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body = response.json::<Value>().await.unwrap_or_else(|_| json!({}));
    (status, body, data_source)
}

async fn get_audit(base: &str, bearer: &str) -> (u16, Value) {
    let response = reqwest::Client::new()
        .get(format!("{base}/audit?action=backup&limit=20"))
        .bearer_auth(bearer)
        .send()
        .await
        .expect("GET audit");
    let status = response.status().as_u16();
    let body = response.json::<Value>().await.unwrap_or_else(|_| json!({}));
    (status, body)
}

fn assert_no_secret_canaries(value: &Value) {
    let rendered = serde_json::to_string(value).expect("serialize");
    assert!(
        !rendered.contains(JWT_CANARY),
        "jwt secret leaked into audit surface: {rendered}"
    );
    assert!(!rendered.contains("Bearer "));
    assert!(!rendered.contains("Cookie:"));
    assert!(!rendered.contains("eyJhbGciOi"));
}

#[tokio::test]
async fn restore_consumer_admission_rejects_conflicts_without_replacing_resources() {
    let tmp = TempDir::new().unwrap();
    let db = make_store(&tmp).await;
    db.create_proxy(&create_test_proxy("retained", "/retained"))
        .await
        .unwrap();
    let (base, _shutdown) = start_admin(admin_state(db)).await;
    let admin = token("restore-admin", Some("admin"));
    let response = reqwest::Client::new()
        .post(format!("{base}/restore?confirm=true"))
        .bearer_auth(&admin)
        .json(&json!({
            "version": "1", "proxies": [], "upstreams": [], "plugin_configs": [],
            "consumers": [
                {"id": "a", "username": "shared"},
                {"id": "b", "username": "shared"}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    let body: Value = response.json().await.unwrap();
    assert!(body.to_string().contains("consumer username"));
    let (status, backup, _) = get_backup(&base, "/backup", &admin, None).await;
    assert_eq!(status, 200);
    assert_eq!(backup["proxies"][0]["id"], "retained");
    assert_eq!(backup["consumers"], json!([]));
}

/// Issue #7688: the Admin API stores a consumer whose `keyauth` array repeats
/// one of its own keys. That namespace's unmodified `GET /backup` must still
/// pass `POST /restore` and `POST /batch`; a repeat inside one consumer is not
/// a cross-consumer collision. Another consumer reusing the key stays refused.
#[tokio::test]
async fn keyauth_key_repeated_within_one_consumer_round_trips_backup_and_restore() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let admin = token("keyauth-repeat-admin", Some("admin"));
    let client = reqwest::Client::new();
    let repeated_key = "keyauth-repeat-0001-aaaaaaaaaaaa";

    let created = client
        .post(format!("{base}/consumers"))
        .bearer_auth(&admin)
        .json(&json!({
            "id": "repeat-owner",
            "username": "repeat-owner",
            "credentials": {"keyauth": [{"key": repeated_key}, {"key": repeated_key}]}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), 201, "{}", created.text().await.unwrap());

    let (status, backup, _) = get_backup(&base, "/backup", &admin, None).await;
    assert_eq!(status, 200, "{backup}");
    assert_eq!(
        backup["consumers"][0]["credentials"]["keyauth"]
            .as_array()
            .map(Vec::len),
        Some(2),
        "the export keeps both stored entries: {backup}"
    );

    let restored = client
        .post(format!("{base}/restore?confirm=true"))
        .bearer_auth(&admin)
        .json(&backup)
        .send()
        .await
        .unwrap();
    let restored_status = restored.status();
    let restored_body = restored.text().await.unwrap();
    assert_eq!(
        restored_status, 200,
        "an unmodified backup must restore: {restored_body}"
    );
    assert!(!restored_body.contains(repeated_key), "{restored_body}");

    let batch = client
        .post(format!("{base}/batch"))
        .bearer_auth(&admin)
        .json(&json!({"consumers": [{
            "id": "batch-repeat",
            "username": "batch-repeat",
            "credentials": {"keyauth": [
                {"key": "keyauth-repeat-0002-bbbbbbbbbbbb"},
                {"key": "keyauth-repeat-0002-bbbbbbbbbbbb"}
            ]}
        }]}))
        .send()
        .await
        .unwrap();
    let batch_status = batch.status();
    assert!(
        batch_status.is_success(),
        "batch: {batch_status} {}",
        batch.text().await.unwrap()
    );

    // Control: a different consumer claiming the same key is still refused.
    let mut conflicting = backup.clone();
    conflicting["consumers"]
        .as_array_mut()
        .expect("consumers array")
        .push(json!({
            "id": "key-thief",
            "username": "key-thief",
            "credentials": {"keyauth": [{"key": repeated_key}]}
        }));
    let refused = client
        .post(format!("{base}/restore?confirm=true"))
        .bearer_auth(&admin)
        .json(&conflicting)
        .send()
        .await
        .unwrap();
    let refused_status = refused.status();
    let refused_body = refused.text().await.unwrap();
    assert_eq!(refused_status, 400, "{refused_body}");
    assert!(
        refused_body.contains("Duplicate keyauth API key"),
        "{refused_body}"
    );
    assert!(!refused_body.contains(repeated_key), "{refused_body}");
}

#[tokio::test]
async fn backup_success_writes_audit_with_counts_bytes_and_request_id() {
    let tmp = TempDir::new().unwrap();
    let state = admin_state(make_store(&tmp).await);
    let (base, _shutdown) = start_admin(state).await;
    let admin = token("backup-admin", Some("admin"));

    let (status, body, source) =
        get_backup(&base, "/backup", &admin, Some("req-backup-success-1")).await;
    assert_eq!(status, 200, "backup body: {body:?}");
    assert_eq!(source.as_deref(), Some("database"));

    let (audit_status, audit_body) = get_audit(&base, &admin).await;
    assert_eq!(audit_status, 200, "audit body: {audit_body:?}");
    assert_eq!(audit_body["total"], 1);
    let event = &audit_body["items"][0];
    assert_eq!(event["actor"], "backup-admin");
    assert_eq!(event["action"], "backup");
    assert_eq!(event["outcome"], "success");
    assert_eq!(event["request_id"], "req-backup-success-1");
    assert_eq!(event["source_address"], "127.0.0.1");
    assert_eq!(event["diff"]["data_source"], "database");
    assert_eq!(event["diff"]["resources"], "all");
    assert!(event["diff"]["bytes"].as_u64().unwrap_or(0) > 0);
    assert_eq!(event["diff"]["counts"]["proxies"], 0);
    assert_no_secret_canaries(&audit_body);
}

#[tokio::test]
async fn backup_validation_failure_is_audited_without_export_body() {
    let tmp = TempDir::new().unwrap();
    let state = admin_state(make_store(&tmp).await);
    let (base, _shutdown) = start_admin(state).await;
    let admin = token("backup-admin", Some("admin"));

    let (status, body, _) = get_backup(&base, "/backup?resources=api_specs", &admin, None).await;
    assert_eq!(status, 400, "validation body: {body:?}");
    assert!(body.get("proxies").is_none());

    let (audit_status, audit_body) = get_audit(&base, &admin).await;
    assert_eq!(audit_status, 200);
    assert_eq!(audit_body["total"], 1);
    let event = &audit_body["items"][0];
    assert_eq!(event["outcome"], "validation_failed");
    assert_eq!(event["diff"]["failure_category"], "validation_failed");
    assert_eq!(event["diff"]["resources"], json!(["api_specs"]));
    assert_no_secret_canaries(&audit_body);
}

#[tokio::test]
async fn backup_role_denial_is_audited() {
    let tmp = TempDir::new().unwrap();
    let state = admin_state(make_store(&tmp).await);
    let (base, _shutdown) = start_admin(state).await;
    let operator = token("ops-user", Some("operator"));
    let admin = token("backup-admin", Some("admin"));

    let (status, body, _) = get_backup(&base, "/backup", &operator, Some("deny-1")).await;
    assert_eq!(status, 403, "denied body: {body:?}");

    let (audit_status, audit_body) = get_audit(&base, &admin).await;
    assert_eq!(audit_status, 200);
    assert_eq!(audit_body["total"], 1);
    let event = &audit_body["items"][0];
    assert_eq!(event["actor"], "ops-user");
    assert_eq!(event["outcome"], "denied");
    assert_eq!(event["diff"]["failure_category"], "forbidden");
    assert_eq!(event["request_id"], "deny-1");
    assert_no_secret_canaries(&audit_body);
}

#[tokio::test]
async fn backup_unknown_resources_token_is_rejected_without_persisting_canary() {
    let tmp = TempDir::new().unwrap();
    let state = admin_state(make_store(&tmp).await);
    let (base, _shutdown) = start_admin(state).await;
    let admin = token("backup-admin", Some("admin"));
    let canary = "canary-secret-token-never-in-audit-or-logs";

    let (status, body, _) = get_backup(
        &base,
        &format!("/backup?resources=proxies,{canary}"),
        &admin,
        None,
    )
    .await;
    assert_eq!(status, 400, "unknown resources body: {body:?}");
    assert_eq!(body["error"], "Unsupported backup resource filter");
    assert!(!body.to_string().contains(canary));

    let (audit_status, audit_body) = get_audit(&base, &admin).await;
    assert_eq!(audit_status, 200);
    assert_eq!(audit_body["total"], 1);
    let event = &audit_body["items"][0];
    assert_eq!(event["outcome"], "validation_failed");
    assert_eq!(event["diff"]["failure_category"], "validation_failed");
    assert_eq!(event["diff"]["resources"], "invalid");
    let rendered = serde_json::to_string(&audit_body).unwrap();
    assert!(!rendered.contains(canary));
    assert_no_secret_canaries(&audit_body);
}

#[tokio::test]
async fn backup_key_only_resources_is_rejected_without_widening() {
    let tmp = TempDir::new().unwrap();
    let state = admin_state(make_store(&tmp).await);
    let (base, _shutdown) = start_admin(state).await;
    let admin = token("backup-admin", Some("admin"));

    let (status, body, _) = get_backup(&base, "/backup?resources", &admin, None).await;
    assert_eq!(status, 400, "key-only resources body: {body:?}");
    assert_eq!(body["error"], "Unsupported backup resource filter");
    assert!(body.get("proxies").is_none(), "must not emit a full export");

    let (audit_status, audit_body) = get_audit(&base, &admin).await;
    assert_eq!(audit_status, 200);
    assert_eq!(audit_body["total"], 1);
    let event = &audit_body["items"][0];
    assert_eq!(event["outcome"], "validation_failed");
    assert_eq!(event["diff"]["failure_category"], "validation_failed");
    assert_eq!(event["diff"]["resources"], "invalid");
    assert_no_secret_canaries(&audit_body);
}

#[tokio::test]
async fn backup_duplicate_resources_is_rejected_without_persisting_tokens() {
    let tmp = TempDir::new().unwrap();
    let state = admin_state(make_store(&tmp).await);
    let (base, _shutdown) = start_admin(state).await;
    let admin = token("backup-admin", Some("admin"));
    let canary = "canary-secret-token-never-in-audit-or-logs";

    let (status, body, _) = get_backup(
        &base,
        &format!("/backup?resources=proxies&resources={canary}"),
        &admin,
        None,
    )
    .await;
    assert_eq!(status, 400, "duplicate resources body: {body:?}");
    assert_eq!(body["error"], "Unsupported backup resource filter");
    assert!(!body.to_string().contains(canary));
    assert!(body.get("proxies").is_none());

    let (audit_status, audit_body) = get_audit(&base, &admin).await;
    assert_eq!(audit_status, 200);
    assert_eq!(audit_body["total"], 1);
    let event = &audit_body["items"][0];
    assert_eq!(event["outcome"], "validation_failed");
    assert_eq!(event["diff"]["resources"], "invalid");
    let rendered = serde_json::to_string(&audit_body).unwrap();
    assert!(!rendered.contains(canary));
    assert_no_secret_canaries(&audit_body);
}

#[tokio::test]
async fn backup_allowlisted_resources_filter_still_exports() {
    let tmp = TempDir::new().unwrap();
    let state = admin_state(make_store(&tmp).await);
    let (base, _shutdown) = start_admin(state).await;
    let admin = token("backup-admin", Some("admin"));

    let (status, body, _) =
        get_backup(&base, "/backup?resources=proxies,consumers", &admin, None).await;
    assert_eq!(status, 200, "allow-listed filter body: {body:?}");
    assert!(body.get("proxies").is_some());
    assert!(body.get("consumers").is_some());
    assert!(body.get("upstreams").is_none() || body["upstreams"].as_array().unwrap().is_empty());

    let (audit_status, audit_body) = get_audit(&base, &admin).await;
    assert_eq!(audit_status, 200);
    assert_eq!(audit_body["total"], 1);
    let event = &audit_body["items"][0];
    assert_eq!(event["outcome"], "success");
    assert_eq!(event["diff"]["resources"], json!(["consumers", "proxies"]));
    assert_no_secret_canaries(&audit_body);
}

#[tokio::test(flavor = "current_thread")]
async fn backup_invalid_namespace_is_audited_in_default_namespace_without_echoing() {
    let (logs, _guard) = capture_backup_audit_logs();
    let tmp = TempDir::new().unwrap();
    let state = admin_state(make_store(&tmp).await);
    let (base, _shutdown) = start_admin(state).await;
    let admin = token("backup-admin", Some("admin"));
    let hostile_ns = "hostile-ns/../canary-secret-namespace-never-persist!!";

    let (status, body, _) = get_backup_with_headers(
        &base,
        "/backup",
        &admin,
        Some("ns-invalid-1"),
        Some(COOKIE_CANARY),
        Some(hostile_ns),
    )
    .await;
    assert_eq!(status, 400, "invalid namespace body: {body:?}");
    assert!(body.get("proxies").is_none());
    // Preserve the existing HTTP rejection shape (may mention validation detail).
    assert!(
        body["error"]
            .as_str()
            .unwrap_or("")
            .contains("Invalid X-Ferrum-Namespace"),
        "unexpected rejection body: {body:?}"
    );

    let (audit_status, audit_body) = get_audit(&base, &admin).await;
    assert_eq!(audit_status, 200);
    assert_eq!(audit_body["total"], 1);
    let event = &audit_body["items"][0];
    assert_eq!(
        event["namespace"],
        ferrum_edge::config::types::DEFAULT_NAMESPACE
    );
    assert_eq!(
        event["resource_id"],
        ferrum_edge::config::types::DEFAULT_NAMESPACE
    );
    assert_eq!(event["outcome"], "validation_failed");
    assert_eq!(event["diff"]["failure_category"], "validation_failed");
    assert_eq!(event["diff"]["namespace_status"], "invalid");
    assert_eq!(event["diff"]["resources"], "all");
    assert_eq!(event["request_id"], "ns-invalid-1");
    let rendered = serde_json::to_string(&audit_body).unwrap();
    assert!(
        !rendered.contains(hostile_ns),
        "raw invalid namespace leaked into audit: {rendered}"
    );
    assert_no_secret_canaries(&audit_body);

    let captured = logs.contents();
    assert_logs_omit_hostile_canaries(&captured, &[hostile_ns, &admin]);
}

#[tokio::test(flavor = "current_thread")]
async fn backup_non_ascii_namespace_is_rejected_and_audited_without_echoing() {
    let (logs, _guard) = capture_backup_audit_logs();
    let tmp = TempDir::new().unwrap();
    let state = admin_state(make_store(&tmp).await);
    let (base, _shutdown) = start_admin(state).await;
    let admin = token("backup-admin", Some("admin"));
    let client = reqwest::Client::new();

    // Cover valid UTF-8 that is not ASCII as well as invalid UTF-8. Both are
    // legal HTTP field bytes, but neither is a valid namespace identifier.
    for raw in [b"tenant-\xc3\xa9".as_slice(), b"tenant-\xff".as_slice()] {
        let response = client
            .get(format!("{base}/backup"))
            .bearer_auth(&admin)
            .header(
                "X-Ferrum-Namespace",
                reqwest::header::HeaderValue::from_bytes(raw).unwrap(),
            )
            .send()
            .await
            .expect("send non-ASCII namespace over HTTP");
        assert_eq!(response.status().as_u16(), 400);
        let body: Value = response.json().await.unwrap();
        assert_eq!(
            body["error"],
            "Invalid X-Ferrum-Namespace: header must contain only visible ASCII characters"
        );
        assert!(body.get("proxies").is_none());
    }

    let (audit_status, audit_body) = get_audit(&base, &admin).await;
    assert_eq!(audit_status, 200);
    assert_eq!(audit_body["total"], 2);
    for event in audit_body["items"].as_array().unwrap() {
        assert_eq!(event["namespace"], "ferrum");
        assert_eq!(event["resource_id"], "ferrum");
        assert_eq!(event["outcome"], "validation_failed");
        assert_eq!(event["diff"]["namespace_status"], "invalid");
    }
    assert!(!audit_body.to_string().contains("tenant-"));
    assert_no_secret_canaries(&audit_body);
    assert_logs_omit_hostile_canaries(&logs.contents(), &["tenant-", &admin]);
}

#[tokio::test]
async fn non_ascii_namespace_cannot_write_the_default_namespace() {
    let tmp = TempDir::new().unwrap();
    let db = make_store(&tmp).await;
    db.create_proxy(&create_test_proxy("default-control", "/default-control"))
        .await
        .unwrap();
    let (base, _shutdown) = start_admin(admin_state(db)).await;
    let admin = token("namespace-admin", Some("admin"));
    let client = reqwest::Client::new();
    let candidate = create_test_proxy("tenant-control", "/tenant-control");
    let response = client
        .post(format!("{base}/proxies"))
        .bearer_auth(&admin)
        .header(
            "X-Ferrum-Namespace",
            reqwest::header::HeaderValue::from_bytes(b"tenant-\xc3\xa9").unwrap(),
        )
        .json(&candidate)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 400);

    // The same candidate is valid with an explicit ASCII tenant selector.
    let response = client
        .post(format!("{base}/proxies"))
        .bearer_auth(&admin)
        .header("X-Ferrum-Namespace", "tenant-a")
        .json(&candidate)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 201);

    for (namespace, expected_id) in [
        (None, "default-control"),
        (Some("tenant-a"), "tenant-control"),
    ] {
        let mut request = client.get(format!("{base}/proxies")).bearer_auth(&admin);
        if let Some(namespace) = namespace {
            request = request.header("X-Ferrum-Namespace", namespace);
        }
        let response = request.send().await.unwrap();
        assert_eq!(response.status().as_u16(), 200);
        let body: Value = response.json().await.unwrap();
        let proxies = body["data"].as_array().unwrap();
        assert_eq!(proxies.len(), 1, "unexpected namespace contents: {body}");
        assert_eq!(proxies[0]["id"], expected_id);
        assert_eq!(proxies[0]["namespace"], namespace.unwrap_or("ferrum"));
    }
}

/// A namespace-claim denial must audit the real `GET /backup` attempt, and must
/// not fabricate a `backup` security record for a method that has no backup
/// route — otherwise any authenticated caller could inflate the audit trail
/// with records describing exports that were never reachable.
#[tokio::test]
#[serial_test::serial(admin_audit_local_fallback_lock)]
async fn namespace_claim_denial_audits_get_backup_only() {
    let fallback = TempDir::new().unwrap();
    let mut state = cached_only_state(sample_cached_config());
    state.admin_require_namespace_claim = true;
    state.admin_audit_fallback_dir = Some(fallback.path().to_path_buf());

    let (base, _shutdown) = start_admin(state).await;
    let scoped = token_with_ns("ns-scoped-admin", "other-ns");
    let spoofed_ns = "unused-name";

    let post = reqwest::Client::new()
        .post(format!("{base}/backup"))
        .bearer_auth(&scoped)
        .header("X-Ferrum-Namespace", spoofed_ns)
        .send()
        .await
        .expect("POST backup");
    assert_eq!(post.status().as_u16(), 403);
    assert!(
        list_local_fallback_events(fallback.path())
            .expect("list fallback")
            .is_empty(),
        "non-GET /backup must not record a backup security event"
    );

    let (status, _body, _) = get_backup_with_headers(
        &base,
        "/backup",
        &scoped,
        Some("ns-denied-1"),
        None,
        Some(spoofed_ns),
    )
    .await;
    assert_eq!(status, 403);

    let events = list_local_fallback_events(fallback.path()).expect("list fallback");
    assert_eq!(events.len(), 1, "GET /backup denial must be audited");
    assert_eq!(events[0].action, "backup");
    assert_eq!(events[0].outcome, audit::outcome::DENIED.as_str());
    assert_eq!(events[0].request_id, "ns-denied-1");
    assert_eq!(events[0].diff["failure_category"], "namespace_denied");
    assert_eq!(
        events[0].namespace,
        ferrum_edge::config::types::DEFAULT_NAMESPACE
    );
    assert_ne!(events[0].namespace, spoofed_ns);
    let rendered = serde_json::to_string(&events[0]).unwrap();
    assert!(
        !rendered.contains(spoofed_ns),
        "denied request namespace leaked into backup audit: {rendered}"
    );
}

#[tokio::test]
#[serial_test::serial(admin_audit_local_fallback_lock)]
async fn cached_backup_without_db_uses_local_fallback_audit_sink() {
    let fallback = TempDir::new().unwrap();
    let mut state = cached_only_state(sample_cached_config());
    // Inject an isolated fallback path through AdminState — never mutate
    // process-global environment (which races parallel tests / panics).
    state.admin_audit_fallback_dir = Some(fallback.path().to_path_buf());

    let (base, _shutdown) = start_admin(state).await;
    let admin = token("backup-admin", Some("admin"));

    let (status, body, source) =
        get_backup(&base, "/backup", &admin, Some("cached-backup-1")).await;
    assert_eq!(status, 200, "cached backup body: {body:?}");
    assert_eq!(source.as_deref(), Some("cached"));
    assert!(
        body.to_string().contains(JWT_CANARY),
        "backup payload itself remains unredacted"
    );

    let events = list_local_fallback_events(fallback.path()).expect("list fallback");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].outcome, audit::outcome::SUCCESS.as_str());
    assert_eq!(events[0].request_id, "cached-backup-1");
    assert_eq!(events[0].diff["data_source"], "cached");
    assert!(events[0].diff["bytes"].as_u64().unwrap() > 0);
    let rendered = serde_json::to_string(&events[0]).unwrap();
    assert!(!rendered.contains(JWT_CANARY));
}

/// Issue #7684: in database mode an unfiltered `GET /backup` takes the
/// namespace config admission lease before reading. When the database is
/// unreachable that acquisition fails, and the export must fall back to the
/// labelled cached config (as every other admin read does) instead of `503`.
/// The cached export omits `api_specs`, and its audit record goes to the local
/// fallback sink.
#[tokio::test]
#[serial_test::serial(admin_audit_local_fallback_lock)]
async fn full_backup_falls_back_to_cached_config_when_the_database_is_unreachable() {
    let tmp = TempDir::new().unwrap();
    let fallback = TempDir::new().unwrap();
    let db = make_store(&tmp).await;
    db.create_proxy(&create_test_proxy("db-proxy", "/db"))
        .await
        .unwrap();
    let pool = db.pool();
    let mut state = admin_state(db);
    state.cached_config = Some(Arc::new(ArcSwap::new(Arc::new(sample_cached_config()))));
    state.admin_audit_fallback_dir = Some(fallback.path().to_path_buf());
    let (base, _shutdown) = start_admin(state).await;
    let admin = token("backup-admin", Some("admin"));

    let (status, body, source) = get_backup(&base, "/backup", &admin, None).await;
    assert_eq!(status, 200, "database backup body: {body:?}");
    assert_eq!(source.as_deref(), Some("database"));
    assert_eq!(body["proxies"][0]["id"], "db-proxy");

    pool.close().await;

    let (status, body, source) =
        get_backup(&base, "/backup", &admin, Some("outage-backup-1")).await;
    assert_eq!(
        status, 200,
        "a full backup during a database outage must use the cached config: {body:?}"
    );
    assert_eq!(source.as_deref(), Some("cached"));
    assert_eq!(body["source"], "cached");
    assert_eq!(body["proxies"][0]["id"], "p1");
    assert!(
        body.get("api_specs").is_none(),
        "the cached export omits api_specs rather than emitting a wipe section: {body:?}"
    );

    let events = list_local_fallback_events(fallback.path()).expect("list fallback");
    let outage = events
        .iter()
        .find(|event| event.request_id == "outage-backup-1")
        .expect("the outage export is audited to the local fallback sink");
    assert_eq!(outage.outcome, audit::outcome::SUCCESS.as_str());
    assert_eq!(outage.diff["data_source"], "cached");

    // A namespace the cache never loaded is not exported as an empty
    // "successful" backup (restoring that would wipe it): it still fails
    // closed.
    let (status, body, source) = get_backup_with_headers(
        &base,
        "/backup",
        &admin,
        Some("outage-backup-2"),
        None,
        Some("tenant-unloaded"),
    )
    .await;
    assert_eq!(
        status, 503,
        "an uncached namespace must not be exported from the cache: {body:?}"
    );
    assert_ne!(source.as_deref(), Some("cached"));
    assert!(body.get("proxies").is_none(), "no backup body: {body:?}");
}

/// Issue #2422: credentials/tokens/cookies/payload fragments must never appear
/// in tracing output for backup success, authenticated denial, validation
/// failure, or audit-sink failure. Uses current_thread so the capturing
/// subscriber sees handler-emitted logs from the in-process admin server.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(admin_audit_local_fallback_lock)]
async fn backup_paths_omit_hostile_canaries_from_tracing_output() {
    let (logs, _guard) = capture_backup_audit_logs();

    // --- success (cached unredacted payload) ---
    let success_fallback = TempDir::new().unwrap();
    let mut success_state = cached_only_state(sample_cached_config());
    success_state.admin_audit_fallback_dir = Some(success_fallback.path().to_path_buf());
    let (success_base, _success_shutdown) = start_admin(success_state).await;
    let admin = token("backup-admin", Some("admin"));
    let admin_jwt = admin.clone();

    let (status, body, source) = get_backup_with_cookie(
        &success_base,
        "/backup",
        &admin,
        Some("req-log-success-1"),
        Some(COOKIE_CANARY),
    )
    .await;
    assert_eq!(status, 200, "success body: {body:?}");
    assert_eq!(source.as_deref(), Some("cached"));
    assert!(
        body.to_string().contains(JWT_CANARY),
        "export body still carries the credential canary"
    );
    assert!(
        body.to_string().contains(PAYLOAD_FRAGMENT_CANARY),
        "export body still carries the payload-fragment canary"
    );

    // --- authenticated denial ---
    let deny_tmp = TempDir::new().unwrap();
    let (deny_base, _deny_shutdown) = start_admin(admin_state(make_store(&deny_tmp).await)).await;
    let operator = token("ops-user", Some("operator"));
    let (deny_status, deny_body, _) = get_backup_with_cookie(
        &deny_base,
        "/backup",
        &operator,
        Some("req-log-deny-1"),
        Some(COOKIE_CANARY),
    )
    .await;
    assert_eq!(deny_status, 403, "denied body: {deny_body:?}");

    // --- validation failure with hostile resources token ---
    let validation_tmp = TempDir::new().unwrap();
    let (validation_base, _validation_shutdown) =
        start_admin(admin_state(make_store(&validation_tmp).await)).await;
    let (validation_status, validation_body, _) = get_backup_with_cookie(
        &validation_base,
        &format!("/backup?resources=proxies,{RESOURCES_CANARY}"),
        &admin,
        Some("req-log-validation-1"),
        Some(COOKIE_CANARY),
    )
    .await;
    assert_eq!(
        validation_status, 400,
        "validation body: {validation_body:?}"
    );
    assert!(!validation_body.to_string().contains(RESOURCES_CANARY));

    // --- audit-sink failure (no DB + symlink fallback) before releasing body ---
    #[cfg(unix)]
    {
        let parent = TempDir::new().unwrap();
        let real = parent.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = parent.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let mut fail_state = cached_only_state(sample_cached_config());
        fail_state.admin_audit_fallback_dir = Some(link);
        let (fail_base, _fail_shutdown) = start_admin(fail_state).await;
        let (fail_status, fail_body, _) = get_backup_with_cookie(
            &fail_base,
            "/backup",
            &admin,
            Some("req-log-admit-fail-1"),
            Some(COOKIE_CANARY),
        )
        .await;
        assert_eq!(fail_status, 503, "admit-fail body: {fail_body:?}");
        assert!(!fail_body.to_string().contains(JWT_CANARY));
        assert!(!fail_body.to_string().contains(PAYLOAD_FRAGMENT_CANARY));
        assert_eq!(
            fail_body["error"],
            "Backup aborted: security audit record could not be admitted"
        );
    }

    let captured = logs.contents();
    assert_logs_omit_hostile_canaries(&captured, &[&admin_jwt, &operator]);
    // Stable sanitized success marker — counts/bytes only, never payload.
    assert!(
        captured.contains("Backup:") && captured.contains("bytes)"),
        "expected sanitized backup success log, got:\n{captured}"
    );
    #[cfg(unix)]
    {
        assert!(
            captured.contains("audit_security_admit_local_fallback")
                || captured
                    .contains("Failed to admit security-sensitive audit event to local fallback"),
            "expected audit-sink failure surface in logs:\n{captured}"
        );
        assert!(
            captured.contains("detail_withheld"),
            "audit-sink failure must withhold detail:\n{captured}"
        );
    }
}

#[tokio::test]
async fn resource_labels_survive_crud_batch_backup_and_restore() {
    let tmp = TempDir::new().unwrap();
    let db = make_store(&tmp).await;
    let (base, _shutdown) = start_admin(admin_state(db)).await;
    let bearer = token("label-admin", Some("admin"));
    let client = reqwest::Client::new();
    let resources = [
        (
            "upstreams",
            json!({"id":"label-u", "targets":[{"host":"backend.example.com","port":443}]}),
        ),
        (
            "consumers",
            json!({"id":"label-c", "username":"label-user"}),
        ),
        (
            "plugins/config",
            json!({"id":"label-pc", "plugin_name":"cors", "scope":"global", "enabled":false, "config":{}}),
        ),
        (
            "proxies",
            json!({"id":"label-p", "listen_path":"/labels", "backend_host":"backend.example.com", "backend_port":443}),
        ),
    ];
    for (path, mut body) in resources {
        body["labels"] = json!({"team":"platform"});
        let created = client
            .post(format!("{base}/{path}"))
            .bearer_auth(&bearer)
            .header("X-Ferrum-Provisioned-By", "ferrum-nexus")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(created.status(), 201, "{}", created.text().await.unwrap());
        let id = body["id"].as_str().unwrap().to_string();
        let get = client
            .get(format!("{base}/{path}/{id}"))
            .bearer_auth(&bearer)
            .send()
            .await
            .unwrap();
        let saved: Value = get.json().await.unwrap();
        assert_eq!(
            saved["labels"],
            json!({"team":"platform","provisioned-by":"ferrum-nexus"})
        );
        body.as_object_mut().unwrap().remove("labels");
        let expected = if path == "plugins/config" {
            "?expected_proxy_ids="
        } else {
            ""
        };
        let updated = client
            .put(format!("{base}/{path}/{id}{expected}"))
            .bearer_auth(&bearer)
            .header("X-Ferrum-Provisioned-By", "ferrum-foundry")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(updated.status(), 200, "{}", updated.text().await.unwrap());
        let saved: Value = client
            .get(format!("{base}/{path}/{id}"))
            .bearer_auth(&bearer)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(saved["labels"]["provisioned-by"], "ferrum-nexus");
    }
    let batch = client
        .post(format!("{base}/batch"))
        .bearer_auth(&bearer)
        .header("X-Ferrum-Provisioned-By", "ferrum-edge-git-forge-ops")
        .json(&json!({"consumers":[{"id":"batch-label-c","username":"batch-label-user"}]}))
        .send()
        .await
        .unwrap();
    assert!(
        batch.status().is_success(),
        "{}",
        batch.text().await.unwrap()
    );
    let (status, backup, _) = get_backup(&base, "/backup", &bearer, None).await;
    assert_eq!(status, 200);
    for key in ["proxies", "upstreams", "plugin_configs"] {
        assert_eq!(backup[key][0]["labels"]["provisioned-by"], "ferrum-nexus");
    }
    let restored = client
        .post(format!("{base}/restore?confirm=true"))
        .bearer_auth(&bearer)
        .header("X-Ferrum-Provisioned-By", "ferrum-foundry")
        .json(&backup)
        .send()
        .await
        .unwrap();
    assert!(
        restored.status().is_success(),
        "{}",
        restored.text().await.unwrap()
    );
    let (_, roundtrip, _) = get_backup(&base, "/backup", &bearer, None).await;
    for key in ["proxies", "consumers", "upstreams", "plugin_configs"] {
        let before = backup[key].as_array().unwrap();
        for after in roundtrip[key].as_array().unwrap() {
            let old = before
                .iter()
                .find(|item| item["id"] == after["id"])
                .unwrap();
            assert_eq!(after["labels"], old["labels"]);
        }
    }
    let cleared = client
        .put(format!("{base}/consumers/label-c"))
        .bearer_auth(&bearer)
        .json(&json!({"username":"label-user","labels":{}}))
        .send()
        .await
        .unwrap();
    assert_eq!(cleared.status(), 200);
    assert!(
        cleared
            .json::<Value>()
            .await
            .unwrap()
            .get("labels")
            .is_none()
    );
    let invalid = client
        .post(format!("{base}/consumers"))
        .bearer_auth(&bearer)
        .json(&json!({"username":"bad-label", "labels":{"bad":42}}))
        .send()
        .await
        .unwrap();
    assert_eq!(invalid.status(), 400);
}

#[tokio::test]
async fn resource_labels_cover_spec_generated_resources_and_preserve_origin_on_replace() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let bearer = token("label-admin", Some("admin"));
    let client = reqwest::Client::new();
    let mut document = json!({
        "openapi":"3.0.3", "info":{"title":"Labels", "version":"1"},
        "paths":{"/items":{"get":{"responses":{"200":{"description":"OK"}}}}},
        "x-ferrum-validate":true,
        "x-ferrum-proxy":{"id":"spec-label-p", "listen_path":"/spec-labels", "backend_host":"backend.example.com","backend_port":443},
        "x-ferrum-upstream":{"id":"spec-label-u","targets":[{"host":"backend.example.com","port":443}]},
        "x-ferrum-plugins":[{"id":"spec-label-cors","plugin_name":"cors","scope":"proxy","config":{"allowed_origins":["https://portal.example.com"]}}]
    });
    let created = client
        .post(format!("{base}/api-specs"))
        .bearer_auth(&bearer)
        .header("X-Ferrum-Provisioned-By", "ferrum-nexus")
        .json(&document)
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), 201, "{}", created.text().await.unwrap());
    let (_, backup, _) = get_backup(&base, "/backup", &bearer, None).await;
    let spec_id = backup["proxies"][0]["api_spec_id"].as_str().unwrap();
    assert!(backup["plugin_configs"].as_array().unwrap().len() >= 2);
    for key in ["proxies", "upstreams", "plugin_configs"] {
        for item in backup[key].as_array().unwrap() {
            assert_eq!(item["labels"]["provisioned-by"], "ferrum-nexus");
        }
    }
    document["info"]["version"] = json!("2");
    document["x-ferrum-proxy"]["backend_path"] = json!("/v2");
    let replaced = client
        .put(format!("{base}/api-specs/{spec_id}"))
        .bearer_auth(&bearer)
        .header("X-Ferrum-Provisioned-By", "ferrum-foundry")
        .json(&document)
        .send()
        .await
        .unwrap();
    assert_eq!(replaced.status(), 200, "{}", replaced.text().await.unwrap());
    let (_, backup, _) = get_backup(&base, "/backup", &bearer, None).await;
    for key in ["proxies", "upstreams", "plugin_configs"] {
        for item in backup[key].as_array().unwrap() {
            assert_eq!(item["labels"]["provisioned-by"], "ferrum-nexus");
        }
    }
    let restored = client
        .post(format!("{base}/restore?confirm=true"))
        .bearer_auth(&bearer)
        .header("X-Ferrum-Provisioned-By", "ferrum-foundry")
        .json(&backup)
        .send()
        .await
        .unwrap();
    assert_eq!(restored.status(), 200, "{}", restored.text().await.unwrap());
    let (_, restored_backup, _) = get_backup(&base, "/backup", &bearer, None).await;
    assert_eq!(restored_backup["api_specs"], backup["api_specs"]);
    for key in ["proxies", "upstreams", "plugin_configs"] {
        for item in restored_backup[key].as_array().unwrap() {
            assert_eq!(item["labels"]["provisioned-by"], "ferrum-nexus");
        }
    }
}

#[tokio::test]
async fn resource_labels_spec_edit_keeps_unknown_origins_and_attributes_new_plugins() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let bearer = token("label-admin", Some("admin"));
    let client = reqwest::Client::new();
    let mut document = json!({
        "openapi":"3.0.3", "info":{"title":"Unknown origin", "version":"1"}, "paths":{},
        "x-ferrum-proxy":{"id":"unknown-origin", "listen_path":"/unknown-origin", "backend_host":"backend.example.com","backend_port":443}
    });
    let created = client
        .post(format!("{base}/api-specs"))
        .bearer_auth(&bearer)
        .json(&document)
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), 201, "{}", created.text().await.unwrap());
    let (_, backup, _) = get_backup(&base, "/backup", &bearer, None).await;
    let spec_id = backup["proxies"][0]["api_spec_id"].as_str().unwrap();
    document["x-ferrum-plugins"] = json!([
        {"id":"new-origin-cors","plugin_name":"cors","scope":"proxy","enabled":false,"config":{}}
    ]);
    let replaced = client
        .put(format!("{base}/api-specs/{spec_id}"))
        .bearer_auth(&bearer)
        .header("X-Ferrum-Provisioned-By", "ferrum-foundry")
        .json(&document)
        .send()
        .await
        .unwrap();
    assert_eq!(replaced.status(), 200, "{}", replaced.text().await.unwrap());
    let (_, backup, _) = get_backup(&base, "/backup", &bearer, None).await;
    assert!(backup["proxies"][0].get("labels").is_none());
    assert_eq!(
        backup["plugin_configs"][0]["labels"]["provisioned-by"],
        "ferrum-foundry"
    );
}

// ---------------------------------------------------------------------------
// Restore envelope admission (issue #5538) and backup filter decoding (#5539)
// ---------------------------------------------------------------------------

/// `GET <path>` returning `(status, body)`.
async fn get_admin_json(base: &str, path: &str, bearer: &str) -> (u16, Value) {
    let response = reqwest::Client::new()
        .get(format!("{base}{path}"))
        .bearer_auth(bearer)
        .send()
        .await
        .expect("GET admin resource");
    let status = response.status().as_u16();
    let body = response.json::<Value>().await.unwrap_or_else(|_| json!({}));
    (status, body)
}

/// `POST <path>` with an already-serialized body, so a deliberately malformed
/// envelope reaches the dispatcher verbatim.
async fn post_admin_raw(base: &str, path: &str, bearer: &str, body: &str) -> (u16, Value) {
    let response = reqwest::Client::new()
        .post(format!("{base}{path}"))
        .bearer_auth(bearer)
        .header("Content-Type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .expect("POST admin resource");
    let status = response.status().as_u16();
    let body = response.json::<Value>().await.unwrap_or_else(|_| json!({}));
    (status, body)
}

/// Seed one proxy, consumer, and upstream through the real admin write path.
async fn seed_sentinel_resources(base: &str, admin: &str) {
    let (status, body) = post_admin_raw(
        base,
        "/proxies",
        admin,
        &json!({
            "id": "sentinel",
            "listen_path": "/sentinel",
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": 12345,
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, 201, "seed proxy: {body}");

    let (status, body) = post_admin_raw(
        base,
        "/consumers",
        admin,
        &json!({"id": "sentinel-consumer", "username": "sentinel"}).to_string(),
    )
    .await;
    assert_eq!(status, 201, "seed consumer: {body}");

    let (status, body) = post_admin_raw(
        base,
        "/upstreams",
        admin,
        &json!({
            "id": "sentinel-upstream",
            "name": "sentinel-upstream",
            "targets": [{"host": "127.0.0.1", "port": 12345}],
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, 201, "seed upstream: {body}");
}

#[tokio::test]
async fn restore_rejects_non_object_envelopes_before_deleting_configuration() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let admin = token("restore-admin", Some("admin"));
    seed_sentinel_resources(&base, &admin).await;

    // Each of these used to parse as "a backup whose collections are all
    // empty" and commit the destructive replacement.
    for hostile in [
        "[]",
        r#"["1",[],[],[],[]]"#,
        r#"[{"id":"p","listen_path":"/p","backend_host":"h","backend_port":1}]"#,
        r#""a string""#,
        "5",
        "true",
        "null",
        // Unknown / misspelled collection keys are not "restore zero proxies".
        concat!(
            r#"{"proxise":[{"id":"new","listen_path":"/new","#,
            r#""backend_host":"localhost","backend_port":8080}]}"#
        ),
        r#"{"proxies":[],"unknown_top_level":true}"#,
        r#"{"Proxies":[]}"#,
        // The accepted-and-ignored `GET /backup` metadata is shape-checked
        // against what `openapi.yaml` publishes: `counts` is `type: object`,
        // so a non-object is a `400` before the destructive clear rather than
        // an ignored member on a malformed artifact.
        r#"{"counts":[]}"#,
        r#"{"counts":5}"#,
        r#"{"counts":"3"}"#,
        r#"{"proxies":[],"counts":true}"#,
    ] {
        let (status, body) = post_admin_raw(&base, "/restore?confirm=true", &admin, hostile).await;
        assert_eq!(status, 400, "{hostile} must be rejected, got {body}");
        assert!(
            body.get("restored").is_none(),
            "{hostile} must not report a completed restore: {body}"
        );

        let (status, proxy) = get_admin_json(&base, "/proxies/sentinel", &admin).await;
        assert_eq!(
            status, 200,
            "sentinel proxy must survive {hostile}: {proxy}"
        );
        let (status, consumer) =
            get_admin_json(&base, "/consumers/sentinel-consumer", &admin).await;
        assert_eq!(
            status, 200,
            "sentinel consumer must survive {hostile}: {consumer}"
        );
        let (status, upstream) =
            get_admin_json(&base, "/upstreams/sentinel-upstream", &admin).await;
        assert_eq!(
            status, 200,
            "sentinel upstream must survive {hostile}: {upstream}"
        );
    }
}

#[tokio::test]
async fn restore_round_trips_a_backup_and_keeps_explicit_empty_semantics() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let admin = token("restore-admin", Some("admin"));
    seed_sentinel_resources(&base, &admin).await;

    // A real, unmodified `GET /backup` artifact — metadata members included —
    // still restores through the closed envelope.
    let (status, backup, _) = get_backup(&base, "/backup", &admin, None).await;
    assert_eq!(status, 200, "backup: {backup}");
    for metadata in [
        "version",
        "ferrum_version",
        "exported_at",
        "source",
        "counts",
    ] {
        assert!(
            backup.get(metadata).is_some(),
            "backup must carry {metadata}: {backup}"
        );
    }
    let (status, restored) =
        post_admin_raw(&base, "/restore?confirm=true", &admin, &backup.to_string()).await;
    assert_eq!(status, 200, "backup round trip must restore: {restored}");
    assert_eq!(restored["restored"]["proxies"], 1);
    assert_eq!(restored["restored"]["consumers"], 1);
    assert_eq!(restored["restored"]["upstreams"], 1);
    let (status, _) = get_admin_json(&base, "/proxies/sentinel", &admin).await;
    assert_eq!(status, 200);

    // An explicit empty object keeps its documented destructive meaning.
    let (status, restored) = post_admin_raw(&base, "/restore?confirm=true", &admin, "{}").await;
    assert_eq!(status, 200, "explicit empty restore: {restored}");
    assert_eq!(restored["restored"]["proxies"], 0);
    let (status, _) = get_admin_json(&base, "/proxies/sentinel", &admin).await;
    assert_eq!(status, 404, "an explicit empty restore still replaces all");
}

#[tokio::test]
async fn restore_and_batch_reject_positional_collection_elements_before_writing() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let admin = token("collection-admin", Some("admin"));
    seed_sentinel_resources(&base, &admin).await;
    let (status, before, _) = get_backup(&base, "/backup", &admin, None).await;
    assert_eq!(status, 200);

    // This inner array really is a valid positional Proxy without the
    // element adapter; it is not merely missing required fields.
    let positional = json!([
        {},
        "replacement",
        null,
        "ferrum",
        [],
        "/replacement",
        "http",
        "127.0.0.1",
        12345
    ]);
    let unguarded: Proxy = serde_json::from_value(positional.clone()).unwrap();
    assert_eq!(unguarded.id, "replacement");
    for path in ["/restore?confirm=true", "/batch"] {
        for field in ["proxies", "consumers", "plugin_configs", "upstreams"] {
            let element = if field == "proxies" {
                positional.clone()
            } else {
                json!([])
            };
            let payload = json!({field: [element]});
            let error = ferrum_edge::_test_support::restore_envelope_admission_for_test(
                &serde_json::to_vec(&payload).unwrap(),
            )
            .unwrap_err()
            .to_string();
            assert!(error.contains("expected a JSON object"), "{field}: {error}");
            let (status, body) = post_admin_raw(&base, path, &admin, &payload.to_string()).await;
            assert_eq!(status, 400, "{path} {field}: {body}");
            assert!(
                body["error"]
                    .as_str()
                    .unwrap()
                    .contains("expected a JSON object"),
                "{path} {field}: {body}"
            );
            let (status, after, _) = get_backup(&base, "/backup", &admin, None).await;
            assert_eq!(status, 200);
            for resource in ["proxies", "consumers", "plugin_configs", "upstreams"] {
                assert_eq!(
                    after[resource], before[resource],
                    "{path} changed {resource}"
                );
            }
        }
    }
}

#[tokio::test]
async fn batch_object_elements_round_trip_through_backup_and_restore() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let admin = token("collection-admin", Some("admin"));
    let payload = json!({
        "proxies": [{
            "id": "list-proxy", "listen_path": "/list", "backend_scheme": "http",
            "backend_host": "127.0.0.1", "backend_port": 12345
        }],
        "consumers": [{"id": "list-consumer", "username": "list-user"}],
        "plugin_configs": [{
            "id": "list-plugin", "plugin_name": "cors", "scope": "global",
            "config": {"allowed_origins": ["https://example.com"]}
        }],
        "upstreams": [{"id": "list-upstream", "targets": [{"host": "127.0.0.1", "port": 12345}]}]
    });
    let (status, body) = post_admin_raw(&base, "/batch", &admin, &payload.to_string()).await;
    assert!((200..300).contains(&status), "batch: {body}");
    let (status, before, _) = get_backup(&base, "/backup", &admin, None).await;
    assert_eq!(status, 200);
    for field in ["proxies", "consumers", "plugin_configs", "upstreams"] {
        assert_eq!(before[field].as_array().unwrap().len(), 1);
        assert_eq!(before[field][0]["id"], payload[field][0]["id"]);
    }
    let (status, body) =
        post_admin_raw(&base, "/restore?confirm=true", &admin, &before.to_string()).await;
    assert!((200..300).contains(&status), "restore: {body}");
    let (status, mut after, _) = get_backup(&base, "/backup", &admin, None).await;
    assert_eq!(status, 200);
    for field in ["proxies", "consumers", "plugin_configs", "upstreams"] {
        // Restore deliberately stamps a fresh update time on each resource.
        after[field][0]["updated_at"] = before[field][0]["updated_at"].clone();
        assert_eq!(after[field], before[field], "round trip changed {field}");
    }
}

#[tokio::test]
async fn backup_resource_filter_decodes_percent_encoded_keys_and_values() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let admin = token("backup-admin", Some("admin"));
    seed_sentinel_resources(&base, &admin).await;

    // A standard client's encoding of the documented comma is the same filter.
    let (status, raw_comma, _) =
        get_backup(&base, "/backup?resources=proxies,consumers", &admin, None).await;
    assert_eq!(status, 200, "raw comma filter: {raw_comma}");
    let (status, encoded_comma, _) =
        get_backup(&base, "/backup?resources=proxies%2Cconsumers", &admin, None).await;
    assert_eq!(status, 200, "encoded comma filter: {encoded_comma}");
    assert_eq!(encoded_comma["proxies"], raw_comma["proxies"]);
    assert_eq!(encoded_comma["consumers"], raw_comma["consumers"]);
    assert_eq!(encoded_comma["upstreams"], json!([]));

    // An encoded key is the same parameter, so it filters instead of silently
    // widening the export back to every resource class.
    let (status, encoded_key, _) =
        get_backup(&base, "/backup?%72esources=proxies", &admin, None).await;
    assert_eq!(status, 200, "encoded key filter: {encoded_key}");
    assert_eq!(
        encoded_key["consumers"],
        json!([]),
        "an encoded key must not widen the export to unredacted consumers: {encoded_key}"
    );
    assert_eq!(encoded_key["upstreams"], json!([]));
    assert_eq!(encoded_key["proxies"][0]["id"], "sentinel");
}

/// Issue #7713: within the single `resources=` value, empty segments and a
/// token listed twice are ignored rather than rejected, as the API reference
/// documents. They select the same classes as the plain token and can never
/// widen the export.
#[tokio::test]
async fn backup_resource_filter_ignores_empty_segments_and_repeated_tokens() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let admin = token("backup-admin", Some("admin"));
    seed_sentinel_resources(&base, &admin).await;

    let (status, plain, _) = get_backup(&base, "/backup?resources=proxies", &admin, None).await;
    assert_eq!(status, 200, "plain filter: {plain}");
    assert_eq!(plain["proxies"][0]["id"], "sentinel");
    for query in [
        "/backup?resources=proxies,proxies",
        "/backup?resources=proxies,",
        "/backup?resources=,proxies",
        "/backup?resources=proxies,,proxies",
    ] {
        let (status, body, _) = get_backup(&base, query, &admin, None).await;
        assert_eq!(status, 200, "{query}: {body}");
        assert_eq!(body["proxies"], plain["proxies"], "{query} selects proxies");
        assert_eq!(
            body["consumers"],
            json!([]),
            "{query} must not widen: {body}"
        );
        assert_eq!(
            body["upstreams"],
            json!([]),
            "{query} must not widen: {body}"
        );
    }
}

#[tokio::test]
async fn backup_rejects_undecodable_duplicate_and_whitespace_filters() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let admin = token("backup-admin", Some("admin"));
    seed_sentinel_resources(&base, &admin).await;

    for query in [
        // Duplicate keys that differ only in encoding.
        "/backup?resources=proxies&%72esources=consumers",
        "/backup?%72esources=proxies&resources=consumers",
        // `+` is not a space and is not a token.
        "/backup?resources=proxies+consumers",
        // Encoded and raw whitespace.
        "/backup?resources=proxies,%20consumers",
        "/backup?resources=proxies,+consumers",
        // Truncated / non-hex escapes.
        "/backup?resources=proxies%2",
        "/backup?resources=proxies%zz",
        // Invalid UTF-8 must not decode lossily into a replacement character.
        "/backup?resources=%ff",
    ] {
        let (status, body, source) = get_backup(&base, query, &admin, None).await;
        assert_eq!(status, 400, "{query} must fail closed, got {body}");
        assert_eq!(
            body["error"], "Unsupported backup resource filter",
            "{query} must use the static no-echo client text: {body}"
        );
        assert!(
            source.is_none(),
            "{query} must not emit a backup attachment"
        );
    }

    // Every rejection is audited with the fixed `invalid` sentinel and never
    // the raw rejected text.
    let (audit_status, audit_body) = get_audit(&base, &admin).await;
    assert_eq!(audit_status, 200, "audit: {audit_body}");
    let items = audit_body["items"].as_array().expect("audit items");
    assert!(!items.is_empty(), "rejected filters must be audited");
    for event in items {
        assert_eq!(
            event["diff"]["resources"], "invalid",
            "rejected filters must persist the fixed sentinel only: {event}"
        );
    }
    let rendered = audit_body.to_string();
    for raw in ["%ff", "%zz", "proxies+consumers", "%72esources"] {
        assert!(
            !rendered.contains(raw),
            "audit must not persist raw rejected filter text {raw}: {rendered}"
        );
    }
}

// ---------------------------------------------------------------------------
// Issue #7532: `ferrum-edge validate --backup` ⇔ `POST /restore`, stored spec
// extension admission, and the namespace registry section.
// ---------------------------------------------------------------------------

async fn post_restore_in_namespace(
    base: &str,
    bearer: &str,
    namespace: &str,
    body: &str,
) -> (u16, Value) {
    let response = reqwest::Client::new()
        .post(format!("{base}/restore?confirm=true"))
        .bearer_auth(bearer)
        .header("Content-Type", "application/json")
        .header("X-Ferrum-Namespace", namespace)
        .body(body.to_string())
        .send()
        .await
        .expect("POST restore");
    let status = response.status().as_u16();
    let body = response.json::<Value>().await.unwrap_or_else(|_| json!({}));
    (status, body)
}

fn backup_check(dir: &TempDir, namespace: &str, body: &str) -> Result<(), Vec<String>> {
    let path = dir
        .path()
        .join(format!("backup-{}.json", uuid::Uuid::new_v4()));
    std::fs::write(&path, body).unwrap();
    // Mirrors `base_admin_state()`: unrestricted egress, 25 MiB specs, 100 MiB
    // restore bodies, no `ProxyState`, no cached mesh.
    ferrum_edge::_test_support::backup_export_check_for_test(
        &path,
        namespace,
        ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        25,
        100,
    )
}

fn plain_proxy(id: &str, listen_path: &str) -> Value {
    json!({
        "id": id,
        "listen_path": listen_path,
        "backend_scheme": "http",
        "backend_host": "127.0.0.1",
        "backend_port": 8080
    })
}

/// A backup `api_specs` item for `document`, owned by proxy `proxy_id`.
fn spec_item(spec_id: &str, proxy_id: &str, document: &Value) -> Value {
    use base64::Engine as _;
    let raw = serde_json::to_vec(document).unwrap();
    let compressed = ferrum_edge::admin::spec_codec::compress_gzip(&raw).unwrap();
    json!({
        "id": spec_id,
        "proxy_id": proxy_id,
        "spec_version": document["openapi"],
        "spec_format": "json",
        "spec_content_base64": base64::engine::general_purpose::STANDARD.encode(&compressed),
        "content_encoding": "gzip",
        "uncompressed_size": raw.len(),
        "content_hash": ferrum_edge::admin::spec_codec::sha256_hex(&raw),
        "title": "t",
        "info_version": "1",
        "resource_hash": "a".repeat(64),
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z"
    })
}

fn spec_backup(upstream_extension: Option<Value>) -> Value {
    let mut document = json!({
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "paths": {},
        "x-ferrum-proxy": {
            "id": "spec-proxy",
            "listen_path": "/spec",
            "backend_host": "127.0.0.1",
            "backend_port": 8080
        }
    });
    if let Some(upstream) = upstream_extension {
        document["x-ferrum-upstream"] = upstream;
    }
    let mut proxy = plain_proxy("spec-proxy", "/spec");
    proxy["api_spec_id"] = json!("spec-1");
    json!({
        "version": "1",
        "proxies": [proxy],
        "api_specs": {
            "section_version": "2",
            "items": [spec_item("spec-1", "spec-proxy", &document)]
        }
    })
}

/// [`spec_backup`] with its stored document edited by `edit` (the
/// materialized resources are unchanged, so only the stored document's own
/// admission decides the verdict).
fn spec_backup_with_document(edit: impl FnOnce(&mut Value)) -> Value {
    let mut document = json!({
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "paths": {},
        "x-ferrum-proxy": {
            "id": "spec-proxy",
            "listen_path": "/spec",
            "backend_host": "127.0.0.1",
            "backend_port": 8080
        }
    });
    edit(&mut document);
    let mut backup = spec_backup(None);
    backup["api_specs"]["items"][0] = spec_item("spec-1", "spec-proxy", &document);
    backup
}

/// One admin request with the namespace and `If-Match` headers a
/// conditional backup/restore needs. Returns the status, JSON body and `ETag`.
async fn admin_request(
    method: reqwest::Method,
    base: &str,
    path: &str,
    bearer: &str,
    namespace: Option<&str>,
    if_match: Option<&str>,
    body: Option<String>,
) -> (u16, Value, Option<String>) {
    let mut request = reqwest::Client::new()
        .request(method, format!("{base}{path}"))
        .bearer_auth(bearer);
    if let Some(namespace) = namespace {
        request = request.header("X-Ferrum-Namespace", namespace);
    }
    if let Some(if_match) = if_match {
        request = request.header("If-Match", if_match);
    }
    if let Some(body) = body {
        request = request
            .header("Content-Type", "application/json")
            .body(body);
    }
    let response = request.send().await.expect("admin request");
    let status = response.status().as_u16();
    let etag = response
        .headers()
        .get("etag")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let body = response.json::<Value>().await.unwrap_or_else(|_| json!({}));
    (status, body, etag)
}

/// The invariant of issue #7532: on the same build, the offline backup check
/// accepts a payload exactly when `POST /restore` accepts it, section by
/// section — resources, trust bundles, API specs (including each stored
/// document's extension admission) and the namespace registry row.
#[tokio::test]
async fn backup_export_check_agrees_with_restore_for_every_section() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let admin = token("preflight-admin", Some("admin"));
    let trust_record = json!({
        "trust_domain": "example.org",
        "bundle": {"local": {
            "trust_domain": "example.org",
            "jwt_authorities": [{"key_id": "k1", "public_key_pem": "pem"}]
        }}
    });

    let cases: Vec<(&str, Value, bool)> = vec![
        (
            "valid resources",
            json!({"version": "1", "proxies": [plain_proxy("p1", "/a")]}),
            true,
        ),
        ("explicit empty", json!({}), true),
        (
            "unknown envelope key",
            json!({"version": "1", "proxise": []}),
            false,
        ),
        ("incompatible version", json!({"version": "9"}), false),
        (
            "missing resource id",
            json!({"proxies": [{"listen_path": "/a", "backend_host": "h", "backend_port": 1}]}),
            false,
        ),
        (
            "nested unknown key",
            json!({"upstreams": [{
                "id": "u1",
                "targets": [{"host": "127.0.0.1", "port": 8080}],
                "health_checks": {"pasive": {"unhealthy_threshold": 1}}
            }]}),
            false,
        ),
        (
            "trust bundles not a singleton",
            json!({"gateway_trust_bundles": [trust_record.clone(), trust_record.clone()]}),
            false,
        ),
        ("api spec admitted", spec_backup(None), true),
        (
            "api spec with a removed passive-health key",
            spec_backup(Some(json!({
                "id": "spec-upstream",
                "targets": [{"host": "127.0.0.1", "port": 8080}],
                "health_checks": {"passive": {"gateway_error_codes": [502]}}
            }))),
            false,
        ),
        (
            "api spec with an unknown proxy key",
            {
                let mut backup = spec_backup(None);
                // Re-encode the document with a stale proxy extension key.
                let document = json!({
                    "openapi": "3.0.3",
                    "info": {"title": "t", "version": "1"},
                    "paths": {},
                    "x-ferrum-proxy": {
                        "id": "spec-proxy",
                        "listen_path": "/spec",
                        "backend_host": "127.0.0.1",
                        "backend_port": 8080,
                        "pool_max_requests_per_connection": 10
                    }
                });
                backup["api_specs"]["items"][0] = spec_item("spec-1", "spec-proxy", &document);
                backup
            },
            false,
        ),
        (
            "api spec with a non-object x-ferrum-validate side",
            spec_backup_with_document(|document| {
                document["x-ferrum-validate"] = json!({"request": true});
            }),
            false,
        ),
        (
            "api spec with a non-boolean x-ferrum-validate import flag",
            spec_backup_with_document(|document| {
                document["x-ferrum-validate"] = json!({"reject_unsupported_parameters": "yes"});
            }),
            false,
        ),
        (
            "api spec with a malformed x-ferrum-validate bypass",
            spec_backup_with_document(|document| {
                document["x-ferrum-validate"] = json!({"bypass": {"paths": "/health"}});
            }),
            false,
        ),
        (
            "api spec with a well-formed x-ferrum-validate object",
            spec_backup_with_document(|document| {
                document["x-ferrum-validate"] = json!({
                    "request": {"enabled": true},
                    "reject_unsupported_parameters": true
                });
            }),
            true,
        ),
        (
            "api spec whose x-ferrum-mcp endpoint the proxy cannot serve",
            spec_backup_with_document(|document| {
                document["x-ferrum-proxy"]["allowed_methods"] = json!(["GET"]);
                document["x-ferrum-mcp"] = json!(true);
            }),
            false,
        ),
        (
            "namespace registry with an unknown section version",
            json!({"namespace_registry": {"section_version": "2", "name": "tenant"}}),
            false,
        ),
        (
            "namespace registry with an unknown member",
            json!({"namespace_registry": {
                "section_version": "1", "name": "tenant", "descripton": "typo"
            }}),
            false,
        ),
        (
            "namespace registry admitted",
            json!({"namespace_registry": {
                "section_version": "1", "name": "tenant", "description": "Tenant"
            }}),
            true,
        ),
    ];

    for (index, (label, payload, expected)) in cases.into_iter().enumerate() {
        let namespace = format!("preflight-{index}");
        let body = payload.to_string();
        let checked = backup_check(&tmp, &namespace, &body);
        let (status, response) = post_restore_in_namespace(&base, &admin, &namespace, &body).await;
        assert_eq!(
            checked.is_ok(),
            expected,
            "{label}: offline check verdict {checked:?}"
        );
        assert_eq!(
            status == 200,
            expected,
            "{label}: restore answered {status}: {response}"
        );
        if !expected {
            assert_eq!(status, 400, "{label}: restore refusal is a 400: {response}");
        }
    }
}

/// A missing file and a file over the restore body limit are refused by the
/// check, as restore refuses an oversized body with `413`.
#[tokio::test]
async fn backup_export_check_refuses_missing_and_oversized_files() {
    let tmp = TempDir::new().unwrap();
    let missing = ferrum_edge::_test_support::backup_export_check_for_test(
        &tmp.path().join("no-such-backup.json"),
        "ferrum",
        ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        25,
        100,
    )
    .expect_err("a missing file must fail the check");
    assert!(missing[0].contains("not found"), "{missing:?}");

    let oversized = json!({"version": "1", "padding": "x".repeat(1024 * 1024 + 16)}).to_string();
    let path = tmp.path().join("oversized.json");
    std::fs::write(&path, &oversized).unwrap();
    let refused = ferrum_edge::_test_support::backup_export_check_for_test(
        &path,
        "ferrum",
        ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        25,
        1,
    )
    .expect_err("a file over the restore body limit must fail the check");
    assert!(refused[0].contains("body limit"), "{refused:?}");

    let mut state = admin_state(make_store(&tmp).await);
    state.admin_restore_max_body_size_mib = 1;
    let (base, _shutdown) = start_admin(state).await;
    let admin = token("preflight-admin", Some("admin"));
    let (status, _) = post_restore_in_namespace(&base, &admin, "ferrum", &oversized).await;
    assert_eq!(status, 413, "restore refuses the same body by size");
}

/// `GET /backup` carries the namespace registry row, and restoring the export
/// into the same namespace on an empty database recreates it, including for a
/// registered namespace that holds no resources. A different target namespace
/// is never relabelled with the source's row.
#[tokio::test]
async fn namespace_registry_row_round_trips_through_backup_and_restore() {
    let tmp = TempDir::new().unwrap();
    let (source, _source_shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let admin = token("registry-admin", Some("admin"));
    let (status, created) = post_admin_raw(
        &source,
        "/namespaces",
        &admin,
        &json!({"name": "tenant-a", "description": "Tenant A production"}).to_string(),
    )
    .await;
    assert_eq!(status, 201, "create namespace: {created}");

    let (status, backup, _) =
        get_backup_with_headers(&source, "/backup", &admin, None, None, Some("tenant-a")).await;
    assert_eq!(status, 200, "backup: {backup}");
    assert_eq!(
        backup["namespace_registry"],
        json!({
            "section_version": "1",
            "name": "tenant-a",
            "description": "Tenant A production"
        }),
        "a full export carries the registry row: {backup}"
    );
    // A filtered export omits it.
    let (status, filtered, _) = get_backup_with_headers(
        &source,
        "/backup?resources=proxies",
        &admin,
        None,
        None,
        Some("tenant-a"),
    )
    .await;
    assert_eq!(status, 200);
    assert!(filtered.get("namespace_registry").is_none(), "{filtered}");

    let body = backup.to_string();
    backup_check(&tmp, "tenant-a", &body).expect("the export passes the offline check");

    // Rebuild: an empty database, the same namespace.
    let (target, _target_shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let (status, restored) = post_restore_in_namespace(&target, &admin, "tenant-a", &body).await;
    assert_eq!(status, 200, "restore: {restored}");
    let (status, row) = get_admin_json(&target, "/namespaces/tenant-a", &admin).await;
    assert_eq!(status, 200, "the registry row is recreated: {row}");
    assert_eq!(row["description"], "Tenant A production");

    // A different target is not relabelled with tenant-a's row.
    let (status, restored) = post_restore_in_namespace(&target, &admin, "tenant-b", &body).await;
    assert_eq!(status, 200, "cross-namespace restore: {restored}");
    let (status, row) = get_admin_json(&target, "/namespaces/tenant-b", &admin).await;
    assert_ne!(
        row["description"], "Tenant A production",
        "a cross-namespace restore must not copy the source registry row ({status}): {row}"
    );
}

/// Database-mode restore validates plugins with the serving node's client,
/// which runs node-local egress checks; the offline check on the same
/// database-mode environment must refuse what that restore refuses, and the
/// control-plane-shaped check (no serving node) must accept what a control
/// plane accepts (issue #7532, review F5).
#[tokio::test]
async fn backup_export_check_agrees_with_database_mode_restore_on_serving_node_plugins() {
    use ferrum_edge::config::{BackendAllowIps, BackendEgressPolicy, EnvConfig, OperatingMode};
    use ferrum_edge::dns::{DnsCache, DnsConfig};
    use ferrum_edge::proxy::ProxyState;

    let tmp = TempDir::new().unwrap();
    // Public-only egress denies loopback, which `load_testing` dials.
    let policy = BackendEgressPolicy::from_allow_ips(BackendAllowIps::Public);
    let env = EnvConfig {
        mode: OperatingMode::Database,
        namespace: "ferrum".to_string(),
        backend_allow_ips: policy.clone(),
        admin_restore_max_body_size_mib: 100,
        admin_spec_max_body_size_mib: 25,
        ..Default::default()
    };
    let (proxy_state, _health_checks) = ProxyState::new(
        GatewayConfig::default(),
        DnsCache::new(DnsConfig::default()),
        env.clone(),
        None,
        None,
    )
    .unwrap();
    let mut state = admin_state(make_store(&tmp).await);
    state.backend_allow_ips = policy;
    state.proxy_state = Some(proxy_state);
    let (base, _shutdown) = start_admin(state).await;
    let admin = token("preflight-admin", Some("admin"));

    let body = json!({
        "version": "1",
        "plugin_configs": [{
            "id": "load-test",
            "plugin_name": "load_testing",
            "scope": "global",
            "enabled": true,
            "config": {
                "key": "test-load-key-0123456789abcdef!!",
                "concurrent_clients": 1,
                "duration_seconds": 1,
                "gateway_port": 8000
            }
        }]
    })
    .to_string();
    let path = tmp.path().join("serving-node-plugin.json");
    std::fs::write(&path, &body).unwrap();

    let (status, response) = post_restore_in_namespace(&base, &admin, "ferrum", &body).await;
    assert_eq!(
        status, 400,
        "database-mode restore refuses loopback egress: {response}"
    );
    let offline =
        ferrum_edge::_test_support::backup_export_check_with_env_for_test(&path, &env, true)
            .expect_err("the database-mode offline check must refuse what restore refuses");
    assert!(
        offline
            .iter()
            .any(|message| message.contains("load_testing")),
        "{offline:?}"
    );
    // A control plane admits config for other nodes and checks shape only.
    ferrum_edge::_test_support::backup_export_check_with_env_for_test(&path, &env, false)
        .expect("the control-plane offline check accepts what a control plane accepts");
}

/// Restore hashes plaintext Basic-auth passwords with
/// `FERRUM_BASIC_AUTH_HMAC_SECRET` before anything is deleted; the offline
/// check runs the same preparation, so it refuses exactly when restore does
/// (issue #7532, review F6). The process environment is not mutated: the
/// verdicts must agree whichever way this environment is configured.
#[tokio::test]
async fn backup_export_check_agrees_with_restore_on_basic_auth_preparation() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let admin = token("preflight-admin", Some("admin"));
    let body = json!({
        "version": "1",
        "consumers": [{
            "id": "basic-consumer",
            "username": "basic-user",
            "credentials": {"basicauth": [{"password": "plaintext-password-0123456789"}]}
        }]
    })
    .to_string();
    let offline = backup_check(&tmp, "ferrum", &body);
    let (status, response) = post_restore_in_namespace(&base, &admin, "ferrum", &body).await;
    assert_eq!(
        offline.is_ok(),
        status == 200,
        "offline verdict {offline:?} vs restore {status}: {response}"
    );
    match offline {
        Ok(()) => {}
        Err(messages) => {
            assert_eq!(status, 500, "{response}");
            assert!(
                messages
                    .iter()
                    .any(|message| message.contains("secret hashing")),
                "{messages:?}"
            );
            assert!(
                response["restore_errors"]
                    .as_array()
                    .is_some_and(|errors| errors.iter().any(|error| error
                        .as_str()
                        .unwrap_or_default()
                        .contains("secret hashing"))),
                "{response}"
            );
        }
    }
}

/// A restore that writes the registry row and a concurrent
/// `PUT /namespaces/{name}` take their admission leases in one order, so both
/// complete (no deadlock), and the final row is the outcome of one serial
/// order: either the update ran last (its own row) or restore ran last (the
/// backup's description, written after the update) (issue #7532, review F2).
#[tokio::test]
async fn restore_registry_write_and_namespace_update_serialize() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let admin = token("registry-admin", Some("admin"));
    let (status, created) = post_admin_raw(
        &base,
        "/namespaces",
        &admin,
        &json!({"name": "tenant-d", "description": "seed"}).to_string(),
    )
    .await;
    assert_eq!(status, 201, "create namespace: {created}");
    let body = json!({
        "version": "1",
        "proxies": [plain_proxy("serial-proxy", "/serial")],
        "namespace_registry": {
            "section_version": "1",
            "name": "tenant-d",
            "description": "from-backup"
        }
    })
    .to_string();

    for round in 0..4 {
        let put_description = format!("from-put-{round}");
        let restore = tokio::spawn({
            let base = base.clone();
            let admin = admin.clone();
            let body = body.clone();
            async move { post_restore_in_namespace(&base, &admin, "tenant-d", &body).await }
        });
        let update = tokio::spawn({
            let base = base.clone();
            let admin = admin.clone();
            let body = json!({"description": &put_description}).to_string();
            async move {
                admin_request(
                    reqwest::Method::PUT,
                    &base,
                    "/namespaces/tenant-d",
                    &admin,
                    None,
                    None,
                    Some(body),
                )
                .await
            }
        });
        let ((restore_status, restored), (update_status, updated, _)) =
            tokio::time::timeout(std::time::Duration::from_secs(60), async {
                (restore.await.unwrap(), update.await.unwrap())
            })
            .await
            .expect("restore and the namespace update must both complete");
        assert_eq!(restore_status, 200, "round {round} restore: {restored}");
        assert_eq!(update_status, 200, "round {round} update: {updated}");

        let (status, row) = get_admin_json(&base, "/namespaces/tenant-d", &admin).await;
        assert_eq!(status, 200, "{row}");
        if row["description"] == json!(put_description) {
            assert_eq!(
                row["updated_at"], updated["updated_at"],
                "round {round}: the update ran last, so the row is its own: {row}"
            );
        } else {
            assert_eq!(row["description"], "from-backup", "round {round}: {row}");
            assert_ne!(
                row["updated_at"], updated["updated_at"],
                "round {round}: restore ran last and rewrote the updated row: {row}"
            );
        }
        let (status, proxy, _) = admin_request(
            reqwest::Method::GET,
            &base,
            "/proxies/serial-proxy",
            &admin,
            Some("tenant-d"),
            None,
            None,
        )
        .await;
        assert_eq!(status, 200, "round {round}: the restored proxy: {proxy:?}");
    }
}

/// The conditional backup body and its `ETag` describe one registry
/// generation, and the registry row is part of the namespace state a
/// conditional restore is conditioned on (issue #7532, review F3). Order 1:
/// the registry changes after the backup, so the restore is refused (`412`)
/// and the newer description is kept. Order 2: a restore conditioned on the
/// current state writes the backup's row inside its transaction, and a
/// description set afterwards is kept (nothing writes the backup's row late).
#[tokio::test]
async fn conditional_restore_is_conditioned_on_the_registry_row() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let admin = token("registry-admin", Some("admin"));
    let (status, created) = post_admin_raw(
        &base,
        "/namespaces",
        &admin,
        &json!({"name": "tenant-c", "description": "original"}).to_string(),
    )
    .await;
    assert_eq!(status, 201, "create namespace: {created}");
    let put_description = |description: &str| {
        let base = base.clone();
        let admin = admin.clone();
        let body = json!({"description": description}).to_string();
        async move {
            admin_request(
                reqwest::Method::PUT,
                &base,
                "/namespaces/tenant-c",
                &admin,
                None,
                None,
                Some(body),
            )
            .await
        }
    };
    let conditional_backup = || {
        let base = base.clone();
        let admin = admin.clone();
        async move {
            admin_request(
                reqwest::Method::GET,
                &base,
                "/backup?conditional=true",
                &admin,
                Some("tenant-c"),
                None,
                None,
            )
            .await
        }
    };
    let conditional_restore = |body: String, tag: String| {
        let base = base.clone();
        let admin = admin.clone();
        async move {
            admin_request(
                reqwest::Method::POST,
                &base,
                "/restore?confirm=true",
                &admin,
                Some("tenant-c"),
                Some(&tag),
                Some(body),
            )
            .await
        }
    };
    let description = || {
        let base = base.clone();
        let admin = admin.clone();
        async move {
            let (status, row) = get_admin_json(&base, "/namespaces/tenant-c", &admin).await;
            assert_eq!(status, 200, "{row}");
            row["description"].clone()
        }
    };

    let (status, backup, tag) = conditional_backup().await;
    assert_eq!(status, 200, "{backup}");
    let tag = tag.expect("a conditional backup carries the namespace ETag");
    assert_eq!(
        backup["namespace_registry"]["description"], "original",
        "the body's registry section is the generation the ETag covers: {backup}"
    );
    let body = backup.to_string();

    // Order 1: the registry row changes after the backup.
    let (status, updated, _) = put_description("newer").await;
    assert_eq!(status, 200, "{updated}");
    let (status, refused, _) = conditional_restore(body.clone(), tag.clone()).await;
    assert_eq!(
        status, 412,
        "a registry change after the backup is a precondition failure: {refused}"
    );
    assert_eq!(description().await, "newer");

    // Order 2: conditioned on the current state, the backup's row is written.
    let (status, current, current_tag) = conditional_backup().await;
    assert_eq!(status, 200, "{current}");
    assert_eq!(current["namespace_registry"]["description"], "newer");
    let current_tag = current_tag.expect("ETag");
    assert_ne!(
        current_tag, tag,
        "the registry row is part of the namespace ETag"
    );
    let (status, restored, _) = conditional_restore(body.clone(), current_tag.clone()).await;
    assert_eq!(status, 200, "{restored}");
    assert_eq!(description().await, "original");
    let (status, updated, _) = put_description("after-restore").await;
    assert_eq!(status, 200, "{updated}");
    assert_eq!(description().await, "after-restore");
    // The tag the restore consumed no longer matches either.
    let (status, refused, _) = conditional_restore(body, current_tag).await;
    assert_eq!(status, 412, "{refused}");
    assert_eq!(description().await, "after-restore");
}

/// Issue #7714: `POST /upstreams` admits a `backend_tls_*_path` the admin host
/// cannot read (the data plane resolves it), so a backup of that upstream must
/// restore unchanged instead of failing payload validation on a missing file.
#[tokio::test]
async fn restore_admits_upstream_backend_tls_paths_not_present_on_the_admin_host() {
    let tmp = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(admin_state(make_store(&tmp).await)).await;
    let admin = token("restore-tls-path-admin", Some("admin"));
    let missing = tmp.path().join("absent-on-admin-host");
    let cert = missing.join("client.pem").display().to_string();
    let key = missing.join("client.key").display().to_string();
    let upstream = json!({
        "id": "tlsup",
        "name": "tlsup",
        "targets": [{"host": "backend.internal", "port": 8443}],
        "backend_tls_client_cert_path": cert,
        "backend_tls_client_key_path": key,
    });
    let (status, created) =
        post_admin_raw(&base, "/upstreams", &admin, &upstream.to_string()).await;
    assert_eq!(status, 201, "the write path admits the path: {created}");

    let (status, backup, _) = get_backup(&base, "/backup", &admin, None).await;
    assert_eq!(status, 200, "backup: {backup}");
    let (status, restored) =
        post_admin_raw(&base, "/restore?confirm=true", &admin, &backup.to_string()).await;
    assert_eq!(status, 200, "an unchanged backup must restore: {restored}");
    assert_eq!(restored["restored"]["upstreams"], 1);
    let (status, stored) = get_admin_json(&base, "/upstreams/tlsup", &admin).await;
    assert_eq!(status, 200);
    assert_eq!(stored["backend_tls_client_cert_path"], json!(cert));
    assert_eq!(stored["backend_tls_client_key_path"], json!(key));
}
