//! Admin API writes of plugin configurations while FIPS mode is enforced.
//!
//! The rules themselves are covered in `fips_key_admission_tests` through the
//! `_enforced` entry points. This suite drives the Admin API of a process that
//! really enforces FIPS mode, so it needs the FIPS build. The module name starts
//! with `fips_` so that the FIPS lane's `tls::fips_` filter selects it.

use std::sync::Arc;

use arc_swap::ArcSwap;
use ferrum_edge::admin::{
    AdminConnLimiter, AdminState,
    jwt_auth::{JwtConfig, JwtManager},
    serve_admin_on_listener,
};
use ferrum_edge::config::db_loader::{DatabaseStore, DbPoolConfig};
use ferrum_edge::time_compat::UtcTimestamp;
use jsonwebtoken::{EncodingKey, Header, encode};
use reqwest::Method;
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::unit::env_lock::EnvGuard;

const JWT_SECRET: &str = "fips-admin-write-test-secret-key-0000000000";
const JWT_ISSUER: &str = "ferrum-edge-fips-admin-write-test";

fn admin_token() -> String {
    let now = UtcTimestamp::now().unix_timestamp();
    let claims = json!({
        "iss": JWT_ISSUER,
        "sub": "fips-admin-write-test",
        "role": "admin",
        "iat": now,
        "nbf": now,
        "exp": now + 600,
        "jti": uuid::Uuid::new_v4().to_string(),
    });
    encode(
        &Header::new(jsonwebtoken::Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(JWT_SECRET.as_bytes()).unwrap(),
    )
    .unwrap()
}

/// A control-plane Admin API over an empty SQLite store.
async fn start_admin(temp_dir: &TempDir) -> (String, tokio::sync::watch::Sender<bool>) {
    let db_url = format!(
        "sqlite:{}?mode=rwc",
        temp_dir.path().join("admin.db").to_string_lossy()
    );
    let store = DatabaseStore::connect_with_pool_config("sqlite", &db_url, DbPoolConfig::default())
        .await
        .expect("SQLite store connects and migrates");
    let state = AdminState {
        db: Some(Arc::new(store)),
        jwt_manager: JwtManager::new(JwtConfig {
            secret: JWT_SECRET.to_string(),
            issuer: JWT_ISSUER.to_string(),
            audience: None,
            max_ttl_seconds: 3600,
            algorithm: jsonwebtoken::Algorithm::HS256,
        }),
        metrics_auth: Default::default(),
        cached_config: None,
        proxy_state: None,
        mode: "cp".to_string(),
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
        external_ref_policy: Arc::new(
            ferrum_edge::admin::api_specs::ExternalRefProcessPolicy::default(),
        ),
        external_ref_loader: Arc::new(
            ferrum_edge::admin::api_specs::DefaultExternalDocumentLoader::default(),
        ),
        runtime_config_apply: None,
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_admin_on_listener(
            listener,
            state,
            shutdown_rx,
            None,
            AdminConnLimiter::unlimited(),
        )
        .await;
    });
    (format!("http://{addr}"), shutdown_tx)
}

async fn send(method: Method, base: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
    let mut request = reqwest::Client::new()
        .request(method, format!("{base}{path}"))
        .bearer_auth(admin_token());
    if let Some(body) = body {
        request = request.json(body);
    }
    let response = request.send().await.expect("the Admin API answers");
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

fn tracing_row(id: &str, enabled: bool, allow_plaintext: bool) -> Value {
    json!({
        "id": id,
        "plugin_name": "otel_tracing",
        "scope": "global",
        "enabled": enabled,
        "config": {
            "endpoint": "https://collector.example.com/v1/traces",
            "allow_plaintext": allow_plaintext,
        }
    })
}

/// A log sink that names the schema `audit`, so it is validated together with it.
fn log_row(id: &str, dtls: bool) -> Value {
    json!({
        "id": id,
        "plugin_name": "udp_logging",
        "scope": "global",
        "enabled": true,
        "config": {
            "host": "logs.example.com",
            "port": 9514,
            "dtls": dtls,
            "schema_ref": "audit",
        }
    })
}

fn spec_with_plugin(proxy_id: &str, mut plugin: Value) -> Value {
    plugin.as_object_mut().unwrap().remove("scope");
    json!({
        "openapi": "3.1.0",
        "info": { "title": "FIPS", "version": "1.0.0" },
        "x-ferrum-proxy": {
            "id": proxy_id,
            "backend_host": "backend.example.com",
            "backend_port": 443,
            "listen_path": format!("/{proxy_id}"),
        },
        "x-ferrum-plugins": [plugin],
    })
}

/// Each request is refused because of `rule`. It leaves the plugin configuration
/// `stored` as it was, and does not store the plugin configuration `added`.
async fn assert_refused(
    base: &str,
    stored: &str,
    rule: &str,
    requests: &[(Method, &str, &Value, u16)],
) {
    let stored_path = format!("/plugins/config/{stored}");
    let (status, before) = send(Method::GET, base, &stored_path, None).await;
    assert_eq!(status, 200, "{before}");
    for (method, path, body, expected_status) in requests {
        let (status, refusal) = send(method.clone(), base, path, Some(body)).await;
        assert_eq!(status, *expected_status, "{method} {path}: {refusal}");
        assert!(
            refusal.to_string().contains(rule),
            "{method} {path}: {refusal}"
        );
        let (status, after) = send(Method::GET, base, &stored_path, None).await;
        assert_eq!(status, 200, "{method} {path}: {after}");
        assert_eq!(after, before, "{method} {path} changed the stored row");
        let (status, _) = send(Method::GET, base, "/plugins/config/added", None).await;
        assert_eq!(status, 404, "{method} {path} stored the refused row");
    }
}

/// Every write path of a plugin configuration refuses one the next load would
/// refuse, and leaves the stored configuration as it was.
#[test]
fn admin_writes_refuse_what_the_next_load_refuses() {
    const CHILD: &str = "FIPS_ADMIN_WRITE_ENFORCING_CHILD";
    const NAME: &str = "unit::tls::fips_admin_write_tests::\
                        admin_writes_refuse_what_the_next_load_refuses";
    if std::env::var_os(CHILD).is_none() {
        // Enforcement is process-wide and permanent, so it needs its own process.
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", NAME, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("spawn child test process");
        assert!(output.status.success(), "child failed: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "child did not run the test: {output:?}"
        );
        return;
    }

    let env = EnvGuard::new(&["FERRUM_FIPS_MODE"]);
    env.set("FERRUM_FIPS_MODE", "enforce");
    ferrum_edge::fips::install_crypto_provider().expect("bootstrap with FIPS mode enforced");
    assert!(ferrum_edge::fips::is_enforcing());

    tokio::runtime::Runtime::new()
        .expect("test runtime")
        .block_on(refused_writes_leave_the_store_unchanged());
}

async fn refused_writes_leave_the_store_unchanged() {
    const STORED: &str = "/plugins/config/stored";
    const REPLACE_STORED: &str = "/plugins/config/stored?expected_proxy_ids=";
    let temp_dir = TempDir::new().unwrap();
    let (base, _shutdown) = start_admin(&temp_dir).await;

    let accepted = tracing_row("stored", true, false);
    let (status, body) = send(Method::POST, &base, "/plugins/config", Some(&accepted)).await;
    assert_eq!(status, 201, "{body}");

    let replacement = tracing_row("stored", true, true);
    let addition = tracing_row("added", true, true);
    let batch = json!({ "plugin_configs": [addition] });
    let restore = json!({
        "version": "1", "proxies": [], "consumers": [], "upstreams": [],
        "plugin_configs": [addition],
    });
    assert_refused(
        &base,
        "stored",
        "otel_tracing.allow_plaintext",
        &[
            (Method::PUT, REPLACE_STORED, &replacement, 400),
            (Method::POST, "/plugins/config", &addition, 400),
            (Method::POST, "/batch", &batch, 400),
            (Method::POST, "/restore?confirm=true", &restore, 400),
        ],
    )
    .await;

    // A log sink with a `schema_ref` is constructed later, with its schema.
    let schemas = json!({
        "id": "schemas",
        "plugin_name": "transaction_log_schema",
        "scope": "global",
        "config": { "schemas": { "audit": {} } },
    });
    for row in [&schemas, &log_row("logger", false)] {
        let (status, body) = send(Method::POST, &base, "/plugins/config", Some(row)).await;
        assert_eq!(status, 201, "{body}");
    }
    let addition = log_row("added", true);
    let batch = json!({ "plugin_configs": [addition] });
    let restore = json!({
        "version": "1", "proxies": [], "consumers": [], "upstreams": [],
        "plugin_configs": [schemas, addition],
    });
    assert_refused(
        &base,
        "logger",
        "udp_logging.dtls",
        &[
            (
                Method::PUT,
                "/plugins/config/logger?expected_proxy_ids=",
                &log_row("logger", true),
                400,
            ),
            (Method::POST, "/plugins/config", &addition, 400),
            (Method::POST, "/batch", &batch, 400),
            (Method::POST, "/restore?confirm=true", &restore, 400),
        ],
    )
    .await;

    // The plugins of an API spec, with and without a `schema_ref`.
    let spec = spec_with_plugin("spec-proxy", tracing_row("spec-tracing", true, false));
    let (status, body) = send(Method::POST, &base, "/api-specs", Some(&spec)).await;
    assert_eq!(status, 201, "{body}");
    let spec_path = format!("/api-specs/{}", body["id"].as_str().expect("API spec id"));
    for (plugin, rule) in [
        (
            tracing_row("added", true, true),
            "otel_tracing.allow_plaintext",
        ),
        (log_row("added", true), "udp_logging.dtls"),
    ] {
        assert_refused(
            &base,
            "spec-tracing",
            rule,
            &[
                (
                    Method::PUT,
                    &spec_path,
                    &spec_with_plugin("spec-proxy", plugin.clone()),
                    422,
                ),
                (
                    Method::POST,
                    "/api-specs",
                    &spec_with_plugin("other-proxy", plugin),
                    422,
                ),
            ],
        )
        .await;
    }

    // A value that is no algorithm name gets the plugin's own field error.
    let unknown_algorithm = json!({
        "id": "added",
        "plugin_name": "jwt_auth",
        "scope": "global",
        "config": { "algorithm": "\u{20ac}ab" },
    });
    let (status, refusal) = send(
        Method::POST,
        &base,
        "/plugins/config",
        Some(&unknown_algorithm),
    )
    .await;
    assert_eq!(status, 400, "{refusal}");
    let refusal = refusal.to_string();
    assert!(
        refusal.contains("jwt_auth: `algorithm` must be one of"),
        "{refusal}"
    );
    assert!(!refusal.contains("FIPS policy"), "{refusal}");
    let (status, _) = send(Method::GET, &base, "/plugins/config/added", None).await;
    assert_eq!(status, 404, "the refused row was stored");

    let disabled = tracing_row("stored", false, true);
    let (status, body) = send(Method::PUT, &base, REPLACE_STORED, Some(&disabled)).await;
    assert_eq!(status, 200, "a disabled row is accepted: {body}");
    let (status, after) = send(Method::GET, &base, STORED, None).await;
    assert_eq!(status, 200, "{after}");
    assert_eq!(after["enabled"], json!(false), "{after}");
    assert_eq!(after["config"]["allow_plaintext"], json!(true), "{after}");
}
