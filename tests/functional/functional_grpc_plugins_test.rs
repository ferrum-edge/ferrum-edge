//! Functional tests for gRPC-specific plugins and gRPC-specific reject handling.
//!
//! These tests:
//! 1. Start a local gRPC echo backend (h2c HTTP/2 server)
//! 2. Start the gateway binary in file mode with gRPC plugin configs
//! 3. Verify plugin behavior end-to-end through the real gateway binary
//!
//! Run with: cargo test --test functional_tests functional_grpc_plugins -- --ignored --nocapture

use super::functional_auth_acl_test::{build_rsa_jwks_from_pem, create_rs256_token};
use super::functional_h3_drain_refusal_hooks_test::{
    GRPC_PATH, base_proxy, gateway_yaml, proxy_url, spawn_h3_gateway,
};
use crate::scaffolding::clients::{GetOptions, Http3Client};
use crate::scaffolding::ports::reserve_port;
use bytes::Bytes;
use ferrum_edge::time_compat::UtcTimestamp;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http2::Builder as Http2ServerBuilder;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::json;
use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tempfile::TempDir;
use tokio::time::sleep;

// ============================================================================
// Helpers (same patterns as functional_grpc_test.rs)
// ============================================================================

async fn free_port() -> u16 {
    crate::scaffolding::ports::unbound_port()
        .await
        .expect("lease test port")
}

/// Per-path request witnesses for the mock gRPC echo backend.
#[derive(Default)]
struct GrpcEchoHits {
    limited: AtomicUsize,
    echo: AtomicUsize,
    other: AtomicUsize,
}

impl GrpcEchoHits {
    fn record(&self, path: &str) {
        if path.ends_with("/Limited") {
            self.limited.fetch_add(1, Ordering::SeqCst);
        } else if path.ends_with("/Echo") {
            self.echo.fetch_add(1, Ordering::SeqCst);
        } else {
            self.other.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn limited(&self) -> usize {
        self.limited.load(Ordering::SeqCst)
    }

    fn echo(&self) -> usize {
        self.echo.load(Ordering::SeqCst)
    }
}

/// Start a mock gRPC backend that echoes headers and body.
/// Also echoes grpc-timeout back as x-echo-grpc-timeout for deadline verification.
///
/// The listener is bound before return, so callers must not sleep for
/// "backend readiness".
async fn start_grpc_echo_backend() -> (u16, tokio::task::JoinHandle<()>) {
    let (port, _hits, handle) = start_grpc_echo_backend_with_hits().await;
    (port, handle)
}

/// Same as [`start_grpc_echo_backend`], plus non-vacuous per-method hit counters.
async fn start_grpc_echo_backend_with_hits() -> (u16, Arc<GrpcEchoHits>, tokio::task::JoinHandle<()>)
{
    let reservation = reserve_port()
        .await
        .expect("Failed to reserve gRPC echo backend port");
    let port = reservation.port;
    let listener = reservation.into_listener();
    let hits = Arc::new(GrpcEchoHits::default());
    let hits_accept = Arc::clone(&hits);

    let handle = tokio::spawn(async move {
        loop {
            let (stream, _addr) = match listener.accept().await {
                Ok(conn) => conn,
                Err(_) => break,
            };
            let _ = stream.set_nodelay(true);
            let hits = Arc::clone(&hits_accept);

            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let builder = Http2ServerBuilder::new(TokioExecutor::new());

                let service = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        let path = req.uri().path().to_string();
                        hits.record(&path);
                        let method = req.method().to_string();

                        // Echo grpc-timeout if present (for deadline plugin verification)
                        let grpc_timeout = req
                            .headers()
                            .get("grpc-timeout")
                            .and_then(|v| v.to_str().ok())
                            .map(|s| s.to_string());

                        let body_bytes = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();

                        let mut builder = Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .header("grpc-status", "0")
                            .header("grpc-message", "OK")
                            .header("x-echo-path", &path)
                            .header("x-echo-method", &method);

                        if let Some(timeout) = grpc_timeout {
                            builder = builder.header("x-echo-grpc-timeout", timeout);
                        }

                        let response = builder.body(Full::new(body_bytes)).unwrap();
                        Ok::<_, hyper::Error>(response)
                    }
                });

                if let Err(e) = builder.serve_connection(io, service).await
                    && !format!("{}", e).contains("connection closed")
                {
                    eprintln!("gRPC echo backend error: {}", e);
                }
            });
        }
    });

    (port, hits, handle)
}

/// Build the gateway binary. Thin wrapper over the shared
/// [`crate::common::ensure_gateway_built`] so this file's tests share the
/// same `OnceLock` memoization and `FERRUM_SKIP_GATEWAY_BUILD=1` contract as
/// the [`crate::common::TestGateway`] builder.
fn build_gateway() -> Result<(), Box<dyn std::error::Error>> {
    crate::common::ensure_gateway_built().map_err(|e| -> Box<dyn std::error::Error> { e })
}

fn start_gateway(
    config_path: &str,
    http_port: u16,
    admin_port: u16,
    identity: &crate::common::SpawnedGatewayIdentity,
) -> Result<crate::common::GatewayChildGuard, Box<dyn std::error::Error>> {
    let mut command = std::process::Command::new(crate::common::gateway_binary_path());
    crate::common::configure_coverage_gateway_command(&mut command);
    // Ownership proof for this exact child (issue #3428 / #2132 / #7076): a
    // per-attempt admin JWT secret/issuer and metrics bearer token that no
    // foreign gateway can answer for.
    identity.apply_to_command(&mut command);
    // Keep any managed-TLS store out of the checkout (issue #5706): the config
    // file lives in the test's TempDir, which outlives this child.
    let managed_store = std::path::Path::new(config_path).with_file_name("managed-tls");
    command
        .arg("run")
        .env("FERRUM_MODE", "file")
        .env("FERRUM_FILE_CONFIG_PATH", config_path)
        .env("FERRUM_PROXY_HTTP_PORT", http_port.to_string())
        .env("FERRUM_ADMIN_HTTP_PORT", admin_port.to_string())
        .env("FERRUM_TLS_MANAGED_STORE_PATH", &managed_store)
        // Disable pool warmup so backend-hit witnesses stay aligned with client
        // traffic (HEAD / is also hostile to this h2c gRPC echo fixture).
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .env("RUST_LOG", "ferrum_edge=debug")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    Ok(crate::common::GatewayChildGuard::new(command.spawn()?))
}

async fn send_grpc_request(
    gateway_addr: &str,
    path: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> Result<(u16, HashMap<String, String>, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
    use hyper::client::conn::http2;

    let addr: SocketAddr = gateway_addr.parse()?;
    let stream = tokio::net::TcpStream::connect(addr).await?;
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);

    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), io).await?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            eprintln!("Client h2 connection error: {}", e);
        }
    });

    let mut req_builder = Request::builder()
        .method("POST")
        .uri(format!("http://{addr}{path}"))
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

    let body_bytes = response
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes().to_vec())
        .unwrap_or_default();

    Ok((status, headers, body_bytes))
}

/// Prove *this* child owns its admin/proxy listeners before returning.
///
/// Bare unauthenticated `/health` + TCP accept is not identity (issue #2132):
/// `free_port()` releases the reservation before the subprocess binds, so a
/// parallel test can claim the proxy port while this child's admin is briefly
/// up. File-mode proxy bind failure then exits the child, but a foreign TCP
/// listener on the proxy port plus any `/health` success still looked "ready".
///
/// Barrier (`TestGateway`'s JWT ownership path, via the shared
/// `wait_for_owned_gateway_identity` + `wait_for_child_tcp_accept`):
/// 1. `Child::try_wait` before every probe and after a successful one, in both
///    stages — a dead child consumes the attempt.
/// 2. Authenticated `/health` detail tier for this attempt's bearer token with
///    `ready: true` (flips only after every listener bind, including proxy),
///    AND HTTP 200 from JWT-only `GET /proxies` under this attempt's admin JWT.
///    `/health` detail alone can be granted to a foreign gateway by
///    `FERRUM_METRICS_ALLOWED_CIDRS`; the per-attempt JWT cannot (issue #7076).
/// 3. TCP connect to the proxy port after identity is proven.
async fn wait_for_owned_gateway(
    child: &mut std::process::Child,
    admin_port: u16,
    identity: &crate::common::SpawnedGatewayIdentity,
    gateway_port: u16,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
    let deadline = std::time::Instant::now() + STARTUP_TIMEOUT;
    crate::common::wait_for_owned_gateway_identity(child, admin_port, identity, STARTUP_TIMEOUT)
        .await?;
    crate::common::wait_for_child_tcp_accept(child, gateway_port, deadline).await
}

async fn start_gateway_with_retry(
    config_path: &str,
) -> (crate::common::GatewayChildGuard, u16, u16) {
    const MAX_ATTEMPTS: u32 = 3;
    for attempt in 1..=MAX_ATTEMPTS {
        let gateway_port = free_port().await;
        let admin_port = free_port().await;
        let identity = crate::common::SpawnedGatewayIdentity::mint("grpc-plugins");

        let mut child = match start_gateway(config_path, gateway_port, admin_port, &identity) {
            Ok(c) => c,
            Err(e) => {
                eprintln!(
                    "Gateway spawn attempt {}/{} failed: {}",
                    attempt, MAX_ATTEMPTS, e
                );
                if attempt < MAX_ATTEMPTS {
                    sleep(Duration::from_secs(1)).await;
                }
                continue;
            }
        };

        match wait_for_owned_gateway(child.child_mut(), admin_port, &identity, gateway_port).await {
            Ok(()) => return (child, gateway_port, admin_port),
            Err(e) => {
                eprintln!(
                    "Gateway ownership check attempt {}/{} failed: {}",
                    attempt, MAX_ATTEMPTS, e
                );
                child.shutdown();
                if attempt < MAX_ATTEMPTS {
                    sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }
    panic!("Gateway did not start after {} attempts", MAX_ATTEMPTS);
}

// ============================================================================
// Config writers
// ============================================================================

/// Write config with grpc_method_router plugin: allow_methods only.
fn write_method_router_allow_config(config_path: &std::path::Path, backend_port: u16) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "grpc-router-proxy"
    listen_path: "/"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {backend_port}
    strip_listen_path: false
    auth_mode: single
    plugins:
      - plugin_config_id: "grpc-method-router"

consumers: []

plugin_configs:
  - id: "grpc-method-router"
    plugin_name: "grpc_method_router"
    scope: proxy
    proxy_id: "grpc-router-proxy"
    enabled: true
    config:
      allow_methods:
        - "my.EchoService/Echo"
        - "my.EchoService/Ping"
"#
    );

    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

/// Write config with grpc_method_router plugin: deny_methods.
fn write_method_router_deny_config(config_path: &std::path::Path, backend_port: u16) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "grpc-router-proxy"
    listen_path: "/"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {backend_port}
    strip_listen_path: false
    auth_mode: single
    plugins:
      - plugin_config_id: "grpc-method-router"

consumers: []

plugin_configs:
  - id: "grpc-method-router"
    plugin_name: "grpc_method_router"
    scope: proxy
    proxy_id: "grpc-router-proxy"
    enabled: true
    config:
      deny_methods:
        - "my.EchoService/Forbidden"
"#
    );

    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

/// Write a prefixed route whose client-visible path becomes a canonical gRPC
/// method only after listen-path stripping.
fn write_method_router_prefix_strip_config(config_path: &std::path::Path, backend_port: u16) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "grpc-router-proxy"
    listen_path: "/prefix"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {backend_port}
    strip_listen_path: true
    auth_mode: single
    plugins:
      - plugin_config_id: "grpc-method-router"

consumers: []

plugin_configs:
  - id: "grpc-method-router"
    plugin_name: "grpc_method_router"
    scope: proxy
    proxy_id: "grpc-router-proxy"
    enabled: true
    config:
      deny_methods:
        - "pkg.Svc/Denied"
"#
    );

    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

/// Write a route where mesh_route_dispatch rewrites an allowed public method
/// to a backend method denied by grpc_method_router.
fn write_method_router_mesh_rewrite_config(config_path: &std::path::Path, backend_port: u16) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "grpc-router-proxy"
    listen_path: "/"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {backend_port}
    strip_listen_path: false
    auth_mode: single
    plugins:
      - plugin_config_id: "grpc-method-router"
      - plugin_config_id: "mesh-route-dispatch"

consumers: []

plugin_configs:
  - id: "grpc-method-router"
    plugin_name: "grpc_method_router"
    scope: proxy
    proxy_id: "grpc-router-proxy"
    enabled: true
    config:
      deny_methods:
        - "admin.Service/Delete"
  - id: "mesh-route-dispatch"
    plugin_name: "mesh_route_dispatch"
    scope: proxy
    proxy_id: "grpc-router-proxy"
    enabled: true
    config:
      rules:
        - match:
            uri:
              exact: "/public.Service/Allowed"
          destination:
            backend_host: "127.0.0.1"
            backend_port: {backend_port}
          rewrite:
            uri: "/admin.Service/Delete"
"#
    );

    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

/// Write config with grpc_method_router plugin: per-method rate limiting.
fn write_method_router_ratelimit_config(config_path: &std::path::Path, backend_port: u16) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "grpc-router-proxy"
    listen_path: "/"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {backend_port}
    strip_listen_path: false
    auth_mode: single
    plugins:
      - plugin_config_id: "grpc-method-router"

consumers: []

plugin_configs:
  - id: "grpc-method-router"
    plugin_name: "grpc_method_router"
    scope: proxy
    proxy_id: "grpc-router-proxy"
    enabled: true
    config:
      method_rate_limits:
        "my.EchoService/Limited":
          max_requests: 3
          window_seconds: 60
"#
    );

    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

/// Write config with grpc_deadline plugin.
fn write_deadline_config(
    config_path: &std::path::Path,
    backend_port: u16,
    max_deadline_ms: Option<u64>,
    default_deadline_ms: Option<u64>,
) {
    let max_line = max_deadline_ms
        .map(|v| format!("      max_deadline_ms: {v}"))
        .unwrap_or_default();
    let default_line = default_deadline_ms
        .map(|v| format!("      default_deadline_ms: {v}"))
        .unwrap_or_default();

    let config = format!(
        r#"
version: "1"
proxies:
  - id: "grpc-deadline-proxy"
    listen_path: "/"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {backend_port}
    strip_listen_path: false
    auth_mode: single
    plugins:
      - plugin_config_id: "grpc-deadline"

consumers: []

plugin_configs:
  - id: "grpc-deadline"
    plugin_name: "grpc_deadline"
    scope: proxy
    proxy_id: "grpc-deadline-proxy"
    enabled: true
    config:
{max_line}
{default_line}
"#
    );

    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

/// Write config with response_size_limiting plugin for gRPC responses.
fn write_response_size_limit_config(config_path: &std::path::Path, backend_port: u16) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "grpc-size-limit-proxy"
    listen_path: "/"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {backend_port}
    strip_listen_path: false
    auth_mode: single
    plugins:
      - plugin_config_id: "grpc-response-size-limit"

consumers: []

plugin_configs:
  - id: "grpc-response-size-limit"
    plugin_name: "response_size_limiting"
    scope: proxy
    proxy_id: "grpc-size-limit-proxy"
    enabled: true
    config:
      max_bytes: 4
      require_buffered_check: true
"#
    );

    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

fn write_jwks_access_control_config(
    config_path: &std::path::Path,
    backend_port: u16,
    jwks: &serde_json::Value,
) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "grpc-jwks-acl-proxy"
    listen_path: "/"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {backend_port}
    strip_listen_path: false
    auth_mode: single
    plugins:
      - plugin_config_id: "grpc-jwks-auth"
      - plugin_config_id: "grpc-access-control"

consumers: []

plugin_configs:
  - id: "grpc-jwks-auth"
    plugin_name: "jwks_auth"
    scope: proxy
    proxy_id: "grpc-jwks-acl-proxy"
    enabled: true
    config:
      providers:
        - jwks: {jwks}
  - id: "grpc-access-control"
    plugin_name: "access_control"
    scope: proxy
    proxy_id: "grpc-jwks-acl-proxy"
    enabled: true
    config:
      allowed_consumers:
        - "mapped-admin"
"#
    );

    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

// ============================================================================
// grpc_method_router tests
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_grpc_access_control_distinguishes_authorization_from_missing_identity() {
    let (backend_port, echo_handle) = start_grpc_echo_backend().await;

    let private_key_pem = include_bytes!("../fixtures/test_rsa_private.pem");
    let public_key_pem = include_bytes!("../fixtures/test_rsa_public.pem");
    let jwks = build_rsa_jwks_from_pem(public_key_pem);
    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_jwks_access_control_config(&config_path, backend_port, &jwks);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;
    let gateway_addr = format!("127.0.0.1:{gateway_port}");

    let now = UtcTimestamp::now();
    let token = create_rs256_token(
        &json!({
            "sub": "authenticated-external-user",
            "iat": now.unix_timestamp(),
            "exp": (now.checked_add(::time::SignedDuration::seconds(3600)).unwrap()).unix_timestamp()
        }),
        private_key_pem,
    );
    let authorization = format!("Bearer {token}");
    let (status, headers, body) = send_grpc_request(
        &gateway_addr,
        "/my.EchoService/Echo",
        b"",
        &[("authorization", authorization.as_str())],
    )
    .await
    .expect("authenticated-but-unmapped gRPC request should complete");
    assert_eq!(status, 200);
    assert!(body.is_empty(), "ACL denial must be trailers-only");
    assert_eq!(
        headers.get("grpc-status").map(String::as_str),
        Some("7"),
        "authenticated-but-unmapped ACL denial must be PERMISSION_DENIED"
    );

    let (status, headers, body) =
        send_grpc_request(&gateway_addr, "/my.EchoService/Echo", b"", &[])
            .await
            .expect("missing-identity gRPC request should complete");
    assert_eq!(status, 200);
    assert!(
        body.is_empty(),
        "missing-identity rejection must be trailers-only"
    );
    assert_eq!(
        headers.get("grpc-status").map(String::as_str),
        Some("16"),
        "missing identity must be UNAUTHENTICATED"
    );

    gateway.shutdown();
    echo_handle.abort();
}

/// Allowed method passes through, disallowed method is rejected with PERMISSION_DENIED.
#[ignore]
#[tokio::test]
async fn test_grpc_method_router_allow_list() {
    let (backend_port, echo_handle) = start_grpc_echo_backend().await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_method_router_allow_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let gateway_addr = format!("127.0.0.1:{}", gateway_port);

    // Allowed method should succeed
    let (status, headers, _body) =
        send_grpc_request(&gateway_addr, "/my.EchoService/Echo", b"", &[])
            .await
            .expect("Allowed method should succeed");

    assert_eq!(status, 200, "Allowed gRPC method should return HTTP 200");
    assert_eq!(
        headers.get("grpc-status").map(|s| s.as_str()),
        Some("0"),
        "Allowed method should get grpc-status OK"
    );

    // Disallowed method should be rejected
    let (status2, headers2, body2) =
        send_grpc_request(&gateway_addr, "/my.EchoService/NotAllowed", b"", &[])
            .await
            .expect("Disallowed method request should complete");

    assert_eq!(status2, 200, "gRPC method rejection should return HTTP 200");
    assert!(
        body2.is_empty(),
        "gRPC method rejection should be trailers-only"
    );
    assert_eq!(
        headers2.get("grpc-status").map(|s| s.as_str()),
        Some("7"),
        "Disallowed method should map to grpc-status 7 (PERMISSION_DENIED)"
    );
    assert!(
        headers2
            .get("grpc-message")
            .is_some_and(|msg| msg.contains("not permitted")),
        "gRPC rejection should preserve the plugin message"
    );

    gateway.shutdown();
    echo_handle.abort();
    println!("test_grpc_method_router_allow_list PASSED");
}

/// Deny list blocks specific method, allows others through.
#[ignore]
#[tokio::test]
async fn test_grpc_method_router_deny_list() {
    let (backend_port, echo_handle) = start_grpc_echo_backend().await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_method_router_deny_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let gateway_addr = format!("127.0.0.1:{}", gateway_port);

    // Non-denied method should pass through
    let (status, headers, _body) =
        send_grpc_request(&gateway_addr, "/my.EchoService/Echo", b"", &[])
            .await
            .expect("Non-denied method should succeed");

    assert_eq!(status, 200);
    assert_eq!(
        headers.get("grpc-status").map(|s| s.as_str()),
        Some("0"),
        "Non-denied method should succeed"
    );

    // Denied method should be blocked
    let (status2, _headers2, body2) =
        send_grpc_request(&gateway_addr, "/my.EchoService/Forbidden", b"", &[])
            .await
            .expect("Denied method request should complete");

    assert_eq!(status2, 200, "gRPC method rejection should return HTTP 200");
    assert!(
        body2.is_empty(),
        "gRPC method rejection should be trailers-only"
    );
    assert_eq!(
        _headers2.get("grpc-status").map(|s| s.as_str()),
        Some("7"),
        "Denied method should map to grpc-status 7 (PERMISSION_DENIED)"
    );
    assert!(
        _headers2
            .get("grpc-message")
            .is_some_and(|msg| msg.contains("not permitted")),
        "Denied method should preserve the plugin message"
    );

    gateway.shutdown();
    echo_handle.abort();
    println!("test_grpc_method_router_deny_list PASSED");
}

/// A deny/rate policy must see the method produced by listen-prefix stripping,
/// not fail open because the client-visible path contains an extra segment.
#[ignore]
#[tokio::test]
async fn test_grpc_method_router_enforces_stripped_backend_method() {
    let (backend_port, echo_handle) = start_grpc_echo_backend().await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_method_router_prefix_strip_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;
    let gateway_addr = format!("127.0.0.1:{}", gateway_port);

    let (status, headers, body) =
        send_grpc_request(&gateway_addr, "/prefix/pkg.Svc/Denied", b"", &[])
            .await
            .expect("Denied prefixed method request should complete");
    assert_eq!(status, 200);
    assert!(body.is_empty(), "gRPC rejection should be trailers-only");
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("7"));

    let (_status, allowed_headers, _body) =
        send_grpc_request(&gateway_addr, "/prefix/pkg.Svc/Allowed", b"", &[])
            .await
            .expect("Allowed prefixed method should reach the backend");
    assert_eq!(
        allowed_headers.get("x-echo-path").map(String::as_str),
        Some("/pkg.Svc/Allowed")
    );

    gateway.shutdown();
    echo_handle.abort();
}

/// A later mesh URI rewrite cannot turn an allowed client method into a denied
/// backend method after grpc_method_router has already made its decision.
#[ignore]
#[tokio::test]
async fn test_grpc_method_router_enforces_mesh_rewritten_backend_method() {
    let (backend_port, echo_handle) = start_grpc_echo_backend().await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_method_router_mesh_rewrite_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;
    let gateway_addr = format!("127.0.0.1:{}", gateway_port);

    let (status, headers, body) =
        send_grpc_request(&gateway_addr, "/public.Service/Allowed", b"", &[])
            .await
            .expect("Rewritten denied method request should complete");
    assert_eq!(status, 200);
    assert!(body.is_empty(), "gRPC rejection should be trailers-only");
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("7"));

    gateway.shutdown();
    echo_handle.abort();
}

/// Per-method rate limiting enforces request limits.
#[ignore]
#[tokio::test]
async fn test_grpc_method_router_rate_limiting() {
    let (backend_port, backend_hits, echo_handle) = start_grpc_echo_backend_with_hits().await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_method_router_ratelimit_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let gateway_addr = format!("127.0.0.1:{}", gateway_port);

    // Send 3 requests (within limit) — all should succeed and reach the backend.
    for i in 0..3 {
        let (status, headers, _body) =
            send_grpc_request(&gateway_addr, "/my.EchoService/Limited", b"", &[])
                .await
                .unwrap_or_else(|e| panic!("Request {} should succeed: {}", i, e));

        assert_eq!(status, 200, "Request {} within limit should return 200", i);
        assert_eq!(
            headers.get("grpc-status").map(|s| s.as_str()),
            Some("0"),
            "Request {} within limit should succeed",
            i
        );
        assert_eq!(
            backend_hits.limited(),
            i + 1,
            "Request {} within limit must reach the owned backend",
            i
        );
    }

    // 4th request should be rate-limited before the backend.
    let (status, headers, body) =
        send_grpc_request(&gateway_addr, "/my.EchoService/Limited", b"", &[])
            .await
            .expect("Rate-limited request should complete");

    assert_eq!(status, 200, "gRPC rate limiting should return HTTP 200");
    assert!(
        body.is_empty(),
        "gRPC rate limiting should be trailers-only"
    );
    assert_eq!(
        headers.get("grpc-status").map(|s| s.as_str()),
        Some("8"),
        "Rate-limited method should map to grpc-status 8 (RESOURCE_EXHAUSTED)"
    );
    assert!(
        headers
            .get("grpc-message")
            .is_some_and(|msg| msg.contains("Rate limit exceeded")),
        "Rate limit rejection should preserve the plugin message"
    );
    assert_eq!(
        backend_hits.limited(),
        3,
        "Rate-limited fourth call must not reach the backend"
    );

    // Non-rate-limited method should still work and reach the backend.
    let (status2, headers2, _body2) =
        send_grpc_request(&gateway_addr, "/my.EchoService/Echo", b"", &[])
            .await
            .expect("Non-limited method should succeed");

    assert_eq!(
        status2, 200,
        "Non-limited method should not be affected by rate limit"
    );
    assert_eq!(
        headers2.get("grpc-status").map(|s| s.as_str()),
        Some("0"),
        "Non-limited method should succeed"
    );
    assert_eq!(
        backend_hits.echo(),
        1,
        "Non-limited method must reach the owned backend"
    );
    assert_eq!(
        backend_hits.limited(),
        3,
        "Non-limited method must not increment the Limited witness"
    );

    gateway.shutdown();
    echo_handle.abort();
    println!("test_grpc_method_router_rate_limiting PASSED");
}

/// Route response ceilings are translated into gRPC trailers-only errors.
#[ignore]
#[tokio::test]
async fn test_grpc_response_size_limiting_returns_grpc_error() {
    let (backend_port, echo_handle) = start_grpc_echo_backend().await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_response_size_limit_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let gateway_addr = format!("127.0.0.1:{}", gateway_port);
    let (status, headers, body) =
        send_grpc_request(&gateway_addr, "/my.EchoService/Echo", b"1234567890", &[])
            .await
            .expect("Size-limited request should complete");

    assert_eq!(
        status, 200,
        "gRPC response rejection should return HTTP 200"
    );
    assert!(
        body.is_empty(),
        "gRPC response rejection should be trailers-only"
    );
    assert_eq!(
        headers.get("grpc-status").map(|s| s.as_str()),
        Some("8"),
        "Gateway response-size rejection should map to grpc-status 8 (RESOURCE_EXHAUSTED)"
    );
    assert!(
        headers
            .get("grpc-message")
            .is_some_and(|msg| msg.contains("Resource exhausted")),
        "gRPC response rejection should expose the bounded generic resource message"
    );

    gateway.shutdown();
    echo_handle.abort();
    println!("test_grpc_response_size_limiting_returns_grpc_error PASSED");
}

// ============================================================================
// grpc_deadline tests
// ============================================================================

/// Default deadline is injected when client omits grpc-timeout.
#[ignore]
#[tokio::test]
async fn test_grpc_deadline_default_injection() {
    let (backend_port, echo_handle) = start_grpc_echo_backend().await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_deadline_config(&config_path, backend_port, None, Some(5000));

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let gateway_addr = format!("127.0.0.1:{}", gateway_port);

    // Send request WITHOUT grpc-timeout — plugin should inject default
    let (status, headers, _body) =
        send_grpc_request(&gateway_addr, "/my.EchoService/Echo", b"", &[])
            .await
            .expect("Request should succeed");

    assert_eq!(status, 200);
    assert_eq!(
        headers.get("grpc-status").map(|s| s.as_str()),
        Some("0"),
        "Request should succeed"
    );

    // Backend should have received a grpc-timeout header (default deadline injected)
    assert!(
        headers.contains_key("x-echo-grpc-timeout"),
        "Backend should receive grpc-timeout header from deadline plugin (default injection)"
    );
    let timeout_val = headers.get("x-echo-grpc-timeout").unwrap();
    assert!(
        timeout_val.contains("m") || timeout_val.contains("S"),
        "grpc-timeout should be in milliseconds or seconds, got: {}",
        timeout_val
    );

    gateway.shutdown();
    echo_handle.abort();
    println!("test_grpc_deadline_default_injection PASSED");
}

/// Client grpc-timeout is forwarded when within max_deadline_ms.
#[ignore]
#[tokio::test]
async fn test_grpc_deadline_passthrough() {
    let (backend_port, echo_handle) = start_grpc_echo_backend().await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_deadline_config(&config_path, backend_port, Some(30000), None);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let gateway_addr = format!("127.0.0.1:{}", gateway_port);

    // Send request WITH grpc-timeout within max — should be forwarded
    let (status, headers, _body) = send_grpc_request(
        &gateway_addr,
        "/my.EchoService/Echo",
        b"",
        &[("grpc-timeout", "10000m")], // 10 seconds in milliseconds
    )
    .await
    .expect("Request should succeed");

    assert_eq!(status, 200);
    assert_eq!(headers.get("grpc-status").map(|s| s.as_str()), Some("0"),);

    // Backend should receive the grpc-timeout
    assert!(
        headers.contains_key("x-echo-grpc-timeout"),
        "Backend should receive forwarded grpc-timeout"
    );

    gateway.shutdown();
    echo_handle.abort();
    println!("test_grpc_deadline_passthrough PASSED");
}

/// Client grpc-timeout exceeding max_deadline_ms is clamped.
#[ignore]
#[tokio::test]
async fn test_grpc_deadline_clamped_to_max() {
    let (backend_port, echo_handle) = start_grpc_echo_backend().await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    // max_deadline_ms=5000 (5 seconds)
    write_deadline_config(&config_path, backend_port, Some(5000), None);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let gateway_addr = format!("127.0.0.1:{}", gateway_port);

    // Send request with grpc-timeout of 60 seconds — should be clamped to 5s
    let (status, headers, _body) = send_grpc_request(
        &gateway_addr,
        "/my.EchoService/Echo",
        b"",
        &[("grpc-timeout", "60S")], // 60 seconds — way over max
    )
    .await
    .expect("Request should succeed (clamped, not rejected)");

    assert_eq!(status, 200);
    assert_eq!(
        headers.get("grpc-status").map(|s| s.as_str()),
        Some("0"),
        "Clamped deadline should still allow request through"
    );

    // Backend should receive a grpc-timeout that was clamped to max
    let timeout_val = headers
        .get("x-echo-grpc-timeout")
        .expect("Backend should receive clamped grpc-timeout");

    // The clamped value should be 5000m (5000 milliseconds) or equivalent
    // Parse the numeric part to verify it's <= 5000ms
    let numeric: String = timeout_val
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let unit: String = timeout_val
        .chars()
        .skip_while(|c| c.is_ascii_digit())
        .collect();
    let timeout_ms: u64 = match unit.as_str() {
        "H" => numeric.parse::<u64>().unwrap_or(0) * 3_600_000,
        "M" => numeric.parse::<u64>().unwrap_or(0) * 60_000,
        "S" => numeric.parse::<u64>().unwrap_or(0) * 1_000,
        "m" => numeric.parse::<u64>().unwrap_or(0),
        "u" => numeric.parse::<u64>().unwrap_or(0) / 1_000,
        "n" => numeric.parse::<u64>().unwrap_or(0) / 1_000_000,
        _ => panic!("Unknown grpc-timeout unit: {}", unit),
    };

    assert!(
        timeout_ms <= 5000,
        "Clamped timeout should be <= 5000ms, got {}ms (raw: {})",
        timeout_ms,
        timeout_val
    );
    assert!(
        timeout_ms > 0,
        "Clamped timeout should be > 0ms, got {}ms",
        timeout_ms
    );

    gateway.shutdown();
    echo_handle.abort();
    println!("test_grpc_deadline_clamped_to_max PASSED");
}

/// Start a plain HTTP/1.1 backend that answers every request `200` with the
/// body `plain-ok`, so a route's plain HTTP outcome is an exact status.
async fn start_plain_http_backend() -> (u16, tokio::task::JoinHandle<()>) {
    let reservation = reserve_port()
        .await
        .expect("Failed to reserve plain HTTP backend port");
    let port = reservation.port;
    let listener = reservation.into_listener();
    let handle = tokio::spawn(async move {
        loop {
            let (stream, _addr) = match listener.accept().await {
                Ok(conn) => conn,
                Err(_) => break,
            };
            tokio::spawn(async move {
                let service = service_fn(|_req: Request<Incoming>| async {
                    let body = Full::new(Bytes::from_static(b"plain-ok"));
                    Ok::<_, hyper::Error>(Response::new(body))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (port, handle)
}

/// Write one raw HTTP/1.1 `request` to the gateway and return the response
/// status. Raw so the test controls the exact framing headers.
async fn raw_http1_status(gateway_port: u16, request: &str) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", gateway_port))
        .await
        .expect("connect to gateway");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    let mut head = Vec::new();
    let mut buf = [0_u8; 1024];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf))
            .await
            .expect("response within deadline")
            .expect("read response");
        assert!(read > 0, "gateway closed before answering the request");
        head.extend_from_slice(&buf[..read]);
    }
    let head = String::from_utf8_lossy(&head);
    head.split(' ')
        .nth(1)
        .and_then(|status| status.parse().ok())
        .unwrap_or_else(|| panic!("malformed response: {head}"))
}

/// Send an HTTP/1.1 WebSocket upgrade request and return the response status.
async fn websocket_upgrade_status(gateway_port: u16, path: &str) -> u16 {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{gateway_port}\r\nConnection: Upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    raw_http1_status(gateway_port, &request).await
}

/// A gRPC-Web message frame carrying `payload`.
fn grpc_web_frame(payload: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(payload.len() + 5);
    framed.push(0x00);
    framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    framed.extend_from_slice(payload);
    framed
}

/// A route configured with `grpc_method_router` is gRPC-intended (issue
/// #6110). Plain HTTP and WebSocket requests, which would skip that gRPC-only
/// admission policy, are refused before any plugin runs. Browser gRPC-Web is
/// unaffected: its bodiless CORS preflight reaches the `cors` plugin, and the
/// gRPC-Web call runs the method policy. A preflight with a body, one on a
/// route without a preflight-answering `cors`, and one `cors` forwards are all
/// refused, never sent upstream. A gRPC-only plugin that is not admission
/// policy (`grpc_deadline`) lets plain HTTP through.
#[ignore]
#[tokio::test]
async fn test_grpc_plugins_on_plain_http_requests() {
    const ORIGIN: &str = "https://app.example.com";
    let (backend_port, hits, echo_handle) = start_grpc_echo_backend_with_hits().await;
    let (plain_port, plain_handle) = start_plain_http_backend().await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");

    let config = format!(
        r#"
version: "1"
proxies:
  - id: "grpc-intended-proxy"
    listen_path: "/api"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {backend_port}
    strip_listen_path: true
    auth_mode: single
    plugins:
      - plugin_config_id: "grpc-web"
      - plugin_config_id: "cors"
      - plugin_config_id: "grpc-method-router"
  - id: "grpc-no-cors-proxy"
    listen_path: "/no-cors"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {plain_port}
    strip_listen_path: true
    auth_mode: single
    plugins:
      - plugin_config_id: "no-cors-method-router"
  - id: "grpc-forward-cors-proxy"
    listen_path: "/forward-cors"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {plain_port}
    strip_listen_path: true
    auth_mode: single
    plugins:
      - plugin_config_id: "forward-cors"
      - plugin_config_id: "forward-cors-method-router"
  - id: "grpc-deadline-proxy"
    listen_path: "/deadline"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {plain_port}
    strip_listen_path: true
    auth_mode: single
    plugins:
      - plugin_config_id: "grpc-deadline"

consumers: []

plugin_configs:
  - id: "grpc-web"
    plugin_name: "grpc_web"
    scope: proxy
    proxy_id: "grpc-intended-proxy"
    enabled: true
    config: {{}}
  - id: "cors"
    plugin_name: "cors"
    scope: proxy
    proxy_id: "grpc-intended-proxy"
    enabled: true
    config:
      allowed_origins:
        - "{ORIGIN}"
      allowed_methods:
        - "POST"
      allowed_headers:
        - "content-type"
        - "x-grpc-web"
  - id: "grpc-method-router"
    plugin_name: "grpc_method_router"
    scope: proxy
    proxy_id: "grpc-intended-proxy"
    enabled: true
    config:
      allow_methods:
        - "my.EchoService/Echo"
  - id: "no-cors-method-router"
    plugin_name: "grpc_method_router"
    scope: proxy
    proxy_id: "grpc-no-cors-proxy"
    enabled: true
    config:
      allow_methods:
        - "my.EchoService/Echo"
  - id: "forward-cors"
    plugin_name: "cors"
    scope: proxy
    proxy_id: "grpc-forward-cors-proxy"
    enabled: true
    config:
      allowed_origins:
        - "{ORIGIN}"
      unmatched_preflights: "forward"
  - id: "forward-cors-method-router"
    plugin_name: "grpc_method_router"
    scope: proxy
    proxy_id: "grpc-forward-cors-proxy"
    enabled: true
    config:
      allow_methods:
        - "my.EchoService/Echo"
  - id: "grpc-deadline"
    plugin_name: "grpc_deadline"
    scope: proxy
    proxy_id: "grpc-deadline-proxy"
    enabled: true
    config:
      max_deadline_ms: 5000
"#
    );

    let mut file =
        std::fs::File::create(config_path.as_path()).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;
    let base = format!("http://127.0.0.1:{gateway_port}");

    let client = reqwest::Client::new();
    let refused = client
        .get(format!("{base}/api/test"))
        .send()
        .await
        .expect("HTTP request should complete");
    assert_eq!(
        refused.status().as_u16(),
        403,
        "a plain HTTP request must not skip the route's gRPC method policy"
    );
    let body = refused.text().await.expect("refusal body");
    assert!(
        body.contains("Request protocol not permitted on this route"),
        "unexpected refusal body: {body}"
    );

    assert_eq!(
        websocket_upgrade_status(gateway_port, "/api/ws").await,
        403,
        "a WebSocket upgrade must not skip the route's gRPC method policy"
    );

    // The browser's CORS preflight carries no gRPC Content-Type, so it is plain
    // HTTP, yet it must reach the cors plugin, which answers it locally.
    let preflight = client
        .request(
            reqwest::Method::OPTIONS,
            format!("{base}/api/my.EchoService/Echo"),
        )
        .header("origin", ORIGIN)
        .header("access-control-request-method", "POST")
        .header("access-control-request-headers", "content-type,x-grpc-web")
        .send()
        .await
        .expect("CORS preflight should complete");
    assert_eq!(
        preflight.status().as_u16(),
        204,
        "the CORS preflight must be answered by the cors plugin"
    );
    assert_eq!(
        preflight
            .headers()
            .get("access-control-allow-origin")
            .and_then(|value| value.to_str().ok()),
        Some(ORIGIN)
    );

    // The gRPC-Web call itself declares gRPC intent and runs the method policy.
    let grpc_web = client
        .post(format!("{base}/api/my.EchoService/Echo"))
        .header("origin", ORIGIN)
        .header("content-type", "application/grpc-web+proto")
        .header("x-grpc-web", "1")
        .body(grpc_web_frame(b"ping"))
        .send()
        .await
        .expect("gRPC-Web request should complete");
    assert_eq!(grpc_web.status().as_u16(), 200);
    assert!(
        grpc_web
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("application/grpc-web")),
        "the allowed gRPC-Web call must be translated: {:?}",
        grpc_web.headers()
    );
    let _ = grpc_web.bytes().await.expect("gRPC-Web body");
    assert_eq!(
        hits.echo(),
        1,
        "the allowed gRPC-Web call reaches the backend"
    );

    let denied = client
        .post(format!("{base}/api/my.EchoService/Limited"))
        .header("content-type", "application/grpc-web+proto")
        .header("x-grpc-web", "1")
        .body(grpc_web_frame(b"ping"))
        .send()
        .await
        .expect("gRPC-Web request should complete");
    let _ = denied.bytes().await.expect("gRPC-Web body");
    assert_eq!(
        hits.limited(),
        0,
        "grpc_method_router must refuse a gRPC-Web call outside its allow list"
    );

    // An exempted preflight must carry no body: a chunked one (even a
    // zero-length chunked body) and one with `Content-Length > 0` are refused.
    for framing in [
        "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "Content-Length: 5\r\n\r\nhello",
    ] {
        let request = format!(
            "OPTIONS /api/my.EchoService/Echo HTTP/1.1\r\nHost: 127.0.0.1:{gateway_port}\r\n\
             Origin: {ORIGIN}\r\nAccess-Control-Request-Method: POST\r\n{framing}"
        );
        assert_eq!(
            raw_http1_status(gateway_port, &request).await,
            403,
            "a CORS preflight with a body must not be exempt: {framing:?}"
        );
    }

    // No preflight-answering `cors` on the route: nothing may answer the
    // preflight, so it is refused rather than forwarded (the plain backend
    // would answer `200`).
    let no_cors = client
        .request(
            reqwest::Method::OPTIONS,
            format!("{base}/no-cors/my.EchoService/Echo"),
        )
        .header("origin", ORIGIN)
        .header("access-control-request-method", "POST")
        .send()
        .await
        .expect("CORS preflight should complete");
    assert_eq!(
        no_cors.status().as_u16(),
        403,
        "a preflight on a route without cors must not reach the backend"
    );

    // `cors` forwards a preflight from an unmatched origin under
    // `unmatched_preflights: forward`; an exempted preflight is never sent
    // upstream, so it is refused instead.
    let forwarded = client
        .request(
            reqwest::Method::OPTIONS,
            format!("{base}/forward-cors/my.EchoService/Echo"),
        )
        .header("origin", "https://other.example.com")
        .header("access-control-request-method", "POST")
        .send()
        .await
        .expect("CORS preflight should complete");
    assert_eq!(
        forwarded.status().as_u16(),
        403,
        "a preflight cors does not answer must not reach the backend"
    );
    let body = forwarded.text().await.expect("refusal body");
    assert!(
        body.contains("Request protocol not permitted on this route"),
        "unexpected refusal body: {body}"
    );

    let passed = client
        .get(format!("{base}/deadline/test"))
        .send()
        .await
        .expect("HTTP request should complete");
    assert_eq!(
        passed.status().as_u16(),
        200,
        "grpc_deadline is not admission policy, so plain HTTP is not refused"
    );
    assert_eq!(passed.text().await.expect("backend body"), "plain-ok");

    gateway.shutdown();
    echo_handle.abort();
    plain_handle.abort();
    println!("test_grpc_plugins_on_plain_http_requests PASSED");
}

/// Over HTTP/3 only the request stream proves that an exempted preflight has no
/// body. An empty DATA frame is no body, but it must not hide the body behind it
/// (issue #8236).
#[ignore]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_preflight_with_a_body_behind_an_empty_data_frame_is_refused() {
    const ORIGIN: &str = "https://app.example.com";
    let (backend_port, backend) = start_plain_http_backend().await;
    let mut proxy = base_proxy("http", backend_port);
    proxy["plugins"] = json!([
        {"plugin_config_id": "cors"},
        {"plugin_config_id": "grpc-method-router"},
    ]);
    let plugins = vec![
        json!({
            "id": "cors",
            "plugin_name": "cors",
            "scope": "proxy",
            "proxy_id": proxy["id"],
            "enabled": true,
            "config": {"allowed_origins": [ORIGIN], "allowed_methods": ["POST"]},
        }),
        json!({
            "id": "grpc-method-router",
            "plugin_name": "grpc_method_router",
            "scope": "proxy",
            "proxy_id": proxy["id"],
            "enabled": true,
            "config": {"allow_methods": ["echo.Echo/Upload"]},
        }),
    ];
    let (harness, https_port) = spawn_h3_gateway(gateway_yaml(proxy, plugins), &[]).await;
    let url = proxy_url(https_port, GRPC_PATH);
    let client = Http3Client::insecure().expect("H3 client");

    // The last request sends trailers and stays open: they end the body, but not
    // the stream.
    for (frames, stays_open, expected) in [
        (["", ""], false, 204),
        (["", "body"], false, 403),
        (["", ""], true, 403),
    ] {
        // Retried briefly while the QUIC listener comes up.
        let mut attempts = 0;
        let mut connection = loop {
            match client.connect(&url).await {
                Ok(connection) => break connection,
                Err(error) => {
                    attempts += 1;
                    assert!(attempts < 40, "the H3 connection never opened: {error}");
                    sleep(Duration::from_millis(250)).await;
                }
            }
        };
        let preflight = GetOptions::default()
            .method(http::Method::OPTIONS)
            .header("origin", ORIGIN)
            .header("access-control-request-method", "POST");
        let mut stream = connection
            .open_stream(&url, preflight, false)
            .await
            .expect("open the preflight");
        // A refusal may stop the request direction before it is complete.
        for data in frames {
            let _ = stream.send_data(data).await;
        }
        if stays_open {
            let trailers = http::HeaderMap::from_iter([(
                http::HeaderName::from_static("x-end"),
                http::HeaderValue::from_static("1"),
            )]);
            stream
                .send_request_trailers(trailers)
                .await
                .expect("send the trailers");
        } else {
            let _ = stream.finish().await;
        }

        let (status, _) = stream.recv_response().await.unwrap_or_else(|error| {
            panic!(
                "preflight with DATA {frames:?} got no response: {error}; logs:\n{}",
                harness.captured_combined().unwrap_or_default()
            )
        });
        assert_eq!(status.as_u16(), expected, "preflight with DATA {frames:?}");
        if expected == 403 {
            // The route-admission refusal, not a `cors` one.
            let body = stream.recv_body().await.expect("refusal body");
            let body = String::from_utf8_lossy(&body);
            assert!(
                body.contains("Request protocol not permitted on this route"),
                "unexpected refusal body: {body}"
            );
        }
    }
    backend.abort();
}
