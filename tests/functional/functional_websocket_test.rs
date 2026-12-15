//! Functional test for WebSocket proxying through Ferrum Edge.
//!
//! This test:
//! 1. Starts a local WebSocket echo server as the backend
//! 2. Starts the gateway in file mode with a ws:// proxy config
//! 3. Connects a WebSocket client through the gateway
//! 4. Verifies end-to-end echo round-trips for text and binary messages
//! 5. Tests plaintext (ws://), TLS (wss://), and HTTP/3 Extended CONNECT
//!    WebSocket connections
//! 6. Verifies configured WebSocket Origin allowlists across H1 Upgrade and
//!    H3 Extended CONNECT envelopes
//! 6. Exercises global WebSocket connection admission limits
//!    WebSocket connections, including the H3 WebSocket disablement toggle
//!
//! This test is marked with #[ignore] as it requires the binary to be built
//! and should be run with: cargo test --test functional_tests functional_websocket -- --ignored --nocapture

use crate::scaffolding::port_registry::TestSocket;

use futures_util::{SinkExt, StreamExt};
use http::StatusCode;
use std::io::Write;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::sleep;
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::scaffolding::ports::reserve_refused_tcp_port;
use crate::scaffolding::{H3WebSocketFrame, Http3Client, WebSocketOptions};
use ferrum_edge::time_compat::UtcTimestamp;

// ============================================================================
// Helpers
// ============================================================================

const WS_FRAME_LIMIT_UNDER_TEST: usize = 64;
const WS_OVERSIZE_FRAME_BYTES: usize = WS_FRAME_LIMIT_UNDER_TEST * 2;
const WS_H3_FRAME_LIMIT_UNDER_TEST: usize = 64;
const WS_H3_OVERSIZE_FRAME_BYTES: usize = WS_H3_FRAME_LIMIT_UNDER_TEST * 2;
const WS_JWT_SECRET: &str = "ws-jwt-functional-secret-32-bytes-minimum";

/// Lease a gateway port until the test process exits.
async fn free_port() -> u16 {
    crate::scaffolding::ports::unbound_port()
        .await
        .expect("lease test port")
}

/// Start a WebSocket echo server on the given port.
/// Echoes text messages with "Echo: " prefix and binary messages with "Echo binary: N bytes".
// The `Message::Ping(data)` arm consumes `data` (a `Bytes`) when forwarding
// to `Message::Pong(data)`. Collapsing into a match guard is rejected by the
// borrow checker (E0507) because variables bound in patterns cannot be moved
// from inside a pattern guard.
#[allow(clippy::collapsible_match)]
async fn start_ws_echo_server(port: u16) {
    start_ws_echo_server_with_subprotocol(port, None).await;
}

#[allow(clippy::collapsible_match, clippy::result_large_err)]
async fn start_ws_echo_server_with_subprotocol(
    port: u16,
    selected_subprotocol: Option<&'static str>,
) {
    let listener = TcpListener::bind_test(format!("127.0.0.1:{}", port))
        .await
        .expect("Failed to bind WS echo server");

    loop {
        if let Ok((stream, _addr)) = listener.accept().await {
            tokio::spawn(async move {
                let callback = move |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                                     mut resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                    if let Some(selected) = selected_subprotocol {
                        let offered = req
                            .headers()
                            .get("sec-websocket-protocol")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if offered.split(',').any(|v| v.trim() == selected) {
                            resp.headers_mut().insert(
                                "sec-websocket-protocol",
                                selected.parse().expect("valid subprotocol header"),
                            );
                        }
                    }
                    Ok(resp)
                };
                let ws_stream = match tokio_tungstenite::accept_hdr_async(stream, callback).await {
                    Ok(s) => s,
                    Err(_) => return,
                };

                let (mut sink, mut source) = ws_stream.split();

                while let Some(Ok(msg)) = source.next().await {
                    match msg {
                        Message::Text(text) => {
                            let echo = format!("Echo: {}", text);
                            if sink.send(Message::Text(echo.into())).await.is_err() {
                                break;
                            }
                        }
                        Message::Binary(data) => {
                            let echo = format!("Echo binary: {} bytes", data.len());
                            if sink.send(Message::Text(echo.into())).await.is_err() {
                                break;
                            }
                        }
                        Message::Ping(data) => {
                            if sink.send(Message::Pong(data)).await.is_err() {
                                break;
                            }
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            });
        }
    }
}

/// Backend that answers each Ping with exactly one explicit Pong (`auto_pong`
/// disabled so tungstenite does not queue a second local reply).
#[allow(clippy::collapsible_match)]
async fn start_ws_ping_responsive_server(port: u16) {
    use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

    let listener = TcpListener::bind_test(format!("127.0.0.1:{}", port))
        .await
        .expect("Failed to bind ping-responsive WS server");

    loop {
        if let Ok((stream, _addr)) = listener.accept().await {
            tokio::spawn(async move {
                let mut cfg = WebSocketConfig::default();
                cfg.auto_pong = false;
                let ws_stream =
                    match tokio_tungstenite::accept_async_with_config(stream, Some(cfg)).await {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                let (mut sink, mut source) = ws_stream.split();
                while let Some(Ok(msg)) = source.next().await {
                    match msg {
                        Message::Ping(data) => {
                            if sink.send(Message::Pong(data)).await.is_err() {
                                break;
                            }
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            });
        }
    }
}

/// Backend that never answers Ping (auto_pong disabled + ignore). Used to prove
/// the gateway does not locally auto-Pong when forwarding client→backend Ping.
#[allow(clippy::collapsible_match)]
async fn start_ws_silent_ping_server(port: u16) {
    use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

    let listener = TcpListener::bind_test(format!("127.0.0.1:{}", port))
        .await
        .expect("Failed to bind silent-ping WS server");

    loop {
        if let Ok((stream, _addr)) = listener.accept().await {
            tokio::spawn(async move {
                let mut cfg = WebSocketConfig::default();
                cfg.auto_pong = false;
                let ws_stream =
                    match tokio_tungstenite::accept_async_with_config(stream, Some(cfg)).await {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                let (mut sink, mut source) = ws_stream.split();
                while let Some(Ok(msg)) = source.next().await {
                    match msg {
                        Message::Text(text) => {
                            let echo = format!("Echo: {}", text);
                            if sink.send(Message::Text(echo.into())).await.is_err() {
                                break;
                            }
                        }
                        Message::Ping(_) | Message::Pong(_) => {
                            // Intentionally ignore — far side is unresponsive to Ping.
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            });
        }
    }
}

/// Backend that sends one Ping after accept and counts inbound Pongs. When
/// `auto_pong` is false the backend itself will not answer client Pings.
async fn start_ws_backend_ping_server(
    port: u16,
    auto_pong: bool,
    ping_payload: &'static [u8],
    pongs_received: Arc<AtomicUsize>,
) {
    use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

    let listener = TcpListener::bind_test(format!("127.0.0.1:{}", port))
        .await
        .expect("Failed to bind backend-ping WS server");

    loop {
        if let Ok((stream, _addr)) = listener.accept().await {
            let pongs_received = pongs_received.clone();
            tokio::spawn(async move {
                let mut cfg = WebSocketConfig::default();
                cfg.auto_pong = auto_pong;
                let ws_stream =
                    match tokio_tungstenite::accept_async_with_config(stream, Some(cfg)).await {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                let (mut sink, mut source) = ws_stream.split();
                if sink
                    .send(Message::Ping(ping_payload.to_vec().into()))
                    .await
                    .is_err()
                {
                    return;
                }
                while let Some(Ok(msg)) = source.next().await {
                    match msg {
                        Message::Pong(_) => {
                            pongs_received.fetch_add(1, Ordering::SeqCst);
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            });
        }
    }
}

/// Collect the next message, or `None` if `duration` elapses first.
async fn next_ws_message_within(
    ws: &mut (impl StreamExt<Item = Result<Message, WsError>> + Unpin),
    duration: Duration,
) -> Option<Result<Message, WsError>> {
    tokio::time::timeout(duration, ws.next())
        .await
        .unwrap_or_default()
}

/// Start a WebSocket probe backend that can report whether an oversized
/// client-to-backend frame reached it and can deliberately emit an oversized
/// backend-to-client frame.
#[allow(clippy::collapsible_match)]
async fn start_ws_frame_limit_probe_server(
    port: u16,
    client_oversize_frames: Arc<AtomicUsize>,
    server_oversize_frames: Arc<AtomicUsize>,
) {
    let listener = TcpListener::bind_test(format!("127.0.0.1:{}", port))
        .await
        .expect("Failed to bind WS frame-limit probe server");

    loop {
        if let Ok((stream, _addr)) = listener.accept().await {
            let client_oversize_frames = client_oversize_frames.clone();
            let server_oversize_frames = server_oversize_frames.clone();

            tokio::spawn(async move {
                let ws_stream = match tokio_tungstenite::accept_async(stream).await {
                    Ok(s) => s,
                    Err(_) => return,
                };

                let (mut sink, mut source) = ws_stream.split();

                while let Some(Ok(msg)) = source.next().await {
                    match msg {
                        Message::Text(text) => {
                            if text.len() > WS_FRAME_LIMIT_UNDER_TEST {
                                client_oversize_frames.fetch_add(1, Ordering::Relaxed);
                            }

                            if text.as_str() == "server-oversize" {
                                server_oversize_frames.fetch_add(1, Ordering::Relaxed);
                                let payload = "s".repeat(WS_OVERSIZE_FRAME_BYTES);
                                if sink.send(Message::Text(payload.into())).await.is_err() {
                                    break;
                                }
                                continue;
                            }

                            let echo = format!("Echo: {}", text);
                            if sink.send(Message::Text(echo.into())).await.is_err() {
                                break;
                            }
                        }
                        Message::Binary(data) => {
                            if data.len() > WS_FRAME_LIMIT_UNDER_TEST {
                                client_oversize_frames.fetch_add(1, Ordering::Relaxed);
                            }

                            let echo = format!("Echo binary: {} bytes", data.len());
                            if sink.send(Message::Text(echo.into())).await.is_err() {
                                break;
                            }
                        }
                        Message::Ping(data) => {
                            if sink.send(Message::Pong(data)).await.is_err() {
                                break;
                            }
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            });
        }
    }
}

/// Start a WebSocket probe backend that counts oversized client frames.
#[allow(clippy::collapsible_match)]
async fn start_ws_oversize_probe_server(port: u16, oversized_frames: Arc<AtomicUsize>) {
    let listener = TcpListener::bind_test(format!("127.0.0.1:{}", port))
        .await
        .expect("Failed to bind WS oversize probe server");

    loop {
        if let Ok((stream, _addr)) = listener.accept().await {
            let oversized_frames = oversized_frames.clone();
            tokio::spawn(async move {
                let ws_stream = match tokio_tungstenite::accept_async(stream).await {
                    Ok(s) => s,
                    Err(_) => return,
                };

                let (mut sink, mut source) = ws_stream.split();

                while let Some(Ok(msg)) = source.next().await {
                    match msg {
                        Message::Text(text) => {
                            if text.len() > WS_H3_FRAME_LIMIT_UNDER_TEST {
                                oversized_frames.fetch_add(1, Ordering::Relaxed);
                            }
                            let echo = format!("Echo: {}", text);
                            if sink.send(Message::Text(echo.into())).await.is_err() {
                                break;
                            }
                        }
                        Message::Binary(data) => {
                            if data.len() > WS_H3_FRAME_LIMIT_UNDER_TEST {
                                oversized_frames.fetch_add(1, Ordering::Relaxed);
                            }
                            let echo = format!("Echo binary: {} bytes", data.len());
                            if sink.send(Message::Text(echo.into())).await.is_err() {
                                break;
                            }
                        }
                        Message::Ping(data) => {
                            if sink.send(Message::Pong(data)).await.is_err() {
                                break;
                            }
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            });
        }
    }
}

async fn start_http_text_server(port: u16, body: &'static str) {
    let listener = TcpListener::bind_test(format!("127.0.0.1:{}", port))
        .await
        .expect("Failed to bind HTTP text server");

    loop {
        if let Ok((mut stream, _addr)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    }
}

/// Build the gateway binary. Thin wrapper over the shared
/// [`crate::common::ensure_gateway_built`] so this file's tests share the
/// same `OnceLock` memoization and `FERRUM_SKIP_GATEWAY_BUILD=1` contract as
/// the [`crate::common::TestGateway`] builder.
fn build_gateway() -> Result<(), Box<dyn std::error::Error>> {
    crate::common::ensure_gateway_built().map_err(|e| -> Box<dyn std::error::Error> { e })
}

/// Mint per-spawn-attempt admin credentials (issue #3428 / #7076).
///
/// Nothing here is a real secret — it exists only so two gateways started by two
/// parallel tests can never be mistaken for each other — but it is still handled
/// like one: it is never printed, and identity failures report why the probe
/// failed, never the credential.
fn mint_gateway_identity() -> crate::common::SpawnedGatewayIdentity {
    crate::common::SpawnedGatewayIdentity::mint("ws")
}

/// Spawn the gateway subprocess. Returns the child plus the admin HTTP port
/// that [`wait_for_owned_gateway`] probes for process identity.
fn start_gateway_with_extra_env(
    config_path: &str,
    http_port: u16,
    https_port: Option<u16>,
    tls_cert_path: Option<&str>,
    tls_key_path: Option<&str>,
    extra_env: &[(&str, &str)],
    identity: &crate::common::SpawnedGatewayIdentity,
) -> Result<(crate::common::GatewayChildGuard, u16, std::path::PathBuf), Box<dyn std::error::Error>>
{
    // Use a fresh admin HTTP port and disable admin HTTPS so parallel gateways
    // in the same functional shard never contend on the default admin ports
    // (9000/9443). Admin-listener bind failure aborts startup (fatal), which
    // would otherwise surface here as a spurious "gateway did not start" when an
    // unrelated parallel test holds the default port.
    //
    // The admin HTTP port must be a real port, never the `0` sentinel: `0`
    // disables the plaintext admin listener, and this file's readiness barrier
    // proves child identity through that listener. It is a registry handoff
    // outside the kernel's ephemeral source range (issue #7077 D4).
    let admin_http_port = crate::scaffolding::ports::unbound_tcp_port()?;
    let stderr_path =
        std::path::Path::new(config_path).with_extension(format!("gateway-{http_port}.stderr.log"));
    let stderr_file = std::fs::File::create(&stderr_path)?;
    let mut cmd = std::process::Command::new(crate::common::gateway_binary_path());
    crate::common::configure_coverage_gateway_command(&mut cmd);
    cmd.arg("run");
    cmd.env("FERRUM_MODE", "file")
        .env("FERRUM_FILE_CONFIG_PATH", config_path)
        .env("FERRUM_PROXY_HTTP_PORT", http_port.to_string())
        .env("FERRUM_ADMIN_HTTP_PORT", admin_http_port.to_string())
        .env("FERRUM_ADMIN_HTTPS_PORT", "0")
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        // Keep any managed-TLS store out of the checkout (issue #5706): the
        // config file lives in the test's TempDir, which outlives this child.
        .env(
            "FERRUM_TLS_MANAGED_STORE_PATH",
            std::path::Path::new(config_path).with_file_name("managed-tls"),
        )
        .env("RUST_LOG", "ferrum_edge=debug")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::from(stderr_file));

    if let Some(port) = https_port {
        cmd.env("FERRUM_PROXY_HTTPS_PORT", port.to_string())
            .env("FERRUM_ENABLE_HTTP3", "true");
    }
    if let Some(cert) = tls_cert_path {
        cmd.env("FERRUM_FRONTEND_TLS_CERT_PATH", cert);
    }
    if let Some(key) = tls_key_path {
        cmd.env("FERRUM_FRONTEND_TLS_KEY_PATH", key);
    }
    for (name, value) in extra_env {
        cmd.env(name, value);
    }
    // Ownership proof for this exact child (issue #3428 / #7076), applied last
    // so `extra_env` cannot replace it: a per-attempt admin JWT secret/issuer
    // and metrics bearer token no other gateway on the box can answer for. A
    // leaked parent-shell CIDR allowlist is scrubbed as well.
    identity.apply_to_command(&mut cmd);
    cmd.env_remove("FERRUM_METRICS_ALLOWED_CIDRS");

    Ok((
        crate::common::GatewayChildGuard::new(cmd.spawn()?),
        admin_http_port,
        stderr_path,
    ))
}

/// Include the bounded tail of the child log in startup failures. The previous
/// null stderr made deterministic config rejection look like a port-readiness
/// flake and multiplied one root cause across every fixture consumer.
fn gateway_startup_error(
    error: &str,
    stderr_path: &std::path::Path,
    identity: &crate::common::SpawnedGatewayIdentity,
) -> String {
    const MAX_LOG_CHARS: usize = 4_000;
    let Ok(stderr) = std::fs::read_to_string(stderr_path) else {
        return error.to_string();
    };
    let stderr = stderr
        .replace(&identity.observability_token, "[REDACTED]")
        .replace(&identity.jwt_secret, "[REDACTED]");
    let stderr = stderr.trim();
    if stderr.is_empty() {
        return error.to_string();
    }
    let tail = if stderr.chars().count() > MAX_LOG_CHARS {
        stderr
            .chars()
            .rev()
            .take(MAX_LOG_CHARS)
            .collect::<String>()
            .chars()
            .rev()
            .collect::<String>()
    } else {
        stderr.to_string()
    };
    format!("{error}; gateway stderr (tail): {tail}")
}

/// Write a YAML config file with a WebSocket proxy pointing to the given backend port.
///
/// Keep protocol-managed hop-by-hop/framing destinations (`Connection`,
/// `Upgrade`, `Content-Length`, …) out of `security_headers.set`: the plugin now
/// rejects those at construction, and their rejection matrix is covered by the
/// plugin unit tests.
///
/// The WebSocket negotiation names (`Sec-WebSocket-*`) are deliberately KEPT:
/// they are still admissible configuration, and stripping them at the WebSocket
/// response boundary is a separate production guarantee. Without these sentinel
/// values `assert_no_ws_transport_policy_values` would pass vacuously on both
/// successful handshakes and rejects.
fn write_ws_config(config_path: &std::path::Path, backend_port: u16) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "ws-echo-proxy"
    listen_path: "/ws-echo"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {}
    strip_listen_path: true

consumers: []
plugin_configs:
  - id: "plugin-security-headers-ws"
    plugin_name: "security_headers"
    config:
      hsts: true
      set:
        X-WS-Security: "gateway-enforced"
        Sec-WebSocket-Accept: "policy-must-not-escape"
        Sec-WebSocket-Protocol: "policy-must-not-escape"
      remove: ["server", "x-powered-by"]
    scope: global
    enabled: true
  - id: "plugin-correlation-id-ws"
    plugin_name: "correlation_id"
    config:
      header_name: X-Request-Id
      echo_downstream: true
    scope: global
    enabled: true
"#,
        backend_port
    );

    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

fn write_invalid_correlation_id_file_config(config_path: &std::path::Path, backend_port: u16) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "invalid-correlation-proxy"
    listen_path: "/invalid-correlation"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {}
    strip_listen_path: true

consumers: []
plugin_configs:
  - id: "invalid-correlation-plugin"
    plugin_name: "correlation_id"
    config: []
    scope: global
    enabled: true
"#,
        backend_port
    );
    let mut file = std::fs::File::create(config_path).expect("create invalid config file");
    file.write_all(config.as_bytes())
        .expect("write invalid config file");
}

/// Write a WebSocket config with a route-level method filter.
fn write_ws_method_config(config_path: &std::path::Path, backend_port: u16, allowed_method: &str) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "ws-method-reject-proxy"
    listen_path: "/ws-echo"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {}
    strip_listen_path: true
    allowed_methods:
      - {}

consumers: []
plugin_configs:
  - id: "plugin-security-headers-ws-method-reject"
    plugin_name: "security_headers"
    config:
      hsts: true
      set:
        X-WS-Security: "gateway-enforced"
        Sec-WebSocket-Accept: "policy-must-not-escape"
        Sec-WebSocket-Protocol: "policy-must-not-escape"
      remove: ["server", "x-powered-by"]
    scope: global
    enabled: true
"#,
        backend_port, allowed_method
    );

    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

/// Write a WebSocket route whose response-mock plugin owns both matching and
/// unmatched handshake responses before any backend connection is attempted.
fn write_ws_response_mock_config(config_path: &std::path::Path, backend_port: u16) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "ws-response-mock-proxy"
    listen_path: "/ws-mock"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {}
    strip_listen_path: true

consumers: []
plugin_configs:
  - id: "plugin-response-mock-ws"
    plugin_name: "response_mock"
    config:
      rules:
        - path: "/match"
          status_code: 418
          headers:
            content-type: "application/json"
            x-mock: "ws"
          body: '{{"mock":"ws-handshake"}}'
        - path: "/success"
          status_code: 200
          body: "would-claim-an-open-tunnel"
    scope: global
    enabled: true
"#,
        backend_port
    );

    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

/// Write a WebSocket config whose backend-admission limiter holds one permit
/// for the full upgraded session and rejects a concurrent second handshake.
fn write_ws_backend_admission_config(config_path: &std::path::Path, backend_port: u16) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "ws-admission-proxy"
    listen_path: "/ws-echo"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {}
    strip_listen_path: true

consumers: []
plugin_configs:
  - id: "plugin-ws-adaptive-concurrency"
    plugin_name: "adaptive_concurrency"
    config:
      min_limit: 1
      initial_limit: 1
      max_limit: 1
    scope: global
    enabled: true
  - id: "plugin-security-headers-ws-admission"
    plugin_name: "security_headers"
    config:
      hsts: true
      set:
        X-WS-Security: "gateway-enforced"
        X-WS-Reject-Order: "security-policy"
        Sec-WebSocket-Accept: "policy-must-not-escape"
        Sec-WebSocket-Protocol: "policy-must-not-escape"
      remove: ["server", "x-powered-by"]
    scope: global
    enabled: true
  - id: "plugin-correlation-id-ws-admission"
    plugin_name: "correlation_id"
    priority_override: 4090
    config:
      header_name: X-WS-Reject-Order
      echo_downstream: true
    scope: global
    enabled: true
"#,
        backend_port
    );

    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

/// Write a WebSocket config whose first failed backend dial opens the circuit
/// breaker. The second H3 Extended CONNECT is then rejected by the pre-handler
/// breaker branch before `handle_h3_websocket` owns the stream.
fn write_ws_circuit_breaker_config(config_path: &std::path::Path, backend_port: u16) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "ws-circuit-breaker-proxy"
    listen_path: "/ws-echo"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {}
    strip_listen_path: true
    backend_connect_timeout_ms: 200
    circuit_breaker:
      failure_threshold: 1
      success_threshold: 1
      timeout_seconds: 60
      failure_status_codes: [500, 502, 503, 504]
      trip_on_connection_errors: true

consumers: []
plugin_configs:
  - id: "plugin-security-headers-ws-circuit-breaker"
    plugin_name: "security_headers"
    config:
      hsts: true
      set:
        X-WS-Security: "gateway-enforced"
        Sec-WebSocket-Accept: "policy-must-not-escape"
        Sec-WebSocket-Key: "policy-must-not-escape"
        Sec-WebSocket-Version: "policy-must-not-escape"
        Sec-WebSocket-Protocol: "policy-must-not-escape"
        Sec-WebSocket-Extensions: "policy-must-not-escape"
      remove: ["server", "x-powered-by"]
    scope: global
    enabled: true
"#,
        backend_port
    );

    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

/// Write a YAML config with a WebSocket proxy protected by an Origin allowlist.
fn write_ws_origin_config(config_path: &std::path::Path, backend_port: u16) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "ws-origin-proxy"
    listen_path: "/ws-echo"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {}
    strip_listen_path: true
    allowed_ws_origins:
      - "https://app.example.com"

consumers: []
plugin_configs:
  - id: "plugin-security-headers-ws-origin"
    plugin_name: "security_headers"
    config:
      hsts: true
      set:
        X-WS-Security: "gateway-enforced"
        Sec-WebSocket-Accept: "policy-must-not-escape"
        Sec-WebSocket-Protocol: "policy-must-not-escape"
      remove: ["server", "x-powered-by"]
    scope: global
    enabled: true
"#,
        backend_port
    );

    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

/// Write a YAML config with strict global CORS but no WebSocket Origin gate.
fn write_ws_cors_without_origin_gate_config(config_path: &std::path::Path, backend_port: u16) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "ws-cors-proxy"
    listen_path: "/ws-cors"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {}
    strip_listen_path: true

consumers: []
plugin_configs:
  - id: "plugin-cors-ws-gap"
    plugin_name: "cors"
    config:
      allowed_origins:
        - "https://app.example.com"
      allow_credentials: true
    scope: global
    enabled: true
"#,
        backend_port
    );

    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

/// Write a YAML config with a WebSocket proxy protected by key_auth.
fn write_ws_auth_config(config_path: &std::path::Path, backend_port: u16) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "ws-secured-proxy"
    listen_path: "/ws-secure"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {}
    strip_listen_path: true
    auth_mode: single
    plugins:
      - plugin_config_id: "plugin-keyauth-ws"

consumers:
  - id: "consumer-ws-client"
    username: "ws-test-client"
    credentials:
      keyauth:
        - key: "ws-valid-api-key-112233"

plugin_configs:
  - id: "plugin-keyauth-ws"
    plugin_name: "key_auth"
    config:
      key_location: "header:x-api-key"
    scope: proxy
    proxy_id: "ws-secured-proxy"
    enabled: true
  - id: "plugin-security-headers-ws-auth"
    plugin_name: "security_headers"
    config:
      hsts: true
      set:
        X-WS-Security: "gateway-enforced"
        Sec-WebSocket-Accept: "policy-must-not-escape"
        Sec-WebSocket-Protocol: "policy-must-not-escape"
      remove: ["server", "x-powered-by"]
    scope: global
    enabled: true
"#,
        backend_port
    );

    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

/// Write a WebSocket route protected by the consumer-specific HS256 JWT
/// plugin. The signing secret stays fixture-local and is never included in
/// assertions, diagnostics, or gateway log metadata.
fn write_ws_jwt_auth_config(config_path: &std::path::Path, backend_port: u16) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "ws-jwt-proxy"
    listen_path: "/ws-jwt"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {backend_port}
    strip_listen_path: true
    auth_mode: single
    plugins:
      - plugin_config_id: "plugin-jwt-auth-ws"

consumers:
  - id: "consumer-ws-jwt"
    username: "ws-jwt-client"
    credentials:
      jwt:
        - secret: "{WS_JWT_SECRET}"

plugin_configs:
  - id: "plugin-jwt-auth-ws"
    plugin_name: "jwt_auth"
    config: {{}}
    scope: proxy
    proxy_id: "ws-jwt-proxy"
    enabled: true
"#
    );

    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

/// Build a WebSocket proxy backed by an upstream whose first target is
/// intentionally dead and second target is live. H3 WebSocket retries should
/// rotate from target 1 to target 2 on the same CONNECT request.
fn write_ws_retry_upstream_config(
    config_path: &std::path::Path,
    dead_port: u16,
    backend_port: u16,
) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "h3-ws-retry-proxy"
    listen_path: "/ws-echo"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {dead_port}
    strip_listen_path: true
    upstream_id: "h3-ws-upstream"
    backend_connect_timeout_ms: 200
    retry:
      max_retries: 1
      retry_on_connect_failure: true
      backoff: !fixed
        delay_ms: 10

upstreams:
  - id: "h3-ws-upstream"
    name: "H3 WS Upstream"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {dead_port}
        weight: 1
      - host: "127.0.0.1"
        port: {backend_port}
        weight: 1

consumers: []
plugin_configs: []
"#
    );

    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

fn write_ws_and_http_config(config_path: &std::path::Path, ws_backend_port: u16, http_port: u16) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "ws-echo-proxy"
    listen_path: "/ws-echo"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {ws_backend_port}
    strip_listen_path: true

  - id: "plain-proxy"
    listen_path: "/plain"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {http_port}
    strip_listen_path: true

consumers: []
plugin_configs: []
"#
    );

    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

/// Build a rustls ClientConfig that accepts any certificate (for self-signed test certs).
fn insecure_tls_client_config() -> tokio_tungstenite::Connector {
    use std::sync::Arc;

    let provider = rustls::crypto::ring::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("Failed to set protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();

    tokio_tungstenite::Connector::Rustls(Arc::new(config))
}

/// A certificate verifier that accepts everything (for testing with self-signed certs).
#[derive(Debug)]
struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Wait until `child` has proven it owns its admin port *and* the requested
/// proxy port accepts a TCP connection.
///
/// Readiness is not identity (issue #3435). `free_port` releases its listener
/// before the subprocess binds it, so between reservation and bind any parallel
/// fixture in the shard — another gateway, a tonic backend, a scripted H2
/// server — can claim the reserved proxy port. The gateway then dies with
/// `Address already in use` while a bare TCP connect keeps succeeding against
/// the squatter, and the test proceeds to speak WebSocket to a stranger. That is
/// how `test_h2_websocket_extended_connect_echo` observed
/// `Reset(StreamId(1), PROTOCOL_ERROR, Remote)`: the H2 peer that answered was
/// an h2 server without RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL`, so it reset
/// the Extended CONNECT that a real Ferrum listener accepts.
///
/// The barrier is `TestGateway`'s JWT ownership path (issues #3428 / #7076), via
/// the shared `wait_for_owned_gateway_identity` + `wait_for_child_tcp_accept`
/// helpers:
///
/// 1. `Child::try_wait` is polled before every probe and after a successful
///    one, in both stages, so a child that died after a partial bind consumes
///    its retry attempt immediately instead of polling whatever claimed the
///    released port.
/// 2. The admin port must answer `/health` in the authenticated detail tier for
///    this attempt's `FERRUM_METRICS_BEARER_TOKEN` *and* report `ready: true`,
///    and then answer JWT-only `GET /proxies` with HTTP 200 under this
///    attempt's admin JWT. `/health` detail alone can be granted to a foreign
///    gateway by `FERRUM_METRICS_ALLOWED_CIDRS`; the per-attempt JWT cannot.
/// 3. `ready` flips only after `wait_for_start_signals` observed every listener
///    bind — HTTP, HTTPS, and HTTP/3 proxy listeners included — so an identified,
///    ready child is proof that the child owns the port being probed. It holds
///    that socket for its whole lifetime, so the proof stays valid.
///
/// The deadline is generous (60s) because the TLS/HTTP3 gateway cold-start
/// (jemalloc + rustls + config/cert load + QUIC socket setup + DNS/pool warmup)
/// can exceed a tight budget on a loaded CI runner — the previous 15s caused
/// intermittent "Gateway did not start" failures in the H3 WebSocket tests even
/// across the 3 retry attempts. This does not slow the happy path: both stages
/// return as soon as they are satisfied, and they share the one deadline so
/// proving identity cannot double the caller's budget.
async fn wait_for_owned_gateway(
    child: &mut std::process::Child,
    admin_port: u16,
    identity: &crate::common::SpawnedGatewayIdentity,
    gateway_port: u16,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // 60s, not 30s: the TLS/HTTP3 cold start documented above.
    const STARTUP_TIMEOUT: Duration = Duration::from_secs(60);
    let deadline = std::time::Instant::now() + STARTUP_TIMEOUT;
    crate::common::wait_for_owned_gateway_identity(child, admin_port, identity, STARTUP_TIMEOUT)
        .await?;
    crate::common::wait_for_child_tcp_accept(child, gateway_port, deadline).await
}

/// Start the gateway with retry logic to handle handoff port races.
///
/// Each attempt allocates a fresh gateway port and a fresh admin identity,
/// starts the gateway subprocess, and waits for that child to prove it owns its
/// ports ([`wait_for_owned_gateway`]). An attempt whose child lost the port race
/// is void: the process is killed and a new attempt is made with a different
/// port. Panics only after all attempts are exhausted.
async fn start_gateway_with_retry(
    config_path: &str,
    https_port: Option<u16>,
    tls_cert_path: Option<&str>,
    tls_key_path: Option<&str>,
) -> (crate::common::GatewayChildGuard, u16) {
    start_gateway_with_retry_extra_env(config_path, https_port, tls_cert_path, tls_key_path, &[])
        .await
}

async fn start_gateway_with_retry_extra_env(
    config_path: &str,
    https_port: Option<u16>,
    tls_cert_path: Option<&str>,
    tls_key_path: Option<&str>,
    extra_env: &[(&str, &str)],
) -> (crate::common::GatewayChildGuard, u16) {
    const MAX_ATTEMPTS: u32 = 3;
    let mut last_err = String::new();
    for attempt in 1..=MAX_ATTEMPTS {
        let gateway_port = free_port().await;
        let identity = mint_gateway_identity();
        match start_gateway_with_extra_env(
            config_path,
            gateway_port,
            https_port,
            tls_cert_path,
            tls_key_path,
            extra_env,
            &identity,
        ) {
            Ok((mut child, admin_port, stderr_path)) => {
                let owned =
                    wait_for_owned_gateway(child.child_mut(), admin_port, &identity, gateway_port)
                        .await;
                match owned {
                    Ok(()) => return (child, gateway_port),
                    Err(e) => {
                        child.shutdown();
                        last_err = gateway_startup_error(&e.to_string(), &stderr_path, &identity);
                        eprintln!(
                            "Gateway startup attempt {}/{} failed (port {}): {}",
                            attempt, MAX_ATTEMPTS, gateway_port, last_err
                        );
                    }
                }
            }
            Err(e) => {
                last_err = e.to_string();
                eprintln!(
                    "Gateway spawn attempt {}/{} failed: {}",
                    attempt, MAX_ATTEMPTS, last_err
                );
            }
        }
        if attempt < MAX_ATTEMPTS {
            sleep(Duration::from_secs(1)).await;
        }
    }
    panic!(
        "Gateway did not start after {} attempts: {}",
        MAX_ATTEMPTS, last_err
    );
}

async fn start_gateway_plain_with_retry_extra_env(
    config_path: &str,
    extra_env: &[(&str, &str)],
) -> (crate::common::GatewayChildGuard, u16) {
    const MAX_ATTEMPTS: u32 = 3;
    let mut last_err = String::new();
    for attempt in 1..=MAX_ATTEMPTS {
        let gateway_port = free_port().await;
        let identity = mint_gateway_identity();
        match start_gateway_with_extra_env(
            config_path,
            gateway_port,
            None,
            None,
            None,
            extra_env,
            &identity,
        ) {
            Ok((mut child, admin_port, stderr_path)) => {
                let owned =
                    wait_for_owned_gateway(child.child_mut(), admin_port, &identity, gateway_port)
                        .await;
                match owned {
                    Ok(()) => return (child, gateway_port),
                    Err(e) => {
                        child.shutdown();
                        last_err = gateway_startup_error(&e.to_string(), &stderr_path, &identity);
                        eprintln!(
                            "Gateway startup attempt {}/{} failed (port {}): {}",
                            attempt, MAX_ATTEMPTS, gateway_port, last_err
                        );
                    }
                }
            }
            Err(e) => {
                last_err = e.to_string();
                eprintln!(
                    "Gateway spawn attempt {}/{} failed: {}",
                    attempt, MAX_ATTEMPTS, last_err
                );
            }
        }
        if attempt < MAX_ATTEMPTS {
            sleep(Duration::from_secs(1)).await;
        }
    }
    panic!(
        "Gateway did not start after {} attempts: {}",
        MAX_ATTEMPTS, last_err
    );
}

/// Start the gateway with TLS and retry logic for both HTTP and HTTPS port allocation.
///
/// Allocates fresh HTTP and HTTPS gateway ports on each attempt.
async fn start_gateway_tls_with_retry(
    config_path: &str,
    tls_cert_path: &str,
    tls_key_path: &str,
) -> (crate::common::GatewayChildGuard, u16, u16) {
    start_gateway_tls_with_retry_extra_env(config_path, tls_cert_path, tls_key_path, &[]).await
}

async fn start_gateway_tls_with_retry_extra_env(
    config_path: &str,
    tls_cert_path: &str,
    tls_key_path: &str,
    extra_env: &[(&str, &str)],
) -> (crate::common::GatewayChildGuard, u16, u16) {
    const MAX_ATTEMPTS: u32 = 3;
    let mut last_err = String::new();
    for attempt in 1..=MAX_ATTEMPTS {
        let gateway_http_port = free_port().await;
        let gateway_https_port = free_port().await;
        let identity = mint_gateway_identity();
        match start_gateway_with_extra_env(
            config_path,
            gateway_http_port,
            Some(gateway_https_port),
            Some(tls_cert_path),
            Some(tls_key_path),
            extra_env,
            &identity,
        ) {
            Ok((mut child, admin_port, stderr_path)) => {
                let owned = wait_for_owned_gateway(
                    child.child_mut(),
                    admin_port,
                    &identity,
                    gateway_https_port,
                )
                .await;
                match owned {
                    Ok(()) => return (child, gateway_http_port, gateway_https_port),
                    Err(e) => {
                        child.shutdown();
                        last_err = gateway_startup_error(&e.to_string(), &stderr_path, &identity);
                        eprintln!(
                            "Gateway TLS startup attempt {}/{} failed (ports {}/{}): {}",
                            attempt, MAX_ATTEMPTS, gateway_http_port, gateway_https_port, last_err
                        );
                    }
                }
            }
            Err(e) => {
                last_err = e.to_string();
                eprintln!(
                    "Gateway TLS spawn attempt {}/{} failed: {}",
                    attempt, MAX_ATTEMPTS, last_err
                );
            }
        }
        if attempt < MAX_ATTEMPTS {
            sleep(Duration::from_secs(1)).await;
        }
    }
    panic!(
        "Gateway (TLS) did not start after {} attempts: {}",
        MAX_ATTEMPTS, last_err
    );
}

fn assert_websocket_limit_closed(reply: Option<Result<Message, WsError>>, context: &str) {
    match reply {
        Some(Ok(Message::Text(text))) => {
            panic!(
                "{context}: oversized frame was forwarded as text ({} bytes)",
                text.len()
            );
        }
        Some(Ok(Message::Binary(data))) => {
            panic!(
                "{context}: oversized frame was forwarded as binary ({} bytes)",
                data.len()
            );
        }
        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {}
        Some(Ok(other)) => panic!("{context}: expected close/error, got {other:?}"),
    }
}

fn assert_ws_security_policy(headers: &http::HeaderMap) {
    assert_eq!(
        headers
            .get("x-ws-security")
            .and_then(|value| value.to_str().ok()),
        Some("gateway-enforced")
    );
    assert_eq!(
        headers
            .get("strict-transport-security")
            .and_then(|value| value.to_str().ok()),
        Some("max-age=31536000; includeSubDomains")
    );
}

fn assert_generated_ws_request_id(headers: &http::HeaderMap) -> String {
    let request_id = headers
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .expect("successful WebSocket response must include generated x-request-id")
        .to_string();
    assert!(
        uuid::Uuid::parse_str(&request_id).is_ok(),
        "generated WebSocket request ID must be UUID v4: {request_id}"
    );
    request_id
}

fn assert_preserved_ws_request_id(headers: &http::HeaderMap, expected: &str) {
    assert_eq!(
        headers
            .get("x-request-id")
            .and_then(|value| value.to_str().ok()),
        Some(expected)
    );
}

fn assert_ws_later_reject_hook_wins(headers: &http::HeaderMap) {
    assert_eq!(
        headers
            .get("x-ws-reject-order")
            .and_then(|value| value.to_str().ok()),
        Some("later-response-hook")
    );
}

/// A response-header policy must never control a transport-managed WebSocket
/// field, on a successful handshake or on a reject.
///
/// The `sec-websocket-*` sentinels are the load-bearing ones: those names are
/// still admissible `security_headers.set` destinations, so the fixtures author
/// `policy-must-not-escape` for them and only the WebSocket response boundary
/// can keep it off the wire. `upgrade` / `connection` are additionally rejected
/// at plugin construction now, so their sentinel can no longer be authored —
/// they stay here as a cheap belt-and-braces check against a future writer.
fn assert_no_ws_transport_policy_values(headers: &http::HeaderMap) {
    for name in [
        "upgrade",
        "connection",
        "sec-websocket-accept",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-protocol",
        "sec-websocket-extensions",
    ] {
        assert_ne!(
            headers.get(name).and_then(|value| value.to_str().ok()),
            Some("policy-must-not-escape"),
            "security policy must not control transport-managed {name}"
        );
    }
}

fn assert_no_h1_only_websocket_headers(headers: &http::HeaderMap) {
    for name in ["upgrade", "connection", "sec-websocket-accept"] {
        assert!(
            headers.get(name).is_none(),
            "Extended CONNECT/failure response must not carry H1-only {name}"
        );
    }
}

/// A failed WebSocket handshake is an ordinary HTTP response (RFC 6455 §4.2.2):
/// it must not carry transport-owned negotiation or hop-by-hop fields, but it
/// keeps ordinary representation metadata such as `Content-Length`. Framing
/// coverage lives in [`assert_failed_websocket_handshake_framing`] and
/// [`assert_authoritative_content_length`].
fn assert_no_failed_websocket_negotiation_headers(headers: &http::HeaderMap) {
    for name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "sec-websocket-accept",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-protocol",
        "sec-websocket-extensions",
    ] {
        assert!(
            headers.get(name).is_none(),
            "failed WebSocket handshake must not carry transport-managed {name}"
        );
    }
}

/// The reject must be self-delimiting through an authoritative gateway-derived
/// `Content-Length`, never through `Transfer-Encoding` or connection close. A
/// missing length here is how the earlier HTTP/1.0 framing workaround made
/// RFC 6455 clients fail the handshake response outright.
fn assert_failed_websocket_handshake_framing(headers: &http::HeaderMap) {
    let Some(content_length) = headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
    else {
        panic!("failed WebSocket handshake must advertise Content-Length; headers={headers:?}");
    };
    assert!(
        !content_length.is_empty() && content_length.bytes().all(|b| b.is_ascii_digit()),
        "Content-Length must be a plain decimal, got {content_length:?}"
    );
    assert!(
        headers.get(http::header::TRANSFER_ENCODING).is_none(),
        "failed WebSocket handshake must not be chunked; headers={headers:?}"
    );
}

/// Exact-length variant for call sites that can read the reject body.
fn assert_authoritative_content_length(headers: &http::HeaderMap, body_len: usize) {
    let expected = body_len.to_string();
    assert_eq!(
        headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()),
        Some(expected.as_str()),
        "Content-Length must equal the {body_len}-byte reject body; headers={headers:?}"
    );
}

// ============================================================================
// Tests
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_file_mode_rejects_non_object_correlation_id_config() {
    let temp_dir = TempDir::new().expect("temporary config directory");
    let config_path = temp_dir.path().join("invalid-correlation.yaml");
    write_invalid_correlation_id_file_config(&config_path, free_port().await);
    build_gateway().expect("build gateway");

    let (mut gateway, _admin_port, _stderr_path) = start_gateway_with_extra_env(
        config_path.to_str().unwrap(),
        free_port().await,
        None,
        None,
        None,
        &[],
        &mint_gateway_identity(),
    )
    .expect("spawn gateway with invalid file config");
    let exit_status = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(status) = gateway
                .child_mut()
                .try_wait()
                .expect("poll invalid gateway")
            {
                break status;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await;

    match exit_status {
        Ok(status) => assert!(
            !status.success(),
            "file mode must fail startup for non-object correlation_id config"
        ),
        Err(_) => {
            gateway.shutdown();
            panic!("gateway stayed running with non-object correlation_id config");
        }
    }
}

/// Test plaintext WebSocket (ws://) proxying: client → gateway → backend echo.
#[ignore]
#[tokio::test]
async fn test_websocket_plaintext_echo() {
    // Allocate ports
    let backend_port = free_port().await;

    // Start echo backend
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    // Write config and start gateway
    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) =
        start_gateway_with_retry(config_path.to_str().unwrap(), None, None, None).await;

    // Connect WebSocket client through the gateway
    let url = format!("ws://127.0.0.1:{}/ws-echo", gateway_port);
    let (mut ws, response) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("Failed to connect WebSocket");
    assert_ws_security_policy(response.headers());
    assert_generated_ws_request_id(response.headers());
    assert_no_ws_transport_policy_values(response.headers());
    assert_eq!(
        response
            .headers()
            .get("upgrade")
            .and_then(|value| value.to_str().ok()),
        Some("websocket")
    );
    assert_eq!(
        response
            .headers()
            .get("connection")
            .and_then(|value| value.to_str().ok()),
        Some("upgrade")
    );
    assert!(response.headers().get("sec-websocket-accept").is_some());
    assert!(response.headers().get("sec-websocket-protocol").is_none());

    // Test text echo
    ws.send(Message::Text("hello world".into()))
        .await
        .expect("Failed to send text");
    let reply = ws
        .next()
        .await
        .expect("No reply")
        .expect("Error reading reply");
    assert_eq!(reply, Message::Text("Echo: hello world".into()));

    // Test binary echo
    ws.send(Message::Binary(vec![1, 2, 3, 4, 5].into()))
        .await
        .expect("Failed to send binary");
    let reply = ws
        .next()
        .await
        .expect("No reply")
        .expect("Error reading reply");
    assert_eq!(reply, Message::Text("Echo binary: 5 bytes".into()));

    // Clean close
    ws.send(Message::Close(None))
        .await
        .expect("Failed to send close");

    let preserved_id = "h1-preserved-websocket-id";
    let mut preserved_request = url
        .as_str()
        .into_client_request()
        .expect("valid preserved-ID WebSocket request");
    preserved_request.headers_mut().insert(
        "x-request-id",
        preserved_id.parse().expect("valid preserved request ID"),
    );
    let (mut preserved_ws, preserved_response) =
        tokio_tungstenite::connect_async(preserved_request)
            .await
            .expect("preserved-ID H1 WebSocket handshake");
    assert_preserved_ws_request_id(preserved_response.headers(), preserved_id);
    preserved_ws
        .send(Message::Close(None))
        .await
        .expect("close preserved-ID H1 WebSocket");

    // Cleanup
    gateway.shutdown();
    echo_handle.abort();
    println!("test_websocket_plaintext_echo PASSED");
}

/// Origin allowlists should fail closed for browser WebSocket handshakes while
/// preserving the documented case-insensitive match behavior.
#[ignore]
#[tokio::test]
async fn test_websocket_origin_allowlist_rejects_missing_and_disallowed_h1() {
    let backend_port = free_port().await;

    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_origin_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) =
        start_gateway_with_retry(config_path.to_str().unwrap(), None, None, None).await;

    let url = format!("ws://127.0.0.1:{}/ws-echo", gateway_port);
    let missing_origin = match tokio_tungstenite::connect_async(&url).await {
        Ok(_) => panic!("WebSocket handshake without Origin should be rejected"),
        Err(err) => err,
    };
    match missing_origin {
        WsError::Http(response) => {
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert_ws_security_policy(response.headers());
            assert_no_ws_transport_policy_values(response.headers());
            assert_no_h1_only_websocket_headers(response.headers());
            assert_no_failed_websocket_negotiation_headers(response.headers());
        }
        other => panic!("expected HTTP 403 handshake rejection, got {other:?}"),
    }

    let mut blocked_request = url
        .as_str()
        .into_client_request()
        .expect("valid WebSocket request");
    blocked_request
        .headers_mut()
        .insert("origin", "https://evil.example.com".parse().unwrap());
    let blocked_origin = match tokio_tungstenite::connect_async(blocked_request).await {
        Ok(_) => panic!("WebSocket handshake from disallowed Origin should be rejected"),
        Err(err) => err,
    };
    match blocked_origin {
        WsError::Http(response) => {
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert_ws_security_policy(response.headers());
            assert_no_ws_transport_policy_values(response.headers());
            assert_no_h1_only_websocket_headers(response.headers());
            assert_no_failed_websocket_negotiation_headers(response.headers());
        }
        other => panic!("expected HTTP 403 handshake rejection, got {other:?}"),
    }

    let mut allowed_request = url
        .as_str()
        .into_client_request()
        .expect("valid WebSocket request");
    allowed_request
        .headers_mut()
        .insert("origin", "HTTPS://APP.EXAMPLE.COM".parse().unwrap());
    let (mut ws, response) = tokio_tungstenite::connect_async(allowed_request)
        .await
        .expect("WebSocket handshake from allowed Origin should succeed");
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_ws_security_policy(response.headers());
    assert_no_ws_transport_policy_values(response.headers());

    ws.send(Message::Text("origin ok".into()))
        .await
        .expect("Failed to send text");
    let reply = ws
        .next()
        .await
        .expect("No reply")
        .expect("Error reading reply");
    assert_eq!(reply, Message::Text("Echo: origin ok".into()));

    ws.send(Message::Close(None))
        .await
        .expect("Failed to send close");

    gateway.shutdown();
    echo_handle.abort();
    println!("test_websocket_origin_allowlist_rejects_missing_and_disallowed_h1 PASSED");
}

/// Issue #4168 regression anchor: strict CORS does not govern WebSocket upgrade
/// Origin checks until `allowed_ws_origins` is configured separately.
#[ignore]
#[tokio::test]
async fn test_websocket_upgrade_ignores_cors_without_allowed_ws_origins() {
    let backend_port = free_port().await;

    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_cors_without_origin_gate_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) =
        start_gateway_with_retry(config_path.to_str().unwrap(), None, None, None).await;

    let url = format!("ws://127.0.0.1:{}/ws-cors", gateway_port);
    let mut cross_origin = url
        .as_str()
        .into_client_request()
        .expect("valid WebSocket request");
    cross_origin
        .headers_mut()
        .insert("origin", "https://evil.example.com".parse().unwrap());
    let (mut ws, response) = tokio_tungstenite::connect_async(cross_origin)
        .await
        .expect("CORS-only proxy must still accept cross-origin WebSocket today");
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);

    ws.send(Message::Text("cors gap".into()))
        .await
        .expect("Failed to send text");
    let reply = ws
        .next()
        .await
        .expect("No reply")
        .expect("Error reading reply");
    assert_eq!(reply, Message::Text("Echo: cors gap".into()));

    ws.send(Message::Close(None))
        .await
        .expect("Failed to send close");

    gateway.shutdown();
    echo_handle.abort();
}

/// The global WebSocket frame-size env limit is enforced by the shared
/// frame-parsed relay in both directions. Oversized client frames must not
/// reach the backend, and oversized backend frames must not reach the client.
#[ignore]
#[tokio::test]
async fn test_websocket_global_frame_limit_enforced_both_directions() {
    let backend_port = free_port().await;
    let client_oversize_frames = Arc::new(AtomicUsize::new(0));
    let server_oversize_frames = Arc::new(AtomicUsize::new(0));

    let probe_handle = tokio::spawn(start_ws_frame_limit_probe_server(
        backend_port,
        client_oversize_frames.clone(),
        server_oversize_frames.clone(),
    ));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let frame_limit = WS_FRAME_LIMIT_UNDER_TEST.to_string();
    let extra_env = [(
        "FERRUM_MAX_WEBSOCKET_FRAME_SIZE_BYTES",
        frame_limit.as_str(),
    )];
    let (mut gateway, gateway_port) =
        start_gateway_plain_with_retry_extra_env(config_path.to_str().unwrap(), &extra_env).await;

    let url = format!("ws://127.0.0.1:{}/ws-echo", gateway_port);
    let (mut ws, _response) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("Failed to connect WebSocket");

    ws.send(Message::Text("small".into()))
        .await
        .expect("Failed to send small text");
    let reply = ws
        .next()
        .await
        .expect("No small-frame reply")
        .expect("Error reading small-frame reply");
    assert_eq!(reply, Message::Text("Echo: small".into()));

    let oversized_client_payload = "c".repeat(WS_OVERSIZE_FRAME_BYTES);
    ws.send(Message::Text(oversized_client_payload.into()))
        .await
        .expect("Failed to send oversized client frame");
    let reply = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .expect("gateway did not close after oversized client frame");
    assert_websocket_limit_closed(reply, "client-to-backend");
    sleep(Duration::from_millis(200)).await;
    assert_eq!(
        client_oversize_frames.load(Ordering::Relaxed),
        0,
        "oversized client frame reached backend despite FERRUM_MAX_WEBSOCKET_FRAME_SIZE_BYTES"
    );

    let (mut ws, _response) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("Failed to reconnect WebSocket");
    ws.send(Message::Text("server-oversize".into()))
        .await
        .expect("Failed to request oversized backend frame");
    let reply = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .expect("gateway did not close after oversized backend frame");
    assert_websocket_limit_closed(reply, "backend-to-client");
    assert_eq!(
        server_oversize_frames.load(Ordering::Relaxed),
        1,
        "probe backend should have attempted exactly one oversized response"
    );

    gateway.shutdown();
    probe_handle.abort();
    println!("test_websocket_global_frame_limit_enforced_both_directions PASSED");
}

/// End-to-end test: WebSocket handshakes are rejected by key_auth without a key.
#[ignore]
#[tokio::test]
async fn test_websocket_key_auth_rejects_missing_key() {
    let backend_port = free_port().await;

    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_auth_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) =
        start_gateway_with_retry(config_path.to_str().unwrap(), None, None, None).await;

    let url = format!("ws://127.0.0.1:{}/ws-secure", gateway_port);
    let err = match tokio_tungstenite::connect_async(&url).await {
        Ok(_) => panic!("WebSocket handshake without API key should be rejected"),
        Err(err) => err,
    };

    match err {
        WsError::Http(response) => {
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_ws_security_policy(response.headers());
            assert_no_ws_transport_policy_values(response.headers());
            assert_no_h1_only_websocket_headers(response.headers());
            assert_no_failed_websocket_negotiation_headers(response.headers());
            assert_eq!(
                response
                    .headers()
                    .get("www-authenticate")
                    .and_then(|v| v.to_str().ok()),
                Some(r#"ApiKey realm="ferrum-edge""#)
            );
        }
        other => panic!("expected HTTP 401 handshake rejection, got {other:?}"),
    }

    gateway.shutdown();
    echo_handle.abort();
    println!("test_websocket_key_auth_rejects_missing_key PASSED");
}

/// H3 authentication rejects traverse the same ordered response-hook pipeline
/// as H1, then strip fields owned by the failed Extended CONNECT handshake.
#[ignore]
#[tokio::test]
async fn test_h3_websocket_key_auth_reject_strips_transport_policy_fields() {
    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_auth_config(&config_path, backend_port);

    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";
    build_gateway().expect("Failed to build gateway");
    let (mut gateway, _gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry(config_path.to_str().unwrap(), cert_path, key_path).await;
    let url = format!("https://localhost:{gateway_https_port}/ws-secure");

    let client = Http3Client::insecure().expect("H3 client");
    let rejected = client
        .websocket(&url, WebSocketOptions::default())
        .await
        .expect("H3 WebSocket authentication rejection response");
    assert_eq!(rejected.status, StatusCode::UNAUTHORIZED);
    assert_ws_security_policy(&rejected.headers);
    assert_no_ws_transport_policy_values(&rejected.headers);
    assert_no_h1_only_websocket_headers(&rejected.headers);
    assert_no_failed_websocket_negotiation_headers(&rejected.headers);
    assert_eq!(
        rejected
            .headers
            .get("www-authenticate")
            .and_then(|value| value.to_str().ok()),
        Some(r#"ApiKey realm="ferrum-edge""#)
    );

    gateway.shutdown();
    echo_handle.abort();
}

/// End-to-end test: WebSocket handshakes with a valid API key reach the backend.
#[ignore]
#[tokio::test]
async fn test_websocket_key_auth_accepts_valid_key() {
    let backend_port = free_port().await;

    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_auth_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) =
        start_gateway_with_retry(config_path.to_str().unwrap(), None, None, None).await;

    let url = format!("ws://127.0.0.1:{}/ws-secure", gateway_port);
    let mut request = url
        .as_str()
        .into_client_request()
        .expect("valid WebSocket request");
    request
        .headers_mut()
        .insert("x-api-key", "ws-valid-api-key-112233".parse().unwrap());

    let (mut ws, response) = tokio_tungstenite::connect_async(request)
        .await
        .expect("WebSocket handshake with valid API key should succeed");
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);

    ws.send(Message::Text("auth ok".into()))
        .await
        .expect("Failed to send authenticated text");
    let reply = ws
        .next()
        .await
        .expect("No reply")
        .expect("Error reading reply");
    assert_eq!(reply, Message::Text("Echo: auth ok".into()));

    ws.send(Message::Close(None))
        .await
        .expect("Failed to send close");

    gateway.shutdown();
    echo_handle.abort();
    println!("test_websocket_key_auth_accepts_valid_key PASSED");
}

/// Test TLS WebSocket (wss://) proxying: client →(TLS)→ gateway → backend echo.
/// The gateway terminates TLS; the backend connection is plaintext ws://.
#[ignore]
#[tokio::test]
async fn test_websocket_tls_echo() {
    // Allocate ports
    let backend_port = free_port().await;

    // Start plaintext echo backend (gateway handles TLS termination)
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    // Write config and start gateway with TLS
    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    // Use existing test certs
    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, _gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry(config_path.to_str().unwrap(), cert_path, key_path).await;

    // Connect with TLS (accept self-signed cert)
    let url = format!("wss://localhost:{}/ws-echo", gateway_https_port);
    let connector = insecure_tls_client_config();
    let (mut ws, _response) =
        tokio_tungstenite::connect_async_tls_with_config(&url, None, false, Some(connector))
            .await
            .expect("Failed to connect WebSocket over TLS");

    // Test text echo
    ws.send(Message::Text("hello tls".into()))
        .await
        .expect("Failed to send text");
    let reply = ws
        .next()
        .await
        .expect("No reply")
        .expect("Error reading reply");
    assert_eq!(reply, Message::Text("Echo: hello tls".into()));

    // Clean close
    ws.send(Message::Close(None))
        .await
        .expect("Failed to send close");

    // Cleanup
    gateway.shutdown();
    echo_handle.abort();
    println!("test_websocket_tls_echo PASSED");
}

/// Test multiple sequential WebSocket messages through the gateway.
#[ignore]
#[tokio::test]
async fn test_websocket_multiple_messages() {
    // Allocate ports
    let backend_port = free_port().await;

    // Start echo backend
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    // Write config and start gateway
    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) =
        start_gateway_with_retry(config_path.to_str().unwrap(), None, None, None).await;

    // Connect
    let url = format!("ws://127.0.0.1:{}/ws-echo", gateway_port);
    let (mut ws, _response) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("Failed to connect WebSocket");

    // Send multiple text messages
    for i in 0..10 {
        let msg = format!("message {}", i);
        ws.send(Message::Text(msg.clone().into()))
            .await
            .expect("Failed to send");
        let reply = ws.next().await.expect("No reply").expect("Error reading");
        assert_eq!(reply, Message::Text(format!("Echo: {}", msg).into()));
    }

    // Send multiple binary messages
    for size in [0, 1, 100, 1000] {
        let data = vec![0xABu8; size];
        ws.send(Message::Binary(data.into()))
            .await
            .expect("Failed to send binary");
        let reply = ws.next().await.expect("No reply").expect("Error reading");
        assert_eq!(
            reply,
            Message::Text(format!("Echo binary: {} bytes", size).into())
        );
    }

    // Clean close
    ws.send(Message::Close(None))
        .await
        .expect("Failed to send close");

    // Cleanup
    gateway.shutdown();
    echo_handle.abort();
    println!("test_websocket_multiple_messages PASSED");
}

/// Test HTTP/2 WebSocket (RFC 8441 Extended CONNECT) proxying:
/// client →(h2c Extended CONNECT)→ gateway → backend echo.
///
/// The request is `:authority`-only (absolute-form URI, no `Host` header) —
/// the RFC 8441 shape. Issue #4416's both-absent reject must not fire here.
#[ignore]
#[tokio::test]
async fn test_h2_websocket_extended_connect_echo() {
    use bytes::Bytes;
    use http::{Method, Version};
    use http_body_util::Empty;
    use hyper::client::conn::http2;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::protocol::Role;

    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) =
        start_gateway_with_retry(config_path.to_str().unwrap(), None, None, None).await;

    let stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", gateway_port))
        .await
        .expect("Failed to connect to gateway H2 port");
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);

    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), io)
        .await
        .expect("H2 handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let request = http::Request::builder()
        .method(Method::CONNECT)
        .uri(format!("http://127.0.0.1:{}/ws-echo", gateway_port))
        .version(Version::HTTP_2)
        .header(http::header::SEC_WEBSOCKET_VERSION, "13")
        .extension(hyper::ext::Protocol::from_static("websocket"))
        .body(Empty::<Bytes>::new())
        .expect("build H2 WebSocket CONNECT request");

    let response = sender
        .send_request(request)
        .await
        .expect("send H2 WebSocket CONNECT");
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response.version(), Version::HTTP_2);
    assert_ws_security_policy(response.headers());
    assert_generated_ws_request_id(response.headers());
    assert_no_ws_transport_policy_values(response.headers());
    assert_no_h1_only_websocket_headers(response.headers());
    assert!(
        response.headers().get("upgrade").is_none(),
        "RFC 8441 H2 WebSocket responses must not use H1 Upgrade headers"
    );

    let upgraded = hyper::upgrade::on(response)
        .await
        .expect("H2 Extended CONNECT upgrade");
    let io = TokioIo::new(upgraded);
    let mut ws = WebSocketStream::from_raw_socket(io, Role::Client, None).await;

    ws.send(Message::Text("hello h2".into()))
        .await
        .expect("send H2 WebSocket text");
    let reply = ws
        .next()
        .await
        .expect("No H2 WebSocket reply")
        .expect("Error reading H2 WebSocket reply");
    assert_eq!(reply, Message::Text("Echo: hello h2".into()));

    ws.send(Message::Binary(vec![9, 8, 7].into()))
        .await
        .expect("send H2 WebSocket binary");
    let reply = ws
        .next()
        .await
        .expect("No H2 WebSocket binary reply")
        .expect("Error reading H2 WebSocket binary reply");
    assert_eq!(reply, Message::Text("Echo binary: 3 bytes".into()));

    ws.send(Message::Close(None))
        .await
        .expect("close H2 WebSocket");
    drop(ws);

    let preserved_id = "h2-preserved-websocket-id";
    let preserved_request = http::Request::builder()
        .method(Method::CONNECT)
        .uri(format!("http://127.0.0.1:{}/ws-echo", gateway_port))
        .version(Version::HTTP_2)
        .header(http::header::SEC_WEBSOCKET_VERSION, "13")
        .header("x-request-id", preserved_id)
        .extension(hyper::ext::Protocol::from_static("websocket"))
        .body(Empty::<Bytes>::new())
        .expect("build preserved-ID H2 WebSocket CONNECT request");
    let preserved_response = sender
        .send_request(preserved_request)
        .await
        .expect("send preserved-ID H2 WebSocket CONNECT");
    assert_eq!(preserved_response.status(), http::StatusCode::OK);
    assert_preserved_ws_request_id(preserved_response.headers(), preserved_id);
    let preserved_upgrade = hyper::upgrade::on(preserved_response)
        .await
        .expect("preserved-ID H2 Extended CONNECT upgrade");
    let mut preserved_ws =
        WebSocketStream::from_raw_socket(TokioIo::new(preserved_upgrade), Role::Client, None).await;
    preserved_ws
        .send(Message::Close(None))
        .await
        .expect("close preserved-ID H2 WebSocket");
    drop(preserved_ws);
    let _ = tokio::time::timeout(Duration::from_secs(2), conn_task).await;

    gateway.shutdown();
    echo_handle.abort();
    println!("test_h2_websocket_extended_connect_echo PASSED");
}

/// Regression for issue #3435: a bare TCP accept is not proof that the spawned
/// gateway owns its proxy port.
///
/// A foreign listener holds the port the gateway is told to bind — exactly the
/// state left behind when a parallel fixture wins the race after `free_port`
/// released its reservation. The gateway then dies with `Address already in
/// use`, and the old readiness check (connect to the proxy port, succeed) handed
/// the test the squatter's socket. `test_h2_websocket_extended_connect_echo`
/// observed that as `Reset(StreamId(1), PROTOCOL_ERROR, Remote)`, because the
/// stranger's h2 server never advertised RFC 8441
/// `SETTINGS_ENABLE_CONNECT_PROTOCOL`.
///
/// The barrier must reject the attempt (so the retry loop rerolls the port)
/// rather than report a started gateway.
#[ignore]
#[tokio::test]
async fn test_foreign_listener_on_proxy_port_is_not_gateway_readiness() {
    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, free_port().await);
    build_gateway().expect("Failed to build gateway");

    // Held for the whole test: this listener keeps accepting, so a bare TCP
    // probe would report "ready" the entire time.
    //
    // It binds the WILDCARD, which is the address the spawned gateway itself
    // uses (`FERRUM_PROXY_BIND_ADDRESS` defaults to `0.0.0.0`). Contesting the
    // exact same bind is what makes the gateway's bind fail on every host: with
    // `SO_REUSEADDR`, a `127.0.0.1` listener and a `0.0.0.0` listener can hold
    // one port simultaneously on Darwin, which would let the gateway start and
    // dissolve the precondition (issue #4983).
    let squatter = TcpListener::bind_test("0.0.0.0:0")
        .await
        .expect("bind foreign listener");
    let contested_port = squatter.local_addr().unwrap().port();

    let identity = mint_gateway_identity();
    let (mut child, admin_port, _stderr_path) = start_gateway_with_extra_env(
        config_path.to_str().unwrap(),
        contested_port,
        None,
        None,
        None,
        &[],
        &identity,
    )
    .expect("spawn gateway onto the contested port");

    let outcome =
        wait_for_owned_gateway(child.child_mut(), admin_port, &identity, contested_port).await;
    child.shutdown();

    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", contested_port))
            .await
            .is_ok(),
        "the foreign listener must still accept connections, otherwise this test \
         proves nothing about the old bare-TCP readiness check"
    );
    drop(squatter);

    let err = outcome
        .expect_err("readiness must not accept a foreign listener as the spawned gateway")
        .to_string();
    assert!(
        err.contains("before proving ownership") || err.contains("did not prove readiness"),
        "readiness must fail on child death or on the unproven identity probe, got: {err}"
    );
    println!("test_foreign_listener_on_proxy_port_is_not_gateway_readiness PASSED");
}

/// Global WebSocket connection admission should reject a second upgraded
/// session while the first one is still open.
#[ignore]
#[tokio::test]
async fn test_websocket_global_connection_limit_rejects_second_upgrade() {
    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) = start_gateway_with_retry_extra_env(
        config_path.to_str().unwrap(),
        None,
        None,
        None,
        &[("FERRUM_WEBSOCKET_MAX_CONNECTIONS", "1")],
    )
    .await;

    let url = format!("ws://127.0.0.1:{}/ws-echo", gateway_port);
    let (mut first_ws, _first_response) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("first WebSocket should connect");
    first_ws
        .send(Message::Text("first".into()))
        .await
        .expect("send first");
    assert_eq!(
        first_ws
            .next()
            .await
            .expect("first echo frame")
            .expect("first echo result"),
        Message::Text("Echo: first".into())
    );

    let second = tokio_tungstenite::connect_async(&url).await;
    match second {
        Err(WsError::Http(response)) => {
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_ws_security_policy(response.headers());
            assert_no_ws_transport_policy_values(response.headers());
            assert_no_h1_only_websocket_headers(response.headers());
            let body = response
                .body()
                .as_ref()
                .map(|bytes| String::from_utf8_lossy(bytes).to_string())
                .unwrap_or_default();
            assert!(
                body.contains("WebSocket connection limit exceeded"),
                "unexpected rejection body: {body}"
            );
        }
        Ok(_) => panic!("second WebSocket upgrade should be rejected by global limit"),
        Err(err) => panic!("unexpected second WebSocket error: {err:?}"),
    }

    first_ws
        .send(Message::Text("still-open".into()))
        .await
        .expect("send still-open");
    assert_eq!(
        first_ws
            .next()
            .await
            .expect("still-open echo frame")
            .expect("still-open echo result"),
        Message::Text("Echo: still-open".into())
    );

    first_ws
        .send(Message::Close(None))
        .await
        .expect("close first");
    gateway.shutdown();
    echo_handle.abort();
}

/// A backend-admission rejection happens after the generic reject hooks have
/// applied security_headers. The final failed-handshake boundary must retain
/// the security policy while stripping every transport-managed field it tried
/// to inject.
#[ignore]
#[tokio::test]
async fn test_websocket_backend_admission_reject_strips_transport_policy_fields() {
    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_backend_admission_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) =
        start_gateway_with_retry(config_path.to_str().unwrap(), None, None, None).await;

    let url = format!("ws://127.0.0.1:{gateway_port}/ws-echo");
    let (mut first_ws, first_response) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("first WebSocket should hold the backend-admission permit");
    assert_ws_security_policy(first_response.headers());

    let mut second_request = url
        .as_str()
        .into_client_request()
        .expect("valid second WebSocket request");
    second_request
        .headers_mut()
        .insert("x-ws-reject-order", "later-response-hook".parse().unwrap());
    let second = tokio_tungstenite::connect_async(second_request).await;
    match second {
        Err(WsError::Http(response)) => {
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_ws_security_policy(response.headers());
            assert_ws_later_reject_hook_wins(response.headers());
            assert_no_ws_transport_policy_values(response.headers());
            assert_no_h1_only_websocket_headers(response.headers());
            assert_no_failed_websocket_negotiation_headers(response.headers());
            assert_failed_websocket_handshake_framing(response.headers());
            let body_bytes = response.body().as_ref().cloned().unwrap_or_default();
            // The H1 reject must stay a valid HTTP/1.1 response whose length the
            // gateway derives itself: tungstenite rejects HTTP/1.0 handshake
            // responses outright (RFC 6455 §4.1).
            assert_authoritative_content_length(response.headers(), body_bytes.len());
            let body = String::from_utf8_lossy(&body_bytes).to_string();
            assert!(
                body.contains("Upstream concurrency limit reached"),
                "unexpected rejection body: {body}"
            );
        }
        Ok(_) => panic!("second WebSocket should be rejected by backend admission"),
        Err(err) => panic!("unexpected second WebSocket error: {err:?}"),
    }

    first_ws
        .send(Message::Close(None))
        .await
        .expect("close first WebSocket");
    gateway.shutdown();
    echo_handle.abort();
}

/// H3 backend-admission rejection headers have already completed the ordered
/// reject-hook chain. The transport boundary strips handshake-only fields but
/// must not replay security_headers after a later response hook.
#[ignore]
#[tokio::test]
async fn test_h3_websocket_backend_admission_preserves_later_reject_hook_order() {
    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_backend_admission_config(&config_path, backend_port);

    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";
    build_gateway().expect("Failed to build gateway");
    let (mut gateway, _gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry(config_path.to_str().unwrap(), cert_path, key_path).await;
    let url = format!("https://localhost:{gateway_https_port}/ws-echo");

    let first_client = Http3Client::insecure().expect("first H3 client");
    let mut first_ws = first_client
        .websocket(&url, WebSocketOptions::default())
        .await
        .expect("first H3 WebSocket should hold the backend-admission permit");
    assert_eq!(first_ws.status, StatusCode::OK);
    assert_ws_security_policy(&first_ws.headers);

    let second_client = Http3Client::insecure().expect("second H3 client");
    let mut rejected = second_client
        .websocket(
            &url,
            WebSocketOptions {
                headers: vec![(
                    "x-ws-reject-order".to_string(),
                    "later-response-hook".to_string(),
                )],
                ..WebSocketOptions::default()
            },
        )
        .await
        .expect("second H3 WebSocket rejection response");
    assert_eq!(rejected.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_ws_security_policy(&rejected.headers);
    assert_ws_later_reject_hook_wins(&rejected.headers);
    assert_no_ws_transport_policy_values(&rejected.headers);
    assert_no_h1_only_websocket_headers(&rejected.headers);
    assert_no_failed_websocket_negotiation_headers(&rejected.headers);
    assert_failed_websocket_handshake_framing(&rejected.headers);
    let rejected_headers = rejected.headers.clone();
    let rejected_body = rejected
        .recv_body_text()
        .await
        .expect("backend-admission rejection body");
    assert!(rejected_body.contains("Upstream concurrency limit reached"));
    // RFC 9220 failed Extended CONNECT: negotiation fields are stripped, but the
    // gateway-derived representation length stays authoritative.
    assert_authoritative_content_length(&rejected_headers, rejected_body.len());

    first_ws
        .send_close()
        .await
        .expect("close first H3 WebSocket");
    gateway.shutdown();
    echo_handle.abort();
}

/// A timed-out backend dial opens the breaker, then the next Extended CONNECT is
/// rejected in `handle_h3_request` before the dedicated WebSocket handler. The
/// final flavor-aware writer must still remove every transport-owned header
/// injected by response policy after the circuit-breaker reject hooks run.
#[ignore]
#[tokio::test]
async fn test_h3_websocket_open_circuit_reject_strips_transport_policy_fields() {
    let dead_backend_listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind non-responsive backend listener");
    let dead_backend_port = dead_backend_listener.local_addr().unwrap().port();
    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_circuit_breaker_config(&config_path, dead_backend_port);

    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";
    build_gateway().expect("Failed to build gateway");
    let (mut gateway, _gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry(config_path.to_str().unwrap(), cert_path, key_path).await;
    let url = format!("https://localhost:{gateway_https_port}/ws-echo");

    let first_client = Http3Client::insecure().expect("first H3 client");
    let first_rejected = first_client
        .websocket(&url, WebSocketOptions::default())
        .await
        .expect("initial failed backend handshake response");
    // The listener never accepts, so the dial outlives
    // `backend_connect_timeout_ms`: a connect timeout is 504 (#6770), still a
    // pre-wire connection failure that trips the breaker below.
    assert_eq!(first_rejected.status, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(
        first_rejected
            .headers
            .get("x-gateway-error")
            .and_then(|value| value.to_str().ok()),
        Some("connection_failure")
    );

    let second_client = Http3Client::insecure().expect("second H3 client");
    let mut circuit_rejected = second_client
        .websocket(&url, WebSocketOptions::default())
        .await
        .expect("open-circuit H3 WebSocket rejection response");
    assert_eq!(circuit_rejected.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_ws_security_policy(&circuit_rejected.headers);
    assert_no_ws_transport_policy_values(&circuit_rejected.headers);
    assert_no_h1_only_websocket_headers(&circuit_rejected.headers);
    assert_no_failed_websocket_negotiation_headers(&circuit_rejected.headers);
    assert_failed_websocket_handshake_framing(&circuit_rejected.headers);
    let circuit_headers = circuit_rejected.headers.clone();
    let circuit_body = circuit_rejected
        .recv_body_text()
        .await
        .expect("open-circuit rejection body");
    assert!(circuit_body.contains("circuit breaker open"));
    assert_authoritative_content_length(&circuit_headers, circuit_body.len());

    gateway.shutdown();
}

/// Route method filtering runs before ordinary plugins, but the failed
/// WebSocket handshake is already a client-visible response boundary. Both
/// frontend implementations must apply the cached security policy while
/// keeping handshake-owned fields under transport control.
#[ignore]
#[tokio::test]
async fn test_websocket_method_filter_reject_applies_security_policy_h1_h2_and_h3() {
    use bytes::Bytes;
    use http::{Method, Version};
    use http_body_util::Empty;
    use hyper::client::conn::http2;
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let backend_port = free_port().await;
    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_method_config(&config_path, backend_port, "POST");

    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";
    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry(config_path.to_str().unwrap(), cert_path, key_path).await;

    let h1_url = format!("ws://127.0.0.1:{gateway_http_port}/ws-echo");
    let h1_rejected = match tokio_tungstenite::connect_async(&h1_url).await {
        Err(WsError::Http(response)) => response,
        Ok(_) => panic!("H1 WebSocket method-filtered handshake should be rejected"),
        Err(error) => panic!("unexpected H1 WebSocket rejection: {error:?}"),
    };
    assert_eq!(h1_rejected.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        h1_rejected
            .headers()
            .get("allow")
            .and_then(|value| value.to_str().ok()),
        Some("POST")
    );
    assert_ws_security_policy(h1_rejected.headers());
    assert_no_ws_transport_policy_values(h1_rejected.headers());
    assert_no_h1_only_websocket_headers(h1_rejected.headers());
    assert_no_failed_websocket_negotiation_headers(h1_rejected.headers());

    let h2_stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{gateway_http_port}"))
        .await
        .expect("connect to gateway H2 port");
    let h2_io = TokioIo::new(h2_stream);
    let (mut h2_sender, h2_connection) = http2::handshake(TokioExecutor::new(), h2_io)
        .await
        .expect("H2 handshake");
    let h2_connection_task = tokio::spawn(async move {
        let _ = h2_connection.await;
    });
    let h2_request = http::Request::builder()
        .method(Method::CONNECT)
        .uri(format!("http://127.0.0.1:{gateway_http_port}/ws-echo"))
        .version(Version::HTTP_2)
        .header(http::header::SEC_WEBSOCKET_VERSION, "13")
        .extension(hyper::ext::Protocol::from_static("websocket"))
        .body(Empty::<Bytes>::new())
        .expect("build method-filtered H2 WebSocket request");
    let h2_rejected = h2_sender
        .send_request(h2_request)
        .await
        .expect("H2 WebSocket method-filter rejection response");
    assert_eq!(h2_rejected.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        h2_rejected
            .headers()
            .get("allow")
            .and_then(|value| value.to_str().ok()),
        Some("POST")
    );
    assert_ws_security_policy(h2_rejected.headers());
    assert_no_ws_transport_policy_values(h2_rejected.headers());
    assert_no_h1_only_websocket_headers(h2_rejected.headers());
    assert_no_failed_websocket_negotiation_headers(h2_rejected.headers());
    h2_connection_task.abort();

    let h3_url = format!("https://localhost:{gateway_https_port}/ws-echo");
    let h3_client = Http3Client::insecure().expect("H3 client");
    let mut h3_rejected = h3_client
        .websocket(&h3_url, WebSocketOptions::default())
        .await
        .expect("H3 WebSocket method-filter rejection response");
    assert_eq!(h3_rejected.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        h3_rejected
            .headers
            .get("allow")
            .and_then(|value| value.to_str().ok()),
        Some("POST")
    );
    assert_ws_security_policy(&h3_rejected.headers);
    assert_no_ws_transport_policy_values(&h3_rejected.headers);
    assert_no_h1_only_websocket_headers(&h3_rejected.headers);
    assert_no_failed_websocket_negotiation_headers(&h3_rejected.headers);
    assert_failed_websocket_handshake_framing(&h3_rejected.headers);
    let h3_reject_headers = h3_rejected.headers.clone();
    let h3_reject_body = h3_rejected
        .recv_body_text()
        .await
        .expect("H3 method-filter rejection body");
    assert!(h3_reject_body.contains("Method Not Allowed"));
    assert_authoritative_content_length(&h3_reject_headers, h3_reject_body.len());

    gateway.shutdown();
}

/// Extended CONNECT (H2 and H3) is forwarded as a WebSocket GET, so route
/// method policy admits it alongside an H1 GET upgrade. H1 upgrades using
/// other methods are rejected before policy evaluation or backend dispatch.
#[ignore]
#[tokio::test]
async fn test_websocket_method_policy_uses_forwarded_get_method() {
    use bytes::Bytes;
    use http::{Method, Version};
    use http_body_util::Empty;
    use hyper::client::conn::http2;
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_method_config(&config_path, backend_port, "GET");
    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";
    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry(config_path.to_str().unwrap(), cert_path, key_path).await;

    let h1_url = format!("ws://127.0.0.1:{gateway_http_port}/ws-echo");
    let (mut h1_ws, _) = tokio_tungstenite::connect_async(&h1_url)
        .await
        .expect("H1 GET upgrade should satisfy the route method policy");
    h1_ws.close(None).await.expect("close H1 WebSocket");

    let mut h1_post = tokio::net::TcpStream::connect(format!("127.0.0.1:{gateway_http_port}"))
        .await
        .expect("connect to gateway H1 port");
    h1_post
        .write_all(
            b"POST /ws-echo HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n\
              Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .await
        .expect("send non-GET H1 upgrade");
    let mut response = [0u8; 512];
    let read = tokio::time::timeout(Duration::from_secs(5), h1_post.read(&mut response))
        .await
        .expect("read non-GET H1 refusal")
        .expect("read H1 response");
    assert!(
        String::from_utf8_lossy(&response[..read]).starts_with("HTTP/1.1 405"),
        "non-GET H1 WebSocket upgrades must be rejected before forwarding: {}",
        String::from_utf8_lossy(&response[..read])
    );
    assert!(
        String::from_utf8_lossy(&response[..read])
            .to_ascii_lowercase()
            .contains("allow: get"),
        "WebSocket method refusal must advertise only GET"
    );

    let h2_stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{gateway_http_port}"))
        .await
        .expect("connect to gateway H2 port");
    let (mut h2_sender, h2_connection) =
        http2::handshake(TokioExecutor::new(), TokioIo::new(h2_stream))
            .await
            .expect("H2 handshake");
    let h2_connection_task = tokio::spawn(async move {
        let _ = h2_connection.await;
    });
    let h2_request = http::Request::builder()
        .method(Method::CONNECT)
        .uri(format!("http://127.0.0.1:{gateway_http_port}/ws-echo"))
        .version(Version::HTTP_2)
        .header(http::header::SEC_WEBSOCKET_VERSION, "13")
        .extension(hyper::ext::Protocol::from_static("websocket"))
        .body(Empty::<Bytes>::new())
        .expect("build H2 Extended CONNECT request");
    let h2_response = h2_sender
        .send_request(h2_request)
        .await
        .expect("send H2 Extended CONNECT");
    assert_eq!(
        h2_response.status(),
        StatusCode::OK,
        "route method policy must see the forwarded GET method"
    );
    h2_connection_task.abort();

    let h3_url = format!("https://localhost:{gateway_https_port}/ws-echo");
    let h3_client = Http3Client::insecure().expect("H3 client");
    let mut h3_ws = h3_client
        .websocket(&h3_url, WebSocketOptions::default())
        .await
        .expect("send H3 Extended CONNECT");
    assert_eq!(
        h3_ws.status,
        StatusCode::OK,
        "H3 route method policy must see the forwarded GET method"
    );
    h3_ws.send_text("h3 get").await.expect("send text");
    assert_eq!(h3_ws.recv_text().await.expect("echo"), "Echo: h3 get");

    gateway.shutdown();
    echo_handle.abort();
}

/// Issue #7188: a clean end of an H3 WebSocket session halts the client's
/// still-open request direction with `STOP_SENDING(H3_NO_ERROR)`, never the
/// `STOP_SENDING(0)` a dropped receive half produces (`0x0` is not an HTTP/3
/// code, so clients log a reset on a successful session).
#[ignore]
#[tokio::test]
async fn test_h3_websocket_clean_close_stops_the_request_direction_with_h3_no_error() {
    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);
    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";
    build_gateway().expect("Failed to build gateway");
    let (mut gateway, _gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry(config_path.to_str().unwrap(), cert_path, key_path).await;

    let h3_url = format!("https://localhost:{gateway_https_port}/ws-echo");
    let h3_client = Http3Client::insecure().expect("H3 client");
    let mut h3_ws = h3_client
        .websocket(&h3_url, WebSocketOptions::default())
        .await
        .expect("send H3 Extended CONNECT");
    assert_eq!(h3_ws.status, StatusCode::OK);
    h3_ws.send_text("before close").await.expect("send text");
    assert_eq!(h3_ws.recv_text().await.expect("echo"), "Echo: before close");

    // A WebSocket Close WITHOUT a QUIC FIN: the client's request direction
    // stays open while the gateway ends the session cleanly.
    h3_ws
        .send_fragment(0x8, &[], true)
        .await
        .expect("send Close frame");
    loop {
        match h3_ws.recv_frame().await {
            Ok(H3WebSocketFrame::Close(_)) | Err(_) => break,
            Ok(_) => continue,
        }
    }

    // The client sees the gateway's STOP_SENDING code on its next write.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let stopped = loop {
        match h3_ws.send_binary(b"after close").await {
            Err(error) => break error.to_string(),
            Ok(()) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the gateway never halted the client's request direction"
                );
                sleep(Duration::from_millis(50)).await;
            }
        }
    };
    assert!(
        stopped.contains("H3_NO_ERROR"),
        "a clean H3 WebSocket end must halt the request direction with H3_NO_ERROR: {stopped}"
    );

    gateway.shutdown();
    echo_handle.abort();
}

/// Issue #2467: response_mock intentionally participates in every WebSocket
/// handshake frontend. Matching and default-unmatched responses must terminate
/// H1 Upgrade and H2/H3 Extended CONNECT before any backend dial or frame relay.
/// A success-shaped (2xx) rule must surface as a final 500 on every frontend,
/// never as an H2 stream reset or an Extended CONNECT "tunnel established"
/// (response_mock-SOL-1).
#[ignore]
#[tokio::test]
async fn test_response_mock_short_circuits_websocket_handshakes_h1_h2_and_h3() {
    use bytes::Bytes;
    use http::{Method, Version};
    use http_body_util::{BodyExt, Empty};
    use hyper::client::conn::http2;
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let backend_port = free_port().await;
    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_response_mock_config(&config_path, backend_port);

    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";
    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry(config_path.to_str().unwrap(), cert_path, key_path).await;

    let h1_client = reqwest::Client::builder()
        .http1_only()
        .build()
        .expect("H1 client");
    let h1_match = h1_client
        .get(format!(
            "http://127.0.0.1:{gateway_http_port}/ws-mock/match"
        ))
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
        .send()
        .await
        .expect("matching H1 response-mock handshake");
    assert_eq!(h1_match.status(), StatusCode::IM_A_TEAPOT);
    assert_eq!(
        h1_match
            .headers()
            .get("x-mock")
            .and_then(|value| value.to_str().ok()),
        Some("ws")
    );
    assert_eq!(
        h1_match.text().await.expect("matching H1 mock body"),
        r#"{"mock":"ws-handshake"}"#
    );

    let h1_miss = h1_client
        .get(format!("http://127.0.0.1:{gateway_http_port}/ws-mock/miss"))
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
        .send()
        .await
        .expect("unmatched H1 response-mock handshake");
    assert_eq!(h1_miss.status(), StatusCode::NOT_FOUND);
    assert!(
        h1_miss
            .text()
            .await
            .expect("unmatched H1 mock body")
            .contains("no mock rule matched")
    );

    let h1_success = h1_client
        .get(format!(
            "http://127.0.0.1:{gateway_http_port}/ws-mock/success"
        ))
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
        .send()
        .await
        .expect("success-shaped H1 response-mock handshake");
    assert_eq!(h1_success.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        h1_success
            .text()
            .await
            .expect("success-shaped H1 mock body")
            .contains("cannot mock a successful WebSocket handshake")
    );

    let h2_stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{gateway_http_port}"))
        .await
        .expect("connect to gateway H2 port");
    let h2_io = TokioIo::new(h2_stream);
    let (mut h2_sender, h2_connection) = http2::handshake(TokioExecutor::new(), h2_io)
        .await
        .expect("H2 handshake");
    let h2_connection_task = tokio::spawn(async move {
        let _ = h2_connection.await;
    });

    let h2_match_request = http::Request::builder()
        .method(Method::CONNECT)
        .uri(format!(
            "http://127.0.0.1:{gateway_http_port}/ws-mock/match"
        ))
        .version(Version::HTTP_2)
        .header(http::header::SEC_WEBSOCKET_VERSION, "13")
        .extension(hyper::ext::Protocol::from_static("websocket"))
        .body(Empty::<Bytes>::new())
        .expect("build matching H2 WebSocket request");
    let h2_match = h2_sender
        .send_request(h2_match_request)
        .await
        .expect("matching H2 response-mock handshake");
    let (h2_match_parts, h2_match_body) = h2_match.into_parts();
    assert_eq!(h2_match_parts.status, StatusCode::IM_A_TEAPOT);
    assert_eq!(
        h2_match_parts
            .headers
            .get("x-mock")
            .and_then(|value| value.to_str().ok()),
        Some("ws")
    );
    let h2_match_body = h2_match_body
        .collect()
        .await
        .expect("matching H2 mock body")
        .to_bytes();
    assert_eq!(h2_match_body.as_ref(), br#"{"mock":"ws-handshake"}"#);

    let h2_miss_request = http::Request::builder()
        .method(Method::CONNECT)
        .uri(format!("http://127.0.0.1:{gateway_http_port}/ws-mock/miss"))
        .version(Version::HTTP_2)
        .header(http::header::SEC_WEBSOCKET_VERSION, "13")
        .extension(hyper::ext::Protocol::from_static("websocket"))
        .body(Empty::<Bytes>::new())
        .expect("build unmatched H2 WebSocket request");
    let h2_miss = h2_sender
        .send_request(h2_miss_request)
        .await
        .expect("unmatched H2 response-mock handshake");
    let (h2_miss_parts, h2_miss_body) = h2_miss.into_parts();
    assert_eq!(h2_miss_parts.status, StatusCode::NOT_FOUND);
    let h2_miss_body = h2_miss_body
        .collect()
        .await
        .expect("unmatched H2 mock body")
        .to_bytes();
    assert!(String::from_utf8_lossy(&h2_miss_body).contains("no mock rule matched"));

    let h2_success_request = http::Request::builder()
        .method(Method::CONNECT)
        .uri(format!(
            "http://127.0.0.1:{gateway_http_port}/ws-mock/success"
        ))
        .version(Version::HTTP_2)
        .header(http::header::SEC_WEBSOCKET_VERSION, "13")
        .extension(hyper::ext::Protocol::from_static("websocket"))
        .body(Empty::<Bytes>::new())
        .expect("build success-shaped H2 WebSocket request");
    let h2_success = h2_sender
        .send_request(h2_success_request)
        .await
        .expect("success-shaped H2 mock must be a final response, not a stream reset");
    let (h2_success_parts, h2_success_body) = h2_success.into_parts();
    assert_eq!(h2_success_parts.status, StatusCode::INTERNAL_SERVER_ERROR);
    let h2_success_body = h2_success_body
        .collect()
        .await
        .expect("success-shaped H2 mock body")
        .to_bytes();
    assert!(
        String::from_utf8_lossy(&h2_success_body)
            .contains("cannot mock a successful WebSocket handshake")
    );
    h2_connection_task.abort();

    let h3_match_url = format!("https://localhost:{gateway_https_port}/ws-mock/match");
    let h3_match_client = Http3Client::insecure().expect("matching H3 client");
    let mut h3_match = h3_match_client
        .websocket(&h3_match_url, WebSocketOptions::default())
        .await
        .expect("matching H3 response-mock handshake");
    assert_eq!(h3_match.status, StatusCode::IM_A_TEAPOT);
    assert_eq!(
        h3_match
            .headers
            .get("x-mock")
            .and_then(|value| value.to_str().ok()),
        Some("ws")
    );
    assert_eq!(
        h3_match
            .recv_body_text()
            .await
            .expect("matching H3 mock body"),
        r#"{"mock":"ws-handshake"}"#
    );

    let h3_miss_url = format!("https://localhost:{gateway_https_port}/ws-mock/miss");
    let h3_miss_client = Http3Client::insecure().expect("unmatched H3 client");
    let mut h3_miss = h3_miss_client
        .websocket(&h3_miss_url, WebSocketOptions::default())
        .await
        .expect("unmatched H3 response-mock handshake");
    assert_eq!(h3_miss.status, StatusCode::NOT_FOUND);
    assert!(
        h3_miss
            .recv_body_text()
            .await
            .expect("unmatched H3 mock body")
            .contains("no mock rule matched")
    );

    let h3_success_url = format!("https://localhost:{gateway_https_port}/ws-mock/success");
    let h3_success_client = Http3Client::insecure().expect("success-shaped H3 client");
    let mut h3_success = h3_success_client
        .websocket(&h3_success_url, WebSocketOptions::default())
        .await
        .expect("success-shaped H3 response-mock handshake");
    assert_eq!(h3_success.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        h3_success
            .recv_body_text()
            .await
            .expect("success-shaped H3 mock body")
            .contains("cannot mock a successful WebSocket handshake")
    );

    gateway.shutdown();
}

/// Test HTTP/3 WebSocket (RFC 9220 Extended CONNECT) proxying through the
/// gateway with a standards-compliant masking client: masked text frames,
/// masked binary frames, and the RFC 6455 §5.1 refusal of an unmasked client
/// frame.
///
/// RFC 9220 §3 adopts RFC 8441's Extended CONNECT mechanism and RFC 8441 §5
/// hands the stream to RFC 6455 unchanged, so there is no HTTP/3 masking
/// exemption — this test previously asserted the inverse (issue #5011).
///
/// `Http3Client::websocket` sends `:authority` from the URL and no Host
/// header. Issue #4416's both-absent reject must not fire on that shape.
#[ignore]
#[tokio::test]
async fn test_h3_websocket_rfc6455_masked_frames_and_unmasked_refusal() {
    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, _gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry(config_path.to_str().unwrap(), cert_path, key_path).await;

    let client = Http3Client::insecure().expect("H3 client");
    let url = format!("https://localhost:{}/ws-echo", gateway_https_port);
    let mut ws = client
        .websocket(&url, WebSocketOptions::default())
        .await
        .expect("H3 WebSocket connect");
    assert_eq!(ws.status, StatusCode::OK);
    assert_ws_security_policy(&ws.headers);
    assert_generated_ws_request_id(&ws.headers);
    assert_no_ws_transport_policy_values(&ws.headers);
    assert_no_h1_only_websocket_headers(&ws.headers);
    assert!(
        ws.headers.get("sec-websocket-protocol").is_none(),
        "backend negotiated no subprotocol, so H3 200 must not invent one"
    );

    // Every client frame the H3 test client sends is masked per RFC 6455 §5.1,
    // with a fresh masking key each time, so these echoes prove the gateway
    // unmasks H3 client frames instead of refusing them.
    ws.send_text("hello h3").await.expect("send text");
    assert_eq!(ws.recv_text().await.expect("text echo"), "Echo: hello h3");

    ws.send_text("second masked h3 frame")
        .await
        .expect("send second text");
    assert_eq!(
        ws.recv_text().await.expect("second text echo"),
        "Echo: second masked h3 frame",
        "a rotated masking key must unmask exactly like the first frame"
    );

    ws.send_binary(&[1, 2, 3, 4, 5]).await.expect("send binary");
    assert_eq!(
        ws.recv_text().await.expect("binary echo"),
        "Echo binary: 5 bytes"
    );

    // The inverse of the old assertion: an UNMASKED client frame is the RFC
    // 6455 §5.1 violation, and H3 refuses it exactly as H1/H2 do.
    let mut unmasked_ws = client
        .websocket(&url, WebSocketOptions::default())
        .await
        .expect("H3 WebSocket connect for unmasked-frame refusal");
    assert_eq!(unmasked_ws.status, StatusCode::OK);
    unmasked_ws
        .send_unmasked_text("unmasked and rejected")
        .await
        .expect("send unmasked text");
    match unmasked_ws.recv_frame().await.expect("protocol close") {
        H3WebSocketFrame::Close(payload) => {
            assert!(
                payload.len() >= 2,
                "protocol close payload must include a status code"
            );
            let code = u16::from_be_bytes([payload[0], payload[1]]);
            assert_eq!(
                code, 1002,
                "unmasked H3 client frames must close as protocol error"
            );
        }
        other => panic!("expected protocol close after unmasked frame, got {other:?}"),
    }

    let preserved_id = "h3-preserved-websocket-id";
    let mut preserved_ws = client
        .websocket(
            &url,
            WebSocketOptions {
                headers: vec![("x-request-id".to_string(), preserved_id.to_string())],
                ..WebSocketOptions::default()
            },
        )
        .await
        .expect("preserved-ID H3 WebSocket connect");
    assert_eq!(preserved_ws.status, StatusCode::OK);
    assert_preserved_ws_request_id(&preserved_ws.headers, preserved_id);
    preserved_ws
        .send_close()
        .await
        .expect("close preserved-ID H3 WebSocket");

    gateway.shutdown();
    echo_handle.abort();
}

/// `FERRUM_HTTP3_WEBSOCKET_ENABLED=false` disables only RFC 9220 Extended
/// CONNECT. Plain HTTP/3 requests on the same listener must continue to work,
/// while a client that sends Extended CONNECT anyway receives 501.
#[ignore]
#[tokio::test]
async fn test_h3_websocket_disabled_env_rejects_extended_connect_only() {
    let dead_ws_backend_port = free_port().await;
    let http_backend_port = free_port().await;
    let http_handle = tokio::spawn(start_http_text_server(http_backend_port, "h3-ok"));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_and_http_config(&config_path, dead_ws_backend_port, http_backend_port);

    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, _gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry_extra_env(
            config_path.to_str().unwrap(),
            cert_path,
            key_path,
            &[("FERRUM_HTTP3_WEBSOCKET_ENABLED", "false")],
        )
        .await;

    let client = Http3Client::insecure().expect("H3 client");
    let plain_url = format!("https://localhost:{}/plain", gateway_https_port);
    let plain = client.get(&plain_url).await.expect("plain H3 request");
    assert_eq!(plain.status, StatusCode::OK);
    assert_eq!(plain.body_text(), "h3-ok");

    let ws_url = format!("https://localhost:{}/ws-echo", gateway_https_port);
    let mut ws = client
        .websocket(&ws_url, WebSocketOptions::default())
        .await
        .expect("H3 WebSocket disabled response");
    assert_eq!(ws.status, StatusCode::NOT_IMPLEMENTED);
    assert!(
        ws.recv_body_text()
            .await
            .expect("disabled H3 WebSocket body")
            .contains("WebSocket over HTTP/3 is disabled"),
        "disabled response should explain H3 WebSocket is disabled"
    );

    gateway.shutdown();
    http_handle.abort();
}

/// H3 WebSocket always uses the shared frame-parsed relay. Verify the global
/// WebSocket frame-size env limit rejects oversized RFC 9220 client frames
/// before they reach the backend.
#[ignore]
#[tokio::test]
async fn test_h3_websocket_global_frame_limit_rejects_oversized_client_frame() {
    let backend_port = free_port().await;
    let oversized_frames = Arc::new(AtomicUsize::new(0));
    let probe_handle = tokio::spawn(start_ws_oversize_probe_server(
        backend_port,
        oversized_frames.clone(),
    ));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";

    build_gateway().expect("Failed to build gateway");
    let frame_limit = WS_H3_FRAME_LIMIT_UNDER_TEST.to_string();
    let extra_env = [(
        "FERRUM_MAX_WEBSOCKET_FRAME_SIZE_BYTES",
        frame_limit.as_str(),
    )];
    let (mut gateway, _gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry_extra_env(
            config_path.to_str().unwrap(),
            cert_path,
            key_path,
            &extra_env,
        )
        .await;

    let client = Http3Client::insecure().expect("H3 client");
    let url = format!("https://localhost:{}/ws-echo", gateway_https_port);
    let mut ws = client
        .websocket(&url, WebSocketOptions::default())
        .await
        .expect("H3 WebSocket connect");
    assert_eq!(ws.status, StatusCode::OK);

    ws.send_text("small h3").await.expect("send small text");
    assert_eq!(
        ws.recv_text().await.expect("small text echo"),
        "Echo: small h3"
    );

    let oversized_payload = "x".repeat(WS_H3_OVERSIZE_FRAME_BYTES);
    ws.send_text(&oversized_payload)
        .await
        .expect("send oversized H3 WebSocket frame");

    let rejected = match tokio::time::timeout(Duration::from_secs(5), ws.recv_frame()).await {
        Ok(Ok(H3WebSocketFrame::Text(text))) => {
            panic!(
                "oversized H3 WebSocket frame was echoed to client ({} bytes)",
                text.len()
            );
        }
        Ok(Ok(H3WebSocketFrame::Binary(data))) => {
            panic!(
                "oversized H3 WebSocket frame was echoed as binary ({} bytes)",
                data.len()
            );
        }
        Ok(Ok(H3WebSocketFrame::Close(_))) | Ok(Err(_)) | Err(_) => true,
        Ok(Ok(other)) => panic!("expected H3 WebSocket close/error, got {other:?}"),
    };
    assert!(rejected, "oversized H3 WebSocket frame should be rejected");

    sleep(Duration::from_millis(200)).await;
    assert_eq!(
        oversized_frames.load(Ordering::Relaxed),
        0,
        "oversized H3 WebSocket frame reached backend despite FERRUM_MAX_WEBSOCKET_FRAME_SIZE_BYTES"
    );

    gateway.shutdown();
    probe_handle.abort();
}

/// The H3 bridge forwards the client's offered subprotocols to the backend
/// H1 Upgrade handshake and mirrors the backend's selected protocol on the
/// RFC 9220 200 response.
#[ignore]
#[tokio::test]
async fn test_h3_websocket_subprotocol_forwarding_and_none() {
    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_echo_server_with_subprotocol(
        backend_port,
        Some("chat.v2"),
    ));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, _gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry(config_path.to_str().unwrap(), cert_path, key_path).await;

    let client = Http3Client::insecure().expect("H3 client");
    let url = format!("https://localhost:{}/ws-echo", gateway_https_port);
    let mut with_subprotocol = client
        .websocket(
            &url,
            WebSocketOptions::default().subprotocols(["chat.v1", "chat.v2"]),
        )
        .await
        .expect("H3 WebSocket connect with subprotocols");
    assert_eq!(with_subprotocol.status, StatusCode::OK);
    assert_ws_security_policy(&with_subprotocol.headers);
    assert_no_ws_transport_policy_values(&with_subprotocol.headers);
    assert_no_h1_only_websocket_headers(&with_subprotocol.headers);
    assert_eq!(
        with_subprotocol
            .headers
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok()),
        Some("chat.v2")
    );
    with_subprotocol
        .send_text("subprotocol")
        .await
        .expect("send text");
    assert_eq!(
        with_subprotocol.recv_text().await.expect("echo"),
        "Echo: subprotocol"
    );
    with_subprotocol.send_close().await.expect("close");

    let mut without_subprotocol = client
        .websocket(&url, WebSocketOptions::default())
        .await
        .expect("H3 WebSocket connect without subprotocol");
    assert_eq!(without_subprotocol.status, StatusCode::OK);
    assert_ws_security_policy(&without_subprotocol.headers);
    assert_no_ws_transport_policy_values(&without_subprotocol.headers);
    assert_no_h1_only_websocket_headers(&without_subprotocol.headers);
    assert!(
        without_subprotocol
            .headers
            .get("sec-websocket-protocol")
            .is_none(),
        "backend should not select a subprotocol when the client offered none"
    );
    without_subprotocol
        .send_text("plain")
        .await
        .expect("send text");
    assert_eq!(
        without_subprotocol.recv_text().await.expect("echo"),
        "Echo: plain"
    );
    without_subprotocol.send_close().await.expect("close");

    gateway.shutdown();
    echo_handle.abort();
}

/// Send one raw H1 WebSocket upgrade with `extra_headers` (complete CRLF-ended
/// field lines) and return the response head.
async fn raw_h1_websocket_upgrade_head(gateway_port: u16, extra_headers: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{gateway_port}"))
        .await
        .expect("connect to gateway H1 port");
    let request = format!(
        "GET /ws-echo HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{extra_headers}\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("send H1 upgrade");
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("read H1 upgrade response")
            .expect("read H1 upgrade response bytes");
        if read == 0 {
            break;
        }
        head.extend_from_slice(&buf[..read]);
    }
    String::from_utf8_lossy(&head).into_owned()
}

/// A client-offered subprotocol that the backend does not select is a valid
/// RFC 6455 handshake (§4.1, §4.2.2): the gateway must relay the backend's 101
/// (H1) / 200 (H3) without inventing a `Sec-WebSocket-Protocol`, and must not
/// charge the client-chosen offer to the circuit breaker as a backend failure.
/// `failure_threshold: 1`, so one misclassified handshake would open the
/// breaker and refuse the plain upgrade at the end.
#[ignore]
#[tokio::test]
async fn test_websocket_unselected_subprotocol_offer_is_not_a_backend_failure() {
    let backend_port = free_port().await;
    // Selects no subprotocol, whatever the client offers.
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_circuit_breaker_config(&config_path, backend_port);

    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";
    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry(config_path.to_str().unwrap(), cert_path, key_path).await;

    for offer in [
        "Sec-WebSocket-Protocol: chat\r\n",
        "Sec-WebSocket-Protocol: chat\r\nSec-WebSocket-Protocol: superchat\r\n",
        "Sec-WebSocket-Protocol: \r\n",
    ] {
        let head = raw_h1_websocket_upgrade_head(gateway_http_port, offer).await;
        assert!(
            head.starts_with("HTTP/1.1 101"),
            "offer {offer:?}: the backend's 101 must be relayed, got: {head}"
        );
        assert!(
            !head
                .to_ascii_lowercase()
                .contains("sec-websocket-protocol:"),
            "offer {offer:?}: the backend selected nothing, so no subprotocol \
             may be answered: {head}"
        );
    }

    let client = Http3Client::insecure().expect("H3 client");
    let url = format!("https://localhost:{gateway_https_port}/ws-echo");
    let mut h3_ws = client
        .websocket(&url, WebSocketOptions::default().subprotocols(["chat"]))
        .await
        .expect("H3 WebSocket connect offering a subprotocol");
    assert_eq!(h3_ws.status, StatusCode::OK);
    assert!(h3_ws.headers.get("sec-websocket-protocol").is_none());
    h3_ws.send_text("offered").await.expect("send text");
    assert_eq!(h3_ws.recv_text().await.expect("echo"), "Echo: offered");
    h3_ws.send_close().await.expect("close");

    // The breaker stayed closed: an upgrade offering nothing still connects.
    let plain_url = format!("ws://127.0.0.1:{gateway_http_port}/ws-echo");
    let (mut plain_ws, _) = tokio_tungstenite::connect_async(&plain_url)
        .await
        .expect("the circuit breaker must not have opened");
    plain_ws
        .send(Message::Text("plain".into()))
        .await
        .expect("send text");
    let reply = plain_ws
        .next()
        .await
        .expect("No reply")
        .expect("Error reading reply");
    assert_eq!(reply, Message::Text("Echo: plain".into()));
    plain_ws.close(None).await.expect("close plain WebSocket");

    gateway.shutdown();
    echo_handle.abort();
}

/// Origin allowlists are enforced before the H3 Extended CONNECT stream is
/// upgraded to backend WebSocket transport.
#[ignore]
#[tokio::test]
async fn test_h3_websocket_origin_allowlist_enforced_before_backend_connect() {
    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_origin_config(&config_path, backend_port);

    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, _gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry(config_path.to_str().unwrap(), cert_path, key_path).await;

    let client = Http3Client::insecure().expect("H3 client");
    let url = format!("https://localhost:{}/ws-echo", gateway_https_port);

    let mut missing_origin = client
        .websocket(&url, WebSocketOptions::default())
        .await
        .expect("H3 WebSocket missing-origin response");
    assert_eq!(missing_origin.status, StatusCode::FORBIDDEN);
    assert_ws_security_policy(&missing_origin.headers);
    assert_no_ws_transport_policy_values(&missing_origin.headers);
    assert_no_h1_only_websocket_headers(&missing_origin.headers);
    assert!(
        missing_origin
            .recv_body_text()
            .await
            .expect("missing-origin body")
            .contains("WebSocket Origin not allowed")
    );

    let mut blocked_origin = client
        .websocket(
            &url,
            WebSocketOptions {
                headers: vec![("origin".to_string(), "https://evil.example.com".to_string())],
                ..Default::default()
            },
        )
        .await
        .expect("H3 WebSocket disallowed-origin response");
    assert_eq!(blocked_origin.status, StatusCode::FORBIDDEN);
    assert_ws_security_policy(&blocked_origin.headers);
    assert_no_ws_transport_policy_values(&blocked_origin.headers);
    assert_no_h1_only_websocket_headers(&blocked_origin.headers);
    assert!(
        blocked_origin
            .recv_body_text()
            .await
            .expect("disallowed-origin body")
            .contains("WebSocket Origin not allowed")
    );

    let mut allowed_origin = client
        .websocket(
            &url,
            WebSocketOptions {
                headers: vec![("origin".to_string(), "HTTPS://APP.EXAMPLE.COM".to_string())],
                ..Default::default()
            },
        )
        .await
        .expect("H3 WebSocket allowed-origin connect");
    assert_eq!(allowed_origin.status, StatusCode::OK);
    assert_ws_security_policy(&allowed_origin.headers);
    assert_no_ws_transport_policy_values(&allowed_origin.headers);
    assert_no_h1_only_websocket_headers(&allowed_origin.headers);
    allowed_origin
        .send_text("origin h3")
        .await
        .expect("send text");
    assert_eq!(
        allowed_origin.recv_text().await.expect("text echo"),
        "Echo: origin h3"
    );
    allowed_origin.send_close().await.expect("close");

    gateway.shutdown();
    echo_handle.abort();
}

/// H3 WebSocket backend setup failures should follow the same retry-on-connect
/// policy and target rotation as H1/H2 WebSockets.
#[ignore]
#[tokio::test]
async fn test_h3_websocket_retry_rotates_to_next_upstream_target() {
    let dead_port_reservation = reserve_refused_tcp_port().expect("reserve refused dead port");
    let dead_port = dead_port_reservation.port;
    let backend_port = free_port().await;

    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_retry_upstream_config(&config_path, dead_port, backend_port);

    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, _gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry(config_path.to_str().unwrap(), cert_path, key_path).await;

    let client = Http3Client::insecure().expect("H3 client");
    let url = format!("https://localhost:{}/ws-echo", gateway_https_port);
    let mut ws = client
        .websocket(&url, WebSocketOptions::default())
        .await
        .expect("H3 WebSocket connect should retry from dead target to live target");
    assert_eq!(ws.status, StatusCode::OK);

    ws.send_text("retry rotation").await.expect("send text");
    assert_eq!(ws.recv_text().await.expect("echo"), "Echo: retry rotation");
    ws.send_close().await.expect("close");

    gateway.shutdown();
    echo_handle.abort();
    let _keep_dead_port = dead_port_reservation;
}

/// A failed H3 WebSocket backend setup should be surfaced as the same 502 JSON
/// response as the H1/H2 upgrade path instead of hanging the CONNECT stream.
#[ignore]
#[tokio::test]
async fn test_h3_websocket_failed_backend_upgrade_returns_502() {
    let dead_port_reservation = reserve_refused_tcp_port().expect("reserve refused dead port");
    let dead_port = dead_port_reservation.port;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, dead_port);

    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, _gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry(config_path.to_str().unwrap(), cert_path, key_path).await;

    let client = Http3Client::insecure().expect("H3 client");
    let url = format!("https://localhost:{}/ws-echo", gateway_https_port);
    let mut ws = client
        .websocket(&url, WebSocketOptions::default())
        .await
        .expect("H3 WebSocket failed-upgrade response");
    assert_eq!(ws.status, StatusCode::BAD_GATEWAY);
    assert_ws_security_policy(&ws.headers);
    assert_no_ws_transport_policy_values(&ws.headers);
    assert_no_h1_only_websocket_headers(&ws.headers);
    assert!(
        ws.recv_body_text()
            .await
            .expect("failed-upgrade body")
            .contains("Backend WebSocket connection failed")
    );

    gateway.shutdown();
    let _keep_dead_port = dead_port_reservation;
}

/// A failed WebSocket backend dial is logged at ERROR with the backend URL,
/// but never with the client's query string: browsers cannot set headers on a
/// WebSocket handshake, so the query routinely carries `?access_token=`
/// credentials (GHSA-pwwg-8543-q37r). Covers the H1 and H3 failure records.
#[ignore]
#[tokio::test]
async fn test_websocket_backend_failure_log_omits_query_credentials() {
    const SECRET: &str = "ws-query-secret-7c1f0e";
    let dead_port_reservation = reserve_refused_tcp_port().expect("reserve refused dead port");
    let dead_port = dead_port_reservation.port;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, dead_port);

    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry(config_path.to_str().unwrap(), cert_path, key_path).await;
    // ERROR/WARN records land in this file (see `start_gateway_with_extra_env`).
    let stderr_path = config_path.with_extension(format!("gateway-{gateway_http_port}.stderr.log"));

    let h1_url = format!(
        "ws://127.0.0.1:{}/ws-echo?access_token={}",
        gateway_http_port, SECRET
    );
    assert!(
        tokio_tungstenite::connect_async(&h1_url).await.is_err(),
        "H1 upgrade to a refused backend must fail"
    );

    let client = Http3Client::insecure().expect("H3 client");
    let h3_url = format!(
        "https://localhost:{}/ws-echo?access_token={}",
        gateway_https_port, SECRET
    );
    let ws = client
        .websocket(&h3_url, WebSocketOptions::default())
        .await
        .expect("H3 WebSocket failed-upgrade response");
    assert_eq!(ws.status, StatusCode::BAD_GATEWAY);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let (h1_lines, h3_lines) = loop {
        let log = std::fs::read_to_string(&stderr_path).unwrap_or_default();
        let h1_lines: Vec<String> = log
            .lines()
            .filter(|line| {
                line.contains("WebSocket backend connection failed") && !line.contains("H3 ")
            })
            .map(str::to_owned)
            .collect();
        let h3_lines: Vec<String> = log
            .lines()
            .filter(|line| line.contains("H3 WebSocket backend connection failed"))
            .map(str::to_owned)
            .collect();
        if (!h1_lines.is_empty() && !h3_lines.is_empty()) || tokio::time::Instant::now() >= deadline
        {
            break (h1_lines, h3_lines);
        }
        sleep(Duration::from_millis(50)).await;
    };
    assert!(
        !h1_lines.is_empty(),
        "expected the H1 WebSocket backend failure record"
    );
    assert!(
        !h3_lines.is_empty(),
        "expected the H3 WebSocket backend failure record"
    );
    for line in h1_lines.iter().chain(h3_lines.iter()) {
        assert!(
            !line.contains(SECRET),
            "WebSocket backend failure log leaked the query credential: {line}"
        );
    }

    gateway.shutdown();
    let _keep_dead_port = dead_port_reservation;
}

/// The H3 bridge releases the per-IP request guard after the 200 upgrade
/// response. Keeping it for the full WebSocket session would make one
/// long-lived socket block ordinary requests from the same client IP.
#[ignore]
#[tokio::test]
async fn test_h3_websocket_releases_per_ip_request_slot_after_200() {
    let ws_backend_port = free_port().await;
    let http_backend_port = free_port().await;

    let echo_handle = tokio::spawn(start_ws_echo_server(ws_backend_port));
    let http_handle = tokio::spawn(start_http_text_server(http_backend_port, "plain-ok"));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_and_http_config(&config_path, ws_backend_port, http_backend_port);

    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, _gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry_extra_env(
            config_path.to_str().unwrap(),
            cert_path,
            key_path,
            &[("FERRUM_MAX_CONCURRENT_REQUESTS_PER_IP", "1")],
        )
        .await;

    let client = Http3Client::insecure().expect("H3 client");
    let ws_url = format!("https://localhost:{}/ws-echo", gateway_https_port);
    let mut ws = client
        .websocket(&ws_url, WebSocketOptions::default())
        .await
        .expect("H3 WebSocket connect");
    assert_eq!(ws.status, StatusCode::OK);

    let plain_url = format!("https://localhost:{}/plain", gateway_https_port);
    let plain = client.get(&plain_url).await.expect("plain H3 request");
    assert_eq!(
        plain.status,
        StatusCode::OK,
        "per-IP request slot should be released after the H3 WS 200 response"
    );
    assert_eq!(plain.body_text(), "plain-ok");

    ws.send_text("still open").await.expect("send text");
    assert_eq!(ws.recv_text().await.expect("echo"), "Echo: still open");
    ws.send_close().await.expect("close");

    gateway.shutdown();
    echo_handle.abort();
    http_handle.abort();
}

/// Disabling `FERRUM_HTTP3_WEBSOCKET_ENABLED` must only gate RFC 9220
/// WebSocket Extended CONNECT. Ordinary HTTP/3 traffic on the same listener
/// must keep working.
#[ignore]
#[tokio::test]
async fn test_h3_websocket_env_disabled_rejects_connect_but_plain_h3_works() {
    let ws_backend_port = free_port().await;
    let http_backend_port = free_port().await;

    let echo_handle = tokio::spawn(start_ws_echo_server(ws_backend_port));
    let http_handle = tokio::spawn(start_http_text_server(http_backend_port, "h3-ok"));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_and_http_config(&config_path, ws_backend_port, http_backend_port);

    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, _gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry_extra_env(
            config_path.to_str().unwrap(),
            cert_path,
            key_path,
            &[("FERRUM_HTTP3_WEBSOCKET_ENABLED", "false")],
        )
        .await;

    let client = Http3Client::insecure().expect("H3 client");
    let plain_url = format!("https://localhost:{gateway_https_port}/plain");
    let plain = client
        .get(&plain_url)
        .await
        .expect("plain H3 request should still work");
    assert_eq!(plain.status, StatusCode::OK);
    assert_eq!(plain.body_text(), "h3-ok");

    let ws_url = format!("https://localhost:{gateway_https_port}/ws-echo");
    let mut ws = client
        .websocket(&ws_url, WebSocketOptions::default())
        .await
        .expect("disabled H3 WebSocket response");
    assert_eq!(ws.status, StatusCode::NOT_IMPLEMENTED);
    assert!(
        ws.recv_body_text()
            .await
            .expect("disabled H3 WebSocket body")
            .contains("WebSocket over HTTP/3 is disabled"),
        "disabled H3 WebSocket response should explain the env gate"
    );

    gateway.shutdown();
    echo_handle.abort();
    http_handle.abort();
}

// ============================================================================
// WebSocket idle timeout and absolute session lifetime
// ============================================================================

/// Read frames until the relay terminates (Close frame, stream end, or transport
/// error) or `deadline` elapses. Non-terminal frames (Pong, echo replies) are
/// ignored. Returns `true` if the gateway closed the session within `deadline`.
async fn ws_session_closed_within<S>(ws: &mut S, deadline: Duration) -> bool
where
    S: futures_util::Stream<Item = Result<Message, WsError>> + Unpin,
{
    let start = tokio::time::Instant::now();
    loop {
        let elapsed = start.elapsed();
        if elapsed >= deadline {
            return false;
        }
        match tokio::time::timeout(deadline - elapsed, ws.next()).await {
            Ok(Some(Ok(Message::Close(_)))) => return true,
            Ok(Some(Ok(_))) => continue, // ignore Pong / echo / other frames
            Ok(Some(Err(_))) => return true, // transport error => relay torn down
            Ok(None) => return true,     // stream ended => relay torn down
            Err(_) => return false,      // deadline elapsed with no termination
        }
    }
}

async fn active_ws_session_closed_within<S>(ws: &mut S, deadline: Duration) -> bool
where
    S: futures_util::Stream<Item = Result<Message, WsError>>
        + futures_util::Sink<Message, Error = WsError>
        + Unpin,
{
    let start = tokio::time::Instant::now();
    let mut sequence = 0u64;
    loop {
        let elapsed = start.elapsed();
        if elapsed >= deadline {
            return false;
        }
        if ws
            .send(Message::Text(format!("lifetime-{sequence}").into()))
            .await
            .is_err()
        {
            return true;
        }
        match tokio::time::timeout(Duration::from_secs(1), ws.next()).await {
            Ok(Some(Ok(Message::Close(_)))) | Ok(Some(Err(_))) | Ok(None) => return true,
            Ok(Some(Ok(_))) | Err(_) => {}
        }
        sequence = sequence.saturating_add(1);
        sleep(Duration::from_millis(100)).await;
    }
}

/// Default-bounded deployments must close a silent WebSocket session once the
/// idle window elapses (frame-parsed relay path).
#[ignore]
#[tokio::test]
async fn test_websocket_idle_timeout_closes_idle_session() {
    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) = start_gateway_plain_with_retry_extra_env(
        config_path.to_str().unwrap(),
        &[("FERRUM_WEBSOCKET_IDLE_TIMEOUT_SECONDS", "2")],
    )
    .await;

    let url = format!("ws://127.0.0.1:{}/ws-echo", gateway_port);
    let (mut ws, _response) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("Failed to connect WebSocket");

    // Session is live: a round-trip succeeds before we go idle.
    ws.send(Message::Text("hello".into()))
        .await
        .expect("Failed to send text");
    let reply = ws.next().await.expect("No reply").expect("Error reading");
    assert_eq!(reply, Message::Text("Echo: hello".into()));

    // Now stay idle. The 2s idle bound must tear the session down; 10s is a
    // generous ceiling (the watchdog fires within a few seconds of inactivity).
    assert!(
        ws_session_closed_within(&mut ws, Duration::from_secs(10)).await,
        "idle WebSocket session should be closed by the gateway within the idle window"
    );

    gateway.shutdown();
    echo_handle.abort();
}

/// Explicit `0` disables only idle expiry; the independent absolute lifetime is
/// intentionally much longer than this test window.
#[ignore]
#[tokio::test]
async fn test_websocket_idle_timeout_disabled_keeps_session_open() {
    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) = start_gateway_plain_with_retry_extra_env(
        config_path.to_str().unwrap(),
        &[("FERRUM_WEBSOCKET_IDLE_TIMEOUT_SECONDS", "0")],
    )
    .await;

    let url = format!("ws://127.0.0.1:{}/ws-echo", gateway_port);
    let (mut ws, _response) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("Failed to connect WebSocket");

    // Stay idle well past any reasonable window — must NOT be closed.
    assert!(
        !ws_session_closed_within(&mut ws, Duration::from_secs(5)).await,
        "with idle timeout disabled (0) the session must stay open while idle"
    );

    // And it is still usable: a round-trip succeeds after the idle period.
    ws.send(Message::Text("still-here".into()))
        .await
        .expect("send after idle should succeed when timeout disabled");
    let reply = ws.next().await.expect("No reply").expect("Error reading");
    assert_eq!(reply, Message::Text("Echo: still-here".into()));

    gateway.shutdown();
    echo_handle.abort();
}

/// Data-frame activity from either direction must refresh the shared idle
/// watermark, keeping a busy session alive past the window; once activity stops
/// the session then closes.
#[ignore]
#[tokio::test]
async fn test_websocket_idle_timeout_activity_refreshes_then_closes() {
    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) = start_gateway_plain_with_retry_extra_env(
        config_path.to_str().unwrap(),
        &[("FERRUM_WEBSOCKET_IDLE_TIMEOUT_SECONDS", "10")],
    )
    .await;

    let url = format!("ws://127.0.0.1:{}/ws-echo", gateway_port);
    let (mut ws, _response) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("Failed to connect WebSocket");

    // Exchange a frame every ~500ms for at least 11s, beyond the 10s idle
    // window. The cadence leaves ample hosted-runner scheduling margin while
    // still proving that each round-trip refreshes the shared watermark.
    for i in 0..22 {
        ws.send(Message::Text(format!("beat-{i}").into()))
            .await
            .expect("send during activity window should succeed");
        let reply = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("echo should arrive while session is kept alive")
            .expect("stream open")
            .expect("no transport error");
        assert_eq!(reply, Message::Text(format!("Echo: beat-{i}").into()));
        sleep(Duration::from_millis(500)).await;
    }

    // Activity stops: the session must now close within the idle window.
    assert!(
        ws_session_closed_within(&mut ws, Duration::from_secs(20)).await,
        "session should close once activity stops and the idle window elapses"
    );

    gateway.shutdown();
    echo_handle.abort();
}

/// H1 Upgrade, H2 Extended CONNECT, and H3 Extended CONNECT must all apply the
/// same absolute lifetime even while bidirectional application frames remain
/// active and the idle timer is disabled.
#[ignore]
#[tokio::test]
async fn test_websocket_max_lifetime_active_traffic_h1_h2_h3_parity() {
    use bytes::Bytes;
    use http::{Method, Version};
    use http_body_util::Empty;
    use hyper::client::conn::http2;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::protocol::Role;

    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";
    build_gateway().expect("Failed to build gateway");
    let extra_env = [
        ("FERRUM_WEBSOCKET_IDLE_TIMEOUT_SECONDS", "0"),
        ("FERRUM_WEBSOCKET_MAX_LIFETIME_SECONDS", "2"),
    ];
    let (mut gateway, gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry_extra_env(
            config_path.to_str().unwrap(),
            cert_path,
            key_path,
            &extra_env,
        )
        .await;

    let h1_url = format!("ws://127.0.0.1:{gateway_http_port}/ws-echo");
    let (mut h1_ws, _) = tokio_tungstenite::connect_async(&h1_url)
        .await
        .expect("H1 WebSocket connect");
    assert!(
        active_ws_session_closed_within(&mut h1_ws, Duration::from_secs(8)).await,
        "active H1 traffic must not extend the maximum lifetime"
    );

    let h2_stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{gateway_http_port}"))
        .await
        .expect("connect H2 gateway");
    let (mut h2_sender, h2_connection) =
        http2::handshake(TokioExecutor::new(), TokioIo::new(h2_stream))
            .await
            .expect("H2 handshake");
    let h2_connection_task = tokio::spawn(async move {
        let _ = h2_connection.await;
    });
    let h2_request = http::Request::builder()
        .method(Method::CONNECT)
        .uri(format!("http://127.0.0.1:{gateway_http_port}/ws-echo"))
        .version(Version::HTTP_2)
        .header(http::header::SEC_WEBSOCKET_VERSION, "13")
        .extension(hyper::ext::Protocol::from_static("websocket"))
        .body(Empty::<Bytes>::new())
        .expect("build H2 WebSocket CONNECT");
    let h2_response = h2_sender
        .send_request(h2_request)
        .await
        .expect("send H2 CONNECT");
    assert_eq!(h2_response.status(), StatusCode::OK);
    let h2_upgraded = hyper::upgrade::on(h2_response).await.expect("H2 upgrade");
    let mut h2_ws =
        WebSocketStream::from_raw_socket(TokioIo::new(h2_upgraded), Role::Client, None).await;
    assert!(
        active_ws_session_closed_within(&mut h2_ws, Duration::from_secs(8)).await,
        "active H2 traffic must not extend the maximum lifetime"
    );
    h2_connection_task.abort();

    let h3_client = Http3Client::insecure().expect("H3 client");
    let h3_url = format!("https://localhost:{gateway_https_port}/ws-echo");
    let mut h3_ws = h3_client
        .websocket(&h3_url, WebSocketOptions::default())
        .await
        .expect("H3 WebSocket connect");
    let h3_start = tokio::time::Instant::now();
    let mut h3_sequence = 0u64;
    let h3_closed = loop {
        if h3_start.elapsed() >= Duration::from_secs(8) {
            break false;
        }
        if h3_ws
            .send_text(&format!("lifetime-{h3_sequence}"))
            .await
            .is_err()
        {
            break true;
        }
        match tokio::time::timeout(Duration::from_secs(1), h3_ws.recv_frame()).await {
            Ok(Ok(H3WebSocketFrame::Close(_))) | Ok(Err(_)) => break true,
            Ok(Ok(_)) | Err(_) => {}
        }
        h3_sequence = h3_sequence.saturating_add(1);
        sleep(Duration::from_millis(100)).await;
    };
    assert!(
        h3_closed,
        "active H3 traffic must not extend the maximum lifetime"
    );

    gateway.shutdown();
    echo_handle.abort();
}

/// A live H1 WebSocket authenticated by a short-lived consumer JWT must stop
/// at the validated credential deadline even while application traffic keeps
/// flowing and the configured maximum lifetime is materially later.
#[ignore]
#[tokio::test]
async fn test_websocket_active_jwt_session_closes_at_credential_expiry() {
    const CREDENTIAL_TTL_SECONDS: i64 = 4;
    const CREDENTIAL_CLOSE_GRACE_SECONDS: u64 = 4;
    const CLOSE_BOUND_SECONDS: u64 = CREDENTIAL_TTL_SECONDS as u64 + CREDENTIAL_CLOSE_GRACE_SECONDS;

    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_jwt_auth_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) = start_gateway_plain_with_retry_extra_env(
        config_path.to_str().unwrap(),
        &[
            ("FERRUM_WEBSOCKET_IDLE_TIMEOUT_SECONDS", "0"),
            ("FERRUM_WEBSOCKET_MAX_LIFETIME_SECONDS", "30"),
        ],
    )
    .await;

    // Mint only after the readiness barrier has proven ownership of the
    // gateway listener, so the short-lived credential is valid at upgrade.
    let token_minted_at = tokio::time::Instant::now();
    let expires_at = UtcTimestamp::now()
        .unix_timestamp()
        .saturating_add(CREDENTIAL_TTL_SECONDS);
    let token = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &serde_json::json!({
            "sub": "ws-jwt-client",
            "exp": expires_at,
            "nbf": 0,
        }),
        &jsonwebtoken::EncodingKey::from_secret(WS_JWT_SECRET.as_bytes()).unwrap(),
    )
    .unwrap_or_else(|_| panic!("failed to sign short-lived functional-test JWT"));

    let url = format!("ws://127.0.0.1:{gateway_port}/ws-jwt");
    let mut request = url
        .as_str()
        .into_client_request()
        .expect("valid JWT WebSocket request");
    request.headers_mut().insert(
        http::header::AUTHORIZATION,
        format!("Bearer {token}")
            .parse()
            .unwrap_or_else(|_| panic!("signed JWT was not a valid authorization header")),
    );
    let (mut ws, response) = tokio_tungstenite::connect_async(request)
        .await
        .unwrap_or_else(|_| panic!("JWT-authenticated WebSocket upgrade must succeed"));
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);

    let mut sequence = 0u64;
    let mut successful_round_trips = 0u64;
    let closed_at_credential_deadline = loop {
        if token_minted_at.elapsed() >= Duration::from_secs(CLOSE_BOUND_SECONDS) {
            break false;
        }
        let payload = format!("jwt-active-{sequence}");
        if ws
            .send(Message::Text(payload.clone().into()))
            .await
            .is_err()
        {
            break true;
        }
        match tokio::time::timeout(Duration::from_secs(1), ws.next()).await {
            Ok(Some(Ok(Message::Text(reply)))) => {
                assert_eq!(reply, format!("Echo: {payload}"));
                successful_round_trips = successful_round_trips.saturating_add(1);
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(Some(Err(_))) | Ok(None) => break true,
            Ok(Some(Ok(_))) | Err(_) => {}
        }
        sequence = sequence.saturating_add(1);
        sleep(Duration::from_millis(100)).await;
    };
    let closed_after = token_minted_at.elapsed();

    assert!(
        successful_round_trips >= 2,
        "JWT-authenticated WebSocket must remain active before credential expiry"
    );
    assert!(
        closed_at_credential_deadline,
        "active JWT-authenticated WebSocket must close in the credential-expiry window"
    );
    assert!(
        closed_after >= Duration::from_secs(2),
        "accepted JWT session must not close immediately after upgrade"
    );
    assert!(
        closed_after < Duration::from_secs(CLOSE_BOUND_SECONDS),
        "credential expiry must close the active session well before the 30-second maximum"
    );

    gateway.shutdown();
    echo_handle.abort();
}

/// Tunnel mode (raw bidirectional copy) must enforce the same idle bound as the
/// frame-parsed relay, so the two modes behave consistently.
#[ignore]
#[tokio::test]
async fn test_websocket_idle_timeout_tunnel_mode_closes_idle_session() {
    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) = start_gateway_plain_with_retry_extra_env(
        config_path.to_str().unwrap(),
        &[
            ("FERRUM_WEBSOCKET_TUNNEL_MODE", "true"),
            ("FERRUM_WEBSOCKET_IDLE_TIMEOUT_SECONDS", "2"),
        ],
    )
    .await;

    let url = format!("ws://127.0.0.1:{}/ws-echo", gateway_port);
    let (mut ws, _response) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("Failed to connect WebSocket");

    // Confirm the tunnel relay is live before idling.
    ws.send(Message::Text("tunnel-hello".into()))
        .await
        .expect("Failed to send text");
    let reply = ws.next().await.expect("No reply").expect("Error reading");
    assert_eq!(reply, Message::Text("Echo: tunnel-hello".into()));

    assert!(
        ws_session_closed_within(&mut ws, Duration::from_secs(10)).await,
        "tunnel-mode idle WebSocket session should be closed within the idle window"
    );

    gateway.shutdown();
    echo_handle.abort();
}

/// Idle-timeout teardown must publish one defined policy Close (1001) so both
/// peers observe a meaningful status instead of asymmetric 1005/1006.
#[ignore]
#[tokio::test]
async fn test_websocket_idle_timeout_sends_symmetric_1001_close() {
    use tokio::sync::mpsc;

    let reservation = crate::scaffolding::reserve_port()
        .await
        .expect("reserve idle-timeout backend port");
    let backend_port = reservation.port;
    let (close_tx, mut backend_closes) = mpsc::unbounded_channel::<(CloseCode, String)>();
    let echo_handle = tokio::spawn(async move {
        let listener = reservation.into_listener();
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let close_tx = close_tx.clone();
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                while let Some(Ok(msg)) = ws.next().await {
                    match msg {
                        Message::Text(text) => {
                            let echo = format!("Echo: {text}");
                            if ws.send(Message::Text(echo.into())).await.is_err() {
                                break;
                            }
                        }
                        Message::Close(Some(close)) => {
                            let _ = close_tx.send((close.code, close.reason.to_string()));
                            let _ = ws.send(Message::Close(Some(close))).await;
                            break;
                        }
                        Message::Close(None) => {
                            let _ = close_tx.send((CloseCode::Status, String::new()));
                            let _ = ws.send(Message::Close(None)).await;
                            break;
                        }
                        _ => {}
                    }
                }
            });
        }
    });

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) = start_gateway_plain_with_retry_extra_env(
        config_path.to_str().unwrap(),
        &[("FERRUM_WEBSOCKET_IDLE_TIMEOUT_SECONDS", "2")],
    )
    .await;

    let url = format!("ws://127.0.0.1:{}/ws-echo", gateway_port);
    let (mut ws, _response) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("Failed to connect WebSocket");

    ws.send(Message::Text("hello".into()))
        .await
        .expect("Failed to send text");
    let reply = ws.next().await.expect("No reply").expect("Error reading");
    assert_eq!(reply, Message::Text("Echo: hello".into()));

    let client_close = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Close(Some(close)))) => break close,
                Some(Ok(Message::Close(None))) => {
                    panic!("idle timeout closed client with 1005/no status")
                }
                Some(Ok(_)) => continue,
                Some(Err(err)) => panic!("idle timeout reset client transport: {err}"),
                None => panic!("idle timeout ended client stream without Close"),
            }
        }
    })
    .await
    .expect("client idle-timeout Close timed out");
    assert_eq!(client_close.code, CloseCode::Away);
    assert_eq!(client_close.reason.as_str(), "idle timeout");

    let (backend_code, backend_reason) =
        tokio::time::timeout(Duration::from_secs(2), backend_closes.recv())
            .await
            .expect("backend idle-timeout Close timed out")
            .expect("backend close channel ended");
    assert_eq!(backend_code, CloseCode::Away);
    assert_eq!(backend_reason, "idle timeout");

    gateway.shutdown();
    echo_handle.abort();
}

/// Backend that completes the upgrade, echoes the first text frame, then
/// hard-resets the TCP connection (SO_LINGER=0 → RST, not FIN) so the gateway
/// observes a transport failure (`connection_reset`) rather than a clean close.
#[allow(clippy::collapsible_match)]
async fn start_ws_reset_after_echo_server(port: u16) {
    let listener = TcpListener::bind_test(format!("127.0.0.1:{}", port))
        .await
        .expect("Failed to bind WS reset-after-echo server");

    loop {
        if let Ok((stream, _addr)) = listener.accept().await {
            tokio::spawn(async move {
                let mut ws = match tokio_tungstenite::accept_async(stream).await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                while let Some(Ok(msg)) = ws.next().await {
                    match msg {
                        Message::Text(text) => {
                            let echo = format!("Echo: {}", text);
                            if ws.send(Message::Text(echo.into())).await.is_err() {
                                return;
                            }
                            // Give the gateway/client a beat to read the echo before
                            // the RST so the reset is cleanly separated from the
                            // unread-echo data a RST could otherwise discard on loopback.
                            sleep(Duration::from_millis(300)).await;
                            let stream = ws.into_inner();
                            // SO_LINGER=0 through socket2: tokio's own setter
                            // is deprecated, and a zero linger never blocks.
                            let _ =
                                socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
                            drop(stream);
                            return;
                        }
                        Message::Close(_) => return,
                        _ => {}
                    }
                }
            });
        }
    }
}

/// A client that sets RSV1 (or any reserved bit) has violated RFC 6455 §5.2;
/// the gateway must close the session with 1002, not Close(None)/1005
/// (issue #4770).
#[ignore]
#[tokio::test]
async fn test_websocket_client_protocol_violation_closes_with_1002() {
    use tokio_tungstenite::tungstenite::protocol::frame::coding::{Data, OpCode};
    use tokio_tungstenite::tungstenite::protocol::frame::{Frame, FrameHeader};

    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) =
        start_gateway_with_retry(config_path.to_str().unwrap(), None, None, None).await;

    let url = format!("ws://127.0.0.1:{}/ws-echo", gateway_port);
    let (mut ws, _response) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("Failed to connect WebSocket");

    let rsv1_frame = Frame::from_payload(
        FrameHeader {
            is_final: true,
            rsv1: true,
            rsv2: false,
            rsv3: false,
            opcode: OpCode::Data(Data::Text),
            mask: None,
        },
        bytes::Bytes::from_static(b"x"),
    );
    ws.send(Message::Frame(rsv1_frame))
        .await
        .expect("send RSV1 frame");

    let close = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Close(Some(close)))) => break close,
                Some(Ok(Message::Close(None))) => {
                    panic!("client protocol violation closed with 1005/no status")
                }
                Some(Ok(_)) => continue,
                Some(Err(err)) => panic!("protocol violation reset client transport: {err}"),
                None => panic!("protocol violation ended client stream without Close"),
            }
        }
    })
    .await
    .expect("client 1002 Close timed out");
    assert_eq!(close.code, CloseCode::Protocol);
    assert_eq!(close.reason.as_str(), "protocol error");

    gateway.shutdown();
    echo_handle.abort();
}

/// A backend that resets mid-relay must not leave the healthy client with a
/// bare EOF (1006): the gateway publishes a defined policy Close (1011 outside
/// drain) to the surviving peer (issue #4770).
#[ignore]
#[tokio::test]
async fn test_websocket_backend_reset_closes_client_with_1011() {
    let backend_port = free_port().await;
    let reset_handle = tokio::spawn(start_ws_reset_after_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) =
        start_gateway_with_retry(config_path.to_str().unwrap(), None, None, None).await;

    let url = format!("ws://127.0.0.1:{}/ws-echo", gateway_port);
    let (mut ws, _response) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("Failed to connect WebSocket");

    ws.send(Message::Text("hello".into()))
        .await
        .expect("Failed to send text");
    let reply = ws.next().await.expect("No reply").expect("Error reading");
    assert_eq!(reply, Message::Text("Echo: hello".into()));

    let close = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Close(Some(close)))) => break close,
                Some(Ok(Message::Close(None))) => {
                    panic!("backend reset closed client with 1005/no status")
                }
                Some(Ok(_)) => continue,
                Some(Err(err)) => panic!("backend reset left client with bare EOF/reset: {err}"),
                None => panic!("backend reset ended client stream without a defined Close"),
            }
        }
    })
    .await
    .expect("client 1011 Close timed out");
    assert_eq!(close.code, CloseCode::Error);
    assert_eq!(close.reason.as_str(), "relay error");

    gateway.shutdown();
    reset_handle.abort();
}

/// Issue #2963: client→backend Ping must not produce a local gateway Pong when
/// the backend never answers. Shared `run_websocket_proxy` path (H1 Upgrade).
#[ignore]
#[tokio::test]
async fn test_websocket_ping_unresponsive_backend_yields_no_local_pong() {
    let backend_port = free_port().await;
    let backend_handle = tokio::spawn(start_ws_silent_ping_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) =
        start_gateway_with_retry(config_path.to_str().unwrap(), None, None, None).await;

    let url = format!("ws://127.0.0.1:{}/ws-echo", gateway_port);
    let (mut ws, _response) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("Failed to connect WebSocket");

    // Prove the session is live, then Ping an unresponsive far side.
    ws.send(Message::Text("alive".into()))
        .await
        .expect("send alive");
    assert_eq!(
        ws.next().await.expect("alive reply").expect("alive ok"),
        Message::Text("Echo: alive".into())
    );

    let payload = vec![0x71, 0x75, 0x78];
    ws.send(Message::Ping(payload.clone().into()))
        .await
        .expect("send Ping");

    match next_ws_message_within(&mut ws, Duration::from_millis(750)).await {
        None => {}
        Some(Ok(Message::Pong(data))) => {
            panic!("gateway must not auto-Pong when backend is silent; got Pong {data:?}")
        }
        Some(other) => panic!("unexpected frame while waiting for silence: {other:?}"),
    }

    gateway.shutdown();
    backend_handle.abort();
}

/// Issue #2963: a responsive backend yields exactly one Pong (no local double).
#[ignore]
#[tokio::test]
async fn test_websocket_ping_responsive_backend_yields_exactly_one_pong() {
    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_ping_responsive_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) =
        start_gateway_with_retry(config_path.to_str().unwrap(), None, None, None).await;

    let url = format!("ws://127.0.0.1:{}/ws-echo", gateway_port);
    let (mut ws, _response) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("Failed to connect WebSocket");

    let payload = vec![0x61, 0x62, 0x63];
    ws.send(Message::Ping(payload.clone().into()))
        .await
        .expect("send Ping");

    let first = next_ws_message_within(&mut ws, Duration::from_secs(2))
        .await
        .expect("expected one Pong")
        .expect("Pong read ok");
    assert_eq!(first, Message::Pong(payload.clone().into()));

    match next_ws_message_within(&mut ws, Duration::from_millis(500)).await {
        None => {}
        Some(Ok(Message::Pong(data))) => {
            panic!("exactly one Pong expected; got a second Pong {data:?}")
        }
        Some(other) => panic!("unexpected trailing frame: {other:?}"),
    }

    gateway.shutdown();
    echo_handle.abort();
}

/// Issue #2963 (backend→client): unresponsive client yields no local gateway
/// Pong toward the backend.
#[ignore]
#[tokio::test]
async fn test_websocket_backend_ping_unresponsive_client_yields_no_local_pong() {
    use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

    let backend_port = free_port().await;
    let pongs = Arc::new(AtomicUsize::new(0));
    let backend_handle = tokio::spawn(start_ws_backend_ping_server(
        backend_port,
        false,
        b"b2c-ping",
        pongs.clone(),
    ));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) =
        start_gateway_with_retry(config_path.to_str().unwrap(), None, None, None).await;

    let url = format!("ws://127.0.0.1:{}/ws-echo", gateway_port);
    // Client also disables auto_pong and ignores Ping so the far side is silent.
    let mut client_cfg = WebSocketConfig::default();
    client_cfg.auto_pong = false;
    let (mut ws, _response) =
        tokio_tungstenite::connect_async_with_config(&url, Some(client_cfg), false)
            .await
            .expect("Failed to connect WebSocket");

    let ping = next_ws_message_within(&mut ws, Duration::from_secs(2))
        .await
        .expect("expected backend Ping")
        .expect("Ping read ok");
    assert_eq!(ping, Message::Ping(b"b2c-ping".to_vec().into()));
    // Do not answer. Gateway must not invent a Pong toward the backend.
    sleep(Duration::from_millis(750)).await;
    assert_eq!(
        pongs.load(Ordering::SeqCst),
        0,
        "gateway must not auto-Pong an unresponsive client"
    );

    let _ = ws.send(Message::Close(None)).await;
    gateway.shutdown();
    backend_handle.abort();
}

/// Issue #2963 (backend→client): responsive client yields exactly one Pong.
#[ignore]
#[tokio::test]
async fn test_websocket_backend_ping_responsive_client_yields_exactly_one_pong() {
    use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

    let backend_port = free_port().await;
    let pongs = Arc::new(AtomicUsize::new(0));
    let backend_handle = tokio::spawn(start_ws_backend_ping_server(
        backend_port,
        false,
        b"b2c-ok",
        pongs.clone(),
    ));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) =
        start_gateway_with_retry(config_path.to_str().unwrap(), None, None, None).await;

    let url = format!("ws://127.0.0.1:{}/ws-echo", gateway_port);
    // Disable client auto_pong so we can assert exactly one explicit reply
    // (and so a gateway-local auto-Pong would still be distinguishable as a
    // second Pong if the bug returned).
    let mut client_cfg = WebSocketConfig::default();
    client_cfg.auto_pong = false;
    let (mut ws, _response) =
        tokio_tungstenite::connect_async_with_config(&url, Some(client_cfg), false)
            .await
            .expect("Failed to connect WebSocket");

    let ping = next_ws_message_within(&mut ws, Duration::from_secs(2))
        .await
        .expect("expected backend Ping")
        .expect("Ping read ok");
    assert_eq!(ping, Message::Ping(b"b2c-ok".to_vec().into()));
    ws.send(Message::Pong(b"b2c-ok".to_vec().into()))
        .await
        .expect("send single client Pong");

    tokio::time::timeout(Duration::from_secs(2), async {
        while pongs.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("backend did not receive client Pong");
    sleep(Duration::from_millis(400)).await;
    assert_eq!(
        pongs.load(Ordering::SeqCst),
        1,
        "exactly one Pong must reach the backend"
    );

    let _ = ws.send(Message::Close(None)).await;
    gateway.shutdown();
    backend_handle.abort();
}

/// Same C2B transparency contract over H2 Extended CONNECT (shared relay).
#[ignore]
#[tokio::test]
async fn test_h2_websocket_ping_unresponsive_backend_yields_no_local_pong() {
    use bytes::Bytes;
    use http::{Method, Version};
    use http_body_util::Empty;
    use hyper::client::conn::http2;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::protocol::Role;

    let backend_port = free_port().await;
    let backend_handle = tokio::spawn(start_ws_silent_ping_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) =
        start_gateway_with_retry(config_path.to_str().unwrap(), None, None, None).await;

    let stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", gateway_port))
        .await
        .expect("connect gateway");
    let _ = stream.set_nodelay(true);
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
        .await
        .expect("H2 handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let request = http::Request::builder()
        .method(Method::CONNECT)
        .uri(format!("http://127.0.0.1:{}/ws-echo", gateway_port))
        .version(Version::HTTP_2)
        .header(http::header::SEC_WEBSOCKET_VERSION, "13")
        .extension(hyper::ext::Protocol::from_static("websocket"))
        .body(Empty::<Bytes>::new())
        .expect("build H2 WebSocket CONNECT");
    let response = sender.send_request(request).await.expect("send H2 CONNECT");
    assert_eq!(response.status(), http::StatusCode::OK);
    let upgraded = hyper::upgrade::on(response).await.expect("H2 upgrade");
    let mut ws = WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Client, None).await;

    ws.send(Message::Ping(vec![9, 6, 3].into()))
        .await
        .expect("send H2 Ping");
    match next_ws_message_within(&mut ws, Duration::from_millis(750)).await {
        None => {}
        Some(Ok(Message::Pong(data))) => {
            panic!("H2 path must not auto-Pong silent backend; got {data:?}")
        }
        Some(other) => panic!("unexpected H2 frame: {other:?}"),
    }

    drop(ws);
    conn_task.abort();
    gateway.shutdown();
    backend_handle.abort();
}

/// Same C2B responsive contract over H2 Extended CONNECT.
#[ignore]
#[tokio::test]
async fn test_h2_websocket_ping_responsive_backend_yields_exactly_one_pong() {
    use bytes::Bytes;
    use http::{Method, Version};
    use http_body_util::Empty;
    use hyper::client::conn::http2;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::protocol::Role;

    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_ping_responsive_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) =
        start_gateway_with_retry(config_path.to_str().unwrap(), None, None, None).await;

    let stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", gateway_port))
        .await
        .expect("connect gateway");
    let _ = stream.set_nodelay(true);
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
        .await
        .expect("H2 handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let request = http::Request::builder()
        .method(Method::CONNECT)
        .uri(format!("http://127.0.0.1:{}/ws-echo", gateway_port))
        .version(Version::HTTP_2)
        .header(http::header::SEC_WEBSOCKET_VERSION, "13")
        .extension(hyper::ext::Protocol::from_static("websocket"))
        .body(Empty::<Bytes>::new())
        .expect("build H2 WebSocket CONNECT");
    let response = sender.send_request(request).await.expect("send H2 CONNECT");
    assert_eq!(response.status(), http::StatusCode::OK);
    let upgraded = hyper::upgrade::on(response).await.expect("H2 upgrade");
    let mut ws = WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Client, None).await;

    let payload = vec![4, 5, 6];
    ws.send(Message::Ping(payload.clone().into()))
        .await
        .expect("send H2 Ping");
    let first = next_ws_message_within(&mut ws, Duration::from_secs(2))
        .await
        .expect("expected one H2 Pong")
        .expect("H2 Pong read ok");
    assert_eq!(first, Message::Pong(payload.into()));
    match next_ws_message_within(&mut ws, Duration::from_millis(500)).await {
        None => {}
        Some(Ok(Message::Pong(data))) => panic!("second H2 Pong: {data:?}"),
        Some(other) => panic!("unexpected trailing H2 frame: {other:?}"),
    }

    drop(ws);
    conn_task.abort();
    gateway.shutdown();
    echo_handle.abort();
}

/// Same C2B transparency contract over H3 Extended CONNECT (shared relay).
#[ignore]
#[tokio::test]
async fn test_h3_websocket_ping_unresponsive_backend_yields_no_local_pong() {
    let backend_port = free_port().await;
    let backend_handle = tokio::spawn(start_ws_silent_ping_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";
    build_gateway().expect("Failed to build gateway");
    let (mut gateway, _gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry(config_path.to_str().unwrap(), cert_path, key_path).await;

    let client = Http3Client::insecure().expect("H3 client");
    let url = format!("https://localhost:{}/ws-echo", gateway_https_port);
    let mut ws = client
        .websocket(&url, WebSocketOptions::default())
        .await
        .expect("H3 WebSocket connect");

    ws.send_fragment(0x9, &[0x68, 0x33], true)
        .await
        .expect("send H3 Ping");
    match tokio::time::timeout(Duration::from_millis(750), ws.recv_frame()).await {
        Err(_) => {}
        Ok(Ok(H3WebSocketFrame::Pong(data))) => {
            panic!("H3 path must not auto-Pong silent backend; got {data:?}")
        }
        Ok(Ok(other)) => panic!("unexpected H3 frame: {other:?}"),
        Ok(Err(err)) => panic!("H3 recv error while expecting silence: {err}"),
    }

    gateway.shutdown();
    backend_handle.abort();
}

/// Same C2B responsive contract over H3 Extended CONNECT.
#[ignore]
#[tokio::test]
async fn test_h3_websocket_ping_responsive_backend_yields_exactly_one_pong() {
    let backend_port = free_port().await;
    let echo_handle = tokio::spawn(start_ws_ping_responsive_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_config(&config_path, backend_port);

    let cert_path = "tests/certs/server.crt";
    let key_path = "tests/certs/server.key";
    build_gateway().expect("Failed to build gateway");
    let (mut gateway, _gateway_http_port, gateway_https_port) =
        start_gateway_tls_with_retry(config_path.to_str().unwrap(), cert_path, key_path).await;

    let client = Http3Client::insecure().expect("H3 client");
    let url = format!("https://localhost:{}/ws-echo", gateway_https_port);
    let mut ws = client
        .websocket(&url, WebSocketOptions::default())
        .await
        .expect("H3 WebSocket connect");

    let payload = [0x68, 0x33, 0x70];
    ws.send_fragment(0x9, &payload, true)
        .await
        .expect("send H3 Ping");
    match tokio::time::timeout(Duration::from_secs(2), ws.recv_frame())
        .await
        .expect("H3 Pong timed out")
        .expect("H3 Pong read")
    {
        H3WebSocketFrame::Pong(data) => assert_eq!(data, payload),
        other => panic!("expected H3 Pong, got {other:?}"),
    }
    match tokio::time::timeout(Duration::from_millis(500), ws.recv_frame()).await {
        Err(_) => {}
        Ok(Ok(H3WebSocketFrame::Pong(data))) => panic!("second H3 Pong: {data:?}"),
        Ok(Ok(other)) => panic!("unexpected trailing H3 frame: {other:?}"),
        Ok(Err(err)) => panic!("H3 recv error after first Pong: {err}"),
    }

    gateway.shutdown();
    echo_handle.abort();
}

// ============================================================================
// Backend handshake responses: forwarded 101 headers (issue #7391), preserved
// Host on direct dials (issue #7392) and relayed backend refusals
// (GHSA-7x2j-3389-2h35) on H1, H2 Extended CONNECT and H3 Extended CONNECT.
// ============================================================================

/// Raw backend for the handshake-response tests. Every request head is read and
/// its `(path, Host)` recorded. A path containing `deny` answers `401` with a
/// challenge and a JSON body; any other WebSocket upgrade answers a valid `101`
/// carrying two `Set-Cookie` lines, an end-to-end header, a header the route's
/// policy removes and a forged gateway diagnostic header, then holds the socket;
/// everything else (plain HTTP, the capability probe) answers `200 plain-ok`.
async fn start_handshake_response_backend(
    listener: TcpListener,
    seen: Arc<std::sync::Mutex<Vec<(String, String)>>>,
) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            continue;
        };
        let seen = seen.clone();
        tokio::spawn(async move {
            let mut head = Vec::new();
            let mut buf = [0u8; 4096];
            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(read) => head.extend_from_slice(&buf[..read]),
                }
            }
            let head = String::from_utf8_lossy(&head).into_owned();
            let path = head
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("")
                .to_string();
            let header = |name: &str| {
                head.lines().find_map(|line| {
                    let (field, value) = line.split_once(':')?;
                    field
                        .trim()
                        .eq_ignore_ascii_case(name)
                        .then(|| value.trim().to_string())
                })
            };
            let is_upgrade =
                header("upgrade").is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
            if is_upgrade {
                seen.lock()
                    .expect("seen lock")
                    .push((path.clone(), header("host").unwrap_or_default()));
            }
            let response = if path.contains("deny") {
                let body = r#"{"error":"backend-auth"}"#;
                format!(
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"ws\"\r\n\
                     Content-Type: application/json\r\nContent-Length: {}\r\n\
                     X-Gateway-Error: forged\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            } else if is_upgrade {
                let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(
                    header("sec-websocket-key").unwrap_or_default().as_bytes(),
                );
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                     Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\
                     Set-Cookie: sid=abc; Path=/\r\nSet-Cookie: theme=dark\r\n\
                     X-Backend-Upgrade: yes\r\nX-Backend-Remove: secret\r\n\
                     X-Gateway-Error: forged\r\n\r\n"
                )
            } else {
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 8\r\n\
                 Connection: close\r\n\r\nplain-ok"
                    .to_string()
            };
            if stream.write_all(response.as_bytes()).await.is_err() {
                return;
            }
            // Hold an upgraded session open until the gateway closes it.
            while let Ok(read) = stream.read(&mut buf).await {
                if read == 0 {
                    break;
                }
            }
        });
    }
}

fn write_ws_handshake_response_config(config_path: &std::path::Path, backend_port: u16) {
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "ws-handshake-response-proxy"
    listen_path: "/ws-hdr"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {backend_port}
    strip_listen_path: true
    preserve_host_header: true
    circuit_breaker:
      failure_threshold: 1
      success_threshold: 1
      timeout_seconds: 60
      failure_status_codes: [500, 502, 503, 504]
      trip_on_connection_errors: true

consumers: []
plugin_configs:
  - id: "plugin-security-headers-ws-handshake-response"
    plugin_name: "security_headers"
    config:
      hsts: true
      set:
        X-WS-Security: "gateway-enforced"
      remove: ["x-backend-remove"]
    scope: global
    enabled: true
"#
    );
    let mut file = std::fs::File::create(config_path).expect("Failed to create config file");
    file.write_all(config.as_bytes())
        .expect("Failed to write config");
}

/// The forwarded backend `101` headers on a successful client handshake.
fn assert_forwarded_backend_handshake_headers(headers: &http::HeaderMap, frontend: &str) {
    let cookies: Vec<&str> = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    assert_eq!(
        cookies,
        ["sid=abc; Path=/", "theme=dark"],
        "{frontend}: every backend Set-Cookie on the 101 must reach the client"
    );
    assert_eq!(
        headers
            .get("x-backend-upgrade")
            .and_then(|value| value.to_str().ok()),
        Some("yes"),
        "{frontend}: end-to-end backend handshake headers must be forwarded"
    );
    assert!(
        headers.get("x-backend-remove").is_none(),
        "{frontend}: response policy must still govern forwarded backend headers"
    );
    assert!(
        headers.get("x-gateway-error").is_none(),
        "{frontend}: a backend copy of a gateway-owned header must not be forwarded"
    );
    assert_eq!(
        headers
            .get("x-ws-security")
            .and_then(|value| value.to_str().ok()),
        Some("gateway-enforced")
    );
}

/// The relayed backend `401` refusal on a failed client handshake.
fn assert_relayed_backend_refusal(status: StatusCode, headers: &http::HeaderMap, frontend: &str) {
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "{frontend}: the backend's refusal must be relayed, not turned into a 502"
    );
    assert_eq!(
        headers
            .get("www-authenticate")
            .and_then(|value| value.to_str().ok()),
        Some("Bearer realm=\"ws\""),
        "{frontend}: the backend challenge must reach the client"
    );
    assert!(
        headers.get("x-gateway-error").is_none(),
        "{frontend}: a relayed backend answer carries no gateway error token"
    );
}

#[ignore]
#[tokio::test]
async fn test_websocket_backend_handshake_response_headers_host_and_refusal_h1_h2_h3() {
    use bytes::Bytes;
    use http::{Method, Version};
    use http_body_util::{BodyExt, Empty};
    use hyper::client::conn::http2;
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind handshake-response backend");
    let backend_port = listener.local_addr().expect("backend addr").port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let backend = tokio::spawn(start_handshake_response_backend(listener, seen.clone()));

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    write_ws_handshake_response_config(&config_path, backend_port);
    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_http_port, gateway_https_port) = start_gateway_tls_with_retry(
        config_path.to_str().unwrap(),
        "tests/certs/server.crt",
        "tests/certs/server.key",
    )
    .await;

    let backend_host_for = |path: &str| {
        seen.lock()
            .expect("seen lock")
            .iter()
            .find(|(seen_path, _)| seen_path == path)
            .map(|(_, host)| host.clone())
    };

    // ── HTTP/1.1 Upgrade ────────────────────────────────────────────────
    let mut h1_request = format!("ws://127.0.0.1:{gateway_http_port}/ws-hdr/up-h1")
        .into_client_request()
        .expect("H1 WebSocket request");
    h1_request.headers_mut().insert(
        http::header::HOST,
        http::HeaderValue::from_static("tenant-h1.example.test"),
    );
    let (mut h1_ws, h1_response) = tokio_tungstenite::connect_async(h1_request)
        .await
        .expect("H1 WebSocket upgrade through the gateway");
    assert_forwarded_backend_handshake_headers(h1_response.headers(), "H1");
    assert_eq!(
        backend_host_for("/up-h1").as_deref(),
        Some("tenant-h1.example.test"),
        "H1: preserve_host_header must reach the direct WebSocket backend"
    );
    let _ = h1_ws.close(None).await;

    let h1_deny = reqwest::Client::builder()
        .http1_only()
        .build()
        .expect("H1 client")
        .get(format!(
            "http://127.0.0.1:{gateway_http_port}/ws-hdr/deny-h1"
        ))
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
        .send()
        .await
        .expect("H1 refused upgrade");
    assert_relayed_backend_refusal(h1_deny.status(), h1_deny.headers(), "H1");
    assert_eq!(
        h1_deny.text().await.expect("H1 refusal body"),
        r#"{"error":"backend-auth"}"#
    );

    // ── HTTP/2 Extended CONNECT (RFC 8441) ──────────────────────────────
    let h2_stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{gateway_http_port}"))
        .await
        .expect("connect to gateway H2 port");
    let (mut h2_sender, h2_connection) =
        http2::handshake(TokioExecutor::new(), TokioIo::new(h2_stream))
            .await
            .expect("H2 handshake");
    let h2_connection_task = tokio::spawn(async move {
        let _ = h2_connection.await;
    });
    let h2_request = |path: &str| {
        http::Request::builder()
            .method(Method::CONNECT)
            .uri(format!("http://tenant-h2.example.test/ws-hdr/{path}"))
            .version(Version::HTTP_2)
            .header(http::header::SEC_WEBSOCKET_VERSION, "13")
            .extension(hyper::ext::Protocol::from_static("websocket"))
            .body(Empty::<Bytes>::new())
            .expect("build H2 WebSocket request")
    };
    let h2_up = h2_sender
        .send_request(h2_request("up-h2"))
        .await
        .expect("H2 Extended CONNECT through the gateway");
    assert_eq!(h2_up.status(), StatusCode::OK);
    assert_forwarded_backend_handshake_headers(h2_up.headers(), "H2");
    assert_eq!(
        backend_host_for("/up-h2").as_deref(),
        Some("tenant-h2.example.test"),
        "H2: preserve_host_header must reach the direct WebSocket backend"
    );
    drop(h2_up);

    let h2_deny = h2_sender
        .send_request(h2_request("deny-h2"))
        .await
        .expect("H2 refused Extended CONNECT");
    let (h2_deny_parts, h2_deny_body) = h2_deny.into_parts();
    assert_relayed_backend_refusal(h2_deny_parts.status, &h2_deny_parts.headers, "H2");
    let h2_deny_body = h2_deny_body
        .collect()
        .await
        .expect("H2 refusal body")
        .to_bytes();
    assert_eq!(h2_deny_body.as_ref(), br#"{"error":"backend-auth"}"#);
    h2_connection_task.abort();

    // ── HTTP/3 Extended CONNECT (RFC 9220) ──────────────────────────────
    let h3_client = Http3Client::insecure().expect("H3 client");
    let h3_up = h3_client
        .websocket(
            &format!("https://localhost:{gateway_https_port}/ws-hdr/up-h3"),
            WebSocketOptions::default(),
        )
        .await
        .expect("H3 Extended CONNECT through the gateway");
    assert_eq!(h3_up.status, StatusCode::OK);
    assert_forwarded_backend_handshake_headers(&h3_up.headers, "H3");
    assert_eq!(
        backend_host_for("/up-h3"),
        Some(format!("localhost:{gateway_https_port}")),
        "H3: preserve_host_header must reach the direct WebSocket backend"
    );
    drop(h3_up);

    let h3_deny_client = Http3Client::insecure().expect("H3 refusal client");
    let mut h3_deny = h3_deny_client
        .websocket(
            &format!("https://localhost:{gateway_https_port}/ws-hdr/deny-h3"),
            WebSocketOptions::default(),
        )
        .await
        .expect("H3 refused Extended CONNECT");
    assert_relayed_backend_refusal(h3_deny.status, &h3_deny.headers, "H3");
    assert_eq!(
        h3_deny.recv_body_text().await.expect("H3 refusal body"),
        r#"{"error":"backend-auth"}"#
    );

    // Three backend 401 refusals against a `failure_threshold: 1` breaker:
    // none may count as a backend failure, so plain HTTP on the same proxy and
    // target still reaches the backend instead of the open breaker's 503.
    let plain = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{gateway_http_port}/ws-hdr/plain"))
        .send()
        .await
        .expect("plain HTTP after refused upgrades");
    assert_eq!(
        plain.status(),
        StatusCode::OK,
        "a backend 4xx upgrade refusal must not open the route's circuit breaker"
    );
    assert_eq!(plain.text().await.expect("plain body"), "plain-ok");

    gateway.shutdown();
    backend.abort();
}

/// Issue #7823: a WebSocket upgrade's backend outcome reaches passive health.
/// A pool of [dead port, live echo backend] with no `retry` ejects the dead
/// target after `unhealthy_threshold` failed upgrades, exactly as plain HTTP
/// does, so later upgrades all succeed. Before the fix the WebSocket handlers
/// settled only the circuit breaker and the dead target kept failing about
/// half of all upgrades.
#[ignore]
#[tokio::test]
async fn test_websocket_upgrade_failures_reach_passive_health() {
    let dead_port_reservation = reserve_refused_tcp_port().expect("reserve refused dead port");
    let dead_port = dead_port_reservation.port;
    let backend_port = free_port().await;

    let echo_handle = tokio::spawn(start_ws_echo_server(backend_port));
    sleep(Duration::from_millis(300)).await;

    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let config_path = temp_dir.path().join("config.yaml");
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "ws-passive-proxy"
    listen_path: "/ws-echo"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {backend_port}
    strip_listen_path: true
    upstream_id: "ws-passive-upstream"
    backend_connect_timeout_ms: 500

upstreams:
  - id: "ws-passive-upstream"
    name: "WS Passive Upstream"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {dead_port}
        weight: 1
      - host: "127.0.0.1"
        port: {backend_port}
        weight: 1
    health_checks:
      passive:
        unhealthy_threshold: 2
        unhealthy_window_seconds: 60
        healthy_after_seconds: 300

consumers: []
plugin_configs: []
"#
    );
    std::fs::File::create(&config_path)
        .expect("Failed to create config file")
        .write_all(config.as_bytes())
        .expect("Failed to write config");

    build_gateway().expect("Failed to build gateway");
    let (mut gateway, gateway_port) =
        start_gateway_with_retry(config_path.to_str().unwrap(), None, None, None).await;

    let url = format!("ws://127.0.0.1:{gateway_port}/ws-echo");
    let mut failures = 0;
    for _ in 0..16 {
        match tokio_tungstenite::connect_async(&url).await {
            Ok((mut ws, _)) => {
                let _ = ws.close(None).await;
            }
            Err(_) => failures += 1,
        }
    }
    // `unhealthy_threshold: 2`: the dead target takes exactly the two failed
    // upgrades that eject it. One extra is tolerated for scheduling slack;
    // before the fix about eight of the sixteen upgrades failed.
    assert!(
        (2..=3).contains(&failures),
        "the dead target must be passively ejected after its failed upgrades; {failures} of 16 upgrades failed"
    );

    gateway.shutdown();
    echo_handle.abort();
    let _keep_dead_port = dead_port_reservation;
}
