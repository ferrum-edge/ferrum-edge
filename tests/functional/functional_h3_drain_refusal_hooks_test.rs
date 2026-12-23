//! Issue #6022: on-the-wire proof that HTTP/3 request-body drain refusals
//! commit through the shared reject path.
//!
//! #6039 routed the native H3 drains' `413` arms and the gRPC bridge drain's
//! capacity and oversize refusals through the reject-path `after_proxy` hooks,
//! the committed-response hooks, and the transaction log. Its tests guard the
//! source structure. These spawn the real binary and check the client-visible
//! and logged result instead:
//!
//! * a reject-path `after_proxy` hook (a global `response_transformer` adding
//!   `x-reject-hook`) shaped the refusal the H3 client received, and
//! * `stdout_logging` wrote the rejected request with
//!   `rejection_phase = "on_final_request_body"`.
//!
//! Covered drains: the frontend's cross-protocol drain (H1 backend), its
//! native-H3 drain (H3 backend), and the buffered gRPC bridge drain (oversize
//! and buffer capacity). The plain bridge's own drain runs only for
//! mesh-tagged targets and stays covered by the `h3_retained_upload_tests`
//! source guards.
//!
//! A charge test proves the native-H3 buffered path returns its request-buffer
//! charge before the response streams.
//!
//! A drain test proves a buffered drain reads on past a trailer section to
//! the stream's own end, so a client that resets after its trailers is
//! refused instead of dispatched as a complete upload. The streamed-upload
//! tests prove the same for an upload streamed over the plain bridge, for every
//! way the request can end without the client's FIN after its trailers: a
//! reset, a reset together with STOP_SENDING, a lost connection, a declared
//! `Content-Length`, an HTTP/2 backend, and the gateway's own response-header
//! timeout. Each backend sees the upload aborted, never completed. Each
//! HTTP/1.1 test first waits until the backend has the upload's head and body,
//! so the abort it asserts is the end of a request the backend really
//! received. That backend counts every connection and every way one ends, and
//! the gateway runs with the plain bridge's debug lines on, so a failure says
//! whether the request never reached the backend or was left open there.
//!
//! The client-abort tests (issue #6772) prove that a client that goes away
//! before response headers is logged with the shared client-abort terminal on
//! the plain bridge, the native-HTTP/3 backend path, and the streaming gRPC
//! bridge: `499` (gRPC `CANCELLED`), `client_disconnect`, and
//! `client_disconnected`, with backend health neutral. A client that leaves
//! after the response head keeps the committed status.
//!
//! The decorator tests (issues #7743, #7857) prove that the gateway's own
//! dispatch-failure `502` / `504` on the plain bridge and on the native-HTTP/3
//! backend path carry the reject-path `after_proxy` decorators (CORS,
//! correlation ID, security headers), as on HTTP/1.1 and HTTP/2.
//!
//! Run with:
//!
//! ```bash
//! cargo build --bin ferrum-edge && \
//!   cargo test --test functional_tests functional_h3_drain_refusal_hooks -- --ignored --nocapture
//! ```

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

use crate::scaffolding::port_registry::TestSocket;

use crate::scaffolding::backends::{
    GrpcStep, H2Step, H3Step, H3TlsConfig, MatchHeaders, MatchRpc, ScriptedGrpcBackend,
    ScriptedH2Backend, ScriptedH3Backend, ScriptedTlsBackend, TcpStep, TlsConfig,
};
use crate::scaffolding::certs::TestCa;
use crate::scaffolding::clients::{Http3Client, Http3GrpcStream};
use crate::scaffolding::harness::GatewayHarness;
use crate::scaffolding::ports::{reserve_colocated_tcp_udp, reserve_port};

const PROXY_ID: &str = "h3-drain-refusal";
pub(super) const UPLOAD_PATH: &str = "/api/upload";
pub(super) const GRPC_PATH: &str = "/api/echo.Echo/Upload";

/// The header the global reject-path `after_proxy` hook adds.
const HOOK_HEADER: &str = "x-reject-hook";
const HOOK_VALUE: &str = "ran";

/// The phase every drain refusal is logged under.
const REJECTION_PHASE: &str = "on_final_request_body";

/// The per-request body ceiling of the oversize cases, far below the upload.
const SMALL_LIMIT: &str = "1024";
const OVERSIZED_UPLOAD_BYTES: usize = 8 * 1024;

/// One 64 KiB reservation block: the smallest request-buffer budget the
/// runtime accepts, and the whole budget in the capacity and charge cases.
const ONE_BLOCK: &str = "65536";
const ONE_BLOCK_BYTES: u64 = 65_536;

/// The canned answer of the plain backends.
const OK_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

// ────────────────────────────────────────────────────────────────────────────
// Configuration and gateway
// ────────────────────────────────────────────────────────────────────────────

pub(super) fn base_proxy(backend_scheme: &str, backend_port: u16) -> Value {
    let mut proxy = json!({
        "id": PROXY_ID,
        "listen_path": "/api",
        "backend_scheme": backend_scheme,
        "backend_host": "127.0.0.1",
        "backend_port": backend_port,
        "strip_listen_path": false,
        "backend_connect_timeout_ms": 5000,
        "backend_read_timeout_ms": 60000,
        "backend_write_timeout_ms": 60000,
    });
    if backend_scheme == "https" {
        proxy["backend_tls_verify_server_cert"] = json!(false);
    }
    proxy
}

/// A retry policy makes the request replayable, so the gateway drains the
/// upload before dispatch instead of streaming it.
pub(super) fn with_retry(mut proxy: Value) -> Value {
    proxy["retry"] = json!({"max_retries": 1, "retry_on_connect_failure": true});
    proxy
}

/// File-mode YAML for `proxy` plus the two global plugins every case observes
/// the refusal through.
pub(super) fn gateway_yaml(proxy: Value, extra_plugins: Vec<Value>) -> String {
    let mut plugin_configs = vec![
        json!({
            "id": "drain-refusal-access-log",
            "plugin_name": "stdout_logging",
            "scope": "global",
            "enabled": true,
            "config": {},
        }),
        json!({
            "id": "drain-refusal-reject-hook",
            "plugin_name": "response_transformer",
            "scope": "global",
            "enabled": true,
            "config": {"rules": [{
                "operation": "add",
                "target": "header",
                "key": HOOK_HEADER,
                "value": HOOK_VALUE,
            }]},
        }),
    ];
    plugin_configs.extend(extra_plugins);
    let config = json!({
        "version": "1",
        "proxies": [proxy],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": plugin_configs,
    });
    serde_yaml::to_string(&config).expect("yaml serialize")
}

fn write_frontend_certs(scratch: &std::path::Path) -> (String, String) {
    let ca = TestCa::new("h3-drain-refusal-gw").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let cert_path = scratch.join("gw.cert.pem");
    let key_path = scratch.join("gw.key.pem");
    std::fs::write(&cert_path, &cert).expect("write cert");
    std::fs::write(&key_path, &key).expect("write key");
    (
        cert_path.to_string_lossy().into_owned(),
        key_path.to_string_lossy().into_owned(),
    )
}

/// Spawn a gateway with an HTTP/3 frontend on an explicit, retried QUIC port.
/// An env-pinned QUIC port cannot be reused after a failed startup, so every
/// attempt takes a fresh port and a fresh scratch directory.
pub(super) async fn spawn_h3_gateway(yaml: String, env: &[(&str, &str)]) -> (GatewayHarness, u16) {
    const STARTUP_ATTEMPTS: u32 = 3;
    let mut last_error = None;
    for attempt in 1..=STARTUP_ATTEMPTS {
        let reservation = reserve_port().await.expect("reserve https port");
        let https_port = reservation.drop_and_take_port();

        let scratch = tempfile::tempdir().expect("scratch");
        let (cert_path, key_path) = write_frontend_certs(scratch.path());
        let mut builder = GatewayHarness::builder()
            .file_config(yaml.clone())
            .log_level("info")
            .capture_output()
            .max_attempts(1)
            .env("FERRUM_ENABLE_HTTP3", "true")
            .env("FERRUM_PROXY_HTTPS_PORT", https_port.to_string())
            .env("FERRUM_FRONTEND_TLS_CERT_PATH", cert_path)
            .env("FERRUM_FRONTEND_TLS_KEY_PATH", key_path)
            .env("FERRUM_TLS_NO_VERIFY", "true")
            .env("FERRUM_POOL_WARMUP_ENABLED", "false");
        for (key, value) in env {
            builder = builder.env(*key, *value);
        }

        match builder.spawn().await {
            Ok(harness) => {
                Box::leak(Box::new(scratch));
                return (harness, https_port);
            }
            Err(error) => {
                eprintln!(
                    "H3 drain-refusal harness attempt {attempt}/{STARTUP_ATTEMPTS} failed: {error}"
                );
                last_error = Some(error.to_string());
                if attempt < STARTUP_ATTEMPTS {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }
    panic!(
        "H3 drain-refusal harness failed after {STARTUP_ATTEMPTS} attempts: {}",
        last_error.unwrap_or_else(|| "no startup error recorded".to_string())
    );
}

pub(super) fn proxy_url(https_port: u16, path: &str) -> String {
    format!("https://127.0.0.1:{https_port}{path}")
}

async fn fetch_capability_entry(harness: &GatewayHarness) -> Option<Value> {
    let body = harness.get_admin_json("/backend-capabilities").await.ok()?;
    body["entries"].as_array().cloned()?.into_iter().next()
}

/// Wait until the capability registry classifies the backend `h3=supported`,
/// so the request takes the native-H3 backend path.
pub(super) async fn wait_for_h3_supported(harness: &GatewayHarness) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(entry) = fetch_capability_entry(harness).await
            && entry["plain_http"]["h3"].as_str() == Some("supported")
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the capability registry must classify the backend h3=supported so the request \
             takes the native-H3 path; logs:\n{}",
            harness.captured_combined().unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Backends
// ────────────────────────────────────────────────────────────────────────────

/// A plain HTTP/1.1 backend that answers `200` and counts the requests whose
/// request line names `path`, so a capability probe is never mistaken for a
/// forwarded upload.
async fn spawn_counting_http1_backend(
    path: &'static str,
) -> (u16, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind backend");
    let port = listener.local_addr().expect("backend addr").port();
    let hits = Arc::new(AtomicUsize::new(0));
    let task_hits = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                continue;
            };
            let hits = Arc::clone(&task_hits);
            tokio::spawn(async move {
                let mut head: Vec<u8> = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => head.extend_from_slice(&buf[..read]),
                    }
                }
                let head = String::from_utf8_lossy(&head);
                let request_line = head.lines().next().unwrap_or_default();
                if request_line.contains(path) {
                    hits.fetch_add(1, Ordering::SeqCst);
                }
                let _ = socket.write_all(OK_RESPONSE).await;
            });
        }
    });
    (port, hits, task)
}

/// A TLS gRPC backend that would answer any RPC. The refusal cases assert it
/// never receives one.
pub(super) async fn spawn_grpc_backend() -> (u16, ScriptedGrpcBackend) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind backend");
    let port = listener.local_addr().expect("backend addr").port();
    let ca = TestCa::new("h3-drain-refusal-grpc-be").expect("ca");
    let (cert, key) = ca.valid().expect("backend leaf");
    let backend = ScriptedGrpcBackend::builder_tls(listener, &cert, &key)
        .expect("backend tls")
        .step(GrpcStep::AcceptRpc(MatchRpc::any()))
        .step(GrpcStep::SendInitialHeaders)
        .step(GrpcStep::RespondMessage(Bytes::from_static(b"unexpected")))
        .step(GrpcStep::RespondStatus {
            code: 0,
            message: "",
        })
        .spawn()
        .expect("spawn grpc backend");
    (port, backend)
}

/// A native-H3 backend running `steps`, plus the TCP+TLS sidecar on the same
/// port that answers the capability probe. Returns the backend port.
pub(super) async fn spawn_native_h3_backend(
    name: &str,
    steps: Vec<H3Step>,
) -> (u16, ScriptedH3Backend) {
    let (backend_port, udp, tls) = reserve_native_h3_backend(name).await;
    let h3_backend = ScriptedH3Backend::builder(udp, tls)
        .steps(steps)
        .spawn()
        .expect("spawn h3 backend");
    (backend_port, h3_backend)
}

/// The UDP socket and certificate for an HTTP/3 backend, with a TLS listener on
/// the same TCP port for the capability probe.
pub(super) async fn reserve_native_h3_backend(name: &str) -> (u16, UdpSocket, H3TlsConfig) {
    let ca = TestCa::new(name).expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;
    let probe_backend = ScriptedTlsBackend::builder(
        tcp_res.into_listener(),
        TlsConfig::new(cert.clone(), key.clone())
            .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(OK_RESPONSE.to_vec()))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls probe backend");
    Box::leak(Box::new(probe_backend));
    (
        backend_port,
        udp_res.into_socket(),
        H3TlsConfig::new(cert, key),
    )
}

// ────────────────────────────────────────────────────────────────────────────
// Client and assertions
// ────────────────────────────────────────────────────────────────────────────

/// What the H3 client received for one upload.
struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Open a client-driven H3 POST stream, retrying the QUIC handshake briefly so
/// the test does not race the listener coming up.
async fn open_upload_stream(url: &str, content_type: &str) -> Http3GrpcStream {
    open_upload_stream_with_headers(url, content_type, &[]).await
}

/// [`open_upload_stream`] with extra request headers.
pub(super) async fn open_upload_stream_with_headers(
    url: &str,
    content_type: &str,
    headers: &[(&str, &str)],
) -> Http3GrpcStream {
    let client = Http3Client::insecure().expect("H3 client");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match client
            .open_request_stream_with_content_type(url, content_type, headers)
            .await
        {
            Ok(stream) => return stream,
            Err(error) => {
                assert!(
                    Instant::now() < deadline,
                    "the H3 upload stream never opened: {error}"
                );
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }
    }
}

/// POST `body` over H3 with no `Content-Length`, in 1 KiB DATA frames. A
/// refusal may stop the upload (`STOP_SENDING`) before it completes, so send
/// and finish errors are expected; the response head is not.
async fn h3_upload(url: &str, content_type: &str, body: &[u8]) -> Answer {
    let mut stream = open_upload_stream(url, content_type).await;
    for chunk in body.chunks(1024) {
        let sent = stream.send_raw_data(Bytes::copy_from_slice(chunk)).await;
        if sent.is_err() {
            break;
        }
    }
    let _ = stream.finish().await;
    let (status, headers) = stream.recv_response().await.expect("response head");
    let body = stream
        .recv_body_and_trailers()
        .await
        .map(|(body, _)| body)
        .unwrap_or_default();
    Answer {
        status,
        headers,
        body,
    }
}

/// Length-prefix a gRPC message (1-byte flag + 4-byte BE length + payload).
pub(super) fn grpc_frame(message: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(message.len() + 5);
    framed.push(0);
    framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
    framed.extend_from_slice(message);
    framed
}

fn assert_reject_hook_ran(answer: &Answer) {
    assert_eq!(
        answer.header(HOOK_HEADER),
        Some(HOOK_VALUE),
        "the reject-path after_proxy hook must shape the refusal; got {} {:?} {}",
        answer.status,
        answer.headers,
        answer.body_text()
    );
}

/// Wait for the transaction-log entry `stdout_logging` writes for the refusal.
async fn wait_for_rejection_log(harness: &GatewayHarness) -> Value {
    wait_for_rejection_phase(harness, REJECTION_PHASE).await
}

async fn wait_for_rejection_phase(harness: &GatewayHarness, expected_phase: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let logs = harness.captured_combined().unwrap_or_default();
        if let Some(entry) = logs
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line.trim()).ok())
            .find(|entry| {
                let phase = entry.pointer("/metadata/rejection_phase");
                entry.get("proxy_id").and_then(Value::as_str) == Some(PROXY_ID)
                    && phase.and_then(Value::as_str) == Some(expected_phase)
            })
        {
            return entry;
        }
        assert!(
            Instant::now() < deadline,
            "stdout_logging must log the refusal under rejection_phase {expected_phase:?}; \
             logs:\n{logs}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Wait for the `stdout_logging` transaction entry for this proxy's `path`
/// that `matches` accepts.
pub(super) async fn wait_for_transaction(
    harness: &GatewayHarness,
    path: &str,
    what: &str,
    matches: impl Fn(&Value) -> bool,
) -> Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let logs = harness.captured_combined().unwrap_or_default();
        if let Some(entry) = logs
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line.trim()).ok())
            .find(|entry| {
                entry.get("proxy_id").and_then(Value::as_str) == Some(PROXY_ID)
                    && entry.get("request_path").and_then(Value::as_str) == Some(path)
                    && matches(entry)
            })
        {
            return entry;
        }
        assert!(
            Instant::now() < deadline,
            "stdout_logging must log {what} for {path}; logs:\n{logs}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Wait for the transaction entry for `path` logged with HTTP `status`.
async fn wait_for_status(harness: &GatewayHarness, path: &str, status: u64) -> Value {
    wait_for_transaction(harness, path, &format!("a {status}"), |entry| {
        entry.get("response_status_code").and_then(Value::as_u64) == Some(status)
    })
    .await
}

/// Every `stdout_logging` transaction entry logged for this proxy's `path`.
fn transactions_for(harness: &GatewayHarness, path: &str) -> Vec<Value> {
    harness
        .captured_combined()
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line.trim()).ok())
        .filter(|entry| {
            entry.get("proxy_id").and_then(Value::as_str) == Some(PROXY_ID)
                && entry.get("request_path").and_then(Value::as_str) == Some(path)
        })
        .collect()
}

/// Each request gets exactly one terminal record (issue #6772): after the
/// expected entries appeared, no second record follows for the same requests.
async fn assert_transaction_count(harness: &GatewayHarness, path: &str, expected: usize) {
    tokio::time::sleep(Duration::from_millis(500)).await;
    let entries = transactions_for(harness, path);
    assert_eq!(
        entries.len(),
        expected,
        "each request to {path} must be logged exactly once: {entries:#?}"
    );
}

/// The gateway's runtime `client_disconnects` counter.
async fn client_disconnect_count(harness: &GatewayHarness) -> u64 {
    harness
        .get_admin_json("/metrics/runtime")
        .await
        .expect("runtime metrics")["http"]["client_disconnects"]
        .as_u64()
        .unwrap_or(0)
}

/// The runtime disconnect counter reaches exactly `expected` and stays there.
/// `/metrics/runtime` is cached briefly, so poll, then re-read past the cache.
async fn assert_client_disconnects(harness: &GatewayHarness, expected: u64) {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut seen = client_disconnect_count(harness).await;
    while seen < expected && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
        seen = client_disconnect_count(harness).await;
    }
    assert_eq!(
        seen, expected,
        "client_disconnects must count each abort once"
    );
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        client_disconnect_count(harness).await,
        expected,
        "a terminal must not be counted twice"
    );
}

/// Issue #6772: the shared pre-header client-abort terminal, as logged.
fn assert_client_abort_entry(entry: &Value) {
    assert_eq!(entry["response_status_code"], 499, "{entry}");
    assert_eq!(entry["error_class"], "client_disconnect", "{entry}");
    assert_eq!(entry["client_disconnected"], true, "{entry}");
}

/// The aggregate buffered-request budget from the authenticated `/overload`
/// snapshot.
async fn request_buffer_snapshot(harness: &GatewayHarness) -> Value {
    let overload = harness
        .get_admin_json("/overload")
        .await
        .expect("GET /overload");
    overload["request_buffer"].clone()
}

// ────────────────────────────────────────────────────────────────────────────
// Native H3 frontend drains
// ────────────────────────────────────────────────────────────────────────────

/// The frontend drains a replayable upload bound for an HTTP/1.1 backend
/// before the cross-protocol bridge runs. Its `413` arm commits through the
/// reject hooks and the transaction log.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_cross_protocol_drain_oversize_runs_reject_hooks_and_logs() {
    let (backend_port, hits, backend_task) = spawn_counting_http1_backend(UPLOAD_PATH).await;
    let yaml = gateway_yaml(with_retry(base_proxy("http", backend_port)), Vec::new());
    let env = [("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", SMALL_LIMIT)];
    let (harness, https_port) = spawn_h3_gateway(yaml, &env).await;

    let answer = h3_upload(
        &proxy_url(https_port, UPLOAD_PATH),
        "application/octet-stream",
        &[b'u'; OVERSIZED_UPLOAD_BYTES],
    )
    .await;

    assert_eq!(
        answer.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        answer.body_text()
    );
    assert_reject_hook_ran(&answer);
    let entry = wait_for_rejection_log(&harness).await;
    assert_eq!(
        entry.get("response_status_code").and_then(Value::as_u64),
        Some(413),
        "{entry}"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the refused upload must never reach the backend"
    );
    backend_task.abort();
}

/// Issue #7744: a declared `Content-Length` over the request ceiling is refused
/// by the H3 frontend's fast path before any dispatch. The `413` commits through
/// the reject hooks and is written to the transaction log under the phase
/// HTTP/1.1 and HTTP/2 use, exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_declared_content_length_oversize_runs_reject_hooks_and_logs() {
    let (backend_port, hits, backend_task) = spawn_counting_http1_backend(UPLOAD_PATH).await;
    let yaml = gateway_yaml(base_proxy("http", backend_port), Vec::new());
    let env = [("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", SMALL_LIMIT)];
    let (harness, https_port) = spawn_h3_gateway(yaml, &env).await;

    let declared = OVERSIZED_UPLOAD_BYTES.to_string();
    let mut stream = open_upload_stream_with_headers(
        &proxy_url(https_port, UPLOAD_PATH),
        "application/octet-stream",
        &[("content-length", declared.as_str())],
    )
    .await;
    // The refusal is decided from the declared length; the upload itself may
    // be stopped before it is sent.
    let _ = stream.send_raw_data(Bytes::from(vec![b'u'; 64])).await;
    let (status, headers) = stream.recv_response().await.expect("response head");
    let body = stream
        .recv_body_and_trailers()
        .await
        .map(|(body, _)| body)
        .unwrap_or_default();
    let answer = Answer {
        status,
        headers,
        body,
    };

    assert_eq!(
        answer.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        answer.body_text()
    );
    assert_reject_hook_ran(&answer);
    let entry = wait_for_rejection_phase(&harness, "request_body_refused_before_dispatch").await;
    assert_eq!(
        entry.get("response_status_code").and_then(Value::as_u64),
        Some(413),
        "{entry}"
    );
    assert_transaction_count(&harness, UPLOAD_PATH, 1).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the refused upload must never reach the backend"
    );
    backend_task.abort();
}

/// The same drain on the native-H3 backend path: a replayable upload bound for
/// an H3-capable backend is drained before the native pool dispatches.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn h3_native_drain_oversize_runs_reject_hooks_and_logs() {
    let (backend_port, h3_backend) = spawn_native_h3_backend(
        "h3-drain-refusal-native",
        vec![
            H3Step::AcceptStream,
            H3Step::RespondHeaders(vec![(":status", "200".to_string())]),
            H3Step::RespondData(Bytes::from_static(b"ok")),
        ],
    )
    .await;
    let yaml = gateway_yaml(with_retry(base_proxy("https", backend_port)), Vec::new());
    let env = [("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", SMALL_LIMIT)];
    let (harness, https_port) = spawn_h3_gateway(yaml, &env).await;
    wait_for_h3_supported(&harness).await;
    let requests_before = h3_backend.received_requests().await.len();

    let answer = h3_upload(
        &proxy_url(https_port, UPLOAD_PATH),
        "application/octet-stream",
        &[b'n'; OVERSIZED_UPLOAD_BYTES],
    )
    .await;

    assert_eq!(
        answer.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        answer.body_text()
    );
    assert_reject_hook_ran(&answer);
    let entry = wait_for_rejection_log(&harness).await;
    assert_eq!(
        entry.get("response_status_code").and_then(Value::as_u64),
        Some(413),
        "{entry}"
    );
    assert_eq!(
        h3_backend.received_requests().await.len(),
        requests_before,
        "the refused upload must never reach the H3 backend"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// gRPC bridge drain
// ────────────────────────────────────────────────────────────────────────────

/// A buffered response keeps a gRPC request off the streaming bridge, so the
/// buffered bridge drains the upload itself. Its oversize refusal answers
/// `RESOURCE_EXHAUSTED` through the reject hooks and the transaction log.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_grpc_bridge_drain_oversize_runs_reject_hooks_and_logs() {
    let (backend_port, backend) = spawn_grpc_backend().await;
    let mut proxy = base_proxy("https", backend_port);
    proxy["response_body_mode"] = json!("buffer");
    let (harness, https_port) = spawn_h3_gateway(
        gateway_yaml(proxy, Vec::new()),
        &[("FERRUM_MAX_GRPC_RECV_SIZE_BYTES", SMALL_LIMIT)],
    )
    .await;
    let streams_before = backend.received_stream_count();

    let answer = h3_upload(
        &proxy_url(https_port, GRPC_PATH),
        "application/grpc",
        &grpc_frame(&[b'g'; OVERSIZED_UPLOAD_BYTES]),
    )
    .await;

    assert_eq!(
        answer.status,
        StatusCode::OK,
        "gRPC errors ride on HTTP 200"
    );
    assert_eq!(
        answer.header("grpc-status"),
        Some("8"),
        "an oversized upload is RESOURCE_EXHAUSTED; got {:?}",
        answer.headers
    );
    assert_eq!(
        answer.header("grpc-message"),
        Some("Request body exceeds maximum size")
    );
    assert_reject_hook_ran(&answer);
    wait_for_rejection_log(&harness).await;
    assert_eq!(
        backend.received_stream_count(),
        streams_before,
        "the refused upload must never reach the gRPC backend"
    );
}

/// The same drain when the shared request-buffer budget cannot cover the
/// upload's retained bytes: a two-block upload under a 1 MiB gRPC ceiling
/// against a one-block budget. The budget is charged by what the drain
/// retains, so the upload must outgrow it before it is refused.
/// `FERRUM_REQUEST_BUFFER_FALLBACK_MAX_BYTES` has a 64 KiB floor, which also
/// floors the total budget; this case pins both values to that minimum.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_grpc_bridge_drain_capacity_refusal_runs_reject_hooks_and_logs() {
    let (backend_port, backend) = spawn_grpc_backend().await;
    let mut proxy = base_proxy("https", backend_port);
    proxy["response_body_mode"] = json!("buffer");
    let (harness, https_port) = spawn_h3_gateway(
        gateway_yaml(proxy, Vec::new()),
        &[
            ("FERRUM_MAX_GRPC_RECV_SIZE_BYTES", "1048576"),
            ("FERRUM_REQUEST_BUFFER_FALLBACK_MAX_BYTES", ONE_BLOCK),
            ("FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES", ONE_BLOCK),
        ],
    )
    .await;
    let streams_before = backend.received_stream_count();

    let answer = h3_upload(
        &proxy_url(https_port, GRPC_PATH),
        "application/grpc",
        &grpc_frame(&[b'g'; 2 * ONE_BLOCK_BYTES as usize]),
    )
    .await;

    assert_eq!(
        answer.status,
        StatusCode::OK,
        "gRPC errors ride on HTTP 200"
    );
    assert_eq!(
        answer.header("grpc-status"),
        Some("8"),
        "a buffer-capacity refusal is RESOURCE_EXHAUSTED; got {:?}",
        answer.headers
    );
    assert_eq!(
        answer.header("grpc-message"),
        Some("Request buffering capacity exceeded")
    );
    assert_reject_hook_ran(&answer);
    wait_for_rejection_log(&harness).await;
    assert_eq!(
        backend.received_stream_count(),
        streams_before,
        "the refused upload must never reach the gRPC backend"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Request-buffer charge on the native-H3 path
// ────────────────────────────────────────────────────────────────────────────

/// A buffered request body on the native-H3 path returns its request-buffer
/// charge once dispatch is done, before the response streams. The budget is
/// one block, so a charge held for the life of the response would show as
/// reserved for as long as the backend keeps the response open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn h3_native_buffered_request_releases_its_charge_before_the_response_streams() {
    let (backend_port, h3_backend) = spawn_native_h3_backend(
        "h3-drain-refusal-charge",
        vec![
            H3Step::AcceptStream,
            H3Step::RespondHeaders(vec![
                (":status", "200".to_string()),
                ("content-type", "text/event-stream".to_string()),
            ]),
            H3Step::RespondData(Bytes::from_static(b"event: one\n\n")),
            H3Step::StallFor(Duration::from_secs(30)),
        ],
    )
    .await;
    // `body_validator` buffers a JSON upload; no retry, so the response
    // streams.
    let mut proxy = base_proxy("https", backend_port);
    proxy["plugins"] = json!([{"plugin_config_id": "drain-refusal-body-validator"}]);
    let validator = json!({
        "id": "drain-refusal-body-validator",
        "plugin_name": "body_validator",
        "scope": "proxy",
        "proxy_id": PROXY_ID,
        "enabled": true,
        "config": {"required_fields": ["name"]},
    });
    let (harness, https_port) = spawn_h3_gateway(
        gateway_yaml(proxy, vec![validator]),
        &[
            ("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", ONE_BLOCK),
            ("FERRUM_REQUEST_BUFFER_FALLBACK_MAX_BYTES", ONE_BLOCK),
            ("FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES", ONE_BLOCK),
        ],
    )
    .await;
    wait_for_h3_supported(&harness).await;
    let url = proxy_url(https_port, UPLOAD_PATH);
    let requests_before = h3_backend.received_requests().await.len();

    // The route inspects, and therefore buffers, the upload.
    let invalid = h3_upload(&url, "application/json", br#"{"other":1}"#).await;
    assert_eq!(
        invalid.status,
        StatusCode::BAD_REQUEST,
        "body_validator must inspect the buffered upload; got {}",
        invalid.body_text()
    );
    let snapshot = request_buffer_snapshot(&harness).await;
    assert_eq!(
        snapshot["total_bytes"].as_u64(),
        Some(ONE_BLOCK_BYTES),
        "{snapshot}"
    );

    let mut stream = open_upload_stream(&url, "application/json").await;
    stream
        .send_raw_data(Bytes::from_static(br#"{"name":"charge"}"#))
        .await
        .expect("send upload");
    stream.finish().await.expect("finish upload");
    let (status, _) = stream.recv_response().await.expect("response head");
    assert_eq!(status, StatusCode::OK);
    let first = stream
        .recv_data()
        .await
        .expect("first response chunk")
        .expect("a DATA frame, not EOF");
    assert_eq!(
        &first[..],
        b"event: one\n\n",
        "the response must come from the native-H3 backend"
    );
    assert_eq!(
        h3_backend.received_requests().await.len(),
        requests_before + 1
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snapshot = request_buffer_snapshot(&harness).await;
        if snapshot["reserved_bytes"].as_u64() == Some(0) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the buffered request must return its charge before its response streams; \
             still reserved while the response is open: {snapshot}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(500), stream.recv_data())
            .await
            .is_err(),
        "the response must still be open while the charge reads released"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// End of the request stream after a trailer section
// ────────────────────────────────────────────────────────────────────────────

/// What the gateway logs when a request task ends with a stream error.
const REQUEST_ERROR_LOG: &str = "HTTP/3 request error";

fn upload_trailers() -> HeaderMap {
    let mut trailers = HeaderMap::new();
    trailers.insert(
        "x-upload-digest",
        http::HeaderValue::from_static("sha-256=done"),
    );
    trailers
}

/// Wait until the gateway's captured output contains `needle`.
async fn wait_for_log_line(harness: &GatewayHarness, needle: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let logs = harness.captured_combined().unwrap_or_default();
        if logs.contains(needle) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the gateway must log {needle:?}; logs:\n{logs}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A trailer section ends the request body, not the request stream. A client
/// that sends its trailers and then resets the stream instead of finishing it
/// cancelled the request, so the buffered drain must read on to the stream's
/// own end and refuse the upload rather than dispatch it as complete. The
/// control upload on the same route, trailers then FIN, still reaches the
/// backend.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_buffered_drain_refuses_a_reset_after_the_trailer_section() {
    let (backend_port, hits, backend_task) = spawn_counting_http1_backend(UPLOAD_PATH).await;
    let yaml = gateway_yaml(with_retry(base_proxy("http", backend_port)), Vec::new());
    let (harness, https_port) = spawn_h3_gateway(yaml, &[]).await;
    let url = proxy_url(https_port, UPLOAD_PATH);

    // The pause lets the gateway read the trailer section before the reset
    // arrives: h3 surfaces a reset ahead of frames it still has buffered, which
    // would refuse the upload without exercising the end-of-stream read.
    let mut reset = open_upload_stream(&url, "application/octet-stream").await;
    reset
        .send_raw_data(Bytes::from_static(b"cancelled upload"))
        .await
        .expect("send upload");
    reset
        .send_request_trailers(upload_trailers())
        .await
        .expect("send trailers");
    tokio::time::sleep(Duration::from_millis(500)).await;
    reset.cancel_request_upload();
    wait_for_log_line(&harness, REQUEST_ERROR_LOG).await;
    let entry = wait_for_rejection_phase(&harness, "client_disconnect_buffered_h3_upload").await;
    assert_eq!(entry["client_disconnected"], true);
    assert_eq!(entry["error_class"], "client_disconnect");
    assert_eq!(entry["response_status_code"], 499);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "a request reset after its trailer section must never reach the backend"
    );
    drop(reset);

    let mut complete = open_upload_stream(&url, "application/octet-stream").await;
    complete
        .send_raw_data(Bytes::from_static(b"complete upload"))
        .await
        .expect("send upload");
    complete
        .send_request_trailers(upload_trailers())
        .await
        .expect("send trailers");
    complete.finish().await.expect("finish upload");
    let (status, _) = complete.recv_response().await.expect("response head");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "only the upload that ended with FIN reaches the backend"
    );
    backend_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_buffered_grpc_upload_reset_is_cancelled_and_logged_before_write() {
    let (backend_port, backend) = spawn_grpc_backend().await;
    let mut proxy = base_proxy("https", backend_port);
    proxy["response_body_mode"] = json!("buffer");
    let (harness, https_port) = spawn_h3_gateway(
        gateway_yaml(proxy, Vec::new()),
        &[("FERRUM_MAX_GRPC_RECV_SIZE_BYTES", ONE_BLOCK)],
    )
    .await;
    let streams_before = backend.received_stream_count();
    let mut upload =
        open_upload_stream(&proxy_url(https_port, GRPC_PATH), "application/grpc").await;
    upload
        .send_raw_data(Bytes::from(grpc_frame(b"cancelled")))
        .await
        .expect("upload DATA");
    // A reset can overtake unaccepted HEADERS and discard the entire stream.
    // Observe the bridge's real upload reservation before cancelling, so this
    // exercises an admitted body read and its terminal accounting.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let snapshot = request_buffer_snapshot(&harness).await;
        // Charges are byte-granular: the drain holds exactly the bytes it read.
        if snapshot["reserved_bytes"].as_u64() > Some(0) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the bridge must admit the upload before cancellation: {snapshot}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    upload.cancel_request_upload();
    let entry =
        wait_for_rejection_phase(&harness, "client_disconnect_buffered_h3_bridge_upload").await;
    let (status, headers) = upload.recv_response().await.expect("cancellation response");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get("grpc-status").and_then(|v| v.to_str().ok()),
        Some("1")
    );
    assert_eq!(
        headers.get(HOOK_HEADER).and_then(|v| v.to_str().ok()),
        Some(HOOK_VALUE)
    );
    assert_eq!(entry["client_disconnected"], true);
    assert_eq!(entry["error_class"], "client_disconnect");
    assert_eq!(entry["metadata"]["grpc_status"], "1");
    assert_eq!(backend.received_stream_count(), streams_before);
}

// ────────────────────────────────────────────────────────────────────────────
// Streamed upload: end of the request stream after a trailer section
// ────────────────────────────────────────────────────────────────────────────

/// What one streamed-upload backend saw on the connections it accepted.
///
/// Every connection is counted, and so is every way one can end, so a failure
/// tells a request the backend never received (no upload head, or a
/// connection that closed before its head was complete) apart from one the
/// gateway left open (an upload head with neither end).
#[derive(Default)]
pub(super) struct StreamedUploadEnds {
    /// Connections accepted, the capability probe's included.
    connections: AtomicUsize,
    /// Connections that closed before a complete request head.
    closed_before_head: AtomicUsize,
    /// The bytes those connections delivered before they closed.
    pre_head_bytes: AtomicUsize,
    /// Request heads whose request line names the upload path.
    pub(super) upload_heads: AtomicUsize,
    /// Uploads whose body bytes had begun to arrive after the head.
    upload_bodies_started: AtomicUsize,
    /// Request bodies that reached their end by their own framing.
    pub(super) completed: AtomicUsize,
    /// Request bodies whose connection closed before that end.
    pub(super) aborted: AtomicUsize,
}

pub(super) fn count(counter: &AtomicUsize) -> usize {
    counter.load(Ordering::SeqCst)
}

impl StreamedUploadEnds {
    /// Uploads the backend received that have neither completed nor aborted.
    pub(super) fn open_uploads(&self) -> usize {
        let ended = count(&self.completed) + count(&self.aborted);
        count(&self.upload_heads).saturating_sub(ended)
    }

    /// Every count, for a failure message.
    pub(super) fn summary(&self) -> String {
        format!(
            "connections = {}, closed before a complete head = {} ({} bytes), \
             upload heads = {}, upload bodies started = {}, completed = {}, aborted = {}, \
             still open = {}",
            count(&self.connections),
            count(&self.closed_before_head),
            count(&self.pre_head_bytes),
            count(&self.upload_heads),
            count(&self.upload_bodies_started),
            count(&self.completed),
            count(&self.aborted),
            self.open_uploads(),
        )
    }
}

/// Whether a chunked request body has reached its terminal (last) chunk.
fn chunked_body_complete(body: &[u8]) -> bool {
    body.starts_with(b"0\r\n\r\n") || body.windows(7).any(|window| window == b"\r\n0\r\n\r\n")
}

/// Whether the request body framed by `head` is complete in `body`: by its
/// `Content-Length` when the head declares one, by the terminal chunk
/// otherwise.
fn request_body_complete(head: &str, body: &[u8]) -> bool {
    let declared_length = head.lines().skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if !name.trim().eq_ignore_ascii_case("content-length") {
            return None;
        }
        value.trim().parse::<usize>().ok()
    });
    match declared_length {
        Some(length) => body.len() >= length,
        None => chunked_body_complete(body),
    }
}

/// A plain HTTP/1.1 backend that reads every upload to `path` to its end by the
/// upload's own framing: its `Content-Length` if the gateway forwarded one, the
/// terminal chunk otherwise. A body that reaches its end counts as completed
/// and is answered `200`; a connection that closes first counts as aborted.
/// Requests to any other target (the capability probe) are answered and not
/// counted as uploads. Every connection, and every one that closed before its
/// head was complete, is counted too.
pub(super) async fn spawn_streamed_upload_backend(
    path: &'static str,
) -> (u16, Arc<StreamedUploadEnds>, JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind backend");
    let port = listener.local_addr().expect("backend addr").port();
    let ends = Arc::new(StreamedUploadEnds::default());
    let task_ends = Arc::clone(&ends);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                continue;
            };
            task_ends.connections.fetch_add(1, Ordering::SeqCst);
            let ends = Arc::clone(&task_ends);
            tokio::spawn(async move {
                let mut received: Vec<u8> = Vec::new();
                let mut buf = [0u8; 4096];
                let head_end = loop {
                    let head_end = received.windows(4).position(|window| window == b"\r\n\r\n");
                    if let Some(at) = head_end {
                        break at + 4;
                    }
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            let partial = received.len();
                            ends.closed_before_head.fetch_add(1, Ordering::SeqCst);
                            ends.pre_head_bytes.fetch_add(partial, Ordering::SeqCst);
                            return;
                        }
                        Ok(read) => received.extend_from_slice(&buf[..read]),
                    }
                };
                let head = String::from_utf8_lossy(&received[..head_end]).into_owned();
                if !head.lines().next().unwrap_or_default().contains(path) {
                    let _ = socket.write_all(OK_RESPONSE).await;
                    return;
                }
                ends.upload_heads.fetch_add(1, Ordering::SeqCst);
                let mut body_started = false;
                loop {
                    let body = &received[head_end..];
                    if !body_started && !body.is_empty() {
                        body_started = true;
                        ends.upload_bodies_started.fetch_add(1, Ordering::SeqCst);
                    }
                    if request_body_complete(&head, body) {
                        ends.completed.fetch_add(1, Ordering::SeqCst);
                        let _ = socket.write_all(OK_RESPONSE).await;
                        return;
                    }
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            ends.aborted.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        Ok(read) => received.extend_from_slice(&buf[..read]),
                    }
                }
            });
        }
    });
    (port, ends, task)
}

/// The gateway's own evidence for the streamed-upload tests: the plain bridge
/// logs, at `debug`, each upload it aborts before a backend response (and
/// whether the backend transport had begun that request) and each time the
/// backend transport takes the abort from the body.
const STREAMED_UPLOAD_LOG_FILTER: &str = "info,ferrum_edge::http3::cross_protocol=debug";

/// How long a streamed-upload test waits for the backend to see one step.
const UPLOAD_OBSERVATION_WINDOW: Duration = Duration::from_secs(10);

/// Spawn the gateway for one streamed-upload test, with the plain bridge's
/// debug evidence in its captured output.
async fn spawn_streamed_upload_gateway(proxy: Value) -> (GatewayHarness, u16) {
    let yaml = gateway_yaml(proxy, Vec::new());
    spawn_h3_gateway(yaml, &[("RUST_LOG", STREAMED_UPLOAD_LOG_FILTER)]).await
}

/// Wait until the backend has the upload's head and the start of its body.
/// The test ends the upload only after this, so the end it then asserts is the
/// end of a request the backend really received.
async fn wait_for_upload_body_started(harness: &GatewayHarness, ends: &StreamedUploadEnds) {
    let deadline = Instant::now() + UPLOAD_OBSERVATION_WINDOW;
    while count(&ends.upload_bodies_started) == 0 {
        assert!(
            Instant::now() < deadline,
            "the backend must receive the upload's head and first body bytes before the test \
             ends the upload; {}; logs:\n{}",
            ends.summary(),
            harness.captured_combined().unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Wait until no upload the backend received is still open, then require that
/// none completed and that the cancelled one ended aborted: its connection
/// closed before the terminal chunk. The backend had already received the
/// upload (`wait_for_upload_body_started`), so an upload still open at the
/// deadline is a backend request the gateway left open, and a completed one is
/// a cancelled upload delivered as whole.
async fn assert_upload_aborted(harness: &GatewayHarness, ends: &StreamedUploadEnds) {
    let deadline = Instant::now() + UPLOAD_OBSERVATION_WINDOW;
    while ends.open_uploads() > 0 {
        assert!(
            Instant::now() < deadline,
            "the gateway must end the backend request of a cancelled upload, never leave it \
             open; {}; logs:\n{}",
            ends.summary(),
            harness.captured_combined().unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        count(&ends.completed),
        0,
        "a request cancelled after its trailer section must never complete at the backend; {}",
        ends.summary()
    );
    assert!(
        count(&ends.aborted) > 0,
        "the backend must see the cancelled upload aborted; {}; logs:\n{}",
        ends.summary(),
        harness.captured_combined().unwrap_or_default()
    );
}

/// Open a streamed upload, send its body and its trailer section, and leave the
/// request stream open. Waits until the backend has the upload, then pauses so
/// the gateway reads the trailer section before the test ends the stream some
/// other way: h3 surfaces a reset ahead of frames it still has buffered, which
/// would abort the upload without exercising the end-of-stream read. Then
/// confirms the trailers alone did not end the backend's request body.
async fn upload_through_trailers(
    url: &str,
    headers: &[(&str, &str)],
    harness: &GatewayHarness,
    ends: &StreamedUploadEnds,
) -> Http3GrpcStream {
    let mut upload =
        open_upload_stream_with_headers(url, "application/octet-stream", headers).await;
    upload
        .send_raw_data(Bytes::from_static(b"cancelled upload"))
        .await
        .expect("send upload");
    upload
        .send_request_trailers(upload_trailers())
        .await
        .expect("send trailers");
    wait_for_upload_body_started(harness, ends).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        count(&ends.completed),
        0,
        "a trailer section alone must not end the backend's request body; {}",
        ends.summary()
    );
    upload
}

/// The streamed counterpart of the drain test above, over the plain
/// HTTP/3-to-HTTP/1.1 bridge: no retry and no body plugin, so the upload
/// streams to the backend as it arrives. A trailer section ends the body but
/// not the request stream, so the bridge must not end the backend's body until
/// the client's FIN. A client that resets after its trailers, here with
/// `H3_NO_ERROR`, cancelled the request: the backend sees its connection close
/// before the terminal chunk, never a completed upload. The control upload on
/// the same route, trailers then FIN, completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_streamed_upload_aborts_the_backend_body_on_a_reset_after_the_trailer_section() {
    let (backend_port, ends, backend_task) = spawn_streamed_upload_backend(UPLOAD_PATH).await;
    let proxy = base_proxy("http", backend_port);
    let (harness, https_port) = spawn_streamed_upload_gateway(proxy).await;
    let url = proxy_url(https_port, UPLOAD_PATH);

    let mut reset = upload_through_trailers(&url, &[], &harness, &ends).await;
    reset.reset_request_upload(h3::error::Code::H3_NO_ERROR);
    assert_upload_aborted(&harness, &ends).await;
    drop(reset);

    let mut complete = open_upload_stream(&url, "application/octet-stream").await;
    complete
        .send_raw_data(Bytes::from_static(b"complete upload"))
        .await
        .expect("send upload");
    complete
        .send_request_trailers(upload_trailers())
        .await
        .expect("send trailers");
    complete.finish().await.expect("finish upload");
    let (status, _) = complete.recv_response().await.expect("response head");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        count(&ends.completed),
        1,
        "only the upload that ended with FIN completes at the backend; {}",
        ends.summary()
    );
    assert_eq!(
        count(&ends.aborted),
        1,
        "the reset upload is the only aborted one; {}",
        ends.summary()
    );
    backend_task.abort();
}

/// The cancel shape browsers and most QUIC stacks use: RESET_STREAM on the
/// upload and STOP_SENDING on the response, usually in one packet. The
/// gateway's response-cancel watcher can then win the dispatch race before the
/// reader sees its own read error, so the gateway must abort the backend upload
/// itself rather than let the halted reader end it cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_streamed_upload_aborts_the_backend_body_on_reset_and_stop_sending_after_trailers() {
    let (backend_port, ends, backend_task) = spawn_streamed_upload_backend(UPLOAD_PATH).await;
    let proxy = base_proxy("http", backend_port);
    let (harness, https_port) = spawn_streamed_upload_gateway(proxy).await;
    let url = proxy_url(https_port, UPLOAD_PATH);

    let mut upload = upload_through_trailers(&url, &[], &harness, &ends).await;
    upload.cancel_response_download();
    upload.reset_request_upload(h3::error::Code::H3_NO_ERROR);
    assert_upload_aborted(&harness, &ends).await;
    // Issue #6772: whichever signal wins the race, the request is the shared
    // client-abort terminal.
    assert_client_abort_entry(&wait_for_status(&harness, UPLOAD_PATH, 499).await);
    drop(upload);
    backend_task.abort();
}

/// A client that loses its connection after its trailers, without finishing or
/// resetting the request stream, cancelled the request too. The lost connection
/// can reach the gateway's connection watchers before the reader, and either
/// way the backend sees the upload aborted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_streamed_upload_aborts_the_backend_body_on_a_lost_connection_after_trailers() {
    let (backend_port, ends, backend_task) = spawn_streamed_upload_backend(UPLOAD_PATH).await;
    let proxy = base_proxy("http", backend_port);
    let (harness, https_port) = spawn_streamed_upload_gateway(proxy).await;
    let url = proxy_url(https_port, UPLOAD_PATH);

    let upload = upload_through_trailers(&url, &[], &harness, &ends).await;
    upload.close_connection();
    assert_upload_aborted(&harness, &ends).await;
    // Issue #6772: a lost connection before any response head is the shared
    // client-abort terminal, never status `0`.
    assert_client_abort_entry(&wait_for_status(&harness, UPLOAD_PATH, 499).await);
    drop(upload);
    backend_task.abort();
}

/// A client that declared its `Content-Length` and sent every declared byte
/// before its trailers and reset. The streamed bridge never forwards the
/// client's `Content-Length`, so the backend's body ends only with the
/// terminal chunk, which a cancelled upload never gets. The backend reads by
/// whichever framing it receives, so a forwarded length would show up here as
/// a completed upload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_streamed_upload_with_a_declared_length_aborts_the_backend_body_on_a_reset() {
    let (backend_port, ends, backend_task) = spawn_streamed_upload_backend(UPLOAD_PATH).await;
    let proxy = base_proxy("http", backend_port);
    let (harness, https_port) = spawn_streamed_upload_gateway(proxy).await;
    let url = proxy_url(https_port, UPLOAD_PATH);

    // `upload_through_trailers` sends exactly these 16 bytes.
    let headers = [("content-length", "16")];
    let mut upload = upload_through_trailers(&url, &headers, &harness, &ends).await;
    upload.reset_request_upload(h3::error::Code::H3_NO_ERROR);
    assert_upload_aborted(&harness, &ends).await;
    drop(upload);
    backend_task.abort();
}

/// The HTTP/2 backend variant. Its request body ends only with END_STREAM, and
/// hyper's HTTP/2 pipe can deliver a clean body end before the dropped request
/// is cancelled, so this is the backend that exposes a body stream ending
/// cleanly. A cancel after the trailers, here both directions together, must
/// reset the backend's request stream instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_streamed_upload_resets_the_http2_backend_stream_on_a_cancel_after_trailers() {
    const ENDED_CLEANLY: &str = "request body ended without a reset";
    let ca = TestCa::new("h3-streamed-upload-h2").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let reservation = reserve_port().await.expect("h2 backend port");
    let backend_port = reservation.port;
    let backend = ScriptedH2Backend::builder_tls(reservation.into_listener(), &cert, &key)
        .expect("h2 tls builder")
        .repeat_script(true)
        .step(H2Step::ExpectHeaders(MatchHeaders::path(UPLOAD_PATH)))
        .step(H2Step::ExpectRequestReset(Duration::from_secs(20)))
        .spawn()
        .expect("spawn h2 tls backend");
    let proxy = base_proxy("https", backend_port);
    let (harness, https_port) = spawn_streamed_upload_gateway(proxy).await;
    let url = proxy_url(https_port, UPLOAD_PATH);

    let mut upload = open_upload_stream(&url, "application/octet-stream").await;
    upload
        .send_raw_data(Bytes::from_static(b"cancelled upload"))
        .await
        .expect("send upload");
    upload
        .send_request_trailers(upload_trailers())
        .await
        .expect("send trailers");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let ended_cleanly = |errors: &[String]| errors.iter().any(|e| e.contains(ENDED_CLEANLY));
    assert!(
        !ended_cleanly(backend.step_errors().await.as_slice()),
        "a trailer section alone must not end the backend's request stream"
    );
    upload.cancel_response_download();
    upload.reset_request_upload(h3::error::Code::H3_NO_ERROR);

    let deadline = Instant::now() + UPLOAD_OBSERVATION_WINDOW;
    while backend.request_reset_codes().is_empty() {
        let errors = backend.step_errors().await;
        assert!(
            !ended_cleanly(errors.as_slice()),
            "the HTTP/2 backend saw the cancelled upload end cleanly: {errors:?}"
        );
        assert!(
            Instant::now() < deadline,
            "the HTTP/2 backend must see its request stream reset; errors = {errors:?}; logs:\n{}",
            harness.captured_combined().unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let errors = backend.step_errors().await;
    assert!(
        !ended_cleanly(errors.as_slice()),
        "the HTTP/2 backend saw the cancelled upload end cleanly: {errors:?}"
    );
    drop(upload);
}

/// The gateway's own halt. A client that sends its trailers but never its FIN
/// leaves the backend's body open, so the response-header wait fires while
/// the backend is waiting on the CLIENT: that is the client's timeout, `408`,
/// never a backend `504`. The gateway gave up on that request, so the backend
/// must see the upload aborted, not ended cleanly as a truncated body it would
/// accept as complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_streamed_upload_header_timeout_aborts_the_backend_body() {
    let (backend_port, ends, backend_task) = spawn_streamed_upload_backend(UPLOAD_PATH).await;
    let mut proxy = base_proxy("http", backend_port);
    proxy["backend_read_timeout_ms"] = json!(1500);
    let (harness, https_port) = spawn_streamed_upload_gateway(proxy).await;
    let url = proxy_url(https_port, UPLOAD_PATH);

    let mut upload = upload_through_trailers(&url, &[], &harness, &ends).await;
    let (status, _) = upload.recv_response().await.expect("response head");
    assert_eq!(
        status,
        StatusCode::REQUEST_TIMEOUT,
        "a backend still waiting for the client's FIN is answered on the header wait as the client's timeout"
    );
    assert_upload_aborted(&harness, &ends).await;
    drop(upload);
    backend_task.abort();
}

// ────────────────────────────────────────────────────────────────────────────
// Client-abort terminal (issue #6772)
// ────────────────────────────────────────────────────────────────────────────

/// A circuit breaker that would open on the first `499`, `502`, or `504`: if a
/// client abort were charged to the backend, the next request would be shed.
fn with_one_strike_breaker(mut proxy: Value) -> Value {
    proxy["circuit_breaker"] = json!({
        "failure_threshold": 1,
        "failure_status_codes": [499, 502, 504],
    });
    proxy
}

/// A client that resets its streamed upload over the plain HTTP/3-to-HTTP
/// bridge after its trailers, before any response head, is logged and counted
/// with the shared client-abort terminal (`499`, `client_disconnect`,
/// `client_disconnected`) instead of status `0`. Backend health stays neutral:
/// a one-strike circuit breaker still admits the next upload, which ends with
/// FIN and completes as the normal-FIN control.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_streamed_upload_client_abort_logs_499_and_leaves_backend_health_neutral() {
    let (backend_port, ends, backend_task) = spawn_streamed_upload_backend(UPLOAD_PATH).await;
    let proxy = with_one_strike_breaker(base_proxy("http", backend_port));
    let (harness, https_port) = spawn_streamed_upload_gateway(proxy).await;
    let url = proxy_url(https_port, UPLOAD_PATH);

    let disconnects_before = client_disconnect_count(&harness).await;
    let mut reset = upload_through_trailers(&url, &[], &harness, &ends).await;
    reset.reset_request_upload(h3::error::Code::H3_NO_ERROR);
    assert_upload_aborted(&harness, &ends).await;
    assert_client_abort_entry(&wait_for_status(&harness, UPLOAD_PATH, 499).await);
    assert_transaction_count(&harness, UPLOAD_PATH, 1).await;
    assert_client_disconnects(&harness, disconnects_before + 1).await;
    drop(reset);

    let mut complete = open_upload_stream(&url, "application/octet-stream").await;
    complete
        .send_raw_data(Bytes::from_static(b"complete upload"))
        .await
        .expect("send upload");
    complete.finish().await.expect("finish upload");
    let (status, _) = complete.recv_response().await.expect("response head");
    assert_eq!(
        status,
        StatusCode::OK,
        "a client abort must not open the backend's circuit breaker"
    );
    let entry = wait_for_status(&harness, UPLOAD_PATH, 200).await;
    assert_ne!(entry["client_disconnected"], true, "{entry}");
    assert_transaction_count(&harness, UPLOAD_PATH, 2).await;
    assert_client_disconnects(&harness, disconnects_before + 1).await;
    assert_eq!(
        count(&ends.completed),
        1,
        "only the upload that ended with FIN completes at the backend; {}",
        ends.summary()
    );
    backend_task.abort();
}

/// The native-HTTP/3 backend path: a client that resets its streamed upload
/// before any response head cancels the backend request stream, is logged as
/// `499` / `client_disconnect`, and is never answered with a gateway `502`.
/// The target's HTTP/3 capability is not downgraded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn h3_native_streamed_upload_client_abort_logs_499_without_a_gateway_502() {
    let (backend_port, h3_backend) = spawn_native_h3_backend(
        "h3-native-client-abort",
        vec![
            H3Step::AcceptStream,
            H3Step::ReadRequestData,
            H3Step::ExpectRequestReset,
            H3Step::StallFor(Duration::from_secs(30)),
        ],
    )
    .await;
    let yaml = gateway_yaml(
        with_one_strike_breaker(base_proxy("https", backend_port)),
        Vec::new(),
    );
    let (harness, https_port) = spawn_h3_gateway(yaml, &[]).await;
    wait_for_h3_supported(&harness).await;

    let mut upload = open_upload_stream(
        &proxy_url(https_port, UPLOAD_PATH),
        "application/octet-stream",
    )
    .await;
    upload
        .send_raw_data(Bytes::from_static(b"cancelled upload"))
        .await
        .expect("send upload");
    let deadline = Instant::now() + UPLOAD_OBSERVATION_WINDOW;
    loop {
        let received = h3_backend.received_requests().await;
        if received
            .iter()
            .any(|request| request.path.starts_with(UPLOAD_PATH) && !request.body.is_empty())
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the H3 backend must receive the upload before the client resets it; logs:\n{}",
            harness.captured_combined().unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    upload.reset_request_upload(h3::error::Code::H3_REQUEST_CANCELLED);

    assert_client_abort_entry(&wait_for_status(&harness, UPLOAD_PATH, 499).await);
    assert_transaction_count(&harness, UPLOAD_PATH, 1).await;
    match upload.recv_response().await {
        Ok((status, headers)) => panic!(
            "a departed client must not be answered with a gateway status; got {status} {headers:?}"
        ),
        Err(error) => assert!(
            !error.to_string().contains("timed out"),
            "the gateway must reset the response, not leave it open: {error}"
        ),
    }
    let deadline = Instant::now() + UPLOAD_OBSERVATION_WINDOW;
    while h3_backend.request_resets() == 0 {
        assert!(
            Instant::now() < deadline,
            "the H3 backend must see its request stream reset; step errors: {:?}",
            h3_backend.step_errors().await
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let capability = fetch_capability_entry(&harness)
        .await
        .expect("capability entry");
    assert_eq!(
        capability["plain_http"]["h3"].as_str(),
        Some("supported"),
        "a client abort must not downgrade the target's HTTP/3 capability: {capability}"
    );
}

/// The streaming HTTP/3-to-gRPC bridge: a client that resets its upload before
/// the backend's response headers cancels the RPC. It is answered and logged
/// `CANCELLED` (1), never `UNAVAILABLE` (14), with `client_disconnect` and
/// `client_disconnected`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_streaming_grpc_bridge_client_abort_is_cancelled_not_unavailable() {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind backend");
    let backend_port = listener.local_addr().expect("backend addr").port();
    let ca = TestCa::new("h3-client-abort-grpc-be").expect("ca");
    let (cert, key) = ca.valid().expect("backend leaf");
    let backend = ScriptedGrpcBackend::builder_tls(listener, &cert, &key)
        .expect("backend tls")
        .step(GrpcStep::AcceptStreamingRpc(MatchRpc::any()))
        .step(GrpcStep::Sleep(Duration::from_secs(30)))
        .spawn()
        .expect("spawn grpc backend");
    let (harness, https_port) = spawn_h3_gateway(
        gateway_yaml(base_proxy("https", backend_port), Vec::new()),
        &[],
    )
    .await;
    let streams_before = backend.received_stream_count();

    let mut upload =
        open_upload_stream(&proxy_url(https_port, GRPC_PATH), "application/grpc").await;
    upload
        .send_raw_data(Bytes::from(grpc_frame(b"cancelled")))
        .await
        .expect("upload DATA");
    let deadline = Instant::now() + UPLOAD_OBSERVATION_WINDOW;
    while backend.received_stream_count() == streams_before {
        assert!(
            Instant::now() < deadline,
            "the gRPC backend must receive the RPC before the client cancels it; logs:\n{}",
            harness.captured_combined().unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    upload.cancel_request_upload();

    let (status, headers) = upload.recv_response().await.expect("cancellation response");
    assert_eq!(status, StatusCode::OK, "gRPC errors ride on HTTP 200");
    assert_eq!(
        headers.get("grpc-status").and_then(|v| v.to_str().ok()),
        Some("1"),
        "a client abort is CANCELLED, never UNAVAILABLE; got {headers:?}"
    );
    let entry = wait_for_transaction(&harness, GRPC_PATH, "a CANCELLED RPC", |entry| {
        entry
            .pointer("/metadata/grpc_status")
            .and_then(Value::as_str)
            == Some("1")
    })
    .await;
    assert_eq!(entry["response_status_code"], 200, "{entry}");
    assert_eq!(entry["error_class"], "client_disconnect", "{entry}");
    assert_eq!(entry["client_disconnected"], true, "{entry}");
    assert_transaction_count(&harness, GRPC_PATH, 1).await;
}

/// After the response head is committed, a client that goes away keeps the
/// committed status: the request is logged with the backend's `200`, marked
/// `client_disconnected`, never rewritten to `499`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_client_abort_after_response_headers_keeps_the_committed_status() {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind backend");
    let backend_port = listener.local_addr().expect("backend addr").port();
    let backend_task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut head: Vec<u8> = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => head.extend_from_slice(&buf[..read]),
                    }
                }
                let request_line = String::from_utf8_lossy(&head)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_string();
                if !request_line.contains(UPLOAD_PATH) {
                    let _ = socket.write_all(OK_RESPONSE).await;
                    return;
                }
                // A long response the client abandons after its head.
                let response_head =
                    b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n";
                if socket.write_all(response_head).await.is_err() {
                    return;
                }
                let chunk = [b'r'; 1024];
                for _ in 0..1024 {
                    if socket.write_all(&chunk).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            });
        }
    });
    let (harness, https_port) = spawn_h3_gateway(
        gateway_yaml(base_proxy("http", backend_port), Vec::new()),
        &[],
    )
    .await;

    let mut download = open_upload_stream(
        &proxy_url(https_port, UPLOAD_PATH),
        "application/octet-stream",
    )
    .await;
    download.finish().await.expect("finish request");
    let (status, _) = download.recv_response().await.expect("response head");
    assert_eq!(status, StatusCode::OK);
    let _ = download.recv_data().await.expect("first response bytes");
    download.close_connection();

    let entry = wait_for_transaction(&harness, UPLOAD_PATH, "the committed response", |entry| {
        entry["client_disconnected"] == true
    })
    .await;
    assert_eq!(
        entry["response_status_code"], 200,
        "a client that leaves after the response head keeps the committed status: {entry}"
    );
    drop(download);
    backend_task.abort();
}

/// Open a native gRPC request stream, retrying the QUIC handshake briefly.
async fn open_grpc_rpc(url: &str) -> Http3GrpcStream {
    let client = Http3Client::insecure().expect("H3 client");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match client.open_grpc_stream(url).await {
            Ok(stream) => return stream,
            Err(error) => {
                assert!(
                    Instant::now() < deadline,
                    "the H3 gRPC stream never opened: {error}"
                );
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }
    }
}

/// Wait until the native-H3 backend has the RPC and its first request message.
async fn wait_for_h3_backend_upload(harness: &GatewayHarness, backend: &ScriptedH3Backend) {
    let deadline = Instant::now() + UPLOAD_OBSERVATION_WINDOW;
    loop {
        if backend
            .received_requests()
            .await
            .iter()
            .any(|request| request.path.starts_with(GRPC_PATH) && !request.body.is_empty())
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the H3 backend must receive the RPC before the client cancels it; logs:\n{}",
            harness.captured_combined().unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Native HTTP/3 gRPC: a client that resets its upload before the backend's
/// response head cancels the RPC. It is answered and logged `CANCELLED` (1),
/// never `UNAVAILABLE` (14), as one `client_disconnect` record, and the
/// target's HTTP/3 capability is not downgraded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn h3_native_grpc_client_abort_before_headers_is_cancelled() {
    let (backend_port, h3_backend) = spawn_native_h3_backend(
        "h3-native-grpc-abort",
        vec![
            H3Step::AcceptStream,
            H3Step::ReadRequestData,
            H3Step::StallFor(Duration::from_secs(30)),
        ],
    )
    .await;
    let yaml = gateway_yaml(
        with_one_strike_breaker(base_proxy("https", backend_port)),
        Vec::new(),
    );
    let (harness, https_port) = spawn_h3_gateway(yaml, &[]).await;
    wait_for_h3_supported(&harness).await;

    let mut rpc = open_grpc_rpc(&proxy_url(https_port, GRPC_PATH)).await;
    rpc.send_message(b"cancelled")
        .await
        .expect("request message");
    wait_for_h3_backend_upload(&harness, &h3_backend).await;
    rpc.cancel_request_upload();

    let (status, headers) = rpc.recv_response().await.expect("cancellation response");
    assert_eq!(status, StatusCode::OK, "gRPC errors ride on HTTP 200");
    assert_eq!(
        headers.get("grpc-status").and_then(|v| v.to_str().ok()),
        Some("1"),
        "a client abort is CANCELLED, never UNAVAILABLE; got {headers:?}"
    );
    let entry = wait_for_transaction(&harness, GRPC_PATH, "a CANCELLED RPC", |entry| {
        entry
            .pointer("/metadata/grpc_status")
            .and_then(Value::as_str)
            == Some("1")
    })
    .await;
    assert_eq!(entry["response_status_code"], 200, "{entry}");
    assert_eq!(entry["error_class"], "client_disconnect", "{entry}");
    assert_eq!(entry["client_disconnected"], true, "{entry}");
    assert_transaction_count(&harness, GRPC_PATH, 1).await;
    let capability = fetch_capability_entry(&harness)
        .await
        .expect("capability entry");
    assert_eq!(
        capability["plain_http"]["h3"].as_str(),
        Some("supported"),
        "a client abort must not downgrade the target's HTTP/3 capability: {capability}"
    );
}

/// Native HTTP/3 gRPC after the response head: the HTTP `200` is committed, so
/// it stays; the client's upload reset still ends the RPC `CANCELLED` on the
/// wire AND in the transaction log, never a fallback `UNKNOWN`, and the RPC is
/// recorded `client_disconnected`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn h3_native_grpc_client_abort_after_headers_logs_cancelled() {
    let (backend_port, h3_backend) = spawn_native_h3_backend(
        "h3-native-grpc-abort-after-head",
        vec![
            H3Step::AcceptStream,
            H3Step::ReadRequestData,
            H3Step::RespondHeaders(vec![
                (":status", "200".to_string()),
                ("content-type", "application/grpc".to_string()),
            ]),
            H3Step::StallFor(Duration::from_secs(30)),
        ],
    )
    .await;
    let (harness, https_port) = spawn_h3_gateway(
        gateway_yaml(base_proxy("https", backend_port), Vec::new()),
        &[],
    )
    .await;
    wait_for_h3_supported(&harness).await;

    let mut rpc = open_grpc_rpc(&proxy_url(https_port, GRPC_PATH)).await;
    rpc.send_message(b"cancelled")
        .await
        .expect("request message");
    let (status, _) = rpc.recv_response().await.expect("response head");
    assert_eq!(status, StatusCode::OK);
    wait_for_h3_backend_upload(&harness, &h3_backend).await;
    rpc.cancel_request_upload();

    let (body, trailers) = rpc
        .recv_body_and_trailers()
        .await
        .expect("terminal trailers");
    assert!(body.is_empty(), "the backend sent no message");
    assert_eq!(
        trailers.get("grpc-status").and_then(|v| v.to_str().ok()),
        Some("1"),
        "a client upload abort ends the RPC CANCELLED; got {trailers:?}"
    );
    let entry = wait_for_transaction(&harness, GRPC_PATH, "a CANCELLED RPC", |entry| {
        entry.get("response_status_code").and_then(Value::as_u64) == Some(200)
    })
    .await;
    assert_eq!(
        entry
            .pointer("/metadata/grpc_status")
            .and_then(Value::as_str),
        Some("1"),
        "the log records the CANCELLED the client got, never UNKNOWN: {entry}"
    );
    assert_eq!(entry["client_disconnected"], true, "{entry}");
    assert_transaction_count(&harness, GRPC_PATH, 1).await;
}

// ────────────────────────────────────────────────────────────────────────────
// Cancellation after a clean upload FIN (issue #6772)
// ────────────────────────────────────────────────────────────────────────────

/// Wait until the native-H3 backend has a request to `path` with request DATA.
async fn wait_for_h3_backend_request(
    harness: &GatewayHarness,
    backend: &ScriptedH3Backend,
    path: &str,
) {
    let deadline = Instant::now() + UPLOAD_OBSERVATION_WINDOW;
    loop {
        if backend
            .received_requests()
            .await
            .iter()
            .any(|request| request.path.starts_with(path) && !request.body.is_empty())
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the H3 backend must receive the request before the client cancels it; logs:\n{}",
            harness.captured_combined().unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Native HTTP/3: the upload ends with a clean FIN, the backend withholds its
/// head, and the client then sends STOP_SENDING. The dispatch observes the
/// cancel itself: one `499` / `client_disconnect` record, never a backend
/// timeout charged to the backend.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn h3_native_clean_fin_then_stop_sending_is_a_client_abort() {
    let (backend_port, h3_backend) = spawn_native_h3_backend(
        "h3-native-fin-then-cancel",
        vec![
            H3Step::AcceptStream,
            H3Step::ReadRequestData,
            H3Step::StallFor(Duration::from_secs(30)),
        ],
    )
    .await;
    let (harness, https_port) = spawn_h3_gateway(
        gateway_yaml(base_proxy("https", backend_port), Vec::new()),
        &[],
    )
    .await;
    wait_for_h3_supported(&harness).await;

    let mut upload = open_upload_stream(
        &proxy_url(https_port, UPLOAD_PATH),
        "application/octet-stream",
    )
    .await;
    upload
        .send_raw_data(Bytes::from_static(b"complete upload"))
        .await
        .expect("send upload");
    upload.finish().await.expect("clean FIN");
    wait_for_h3_backend_request(&harness, &h3_backend, UPLOAD_PATH).await;
    upload.cancel_response_download();

    assert_client_abort_entry(&wait_for_status(&harness, UPLOAD_PATH, 499).await);
    assert_transaction_count(&harness, UPLOAD_PATH, 1).await;
}

/// Native HTTP/3 gRPC: the same clean-FIN-then-cancel shape on the header
/// wait. The pump already finished, so only the response-direction watcher
/// can see it: one `CANCELLED` record with `client_disconnected`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn h3_native_grpc_clean_fin_then_stop_sending_is_cancelled() {
    let (backend_port, h3_backend) = spawn_native_h3_backend(
        "h3-native-grpc-fin-then-cancel",
        vec![
            H3Step::AcceptStream,
            H3Step::ReadRequestData,
            H3Step::StallFor(Duration::from_secs(30)),
        ],
    )
    .await;
    let (harness, https_port) = spawn_h3_gateway(
        gateway_yaml(base_proxy("https", backend_port), Vec::new()),
        &[],
    )
    .await;
    wait_for_h3_supported(&harness).await;

    let mut rpc = open_grpc_rpc(&proxy_url(https_port, GRPC_PATH)).await;
    rpc.send_message(b"complete")
        .await
        .expect("request message");
    rpc.finish().await.expect("clean FIN");
    wait_for_h3_backend_request(&harness, &h3_backend, GRPC_PATH).await;
    rpc.cancel_response_download();

    let entry = wait_for_transaction(&harness, GRPC_PATH, "a CANCELLED RPC", |entry| {
        entry
            .pointer("/metadata/grpc_status")
            .and_then(Value::as_str)
            == Some("1")
    })
    .await;
    assert_eq!(entry["client_disconnected"], true, "{entry}");
    assert_eq!(entry["error_class"], "client_disconnect", "{entry}");
    assert_transaction_count(&harness, GRPC_PATH, 1).await;
}

/// The streaming HTTP/3-to-gRPC bridge: a complete upload, then STOP_SENDING
/// while the backend withholds its head. The bridge sees the cancel itself:
/// one `CANCELLED` record with `client_disconnected`, never a backend failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_streaming_grpc_bridge_clean_fin_then_stop_sending_is_cancelled() {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind backend");
    let backend_port = listener.local_addr().expect("backend addr").port();
    let ca = TestCa::new("h3-fin-then-cancel-grpc-be").expect("ca");
    let (cert, key) = ca.valid().expect("backend leaf");
    let backend = ScriptedGrpcBackend::builder_tls(listener, &cert, &key)
        .expect("backend tls")
        .step(GrpcStep::AcceptStreamingRpc(MatchRpc::any()))
        .step(GrpcStep::Sleep(Duration::from_secs(30)))
        .spawn()
        .expect("spawn grpc backend");
    let (harness, https_port) = spawn_h3_gateway(
        gateway_yaml(base_proxy("https", backend_port), Vec::new()),
        &[],
    )
    .await;
    let streams_before = backend.received_stream_count();

    let mut rpc = open_grpc_rpc(&proxy_url(https_port, GRPC_PATH)).await;
    rpc.send_message(b"complete")
        .await
        .expect("request message");
    rpc.finish().await.expect("clean FIN");
    let deadline = Instant::now() + UPLOAD_OBSERVATION_WINDOW;
    while backend.received_stream_count() == streams_before {
        assert!(
            Instant::now() < deadline,
            "the gRPC backend must receive the RPC before the client cancels it; logs:\n{}",
            harness.captured_combined().unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    rpc.cancel_response_download();

    let entry = wait_for_transaction(&harness, GRPC_PATH, "a CANCELLED RPC", |entry| {
        entry
            .pointer("/metadata/grpc_status")
            .and_then(Value::as_str)
            == Some("1")
    })
    .await;
    assert_eq!(entry["client_disconnected"], true, "{entry}");
    assert_eq!(entry["error_class"], "client_disconnect", "{entry}");
    assert_transaction_count(&harness, GRPC_PATH, 1).await;
}

// ────────────────────────────────────────────────────────────────────────────
// Gateway-generated dispatch failures carry the reject-path decorators
// (issues #7743, #7857)
// ────────────────────────────────────────────────────────────────────────────
//
// The gateway's own dispatch-failure responses to an HTTP/3 client run the
// reject-path `after_proxy` decorators (`cors`, `correlation_id`,
// `security_headers`), as HTTP/1.1 and HTTP/2 responses to the same failures
// do: the plain bridge's classified `502` (backend refused), its
// response-head `504` (`backend_read_timeout_ms`), and the native HTTP/3
// backend path's dispatch failure on a route with no `retry` block. Each keeps
// its status and its gateway-owned `X-Gateway-Error` token.

const DECORATOR_ORIGIN: &str = "https://app.example.com";

fn decorator_proxy(id: &str, scheme: &str, backend_port: u16) -> Value {
    let mut proxy = json!({
        "id": id,
        "listen_path": format!("/{id}"),
        "backend_scheme": scheme,
        "backend_host": "127.0.0.1",
        "backend_port": backend_port,
        "strip_listen_path": true,
        "backend_connect_timeout_ms": 2000,
        "backend_read_timeout_ms": 1000,
        "backend_write_timeout_ms": 5000,
    });
    if scheme == "https" {
        proxy["backend_tls_verify_server_cert"] = json!(false);
    }
    proxy
}

fn decorator_gateway_yaml(proxies: Vec<Value>) -> String {
    let config = json!({
        "version": "1",
        "proxies": proxies,
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [
            {
                "id": "decorators-cors",
                "plugin_name": "cors",
                "scope": "global",
                "enabled": true,
                "config": {"allowed_origins": [DECORATOR_ORIGIN]}
            },
            {
                "id": "decorators-correlation-id",
                "plugin_name": "correlation_id",
                "scope": "global",
                "enabled": true,
                "config": {"echo_downstream": true}
            },
            {
                "id": "decorators-security-headers",
                "plugin_name": "security_headers",
                "scope": "global",
                "enabled": true,
                "config": {"frame_options": "DENY"}
            }
        ],
    });
    serde_yaml::to_string(&config).expect("yaml serialize")
}

/// An HTTP/1.1 backend that reads requests and never answers.
async fn spawn_silent_http1_backend() -> u16 {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind silent backend");
    let port = listener.local_addr().expect("backend addr").port();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(read) = socket.read(&mut buf).await {
                    if read == 0 {
                        break;
                    }
                }
            });
        }
    });
    port
}

async fn decorator_h3_get(
    https_port: u16,
    path: &str,
) -> crate::scaffolding::clients::Http3Response {
    let client = Http3Client::insecure().expect("H3 client");
    let url = format!("https://127.0.0.1:{https_port}{path}");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let options =
            crate::scaffolding::clients::GetOptions::default().header("origin", DECORATOR_ORIGIN);
        match tokio::time::timeout(
            Duration::from_secs(15),
            client.get_with_options(&url, options),
        )
        .await
        {
            Ok(Ok(response)) => return response,
            Ok(Err(error)) if Instant::now() < deadline => {
                let _ = error;
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            Ok(Err(error)) => panic!("H3 request to {path} never completed: {error}"),
            Err(_) => panic!("H3 request to {path} timed out"),
        }
    }
}

fn response_header<'a>(
    response: &'a crate::scaffolding::clients::Http3Response,
    name: &str,
) -> Option<&'a str> {
    response
        .headers
        .get(name)
        .and_then(|value| value.to_str().ok())
}

fn assert_decorated_gateway_error(
    response: &crate::scaffolding::clients::Http3Response,
    status: StatusCode,
    token: &str,
    case: &str,
) {
    assert_eq!(response.status, status, "{case}: status");
    assert_eq!(
        response_header(response, "x-gateway-error"),
        Some(token),
        "{case}: the gateway-owned token is kept"
    );
    assert_eq!(
        response_header(response, "access-control-allow-origin"),
        Some(DECORATOR_ORIGIN),
        "{case}: cors decorates the gateway error on HTTP/3; headers: {:?}",
        response.headers
    );
    assert_eq!(
        response_header(response, "x-frame-options"),
        Some("DENY"),
        "{case}: security_headers decorates the gateway error on HTTP/3; headers: {:?}",
        response.headers
    );
    assert!(
        response_header(response, "x-request-id").is_some_and(|value| !value.is_empty()),
        "{case}: correlation_id echoes its ID on the gateway error on HTTP/3; headers: {:?}",
        response.headers
    );
}

/// #7743: the plain bridge's classified `502` and its response-head `504`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_plain_bridge_gateway_errors_carry_reject_path_decorators() {
    let refused =
        crate::scaffolding::ports::reserve_refused_tcp_port().expect("reserve refused port");
    let silent_port = spawn_silent_http1_backend().await;
    let (harness, https_port) = spawn_h3_gateway(
        decorator_gateway_yaml(vec![
            decorator_proxy("refused", "http", refused.port),
            decorator_proxy("silent", "http", silent_port),
        ]),
        &[],
    )
    .await;

    let response = decorator_h3_get(https_port, "/refused/x").await;
    assert_decorated_gateway_error(
        &response,
        StatusCode::BAD_GATEWAY,
        "connection_failure",
        "plain bridge 502, backend refused",
    );

    let response = decorator_h3_get(https_port, "/silent/x").await;
    assert_decorated_gateway_error(
        &response,
        StatusCode::GATEWAY_TIMEOUT,
        "backend_timeout",
        "plain bridge 504, backend read timeout",
    );
    drop(harness);
}

/// #7857: the native HTTP/3 backend path's dispatch failure on a route with no
/// `retry` block.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn h3_native_backend_gateway_error_carries_reject_path_decorators() {
    let (backend_port, _h3_backend) = spawn_native_h3_backend(
        "h3-gateway-error-decorators-be",
        vec![
            // A bodyless GET: no DATA to read before the backend answers.
            H3Step::AcceptStream,
            H3Step::StallFor(Duration::from_secs(30)),
        ],
    )
    .await;
    let (harness, https_port) = spawn_h3_gateway(
        decorator_gateway_yaml(vec![decorator_proxy("native", "https", backend_port)]),
        &[],
    )
    .await;
    wait_for_h3_supported(&harness).await;

    let response = decorator_h3_get(https_port, "/native/x").await;
    assert_decorated_gateway_error(
        &response,
        StatusCode::GATEWAY_TIMEOUT,
        "backend_timeout",
        "native H3 backend 504, backend read timeout",
    );
    drop(harness);
}

/// #7857: the native HTTP/3 backend path's `502` for a response whose declared
/// `Content-Length` exceeds the response ceiling.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn h3_native_backend_oversized_response_502_carries_reject_path_decorators() {
    let (backend_port, _h3_backend) = spawn_native_h3_backend(
        "h3-gateway-error-decorators-large-be",
        vec![
            // A bodyless GET: no DATA to read before the backend answers.
            H3Step::AcceptStream,
            H3Step::RespondHeaders(vec![
                (":status", "200".to_string()),
                ("content-length", "100000".to_string()),
            ]),
            H3Step::StallFor(Duration::from_secs(30)),
        ],
    )
    .await;
    let (harness, https_port) = spawn_h3_gateway(
        decorator_gateway_yaml(vec![decorator_proxy("native", "https", backend_port)]),
        &[("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "1024")],
    )
    .await;
    wait_for_h3_supported(&harness).await;

    let response = decorator_h3_get(https_port, "/native/x").await;
    assert_decorated_gateway_error(
        &response,
        StatusCode::BAD_GATEWAY,
        "backend_error",
        "native H3 backend 502, declared response over the ceiling",
    );
    // The size refusal's own body: a backend that failed before its head
    // would also be a decorated `502` / `backend_error`, with another body.
    assert_eq!(
        response.body_bytes.as_ref(),
        br#"{"error":"Backend response body exceeds maximum size"}"#,
        "native H3 backend 502 must be the response-size refusal"
    );
    drop(harness);
}
