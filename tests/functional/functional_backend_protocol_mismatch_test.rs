//! A request whose protocol the backend does not speak fails for its own
//! client only.
//!
//! The gateway picks the backend protocol of a target from the request: a gRPC
//! content type gets HTTP/2, everything else HTTP/1.1. These tests drive the
//! real binary with every client protocol against backends that speak only one
//! of the two, with `failure_threshold: 1`, so one wrongly charged request
//! opens the circuit breaker and the next request of another client gets
//! `503`. The controls show that real backend failures still open it.
//!
//! Run with: `cargo build --bin ferrum-edge && cargo test --test
//! functional_tests functional_backend_protocol_mismatch -- --ignored
//! --nocapture`.

use std::convert::Infallible;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{AbortHandle, JoinHandle};

use crate::common::TestGateway;
use crate::scaffolding::backends::TlsConfig;
use crate::scaffolding::certs::TestCa;
use crate::scaffolding::clients::{GetOptions, GrpcClient, Http3Client};
use crate::scaffolding::port_registry::TestSocket;
use crate::scaffolding::ports::reserve_refused_tcp_port;

/// `grpc-status` UNIMPLEMENTED: the backend answered in another protocol.
const UNIMPLEMENTED: u32 = 12;
const HTTP2_ONLY_MESSAGE: &str = "does not support HTTP/1.1";
const GRPC_CONTENT_TYPES: [&str; 3] = [
    "application/grpc",
    "application/grpc+json",
    "application/grpc-web",
];

fn grpc_frame(message: &[u8]) -> Bytes {
    let mut framed = Vec::with_capacity(message.len() + 5);
    framed.push(0);
    framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
    framed.extend_from_slice(message);
    Bytes::from(framed)
}

// ── Backend ───────────────────────────────────────────────────────────────

/// What the backend speaks on connections accepted from now on.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Speaks {
    /// HTTP/1.1. The HTTP/2 preface gets a `400`, as common servers answer it.
    Http1 = 0,
    /// HTTP/2 only.
    Http2 = 1,
    /// Reads the first bytes, then resets the connection.
    Reset = 2,
}

struct Backend {
    port: u16,
    speaks: Arc<AtomicU8>,
    served: Arc<AtomicU32>,
    connections: Arc<Mutex<Vec<AbortHandle>>>,
    task: JoinHandle<()>,
}

impl Drop for Backend {
    fn drop(&mut self) {
        self.task.abort();
        self.close_connections();
    }
}

impl Backend {
    async fn plaintext(speaks: Speaks) -> Self {
        Self::spawn(speaks, None).await
    }

    async fn tls(speaks: Speaks) -> Self {
        let ca = TestCa::new("protocol-mismatch-backend").expect("backend CA");
        let (cert, key) = ca.valid().expect("backend leaf");
        let alpn = match speaks {
            Speaks::Http2 => b"h2".to_vec(),
            _ => b"http/1.1".to_vec(),
        };
        let config = TlsConfig::new(cert, key)
            .with_alpn(vec![alpn])
            .build_server_config()
            .expect("backend TLS config");
        Self::spawn(
            speaks,
            Some(tokio_rustls::TlsAcceptor::from(Arc::new(config))),
        )
        .await
    }

    async fn spawn(speaks: Speaks, tls: Option<tokio_rustls::TlsAcceptor>) -> Self {
        let listener = TcpListener::bind_test("127.0.0.1:0")
            .await
            .expect("bind backend");
        let port = listener.local_addr().expect("backend address").port();
        let speaks = Arc::new(AtomicU8::new(speaks as u8));
        let served = Arc::new(AtomicU32::new(0));
        let connections = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn({
            let speaks = Arc::clone(&speaks);
            let served = Arc::clone(&served);
            let connections = Arc::clone(&connections);
            async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let speaks = speaks.load(Ordering::SeqCst);
                    let served = Arc::clone(&served);
                    let tls = tls.clone();
                    let connection = tokio::spawn(async move {
                        if speaks == Speaks::Reset as u8 {
                            reset_after_first_bytes(stream).await;
                            return;
                        }
                        let http2 = speaks == Speaks::Http2 as u8;
                        match tls {
                            Some(acceptor) => {
                                if let Ok(stream) = acceptor.accept(stream).await {
                                    serve(stream, http2, served).await;
                                }
                            }
                            None if !http2 && opens_with_http2_preface(&stream).await => {
                                refuse_http2_preface(stream).await;
                            }
                            None => serve(stream, http2, served).await,
                        }
                    });
                    connections
                        .lock()
                        .expect("connection list")
                        .push(connection.abort_handle());
                }
            }
        });
        Self {
            port,
            speaks,
            served,
            connections,
            task,
        }
    }

    fn close_connections(&self) {
        for connection in self.connections.lock().expect("connection list").drain(..) {
            connection.abort();
        }
    }

    /// Speak something else from now on. Open connections are closed, and the
    /// gateway gets a moment to notice.
    async fn switch_to(&self, speaks: Speaks) {
        self.speaks.store(speaks as u8, Ordering::SeqCst);
        self.close_connections();
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    fn served(&self) -> u32 {
        self.served.load(Ordering::SeqCst)
    }
}

async fn opens_with_http2_preface(stream: &TcpStream) -> bool {
    let mut first = [0u8; 3];
    matches!(stream.peek(&mut first).await, Ok(len) if len > 0 && first[..len] == b"PRI"[..len])
}

async fn refuse_http2_preface(mut stream: TcpStream) {
    let answer = b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
    if stream.write_all(answer).await.is_err() {
        return;
    }
    // Read what the peer still sends, so the close is not a reset.
    let mut sink = [0u8; 1024];
    while matches!(stream.read(&mut sink).await, Ok(len) if len > 0) {}
}

async fn reset_after_first_bytes(mut stream: TcpStream) {
    let mut sink = [0u8; 1024];
    let _ = stream.read(&mut sink).await;
    let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
}

async fn serve<S>(stream: S, http2: bool, served: Arc<AtomicU32>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |request: Request<Incoming>| {
        let served = Arc::clone(&served);
        async move {
            let grpc = request
                .headers()
                .get("content-type")
                .is_some_and(|value| value.as_bytes().starts_with(b"application/grpc"));
            let _ = request.into_body().collect().await;
            served.fetch_add(1, Ordering::SeqCst);
            let response = if grpc && http2 {
                Response::builder()
                    .header("content-type", "application/grpc")
                    .header("grpc-status", "0")
                    .body(Full::new(Bytes::new()))
            } else {
                Response::builder()
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
            };
            Ok::<_, Infallible>(response.expect("backend response"))
        }
    });
    let io = TokioIo::new(stream);
    if http2 {
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(io, service)
            .await;
    } else {
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(io, service)
            .await;
    }
}

// ── Gateway ───────────────────────────────────────────────────────────────

fn route(id: &str, scheme: &str, port: u16, breaker_timeout_seconds: u64) -> Value {
    json!({
        "id": id,
        "listen_path": format!("/{id}"),
        "backend_scheme": scheme,
        "backend_host": "127.0.0.1",
        "backend_port": port,
        "strip_listen_path": true,
        "backend_connect_timeout_ms": 2000,
        "backend_read_timeout_ms": 5000,
        "backend_write_timeout_ms": 5000,
        "backend_tls_verify_server_cert": false,
        "circuit_breaker": {
            "failure_threshold": 1,
            "success_threshold": 1,
            "timeout_seconds": breaker_timeout_seconds,
            "half_open_max_requests": 1,
        },
    })
}

fn config(proxies: Vec<Value>, upstreams: Vec<Value>) -> String {
    serde_yaml::to_string(&json!({
        "version": "1",
        "proxies": proxies,
        "consumers": [],
        "upstreams": upstreams,
        "plugin_configs": [],
    }))
    .expect("serialize gateway config")
}

async fn spawn_gateway(config: String, extra_env: &[(&str, &str)]) -> TestGateway {
    let mut builder = TestGateway::builder()
        .mode_file(config)
        .log_level("warn")
        .env("FERRUM_ENABLE_HTTP3", "true")
        .env_ephemeral_port("FERRUM_PROXY_HTTPS_PORT")
        .env("FERRUM_FRONTEND_TLS_CERT_PATH", "tests/certs/server.crt")
        .env("FERRUM_FRONTEND_TLS_KEY_PATH", "tests/certs/server.key")
        .capture_output();
    for (key, value) in extra_env {
        builder = builder.env(*key, *value);
    }
    builder.spawn().await.expect("start gateway")
}

/// Wait until the capability registry records the backend as a proven h2c
/// server.
async fn wait_for_proven_h2c(gateway: &TestGateway, port: u16) {
    let client = reqwest::Client::new();
    let needle = format!("|{port}|");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let body: Value = client
            .get(gateway.admin_url("/backend-capabilities"))
            .header("Authorization", gateway.auth_header())
            .send()
            .await
            .expect("read capabilities")
            .json()
            .await
            .expect("capabilities JSON");
        let proven = body["entries"].as_array().is_some_and(|entries| {
            entries.iter().any(|entry| {
                entry["key"]
                    .as_str()
                    .is_some_and(|key| key.contains(&needle))
                    && entry["grpc_transport"]["h2c"] == "supported"
            })
        });
        if proven {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the backend was never recorded as h2c-capable: {body}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The proxy's breaker state from a freshly built metrics snapshot.
async fn breaker_state(gateway: &TestGateway, proxy_id: &str) -> String {
    let metrics = fresh_metrics(gateway).await;
    state_of(&metrics, |breaker| breaker["proxy_id"] == proxy_id)
}

fn state_of(metrics: &Value, matches: impl Fn(&Value) -> bool) -> String {
    metrics["circuit_breakers"]
        .as_array()
        .and_then(|breakers| breakers.iter().find(|breaker| matches(breaker)))
        .and_then(|breaker| breaker["state"].as_str())
        .unwrap_or_else(|| panic!("no such breaker: {metrics}"))
        .to_string()
}

/// The breaker state of one upstream target, and whether passive health has
/// ejected it.
async fn target_health(gateway: &TestGateway, proxy_id: &str, port: u16) -> (String, bool) {
    let metrics = fresh_metrics(gateway).await;
    let target = format!("127.0.0.1:{port}");
    let state = state_of(&metrics, |breaker| {
        breaker["proxy_id"] == proxy_id && breaker["target"] == target.as_str()
    });
    let ejected = metrics["health_check"]["unhealthy_targets"]
        .as_array()
        .expect("unhealthy targets")
        .iter()
        .any(|entry| entry["proxy_id"] == proxy_id && entry["target"] == target.as_str());
    (state, ejected)
}

async fn fresh_metrics(gateway: &TestGateway) -> Value {
    let client = reqwest::Client::new();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let response = client
            .get(gateway.admin_url("/admin/metrics"))
            .header("Authorization", gateway.auth_header())
            .send()
            .await
            .expect("read metrics");
        let fresh = response
            .headers()
            .get("x-cache")
            .is_some_and(|value| value == "miss");
        let metrics: Value = response.json().await.expect("metrics JSON");
        if fresh {
            return metrics;
        }
        assert!(Instant::now() < deadline, "no fresh metrics snapshot");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

// ── Clients ───────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Frontend {
    Http1,
    Http2,
    Http3,
}

const FRONTENDS: [Frontend; 3] = [Frontend::Http1, Frontend::Http2, Frontend::Http3];

#[derive(Debug)]
struct Answer {
    status: u16,
    grpc_status: Option<u32>,
    body: String,
}

impl Answer {
    /// The gRPC status, from the headers or trailers, or from the trailer frame
    /// a gRPC-Web body carries.
    fn rpc_status(&self) -> Option<u32> {
        self.grpc_status.or_else(|| {
            let (_, rest) = self.body.split_once("grpc-status:")?;
            rest.trim_start()
                .split(|c: char| !c.is_ascii_digit())
                .next()?
                .parse()
                .ok()
        })
    }
}

struct Clients {
    http1: reqwest::Client,
    http2: reqwest::Client,
    http3: Http3Client,
    plaintext_base: String,
    https_base: String,
}

impl Clients {
    /// Connects to `gateway` and waits until its HTTP/3 listener answers.
    async fn new(gateway: &TestGateway) -> Self {
        let builder = || reqwest::Client::builder().timeout(Duration::from_secs(15));
        let https_port = gateway
            .env_port("FERRUM_PROXY_HTTPS_PORT")
            .expect("HTTPS port");
        let clients = Self {
            http1: builder().http1_only().build().expect("HTTP/1.1 client"),
            http2: builder()
                .http2_prior_knowledge()
                .build()
                .expect("HTTP/2 client"),
            http3: Http3Client::insecure().expect("HTTP/3 client"),
            plaintext_base: gateway.proxy_url(""),
            https_base: format!("https://localhost:{https_port}"),
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        let unrouted = format!("{}/no-such-route", clients.https_base);
        while let Err(error) = clients.http3.get(&unrouted).await {
            assert!(
                Instant::now() < deadline,
                "the HTTP/3 listener never answered: {error}"
            );
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        clients
    }

    async fn send(
        &self,
        frontend: Frontend,
        method: http::Method,
        path: &str,
        headers: &[(&str, &str)],
        body: Bytes,
    ) -> Answer {
        let client = match frontend {
            Frontend::Http1 => &self.http1,
            Frontend::Http2 => &self.http2,
            Frontend::Http3 => {
                let mut options = GetOptions::default().method(method);
                for (name, value) in headers {
                    options = options.header(*name, *value);
                }
                options.body = body;
                let response = self
                    .http3
                    .get_with_options(&format!("{}{path}", self.https_base), options)
                    .await
                    .expect("HTTP/3 request");
                return Answer {
                    status: response.status.as_u16(),
                    grpc_status: response
                        .grpc_status()
                        .and_then(|status| u32::try_from(status).ok()),
                    body: response.body_text(),
                };
            }
        };
        let mut request = client.request(method, format!("{}{path}", self.plaintext_base));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = request.body(body).send().await.expect("request");
        let status = response.status().as_u16();
        let grpc_status = response
            .headers()
            .get("grpc-status")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse().ok());
        let body = response.bytes().await.expect("response body");
        Answer {
            status,
            grpc_status,
            body: String::from_utf8_lossy(&body).into_owned(),
        }
    }

    async fn get(&self, path: &str) -> Answer {
        self.send(Frontend::Http1, http::Method::GET, path, &[], Bytes::new())
            .await
    }

    async fn grpc(&self, frontend: Frontend, path: &str, content_type: &str) -> Answer {
        self.send(
            frontend,
            http::Method::POST,
            path,
            &[("content-type", content_type), ("te", "trailers")],
            grpc_frame(b"ping"),
        )
        .await
    }

    /// The status of a unary call from an ordinary gRPC client.
    async fn unary(&self, path: &str) -> Option<u32> {
        let target = self
            .plaintext_base
            .trim_start_matches("http://")
            .trim_end_matches('/');
        GrpcClient::h2c(target)
            .unary(path, Bytes::from_static(b"ping"))
            .await
            .expect("unary call")
            .grpc_status()
    }
}

// ── gRPC requests to HTTP/1.1 backends ────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_to_http1_backend_fails_only_its_own_client_h1_h2_h3() {
    let plaintext = Backend::plaintext(Speaks::Http1).await;
    let tls = Backend::tls(Speaks::Http1).await;
    let gateway = spawn_gateway(
        config(
            vec![
                route("plain", "http", plaintext.port, 60),
                route("tls", "https", tls.port, 60),
            ],
            vec![],
        ),
        &[],
    )
    .await;
    let clients = Clients::new(&gateway).await;

    for backend in ["plain", "tls"] {
        for frontend in FRONTENDS {
            for content_type in GRPC_CONTENT_TYPES {
                let case = format!("{backend} {frontend:?} {content_type}");
                let answer = clients
                    .grpc(frontend, &format!("/{backend}/pkg.Svc/Call"), content_type)
                    .await;
                assert_eq!(answer.status, 200, "{case}: {answer:?}");
                // gRPC-Web without the plugin is an ordinary HTTP/1.1 request
                // on the HTTP/3 frontend, which this backend answers.
                if frontend == Frontend::Http3 && content_type == "application/grpc-web" {
                    assert_eq!(answer.body, "{\"ok\":true}", "{case}");
                } else {
                    assert_eq!(
                        answer.rpc_status(),
                        Some(UNIMPLEMENTED),
                        "{case}: {answer:?}"
                    );
                }

                let other = clients.get(&format!("/{backend}/other")).await;
                assert_eq!(
                    other.status, 200,
                    "{case}: another client must still be served: {other:?}"
                );
            }
        }
        assert_eq!(breaker_state(&gateway, backend).await, "closed");
    }
}

// ── HTTP/1.1 requests to HTTP/2-only backends ─────────────────────────────

/// `FERRUM_POOL_HTTP1_DIRECT` picks the dispatcher, so both are driven.
async fn plain_requests_to_h2c_backend_fail_only_their_own_client(direct_pool: &str) {
    let backend = Backend::plaintext(Speaks::Http2).await;
    let gateway = spawn_gateway(
        config(vec![route("grpc", "http", backend.port, 60)], vec![]),
        &[("FERRUM_POOL_HTTP1_DIRECT", direct_pool)],
    )
    .await;
    let clients = Clients::new(&gateway).await;
    let no_headers: &[(&str, &str)] = &[];
    let json_type: &[(&str, &str)] = &[("content-type", "application/json")];

    for frontend in FRONTENDS {
        for (method, headers, body) in [
            (http::Method::GET, no_headers, Bytes::new()),
            (http::Method::POST, json_type, Bytes::from_static(b"{}")),
        ] {
            let case = format!("{frontend:?} {method}");
            let answer = clients
                .send(frontend, method, "/grpc/other", headers, body)
                .await;
            assert_eq!(answer.status, 502, "{case}: {answer:?}");
            assert!(
                answer.body.contains(HTTP2_ONLY_MESSAGE),
                "{case}: {answer:?}"
            );
            assert_eq!(
                clients.unary("/grpc/pkg.Svc/Call").await,
                Some(0),
                "{case}: a gRPC client must still be served"
            );
        }
    }

    // gRPC-Web without the plugin goes out as HTTP/1.1 on the HTTP/3 frontend.
    clients
        .grpc(
            Frontend::Http3,
            "/grpc/pkg.Svc/Call",
            "application/grpc-web",
        )
        .await;
    assert_eq!(clients.unary("/grpc/pkg.Svc/Call").await, Some(0));
    assert_eq!(breaker_state(&gateway, "grpc").await, "closed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn http1_to_h2c_backend_fails_only_its_own_client_h1_h2_h3_direct_pool() {
    plain_requests_to_h2c_backend_fail_only_their_own_client("true").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn http1_to_h2c_backend_fails_only_its_own_client_h1_h2_h3_reqwest() {
    plain_requests_to_h2c_backend_fail_only_their_own_client("false").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn websocket_to_http2_only_backend_fails_only_its_own_client_h1_h3() {
    let plaintext = Backend::plaintext(Speaks::Http2).await;
    let tls = Backend::tls(Speaks::Http2).await;
    let gateway = spawn_gateway(
        config(
            vec![
                route("plain", "http", plaintext.port, 60),
                route("tls", "https", tls.port, 60),
            ],
            vec![],
        ),
        &[],
    )
    .await;
    let clients = Clients::new(&gateway).await;

    for backend in ["plain", "tls"] {
        let upgrade = clients
            .send(
                Frontend::Http1,
                http::Method::GET,
                &format!("/{backend}/ws"),
                &[
                    ("connection", "Upgrade"),
                    ("upgrade", "websocket"),
                    ("sec-websocket-version", "13"),
                    ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
                ],
                Bytes::new(),
            )
            .await;
        assert_eq!(upgrade.status, 502, "{backend}: {upgrade:?}");
        assert!(
            upgrade.body.contains(HTTP2_ONLY_MESSAGE),
            "{backend}: {upgrade:?}"
        );
        assert_eq!(
            clients.unary(&format!("/{backend}/pkg.Svc/Call")).await,
            Some(0),
            "{backend}: a gRPC client must still be served"
        );

        let tunnel = clients
            .http3
            .websocket(
                &format!("{}/{backend}/ws", clients.https_base),
                Default::default(),
            )
            .await
            .expect("HTTP/3 WebSocket response");
        assert_eq!(tunnel.status.as_u16(), 502, "{backend}");
        assert_eq!(
            clients.unary(&format!("/{backend}/pkg.Svc/Call")).await,
            Some(0),
            "{backend}: a gRPC client must still be served"
        );
        assert_eq!(breaker_state(&gateway, backend).await, "closed");
    }
}

// ── Upstreams ─────────────────────────────────────────────────────────────

fn upstream(id: &str, ports: &[u16]) -> Value {
    json!({
        "id": id,
        "name": id,
        "algorithm": "round_robin",
        "targets": ports
            .iter()
            .map(|port| json!({"host": "127.0.0.1", "port": port, "weight": 1}))
            .collect::<Vec<_>>(),
        "health_checks": {
            "passive": {
                "unhealthy_status_codes": [500, 502, 503, 504],
                "unhealthy_threshold": 1,
                "unhealthy_window_seconds": 60,
                "healthy_after_seconds": 600,
            }
        },
    })
}

fn upstream_route(id: &str, retries: u32) -> Value {
    let mut route = route(id, "http", 1, 60);
    route["upstream_id"] = json!(id);
    route["retry"] = json!({
        "max_retries": retries,
        "retry_on_connect_failure": true,
        "backoff": {"fixed": {"delay_ms": 10}},
    });
    route
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn upstream_targets_stay_healthy_and_retries_rotate_h1_h2_h3() {
    let first = Backend::plaintext(Speaks::Http1).await;
    let second = Backend::plaintext(Speaks::Http1).await;
    let mixed_http1 = Backend::plaintext(Speaks::Http1).await;
    let mixed_grpc = Backend::plaintext(Speaks::Http2).await;
    let refused = reserve_refused_tcp_port().expect("refused port");
    let gateway = spawn_gateway(
        config(
            vec![
                upstream_route("same", 3),
                upstream_route("mixed", 3),
                upstream_route("mixed-h3", 3),
                upstream_route("refused-h3", 3),
            ],
            vec![
                upstream("same", &[first.port, second.port]),
                upstream("mixed", &[mixed_http1.port, mixed_grpc.port]),
                upstream("mixed-h3", &[mixed_http1.port, mixed_grpc.port]),
                upstream("refused-h3", &[refused.port, mixed_grpc.port]),
            ],
        ),
        &[],
    )
    .await;
    let clients = Clients::new(&gateway).await;

    for frontend in FRONTENDS {
        for _ in 0..3 {
            let answer = clients
                .grpc(frontend, "/same/pkg.Svc/Call", "application/grpc")
                .await;
            assert_eq!(
                answer.rpc_status(),
                Some(UNIMPLEMENTED),
                "{frontend:?}: {answer:?}"
            );
        }
        let before = (first.served(), second.served());
        for _ in 0..6 {
            let answer = clients.get("/same/other").await;
            assert_eq!(answer.status, 200, "{frontend:?}: {answer:?}");
        }
        assert!(
            first.served() > before.0 && second.served() > before.1,
            "{frontend:?}: both targets must stay in rotation"
        );
    }

    // A request that meets the HTTP/1.1 target first moves to the gRPC one.
    for _ in 0..6 {
        assert_eq!(clients.unary("/mixed/pkg.Svc/Call").await, Some(0));
    }
    assert_eq!(
        target_health(&gateway, "mixed", mixed_http1.port).await,
        ("closed".to_string(), false)
    );

    // The same over HTTP/3, on routes that no other frontend has used. The
    // attempt that is left behind counts against its target only when the
    // target failed: a refused connection does, another protocol does not.
    for (id, left_behind, health) in [
        ("mixed-h3", mixed_http1.port, ("closed".to_string(), false)),
        ("refused-h3", refused.port, ("open".to_string(), true)),
    ] {
        let before = mixed_grpc.served();
        for _ in 0..4 {
            let answer = clients
                .grpc(
                    Frontend::Http3,
                    &format!("/{id}/pkg.Svc/Call"),
                    "application/grpc",
                )
                .await;
            assert_eq!(answer.rpc_status(), Some(0), "{id}: {answer:?}");
        }
        assert_eq!(mixed_grpc.served(), before + 4, "{id}");
        assert_eq!(
            target_health(&gateway, id, left_behind).await,
            health,
            "{id}"
        );
    }
}

// ── Half-open breaker ─────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn half_open_breaker_is_neither_closed_nor_wedged_h2_h3() {
    let backend = Backend::plaintext(Speaks::Http1).await;
    let gateway = spawn_gateway(
        config(vec![route("api", "http", backend.port, 1)], vec![]),
        &[],
    )
    .await;
    let clients = Clients::new(&gateway).await;
    assert_eq!(clients.get("/api/ready").await.status, 200);

    for frontend in [Frontend::Http2, Frontend::Http3] {
        // Control: a reset is a real failure and opens the breaker.
        backend.switch_to(Speaks::Reset).await;
        assert_eq!(clients.get("/api/fail").await.status, 502, "{frontend:?}");
        assert_eq!(clients.get("/api/shed").await.status, 503, "{frontend:?}");
        backend.switch_to(Speaks::Http1).await;

        // The first call admitted after the timeout is the half-open probe.
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let answer = clients
                .grpc(frontend, "/api/pkg.Svc/Call", "application/grpc")
                .await;
            if answer.rpc_status() == Some(UNIMPLEMENTED) {
                break;
            }
            assert!(Instant::now() < deadline, "{frontend:?}: {answer:?}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_eq!(
            breaker_state(&gateway, "api").await,
            "half_open",
            "{frontend:?}: the call says nothing about the backend"
        );
        assert_eq!(
            clients.get("/api/other").await.status,
            200,
            "{frontend:?}: the call must have returned the probe slot"
        );
    }
}

// ── Controls: real failures ───────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn real_backend_failures_still_open_the_breaker_h1_h2_h3() {
    let refused = reserve_refused_tcp_port().expect("refused port");
    let changed = Backend::plaintext(Speaks::Http2).await;
    let resetting = Backend::plaintext(Speaks::Http2).await;
    let gateway = spawn_gateway(
        config(
            vec![
                route("refused-grpc", "http", refused.port, 60),
                route("refused-grpc-h3", "http", refused.port, 60),
                route("refused-plain", "http", refused.port, 60),
                route("changed", "http", changed.port, 60),
                route("resetting", "http", resetting.port, 60),
            ],
            vec![],
        ),
        &[],
    )
    .await;
    let clients = Clients::new(&gateway).await;

    // A refused connection counts whatever the request type.
    for (frontend, id) in [
        (Frontend::Http2, "refused-grpc"),
        (Frontend::Http3, "refused-grpc-h3"),
    ] {
        let answer = clients
            .grpc(frontend, &format!("/{id}/pkg.Svc/Call"), "application/grpc")
            .await;
        assert_eq!(answer.rpc_status(), Some(14), "{id}: {answer:?}");
        assert_eq!(clients.get(&format!("/{id}/other")).await.status, 503);
    }
    assert_eq!(clients.get("/refused-plain/other").await.status, 502);
    assert_eq!(clients.get("/refused-plain/other").await.status, 503);

    // A backend known to speak HTTP/2 that stops doing so has failed.
    for (backend, id, now) in [
        (&changed, "changed", Speaks::Http1),
        (&resetting, "resetting", Speaks::Reset),
    ] {
        assert_eq!(
            clients.unary(&format!("/{id}/pkg.Svc/Call")).await,
            Some(0),
            "{id}"
        );
        wait_for_proven_h2c(&gateway, backend.port).await;
        backend.switch_to(now).await;
        let failed = clients.unary(&format!("/{id}/pkg.Svc/Call")).await;
        assert_ne!(failed, Some(0), "{id}");
        assert_eq!(
            clients.get(&format!("/{id}/other")).await.status,
            503,
            "{id}: the breaker must be open"
        );
    }
}
