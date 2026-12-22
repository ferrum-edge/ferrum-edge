//! Integration tests for graceful shutdown of HTTP/1.1, HTTP/2, and HTTP/3
//! proxy listeners.
//!
//! Bugs covered:
//! - HTTP/2 connections used to keep accepting new streams indefinitely after
//!   the listener exited because the per-connection `serve_connection_with_upgrades`
//!   future was not signalled — clients only learnt about shutdown when
//!   `FERRUM_SHUTDOWN_DRAIN_SECONDS` finally elapsed and the runtime tore the
//!   socket down. The fix calls `Connection::graceful_shutdown()` on the pinned
//!   hyper connection so an HTTP/2 GOAWAY frame is sent and the client closes
//!   cleanly.
//! - HTTP/3 (QUIC) connections used to be torn down by a synchronous
//!   `endpoint.close()` inside the listener's `tokio::select!` — every
//!   in-flight stream observed an immediate CONNECTION_CLOSE, regardless of
//!   the configured drain window. The fix stops accepting via
//!   `set_server_config(None)`, waits for in-flight connections to drain
//!   (bounded by `FERRUM_SHUTDOWN_DRAIN_SECONDS`), and only then calls
//!   `endpoint.close()` + `wait_idle()`.

use crate::scaffolding::port_registry::TestSocket;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;

use ferrum_edge::config::types::{AuthMode, BackendScheme, DispatchKind, GatewayConfig, Proxy};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::proxy::{ProxyState, start_proxy_listener_with_bound_listener};
use ferrum_edge::time_compat::UtcTimestamp;

// ── Test fixtures (mirrors grpc_proxy_tests + connection_pool_tests) ───────

fn create_test_proxy(id: &str, listen_path: &str, backend_port: u16) -> Proxy {
    Proxy {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: Some(format!("Graceful Shutdown Test {}", id)),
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

fn create_test_env_config() -> ferrum_edge::config::EnvConfig {
    ferrum_edge::config::EnvConfig {
        mode: ferrum_edge::config::env_config::OperatingMode::File,
        log_level: "error".into(),
        proxy_http_port: 0,
        proxy_https_port: 0,
        admin_http_port: 0,
        admin_https_port: 0,
        // Tests don't want the listener to skip the GOAWAY path. Use a
        // non-zero drain so the listener waits for in-flight requests if
        // the bug regresses.
        shutdown_drain_seconds: 5,
        max_connections: 0,
        ..ferrum_edge::config::EnvConfig::default()
    }
}

fn create_test_proxy_state(proxies: Vec<Proxy>) -> ProxyState {
    let dns_cache = DnsCache::new(DnsConfig::default());
    let config = GatewayConfig {
        quarantined_plugin_configs: Vec::new(),
        quarantined_jwt_shared_secrets: Default::default(),
        version: "1".to_string(),
        proxies,
        consumers: vec![],
        plugin_configs: vec![],
        upstreams: vec![],
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        frontend_tls_cert_path: None,
        frontend_tls_key_path: None,
        frontend_tls_source_namespace: None,
        frontend_tls_certificate_sources: Vec::new(),
        trust_bundles: None,
        mesh: None,
        http_tls_listen_ports: Default::default(),
        stream_tls_alpn_disabled_ports: Default::default(),
        mesh_revision: None,
        node_waypoint_udp_steer_destinations: Vec::new(),
        node_waypoint_udp_destination_routes: Vec::new(),
        k8s_mesh_overlay: Default::default(),
        k8s_granted_references: Default::default(),
        k8s_mesh_slice_source: None,
        validated_country_mmdb_generation: None,
        plugin_configs_before_local_injection: None,
        gateway_trust_bundles: Vec::new(),
    };
    ProxyState::new(config, dns_cache, create_test_env_config(), None, None)
        .unwrap()
        .0
}

/// Start a plain HTTP/1.1 backend that responds 200 OK on every request.
async fn start_h1_backend() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use hyper::server::conn::http1;
    let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(c) => c,
                Err(_) => break,
            };
            tokio::spawn(async move {
                let _ = stream.set_nodelay(true);
                let io = TokioIo::new(stream);
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, hyper::Error>(
                        Response::builder()
                            .status(200)
                            .header("content-type", "text/plain")
                            .body(Full::new(Bytes::from_static(b"ok")))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    (addr, handle)
}

/// HTTP/1.1 backend that reports each request's arrival and answers it only
/// after the test adds a release permit, so a request is provably in flight at
/// the gateway while the test changes drain state.
struct HeldH1Backend {
    addr: SocketAddr,
    arrivals: tokio::sync::mpsc::UnboundedReceiver<()>,
    releases: Arc<tokio::sync::Semaphore>,
    _task: tokio::task::JoinHandle<()>,
}

impl HeldH1Backend {
    async fn start() -> Self {
        use hyper::server::conn::http1;
        let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (arrival_tx, arrivals) = tokio::sync::mpsc::unbounded_channel();
        let releases = Arc::new(tokio::sync::Semaphore::new(0));
        let task_releases = releases.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let arrival_tx = arrival_tx.clone();
                let releases = task_releases.clone();
                tokio::spawn(async move {
                    let _ = stream.set_nodelay(true);
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |_req: Request<Incoming>| {
                        let arrival_tx = arrival_tx.clone();
                        let releases = releases.clone();
                        async move {
                            let _ = arrival_tx.send(());
                            if let Ok(permit) = releases.acquire().await {
                                permit.forget();
                            }
                            Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(200)
                                    .header("content-type", "text/plain")
                                    .body(Full::new(Bytes::from_static(b"held")))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });
        Self {
            addr,
            arrivals,
            releases,
            _task: task,
        }
    }

    async fn wait_for_arrival(&mut self) {
        tokio::time::timeout(Duration::from_secs(5), self.arrivals.recv())
            .await
            .expect("request did not reach the backend within 5s")
            .expect("backend arrival channel closed");
    }

    fn release_one(&self) {
        self.releases.add_permits(1);
    }
}

/// True when any `Connection` header value lists the `close` token.
fn has_close_token(headers: &hyper::HeaderMap) -> bool {
    headers
        .get_all(hyper::header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("close"))
}

// ── Tests ──────────────────────────────────────────────────────────────────

/// Verify HTTP/2 connections receive a GOAWAY when the gateway shuts down,
/// instead of being held open until the drain timeout fires.
///
/// Pre-fix: the per-connection task awaited `serve_connection_with_upgrades`
/// indefinitely after the listener loop exited. The H2 client only saw the
/// connection close when the runtime dropped the socket, which never happened
/// inside the test because `start_proxy_listener_with_bound_listener` returns
/// once the listener exits — leaving the connection task orphaned. The H2
/// client `conn.await` would block until the test timeout fired.
///
/// Post-fix: the connection task observes the shutdown watch channel and
/// calls `Connection::graceful_shutdown()`, which sends GOAWAY. The H2 client
/// `conn.await` resolves promptly. We give it 2 seconds (well under the
/// 5-second drain configured above) to prove the shutdown is GOAWAY-driven
/// and not drain-timeout-driven.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_connection_receives_goaway_on_shutdown() {
    use hyper::client::conn::http2;

    let (backend_addr, _backend_handle) = start_h1_backend().await;
    let proxy = create_test_proxy("h2-shutdown", "/api", backend_addr.port());
    let state = create_test_proxy_state(vec![proxy]);

    let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let gateway_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let listener_handle = tokio::spawn(async move {
        let _ = start_proxy_listener_with_bound_listener(listener, state, shutdown_rx, None).await;
    });

    // Give the listener a moment to start its accept loop.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Open an H2 client connection. Drive a successful request first to
    // verify the connection is in the steady state (not still mid-handshake).
    let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), io).await.unwrap();
    let conn_task = tokio::spawn(conn);

    let req = Request::builder()
        .method("GET")
        .uri(format!("http://{gateway_addr}/api/"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.expect("first request");
    assert_eq!(resp.status().as_u16(), 200);
    let _ = resp.into_body().collect().await;

    // Now signal shutdown. Without graceful_shutdown(), the per-connection
    // task in the gateway would keep the H2 connection alive until the runtime
    // exits (5s drain in this test) — `conn_task` would block until then.
    let shutdown_start = std::time::Instant::now();
    shutdown_tx.send(true).expect("send shutdown");

    // The client connection task should resolve quickly: the server sent
    // GOAWAY and the client observes that as a clean connection close.
    let conn_result = tokio::time::timeout(Duration::from_secs(2), conn_task)
        .await
        .expect("H2 client connection did not close within 2s — GOAWAY missing");
    assert!(
        conn_result.is_ok(),
        "client conn task panicked: {conn_result:?}"
    );
    let elapsed = shutdown_start.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "GOAWAY-driven shutdown should be sub-second, got {:?}",
        elapsed
    );

    // The listener task should also exit promptly once the per-connection
    // tasks finish (no orphaned guards keeping it pinned).
    let _ = tokio::time::timeout(Duration::from_secs(2), listener_handle).await;
}

/// Verify HTTP/1.1 keepalive connections are closed cleanly on shutdown.
/// Pre-fix the H1 connection's keepalive loop stayed open just like H2 — the
/// fix is the same `graceful_shutdown()` call on the hyper connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http1_keepalive_connection_closes_on_shutdown() {
    use http_body_util::Empty;
    use hyper::client::conn::http1;

    let (backend_addr, _backend_handle) = start_h1_backend().await;
    let proxy = create_test_proxy("h1-shutdown", "/api", backend_addr.port());
    let state = create_test_proxy_state(vec![proxy]);

    let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let gateway_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let listener_handle = tokio::spawn(async move {
        let _ = start_proxy_listener_with_bound_listener(listener, state, shutdown_rx, None).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // H1 client with keepalive — issue a request, then keep the connection
    // idle. The hyper client's connection task only ends when the server
    // closes the socket.
    let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let (mut sender, conn) = http1::handshake::<_, Empty<Bytes>>(io).await.unwrap();
    let conn_task = tokio::spawn(conn);

    let req = Request::builder()
        .method("GET")
        .uri("/api/")
        .header("host", "127.0.0.1")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.expect("first request");
    assert_eq!(resp.status().as_u16(), 200);
    let _ = resp.into_body().collect().await;

    // `sender` stays alive until the end of the test. Hyper's client closes an
    // idle connection by itself once every `SendRequest` is dropped, which
    // would end `conn_task` without the gateway doing anything. With a live,
    // ready sender the connection can only end because the server closed it.
    sender
        .ready()
        .await
        .expect("keepalive connection must be reusable before shutdown");
    assert!(
        !conn_task.is_finished(),
        "client connection ended before shutdown was signalled"
    );

    let shutdown_start = std::time::Instant::now();
    shutdown_tx.send(true).expect("send shutdown");

    let conn_result = tokio::time::timeout(Duration::from_secs(2), conn_task)
        .await
        .expect("H1 keepalive connection did not close within 2s after shutdown");
    conn_result
        .expect("client connection task panicked")
        .expect("server should close the idle keepalive connection cleanly");
    assert!(
        sender.is_closed(),
        "the live request sender must observe the server-initiated close"
    );
    assert!(
        sender.ready().await.is_err(),
        "no further request may be sent on a connection the server closed"
    );

    let elapsed = shutdown_start.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "graceful close should be sub-second, got {:?}",
        elapsed
    );

    let _ = tokio::time::timeout(Duration::from_secs(2), listener_handle).await;
}

/// The gateway itself marks an HTTP/1.1 response produced during drain with
/// `Connection: close`; hyper's shutdown handling is not the only producer.
///
/// The functional drain case (`test_drain_sets_connection_close_header`)
/// cannot tell the two producers apart: once SIGTERM reaches the listener,
/// `graceful_shutdown()` disables hyper's keep-alive and hyper adds the close
/// token on its own. Here drain begins through `overload::begin_drain` while
/// the listener's shutdown channel is never signalled, so hyper still treats
/// the connection as reusable. The drain hint in the proxy response builder is
/// then the only thing that can put the token on the wire, and removing it
/// fails this test.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drain_flag_marks_inflight_h1_response_connection_close() {
    use http_body_util::Empty;
    use hyper::client::conn::http1;

    let mut backend = HeldH1Backend::start().await;
    let proxy = create_test_proxy("h1-drain-close", "/api", backend.addr.port());
    let state = create_test_proxy_state(vec![proxy]);
    let overload = state.overload.clone();

    let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let gateway_addr = listener.local_addr().unwrap();
    // Held for the whole test and never sent, so the listener never calls
    // `graceful_shutdown()` and hyper keep-alive stays enabled.
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let _listener_handle = tokio::spawn(async move {
        let _ = start_proxy_listener_with_bound_listener(listener, state, shutdown_rx, None).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let stream = tokio::net::TcpStream::connect(gateway_addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let (mut sender, conn) = http1::handshake::<_, Empty<Bytes>>(io).await.unwrap();
    let _conn_task = tokio::spawn(conn);

    let get = || {
        Request::builder()
            .method("GET")
            .uri("/api/")
            .header("host", "127.0.0.1")
            .body(Empty::<Bytes>::new())
            .unwrap()
    };

    // Baseline: outside drain the response carries no close token, so the one
    // asserted below cannot come from the backend or from hyper.
    backend.release_one();
    let resp = sender.send_request(get()).await.expect("baseline request");
    backend.wait_for_arrival().await;
    assert_eq!(resp.status().as_u16(), 200);
    assert!(
        !has_close_token(resp.headers()),
        "a response outside drain must leave the connection reusable: {:?}",
        resp.headers()
    );
    let _ = resp.into_body().collect().await;

    // Drain begins while the second request is held at the backend, so its
    // response head is built with the drain flag set.
    sender
        .ready()
        .await
        .expect("connection must be reusable before drain");
    let pending = sender.send_request(get());
    backend.wait_for_arrival().await;
    ferrum_edge::overload::begin_drain(&overload);
    backend.release_one();

    let resp = tokio::time::timeout(Duration::from_secs(5), pending)
        .await
        .expect("in-flight response did not arrive within 5s of release")
        .expect("in-flight request failed");
    assert_eq!(resp.status().as_u16(), 200);
    assert!(
        has_close_token(resp.headers()),
        "the gateway must add `Connection: close` to a response built during drain: {:?}",
        resp.headers()
    );
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("in-flight response body")
        .to_bytes();
    assert_eq!(&body[..], b"held");
}

/// Regression: when there are no in-flight requests, shutdown is essentially
/// instantaneous — the listener exits, all per-connection tasks observe
/// shutdown and close their pinned connection futures via
/// `graceful_shutdown()`, no drain wait is needed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_with_no_active_connections_returns_immediately() {
    let (backend_addr, _backend_handle) = start_h1_backend().await;
    let proxy = create_test_proxy("idle-shutdown", "/api", backend_addr.port());
    let state = create_test_proxy_state(vec![proxy]);

    let listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let listener_handle = tokio::spawn(async move {
        let _ = start_proxy_listener_with_bound_listener(listener, state, shutdown_rx, None).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let start = std::time::Instant::now();
    shutdown_tx.send(true).expect("send shutdown");

    tokio::time::timeout(Duration::from_secs(1), listener_handle)
        .await
        .expect("listener did not exit within 1s")
        .expect("listener task panicked");

    assert!(
        start.elapsed() < Duration::from_secs(1),
        "idle shutdown should be sub-second"
    );
}

// ── HTTP/3 shutdown tests ─────────────────────────────────────────────────

/// Build a minimal `rustls::ServerConfig` suitable for the HTTP/3 listener.
/// QUIC mandates TLS 1.3 + ALPN = "h3"; the listener rebuilds the inner
/// config but reads the cert resolver from the one passed in, so this only
/// needs to install a working cert chain.
fn build_h3_test_tls_config(ca: &crate::scaffolding::certs::TestCa) -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let (cert_pem, key_pem) = ca.valid().expect("test leaf cert");
    let cert_chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .filter_map(|c| c.ok())
            .collect();
    let key: PrivateKeyDer<'static> =
        PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("parse key");

    let provider = crate::ring_provider::provider();
    let mut config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .expect("with_single_cert");
    config.alpn_protocols = vec![b"h3".to_vec()];
    Arc::new(config)
}

fn build_h3_test_tls_policy() -> ferrum_edge::tls::TlsPolicy {
    let provider = std::sync::Arc::new(crate::ring_provider::provider());
    ferrum_edge::tls::TlsPolicy {
        protocol_versions: vec![&rustls::version::TLS13],
        crypto_provider: provider,
        prefer_server_cipher_order: true,
        session_cache_size: 4096,
        early_data_max_size: 0,
    }
}

fn ensure_crypto_provider_installed() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());
}

/// Verify the HTTP/3 listener exits promptly (well under
/// `FERRUM_SHUTDOWN_DRAIN_SECONDS`) on shutdown when no QUIC connections
/// are active. Pre-fix this also exited promptly — but ALL connections
/// that DID exist were forcefully closed via synchronous `endpoint.close()`,
/// killing in-flight streams. The smoke test here is structural: it proves
/// the new shutdown sequence (`set_server_config(None)` → drain wait →
/// `endpoint.close()` → `wait_idle()`) executes end-to-end without
/// deadlocking.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http3_listener_shutdown_with_no_connections_returns_promptly() {
    use ferrum_edge::http3::config::Http3ServerConfig;

    ensure_crypto_provider_installed();

    let ca = crate::scaffolding::certs::TestCa::new("h3-shutdown-test").expect("test CA");
    let tls_config = build_h3_test_tls_config(&ca);
    let tls_policy = build_h3_test_tls_policy();

    // Use file-mode env config but keep drain at 5s — the test expects
    // shutdown to return well before that limit even with the drain wait
    // logic in place.
    let mut env_config = create_test_env_config();
    env_config.enable_http3 = true;
    env_config.shutdown_drain_seconds = 5;
    let state = create_test_proxy_state_with_env(vec![], env_config);

    // Reserve a UDP socket for the QUIC listener via an ephemeral port.
    let udp_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let h3_config = Http3ServerConfig::default();

    let listener_handle = tokio::spawn(async move {
        let _ = ferrum_edge::http3::server::start_http3_listener_with_signal(
            udp_addr,
            state,
            shutdown_rx,
            tls_config,
            h3_config,
            &tls_policy,
            ferrum_edge::http3::server::Http3ListenerOptions {
                client_ca_bundle_path: None,
                client_crls: Arc::new(Vec::new()),
                started_tx: None,
                accept_gate: None,
                frontend_tls_reload: None,
                udp_port_hold: None,
            },
        )
        .await;
    });

    // Give the listener a moment to bind.
    tokio::time::sleep(Duration::from_millis(100)).await;

    let start = std::time::Instant::now();
    shutdown_tx.send(true).expect("signal shutdown");

    tokio::time::timeout(Duration::from_secs(2), listener_handle)
        .await
        .expect("H3 listener did not exit within 2s of shutdown")
        .expect("H3 listener task panicked");

    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "H3 shutdown should be fast with no active connections, got {:?}",
        elapsed
    );
}

/// Verify the H3 listener honours `FERRUM_SHUTDOWN_DRAIN_SECONDS=0` — the
/// drain wait is skipped entirely and the listener calls
/// `endpoint.close()` immediately, then `wait_idle()` (which is a no-op
/// when nothing is connected). With drain==0 the listener should exit even
/// faster than the standard path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http3_listener_shutdown_with_zero_drain_returns_immediately() {
    use ferrum_edge::http3::config::Http3ServerConfig;

    ensure_crypto_provider_installed();

    let ca = crate::scaffolding::certs::TestCa::new("h3-zero-drain").expect("test CA");
    let tls_config = build_h3_test_tls_config(&ca);
    let tls_policy = build_h3_test_tls_policy();

    let mut env_config = create_test_env_config();
    env_config.enable_http3 = true;
    env_config.shutdown_drain_seconds = 0;
    let state = create_test_proxy_state_with_env(vec![], env_config);

    let udp_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let h3_config = Http3ServerConfig::default();

    let listener_handle = tokio::spawn(async move {
        let _ = ferrum_edge::http3::server::start_http3_listener_with_signal(
            udp_addr,
            state,
            shutdown_rx,
            tls_config,
            h3_config,
            &tls_policy,
            ferrum_edge::http3::server::Http3ListenerOptions {
                client_ca_bundle_path: None,
                client_crls: Arc::new(Vec::new()),
                started_tx: None,
                accept_gate: None,
                frontend_tls_reload: None,
                udp_port_hold: None,
            },
        )
        .await;
    });

    tokio::time::sleep(Duration::from_millis(100)).await;
    let start = std::time::Instant::now();
    shutdown_tx.send(true).expect("signal shutdown");

    tokio::time::timeout(Duration::from_secs(1), listener_handle)
        .await
        .expect("H3 listener did not exit within 1s of shutdown (drain=0)")
        .expect("H3 listener task panicked");

    assert!(
        start.elapsed() < Duration::from_secs(1),
        "H3 zero-drain shutdown should be sub-second, got {:?}",
        start.elapsed()
    );
}

/// Helper that takes a custom env_config so the H3 test can override
/// `enable_http3` / `shutdown_drain_seconds` independently.
fn create_test_proxy_state_with_env(
    proxies: Vec<Proxy>,
    env_config: ferrum_edge::config::EnvConfig,
) -> ProxyState {
    let dns_cache = DnsCache::new(DnsConfig::default());
    let config = GatewayConfig {
        quarantined_plugin_configs: Vec::new(),
        quarantined_jwt_shared_secrets: Default::default(),
        version: "1".to_string(),
        proxies,
        consumers: vec![],
        plugin_configs: vec![],
        upstreams: vec![],
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        frontend_tls_cert_path: None,
        frontend_tls_key_path: None,
        frontend_tls_source_namespace: None,
        frontend_tls_certificate_sources: Vec::new(),
        trust_bundles: None,
        mesh: None,
        http_tls_listen_ports: Default::default(),
        stream_tls_alpn_disabled_ports: Default::default(),
        mesh_revision: None,
        node_waypoint_udp_steer_destinations: Vec::new(),
        node_waypoint_udp_destination_routes: Vec::new(),
        k8s_mesh_overlay: Default::default(),
        k8s_granted_references: Default::default(),
        k8s_mesh_slice_source: None,
        validated_country_mmdb_generation: None,
        plugin_configs_before_local_injection: None,
        gateway_trust_bundles: Vec::new(),
    };
    ProxyState::new(config, dns_cache, env_config, None, None)
        .unwrap()
        .0
}

/// Track that imports are exercised even on platforms where no individual
/// test references them in isolation.
#[allow(dead_code)]
fn _typecheck_dependencies() -> HashMap<String, ()> {
    HashMap::new()
}

// ── Draining readiness (issue #4154) ───────────────────────────────────────

/// Admin state wired to a real `ProxyState` so the readiness verdict can
/// observe that instance's drain flag. Mirrors the shape every serving mode
/// builds; only `proxy_state` is load-bearing here.
fn drain_admin_state(proxy_state: ProxyState) -> ferrum_edge::admin::AdminState {
    ferrum_edge::admin::AdminState {
        db: None,
        jwt_manager: ferrum_edge::admin::jwt_auth::JwtManager::new(
            ferrum_edge::admin::jwt_auth::JwtConfig {
                secret: "graceful-shutdown-readiness-test-secret-000000".to_string(),
                issuer: "ferrum-edge-graceful-shutdown-readiness-test".to_string(),
                audience: None,
                max_ttl_seconds: 3600,
                algorithm: jsonwebtoken::Algorithm::HS256,
            },
        ),
        metrics_auth: Arc::new(ferrum_edge::admin::MetricsAuthPolicy {
            allowed_cidrs: ferrum_edge::proxy::client_ip::TrustedProxies::none(),
            bearer_token: None,
        }),
        proxy_state: Some(proxy_state),
        cached_config: None,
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
        admin_allowed_cidrs: Arc::new(ferrum_edge::proxy::client_ip::TrustedProxies::none()),
        cached_db_health: Arc::new(arc_swap::ArcSwap::new(Arc::new(None))),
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

/// Serve the admin API on an ephemeral loopback port. The returned sender must
/// stay alive for the listener's shutdown receiver to remain valid.
async fn start_drain_admin(proxy_state: ProxyState) -> (String, tokio::sync::watch::Sender<bool>) {
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind admin");
    let addr = listener.local_addr().expect("admin addr");
    let state = drain_admin_state(proxy_state);
    tokio::spawn(async move {
        let _ = ferrum_edge::admin::serve_admin_on_listener(
            listener,
            state,
            shutdown_rx,
            None,
            ferrum_edge::admin::AdminConnLimiter::unlimited(),
        )
        .await;
    });
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    (format!("http://{addr}"), shutdown_tx)
}

async fn admin_get(base: &str, path: &str) -> (u16, serde_json::Value) {
    let response = reqwest::Client::new()
        .get(format!("{base}{path}"))
        .send()
        .await
        .expect("admin request");
    let status = response.status().as_u16();
    let body: serde_json::Value = response.json().await.expect("json body");
    (status, body)
}

/// Readiness must become drain-aware the moment the gateway is told to
/// terminate, and `/live` must NOT follow it down (issue #4154).
///
/// Before this, `rg 'draining' src/admin/mod.rs` matched exactly one unrelated
/// comment: a SIGTERMed pod kept reporting `ready: true` right up until its
/// admin listener closed, so Kubernetes only removed it from the Service after
/// `failureThreshold` consecutive *connection refusals*. Every new connection
/// steered at it during that window was refused.
///
/// `/live` staying 200 is the other half of the contract: a liveness probe
/// that failed here would have kubelet SIGKILL the pod mid-drain, which is
/// strictly worse than the bug being fixed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn draining_makes_health_not_ready_while_live_stays_ok() {
    let proxy_state = create_test_proxy_state(vec![]);
    let overload = proxy_state.overload.clone();
    let (base, _shutdown_tx) = start_drain_admin(proxy_state).await;

    let (code, body) = admin_get(&base, "/health").await;
    assert_eq!(code, 200, "a healthy gateway is ready: {body}");
    assert_eq!(body["ready"], serde_json::json!(true), "{body}");
    assert_ne!(body["status"], serde_json::json!("draining"), "{body}");

    let (live_code, live_body) = admin_get(&base, "/live").await;
    assert_eq!(live_code, 200, "{live_body}");
    assert_eq!(live_body["status"], serde_json::json!("ok"), "{live_body}");

    // Exactly what every serving mode publishes when shutdown begins.
    ferrum_edge::overload::begin_drain(&overload);

    let (code, body) = admin_get(&base, "/health").await;
    assert_eq!(code, 503, "a draining gateway must not be ready: {body}");
    assert_eq!(body["ready"], serde_json::json!(false), "{body}");
    assert_eq!(body["status"], serde_json::json!("draining"), "{body}");

    // `/status` is the same handler and must agree.
    let (status_code, status_body) = admin_get(&base, "/status").await;
    assert_eq!(status_code, 503, "{status_body}");
    assert_eq!(
        status_body["ready"],
        serde_json::json!(false),
        "{status_body}"
    );
    assert_eq!(
        status_body["status"],
        serde_json::json!("draining"),
        "{status_body}"
    );

    // The unauthenticated tier still carries only the coarse contract.
    let object = body.as_object().expect("object body");
    assert_eq!(
        object.len(),
        2,
        "unauthenticated body must stay coarse: {body}"
    );

    // Liveness must not follow readiness down, or kubelet kills the pod
    // mid-drain.
    let (live_code, live_body) = admin_get(&base, "/live").await;
    assert_eq!(live_code, 200, "{live_body}");
    assert_eq!(live_body["status"], serde_json::json!("ok"), "{live_body}");
}
