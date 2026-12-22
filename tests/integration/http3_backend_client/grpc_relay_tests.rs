//! Live native-gRPC calls over an HTTP/3 frontend, on both HTTP/3 gRPC relays:
//! the native HTTP/3 backend relay and the HTTP/2 bridge.
//!
//! Every scenario runs once per relay against the same scripted origin
//! behaviour, so the two relays cannot drift:
//!
//! - what the transaction log records when a committed RPC ends without a
//!   terminal status: the client cancelled it (`CANCELLED`), the gateway closed
//!   the connection (`UNKNOWN`), or the gateway's own HTTP/3 encoder refused
//!   the trailers (`UNKNOWN`);
//! - `ai_request_guard`'s native-gRPC prefix peek: the first-byte grace for a
//!   server-first RPC, the refusal of an unframed body, and the sanitized
//!   request trailers of an empty body.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Buf, Bytes};
use ferrum_edge::config::env_config::OperatingMode;
use ferrum_edge::config::types::{BackendTlsConfig, DispatchKind, GatewayConfig};
use ferrum_edge::config::{BackendEgressPolicy, EnvConfig};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::http3::config::Http3ServerConfig;
use ferrum_edge::http3::server::{Http3ListenerOptions, start_http3_listener_with_signal};
use ferrum_edge::plugins::{HTTP_GRPC_PROTOCOLS, Plugin, ProxyProtocol, TransactionSummary};
use ferrum_edge::proxy::ProxyState;
use ferrum_edge::proxy::backend_capabilities::{
    BackendCapabilityRecord, ProtocolSupport, capability_key_for_proxy_target,
};
use serde_json::json;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::scaffolding::backends::H3TlsConfig;
use crate::scaffolding::certs::TestCa;
use crate::scaffolding::clients::{Http3Client, Http3GrpcStream, bind_quinn_server_endpoint};
use crate::scaffolding::port_registry::TestSocket;
use crate::scaffolding::ports::reserve_udp_port;

const WAIT: Duration = Duration::from_secs(15);

const PROXY_ID: &str = "h3-grpc-relay";

/// The first message of every server-first script.
const GREETING: &[u8] = b"server-hello";

/// `SETTINGS_MAX_FIELD_SECTION_SIZE` of a client that cannot take
/// [`OVERSIZED_TRAILER_LEN`] but can take every response head.
const CLIENT_FIELD_SECTION_LIMIT: u64 = 4096;

/// Response trailer value above [`CLIENT_FIELD_SECTION_LIMIT`] and below every
/// limit the gateway applies to a backend's trailers.
const OVERSIZED_TRAILER_LEN: usize = 8 * 1024;

/// Which relay carries the RPC. The HTTP/3 origin listens on QUIC only and the
/// HTTP/2 origin on TCP only, so an answered RPC proves the relay under test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Relay {
    NativeH3,
    H2Bridge,
}

const RELAYS: [Relay; 2] = [Relay::NativeH3, Relay::H2Bridge];

fn grpc_frame(message: &[u8]) -> Bytes {
    let mut framed = Vec::with_capacity(message.len() + 5);
    framed.push(0);
    framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
    framed.extend_from_slice(message);
    Bytes::from(framed)
}

fn grpc_status_ok() -> http::HeaderMap {
    let mut trailers = http::HeaderMap::new();
    trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
    trailers
}

// ── Origin ─────────────────────────────────────────────────────────────────

/// How the origin saw one request upload end.
#[derive(Debug, PartialEq, Eq)]
enum UploadEnd {
    Finished { bytes: usize },
    Aborted { bytes: usize },
}

/// One accepted RPC, over either transport.
enum OriginStream {
    H3(Box<h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>>),
    H2 {
        body: h2::RecvStream,
        respond: h2::server::SendResponse<Bytes>,
        send: Option<h2::SendStream<Bytes>>,
    },
}

impl OriginStream {
    async fn send_head(&mut self) -> bool {
        let head = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .expect("gRPC response head");
        match self {
            Self::H3(stream) => stream.send_response(head).await.is_ok(),
            Self::H2 { respond, send, .. } => {
                *send = respond.send_response(head, false).ok();
                send.is_some()
            }
        }
    }

    /// `false` once the gateway has given up on the response.
    async fn send_data(&mut self, data: Bytes) -> bool {
        match self {
            Self::H3(stream) => stream.send_data(data).await.is_ok(),
            Self::H2 { send, .. } => send
                .as_mut()
                .is_some_and(|send| send.send_data(data, false).is_ok()),
        }
    }

    async fn finish(&mut self, trailers: http::HeaderMap) {
        match self {
            Self::H3(stream) => {
                let _ = stream.send_trailers(trailers).await;
                let _ = stream.finish().await;
            }
            Self::H2 { send, .. } => {
                if let Some(send) = send {
                    let _ = send.send_trailers(trailers);
                }
            }
        }
    }

    /// The next request DATA, `None` at the end of the DATA, or an error when
    /// the gateway reset the upload.
    async fn recv_data(&mut self) -> Result<Option<Bytes>, ()> {
        match self {
            Self::H3(stream) => match stream.recv_data().await {
                Ok(Some(mut chunk)) => {
                    let len = chunk.remaining();
                    Ok(Some(chunk.copy_to_bytes(len)))
                }
                Ok(None) => Ok(None),
                Err(_) => Err(()),
            },
            Self::H2 { body, .. } => match body.data().await {
                Some(Ok(chunk)) => {
                    let _ = body.flow_control().release_capacity(chunk.len());
                    Ok(Some(chunk))
                }
                Some(Err(_)) => Err(()),
                None => Ok(None),
            },
        }
    }

    async fn recv_trailers(&mut self) -> Result<http::HeaderMap, ()> {
        match self {
            Self::H3(stream) => stream.recv_trailers().await.map_err(|_| ()),
            Self::H2 { body, .. } => body.trailers().await.map_err(|_| ()),
        }
        .map(Option::unwrap_or_default)
    }

    /// Read the upload to its end. Returns its size and trailers.
    async fn drain_upload(&mut self) -> Result<(usize, http::HeaderMap), ()> {
        let mut bytes = 0;
        while let Some(chunk) = self.recv_data().await? {
            bytes += chunk.len();
        }
        Ok((bytes, self.recv_trailers().await?))
    }
}

/// Serve one RPC by its path.
async fn serve_rpc(path: &str, mut rpc: OriginStream, uploads: mpsc::UnboundedSender<UploadEnd>) {
    match path {
        // Server streaming: messages keep coming, with no terminal status,
        // until the gateway gives up on the response.
        "/server-stream" => {
            if rpc.drain_upload().await.is_err() || !rpc.send_head().await {
                return;
            }
            let mut pace = tokio::time::interval(Duration::from_millis(10));
            loop {
                pace.tick().await;
                if !rpc.send_data(grpc_frame(b"tick")).await {
                    return;
                }
            }
        }
        // Greets first, then ends with one oversized custom trailer and no
        // `grpc-status`, so only the gateway's own terminal can be logged.
        "/oversized-trailers" => {
            if !rpc.send_head().await
                || !rpc.send_data(grpc_frame(GREETING)).await
                || rpc.drain_upload().await.is_err()
            {
                return;
            }
            let mut trailers = http::HeaderMap::new();
            trailers.insert(
                "x-oversized",
                http::HeaderValue::from_str(&"t".repeat(OVERSIZED_TRAILER_LEN))
                    .expect("oversized trailer value"),
            );
            rpc.finish(trailers).await;
        }
        // Greets before it reads anything, then echoes the upload.
        "/server-first" => {
            if !rpc.send_head().await || !rpc.send_data(grpc_frame(GREETING)).await {
                return;
            }
            let mut bytes = 0;
            loop {
                match rpc.recv_data().await {
                    Ok(Some(chunk)) => {
                        bytes += chunk.len();
                        if !rpc.send_data(chunk).await {
                            return;
                        }
                    }
                    Ok(None) => break,
                    Err(()) => {
                        let _ = uploads.send(UploadEnd::Aborted { bytes });
                        return;
                    }
                }
            }
            let _ = uploads.send(UploadEnd::Finished { bytes });
            rpc.finish(grpc_status_ok()).await;
        }
        // Answers with the upload's size and the trailers it carried.
        "/echo-trailers" => {
            let Ok((bytes, trailers)) = rpc.drain_upload().await else {
                return;
            };
            let mut seen: Vec<String> = trailers
                .iter()
                .map(|(name, value)| {
                    format!("{name}={}", String::from_utf8_lossy(value.as_bytes()))
                })
                .collect();
            seen.sort();
            let echo = format!("body={bytes};trailers=[{}]", seen.join(","));
            if rpc.send_head().await && rpc.send_data(grpc_frame(echo.as_bytes())).await {
                rpc.finish(grpc_status_ok()).await;
            }
        }
        other => panic!("origin has no script for {other}"),
    }
}

struct Origin {
    port: u16,
    uploads: mpsc::UnboundedReceiver<UploadEnd>,
    task: JoinHandle<()>,
}

impl Drop for Origin {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Origin {
    async fn start(relay: Relay) -> Self {
        let (uploads_tx, uploads) = mpsc::unbounded_channel();
        let (port, task) = match relay {
            Relay::NativeH3 => start_h3_origin(uploads_tx),
            Relay::H2Bridge => start_h2_origin(uploads_tx).await,
        };
        Self {
            port,
            uploads,
            task,
        }
    }

    async fn next_upload_end(&mut self) -> UploadEnd {
        tokio::time::timeout(WAIT, self.uploads.recv())
            .await
            .expect("the origin must see the upload end")
            .expect("origin running")
    }
}

fn server_tls_config() -> rustls::ServerConfig {
    let ca = TestCa::new("h3-grpc-relay").expect("test CA");
    let (cert, key) = ca.valid().expect("leaf cert");
    H3TlsConfig::new(&cert, &key)
        .build_server_config()
        .expect("server TLS config")
}

fn start_h3_origin(uploads: mpsc::UnboundedSender<UploadEnd>) -> (u16, JoinHandle<()>) {
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls_config())
        .expect("origin QUIC TLS");
    let endpoint = bind_quinn_server_endpoint(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
    )
    .expect("bind H3 origin");
    let port = endpoint.local_addr().expect("H3 origin address").port();
    let task = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let uploads = uploads.clone();
            tokio::spawn(async move {
                let Ok(connection) = incoming.await else {
                    return;
                };
                let Ok(mut h3) = h3::server::builder()
                    .build::<_, Bytes>(h3_quinn::Connection::new(connection))
                    .await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3.accept().await {
                    let Ok((request, stream)) = resolver.resolve_request().await else {
                        continue;
                    };
                    let uploads = uploads.clone();
                    tokio::spawn(async move {
                        let rpc = OriginStream::H3(Box::new(stream));
                        serve_rpc(request.uri().path(), rpc, uploads).await;
                    });
                }
            });
        }
    });
    (port, task)
}

async fn start_h2_origin(uploads: mpsc::UnboundedSender<UploadEnd>) -> (u16, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind H2 origin");
    let port = listener.local_addr().expect("H2 origin address").port();
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let uploads = uploads.clone();
            tokio::spawn(async move {
                let _ = stream.set_nodelay(true);
                let Ok(mut connection) = h2::server::handshake(stream).await else {
                    return;
                };
                while let Some(Ok((request, respond))) = connection.accept().await {
                    let uploads = uploads.clone();
                    tokio::spawn(async move {
                        let (head, body) = request.into_parts();
                        let rpc = OriginStream::H2 {
                            body,
                            respond,
                            send: None,
                        };
                        serve_rpc(head.uri.path(), rpc, uploads).await;
                    });
                }
            });
        }
    });
    (port, task)
}

// ── Gateway ────────────────────────────────────────────────────────────────

/// Hands every transaction record to the test.
struct TransactionProbe {
    records: mpsc::UnboundedSender<TransactionSummary>,
}

#[async_trait]
impl Plugin for TransactionProbe {
    fn name(&self) -> &str {
        "h3-grpc-relay-transaction-probe"
    }

    fn priority(&self) -> u16 {
        9000
    }

    fn supported_protocols(&self) -> &'static [ProxyProtocol] {
        HTTP_GRPC_PROTOCOLS
    }

    async fn log(&self, summary: &TransactionSummary) {
        let _ = self.records.send(summary.clone());
    }
}

struct Gateway {
    port: u16,
    records: mpsc::UnboundedReceiver<TransactionSummary>,
    shutdown: watch::Sender<bool>,
    listener: JoinHandle<()>,
    _state: ProxyState,
    _background: Vec<JoinHandle<()>>,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        self.listener.abort();
    }
}

impl Gateway {
    async fn start(relay: Relay, origin_port: u16, ai_request_guard: bool) -> Self {
        let _ = crate::ring_provider::provider().install_default();

        let mut proxy = json!({
            "id": PROXY_ID,
            "listen_path": "/rpc",
            "strip_listen_path": true,
            "backend_scheme": match relay {
                Relay::NativeH3 => "https",
                Relay::H2Bridge => "http",
            },
            "backend_host": "127.0.0.1",
            "backend_port": origin_port,
            "backend_tls_verify_server_cert": false,
            "backend_connect_timeout_ms": 5000,
            "backend_read_timeout_ms": 30000,
            "backend_write_timeout_ms": 30000
        });
        let mut plugin_configs = Vec::new();
        if ai_request_guard {
            proxy["plugins"] = json!([{ "plugin_config_id": "relay-ai-request-guard" }]);
            plugin_configs.push(json!({
                "id": "relay-ai-request-guard",
                "plugin_name": "ai_request_guard",
                "scope": "proxy",
                "proxy_id": PROXY_ID,
                "enabled": true,
                "config": { "blocked_models": ["evil"] }
            }));
        }
        let mut config: GatewayConfig = serde_json::from_value(json!({
            "version": "1",
            "proxies": [proxy],
            "consumers": [],
            "upstreams": [],
            "plugin_configs": plugin_configs
        }))
        .expect("gateway config");
        let proxy = &mut config.proxies[0];
        proxy.dispatch_kind =
            DispatchKind::from(proxy.backend_scheme.expect("configured backend scheme"));
        proxy.resolved_tls = BackendTlsConfig::from_proxy(proxy);
        config.normalize_fields();
        let proxy = config.proxies[0].clone();

        let env = EnvConfig {
            mode: OperatingMode::File,
            enable_http3: true,
            tls_no_verify: true,
            pool_warmup_enabled: false,
            max_connections: 0,
            // A shutdown closes the open connections at once.
            shutdown_drain_seconds: 0,
            backend_allow_ips: BackendEgressPolicy::unrestricted(),
            ..EnvConfig::default()
        };
        let (state, background) =
            ProxyState::new(config, DnsCache::new(DnsConfig::default()), env, None, None)
                .expect("proxy state");
        if relay == Relay::NativeH3 {
            let mut record = BackendCapabilityRecord::default();
            record.plain_http.h3 = ProtocolSupport::Supported;
            state
                .backend_capabilities
                .upsert(capability_key_for_proxy_target(&proxy, None), record);
        }

        let (records_tx, records) = mpsc::unbounded_channel();
        ferrum_edge::_test_support::prepend_proxy_plugin_for_test(
            &state.plugin_cache,
            &proxy.namespace,
            PROXY_ID,
            Arc::new(TransactionProbe {
                records: records_tx,
            }),
        )
        .expect("attach transaction probe");
        state
            .request_epoch
            .republish_from_runtime_parts_for_test(
                (*state.config.load_full()).clone(),
                &state.plugin_cache,
                &state.consumer_index,
                &state.load_balancer_cache,
            )
            .expect("republish epoch");

        let port = reserve_udp_port()
            .await
            .expect("reserve frontend port")
            .drop_and_take_port();
        let (shutdown, shutdown_rx) = watch::channel(false);
        let (started_tx, started_rx) = oneshot::channel();
        let listener_state = state.clone();
        let listener = tokio::spawn(async move {
            let tls_policy = ferrum_edge::tls::TlsPolicy {
                protocol_versions: vec![&rustls::version::TLS13],
                crypto_provider: Arc::new(crate::ring_provider::provider()),
                prefer_server_cipher_order: true,
                session_cache_size: 4096,
                early_data_max_size: 0,
            };
            start_http3_listener_with_signal(
                SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
                listener_state,
                shutdown_rx,
                Arc::new(server_tls_config()),
                Http3ServerConfig::default(),
                &tls_policy,
                Http3ListenerOptions {
                    started_tx: Some(started_tx),
                    ..Http3ListenerOptions::default()
                },
            )
            .await
            .expect("HTTP/3 listener");
        });
        tokio::time::timeout(WAIT, started_rx)
            .await
            .expect("HTTP/3 listener start deadline")
            .expect("HTTP/3 listener started");

        Self {
            port,
            records,
            shutdown,
            listener,
            _state: state,
            _background: background,
        }
    }

    fn url(&self, rpc: &str) -> String {
        format!("https://localhost:{}/rpc/{rpc}", self.port)
    }

    async fn next_record(&mut self) -> TransactionSummary {
        tokio::time::timeout(WAIT, self.records.recv())
            .await
            .expect("the RPC must be logged")
            .expect("gateway running")
    }
}

/// The `grpc_status` a transaction record carries.
fn logged_grpc_status(record: &TransactionSummary) -> Option<&str> {
    record.metadata.get("grpc_status").map(String::as_str)
}

/// Await the response head and the origin's first message.
async fn expect_first_message(stream: &mut Http3GrpcStream, message: &[u8], context: &str) {
    let (status, headers) = stream
        .recv_response()
        .await
        .unwrap_or_else(|error| panic!("{context}: response head: {error}"));
    assert_eq!(status.as_u16(), 200, "{context}");
    assert!(
        headers.get("grpc-status").is_none(),
        "{context}: the head must commit an RPC that is still running, got {headers:?}"
    );
    let expected = grpc_frame(message);
    let mut received = Vec::new();
    while received.len() < expected.len() {
        let chunk = stream
            .recv_data()
            .await
            .unwrap_or_else(|error| panic!("{context}: first message: {error}"))
            .unwrap_or_else(|| panic!("{context}: the response ended before its first message"));
        received.extend_from_slice(&chunk);
    }
    assert!(
        received.starts_with(&expected),
        "{context}: unexpected first message {received:?}"
    );
}

/// How a response ended after the messages already read.
#[derive(Debug)]
enum ResponseEnd {
    /// The stream was reset.
    Reset,
    /// The stream finished, with this `grpc-status` trailer.
    Finished(Option<String>),
}

async fn response_end(stream: &mut Http3GrpcStream, context: &str) -> ResponseEnd {
    let failed = |error: Box<dyn std::error::Error + Send + Sync>| {
        let error = error.to_string();
        assert!(!error.contains("timed out"), "{context}: {error}");
        ResponseEnd::Reset
    };
    loop {
        match stream.recv_data().await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(error) => return failed(error),
        }
    }
    match stream.recv_trailers().await {
        Ok(trailers) => ResponseEnd::Finished(
            trailers
                .and_then(|trailers| Some(trailers.get("grpc-status")?.to_str().ok()?.to_owned())),
        ),
        Err(error) => failed(error),
    }
}

// ── Terminal status of a committed RPC (issue #7826) ───────────────────────

/// A client that goes away from a server-streaming RPC after its head was
/// committed cancelled the call, whether it stops the response or closes its
/// connection. The request has already ended, so only a failed response write
/// shows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_header_client_cancel_is_logged_cancelled_on_both_h3_grpc_relays() {
    for relay in RELAYS {
        for close_connection in [false, true] {
            let context = format!("{relay:?}, close_connection={close_connection}");
            let origin = Origin::start(relay).await;
            let mut gateway = Gateway::start(relay, origin.port, false).await;
            let client = Http3Client::insecure().expect("H3 client");
            let mut stream = client
                .open_grpc_stream(&gateway.url("server-stream"))
                .await
                .expect("open RPC");
            stream.send_message(b"subscribe").await.expect("request");
            stream.finish().await.expect("half-close");
            expect_first_message(&mut stream, b"tick", &context).await;

            if close_connection {
                stream.close_connection();
            } else {
                stream.cancel_response_download();
            }

            let record = gateway.next_record().await;
            assert_eq!(
                logged_grpc_status(&record),
                Some("1"),
                "{context}: {record:?}"
            );
            assert!(record.client_disconnected, "{context}: {record:?}");
            assert!(!record.body_completed, "{context}: {record:?}");
            assert_eq!(
                record.response_status_code, 200,
                "{context}: the committed status stands"
            );
        }
    }
}

/// A connection the gateway itself closed is not the client's cancellation:
/// the RPC it cut ends `UNKNOWN`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gateway_closed_connection_is_logged_unknown_on_both_h3_grpc_relays() {
    for relay in RELAYS {
        let context = format!("{relay:?}");
        let origin = Origin::start(relay).await;
        let mut gateway = Gateway::start(relay, origin.port, false).await;
        let client = Http3Client::insecure().expect("H3 client");
        let mut stream = client
            .open_grpc_stream(&gateway.url("server-stream"))
            .await
            .expect("open RPC");
        stream.send_message(b"subscribe").await.expect("request");
        stream.finish().await.expect("half-close");
        expect_first_message(&mut stream, b"tick", &context).await;

        // No drain budget: the shutdown closes every open connection.
        gateway.shutdown.send(true).expect("listener running");
        let reason = stream.connection_closed().await.expect("connection close");
        assert!(
            matches!(reason, quinn::ConnectionError::ApplicationClosed(_)),
            "{context}: the gateway must be the side that closed, got {reason:?}"
        );

        let record = gateway.next_record().await;
        assert_eq!(
            logged_grpc_status(&record),
            Some("2"),
            "{context}: {record:?}"
        );
        assert!(!record.body_completed, "{context}: {record:?}");
        assert_eq!(record.response_status_code, 200, "{context}");
    }
}

/// Backend trailers above the client's `SETTINGS_MAX_FIELD_SECTION_SIZE` are
/// refused by the gateway's own encoder. The client did not cancel, so the RPC
/// is logged `UNKNOWN`, and its stream is reset: a clean FIN would present a
/// response without a terminal status as complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn locally_refused_trailers_are_logged_unknown_and_reset_on_both_h3_grpc_relays() {
    for relay in RELAYS {
        let context = format!("{relay:?}");
        let origin = Origin::start(relay).await;
        let mut gateway = Gateway::start(relay, origin.port, false).await;
        let client = Http3Client::insecure()
            .expect("H3 client")
            .with_max_field_section_size(CLIENT_FIELD_SECTION_LIMIT);
        let mut stream = client
            .open_grpc_stream(&gateway.url("oversized-trailers"))
            .await
            .expect("open RPC");
        // The greeting is a full round trip before the trailers, so the
        // client's SETTINGS are in force by then.
        expect_first_message(&mut stream, GREETING, &context).await;
        stream.finish().await.expect("half-close");

        let end = response_end(&mut stream, &context).await;
        assert!(
            matches!(end, ResponseEnd::Reset),
            "{context}: a response whose trailers were refused must not end cleanly, got {end:?}"
        );
        let record = gateway.next_record().await;
        assert_eq!(
            logged_grpc_status(&record),
            Some("2"),
            "{context}: {record:?}"
        );
        assert!(!record.body_completed, "{context}: {record:?}");
        assert_eq!(record.response_status_code, 200, "{context}");
    }
}

// ── `ai_request_guard` on a native gRPC route ──────────────────────────────

/// A server-first RPC sends nothing until it is greeted. The guard's peek waits
/// for the first byte only for its grace, then dispatches the RPC, and still
/// validates the framing of what follows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ai_request_guard_lets_server_first_bidi_through_on_both_h3_grpc_relays() {
    for relay in RELAYS {
        let context = format!("{relay:?}");
        let mut origin = Origin::start(relay).await;
        let mut gateway = Gateway::start(relay, origin.port, true).await;
        let client = Http3Client::insecure().expect("H3 client");
        let mut stream = client
            .open_grpc_stream(&gateway.url("server-first"))
            .await
            .expect("open RPC");
        expect_first_message(&mut stream, GREETING, &context).await;

        stream.send_message(b"client-reply").await.expect("reply");
        stream.finish().await.expect("half-close");
        let (echo, trailers) = stream
            .recv_body_and_trailers()
            .await
            .unwrap_or_else(|error| panic!("{context}: echo: {error}"));
        assert_eq!(echo, grpc_frame(b"client-reply"), "{context}");
        assert_eq!(trailers["grpc-status"], "0", "{context}");
        assert_eq!(
            origin.next_upload_end().await,
            UploadEnd::Finished { bytes: echo.len() },
            "{context}"
        );
        let record = gateway.next_record().await;
        assert_eq!(
            logged_grpc_status(&record),
            Some("0"),
            "{context}: {record:?}"
        );
    }
}

/// After the grace the guard has not seen the body, so a body that is not gRPC
/// framing is refused at its first byte: the backend's upload is reset without
/// one byte of it, and the client never reads a success.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ai_request_guard_refuses_unframed_body_after_grace_on_both_h3_grpc_relays() {
    for relay in RELAYS {
        let context = format!("{relay:?}");
        let mut origin = Origin::start(relay).await;
        let mut gateway = Gateway::start(relay, origin.port, true).await;
        let client = Http3Client::insecure().expect("H3 client");
        let mut stream = client
            .open_grpc_stream(&gateway.url("server-first"))
            .await
            .expect("open RPC");
        expect_first_message(&mut stream, GREETING, &context).await;

        stream.send_raw_data("{").await.expect("first byte");
        // The refusal may already have stopped the upload.
        let _ = stream.send_raw_data(r#""model":"evil"}"#).await;
        let _ = stream.finish().await;

        let end = response_end(&mut stream, &context).await;
        assert!(
            match &end {
                ResponseEnd::Reset => true,
                ResponseEnd::Finished(status) => status.as_deref() == Some("3"),
            },
            "{context}: expected a reset or INVALID_ARGUMENT, got {end:?}"
        );
        assert_eq!(
            origin.next_upload_end().await,
            UploadEnd::Aborted { bytes: 0 },
            "{context}: no unframed byte may reach the backend"
        );
        let record = gateway.next_record().await;
        assert_eq!(record.bytes_sent, 0, "{context}: {record:?}");
        assert_eq!(
            logged_grpc_status(&record),
            Some("3"),
            "{context}: {record:?}"
        );
    }
}

/// An empty body ends the peek with the client's trailers already in hand. They
/// still reach the backend, without the reserved gateway identity header.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ai_request_guard_forwards_sanitized_trailers_of_an_empty_body_on_both_h3_grpc_relays() {
    for relay in RELAYS {
        let context = format!("{relay:?}");
        let origin = Origin::start(relay).await;
        let gateway = Gateway::start(relay, origin.port, true).await;
        let client = Http3Client::insecure().expect("H3 client");
        let mut stream = client
            .open_grpc_stream(&gateway.url("echo-trailers"))
            .await
            .expect("open RPC");
        let mut trailers = http::HeaderMap::new();
        trailers.insert(
            "x-client-trailer",
            http::HeaderValue::from_static("keep-me"),
        );
        trailers.insert("x-consumer-id", http::HeaderValue::from_static("spoofed"));
        stream
            .send_request_trailers(trailers)
            .await
            .expect("request trailers");
        stream.finish().await.expect("half-close");

        let (status, _) = stream.recv_response().await.expect("response head");
        assert_eq!(status.as_u16(), 200, "{context}");
        let (echo, trailers) = stream
            .recv_body_and_trailers()
            .await
            .unwrap_or_else(|error| panic!("{context}: echo: {error}"));
        assert_eq!(
            echo,
            grpc_frame(b"body=0;trailers=[x-client-trailer=keep-me]"),
            "{context}: {}",
            String::from_utf8_lossy(&echo)
        );
        assert_eq!(trailers["grpc-status"], "0", "{context}");
    }
}
