//! The caller's `destination_principal` on the frontends that do not end in the
//! generic HTTP handler (issue #8114): native gRPC, WebSocket upgrades, and
//! every request received over HTTP/3. Each test drives a real gateway against
//! a real SPIFFE peer and reads the rendered `ferrum_mesh_requests_total`.
//! The gateway runs inside the test, so each test has a stack as large as the
//! gateway's own threads have.

use super::*;

use crate::scaffolding::certs::TestCa;
use crate::scaffolding::clients::http3::{GetOptions, Http3Client, WebSocketOptions};
use crate::scaffolding::ports::reserve_udp_port;
use ferrum_edge::config::BackendEgressPolicy;
use ferrum_edge::config::env_config::OperatingMode;
use ferrum_edge::http3::config::Http3ServerConfig;
use ferrum_edge::http3::server::{Http3ListenerOptions, start_http3_listener_with_signal};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::Value;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(20);

/// An empty length-prefixed gRPC message.
const EMPTY_MESSAGE: &[u8] = &[0, 0, 0, 0, 0];

/// An identity no peer in this file holds.
const OTHER_PRINCIPAL: &str = "spiffe://cluster.local/ns/default/sa/other";

/// The tags of a target reached through `peer` over the given transport and
/// pinned to `principal`.
fn sidecar_tags(peer: SocketAddr, principal: &str) -> Value {
    json!({
        MESH_MTLS_TARGET_TAG: "true",
        MESH_MTLS_PORT_TAG: peer.port().to_string(),
        MESH_SPIFFE_ID_TAG: principal
    })
}

fn hbone_tags(peer: SocketAddr, principal: &str) -> Value {
    json!({
        HBONE_TARGET_TAG: "true",
        HBONE_PORT_TAG: peer.port().to_string(),
        MESH_SPIFFE_ID_TAG: principal
    })
}

/// A target that declares no SPIFFE id: a remote cluster's workload.
fn cross_cluster_sidecar_tags(peer: SocketAddr) -> Value {
    json!({
        MESH_MTLS_TARGET_TAG: "true",
        MESH_MTLS_PORT_TAG: peer.port().to_string(),
        "mesh.mtls_dial_host": "127.0.0.1",
        "mesh.mtls_authority_host": "reviews.default.svc.cluster.local",
        MESH_CROSS_CLUSTER_TAG: "true",
        MESH_EASTWEST_SNI_TAG: "reviews.default.svc.cluster.local",
        MESH_TRUST_DOMAIN_TAG: "cluster.local"
    })
}

fn target(app_port: u16, tags: Value) -> Value {
    json!({ "host": "127.0.0.1", "port": app_port, "tags": tags })
}

/// A gateway with an HTTP/1.1 + h2c listener and an HTTP/3 listener in front of
/// one mesh route. `service` names the route, so it also selects its samples in
/// the process-wide metric registry.
struct Caller {
    service: &'static str,
    http: SocketAddr,
    http3: SocketAddr,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    _shutdown: tokio::sync::watch::Sender<bool>,
}

impl Drop for Caller {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Caller {
    async fn start(
        service: &'static str,
        files: &MeshIdentitiesOnDisk,
        targets: Vec<Value>,
        retry: Option<Value>,
    ) -> Self {
        Self::start_with_route_timeout(service, files, targets, retry, None).await
    }

    /// Like [`Self::start`], with a total request deadline on the route.
    async fn start_with_route_timeout(
        service: &'static str,
        files: &MeshIdentitiesOnDisk,
        targets: Vec<Value>,
        retry: Option<Value>,
        request_timeout_ms: Option<u64>,
    ) -> Self {
        let mut proxy = json!({
            "id": service,
            "name": service,
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": APP_PORT,
            "backend_connect_timeout_ms": 5000,
            "backend_read_timeout_ms": 10000,
            "upstream_id": "reviews"
        });
        if let Some(retry) = retry {
            proxy["retry"] = retry;
        }
        let mut plugins = vec![
            json!({
                "id": format!("{service}-workload"),
                "plugin_name": "workload_metrics",
                "scope": "global",
                "enabled": true,
                "config": {
                    "namespace": "default",
                    "workload_spiffe_id": "spiffe://cluster.local/ns/default/sa/gateway",
                    "span_reporting_disabled": true
                }
            }),
            json!({
                "id": format!("{service}-prometheus"),
                "plugin_name": "prometheus_metrics",
                "scope": "global",
                "enabled": true,
                "config": {}
            }),
        ];
        if let Some(request_timeout_ms) = request_timeout_ms {
            let id = format!("{service}-route");
            proxy["plugins"] = json!([{ "plugin_config_id": &id }]);
            plugins.push(json!({
                "id": id,
                "plugin_name": "mesh_route_dispatch",
                "scope": "proxy",
                "proxy_id": service,
                "enabled": true,
                "config": {
                    "rules": [{
                        "match": {},
                        "destination": { "upstream_id": "reviews" },
                        "request_timeout_ms": request_timeout_ms
                    }]
                }
            }));
        }
        let mut config: GatewayConfig = serde_json::from_value(json!({
            "version": "1",
            "consumers": [],
            "plugin_configs": plugins,
            "proxies": [proxy],
            // The client's shard header picks the first target.
            "upstreams": [{
                "id": "reviews",
                "algorithm": "consistent_hashing",
                "hash_on": "header:x-shard",
                "targets": targets
            }]
        }))
        .expect("caller config deserializes");
        config.normalize_fields();

        let env_config = EnvConfig {
            mode: OperatingMode::File,
            enable_http3: true,
            pool_warmup_enabled: false,
            backend_allow_ips: BackendEgressPolicy::unrestricted(),
            gateway_svid_cert_path: Some(files.cert_path.clone()),
            gateway_svid_key_path: Some(files.key_path.clone()),
            gateway_svid_trust_bundle_path: Some(files.trust_bundle_path.clone()),
            ..EnvConfig::default()
        };
        let (state, mut tasks) = ProxyState::new(
            config,
            DnsCache::new(DnsConfig::default()),
            env_config,
            None,
            None,
        )
        .expect("proxy state");
        let (http, http_task) = start_http_test_gateway(state.clone()).await;
        tasks.push(http_task);

        let port = reserve_udp_port()
            .await
            .expect("reserve UDP port")
            .drop_and_take_port();
        let http3 = SocketAddr::from(([127, 0, 0, 1], port));
        let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
        let (started_tx, started_rx) = oneshot::channel();
        tasks.push(tokio::spawn(async move {
            let policy = ferrum_edge::tls::TlsPolicy {
                protocol_versions: vec![&rustls::version::TLS13],
                crypto_provider: Arc::new(crate::ring_provider::provider()),
                prefer_server_cipher_order: true,
                session_cache_size: 4096,
                early_data_max_size: 0,
            };
            start_http3_listener_with_signal(
                http3,
                state,
                shutdown_rx,
                http3_server_tls(),
                Http3ServerConfig::default(),
                &policy,
                Http3ListenerOptions {
                    started_tx: Some(started_tx),
                    ..Http3ListenerOptions::default()
                },
            )
            .await
            .expect("HTTP/3 listener");
        }));
        tokio::time::timeout(DEADLINE, started_rx)
            .await
            .expect("the HTTP/3 listener starts in time")
            .expect("the HTTP/3 listener starts");

        Self {
            service,
            http,
            http3,
            tasks,
            _shutdown: shutdown,
        }
    }

    fn http3_url(&self) -> String {
        format!(
            "https://localhost:{}/reviews.Reviews/Get",
            self.http3.port()
        )
    }

    /// One native gRPC call over HTTP/2.
    async fn grpc(&self) -> HeaderMap {
        self.grpc_within(None).await
    }

    async fn h2c(&self) -> hyper::client::conn::http2::SendRequest<Full<Bytes>> {
        let stream = TcpStream::connect(self.http).await.expect("connect");
        let (sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .expect("h2c handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        sender
    }

    /// Like [`Self::grpc`], with a `grpc-timeout`.
    async fn grpc_within(&self, timeout: Option<&str>) -> HeaderMap {
        let mut sender = self.h2c().await;
        let mut request = grpc_request();
        if let Some(timeout) = timeout {
            request
                .headers_mut()
                .insert("grpc-timeout", timeout.parse().expect("grpc-timeout value"));
        }
        let response = tokio::time::timeout(DEADLINE, sender.send_request(request))
            .await
            .expect("gRPC response in time")
            .expect("gRPC response");
        let mut fields = response.headers().clone();
        let body = tokio::time::timeout(DEADLINE, response.into_body().collect())
            .await
            .expect("gRPC body in time")
            .expect("gRPC body");
        if let Some(trailers) = body.trailers() {
            fields.extend(trailers.clone());
        }
        fields
    }

    /// One native gRPC call over HTTP/2 that the client cancels, unanswered, once
    /// `moment` has come.
    async fn cancel_grpc_after(&self, moment: impl Future<Output = ()>) {
        let mut sender = self.h2c().await;
        tokio::select! {
            answer = sender.send_request(grpc_request()) => panic!("unexpected answer: {answer:?}"),
            in_time = tokio::time::timeout(DEADLINE, moment) => in_time.expect("cancel in time"),
        }
    }

    /// One WebSocket upgrade over HTTP/1.1 whose client disconnects, unanswered,
    /// once `moment` has come.
    async fn leave_websocket_after(&self, moment: impl Future<Output = ()>) {
        let mut stream = TcpStream::connect(self.http).await.expect("connect");
        stream
            .write_all(
                b"GET /chat HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n\
                  Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                  Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            )
            .await
            .expect("send the upgrade");
        tokio::time::timeout(DEADLINE, moment)
            .await
            .expect("disconnect in time");
    }

    /// One plain GET over HTTP/2.
    async fn get(&self) -> StatusCode {
        let mut sender = self.h2c().await;
        let request = Request::builder()
            .uri("http://localhost/reviews")
            .body(Full::new(Bytes::new()))
            .expect("GET request");
        tokio::time::timeout(DEADLINE, sender.send_request(request))
            .await
            .expect("response in time")
            .expect("response")
            .status()
    }

    /// One native gRPC call over HTTP/3.
    async fn grpc_http3(&self) -> HeaderMap {
        self.grpc_http3_with_headers(&[]).await
    }

    /// Like [`Self::grpc_http3`], with extra request headers.
    async fn grpc_http3_with_headers(&self, headers: &[(&str, &str)]) -> HeaderMap {
        let client = Http3Client::insecure().expect("HTTP/3 client");
        let mut call = client
            .open_grpc_stream_with_headers(&self.http3_url(), headers)
            .await
            .expect("open gRPC stream");
        // A refused call may be answered before the upload ends.
        let _ = call.send_message(b"").await;
        let _ = call.finish().await;
        let (_, mut fields) = call.recv_response().await.expect("gRPC response");
        let (_, trailers) = call.recv_body_and_trailers().await.unwrap_or_default();
        fields.extend(trailers);
        fields
    }

    /// One plain GET over HTTP/3, hashed on `shard`.
    async fn get_http3(&self, shard: &str) -> StatusCode {
        let client = Http3Client::insecure().expect("HTTP/3 client");
        client
            .get_with_options(
                &self.http3_url(),
                GetOptions::default().header("x-shard", shard),
            )
            .await
            .expect("HTTP/3 response")
            .status
    }

    /// One WebSocket upgrade over HTTP/1.1. `true` when it was accepted.
    async fn websocket(&self) -> bool {
        let url = format!("ws://{}/chat", self.http);
        tokio::time::timeout(DEADLINE, tokio_tungstenite::connect_async(url))
            .await
            .expect("WebSocket answer in time")
            .is_ok()
    }

    /// One WebSocket upgrade over HTTP/3.
    async fn websocket_http3(&self) -> StatusCode {
        let client = Http3Client::insecure().expect("HTTP/3 client");
        client
            .websocket(&self.http3_url(), WebSocketOptions::default())
            .await
            .expect("WebSocket answer")
            .status
    }

    fn series(&self) -> Vec<String> {
        let service = format!("destination_service=\"{}\"", self.service);
        ferrum_edge::plugins::prometheus_metrics::global_registry()
            .render_uncached()
            .lines()
            .filter(|line| {
                line.starts_with("ferrum_mesh_requests_total{") && line.contains(&service)
            })
            .map(str::to_string)
            .collect()
    }

    /// The route's series once they count `requests`. Accounting may finish
    /// just after the client reads the last byte.
    async fn series_for(&self, requests: u64) -> Vec<String> {
        tokio::time::timeout(DEADLINE, async {
            loop {
                let series = self.series();
                let counted: u64 = series
                    .iter()
                    .filter_map(|line| line.rsplit_once(' ')?.1.parse::<u64>().ok())
                    .sum();
                if counted >= requests {
                    return series;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{requests} requests are counted: {:?}", self.series()))
    }
}

fn grpc_request() -> Request<Full<Bytes>> {
    Request::builder()
        .method(Method::POST)
        .uri("http://localhost/reviews.Reviews/Get")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(Bytes::from_static(EMPTY_MESSAGE)))
        .expect("gRPC request")
}

fn http3_server_tls() -> Arc<rustls::ServerConfig> {
    let ca = TestCa::new("caller-destination-frontend").expect("frontend CA");
    let (cert_pem, key_pem) = ca.valid().expect("frontend leaf");
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<_, _>>()
        .expect("frontend chain");
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("frontend key");
    let mut config =
        rustls::ServerConfig::builder_with_provider(Arc::new(crate::ring_provider::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("frontend certificate");
    config.alpn_protocols = vec![b"h3".to_vec()];
    Arc::new(config)
}

/// A Sidecar peer that answers every WebSocket Extended CONNECT with `status`.
async fn start_sidecar_websocket_peer(
    server_slot: SharedSvidBundle,
    status: StatusCode,
) -> SocketAddr {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind WebSocket peer");
    let addr = listener.local_addr().expect("listener addr");
    tokio::spawn(async move {
        let inbound = build_spiffe_inbound_config(server_slot, true, Arc::new(Vec::new()))
            .expect("server config");
        let acceptor = TlsAcceptor::from(inbound);
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut builder = h2::server::Builder::new();
                builder.enable_connect_protocol();
                let Ok(mut h2) = builder.handshake::<_, Bytes>(tls).await else {
                    return;
                };
                // Held so no upload direction is reset before the answer.
                let mut requests = Vec::new();
                while let Some(Ok((request, mut respond))) = h2.accept().await {
                    let answer = Response::builder()
                        .status(status)
                        .body(())
                        .expect("WebSocket answer");
                    let _ = respond.send_response(answer, true);
                    requests.push(request);
                }
            });
        }
    });
    addr
}

/// The application behind an HBONE relay: accepts WebSocket upgrades.
async fn start_websocket_app() -> SocketAddr {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind WebSocket app");
    let addr = listener.local_addr().expect("listener addr");
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                if let Ok(session) = tokio_tungstenite::accept_async(tcp).await {
                    // Hold the session open until the client leaves.
                    let mut stream = session.into_inner();
                    let mut sink = Vec::new();
                    let _ = stream.read_to_end(&mut sink).await;
                }
            });
        }
    });
    addr
}

/// Refuse every HTTP/2 stream before processing it. The gateway may then retry
/// the call on another connection.
async fn refuse_every_stream(io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin) {
    let Ok(mut h2) = h2::server::handshake(io).await else {
        return;
    };
    while let Some(Ok((_request, mut respond))) = h2.accept().await {
        respond.send_reset(h2::Reason::REFUSED_STREAM);
    }
}

/// What a verified Sidecar peer does with every stream it gets.
#[derive(Clone, Copy)]
enum StreamFate {
    /// Leave it unanswered.
    Hold,
    /// Refuse it before processing it, so that the gateway may retry the call.
    Refuse,
    /// Refuse the first one, and answer every later one after its upload.
    RefuseFirst,
    /// End it with `INTERNAL_ERROR` instead of an answer.
    Break,
    /// End it with `INTERNAL_ERROR` in the middle of a `200` answer.
    BreakMidBody,
}

/// Read the whole upload and answer `200`. The `grpc-status` is `0` only when
/// the upload is the message that every gRPC call in this file sends.
async fn answer_after_upload(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
) {
    let mut answer = Response::builder().status(StatusCode::OK);
    if let Some(content_type) = request.headers().get("content-type") {
        answer = answer.header("content-type", content_type);
    }
    let mut upload = request.into_body();
    let mut received = Vec::new();
    while let Some(Ok(chunk)) = upload.data().await {
        let _ = upload.flow_control().release_capacity(chunk.len());
        received.extend_from_slice(&chunk);
    }
    let answer = answer.body(()).expect("answer");
    let Ok(mut body) = respond.send_response(answer, false) else {
        return;
    };
    let _ = body.send_data(Bytes::from_static(EMPTY_MESSAGE), false);
    let status = if received == EMPTY_MESSAGE { "0" } else { "13" };
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", status.parse().expect("grpc-status value"));
    let _ = body.send_trailers(trailers);
}

/// A verified Sidecar peer that treats every stream as `fate` says, and a
/// receiver that yields once for each of them.
async fn start_scripted_sidecar_peer(
    server_slot: SharedSvidBundle,
    fate: StreamFate,
) -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind scripted Sidecar peer");
    let addr = listener.local_addr().expect("listener addr");
    let (seen, streams) = tokio::sync::mpsc::unbounded_channel();
    let refused = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        let inbound = build_spiffe_inbound_config(server_slot, true, Arc::new(Vec::new()))
            .expect("server config");
        let acceptor = TlsAcceptor::from(inbound);
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let seen = seen.clone();
            let refused = Arc::clone(&refused);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut builder = h2::server::Builder::new();
                builder.enable_connect_protocol();
                let Ok(mut h2) = builder.handshake::<_, Bytes>(tls).await else {
                    return;
                };
                let mut held = Vec::new();
                while let Some(Ok((request, mut respond))) = h2.accept().await {
                    match fate {
                        StreamFate::Hold => held.push((request, respond)),
                        StreamFate::Refuse => respond.send_reset(h2::Reason::REFUSED_STREAM),
                        StreamFate::RefuseFirst => {
                            if refused.fetch_add(1, Ordering::SeqCst) == 0 {
                                respond.send_reset(h2::Reason::REFUSED_STREAM);
                            } else {
                                tokio::spawn(answer_after_upload(request, respond));
                            }
                        }
                        StreamFate::Break => respond.send_reset(h2::Reason::INTERNAL_ERROR),
                        StreamFate::BreakMidBody => {
                            tokio::spawn(async move {
                                let answer = Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-length", "64")
                                    .body(())
                                    .expect("partial answer");
                                let Ok(mut body) = respond.send_response(answer, false) else {
                                    return;
                                };
                                let _ = body.send_data(Bytes::from_static(b"partial"), false);
                                // Let the head and the first bytes go out first.
                                tokio::time::sleep(Duration::from_millis(100)).await;
                                body.send_reset(h2::Reason::INTERNAL_ERROR);
                            });
                        }
                    }
                    let _ = seen.send(());
                }
            });
        }
    });
    (addr, streams)
}

/// The application behind an HBONE relay: refuses every stream.
async fn start_refusing_app() -> SocketAddr {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind refusing app");
    let addr = listener.local_addr().expect("listener addr");
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(refuse_every_stream(tcp));
        }
    });
    addr
}

/// The samples name no destination principal and claim no mutual TLS.
fn assert_none_named(series: &[String]) {
    assert_all_name(series, "unknown");
    for line in series {
        assert!(
            !line.contains("connection_security_policy=\"mutual_tls\""),
            "expected no mutual TLS claim: {series:?}"
        );
    }
}

fn assert_all_name(series: &[String], principal: &str) {
    let label = format!("destination_principal=\"{principal}\"");
    assert!(!series.is_empty());
    for line in series {
        assert!(line.contains(&label), "expected {label}: {series:?}");
    }
}

#[test]
fn native_grpc_over_hbone_names_the_pinned_destination() {
    crate::common::run_in_process_gateway_current_thread_test(
        native_grpc_over_hbone_names_the_pinned_destination_inner,
    );
}

async fn native_grpc_over_hbone_names_the_pinned_destination_inner() {
    let files = mesh_identities_on_disk();
    let peer_id = files.identities.peer_id.as_str();
    let (app, _observed) = start_h2c_grpc_app(
        Bytes::from_static(EMPTY_MESSAGE),
        GrpcPeerBehavior::RespondAfterUpload,
    )
    .await;
    let (relay, _connect) = start_hbone_grpc_relay(Arc::clone(&files.identities.server_slot)).await;
    let caller = Caller::start(
        "caller-grpc-hbone",
        &files,
        vec![target(app.port(), hbone_tags(relay, peer_id))],
        None,
    )
    .await;

    let fields = caller.grpc().await;
    assert_eq!(fields.get("grpc-status").expect("grpc-status"), "0");
    assert_all_name(&caller.series_for(1).await, peer_id);
}

/// An upgrade the destination accepts and one it refuses: the refusal is the
/// denial an operator reads from the caller's side.
#[test]
fn websocket_upgrades_name_the_pinned_destination() {
    crate::common::run_in_process_gateway_current_thread_test(
        websocket_upgrades_name_the_pinned_destination_inner,
    );
}

async fn websocket_upgrades_name_the_pinned_destination_inner() {
    let files = mesh_identities_on_disk();
    let peer_id = files.identities.peer_id.as_str();

    let app = start_websocket_app().await;
    let (relay, _connect) = start_hbone_grpc_relay(Arc::clone(&files.identities.server_slot)).await;
    let accepted = Caller::start(
        "caller-ws-hbone",
        &files,
        vec![target(app.port(), hbone_tags(relay, peer_id))],
        None,
    )
    .await;
    assert!(accepted.websocket().await, "the app accepts the upgrade");
    assert_all_name(&accepted.series_for(1).await, peer_id);

    let peer = start_sidecar_websocket_peer(
        Arc::clone(&files.identities.server_slot),
        StatusCode::FORBIDDEN,
    )
    .await;
    let refused = Caller::start(
        "caller-ws-sidecar",
        &files,
        vec![target(APP_PORT, sidecar_tags(peer, peer_id))],
        None,
    )
    .await;
    assert!(!refused.websocket().await, "the peer refuses the upgrade");
    assert_all_name(&refused.series_for(1).await, peer_id);
}

#[test]
fn http3_requests_name_the_pinned_destination() {
    crate::common::run_in_process_gateway_current_thread_test(
        http3_requests_name_the_pinned_destination_inner,
    );
}

async fn http3_requests_name_the_pinned_destination_inner() {
    let files = mesh_identities_on_disk();
    let peer_id = files.identities.peer_id.as_str();
    let (peer, _connections) =
        start_mesh_mtls_denying_server(Arc::clone(&files.identities.server_slot)).await;
    let caller = Caller::start(
        "caller-h3-sidecar",
        &files,
        vec![target(APP_PORT, sidecar_tags(peer, peer_id))],
        None,
    )
    .await;

    assert_eq!(caller.get_http3("0").await, StatusCode::FORBIDDEN);
    assert_all_name(&caller.series_for(1).await, peer_id);
}

/// A route without `retry` streams the upload and one with it buffers: two
/// dispatch functions behind the same frontend.
#[test]
fn grpc_over_http3_names_the_pinned_destination() {
    crate::common::run_in_process_gateway_current_thread_test(
        grpc_over_http3_names_the_pinned_destination_inner,
    );
}

async fn grpc_over_http3_names_the_pinned_destination_inner() {
    let files = mesh_identities_on_disk();
    let peer_id = files.identities.peer_id.as_str();
    for (service, retry) in [
        ("caller-h3-grpc-streaming", None),
        ("caller-h3-grpc-buffered", Some(json!({ "max_retries": 1 }))),
    ] {
        let (peer, _observed) = start_mesh_mtls_grpc_server(
            Arc::clone(&files.identities.server_slot),
            Bytes::from_static(EMPTY_MESSAGE),
            GrpcPeerBehavior::RespondAfterUpload,
        )
        .await;
        let caller = Caller::start(
            service,
            &files,
            vec![target(APP_PORT, sidecar_tags(peer, peer_id))],
            retry,
        )
        .await;

        let fields = caller.grpc_http3().await;
        assert_eq!(fields.get("grpc-status").expect("grpc-status"), "0");
        assert_all_name(&caller.series_for(1).await, peer_id);
    }
}

#[test]
fn websocket_over_http3_names_the_pinned_destination() {
    crate::common::run_in_process_gateway_current_thread_test(
        websocket_over_http3_names_the_pinned_destination_inner,
    );
}

async fn websocket_over_http3_names_the_pinned_destination_inner() {
    let files = mesh_identities_on_disk();
    let peer_id = files.identities.peer_id.as_str();

    let app = start_websocket_app().await;
    let (relay, _connect) = start_hbone_grpc_relay(Arc::clone(&files.identities.server_slot)).await;
    let accepted = Caller::start(
        "caller-h3-ws-hbone",
        &files,
        vec![target(app.port(), hbone_tags(relay, peer_id))],
        None,
    )
    .await;
    assert_eq!(accepted.websocket_http3().await, StatusCode::OK);
    assert_all_name(&accepted.series_for(1).await, peer_id);

    let peer = start_sidecar_websocket_peer(
        Arc::clone(&files.identities.server_slot),
        StatusCode::FORBIDDEN,
    )
    .await;
    let refused = Caller::start(
        "caller-h3-ws-sidecar",
        &files,
        vec![target(APP_PORT, sidecar_tags(peer, peer_id))],
        None,
    )
    .await;
    assert_ne!(refused.websocket_http3().await, StatusCode::OK);
    assert_all_name(&refused.series_for(1).await, peer_id);
}

/// One target answers 403 as a verified peer, the other presents an identity
/// its pin refuses. The sample names the attempt that was served: the peer when
/// its 403 is the answer, nobody when the retry's dial failed after it.
#[test]
fn a_retry_never_names_the_earlier_attempts_peer() {
    crate::common::run_in_process_gateway_current_thread_test(
        a_retry_never_names_the_earlier_attempts_peer_inner,
    );
}

async fn a_retry_never_names_the_earlier_attempts_peer_inner() {
    let files = mesh_identities_on_disk();
    let (answering, _answered) =
        start_mesh_mtls_denying_server(Arc::clone(&files.identities.server_slot)).await;
    let (mismatched, _refused) =
        start_mesh_mtls_denying_server(Arc::clone(&files.identities.server_slot)).await;
    let caller = Caller::start(
        "caller-h3-retry",
        &files,
        vec![
            target(APP_PORT, cross_cluster_sidecar_tags(answering)),
            target(APP_PORT + 1, sidecar_tags(mismatched, OTHER_PRINCIPAL)),
        ],
        Some(json!({
            "max_retries": 1,
            "retryable_status_codes": [403],
            "backoff": { "fixed": { "delay_ms": 1 } }
        })),
    )
    .await;

    // With one retry, the answer is the 403 when the mismatched target went
    // first and the gateway's own error when the answering one did.
    let mut denied = 0u64;
    let mut failed = 0u64;
    while (denied == 0 || failed == 0) && denied + failed < 64 {
        let shard = (denied + failed).to_string();
        if caller.get_http3(&shard).await == StatusCode::FORBIDDEN {
            denied += 1;
        } else {
            failed += 1;
        }
    }
    assert!(denied > 0 && failed > 0, "denied={denied} failed={failed}");

    let (served, unserved): (Vec<String>, Vec<String>) = caller
        .series_for(denied + failed)
        .await
        .into_iter()
        .partition(|line| line.contains("response_code=\"403\""));
    assert_all_name(&served, files.identities.peer_id.as_str());
    assert_all_name(&unserved, "unknown");
}

/// A peer whose certificate the pin refuses was never verified, so no frontend
/// names it, nor the identity the target declares.
#[test]
fn a_refused_peer_is_named_by_no_frontend() {
    crate::common::run_in_process_gateway_current_thread_test(
        a_refused_peer_is_named_by_no_frontend_inner,
    );
}

async fn a_refused_peer_is_named_by_no_frontend_inner() {
    let files = mesh_identities_on_disk();
    let (peer, _connections) =
        start_mesh_mtls_denying_server(Arc::clone(&files.identities.server_slot)).await;
    for (service, tags) in [
        (
            "caller-refused-sidecar",
            sidecar_tags(peer, OTHER_PRINCIPAL),
        ),
        ("caller-refused-hbone", hbone_tags(peer, OTHER_PRINCIPAL)),
    ] {
        let caller = Caller::start(service, &files, vec![target(APP_PORT, tags)], None).await;

        assert_ne!(
            caller.grpc().await.get("grpc-status").expect("grpc-status"),
            "0"
        );
        assert_ne!(
            caller
                .grpc_http3()
                .await
                .get("grpc-status")
                .expect("grpc-status"),
            "0"
        );
        assert!(!caller.websocket().await);
        assert_ne!(caller.websocket_http3().await, StatusCode::OK);
        assert!(caller.get_http3("0").await.is_server_error());

        assert_all_name(&caller.series_for(5).await, "unknown");
    }
}

/// The peer accepts the TCP connection and never answers the handshake, so the
/// route's deadline ends the attempt while it is still dialling. Nothing proved
/// the identity the target declares.
#[test]
fn a_route_deadline_during_the_dial_names_nobody() {
    crate::common::run_in_process_gateway_current_thread_test(
        a_route_deadline_during_the_dial_names_nobody_inner,
    );
}

async fn a_route_deadline_during_the_dial_names_nobody_inner() {
    let files = mesh_identities_on_disk();
    let peer_id = files.identities.peer_id.as_str();
    let silent = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind silent peer");
    let peer = silent.local_addr().expect("listener addr");
    for (service, tags) in [
        ("caller-deadline-sidecar", sidecar_tags(peer, peer_id)),
        ("caller-deadline-hbone", hbone_tags(peer, peer_id)),
    ] {
        let caller = Caller::start_with_route_timeout(
            service,
            &files,
            vec![target(APP_PORT, tags)],
            None,
            Some(1000),
        )
        .await;

        assert_eq!(caller.get_http3("0").await, StatusCode::GATEWAY_TIMEOUT);
        let _dial = tokio::time::timeout(DEADLINE, silent.accept())
            .await
            .expect("the gateway dialled the peer")
            .expect("accept");
        assert_eq!(caller.get().await, StatusCode::GATEWAY_TIMEOUT);
        assert_none_named(&caller.series_for(2).await);
    }
}

/// The first attempt reaches a verified peer that refuses the stream, or none at
/// all, and the call's deadline ends it in the backoff before the second. The
/// answer is the gateway's own, so the sample names nobody.
#[test]
fn a_grpc_deadline_in_retry_backoff_names_nobody() {
    crate::common::run_in_process_gateway_current_thread_test(
        a_grpc_deadline_in_retry_backoff_names_nobody_inner,
    );
}

async fn a_grpc_deadline_in_retry_backoff_names_nobody_inner() {
    let files = mesh_identities_on_disk();
    let peer_id = files.identities.peer_id.as_str();
    let retry = json!({
        "max_retries": 1,
        "backoff": { "fixed": { "delay_ms": 60_000 } }
    });

    let (peer, _streams) = start_scripted_sidecar_peer(
        Arc::clone(&files.identities.server_slot),
        StreamFate::Refuse,
    )
    .await;
    let http3 = Caller::start(
        "caller-backoff-h3-grpc",
        &files,
        vec![target(APP_PORT, sidecar_tags(peer, peer_id))],
        Some(retry.clone()),
    )
    .await;
    let fields = http3
        .grpc_http3_with_headers(&[("grpc-timeout", "2S")])
        .await;
    assert_eq!(fields.get("grpc-status").expect("grpc-status"), "4");
    assert_none_named(&http3.series_for(1).await);

    let app = start_refusing_app().await;
    let (relay, _connect) = start_hbone_grpc_relay(Arc::clone(&files.identities.server_slot)).await;
    let hbone = Caller::start(
        "caller-backoff-grpc-hbone",
        &files,
        vec![target(app.port(), hbone_tags(relay, peer_id))],
        Some(retry.clone()),
    )
    .await;
    let fields = hbone.grpc_within(Some("2S")).await;
    assert_eq!(fields.get("grpc-status").expect("grpc-status"), "4");
    assert_none_named(&hbone.series_for(1).await);

    // It speaks no TLS, so the dial of the first attempt fails.
    let nobody = start_refusing_app().await;
    for (service, peer) in [
        ("caller-backoff-grpc-sidecar", nobody),
        ("caller-backoff-grpc-sidecar-refused", peer),
    ] {
        let sidecar = Caller::start(
            service,
            &files,
            vec![target(APP_PORT, sidecar_tags(peer, peer_id))],
            Some(retry.clone()),
        )
        .await;
        let fields = sidecar.grpc_within(Some("2S")).await;
        assert_eq!(fields.get("grpc-status").expect("grpc-status"), "4");
        assert_none_named(&sidecar.series_for(1).await);
    }
}

/// A peer that refuses a stream did not process the request (RFC 9113 §8.7), so
/// the gateway sends it again, a gRPC POST too, within the retry budget and only
/// when `retry_on_connect_failure` allows it. A peer that breaks a stream off for
/// another reason may have processed the request.
#[test]
fn a_sidecar_request_is_sent_again_only_when_the_peer_refused_it() {
    crate::common::run_in_process_gateway_current_thread_test(
        a_sidecar_request_is_sent_again_only_when_the_peer_refused_it_inner,
    );
}

async fn a_sidecar_request_is_sent_again_only_when_the_peer_refused_it_inner() {
    let files = mesh_identities_on_disk();
    let peer_id = files.identities.peer_id.as_str();
    for (service, fate, retry_on_connect_failure, expected_streams, answered) in [
        (
            "caller-refused-first",
            StreamFate::RefuseFirst,
            true,
            2,
            true,
        ),
        (
            "caller-refused-no-retry",
            StreamFate::RefuseFirst,
            false,
            1,
            false,
        ),
        ("caller-refused-always", StreamFate::Refuse, true, 2, false),
        ("caller-reset-once", StreamFate::Break, true, 1, false),
    ] {
        for plain in [false, true] {
            let (peer, mut streams) =
                start_scripted_sidecar_peer(Arc::clone(&files.identities.server_slot), fate).await;
            let caller = Caller::start(
                service,
                &files,
                vec![target(APP_PORT, sidecar_tags(peer, peer_id))],
                Some(json!({
                    "max_retries": 1,
                    "retryable_methods": ["GET"],
                    "retryable_status_codes": [],
                    "retry_on_connect_failure": retry_on_connect_failure,
                    "backoff": { "fixed": { "delay_ms": 1 } }
                })),
            )
            .await;

            if plain {
                let status = caller.get().await;
                assert_eq!(status == StatusCode::OK, answered, "{service}: {status}");
            } else {
                let fields = caller.grpc().await;
                let status = fields.get("grpc-status").expect("grpc-status");
                assert_eq!(status, if answered { "0" } else { "14" }, "{service}");
            }
            let mut seen = 0;
            while streams.try_recv().is_ok() {
                seen += 1;
            }
            assert_eq!(seen, expected_streams, "{service}, plain={plain}");
        }
    }
}

/// The peer had the request and then broke the stream off. The call failed, but
/// at a destination the connection had verified, so every frontend names it.
#[test]
fn a_peer_that_breaks_the_call_off_is_named_by_every_frontend() {
    crate::common::run_in_process_gateway_current_thread_test(
        a_peer_that_breaks_the_call_off_is_named_by_every_frontend_inner,
    );
}

async fn a_peer_that_breaks_the_call_off_is_named_by_every_frontend_inner() {
    let files = mesh_identities_on_disk();
    let peer_id = files.identities.peer_id.as_str();
    let (peer, _streams) =
        start_scripted_sidecar_peer(Arc::clone(&files.identities.server_slot), StreamFate::Break)
            .await;
    let caller = Caller::start(
        "caller-broken-off",
        &files,
        vec![target(APP_PORT, sidecar_tags(peer, peer_id))],
        None,
    )
    .await;

    assert!(caller.get().await.is_server_error());
    assert!(caller.get_http3("0").await.is_server_error());
    for fields in [caller.grpc().await, caller.grpc_http3().await] {
        assert_ne!(fields.get("grpc-status").expect("grpc-status"), "0");
    }
    assert!(!caller.websocket().await);
    assert_ne!(caller.websocket_http3().await, StatusCode::OK);
    assert_all_name(&caller.series_for(6).await, peer_id);

    // The HTTP/3 frontend collects this answer before it sends its own.
    let (peer, _streams) = start_scripted_sidecar_peer(
        Arc::clone(&files.identities.server_slot),
        StreamFate::BreakMidBody,
    )
    .await;
    let caller = Caller::start(
        "caller-broken-off-mid-body",
        &files,
        vec![target(APP_PORT, sidecar_tags(peer, peer_id))],
        None,
    )
    .await;
    assert!(caller.get_http3("0").await.is_server_error());
    assert_all_name(&caller.series_for(1).await, peer_id);
}

/// A client that gives up on a call the peer already has: its one sample names
/// the peer, whether the handler sees the client leave (HTTP/3) or is dropped
/// with the client's stream or connection (HTTP/2, HTTP/1.1).
#[test]
fn an_abandoned_call_names_the_peer_that_has_it() {
    crate::common::run_in_process_gateway_current_thread_test(
        an_abandoned_call_names_the_peer_that_has_it_inner,
    );
}

async fn an_abandoned_call_names_the_peer_that_has_it_inner() {
    let files = mesh_identities_on_disk();
    let peer_id = files.identities.peer_id.as_str();
    let (peer, mut streams) =
        start_scripted_sidecar_peer(Arc::clone(&files.identities.server_slot), StreamFate::Hold)
            .await;
    let caller = Caller::start(
        "caller-abandoned",
        &files,
        vec![target(APP_PORT, sidecar_tags(peer, peer_id))],
        None,
    )
    .await;
    let mut peer_has_it = async || streams.recv().await.expect("the peer is up");

    caller.cancel_grpc_after(peer_has_it()).await;
    assert_all_name(&caller.series_for(1).await, peer_id);

    caller.leave_websocket_after(peer_has_it()).await;
    assert_all_name(&caller.series_for(2).await, peer_id);

    let client = Http3Client::insecure().expect("HTTP/3 client");
    let mut call = client
        .open_grpc_stream(&caller.http3_url())
        .await
        .expect("open gRPC stream");
    call.send_message(b"").await.expect("send the message");
    call.finish().await.expect("end the upload");
    tokio::time::timeout(DEADLINE, peer_has_it())
        .await
        .expect("the peer gets the HTTP/3 call");
    call.cancel_response_download();
    assert_all_name(&caller.series_for(3).await, peer_id);
}

/// A client that gives up before a peer has its call, while the gateway still
/// dials or while it waits to try again, leaves a sample that names nobody.
#[test]
fn an_abandoned_call_that_no_peer_has_names_nobody() {
    crate::common::run_in_process_gateway_current_thread_test(
        an_abandoned_call_that_no_peer_has_names_nobody_inner,
    );
}

async fn an_abandoned_call_that_no_peer_has_names_nobody_inner() {
    let files = mesh_identities_on_disk();
    let peer_id = files.identities.peer_id.as_str();

    let silent = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind silent peer");
    let peer = silent.local_addr().expect("listener addr");
    let dialling = Caller::start(
        "caller-abandoned-dial",
        &files,
        vec![target(APP_PORT, sidecar_tags(peer, peer_id))],
        None,
    )
    .await;
    let mut dials = Vec::new();
    dialling
        .cancel_grpc_after(async {
            dials.push(silent.accept().await.expect("the gateway dials the peer"));
        })
        .await;
    assert_none_named(&dialling.series_for(1).await);

    // It hangs up on every dial, so the call has to wait before the next one.
    let closing = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind closing peer");
    let peer = closing.local_addr().expect("listener addr");
    let waiting = Caller::start(
        "caller-abandoned-backoff",
        &files,
        vec![target(APP_PORT, sidecar_tags(peer, peer_id))],
        Some(json!({
            "max_retries": 1,
            "backoff": { "fixed": { "delay_ms": 60_000 } }
        })),
    )
    .await;
    waiting
        .cancel_grpc_after(async {
            drop(closing.accept().await.expect("the gateway dials the peer"));
            // Ample time for the failed dial to put the call into its backoff.
            tokio::time::sleep(Duration::from_secs(1)).await;
        })
        .await;
    assert_none_named(&waiting.series_for(1).await);
}
