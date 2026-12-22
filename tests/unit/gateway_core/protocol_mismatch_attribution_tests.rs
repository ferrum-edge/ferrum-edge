//! Whose failure it is when a request selects an HTTP version the backend does
//! not serve.
//!
//! A gRPC `Content-Type` makes the gateway open HTTP/2; every other request,
//! WebSocket upgrades included, is sent as HTTP/1.1 unless the backend
//! negotiated something newer. A backend that serves only the other version
//! answers, but not in a way the gateway can use. That answer describes the
//! request, so it must not move the backend's circuit breaker, passive health,
//! or adaptive concurrency. A backend that is really down must keep counting:
//! refused, timed-out and silently dropped connections stay backend failures.
//!
//! The peers below are real sockets driven through the real gRPC pool, hyper,
//! reqwest and tungstenite clients, so the recognised error texts are pinned
//! against the versions this build links.

use std::sync::Arc;
use std::time::Duration;

use ferrum_edge::_test_support::{
    apply_circuit_breaker_outcome_for_test, attribute_http1_dispatch_failure_for_test,
    error_class_is_health_neutral_for_test, http1_dispatch_error_response_for_test,
    settle_circuit_breaker_attempt_failure_for_test,
};
use ferrum_edge::circuit_breaker::{CircuitBreaker, ProbeTicket};
use ferrum_edge::config::types::{
    BackendScheme, BackendTlsConfig, CircuitBreakerConfig, DispatchKind, Proxy,
};
use ferrum_edge::proxy::backend_capabilities::{
    BackendCapabilityRecord, BackendCapabilityRegistry, ProtocolSupport, capability_key,
};
use ferrum_edge::proxy::grpc_proxy::{
    GrpcBackendUnavailableKind, GrpcConnectionPool, GrpcProxyError,
};
use ferrum_edge::retry::{
    ErrorClass, classify_boxed_setup_error, classify_grpc_proxy_error, classify_reqwest_error,
    error_is_non_http1_answer, request_reached_wire,
};
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const BOUND: Duration = Duration::from_secs(10);

/// The HTTP/2 client connection preface (RFC 9113 §3.4).
const PREFACE_LEN: usize = 24;

/// An empty `SETTINGS` frame: what an HTTP/2 server opens a connection with.
const SETTINGS_FRAME: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];

/// `GOAWAY(last_stream_id = 0, HTTP_1_1_REQUIRED)`.
const HTTP_1_1_REQUIRED_GOAWAY: &[u8] = &[
    0, 0, 8, 7, 0, 0, 0, 0, 0, // frame header
    0, 0, 0, 0, // last stream id
    0, 0, 0, 0x0d, // HTTP_1_1_REQUIRED
];

// ── Peers ────────────────────────────────────────────────────────────────

/// What a peer does once it has read the gateway's HTTP/2 preface.
#[derive(Clone, Copy)]
enum OnPreface {
    /// Write these bytes, then close.
    Answer(&'static [u8]),
    /// Close without a byte.
    Close,
    /// Behave like an HTTP/2 server that has nothing to do yet.
    ServeHttp2,
}

/// Write `bytes`, half-close, and drain until the gateway closes, so unread
/// bytes cannot turn the close into a reset that overtakes the answer.
async fn answer_and_close(mut stream: TcpStream, bytes: &[u8]) {
    if stream.write_all(bytes).await.is_err() {
        return;
    }
    let _ = stream.shutdown().await;
    let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
}

async fn spawn_preface_peer(on_preface: OnPreface) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind peer");
    let port = listener.local_addr().expect("peer address").port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut preface = [0_u8; PREFACE_LEN];
                if stream.read_exact(&mut preface).await.is_err() {
                    return;
                }
                match on_preface {
                    OnPreface::Answer(bytes) => answer_and_close(stream, bytes).await,
                    OnPreface::Close => {}
                    OnPreface::ServeHttp2 => {
                        if stream.write_all(SETTINGS_FRAME).await.is_ok() {
                            let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
                        }
                    }
                }
            });
        }
    });
    port
}

/// A peer that reads one HTTP/1.1 request head and answers it with `answer`.
async fn spawn_http1_request_peer(answer: &'static [u8]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind peer");
    let port = listener.local_addr().expect("peer address").port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    match stream.read_u8().await {
                        Ok(byte) => head.push(byte),
                        Err(_) => return,
                    }
                }
                answer_and_close(stream, answer).await;
            });
        }
    });
    port
}

/// A TLS server with a self-signed certificate and this ALPN list, which
/// completes handshakes and then waits for the gateway to close.
async fn spawn_tls_peer(alpn: &[&[u8]]) -> u16 {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("leaf key");
    let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("leaf params");
    let cert = params.self_signed(&key).expect("self-signed leaf");
    let certs = CertificateDer::pem_slice_iter(cert.pem().as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("parse leaf certificate");
    let private_key =
        PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).expect("parse leaf key");
    let mut config =
        rustls::ServerConfig::builder_with_provider(Arc::new(crate::ring_provider::provider()))
            .with_safe_default_protocol_versions()
            .expect("TLS protocol versions")
            .with_no_client_auth()
            .with_single_cert(certs, private_key)
            .expect("TLS server config");
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind peer");
    let port = listener.local_addr().expect("peer address").port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let _ = tokio::io::copy(&mut tls, &mut tokio::io::sink()).await;
                }
            });
        }
    });
    port
}

// ── Gateway side ─────────────────────────────────────────────────────────

fn proxy_to(scheme: BackendScheme, port: u16) -> Proxy {
    let mut proxy: Proxy = serde_json::from_value(json!({
        "id": "protocol-mismatch",
        "namespace": "default",
        "listen_path": "/",
        "backend_scheme": scheme,
        "backend_host": "127.0.0.1",
        "backend_port": port,
        "backend_connect_timeout_ms": 5000,
    }))
    .expect("proxy");
    proxy.dispatch_kind = DispatchKind::from(scheme);
    proxy
}

/// A registry that already holds a (never probed) record for `proxy`'s target.
fn registry_for(proxy: &Proxy) -> Arc<BackendCapabilityRegistry> {
    let registry = BackendCapabilityRegistry::new();
    registry.upsert(capability_key(proxy), BackendCapabilityRecord::default());
    Arc::new(registry)
}

/// Dial `proxy` through a fresh gRPC pool and return why no sender came back.
async fn grpc_dial_failure(
    proxy: &Proxy,
    registry: Option<&Arc<BackendCapabilityRegistry>>,
) -> (GrpcBackendUnavailableKind, ErrorClass) {
    let pool = GrpcConnectionPool::default();
    if let Some(registry) = registry {
        pool.attach_backend_capabilities(Arc::clone(registry));
    }
    let error = match tokio::time::timeout(BOUND, pool.get_sender(proxy))
        .await
        .expect("the dial must end")
    {
        Ok(_) => panic!("the peer does not serve HTTP/2, so no sender can exist"),
        Err(error) => error,
    };
    let class = classify_grpc_proxy_error(&error);
    match error {
        GrpcProxyError::BackendUnavailable { kind, .. } => (kind, class),
        other => panic!("expected a typed unavailable error, got {other:?}"),
    }
}

fn hair_trigger_breaker() -> CircuitBreaker {
    CircuitBreaker::new(CircuitBreakerConfig {
        failure_threshold: 1,
        timeout_seconds: 300,
        failure_status_codes: vec![502, 503, 504],
        trip_on_connection_errors: true,
        ..CircuitBreakerConfig::default()
    })
}

/// Whether a failed attempt of `class` is charged to the backend. The attempt
/// settlement (superseded by a retry, or no response head) and the served-path
/// settlement must agree.
fn charged_to_backend(class: ErrorClass, connection_error: bool) -> bool {
    let attempt = hair_trigger_breaker();
    settle_circuit_breaker_attempt_failure_for_test(
        &attempt,
        502,
        connection_error,
        Some(class),
        ProbeTicket::NonProbe,
    );
    let served = hair_trigger_breaker();
    apply_circuit_breaker_outcome_for_test(
        &served,
        502,
        connection_error,
        Some(class),
        ProbeTicket::NonProbe,
    );
    let charged = attempt.state_name() == "open";
    assert_eq!(
        charged,
        served.state_name() == "open",
        "{class:?}: an attempt is judged the same whether or not it was retried"
    );
    assert_eq!(
        charged,
        !error_class_is_health_neutral_for_test(class),
        "{class:?}: passive health and the circuit breaker must agree"
    );
    charged
}

// ── gRPC to a backend that serves HTTP/1.x ───────────────────────────────

#[tokio::test]
async fn a_text_answer_to_the_http2_preface_is_a_protocol_mismatch() {
    for answer in [
        &b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"[..],
        &b"HTTP/1.0 505 HTTP Version Not Supported\r\n\r\n"[..],
        // Some servers fall back to an error page with no status line.
        &b"<!DOCTYPE HTML>\n<html><title>Error response</title></html>\n"[..],
    ] {
        let port = spawn_preface_peer(OnPreface::Answer(answer)).await;
        let proxy = proxy_to(BackendScheme::Http, port);
        let (kind, class) = grpc_dial_failure(&proxy, None).await;
        let shown = String::from_utf8_lossy(answer);
        assert_eq!(
            kind,
            GrpcBackendUnavailableKind::ProtocolMismatch,
            "{shown}"
        );
        assert_eq!(class, ErrorClass::BackendProtocolMismatch, "{shown}");
        assert!(
            !request_reached_wire(class),
            "no stream was opened, so a connect-failure retry may pick another target"
        );
        assert!(!charged_to_backend(class, true), "{shown}");
    }
}

/// A target that has served HTTP/2 and now answers in text (an error page from
/// whatever replaced it, say) stopped serving requests that used to work.
#[tokio::test]
async fn a_text_answer_from_a_target_that_has_served_http2_still_counts() {
    let answer = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n";
    let port = spawn_preface_peer(OnPreface::Answer(answer)).await;
    let proxy = proxy_to(BackendScheme::Http, port);
    let registry = registry_for(&proxy);
    let (kind, _) = grpc_dial_failure(&proxy, Some(&registry)).await;
    assert_eq!(kind, GrpcBackendUnavailableKind::ProtocolMismatch);

    registry.note_http2_handshake(&proxy, None);
    let (kind, class) = grpc_dial_failure(&proxy, Some(&registry)).await;
    assert_eq!(kind, GrpcBackendUnavailableKind::H2cHandshake);
    assert!(charged_to_backend(class, true));
}

#[tokio::test]
async fn an_http_1_1_required_refusal_is_a_protocol_mismatch() {
    let port = spawn_preface_peer(OnPreface::Answer(HTTP_1_1_REQUIRED_GOAWAY)).await;
    let proxy = proxy_to(BackendScheme::Http, port);
    let (kind, class) = grpc_dial_failure(&proxy, None).await;
    assert_eq!(kind, GrpcBackendUnavailableKind::ProtocolMismatch);
    assert!(!charged_to_backend(class, true));
}

#[tokio::test]
async fn a_dropped_preface_counts_unless_the_target_is_known_to_serve_only_http1() {
    let port = spawn_preface_peer(OnPreface::Close).await;
    let proxy = proxy_to(BackendScheme::Http, port);

    // No registry, and a registry that has never seen the target answer: a
    // listener that drops connections is indistinguishable from a broken one.
    let registry = registry_for(&proxy);
    for known in [None, Some(&registry)] {
        let (kind, class) = grpc_dial_failure(&proxy, known).await;
        assert_eq!(kind, GrpcBackendUnavailableKind::H2cHandshake);
        assert_eq!(class, ErrorClass::ConnectionRefused);
        assert!(charged_to_backend(class, true));
    }

    // It has answered HTTP/1.1 and never completed an HTTP/2 handshake.
    registry.note_http1_answer(&proxy, None);
    let (kind, class) = grpc_dial_failure(&proxy, Some(&registry)).await;
    assert_eq!(kind, GrpcBackendUnavailableKind::ProtocolMismatch);
    assert!(!charged_to_backend(class, true));

    // A target that has served both versions gets no benefit of the doubt.
    registry.note_http2_handshake(&proxy, None);
    let (kind, class) = grpc_dial_failure(&proxy, Some(&registry)).await;
    assert_eq!(kind, GrpcBackendUnavailableKind::H2cHandshake);
    assert!(charged_to_backend(class, true));
}

#[tokio::test]
async fn binary_garbage_and_refused_connections_still_count() {
    // Bytes that are neither text nor an HTTP/2 frame sequence.
    let port = spawn_preface_peer(OnPreface::Answer(&[0x15, 3, 3, 0, 2, 2, 70, 0, 0, 0])).await;
    let proxy = proxy_to(BackendScheme::Http, port);
    let registry = registry_for(&proxy);
    let (kind, class) = grpc_dial_failure(&proxy, Some(&registry)).await;
    assert_eq!(kind, GrpcBackendUnavailableKind::H2cHandshake);
    assert!(charged_to_backend(class, true));

    // Nothing listens there, whatever the target served before.
    let refused = proxy_to(BackendScheme::Http, 1);
    let registry = registry_for(&refused);
    registry.note_http1_answer(&refused, None);
    let (kind, class) = grpc_dial_failure(&refused, Some(&registry)).await;
    assert_eq!(kind, GrpcBackendUnavailableKind::Connect);
    assert!(charged_to_backend(class, true));
}

#[tokio::test]
async fn a_tls_peer_that_does_not_serve_h2_is_a_protocol_mismatch() {
    let _ = crate::ring_provider::provider().install_default();
    // `http/1.1` only: the server refuses the `h2` offer with a TLS alert. No
    // ALPN at all: the handshake completes with nothing negotiated.
    let refuses_h2: &[&[u8]] = &[b"http/1.1"];
    let no_alpn: &[&[u8]] = &[];
    for alpn in [refuses_h2, no_alpn] {
        let port = spawn_tls_peer(alpn).await;
        let mut proxy = proxy_to(BackendScheme::Https, port);
        proxy.resolved_tls = BackendTlsConfig {
            verify_server_cert: false,
            ..BackendTlsConfig::default_verify()
        };
        let (kind, class) = grpc_dial_failure(&proxy, None).await;
        assert_eq!(
            kind,
            GrpcBackendUnavailableKind::ProtocolMismatch,
            "{} ALPN protocols",
            alpn.len()
        );
        assert!(!charged_to_backend(class, true));

        // Unless it has served HTTP/2 before.
        let registry = registry_for(&proxy);
        registry.note_http2_handshake(&proxy, None);
        let (kind, class) = grpc_dial_failure(&proxy, Some(&registry)).await;
        assert_eq!(kind, GrpcBackendUnavailableKind::TlsHandshake);
        assert!(charged_to_backend(class, true));
    }

    // A certificate the gateway does not trust is a TLS failure, not an answer
    // in another protocol.
    let port = spawn_tls_peer(no_alpn).await;
    let mut proxy = proxy_to(BackendScheme::Https, port);
    proxy.resolved_tls = BackendTlsConfig::default_verify();
    let (kind, class) = grpc_dial_failure(&proxy, None).await;
    assert_eq!(kind, GrpcBackendUnavailableKind::TlsHandshake);
    assert_eq!(class, ErrorClass::TlsError);
    assert!(charged_to_backend(class, true));
}

// ── Evidence in the capability registry ──────────────────────────────────

#[tokio::test]
async fn a_completed_grpc_dial_records_http2_for_the_target() {
    let port = spawn_preface_peer(OnPreface::ServeHttp2).await;
    let proxy = proxy_to(BackendScheme::Http, port);
    let registry = registry_for(&proxy);
    let pool = GrpcConnectionPool::default();
    pool.attach_backend_capabilities(Arc::clone(&registry));

    tokio::time::timeout(BOUND, pool.get_sender(&proxy))
        .await
        .expect("the dial must end")
        .expect("the peer completed the HTTP/2 handshake");
    let record = registry.get(&proxy, None).expect("record");
    assert!(record.observed.only_http2());
    assert_eq!(
        record.grpc_transport.h2c,
        ProtocolSupport::Unknown,
        "live traffic must not rewrite the probe's verdict"
    );
}

#[test]
fn observed_versions_do_not_disturb_the_record_a_probe_is_replacing() {
    let proxy = proxy_to(BackendScheme::Https, 443);
    let key = capability_key(&proxy);
    let registry = BackendCapabilityRegistry::new();

    // Unknown target: nothing to note, and nothing is created.
    registry.note_http1_answer(&proxy, None);
    registry.note_http2_handshake(&proxy, None);
    assert!(registry.is_empty());

    // An HTTPS target is published in two stages, and the second must replace
    // exactly the record the first one published.
    let mut commit = registry.begin_probe_commit(&key);
    let first = BackendCapabilityRecord::default();
    let mut second = first.clone();
    second.plain_http.h3 = ProtocolSupport::Supported;
    assert!(commit.commit(first).is_committed());
    registry.note_http1_answer(&proxy, None);
    let outcome = commit.commit(second);
    assert!(
        outcome.is_committed(),
        "an observation between the stages must not lose the HTTP/3 verdict: {}",
        outcome.reason()
    );

    let record = registry.get(&proxy, None).expect("record");
    assert_eq!(record.plain_http.h3, ProtocolSupport::Supported);
    assert!(
        record.observed.only_http1(),
        "every version of the record shares one set of observations"
    );
    registry.mark_h3_unsupported(&proxy, None);
    let record = registry.get(&proxy, None).expect("record");
    assert!(record.observed.only_http1());

    registry.note_http2_handshake(&proxy, None);
    assert!(!record.observed.only_http1());
    assert!(!record.observed.only_http2());
}

// ── HTTP/1.1 to a backend that serves only HTTP/2 ────────────────────────

async fn reqwest_failure(port: u16) -> reqwest::Error {
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    tokio::time::timeout(
        BOUND,
        client.get(format!("http://127.0.0.1:{port}/")).send(),
    )
    .await
    .expect("the exchange must end")
    .expect_err("the peer never answers in HTTP/1.x")
}

#[tokio::test]
async fn an_http2_answer_to_an_http1_request_is_recognised_by_every_client() {
    let port = spawn_http1_request_peer(SETTINGS_FRAME).await;

    let error = reqwest_failure(port).await;
    assert!(error_is_non_http1_answer(&error), "reqwest: {error:?}");

    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let (mut sender, connection) = hyper::client::conn::http1::handshake::<
        _,
        http_body_util::Empty<bytes::Bytes>,
    >(TokioIo::new(tcp))
    .await
    .expect("HTTP/1.1 client");
    let driver = tokio::spawn(connection);
    let request = hyper::Request::builder()
        .uri("/")
        .header("host", "backend.test")
        .body(http_body_util::Empty::new())
        .expect("request");
    let error = tokio::time::timeout(BOUND, sender.send_request(request))
        .await
        .expect("the exchange must end")
        .expect_err("the peer never answers in HTTP/1.x");
    assert!(error_is_non_http1_answer(&error), "hyper: {error:?}");
    driver.abort();

    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let error = tokio::time::timeout(
        BOUND,
        tokio_tungstenite::client_async(format!("ws://127.0.0.1:{port}/"), tcp),
    )
    .await
    .expect("the upgrade must end")
    .expect_err("the peer never answers in HTTP/1.x");
    assert!(error_is_non_http1_answer(&error), "tungstenite: {error:?}");
}

/// An HTTP/2 server sends its `SETTINGS` as soon as it accepts, so the bytes
/// can also arrive before the request head is written.
#[tokio::test]
async fn an_http2_greeting_before_the_request_is_recognised() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind peer");
    let addr = listener.local_addr().expect("peer address");
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        answer_and_close(stream, SETTINGS_FRAME).await;
    });
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut first = [0_u8; 1];
    tokio::time::timeout(BOUND, tcp.peek(&mut first))
        .await
        .expect("the greeting must arrive")
        .expect("peek");
    let (_sender, connection) = hyper::client::conn::http1::handshake::<
        _,
        http_body_util::Empty<bytes::Bytes>,
    >(TokioIo::new(tcp))
    .await
    .expect("HTTP/1.1 client");
    let error = tokio::time::timeout(BOUND, connection)
        .await
        .expect("the connection must end")
        .expect_err("bytes before any request are not HTTP/1.x");
    assert!(error_is_non_http1_answer(&error), "{error:?}");
}

#[tokio::test]
async fn an_http1_dispatch_failure_is_attributed_only_to_a_known_http2_only_target() {
    let port = spawn_http1_request_peer(SETTINGS_FRAME).await;
    let proxy = proxy_to(BackendScheme::Http, port);
    let error = reqwest_failure(port).await;
    let transport_class = classify_reqwest_error(&error);
    assert!(
        request_reached_wire(transport_class),
        "the request head was written: {transport_class:?}"
    );
    let attribute = |registry: &BackendCapabilityRegistry| {
        attribute_http1_dispatch_failure_for_test(registry, &proxy, &error, transport_class)
    };

    // The same bytes from a target not known to be HTTP/2-only may be a broken
    // HTTP/1.1 backend.
    assert_eq!(
        attribute(&BackendCapabilityRegistry::new()),
        transport_class
    );
    let registry = registry_for(&proxy);
    assert_eq!(attribute(&registry), transport_class);
    assert!(charged_to_backend(transport_class, false));

    registry.note_http2_handshake(&proxy, None);
    let class = attribute(&registry);
    assert_eq!(class, ErrorClass::BackendProtocolMismatch);
    assert!(!charged_to_backend(class, false));

    // Only the class changes: the head may have been processed, so nothing may
    // replay the request as a failed connect.
    let response = http1_dispatch_error_response_for_test(transport_class, class);
    assert_eq!(response.status_code, 502);
    assert_eq!(response.error_class, Some(class));
    assert!(!response.connection_error);
    assert!(response.request_on_wire);

    registry.note_http1_answer(&proxy, None);
    assert_eq!(
        attribute(&registry),
        transport_class,
        "a target that has also served HTTP/1.1 is charged as before"
    );
}

#[tokio::test]
async fn a_failed_exchange_with_an_http2_only_target_still_counts() {
    // The connection is closed without an answer.
    let port = spawn_http1_request_peer(b"").await;
    let proxy = proxy_to(BackendScheme::Http, port);
    let registry = registry_for(&proxy);
    registry.note_http2_handshake(&proxy, None);
    let error = reqwest_failure(port).await;
    assert!(!error_is_non_http1_answer(&error), "{error:?}");
    let transport_class = classify_reqwest_error(&error);
    let class =
        attribute_http1_dispatch_failure_for_test(&registry, &proxy, &error, transport_class);
    assert_eq!(class, transport_class);
    assert!(charged_to_backend(class, false));

    // Nothing listens there.
    let refused = proxy_to(BackendScheme::Http, 1);
    let registry = registry_for(&refused);
    registry.note_http2_handshake(&refused, None);
    let error = reqwest_failure(1).await;
    let transport_class = classify_reqwest_error(&error);
    let class =
        attribute_http1_dispatch_failure_for_test(&registry, &refused, &error, transport_class);
    assert_eq!(class, ErrorClass::ConnectionRefused);
    assert!(charged_to_backend(class, true));
}

#[tokio::test]
async fn a_websocket_upgrade_to_an_http2_only_target_is_attributed_the_same_way() {
    let port = spawn_http1_request_peer(SETTINGS_FRAME).await;
    let proxy = proxy_to(BackendScheme::Http, port);
    let registry = registry_for(&proxy);
    registry.note_http2_handshake(&proxy, None);
    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let error = tokio::time::timeout(
        BOUND,
        tokio_tungstenite::client_async(format!("ws://127.0.0.1:{port}/"), tcp),
    )
    .await
    .expect("the upgrade must end")
    .expect_err("the peer never answers in HTTP/1.x");
    let error: Box<dyn std::error::Error + Send + Sync> = Box::new(error);
    let transport_class = classify_boxed_setup_error(error.as_ref());
    assert!(request_reached_wire(transport_class));
    let class = attribute_http1_dispatch_failure_for_test(
        &registry,
        &proxy,
        error.as_ref(),
        transport_class,
    );
    assert_eq!(class, ErrorClass::BackendProtocolMismatch);
    assert!(!charged_to_backend(class, false));
}
