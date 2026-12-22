//! Whose failure it is when a request selects an HTTP version the backend does
//! not serve.
//!
//! A gRPC `Content-Type` makes the gateway open HTTP/2; every other request,
//! WebSocket upgrades included, is sent as HTTP/1.1 unless the backend
//! negotiated something newer. Once the TCP connection is accepted, a failure
//! counts against the backend only if the backend has shown that it serves the
//! version the request needs. The exceptions are failures that a broken backend
//! causes too: a plain HTTP/1.1 request that is dropped without an answer counts
//! unless the backend is known to serve only HTTP/2, and an HTTP/2 setup that
//! times out counts unless the backend is known to serve only HTTP/1.1. Refused
//! connections and certificate failures always count.
//!
//! The peers below are real sockets driven through the real gRPC pool, hyper,
//! reqwest and tungstenite clients, so the recognised error texts are pinned
//! against the versions this build links.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ferrum_edge::_test_support::{
    apply_circuit_breaker_outcome_for_test, attribute_http1_dispatch_failure_for_test,
    attribute_websocket_dial_failure_for_test, error_class_is_health_neutral_for_test,
    http1_dispatch_error_response_for_test, settle_circuit_breaker_attempt_failure_for_test,
};
use ferrum_edge::circuit_breaker::{CircuitBreaker, ProbeTicket};
use ferrum_edge::config::EnvConfig;
use ferrum_edge::config::types::{
    BackendScheme, BackendTlsConfig, CircuitBreakerConfig, DispatchKind, GatewayConfig,
    LoadBalancerAlgorithm, Proxy, Upstream, UpstreamTarget, default_namespace,
};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::load_balancer::LoadBalancerCache;
use ferrum_edge::pool::ShareablePoolCreateError;
use ferrum_edge::proxy::ProxyState;
use ferrum_edge::proxy::backend_capabilities::{
    BackendCapabilityRecord, BackendCapabilityRegistry, ProtocolSupport, ServedHttpVersions,
    capability_key,
};
use ferrum_edge::proxy::grpc_proxy::{
    GrpcBackendUnavailableKind, GrpcConnectionPool, GrpcProxyError, GrpcTimeoutKind, grpc_status,
};
use ferrum_edge::retry::{
    ErrorClass, classify_boxed_setup_error, classify_grpc_proxy_error, classify_hyper_client_error,
    classify_reqwest_error, error_is_non_http1_answer, error_is_unanswered_close,
    request_reached_wire,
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

/// A `SETTINGS` frame with a window size no peer may announce (RFC 9113 §6.5.2):
/// the peer speaks HTTP/2, and the handshake fails after its preface.
const INVALID_SETTINGS_FRAME: &[u8] = &[
    0, 0, 6, 4, 0, 0, 0, 0, 0, // frame header
    0, 4, 0xff, 0xff, 0xff, 0xff, // SETTINGS_INITIAL_WINDOW_SIZE
];

/// Bytes that are neither text nor an HTTP/2 frame sequence.
const NEITHER_TEXT_NOR_HTTP2: &[u8] = &[0x15, 3, 3, 0, 2, 2, 70, 0, 0, 0];

const HTTP1_400: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

// ── Peers ────────────────────────────────────────────────────────────────

/// What a peer does once it has read the gateway's HTTP/2 preface.
#[derive(Clone, Copy, Debug)]
enum OnPreface {
    /// Write these bytes, then close.
    Answer(&'static [u8]),
    /// Close without a byte.
    Close,
    /// Keep the connection open and never answer.
    StaySilent,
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
                    OnPreface::StaySilent => {
                        let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
                    }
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

fn unverified_https_proxy(port: u16) -> Proxy {
    let mut proxy = proxy_to(BackendScheme::Https, port);
    proxy.resolved_tls = BackendTlsConfig {
        verify_server_cert: false,
        ..BackendTlsConfig::default_verify()
    };
    proxy
}

const fn served(http1: bool, http2: bool) -> ServedHttpVersions {
    ServedHttpVersions { http1, http2 }
}

/// What a target can have shown before the failure under test.
const EVIDENCE: [ServedHttpVersions; 4] = [
    served(false, false),
    served(true, false),
    served(false, true),
    served(true, true),
];

/// A registry in which the target has shown `served`. It holds no capability
/// record: a target found by service discovery or behind a remote cluster never
/// gets one, and is judged by the same rule.
fn registry_showing(
    proxy: &Proxy,
    target: Option<&UpstreamTarget>,
    served: ServedHttpVersions,
) -> Arc<BackendCapabilityRegistry> {
    let registry = BackendCapabilityRegistry::new();
    if served.http1 {
        registry.note_http1_answer(proxy, target);
    }
    if served.http2 {
        registry.note_http2_handshake(proxy, target);
    }
    assert_eq!(registry.served_http_versions(proxy, target), served);
    assert!(
        registry.snapshot().is_empty(),
        "evidence creates no capability record"
    );
    Arc::new(registry)
}

fn upstream_target(host: &str, port: u16) -> UpstreamTarget {
    serde_json::from_value(json!({"host": host, "port": port})).expect("upstream target")
}

/// Dial `proxy` through a fresh gRPC pool and return why no sender came back.
async fn grpc_dial_error(
    proxy: &Proxy,
    registry: Option<&Arc<BackendCapabilityRegistry>>,
) -> GrpcProxyError {
    let pool = GrpcConnectionPool::default();
    if let Some(registry) = registry {
        pool.attach_backend_capabilities(Arc::clone(registry));
    }
    match tokio::time::timeout(BOUND, pool.get_sender(proxy))
        .await
        .expect("the dial must end")
    {
        Ok(_) => panic!("the peer does not serve HTTP/2, so no sender can exist"),
        Err(error) => error,
    }
}

/// [`grpc_dial_error`] for a dial that fails before its connect timeout.
async fn grpc_dial_failure(
    proxy: &Proxy,
    registry: Option<&Arc<BackendCapabilityRegistry>>,
) -> (GrpcBackendUnavailableKind, ErrorClass) {
    let error = grpc_dial_error(proxy, registry).await;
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

/// The whole rule for a gRPC request to a target without a capability record,
/// over every way an accepted connection can fail to become HTTP/2.
#[tokio::test]
async fn a_failed_http2_setup_counts_only_against_a_target_that_has_served_http2() {
    use GrpcBackendUnavailableKind::{H2cHandshake, ProtocolMismatch, ProtocolUnproven};
    // The kind for a target that has shown nothing, and for one that has only
    // answered HTTP/1.1. A target that has served HTTP/2 always takes the
    // ordinary handshake kind, and stays one that has served HTTP/2 unless its
    // answer was a definite one in another protocol.
    for (peer, unknown, only_http1, definite) in [
        (
            OnPreface::Answer(HTTP1_400),
            ProtocolMismatch,
            ProtocolMismatch,
            true,
        ),
        (
            OnPreface::Answer(HTTP_1_1_REQUIRED_GOAWAY),
            ProtocolMismatch,
            ProtocolMismatch,
            true,
        ),
        (OnPreface::Close, ProtocolUnproven, ProtocolMismatch, false),
        (
            OnPreface::Answer(NEITHER_TEXT_NOR_HTTP2),
            ProtocolUnproven,
            ProtocolMismatch,
            false,
        ),
        // The peer's own SETTINGS prove that it serves HTTP/2.
        (
            OnPreface::Answer(INVALID_SETTINGS_FRAME),
            H2cHandshake,
            H2cHandshake,
            false,
        ),
    ] {
        let port = spawn_preface_peer(peer).await;
        let proxy = proxy_to(BackendScheme::Http, port);
        for before in EVIDENCE {
            let expected = if before.http2 {
                H2cHandshake
            } else if before.http1 {
                only_http1
            } else {
                unknown
            };
            let registry = registry_showing(&proxy, None, before);
            let (kind, class) = grpc_dial_failure(&proxy, Some(&registry)).await;
            assert_eq!(kind, expected, "{peer:?} from a target with {before:?}");
            assert_eq!(
                charged_to_backend(class, true),
                expected == H2cHandshake,
                "{peer:?} from a target with {before:?}"
            );
            assert!(
                !request_reached_wire(class),
                "no stream was opened, so a connect-failure retry may pick another target"
            );
            assert_eq!(
                registry.served_http_versions(&proxy, None),
                served(before.http1, before.http2 && !definite),
                "{peer:?} from a target with {before:?}"
            );
        }
    }
}

/// An address that is redeployed from HTTP/2 to HTTP/1.1 stops serving requests
/// that used to work, which counts once. From then on it is an HTTP/1.1 target.
#[tokio::test]
async fn a_target_that_changes_protocol_is_charged_once() {
    let port = spawn_preface_peer(OnPreface::Answer(HTTP1_400)).await;
    let proxy = proxy_to(BackendScheme::Http, port);
    let registry = registry_showing(&proxy, None, served(false, true));

    for _ in 0..2 {
        let (kind, class) = grpc_dial_failure(&proxy, Some(&registry)).await;
        assert_eq!(kind, GrpcBackendUnavailableKind::H2cHandshake);
        assert!(charged_to_backend(class, true));
        let (kind, class) = grpc_dial_failure(&proxy, Some(&registry)).await;
        assert_eq!(kind, GrpcBackendUnavailableKind::ProtocolMismatch);
        assert!(!charged_to_backend(class, true));

        // The next completed handshake makes it accountable again.
        registry.note_http2_handshake(&proxy, None);
    }
}

/// Requests that meet the change together are charged once between them, whether
/// they wait for one dial or each open their own.
#[tokio::test]
async fn parallel_requests_charge_a_change_of_protocol_once() {
    const REQUESTS: usize = 8;
    let port = spawn_preface_peer(OnPreface::Answer(HTTP1_400)).await;
    let proxy = proxy_to(BackendScheme::Http, port);
    for pool_count in [1, REQUESTS] {
        let registry = registry_showing(&proxy, None, served(false, true));
        let pools: Vec<GrpcConnectionPool> = (0..pool_count)
            .map(|_| {
                let pool = GrpcConnectionPool::default();
                pool.attach_backend_capabilities(Arc::clone(&registry));
                pool
            })
            .collect();
        let dials = (0..REQUESTS).map(|request| pools[request % pool_count].get_sender(&proxy));
        let outcomes = tokio::time::timeout(BOUND, futures::future::join_all(dials))
            .await
            .expect("the dials must end");

        let mut charged = 0;
        for outcome in outcomes {
            let error = match outcome {
                Ok(_) => panic!("the peer does not serve HTTP/2, so no sender can exist"),
                Err(error) => error,
            };
            let class = classify_grpc_proxy_error(&error);
            if charged_to_backend(class, true) {
                charged += 1;
            } else {
                assert_eq!(class, ErrorClass::BackendProtocolMismatch, "{error:?}");
            }
        }
        assert_eq!(charged, 1, "{REQUESTS} requests over {pool_count} pools");
        assert!(!registry.served_http_versions(&proxy, None).http2);
    }
}

/// A peer that accepts the connection and stays silent looks like a backend that
/// hangs, so it counts, unless it is known to serve only HTTP/1.1: such a server
/// may wait for the end of a request it cannot read.
#[tokio::test]
async fn a_silent_peer_counts_unless_it_has_only_answered_http1() {
    let port = spawn_preface_peer(OnPreface::StaySilent).await;
    let mut proxy = proxy_to(BackendScheme::Http, port);
    proxy.backend_connect_timeout_ms = 300;
    for before in EVIDENCE {
        let registry = registry_showing(&proxy, None, before);
        let error = grpc_dial_error(&proxy, Some(&registry)).await;
        let class = classify_grpc_proxy_error(&error);
        if before == served(true, false) {
            assert!(
                matches!(
                    error,
                    GrpcProxyError::BackendUnavailable {
                        kind: GrpcBackendUnavailableKind::ProtocolMismatch,
                        ..
                    }
                ),
                "{before:?}: {error:?}"
            );
            assert!(!charged_to_backend(class, true), "{before:?}");
        } else {
            assert!(
                matches!(
                    error,
                    GrpcProxyError::BackendTimeout {
                        kind: GrpcTimeoutKind::Connect,
                        ..
                    }
                ),
                "{before:?}: {error:?}"
            );
            assert!(charged_to_backend(class, true), "{before:?}");
        }
        assert_eq!(
            registry.served_http_versions(&proxy, None),
            before,
            "silence is not an answer"
        );
    }
}

#[tokio::test]
async fn a_dropped_preface_without_a_registry_counts_against_nobody() {
    let port = spawn_preface_peer(OnPreface::Close).await;
    let proxy = proxy_to(BackendScheme::Http, port);
    let (kind, class) = grpc_dial_failure(&proxy, None).await;
    assert_eq!(kind, GrpcBackendUnavailableKind::ProtocolUnproven);
    assert_eq!(class, ErrorClass::BackendProtocolMismatch);
    assert!(!charged_to_backend(class, true));
}

#[tokio::test]
async fn a_connection_that_is_not_accepted_counts_whatever_the_target_has_shown() {
    let refused = proxy_to(BackendScheme::Http, 1);
    // TEST-NET-1 (RFC 5737): unreachable, or no answer to the SYN.
    let mut unreachable = proxy_to(BackendScheme::Http, 9);
    unreachable.backend_host = "192.0.2.1".to_string();
    unreachable.backend_connect_timeout_ms = 200;
    for before in EVIDENCE {
        let registry = registry_showing(&refused, None, before);
        let (kind, class) = grpc_dial_failure(&refused, Some(&registry)).await;
        assert_eq!(kind, GrpcBackendUnavailableKind::Connect, "{before:?}");
        assert!(charged_to_backend(class, true), "{before:?}");

        let registry = registry_showing(&unreachable, None, before);
        let error = grpc_dial_error(&unreachable, Some(&registry)).await;
        let class = classify_grpc_proxy_error(&error);
        assert!(charged_to_backend(class, true), "{before:?}: {error:?}");
    }
}

/// `UNAVAILABLE` is an HTTP 503 to a gateway in front of this one, which then
/// counts it against this gateway. A target known not to serve the call answers
/// `UNIMPLEMENTED`, and the callers that share one dial all get the same status.
#[test]
fn a_mismatch_has_its_own_grpc_status_and_survives_a_shared_dial() {
    for (kind, status) in [
        (
            GrpcBackendUnavailableKind::ProtocolMismatch,
            grpc_status::UNIMPLEMENTED,
        ),
        (
            GrpcBackendUnavailableKind::ProtocolUnproven,
            grpc_status::UNAVAILABLE,
        ),
    ] {
        let creator = GrpcProxyError::backend_unavailable(kind, "handshake failed".to_string());
        let waiter = GrpcProxyError::from(creator.to_shared());
        for error in [&creator, &waiter] {
            assert_eq!(
                classify_grpc_proxy_error(error),
                ErrorClass::BackendProtocolMismatch
            );
            let (code, message) = error.protocol_mismatch_status().expect("own status");
            assert_eq!(code, status, "{error:?}");
            assert!(message.contains("HTTP/2"), "{message}");
            assert!(!message.contains("handshake failed"), "{message}");
        }
    }
    let refused = GrpcProxyError::backend_unavailable(
        GrpcBackendUnavailableKind::Connect,
        "refused".to_string(),
    );
    assert_eq!(refused.protocol_mismatch_status(), None);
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
        let proxy = unverified_https_proxy(port);
        let (kind, class) = grpc_dial_failure(&proxy, None).await;
        assert_eq!(
            kind,
            GrpcBackendUnavailableKind::ProtocolMismatch,
            "{} ALPN protocols",
            alpn.len()
        );
        assert!(!charged_to_backend(class, true));

        // Unless it has served HTTP/2 before, which this answer ends.
        let registry = registry_showing(&proxy, None, served(false, true));
        let (kind, class) = grpc_dial_failure(&proxy, Some(&registry)).await;
        assert_eq!(kind, GrpcBackendUnavailableKind::TlsHandshake);
        assert!(charged_to_backend(class, true));
        assert!(!registry.served_http_versions(&proxy, None).http2);
    }

    // A peer that ends the TLS handshake without a reply has shown nothing.
    let port = spawn_preface_peer(OnPreface::Close).await;
    let proxy = unverified_https_proxy(port);
    let (kind, class) = grpc_dial_failure(&proxy, None).await;
    assert_eq!(kind, GrpcBackendUnavailableKind::ProtocolUnproven);
    assert!(!charged_to_backend(class, true));
    let registry = registry_showing(&proxy, None, served(false, true));
    let (kind, class) = grpc_dial_failure(&proxy, Some(&registry)).await;
    assert_eq!(kind, GrpcBackendUnavailableKind::TlsHandshake);
    assert!(charged_to_backend(class, true));
    assert!(registry.served_http_versions(&proxy, None).http2);

    // One that answers the TLS handshake in plaintext is a TLS failure.
    let port = spawn_preface_peer(OnPreface::Answer(HTTP1_400)).await;
    let (kind, class) = grpc_dial_failure(&unverified_https_proxy(port), None).await;
    assert_eq!(kind, GrpcBackendUnavailableKind::TlsHandshake);
    assert!(charged_to_backend(class, true));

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
async fn a_completed_grpc_dial_makes_a_target_without_a_record_accountable() {
    let port = spawn_preface_peer(OnPreface::ServeHttp2).await;
    let proxy = proxy_to(BackendScheme::Http, port);
    let registry = Arc::new(BackendCapabilityRegistry::new());
    let pool = GrpcConnectionPool::default();
    pool.attach_backend_capabilities(Arc::clone(&registry));

    tokio::time::timeout(BOUND, pool.get_sender(&proxy))
        .await
        .expect("the dial must end")
        .expect("the peer completed the HTTP/2 handshake");
    assert!(registry.served_http_versions(&proxy, None).only_http2());
    assert!(
        registry.snapshot().is_empty(),
        "live traffic must not create or rewrite a probe's record"
    );
}

#[test]
fn evidence_does_not_disturb_the_record_a_probe_is_replacing() {
    let proxy = proxy_to(BackendScheme::Https, 443);
    let key = capability_key(&proxy);
    let registry = BackendCapabilityRegistry::new();

    // An HTTPS target is published in two stages, and the second must replace
    // exactly the record the first one published. Requests keep noting what the
    // target serves all the while.
    let mut commit = registry.begin_probe_commit(&key);
    let first = BackendCapabilityRecord::default();
    let mut second = first.clone();
    second.plain_http.h3 = ProtocolSupport::Supported;
    registry.note_http1_answer(&proxy, None);
    assert!(commit.commit(first).is_committed());
    registry.note_http2_handshake_for_key(&key);
    let outcome = commit.commit(second);
    assert!(
        outcome.is_committed(),
        "an observation between the stages must not lose the HTTP/3 verdict: {}",
        outcome.reason()
    );
    let record = registry.get(&proxy, None).expect("record");
    assert_eq!(record.plain_http.h3, ProtocolSupport::Supported);

    // And a verdict that traffic changes does not lose the evidence, whether a
    // probe noted it by key or a request by target.
    registry.mark_h3_unsupported(&proxy, None);
    assert_eq!(
        registry.served_http_versions(&proxy, None),
        served(true, true)
    );
}

/// Connections to one target end in any order. A refusal of a dial that began
/// before a newer handshake completed must not erase that handshake: its
/// connection may stay pooled, and nothing would note it again.
#[test]
fn a_late_refusal_does_not_erase_a_newer_handshake() {
    let proxy = proxy_to(BackendScheme::Http, 8080);
    let registry = BackendCapabilityRegistry::new();
    let refused_dial = Instant::now();
    registry.note_http1_answer(&proxy, None);
    registry.note_http2_handshake(&proxy, None);

    assert!(!registry.note_http2_refusal(&proxy, None, refused_dial));
    assert!(!registry.note_http1_refusal(&proxy, None, refused_dial));
    assert_eq!(
        registry.served_http_versions(&proxy, None),
        served(true, true)
    );

    // A dial that began after them is newer evidence. It touches only its own
    // version, and only the first refusal ends it.
    let later_dial = Instant::now() + Duration::from_secs(1);
    assert!(registry.note_http2_refusal(&proxy, None, later_dial));
    assert!(!registry.note_http2_refusal(&proxy, None, later_dial));
    assert_eq!(
        registry.served_http_versions(&proxy, None),
        served(true, false)
    );
    assert!(registry.note_http1_refusal(&proxy, None, later_dial));
    assert!(!registry.note_http1_refusal(&proxy, None, later_dial));
    assert_eq!(
        registry.served_http_versions(&proxy, None),
        served(false, false)
    );

    // A target nothing is known about stays one.
    let unknown = proxy_to(BackendScheme::Http, 8081);
    assert!(!registry.note_http2_refusal(&unknown, None, later_dial));
}

/// Of the refusals that meet the same evidence at once, exactly one ends it.
#[test]
fn one_of_several_parallel_refusals_ends_the_evidence() {
    const REFUSALS: usize = 8;
    let proxy = proxy_to(BackendScheme::Http, 8080);
    let registry = BackendCapabilityRegistry::new();
    for round in 0..200 {
        registry.note_http2_handshake(&proxy, None);
        let dial_started = Instant::now() + Duration::from_secs(1);
        let start = std::sync::Barrier::new(REFUSALS);
        let ended = std::thread::scope(|scope| {
            let refusals: Vec<_> = (0..REFUSALS)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        registry.note_http2_refusal(&proxy, None, dial_started)
                    })
                })
                .collect();
            refusals
                .into_iter()
                .map(|refusal| refusal.join().expect("refusal thread"))
                .filter(|ended| *ended)
                .count()
        });
        assert_eq!(ended, 1, "round {round}");
        assert!(!registry.served_http_versions(&proxy, None).http2);
    }
}

#[test]
fn evidence_lasts_as_long_as_the_target_is_served() {
    let proxy = proxy_to(BackendScheme::Http, 8080);
    let key = capability_key(&proxy);
    let registry = registry_showing(&proxy, None, served(false, true));
    // Every capability refresh, so every config reload, runs both steps.
    let refresh = |enrolled: &[&str], in_use: &[(&str, u16)]| {
        let enrolled: HashSet<String> = enrolled.iter().map(|key| key.to_string()).collect();
        registry.retain_keys(&enrolled);
        registry.drop_unserved_http_evidence(&enrolled, in_use.iter().copied());
        registry.served_http_versions(&proxy, None).http2
    };

    assert!(
        refresh(&[], &[("10.0.0.9", 80), ("127.0.0.1", 8080)]),
        "a discovered target in the balancer"
    );
    assert!(refresh(&[&key], &[]), "an enrolled target");
    assert!(
        !refresh(&[], &[("127.0.0.1", 80), ("10.0.0.9", 8080)]),
        "a target that nothing serves"
    );
}

#[test]
fn a_withdrawn_target_loses_its_evidence_unless_it_is_still_served() {
    let proxy = proxy_to(BackendScheme::Http, 8080);
    let other = proxy_to(BackendScheme::Http, 8081);
    let registry = registry_showing(&proxy, None, served(true, false));
    registry.note_http1_answer(&other, None);
    let withdraw = |in_use: &[(&str, u16)]| {
        registry
            .forget_withdrawn_targets(std::iter::once(("127.0.0.1", 8080)), in_use.iter().copied());
        registry.served_http_versions(&proxy, None).http1
    };

    assert!(withdraw(&[("10.0.0.9", 80), ("127.0.0.1", 8080)]));
    assert!(!withdraw(&[("10.0.0.9", 80)]));
    assert!(
        registry.served_http_versions(&other, None).http1,
        "another port of the same host keeps what it has shown"
    );
}

/// A full map stops learning about new targets and never forgets or misjudges
/// the ones it holds.
#[test]
fn a_full_evidence_map_keeps_what_it_holds_and_takes_new_targets_again_later() {
    let [held, second, late] = [8080, 8081, 8082].map(|port| proxy_to(BackendScheme::Http, port));
    let registry = BackendCapabilityRegistry::with_http_evidence_limit_for_test(2);
    registry.note_http2_handshake(&held, None);
    registry.note_http2_handshake(&second, None);
    registry.note_http2_handshake(&late, None);
    assert!(!registry.served_http_versions(&late, None).http2);

    registry.note_http1_answer(&held, None);
    assert_eq!(
        registry.served_http_versions(&held, None),
        served(true, true)
    );

    registry.forget_withdrawn_targets(std::iter::once(("127.0.0.1", 8081)), std::iter::empty());
    registry.note_http2_handshake(&late, None);
    assert!(registry.served_http_versions(&late, None).only_http2());
}

fn upstream_with_ports(id: &str, ports: &[u16]) -> Upstream {
    let targets: Vec<_> = ports
        .iter()
        .map(|port| json!({"host": "127.0.0.1", "port": port}))
        .collect();
    serde_json::from_value(json!({"id": id, "algorithm": "round_robin", "targets": targets}))
        .expect("upstream")
}

/// Eviction reads the targets in use from the balancers. A config reload keeps
/// the balancer of an upstream it did not change, discovered targets included.
#[test]
fn a_config_reload_keeps_discovered_targets_among_the_selectable_ones() {
    let config = GatewayConfig {
        upstreams: vec![
            upstream_with_ports("discovered", &[1]),
            upstream_with_ports("edited", &[2]),
        ],
        ..GatewayConfig::default()
    };
    let cache = LoadBalancerCache::new(&config);
    cache.update_targets(
        &default_namespace(),
        "discovered",
        vec![
            upstream_target("127.0.0.1", 1),
            upstream_target("10.0.0.9", 8080),
        ],
        LoadBalancerAlgorithm::RoundRobin,
        None,
    );
    let edited = upstream_with_ports("edited", &[3]);
    let reloaded = GatewayConfig {
        upstreams: vec![upstream_with_ports("discovered", &[1]), edited.clone()],
        ..GatewayConfig::default()
    };
    cache.apply_delta(&reloaded, &[], &[], &[edited]);

    let snapshot = cache.load();
    let selectable: HashSet<(&str, u16)> = snapshot
        .selectable_targets()
        .map(|target| (target.host.as_str(), target.port))
        .collect();
    assert_eq!(
        selectable,
        HashSet::from([("127.0.0.1", 1), ("10.0.0.9", 8080), ("127.0.0.1", 3)])
    );
}

/// A gateway that has not refreshed its capability registry yet;
/// `ProxyState::new` starts no refresh, so the test owns it.
fn gateway_state(proxies: serde_json::Value, upstreams: serde_json::Value) -> ProxyState {
    let _ = crate::ring_provider::provider().install_default();
    let mut config: GatewayConfig = serde_json::from_value(json!({
        "version": "1",
        "proxies": proxies,
        "consumers": [],
        "upstreams": upstreams,
        "plugin_configs": [],
    }))
    .expect("gateway config");
    config.normalize_fields();
    let env = EnvConfig {
        tls_no_verify: true,
        pool_warmup_enabled: false,
        ..EnvConfig::default()
    };
    ProxyState::new(config, DnsCache::new(DnsConfig::default()), env, None, None)
        .expect("proxy state")
        .0
}

/// A capability refresh does not probe discovered or cross-cluster targets, and
/// must not take their evidence for that of removed targets.
#[tokio::test]
async fn a_refresh_keeps_the_evidence_of_served_targets_it_does_not_probe() {
    let port = spawn_preface_peer(OnPreface::Answer(HTTP1_400)).await;
    let state = gateway_state(
        json!([{
            "id": "discovered",
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": port,
            "backend_connect_timeout_ms": 2000,
            "upstream_id": "discovered",
        }]),
        json!([{
            "id": "discovered",
            "algorithm": "round_robin",
            "targets": [{"host": "127.0.0.1", "port": port}],
        }]),
    );
    let registry = &state.backend_capabilities;
    let proxy = state.config.load().proxies[0].clone();

    let authored = upstream_target("127.0.0.1", port);
    let discovered = upstream_target("10.0.0.9", 8080);
    let mut cross_cluster = upstream_target("10.0.0.10", 8080);
    for tag in ["mesh.hbone", "mesh.cross_cluster"] {
        cross_cluster
            .tags
            .insert(tag.to_string(), "true".to_string());
    }
    let publish = |targets: Vec<UpstreamTarget>| {
        state.load_balancer_cache.update_targets(
            &default_namespace(),
            "discovered",
            targets,
            LoadBalancerAlgorithm::RoundRobin,
            None,
        );
    };
    let unprobed = [discovered.clone(), cross_cluster.clone()];
    let shown = || {
        unprobed
            .each_ref()
            .map(|target| registry.served_http_versions(&proxy, Some(target)).http2)
    };

    publish(vec![authored.clone(), discovered, cross_cluster]);
    for target in &unprobed {
        registry.note_http2_handshake(&proxy, Some(target));
    }
    state.refresh_backend_capabilities().await;
    assert_eq!(shown(), [true, true]);
    for target in &unprobed {
        assert!(registry.get(&proxy, Some(target)).is_none(), "was probed");
    }

    publish(vec![authored]);
    state.refresh_backend_capabilities().await;
    assert_eq!(shown(), [false, false]);
}

/// A probe that meets HTTP/1.1 at an address that used to serve HTTP/2 settles
/// it as a request would.
#[tokio::test]
async fn a_probe_that_is_answered_in_http1_ends_the_http2_evidence() {
    const CONNECT_TIMEOUT: Duration = Duration::from_millis(1000);
    let http1_only: &[&[u8]] = &[b"http/1.1"];
    let plaintext = spawn_preface_peer(OnPreface::Answer(HTTP1_400)).await;
    let tls = spawn_tls_peer(http1_only).await;
    let silent = spawn_preface_peer(OnPreface::Close).await;
    let route = |id: &str, scheme: &str, port: u16| {
        json!({
            "id": id,
            "listen_path": format!("/{id}"),
            "backend_scheme": scheme,
            "backend_host": "127.0.0.1",
            "backend_port": port,
            "backend_connect_timeout_ms": CONNECT_TIMEOUT.as_millis() as u64,
            "backend_tls_verify_server_cert": false,
        })
    };
    let state = gateway_state(
        json!([
            route("plaintext", "http", plaintext),
            route("tls", "https", tls),
            route("closes", "http", silent),
        ]),
        json!([]),
    );
    let registry = &state.backend_capabilities;
    let config = state.config.load_full();
    for proxy in &config.proxies {
        registry.note_http2_handshake(proxy, None);
    }
    // An HTTPS probe may join a dial that is already running, so its answer
    // only ends evidence that is older than a whole dial.
    tokio::time::sleep(CONNECT_TIMEOUT + Duration::from_millis(100)).await;
    state.refresh_backend_capabilities().await;

    let still_http2: Vec<&str> = config
        .proxies
        .iter()
        .filter(|proxy| registry.served_http_versions(proxy, None).http2)
        .map(|proxy| proxy.id.as_str())
        .collect();
    assert_eq!(still_http2, ["closes"], "a closed connection is no answer");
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

/// One HTTP/1.1 request on a bare hyper connection, as the direct pool and the
/// HBONE inner connection send it.
async fn hyper_failure(port: u16) -> hyper::Error {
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
    driver.abort();
    error
}

async fn websocket_failure(port: u16) -> tokio_tungstenite::tungstenite::Error {
    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    tokio::time::timeout(
        BOUND,
        tokio_tungstenite::client_async(format!("ws://127.0.0.1:{port}/"), tcp),
    )
    .await
    .expect("the upgrade must end")
    .expect_err("the peer never completes an upgrade")
}

#[tokio::test]
async fn an_http2_answer_to_an_http1_request_is_recognised_by_every_client() {
    let port = spawn_http1_request_peer(SETTINGS_FRAME).await;
    let error = reqwest_failure(port).await;
    assert!(error_is_non_http1_answer(&error), "reqwest: {error:?}");
    let error = hyper_failure(port).await;
    assert!(error_is_non_http1_answer(&error), "hyper: {error:?}");
    let error = websocket_failure(port).await;
    assert!(error_is_non_http1_answer(&error), "tungstenite: {error:?}");
}

#[tokio::test]
async fn a_missing_answer_to_an_http1_request_is_recognised_by_every_client() {
    let port = spawn_http1_request_peer(b"").await;
    let error = hyper_failure(port).await;
    assert!(error_is_unanswered_close(&error), "hyper: {error:?}");
    assert!(!error_is_non_http1_answer(&error), "hyper: {error:?}");
    let error = websocket_failure(port).await;
    assert!(error_is_unanswered_close(&error), "tungstenite: {error:?}");
    assert!(!error_is_non_http1_answer(&error), "tungstenite: {error:?}");

    // An answer is not a missing one, in whatever protocol it is.
    for answer in [SETTINGS_FRAME, HTTP1_400] {
        let port = spawn_http1_request_peer(answer).await;
        let error = websocket_failure(port).await;
        assert!(!error_is_unanswered_close(&error), "{error:?}");
    }
    // Nor is a connection that was never accepted.
    for kind in [
        std::io::ErrorKind::ConnectionRefused,
        std::io::ErrorKind::ConnectionReset,
    ] {
        assert!(!error_is_unanswered_close(&std::io::Error::from(kind)));
    }
    let error = reqwest_failure(1).await;
    assert!(!error_is_unanswered_close(&error), "{error:?}");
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

/// How an HTTP/1.1 dispatcher settles a failure.
#[derive(Clone, Copy, Debug)]
enum Dispatcher {
    /// The direct pool and the HBONE inner connection.
    Hyper,
    Reqwest,
    WebSocket,
}

/// The whole rule for a request sent as HTTP/1.1 to a discovered target: which
/// failures count, by what the target has shown so far.
#[tokio::test]
async fn an_http1_failure_counts_by_what_the_target_has_shown() {
    let http2_port = spawn_http1_request_peer(SETTINGS_FRAME).await;
    let silent_port = spawn_http1_request_peer(b"").await;
    // A route with an upstream; the target came from service discovery.
    let route = proxy_to(BackendScheme::Http, 9);
    let target = upstream_target("127.0.0.1", 8080);

    // Counts for a target that has shown: nothing, HTTP/1.1, HTTP/2, both.
    const NEEDS_HTTP1: [bool; 4] = [false, true, false, true];
    const UNLESS_ONLY_HTTP2: [bool; 4] = [true, true, false, true];
    const ALWAYS: [bool; 4] = [true; 4];

    type Failure = Box<dyn std::error::Error + Send + Sync>;
    let reqwest_row = |error: reqwest::Error| -> (ErrorClass, Failure) {
        (classify_reqwest_error(&error), Box::new(error))
    };
    let hyper_row = |error: hyper::Error| -> (ErrorClass, Failure) {
        (classify_hyper_client_error(&error), Box::new(error))
    };
    let websocket_row = |error: Failure| -> (ErrorClass, Failure) {
        (classify_boxed_setup_error(error.as_ref()), error)
    };
    let dropped_upgrade = tokio_tungstenite::tungstenite::Error::Io(std::io::Error::from(
        std::io::ErrorKind::ConnectionReset,
    ));
    let refused_dial = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
    // The last column: a definite answer in another protocol, on a connection
    // whose age is known, so the target no longer counts as serving HTTP/1.1.
    let rows = [
        // The answer is not HTTP/1.x.
        (
            Dispatcher::Reqwest,
            reqwest_row(reqwest_failure(http2_port).await),
            NEEDS_HTTP1,
            false,
        ),
        (
            Dispatcher::Hyper,
            hyper_row(hyper_failure(http2_port).await),
            NEEDS_HTTP1,
            true,
        ),
        (
            Dispatcher::WebSocket,
            websocket_row(Box::new(websocket_failure(http2_port).await)),
            NEEDS_HTTP1,
            true,
        ),
        // No answer at all.
        (
            Dispatcher::Reqwest,
            reqwest_row(reqwest_failure(silent_port).await),
            ALWAYS,
            false,
        ),
        (
            Dispatcher::Hyper,
            hyper_row(hyper_failure(silent_port).await),
            UNLESS_ONLY_HTTP2,
            false,
        ),
        (
            Dispatcher::WebSocket,
            websocket_row(Box::new(websocket_failure(silent_port).await)),
            NEEDS_HTTP1,
            false,
        ),
        (
            Dispatcher::WebSocket,
            websocket_row(Box::new(dropped_upgrade)),
            NEEDS_HTTP1,
            false,
        ),
        // The connection was never accepted.
        (
            Dispatcher::Reqwest,
            reqwest_row(reqwest_failure(1).await),
            ALWAYS,
            false,
        ),
        (
            Dispatcher::WebSocket,
            websocket_row(Box::new(refused_dial)),
            ALWAYS,
            false,
        ),
    ];

    for (dispatcher, (transport_class, error), counts, ends_http1) in rows {
        let error: &(dyn std::error::Error + 'static) = error.as_ref();
        for (before, counts) in EVIDENCE.into_iter().zip(counts) {
            let registry = registry_showing(&route, Some(&target), before);
            // Dialled after the evidence was noted.
            let dial_started = Instant::now() + Duration::from_secs(1);
            let class = match dispatcher {
                Dispatcher::Hyper | Dispatcher::Reqwest => {
                    let direct = matches!(dispatcher, Dispatcher::Hyper);
                    attribute_http1_dispatch_failure_for_test(
                        &registry,
                        &route,
                        Some(&target),
                        direct.then_some(dial_started),
                        error,
                        transport_class,
                    )
                }
                Dispatcher::WebSocket => attribute_websocket_dial_failure_for_test(
                    &registry,
                    &route,
                    Some(&target),
                    dial_started,
                    error,
                    transport_class,
                ),
            };
            let expected = if counts {
                transport_class
            } else {
                ErrorClass::BackendProtocolMismatch
            };
            assert_eq!(
                class, expected,
                "{dispatcher:?} {error:?} from a target with {before:?}"
            );
            assert_eq!(
                charged_to_backend(class, !request_reached_wire(transport_class)),
                counts,
                "{dispatcher:?} {error:?} from a target with {before:?}"
            );
            assert_eq!(
                registry.served_http_versions(&route, Some(&target)),
                served(before.http1 && !ends_http1, before.http2),
                "{dispatcher:?} {error:?} from a target with {before:?}"
            );
        }
    }
}

/// An address that is redeployed from HTTP/1.1 to HTTP/2 counts once, and a
/// failure older than its last HTTP/1.1 answer says nothing about it.
#[tokio::test]
async fn an_http1_target_that_changes_protocol_is_charged_once() {
    let port = spawn_http1_request_peer(SETTINGS_FRAME).await;
    let error = hyper_failure(port).await;
    let transport_class = classify_hyper_client_error(&error);
    let proxy = proxy_to(BackendScheme::Http, port);
    let old_dial = Instant::now();
    let registry = registry_showing(&proxy, None, served(true, false));
    let attribute = |dial_started: Instant| {
        attribute_http1_dispatch_failure_for_test(
            &registry,
            &proxy,
            None,
            Some(dial_started),
            &error,
            transport_class,
        )
    };

    for _ in 0..2 {
        assert_eq!(attribute(old_dial), ErrorClass::BackendProtocolMismatch);
        assert!(registry.served_http_versions(&proxy, None).http1);

        let new_dial = Instant::now() + Duration::from_secs(1);
        assert_eq!(attribute(new_dial), transport_class);
        assert!(charged_to_backend(transport_class, false));
        assert!(!registry.served_http_versions(&proxy, None).http1);
        assert_eq!(attribute(new_dial), ErrorClass::BackendProtocolMismatch);

        // The next HTTP/1.1 answer makes it accountable again.
        registry.note_http1_answer(&proxy, None);
    }
}

/// Only the class changes: the head may have been processed, so nothing may
/// replay the request as a failed connect.
#[tokio::test]
async fn a_mismatch_keeps_the_wire_facts_of_the_exchange() {
    let port = spawn_http1_request_peer(SETTINGS_FRAME).await;
    let transport_class = classify_reqwest_error(&reqwest_failure(port).await);
    assert!(
        request_reached_wire(transport_class),
        "the request head was written: {transport_class:?}"
    );
    let class = ErrorClass::BackendProtocolMismatch;
    let response = http1_dispatch_error_response_for_test(transport_class, class);
    assert_eq!(response.status_code, 502);
    assert_eq!(response.error_class, Some(class));
    assert!(!response.connection_error);
    assert!(response.request_on_wire);
}

/// A refusal in HTTP/1.1 is an HTTP/1.1 answer: the target is accountable for
/// upgrades from then on.
#[tokio::test]
async fn a_refused_websocket_upgrade_shows_that_the_target_serves_http1() {
    let refusing_port = spawn_http1_request_peer(HTTP1_400).await;
    let silent_port = spawn_http1_request_peer(b"").await;
    let proxy = proxy_to(BackendScheme::Http, refusing_port);
    let registry = BackendCapabilityRegistry::new();
    let attribute = |error: &tokio_tungstenite::tungstenite::Error| {
        let transport_class = classify_boxed_setup_error(error);
        let class = attribute_websocket_dial_failure_for_test(
            &registry,
            &proxy,
            None,
            Instant::now(),
            error,
            transport_class,
        );
        (class, class == transport_class)
    };

    let dropped = websocket_failure(silent_port).await;
    assert_eq!(
        attribute(&dropped),
        (ErrorClass::BackendProtocolMismatch, false)
    );
    let refusal = websocket_failure(refusing_port).await;
    let (_, unchanged) = attribute(&refusal);
    assert!(unchanged, "{refusal:?}");
    assert!(registry.served_http_versions(&proxy, None).only_http1());
    let (class, unchanged) = attribute(&dropped);
    assert!(unchanged, "{class:?}");
    assert!(charged_to_backend(class, false));
}
