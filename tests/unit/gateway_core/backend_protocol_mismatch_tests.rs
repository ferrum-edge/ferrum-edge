//! Attribution of a request whose protocol the backend does not speak: whom a
//! failed HTTP/2 establishment counts against, how the capability verdict it
//! rests on changes over time, and which retries are allowed.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::scaffolding::port_registry::TestSocket;
use ferrum_edge::config::types::Proxy;
use ferrum_edge::pool::ShareablePoolCreateError;
use ferrum_edge::proxy::backend_capabilities::{
    BackendCapabilityRecord, BackendCapabilityRegistry, GRPC_PROTOCOL_CHANGE_GRACE,
    GRPC_PROTOCOL_CHANGE_WINDOW, GrpcTransport, GrpcTransportCapabilities, PlainHttpCapabilities,
    ProtocolSupport, capability_key,
};
use ferrum_edge::proxy::grpc_proxy::{
    GrpcBackendUnavailableKind as Kind, GrpcConnectionPool, GrpcProxyError,
    attribute_grpc_establishment_failure, grpc_status,
};
use ferrum_edge::proxy::http2_pool::{
    BackendUnavailableSource, Http2PoolError, classify_http2_pool_error,
};
use ferrum_edge::proxy::protocol_mismatch::{
    Http2OnlyBackend, MismatchedTargets, is_http2_only_backend,
};
use ferrum_edge::retry::{ErrorClass, classify_boxed_setup_error, classify_grpc_proxy_error};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const KEY: &str = "http|backend.test|80|";
const SUPPORTED: ProtocolSupport = ProtocolSupport::Supported;
const UNSUPPORTED: ProtocolSupport = ProtocolSupport::Unsupported;
const UNKNOWN: ProtocolSupport = ProtocolSupport::Unknown;

fn record(verdict: ProtocolSupport) -> BackendCapabilityRecord {
    BackendCapabilityRecord {
        plain_http: PlainHttpCapabilities {
            h1: UNKNOWN,
            h2_tls: verdict,
            h3: UNKNOWN,
            tcp_verdict_unconfirmed: false,
        },
        grpc_transport: GrpcTransportCapabilities {
            h2_tls: verdict,
            h2c: verdict,
        },
        hbone: UNKNOWN,
        last_probe_at_unix_secs: 1,
        last_probe_error: None,
    }
}

fn registry(key: &str, verdict: ProtocolSupport) -> BackendCapabilityRegistry {
    let registry = BackendCapabilityRegistry::new();
    registry.upsert(key.to_string(), record(verdict));
    registry
}

fn h2c_verdict(registry: &BackendCapabilityRegistry, key: &str) -> ProtocolSupport {
    registry
        .get_by_key(key)
        .expect("recorded target")
        .grpc_transport
        .h2c
}

fn proxy(scheme: &str, port: u16) -> Proxy {
    serde_json::from_value(json!({
        "id": "protocol-mismatch",
        "listen_path": "/",
        "backend_scheme": scheme,
        "backend_host": "127.0.0.1",
        "backend_port": port,
        "backend_connect_timeout_ms": 500,
    }))
    .expect("valid proxy")
}

fn kind_of(error: &GrpcProxyError) -> Option<Kind> {
    match error {
        GrpcProxyError::BackendUnavailable { kind, .. } => Some(*kind),
        _ => None,
    }
}

// ── Registry accounting ───────────────────────────────────────────────────

#[test]
fn a_proven_target_is_charged_for_the_grace_period_then_downgraded() {
    let registry = registry(KEY, SUPPORTED);
    let start = Instant::now();
    let charged = |after: Duration| {
        registry.grpc_protocol_change_is_charged(KEY, GrpcTransport::H2c, start + after)
    };

    assert!(charged(Duration::ZERO));
    assert!(charged(Duration::from_secs(1)));
    assert!(charged(
        GRPC_PROTOCOL_CHANGE_GRACE - Duration::from_millis(1)
    ));
    assert_eq!(h2c_verdict(&registry, KEY), SUPPORTED);

    assert!(!charged(GRPC_PROTOCOL_CHANGE_GRACE));
    assert_eq!(h2c_verdict(&registry, KEY), UNSUPPORTED);
    let downgraded = registry.get_by_key(KEY).expect("recorded target");
    assert!(downgraded.last_probe_error.is_some());
    assert_eq!(
        downgraded.grpc_transport.h2_tls, SUPPORTED,
        "only the transport that was dialed is downgraded"
    );

    // Later answers count against nobody.
    assert!(!charged(
        GRPC_PROTOCOL_CHANGE_GRACE + Duration::from_secs(1)
    ));
}

#[test]
fn a_completed_dial_restores_the_verdict_and_ends_the_grace_period() {
    let registry = registry(KEY, SUPPORTED);
    let start = Instant::now();
    let charged = |after: Duration| {
        registry.grpc_protocol_change_is_charged(KEY, GrpcTransport::H2c, start + after)
    };

    // During the grace period: the next contradiction starts a new one.
    assert!(charged(Duration::ZERO));
    registry.confirm_grpc_transport(KEY, GrpcTransport::H2c);
    assert!(charged(GRPC_PROTOCOL_CHANGE_GRACE));
    assert_eq!(h2c_verdict(&registry, KEY), SUPPORTED);

    // After the downgrade: the target is proven, and accountable, again.
    assert!(!charged(GRPC_PROTOCOL_CHANGE_GRACE * 2));
    assert_eq!(h2c_verdict(&registry, KEY), UNSUPPORTED);
    registry.confirm_grpc_transport(KEY, GrpcTransport::H2c);
    let restored = registry.get_by_key(KEY).expect("recorded target");
    assert_eq!(restored.grpc_transport.h2c, SUPPORTED);
    assert_eq!(restored.last_probe_error, None);
    assert!(charged(GRPC_PROTOCOL_CHANGE_GRACE * 3));
}

#[test]
fn contradictions_further_apart_than_the_window_do_not_add_up() {
    let registry = registry(KEY, SUPPORTED);
    let start = Instant::now();
    for round in 0..4 {
        let at = start + GRPC_PROTOCOL_CHANGE_WINDOW * round;
        assert!(
            registry.grpc_protocol_change_is_charged(KEY, GrpcTransport::H2c, at),
            "round {round}"
        );
        assert_eq!(h2c_verdict(&registry, KEY), SUPPORTED, "round {round}");
    }
    // Two within one window do.
    let last = start + GRPC_PROTOCOL_CHANGE_WINDOW * 3;
    assert!(!registry.grpc_protocol_change_is_charged(
        KEY,
        GrpcTransport::H2c,
        last + GRPC_PROTOCOL_CHANGE_GRACE
    ));
    assert_eq!(h2c_verdict(&registry, KEY), UNSUPPORTED);
}

#[test]
fn an_unproven_target_is_never_charged_for_another_protocol() {
    for verdict in [UNKNOWN, UNSUPPORTED] {
        let registry = registry(KEY, verdict);
        assert!(!registry.grpc_transport_is_proven(KEY, GrpcTransport::H2c));
        assert!(!registry.grpc_protocol_change_is_charged(KEY, GrpcTransport::H2c, Instant::now()));
        assert_eq!(h2c_verdict(&registry, KEY), verdict);
    }
    let empty = BackendCapabilityRegistry::new();
    assert!(!empty.grpc_protocol_change_is_charged(KEY, GrpcTransport::H2c, Instant::now()));
}

#[test]
fn a_completed_dial_proves_a_recorded_target_and_creates_no_record() {
    for verdict in [UNKNOWN, UNSUPPORTED] {
        let registry = registry(KEY, verdict);
        registry.confirm_grpc_transport(KEY, GrpcTransport::H2c);
        assert!(registry.grpc_transport_is_proven(KEY, GrpcTransport::H2c));
        assert!(!registry.grpc_transport_is_proven(KEY, GrpcTransport::H2Tls));
    }
    // An inserted record would make the target's first full probe lose its
    // commit.
    let empty = BackendCapabilityRegistry::new();
    empty.confirm_grpc_transport(KEY, GrpcTransport::H2c);
    assert!(empty.get_by_key(KEY).is_none());
}

#[test]
fn a_removed_target_leaves_no_contradiction_behind() {
    let registry = registry(KEY, SUPPORTED);
    let start = Instant::now();
    assert!(registry.grpc_protocol_change_is_charged(KEY, GrpcTransport::H2c, start));
    registry.retain_keys(&Default::default());
    assert!(registry.get_by_key(KEY).is_none());

    // The same target, configured again, starts with a full grace period.
    registry.upsert(KEY.to_string(), record(SUPPORTED));
    assert!(registry.grpc_protocol_change_is_charged(
        KEY,
        GrpcTransport::H2c,
        start + GRPC_PROTOCOL_CHANGE_GRACE
    ));
}

#[test]
fn a_refused_http1_handshake_drops_only_an_unsupported_http2_verdict() {
    let proxy = proxy("https", 443);
    let key = capability_key(&proxy);

    let stale = registry(&key, UNSUPPORTED);
    stale.forget_h2_tls_unsupported(&proxy, None);
    let forgotten = stale.get_by_key(&key).expect("recorded target");
    assert_eq!(forgotten.plain_http.h2_tls, UNKNOWN);
    assert_eq!(forgotten.grpc_transport.h2_tls, UNKNOWN);

    let current = registry(&key, SUPPORTED);
    current.forget_h2_tls_unsupported(&proxy, None);
    let kept = current.get_by_key(&key).expect("recorded target");
    assert_eq!(kept.plain_http.h2_tls, SUPPORTED);
    assert_eq!(kept.last_probe_error, None);
}

// ── Attribution ───────────────────────────────────────────────────────────

#[test]
fn only_the_proven_target_is_accountable_for_its_protocol() {
    let attribute = |registry: Option<&BackendCapabilityRegistry>, transport, kind| {
        let error = GrpcProxyError::backend_unavailable(kind, "failed".into());
        kind_of(&attribute_grpc_establishment_failure(
            registry,
            || KEY.to_string(),
            transport,
            error,
        ))
        .expect("BackendUnavailable")
    };
    let proven = registry(KEY, SUPPORTED);
    let unproven = registry(KEY, UNSUPPORTED);

    for kind in [Kind::ProtocolMismatch, Kind::ProtocolUnproven] {
        assert_eq!(attribute(None, GrpcTransport::H2c, kind), kind);
        assert_eq!(attribute(Some(&unproven), GrpcTransport::H2c, kind), kind);
        assert_eq!(
            attribute(Some(&proven), GrpcTransport::H2c, kind),
            Kind::H2cHandshake
        );
        assert_eq!(
            attribute(Some(&proven), GrpcTransport::H2Tls, kind),
            Kind::TlsHandshake
        );
    }
    // Failures that say nothing about the protocol keep their kind, so they
    // stay charged whatever the registry holds.
    for kind in [
        Kind::DnsResolution,
        Kind::Connect,
        Kind::TlsHandshake,
        Kind::H2Handshake,
        Kind::H2cHandshake,
    ] {
        for registry in [None, Some(&proven), Some(&unproven)] {
            assert_eq!(attribute(registry, GrpcTransport::H2c, kind), kind);
        }
    }
}

#[test]
fn a_mismatch_has_its_own_client_error_and_survives_a_shared_dial() {
    for (kind, status) in [
        (Kind::ProtocolMismatch, grpc_status::UNIMPLEMENTED),
        (Kind::ProtocolUnproven, grpc_status::UNAVAILABLE),
    ] {
        let creator = GrpcProxyError::backend_unavailable(kind, "failed".into());
        let waiter = GrpcProxyError::from(creator.to_shared());
        for error in [&creator, &waiter] {
            assert_eq!(kind_of(error), Some(kind));
            assert!(error.is_protocol_mismatch());
            assert_eq!(
                classify_grpc_proxy_error(error),
                ErrorClass::DispatchPolicyRejected
            );
            let (got, message) = error.protocol_mismatch_status().expect("own status");
            assert_eq!(got, status);
            assert!(message.contains("HTTP/2"));
            assert!(!ferrum_edge::retry::grpc_error_is_egress_policy_denial(
                error
            ));
        }
    }
    let refused = GrpcProxyError::backend_unavailable(Kind::Connect, "refused".into());
    assert_eq!(refused.protocol_mismatch_status(), None);
}

#[test]
fn an_http2_only_answer_is_neutral_on_the_http1_dials() {
    let websocket: Box<dyn std::error::Error + Send + Sync> = Box::new(Http2OnlyBackend);
    assert!(is_http2_only_backend(websocket.as_ref()));
    assert_eq!(
        classify_boxed_setup_error(websocket.as_ref()),
        ErrorClass::DispatchPolicyRejected
    );

    let tls = Http2PoolError::BackendUnavailable {
        message: "TLS handshake failed".into(),
        source: Some(BackendUnavailableSource::Http2Only(Http2OnlyBackend)),
    };
    assert!(is_http2_only_backend(&tls));
    assert_eq!(
        classify_http2_pool_error(&tls),
        ErrorClass::DispatchPolicyRejected
    );

    // Control: any other TLS failure stays the backend's.
    let certificate = Http2PoolError::BackendUnavailable {
        message: "TLS handshake failed".into(),
        source: Some(BackendUnavailableSource::Tls(std::io::Error::other(
            rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure),
        ))),
    };
    assert!(!is_http2_only_backend(&certificate));
    assert_eq!(
        classify_http2_pool_error(&certificate),
        ErrorClass::TlsError
    );
}

// ── Retries ───────────────────────────────────────────────────────────────

#[test]
fn a_mismatch_retries_only_on_a_target_not_yet_found_mismatched() {
    let (a, b, c) = (("a", 80), ("b", 80), ("a", 81));

    // One backend, or an upstream with nowhere else to go.
    assert!(!MismatchedTargets::default().permit_retry(true, None, None));
    assert!(!MismatchedTargets::default().permit_retry(true, Some(a), None));

    let mut seen = MismatchedTargets::default();
    assert!(seen.permit_retry(true, Some(a), Some(b)));
    assert!(seen.permit_retry(true, Some(b), Some(c)));
    assert!(!seen.permit_retry(true, Some(c), Some(a)));

    // A connect failure may repeat its own target, never a mismatched one.
    let mut seen = MismatchedTargets::default();
    assert!(seen.permit_retry(false, None, None));
    assert!(seen.permit_retry(false, Some(a), None));
    assert!(seen.permit_retry(true, Some(a), Some(b)));
    assert!(seen.permit_retry(false, Some(b), None));
    assert!(!seen.permit_retry(false, Some(b), Some(a)));
}

// ── Real dials ────────────────────────────────────────────────────────────

#[derive(Clone, Copy)]
enum Peer {
    Http1,
    Closes,
    Silent,
    Http2,
}

async fn spawn_peer(peer: Peer) -> u16 {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind peer");
    let port = listener.local_addr().expect("peer address").port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut sink = [0u8; 1024];
                match peer {
                    Peer::Http1 => {
                        let answer = b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n";
                        let _ = stream.write_all(answer).await;
                        while matches!(stream.read(&mut sink).await, Ok(len) if len > 0) {}
                    }
                    Peer::Closes => {
                        let _ = stream.read(&mut sink).await;
                    }
                    Peer::Silent => {
                        while matches!(stream.read(&mut sink).await, Ok(len) if len > 0) {}
                    }
                    Peer::Http2 => {
                        if let Ok(mut connection) = h2::server::handshake(stream).await {
                            while connection.accept().await.is_some() {}
                        }
                    }
                }
            });
        }
    });
    port
}

async fn dial(verdict: ProtocolSupport, port: u16) -> (Option<GrpcProxyError>, ProtocolSupport) {
    let proxy = proxy("http", port);
    let key = capability_key(&proxy);
    let registry = Arc::new(registry(&key, verdict));
    let pool = GrpcConnectionPool::default();
    pool.attach_backend_capabilities(Arc::clone(&registry));
    let error = pool.get_sender(&proxy).await.err();
    (error, h2c_verdict(&registry, &key))
}

#[tokio::test]
async fn request_dials_attribute_each_peer_by_its_recorded_verdict() {
    for (peer, unproven_kind) in [
        (Peer::Http1, Kind::ProtocolMismatch),
        (Peer::Closes, Kind::ProtocolUnproven),
        (Peer::Silent, Kind::ProtocolUnproven),
    ] {
        let port = spawn_peer(peer).await;
        for verdict in [UNKNOWN, UNSUPPORTED] {
            let (error, after) = dial(verdict, port).await;
            let error = error.expect("the peer does not speak HTTP/2");
            assert_eq!(kind_of(&error), Some(unproven_kind), "{error}");
            assert_eq!(after, verdict);
        }

        let (error, _) = dial(SUPPORTED, port).await;
        let error = error.expect("the peer does not speak HTTP/2");
        assert!(!error.is_protocol_mismatch(), "{error}");
        assert_ne!(
            classify_grpc_proxy_error(&error),
            ErrorClass::DispatchPolicyRejected,
            "a proven target that stops speaking HTTP/2 has failed: {error}"
        );
    }
}

#[tokio::test]
async fn a_completed_request_dial_proves_the_target() {
    let port = spawn_peer(Peer::Http2).await;
    for verdict in [UNKNOWN, UNSUPPORTED, SUPPORTED] {
        let (error, after) = dial(verdict, port).await;
        assert!(error.is_none(), "{error:?}");
        assert_eq!(after, SUPPORTED);
    }
}

#[tokio::test]
async fn a_refused_connection_is_charged_whatever_the_verdict() {
    // Bound but not listening, so connections are refused.
    let held = tokio::net::TcpSocket::bind_test("127.0.0.1:0").expect("refused port");
    let port = held.local_addr().expect("refused address").port();
    for verdict in [UNKNOWN, UNSUPPORTED, SUPPORTED] {
        let (error, after) = dial(verdict, port).await;
        let error = error.expect("nothing listens");
        assert_eq!(kind_of(&error), Some(Kind::Connect), "{error}");
        assert_eq!(after, verdict);
    }
}
