//! Attribution of a request whose protocol the backend does not speak: whom a
//! failed HTTP/2 establishment counts against, how the capability verdict it
//! rests on changes over time, and which retries are allowed.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::scaffolding::port_registry::TestSocket;
use ferrum_edge::config::EnvConfig;
use ferrum_edge::config::types::{
    GatewayConfig, LoadBalancerAlgorithm, Proxy, Upstream, UpstreamTarget, default_namespace,
};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::load_balancer::LoadBalancerCache;
use ferrum_edge::pool::ShareablePoolCreateError;
use ferrum_edge::proxy::ProxyState;
use ferrum_edge::proxy::backend_capabilities::{
    BackendCapabilityRecord, BackendCapabilityRegistry, GRPC_PROTOCOL_CHANGE_GRACE,
    GRPC_PROTOCOL_CHANGE_WINDOW, GrpcTransport, GrpcTransportCapabilities, PlainHttpCapabilities,
    ProtocolSupport, capability_key, capability_key_for_proxy_target,
};
use ferrum_edge::proxy::grpc_proxy::{
    GrpcBackendUnavailableKind as Kind, GrpcConnectionPool, GrpcProxyError,
    attribute_grpc_establishment_failure, grpc_status, h2c_verdict_after_failed_probe,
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
    let mut first_probe = empty.begin_probe_commit(KEY);
    empty.confirm_grpc_transport(KEY, GrpcTransport::H2c);
    assert!(empty.get_by_key(KEY).is_none());
    assert!(first_probe.commit(record(UNSUPPORTED)).is_committed());
    assert!(
        !empty.grpc_transport_is_proven(KEY, GrpcTransport::H2c),
        "a recorded verdict takes precedence over an older proof"
    );
}

#[test]
fn a_removed_target_leaves_no_contradiction_behind() {
    let registry = registry(KEY, SUPPORTED);
    let start = Instant::now();
    assert!(registry.grpc_protocol_change_is_charged(KEY, GrpcTransport::H2c, start));
    registry.retain_keys(&HashSet::new());
    registry.drop_unserved_grpc_proofs(&HashSet::new(), std::iter::empty());
    assert!(registry.get_by_key(KEY).is_none());

    // The same target, configured again, starts with a full grace period.
    registry.upsert(KEY.to_string(), record(SUPPORTED));
    assert!(registry.grpc_protocol_change_is_charged(
        KEY,
        GrpcTransport::H2c,
        start + GRPC_PROTOCOL_CHANGE_GRACE
    ));
}

// ── Targets without a record ──────────────────────────────────────────────

const ADDRESS: (&str, u16) = ("backend.test", 80);

fn proven_without_record() -> BackendCapabilityRegistry {
    let registry = BackendCapabilityRegistry::new();
    registry.confirm_grpc_transport(KEY, GrpcTransport::H2c);
    assert!(registry.get_by_key(KEY).is_none());
    registry
}

fn is_proven(registry: &BackendCapabilityRegistry) -> bool {
    registry.grpc_transport_is_proven(KEY, GrpcTransport::H2c)
}

#[test]
fn a_target_without_a_record_is_charged_and_downgraded_like_a_recorded_one() {
    let registry = proven_without_record();
    assert!(is_proven(&registry));
    assert!(
        !registry.grpc_transport_is_proven(KEY, GrpcTransport::H2Tls),
        "only the transport that completed is proven"
    );

    let start = Instant::now();
    let charged = |after: Duration| {
        registry.grpc_protocol_change_is_charged(KEY, GrpcTransport::H2c, start + after)
    };
    assert!(charged(Duration::ZERO));
    assert!(!charged(GRPC_PROTOCOL_CHANGE_GRACE));
    assert!(!is_proven(&registry), "the target changed protocol");
    assert!(registry.get_by_key(KEY).is_none());

    registry.confirm_grpc_transport(KEY, GrpcTransport::H2c);
    assert!(is_proven(&registry), "and can prove itself again");
}

#[test]
fn a_proof_lasts_as_long_as_the_target_is_served() {
    let registry = proven_without_record();
    // Every capability refresh, so every config reload, runs both steps.
    let refresh = |enrolled: &[&str], served: &[(&str, u16)]| {
        let enrolled: HashSet<String> = enrolled.iter().map(|key| key.to_string()).collect();
        registry.retain_keys(&enrolled);
        registry.drop_unserved_grpc_proofs(&enrolled, served.iter().copied());
    };

    refresh(&[], &[("other.test", 80), ADDRESS]);
    assert!(is_proven(&registry), "a discovered target in the balancer");
    refresh(&[KEY], &[]);
    assert!(is_proven(&registry), "an enrolled target not probed yet");
    refresh(&[], &[("backend.test", 81), ("other.test", 80)]);
    assert!(!is_proven(&registry), "a target that nothing serves");
}

#[test]
fn a_verdict_outlives_the_record_of_a_target_that_stays_in_use() {
    for (verdict, proven) in [(SUPPORTED, true), (UNSUPPORTED, false), (UNKNOWN, true)] {
        // The older proof must not come back behind a recorded `Unsupported`.
        let registry = proven_without_record();
        registry.upsert(KEY.to_string(), record(verdict));
        registry.retain_keys(&HashSet::new());
        registry.drop_unserved_grpc_proofs(&HashSet::new(), std::iter::once(ADDRESS));
        assert!(registry.get_by_key(KEY).is_none());
        assert_eq!(is_proven(&registry), proven, "{verdict:?}");
    }
}

#[test]
fn a_withdrawn_target_loses_its_proof_unless_it_is_still_served() {
    let withdraw = |registry: &BackendCapabilityRegistry, served: &[(&str, u16)]| {
        registry.forget_withdrawn_grpc_targets(std::iter::once(ADDRESS), served.iter().copied());
    };

    let registry = proven_without_record();
    withdraw(&registry, &[("other.test", 80), ADDRESS]);
    assert!(is_proven(&registry));
    withdraw(&registry, &[("other.test", 80)]);
    assert!(!is_proven(&registry));

    // A request-path downgrade of another protocol can have left a record.
    let registry = self::registry(KEY, SUPPORTED);
    withdraw(&registry, &[]);
    assert!(!is_proven(&registry));
    let kept = registry.get_by_key(KEY).expect("the record stays");
    assert_eq!(kept.plain_http.h2_tls, SUPPORTED);
}

fn target(host: &str, port: u16, tags: &[(&str, &str)]) -> UpstreamTarget {
    UpstreamTarget {
        host: host.to_string(),
        port,
        service_port_policy_key: None,
        weight: 1,
        tags: tags
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect::<HashMap<_, _>>(),
        locality: None,
        path: None,
    }
}

fn upstream(id: &str, ports: &[u16]) -> Upstream {
    serde_json::from_value(json!({
        "id": id,
        "algorithm": "round_robin",
        "targets": ports
            .iter()
            .map(|port| json!({"host": "127.0.0.1", "port": port}))
            .collect::<Vec<_>>(),
    }))
    .expect("valid upstream")
}

#[test]
fn a_config_reload_keeps_discovered_targets_among_the_selectable_ones() {
    let config = GatewayConfig {
        upstreams: vec![upstream("discovered", &[1]), upstream("edited", &[2])],
        ..GatewayConfig::default()
    };
    let cache = LoadBalancerCache::new(&config);
    cache.update_targets(
        &default_namespace(),
        "discovered",
        vec![target("127.0.0.1", 1, &[]), target("10.0.0.9", 8080, &[])],
        LoadBalancerAlgorithm::RoundRobin,
        None,
    );
    // Another upstream changed, so the authored targets are applied again.
    let edited = upstream("edited", &[3]);
    let reloaded = GatewayConfig {
        upstreams: vec![upstream("discovered", &[1]), edited.clone()],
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
    Resets,
    Silent,
    Http2,
}

async fn spawn_peer(peer: Peer) -> u16 {
    spawn_changing_peer(peer).await.0
}

/// A peer that behaves as the sender last said, per accepted connection.
async fn spawn_changing_peer(peer: Peer) -> (u16, tokio::sync::watch::Sender<Peer>) {
    let (behavior, current) = tokio::sync::watch::channel(peer);
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind peer");
    let port = listener.local_addr().expect("peer address").port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let peer = *current.borrow();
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
                    Peer::Resets => {
                        let _ = stream.read(&mut sink).await;
                        let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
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
    (port, behavior)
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

/// A request dial on a pool of its own, so no earlier connection is reused.
async fn dial_with(registry: &Arc<BackendCapabilityRegistry>, port: u16) -> Option<GrpcProxyError> {
    let pool = GrpcConnectionPool::default();
    pool.attach_backend_capabilities(Arc::clone(registry));
    pool.get_sender(&proxy("http", port)).await.err()
}

#[tokio::test]
async fn a_completed_dial_makes_a_target_without_a_record_accountable() {
    for broken in [Peer::Resets, Peer::Closes, Peer::Silent] {
        let (port, behavior) = spawn_changing_peer(broken).await;
        let registry = Arc::new(BackendCapabilityRegistry::new());

        let error = dial_with(&registry, port).await.expect("no HTTP/2 yet");
        assert_eq!(kind_of(&error), Some(Kind::ProtocolUnproven), "{error}");

        behavior.send_replace(Peer::Http2);
        assert!(dial_with(&registry, port).await.is_none());

        // A reload while the target is still served.
        registry.retain_keys(&HashSet::new());
        registry.drop_unserved_grpc_proofs(&HashSet::new(), std::iter::once(("127.0.0.1", port)));

        behavior.send_replace(broken);
        let error = dial_with(&registry, port).await.expect("broken again");
        assert_ne!(
            classify_grpc_proxy_error(&error),
            ErrorClass::DispatchPolicyRejected,
            "a proven target that stops completing HTTP/2 has failed: {error}"
        );
    }
}

// ── Capability probes ─────────────────────────────────────────────────────

#[test]
fn only_an_answer_in_another_protocol_downgrades_a_proven_target() {
    let failed = |kind| GrpcProxyError::backend_unavailable(kind, "failed".into());
    for previous in [SUPPORTED, UNSUPPORTED, UNKNOWN] {
        assert_eq!(
            h2c_verdict_after_failed_probe(previous, &failed(Kind::ProtocolMismatch)),
            UNSUPPORTED
        );
        // The peer sent SETTINGS, or was never reached: no evidence either way.
        for kind in [Kind::H2cHandshake, Kind::Connect, Kind::DnsResolution] {
            assert_eq!(
                h2c_verdict_after_failed_probe(previous, &failed(kind)),
                previous,
                "{kind:?}"
            );
        }
    }
    for (previous, expected) in [
        (SUPPORTED, SUPPORTED),
        (UNSUPPORTED, UNSUPPORTED),
        (UNKNOWN, UNSUPPORTED),
    ] {
        assert_eq!(
            h2c_verdict_after_failed_probe(previous, &failed(Kind::ProtocolUnproven)),
            expected
        );
    }
}

/// A gateway with one direct route to `port` and a route to an upstream whose
/// only authored target is the same address.
fn gateway_state(port: u16) -> ProxyState {
    let _ = crate::ring_provider::provider().install_default();
    let mut config: GatewayConfig = serde_json::from_value(json!({
        "version": "1",
        "proxies": [
            {
                "id": "direct",
                "listen_path": "/direct",
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": port,
                "backend_connect_timeout_ms": 2000,
            },
            {
                "id": "discovered",
                "listen_path": "/discovered",
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": port,
                "backend_connect_timeout_ms": 2000,
                "upstream_id": "discovered",
            },
        ],
        "consumers": [],
        "upstreams": [{
            "id": "discovered",
            "algorithm": "round_robin",
            "targets": [{"host": "127.0.0.1", "port": port}],
        }],
        "plugin_configs": [],
    }))
    .expect("gateway config");
    config.normalize_fields();
    let env = EnvConfig {
        pool_warmup_enabled: false,
        ..EnvConfig::default()
    };
    // `ProxyState::new` starts no capability refresh; the test owns it.
    ProxyState::new(config, DnsCache::new(DnsConfig::default()), env, None, None)
        .expect("proxy state")
        .0
}

#[tokio::test]
async fn a_refresh_during_an_outage_keeps_the_proof() {
    for (peer, earlier, expected) in [
        (Peer::Closes, Some(SUPPORTED), SUPPORTED),
        (Peer::Resets, Some(SUPPORTED), SUPPORTED),
        (Peer::Http1, Some(SUPPORTED), UNSUPPORTED),
        (Peer::Closes, None, UNSUPPORTED),
        (Peer::Http2, Some(UNSUPPORTED), SUPPORTED),
    ] {
        let state = gateway_state(spawn_peer(peer).await);
        let registry = &state.backend_capabilities;
        let key = capability_key(&state.config.load().proxies[0]);
        if let Some(earlier) = earlier {
            registry.upsert(key.clone(), record(earlier));
        }
        state.refresh_backend_capabilities().await;
        assert_eq!(h2c_verdict(registry, &key), expected);
    }
}

#[tokio::test]
async fn a_first_probe_during_an_outage_keeps_what_a_request_dial_proved() {
    let state = gateway_state(spawn_peer(Peer::Resets).await);
    let registry = &state.backend_capabilities;
    let key = capability_key(&state.config.load().proxies[0]);
    registry.confirm_grpc_transport(&key, GrpcTransport::H2c);
    assert!(registry.get_by_key(&key).is_none());

    state.refresh_backend_capabilities().await;
    assert_eq!(h2c_verdict(registry, &key), SUPPORTED);
}

#[tokio::test]
async fn a_refresh_keeps_the_proof_of_served_targets_it_does_not_probe() {
    let port = spawn_peer(Peer::Http1).await;
    let state = gateway_state(port);
    let registry = &state.backend_capabilities;
    let proxy = state.config.load().proxies[1].clone();

    let authored = target("127.0.0.1", port, &[]);
    let discovered = target("10.0.0.9", 8080, &[]);
    let cross_cluster = target(
        "10.0.0.10",
        8080,
        &[("mesh.hbone", "true"), ("mesh.cross_cluster", "true")],
    );
    let publish = |targets: Vec<UpstreamTarget>| {
        state.load_balancer_cache.update_targets(
            &default_namespace(),
            "discovered",
            targets,
            LoadBalancerAlgorithm::RoundRobin,
            None,
        );
    };
    let unprobed = [discovered.clone(), cross_cluster.clone()]
        .map(|target| capability_key_for_proxy_target(&proxy, Some(&target)));
    let proven = || {
        unprobed
            .each_ref()
            .map(|key| registry.grpc_transport_is_proven(key, GrpcTransport::H2c))
    };

    publish(vec![authored.clone(), discovered, cross_cluster]);
    for key in &unprobed {
        registry.confirm_grpc_transport(key, GrpcTransport::H2c);
    }
    state.refresh_backend_capabilities().await;
    assert_eq!(proven(), [true, true]);
    for key in &unprobed {
        assert!(registry.get_by_key(key).is_none(), "{key} was probed");
    }

    publish(vec![authored]);
    state.refresh_backend_capabilities().await;
    assert_eq!(proven(), [false, false]);
}
