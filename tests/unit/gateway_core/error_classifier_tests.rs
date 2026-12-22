//! Unit tests for the HTTP/2-pool and HTTP/3 error classifiers introduced to
//! close audit gaps #2 and #3. These ensure operators see a populated
//! `error_class` in the transaction log for failures on both backend paths.
//!
//! These tests deliberately construct the pool error variants with a *typed*
//! source where possible, so classification verifies the source-chain walk
//! rather than string heuristics. The string-fallback path is also covered
//! with `source: None` variants — production paths always populate a source,
//! but the fallback keeps classification meaningful for hand-rolled tests and
//! rare future wrappers that can't surface a typed cause.

use ferrum_edge::proxy::hbone_pool::HbonePoolError;
use ferrum_edge::proxy::http2_pool::{
    BackendUnavailableSource, Http2PoolError, InternalSource, classify_http2_pool_error,
};
use ferrum_edge::proxy::unix_backend::UnixBackendError;
use ferrum_edge::retry::{
    ErrorClass, classify_boxed_setup_error, request_reached_wire, transport_failure_reached_wire,
};
use std::io;

// ── HTTP/2 pool classifier — typed source chain ─────────────────────────

#[test]
fn test_h2_pool_typed_io_connection_refused() {
    // Typed io::Error with ErrorKind::ConnectionRefused — classification
    // must NOT depend on the message wording.
    let io_err = io::Error::new(io::ErrorKind::ConnectionRefused, "unrelated wording");
    let err = Http2PoolError::BackendUnavailable {
        message: "the backend was unreachable for reasons".to_string(),
        source: Some(BackendUnavailableSource::Io(io_err)),
    };
    assert_eq!(
        classify_http2_pool_error(&err),
        ErrorClass::ConnectionRefused
    );
}

#[test]
fn test_h2_pool_typed_io_connection_reset_classifies_as_connection_refused() {
    // The HTTP/2 pool is a pure connection-establishment layer — every
    // io error it surfaces is pre-wire. A SYN-RST'd connect attempt
    // produces io::ErrorKind::ConnectionReset, which would normally
    // classify as `ConnectionReset` (post-wire under the unified
    // `request_reached_wire` boundary). Inside the H2 pool we collapse
    // it to `ConnectionRefused` so `retry_on_connect_failure` fires.
    let io_err = io::Error::new(io::ErrorKind::ConnectionReset, "peer hung up");
    let err = Http2PoolError::BackendUnavailable {
        message: "opaque message with no hint".to_string(),
        source: Some(BackendUnavailableSource::Io(io_err)),
    };
    assert_eq!(
        classify_http2_pool_error(&err),
        ErrorClass::ConnectionRefused,
        "H2 pool RST is connect-phase — must collapse to ConnectionRefused, not ConnectionReset"
    );
}

#[test]
fn test_h2_pool_typed_io_broken_pipe() {
    let io_err = io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed");
    let err = Http2PoolError::BackendUnavailable {
        message: "".to_string(),
        source: Some(BackendUnavailableSource::Io(io_err)),
    };
    assert_eq!(
        classify_http2_pool_error(&err),
        ErrorClass::ConnectionClosed
    );
}

#[test]
fn test_h2_pool_typed_io_connection_aborted_is_closed() {
    let io_err = io::Error::new(io::ErrorKind::ConnectionAborted, "aborted mid-handshake");
    let err = Http2PoolError::BackendUnavailable {
        message: "".to_string(),
        source: Some(BackendUnavailableSource::Io(io_err)),
    };
    assert_eq!(
        classify_http2_pool_error(&err),
        ErrorClass::ConnectionClosed
    );
}

#[test]
fn test_h2_pool_typed_io_timeout_in_backend_unavailable_is_connect_timeout() {
    // The HTTP/2 pool is connect-phase only — it doesn't read frames or
    // forward requests, it just establishes the connection. So an
    // io::ErrorKind::TimedOut surfaced via BackendUnavailable is a
    // connect-phase timeout (e.g., TLS handshake stalled), not a
    // read/write timeout. Classify as ConnectionTimeout so the unified
    // `request_reached_wire` boundary correctly treats this as pre-wire
    // and fires `retry_on_connect_failure`.
    let io_err = io::Error::new(io::ErrorKind::TimedOut, "tls handshake stalled");
    let err = Http2PoolError::BackendUnavailable {
        message: "".to_string(),
        source: Some(BackendUnavailableSource::Io(io_err)),
    };
    assert_eq!(
        classify_http2_pool_error(&err),
        ErrorClass::ConnectionTimeout,
        "H2 pool timeouts are connect-phase — must classify as ConnectionTimeout, not ReadWriteTimeout"
    );
}

#[test]
fn test_h2_pool_typed_timeout_variant_is_connection_timeout() {
    // BackendTimeout variant with typed TimedOut source — this IS a
    // connect timeout, so we want ConnectionTimeout not ReadWriteTimeout.
    let io_err = io::Error::new(io::ErrorKind::TimedOut, "connect timed out");
    let err = Http2PoolError::BackendTimeout {
        message: "Connect timeout after 5s".to_string(),
        source: Some(io_err),
    };
    assert_eq!(
        classify_http2_pool_error(&err),
        ErrorClass::ConnectionTimeout
    );
}

#[test]
fn test_h2_pool_typed_eaddrnotavail_is_port_exhaustion() {
    // EADDRNOTAVAIL appears as raw_os_error(99) on Linux, 49 on BSD/macOS,
    // 10049 on Windows. Any of them in the typed chain should win.
    for raw in [99, 49, 10049] {
        let io_err = io::Error::from_raw_os_error(raw);
        let err = Http2PoolError::BackendUnavailable {
            message: "an attempted connection".to_string(),
            source: Some(BackendUnavailableSource::Io(io_err)),
        };
        assert_eq!(
            classify_http2_pool_error(&err),
            ErrorClass::PortExhaustion,
            "raw_os_error({raw}) should classify as PortExhaustion"
        );
    }
}

#[test]
fn test_h2_pool_typed_tls_source_is_tls_error() {
    // TLS handshake failure surfaced as an io::Error wrapper (what
    // tokio_rustls returns on most paths). The Tls variant marks this
    // explicitly even if the underlying ErrorKind is Other.
    let io_err = io::Error::other("handshake failure: bad cert");
    let err = Http2PoolError::BackendUnavailable {
        message: "TLS handshake failed".to_string(),
        source: Some(BackendUnavailableSource::Tls(io_err)),
    };
    // The io::Error carries no typed kind that our chain recognises, so we
    // fall through to the string fallback — which catches "tls/handshake".
    assert_eq!(classify_http2_pool_error(&err), ErrorClass::TlsError);
}

#[test]
fn test_h2_pool_tls_marker_with_connection_reset_is_tls_error_not_refused() {
    // Construction site already marked this as TLS. A RST during the
    // handshake (plaintext origin answering ClientHello) must not collapse
    // to ConnectionRefused.
    let io_err = io::Error::new(
        io::ErrorKind::ConnectionReset,
        rustls::Error::HandshakeNotComplete,
    );
    let err = Http2PoolError::BackendUnavailable {
        message: "TLS handshake failed".to_string(),
        source: Some(BackendUnavailableSource::Tls(io_err)),
    };
    let class = classify_http2_pool_error(&err);
    assert_eq!(class, ErrorClass::TlsError);
    assert!(
        !request_reached_wire(class),
        "TlsError stays pre-wire, so retry_on_connect_failure is unchanged \
         versus the previous ConnectionRefused label"
    );
}

#[test]
fn test_h2_pool_io_reset_wrapping_rustls_is_tls_error_not_refused() {
    // rustls lives in io::Error::get_ref(), not source(). A SYN-RST
    // with the same ErrorKind and no rustls payload still collapses to
    // ConnectionRefused.
    let io_err = io::Error::new(
        io::ErrorKind::ConnectionReset,
        rustls::Error::HandshakeNotComplete,
    );
    let err = Http2PoolError::BackendUnavailable {
        message: "opaque".to_string(),
        source: Some(BackendUnavailableSource::Io(io_err)),
    };
    assert_eq!(classify_http2_pool_error(&err), ErrorClass::TlsError);
}

#[test]
fn test_h2_pool_dns_marker_classifies_as_dns_lookup() {
    // DNS resolution marker — no concrete typed source.
    let err = Http2PoolError::BackendUnavailable {
        message: "unrelated message".to_string(),
        source: Some(BackendUnavailableSource::Dns),
    };
    assert_eq!(classify_http2_pool_error(&err), ErrorClass::DnsLookupError);
}

#[test]
fn test_h2_pool_invalid_dns_name_marker_classifies_as_dns_lookup() {
    let err = Http2PoolError::BackendUnavailable {
        message: "unrelated message".to_string(),
        source: Some(BackendUnavailableSource::InvalidDnsName),
    };
    assert_eq!(classify_http2_pool_error(&err), ErrorClass::DnsLookupError);
}

#[test]
fn test_h2_pool_error_source_chain_is_walkable() {
    // Confirm std::error::Error::source() exposes the typed chain so
    // external consumers (tracing, anyhow) can walk to the root cause.
    let io_err = io::Error::new(io::ErrorKind::ConnectionRefused, "nope");
    let err: Http2PoolError = Http2PoolError::BackendUnavailable {
        message: "wrapped".to_string(),
        source: Some(BackendUnavailableSource::Io(io_err)),
    };
    let src = std::error::Error::source(&err as &dyn std::error::Error)
        .expect("source should be populated");
    let inner = src.source().expect("inner io::Error should be exposed");
    let io_ref = inner
        .downcast_ref::<std::io::Error>()
        .expect("inner must downcast to io::Error");
    assert_eq!(io_ref.kind(), io::ErrorKind::ConnectionRefused);
}

// ── HTTP/2 pool classifier — string fallback (source: None) ─────────────
//
// These tests lock in the fallback behaviour for hand-constructed errors
// that intentionally omit a typed source. Production paths never hit this
// branch; it exists so synthetic test errors stay classifiable.

#[test]
fn test_h2_pool_backend_timeout_string_fallback_connect() {
    let err = Http2PoolError::BackendTimeout {
        message: "Connect timeout after 5s".to_string(),
        source: None,
    };
    assert_eq!(
        classify_http2_pool_error(&err),
        ErrorClass::ConnectionTimeout
    );
}

#[test]
fn test_h2_pool_backend_timeout_string_fallback_read() {
    let err = Http2PoolError::BackendTimeout {
        message: "Read timed out".to_string(),
        source: None,
    };
    assert_eq!(
        classify_http2_pool_error(&err),
        ErrorClass::ReadWriteTimeout
    );
}

#[test]
fn test_h2_pool_backend_unavailable_string_fallback_port_exhaustion() {
    let err = Http2PoolError::BackendUnavailable {
        message: "bind: address not available (os error 49)".to_string(),
        source: None,
    };
    assert_eq!(classify_http2_pool_error(&err), ErrorClass::PortExhaustion);
}

#[test]
fn test_h2_pool_backend_unavailable_string_fallback_dns() {
    let err = Http2PoolError::BackendUnavailable {
        message: "DNS resolution failed for api.example.com".to_string(),
        source: None,
    };
    assert_eq!(classify_http2_pool_error(&err), ErrorClass::DnsLookupError);
}

#[test]
fn test_h2_pool_backend_unavailable_string_fallback_tls() {
    let err = Http2PoolError::BackendUnavailable {
        message: "TLS handshake failed: unknown certificate".to_string(),
        source: None,
    };
    assert_eq!(classify_http2_pool_error(&err), ErrorClass::TlsError);
}

#[test]
fn test_h2_pool_backend_unavailable_string_fallback_refused() {
    let err = Http2PoolError::BackendUnavailable {
        message: "connection refused".to_string(),
        source: None,
    };
    assert_eq!(
        classify_http2_pool_error(&err),
        ErrorClass::ConnectionRefused
    );
}

#[test]
fn test_h2_pool_backend_unavailable_string_fallback_reset() {
    let err = Http2PoolError::BackendUnavailable {
        message: "connection reset by peer".to_string(),
        source: None,
    };
    assert_eq!(classify_http2_pool_error(&err), ErrorClass::ConnectionReset);
}

#[test]
fn test_h2_pool_backend_unavailable_string_fallback_broken_pipe() {
    let err = Http2PoolError::BackendUnavailable {
        message: "broken pipe".to_string(),
        source: None,
    };
    assert_eq!(
        classify_http2_pool_error(&err),
        ErrorClass::ConnectionClosed
    );
}

#[test]
fn test_h2_pool_backend_unavailable_string_fallback_goaway() {
    let err = Http2PoolError::BackendUnavailable {
        message: "received GOAWAY frame".to_string(),
        source: None,
    };
    assert_eq!(classify_http2_pool_error(&err), ErrorClass::ProtocolError);
}

#[test]
fn test_h2_pool_internal_unknown_classifies_as_pool_error() {
    let err = Http2PoolError::Internal {
        message: "unclassifiable internal pool state".to_string(),
        source: Some(InternalSource::Message(
            "some config-time helper error".to_string(),
        )),
    };
    assert_eq!(
        classify_http2_pool_error(&err),
        ErrorClass::ConnectionPoolError
    );
}

#[test]
fn test_h2_pool_internal_io_propagates_through_chain() {
    // An Internal error with a typed io::Error source (e.g. PEM file read
    // failure) — the outer variant is Internal so classification stays at
    // ConnectionPoolError (this is a config/setup bug, not a transient
    // network issue), but the source chain is still walkable for logs.
    let io_err = io::Error::new(io::ErrorKind::NotFound, "cert file missing");
    let err = Http2PoolError::Internal {
        message: "Failed to read client cert".to_string(),
        source: Some(InternalSource::Io(io_err)),
    };
    assert_eq!(
        classify_http2_pool_error(&err),
        ErrorClass::ConnectionPoolError
    );
    // Source chain must still be walkable.
    let chain_has_io = std::error::Error::source(&err as &dyn std::error::Error)
        .and_then(|s| s.source())
        .and_then(|s| s.downcast_ref::<std::io::Error>())
        .is_some();
    assert!(chain_has_io, "Internal::Io source chain must be walkable");
}

// ── HTTP/3 classifier ────────────────────────────────────────────────────

use ferrum_edge::http3::client::classify_http3_error;

#[test]
fn test_h3_quinn_timeout() {
    let err = quinn::ConnectionError::TimedOut;
    assert_eq!(classify_http3_error(&err), ErrorClass::ConnectionTimeout);
}

#[test]
fn test_h3_quinn_reset() {
    let err = quinn::ConnectionError::Reset;
    assert_eq!(classify_http3_error(&err), ErrorClass::ConnectionReset);
}

#[test]
fn test_h3_quinn_locally_closed() {
    let err = quinn::ConnectionError::LocallyClosed;
    assert_eq!(classify_http3_error(&err), ErrorClass::ConnectionClosed);
}

#[test]
fn test_h3_io_unexpected_eof_is_connection_closed() {
    let err = io::Error::new(io::ErrorKind::UnexpectedEof, "failed to fill whole buffer");
    assert_eq!(classify_http3_error(&err), ErrorClass::ConnectionClosed);
}

#[test]
fn test_h3_quinn_version_mismatch() {
    let err = quinn::ConnectionError::VersionMismatch;
    assert_eq!(classify_http3_error(&err), ErrorClass::ProtocolError);
}

/// The backend's own error code for one request stream decides the class, and
/// only a code that reports a fault is evidence against the backend's cached
/// HTTP/3 capability.
#[test]
fn test_h3_backend_stream_termination_class_follows_the_code() {
    use ferrum_edge::_test_support::h3_stream_termination_for_test;

    for (code, class, is_capability_evidence) in [
        // H3_REQUEST_REJECTED: not processed.
        (0x10b, ErrorClass::ConnectionPoolError, false),
        // H3_NO_ERROR, and codes HTTP/3 does not define: a dropped QUIC stream,
        // a reserved code, an application's own code.
        (0x100, ErrorClass::GracefulRemoteClose, false),
        (0x0, ErrorClass::GracefulRemoteClose, false),
        (0x21, ErrorClass::GracefulRemoteClose, false),
        (0x111, ErrorClass::GracefulRemoteClose, false),
        // H3_GENERAL_PROTOCOL_ERROR, H3_INTERNAL_ERROR, H3_REQUEST_CANCELLED,
        // H3_MESSAGE_ERROR, H3_VERSION_FALLBACK.
        (0x101, ErrorClass::ProtocolError, true),
        (0x102, ErrorClass::ProtocolError, true),
        (0x10c, ErrorClass::ProtocolError, true),
        (0x10e, ErrorClass::ProtocolError, true),
        (0x110, ErrorClass::ProtocolError, true),
        // H3_DATAGRAM_ERROR, QPACK_DECOMPRESSION_FAILED.
        (0x33, ErrorClass::ProtocolError, true),
        (0x200, ErrorClass::ProtocolError, true),
    ] {
        assert_eq!(
            h3_stream_termination_for_test(code),
            (class, is_capability_evidence),
            "code {code:#x}"
        );
    }
}

#[test]
fn test_h3_quinn_cids_exhausted() {
    let err = quinn::ConnectionError::CidsExhausted;
    assert_eq!(classify_http3_error(&err), ErrorClass::ConnectionPoolError);
}

#[test]
fn test_h3_fallback_string_tls() {
    // Simulate an anyhow-wrapped h3 error with a TLS message, which won't
    // downcast to a typed quinn variant — classifier should fall back to
    // string heuristics.
    let err: Box<dyn std::error::Error + Send + Sync> =
        "rustls handshake failed: bad certificate".into();
    assert_eq!(classify_http3_error(err.as_ref()), ErrorClass::TlsError);
}

#[test]
fn test_h3_fallback_string_timeout() {
    let err: Box<dyn std::error::Error + Send + Sync> = "read timed out waiting for frame".into();
    assert_eq!(
        classify_http3_error(err.as_ref()),
        ErrorClass::ReadWriteTimeout
    );
}

#[test]
fn test_h3_fallback_string_goaway() {
    let err: Box<dyn std::error::Error + Send + Sync> =
        "received GOAWAY from server, closing stream".into();
    assert_eq!(
        classify_http3_error(err.as_ref()),
        ErrorClass::ProtocolError
    );
}

#[test]
fn test_h3_fallback_string_port_exhaustion() {
    let err: Box<dyn std::error::Error + Send + Sync> =
        "bind: address not available (os error 99)".into();
    assert_eq!(
        classify_http3_error(err.as_ref()),
        ErrorClass::PortExhaustion
    );
}

// Regression: before narrowing, the fallback classifier matched the bare
// substring "stream" and would mislabel upstream-selection/backend
// failures (which typically embed "upstream" in the error text) as
// `ProtocolError`. Keep the `stream`-adjacent matches anchored to
// tokens h3/quinn actually emit so load-balancer failures don't bleed
// into H3 protocol-error metrics.
#[test]
fn test_h3_fallback_upstream_is_not_protocol_error() {
    let err: Box<dyn std::error::Error + Send + Sync> =
        "No healthy targets for upstream some-upstream-id".into();
    assert_eq!(
        classify_http3_error(err.as_ref()),
        ErrorClass::RequestError,
        "upstream-selection text must not match the 'stream' branch"
    );

    let err2: Box<dyn std::error::Error + Send + Sync> = "upstream target connection failed".into();
    assert_eq!(
        classify_http3_error(err2.as_ref()),
        ErrorClass::RequestError,
        "upstream failure must not match the 'stream' branch"
    );
}

#[test]
fn test_h3_fallback_stream_protocol_markers_still_match() {
    // Verify the narrowed matchers still catch the real H3/QUIC stream-
    // protocol signals: reset_stream, stream id, stream closed, h3::,
    // quic — none of which overlap with "upstream".
    for msg in [
        "received RESET_STREAM frame",
        "stream id 42 already in use",
        "stream_id overflow",
        "stream_closed by peer",
        "stream closed with error",
        "h3::Error: bad frame",
        "quic transport error",
    ] {
        let err: Box<dyn std::error::Error + Send + Sync> = msg.into();
        assert_eq!(
            classify_http3_error(err.as_ref()),
            ErrorClass::ProtocolError,
            "expected ProtocolError for {msg:?}"
        );
    }
}

// Fallback-string cases the H3 pool's anyhow-wrapped quinn/h3 errors reach,
// with the pre-wire/post-wire boundary each class implies. Moved from the
// proxy-core inline tests, which reached this classifier through a thin
// wrapper.
#[test]
fn test_h3_fallback_classes_and_wire_boundary() {
    for (msg, expected, reached_wire) in [
        // Stream-level aborts are protocol errors, never a connection reset.
        (
            "h3 stream RESET_STREAM (code=H3_REQUEST_REJECTED)",
            ErrorClass::ProtocolError,
            true,
        ),
        ("stream reset by backend", ErrorClass::ProtocolError, true),
        ("reset_stream", ErrorClass::ProtocolError, true),
        // "upstream" must not steer a refused connect toward ProtocolError.
        (
            "upstream target unreachable: connection refused",
            ErrorClass::ConnectionRefused,
            false,
        ),
        // h3 (0.0.8, 0.0.9) renders quinn's ApplicationClose as a bare token.
        (
            "h3 connection closed: ApplicationClose code=0x100",
            ErrorClass::ConnectionClosed,
            true,
        ),
        (
            "LocalError::Application { code: H3_FRAME_UNEXPECTED }",
            ErrorClass::ProtocolError,
            true,
        ),
        (
            "h3::Error: GoAway received",
            ErrorClass::ProtocolError,
            true,
        ),
        ("h3_frame_error: GOAWAY", ErrorClass::ProtocolError, true),
        (
            "QUIC connect timeout after 5s",
            ErrorClass::ConnectionTimeout,
            false,
        ),
        ("recv_data timed out", ErrorClass::ReadWriteTimeout, true),
        (
            "DNS resolution failed: no record found",
            ErrorClass::DnsLookupError,
            false,
        ),
        (
            "TLS handshake failed: certificate invalid",
            ErrorClass::TlsError,
            false,
        ),
        (
            "Connection refused: ECONNREFUSED",
            ErrorClass::ConnectionRefused,
            false,
        ),
    ] {
        let err: Box<dyn std::error::Error + Send + Sync> = msg.into();
        let class = classify_http3_error(err.as_ref());
        assert_eq!(class, expected, "class for {msg:?}");
        assert_eq!(
            request_reached_wire(class),
            reached_wire,
            "wire boundary for {msg:?}"
        );
    }
}

// ── Mesh-transport (HBONE / mesh-mTLS) boxed setup-error classification ──
//
// The WebSocket-over-mesh egress dial returns `HbonePoolError` BOXED to the
// shared WebSocket failure handler, which classifies via
// `retry::classify_boxed_setup_error`. That handler must keep the pre-wire
// connect-failure semantics `HbonePoolError::error_class()` already encodes —
// otherwise pre-wire mesh setup failures (missing gateway SVID, invalid
// `mesh.spiffe_id`, DNS failure, peer without Extended CONNECT) would be
// misclassified as post-wire and corrupt `retry_on_connect_failure`,
// backend-admission `connection_error`, and circuit-breaker passive health.
// These assert the boxed-error downcast added to `classify_typed_chain`.

#[test]
fn test_boxed_hbone_no_svid_is_pre_wire_connection_pool_error() {
    // A missing gateway SVID fails before any dial — pre-wire by construction.
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(HbonePoolError::NoSvid);
    let class = classify_boxed_setup_error(err.as_ref());
    assert_eq!(class, ErrorClass::ConnectionPoolError);
    assert!(
        !request_reached_wire(class),
        "missing-SVID must be treated as pre-wire (the request never crossed the wire)"
    );
}

#[test]
fn test_boxed_hbone_invalid_peer_spiffe_tag_is_pre_wire() {
    // A corrupt pinned `mesh.spiffe_id` fails the dial closed — pre-wire.
    let err: Box<dyn std::error::Error + Send + Sync> =
        Box::new(HbonePoolError::InvalidPeerSpiffeTag {
            value: "not-a-spiffe-id".to_string(),
            message: "missing scheme".to_string(),
        });
    let class = classify_boxed_setup_error(err.as_ref());
    assert_eq!(class, ErrorClass::ConnectionPoolError);
    assert!(!request_reached_wire(class));
}

#[test]
fn test_boxed_hbone_dns_lookup_is_pre_wire_dns_error() {
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(HbonePoolError::DnsLookup {
        host: "svc-b.ferrum.svc.cluster.local".to_string(),
        message: "no addresses".to_string(),
        egress_policy_denied: false,
    });
    let class = classify_boxed_setup_error(err.as_ref());
    assert_eq!(class, ErrorClass::DnsLookupError);
    assert!(!request_reached_wire(class));
}

#[test]
fn test_boxed_hbone_egress_denial_is_dispatch_policy_rejected() {
    // A mesh destination whose resolved address the backend egress policy
    // refuses never dialed: the same neutral, non-retryable class the direct
    // pools report, so the WebSocket handshake loop neither retries it nor
    // charges the breaker (#7811). The class comes from the typed flag only.
    let denied: Box<dyn std::error::Error + Send + Sync> = Box::new(HbonePoolError::DnsLookup {
        host: "svc-b.ferrum.svc.cluster.local".to_string(),
        message: "Backend IP 10.0.0.5 denied by backend egress policy".to_string(),
        egress_policy_denied: true,
    });
    let class = classify_boxed_setup_error(denied.as_ref());
    assert_eq!(class, ErrorClass::DispatchPolicyRejected);
    // Grouped with post-wire classes so it is never replayed, but no dial
    // happened.
    assert!(request_reached_wire(class));
    assert!(!transport_failure_reached_wire(class));

    let spoofed: Box<dyn std::error::Error + Send + Sync> = Box::new(HbonePoolError::DnsLookup {
        host: "svc-b.ferrum.svc.cluster.local".to_string(),
        message: "Backend IP 10.0.0.5 denied by backend egress policy".to_string(),
        egress_policy_denied: false,
    });
    assert_eq!(
        classify_boxed_setup_error(spoofed.as_ref()),
        ErrorClass::DnsLookupError
    );
}

#[test]
fn test_boxed_hbone_h2_handshake_is_pre_wire_pool_error() {
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(HbonePoolError::H2Handshake {
        host: "svc-b.ferrum.svc.cluster.local".to_string(),
        message: "peer closed before SETTINGS".to_string(),
    });
    let class = classify_boxed_setup_error(err.as_ref());
    assert_eq!(class, ErrorClass::ConnectionPoolError);
    assert!(!request_reached_wire(class));
}

#[test]
fn test_boxed_hbone_extended_connect_unsupported_is_protocol_error() {
    // A peer that never negotiated RFC 8441 (Sidecar WS Extended CONNECT) is a
    // ProtocolError — post-wire by class (the connection established), so it is
    // NOT replayed under `retry_on_connect_failure`. The key assertion is that
    // the downcast routes through `error_class()` rather than the substring
    // fallback (which has no token for this message).
    let err: Box<dyn std::error::Error + Send + Sync> =
        Box::new(HbonePoolError::ExtendedConnectUnsupported {
            authority: "svc-b.ferrum.svc.cluster.local:8080".to_string(),
        });
    assert_eq!(
        classify_boxed_setup_error(err.as_ref()),
        ErrorClass::ProtocolError
    );
}

#[test]
fn test_boxed_hbone_connect_refused_is_pre_wire_connection_refused() {
    // The TCP connect to the peer's transport port was refused — the
    // variant-level `error_class()` maps the inner io kind to a pre-wire
    // class. Asserting via the BOXED path proves the downcast wins over the
    // generic io-error chain arm (which would also need the connect-phase
    // override to land here).
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(HbonePoolError::Connect {
        addr: "127.0.0.1:15008".to_string(),
        source: io::Error::new(io::ErrorKind::ConnectionRefused, "connection refused"),
    });
    let class = classify_boxed_setup_error(err.as_ref());
    assert_eq!(class, ErrorClass::ConnectionRefused);
    assert!(!request_reached_wire(class));
}

#[test]
fn test_boxed_hbone_missing_cross_cluster_sni_is_pre_wire_connection_pool_error() {
    // A cross-cluster Ambient WebSocket target missing `mesh.eastwest_sni` is
    // refused BEFORE any gateway dial (issue #2010 codex Finding 2). The WS
    // egress path boxes this typed variant so `classify_boxed_setup_error`
    // downcasts it to a PRE-WIRE class — keeping the reject retry-eligible under
    // `retry_on_connect_failure` and recorded as a mesh SETUP failure, not a
    // post-wire backend request failure. Mirrors the Sidecar
    // `MeshMtlsDialError::MissingCrossClusterSni` posture.
    let err: Box<dyn std::error::Error + Send + Sync> =
        Box::new(HbonePoolError::MissingCrossClusterSni);
    let class = classify_boxed_setup_error(err.as_ref());
    assert_eq!(class, ErrorClass::ConnectionPoolError);
    assert!(
        !request_reached_wire(class),
        "a missing cross-cluster SNI override is a pre-wire fail-closed reject (no dial happened)"
    );
}

#[test]
fn test_boxed_hbone_missing_cross_cluster_trust_domain_is_pre_wire_connection_pool_error() {
    // Sibling of the SNI case: a cross-cluster Ambient WebSocket target missing
    // `mesh.trust_domain` is refused pre-dial and must stay pre-wire so the
    // retry / health accounting treats it as a mesh setup failure.
    let err: Box<dyn std::error::Error + Send + Sync> =
        Box::new(HbonePoolError::MissingCrossClusterTrustDomain);
    let class = classify_boxed_setup_error(err.as_ref());
    assert_eq!(class, ErrorClass::ConnectionPoolError);
    assert!(
        !request_reached_wire(class),
        "a missing cross-cluster trust domain is a pre-wire fail-closed reject (no dial happened)"
    );
}

#[test]
fn test_boxed_hbone_missing_cross_cluster_authority_host_is_pre_wire_connection_pool_error() {
    // Third sibling (issue #2010 codex Finding A): a cross-cluster Ambient
    // WebSocket target missing `mesh.hbone_authority_host` would otherwise fall
    // back to the synthetic `mesh-xc-hbone|...` key as the inner CONNECT
    // authority, establishing the east-west TLS/H2 connection FIRST and only
    // failing later. The WS egress path now rejects it BEFORE any dial with this
    // typed variant, which must classify PRE-WIRE (`ConnectionPoolError`) so it is
    // recorded as a mesh setup failure and stays retry-eligible under
    // `retry_on_connect_failure` — never charged to the backend / circuit breaker.
    let err: Box<dyn std::error::Error + Send + Sync> =
        Box::new(HbonePoolError::MissingCrossClusterAuthorityHost);
    let class = classify_boxed_setup_error(err.as_ref());
    assert_eq!(class, ErrorClass::ConnectionPoolError);
    assert!(
        !request_reached_wire(class),
        "a missing cross-cluster authority host is a pre-wire fail-closed reject (no dial happened)"
    );
}

// ── Unix WebSocket upgrade-response timeout (issue #3764) ───────────────
//
// `client_async_with_config` flushes the RFC 6455 upgrade before waiting for
// 101. A remaining-budget timeout after that write is post-wire and must not
// classify as `ConnectTimeout` / satisfy `retry_on_connect_failure`.

#[test]
fn boxed_unix_websocket_handshake_timeout_is_reached_wire() {
    let err: Box<dyn std::error::Error + Send + Sync> =
        Box::new(UnixBackendError::WebSocketHandshakeTimeout { timeout_ms: 5_000 });
    let class = classify_boxed_setup_error(err.as_ref());
    assert_eq!(class, ErrorClass::ReadWriteTimeout);
    assert!(
        request_reached_wire(class),
        "unix websocket upgrade-response timeout is post-wire: the upgrade may \
         already have reached the application"
    );
    assert_eq!(
        err.to_string(),
        "unix backend websocket upgrade timed out after 5000ms",
        "display must not embed socket paths or other sensitive metadata"
    );
}

#[test]
fn boxed_unix_connect_timeout_remains_pre_wire() {
    let err: Box<dyn std::error::Error + Send + Sync> =
        Box::new(UnixBackendError::ConnectTimeout { timeout_ms: 5_000 });
    let class = classify_boxed_setup_error(err.as_ref());
    assert_eq!(class, ErrorClass::ConnectionTimeout);
    assert!(
        !request_reached_wire(class),
        "a true unix connect timeout remains pre-wire / connect-retryable"
    );
}

#[test]
fn unix_websocket_upgrade_timeout_source_uses_post_wire_variant() {
    // Source-level contract: the remaining-budget upgrade wait must box
    // `WebSocketHandshakeTimeout`, never `ConnectTimeout`.
    let src = include_str!("../../../src/proxy/mod.rs");
    let dial = src
        .find("async fn connect_unix_websocket_backend(")
        .expect("connect_unix_websocket_backend not found");
    let next_fn = src[dial + 1..]
        .find("\nasync fn ")
        .map(|idx| dial + 1 + idx)
        .unwrap_or(src.len());
    let body = &src[dial..next_fn];
    assert!(
        body.contains("WebSocketHandshakeTimeout"),
        "upgrade-response timeout must use WebSocketHandshakeTimeout"
    );
    assert!(
        !body.contains("UnixBackendError::ConnectTimeout"),
        "upgrade-response timeout must not reuse pre-wire ConnectTimeout"
    );
    assert!(
        body.contains("client_async_with_config"),
        "contract is anchored on the tungstenite upgrade helper"
    );
}

// ── Ambient HBONE WebSocket establishment timeout (issue #3620) ─────────
//
// `client_async_with_config` flushes the RFC 6455 upgrade before waiting for
// 101. The remaining-budget timeout after that write is post-wire.
// `HbonePoolError::ConnectStream` maps through `classify_boxed_setup_error`
// to reached-wire `ProtocolError`, so `retry_on_connect_failure` must not
// replay it. An unknown outer tunnel-phase timeout uses the same class.

#[test]
fn boxed_hbone_websocket_inner_handshake_timeout_is_reached_wire() {
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(HbonePoolError::ConnectStream {
        authority: "hbone-websocket".to_string(),
        message: "timed out waiting for HBONE WebSocket inner handshake response".to_string(),
    });
    let class = classify_boxed_setup_error(err.as_ref());
    assert_eq!(class, ErrorClass::ProtocolError);
    assert!(
        request_reached_wire(class),
        "inner handshake timeout is post-wire: the upgrade may already have \
         reached the application"
    );
    let display = err.to_string();
    assert!(
        !display.contains("spiffe")
            && !display.contains("://")
            && !display.contains("15008")
            && !display.contains("127.0.0.1"),
        "timeout display must not echo identities, URLs, or dial metadata: {display}"
    );
}

#[test]
fn boxed_hbone_websocket_unknown_tunnel_timeout_is_reached_wire() {
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(HbonePoolError::ConnectStream {
        authority: "hbone-websocket".to_string(),
        message: "timed out waiting for HBONE WebSocket tunnel acquisition".to_string(),
    });
    let class = classify_boxed_setup_error(err.as_ref());
    assert_eq!(class, ErrorClass::ProtocolError);
    assert!(
        request_reached_wire(class),
        "an unknown tunnel-phase timeout must fail closed as reached-wire \
         rather than retry a possibly-sent CONNECT"
    );
}

// ── Direct HTTP/1.1 pool vs reqwest: same wire failure, same class (#5588) ──
//
// The direct HTTP/1.1 pool drives the hyper connection reqwest used to drive.
// Each case below runs the SAME scripted backend failure through a raw hyper
// HTTP/1.1 client and through reqwest, and requires the two classifications to
// agree, so retries, passive health and the circuit breaker see no change.

mod direct_h1_classification_parity {
    use super::*;
    use bytes::Bytes;
    use ferrum_edge::retry::{classify_hyper_client_error, classify_reqwest_error};
    use http_body_util::Empty;
    use hyper_util::rt::TokioIo;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};

    #[derive(Clone, Copy)]
    enum Failure {
        /// Read the request head, then reset the connection (SO_LINGER 0).
        ResetAfterRequest,
        /// Read the request head, then close cleanly without a response.
        CloseBeforeResponse,
    }

    async fn scripted_backend(failure: Failure) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let mut seen = Vec::new();
                    while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => seen.extend_from_slice(&buf[..n]),
                        }
                    }
                    if let Failure::ResetAfterRequest = failure {
                        let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
                    }
                    drop(stream);
                });
            }
        });
        port
    }

    async fn hyper_class(port: u16) -> ErrorClass {
        let tcp = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .handshake::<_, Empty<Bytes>>(TokioIo::new(tcp))
            .await
            .expect("handshake");
        tokio::spawn(conn);
        let request = hyper::Request::builder()
            .uri("/")
            .header("host", "127.0.0.1")
            .body(Empty::<Bytes>::new())
            .expect("request");
        let err = sender
            .send_request(request)
            .await
            .expect_err("scripted backend never answers");
        classify_hyper_client_error(&err)
    }

    async fn reqwest_class(port: u16) -> ErrorClass {
        let client = reqwest::Client::builder()
            .no_proxy()
            .http1_only()
            .build()
            .expect("client");
        let err = client
            .get(format!("http://127.0.0.1:{port}/"))
            .send()
            .await
            .expect_err("scripted backend never answers");
        classify_reqwest_error(&err)
    }

    #[tokio::test]
    async fn reset_after_request_classifies_like_reqwest() {
        let port = scripted_backend(Failure::ResetAfterRequest).await;
        let direct = hyper_class(port).await;
        let reqwest = reqwest_class(port).await;
        assert_eq!(direct, reqwest);
        assert!(
            matches!(
                direct,
                ErrorClass::ConnectionReset | ErrorClass::ConnectionClosed
            ),
            "unexpected class {direct:?}"
        );
        assert!(request_reached_wire(direct));
    }

    #[tokio::test]
    async fn close_before_response_classifies_like_reqwest() {
        let port = scripted_backend(Failure::CloseBeforeResponse).await;
        let direct = hyper_class(port).await;
        let reqwest = reqwest_class(port).await;
        assert_eq!(direct, reqwest);
        assert_eq!(direct, ErrorClass::ConnectionClosed);
    }

    /// A refused dial never reaches hyper on the direct pool: it is a pool
    /// dial error, classified by the direct-H2 pool classifier.
    #[tokio::test]
    async fn refused_dial_classifies_like_reqwest() {
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            listener.local_addr().expect("addr").port()
        };
        let dial_err = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect_err("nothing listens on the released port");
        let direct = classify_http2_pool_error(&Http2PoolError::BackendUnavailable {
            message: format!("Connection refused: {dial_err}"),
            source: Some(BackendUnavailableSource::Io(dial_err)),
        });
        let reqwest = reqwest_class(port).await;
        assert_eq!(direct, reqwest);
        assert_eq!(direct, ErrorClass::ConnectionRefused);
        assert!(!request_reached_wire(direct));
    }
}

// ── Direct HTTP/1.1 request target matches reqwest's `url` serialization ──

#[test]
fn direct_h1_request_target_matches_url_serialization() {
    use ferrum_edge::_test_support::direct_h1_origin_form_target_for_test as target;
    for backend_url in [
        "http://127.0.0.1:8080/base/check/é/€",
        "http://127.0.0.1:8080/a b/\"q\"/<x>/`y`/{z}?k=v w&q='1'",
        "http://127.0.0.1:8080/a/./b/../c",
        "http://127.0.0.1:8080/a/%2e%2E/b",
        "http://127.0.0.1:8080/a\\b",
        "http://127.0.0.1:8080/plain/path?x=1&y=%20",
        "http://127.0.0.1:8080/.well-known/x",
        "http://127.0.0.1:8080",
        "http://127.0.0.1:8080?only=query",
        "http://127.0.0.1:8080/frag#ment",
        "https://backend.test/api/v1/items?id=42",
        // Malformed and unusual percent escapes.
        "http://127.0.0.1:8080/%zz",
        "http://127.0.0.1:8080/a%",
        // Matrix-style segments.
        "http://127.0.0.1:8080/a/..;/b",
        "http://127.0.0.1:8080/a;x/b",
        // Dot segments, encoded and trailing.
        "http://127.0.0.1:8080/a/.%2e/b",
        "http://127.0.0.1:8080/a/%2E./b",
        "http://127.0.0.1:8080/a/.",
        "http://127.0.0.1:8080/a/..",
        "http://127.0.0.1:8080/a/...",
        // Tab, CR, LF and DEL.
        "http://127.0.0.1:8080/a\tb",
        "http://127.0.0.1:8080/a\rb",
        "http://127.0.0.1:8080/a\nb",
        "http://127.0.0.1:8080/a\u{7f}b",
        // Bytes url leaves alone in a path.
        "http://127.0.0.1:8080/a^b|c[d]e",
        // `'` and `\` in the query.
        "http://127.0.0.1:8080/p?q='x'",
        "http://127.0.0.1:8080/p?q=a\\b",
        // Query and fragment edges.
        "http://127.0.0.1:8080/p?a?b",
        "http://127.0.0.1:8080/p?q#f",
        "http://127.0.0.1:8080/#f",
        // Empty segments.
        "http://127.0.0.1:8080//x",
        "http://127.0.0.1:8080/a/..//x",
        // Userinfo never reaches the request target.
        "http://user:pw@127.0.0.1:8080/p?q=1",
        // A backslash ends the authority exactly as `/` does.
        "http://127.0.0.1:8080\\a/b",
    ] {
        let parsed = url::Url::parse(backend_url).expect("valid URL");
        // What reqwest actually puts on the wire: hyper's origin form of the
        // `http::Uri` it builds from the serialized `url::Url`.
        let reqwest_target = parsed.as_str().parse::<http::Uri>().ok().map(|uri| {
            uri.path_and_query()
                .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string())
        });
        assert_eq!(target(backend_url), reqwest_target, "{backend_url:?}");
        if let Some(sent) = &reqwest_target {
            let mut url_target = parsed.path().to_string();
            if let Some(query) = parsed.query() {
                url_target.push('?');
                url_target.push_str(query);
            }
            assert_eq!(sent, &url_target, "{backend_url:?}");
        }
    }
}

#[test]
fn direct_h1_request_target_matches_url_serialization_across_all_ascii_bytes() {
    use ferrum_edge::_test_support::direct_h1_origin_form_target_for_test as target;

    // url 2.5.9+ percent-encodes `^` in paths (WHATWG PATH set) while keeping
    // it literal in queries (SPECIAL_QUERY does not include `^`).
    assert_eq!(
        target("http://127.0.0.1:8080/a^b"),
        Some("/a%5Eb".to_string())
    );
    assert_eq!(
        target("http://127.0.0.1:8080/a^b|c[d]e"),
        Some("/a%5Eb|c[d]e".to_string())
    );
    assert_eq!(
        target("http://127.0.0.1:8080/p?q=a^b"),
        Some("/p?q=a^b".to_string())
    );

    let check = |backend_url: &str| {
        let parsed = url::Url::parse(backend_url).expect("valid URL");
        let reqwest_target = parsed.as_str().parse::<http::Uri>().ok().map(|uri| {
            uri.path_and_query()
                .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string())
        });
        assert_eq!(target(backend_url), reqwest_target, "{backend_url:?}");
    };

    for byte in 0x00u8..=0x7Fu8 {
        let ch = byte as char;
        check(&format!("http://127.0.0.1:8080/x{ch}y"));
        check(&format!("http://127.0.0.1:8080/p?k=x{ch}y"));
    }

    for ch in ['é', '€'] {
        check(&format!("http://127.0.0.1:8080/x{ch}y"));
        check(&format!("http://127.0.0.1:8080/p?k=x{ch}y"));
    }
}
