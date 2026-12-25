//! Retry logic for failed backend requests.
//!
//! Wraps backend requests with configurable retry policies including
//! max retries, retryable status codes/methods, and backoff strategies.
//! Distinguishes between TCP/connection-level failures and HTTP status
//! failures so operators can control retry behavior for each independently.

use crate::config::types::{BackoffStrategy, RetryConfig};
use bytes::Bytes;
use std::collections::HashMap;
use std::error::Error as StdError;
use std::time::Duration;

/// Human-friendly classification of backend connection/communication errors.
///
/// Populated only when the gateway itself encounters an error reaching the
/// backend — never when the backend returns a normal HTTP error response.
/// Designed to help operators quickly identify the root cause of failed
/// transactions without digging through raw error strings.
///
/// Serializes as a lowercase_snake_case string (e.g. `"connection_timeout"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    /// TCP connect timed out before a connection was established.
    ConnectionTimeout,
    /// TCP connect was refused by the backend (port not listening, firewall RST).
    ConnectionRefused,
    /// TCP connection was reset by the backend (RST received mid-stream,
    /// after TLS handshake if any). A handshake that fails *after* TCP
    /// connect is [`Self::TlsError`], not this class.
    ConnectionReset,
    /// TCP connection was closed cleanly by the backend before a response was sent.
    ConnectionClosed,
    /// DNS resolution failed — the backend hostname could not be resolved.
    DnsLookupError,
    /// TLS handshake failed (certificate error, protocol mismatch, missing
    /// client certificate, ALPN, alert) when a typed `rustls::Error` is in
    /// the chain. Pre-wire: nothing reached the origin's application layer.
    /// Missing `close_notify` is teardown, not this class. A reqwest
    /// handshake failure that hyper reports only as `is_canceled` (no rustls
    /// on the request) is [`Self::ConnectionPoolError`] (issue #4406).
    TlsError,
    /// Backend read/write timed out — connection was established but the
    /// response was not received within the configured timeout.
    ReadWriteTimeout,
    /// Client disconnected before the gateway could forward the request body.
    ClientDisconnect,
    /// HTTP/2 or HTTP/3 protocol-level error (stream reset, GOAWAY, etc.).
    ProtocolError,
    /// Backend response body exceeded the configured maximum size.
    ResponseBodyTooLarge,
    /// The gateway's process-wide budget for *retained* (buffered) response
    /// bodies could not admit this response
    /// ([`crate::proxy::response_buffer_budget`], GHSA-pwcm-6rh8-f2gh).
    ///
    /// Deliberately distinct from `ResponseBodyTooLarge`: the backend behaved
    /// correctly and its response was within every configured per-response
    /// ceiling — the gateway simply had no retention capacity at that instant.
    /// It is therefore gateway-local and transient, grouped with the other
    /// `client_side_no_backend_signal` classes so it trips no circuit breaker,
    /// dings no passive health, and shrinks no adaptive-concurrency permit for
    /// a backend that did nothing wrong. It is also not retried: another
    /// upstream would contend for the same process-global budget.
    GatewayBufferCapacity,
    /// Request body exceeded the configured maximum size.
    RequestBodyTooLarge,
    /// Request header or trailer section exceeded the backend's advertised
    /// field-section limit (HTTP/3 `SETTINGS_MAX_FIELD_SECTION_SIZE`, RFC 9114
    /// §4.2.2), so the gateway's HTTP/3 client stack refused to send that
    /// section.
    ///
    /// - Initial headers are refused before the request stream opens: nothing
    ///   reached the backend (`request_on_wire = false`).
    /// - Client-supplied request trailers are refused on a stream that is
    ///   already open, after the headers and any body
    ///   (`request_on_wire = true`).
    ///
    /// Client-caused refusal. Before the response starts it is answered HTTP
    /// `431 Request Header Fields Too Large` (native gRPC Trailers-Only
    /// `RESOURCE_EXHAUSTED`). A full-duplex native HTTP/3 gRPC call whose
    /// response headers are already committed ends with terminal
    /// `RESOURCE_EXHAUSTED` trailers while no response DATA has been offered,
    /// and with a stream reset (`H3_INTERNAL_ERROR`) once it has.
    ///
    /// Grouped with the `client_side_no_backend_signal` classes either way, so
    /// it trips no circuit breaker, dings no passive health, penalizes no
    /// load-balancer sample, shrinks no adaptive-concurrency permit, and never
    /// downgrades the cached HTTP/3 capability. Non-retryable, so a different
    /// target is never dialed for a request the client oversized.
    RequestHeaderTooLarge,
    /// Could not acquire or create an HTTP client from the connection pool.
    /// Also the reqwest/H1 mapping of hyper `is_canceled` (the request was
    /// never dispatched; issue #3578 / #4406), and a request that an HTTP/3
    /// backend refused without processing it (`H3_REQUEST_REJECTED`, RFC 9114
    /// §4.1.1).
    ConnectionPoolError,
    /// All ephemeral ports are exhausted — the OS returned EADDRNOTAVAIL.
    PortExhaustion,
    /// HTTP/3 backend closed the connection gracefully (`H3_NO_ERROR`
    /// `ApplicationClose` or `GOAWAY`/`RemoteClosing`) at the response
    /// read boundary, before headers could be parsed. Post-wire by
    /// definition: the request was sent and the backend chose to tear
    /// down the connection without signaling an error. The in-flight
    /// request still 502s (no headers to forward), but this class is
    /// intentionally excluded from `is_h3_transport_error_class` so the
    /// next request stays on H3 — `H3_NO_ERROR` is the peer's
    /// spec-legal teardown signal (RFC 9114 §8.1), not a transport-level
    /// capability failure. See [`crate::http3::client::is_h3_graceful_close`].
    ///
    /// Also a backend that ended only this request's stream before the response
    /// head with `H3_NO_ERROR`, or with a code HTTP/3 does not define, which RFC
    /// 9114 §8 makes equivalent.
    GracefulRemoteClose,
    /// Terminal gateway policy refused dispatch or response-transform output.
    ///
    /// Used for terminal gateway decisions where replaying would produce the
    /// same policy response (for example a backend TLS SNI override on a path
    /// that cannot honor per-request SNI, a final request-body hook reject, or
    /// a response transform exceeding the gateway's output ceiling).
    /// Classified as non-connection-error so `retry_on_connect_failure` does
    /// not fire, and `should_retry` rejects it before status-code retry checks.
    DispatchPolicyRejected,
    /// The gateway refused to open a NEW physical backend connection because
    /// the destination is already at its DestinationRule
    /// `connectionPool.tcp.maxConnections` ceiling
    /// ([`crate::backend_conn_limit`]).
    ///
    /// This class exists because the refusal is simultaneously **pre-wire** and
    /// **health-neutral**, which no general-purpose class expresses (the only
    /// sibling is [`Self::TrustWithdrawn`], the other gateway-side policy
    /// refusal):
    ///
    /// * pre-wire — nothing was dialed and no request byte reached the backend,
    ///   so `request_reached_wire` is false and `retry_on_connect_failure` may
    ///   rotate to another load-balanced target with its own admission lane.
    ///   That is exactly what the raw-TCP over-cap path does
    ///   (`src/proxy/tcp_proxy.rs`, `StreamSetupKind::BackendMaxConnectionsExceeded`).
    /// * health-neutral — the ceiling is the operator's own gateway-side
    ///   policy, not evidence about the backend, so it is a
    ///   `client_side_no_backend_signal` class: no circuit-breaker failure, no
    ///   passive-health ding, no load-balancer penalty sample and no
    ///   adaptive-concurrency shrink. The raw-TCP path records
    ///   `cb.record_neutral()` at its over-cap refusal for the same reason.
    ///   Using the generic `ConnectionPoolError` here would eject a perfectly
    ///   healthy destination from the load balancer the moment live traffic
    ///   saturated its configured cap.
    BackendConnectionLimit,
    /// The gateway refused a gateway-to-mesh transport because an accepted
    /// gateway trust publication withdrew an authority (issue #3859): the
    /// connection was dialled under the outgoing trust generation and refused at
    /// registration, or a checked-out transport was retired before it could open
    /// the next stream ([`crate::proxy::mesh_trust_registry`]).
    ///
    /// It shares [`Self::BackendConnectionLimit`]'s reason for existing — it is
    /// simultaneously **pre-wire** and **health-neutral**, and no other class
    /// expresses both:
    ///
    /// * pre-wire — the refusal happens before any request byte is queued on the
    ///   transport, so `request_reached_wire` is false and
    ///   `retry_on_connect_failure` may re-dial. A retry is exactly the right
    ///   outcome here: the accepted generation has already been published, so
    ///   the redial builds from the new verifier and succeeds.
    /// * health-neutral — withdrawing a trust root is the operator's own
    ///   gateway-side policy, not evidence about the destination workload, so it
    ///   is a `client_side_no_backend_signal` class: no circuit-breaker failure,
    ///   no passive-health ding, no load-balancer penalty sample and no
    ///   adaptive-concurrency shrink. Using the generic `ConnectionPoolError`
    ///   here would open breakers across every mesh destination the gateway was
    ///   talking to at the instant of a revocation, turning a millisecond-scale
    ///   trust rotation into a breaker-length outage for workloads that did
    ///   nothing wrong.
    TrustWithdrawn,
    /// The backend accepted the connection but did not serve the HTTP version
    /// the client's request selected, and has never shown that it does: a gRPC
    /// `Content-Type` made the gateway open HTTP/2 to a backend that serves
    /// HTTP/1.1, or a request without one (a WebSocket upgrade included) was
    /// sent as HTTP/1.1 to a backend that serves only HTTP/2.
    ///
    /// The request picks the backend protocol, so this says what the client
    /// asked for, not how the backend is doing. It is a
    /// `client_side_no_backend_signal` class: no circuit-breaker failure, no
    /// passive-health ding, no load-balancer penalty sample and no
    /// adaptive-concurrency shrink. A backend that has served the version
    /// before is charged as usual, and a refused, timed-out or unauthenticated
    /// connection always keeps its own class and counts. So does a plain
    /// HTTP/1.1 request that is dropped without an answer, unless the backend
    /// is known to serve only HTTP/2.
    ///
    /// * gRPC over HTTP/2 to an HTTP/1.1 backend fails in the handshake, before
    ///   any stream opens, so `request_reached_wire` is false and
    ///   `retry_on_connect_failure` may rotate to a target that speaks HTTP/2.
    /// * HTTP/1.1 to an HTTP/2-only backend fails after the request head was
    ///   written. That dispatch keeps the wire facts of the transport error it
    ///   saw (`connection_error = false`, `request_on_wire = true`), so a
    ///   non-idempotent request is never replayed as a connect failure.
    BackendProtocolMismatch,
    /// Catch-all for unclassified request errors.
    RequestError,
}

impl ErrorClass {
    /// Stable snake_case label for metrics, logs, and serialized summaries.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ConnectionTimeout => "connection_timeout",
            Self::ConnectionRefused => "connection_refused",
            Self::ConnectionReset => "connection_reset",
            Self::ConnectionClosed => "connection_closed",
            Self::DnsLookupError => "dns_lookup_error",
            Self::TlsError => "tls_error",
            Self::ReadWriteTimeout => "read_write_timeout",
            Self::ClientDisconnect => "client_disconnect",
            Self::ProtocolError => "protocol_error",
            Self::ResponseBodyTooLarge => "response_body_too_large",
            Self::GatewayBufferCapacity => "gateway_buffer_capacity",
            Self::RequestBodyTooLarge => "request_body_too_large",
            Self::RequestHeaderTooLarge => "request_header_too_large",
            Self::ConnectionPoolError => "connection_pool_error",
            Self::PortExhaustion => "port_exhaustion",
            Self::GracefulRemoteClose => "graceful_remote_close",
            Self::DispatchPolicyRejected => "dispatch_policy_rejected",
            Self::BackendConnectionLimit => "backend_connection_limit",
            Self::TrustWithdrawn => "trust_withdrawn",
            Self::BackendProtocolMismatch => "backend_protocol_mismatch",
            Self::RequestError => "request_error",
        }
    }

    /// Every compiled-in [`ErrorClass`] variant. Stream `error_class` metrics
    /// labels are drawn only from [`Self::as_str`] of this set (or omitted).
    /// HTTP `ferrum_requests_total{error_class}` uses the same strings plus
    /// the six gateway-authored tokens in
    /// [`HTTP_METRICS_GATEWAY_ERROR_CLASSES`].
    pub const ALL: &'static [ErrorClass] = &[
        Self::ConnectionTimeout,
        Self::ConnectionRefused,
        Self::ConnectionReset,
        Self::ConnectionClosed,
        Self::DnsLookupError,
        Self::TlsError,
        Self::ReadWriteTimeout,
        Self::ClientDisconnect,
        Self::ProtocolError,
        Self::ResponseBodyTooLarge,
        Self::GatewayBufferCapacity,
        Self::RequestBodyTooLarge,
        Self::RequestHeaderTooLarge,
        Self::ConnectionPoolError,
        Self::PortExhaustion,
        Self::GracefulRemoteClose,
        Self::DispatchPolicyRejected,
        Self::BackendConnectionLimit,
        Self::TrustWithdrawn,
        Self::BackendProtocolMismatch,
        Self::RequestError,
    ];
}

impl std::fmt::Display for ErrorClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Client-visible HTTP-family failure class (`X-Gateway-Error`). Additive:
/// do not rename the four backend/CB tokens. This is the stable header
/// contract and is coarser than the metrics/log `error_class` label.
pub const OBS_CONNECTION_FAILURE: &str = "connection_failure";
pub const OBS_BACKEND_TIMEOUT: &str = "backend_timeout";
pub const OBS_BACKEND_ERROR: &str = "backend_error";
pub const OBS_CIRCUIT_BREAKER_OPEN: &str = "circuit_breaker_open";
pub const OBS_OVERLOAD: &str = "overload";
pub const OBS_CONFIG_STALE: &str = "config_stale";
pub const OBS_CONCURRENCY_LIMIT: &str = "concurrency_limit";
/// A matched route rule's total request deadline expired before any backend
/// held the request (client upload, gateway-local phases, admission, or retry
/// backoff). Distinct from `backend_timeout`, which always means a backend
/// held the request and did not answer in time.
pub const OBS_REQUEST_TIMEOUT: &str = "request_timeout";
/// The request had already crossed `FERRUM_MAX_PROXY_HOPS` gateway hops
/// (`X-Ferrum-Hops`), so the gateway refused it with `508 Loop Detected`
/// before routing (issue #6109). No backend was contacted. Only the refusing
/// hop authors it: an outer Ferrum hop that relays that `508` labels it
/// `backend_error` like any other backend 5xx.
pub const OBS_LOOP_DETECTED: &str = "loop_detected";

/// `508 Loop Detected` (RFC 5842). A backend answer with this status is never
/// retried, whatever `retryable_status_codes` lists: it is the deterministic
/// proxy-hop-limit refusal (issue #6109), and replaying it at every hop of a
/// chain would multiply the traffic by `(max_retries + 1)^depth`.
pub const LOOP_DETECTED_STATUS: u16 = 508;

/// Closed `X-Gateway-Error` vocabulary. Cardinality bound: **9**.
/// Header spelling is independent of `ferrum_requests_total{error_class}`
/// and of access-log `error_class` (those use [`ErrorClass::as_str`] plus
/// [`HTTP_METRICS_GATEWAY_ERROR_CLASSES`]).
pub const HTTP_OBSERVABILITY_ERROR_CLASSES: &[&str] = &[
    OBS_CONNECTION_FAILURE,
    OBS_BACKEND_TIMEOUT,
    OBS_BACKEND_ERROR,
    OBS_CIRCUIT_BREAKER_OPEN,
    OBS_OVERLOAD,
    OBS_CONFIG_STALE,
    OBS_CONCURRENCY_LIMIT,
    OBS_REQUEST_TIMEOUT,
    OBS_LOOP_DETECTED,
];

/// `ferrum_requests_total{error_class}` tokens that have no [`ErrorClass`]
/// variant. Five are gateway-authored rejects; `backend_error` is the
/// fallback for a backend 5xx the gateway never classified, so that series
/// stays selectable and agrees with its `X-Gateway-Error` header. Combined
/// with [`ErrorClass::ALL`] they are the closed HTTP metrics label set
/// (bound: [`HTTP_METRICS_ERROR_CLASS_BOUND`]).
pub const HTTP_METRICS_GATEWAY_ERROR_CLASSES: &[&str] = &[
    OBS_CIRCUIT_BREAKER_OPEN,
    OBS_OVERLOAD,
    OBS_CONFIG_STALE,
    OBS_CONCURRENCY_LIMIT,
    OBS_LOOP_DETECTED,
    OBS_BACKEND_ERROR,
];

/// Closed `ferrum_requests_total{error_class}` vocabulary.
///
/// Cardinality bound: **27** = [`ErrorClass::ALL`] (21) plus the six
/// tokens in [`HTTP_METRICS_GATEWAY_ERROR_CLASSES`].
/// Values are compiled-in `&'static str` only — never an error message,
/// never a client- or backend-influenced string. `X-Gateway-Error` stays
/// on the coarser nine-token [`HTTP_OBSERVABILITY_ERROR_CLASSES`] set;
/// map each granular class to its header token with
/// [`x_gateway_error_token_for_class`].
pub const HTTP_METRICS_ERROR_CLASS_BOUND: usize = 27;

/// Map a backend-path HTTP status plus the pre-wire flag onto the closed
/// `X-Gateway-Error` vocabulary. `None` for non-5xx without a connection
/// failure so 2xx responses do not carry the header.
#[inline]
pub fn http_observability_error_class(connection_error: bool, status: u16) -> Option<&'static str> {
    if connection_error {
        Some(OBS_CONNECTION_FAILURE)
    } else if status == 504 {
        Some(OBS_BACKEND_TIMEOUT)
    } else if status >= 500 {
        Some(OBS_BACKEND_ERROR)
    } else {
        None
    }
}

/// Coarse `X-Gateway-Error` token for a typical HTTP-family 5xx of this
/// granular [`ErrorClass`]. Pre-wire classes collapse to
/// `connection_failure`, and so does `DispatchPolicyRejected`: its typical
/// 5xx is a gateway refusal before any backend dial (egress policy, issue
/// #7645), even though it is grouped with the post-wire classes for retry.
/// `ReadWriteTimeout` is `backend_timeout`; every other class is
/// `backend_error`.
///
/// The dispatch paths derive the header from `BackendResponse` state rather
/// than from a class, so this mapping exists for the external `tests/` crate
/// to assert the granular-to-coarse relationship in one place.
#[inline]
pub fn x_gateway_error_token_for_class(class: ErrorClass) -> &'static str {
    if !request_reached_wire(class) || matches!(class, ErrorClass::DispatchPolicyRejected) {
        OBS_CONNECTION_FAILURE
    } else if matches!(class, ErrorClass::ReadWriteTimeout) {
        OBS_BACKEND_TIMEOUT
    } else {
        OBS_BACKEND_ERROR
    }
}

/// Intern a gateway-authored rejection-phase name onto the five metrics
/// tokens that have no [`ErrorClass`]. Unknown phases return `None` so
/// attacker-controlled strings cannot become metrics labels. The
/// malformed-`X-Ferrum-Hops` phase (`proxy_hops_invalid`) deliberately maps
/// to nothing: that `400` is client-caused.
#[inline]
pub fn token_for_rejection_phase(phase: &str) -> Option<&'static str> {
    match phase {
        "circuit_breaker_open" => Some(OBS_CIRCUIT_BREAKER_OPEN),
        "adaptive_concurrency" => Some(OBS_CONCURRENCY_LIMIT),
        "overload" => Some(OBS_OVERLOAD),
        "config_stale" => Some(OBS_CONFIG_STALE),
        crate::proxy::hop_limit::PROXY_HOP_LIMIT_REJECTION_PHASE => Some(OBS_LOOP_DETECTED),
        _ => None,
    }
}

/// Intern a candidate `X-Gateway-Error` token. Values outside the closed
/// nine-token header set are rejected rather than forwarded.
#[inline]
pub fn intern_http_observability_error_class(value: &str) -> Option<&'static str> {
    HTTP_OBSERVABILITY_ERROR_CLASSES
        .iter()
        .copied()
        .find(|&token| token == value)
}

/// Intern a candidate HTTP metrics `error_class` label. Membership is
/// [`ErrorClass::as_str`] of [`ErrorClass::ALL`] plus
/// [`HTTP_METRICS_GATEWAY_ERROR_CLASSES`]. Header-only tokens such as
/// `connection_failure` are rejected.
#[inline]
pub fn intern_http_metrics_error_class(value: &str) -> Option<&'static str> {
    for class in ErrorClass::ALL {
        if class.as_str() == value {
            return Some(class.as_str());
        }
    }
    HTTP_METRICS_GATEWAY_ERROR_CLASSES
        .iter()
        .copied()
        .find(|&token| token == value)
}

/// HTTP `ferrum_requests_total{error_class}` label for one transaction.
///
/// Closed set: [`ErrorClass::ALL`] (`as_str`) plus the six gateway-authored
/// tokens. Cardinality bound: [`HTTP_METRICS_ERROR_CLASS_BOUND`] (27).
///
/// When an [`ErrorClass`] is present on a 5xx, the label is that class's
/// `as_str` so `dns_lookup_error` stays distinguishable from
/// `connection_refused`. When the rejection was gateway-authored and there
/// is no `ErrorClass`, the matching gateway token is used. 2xx/3xx/4xx
/// omit the label. A backend 5xx with neither a class nor a gateway phase
/// carries `backend_error`, matching its `X-Gateway-Error` header.
#[inline]
pub fn http_metrics_error_class(
    error_class: Option<ErrorClass>,
    status: u16,
    rejection_phase: Option<&str>,
) -> Option<&'static str> {
    if status < 500 {
        return None;
    }
    if let Some(class) = error_class {
        return Some(class.as_str());
    }
    if let Some(token) = rejection_phase.and_then(token_for_rejection_phase) {
        return Some(token);
    }
    // A backend 5xx with no `ErrorClass` and no gateway rejection phase is the
    // most common failure there is: the request reached the origin and the
    // origin answered. Omitting the label there would leave that series
    // unselectable while its `X-Gateway-Error` header still says
    // `backend_error`, which is exactly the header/metric divergence this
    // vocabulary exists to remove.
    Some(OBS_BACKEND_ERROR)
}

/// Access-log `error_class` for an HTTP-family summary: always the granular
/// [`ErrorClass::as_str`]. Gateway-authored 503s with no `ErrorClass` omit
/// the field; join to `X-Gateway-Error` via
/// [`x_gateway_error_token_for_class`].
#[inline]
pub fn http_log_error_class(error_class: Option<ErrorClass>) -> Option<&'static str> {
    error_class.map(|class| class.as_str())
}

/// Returns `true` if the error class implies the request was committed to the
/// wire — the request headers (and possibly body bytes) reached the backend's
/// application layer, so the backend MAY have processed the request.
///
/// Returns `false` for connect-class failures where the gateway never managed
/// to commit the request to the wire (DNS / TLS / connect / handshake / port
/// exhaustion / pool errors). These are safe to replay regardless of HTTP
/// method idempotency, so `retry_on_connect_failure` fires for them.
///
/// This is the single boundary that drives `BackendResponse::connection_error`:
/// `connection_error = !request_reached_wire(error_class)`. Every protocol
/// classifier funnels its `ErrorClass` through this helper rather than
/// inferring a separate `connection_error: bool` per dispatch path; that
/// asymmetry is what previously let stream-level RESET_STREAM (an h3
/// application-layer abort) be misclassified as `ConnectionReset` with
/// `connection_error=true`, while a true connect-time `ApplicationClose`
/// landed as `ProtocolError` with `connection_error=false`.
///
/// Borderline classes:
/// - `RequestBodyTooLarge` / `RequestHeaderTooLarge` / `ResponseBodyTooLarge` —
///   gateway-side or client-refusal size rejections; not connect failures.
///   Classified as "reached wire" so the connect-failure retry does NOT fire
///   (the request can't be salvaged by replaying it on a different backend).
/// - `DispatchPolicyRejected` — gateway-side dispatch policy failed before a
///   backend dial. It did not literally reach the backend wire, but it is
///   intentionally grouped with post-wire/gateway-policy classes so retries
///   do not amplify a terminal 502 or trip backend circuit breakers multiple
///   times.
/// - `ClientDisconnect` — the request reached the gateway but the client
///   gave up. Classified as "reached wire"; if a caller knows the body was
///   not committed yet (e.g. H3 streaming-body request when the client
///   bailed before the body was forwarded) it MAY override
///   `connection_error=true` explicitly. Default is conservative so we
///   never accidentally replay non-idempotent requests on a client cancel.
/// - `BackendProtocolMismatch` — the gRPC handshake that produces it ends
///   before any stream opens. The HTTP/1.1 dispatch that also produces it
///   writes the request head first, so that dispatch derives
///   `connection_error` from the transport error's own class instead of from
///   this one.
/// - `RequestError` — catch-all. Classified as "reached wire" because we
///   cannot prove the request never went on the wire. Errs on the side of
///   respecting `retryable_methods`.
pub fn request_reached_wire(error_class: ErrorClass) -> bool {
    !matches!(
        error_class,
        ErrorClass::ConnectionRefused
            | ErrorClass::ConnectionTimeout
            | ErrorClass::DnsLookupError
            | ErrorClass::TlsError
            | ErrorClass::PortExhaustion
            | ErrorClass::ConnectionPoolError
            | ErrorClass::BackendConnectionLimit
            | ErrorClass::TrustWithdrawn
            | ErrorClass::BackendProtocolMismatch
    )
}

/// Whether a transport dispatch failure of this class put the request on the
/// wire, for the dispatch-outcome record (`request_on_wire`).
///
/// [`request_reached_wire`] groups `DispatchPolicyRejected` with the post-wire
/// classes so retry never bypasses `retry_on_methods` for it, and that stays
/// the source of `connection_error`. As a transport failure, though, the class
/// only ever comes from a gateway refusal before any dial (the backend egress
/// policy denying the address a hostname resolved to while the connection was
/// being set up), so the outcome record must say "not on the wire" or the
/// request reads as an ambiguous backend failure (`X-Gateway-Error:
/// backend_error`, issue #7645).
#[inline]
pub fn transport_failure_reached_wire(error_class: ErrorClass) -> bool {
    request_reached_wire(error_class)
        && !matches!(
            error_class,
            ErrorClass::DispatchPolicyRejected | ErrorClass::RequestHeaderTooLarge
        )
}

/// Stable short label for an `ErrorClass`, used as the `error_kind` field on
/// `tracing::error!` log lines emitted by every backend dispatcher (reqwest,
/// direct H2 pool, gRPC pool, native H3 pool, H3 cross-protocol bridge).
///
/// Centralizing the label here means every dispatch path emits the same
/// short token for the same underlying class — operators can grep one set
/// of strings across the gateway instead of one per protocol.
pub fn error_class_log_kind(class: ErrorClass) -> &'static str {
    match class {
        ErrorClass::ConnectionRefused => "connect_failure",
        ErrorClass::ConnectionTimeout => "connect_timeout",
        ErrorClass::ConnectionReset => "connection_reset",
        ErrorClass::ConnectionClosed => "connection_closed",
        ErrorClass::DnsLookupError => "dns_failure",
        ErrorClass::TlsError => "tls_error",
        ErrorClass::ReadWriteTimeout => "read_timeout",
        ErrorClass::ProtocolError => "protocol_error",
        ErrorClass::PortExhaustion => "port_exhaustion",
        ErrorClass::ConnectionPoolError => "pool_error",
        ErrorClass::ClientDisconnect => "client_disconnect",
        ErrorClass::RequestBodyTooLarge => "request_body_too_large",
        ErrorClass::RequestHeaderTooLarge => "request_header_too_large",
        ErrorClass::ResponseBodyTooLarge => "response_body_too_large",
        ErrorClass::GatewayBufferCapacity => "gateway_buffer_capacity",
        ErrorClass::GracefulRemoteClose => "graceful_remote_close",
        ErrorClass::DispatchPolicyRejected => "dispatch_policy_rejected",
        ErrorClass::BackendConnectionLimit => "backend_connection_limit",
        ErrorClass::TrustWithdrawn => "trust_withdrawn",
        ErrorClass::BackendProtocolMismatch => "backend_protocol_mismatch",
        ErrorClass::RequestError => "request_error",
    }
}

/// Returns `true` if the error's root cause is EADDRNOTAVAIL, which indicates
/// ephemeral port exhaustion.
///
/// OS error codes: Linux = 99, macOS/BSD = 49, Windows = 10049 (WSAEADDRNOTAVAIL).
///
/// Walks the error source chain because transport libraries (reqwest, hyper)
/// wrap `io::Error` inside multiple layers.
pub fn is_port_exhaustion(e: &(dyn std::error::Error + 'static)) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = current {
        if let Some(io_err) = err.downcast_ref::<std::io::Error>() {
            match io_err.raw_os_error() {
                // EADDRNOTAVAIL: Linux = 99, macOS/BSD = 49, Windows = 10049
                Some(99) | Some(49) | Some(10049) => return true,
                _ => {}
            }
        }
        current = err.source();
    }
    false
}

/// Returns `true` if a string representation of an error indicates port
/// exhaustion (EADDRNOTAVAIL). Used for error types that have already been
/// stringified (legacy fallback; the typed
/// [`is_port_exhaustion`] walker is preferred).
pub fn is_port_exhaustion_message(msg: &str) -> bool {
    msg.contains("address not available")
        || msg.contains("os error 99")
        || msg.contains("os error 49")
        || msg.contains("os error 10049")
}

/// Map a [`crate::proxy::stream_error::StreamSetupKind`] to the
/// [`ErrorClass`] it corresponds to.
///
/// Used by [`classify_boxed_error`] (and by
/// [`crate::proxy::tcp_proxy::classify_stream_error`]) when a
/// [`crate::proxy::stream_error::StreamSetupError`] surfaces in the source
/// chain, so the error class agrees with what the cause/direction mappers
/// already derived from the same kind. Frontend TLS / backend TLS / DTLS
/// handshakes share the [`ErrorClass::TlsError`] class regardless of side
/// (the side info lives on the typed kind itself).
fn classify_stream_setup_kind(kind: crate::proxy::stream_error::StreamSetupKind) -> ErrorClass {
    use crate::proxy::stream_error::StreamSetupKind;
    match kind {
        StreamSetupKind::FrontendTlsHandshake
        | StreamSetupKind::BackendTlsHandshake
        | StreamSetupKind::BackendDtlsHandshake => ErrorClass::TlsError,
        StreamSetupKind::DnsLookup => ErrorClass::DnsLookupError,
        // Plugin reject (umbrella for ACL/policy/throttle) is a
        // gateway-side decision, not a transport error. NoHealthyTargets
        // and CircuitBreakerOpen are both backend-side gateway-policy
        // rejections that share the RequestError class — the typed kind
        // (consumed via the `find_stream_setup_error` chain walk by the
        // disconnect-cause / direction mappers) carries the
        // backend-vs-client attribution that the class itself can't
        // express.
        StreamSetupKind::RejectedByPlugin
        | StreamSetupKind::ClientDisconnectedDuringAdmission
        | StreamSetupKind::NoHealthyTargets
        | StreamSetupKind::CircuitBreakerOpen
        | StreamSetupKind::BackendMaxConnectionsExceeded
        | StreamSetupKind::UnsupportedStreamPolicy
        // An elapsed authorization lifetime is a gateway-side security
        // decision about the client's own credential — never a transport
        // failure and never a backend fault. A withdrawn frontend client-trust
        // decision (issue #3857) is the same shape of decision, taken by the
        // operator rather than by the clock, so it classifies identically: the
        // typed kind carries the client-side attribution the class cannot.
        | StreamSetupKind::AuthorizationExpired
        | StreamSetupKind::ClientTrustWithdrawn => ErrorClass::RequestError,
        // Opaque-TLS SNI admission is a terminal gateway decision before any
        // backend dial (issue #4407). Mapping it through RequestError would
        // keep the unmatched-SNI catch-all; mapping ConnectionRefused would
        // keep the `"refused"` substring trap on the Display string. The
        // typed kind is the only signal that yields DispatchPolicyRejected.
        // The L4 `stream_match` refusal is the same decision on an
        // `__l4_{port}` listener (issue #7185). A target that requires a
        // transport the proxy cannot provide is refused before any dial too.
        StreamSetupKind::SniAdmissionRefused
        | StreamSetupKind::L4RouteRefused
        | StreamSetupKind::TargetTransportRequired => ErrorClass::DispatchPolicyRejected,
        // A failed inspected-prefix write after a successful dial. The typed
        // chain walk classifies its retained io source as post-wire first;
        // this is the post-wire catch-all for a source it cannot type.
        StreamSetupKind::BackendFirstBytesForward => ErrorClass::RequestError,
    }
}

/// Whether a gRPC dispatch error is a backend egress-policy denial: the
/// gateway refused the resolved or overridden address, so no backend was
/// dialed and the failure is neither connect-class nor charged to backend
/// health.
///
/// Typed, never textual (issue #7811): the creator path carries the
/// [`crate::dns::EgressPolicyDenied`] marker as its source, and a coalesced
/// waiter carries the creator's captured `DispatchPolicyRejected` class. The
/// gRPC retry and circuit-breaker guards use this instead of matching the
/// error message, which can embed backend-supplied text.
pub fn grpc_error_is_egress_policy_denial(e: &crate::proxy::grpc_proxy::GrpcProxyError) -> bool {
    use crate::proxy::grpc_proxy::GrpcProxyError;
    if let GrpcProxyError::BackendUnavailable {
        source: Some(src), ..
    } = e
        && let Some(shared) = src.downcast_ref::<crate::pool::SharedPoolCreateError>()
    {
        return shared.error_class() == ErrorClass::DispatchPolicyRejected;
    }
    crate::dns::error_chain_is_egress_policy_denial(e)
}

/// Classify a gRPC proxy error into an `ErrorClass`.
///
/// **Typed-kind first.** `BackendUnavailable` carries a
/// [`crate::proxy::grpc_proxy::GrpcBackendUnavailableKind`] that names the
/// failure mode at construction time, so the classifier reads the cause
/// directly from the kind without inspecting the human-readable message —
/// the legacy substring-matching approach silently miscategorised any error
/// whose wording drifted in `tonic`/`hyper`.
///
/// Port-exhaustion is detected via [`is_port_exhaustion`], which walks the
/// typed `source()` chain (`io::Error::raw_os_error == EADDRNOTAVAIL` on the
/// underlying syscall failure). The legacy `is_port_exhaustion_message`
/// fallback is retained as a defence-in-depth for sources that don't
/// surface a typed `io::Error`. Called on the error path only.
pub fn classify_grpc_proxy_error(e: &crate::proxy::grpc_proxy::GrpcProxyError) -> ErrorClass {
    use crate::proxy::grpc_proxy::{GrpcBackendUnavailableKind, GrpcProxyError, GrpcTimeoutKind};

    // Coalesced-create waiters reconstruct `BackendUnavailable` with a
    // `SharedPoolCreateError` source that already carries the creator's
    // canonical ErrorClass. Prefer it before kind/message heuristics so
    // DNS/TLS/timeout/egress/port-exhaustion stay aligned across the fan-out.
    if let GrpcProxyError::BackendUnavailable {
        source: Some(src), ..
    } = e
        && let Some(shared) = src.downcast_ref::<crate::pool::SharedPoolCreateError>()
    {
        return shared.error_class();
    }

    // A DnsCacheResolver egress-policy denial (a gRPC backend hostname or
    // dns_override that resolves — or rebinds — to a blocked IP) surfaces as a
    // BackendUnavailable{DnsResolution} carrying the typed
    // `dns::EgressPolicyDenied` marker as its source. Classify it as the
    // non-retryable, backend-health-neutral DispatchPolicyRejected before the
    // DnsResolution kind below maps it to DnsLookupError (which the retry loop
    // would replay and charge to backend health even though no backend was
    // dialed). The marker is a type, never error text: a backend's GOAWAY debug
    // data appears in the formatted chain and must not be able to claim this
    // class (issue #7811).
    if crate::dns::error_chain_is_egress_policy_denial(e) {
        return ErrorClass::DispatchPolicyRejected;
    }

    match e {
        GrpcProxyError::BackendTimeout { kind, .. } => match kind {
            GrpcTimeoutKind::Connect => ErrorClass::ConnectionTimeout,
            GrpcTimeoutKind::Read => ErrorClass::ReadWriteTimeout,
        },
        GrpcProxyError::ClientDeadlineExceeded(_) => ErrorClass::ClientDisconnect,
        // The gateway's own authorization-lifetime decision before the response
        // head (GHSA-xcg4-wj3x-gjj2): never retried and backend-health neutral,
        // the same class the H1/H2 authorization placeholder carries.
        GrpcProxyError::AuthorizationExpired { .. } => ErrorClass::ClientDisconnect,
        // The client's own request stream failed and hyper reset the backend
        // stream because of it: never retried, and backend-health neutral.
        GrpcProxyError::ClientUploadFailed { .. } => ErrorClass::ClientDisconnect,
        GrpcProxyError::BackendUnavailable {
            kind,
            message,
            source,
        } => {
            // Typed source walk for port exhaustion (EADDRNOTAVAIL) — this
            // covers io::Error wrapped inside hyper::Error, rustls::Error,
            // etc. The message-substring fallback is kept for sources that
            // never expose a typed io::Error (e.g., rustls config errors).
            if let Some(src) = source.as_deref()
                && is_port_exhaustion(src)
            {
                return ErrorClass::PortExhaustion;
            }
            if is_port_exhaustion_message(message) {
                return ErrorClass::PortExhaustion;
            }
            match kind {
                GrpcBackendUnavailableKind::TlsHandshake
                | GrpcBackendUnavailableKind::H2Handshake => ErrorClass::TlsError,
                // H2c handshake happens AFTER TCP connect but BEFORE any
                // HTTP/2 stream is opened — request bytes never reach the
                // backend's application layer, so this is pre-wire under
                // the unified `request_reached_wire` boundary. Classify as
                // ConnectionRefused so `request_reached_wire == false` and
                // the connect-failure retry can replay regardless of HTTP
                // method idempotency. (Previous mapping to ProtocolError
                // disagreed with `is_connect_class` and broke the
                // single-classifier-boundary invariant.)
                GrpcBackendUnavailableKind::H2cHandshake => ErrorClass::ConnectionRefused,
                // The peer accepted the connection, then answered in another
                // protocol or ended it before HTTP/2 was established, and it
                // has never completed HTTP/2. The client's gRPC `Content-Type`
                // chose HTTP/2, so this is no evidence about the backend.
                // Pre-wire like the handshake kinds above, so a
                // connect-failure retry may still rotate to another target.
                GrpcBackendUnavailableKind::ProtocolMismatch
                | GrpcBackendUnavailableKind::ProtocolUnproven => {
                    ErrorClass::BackendProtocolMismatch
                }
                GrpcBackendUnavailableKind::DnsResolution
                | GrpcBackendUnavailableKind::InvalidServerName => ErrorClass::DnsLookupError,
                GrpcBackendUnavailableKind::Connect => ErrorClass::ConnectionRefused,
                // `BackendRequest` is emitted from `sender.send_request().await`
                // after the H2 connection is established and ALPN has succeeded.
                // The request headers may already be on the wire; this is a
                // post-wire failure by definition. Map to `ConnectionReset`
                // (mid-stream reset) so `request_reached_wire` returns true and
                // the connect-failure retry path does NOT replay non-idempotent
                // POSTs across the same stream. The outer gRPC retry loops
                // narrow to the connect-class kinds via
                // `GrpcBackendUnavailableKind::is_connect_class()` so this
                // variant is excluded from `retry_on_connect_failure` regardless
                // of the class.
                GrpcBackendUnavailableKind::BackendRequest => ErrorClass::ConnectionReset,
                // The same class as [`classify_body_error`] gives this reset
                // when the response is streamed.
                GrpcBackendUnavailableKind::ResponseBody => {
                    let source = source
                        .as_deref()
                        .map(|source| source as &(dyn StdError + 'static));
                    if backend_h2_reset_in_chain(source, true) {
                        ErrorClass::ProtocolError
                    } else {
                        ErrorClass::ConnectionReset
                    }
                }
                // A buffered/replayable request was never dispatched (hyper
                // `is_canceled`) or explicitly rejected without application
                // processing (typed RFC 9113 NACK). Both are pre-wire pool
                // failures, so configured connect-failure retries can redial.
                GrpcBackendUnavailableKind::DispatchCanceled
                | GrpcBackendUnavailableKind::ProtocolNack => ErrorClass::ConnectionPoolError,
                // A trust-generation fence refused the transport before the
                // request reached the destination. Pre-wire, so retry may
                // acquire a fresh transport under the newly published authority
                // set, and health-neutral, because withdrawing a root is
                // gateway policy rather than evidence about the destination.
                GrpcBackendUnavailableKind::TrustWithdrawn => ErrorClass::TrustWithdrawn,
                // Gateway-side `connectionPool.tcp.maxConnections` refusal: the
                // destination is at its physical-connection ceiling and no new
                // socket was opened. Pre-wire, so `retry_on_connect_failure`
                // may rotate to another LB target — and health-NEUTRAL, so a
                // saturated ceiling never trips the destination's circuit
                // breaker / passive health (see the class docs).
                GrpcBackendUnavailableKind::MaxConnections => ErrorClass::BackendConnectionLimit,
            }
        }
        GrpcProxyError::ResourceExhausted(_) => ErrorClass::RequestError,
        GrpcProxyError::InvalidArgument(_) => ErrorClass::RequestError,
        GrpcProxyError::ResponseTooLarge(_) => ErrorClass::ResponseBodyTooLarge,
        // Gateway-local retention capacity, not a backend fault — see
        // `crate::proxy::response_buffer_budget`.
        GrpcProxyError::ResponseBufferCapacity(_) => {
            crate::proxy::response_buffer_budget::RESPONSE_BUFFER_OVERLOAD_ERROR_CLASS
        }
        GrpcProxyError::Internal(_) => ErrorClass::RequestError,
    }
}

/// Walk an `std::error::Error` chain starting at `start` and return the
/// first classification a typed downcast can pin down.
///
/// Recognises (in this order, per chain node):
/// 1. [`crate::proxy::stream_error::StreamSetupError`] — typed kind from a
///    stream-family construction site. Wins over everything because the
///    construction site explicitly declared the failure mode.
/// 2. `tokio_tungstenite::tungstenite::Error` — `ConnectionClosed` /
///    `AlreadyClosed` → `GracefulRemoteClose`; `Protocol(_)` → `ProtocolError`.
///    Other variants (Io / Tls / Http / Url) wrap typed sources we keep walking.
/// 3. `rustls::Error` — classified by [`classify_rustls_error`]. Every
///    rustls failure is `TlsError` when the CALLER independently knows it is
///    still connecting/setting up (`phase_is_connect = true`); otherwise it
///    is `ConnectionReset`, because a peer-supplied alert description or
///    handshake-message variant does not prove the request bytes never
///    crossed the encrypted channel (issue #4536). Mirrors the
///    [`crate::proxy::http2_pool::classify_chain_from`] template; since
///    every TLS path in the gateway flows through rustls, this catches
///    handshake / cert / alert errors without needing the lowercase `"tls"`
///    substring fallback that previously matched too aggressively.
/// 4. `std::io::Error` — kind / `raw_os_error == EADDRNOTAVAIL` → port
///    exhaustion / connect / reset / closed / timeout. Every pre-wire io
///    verdict is gated on `phase_is_connect`: (a) connect-phase RST,
///    refusal or `EADDRNOTAVAIL` → `ConnectionRefused` / `PortExhaustion`
///    (a SYN-RST is functionally `ECONNREFUSED`, and only a dial can
///    exhaust ephemeral ports); (b) rustls during setup → `TlsError`;
///    (c) the same kinds AFTER the connect phase → `ConnectionReset`
///    (post-wire), because nothing here proves the request was not
///    processed. `UnexpectedEof` with
///    rustls's missing-`close_notify` wording is `ConnectionClosed`
///    (teardown, not handshake) and is matched *before* the typed rustls
///    walk so a rustls payload cannot steal it as `TlsError`. Other
///    post-connect `UnexpectedEof` maps to `ConnectionClosed` (backend
///    FIN before a complete body).
/// 5. `hyper::Error` — `is_timeout` → `ReadWriteTimeout`;
///    `is_canceled` → `ConnectionPoolError` (request never dispatched;
///    hyper 1.9 contract, issue #3578, which the vendored hyper's patch 014
///    keeps); `is_incomplete_message` → `ConnectionClosed`.
///
/// Returns `None` only when the entire chain is exhausted with no typed
/// match — callers fall back to substring matching at that point.
fn classify_typed_chain(
    start: Option<&(dyn std::error::Error + 'static)>,
    phase_is_connect: bool,
) -> Option<ErrorClass> {
    let mut current = start;
    while let Some(err) = current {
        // Coalesced GenericPool create failures broadcast a cloneable
        // `SharedPoolCreateError` that already carries the creator's canonical
        // ErrorClass. Prefer it before walking io/rustls sources so H3/anyhow
        // waiters keep DNS/TLS/timeout/port-exhaustion/egress parity.
        if let Some(shared) = err.downcast_ref::<crate::pool::SharedPoolCreateError>() {
            return Some(shared.error_class());
        }
        // `HbonePoolError` is the shared dial/setup error for ALL mesh-transport
        // tunnels (HBONE raw-TCP, Sidecar mesh-mTLS, and the WebSocket Extended
        // CONNECT egress). Every variant is a pre-wire DIAL/setup failure, so its
        // own `error_class()` is the authoritative, phase-correct mapping — match
        // it FIRST so a boxed `HbonePoolError` keeps connect-failure semantics
        // (missing gateway SVID / invalid `mesh.spiffe_id` → `ConnectionPoolError`,
        // DNS failure → `DnsLookupError`, peer without Extended CONNECT →
        // `ProtocolError`) instead of falling through to its `#[source]` io error
        // (which the connect-phase io arm would map to `ConnectionRefused`) or to
        // the substring fallback. Mirrors how the HTTP HBONE / mesh-mTLS dispatch
        // paths classify `HbonePoolError` via `error_class()` directly; the
        // WebSocket dial returns the same error boxed, so without this downcast
        // the WS failure handler (`classify_boxed_setup_error`) would misclassify
        // pre-wire mesh setup failures as post-wire and corrupt
        // `retry_on_connect_failure`, backend-admission `connection_error`, and
        // circuit-breaker passive health.
        if let Some(hbone_err) = err.downcast_ref::<crate::proxy::hbone_pool::HbonePoolError>() {
            return Some(hbone_err.error_class());
        }
        // `MeshMtlsDialError` is the mesh-mTLS dial-PLAN resolution failure the
        // WebSocket egress path boxes when a cross-cluster target is missing its
        // SNI override / trust domain (or its pinned peer is unusable). Every
        // variant is a PRE-WIRE gateway-side reject — no backend was dialed — so
        // its own `error_class()` is authoritative (mirrors the `HbonePoolError`
        // arm above). Without this, the missing-SNI / trust-domain variants (no
        // `#[source]`) would fall through to the post-wire `RequestError` default
        // and get charged to backend / circuit-breaker health (issue #2010 codex).
        if let Some(dial_err) =
            err.downcast_ref::<crate::proxy::mesh_mtls_pool::MeshMtlsDialError>()
        {
            return Some(dial_err.error_class());
        }
        // `UnixBackendError` is the sidecar-ingress Unix dial/admission error the
        // WebSocket egress path boxes (issue #3732 / #3764). Most variants are
        // PRE-WIRE (admission, connect, and protocol setup before an upgrade /
        // request byte). `WebSocketHandshakeTimeout` is the deliberate exception:
        // the RFC 6455 upgrade request is flushed before the 101 wait, so
        // `error_class()` maps it to post-wire `ReadWriteTimeout` and
        // `retry_on_connect_failure` must not replay it. Match BEFORE the source
        // walk so a boxed `Connect(io)` is not re-derived from its io source, a
        // source-less policy reject does not fall through to the post-wire
        // `RequestError` default, and the upgrade-timeout class is not collapsed
        // into the substring `"timed out"` → `ConnectionTimeout` fallback.
        // Mirrors the `HbonePoolError` / `MeshMtlsDialError` arms.
        if let Some(unix_err) = err.downcast_ref::<crate::proxy::unix_backend::UnixBackendError>() {
            return Some(unix_err.error_class());
        }
        if let Some(setup_err) = err.downcast_ref::<crate::proxy::stream_error::StreamSetupError>()
        {
            // The inspected-prefix forward failed AFTER the dial, so bytes may
            // already have reached the backend: its io source is classified
            // post-wire whatever phase the caller reports (issue #7185), so a
            // reset there never becomes a pre-wire `ConnectionRefused`.
            if setup_err.kind
                == crate::proxy::stream_error::StreamSetupKind::BackendFirstBytesForward
                && let Some(class) =
                    classify_typed_chain(std::error::Error::source(setup_err), false)
            {
                return Some(class);
            }
            return Some(classify_stream_setup_kind(setup_err.kind));
        }
        if let Some(ws_err) = err.downcast_ref::<tokio_tungstenite::tungstenite::Error>() {
            use tokio_tungstenite::tungstenite::Error as WsError;
            match ws_err {
                WsError::ConnectionClosed | WsError::AlreadyClosed => {
                    return Some(ErrorClass::GracefulRemoteClose);
                }
                WsError::Protocol(_) => return Some(ErrorClass::ProtocolError),
                // The backend received the upgrade request and responded
                // with a non-101/200 HTTP response (4xx/5xx). Post-wire by
                // definition — the request crossed to the backend's
                // application layer. Classify as `RequestError` so
                // `request_reached_wire == true` and
                // `retry_on_connect_failure` does NOT replay the upgrade
                // (otherwise a 4xx upgrade rejection would loop forever
                // until max_retries is exhausted).
                WsError::Http(_) => return Some(ErrorClass::RequestError),
                // tokio-tungstenite's `connect_async_tls_with_config`
                // writes and flushes the backend Upgrade request BEFORE
                // it starts reading the response. Once we hit an io error
                // wrapped in `tungstenite::Error::Io`, the request bytes
                // may already be on the wire — even when the outer
                // classifier was invoked with `phase_is_connect=true`
                // (the WSS backend dial path). Without this explicit arm,
                // walking past WsError::Io into the io::Error arm would
                // apply the connect-phase override that maps
                // `ConnectionReset` → `ConnectionRefused` (pre-wire), and
                // the retry-loop predicate `!request_reached_wire(...)`
                // would replay the already-sent Upgrade (and the circuit
                // breaker would charge it as a connect-class failure).
                //
                // Conservative resolution: classify the inner io::Error
                // as if `phase_is_connect=false` so ambiguous kinds stay
                // post-wire. ECONNREFUSED is the one io kind we can be
                // confident about — it means the SYN got RST before any
                // bytes were written, so it's genuinely pre-wire even
                // through tungstenite. Trade: we lose retry-on-connect
                // coverage for some genuinely pre-wire errors that
                // surface as Error::Io(ConnectionReset/TimedOut), but
                // that's the right side of the safety boundary.
                //
                // The two pre-wire exceptions (ECONNREFUSED and the dial's
                // EADDRNOTAVAIL) still need the CALLER's phase (issue #7213):
                // the same errno on an established WebSocket session
                // (`classify_boxed_error`, `phase_is_connect = false`) proves
                // nothing about the request, so it keeps the post-wire twin
                // the io arm below uses.
                WsError::Io(io_err) => {
                    if phase_is_connect
                        && matches!(io_err.raw_os_error(), Some(99) | Some(49) | Some(10049))
                    {
                        return Some(ErrorClass::PortExhaustion);
                    }
                    return Some(match io_err.kind() {
                        std::io::ErrorKind::ConnectionRefused if phase_is_connect => {
                            ErrorClass::ConnectionRefused
                        }
                        std::io::ErrorKind::ConnectionRefused => ErrorClass::ConnectionReset,
                        std::io::ErrorKind::TimedOut => ErrorClass::ReadWriteTimeout,
                        std::io::ErrorKind::ConnectionReset => ErrorClass::ConnectionReset,
                        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionAborted => {
                            ErrorClass::ConnectionClosed
                        }
                        _ => ErrorClass::RequestError,
                    });
                }
                // Other variants (Tls, Capacity, Utf8, AttackAttempt,
                // Url, HttpFormat, WriteBufferFull) wrap typed sources we
                // keep walking for below — Tls in particular surfaces a
                // rustls::Error in the source chain and the rustls arm
                // handles phase gating.
                _ => {}
            }
        }
        if let Some(rustls_err) = err.downcast_ref::<rustls::Error>() {
            return Some(classify_rustls_error(rustls_err, phase_is_connect));
        }
        if let Some(io_err) = err.downcast_ref::<std::io::Error>() {
            // EADDRNOTAVAIL is an ephemeral-port exhaustion signal from a
            // *dial*, and `PortExhaustion` is pre-wire. Only claim it when
            // the caller independently knows it is still connecting: after
            // the connect phase the same errno cannot prove the request was
            // never processed, and a pre-wire class there would let
            // `retry_on_connect_failure` replay a non-idempotent request
            // past `retryable_methods` (issue #4536).
            if phase_is_connect
                && matches!(io_err.raw_os_error(), Some(99) | Some(49) | Some(10049))
            {
                return Some(ErrorClass::PortExhaustion);
            }
            // Peer TCP FIN without TLS `close_notify` is ordinary teardown
            // (Python `ssl`, many clients), not a handshake failure. Check
            // it *before* `rustls_error_from_chain`: a rustls payload in
            // `get_ref()` would otherwise steal this as `TlsError` /
            // `ConnectionReset` and override the close-notify substring
            // (the same class of bug as typing DNS over an egress-policy
            // denial). Post-wire `ConnectionClosed` so alerts keyed on
            // `tls_error` stay handshake-only.
            if matches!(io_err.kind(), std::io::ErrorKind::UnexpectedEof)
                && error_is_tls_close_without_notify(io_err)
            {
                return Some(ErrorClass::ConnectionClosed);
            }
            // rustls often surfaces as `io::Error` wrapping `rustls::Error`
            // in `get_ref()`. `source()` skips that payload and returns
            // the inner error's source instead. Walk `get_ref()` *before*
            // mapping the io kind so the phase boundary can run:
            // setup-phase rustls → `TlsError`; post-connect rustls →
            // `ConnectionReset`; no rustls + connect-phase RST →
            // `ConnectionRefused`. Typed rustls only — no Display match
            // on "tls" / "refused".
            if let Some(rustls_err) =
                rustls_error_from_chain(io_err as &(dyn std::error::Error + 'static))
            {
                return Some(classify_rustls_error(rustls_err, phase_is_connect));
            }
            match io_err.kind() {
                std::io::ErrorKind::TimedOut => {
                    return Some(if phase_is_connect {
                        ErrorClass::ConnectionTimeout
                    } else {
                        ErrorClass::ReadWriteTimeout
                    });
                }
                std::io::ErrorKind::ConnectionRefused => {
                    // Gated exactly like its `TimedOut` / `ConnectionReset`
                    // neighbours (issue #4536): ECONNREFUSED is pre-wire only
                    // when the caller knows a dial was in progress. Reported
                    // after the connect phase (an ICMP port-unreachable on a
                    // connected socket, a relay leg re-dial surfaced through a
                    // session error) it says nothing about whether the request
                    // was processed, so it stays post-wire.
                    return Some(if phase_is_connect {
                        ErrorClass::ConnectionRefused
                    } else {
                        ErrorClass::ConnectionReset
                    });
                }
                std::io::ErrorKind::ConnectionReset => {
                    // Three-way boundary, case (a): connect-phase RST with
                    // no rustls is functionally ECONNREFUSED. Handshake
                    // rustls was already classified above. A post-connect
                    // RST with no rustls stays ConnectionReset (case c) —
                    // some mTLS stacks RST without an alert, and that is
                    // indistinguishable from a mid-stream RST.
                    return Some(if phase_is_connect {
                        ErrorClass::ConnectionRefused
                    } else {
                        ErrorClass::ConnectionReset
                    });
                }
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionAborted => {
                    return Some(if phase_is_connect {
                        ErrorClass::ConnectionRefused
                    } else {
                        ErrorClass::ConnectionClosed
                    });
                }
                // Post-connect FIN / truncated body. Do *not* map connect-phase
                // UnexpectedEof: without rustls (already checked above) that is
                // an incomplete handshake, and treating it as `ConnectionClosed`
                // would make it post-wire and skip `retry_on_connect_failure`.
                std::io::ErrorKind::UnexpectedEof if !phase_is_connect => {
                    return Some(ErrorClass::ConnectionClosed);
                }
                _ => {}
            }
        }
        if let Some(hyper_err) = err.downcast_ref::<hyper::Error>() {
            if hyper_err.is_timeout() {
                return Some(ErrorClass::ReadWriteTimeout);
            }
            if hyper_err.is_canceled() {
                // hyper 1.9 contract (issue #3578 rejected a downgrade): the
                // request was never dispatched. Same class as pooled H2 /
                // gRPC DispatchCanceled. Typed `is_canceled` only — do not
                // match Display text such as "connection was not ready".
                return Some(ErrorClass::ConnectionPoolError);
            }
            if hyper_err.is_incomplete_message() {
                return Some(ErrorClass::ConnectionClosed);
            }
        }
        current = err.source();
    }
    None
}

/// True when a `rustls::Error` appears anywhere in `e`'s chain, including
/// `e` itself.
///
/// Distinguishes a TLS-layer failure wrapped as `io::Error` (TCP
/// connected, handshake then failed) from a connect-phase RST that really
/// is equivalent to ECONNREFUSED. Typed walk only — no Display matching.
///
/// `std::io::Error::source()` returns the *payload's* source, not the
/// payload. A custom error passed to [`std::io::Error::new`] is reachable
/// only via [`std::io::Error::get_ref`]. tokio-rustls / reqwest wrap
/// handshake failures that way (often as `ErrorKind::ConnectionReset`),
/// so walking `source()` alone would miss rustls and the connect-phase
/// RST collapse would label a TLS handshake failure as
/// `ConnectionRefused`.
pub(crate) fn rustls_error_in_chain(e: &(dyn std::error::Error + 'static)) -> bool {
    rustls_error_from_chain(e).is_some()
}

/// First `rustls::Error` in `e`'s chain, including `io::Error::get_ref()`.
pub(crate) fn rustls_error_from_chain<'a>(
    e: &'a (dyn std::error::Error + 'static),
) -> Option<&'a rustls::Error> {
    let mut current = Some(e);
    while let Some(err) = current {
        if let Some(rustls_err) = err.downcast_ref::<rustls::Error>() {
            return Some(rustls_err);
        }
        if let Some(io_err) = err.downcast_ref::<std::io::Error>()
            && let Some(inner) = io_err.get_ref()
        {
            current = Some(inner as &(dyn std::error::Error + 'static));
            continue;
        }
        current = err.source();
    }
    None
}

/// Whether a backend TLS handshake failed because the peer accepted none of the
/// ALPN protocols the gateway offered (RFC 7301 §3.2): the peer is up and
/// serves something else. Error path only.
pub(crate) fn error_is_alpn_refusal(e: &(dyn std::error::Error + 'static)) -> bool {
    matches!(
        rustls_error_from_chain(e),
        Some(rustls::Error::AlertReceived(
            rustls::AlertDescription::NoApplicationProtocol
        ))
    )
}

/// Map a typed rustls error onto the setup / post-connect boundary.
///
/// **The phase comes from the caller, never from the error** (issue #4536).
///
/// * During an independently known setup phase (`phase_is_connect = true` —
///   the H2/gRPC/H3/HBONE pool connect paths, the WebSocket backend dial via
///   [`classify_boxed_setup_error`], and reqwest's own `is_connect()` branch)
///   every rustls failure is [`ErrorClass::TlsError`], so a backend-mTLS or
///   certificate rejection during setup stays pre-wire and keeps the
///   `tls_error` operator signal (#4406 / #4476).
/// * `AlertReceived(CloseNotify)` is teardown, not handshake — same class
///   as omitted `close_notify` (#4051): [`ErrorClass::ConnectionClosed`].
/// * Otherwise the rustls error is conservatively
///   [`ErrorClass::ConnectionReset`] (post-wire). The variant is NOT evidence
///   of phase: rustls emits `AlertReceived(_)` for a fatal alert at any point
///   and `InappropriateHandshakeMessage` for any post-handshake handshake
///   message, both of which a peer can send after it has read a complete
///   request body. Classifying those pre-wire let a fully transmitted,
///   non-idempotent request be replayed by `retry_on_connect_failure` past
///   `retryable_methods`. This is a deliberate, partial reversal of #4476:
///   the alert kind no longer substitutes for phase context.
fn classify_rustls_error(err: &rustls::Error, phase_is_connect: bool) -> ErrorClass {
    if matches!(
        err,
        rustls::Error::AlertReceived(rustls::AlertDescription::CloseNotify)
    ) {
        return ErrorClass::ConnectionClosed;
    }
    if phase_is_connect {
        ErrorClass::TlsError
    } else {
        ErrorClass::ConnectionReset
    }
}

/// Pre-dial refusal emitted by `proxy::connect_websocket_backend` when the
/// target-effective backend TLS carries an SNI override the WebSocket transport
/// cannot apply (issue #2416): the dial derives both `Host` and the TLS server
/// name from the request URI, so honoring the URI host would silently verify the
/// wrong server name.
///
/// It is BOTH the emitted message and the classifier anchor below, so the two
/// cannot drift. Carries no configured value — the SNI itself is never echoed.
pub const WS_BACKEND_TLS_SNI_UNSUPPORTED: &str = "WebSocket backend dial refused: backend TLS SNI override is not supported on the WebSocket \
     transport";

/// Pre-dial refusal for a WebSocket upgrade to an `http2`/`grpc`-declared Unix
/// ingress socket (issue #3732).
///
/// That form would require RFC 8441 Extended CONNECT over the h2c Unix carrier.
/// It is deliberately NOT implemented, and it is deliberately NOT downgraded to
/// an HTTP/1.1 upgrade: the app behind an `http2`-declared socket speaks h2c
/// prior-knowledge only, so an H1 upgrade is unanswerable, and silently changing
/// the wire protocol the listener declared is exactly the fail-open the Unix
/// transport gate exists to prevent. Gateway-side and pre-dial, so it classifies
/// as `DispatchPolicyRejected`: non-retryable and neutral to backend health.
pub const WS_UNIX_H2C_EXTENDED_CONNECT_UNSUPPORTED: &str = "WebSocket backend dial refused: RFC 8441 Extended CONNECT over an h2c unix-socket ingress \
     carrier is not supported";

/// Pre-dial refusal for a WebSocket upgrade to a `mesh.unix_socket` target whose
/// tagged path failed data-plane admission (issue #3732).
///
/// The refusal is what keeps the fail-closed contract absolute: a Unix-tagged
/// target must never fall through to its schema-only loopback placeholder, which
/// on a sidecar is the gateway's OWN inbound listener port. Gateway-side and
/// pre-dial, so it is health-neutral and non-retryable.
pub const WS_UNIX_SOCKET_INADMISSIBLE: &str =
    "WebSocket backend dial refused: unix-socket ingress target failed data-plane admission";

/// Pre-dial refusal for a Unix WebSocket upgrade whose target-effective backend
/// URL has no safe URI authority.
///
/// A Unix socket has no network authority of its own; the parse-only upgrade URI
/// and the default Host header are derived from that backend URL. A malformed,
/// authority-less, or unsafe URL must not be rewritten to a substitute local
/// virtual host (which could select a different local application). Gateway-side
/// and pre-dial — no admission, no socket, no upgrade byte — so it classifies as
/// `DispatchPolicyRejected`: non-retryable and neutral to backend health. The
/// backend URL, socket path, and client Host are never echoed.
pub const WS_UNIX_BACKEND_AUTHORITY_INVALID: &str =
    "WebSocket backend dial refused: unix-socket backend URL has no safe authority";

/// Pre-dial refusal for an H3 mesh WebSocket upgrade whose target-effective
/// backend URL cannot provide the request path carried through the secured
/// tunnel.
///
/// Substituting `/` would silently change the authorized backend request target.
/// Gateway-side and pre-dial, so this is non-retryable and neutral to backend
/// health. The URL and its query are never echoed by this fixed error surface.
pub const WS_MESH_BACKEND_REQUEST_TARGET_INVALID: &str =
    "WebSocket backend dial refused: mesh backend request target is invalid";

/// Distinctive rustls wording when a peer TCP-FINs without TLS `close_notify`.
///
/// This is ordinary client teardown, not a handshake or record-layer failure.
/// Classifiers must match this phrase *before* the generic `" TLS "` token so
/// a clean session cannot be reported as [`ErrorClass::TlsError`].
pub const TLS_CLOSE_WITHOUT_NOTIFY: &str = "without sending TLS close_notify";

/// Walk an error chain and return true when rustls reported a missing
/// `close_notify` (typically `io::ErrorKind::UnexpectedEof` whose Display
/// contains [`TLS_CLOSE_WITHOUT_NOTIFY`]). Error-path only.
pub fn error_is_tls_close_without_notify(error: &(dyn StdError + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(err) = current {
        if err.to_string().contains(TLS_CLOSE_WITHOUT_NOTIFY) {
            return true;
        }
        current = err.source();
    }
    false
}

/// Operator-facing reason when a TLS handshake failed because the backend
/// spoke plaintext HTTP while `backend_scheme` is `https` (the HTTP-family
/// default when omitted). Issue #5460.
///
/// Not a new [`ErrorClass`]: the failure stays [`ErrorClass::TlsError`] so
/// retry, circuit-breaker, and the client-facing
/// `X-Gateway-Error: connection_failure` contract are unchanged. Logs attach
/// this token as `error_reason`.
pub const ERROR_REASON_HTTPS_TO_PLAINTEXT: &str = "https_to_plaintext_backend";

/// Characteristic TLS-handshake wording when a plaintext HTTP/1.x peer
/// answers an `https` dial (OpenSSL `wrong version number`, rustls
/// `InvalidContentType` / `UnknownProtocolVersion`, an HTTP/1.x status line
/// arriving as a TLS record).
pub fn https_to_plaintext_from_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("wrong version number")
        || lower.contains("invalid tls record")
        || lower.contains("invalid content type")
        || message.contains("InvalidContentType")
        || message.contains("UnknownProtocolVersion")
        || lower.contains("http/1.0 ")
        || lower.contains("http/1.1 ")
}

/// Typed rustls variants that characteristically mean the peer sent
/// plaintext (or otherwise non-TLS) bytes during the handshake.
fn rustls_error_looks_like_https_to_plaintext(err: &rustls::Error) -> bool {
    matches!(
        err,
        rustls::Error::InvalidMessage(
            rustls::InvalidMessage::InvalidContentType
                | rustls::InvalidMessage::UnknownProtocolVersion
                | rustls::InvalidMessage::InvalidCcs,
        ),
    )
}

/// True when a backend dial/handshake error is the HTTPS-to-plaintext
/// mismatch (issue #5460). Prefers a typed `rustls::Error` in the chain,
/// then falls back to Display wording for OpenSSL / stringly wrappers.
pub fn error_looks_like_https_to_plaintext(error: &(dyn StdError + 'static)) -> bool {
    if let Some(rustls_err) = rustls_error_from_chain(error)
        && rustls_error_looks_like_https_to_plaintext(rustls_err)
    {
        return true;
    }
    let mut current = Some(error);
    while let Some(err) = current {
        if https_to_plaintext_from_message(&err.to_string()) {
            return true;
        }
        if let Some(io_err) = err.downcast_ref::<std::io::Error>()
            && let Some(inner) = io_err.get_ref()
        {
            current = Some(inner as &(dyn StdError + 'static));
            continue;
        }
        current = err.source();
    }
    false
}

/// Tightened substring fallback for boxed/reqwest errors when the typed
/// walk is exhausted.
///
/// Returns `Some(class)` for an anchored match, `None` otherwise. Tokens are
/// chosen to be robust against benign collisions (e.g., `"tls"` lowercased
/// matches "kettle" — checks here use specific multi-character anchors like
/// `"TLS"`, `" tls"`, `"tls "`, `"tls_"`, `"TlsError"`, plus rustls / SSL
/// variant names that are unlikely to appear in unrelated error wording).
///
/// This fallback only fires for non-rustls TLS implementations or for
/// stringly-typed errors where the typed source chain doesn't expose a
/// downcastable error — `classify_typed_chain` covers every typed case the
/// gateway emits in-process.
///
/// **Phase-gated like the typed walk (issues #4536, #7213).** The text of an
/// error is not phase evidence: `"timed out"`, `"refused"`, an
/// `EADDRNOTAVAIL` message or a TLS token seen after the connect phase cannot
/// prove the request never reached the backend. With `phase_is_connect =
/// false` each pre-wire verdict maps to the post-wire twin the typed walk
/// uses — timeout → `ReadWriteTimeout`, refusal → `ConnectionReset`, TLS text
/// → `ConnectionReset` (as `classify_rustls_error(.., false)`), and
/// port-exhaustion text is not claimed at all (only a dial can exhaust
/// ephemeral ports). DNS and the gateway-side dispatch refusals name a
/// failure that dialed nothing, so they keep their class in either phase.
fn classify_substring_fallback(
    error_str: &str,
    debug_str: &str,
    phase_is_connect: bool,
) -> Option<ErrorClass> {
    if phase_is_connect
        && (is_port_exhaustion_message(error_str) || is_port_exhaustion_message(debug_str))
    {
        return Some(ErrorClass::PortExhaustion);
    }
    // Gateway-side refusal of a resolved backend TLS SNI override the WebSocket
    // transport cannot carry (issue #2416): the dial never happened, so it is
    // the same non-retryable, backend-health-neutral dispatch class as an
    // egress denial (which `classify_boxed_with_phase` reads from its typed
    // marker before this fallback). Anchored BEFORE the certificate/TLS tokens, which
    // would otherwise misreport it as a handshake failure the backend caused.
    if error_str.contains(WS_BACKEND_TLS_SNI_UNSUPPORTED) {
        return Some(ErrorClass::DispatchPolicyRejected);
    }
    // Gateway-side refusal of a WebSocket upgrade to a Unix ingress socket that
    // is h2c-declared (Extended CONNECT unimplemented), inadmissible (issue
    // #3732), or whose target-effective backend URL has no safe authority. No
    // dial happened and no upgrade byte was written, so this is the same
    // non-retryable, backend-health-neutral dispatch class as the two refusals
    // above — and never a connect/protocol failure attributable to the
    // application.
    if error_str.contains(WS_UNIX_H2C_EXTENDED_CONNECT_UNSUPPORTED)
        || error_str.contains(WS_UNIX_SOCKET_INADMISSIBLE)
        || error_str.contains(WS_UNIX_BACKEND_AUTHORITY_INVALID)
        || error_str.contains(WS_MESH_BACKEND_REQUEST_TARGET_INVALID)
    {
        return Some(ErrorClass::DispatchPolicyRejected);
    }
    if error_str.contains("connect timeout") || error_str.contains("timed out") {
        return Some(if phase_is_connect {
            ErrorClass::ConnectionTimeout
        } else {
            ErrorClass::ReadWriteTimeout
        });
    }
    // Peer omitted TLS `close_notify` on close. Must run BEFORE the TLS
    // token block: the rustls wording contains `" TLS "` inside
    // `"sending TLS close_notify"` and would otherwise become `TlsError`.
    if error_str.contains(TLS_CLOSE_WITHOUT_NOTIFY) || debug_str.contains(TLS_CLOSE_WITHOUT_NOTIFY)
    {
        return Some(ErrorClass::ConnectionClosed);
    }
    // DNS — no typed error type bridges from reqwest/hyper-util's GAI
    // resolver, so substrings are the only signal here. Tokens are
    // distinctive multi-word phrases. Include the live Ferrum DNS-cache
    // wording (`DNS resolution returned no addresses`) so untyped
    // leftovers still classify with HTTP/gRPC.
    if debug_str.contains("dns error")
        || debug_str.contains("Name or service not known")
        || debug_str.contains("No such host")
        || debug_str.contains("no record found")
        || debug_str.contains("failed to lookup address")
        || debug_str.contains("DNS resolution returned no addresses")
        || debug_str.contains("DNS resolution failed")
        || error_str.contains("DNS resolution returned no addresses")
        || error_str.contains("DNS resolution failed")
    {
        return Some(ErrorClass::DnsLookupError);
    }
    if error_str.contains("refused") || debug_str.contains("ConnectionRefused") {
        return Some(if phase_is_connect {
            ErrorClass::ConnectionRefused
        } else {
            ErrorClass::ConnectionReset
        });
    }
    // TLS: anchor tokens to avoid the historical false positives where the
    // bare 3-char `"tls"` matched any string (e.g., a backend hostname
    // ending in `tls.example.com`). Each anchor below is either capitalized
    // ("TLS", "SSL"), CamelCase rustls variant names, or a 3-char `tls`
    // followed by a punctuation/whitespace boundary that wouldn't appear
    // inside a normal hostname.
    if error_str.contains("certificate")
        || debug_str.contains("certificate")
        || debug_str.contains("Certificate")
        || debug_str.contains("AlertReceived")
        || debug_str.contains("HandshakeFailure")
        || debug_str.contains("InvalidCertificate")
        || debug_str.contains(" SSL ")
        || debug_str.contains("SslError")
        || debug_str.contains(" TLS ")
        || debug_str.contains("TlsError")
        || debug_str.contains("tls handshake")
        || debug_str.contains("tls alert")
    {
        return Some(if phase_is_connect {
            ErrorClass::TlsError
        } else {
            ErrorClass::ConnectionReset
        });
    }
    // Reset / broken pipe — typed io::Error already caught these in the
    // typed walk; the substrings here only fire for stringified errors
    // (plain `String` boxed as `dyn Error`, plus any call site that did
    // `e.to_string()` before reaching the classifier — TCP fast-path
    // copy errors stringify their io::Error before classifying). Anchored multi-word phrases avoid
    // the historical false-positive matches where a bare `"reset"`
    // substring caught unrelated wording (`"reset_stream"`, `"upstream"`).
    //
    // Match BOTH lowercase application wording and the capitalized OS
    // wording that `io::Error::Display` emits — `Connection reset by peer`,
    // `Broken pipe`, etc. (capital first letter from libc's `strerror`).
    // Without the capitalized variants, stringified IO errors miss the
    // typed walk and fall through to `RequestError`.
    if error_str.contains("connection reset")
        || error_str.contains("Connection reset")
        || debug_str.contains("ConnectionReset")
    {
        return Some(ErrorClass::ConnectionReset);
    }
    if error_str.contains("broken pipe")
        || error_str.contains("Broken pipe")
        || error_str.contains("connection closed")
        || error_str.contains("Connection aborted")
        || debug_str.contains("BrokenPipe")
        || debug_str.contains("ConnectionAborted")
    {
        return Some(ErrorClass::ConnectionClosed);
    }
    None
}

/// Classify a generic boxed error (e.g. from WebSocket connections, TCP
/// relays, or other non-reqwest sources) into an `ErrorClass`.
///
/// **Two-phase classification:**
/// 1. [`classify_typed_chain`] walks the `source()` chain for typed
///    downcasts (`StreamSetupError`, `tungstenite::Error`, `rustls::Error`,
///    `io::Error`, `hyper::Error`).
/// 2. If the typed walk returns `None`, fall back to
///    [`classify_substring_fallback`] (anchored substring tokens).
///
/// New code SHOULD add a typed downcast in `classify_typed_chain` rather
/// than extend the substring set — the substring fallback is intentionally
/// kept narrow to avoid the historical false-positive matches where bare
/// 3-char tokens like `"tls"` matched unrelated wording.
pub fn classify_boxed_error(e: &(dyn std::error::Error + Send + Sync + 'static)) -> ErrorClass {
    // phase_is_connect=false: callers of classify_boxed_error are typically
    // post-connect (WebSocket session, TCP relay mid-stream); pre-wire
    // callers go through `classify_boxed_setup_error` (below) or
    // `classify_reqwest_error::is_connect()` which set the flag explicitly.
    classify_boxed_with_phase(e, false)
}

/// Classify a boxed setup-phase error (`phase_is_connect = true`).
///
/// Use this from contexts where the error is known to be pre-wire — the
/// connect / TLS handshake / ALPN negotiation hasn't completed and request
/// bytes have not crossed to the backend's application layer. The
/// canonical use is the WebSocket backend dial path
/// ([`crate::proxy::connect_websocket_backend`] callers): a TLS handshake
/// failure there must classify as `TlsError` (pre-wire) rather than
/// `ConnectionReset` (mid-stream) so `request_reached_wire == false` and
/// `retry_on_connect_failure` can replay safely.
///
/// Falls back to the same anchored substring set as
/// [`classify_boxed_error`] when the typed walk doesn't pin down a class.
pub fn classify_boxed_setup_error(
    e: &(dyn std::error::Error + Send + Sync + 'static),
) -> ErrorClass {
    classify_boxed_with_phase(e, true)
}

fn classify_boxed_with_phase(
    e: &(dyn std::error::Error + Send + Sync + 'static),
    phase_is_connect: bool,
) -> ErrorClass {
    // Gateway-side `connectionPool.tcp.maxConnections` refusal: no socket was
    // opened and nothing reached the wire, so this is a PRE-wire, health-neutral
    // refusal (`BackendConnectionLimit`), matching the typed classes the
    // direct-H2, gRPC and HBONE pools already return. Checked before the
    // typed/substring walk because the refusal carries no io/hyper/rustls type
    // and would otherwise fall through to the `RequestError` catch-all, which
    // `request_reached_wire` treats as POST-wire.
    let plain: &(dyn std::error::Error + 'static) = e;
    if crate::backend_conn_limit::is_backend_connection_limit_error(plain) {
        return ErrorClass::BackendConnectionLimit;
    }
    // Gateway-side egress-policy rejection (a literal-IP WebSocket backend
    // blocked before any dial, a denied resolve or `dns_override`). A distinct,
    // non-retryable, backend-health-neutral dispatch class, read from the typed
    // `dns::EgressPolicyDenied` marker and never from error text (issue #7811).
    if crate::dns::error_chain_is_egress_policy_denial(plain) {
        return ErrorClass::DispatchPolicyRejected;
    }
    if let Some(class) = classify_typed_chain(Some(e), phase_is_connect) {
        return class;
    }
    let error_str = format!("{}", e);
    let debug_str = format!("{:?}", e);
    classify_substring_fallback(&error_str, &debug_str, phase_is_connect)
        .unwrap_or(ErrorClass::RequestError)
}

/// Is this `reqwest::Error` an HTTP/2 **protocol NACK** — a per-RFC-9113
/// guarantee that the backend did NOT process this request (issue #4074)?
///
/// Two shapes, and only these two:
///
/// * a REMOTE `GOAWAY` with `NO_ERROR` — a graceful shutdown, so this stream
///   was never started (RFC 9113 §6.8), and
/// * a REMOTE `RST_STREAM` with `REFUSED_STREAM` — explicitly "not processed"
///   (RFC 9113 §8.7).
///
/// This is the exact predicate reqwest's own default retry policy
/// (`retry::Builder::default()` → `Classifier::ProtocolNacks`) uses to replay a
/// request internally, and it only does so for a body it can `try_clone()` —
/// i.e. a `Bytes` it holds in full. Handing reqwest a streaming carrier (which
/// is what the `backend_write_timeout_ms` upload pump does for a buffered
/// upload, issue #4055) makes `try_clone()` return `None` and silently disables
/// that replay. Ferrum re-establishes it at its own dispatch layer, where the
/// collected buffer is still owned, using this predicate — see
/// `proxy::send_buffered_upload_with_protocol_nack_replay`.
///
/// Typed only: the walk downcasts to `h2::Error` (reqwest and Ferrum resolve the
/// same `h2` 0.4 crate) and reads `reason()`. There is deliberately no substring
/// fallback — a mis-detected NACK would replay a non-idempotent request the
/// backend may already have processed.
///
/// Error path only.
pub fn reqwest_error_is_protocol_nack(e: &reqwest::Error) -> bool {
    error_chain_is_protocol_nack(e)
}

/// Share reqwest's typed RFC 9113 rejection proof with buffered native gRPC.
/// h2 surfaces a remote GOAWAY on a response future only when its stream ID
/// exceeds last_stream_id. Never infer this guarantee from an error message,
/// and never use it after response headers or with an unreplayable upload.
pub(crate) fn error_chain_is_protocol_nack(e: &(dyn StdError + 'static)) -> bool {
    let mut source = Some(e);
    while let Some(err) = source {
        if let Some(h2_err) = err.downcast_ref::<h2::Error>()
            && h2_err.is_remote()
            && ((h2_err.is_go_away() && h2_err.reason() == Some(h2::Reason::NO_ERROR))
                || (h2_err.is_reset() && h2_err.reason() == Some(h2::Reason::REFUSED_STREAM)))
        {
            return true;
        }
        source = StdError::source(err);
    }
    false
}

/// Whether an HTTP/1.1 exchange failed because the backend's bytes are not an
/// HTTP/1.x response at all: the parser found no `HTTP/1.` version where the
/// status line belongs, or bytes arrived before any request was written, as an
/// HTTP/2 server's opening `SETTINGS` does. The backend is up and sent
/// something, which a refused, reset, or silent connection never does.
///
/// hyper has no public predicate for either case and `httparse` keeps the
/// reason in an enum hyper maps away, so this compares the crates' fixed
/// descriptions, which a unit test pins against the vendored versions. A
/// drifted description only loses the refinement: the failure then keeps its
/// transport class.
///
/// This is evidence about the bytes, not about the backend's health. A caller
/// also needs to know whether the target has served HTTP/1.1; see
/// `backend_dispatch::attribute_http1_dispatch_failure`. Error path only.
pub fn error_is_non_http1_answer(error: &(dyn StdError + 'static)) -> bool {
    use tokio_tungstenite::tungstenite::{Error as WsError, error::ProtocolError};
    let mut current = Some(error);
    while let Some(err) = current {
        if let Some(hyper_err) = err.downcast_ref::<hyper::Error>() {
            let description = hyper_err.to_string();
            if description == "invalid HTTP version parsed"
                || description == "received unexpected message from connection"
            {
                return true;
            }
        }
        if let Some(WsError::Protocol(ProtocolError::HttparseError(parse_err))) =
            err.downcast_ref::<WsError>()
        {
            return parse_err.to_string() == "invalid HTTP version";
        }
        current = err.source();
    }
    false
}

/// Whether an HTTP/1.1 exchange ended because the backend closed or reset the
/// connection, or dropped the request, before it sent an answer.
///
/// Only what happened after the TCP connection was accepted counts: an
/// `io::Error` is read only inside the exchange's own `hyper` or WebSocket
/// error, so a refused or reset dial is not one. A TLS alert, a certificate
/// failure, a timeout, and an error of the client's own upload are not one
/// either.
///
/// What a missing answer says about the backend depends on the request; see
/// `backend_dispatch::attribute_http1_dispatch_failure`. Error path only.
pub fn error_is_unanswered_close(error: &(dyn StdError + 'static)) -> bool {
    use tokio_tungstenite::tungstenite::{Error as WsError, error::ProtocolError};
    if rustls_error_in_chain(error) {
        return false;
    }
    let mut current = Some(error);
    let mut inside_exchange = false;
    while let Some(err) = current {
        if let Some(ws_err) = err.downcast_ref::<WsError>() {
            return match ws_err {
                WsError::Protocol(ProtocolError::HandshakeIncomplete) => true,
                WsError::Io(io_err) => io_error_is_dropped_connection(io_err),
                _ => false,
            };
        }
        if let Some(hyper_err) = err.downcast_ref::<hyper::Error>() {
            if hyper_err.is_user() || hyper_err.is_timeout() {
                return false;
            }
            if hyper_err.is_incomplete_message() || hyper_err.is_canceled() || hyper_err.is_closed()
            {
                return true;
            }
            inside_exchange = true;
        } else if inside_exchange && let Some(io_err) = err.downcast_ref::<std::io::Error>() {
            return io_error_is_dropped_connection(io_err);
        }
        current = err.source();
    }
    false
}

/// Whether the peer closed or reset an established connection.
pub(crate) fn io_error_is_dropped_connection(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof
    )
}

/// Whether a WebSocket upgrade failed because the backend answered it with an
/// ordinary HTTP/1.x response instead of `101`.
pub(crate) fn error_is_websocket_http_refusal(error: &(dyn StdError + 'static)) -> bool {
    use tokio_tungstenite::tungstenite::Error as WsError;
    let mut current = Some(error);
    while let Some(err) = current {
        if let Some(ws_err) = err.downcast_ref::<WsError>() {
            return matches!(ws_err, WsError::Http(_));
        }
        current = err.source();
    }
    false
}

/// Classify a `reqwest::Error` into an `ErrorClass` by walking its typed
/// source chain and falling back to anchored substring matches.
///
/// Called on the error path only.
///
/// **Connect / setup / cancel / reset boundary.** reqwest's `is_connect()`
/// is TCP-only, and this classifier sees only the finished error value — it
/// has NO independent knowledge of whether the TLS handshake had completed
/// once `is_connect()` is false. Anything discovered outside the connect
/// branch is therefore treated as post-wire (issue #4536). The cases:
///
/// 1. **Connect-phase TCP** (`is_connect() = true`, no rustls): RST /
///    refused collapse to `ConnectionRefused` (a RST'd SYN is
///    ECONNREFUSED). Unchanged.
/// 2. **Setup-phase TLS** (typed `rustls::Error` in an independently known
///    connect/setup context): `TlsError`.
/// 3. **Pool cancel** (`hyper::Error::is_canceled()`, no rustls):
///    `ConnectionPoolError`. Live backend-mTLS on the reqwest HTTP/1 path
///    lands here: hyper-util completes the connector, the connection
///    future then dies (TLS 1.3 post-handshake `CertificateRequired`),
///    and the queued request is canceled with no rustls in the chain
///    (issue #4406). Typed `is_canceled` only — not Display text.
/// 4. **Post-connect ambiguous failure** (`is_connect() = false`, not
///    canceled): RST, refusal, `EADDRNOTAVAIL` and rustls errors all stay
///    `ConnectionReset` / post-wire. A peer-provided TLS alert cannot prove
///    that no application bytes were processed — rustls raises
///    `AlertReceived(_)` for a fatal alert at any point and
///    `InappropriateHandshakeMessage` for a post-handshake handshake message
///    (TLS 1.3 post-handshake client auth, RFC 8446 §4.6.2), both of which an
///    origin can send after reading a whole POST body. **Consequence, and a
///    deliberate partial reversal of #4406/#4476:** a live backend-mTLS
///    rejection that reaches this classifier as a typed rustls alert with
///    `is_connect() = false` is now `ConnectionReset` (post-wire,
///    `backend_error`) rather than `TlsError`. Setup-phase mTLS rejections
///    keep `TlsError` through case 2 — every pool that dials for itself
///    (direct H2, gRPC, native H3, HBONE / mesh-mTLS, the WebSocket dial,
///    `GenericPool`) classifies with its own construction-site phase. Only
///    reqwest's shared HTTP/1 connection pool cannot report the phase; making
///    it pre-wire again would require a handshake-completion signal out of the
///    connector (see `docs/error_classification.md`).
///
/// **Order:**
/// 1. Egress-policy denial (gateway-side, backend-health-neutral), from the
///    typed `dns::EgressPolicyDenied` marker in the source chain.
/// 2. `is_connect()` branch — pre-wire by construction:
///    - Port-exhaustion typed walk via [`is_port_exhaustion`]. Deliberately
///      INSIDE this branch: `PortExhaustion` is pre-wire, and only a dial can
///      exhaust ephemeral ports (issue #4536).
///    - `is_timeout()` → `ConnectionTimeout`.
///    - [`classify_typed_chain`] with `phase_is_connect = true`. Connect-phase
///      RSTs collapse to `ConnectionRefused` unless a `rustls::Error` is in
///      `io::Error::get_ref()` (then `TlsError`, because this branch IS the
///      setup phase). Every class here MUST satisfy
///      `request_reached_wire == false` so `retry_on_connect_failure` fires.
///    - DNS substring fallback (no typed DNS error from reqwest/hyper-util).
///    - Generic refused fallback.
/// 3. `is_timeout()` (post-connect) → `ReadWriteTimeout`.
/// 4. [`classify_typed_chain`] with `phase_is_connect = false` — rustls is
///    conservatively `ConnectionReset` (case 4); hyper `is_canceled` is
///    `ConnectionPoolError` (case 3); other mid-stream classification.
/// 5. Typed backend HTTP/2 reset ([`is_backend_h2_reset`], and with any reason
///    while the response body is read) → `ProtocolError`, the same verdict
///    [`classify_body_error`] gives a streaming body.
/// 6. HTTP/2 protocol-error substring fallback (`h2` / `GOAWAY` / `RESET_STREAM`).
pub fn classify_reqwest_error(e: &reqwest::Error) -> ErrorClass {
    // A DnsCacheResolver egress-policy denial (a hostname that resolves — or
    // rebinds — to a blocked IP) surfaces as a connect-phase io error whose
    // payload is the typed `dns::EgressPolicyDenied` marker. Classify it as the
    // non-retryable, backend-health-neutral DispatchPolicyRejected BEFORE the
    // is_connect() typed/DNS fallback mislabels it (DnsLookupError /
    // ConnectionRefused), which would retry it under retry_on_connect_failure
    // and charge passive health / the circuit breaker as a connect-class
    // failure. Never matched on text: the formatted chain of a post-connect
    // error carries the backend's GOAWAY debug data (issue #7811).
    if crate::dns::error_chain_is_egress_policy_denial(e) {
        return ErrorClass::DispatchPolicyRejected;
    }

    if e.is_connect() {
        // Port exhaustion is a DIAL failure and `PortExhaustion` is pre-wire,
        // so it is only claimed inside the connect phase (issue #4536).
        // Checked before `is_timeout()` so an EADDRNOTAVAIL that reqwest also
        // reports as a connect timeout keeps the more specific class it had
        // when this walk ran ahead of the whole function.
        if is_port_exhaustion(e) {
            return ErrorClass::PortExhaustion;
        }
        if e.is_timeout() {
            return ErrorClass::ConnectionTimeout;
        }
        if let Some(class) = classify_typed_chain(StdError::source(e), true) {
            // CRITICAL: every typed-walk return inside is_connect() is
            // pre-wire by construction. `classify_typed_chain` enforces this
            // when `phase_is_connect = true` (connect-phase RSTs collapse to
            // ConnectionRefused, etc.).
            return class;
        }

        let source_chain = format!("{:?}", e);
        if source_chain.contains("dns error")
            || source_chain.contains("Name or service not known")
            || source_chain.contains("No such host")
            || source_chain.contains("no record found")
            || source_chain.contains("failed to lookup address")
        {
            return ErrorClass::DnsLookupError;
        }
        // After typed rustls and io walks, the remaining TLS-error wording
        // would come from non-rustls sources (none exist in-process today)
        // OR from reqwest's own connect-error Display. Anchored tokens —
        // see `classify_substring_fallback` for the rationale.
        if source_chain.contains("certificate")
            || source_chain.contains("Certificate")
            || source_chain.contains("AlertReceived")
            || source_chain.contains("HandshakeFailure")
            || source_chain.contains("InvalidCertificate")
            || source_chain.contains("TlsError")
            || source_chain.contains(" TLS ")
            || source_chain.contains("tls handshake")
        {
            return ErrorClass::TlsError;
        }
        // Generic connect failure — refused/reset both pre-wire.
        return ErrorClass::ConnectionRefused;
    }

    if e.is_timeout() {
        return ErrorClass::ReadWriteTimeout;
    }

    // Post-TCP: reqwest's is_connect() is TCP-only, so nothing here proves
    // the request is still in setup. A typed rustls error therefore maps to
    // ConnectionReset (post-wire, issue #4536), never TlsError. hyper
    // is_canceled is ConnectionPoolError (pre-wire, no rustls on this
    // request). Other typed io/hyper is mid-stream.
    if let Some(class) = classify_typed_chain(StdError::source(e), false) {
        return class;
    }

    // A backend RST_STREAM / GOAWAY reaches here typed, as the `h2::Error`
    // under reqwest's hyper error, and its text carries no token the substring
    // fallback below recognizes, so it used to fall through to `RequestError`
    // and be banked as a backend success. Same predicate as the streaming
    // classifier (`classify_body_error`). `ProtocolError` is post-wire: a reset
    // before response headers stays out of `retry_on_connect_failure`, because
    // the backend may already have processed the request. reqwest types a failed
    // read of the response body as a body or decode error.
    let response_body = e.is_body() || e.is_decode();
    if backend_h2_reset_in_chain(StdError::source(e), response_body) {
        return ErrorClass::ProtocolError;
    }

    // HTTP/2 protocol errors that are not a typed backend reset fall back to
    // substring matching. Tokens are HTTP/2-specific, not generic.
    let source_chain = format!("{:?}", e);
    if source_chain.contains("GOAWAY")
        || source_chain.contains("RESET_STREAM")
        || source_chain.contains("h2::")
    {
        return ErrorClass::ProtocolError;
    }
    if source_chain.contains("closed before")
        || source_chain.contains("incomplete message")
        || source_chain.contains("IncompleteMessage")
        || source_chain.contains("unexpected end")
        || source_chain.contains("UnexpectedEof")
    {
        return ErrorClass::ConnectionClosed;
    }

    ErrorClass::RequestError
}

/// Classify a post-connect hyper HTTP/1.1 client error exactly as
/// [`classify_reqwest_error`] classifies the same failure when reqwest wraps
/// it: the direct HTTP/1.1 pool (issue #5588) sends on the same hyper client
/// connection reqwest used, so the same wire failure must keep the same class
/// for retries, passive health, and the circuit breaker.
pub fn classify_hyper_client_error(e: &hyper::Error) -> ErrorClass {
    if e.is_timeout() {
        return ErrorClass::ReadWriteTimeout;
    }
    if let Some(class) = classify_typed_chain(Some(e), false) {
        return class;
    }
    let source_chain = format!("{:?}", e);
    if source_chain.contains("closed before")
        || source_chain.contains("incomplete message")
        || source_chain.contains("IncompleteMessage")
        || source_chain.contains("unexpected end")
        || source_chain.contains("UnexpectedEof")
    {
        return ErrorClass::ConnectionClosed;
    }
    ErrorClass::RequestError
}

/// Whether `err` is an HTTP/2 `RST_STREAM` or `GOAWAY` the BACKEND caused.
///
/// Only backend-caused frames count: received from the peer (`is_remote`) or
/// sent by h2 because the peer violated the protocol (`is_library`). A
/// gateway-originated reset (hyper resetting the backend stream because the
/// gateway's request body errored, e.g. a client reset relayed as CANCEL, an
/// authorization expiry, or a request-size refusal) or a bare reason
/// (`h2::Error::from(Reason)`) is not charged to the backend.
///
/// `response_body` says the error ended a read of the response body. There
/// `NO_ERROR` counts like any other reason: h2 never reports a reset that
/// follows the backend's END_STREAM (the early response of RFC 9113 §8.1), so
/// this one cut the response short. Before the response headers `NO_ERROR` is
/// excluded: a `NO_ERROR` GOAWAY is a graceful shutdown.
///
/// Shared by [`classify_body_error`] (streaming bodies) and
/// [`classify_reqwest_error`] (request-phase errors and buffered body reads),
/// so the same backend reset gets the same class on every reqwest arm. Typed,
/// and allocates nothing.
fn is_backend_h2_reset(err: &(dyn StdError + 'static), response_body: bool) -> bool {
    err.downcast_ref::<h2::Error>().is_some_and(|h2_err| {
        (h2_err.is_remote() || h2_err.is_library())
            && h2_err
                .reason()
                .is_some_and(|reason| response_body || reason != h2::Reason::NO_ERROR)
    })
}

/// [`is_backend_h2_reset`] anywhere in `start`'s source chain.
fn backend_h2_reset_in_chain(
    start: Option<&(dyn StdError + 'static)>,
    response_body: bool,
) -> bool {
    let mut current = start;
    while let Some(err) = current {
        if is_backend_h2_reset(err, response_body) {
            return true;
        }
        current = err.source();
    }
    false
}

/// Whether the error chain contains a native-H3 stream error
/// (`h3::error::StreamError`), i.e. it came from the native-H3 response body
/// rather than a reqwest/hyper/io path. Used to route H3 body errors through the
/// H3-aware classifier in [`classify_body_error`].
fn h3_stream_error_in_chain(e: &(dyn std::error::Error + 'static)) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(node) = current {
        if node.downcast_ref::<h3::error::StreamError>().is_some() {
            return true;
        }
        current = node.source();
    }
    false
}

/// Classify an error that was emitted by a streaming response body wrapper
/// (i.e. after response headers have been sent to the client).
///
/// Returns `(ErrorClass, client_disconnected)` where `client_disconnected`
/// is `true` only when the error chain specifically identifies the client as
/// the disconnecting side — i.e. hyper `is_canceled`. `is_incomplete_message`
/// indicates backend truncation and is classified as `ConnectionClosed` with
/// `client_disconnected=false`.
/// Raw IO resets (`BrokenPipe`/`ConnectionReset`/`ConnectionAborted`) are
/// returned with `client_disconnected=false` because in this classifier's
/// context (`ProxyBody::poll_frame` reading the backend response body) those
/// signals identify a backend mid-stream failure, not a client abort.
///
/// Walks `source()` chain so wrapped `hyper::Error` and `io::Error`
/// instances are inspected regardless of how many layers of `Box<dyn Error>`
/// sit between them and the caller.
pub fn classify_body_error(e: &(dyn std::error::Error + 'static)) -> (ErrorClass, bool) {
    // A body error is post-headers by definition, so `EADDRNOTAVAIL` here
    // cannot be a dial's port exhaustion (a pre-wire class, issues #4536 and
    // #7213). Charge it as the post-wire backend failure the typed io walk
    // gives a post-connect reset, so the deferred dispatch does not bank it
    // as a success.
    if is_port_exhaustion(e) {
        return (ErrorClass::ConnectionReset, false);
    }

    // Native-H3 streaming bodies surface `h3::error::StreamError` (e.g.
    // `RemoteTerminate`, `HeaderTooBig`, `H3_INTERNAL_ERROR`), which is neither
    // an io nor a hyper error — the generic walk below would fall through to
    // `RequestError` with `connection_error == false` and the deferred dispatch
    // would bank it as a phantom SUCCESS. Route it through the H3-aware
    // classifier so a mid-stream H3 reset / protocol fault on an already-2xx
    // response trips CB / passive-health. It is a backend error, not a client
    // disconnect (`disconnected = false`); graceful H3 closes never reach here
    // (`H3FrameSource` recovers a complete body to a clean EOS).
    if h3_stream_error_in_chain(e) {
        let class = crate::http3::client::classify_http3_error(e);
        // An h3 stream error that reaches the body error path is a genuine
        // backend failure: graceful closes (H3_NO_ERROR / GOAWAY) are recovered
        // to a clean EOS by `H3FrameSource` before this point, so anything left
        // is a real mid-stream fault. If the H3 classifier could only produce a
        // class the deferred dispatch does NOT count as a failure (notably the
        // `RequestError` catch-all for `HeaderTooBig`, whose display text matches
        // no heuristic), surface it as `ProtocolError` so it trips CB /
        // passive-health instead of banking a phantom success.
        let class = if crate::proxy::backend_dispatch::error_class_is_post_wire_backend_failure(
            Some(class),
        ) {
            class
        } else {
            ErrorClass::ProtocolError
        };
        return (class, false);
    }

    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = current {
        if let Some(io_err) = err.downcast_ref::<std::io::Error>() {
            match io_err.kind() {
                std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::UnexpectedEof => {
                    // Backend closed mid-stream, or FIN'd before delivering its
                    // declared Content-Length (native-H3 `H3FrameSource`
                    // truncation surfaces `UnexpectedEof`) — a backend fault, not
                    // a client disconnect.
                    return (ErrorClass::ConnectionClosed, false);
                }
                std::io::ErrorKind::TimedOut => {
                    return (ErrorClass::ReadWriteTimeout, false);
                }
                _ => {}
            }
        }
        // A backend RST_STREAM or GOAWAY that ends the response body mid-stream.
        // hyper's H2 body surfaces it as `hyper::Error(Body)` whose source is the
        // `h2::Error`, and neither its Display nor its Debug text carries a token
        // the string fallback recognizes, so it used to fall through to
        // `RequestError` and the deferred dispatch banked a phantom success.
        // See `is_backend_h2_reset` for which frames are charged.
        if is_backend_h2_reset(err, true) {
            return (ErrorClass::ProtocolError, false);
        }
        if let Some(hyper_err) = err.downcast_ref::<hyper::Error>() {
            // `is_canceled` maps to a client-side cancellation (e.g. the client
            // dropped the request future). `is_incomplete_message` means the
            // backend truncated the response — not a client disconnect.
            if hyper_err.is_canceled() {
                return (ErrorClass::ClientDisconnect, true);
            }
            if hyper_err.is_incomplete_message() {
                return (ErrorClass::ConnectionClosed, false);
            }
            if hyper_err.is_timeout() {
                return (ErrorClass::ReadWriteTimeout, false);
            }
            // Fall through to string-based inspection below.
        }
        current = err.source();
    }

    // String fallback for boxed backend errors that don't expose typed
    // downcasts (e.g. reqwest::Error wrapped in Box<dyn Error>).
    let error_str = format!("{}", e);
    let debug_str = format!("{:?}", e);
    let error_str_lower = error_str.to_ascii_lowercase();
    // Policy-enforced truncation from SizeLimitedStreamingResponse — classify
    // explicitly so dashboards can distinguish response size-limit enforcement
    // from generic backend/body errors.
    if error_str_lower.contains("response body exceeds maximum size") {
        return (ErrorClass::ResponseBodyTooLarge, false);
    }
    // Only classify string-only errors as client disconnects when the message
    // names the client as the canceling side. Bare "canceled" is ambiguous:
    // backend H2 RST_STREAM and other peer-side aborts can render that way.
    if error_str_lower.contains("client disconnected")
        || error_str_lower.contains("client canceled")
        || error_str_lower.contains("client cancelled")
        || error_str_lower.contains("request canceled by client")
        || error_str_lower.contains("request cancelled by client")
    {
        return (ErrorClass::ClientDisconnect, true);
    }
    if error_str_lower.contains("canceled") || error_str_lower.contains("cancelled") {
        return (ErrorClass::ConnectionClosed, false);
    }
    if error_str_lower.contains("broken pipe")
        || debug_str.contains("BrokenPipe")
        || error_str_lower.contains("connection reset")
        || debug_str.contains("ConnectionReset")
        || error_str_lower.contains("connection aborted")
        || debug_str.contains("ConnectionAborted")
        || error_str_lower.contains("closed before")
        || error_str_lower.contains("incomplete message")
        || debug_str.contains("IncompleteMessage")
        || error_str_lower.contains("unexpected end")
        || debug_str.contains("UnexpectedEof")
    {
        // Backend-side close during body streaming — keep client_disconnected
        // false so backend resets don't inflate client-disconnect metrics.
        return (ErrorClass::ConnectionClosed, false);
    }
    if error_str_lower.contains("timed out") || debug_str.contains("TimedOut") {
        return (ErrorClass::ReadWriteTimeout, false);
    }
    if debug_str.contains("GOAWAY")
        || debug_str.contains("RESET_STREAM")
        || debug_str.contains("h2::")
        || debug_str.contains("h3::")
    {
        return (ErrorClass::ProtocolError, false);
    }

    (ErrorClass::RequestError, false)
}

/// The response body, either fully buffered or still streaming from the backend.
pub enum ResponseBody {
    /// Body has been fully collected into memory.
    ///
    /// Stored as cheaply cloneable [`Bytes`] so cached synthetic short-circuits
    /// (spec exposure, response cache, dedup replay, AI semantic cache) can share
    /// one immutable allocation across concurrent deliveries. Retained-body
    /// transforms replace it only with allocations constructed and published
    /// through the response-buffer budget.
    Buffered(Bytes),
    /// Body is still attached to the backend response and will be streamed
    /// to the client. The status code and headers have already been extracted.
    Streaming {
        response: reqwest::Response,
        reqwest_backend_guard: Option<crate::runtime_metrics::ReqwestBackendRequestGuard>,
    },
    /// Body from hyper's HTTP/2 client (used by Http2ConnectionPool for
    /// proper H2 stream multiplexing over persistent connections).
    StreamingH2(hyper::Response<hyper::body::Incoming>),
    /// Body from the HTTP/3 (QUIC) backend via h3's `RequestStream`. The
    /// response headers have been received; body chunks arrive via
    /// `recv_data()`. This avoids buffering the entire H3 response when
    /// streaming to HTTP/1.1 or HTTP/2 frontends.
    StreamingH3(Box<crate::http3::client::H3StreamingResponse>),
}

impl ResponseBody {
    /// Build a buffered body from any type convertible to [`Bytes`].
    #[inline]
    pub fn buffered(data: impl Into<Bytes>) -> Self {
        Self::Buffered(data.into())
    }
}

/// Result of a backend request, carrying enough context for the retry
/// logic to distinguish connection-level failures from HTTP-level ones.
pub struct BackendResponse {
    pub status_code: u16,
    pub body: ResponseBody,
    pub headers: HashMap<String, String>,
    /// True when the backend was never reached — TCP connect refused,
    /// DNS resolution failure, TLS handshake error, connect timeout, etc.
    /// False when we got an actual HTTP response (even if it's a 502).
    pub connection_error: bool,
    /// Actual request handoff state, independent of backend-health classification.
    /// Gateway-owned authorization refusals are health-neutral both before and
    /// after transmission; their `connection_error` bit cannot carry this fact.
    pub request_on_wire: bool,
    /// The DNS-resolved IP address of the backend that was connected to.
    /// Populated from the DNS cache before the request is sent. `None` when
    /// DNS resolution fails or the request never reaches the backend.
    pub backend_resolved_ip: Option<String>,
    /// Human-friendly classification of the error when the gateway itself
    /// failed to communicate with the backend. `None` for successful requests
    /// and normal HTTP error responses from the backend.
    pub error_class: Option<ErrorClass>,
    /// Backend response trailers collected with a [`ResponseBody::Buffered`]
    /// body, still unsanitized and ungoverned. The response builder strips
    /// hop-by-hop names and applies the response-header policy before any of
    /// them reach the wire. `None` for streaming bodies, whose trailers stay in
    /// the body, and for every gateway-authored response.
    pub buffered_trailers: Option<Box<http::HeaderMap>>,
}

impl BackendResponse {
    /// Returns the buffered body bytes, or an empty slice for streaming responses.
    pub fn body_bytes(&self) -> &[u8] {
        match &self.body {
            ResponseBody::Buffered(b) => b,
            ResponseBody::Streaming { .. }
            | ResponseBody::StreamingH2(_)
            | ResponseBody::StreamingH3(_) => &[],
        }
    }

    /// Drop the body, headers and trailers of an attempt a committed retry
    /// replaces, so they are not held while the replacement is in flight. A
    /// streaming body is dropped undrained, which ends its backend exchange.
    ///
    /// Call this only once nothing can serve this response any more: a circuit
    /// breaker that refuses the retry falls back to it. The outcome fields
    /// (status, error class, handoff state, resolved address) stay readable.
    pub fn release_payload(&mut self) {
        self.body = ResponseBody::Buffered(Bytes::new());
        self.headers = HashMap::new();
        self.buffered_trailers = None;
    }
}

/// Determine if a request should be retried.
///
/// Checks two independent retry paths:
/// 1. **Connection failures** (`connection_error = true`): retried when
///    `retry_on_connect_failure` is enabled, regardless of HTTP method.
///    These are pre-wire TCP-layer problems (connect refused, timeout,
///    DNS failure, TLS error) where no HTTP response was received and the
///    request never reached the backend, so idempotency is not a concern.
///    `retryable_methods` does NOT gate this path.
/// 2. **HTTP status failures** (`connection_error = false`): retried when
///    the response status code is in `retryable_status_codes`. These are
///    real HTTP responses from the backend (e.g., 502 from an upstream
///    load balancer, 503 during deployment). This path is constrained by
///    `retryable_methods` to guard against non-idempotent replays (e.g.,
///    POST).
///
/// Both paths respect `max_retries`; only the HTTP status path respects
/// `retryable_methods` and `retryable_status_codes`. A backend
/// [`LOOP_DETECTED_STATUS`] (`508`) is never retried, even when listed.
pub fn should_retry(
    config: &RetryConfig,
    method: &str,
    response: &BackendResponse,
    attempt: u32,
) -> bool {
    if attempt >= config.max_retries {
        return false;
    }

    if matches!(
        response.error_class,
        Some(
            ErrorClass::ClientDisconnect
                | ErrorClass::DispatchPolicyRejected
                | ErrorClass::RequestBodyTooLarge
                | ErrorClass::RequestHeaderTooLarge
                | ErrorClass::ResponseBodyTooLarge
                // Retrying would contend for the same process-global retained
                // -body budget on the next upstream, so a retry can only
                // amplify the pressure that caused the refusal.
                | ErrorClass::GatewayBufferCapacity
        )
    ) {
        return false;
    }

    // Connection-level failures (TCP refused, DNS, TLS, timeout) are retried
    // regardless of HTTP method — the request never reached the backend so
    // idempotency is not a concern.
    if response.connection_error {
        return config.retry_on_connect_failure;
    }

    // A `508 Loop Detected` is the deterministic proxy-hop-limit refusal of a
    // downstream gateway: a replay meets the same refusal, and retrying it at
    // every hop of a gateway chain would amplify traffic geometrically.
    if response.status_code == LOOP_DETECTED_STATUS {
        return false;
    }

    // HTTP status-code retries only apply to configured methods (guards
    // against non-idempotent replays like POST).
    if !config
        .retryable_methods
        .iter()
        .any(|m| m.eq_ignore_ascii_case(method))
    {
        return false;
    }

    config
        .retryable_status_codes
        .contains(&response.status_code)
}

/// Returns `true` when the retry config can replay connection-level failures.
///
/// A present but inert config (for example `max_retries = 0` or
/// `retry_on_connect_failure = false`) should not force request buffering or
/// disable streaming fast paths.
pub fn can_retry_connection_failures(config: Option<&RetryConfig>) -> bool {
    config.is_some_and(|config| config.max_retries > 0 && config.retry_on_connect_failure)
}

/// Returns `true` when the retry config can replay HTTP status-code failures
/// for the current method.
pub fn can_retry_http_statuses(config: Option<&RetryConfig>, method: &str) -> bool {
    config.is_some_and(|config| {
        config.max_retries > 0
            && !config.retryable_status_codes.is_empty()
            && config
                .retryable_methods
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(method))
    })
}

/// Returns `true` when the retry config can actually trigger retries for a
/// plain HTTP-family request.
pub fn has_effective_http_retries(config: Option<&RetryConfig>, method: &str) -> bool {
    can_retry_connection_failures(config) || can_retry_http_statuses(config, method)
}

/// Calculate the delay before the next retry attempt.
///
/// Exponential backoff includes decorrelated jitter to prevent thundering
/// herd effects when multiple clients retry against the same failing backend.
/// The jitter range is [delay * 0.5, delay * 1.5] capped at max_ms.
pub fn retry_delay(config: &RetryConfig, attempt: u32) -> Duration {
    // Single choke point for `ferrum_backend_retry_attempts_total`: every
    // retrying transport (HTTP/1.1, HTTP/2, HTTP/3, gRPC, WebSocket, raw TCP)
    // evaluates this immediately before replaying an attempt, and only then.
    // One relaxed increment on an already-failed request.
    crate::data_path_metrics::record_backend_retry_attempt();
    match &config.backoff {
        BackoffStrategy::Fixed { delay_ms } => Duration::from_millis(*delay_ms),
        BackoffStrategy::Exponential { base_ms, max_ms } => {
            let delay = base_ms.saturating_mul(2u64.saturating_pow(attempt));
            let capped = delay.min(*max_ms);
            // Add jitter: random value in [capped/2, capped*3/2] capped at max_ms.
            // Uses a lightweight counter-based pseudo-random to avoid pulling in
            // a full RNG crate. The jitter doesn't need cryptographic quality.
            use std::sync::atomic::{AtomicU64, Ordering};
            static JITTER_COUNTER: AtomicU64 = AtomicU64::new(0);
            let counter = JITTER_COUNTER.fetch_add(1, Ordering::Relaxed);
            // Simple hash to spread values
            let hash = counter
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let jitter_range = capped; // range is [0, capped)
            let jitter_offset = if jitter_range > 0 {
                hash % jitter_range
            } else {
                0
            };
            // Result is in [capped/2, capped/2 + capped) = [capped/2, capped*3/2)
            let jittered = (capped / 2).saturating_add(jitter_offset);
            Duration::from_millis(jittered.min(*max_ms))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ErrorClass, can_retry_connection_failures, can_retry_http_statuses, error_class_log_kind,
        has_effective_http_retries, request_reached_wire,
    };
    use crate::config::types::RetryConfig;

    #[test]
    fn request_reached_wire_returns_false_for_connect_class_failures() {
        // These all happen BEFORE the request reaches the backend's application
        // layer — the body never went on the wire, so retrying with the same
        // body is safe regardless of method idempotency.
        for class in [
            ErrorClass::ConnectionRefused,
            ErrorClass::ConnectionTimeout,
            ErrorClass::DnsLookupError,
            ErrorClass::TlsError,
            ErrorClass::PortExhaustion,
            ErrorClass::ConnectionPoolError,
            ErrorClass::BackendConnectionLimit,
            ErrorClass::TrustWithdrawn,
            ErrorClass::BackendProtocolMismatch,
        ] {
            assert!(
                !request_reached_wire(class),
                "{class:?} must NOT be classified as request_reached_wire \
                 — connect-class failures bypass retry_on_methods"
            );
        }
    }

    #[test]
    fn request_reached_wire_returns_true_for_post_wire_classes() {
        // These all imply the request was sent (or partially sent) and the
        // backend MAY have processed it. retry_on_connect_failure must NOT
        // bypass retry_on_methods for these — they could double-execute a
        // non-idempotent request.
        for class in [
            ErrorClass::ConnectionReset,
            ErrorClass::ConnectionClosed,
            ErrorClass::ReadWriteTimeout,
            ErrorClass::ProtocolError,
            ErrorClass::RequestBodyTooLarge,
            ErrorClass::RequestHeaderTooLarge,
            ErrorClass::ResponseBodyTooLarge,
            ErrorClass::GatewayBufferCapacity,
            ErrorClass::ClientDisconnect,
            ErrorClass::GracefulRemoteClose,
            ErrorClass::DispatchPolicyRejected,
            ErrorClass::RequestError,
        ] {
            assert!(
                request_reached_wire(class),
                "{class:?} must be classified as request_reached_wire \
                 — these failure classes happen after request commit and \
                 must respect retry_on_methods"
            );
        }
    }

    #[test]
    fn egress_policy_denial_classifies_as_dispatch_policy_rejected() {
        // A gateway-side egress-policy rejection (e.g. a denied literal-IP
        // WebSocket backend) is surfaced as a boxed typed
        // `dns::EgressPolicyDenied`. It must classify as the non-retryable,
        // backend-health-neutral DispatchPolicyRejected class — NOT a
        // connect/DNS/TLS transport failure that would replay under
        // retry_on_connect_failure.
        let message = "backend egress policy denied literal-IP WebSocket backend \
             169.254.169.254: link-local / cloud metadata range";
        let err: Box<dyn std::error::Error + Send + Sync> =
            Box::new(crate::dns::EgressPolicyDenied::new(message));
        let class = super::classify_boxed_setup_error(err.as_ref());
        assert_eq!(class, ErrorClass::DispatchPolicyRejected);
        // request_reached_wire == true → ws_is_pre_wire == false → no retry.
        assert!(request_reached_wire(class));
        // The same wording as plain text is not a denial (issue #7811).
        let untyped: Box<dyn std::error::Error + Send + Sync> = message.into();
        assert_ne!(
            super::classify_boxed_setup_error(untyped.as_ref()),
            ErrorClass::DispatchPolicyRejected
        );
    }

    #[test]
    fn error_class_log_kind_is_stable_for_every_variant() {
        // Sanity: every variant maps to a non-empty static label and labels
        // do not collide. Operators grep these strings across protocol logs;
        // duplicating one would silently merge two distinct failure modes.
        let labels: Vec<&'static str> = ErrorClass::ALL
            .iter()
            .copied()
            .map(error_class_log_kind)
            .collect();
        for label in &labels {
            assert!(!label.is_empty(), "log kind label must be non-empty");
        }
        let unique: std::collections::HashSet<_> = labels.iter().copied().collect();
        assert_eq!(
            unique.len(),
            labels.len(),
            "log kind labels must be unique across all error classes"
        );
    }

    #[test]
    fn no_op_retry_config_does_not_enable_connection_retries() {
        let retry = RetryConfig {
            max_retries: 0,
            ..RetryConfig::default()
        };

        assert!(!can_retry_connection_failures(Some(&retry)));

        let retry = RetryConfig {
            max_retries: 3,
            retry_on_connect_failure: false,
            ..RetryConfig::default()
        };
        assert!(!can_retry_connection_failures(Some(&retry)));
    }

    #[test]
    fn http_status_retries_require_method_and_status_codes() {
        let mut retry = RetryConfig {
            max_retries: 3,
            retry_on_connect_failure: false,
            retryable_status_codes: vec![502, 503],
            ..RetryConfig::default()
        };

        assert!(can_retry_http_statuses(Some(&retry), "GET"));
        assert!(!can_retry_http_statuses(Some(&retry), "POST"));

        retry.retryable_methods.push("POST".to_string());
        assert!(can_retry_http_statuses(Some(&retry), "POST"));

        retry.retryable_status_codes.clear();
        assert!(!can_retry_http_statuses(Some(&retry), "GET"));
    }

    #[test]
    fn effective_http_retries_ignore_inert_configs() {
        let mut retry = RetryConfig {
            max_retries: 0,
            ..RetryConfig::default()
        };
        assert!(!has_effective_http_retries(Some(&retry), "GET"));

        retry = RetryConfig {
            max_retries: 3,
            retry_on_connect_failure: false,
            retryable_status_codes: vec![],
            ..RetryConfig::default()
        };
        assert!(!has_effective_http_retries(Some(&retry), "GET"));

        retry.retryable_status_codes = vec![503];
        assert!(has_effective_http_retries(Some(&retry), "GET"));
    }
}
