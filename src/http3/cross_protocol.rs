//! HTTP/3 frontend → non-H3 backend dispatch with streaming responses +
//! coalescing.
//!
//! When an HTTP/3 client lands on a proxy whose backend is not currently
//! classified as H3-capable — or because the request is gRPC/WebSocket that
//! doesn't benefit from the native backend H3 pool — the H3 server bridges
//! the request to the same HTTP/1.1 + HTTP/2 backend infrastructure the main
//! proxy path uses.
//!
//! ## Buffering policy
//!
//! Mirrors the H1/H2 proxy path's plugin-driven decision (see
//! `ClientRequestBody::Streaming|Buffered` in `src/proxy/mod.rs`): stream
//! the request body by default, buffer only when a plugin explicitly
//! demands the body pre-before_proxy or when the caller has already
//! pre-buffered it upstream.
//!
//! - **Plain flavor — request body streamed via an mpsc bridge.**
//!   `reqwest::Body::wrap_stream` requires a `'static + Send + Sync`
//!   stream, which cannot directly hold a `&mut RequestStream` borrow.
//!   The bridge uses a `tokio::sync::mpsc` channel: a reader future polled in
//!   the dispatch `select!` loop reads `RequestStream::recv_data()` and pushes `Bytes`
//!   chunks into the Sender; the `Receiver` is wrapped via
//!   `stream::unfold` and handed to `Body::wrap_stream` (the Receiver
//!   owns its own state and is `'static`). Backpressure is provided by
//!   the bounded channel (capacity sized to
//!   `FERRUM_HTTP3_REQUEST_BODY_CHANNEL_CAPACITY`, default 32). When the H3
//!   recv half is drained OR the backend cancels, both sides unwind
//!   cleanly without a dangling task. If the caller pre-buffered the
//!   body (plugin phase already collected it), the buffered bytes ride the
//!   gateway-owned buffered-upload write-watermark pump
//!   (`install_buffered_upload_write_watermark`) instead of the bridge.
//!
//! - **gRPC flavor — duplex streaming when replay is unnecessary.**
//!   With no retry, request/response body buffering, or pre-buffered body, the
//!   bridge splits the H3 stream and pumps request DATA plus trailing metadata
//!   through a bounded channel-backed `GrpcBody` while relaying the H2 response
//!   concurrently. Once dispatch starts this path is explicitly unreplayable.
//!   Retry and body-plugin cases retain the complete buffered representation
//!   and use `proxy_grpc_request_from_bytes`; their responses are buffered when
//!   the retry/plugin layer must inspect them.
//!
//! - **Size limits.** The Plain path enforces `max_request_body_size_bytes`
//!   inline in the streaming reader (413 on overflow mid-stream — a shared
//!   `AtomicBool` signals the dispatch loop so the reqwest stream error
//!   isn't misclassified as 502). Streaming gRPC enforces
//!   `max_grpc_recv_size_bytes` incrementally in `GrpcBody::Channel`; buffered
//!   gRPC enforces the same ceiling in `drain_h3_body`.
//!
//! - **Error responses are flavor-aware.** Ordinary Plain failures emit HTTP
//!   error payloads (502 JSON, 413 JSON, etc.). Recognized gRPC-Web requests
//!   that intentionally retain Plain backend transport still receive a
//!   browser-safe trailer frame. Native gRPC failures emit trailers-only gRPC
//!   responses (HTTP 200 + `grpc-status` + `grpc-message` in the header block)
//!   so clients see `UNAVAILABLE`/`RESOURCE_EXHAUSTED`/`INVALID_ARGUMENT`/
//!   `UNIMPLEMENTED` rather than a transport error.
//!
//! - **Response body — streamed frame-by-frame with coalescing.** Identical
//!   coalescing configuration (`http3_coalesce_min_bytes`,
//!   `http3_coalesce_max_bytes`, `http3_flush_interval_micros`) to the
//!   native H3 pool path, so both produce the same QUIC frame cadence.
//!   Reqwest responses are polled via `chunk().await`; hyper gRPC responses
//!   are polled via `frame().await` so trailers can be separated from data
//!   and forwarded via `send_trailers`. Size ceilings
//!   (`max_response_body_size_bytes`) are enforced inline in the loop so a
//!   malicious backend cannot evade the limit by withholding
//!   `Content-Length`.
//!
//! - **gRPC trailers** — mandatory `grpc-status` / `grpc-message`
//!   signalling is preserved via H3 trailers (`send_trailers`). For
//!   buffered gRPC responses the pool extracts trailers into a `HashMap`;
//!   for streaming gRPC responses we pull them out of hyper's trailer
//!   frame during the DATA-loop exit.
//!
//! - **WebSocket over HTTP/3** — handled separately by
//!   `crate::http3::websocket::handle_h3_websocket` (RFC 9220 Extended
//!   CONNECT). The dispatcher in `src/http3/server.rs::handle_h3_request`
//!   intercepts `HttpFlavor::WebSocket` BEFORE the cross-protocol path
//!   so the dedicated handler can take ownership of the QUIC stream
//!   (split into independent send/recv halves for full-duplex frame
//!   relay). The `HttpFlavor::WebSocket` arm in `run()` below remains
//!   as defense in depth: if a refactor accidentally routes WebSocket
//!   here, it returns 501 rather than misbehaving silently. Controlled
//!   by `FERRUM_HTTP3_WEBSOCKET_ENABLED` (default true).
//!
//! - **Mesh-tagged targets share the client-facing pipeline.** A mesh-tagged
//!   plain target dispatches through the shared HBONE / Sidecar mesh-mTLS
//!   pools, which return an already-buffered response instead of a live
//!   `reqwest::Response` (issue #3620). That response re-enters the SAME
//!   plain-response path as a reqwest-backed one — `after_proxy`, body
//!   normalization, `on_response_body`, the representation transform gate,
//!   `on_final_response_body`, `response_committed`, sticky-cookie provenance,
//!   exact `Content-Length` framing, and outcome recording. Response
//!   inspection and security policy must never depend on whether the selected
//!   target happened to be mesh-tagged. Because the mesh dispatch is
//!   buffered-mode, a streaming body variant is structurally impossible; both
//!   the dispatch arm and the streaming writer fail closed with a gateway error
//!   rather than publish an uninspected or fabricated body.
//!
//! ## Outcome reporting
//!
//! `CrossProtocolOutcome` captures everything the H3 listener needs to
//! build a `TransactionSummary` identical to the one the native H3 pool
//! path emits — response status, bytes streamed, body completion state,
//! client-disconnected flag, and error classifications.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use h3::quic::{RecvStream, SendStream, SendStreamStopped};
use h3::server::RequestStream;
use http::{Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use tracing::{debug, error, warn};

use crate::config::types::{HttpFlavor, Proxy, UpstreamTarget};
use crate::http3::frontend_stream::H3FrontendStream;
use crate::http3::response_buffer::H3ResponseBuffer;
use crate::load_balancer::LoadBalancer;
use crate::plugins::{
    BackendAdmissionOutcome, BackendAdmissionPermitSet, Plugin, PluginResult, ProxyProtocol,
    RequestContext, ResponseStreamAction, ResponseStreamInspector,
    normalize_response_body_for_inspection,
};
use crate::proxy::LoadBalancerConnectionGuard;
use crate::proxy::ProxyState;
use crate::proxy::backend_dispatch::record_backend_outcome_no_conn_end;
use crate::proxy::client_abort::ProvenClientAbort;
use crate::proxy::grpc_proxy::{
    self, GATEWAY_DEADLINE_EXCEEDED_MESSAGE, GATEWAY_DEADLINE_EXCEEDED_MESSAGE_HEADER,
    GATEWAY_DEADLINE_EXCEEDED_STATUS_HEADER, GrpcResponseKind, proxy_grpc_request_from_bytes,
};
use crate::proxy::headers::{
    BACKEND_REQUEST_STRIP_HEADER_NAMES, ClientResponseFraming, PrePolicyResponseHeaders,
    RejectBodyDisposition, ResponseTrailerGovernance, TrailerSectionKind, apply_response_headers,
    is_backend_request_strip_header, is_backend_response_strip_header,
    is_proxy_owned_forwarding_header, is_untrusted_real_ip_header, parse_connection_listed_headers,
    reconcile_streaming_backend_trailers, sanitize_backend_request_trailers,
    sanitize_client_response_headers_for_wire, strip_response_hop_by_hop_trailers,
};
use crate::proxy::mesh_egress_observability::{MeshAttempt, annotate_mesh_attempt};
use crate::proxy::{
    BufferedUploadReplay, absolute_response_header_read_bound, await_upload_write_watermark_first,
    install_buffered_upload_write_watermark, optional_sleep_elapsed,
};
use crate::request_epoch::RequestEpoch;
use crate::retry::ErrorClass;

use super::server::{H3RetainedUpload, publish_h3_retained_body};
use super::stream_util::{H3RequestReadFailure, classify_h3_request_read_error};

/// Outcome reported back to the H3 listener so it can update request
/// counters, build the `TransactionSummary` for log plugins, and record
/// whether the client disconnected mid-stream.
pub struct CrossProtocolOutcome {
    pub response_status: u16,
    pub response_streamed: bool,
    pub bytes_streamed: u64,
    pub bytes_sent: u64,
    pub backend_target: Option<String>,
    pub backend_resolved_ip: Option<String>,
    pub body_completed: bool,
    pub client_disconnected: bool,
    pub connection_error: bool,
    pub error_class: Option<ErrorClass>,
    pub body_error_class: Option<ErrorClass>,
    /// Full backend interaction duration when known (buffered / non-streamed).
    /// For streamed responses the H3 summary builder ignores this in favor of
    /// [`crate::plugins::LATENCY_UNKNOWN_MS`] so concurrent body/client
    /// lifetime is not misattributed.
    pub backend_total_ms: f64,
    /// Backend time-to-first-byte (admission → response headers). Preserved
    /// for streamed responses where `backend_total_ms` is unknown.
    pub backend_ttfb_ms: f64,
    /// The bridge already emitted the finalized rejection transaction through
    /// `log_rejected_request`; the H3 frontend must not emit a duplicate generic
    /// transaction summary for the same request.
    pub rejection_logged: bool,
    /// The matched route rule's deadline (the earlier of its total and the
    /// committed attempt's budget) cut the streamed response body. Logged as
    /// `read_write_timeout`, settled health-neutrally; carried so response
    /// stream termination hooks can settle plugin-side breakers the same way.
    pub route_deadline_cut: bool,
}

/// Wake an H3 request pump if its owning bridge future is dropped before the
/// ordinary cleanup path can notify and join it. Every pump wait races this
/// notification, so cancellation cannot detach a task parked on request DATA,
/// trailers, or bounded-channel backpressure.
struct H3RequestPumpShutdownGuard {
    shutdown: Option<Arc<tokio::sync::Notify>>,
    backend_upload_cancelled: Arc<AtomicBool>,
}

impl H3RequestPumpShutdownGuard {
    fn new(shutdown: Arc<tokio::sync::Notify>, backend_upload_cancelled: Arc<AtomicBool>) -> Self {
        Self {
            shutdown: Some(shutdown),
            backend_upload_cancelled,
        }
    }

    fn disarm(&mut self) {
        self.shutdown = None;
    }
}

impl Drop for H3RequestPumpShutdownGuard {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            // Publish cancellation before waking the pump. Otherwise hyper can
            // poll DATA already queued by the pump in the notification-to-flag
            // window and forward it after the owning bridge was cancelled.
            self.backend_upload_cancelled.store(true, Ordering::Release);
            shutdown.notify_one();
        }
    }
}

/// Per-dispatch coalescing tunables. Copied out of `ProxyState` once at
/// dispatch entry so the streaming loop doesn't re-load env config per
/// iteration.
#[derive(Clone, Copy)]
struct CoalesceConfig {
    min_bytes: usize,
    max_bytes: usize,
    flush_interval: Duration,
}

impl CoalesceConfig {
    fn from_state(state: &ProxyState) -> Self {
        Self {
            min_bytes: state.env_config.http3_coalesce_min_bytes,
            max_bytes: state.env_config.http3_coalesce_max_bytes,
            flush_interval: Duration::from_micros(state.env_config.http3_flush_interval_micros),
        }
    }
}

pub(crate) struct CrossProtocolRequest<'a, S>
where
    S: RecvStream + SendStream<Bytes> + SendStreamStopped,
{
    pub state: &'a ProxyState,
    pub epoch: &'a RequestEpoch,
    pub proxy: &'a Proxy,
    pub stream: &'a mut RequestStream<S, Bytes>,
    pub method: &'a str,
    pub proxy_headers: &'a HashMap<String, String>,
    pub path: &'a str,
    pub query_string: &'a str,
    pub backend_url: &'a str,
    pub strip_len: usize,
    pub backend_path_is_policy_bound: bool,
    pub lb_hash_key: Option<&'a str>,
    pub upstream_target: Option<&'a UpstreamTarget>,
    pub upstream_balancer: Option<&'a Arc<LoadBalancer>>,
    pub cb_target_key: Option<&'a str>,
    pub cb_probe: &'a crate::proxy::HalfOpenProbeGuard,
    pub flavor: HttpFlavor,
    pub prebuffered_body: Option<Vec<u8>>,
    /// The shared request-buffer charge for `prebuffered_body` (#6009). The
    /// bridge publishes them together, so the charge is released once
    /// dispatch and every retry are done, before the response is relayed.
    pub prebuffered_body_charge: Option<crate::proxy::response_buffer_budget::RequestBufferPermit>,
    /// The request body was already transformed and passed through final-body
    /// hooks before transport selection in the H3 frontend.
    pub request_body_prepared: bool,
    /// Original client-visible byte count when `request_body_prepared` is true.
    pub raw_prebuffered_body_bytes: Option<u64>,
    pub client_ip: &'a str,
    /// Immediate QUIC peer address — appended to X-Forwarded-For so the H3
    /// bridge matches the H1/H2 peer-append semantics (`build_xff_value`).
    pub xff_append_ip: &'a str,
    pub ctx: &'a mut RequestContext,
    pub plugins: &'a [Arc<dyn Plugin>],
    pub initial_response_header_policy_plugins: Arc<Vec<Arc<dyn Plugin>>>,
    pub initial_response_header_policy_names: Arc<Vec<String>>,
    pub backend_admission_plugins: &'a [Arc<dyn Plugin>],
    pub preacquired_backend_admission: crate::proxy::PreacquiredBackendAdmission,
    pub requires_response_body_buffering: bool,
    pub response_committed_plugins: &'a [Arc<dyn Plugin>],
    pub requires_response_stream_hooks: bool,
    pub sticky_cookie_needed: bool,
    /// Validated inbound routing host already used for initial wildcard
    /// concretization. Retries must reuse this exact authority.
    pub request_authority: Option<&'a str>,
    /// Config-time response-trailer governance, precomputed per reload. Used by
    /// the STREAMING gRPC relay, whose terminal metadata crosses the
    /// response-header policy boundary after the initial HEADERS frame is
    /// already on the wire (GHSA-r78v-rc86-6r86).
    pub response_trailer_governance: ResponseTrailerGovernance<'a>,
}

/// Count one least-connections connection to this attempt's target, first
/// ending the previous attempt's if `lb_connection` still holds it.
///
/// `lb_connection` lives for the whole dispatch, so the count is released on
/// every exit (return, `?`, cancellation, unwind) exactly once, and outcome
/// records never touch it (issue #5693).
fn record_cross_protocol_connection_start(
    lb_connection: &mut Option<LoadBalancerConnectionGuard>,
    selected_balancer: Option<&Arc<LoadBalancer>>,
    upstream_target: Option<&UpstreamTarget>,
) {
    *lb_connection = None;
    *lb_connection = Some(LoadBalancerConnectionGuard::new(
        upstream_target,
        selected_balancer.map(Arc::as_ref),
    ));
}

fn cross_protocol_proxy_protocol(flavor: HttpFlavor) -> ProxyProtocol {
    match flavor {
        HttpFlavor::Plain => ProxyProtocol::Http,
        HttpFlavor::Grpc => ProxyProtocol::Grpc,
        HttpFlavor::WebSocket => ProxyProtocol::WebSocket,
    }
}

fn record_cross_protocol_backend_admission_outcome(
    permits: &mut Option<BackendAdmissionPermitSet>,
    response_status: u16,
    connection_error: bool,
    error_class: Option<ErrorClass>,
    backend_elapsed: Duration,
) {
    if let Some(permits) = permits.take() {
        permits.record_backend_outcome(BackendAdmissionOutcome {
            response_status,
            connection_error,
            error_class,
            backend_elapsed,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn record_cross_protocol_header_write_disconnect(
    state: &ProxyState,
    proxy: &Proxy,
    epoch: &RequestEpoch,
    upstream_balancer: Option<&Arc<LoadBalancer>>,
    current_target: Option<&Arc<UpstreamTarget>>,
    cb_target_key: Option<&str>,
    backend_outcome_status: u16,
    admission_status: u16,
    cb_probe: &crate::proxy::HalfOpenProbeGuard,
    backend_start: Instant,
    backend_admission_permits: &mut Option<BackendAdmissionPermitSet>,
    backend_admission_elapsed: Duration,
) {
    record_backend_outcome_no_conn_end(
        state,
        proxy,
        &epoch.load_balancer,
        upstream_balancer,
        current_target.map(|target| target.as_ref()),
        cb_target_key,
        backend_outcome_status,
        false,
        Some(ErrorClass::ClientDisconnect),
        cb_probe.settle(),
        false,
        backend_start.elapsed(),
    );
    record_cross_protocol_backend_admission_outcome(
        backend_admission_permits,
        admission_status,
        false,
        Some(ErrorClass::ClientDisconnect),
        backend_admission_elapsed,
    );
}

/// Cut a plain bridge response whose HEADERS write outlived the matched route
/// rule's body deadline (#5646) while QPACK/QUIC flow control parked it. The
/// cut is the streaming relay's own route cut: the stream is reset with
/// `H3_REQUEST_CANCELLED`, the body logs `read_write_timeout`, and backend
/// health and admission record it neutrally, because the client withheld the
/// credit, not the backend.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn cut_plain_response_head_at_route_deadline<S>(
    stream: &mut RequestStream<S, Bytes>,
    state: &ProxyState,
    proxy: &Proxy,
    epoch: &RequestEpoch,
    upstream_balancer: Option<&Arc<LoadBalancer>>,
    current_target: Option<&UpstreamTarget>,
    cb_target_key: Option<&str>,
    status: u16,
    cb_probe: &crate::proxy::HalfOpenProbeGuard,
    backend_start: Instant,
    backend_admission_permits: &mut Option<BackendAdmissionPermitSet>,
    backend_admission_elapsed: Duration,
) -> CrossProtocolOutcome
where
    S: RecvStream + SendStream<Bytes>,
{
    crate::http3::route_deadline::cancel_response_stream(stream);
    let class = Some(ErrorClass::DispatchPolicyRejected);
    record_backend_outcome_no_conn_end(
        state,
        proxy,
        &epoch.load_balancer,
        upstream_balancer,
        current_target,
        cb_target_key,
        status,
        false,
        class,
        cb_probe.settle(),
        false,
        backend_start.elapsed(),
    );
    record_cross_protocol_backend_admission_outcome(
        backend_admission_permits,
        status,
        false,
        class,
        backend_admission_elapsed,
    );
    CrossProtocolOutcome {
        response_status: status,
        response_streamed: true,
        bytes_streamed: 0,
        bytes_sent: 0,
        backend_target: None,
        backend_resolved_ip: None,
        body_completed: false,
        client_disconnected: false,
        connection_error: false,
        error_class: None,
        body_error_class: Some(ErrorClass::ReadWriteTimeout),
        backend_total_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
        backend_ttfb_ms: backend_admission_elapsed.as_secs_f64() * 1000.0,
        rejection_logged: false,
        // The response stream termination hooks must see the route cut, so a
        // plugin-side breaker (`ai_federation`) settles it neutrally rather
        // than as a provider `ReadWriteTimeout`.
        route_deadline_cut: true,
    }
}

pub(crate) enum H3BackendOrPeer<T> {
    Ready(T),
    Deadline,
    PeerGone,
}

/// Did this H3-to-plain buffered dispatch outcome carry an HTTP/2 protocol
/// NACK (issue #4074)?
///
/// Only a reqwest transport error can be one: a peer-gone, an
/// authorization/client deadline, and a committed response all mean the
/// exchange is over, and the operator's header bound firing says nothing about
/// whether the backend processed the request.
fn plain_send_is_protocol_nack(
    outcome: &Result<H3BackendOrPeer<reqwest::Result<reqwest::Response>>, ()>,
) -> bool {
    match outcome {
        Ok(H3BackendOrPeer::Ready(Err(e))) => crate::retry::reqwest_error_is_protocol_nack(e),
        _ => false,
    }
}

/// Race a backend wait against per-stream H3 cancellation, whole-connection
/// close, and an optional composed absolute deadline.
///
/// After the request body is complete the request task is blocked on reqwest
/// `send()` and is not polling H3 frames. Peer `STOP_SENDING` on the gateway
/// response direction is still observable through the vendored
/// [`h3::quic::SendStreamStopped`] primitive (`&self`, `'static`), so a client
/// can cancel one multiplexed stream without closing the QUIC connection and
/// still release destination-admission permits. `PeerConnectionSignal` remains
/// the whole-connection close path.
///
/// The deadline is expiry-first. `timeout_at` and an unordered select whose
/// ready-work arm precedes the timer would still poll an immediately-ready
/// backend after the captured bound elapsed. An already-elapsed bound therefore
/// returns [`H3BackendOrPeer::Deadline`] without polling `future`, and a biased
/// deadline arm wins an exact-deadline tie. No deadline keeps the no-timer
/// hot path. Callers attribute ownership from the composition they already
/// captured.
pub(crate) async fn await_h3_backend_or_peer<F, T>(
    deadline: Option<tokio::time::Instant>,
    peer: Option<&crate::plugins::PeerConnectionSignal>,
    stream_cancelled: impl std::future::Future<Output = ()>,
    future: F,
) -> H3BackendOrPeer<T>
where
    F: std::future::Future<Output = T>,
{
    if peer.is_some_and(crate::plugins::PeerConnectionSignal::is_closed) {
        return H3BackendOrPeer::PeerGone;
    }
    if let Some(deadline) = deadline
        && tokio::time::Instant::now() >= deadline
    {
        return H3BackendOrPeer::Deadline;
    }
    tokio::pin!(future);
    tokio::pin!(stream_cancelled);
    let peer_closed = async {
        if let Some(signal) = peer {
            signal.closed().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(peer_closed);
    match deadline {
        None => {
            tokio::select! {
                value = &mut future => H3BackendOrPeer::Ready(value),
                _ = &mut stream_cancelled => H3BackendOrPeer::PeerGone,
                _ = &mut peer_closed => H3BackendOrPeer::PeerGone,
            }
        }
        Some(deadline) => {
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline) => H3BackendOrPeer::Deadline,
                _ = &mut stream_cancelled => H3BackendOrPeer::PeerGone,
                _ = &mut peer_closed => H3BackendOrPeer::PeerGone,
                value = &mut future => H3BackendOrPeer::Ready(value),
            }
        }
    }
}

struct PlainPeerGoneBeforeResponseHeadersCtx<'a> {
    state: &'a ProxyState,
    proxy: &'a Proxy,
    epoch: &'a RequestEpoch,
    upstream_balancer: Option<&'a Arc<LoadBalancer>>,
    current_target: Option<&'a Arc<UpstreamTarget>>,
    cb_target_key: Option<&'a str>,
    cb_probe: &'a crate::proxy::HalfOpenProbeGuard,
    backend_start: Instant,
    backend_admission_permits: &'a mut Option<BackendAdmissionPermitSet>,
    backend_admission_elapsed: Duration,
    bytes_sent: u64,
    current_url: &'a str,
    response_streamed: bool,
    /// Who ended the request (issue #6772).
    cause: PlainPeerGone,
}

/// Why a plain-bridge request ended before any backend response head (issue
/// #6772), from positive evidence only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlainPeerGone {
    /// The client reset its upload, sent `STOP_SENDING`, or closed its
    /// connection.
    ClientAbort(ProvenClientAbort),
    /// The upload reader failed on an HTTP/3 framing violation.
    Malformed,
    /// The gateway ended the stream or connection itself, or the cause is not
    /// observable.
    GatewayClosed,
}

/// The plain bridge reader's record of why its read failed: one of these codes,
/// stored once beside `reader_reset_flag`.
const PLAIN_READER_OK: u8 = 0;
const PLAIN_READER_CLIENT_ABORT: u8 = 1;
const PLAIN_READER_MALFORMED: u8 = 2;
const PLAIN_READER_GATEWAY_TERMINATED: u8 = 3;

fn plain_reader_failure_code(error: &h3::error::StreamError) -> u8 {
    match classify_h3_request_read_error(error) {
        H3RequestReadFailure::ClientAbort => PLAIN_READER_CLIENT_ABORT,
        H3RequestReadFailure::Malformed => PLAIN_READER_MALFORMED,
        H3RequestReadFailure::GatewayTerminated => PLAIN_READER_GATEWAY_TERMINATED,
    }
}

impl PlainPeerGone {
    /// The cause when the response-cancellation or connection-close watcher
    /// ended the wait. `stop_sending` is the watcher's own typed record of a
    /// peer `STOP_SENDING`; otherwise a closed connection is the client's only
    /// when the client closed it.
    fn from_watcher(
        stop_sending: bool,
        peer: Option<&crate::plugins::PeerConnectionSignal>,
    ) -> Self {
        match ProvenClientAbort::from_response_cancellation(stop_sending, peer) {
            Some(abort) => Self::ClientAbort(abort),
            None => Self::GatewayClosed,
        }
    }

    /// The cause for the streamed-upload arm: the reader's own classified read
    /// failure when it recorded one, the watchers' evidence otherwise.
    fn from_reader(
        code: u8,
        stop_sending: bool,
        peer: Option<&crate::plugins::PeerConnectionSignal>,
    ) -> Self {
        match code {
            PLAIN_READER_CLIENT_ABORT => {
                Self::ClientAbort(ProvenClientAbort::latched_upload_abort())
            }
            PLAIN_READER_MALFORMED => Self::Malformed,
            // A read on a connection the client closed can fail as an
            // unclassified closed stream rather than as the connection error;
            // the connection's own close reason still proves the abort.
            PLAIN_READER_GATEWAY_TERMINATED => {
                match ProvenClientAbort::from_peer_connection(peer) {
                    Some(abort) => Self::ClientAbort(abort),
                    None => Self::GatewayClosed,
                }
            }
            _ => Self::from_watcher(stop_sending, peer),
        }
    }

    /// End the response direction without writing to it: a departed client's
    /// with `H3_REQUEST_CANCELLED`, malformed input with `H3_MESSAGE_ERROR`,
    /// anything else as an internal error.
    fn reset_response<S>(self, stream: &mut RequestStream<S, Bytes>)
    where
        S: SendStream<Bytes>,
    {
        match self {
            Self::ClientAbort(_) => stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED),
            // Malformed input is a stream error of type `H3_MESSAGE_ERROR`
            // (RFC 9114 §4.1.2), not a gateway failure.
            Self::Malformed => crate::http3::stream_util::reset_malformed_request_stream(stream),
            Self::GatewayClosed => crate::http3::stream_util::abort_response_stream(stream),
        }
    }
}

/// Arguments for the ONE pre-header backend-timeout terminal on the plain
/// H3→HTTP bridge.
struct PlainBackendTimeoutTerminalCtx<'a> {
    state: &'a ProxyState,
    proxy: &'a Proxy,
    epoch: &'a RequestEpoch,
    upstream_balancer: Option<&'a Arc<LoadBalancer>>,
    current_target: Option<&'a UpstreamTarget>,
    cb_target_key: Option<&'a str>,
    cb_probe: &'a crate::proxy::HalfOpenProbeGuard,
    backend_start: Instant,
    backend_admission_elapsed: Duration,
    bytes_sent: u64,
    current_url: &'a str,
    /// The request's plugins: the reject-path `after_proxy` decorators run over
    /// the backend-timeout `504` (#7743) and the client-stall `408`, as over
    /// every other gateway-built dispatch failure.
    plugins: &'a [Arc<dyn Plugin>],
    /// The response-header bound fired while the upload reader was waiting
    /// on the client and the backend had taken every chunk relayed so far:
    /// the client's timeout, answered `408` and settled health-neutral.
    /// `false` for every other caller.
    client_upload_stalled: bool,
}

/// Write the 504 / `backend_timeout` terminal for a per-direction watermark
/// that expired BEFORE any response header was committed.
///
/// Shared by the prebuffered and streaming-upload arms, and by both
/// watermarks (`backend_read_timeout_ms` waiting for the response head, and
/// `backend_write_timeout_ms` when the backend stopped reading the upload), so
/// the two can never drift apart in status, body, header, or recorded
/// classification.
///
/// `#[inline(never)]`: `dispatch_plain` is the largest coroutine on the H3 path
/// and, at `opt-level = 0`, every temporary in a cold block inlined there is a
/// permanent frame slot charged to every request that reaches it. Three
/// separate copies of this terminal overflowed a tokio worker stack.
#[inline(never)]
async fn write_plain_backend_timeout_terminal<S>(
    stream: &mut RequestStream<S, Bytes>,
    request_ctx: &mut RequestContext,
    backend_admission_permits: &mut Option<BackendAdmissionPermitSet>,
    args: PlainBackendTimeoutTerminalCtx<'_>,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes> + Send,
{
    // Deadline ownership was settled where the bound fired (the operator bound
    // strictly before every route budget); teardown since then must not
    // re-attribute it.
    if args.client_upload_stalled {
        return write_plain_client_upload_stall_terminal(
            stream,
            request_ctx,
            backend_admission_permits,
            args,
        )
        .await;
    }
    record_cross_protocol_backend_admission_outcome(
        backend_admission_permits,
        504,
        false,
        Some(ErrorClass::ReadWriteTimeout),
        args.backend_admission_elapsed,
    );
    record_backend_outcome_no_conn_end(
        args.state,
        args.proxy,
        &args.epoch.load_balancer,
        args.upstream_balancer,
        args.current_target,
        args.cb_target_key,
        504,
        false,
        Some(ErrorClass::ReadWriteTimeout),
        args.cb_probe.settle(),
        false,
        args.backend_start.elapsed(),
    );
    // The matched route rule's total deadline (#5646) and attempt budget end
    // the response-head wait too. Both are backend-held timeouts charged
    // exactly like the watermarks above; the total deadline's `504` carries
    // proxy core's route timeout body and names the `dispatch` phase.
    let body = if plain_route_deadline_fired(request_ctx) {
        request_ctx.mark_route_request_timeout_exceeded(
            crate::proxy::ROUTE_REQUEST_TIMEOUT_PHASE_DISPATCH,
        );
        crate::proxy::ROUTE_REQUEST_TIMEOUT_BODY
    } else {
        r#"{"error":"Backend timeout"}"#
    };
    // The decorated gateway terminal writer (#7743): the reject-path
    // `after_proxy` decorators (CORS, correlation ID, security headers) run over
    // this `504` as HTTP/1.1 and HTTP/2 run them, and the authoritative
    // `X-Gateway-Error` token (`backend_timeout`; never `request_timeout`, since
    // a backend held this request) is written after them. No committed
    // observers: this terminal never ran them. Boxed so the hook runner does
    // not widen `dispatch_plain`'s frame.
    let mut outcome = match Box::pin(write_plain_gateway_error_terminal(
        stream,
        args.plugins,
        request_ctx,
        StatusCode::GATEWAY_TIMEOUT,
        Bytes::from_static(body.as_bytes()),
        false,
        false,
        args.backend_start,
        args.bytes_sent,
    ))
    .await
    {
        Ok(outcome) => outcome,
        Err(_) => {
            // STOP_SENDING can make an uploading client close before the 504
            // HEADERS arrive. The backend timeout has already been charged;
            // retain that outcome so the caller still emits its one summary.
            crate::http3::stream_util::abort_response_stream(stream);
            terminal_deadline_write_aborted_outcome(
                StatusCode::GATEWAY_TIMEOUT.as_u16(),
                0,
                args.backend_start,
                args.bytes_sent,
                true,
            )
        }
    };
    outcome.backend_target = Some(strip_query_from_backend_url(args.current_url));
    outcome.connection_error = false;
    outcome.error_class = Some(ErrorClass::ReadWriteTimeout);
    Ok(outcome)
}

/// The `408` terminal for a streamed upload whose CLIENT had not finished
/// sending when the response-header bound fired: the
/// backend was correctly waiting for the rest of the request, so the outcome
/// is the client's timeout with the health-neutral `ClientDisconnect` class,
/// never a backend `504` that trains the breaker and passive health.
async fn write_plain_client_upload_stall_terminal<S>(
    stream: &mut RequestStream<S, Bytes>,
    request_ctx: &mut RequestContext,
    backend_admission_permits: &mut Option<BackendAdmissionPermitSet>,
    args: PlainBackendTimeoutTerminalCtx<'_>,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes> + Send,
{
    debug!(
        proxy_id = %args.proxy.id,
        transport = "h3_bridge",
        error_kind = crate::retry::error_class_log_kind(ErrorClass::ClientDisconnect),
        "Client had not finished its request upload when the response-header bound expired"
    );
    record_cross_protocol_backend_admission_outcome(
        backend_admission_permits,
        408,
        false,
        Some(ErrorClass::ClientDisconnect),
        args.backend_admission_elapsed,
    );
    record_backend_outcome_no_conn_end(
        args.state,
        args.proxy,
        &args.epoch.load_balancer,
        args.upstream_balancer,
        args.current_target,
        args.cb_target_key,
        408,
        false,
        Some(ErrorClass::ClientDisconnect),
        args.cb_probe.settle(),
        false,
        args.backend_start.elapsed(),
    );
    // A request-side upload terminal, written like the bridge's other `408`
    // / `413` upload refusals: a gRPC-Web client gets the reject-path
    // decorators (CORS) it needs to read the status, the write takes the
    // shared post-deadline grace (a client that stalled its upload may also
    // withhold response flow-control credit), capped by the request's
    // authorization lifetime, and an elapsed credential selects the fixed
    // authorization terminal.
    let mut outcome = boxed_write_plain_gateway_error_terminal(
        stream,
        args.plugins,
        request_ctx,
        StatusCode::REQUEST_TIMEOUT,
        Bytes::from_static(br#"{"error":"Request body read timed out"}"#),
        false,
        true,
        crate::diagnostic_ref::REQUEST_BODY_REFUSED_DURING_DISPATCH_PHASE,
        args.backend_start,
        args.bytes_sent,
    )
    .await?;
    outcome.backend_target = Some(strip_query_from_backend_url(args.current_url));
    outcome.connection_error = false;
    outcome.error_class = Some(ErrorClass::ClientDisconnect);
    Ok(outcome)
}

/// The plain bridge's terminal for a request that ended before any backend
/// response head because its client stream ended (issue #6772).
///
/// A proven client abort (STOP_SENDING on the response, a connection the client
/// closed, or a client reset seen by the upload reader) takes the shared
/// pre-header client-abort terminal: `499` in the log and request metrics, the
/// `ClientDisconnect` error class, `client_disconnected`, and nothing written to
/// the departed client. A framing violation the reader saw is a `400`, and a
/// stream the gateway ended itself is the gateway-closed `503`; neither is a
/// client disconnect. Backend health and admission stay neutral every way: the
/// backend did not end the exchange.
fn plain_peer_gone_before_response_headers(
    ctx: PlainPeerGoneBeforeResponseHeadersCtx<'_>,
) -> CrossProtocolOutcome {
    let client_abort = match ctx.cause {
        PlainPeerGone::ClientAbort(abort) => Some(abort.pre_header_terminal()),
        PlainPeerGone::Malformed | PlainPeerGone::GatewayClosed => None,
    };
    let status = match ctx.cause {
        PlainPeerGone::ClientAbort(abort) => abort.pre_header_terminal().http_status,
        PlainPeerGone::Malformed => StatusCode::BAD_REQUEST.as_u16(),
        PlainPeerGone::GatewayClosed => {
            crate::proxy::client_abort::GATEWAY_CLOSED_UPLOAD_TERMINAL.http_status
        }
    };
    record_cross_protocol_header_write_disconnect(
        ctx.state,
        ctx.proxy,
        ctx.epoch,
        ctx.upstream_balancer,
        ctx.current_target,
        ctx.cb_target_key,
        status,
        status,
        ctx.cb_probe,
        ctx.backend_start,
        ctx.backend_admission_permits,
        ctx.backend_admission_elapsed,
    );
    let mut outcome = cross_protocol_header_write_disconnect_outcome(
        status,
        ctx.response_streamed,
        ctx.bytes_sent,
        ctx.backend_start,
        Some(strip_query_from_backend_url(ctx.current_url)),
        None,
    );
    match client_abort {
        Some(terminal) => {
            outcome.error_class = Some(terminal.error_class);
            outcome.client_disconnected = terminal.client_disconnected;
        }
        None => {
            outcome.client_disconnected = false;
            outcome.body_error_class = None;
        }
    }
    outcome
}

fn cross_protocol_header_write_disconnect_outcome(
    response_status: u16,
    response_streamed: bool,
    bytes_sent: u64,
    backend_start: Instant,
    backend_target: Option<String>,
    backend_resolved_ip: Option<String>,
) -> CrossProtocolOutcome {
    // `response_streamed` describes the selected response path, not whether any
    // body bytes reached the client. A disconnect before response HEADERS on a
    // streaming path still needs streamed-response terminal hooks to run.
    CrossProtocolOutcome {
        response_status,
        response_streamed,
        bytes_streamed: 0,
        bytes_sent,
        backend_target,
        backend_resolved_ip,
        body_completed: false,
        client_disconnected: true,
        connection_error: false,
        error_class: None,
        body_error_class: Some(ErrorClass::ClientDisconnect),
        backend_total_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
        backend_ttfb_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
        rejection_logged: false,
        route_deadline_cut: false,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_cross_protocol_backend_admission_or_reject<S>(
    backend_admission_plugins: &[Arc<dyn Plugin>],
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    proxy: &Proxy,
    upstream_target: Option<&UpstreamTarget>,
    flavor: HttpFlavor,
    stream: &mut RequestStream<S, Bytes>,
    backend_start: Instant,
    bytes_sent: u64,
    state: &ProxyState,
    cb_probe: &crate::proxy::HalfOpenProbeGuard,
    pending_slot_to_release_before_reject: Option<
        &mut Option<crate::backend_pending_limit::BackendPendingGuard>,
    >,
) -> Result<Result<Option<BackendAdmissionPermitSet>, CrossProtocolOutcome>, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    match crate::proxy::backend_dispatch::run_backend_admission_plugins(
        state,
        backend_admission_plugins,
        ctx,
        proxy,
        upstream_target,
        cross_protocol_proxy_protocol(flavor),
    ) {
        Ok(permits) => Ok(Ok(permits)),
        Err(rejection) => {
            let mut rejection = rejection;
            // Release any reserved CB HALF_OPEN probe BEFORE writing the reject:
            // the writes below use `await?`, so an H3 client closing mid-write
            // returns early. The callers release only on the `Err(outcome)` arm,
            // so releasing here guarantees the slot is freed even on write error.
            cb_probe.release_neutral();
            if let Some(slot) = pending_slot_to_release_before_reject {
                drop(slot.take());
            }
            let mut headers = rejection.headers;
            crate::proxy::apply_replaceable_after_proxy_hooks_to_rejection(
                plugins,
                ctx,
                &mut rejection.status_code,
                &mut rejection.body,
                &mut headers,
            )
            .await;
            let http_status = StatusCode::from_u16(rejection.status_code)
                .unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
            let (mut normalized, mut translated) = normalize_reject_for_client(
                ctx,
                http_status,
                rejection.body,
                &headers,
                matches!(flavor, HttpFlavor::Grpc),
            );
            run_cross_protocol_reject_committed_hooks(
                plugins,
                ctx,
                matches!(flavor, HttpFlavor::Grpc),
                false,
                &mut normalized,
                &mut translated,
            )
            .await;
            let mut outcome = if let Some(translated) = translated {
                write_reject_with_headers(
                    stream,
                    StatusCode::OK,
                    Bytes::from(translated.body),
                    &translated.headers,
                    backend_start,
                    bytes_sent,
                    RejectBodyDisposition::WireBody,
                )
                .await?
            } else if matches!(flavor, HttpFlavor::Grpc) {
                write_normalized_grpc_reject(stream, &normalized, backend_start, bytes_sent).await?
            } else {
                write_reject_with_headers(
                    stream,
                    normalized.http_status,
                    normalized.body,
                    &normalized.headers,
                    backend_start,
                    bytes_sent,
                    normalized.body_disposition,
                )
                .await?
            };
            outcome.error_class = Some(ErrorClass::DispatchPolicyRejected);
            Ok(Err(outcome))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_cross_protocol_retry_failure(
    state: &ProxyState,
    proxy: &Proxy,
    lb_connection: &mut Option<LoadBalancerConnectionGuard>,
    cb_target_key: Option<&str>,
    response_status: u16,
    connection_error: bool,
    error_class: Option<ErrorClass>,
    cb_probe: &crate::proxy::HalfOpenProbeGuard,
) {
    // The failed attempt's connection ends now, not after the retry backoff.
    *lb_connection = None;

    if let Some(cb) = cb_probe.current_breaker(
        &state.circuit_breaker_cache,
        &proxy.namespace,
        &proxy.id,
        cb_target_key,
    ) {
        crate::proxy::backend_dispatch::settle_circuit_breaker_attempt_failure(
            &cb,
            response_status,
            connection_error,
            error_class,
            cb_probe.take_slot(),
        );
    }
}

/// Report a failed attempt that the bridge's retry loop will not serve to
/// passive health and least-latency (#7742). The loops call this only once the
/// attempt is known to be superseded: the next attempt was admitted, or the
/// request ended during the backoff or on a refused rotated target. A failed
/// attempt that IS served, because the next target's breaker is open, is
/// reported once by the terminal record instead. The breaker was already
/// settled by [`record_cross_protocol_retry_failure`].
#[allow(clippy::too_many_arguments)]
fn record_cross_protocol_unserved_attempt_health(
    state: &ProxyState,
    proxy: &Proxy,
    epoch: &RequestEpoch,
    upstream_balancer: Option<&Arc<LoadBalancer>>,
    target: Option<&UpstreamTarget>,
    cb_target_key: Option<&str>,
    response_status: u16,
    connection_error: bool,
    error_class: Option<ErrorClass>,
    backend_elapsed: Duration,
) {
    record_backend_outcome_no_conn_end(
        state,
        proxy,
        &epoch.load_balancer,
        upstream_balancer,
        target,
        cb_target_key,
        response_status,
        connection_error,
        error_class,
        crate::proxy::BreakerSettlement::none(),
        true,
        backend_elapsed,
    );
}

enum CrossProtocolRetryTarget {
    Unchanged,
    Selected(Arc<UpstreamTarget>, String, String),
    BackendPathMismatch,
    /// Candidate's DestinationRule `maxRetries` does not authorize this attempt.
    RetryBudgetExceeded,
}

#[allow(clippy::too_many_arguments)]
fn select_next_cross_protocol_retry_target(
    state: &ProxyState,
    epoch: &RequestEpoch,
    proxy: &Proxy,
    lb_hash_key: Option<&str>,
    current_target: Option<&Arc<UpstreamTarget>>,
    strip_len: usize,
    backend_path_is_policy_bound: bool,
    path: &str,
    query_string: &str,
    client_ip: &str,
    proxy_headers: &HashMap<String, String>,
    request_authority: Option<&str>,
    route_max_retries: u32,
    attempt: u32,
) -> CrossProtocolRetryTarget {
    let (Some(prev_target), Some(hash_key)) = (current_target, lb_hash_key) else {
        return CrossProtocolRetryTarget::Unchanged;
    };

    // Shared H3-eligible retry selection (issue #3620): excludes the original
    // failed identity and drops every Unix-ineligible pool entry inside the one
    // load-balancer selection pass, so mixed plain+mesh+unix upstreams land on
    // an eligible target instead of burning the attempt on a guaranteed
    // fail-closed dial. When no eligible candidate remains the caller sees
    // Unchanged and the attempt fails closed.
    let Some(next) = crate::proxy::backend_dispatch::select_next_h3_eligible_retry_target(
        state,
        epoch,
        proxy,
        prev_target,
        crate::proxy::backend_dispatch::RetryTargetRequest {
            base_hash_key: hash_key,
            client_ip,
            proxy_headers,
            request_authority,
        },
    ) else {
        return CrossProtocolRetryTarget::Unchanged;
    };

    if !crate::proxy::retry_target_preserves_backend_path(
        backend_path_is_policy_bound,
        proxy,
        path,
        strip_len,
        prev_target,
        &next,
    ) {
        warn!(
            proxy_id = %proxy.id,
            "Aborting cross-protocol retry because the candidate would change the authorized backend method path"
        );
        return CrossProtocolRetryTarget::BackendPathMismatch;
    }

    // Mixed-port rotation can land on a stricter DestinationRule maxRetries
    // (including zero). Refuse before any intermediate outcome is charged to
    // a candidate that will never be dispatched.
    if !crate::proxy::retry_attempt_allowed_for_target(route_max_retries, proxy, &next, attempt) {
        warn!(
            proxy_id = %proxy.id,
            attempt = attempt,
            "Aborting cross-protocol retry because the candidate exceeds its DestinationRule maxRetries cap"
        );
        return CrossProtocolRetryTarget::RetryBudgetExceeded;
    }

    let Ok(next_url) = crate::proxy::build_backend_url_with_target(
        proxy,
        path,
        query_string,
        &next.host,
        next.port,
        strip_len,
        next.path.as_deref(),
    ) else {
        return CrossProtocolRetryTarget::BackendPathMismatch;
    };

    let next_cb_target_key = crate::circuit_breaker::target_key(&next.host, next.port);
    CrossProtocolRetryTarget::Selected(next, next_cb_target_key, next_url)
}

async fn resolve_cross_protocol_backend_ip(
    state: &ProxyState,
    proxy: &Proxy,
    upstream_target: Option<&UpstreamTarget>,
) -> Option<String> {
    let effective_host = upstream_target
        .map(|t| t.host.as_str())
        .unwrap_or(proxy.backend_host.as_str());
    state
        .dns_cache
        .resolve(
            effective_host,
            proxy.dns_override.as_deref(),
            proxy.dns_cache_ttl_seconds,
        )
        .await
        .ok()
        .map(|ip| ip.to_string())
}

fn strip_query_from_backend_url(url: &str) -> String {
    url.split('?').next().unwrap_or(url).to_string()
}

/// Entry point — routes the cross-protocol dispatch by flavor. Called from
/// the H3 server when the concrete backend target is not classified as
/// H3-capable or the flavor is not Plain.
///
/// `ctx` / `plugins` / `sticky_cookie_needed` are threaded through so the
/// bridge can run the same plugin pipeline as the native H3 path:
/// `apply_request_body_plugins` + `on_final_request_body` on the
/// prebuffered request body (transform + validate), `after_proxy` on the
/// backend response headers (modify / reject), `inject_sticky_cookie`
/// (sticky LB cookie), and buffered-response hooks
/// (`on_response_body` / `transform_response_body` /
/// `on_final_response_body` / `on_response_committed`) on plain and gRPC
/// responses when buffering is active. Without these, H3 clients on non-H3
/// backends would silently skip body validators, response transformers,
/// exporters, sticky sessions, etc.
#[inline(never)]
pub(crate) fn run<'a, S>(
    request: CrossProtocolRequest<'a, S>,
) -> impl std::future::Future<Output = Result<CrossProtocolOutcome, anyhow::Error>> + Send + 'a
where
    S: RecvStream + SendStream<Bytes> + SendStreamStopped + Send + 'a,
{
    // `run_inner` contains the buffered gRPC dispatcher as well as the boxed
    // plain dispatcher. Its concrete future is therefore large even for plain
    // mesh traffic. Keep it out of handle_h3_request's poll frame before that
    // frame calls through dispatch_plain -> mesh retry -> mTLS send/collect.
    // A box around dispatch_plain alone does not cut this enclosing edge.
    // This factory returns before polling; stream ownership, cancellation,
    // admission permits and retry accounting all remain in the same task.
    Box::pin(run_inner(request))
}

async fn run_inner<S>(
    request: CrossProtocolRequest<'_, S>,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes> + SendStreamStopped + Send,
{
    let CrossProtocolRequest {
        state,
        epoch,
        proxy,
        stream,
        method,
        proxy_headers,
        path,
        query_string,
        backend_url,
        strip_len,
        backend_path_is_policy_bound,
        lb_hash_key,
        upstream_target,
        upstream_balancer,
        cb_target_key,
        cb_probe,
        flavor,
        prebuffered_body,
        mut prebuffered_body_charge,
        request_body_prepared,
        raw_prebuffered_body_bytes,
        client_ip,
        xff_append_ip,
        ctx,
        plugins,
        initial_response_header_policy_plugins,
        initial_response_header_policy_names,
        backend_admission_plugins,
        preacquired_backend_admission,
        requires_response_body_buffering,
        response_committed_plugins,
        requires_response_stream_hooks,
        sticky_cookie_needed,
        request_authority,
        response_trailer_governance,
    } = request;
    let backend_start = Instant::now();
    let raw_prebuffered_body_bytes = raw_prebuffered_body_bytes.unwrap_or_else(|| {
        prebuffered_body
            .as_ref()
            .map(|body| body.len() as u64)
            .unwrap_or(0)
    });

    // If an earlier plugin phase pre-buffered the request body, run the
    // post-before_proxy body-transform + body-validation hooks on it
    // before we send to the backend. Mirrors the H1/H2 path's behavior in
    // `proxy_to_backend_retry` / `proxy_grpc_request_core`. An empty body
    // or plugins that don't opt in are zero-cost — see
    // `apply_request_body_plugins`.
    let prebuffered_body = match prebuffered_body {
        Some(body) if !request_body_prepared && !plugins.is_empty() => {
            // Use the context-aware variant so body transforms that depend on
            // `before_proxy` decisions in `ctx.metadata` (e.g.
            // `ai_stream_router`'s provider-specific translation) and
            // method-sensitive body plugins (e.g. `ai_prompt_compressor`, which
            // gates on the real request method) run on the H3 bridge exactly as
            // they do on the H1/H2 dispatch path. This bridge path has no
            // `:method` pseudo-header for the no-context hook to consult.
            let grpc_deadline_at = ctx.grpc_deadline_at();
            // Each replacement is charged before it is installed; an uncovered
            // one is dropped with the body and its charge released inside the
            // chain.
            let transformed = crate::proxy::boxed_apply_request_body_plugins_with_context(
                plugins,
                Some(&mut *ctx),
                grpc_deadline_at,
                proxy_headers,
                body,
                prebuffered_body_charge.as_mut(),
            )
            .await;
            let Ok(transformed) = transformed else {
                // Nothing of the refused body may outlive the refusal's writes.
                drop(prebuffered_body_charge.take());
                cb_probe.release_neutral();
                return boxed_write_bridge_upload_refusal(
                    stream,
                    flavor,
                    plugins,
                    ctx,
                    BridgeUploadRefusal::BufferCapacity,
                    response_committed_plugins,
                    initial_response_header_policy_plugins.as_ref(),
                    backend_start,
                )
                .await;
            };
            // Run validators. Reject = emit a trailers-only native gRPC error,
            // a gRPC-Web trailer frame when that client representation was
            // retained, or a plain JSON error otherwise, then return early
            // WITHOUT dispatching to the backend.
            match crate::proxy::run_final_request_body_hooks(
                plugins,
                Some(ctx),
                grpc_deadline_at,
                proxy_headers,
                &transformed,
            )
            .await
            {
                PluginResult::Continue => Some(transformed),
                reject => {
                    // This is a client/request-body policy outcome before any
                    // backend dispatch. Release a HALF_OPEN probe neutrally so
                    // a client-fault rejection cannot wedge the breaker.
                    cb_probe.release_neutral();
                    return write_final_body_reject(
                        stream,
                        flavor,
                        plugins,
                        ctx,
                        reject,
                        response_committed_plugins,
                        initial_response_header_policy_plugins.as_ref(),
                        RejectWriteAccounting {
                            backend_start,
                            bytes_sent: raw_prebuffered_body_bytes,
                        },
                        FinalRejectHooks::Standard,
                    )
                    .await;
                }
            }
        }
        other => other,
    };

    match flavor {
        HttpFlavor::Plain => {
            // gRPC request messages of the backend-visible body, counted in the
            // upload's own framing: a pass-through gRPC-Web body counts its
            // decoded message frames only (#5819). A body the frontend prepared
            // was already counted there, on these same bytes.
            if !request_body_prepared && let Some(body) = prebuffered_body.as_deref() {
                crate::plugins::grpc_web::record_request_grpc_message_count(ctx, body);
            }
            boxed_dispatch_plain(
                state,
                epoch,
                proxy,
                stream,
                method,
                proxy_headers,
                path,
                query_string,
                backend_url,
                strip_len,
                backend_path_is_policy_bound,
                lb_hash_key,
                upstream_target,
                upstream_balancer,
                cb_target_key,
                cb_probe,
                prebuffered_body,
                prebuffered_body_charge,
                raw_prebuffered_body_bytes,
                client_ip,
                xff_append_ip,
                backend_start,
                ctx,
                plugins,
                initial_response_header_policy_plugins.as_ref(),
                backend_admission_plugins,
                preacquired_backend_admission,
                requires_response_body_buffering,
                response_committed_plugins,
                requires_response_stream_hooks,
                sticky_cookie_needed,
                request_authority,
            )
            .await
        }
        HttpFlavor::Grpc => {
            dispatch_grpc(
                state,
                epoch,
                proxy,
                stream,
                method,
                proxy_headers,
                path,
                query_string,
                backend_url,
                strip_len,
                backend_path_is_policy_bound,
                lb_hash_key,
                upstream_target,
                upstream_balancer,
                cb_target_key,
                cb_probe,
                prebuffered_body,
                prebuffered_body_charge,
                raw_prebuffered_body_bytes,
                client_ip,
                xff_append_ip,
                backend_start,
                ctx,
                plugins,
                initial_response_header_policy_plugins.as_ref(),
                initial_response_header_policy_names,
                backend_admission_plugins,
                preacquired_backend_admission,
                requires_response_body_buffering,
                response_committed_plugins,
                sticky_cookie_needed,
                request_authority,
                response_trailer_governance,
            )
            .await
        }
        HttpFlavor::WebSocket => {
            // Defense in depth. The H3 dispatcher in
            // `src/http3/server.rs::handle_h3_request` intercepts
            // WebSocket flavor BEFORE cross_protocol::run and routes
            // it to `crate::http3::websocket::handle_h3_websocket`,
            // which implements RFC 9220 Extended CONNECT bridging.
            // Reaching this arm means a refactor accidentally fell
            // through; emit 501 rather than silently misbehave.
            warn!(
                proxy_id = %proxy.id,
                "Unexpected WebSocket flavor reached cross_protocol::run; \
                 should have been routed to handle_h3_websocket. Returning 501."
            );
            write_error(
                stream,
                StatusCode::NOT_IMPLEMENTED,
                r#"{"error":"WebSocket over HTTP/3 routing error"}"#,
                backend_start,
                0,
            )
            .await
        }
    }
}

// ---------------------------------------------------------------------------
// Plain flavor — reqwest + streaming response with coalescing
// ---------------------------------------------------------------------------

// `#[inline(never)]`: about 100 lines with 13 parameters, called twice from the
// prebuffered arm of `dispatch_plain` and 13 times in this file. At
// `opt-level = 0` every temporary it inlines becomes a permanent frame slot in
// each caller, and `dispatch_plain` is the largest coroutine on the H3 path —
// the same reasoning that already keeps `write_plain_backend_timeout_terminal`
// out of line after three copies of that terminal overflowed a tokio worker
// stack (issue #4074).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(crate) fn build_plain_request_builder(
    client: &reqwest::Client,
    state: &ProxyState,
    proxy: &Proxy,
    req_method: reqwest::Method,
    proxy_headers: &HashMap<String, String>,
    backend_url: &str,
    effective_host: &str,
    effective_port: u16,
    client_ip: &str,
    xff_append_ip: &str,
    request_is_secure: bool,
    is_early_data: bool,
    grpc_deadline_at: Option<tokio::time::Instant>,
) -> reqwest::RequestBuilder {
    let mut req_builder = client.request(req_method, backend_url);

    // Per-request timeout overrides. The shared `reqwest::Client` has no
    // client-level connect or read timeout, so each request must apply its
    // own. The connect-timeout API is provided by a vendored copy of reqwest
    // patched with seanmonstar/reqwest#3017.
    if proxy.backend_connect_timeout_ms > 0 {
        req_builder =
            req_builder.connect_timeout(Duration::from_millis(proxy.backend_connect_timeout_ms));
    }
    // Header wait is bounded by `tokio::time::timeout` around `send()` in
    // the dispatch `select!`. Do not install reqwest
    // `RequestBuilder::timeout()`: that is a total deadline from `send()`
    // start that is transferred onto the response as `TotalTimeoutBody` and
    // would kill a slow-but-progressing SSE stream.

    // `Host` is a singleton matched case-insensitively: a request plugin can
    // leave one operator-cased spelling (`Host`) in the map, which the shared
    // canonicalizer deliberately keeps as written. The exact lowercase key
    // wins if several spellings are present, matching the canonicalizer.
    let original_host_header = proxy_headers
        .get("host")
        .or_else(|| {
            proxy_headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("host"))
                .min_by(|(a, _), (b, _)| a.cmp(b))
                .map(|(_, value)| value)
        })
        .map(|s| s.as_str());
    let original_xff = proxy_headers.get("x-forwarded-for").map(|s| s.as_str());
    let peer_trusted =
        crate::proxy::forwarding_peer_is_trusted(xff_append_ip, &state.trusted_proxies);
    // A gRPC-Web pass-through attempt tells the backend the remaining RPC
    // budget, the matched rule's per-attempt budget included, in place of the
    // client's relative `grpc-timeout`, exactly as proxy core's reqwest
    // dispatch does (#5734). `None` for a plain request, which forwards its
    // headers untouched.
    let remaining_grpc_timeout =
        grpc_deadline_at.map(grpc_proxy::remaining_grpc_timeout_header_value);
    let mut host_sent = false;
    for (k, v) in proxy_headers {
        match k.as_str() {
            // At most one `Host`, whatever spelling(s) the map holds.
            name if name.eq_ignore_ascii_case("host") => {
                if host_sent {
                    continue;
                }
                host_sent = true;
                if proxy.preserve_host_header {
                    let preserved = original_host_header.unwrap_or(v.as_str());
                    req_builder = req_builder.header("Host", preserved.as_bytes());
                } else {
                    // The selected target's FULL authority, default port
                    // omitted, exactly as proxy core's reqwest dispatch and
                    // the native H3 backend builder send it (issues #4539,
                    // #7566). A hostname-only `Host` beside the `host:port`
                    // URL authority breaks backend vhost selection and
                    // absolute redirects for a non-default-port backend.
                    let outbound_host = crate::proxy::outbound_host_header_value(
                        effective_host,
                        effective_port,
                        Some(crate::proxy::backend_url_scheme_for_dispatch(proxy)),
                    );
                    req_builder = req_builder.header("Host", outbound_host.as_bytes());
                }
            }
            // RFC 8470 §5.2: strip any client-supplied `Early-Data` header
            // — only the gateway is permitted to set it on a forwarded
            // request, and only when the inbound request actually arrived
            // over TLS 1.3 0-RTT. See the matching strip in
            // `build_h3_backend_headers` (native H3 backend path). Every
            // spelling a backend reads as `Early-Data` (`early_data`,
            // `Early_Data`) goes too (issue #8053).
            _ if crate::proxy::headers::is_early_data_request_header(k.as_str()) => {}
            _ if should_skip_cross_protocol_backend_header(k.as_str()) => {}
            _ if is_untrusted_real_ip_header(k.as_str(), peer_trusted) => {}
            "grpc-timeout" if remaining_grpc_timeout.is_some() => {}
            _ => {
                req_builder = req_builder.header(k, v.as_bytes());
            }
        }
    }
    if let Some(value) = remaining_grpc_timeout {
        req_builder = req_builder.header("grpc-timeout", value);
    }
    // No `Host` survived the request pipeline (a transform removed it). The
    // HTTP client would derive one from the URL authority, which a backend
    // TLS SNI override has replaced with the server name, so send the
    // selected target's authority explicitly, as proxy core's reqwest
    // dispatch does. Without an SNI override this is the same value the
    // client would derive (issue #7566).
    if !host_sent {
        let outbound_host = crate::proxy::outbound_host_header_value(
            effective_host,
            effective_port,
            Some(crate::proxy::backend_url_scheme_for_dispatch(proxy)),
        );
        req_builder = req_builder.header("Host", outbound_host.as_bytes());
    }

    let xff_val = crate::proxy::build_xff_value_cow(
        original_xff,
        client_ip,
        xff_append_ip,
        &state.trusted_proxies,
    );
    let request_scheme = if request_is_secure { "https" } else { "http" };
    req_builder = req_builder.header("X-Forwarded-For", xff_val.as_bytes());
    req_builder = req_builder.header("X-Forwarded-Proto", request_scheme);
    if let Some(host) = original_host_header {
        req_builder = req_builder.header("X-Forwarded-Host", host.as_bytes());
    }
    if let Some(ref via) = state.via_header_http3 {
        req_builder = req_builder.header("Via", via.as_str().as_bytes());
    }
    if state.add_forwarded_header {
        req_builder = req_builder.header(
            "Forwarded",
            crate::proxy::build_forwarded_value(client_ip, request_scheme, original_host_header)
                .into_bytes(),
        );
    }
    // RFC 8470 §5.2: signal to the origin that this request was carried
    // over TLS 1.3 0-RTT so the backend can apply its own replay-safety
    // policy (return 425 Too Early, defer the response, etc.). The
    // gateway has already gated by `state.early_data_methods`, but the
    // backend may have stricter policy than the gateway's allow-list.
    if is_early_data {
        req_builder = req_builder.header("Early-Data", "1");
    }

    req_builder
}

/// The error a streamed plain-bridge request body ends with when the client's
/// upload ended without its clean FIN, or the gateway gave up on the request
/// before a backend response (issue #6022). reqwest then aborts the backend
/// upload instead of ending it cleanly: an HTTP/1.1 backend never sees the
/// terminal chunk and an HTTP/2 backend sees its stream reset.
fn plain_upload_aborted_error() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::ConnectionAborted,
        "client aborted the request body upload",
    )
}

/// Debug evidence for a streamed plain-bridge upload aborted before a backend
/// response (issue #6022). `transport_consuming` says whether the backend
/// transport had begun the request: reqwest polls the body only once it owns a
/// connection and has written the request head. A backend that never saw the
/// upload can then be told apart from one whose request was left open. Out of
/// line so `dispatch_plain`'s already large state machine carries no extra
/// event locals.
#[inline(never)]
fn debug_plain_upload_aborted_before_response(transport_consuming: bool) {
    debug!(
        transport_consuming,
        "cross-protocol H3 to HTTP: streamed upload aborted before a backend response"
    );
}

/// Debug evidence that the backend transport polled the streamed body after
/// its abort and received the error that makes it abort the backend request
/// (issue #6022).
#[inline(never)]
fn debug_plain_upload_body_ended_with_abort() {
    debug!("cross-protocol H3 to HTTP: streamed upload body ended with an abort");
}

/// The state the plain bridge's request-body reader and dispatch loop share
/// with the streamed body reqwest polls.
#[doc(hidden)]
pub struct PlainUploadBodySignals {
    /// The reader has stopped and will queue nothing more.
    pub reader_finished: Arc<AtomicBool>,
    /// Woken on every change the body stream must observe.
    pub reader_done_notify: Arc<tokio::sync::Notify>,
    /// The reader gave up on `backend_write_timeout_ms`.
    pub write_timed_out: Arc<AtomicBool>,
    /// Set on the first poll: the transport is consuming the upload.
    pub transport_consuming: Arc<AtomicBool>,
    /// The upload must not end cleanly at the backend (issue #6022).
    pub upload_aborted: Arc<AtomicBool>,
}

/// The streamed plain-bridge request body: the chunks the reader queues, then
/// the end the shared state decides. It ends cleanly only once the reader has
/// finished without an abort and every queued chunk is out. An abort, a write
/// timeout, or a channel that closes without that clean finish ends it with an
/// error, so reqwest aborts the backend upload instead of completing it.
fn plain_upload_body_stream(
    rx: tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>,
    signals: PlainUploadBodySignals,
) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static {
    futures_util::stream::unfold((rx, signals), |(mut rx, signals)| async move {
        signals.transport_consuming.store(true, Ordering::Release);
        loop {
            let next = {
                // Registered before the flags are read, so a `notify_waiters`
                // that lands between those reads and the wait below is not lost.
                let reader_done = signals.reader_done_notify.notified();
                tokio::pin!(reader_done);
                reader_done.as_mut().enable();
                // Read before the abort flag: the reader and the dispatch loop
                // publish an abort before the reader finishes, so a finished
                // reader's abort is always seen here.
                let finished = signals.reader_finished.load(Ordering::Acquire);
                if signals.write_timed_out.load(Ordering::Acquire) {
                    Some(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "backend request body write timeout",
                    )))
                } else if signals.upload_aborted.load(Ordering::Acquire) {
                    debug_plain_upload_body_ended_with_abort();
                    Some(Err(plain_upload_aborted_error()))
                } else if finished && rx.is_empty() {
                    return None;
                } else {
                    tokio::select! {
                        item = rx.recv() => match item {
                            Some(item) => Some(item),
                            // Every sender is gone. Only a reader that saw the
                            // client's clean FIN may end the body cleanly; any
                            // other close aborts the backend upload.
                            None if signals.reader_finished.load(Ordering::Acquire)
                                && !signals.upload_aborted.load(Ordering::Acquire) =>
                            {
                                return None;
                            }
                            None => {
                                debug_plain_upload_body_ended_with_abort();
                                Some(Err(plain_upload_aborted_error()))
                            }
                        },
                        _ = &mut reader_done => None,
                    }
                }
            };
            if let Some(item) = next {
                return Some((item, (rx, signals)));
            }
        }
    })
}

/// Record, on every poll, whether the transport polling `inner` was left
/// waiting for the next item. A `Ready` poll clears the
/// flag, so a transport that holds a chunk without polling again (connecting,
/// or waiting for flow-control capacity) never reads as waiting on the client.
fn track_upload_transport_wait<S>(
    inner: S,
    waiting: Arc<AtomicBool>,
) -> impl futures_util::Stream<Item = S::Item> + Send + 'static
where
    S: futures_util::Stream + Send + 'static,
{
    let mut inner = Box::pin(inner);
    futures_util::stream::poll_fn(move |cx| {
        // Cleared before the poll: taking a chunk frees bridge capacity, so the
        // reader can be back on the client before this poll returns it.
        waiting.store(false, Ordering::Release);
        let polled = futures_util::StreamExt::poll_next_unpin(&mut inner, cx);
        if polled.is_pending() {
            waiting.store(true, Ordering::Release);
        }
        polled
    })
}

/// Drive the plain bridge's streamed request body without a backend.
#[doc(hidden)]
pub fn plain_upload_body_stream_for_test(
    rx: tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>,
    signals: PlainUploadBodySignals,
) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static {
    plain_upload_body_stream(rx, signals)
}

/// A plain-bridge reqwest exchange that failed, attributed once where the
/// attempt's target is known, so the attempt record, the retry policy, and the
/// settlement cannot disagree about it.
pub(crate) struct PlainExchangeFailure {
    error: reqwest::Error,
    /// What the exchange saw: the source of the status, `connection_error`, and
    /// `request_on_wire`.
    transport_class: ErrorClass,
    /// Whose failure it is
    /// ([`crate::proxy::backend_dispatch::attribute_http1_dispatch_failure`]).
    error_class: ErrorClass,
}

impl PlainExchangeFailure {
    fn new(
        state: &ProxyState,
        proxy: &Proxy,
        target: Option<&UpstreamTarget>,
        error: reqwest::Error,
    ) -> Self {
        let transport_class = crate::retry::classify_reqwest_error(&error);
        let error_class = crate::proxy::backend_dispatch::attribute_http1_dispatch_failure(
            &state.backend_capabilities,
            proxy,
            target,
            crate::proxy::backend_dispatch::Http1Exchange::Unrecorded,
            None,
            &error,
            transport_class,
        );
        Self {
            error,
            transport_class,
            error_class,
        }
    }
}

impl std::fmt::Display for PlainExchangeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.error, f)
    }
}

/// Why one prebuffered plain-bridge attempt produced no response head.
enum PlainAttemptFailure {
    /// The backend exchange itself failed.
    Transport(PlainExchangeFailure),
    /// The matched route rule's per-attempt budget (`attempt_timeout_ms`,
    /// Gateway API `timeouts.backendRequest`, #5646) expired first.
    AttemptBudget,
}

impl PlainAttemptFailure {
    /// The attempt's result as the retry policy sees it. An attempt budget
    /// expiry is the ordinary backend-timeout `504`, exactly as proxy core
    /// reports it, so the rule's retry policy may retry it.
    fn attempt_result(&self, state: &ProxyState) -> crate::retry::BackendResponse {
        match self {
            Self::Transport(error) => reqwest_error_response_for_cross_protocol(state, error, None),
            Self::AttemptBudget => {
                let class = ErrorClass::ReadWriteTimeout;
                crate::proxy::http_backend_dispatch_error_response(class, None)
            }
        }
    }

    fn warn_https_to_plaintext_backend(&self, proxy: &Proxy, url: &str) {
        let Self::Transport(failure) = self else {
            return;
        };
        crate::proxy::https_to_plaintext::maybe_warn_https_to_plaintext_backend(
            proxy,
            url,
            &failure.error,
        );
    }
}

impl std::fmt::Display for PlainAttemptFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(error) => std::fmt::Display::fmt(error, f),
            Self::AttemptBudget => f.write_str("route attempt budget exceeded"),
        }
    }
}

/// How one H3→HTTP plain-bridge attempt is recorded in its diagnostic
/// reference and `otel_tracing` CLIENT span (issues #5846, #5864, and #5875):
/// the gateway error class that ended it, whether its request reached the
/// wire, and the backend's response status.
#[derive(Clone, Copy)]
pub(crate) struct PlainAttemptRecord {
    error_class: Option<ErrorClass>,
    on_wire: bool,
    status: Option<u16>,
}

impl PlainAttemptRecord {
    /// An attempt the retry policy sees as `result`.
    fn of_result(result: &crate::retry::BackendResponse) -> Self {
        Self {
            error_class: result.error_class,
            on_wire: result.request_on_wire,
            status: Some(result.status_code),
        }
    }

    /// An attempt the backend answered with a `status` response head.
    fn response(status: u16) -> Self {
        Self {
            error_class: None,
            on_wire: true,
            status: Some(status),
        }
    }

    /// An attempt that ended with the gateway error `class` before any
    /// response head.
    pub(crate) fn failed(class: ErrorClass) -> Self {
        Self {
            error_class: Some(class),
            on_wire: crate::retry::transport_failure_reached_wire(class),
            status: None,
        }
    }

    /// An attempt whose reqwest exchange failed. A TLS handshake failure's
    /// detail is noted for the diagnostic reference first, as every other
    /// dispatch path notes it at its failure site.
    fn transport_failure(ctx: &RequestContext, failure: &PlainExchangeFailure) -> Self {
        if failure.transport_class == ErrorClass::TlsError {
            crate::diagnostic_ref::note_backend_tls_failure(ctx.diagnostic_slot(), &failure.error);
        }
        Self {
            error_class: Some(failure.error_class),
            ..Self::failed(failure.transport_class)
        }
    }

    /// The plain bridge's one call to `RequestContext::record_backend_attempt`,
    /// after the dispatch provenance response-side plugins read
    /// (`request_deduplication` releases its in-flight lease only on a proven
    /// pre-wire failure), recorded for every attempt as proxy core records it.
    pub(crate) fn record(self, ctx: &mut RequestContext) {
        ctx.record_backend_dispatch_outcome(self.error_class, self.on_wire);
        ctx.record_backend_attempt(self.error_class, self.on_wire, self.status);
    }
}

/// A plain-bridge attempt its backend exchange settled: a response head, or a
/// failure the retry policy judges (issue #5875).
pub(crate) trait PlainSettledAttempt {
    /// How the attempt is recorded.
    fn attempt_record(&self, ctx: &RequestContext) -> PlainAttemptRecord;
}

/// A prebuffered attempt: its response head, with any body collected inside
/// the attempt (#5738), or why it produced none.
impl PlainSettledAttempt for Result<PlainAttemptResponse, PlainAttemptFailure> {
    fn attempt_record(&self, ctx: &RequestContext) -> PlainAttemptRecord {
        match self {
            Ok(response) => PlainAttemptRecord::of_result(&response.attempt_result()),
            Err(PlainAttemptFailure::Transport(error)) => {
                PlainAttemptRecord::transport_failure(ctx, error)
            }
            Err(PlainAttemptFailure::AttemptBudget) => {
                PlainAttemptRecord::failed(ErrorClass::ReadWriteTimeout)
            }
        }
    }
}

/// A streamed-upload attempt: the backend's response head, or its failure.
impl PlainSettledAttempt for Result<reqwest::Response, PlainExchangeFailure> {
    fn attempt_record(&self, ctx: &RequestContext) -> PlainAttemptRecord {
        match self {
            Ok(response) => PlainAttemptRecord::response(response.status().as_u16()),
            Err(error) => PlainAttemptRecord::transport_failure(ctx, error),
        }
    }
}

/// How one H3→HTTP plain-bridge reqwest attempt ended (issue #5875).
///
/// `dispatch_plain` has dozens of terminal exits. Each of its reqwest dispatch
/// arms therefore classifies an attempt into this value before acting on it,
/// records the attempt from it at one point ([`Self::record`]), and only then
/// runs the retry policy or the terminal the value names. No exit can end an
/// attempt without recording it, so none leaves its `otel_tracing` CLIENT span
/// to be exported as `cancelled` when the request is dropped later.
///
/// `D` is what an upload too large discards: `Infallible` for the prebuffered
/// arm, whose request body was read before the attempt.
pub(crate) enum PlainAttemptEnd<T, D = std::convert::Infallible> {
    /// The backend answered with a response head, or the exchange failed.
    Settled(T),
    /// `backend_read_timeout_ms` or the matched route rule's deadline (#5646)
    /// ended the wait for the response head.
    HeaderTimeout,
    /// The backend stopped reading the upload for `backend_write_timeout_ms`.
    WriteWatermark,
    /// The request's authorization lifetime expired (issue #3815).
    AuthorizationExpired(crate::proxy::auth_lifetime::StreamAuthTermination),
    /// The gRPC-Web pass-through RPC deadline fired. `handed_off` is whether
    /// the attempt had been handed to the backend by then, the only case in
    /// which a route attempt budget (#5646) expiry is charged to it.
    GrpcWebDeadline { handed_off: bool },
    /// The client went away before the response head.
    PeerGone,
    /// The client's streamed upload exceeded the request body limit.
    UploadTooLarge(D),
}

impl<T: PlainSettledAttempt, D> PlainAttemptEnd<T, D> {
    /// Record the attempt: its dispatch provenance, its `otel_tracing` CLIENT
    /// span, and its diagnostic-reference entry. A deadline or a disconnect is
    /// the client's, except a gRPC-Web deadline that fired after the handoff
    /// and was the route attempt budget (#5646), the backend's timeout, exactly
    /// as the terminal records the attempt's outcome. The record is derived
    /// for every request: the provenance is request state, not a diagnostic.
    pub(crate) fn record(&self, ctx: &mut RequestContext) {
        let record = match self {
            Self::Settled(settled) => settled.attempt_record(ctx),
            Self::HeaderTimeout | Self::WriteWatermark => {
                PlainAttemptRecord::failed(ErrorClass::ReadWriteTimeout)
            }
            Self::GrpcWebDeadline { handed_off: true }
                if plain_grpc_web_deadline_charges_backend(ctx) =>
            {
                PlainAttemptRecord::failed(ErrorClass::ReadWriteTimeout)
            }
            Self::AuthorizationExpired(_) | Self::GrpcWebDeadline { .. } | Self::PeerGone => {
                PlainAttemptRecord::failed(ErrorClass::ClientDisconnect)
            }
            Self::UploadTooLarge(_) => PlainAttemptRecord::failed(ErrorClass::RequestBodyTooLarge),
        };
        record.record(ctx);
    }

    /// [`Self::record`] for the streamed-upload arm, whose response-header
    /// bound can fire on the CLIENT's own unfinished upload. That expiry is
    /// answered with the health-neutral `408` terminal
    /// (`write_plain_backend_timeout_terminal` with `client_upload_stalled`),
    /// so its attempt (dispatch provenance, CLIENT span, diagnostic entry) is
    /// the client's `ClientDisconnect`, as proxy core records the same expiry,
    /// never the backend's `ReadWriteTimeout`.
    pub(crate) fn record_after_header_bound(
        &self,
        ctx: &mut RequestContext,
        client_upload_stalled: bool,
    ) {
        if client_upload_stalled && matches!(self, Self::HeaderTimeout) {
            PlainAttemptRecord::failed(ErrorClass::ClientDisconnect).record(ctx);
        } else {
            self.record(ctx);
        }
    }
}

pub(crate) fn cross_protocol_classified_error_response(
    error_class: crate::retry::ErrorClass,
    backend_resolved_ip: Option<String>,
) -> crate::retry::BackendResponse {
    // DNS failures use the documented generic 502 body like every other
    // HTTP-family dispatch path (issue #7691).
    let (status_code, body) = crate::proxy::http_backend_failure_status_and_body(error_class);
    crate::retry::BackendResponse {
        status_code,
        body: crate::retry::ResponseBody::buffered(body.as_bytes().to_vec()),
        headers: HashMap::new(),
        // Funnel through `request_reached_wire` instead of
        // `e.is_connect() || e.is_timeout()` — the predicate-pair misses
        // TLS-handshake failures and reqwest-level timeouts that landed on
        // the connect side without surfacing as `is_connect()=true`. Every
        // dispatch path in the gateway must agree on the wire boundary
        // (see `retry::request_reached_wire`). Post-wire read/write
        // deadline expiry is 504 with a timeout-specific body (#3922).
        connection_error: !crate::retry::request_reached_wire(error_class),
        backend_resolved_ip,
        error_class: Some(error_class),
        request_on_wire: crate::retry::transport_failure_reached_wire(error_class),
        buffered_trailers: None,
    }
}

fn reqwest_error_response_for_cross_protocol(
    state: &ProxyState,
    failure: &PlainExchangeFailure,
    backend_resolved_ip: Option<String>,
) -> crate::retry::BackendResponse {
    if failure.transport_class == ErrorClass::PortExhaustion {
        state.overload.record_port_exhaustion();
    }
    let mut response =
        cross_protocol_classified_error_response(failure.transport_class, backend_resolved_ip);
    response.error_class = Some(failure.error_class);
    response
}

/// Map a retained-allocation refusal onto this bridge's `(status, body, class)`
/// reject shape.
///
/// The attributions stay distinct: a ceiling overrun is the origin's `502` with
/// `ResponseBodyTooLarge`, while an exhausted aggregate budget is the neutral
/// gateway-local `503` that must not poison the backend's health accounting
/// (GHSA-pwcm-6rh8-f2gh).
fn cross_protocol_retain_rejection(
    rejection: crate::proxy::response_buffer_budget::RetainRejection,
) -> (u16, Vec<u8>, Option<ErrorClass>) {
    use crate::proxy::response_buffer_budget::{self, RetainRejection};
    match rejection {
        RetainRejection::TooLarge => (
            502,
            r#"{"error":"Backend response body exceeds maximum size"}"#
                .as_bytes()
                .to_vec(),
            Some(ErrorClass::ResponseBodyTooLarge),
        ),
        RetainRejection::BudgetExhausted => {
            warn!(
                "cross-protocol H3→HTTP: response buffering refused, aggregate \
                 retained-response budget exhausted"
            );
            (
                response_buffer_budget::RESPONSE_BUFFER_OVERLOAD_STATUS,
                response_buffer_budget::RESPONSE_BUFFER_OVERLOAD_BODY
                    .as_bytes()
                    .to_vec(),
                Some(response_buffer_budget::RESPONSE_BUFFER_OVERLOAD_ERROR_CLASS),
            )
        }
    }
}

/// Collect a cross-protocol (H3 client → HTTP/1.1+2 backend) response body
/// under both buffered-path bounds.
///
/// `max_response_body_size_bytes` is the operator's effective ceiling; a `0`
/// here means "unlimited", which is a streaming policy the retained path cannot
/// honor, so it is folded to the fail-closed fallback ceiling
/// (GHSA-pwcm-6rh8-f2gh). Retained bytes are charged against the process-wide
/// aggregate budget as they accumulate. On success the charge is MOVED into the
/// returned `Bytes`, so it is released when the payload is dropped rather than
/// when this function returns; on every failure path (including the caller
/// dropping this future) the reservation drops and the blocks return.
///
/// The failure arm carries the client-visible status because the two refusals
/// are not the same fault: an oversized body is the origin's (`502`,
/// `ResponseBodyTooLarge`), while an exhausted retention budget is transient
/// gateway capacity (`503`, the health-neutral `GatewayBufferCapacity`).
async fn collect_reqwest_response_body_with_limit(
    mut response: reqwest::Response,
    max_response_body_size_bytes: usize,
    read_timeout_ms: u64,
) -> Result<bytes::Bytes, (u16, Vec<u8>, Option<ErrorClass>)> {
    use crate::proxy::response_buffer_budget;

    let max_response_body_size_bytes =
        response_buffer_budget::buffered_response_body_ceiling(max_response_body_size_bytes);
    let mut body = response_buffer_budget::ChargedBodyCollector::new(
        response_buffer_budget::BudgetRef::global(),
        max_response_body_size_bytes,
    );
    loop {
        let chunk = if read_timeout_ms == 0 {
            response.chunk().await
        } else {
            match tokio::time::timeout(Duration::from_millis(read_timeout_ms), response.chunk())
                .await
            {
                Ok(chunk) => chunk,
                Err(_) => {
                    let (status, body) = crate::proxy::http_backend_failure_status_and_body(
                        ErrorClass::ReadWriteTimeout,
                    );
                    return Err((
                        status,
                        body.as_bytes().to_vec(),
                        Some(ErrorClass::ReadWriteTimeout),
                    ));
                }
            }
        };
        match chunk {
            Ok(Some(chunk)) => {
                // The collector owns the ceiling check and the aggregate charge,
                // and charges the growth target BEFORE allocating it, so a
                // reallocation cannot leave capacity resident outside the budget
                // (GHSA-pwcm-6rh8-f2gh).
                if let Err(rejection) = body.append(&chunk) {
                    return Err(cross_protocol_retain_rejection(rejection));
                }
            }
            Ok(None) => {
                // Hand the charge to the retained allocation so it outlives this
                // collector, gated on the charge covering its real capacity.
                return match body.into_charged_bytes() {
                    Some(charged) => Ok(charged),
                    None => Err(cross_protocol_retain_rejection(
                        response_buffer_budget::RetainRejection::BudgetExhausted,
                    )),
                };
            }
            Err(error) => {
                warn!("cross-protocol H3→HTTP: failed to read buffered response body: {error}");
                let (status, class) = crate::proxy::eager_buffer_body_read_status_and_class(
                    crate::retry::classify_reqwest_error(&error),
                );
                return Err((
                    status,
                    crate::proxy::eager_buffer_body_read_error_body(status),
                    Some(class),
                ));
            }
        }
    }
}

/// Collect a buffered plain response under the matched route rule's body
/// deadline (#5646): the earlier of its total deadline and the committed
/// attempt's budget. The body is part of the attempt, as in proxy core, so an
/// expiry is the collector's own `504` failure shape, charged to the backend
/// that held the attempt: proxy core's route timeout body (phase `dispatch`)
/// for the total deadline, the ordinary backend-timeout body for the attempt
/// budget. No timer exists without a deadline.
async fn collect_under_route_deadline<F>(
    ctx: &mut RequestContext,
    route: crate::http3::route_deadline::H3RouteDeadlines,
    deadline: Option<tokio::time::Instant>,
    collect: F,
) -> PlainCollectedBody
where
    F: std::future::Future<Output = PlainCollectedBody>,
{
    collect_before_route_deadline(route, deadline, collect)
        .await
        .unwrap_or_else(|expiry| Err(route_collect_expiry_failure(ctx, expiry)))
}

/// Collect a buffered plain response before the matched route rule's body
/// deadline (#5646), returning how that deadline ended the collection when it
/// fired first: the total deadline when it has elapsed (it wins a tie), the
/// committed attempt's budget otherwise.
async fn collect_before_route_deadline<F>(
    route: crate::http3::route_deadline::H3RouteDeadlines,
    deadline: Option<tokio::time::Instant>,
    collect: F,
) -> Result<PlainCollectedBody, crate::proxy::RouteDeadlineExpiry>
where
    F: std::future::Future<Output = PlainCollectedBody>,
{
    crate::plugins::await_deadline_first(deadline, collect)
        .await
        .map_err(|()| route.body_expiry())
}

/// The collector's `504` failure for a route deadline that ended a buffered
/// collection, with a total-deadline expiry's phase recorded.
fn route_collect_expiry_failure(
    ctx: &mut RequestContext,
    expiry: crate::proxy::RouteDeadlineExpiry,
) -> (u16, Vec<u8>, Option<ErrorClass>) {
    crate::http3::route_deadline::mark_expiry_phase(ctx, expiry);
    let (status, body) = crate::http3::route_deadline::expiry_status_body(expiry);
    (
        status,
        body.as_bytes().to_vec(),
        Some(ErrorClass::ReadWriteTimeout),
    )
}

/// Whether the plain bridge buffers a response with this head: the pre-header
/// decision (`buffer_before_head`) refined by the response's status and
/// content type, exactly as the H1/H2 dispatch refines it. Retry-enabled
/// requests use the same marked decision context as H1/H2, allowing
/// inherently streaming responses such as MCP SSE to opt out conservatively
/// after headers arrive. Shared by the retry loop's in-attempt collection
/// (#5738) and the post-loop pipeline, so the two cannot disagree.
#[allow(clippy::too_many_arguments)]
fn plain_bridge_buffers_response(
    proxy: &Proxy,
    plugins: &[Arc<dyn Plugin>],
    ctx: &RequestContext,
    method: &str,
    route_retry_ceiling: u32,
    current_target: Option<&UpstreamTarget>,
    buffer_before_head: bool,
    status: u16,
    response_headers: &HashMap<String, String>,
) -> bool {
    let has_retry = crate::retry::has_effective_http_retries(proxy.retry.as_ref(), method)
        && crate::proxy::current_retry_attempt_allowed(
            route_retry_ceiling,
            proxy,
            current_target,
            0,
        );
    let retry_ctx = has_retry.then(|| crate::proxy::retry_response_decision_context(ctx));
    let response_decision_ctx = retry_ctx.as_ref().unwrap_or(ctx);
    !crate::proxy::refine_stream_response_for_content_type(
        !buffer_before_head,
        proxy,
        plugins,
        Some(response_decision_ctx),
        status,
        response_headers,
    )
}

/// The retry policy's view of an attempt that answered with this response
/// head.
fn plain_attempt_head_result(status: u16) -> crate::retry::BackendResponse {
    crate::retry::BackendResponse {
        status_code: status,
        body: crate::retry::ResponseBody::buffered(Vec::new()),
        headers: HashMap::new(),
        connection_error: false,
        backend_resolved_ip: None,
        error_class: None,
        request_on_wire: true,
        buffered_trailers: None,
    }
}

/// Whether the retry policy would retry a failure while collecting the
/// buffered body of this attempt, whose response head (`status`) it does not
/// retry: a route attempt budget or operator read timeout expiry (`504`), or a
/// backend reset (`502`), each as HTTP/1.1 and HTTP/2 classify a buffered read
/// failure. A head the policy retries never has its body read.
///
/// Only a prediction: whether the next attempt can actually be dispatched
/// (its target, that target's `maxRetries`) is decided by the retry loop
/// itself, which falls back to serving the collected failure.
///
/// When it would, returns [`PlainAttemptFailure::AttemptBudget`]'s attempt
/// result, which the caller reuses for an expiry during the collection instead
/// of computing it a second time.
fn plain_collection_failure_retry_result(
    state: &ProxyState,
    retry_config: &crate::config::types::RetryConfig,
    method: &str,
    status: u16,
    attempt: u32,
) -> Option<crate::retry::BackendResponse> {
    let head_result = plain_attempt_head_result(status);
    if crate::retry::should_retry(retry_config, method, &head_result, attempt) {
        return None;
    }
    let timeout_result = PlainAttemptFailure::AttemptBudget.attempt_result(state);
    let (reset_status, reset_class) =
        crate::proxy::eager_buffer_body_read_status_and_class(ErrorClass::ConnectionReset);
    let reset_result = crate::retry::BackendResponse {
        error_class: Some(reset_class),
        ..plain_attempt_head_result(reset_status)
    };
    let would_retry = crate::retry::should_retry(retry_config, method, &timeout_result, attempt)
        || crate::retry::should_retry(retry_config, method, &reset_result, attempt);
    would_retry.then_some(timeout_result)
}

/// Collect a prebuffered plain-bridge attempt's buffered response body inside
/// that attempt when a failure during collection could be retried (#5738), as
/// HTTP/1.1, HTTP/2 and the native HTTP/3 pool collect a buffered body inside
/// the attempt.
///
/// The response stays [`PlainAttemptResponse::Live`], for the post-loop
/// pipeline to collect exactly as before, unless all of these hold: the
/// matched rule started an attempt budget (`route_attempt_deadline`), the
/// head itself is not retried, the rule's retry policy would retry a
/// collection failure at this attempt, the declared length is within the
/// limit, and the response is buffered rather than streamed. Then the body is
/// collected under the attempt's body deadline (the earlier of the total
/// deadline and the attempt's budget, which keeps running from the handoff)
/// and returned as [`PlainAttemptResponse::Collected`], carrying how the retry
/// policy sees the attempt:
///
/// * An attempt budget expiry is the same retryable backend timeout as an
///   expiry before the head, and an operator read timeout or backend reset is
///   the backend failure HTTP/1.1 and HTTP/2 report for a buffered read.
/// * A body collected in full, or a total-deadline expiry (its phase
///   recorded), is seen as its response head, which is not retried.
///
/// When the retry loop retries, the discarded response is dropped there,
/// releasing its retained-body reservation and backend connection, and no
/// response hook has seen it. Otherwise the pipeline serves the collected body
/// or its failure exactly as it serves a body collected after the loop, and
/// runs `after_proxy` and every later phase once, for this committed response,
/// after the body has been read instead of before.
#[allow(clippy::too_many_arguments)]
async fn collect_plain_response_within_attempt(
    state: &ProxyState,
    proxy: &Proxy,
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    method: &str,
    retry_config: Option<&crate::config::types::RetryConfig>,
    route_retry_ceiling: u32,
    current_target: Option<&UpstreamTarget>,
    attempt: u32,
    route: crate::http3::route_deadline::H3RouteDeadlines,
    route_attempt_deadline: Option<tokio::time::Instant>,
    buffer_before_head: bool,
    max_response_body_size_bytes: usize,
    response: reqwest::Response,
) -> PlainAttemptResponse {
    let (Some(retry_config), Some(_)) = (retry_config, route_attempt_deadline) else {
        return PlainAttemptResponse::Live(response);
    };
    let status = response.status().as_u16();
    let retry_allowed = crate::proxy::current_retry_attempt_allowed(
        route_retry_ceiling,
        proxy,
        current_target,
        attempt,
    );
    if !retry_allowed {
        return PlainAttemptResponse::Live(response);
    }
    let Some(timeout_result) =
        plain_collection_failure_retry_result(state, retry_config, method, status, attempt)
    else {
        return PlainAttemptResponse::Live(response);
    };
    let headers = collect_reqwest_response_headers(&response);
    let declared_over_limit = crate::proxy::declared_response_length_exceeds_limit(
        method,
        status,
        &headers,
        max_response_body_size_bytes,
    )
    .is_some();
    if declared_over_limit
        || !plain_bridge_buffers_response(
            proxy,
            plugins,
            ctx,
            method,
            route_retry_ceiling,
            current_target,
            buffer_before_head,
            status,
            &headers,
        )
    {
        // The pipeline collects these headers and refines the decision again.
        // Only an oversized or streamed response under a retryable attempt
        // budget pays that twice, so the live head is not re-plumbed for it.
        return PlainAttemptResponse::Live(response);
    }
    let version = response.version();
    // Boxed so the collector occupies the heap only for the requests that
    // reach it, not a slot in every `dispatch_plain` coroutine.
    let collected_body = collect_before_route_deadline(
        route,
        route.body_deadline(route_attempt_deadline),
        Box::pin(collect_reqwest_response_body_with_limit(
            response,
            max_response_body_size_bytes,
            proxy.backend_read_timeout_ms,
        )),
    )
    .await;
    let (body, retry_status, retry_error_class) = match collected_body {
        Ok(Ok(body)) => (Ok(body), status, None),
        Ok(Err(failure)) => {
            let (failure_status, class) = (failure.0, failure.2);
            (Err(failure), failure_status, class)
        }
        Err(expiry @ crate::proxy::RouteDeadlineExpiry::AttemptBudget) => {
            let failure = route_collect_expiry_failure(ctx, expiry);
            (
                Err(failure),
                timeout_result.status_code,
                timeout_result.error_class,
            )
        }
        // A spent total deadline is never retried.
        Err(expiry) => {
            let failure = route_collect_expiry_failure(ctx, expiry);
            (Err(failure), status, None)
        }
    };
    PlainAttemptResponse::Collected(PlainBridgeCollectedResponse {
        status,
        headers,
        version,
        body,
        retry_status,
        retry_error_class,
    })
}

/// Headers for a buffered-collection failure. Every such refusal is a
/// post-wire 5xx, tokened as proxy core tokens the same collector failure: a
/// read or route timeout `504` is `backend_timeout`; an oversized body, a
/// body read error (`502`), and an exhausted retention budget (`503`) are
/// `backend_error`.
fn plain_collect_failure_headers(ctx: &RequestContext, status: u16) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    if status >= 500 {
        crate::proxy::apply_authoritative_gateway_error_header_for_response(
            &mut headers,
            ctx,
            false,
            status,
        );
    }
    headers
}

/// Headers for the `502` a plain-bridge attempt answers when its reqwest
/// client could not be built. The client never existed, so the attempt is a
/// pre-wire connection failure: the token is the `connection_failure` proxy
/// core's builder writes for the same shared pool-failure response
/// ([`crate::proxy::connection_pool_client_error_response`]).
///
/// [`get_cross_protocol_client`] writes this token through
/// [`write_plain_gateway_error_terminal`], after the `after_proxy` hooks, from
/// the same `connection_error` signal and status.
pub(crate) fn plain_pool_client_failure_headers(ctx: &RequestContext) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    crate::proxy::apply_authoritative_gateway_error_header_for_response(
        &mut headers,
        ctx,
        true,
        StatusCode::BAD_GATEWAY.as_u16(),
    );
    headers
}

/// Acquire the shared reqwest client for one H3→HTTP plain-bridge attempt,
/// resolved from this attempt's effective (per-port) proxy. On pool failure it
/// records the 502 backend outcome and writes the Bad-Gateway response, then
/// hands the caller the outcome to return (mirrors the original single-shot
/// client fetch, now invoked per attempt so a retry that rotated to a different
/// port gets that port's TLS/ALPN/idle client). Returns `Ok(Ok(client))` on
/// success, `Ok(Err(outcome))` when the caller should return the written
/// error, or `Err(_)` only on a stream-write failure.
///
/// The `502` is a gateway error terminal: a gRPC-Web client's is decorated by
/// the `after_proxy` hooks, and `X-Gateway-Error` is written after them, as on
/// every other gateway error terminal of this bridge (#5747, #5824).
///
/// Both callers run backend admission AND
/// `record_cross_protocol_connection_start` for the selected target BEFORE this
/// helper, so a client-build/pool failure here must take the FULL normal outcome
/// path, exactly like the `http1MaxPendingRequests` overflow shed below: record
/// the backend-admission outcome (so the 502 connection failure feeds adaptive
/// concurrency and the permits are released) and the backend outcome. The
/// least-connections count is released by the caller's connection guard.
#[allow(clippy::too_many_arguments)]
async fn get_cross_protocol_client<S>(
    state: &ProxyState,
    dispatch_proxy: &Proxy,
    epoch: &RequestEpoch,
    upstream_balancer: Option<&Arc<LoadBalancer>>,
    current_target: Option<&UpstreamTarget>,
    current_cb_target_key: Option<&str>,
    cb_probe: &crate::proxy::HalfOpenProbeGuard,
    backend_start: Instant,
    backend_admission_permits: &mut Option<BackendAdmissionPermitSet>,
    backend_admission_elapsed: Duration,
    stream: &mut RequestStream<S, Bytes>,
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    pending_slot_to_release_before_error: Option<
        &mut Option<crate::backend_pending_limit::BackendPendingGuard>,
    >,
) -> Result<Result<reqwest::Client, CrossProtocolOutcome>, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    match acquire_cross_protocol_pool_client(state, dispatch_proxy).await {
        Ok(c) => Ok(Ok(c)),
        Err(e) => {
            error!(
                proxy_id = %dispatch_proxy.id,
                "cross-protocol H3→HTTP: failed to get client from pool: {}", e
            );
            record_cross_protocol_client_acquire_failure(
                state,
                dispatch_proxy,
                epoch,
                upstream_balancer,
                current_target,
                current_cb_target_key,
                cb_probe,
                backend_start,
                backend_admission_permits,
                backend_admission_elapsed,
            );
            if let Some(slot) = pending_slot_to_release_before_error {
                drop(slot.take());
            }
            // The client never existed: a pre-wire connection failure, tokened
            // `connection_failure` after the hooks (see
            // `plain_pool_client_failure_headers`).
            // Written inside the caller's `plain_local_bound` race, so the
            // committed observers do not run here: a race firing mid-observer
            // would drop it and write a second terminal. This attempt never
            // existed and records no provenance, so `request_deduplication`
            // keeps its lease (fail-closed), even when every earlier retry
            // attempt was refused pre-wire.
            let mut outcome = write_plain_gateway_error_terminal(
                stream,
                plugins,
                ctx,
                StatusCode::BAD_GATEWAY,
                Bytes::from_static(crate::proxy::CONNECTION_POOL_CLIENT_ERROR_BODY.as_bytes()),
                true,
                false,
                backend_start,
                0,
            )
            .await?;
            outcome.connection_error = true;
            Ok(Err(outcome))
        }
    }
}

/// The plain bridge's pooled-client acquire. The crate's own test build swaps
/// in a variant that honors `pool_client_fault` (defined with the test-only
/// items below).
#[cfg(not(test))]
async fn acquire_cross_protocol_pool_client(
    state: &ProxyState,
    proxy: &Proxy,
) -> anyhow::Result<reqwest::Client> {
    state.connection_pool.get_client(proxy).await
}

/// Record the observability accounting for an H3→HTTP plain-bridge client-acquire
/// (pool/build) failure, BEFORE the Bad-Gateway response is written. Stream-free
/// so the accounting is unit-testable in isolation.
///
/// Both callers run backend admission AND
/// `record_cross_protocol_connection_start` for the selected target BEFORE the
/// client acquire, so this failure must take the FULL normal outcome path,
/// exactly like the `http1MaxPendingRequests` overflow shed: record the
/// backend-admission outcome (so the 502 connection failure feeds adaptive
/// concurrency and the permits are released) and the backend outcome. The
/// least-connections count is released by the caller's connection guard.
#[allow(clippy::too_many_arguments)]
fn record_cross_protocol_client_acquire_failure(
    state: &ProxyState,
    dispatch_proxy: &Proxy,
    epoch: &RequestEpoch,
    upstream_balancer: Option<&Arc<LoadBalancer>>,
    current_target: Option<&UpstreamTarget>,
    current_cb_target_key: Option<&str>,
    cb_probe: &crate::proxy::HalfOpenProbeGuard,
    backend_start: Instant,
    backend_admission_permits: &mut Option<BackendAdmissionPermitSet>,
    backend_admission_elapsed: Duration,
) {
    // Feed the 502 connection failure to adaptive concurrency and release the
    // admission permits acquired by the caller for this attempt.
    record_cross_protocol_backend_admission_outcome(
        backend_admission_permits,
        502,
        true,
        None,
        backend_admission_elapsed,
    );
    // Feed the 502 connection failure to the backend circuit breaker / passive
    // health / least-latency — mirroring the H1/H2 reqwest path and the
    // pending-overflow shed.
    record_backend_outcome_no_conn_end(
        state,
        dispatch_proxy,
        &epoch.load_balancer,
        upstream_balancer,
        current_target,
        current_cb_target_key,
        502,
        true,
        None,
        cb_probe.settle(),
        false,
        backend_start.elapsed(),
    );
}

/// Run gateway-local dispatch-policy checks that must happen before backend
/// admission for one H3→HTTP plain-bridge attempt.
///
/// On success it also carries the resolved backend-TLS-SNI dial for this
/// attempt (`None` for the ordinary non-SNI route), because deciding it here is
/// what makes a *failed* resolution fail closed at the same point as every other
/// local dispatch-policy rejection: before backend admission, before
/// `record_cross_protocol_connection_start`, and before any client is fetched
/// or body relayed.
struct PlainAttemptDispatch<'a> {
    pending_slot: Option<crate::backend_pending_limit::BackendPendingGuard>,
    /// Target-pinned, ALPN-restricted dial proxy plus the backend URL whose
    /// authority is the overridden TLS server name.
    sni_dial: Option<(std::borrow::Cow<'a, Proxy>, String)>,
}

/// Terminal backend response of the H3→HTTP plain bridge, before the shared
/// client-facing response pipeline runs.
///
/// Mesh-tagged targets are dispatched through the shared HBONE / Sidecar
/// mesh-mTLS pools, which return an already-buffered response instead of a
/// live `reqwest::Response` (issue #3620). Both arms converge here so response
/// inspection, body transforms, final client-visible validators,
/// `response_committed` hooks, and client framing cannot depend on whether the
/// selected target happened to be mesh-tagged.
enum PlainBridgeResponse {
    /// Live response from the shared reqwest client; its body is still on the
    /// wire and may be buffered or streamed.
    Reqwest(reqwest::Response),
    /// Fully buffered response from a mesh-egress dispatch.
    MeshBuffered(PlainBridgeMeshResponse),
    /// Reqwest response whose buffered body was collected inside its attempt
    /// (#5738); see [`collect_plain_response_within_attempt`].
    Collected(PlainBridgeCollectedResponse),
}

/// A reqwest response whose body the prebuffered retry loop collected inside
/// its attempt, so a failure during collection reached the retry policy
/// (#5738). `body` is the collector's result: a failure the loop does not
/// retry is carried to the shared pipeline, which answers it exactly as it
/// answers a body collected after the loop.
struct PlainBridgeCollectedResponse {
    status: u16,
    headers: HashMap<String, String>,
    version: http::Version,
    body: PlainCollectedBody,
    /// The status and class the retry policy sees for this attempt: the
    /// response head's, or those of the collection failure that ended it.
    retry_status: u16,
    retry_error_class: Option<ErrorClass>,
}

/// A buffered plain response body, or the collector's `(status, body, class)`
/// failure.
type PlainCollectedBody = Result<Bytes, (u16, Vec<u8>, Option<ErrorClass>)>;

/// The accepted response head of one prebuffered plain-bridge attempt: still
/// live, or with its body already collected inside the attempt (#5738).
enum PlainAttemptResponse {
    Live(reqwest::Response),
    Collected(PlainBridgeCollectedResponse),
}

impl PlainAttemptResponse {
    /// The attempt's result as the retry policy sees it: its response head,
    /// or the failure that ended a body collected inside the attempt.
    fn attempt_result(&self) -> crate::retry::BackendResponse {
        match self {
            Self::Live(response) => plain_attempt_head_result(response.status().as_u16()),
            Self::Collected(collected) => crate::retry::BackendResponse {
                error_class: collected.retry_error_class,
                ..plain_attempt_head_result(collected.retry_status)
            },
        }
    }

    fn into_bridge_response(self) -> PlainBridgeResponse {
        match self {
            Self::Live(response) => PlainBridgeResponse::Reqwest(response),
            Self::Collected(collected) => PlainBridgeResponse::Collected(collected),
        }
    }
}

/// Buffered mesh-egress response plus the backend metadata the shared pipeline
/// needs for outcome recording (passive health, admission classification, and
/// the transaction record).
struct PlainBridgeMeshResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Bytes,
    connection_error: bool,
    error_class: Option<ErrorClass>,
    backend_resolved_ip: Option<String>,
}

/// Source of the client-visible response body once status/headers have been
/// extracted. Mesh responses are already buffered; reqwest responses still own
/// their body.
enum PlainBridgeBodySource {
    Reqwest(reqwest::Response),
    MeshBuffered(Bytes),
    /// Collected inside its attempt (#5738), or the collector's failure.
    Collected(PlainCollectedBody),
}

#[allow(clippy::too_many_arguments)]
async fn run_plain_attempt_local_policy_or_reject<'a, S>(
    state: &ProxyState,
    epoch: &RequestEpoch,
    dispatch_proxy: &'a Proxy,
    stream: &mut RequestStream<S, Bytes>,
    upstream_balancer: Option<&Arc<LoadBalancer>>,
    current_target: Option<&UpstreamTarget>,
    current_cb_target_key: Option<&str>,
    cb_probe: &crate::proxy::HalfOpenProbeGuard,
    backend_start: Instant,
    current_url: &str,
    effective_host: &str,
    dispatch_dial_port: u16,
    dispatch_policy_port: u16,
    bytes_sent: u64,
    halt_request_body_before_reject: bool,
    ctx: &mut RequestContext,
) -> Result<Result<PlainAttemptDispatch<'a>, CrossProtocolOutcome>, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    // The H3 plain bridge shares HBONE / Sidecar mesh-mTLS egress with H1/H2
    // (issue #3620). A Unix-socket target still has no dialer here — its
    // host/port is a schema-only loopback placeholder — so fail closed before
    // backend admission or body relay rather than dialing the placeholder.
    if let Some(reason) =
        crate::proxy::backend_dispatch::h3_bridge_transport_refusal(current_target)
    {
        warn!(
            proxy_id = %dispatch_proxy.id,
            target_host = current_target.map(|target| target.host.as_str()).unwrap_or(""),
            target_port = current_target.map(|target| target.port).unwrap_or(0),
            reason,
            "cross-protocol H3→HTTP: refusing direct dial to a target requiring another transport"
        );
        record_backend_outcome_no_conn_end(
            state,
            dispatch_proxy,
            &epoch.load_balancer,
            upstream_balancer,
            current_target,
            current_cb_target_key,
            502,
            false,
            Some(ErrorClass::DispatchPolicyRejected),
            cb_probe.settle(),
            false,
            backend_start.elapsed(),
        );
        if halt_request_body_before_reject {
            crate::http3::stream_util::halt_request_body(stream);
        }
        ctx.record_backend_dispatch_outcome(Some(ErrorClass::DispatchPolicyRejected), false);
        let mut outcome = write_plain_gateway_error(
            stream,
            ctx,
            StatusCode::BAD_GATEWAY,
            r#"{"error":"Bad Gateway","message":"Mesh transport dispatch required for this backend target"}"#,
            Some(("gateway-error-reason", reason)),
            backend_start,
            bytes_sent,
        )
        .await?;
        outcome.backend_target = Some(strip_query_from_backend_url(current_url));
        outcome.error_class = Some(ErrorClass::DispatchPolicyRejected);
        return Ok(Err(outcome));
    }

    // Enforce the backend egress policy for a literal-IP backend on this
    // (possibly LB-rotated) cross-protocol attempt before dialing — reqwest and
    // the H2 pool skip the DnsCacheResolver for IP literals. The handler screens
    // the first target before entering the bridge, but a retry rotation lands
    // here with a fresh `effective_host`. Fail-closed, non-retryable, neutral to
    // backend health (no backend was dialed).
    if let Some(reason) =
        crate::proxy::denied_literal_backend_ip(effective_host, &state.env_config.backend_allow_ips)
    {
        warn!(
            proxy_id = %dispatch_proxy.id,
            backend = %effective_host,
            reason,
            "Backend egress policy denied literal-IP H3 cross-protocol backend; not dialing"
        );
        record_backend_outcome_no_conn_end(
            state,
            dispatch_proxy,
            &epoch.load_balancer,
            upstream_balancer,
            current_target,
            current_cb_target_key,
            502,
            false,
            Some(ErrorClass::DispatchPolicyRejected),
            cb_probe.settle(),
            false,
            backend_start.elapsed(),
        );
        if halt_request_body_before_reject {
            crate::http3::stream_util::halt_request_body(stream);
        }
        ctx.record_backend_dispatch_outcome(Some(ErrorClass::DispatchPolicyRejected), false);
        let mut outcome = write_plain_gateway_error(
            stream,
            ctx,
            StatusCode::BAD_GATEWAY,
            r#"{"error":"backend address blocked by egress policy"}"#,
            Some(("gateway-error-reason", "backend-egress-policy-denied")),
            backend_start,
            bytes_sent,
        )
        .await?;
        outcome.backend_target = Some(strip_query_from_backend_url(current_url));
        outcome.error_class = Some(ErrorClass::DispatchPolicyRejected);
        return Ok(Err(outcome));
    }

    // A backend TLS SNI override is no longer rejected outright: the H3→HTTP
    // plain bridge dispatches through the same reqwest pool as the H1/H2 path,
    // so it honors an overridden TLS server name the same way — the override
    // goes in the dial URL's authority and the pooled client's resolver is
    // pinned to THIS attempt's resolved target address
    // (`crate::proxy::backend_tls_sni_reqwest_dial`). Rejecting unconditionally
    // would make every BackendTLSPolicy-covered backend a guaranteed 502 for
    // HTTP/3 clients while the identical route worked over HTTP/1.1 and HTTP/2.
    //
    // But an override that CANNOT be expressed here (DNS resolution failed, the
    // resolved address is absent/non-IP, or the backend URL's authority is not
    // this attempt's target) must still fail closed: dialing `current_url` with
    // the target-derived server name would silently ignore a mandatory TLS
    // identity. That decision belongs at this point — a local dispatch-policy
    // rejection, evaluated before backend admission, before the least-connections
    // connection-start record, and before any client fetch or body relay — so it
    // gets exactly the accounting every other rejection in this function gets.
    //
    // Scoped to a TLS backend, matching the H1/H2 fork (`proxy_to_backend`
    // consults the override only under `DispatchKind::HttpsPool`). A stray SNI
    // on a plaintext backend has no server name to override on ANY frontend, so
    // failing H3 closed there would make a config that serves fine over
    // HTTP/1.1 and HTTP/2 a total outage for HTTP/3 — the exact asymmetry this
    // whole path exists to remove.
    let requires_sni_dial = dispatch_proxy.resolved_tls.sni.is_some()
        && dispatch_proxy
            .backend_scheme
            .is_some_and(|scheme| scheme.is_tls_backend());
    let sni_dial = if requires_sni_dial {
        // Resolution runs only for an SNI route. The answer is the shared DNS
        // cache's, which applies the backend egress policy, so the pin is an
        // already-screened address for the selected target.
        let resolved =
            resolve_cross_protocol_backend_ip(state, dispatch_proxy, current_target).await;
        match crate::proxy::backend_tls_sni_reqwest_dial(
            std::borrow::Cow::Borrowed(dispatch_proxy),
            current_url,
            effective_host,
            resolved.as_deref(),
        ) {
            Some(dial) => Some(dial),
            None => {
                warn!(
                    proxy_id = %dispatch_proxy.id,
                    backend_tls_sni = ?dispatch_proxy.resolved_tls.sni,
                    reason = crate::proxy::BACKEND_TLS_SNI_REQUIRES_DIRECT_H2_REASON,
                    "cross-protocol H3→HTTP bridge cannot express the backend TLS SNI override on this attempt; returning 502 without dialing"
                );
                record_backend_outcome_no_conn_end(
                    state,
                    dispatch_proxy,
                    &epoch.load_balancer,
                    upstream_balancer,
                    current_target,
                    current_cb_target_key,
                    502,
                    false,
                    Some(ErrorClass::DispatchPolicyRejected),
                    cb_probe.settle(),
                    false,
                    backend_start.elapsed(),
                );
                if halt_request_body_before_reject {
                    crate::http3::stream_util::halt_request_body(stream);
                }
                ctx.record_backend_dispatch_outcome(
                    Some(ErrorClass::DispatchPolicyRejected),
                    false,
                );
                let mut outcome = write_plain_gateway_error(
                    stream,
                    ctx,
                    StatusCode::BAD_GATEWAY,
                    r#"{"error":"Bad Gateway"}"#,
                    Some((
                        "gateway-error-reason",
                        crate::proxy::BACKEND_TLS_SNI_REQUIRES_DIRECT_H2_REASON,
                    )),
                    backend_start,
                    bytes_sent,
                )
                .await?;
                outcome.backend_target = Some(strip_query_from_backend_url(current_url));
                outcome.error_class = Some(ErrorClass::DispatchPolicyRejected);
                return Ok(Err(outcome));
            }
        }
    } else {
        None
    };

    // Cap lookup AND lane key use the DR policy port (`dispatch_policy_port`),
    // never the dial port — same identity `proxy_to_backend` /
    // `proxy_to_backend_retry` derive via `dispatch_policy_port_for_target`. A
    // `targetPort`-remapped Service (80 → 8080) otherwise gives the H3→plain
    // bridge its own dial-port-keyed lane while the H1/reqwest path counts on
    // the policy port, so a cap of N admits 2N combined, and an explicit
    // `portLevelSettings[{port: 80}]` cap would be invisible here.
    //
    // The lane itself is the precomputed logical destination scope (issue
    // #3778), not the selected endpoint host — matching the H1/reqwest
    // `http1MaxPendingRequests` gate. Direct H2 does not consume this gate.
    //
    // Mesh HBONE / Sidecar mesh-mTLS bypass reqwest
    // (`proxy_h3_plain_http_mesh_buffered`) and later drop any acquired
    // `pending_slot`. They must never acquire or be shed by this
    // reqwest-only lane: a typical plaintext mesh app target still
    // satisfies `reqwest_dispatch_is_http1_only` because that classifier
    // looks at scheme/ALPN, not transport (issue #3620). Skip the
    // classifier entirely for those targets so the hot path stays
    // allocation-free.
    let mesh_egress_required =
        current_target.is_some_and(crate::proxy::target_requires_http_mesh_egress);
    let pending_cap = crate::proxy::resolve_backend_http1_max_pending_requests(
        dispatch_proxy,
        dispatch_policy_port,
    )
    .filter(|_| {
        let reqwest_http1_only = if mesh_egress_required {
            false
        } else {
            crate::proxy::reqwest_dispatch_is_http1_only(state, dispatch_proxy, current_target)
        };
        crate::proxy::h3_plain_http1_pending_gate_applies(mesh_egress_required, reqwest_http1_only)
    });
    let pending_slot = if let Some(cap) = pending_cap {
        // Direct-backend route overrides clear both their inherited cap and
        // scope. Do not rebuild a fallback scope on that uncapped hot path.
        let pending_scope = crate::proxy::pending_limit_scope_for_proxy(dispatch_proxy);
        match state.backend_pending_limit.try_acquire(
            pending_scope.as_ref(),
            dispatch_policy_port,
            Some(cap),
        ) {
            Ok(pending_slot) => pending_slot,
            Err(limit) => {
                warn!(
                    proxy_id = %dispatch_proxy.id,
                    backend_host = %effective_host,
                    backend_port = dispatch_dial_port,
                    pending_policy_port = dispatch_policy_port,
                    pending_scope_digest = pending_scope.digest(),
                    in_flight_requests = limit.current,
                    max_in_flight_requests = limit.cap,
                    "Shedding cross-protocol H3→HTTP request: DestinationRule http1MaxPendingRequests reached for backend (upstream overflow)"
                );
                record_backend_outcome_no_conn_end(
                    state,
                    dispatch_proxy,
                    &epoch.load_balancer,
                    upstream_balancer,
                    current_target,
                    current_cb_target_key,
                    503,
                    false,
                    Some(ErrorClass::DispatchPolicyRejected),
                    cb_probe.settle(),
                    false,
                    backend_start.elapsed(),
                );
                if halt_request_body_before_reject {
                    crate::http3::stream_util::halt_request_body(stream);
                }
                ctx.record_backend_dispatch_outcome(
                    Some(ErrorClass::DispatchPolicyRejected),
                    false,
                );
                let mut outcome = write_plain_gateway_error(
                    stream,
                    ctx,
                    StatusCode::SERVICE_UNAVAILABLE,
                    r#"{"error":"HTTP/1.1 in-flight request limit reached"}"#,
                    None,
                    backend_start,
                    bytes_sent,
                )
                .await?;
                outcome.backend_target = Some(strip_query_from_backend_url(current_url));
                outcome.error_class = Some(ErrorClass::DispatchPolicyRejected);
                return Ok(Err(outcome));
            }
        }
    } else {
        None
    };
    Ok(Ok(PlainAttemptDispatch {
        pending_slot,
        sni_dial,
    }))
}

#[allow(clippy::too_many_arguments)]
fn record_plain_grpc_web_client_deadline(
    state: &ProxyState,
    epoch: &RequestEpoch,
    proxy: &Proxy,
    upstream_balancer: Option<&Arc<LoadBalancer>>,
    current_target: Option<&UpstreamTarget>,
    current_cb_target_key: Option<&str>,
    cb_probe: &crate::proxy::HalfOpenProbeGuard,
    backend_start: Instant,
    backend_admission_permits: &mut Option<BackendAdmissionPermitSet>,
    backend_admission_elapsed: Duration,
) {
    record_backend_outcome_no_conn_end(
        state,
        proxy,
        &epoch.load_balancer,
        upstream_balancer,
        current_target,
        current_cb_target_key,
        StatusCode::OK.as_u16(),
        false,
        Some(ErrorClass::ClientDisconnect),
        cb_probe.settle(),
        false,
        backend_start.elapsed(),
    );
    record_cross_protocol_backend_admission_outcome(
        backend_admission_permits,
        StatusCode::OK.as_u16(),
        false,
        Some(ErrorClass::ClientDisconnect),
        backend_admission_elapsed,
    );
}

/// Whether a gRPC-Web pass-through RPC deadline that fired after the attempt
/// was handed to the backend was the matched route rule's per-attempt budget
/// (#5646, `attempt_timeout_ms` / Gateway API `timeouts.backendRequest`):
/// the backend held the attempt past its bound, so the expiry is charged to
/// it. Any other deadline is the client's.
fn plain_grpc_web_deadline_charges_backend(ctx: &RequestContext) -> bool {
    ctx.grpc_deadline_is_route_attempt_budget()
        && ctx
            .grpc_deadline_at()
            .is_some_and(|deadline| deadline <= tokio::time::Instant::now())
}

/// Record a gRPC-Web pass-through RPC deadline that fired after the attempt
/// was handed to the backend, before its response was complete.
///
/// When the deadline in force was the matched route rule's per-attempt budget
/// (#5646, `attempt_timeout_ms` / Gateway API `timeouts.backendRequest`), the
/// backend held the attempt past its bound, so it is charged the backend read
/// timeout exactly as proxy core's `charge_generic_grpc_route_attempt_budget_expiry`
/// re-shapes the same expiry on HTTP/1.1 and HTTP/2. Any other deadline is the
/// client's and stays health-neutral. Returns the class the terminal is logged
/// under when the backend was charged.
#[allow(clippy::too_many_arguments)]
fn record_plain_grpc_web_deadline_after_handoff(
    ctx: &RequestContext,
    state: &ProxyState,
    epoch: &RequestEpoch,
    proxy: &Proxy,
    upstream_balancer: Option<&Arc<LoadBalancer>>,
    current_target: Option<&UpstreamTarget>,
    current_cb_target_key: Option<&str>,
    cb_probe: &crate::proxy::HalfOpenProbeGuard,
    backend_start: Instant,
    backend_admission_permits: &mut Option<BackendAdmissionPermitSet>,
    backend_admission_elapsed: Duration,
) -> Option<ErrorClass> {
    if !plain_grpc_web_deadline_charges_backend(ctx) {
        record_plain_grpc_web_client_deadline(
            state,
            epoch,
            proxy,
            upstream_balancer,
            current_target,
            current_cb_target_key,
            cb_probe,
            backend_start,
            backend_admission_permits,
            backend_admission_elapsed,
        );
        return None;
    }
    let class = Some(ErrorClass::ReadWriteTimeout);
    record_backend_outcome_no_conn_end(
        state,
        proxy,
        &epoch.load_balancer,
        upstream_balancer,
        current_target,
        current_cb_target_key,
        StatusCode::OK.as_u16(),
        false,
        class,
        cb_probe.settle(),
        false,
        backend_start.elapsed(),
    );
    record_cross_protocol_backend_admission_outcome(
        backend_admission_permits,
        StatusCode::OK.as_u16(),
        false,
        class,
        backend_admission_elapsed,
    );
    class
}

/// The plain bridge's dispatch bounds for the RPC deadline in force NOW: the
/// gRPC-Web pass-through deadline (`None` for a plain request), the write bound
/// that composes it with the authorization plan, and the gateway-local bound
/// that also folds in the route rule's total deadline.
///
/// A gRPC-Web request's RPC deadline carries the matched rule's per-attempt
/// budget (#5646), so the bridge re-derives these whenever that budget starts
/// ([`RequestContext::begin_grpc_route_attempt`]) or ends
/// ([`RequestContext::end_grpc_route_attempt`]).
#[inline(never)]
fn plain_bridge_dispatch_bounds(
    ctx: &RequestContext,
    policy_flavor: HttpFlavor,
    auth_plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    route: crate::http3::route_deadline::H3RouteDeadlines,
) -> PlainBridgeDispatchBounds {
    let grpc_web_deadline_at = if matches!(policy_flavor, HttpFlavor::Grpc) {
        ctx.grpc_deadline_at()
    } else {
        None
    };
    let write_bound =
        crate::proxy::auth_lifetime::ComposedAuthBound::compose(grpc_web_deadline_at, auth_plan);
    let local_bound = crate::proxy::auth_lifetime::ComposedAuthBound::compose(
        crate::proxy::earliest_deadline(grpc_web_deadline_at, route.total()),
        auth_plan,
    );
    (grpc_web_deadline_at, write_bound, local_bound)
}

type PlainBridgeDispatchBounds = (
    Option<tokio::time::Instant>,
    crate::proxy::auth_lifetime::ComposedAuthBound,
    crate::proxy::auth_lifetime::ComposedAuthBound,
);

/// Start a retry attempt's route budget (#5646) at its handoff to the
/// backend and return the bridge's bounds under it. A no-op on the bounds
/// unless a gRPC-Web request's matched rule carries a per-attempt budget.
#[inline(never)]
fn begin_plain_route_attempt(
    ctx: &mut RequestContext,
    policy_flavor: HttpFlavor,
    auth_plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    route: crate::http3::route_deadline::H3RouteDeadlines,
) -> PlainBridgeDispatchBounds {
    ctx.begin_grpc_route_attempt();
    plain_bridge_dispatch_bounds(ctx, policy_flavor, auth_plan, route)
}

/// End a failed attempt's route budget (#5646) before retry backoff, so the
/// backoff is bounded by the total deadline alone, and return the bridge's
/// bounds without it.
#[inline(never)]
fn end_plain_route_attempt(
    ctx: &mut RequestContext,
    policy_flavor: HttpFlavor,
    auth_plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    route: crate::http3::route_deadline::H3RouteDeadlines,
) -> PlainBridgeDispatchBounds {
    ctx.end_grpc_route_attempt();
    plain_bridge_dispatch_bounds(ctx, policy_flavor, auth_plan, route)
}

/// Record a client deadline after the backend has already produced a terminal
/// response.
///
/// The ordinary reqwest arm has no backend transport classification at this
/// point, so it keeps the existing health-neutral client-deadline accounting.
/// A mesh dispatch can instead return a buffered gateway error together with a
/// real backend transport classification. Do not let a later client deadline
/// erase that already-established backend signal.
#[allow(clippy::too_many_arguments)]
fn record_plain_grpc_web_client_deadline_after_backend_response(
    state: &ProxyState,
    epoch: &RequestEpoch,
    proxy: &Proxy,
    upstream_balancer: Option<&Arc<LoadBalancer>>,
    current_target: Option<&UpstreamTarget>,
    current_cb_target_key: Option<&str>,
    cb_probe: &crate::proxy::HalfOpenProbeGuard,
    backend_start: Instant,
    backend_admission_permits: &mut Option<BackendAdmissionPermitSet>,
    backend_admission_elapsed: Duration,
    backend_status: u16,
    backend_connection_error: bool,
    backend_error_class: Option<ErrorClass>,
) {
    if !backend_connection_error && backend_error_class.is_none() {
        record_plain_grpc_web_client_deadline(
            state,
            epoch,
            proxy,
            upstream_balancer,
            current_target,
            current_cb_target_key,
            cb_probe,
            backend_start,
            backend_admission_permits,
            backend_admission_elapsed,
        );
        return;
    }

    record_backend_outcome_no_conn_end(
        state,
        proxy,
        &epoch.load_balancer,
        upstream_balancer,
        current_target,
        current_cb_target_key,
        backend_status,
        backend_connection_error,
        backend_error_class,
        cb_probe.settle(),
        false,
        backend_start.elapsed(),
    );
    record_cross_protocol_backend_admission_outcome(
        backend_admission_permits,
        backend_status,
        backend_connection_error,
        backend_error_class,
        backend_admission_elapsed,
    );
}

/// Whether the plain bridge's non-authorization dispatch bound fired because
/// the matched route rule's total deadline (#5646) expired. A plain request
/// has no gRPC-Web RPC deadline and a gRPC-Web request no route deadline, so
/// the two owners of that bound never coexist.
fn plain_route_deadline_fired(ctx: &RequestContext) -> bool {
    let route = crate::http3::route_deadline::H3RouteDeadlines::from_ctx(ctx);
    route.total_elapsed()
}

/// Record a route total deadline that expired in retry backoff (#5646); a
/// no-op for the gRPC-Web RPC deadline that shares the backoff bound.
#[inline(never)]
fn mark_plain_route_backoff_expiry(ctx: &mut RequestContext) {
    if plain_route_deadline_fired(ctx) {
        crate::http3::route_deadline::mark_backoff_expiry(ctx);
    }
}

/// Proxy core's route timeout `504` (#5646) for a plain request whose matched
/// rule's total deadline expired while only the gateway was waiting: buffering
/// the client upload, acquiring the backend client, or in retry backoff. No
/// backend held the request, so it is health-neutral, carries the
/// `request_timeout` `X-Gateway-Error` token, and the transaction log names the
/// phase (`before_dispatch` unless backoff already recorded `retry_backoff`).
/// A gRPC-Web client's terminal is decorated through
/// [`write_plain_gateway_error_terminal`] (#5747).
#[inline(never)]
async fn write_plain_route_timeout<S>(
    stream: &mut RequestStream<S, Bytes>,
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    backend_start: Instant,
    bytes_sent: u64,
    backend_target_url: &str,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    crate::http3::route_deadline::mark_phase_once(
        ctx,
        crate::proxy::ROUTE_REQUEST_TIMEOUT_PHASE_BEFORE_DISPATCH,
    );
    let class = ErrorClass::DispatchPolicyRejected;
    let response = crate::proxy::route_request_timeout_response(None, class);
    let written = write_classified_backend_dispatch_error(
        stream,
        plugins,
        ctx,
        &response,
        backend_start,
        bytes_sent,
    );
    let mut outcome = written.await?;
    outcome.backend_target = Some(strip_query_from_backend_url(backend_target_url));
    Ok(outcome)
}

#[allow(clippy::too_many_arguments)]
async fn write_plain_grpc_web_client_deadline<S>(
    stream: &mut RequestStream<S, Bytes>,
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    response_committed_plugins: &[Arc<dyn Plugin>],
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
    backend_start: Instant,
    bytes_sent: u64,
    backend_target_url: &str,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    // The same bound carries a plain request's route total deadline (#5646).
    if plain_route_deadline_fired(ctx) {
        return write_plain_route_timeout(
            stream,
            plugins,
            ctx,
            backend_start,
            bytes_sent,
            backend_target_url,
        )
        .await;
    }
    ctx.mark_gateway_deadline_response_selected();
    let mut outcome = write_final_body_reject(
        stream,
        HttpFlavor::Grpc,
        plugins,
        ctx,
        crate::plugins::grpc_deadline_exceeded_plugin_result(),
        response_committed_plugins,
        initial_response_header_policy_plugins,
        RejectWriteAccounting {
            backend_start,
            bytes_sent,
        },
        FinalRejectHooks::Standard,
    )
    .await?;
    outcome.backend_target = Some(strip_query_from_backend_url(backend_target_url));
    outcome.body_error_class = Some(ErrorClass::ClientDisconnect);
    Ok(outcome)
}

/// Write the terminal for a gRPC-Web pass-through RPC deadline that fired
/// after the attempt was handed to the backend, as
/// [`record_plain_grpc_web_deadline_after_handoff`] recorded it.
///
/// A deadline the backend was charged for (`charged`: the matched rule's
/// per-attempt budget, #5646) is the backend read timeout, so the client gets
/// the same `DEADLINE_EXCEEDED` / `Backend deadline exceeded` terminal proxy
/// core's `charge_generic_grpc_route_attempt_budget_expiry` gives it on
/// HTTP/1.1 and HTTP/2, and the H3 gRPC bridge gives a backend timeout (#5734).
/// It is not the gateway's own deadline, so it does not select the
/// gateway-deadline response or its `Deadline exceeded at gateway` wording.
/// It is still a final reject: `after_proxy` (CORS, response headers) and the
/// response-committed observers run over it exactly as over the client
/// deadline terminal. The expired attempt budget ends first, so those hooks
/// do not read the charged expiry as the gateway's own deadline, and they are
/// bounded as over that terminal — replacers skipped, one poll for the rest,
/// pending work detached — whether or not a total deadline remains (#5744).
/// The backend's deadline has already passed, so the write gets the shared
/// post-deadline grace instead of an unbounded wait. Any other deadline is the
/// client's and keeps [`write_plain_grpc_web_client_deadline`].
///
/// `decorated_head` is the response header map `after_proxy` already
/// decorated when the expiry came after the response head (#5744). Its
/// provenance-known gateway decorations are carried into the terminal and
/// `after_proxy` does not run a second time; only the committed observers do.
#[allow(clippy::too_many_arguments)]
async fn write_plain_grpc_web_deadline_after_handoff<S>(
    stream: &mut RequestStream<S, Bytes>,
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    response_committed_plugins: &[Arc<dyn Plugin>],
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
    backend_start: Instant,
    bytes_sent: u64,
    backend_target_url: &str,
    charged: Option<ErrorClass>,
    decorated_head: Option<&HashMap<String, String>>,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    let Some(class) = charged else {
        return write_plain_grpc_web_client_deadline(
            stream,
            plugins,
            ctx,
            response_committed_plugins,
            initial_response_header_policy_plugins,
            backend_start,
            bytes_sent,
            backend_target_url,
        )
        .await;
    };
    ctx.end_grpc_route_attempt();
    let (reject, hooks) = match decorated_head {
        Some(head_headers) => (
            plain_grpc_web_backend_deadline_after_head(ctx, head_headers),
            FinalRejectHooks::ChargedAfterDecoratedHead,
        ),
        None => (
            plain_grpc_web_backend_deadline_plugin_result(HashMap::new()),
            FinalRejectHooks::ChargedBackendDeadline,
        ),
    };
    let mut outcome = write_final_body_reject(
        stream,
        HttpFlavor::Grpc,
        plugins,
        ctx,
        reject,
        response_committed_plugins,
        initial_response_header_policy_plugins,
        RejectWriteAccounting {
            backend_start,
            bytes_sent,
        },
        hooks,
    )
    .await?;
    outcome.backend_target = Some(strip_query_from_backend_url(backend_target_url));
    outcome.error_class = Some(class);
    outcome.body_error_class = None;
    Ok(outcome)
}

/// `grpc-message` of a charged gRPC-Web pass-through budget expiry: proxy
/// core's and the H3 gRPC bridge's backend read-timeout wording.
const PLAIN_GRPC_WEB_BACKEND_DEADLINE_MESSAGE: &str = "Backend deadline exceeded";

/// The charged terminal for an expiry after `after_proxy` decorated the
/// response head (#5744): the head's provenance-known gateway decorations
/// (CORS, correlation, a gateway-minted affinity cookie) are carried over, and
/// every backend field is shed, exactly as a gateway deadline rebuild of that
/// head keeps them.
pub(crate) fn plain_grpc_web_backend_deadline_after_head(
    ctx: &mut RequestContext,
    head_headers: &HashMap<String, String>,
) -> PluginResult {
    let mut decorations = head_headers.clone();
    // Keeping a gateway-minted sticky cookie is intentional: it matches the
    // gateway deadline rebuild of the same head, which keeps it too, so both
    // terminals bind the client to the backend that served the head.
    ctx.retain_deadline_response_gateway_headers(&mut decorations);
    plain_grpc_web_backend_deadline_plugin_result(decorations)
}

/// The header map of a gRPC-Web gateway error terminal selected after
/// `after_proxy` decorated the response head: a response found too large, or
/// unretainable, while its body is collected (#5747). The head's
/// provenance-known gateway decorations (CORS) are carried over without
/// running `after_proxy` a second time, every backend field is shed, and the
/// terminal's own fields win. `run_after_proxy_hooks` arms that provenance for
/// every gRPC-Web head, so this holds with no RPC deadline and no body policy.
pub(crate) fn plain_grpc_web_gateway_error_after_head_headers(
    ctx: &mut RequestContext,
    head_headers: &HashMap<String, String>,
    terminal_headers: HashMap<String, String>,
) -> HashMap<String, String> {
    let mut decorations = head_headers.clone();
    ctx.retain_deadline_response_gateway_headers(&mut decorations);
    decorations.extend(terminal_headers);
    decorations
}

/// The trailers-only rejection [`write_plain_grpc_web_deadline_after_handoff`]
/// hands the final reject writer for a charged budget expiry, over any gateway
/// decorations already applied to the response head. The terminal's own fields
/// win.
fn plain_grpc_web_backend_deadline_plugin_result(
    mut headers: HashMap<String, String>,
) -> PluginResult {
    headers.insert("content-type".to_string(), "application/grpc".to_string());
    headers.insert(
        "grpc-status".to_string(),
        grpc_proxy::grpc_status::DEADLINE_EXCEEDED.to_string(),
    );
    headers.insert(
        "grpc-message".to_string(),
        PLAIN_GRPC_WEB_BACKEND_DEADLINE_MESSAGE.to_string(),
    );
    PluginResult::Reject {
        status_code: StatusCode::OK.as_u16(),
        body: String::new(),
        headers,
    }
}

#[allow(clippy::too_many_arguments)]
async fn write_plain_grpc_web_client_deadline_without_hooks<S>(
    stream: &mut RequestStream<S, Bytes>,
    ctx: &mut RequestContext,
    backend_start: Instant,
    bytes_sent: u64,
    backend_target_url: &str,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    ctx.mark_gateway_deadline_response_selected();
    let deadline = normalized_h3_grpc_deadline();
    let (_, translated) = normalize_reject_for_client(
        ctx,
        deadline.http_status,
        deadline.body,
        &deadline.headers,
        false,
    );
    let Some(translated) = translated else {
        crate::http3::stream_util::abort_response_stream(stream);
        crate::http3::stream_util::halt_request_body(stream);
        return Ok(terminal_deadline_write_aborted_outcome(
            StatusCode::OK.as_u16(),
            0,
            backend_start,
            bytes_sent,
            false,
        ));
    };
    let write = write_reject_with_headers(
        stream,
        StatusCode::OK,
        Bytes::from(translated.body),
        &translated.headers,
        backend_start,
        bytes_sent,
        RejectBodyDisposition::WireBody,
    );
    let mut outcome =
        match crate::http3::stream_util::await_terminal_response_write_before_deadline(
            ctx.grpc_deadline_at(),
            write,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(crate::http3::stream_util::H3ResponseWriteError::Write(_)) => {
                crate::http3::stream_util::abort_response_stream(stream);
                crate::http3::stream_util::halt_request_body(stream);
                terminal_deadline_write_aborted_outcome(
                    StatusCode::OK.as_u16(),
                    0,
                    backend_start,
                    bytes_sent,
                    true,
                )
            }
            Err(crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded) => {
                crate::http3::stream_util::abort_response_stream(stream);
                crate::http3::stream_util::halt_request_body(stream);
                terminal_deadline_write_aborted_outcome(
                    StatusCode::OK.as_u16(),
                    0,
                    backend_start,
                    bytes_sent,
                    false,
                )
            }
        };
    outcome.backend_target = Some(strip_query_from_backend_url(backend_target_url));
    outcome.body_error_class = Some(ErrorClass::ClientDisconnect);
    Ok(outcome)
}

/// Append the gRPC-Web client deadline terminal after a committed response head,
/// returning the bytes written and whether the terminal and FIN landed.
///
/// `write_in_flight` is whether the deadline cancelled a response body write
/// after its first poll (#5745). h3-quinn then still holds that frame, so a
/// further DATA write fails with a connection-level error and h3 closes the
/// whole QUIC connection, every sibling stream with it; a message may also be
/// cut mid-frame on the wire. That stream is reset instead.
async fn append_plain_grpc_web_client_deadline<S>(
    stream: &mut RequestStream<S, Bytes>,
    ctx: &mut RequestContext,
    write_in_flight: bool,
) -> (u64, bool)
where
    S: SendStream<Bytes>,
{
    ctx.mark_gateway_deadline_response_selected();
    if write_in_flight {
        // The reset still answers the client deadline: the transaction log
        // records `DEADLINE_EXCEEDED`, as the native gRPC head-write abort does.
        crate::proxy::insert_grpc_error_metadata(
            &mut ctx.metadata,
            grpc_proxy::grpc_status::DEADLINE_EXCEEDED,
            GATEWAY_DEADLINE_EXCEEDED_MESSAGE,
        );
        crate::http3::stream_util::abort_response_stream(stream);
        return (0, false);
    }
    let deadline = normalized_h3_grpc_deadline();
    let (_, translated) = normalize_reject_for_client(
        ctx,
        deadline.http_status,
        deadline.body,
        &deadline.headers,
        false,
    );
    let Some(translated) = translated else {
        crate::http3::stream_util::abort_response_stream(stream);
        return (0, false);
    };
    // A `HEAD` response carries no body bytes (RFC 9110 §9.3.2), so none are
    // delivered or accounted.
    let omit_body = crate::http3::server::h3_request_is_head();
    let bytes = if omit_body {
        0
    } else {
        translated.body.len() as u64
    };
    let write = async {
        if !translated.body.is_empty() && !omit_body {
            stream.send_data(Bytes::from(translated.body)).await?;
        }
        stream.finish().await
    };
    match crate::http3::stream_util::await_terminal_response_write_before_deadline(
        ctx.grpc_deadline_at(),
        write,
    )
    .await
    {
        Ok(()) => (bytes, true),
        Err(_) => {
            crate::http3::stream_util::abort_response_stream(stream);
            (0, false)
        }
    }
}

/// Await a plain response relay, whose HEADERS are committed, under the
/// gRPC-Web RPC deadline; `Err` is an expiry.
///
/// The matched route's bounds are folded into this deadline, so the relay does
/// not know it, and a relay that is polled once more at the expiry could still
/// send what it held. The wait therefore checks the clock before every poll. An
/// authorization lifetime that ends no later is left to the relay, which races
/// all its waits against it, resets the stream, and records the termination.
async fn await_relay_before_rpc_deadline<F>(
    rpc_deadline_at: Option<tokio::time::Instant>,
    auth_plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    relay: F,
) -> Result<F::Output, ()>
where
    F: std::future::Future,
{
    let deadline = rpc_deadline_at.filter(|at| auth_plan.is_none_or(|plan| *at < plan.at));
    let timer = None;
    tokio::pin!(timer, relay);
    crate::http3::stream_util::await_before_deadline(deadline, timer, relay).await
}

type PlainDispatchResult = Result<CrossProtocolOutcome, anyhow::Error>;
type BoxedPlainDispatchFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = PlainDispatchResult> + Send + 'a>>;

/// Construct the plain H3 bridge dispatcher out of line and keep its concrete
/// coroutine on the heap.
///
/// `dispatch_plain` is the largest cross-protocol state machine: its streaming
/// reqwest arm owns the request-reader bridge, upload/read watermark timers,
/// peer-cancellation futures, and every pre-header terminal. Awaiting that
/// concrete future inline in [`run`] charges the whole state machine to the H3
/// request poll stack even when the selected attempt is the much smaller
/// buffered mesh arm. In an unoptimized hosted functional-test build that stack
/// also contains the HBONE checkout and inner HTTP/1.1 dispatch chain, which is
/// enough to overflow a Tokio worker before the healthy response completes.
///
/// The thin `async move` trampoline is intentional. A bare
/// `Box::pin(dispatch_plain(..))` would first materialize the concrete future as
/// a stack temporary in this factory; the trampoline constructs it only when
/// its already-heap-resident frame is polled.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn boxed_dispatch_plain<'a, S>(
    state: &'a ProxyState,
    epoch: &'a RequestEpoch,
    proxy: &'a Proxy,
    stream: &'a mut RequestStream<S, Bytes>,
    method: &'a str,
    proxy_headers: &'a HashMap<String, String>,
    path: &'a str,
    query_string: &'a str,
    backend_url: &'a str,
    strip_len: usize,
    backend_path_is_policy_bound: bool,
    lb_hash_key: Option<&'a str>,
    upstream_target: Option<&'a UpstreamTarget>,
    upstream_balancer: Option<&'a Arc<LoadBalancer>>,
    cb_target_key: Option<&'a str>,
    cb_probe: &'a crate::proxy::HalfOpenProbeGuard,
    prebuffered_body: Option<Vec<u8>>,
    prebuffered_body_charge: Option<crate::proxy::response_buffer_budget::RequestBufferPermit>,
    raw_prebuffered_body_bytes: u64,
    client_ip: &'a str,
    xff_append_ip: &'a str,
    backend_start: Instant,
    ctx: &'a mut RequestContext,
    plugins: &'a [Arc<dyn Plugin>],
    initial_response_header_policy_plugins: &'a [Arc<dyn Plugin>],
    backend_admission_plugins: &'a [Arc<dyn Plugin>],
    preacquired_backend_admission: crate::proxy::PreacquiredBackendAdmission,
    requires_response_body_buffering: bool,
    response_committed_plugins: &'a [Arc<dyn Plugin>],
    requires_response_stream_hooks: bool,
    sticky_cookie_needed: bool,
    request_authority: Option<&'a str>,
) -> BoxedPlainDispatchFuture<'a>
where
    S: RecvStream + SendStream<Bytes> + SendStreamStopped + Send + 'a,
{
    Box::pin(async move {
        dispatch_plain(
            state,
            epoch,
            proxy,
            stream,
            method,
            proxy_headers,
            path,
            query_string,
            backend_url,
            strip_len,
            backend_path_is_policy_bound,
            lb_hash_key,
            upstream_target,
            upstream_balancer,
            cb_target_key,
            cb_probe,
            prebuffered_body,
            prebuffered_body_charge,
            raw_prebuffered_body_bytes,
            client_ip,
            xff_append_ip,
            backend_start,
            ctx,
            plugins,
            initial_response_header_policy_plugins,
            backend_admission_plugins,
            preacquired_backend_admission,
            requires_response_body_buffering,
            response_committed_plugins,
            requires_response_stream_hooks,
            sticky_cookie_needed,
            request_authority,
        )
        .await
    })
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_plain<S>(
    state: &ProxyState,
    epoch: &RequestEpoch,
    proxy: &Proxy,
    stream: &mut RequestStream<S, Bytes>,
    method: &str,
    proxy_headers: &HashMap<String, String>,
    path: &str,
    query_string: &str,
    backend_url: &str,
    strip_len: usize,
    backend_path_is_policy_bound: bool,
    lb_hash_key: Option<&str>,
    upstream_target: Option<&UpstreamTarget>,
    upstream_balancer: Option<&Arc<LoadBalancer>>,
    cb_target_key: Option<&str>,
    cb_probe: &crate::proxy::HalfOpenProbeGuard,
    prebuffered_body: Option<Vec<u8>>,
    prebuffered_body_charge: Option<crate::proxy::response_buffer_budget::RequestBufferPermit>,
    raw_prebuffered_body_bytes: u64,
    client_ip: &str,
    xff_append_ip: &str,
    backend_start: Instant,
    ctx: &mut RequestContext,
    plugins: &[Arc<dyn Plugin>],
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
    backend_admission_plugins: &[Arc<dyn Plugin>],
    mut preacquired_backend_admission: crate::proxy::PreacquiredBackendAdmission,
    requires_response_body_buffering: bool,
    response_committed_plugins: &[Arc<dyn Plugin>],
    requires_response_stream_hooks: bool,
    sticky_cookie_needed: bool,
    request_authority: Option<&str>,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes> + SendStreamStopped + Send,
{
    // Effective client-facing ceilings for this request: each global knob
    // narrowed by any active route ceiling, `0` still meaning unlimited. The H3
    // cross-protocol bridge buffers request bodies and coalesces responses, so
    // both directions must be bounded by the route policy the client was
    // admitted under (`GHSA-xrfj-852f-645j`).
    let route_request_body_limit = ctx.route_request_body_limit();
    let effective_max_request_body_size_bytes = crate::proxy::effective_request_body_limit(
        state.max_request_body_size_bytes,
        route_request_body_limit,
    );
    let effective_max_response_body_size_bytes = ctx.effective_max_response_body_size_bytes();
    // Honor DestinationRule per-port `connectionPool.http` effective-proxy
    // overrides for the LB-selected target, mirroring the H1/H2 plain dispatch
    // path (`proxy_to_backend` / `proxy_to_backend_retry`). The effective proxy
    // (per-port `idleTimeout` / `http2MaxRequests` / `maxConcurrentStreams` /
    // TLS / `h2UpgradePolicy` / `connectTimeout`, plus the service-discovery
    // top-level fallback) is
    // RE-RESOLVED per attempt INSIDE the retry loop below (against the failed
    // attempt's `current_target`), so a retry that rotates to a different port
    // gets THAT port's policy — the shared reqwest client (`get_client`), the
    // per-request `connectTimeout` (`build_plain_request_builder`), the SNI
    // reject, and the `http1MaxPendingRequests` gate all see the selected port's
    // posture (codex r1 #1806, mirrors how the H1/H2 path re-enters
    // `resolve_effective_proxy_for_target` per `proxy_to_backend_retry` call).
    //
    // The entry-level resolution (against the FIRST `upstream_target`) backs the
    // proxy-LEVEL decisions below (retry policy / response buffering — both
    // port-independent) and the post-dispatch outcome recording. The per-ATTEMPT
    // re-resolution inside the loop (`attempt_effective_proxy` /
    // `dispatch_proxy`) drives the actual dial. `base_proxy` is the unresolved
    // route proxy used to re-resolve each attempt's port. Borrowed (zero-alloc)
    // when no override applies.
    let base_proxy = proxy;
    let entry_effective_proxy =
        crate::proxy::resolve_effective_proxy_for_target(base_proxy, upstream_target);
    let proxy: &Proxy = entry_effective_proxy.as_ref();
    let policy_flavor = if crate::plugins::grpc_web::client_uses_grpc_web(ctx) {
        HttpFlavor::Grpc
    } else {
        HttpFlavor::Plain
    };
    // Absolute authorization lifetime for this admitted request (issue #3815).
    // Anchored once at credential acceptance and never refreshed by relay
    // activity. `grpc_web_deadline_at` is OPTIONAL — a plain HTTP client never
    // has one — so every downstream write on this bridge races the EARLIEST of
    // the two instead of the client bound alone; a client that stops reading
    // would otherwise park `send_response`/`send_data`/`finish` in QUIC flow
    // control and keep the admitted stream plus its guards alive indefinitely.
    let plain_auth_deadline_plan = crate::proxy::auth_lifetime::effective_request_auth_deadline(
        ctx,
        state.env_config.authenticated_stream_max_lifetime_seconds,
    );
    // The matched route rule's deadlines (#5646); both `None` for gRPC-Web and
    // for a rule without timeouts. The total deadline also bounds the phases
    // where only the gateway is waiting — buffering a mesh upload, acquiring
    // the client, retry backoff — through `plain_local_bound`, whose expiry
    // there is proxy core's health-neutral route timeout `504` (see
    // `write_plain_grpc_web_client_deadline`). Each attempt folds the total
    // deadline and its own budget into its response-head wait instead, and the
    // committed attempt's `route_attempt_deadline` bounds its body.
    let route = crate::http3::route_deadline::H3RouteDeadlines::from_ctx(ctx);
    // `plain_write_bound` is TYPED, not just the instant: a write parked in QUIC
    // flow control is routinely not observed again until after BOTH instants
    // have passed, so the winner is captured here rather than re-derived from
    // the clock in the deadline branches below.
    //
    // A gRPC-Web request folds the rule's per-attempt budget (#5646) into its
    // RPC deadline, so all three are re-derived when a retry attempt's budget
    // starts at its handoff and when a failed attempt's budget ends before
    // retry backoff, exactly as proxy core re-arms it: each attempt runs under
    // a fresh budget and backoff under the total alone. After the loop they
    // hold the committed attempt's bounds.
    let (mut grpc_web_deadline_at, mut plain_write_bound, mut plain_local_bound) =
        plain_bridge_dispatch_bounds(ctx, policy_flavor, plain_auth_deadline_plan, route);
    let mut route_attempt_deadline: Option<tokio::time::Instant> = None;

    let req_method = match parse_reqwest_method(method) {
        Some(m) => m,
        None => {
            return write_plain_gateway_error(
                stream,
                ctx,
                StatusCode::METHOD_NOT_ALLOWED,
                r#"{"error":"Method Not Allowed"}"#,
                Some(("allow", crate::proxy::PROTOCOL_LEVEL_405_ALLOW)),
                backend_start,
                0,
            )
            .await;
        }
    };

    let mut current_target = upstream_target.cloned().map(Arc::new);
    let mut current_cb_target_key = cb_target_key.map(str::to_owned);
    let mut current_url = backend_url.to_string();
    // The current attempt's least-connections count. Held for the whole
    // dispatch so its drop is the one release on every exit (issue #5693).
    let mut lb_connection_guard = None;
    // Absolute route ceiling retained on Proxy.retry (never permanently lowered
    // to the initial target's DestinationRule cap). Retry authorization uses
    // min(route_retry_ceiling, current_or_candidate_cap).
    let route_retry_ceiling = crate::proxy::route_retry_ceiling(proxy).unwrap_or(0);
    let selected_target_allows_retry =
        crate::proxy::current_retry_attempt_allowed(route_retry_ceiling, proxy, upstream_target, 0);
    let retry_config = if selected_target_allows_retry
        && crate::retry::has_effective_http_retries(proxy.retry.as_ref(), method)
    {
        proxy.retry.as_ref()
    } else {
        None
    };
    // Deliberately NOT gated on `retry_config.is_some()`, for the same reason
    // `stream_grpc_response` below is not gated on `grpc_has_retry`: this
    // bridge's retry loop decides every attempt from the response STATUS the
    // instant `send()` resolves, before a single body byte is read, so replay
    // needs the REQUEST body preserved — never the response buffered. Coupling
    // the two is what made a plain `sse` proxy with `retry.max_retries`
    // configured collect a backend event stream to EOF before the client saw
    // its first event, while the same configuration streamed on H1/H2. The
    // one body the loop reads is a response this decision already buffers,
    // collected inside its attempt under a route attempt budget (#5738).
    let should_buffer_response = !crate::proxy::should_stream_response_body(
        proxy,
        plugins,
        ctx,
        requires_response_body_buffering,
    );

    // Mesh egress needs an exact replayable body for the shared H1/H2 HBONE /
    // Sidecar mesh-mTLS pools. Force-buffer a streaming upload when the
    // selected target is mesh-tagged (issue #3620). Drain under the composed
    // authorization bound so an elapsed credential cannot complete a ready
    // upload (issue #3815); the client-RPC wrapper would ignore that owner.
    // The shared request-buffer charge for a force-buffered mesh upload
    // (#6009), published with the body below.
    let mut mesh_upload_charge = None;
    let (prebuffered_body, raw_prebuffered_body_bytes) = if prebuffered_body.is_none()
        && upstream_target.is_some_and(crate::proxy::target_requires_http_mesh_egress)
    {
        let upload = H3RetainedUpload::admit(
            effective_max_request_body_size_bytes,
            ctx.h3_wire_request_content_length(),
        );
        match super::server::collect_h3_request_body_under_authorization(
            drain_h3_body(stream, upload, &mut mesh_upload_charge),
            plain_local_bound,
            proxy.backend_read_timeout_ms,
        )
        .await
        {
            Ok(Ok(body)) => {
                let len = body.len() as u64;
                // No request body hook runs on this drain, so the client's
                // bytes are the backend-visible body (#5819).
                crate::plugins::grpc_web::record_request_grpc_message_count(ctx, &body);
                (Some(body), len)
            }
            Ok(Err(crate::proxy::response_buffer_budget::RetainRejection::BudgetExhausted)) => {
                cb_probe.release_neutral();
                return boxed_write_bridge_upload_refusal(
                    stream,
                    HttpFlavor::Plain,
                    plugins,
                    ctx,
                    BridgeUploadRefusal::BufferCapacity,
                    response_committed_plugins,
                    initial_response_header_policy_plugins,
                    backend_start,
                )
                .await;
            }
            Ok(Err(crate::proxy::response_buffer_budget::RetainRejection::TooLarge)) => {
                cb_probe.release_neutral();
                return boxed_write_bridge_upload_refusal(
                    stream,
                    HttpFlavor::Plain,
                    plugins,
                    ctx,
                    BridgeUploadRefusal::TooLarge,
                    response_committed_plugins,
                    initial_response_header_policy_plugins,
                    backend_start,
                )
                .await;
            }
            // The winner was captured where BOTH instants were known, so a late
            // wake cannot reattribute a strictly earlier client RPC deadline to
            // the gateway's security decision.
            Err(super::server::H3RequestBodyReadError::DeadlineExceeded(authorization_expiry)) => {
                cb_probe.release_neutral();
                if let Some(termination) = authorization_expiry {
                    ctx.record_authorization_termination_once(
                        termination,
                        crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
                    );
                    return write_plain_authorization_expired_terminal(
                        stream,
                        ctx,
                        backend_start,
                        0,
                    )
                    .await;
                }
                return write_plain_grpc_web_client_deadline(
                    stream,
                    plugins,
                    ctx,
                    response_committed_plugins,
                    initial_response_header_policy_plugins,
                    backend_start,
                    0,
                    backend_url,
                )
                .await;
            }
            Err(super::server::H3RequestBodyReadError::Read(error)) => {
                cb_probe.release_neutral();
                if let Some(abort) =
                    error.proven_client_abort_with_peer(ctx.peer_connection.as_ref())
                {
                    return Box::pin(write_bridge_upload_client_disconnect(
                        stream,
                        abort,
                        HttpFlavor::Plain,
                        plugins,
                        ctx,
                        response_committed_plugins,
                        initial_response_header_policy_plugins,
                        backend_start,
                    ))
                    .await;
                }
                if error.failure() == H3RequestReadFailure::GatewayTerminated {
                    return Ok(bridge_upload_gateway_closed_outcome(
                        stream,
                        ctx,
                        false,
                        backend_start,
                    ));
                }
                return write_plain_gateway_error(
                    stream,
                    ctx,
                    StatusCode::BAD_REQUEST,
                    crate::proxy::client_abort::MALFORMED_UPLOAD_HTTP_BODY,
                    None,
                    backend_start,
                    0,
                )
                .await;
            }
            Err(super::server::H3RequestBodyReadError::TimedOut) => {
                cb_probe.release_neutral();
                // No backend I/O happened, so committed observers release any
                // pre-wire request ownership (e.g. `request_deduplication`).
                ctx.metadata.insert(
                    crate::plugins::RELEASE_INFLIGHT_ON_COMMIT_METADATA_KEY.to_string(),
                    "true".to_string(),
                );
                return boxed_write_plain_gateway_error_terminal(
                    stream,
                    plugins,
                    ctx,
                    StatusCode::REQUEST_TIMEOUT,
                    Bytes::from_static(br#"{"error":"Request timeout"}"#),
                    false,
                    true,
                    crate::diagnostic_ref::REQUEST_BODY_REFUSED_BEFORE_DISPATCH_PHASE,
                    backend_start,
                    0,
                )
                .await;
            }
        }
    } else {
        (prebuffered_body, raw_prebuffered_body_bytes)
    };

    let (response, bytes_sent, mut backend_admission_permits, backend_admission_elapsed) =
        match prebuffered_body {
            Some(buffered_body) => {
                // Publish the body with its request-buffer charge (#6009):
                // every attempt shares the one allocation, and the charge is
                // released when this arm drops the last copy, once dispatch
                // and every retry are done and before the response relay. A
                // body a request-body plugin grew past what the budget can
                // cover is refused rather than retained uncharged.
                let Some(buffered_body) = publish_h3_retained_body(
                    buffered_body,
                    prebuffered_body_charge.or(mesh_upload_charge.take()),
                ) else {
                    cb_probe.release_neutral();
                    return boxed_write_bridge_upload_refusal(
                        stream,
                        HttpFlavor::Plain,
                        plugins,
                        ctx,
                        BridgeUploadRefusal::BufferCapacity,
                        response_committed_plugins,
                        initial_response_header_policy_plugins,
                        backend_start,
                    )
                    .await;
                };
                let bytes_sent = raw_prebuffered_body_bytes;
                let mut attempt = 0u32;
                let final_backend_admission_permits: Option<BackendAdmissionPermitSet>;
                let final_backend_admission_elapsed: Duration;

                let response = loop {
                    // Re-resolve the effective proxy for THIS attempt's target
                    // port (finding 5): a retry that rotated to a different port
                    // must dial with that port's TLS / `h2UpgradePolicy` ALPN /
                    // `idleTimeout` / `connectTimeout` / pending-cap DR policy.
                    // This has to run before backend admission so local
                    // dispatch-policy rejections cannot be masked by admission
                    // plugins at their own limit.
                    let attempt_effective_proxy = crate::proxy::resolve_effective_proxy_for_target(
                        base_proxy,
                        current_target.as_deref(),
                    );
                    let dispatch_proxy: &Proxy = attempt_effective_proxy.as_ref();

                    let effective_host = current_target
                        .as_deref()
                        .map(|t| t.host.as_str())
                        .unwrap_or(dispatch_proxy.backend_host.as_str());
                    let dispatch_dial_port = current_target
                        .as_deref()
                        .map(|t| t.port)
                        .unwrap_or(dispatch_proxy.backend_port);
                    // DR policy identity for this attempt: the declared Service
                    // port under `targetPort` remapping. Shared with
                    // `proxy_to_backend`/`proxy_to_backend_retry` so all three
                    // frontends admit H1 requests in ONE lane per destination.
                    let dispatch_policy_port = crate::proxy::dispatch_policy_port_for_target(
                        dispatch_proxy,
                        current_target.as_deref(),
                    );

                    // Also resolves this attempt's backend-TLS-SNI dial, and
                    // fails closed (502, `gateway-error-reason`) when a
                    // requested override cannot be expressed — before admission,
                    // before the connection-start record, before any dial.
                    let PlainAttemptDispatch {
                        mut pending_slot,
                        sni_dial,
                    } = match run_plain_attempt_local_policy_or_reject(
                        state,
                        epoch,
                        dispatch_proxy,
                        stream,
                        upstream_balancer,
                        current_target.as_deref(),
                        current_cb_target_key.as_deref(),
                        cb_probe,
                        backend_start,
                        &current_url,
                        effective_host,
                        dispatch_dial_port,
                        dispatch_policy_port,
                        bytes_sent,
                        false,
                        ctx,
                    )
                    .await?
                    {
                        Ok(dispatch) => dispatch,
                        Err(outcome) => return Ok(outcome),
                    };

                    let backend_admission_start = Instant::now();
                    let mut backend_admission_permits =
                        if let Some(permits) = preacquired_backend_admission.take_if_acquired() {
                            permits
                        } else {
                            match run_cross_protocol_backend_admission_or_reject(
                                backend_admission_plugins,
                                plugins,
                                ctx,
                                dispatch_proxy,
                                current_target.as_deref(),
                                policy_flavor,
                                stream,
                                backend_start,
                                bytes_sent,
                                state,
                                cb_probe,
                                Some(&mut pending_slot),
                            )
                            .await?
                            {
                                Ok(permits) => permits,
                                // Probe release happens inside the helper, before the reject write.
                                Err(outcome) => return Ok(outcome),
                            }
                        };
                    record_cross_protocol_connection_start(
                        &mut lb_connection_guard,
                        upstream_balancer,
                        current_target.as_deref(),
                    );

                    // The backend TLS SNI override was resolved (or failed
                    // closed) above, before admission and before the
                    // connection-start record. Only the dial is rewritten:
                    // `dispatch_proxy` and `current_url` stay the real target for
                    // circuit-breaker / load-balancer keys and for
                    // `outcome.backend_target`.
                    let (dial_proxy, dial_url): (&Proxy, &str) = match sni_dial.as_ref() {
                        Some((sni_proxy, sni_url)) => (sni_proxy.as_ref(), sni_url.as_str()),
                        None => (dispatch_proxy, current_url.as_str()),
                    };

                    // Mesh-tagged targets ride the shared H1/H2 HBONE /
                    // Sidecar mesh-mTLS pools rather than a plaintext
                    // reqwest dial (issue #3620). Identity pinning, pool
                    // keys, and fail-closed refusal when the secured
                    // transport cannot materialize are owned by those
                    // pools — never fall back to a direct dial here.
                    if let Some(target) = current_target
                        .as_deref()
                        .filter(|target| crate::proxy::target_requires_http_mesh_egress(target))
                    {
                        drop(pending_slot);
                        // The attempt is handed to the backend from its first
                        // poll, so the matched route rule's attempt budget
                        // (#5646) starts there; a route deadline that ends it is
                        // the attempt's result, exactly as in proxy core. A
                        // gRPC-Web retry restarts the budget folded into its RPC
                        // deadline, which the mesh dispatch reads from `ctx`.
                        // The gateway-local bound is not consulted again before
                        // this attempt ends, so only the dispatch bounds move.
                        if attempt > 0 {
                            (grpc_web_deadline_at, plain_write_bound, _) =
                                begin_plain_route_attempt(
                                    ctx,
                                    policy_flavor,
                                    plain_auth_deadline_plan,
                                    route,
                                );
                        }
                        // For the caller's destination labels (issue #8114).
                        let mesh_attempt = ctx.begin_mesh_attempt(current_target.as_ref());
                        // The attempt's `otel_tracing` CLIENT span (issue #5875):
                        // the mesh request carries the attempt's own
                        // `traceparent`, and the attempt is polled in its scope.
                        let attempt_span =
                            ctx.begin_backend_attempt_span(&current_url, proxy_headers);
                        // Boxed out of line — see `boxed_proxy_h3_plain_http_mesh_buffered`.
                        let attempt_outcome = crate::proxy::await_backend_attempt_route_deadline(
                            route.total(),
                            crate::proxy::RouteAttemptBudget::from_start(
                                route.attempt_timeout(),
                                &mut route_attempt_deadline,
                            ),
                            attempt_span.trace(),
                            crate::proxy::boxed_proxy_h3_plain_http_mesh_buffered(
                                state,
                                dispatch_proxy,
                                &current_url,
                                method,
                                attempt_span.headers(proxy_headers),
                                buffered_body.clone(),
                                target,
                                plugins,
                                ctx,
                                client_ip,
                                xff_append_ip,
                                ctx.request_is_secure,
                                &mesh_attempt,
                            ),
                        )
                        .await;
                        let mut attempt_result = match attempt_outcome {
                            Ok(result) => result,
                            Err(expiry) => {
                                crate::http3::route_deadline::expiry_backend_response(ctx, expiry)
                            }
                        };
                        // A gRPC-Web budget expiry the mesh dispatch answered as
                        // the client's deadline is charged to this backend, as
                        // proxy core charges its mesh retry attempts. The charged
                        // attempt's budget is spent and ends here, as in proxy
                        // core (#5744): still in force, it would make
                        // `after_proxy` and the response write read it as the
                        // gateway's own deadline and replace `Backend deadline
                        // exceeded` with `Deadline exceeded at gateway`. The
                        // shared pipeline reads the two re-derived bounds. The
                        // gateway-local bound is not read again on this path: a
                        // retry re-derives all three before its backoff, and
                        // the terminal attempt leaves the loop. Assigning it
                        // here would be a dead store. The charged-terminal
                        // marker then bounds the shared pipeline's
                        // `after_proxy` and committed hooks as proxy core
                        // bounds them; a retry clears it.
                        if crate::proxy::charge_generic_grpc_route_attempt_budget_expiry(
                            ctx,
                            proxy_headers,
                            true,
                            &mut attempt_result,
                        ) {
                            (grpc_web_deadline_at, plain_write_bound, _) = end_plain_route_attempt(
                                ctx,
                                policy_flavor,
                                plain_auth_deadline_plan,
                                route,
                            );
                            ctx.end_charged_grpc_route_attempt();
                        }
                        // The attempt's one record point (issue #5875): it ends
                        // with its result, whether a retry replaces it or the
                        // loop serves it.
                        PlainAttemptRecord::of_result(&attempt_result).record(ctx);
                        if let Some(retry_config) = retry_config
                            && !crate::http3::route_deadline::total_expiry_recorded(route, ctx)
                            && crate::retry::should_retry(
                                retry_config,
                                method,
                                &attempt_result,
                                attempt,
                            )
                            && crate::proxy::current_retry_attempt_allowed(
                                route_retry_ceiling,
                                proxy,
                                current_target.as_deref(),
                                attempt,
                            )
                        {
                            let retry_target = select_next_cross_protocol_retry_target(
                                state,
                                epoch,
                                proxy,
                                lb_hash_key,
                                current_target.as_ref(),
                                strip_len,
                                backend_path_is_policy_bound,
                                path,
                                query_string,
                                client_ip,
                                proxy_headers,
                                request_authority,
                                route_retry_ceiling,
                                attempt,
                            );
                            if !matches!(
                                &retry_target,
                                CrossProtocolRetryTarget::BackendPathMismatch
                                    | CrossProtocolRetryTarget::RetryBudgetExceeded
                            ) {
                                record_cross_protocol_backend_admission_outcome(
                                    &mut backend_admission_permits,
                                    attempt_result.status_code,
                                    attempt_result.connection_error,
                                    attempt_result.error_class,
                                    backend_admission_start.elapsed(),
                                );
                                record_cross_protocol_retry_failure(
                                    state,
                                    proxy,
                                    &mut lb_connection_guard,
                                    current_cb_target_key.as_deref(),
                                    attempt_result.status_code,
                                    attempt_result.connection_error,
                                    attempt_result.error_class,
                                    cb_probe,
                                );
                                // Reported to passive health and least-latency only once it is
                                // known not to be served (#7742).
                                let unserved_attempt_elapsed = backend_admission_start.elapsed();
                                let record_unserved_attempt_health = || {
                                    record_cross_protocol_unserved_attempt_health(
                                        state,
                                        proxy,
                                        epoch,
                                        upstream_balancer,
                                        current_target.as_deref(),
                                        current_cb_target_key.as_deref(),
                                        attempt_result.status_code,
                                        attempt_result.connection_error,
                                        attempt_result.error_class,
                                        unserved_attempt_elapsed,
                                    );
                                };
                                // A gRPC-Web route attempt budget (#5646) ends with the failed
                                // attempt, so backoff is bounded by the total deadline alone.
                                (grpc_web_deadline_at, plain_write_bound, plain_local_bound) =
                                    end_plain_route_attempt(
                                        ctx,
                                        policy_flavor,
                                        plain_auth_deadline_plan,
                                        route,
                                    );
                                ctx.end_mesh_attempt();
                                let delay = crate::retry::retry_delay(retry_config, attempt);
                                if crate::plugins::await_deadline_first(
                                    plain_local_bound.deadline(),
                                    tokio::time::sleep(delay),
                                )
                                .await
                                .is_err()
                                {
                                    // This attempt's admission + backend outcome
                                    // were ALREADY settled just above, and the
                                    // retry-failure record already released this
                                    // iteration's least-connections count.
                                    // Recording a client deadline or
                                    // authorization expiry here too would settle
                                    // that outcome a SECOND time, so settle only
                                    // the client-facing write — same as the
                                    // reqwest retry arms below.
                                    record_unserved_attempt_health();
                                    if let Some(termination) =
                                        plain_local_bound.expired_authorization()
                                    {
                                        ctx.record_authorization_termination_once(
                                            termination,
                                            crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
                                        );
                                        return write_plain_authorization_expired_terminal(
                                            stream,
                                            ctx,
                                            backend_start,
                                            bytes_sent,
                                        )
                                        .await;
                                    }
                                    // Backoff is gateway-local: a route total expiry here is
                                    // health-neutral and logged under `retry_backoff`.
                                    mark_plain_route_backoff_expiry(ctx);
                                    return write_plain_grpc_web_client_deadline(
                                        stream,
                                        plugins,
                                        ctx,
                                        response_committed_plugins,
                                        initial_response_header_policy_plugins,
                                        backend_start,
                                        bytes_sent,
                                        &current_url,
                                    )
                                    .await;
                                }
                                // Admit the next attempt after the backoff, through the breaker
                                // of the target it will dial (issue #6799), as the H1/H2 retry
                                // loops do. An OPEN breaker ends the retries: this attempt,
                                // already recorded, is served below, and the retired guard keeps
                                // the terminal record from settling it twice.
                                let next_cb_target_key = match &retry_target {
                                    CrossProtocolRetryTarget::Selected(
                                        _,
                                        next_cb_target_key,
                                        _,
                                    ) => Some(next_cb_target_key.as_str()),
                                    _ => current_cb_target_key.as_deref(),
                                };
                                if crate::proxy::admit_retry_attempt(
                                    state,
                                    proxy,
                                    next_cb_target_key,
                                    cb_probe,
                                ) {
                                    record_unserved_attempt_health();
                                    attempt += 1;
                                    if let CrossProtocolRetryTarget::Selected(
                                        next_target,
                                        next_cb_target_key,
                                        next_url,
                                    ) = retry_target
                                    {
                                        current_target = Some(next_target);
                                        current_cb_target_key = Some(next_cb_target_key);
                                        current_url = next_url;
                                    }
                                    warn!(
                                        proxy_id = %proxy.id,
                                        attempt = attempt,
                                        max_retries = retry_config.max_retries,
                                        connection_error = attempt_result.connection_error,
                                        "Retrying cross-protocol H3→HTTP mesh backend request"
                                    );
                                    continue;
                                }
                            }
                        }

                        ctx.end_mesh_attempt();
                        if attempt_result.request_on_wire {
                            annotate_mesh_attempt(ctx, &mesh_attempt);
                        }
                        // Terminal mesh attempt. `proxy_h3_plain_http_mesh_buffered`
                        // is a buffered-mode dispatch, so a streaming body variant
                        // here means that contract broke: fail closed with a
                        // gateway error instead of publishing a fabricated body
                        // under the backend's (possibly successful) status. The
                        // buffered response leaves the loop as
                        // `PlainBridgeResponse::MeshBuffered` and is handed to the
                        // shared plain-response pipeline below, which applies the
                        // identical after_proxy / body-normalization /
                        // `on_response_body` / transform / `on_final_response_body`
                        // / `response_committed` policy, sticky-cookie provenance,
                        // exact framing, and outcome recording as a
                        // reqwest-backed buffered response (issue #3620).
                        let crate::retry::BackendResponse {
                            status_code: mesh_status,
                            body: mesh_response_body,
                            headers: mesh_headers,
                            connection_error: mesh_connection_error,
                            backend_resolved_ip: mesh_resolved_ip,
                            error_class: mesh_error_class,
                            request_on_wire: _,
                            buffered_trailers: _,
                        } = attempt_result;
                        let crate::retry::ResponseBody::Buffered(mesh_body) = mesh_response_body
                        else {
                            warn!(
                                proxy_id = %proxy.id,
                                status = mesh_status,
                                "cross-protocol H3→HTTP mesh dispatch returned a streaming \
                                 response body in buffered mode; failing closed"
                            );
                            record_backend_outcome_no_conn_end(
                                state,
                                proxy,
                                &epoch.load_balancer,
                                upstream_balancer,
                                current_target.as_deref(),
                                current_cb_target_key.as_deref(),
                                mesh_status,
                                mesh_connection_error,
                                mesh_error_class,
                                cb_probe.settle(),
                                false,
                                backend_start.elapsed(),
                            );
                            record_cross_protocol_backend_admission_outcome(
                                &mut backend_admission_permits,
                                mesh_status,
                                mesh_connection_error,
                                mesh_error_class,
                                backend_admission_start.elapsed(),
                            );
                            let mut outcome = write_plain_gateway_error(
                                stream,
                                ctx,
                                StatusCode::BAD_GATEWAY,
                                r#"{"error":"Bad Gateway"}"#,
                                None,
                                backend_start,
                                bytes_sent,
                            )
                            .await?;
                            outcome.backend_target =
                                Some(strip_query_from_backend_url(&current_url));
                            outcome.connection_error = mesh_connection_error;
                            outcome.error_class = mesh_error_class;
                            outcome.backend_resolved_ip = mesh_resolved_ip;
                            return Ok(outcome);
                        };
                        final_backend_admission_elapsed = backend_admission_start.elapsed();
                        final_backend_admission_permits = backend_admission_permits;
                        break PlainBridgeResponse::MeshBuffered(PlainBridgeMeshResponse {
                            status: mesh_status,
                            headers: mesh_headers,
                            body: mesh_body,
                            connection_error: mesh_connection_error,
                            error_class: mesh_error_class,
                            backend_resolved_ip: mesh_resolved_ip,
                        });
                    }

                    let client_result = match crate::plugins::await_deadline_first(
                        plain_local_bound.deadline(),
                        get_cross_protocol_client(
                            state,
                            dial_proxy,
                            epoch,
                            upstream_balancer,
                            current_target.as_deref(),
                            current_cb_target_key.as_deref(),
                            cb_probe,
                            backend_start,
                            &mut backend_admission_permits,
                            backend_admission_start.elapsed(),
                            stream,
                            plugins,
                            ctx,
                            Some(&mut pending_slot),
                        ),
                    )
                    .await
                    {
                        Ok(result) => result?,
                        Err(()) => {
                            drop(pending_slot);
                            if let Some(termination) = plain_local_bound.expired_authorization() {
                                ctx.record_authorization_termination_once(
                                    termination,
                                    crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
                                );
                                record_cross_protocol_backend_admission_outcome(
                                    &mut backend_admission_permits,
                                    401,
                                    false,
                                    Some(ErrorClass::ClientDisconnect),
                                    backend_admission_start.elapsed(),
                                );
                                record_backend_outcome_no_conn_end(
                                    state,
                                    proxy,
                                    &epoch.load_balancer,
                                    upstream_balancer,
                                    current_target.as_deref(),
                                    current_cb_target_key.as_deref(),
                                    401,
                                    false,
                                    Some(ErrorClass::ClientDisconnect),
                                    cb_probe.settle(),
                                    false,
                                    backend_start.elapsed(),
                                );
                                return write_plain_authorization_expired_terminal(
                                    stream,
                                    ctx,
                                    backend_start,
                                    bytes_sent,
                                )
                                .await;
                            }
                            record_plain_grpc_web_client_deadline(
                                state,
                                epoch,
                                proxy,
                                upstream_balancer,
                                current_target.as_deref(),
                                current_cb_target_key.as_deref(),
                                cb_probe,
                                backend_start,
                                &mut backend_admission_permits,
                                backend_admission_start.elapsed(),
                            );
                            return write_plain_grpc_web_client_deadline(
                                stream,
                                plugins,
                                ctx,
                                response_committed_plugins,
                                initial_response_header_policy_plugins,
                                backend_start,
                                bytes_sent,
                                &current_url,
                            )
                            .await;
                        }
                    };
                    let client = match client_result {
                        Ok(client) => client,
                        Err(outcome) => return Ok(outcome),
                    };

                    // `build_plain_request_builder` no longer installs reqwest's
                    // `RequestBuilder::timeout()` — that clock runs through
                    // response-body completion and kills a legitimate SSE stream
                    // (#4057) — so the operator's response-header bound is armed
                    // HERE instead. Without it this prebuffered arm (every
                    // bodiless request, including a plain GET) would wait on a
                    // backend that never sends a response head until the client
                    // gave up, silently dropping the header-only-stall 504 that
                    // #3922 established. `0` still disables it.
                    //
                    // This arm is ALSO where `backend_write_timeout_ms` reaches
                    // a prebuffered H3 upload (issue #4074). It used to hand
                    // reqwest a reusable `Vec<u8>` and bound only the response
                    // header wait, so a buffering-forcing route (retry policy or
                    // a request-body plugin) pointed at a backend that accepts
                    // and never reads reproduced #4055 on the H3 path alone.
                    // The buffer now rides the same gateway-owned pump the
                    // H1/H2 buffered dispatches use, and its typed terminal is
                    // raced against this wait — reqwest's connection task is
                    // parked on socket writability exactly then and would never
                    // poll the body to observe it.
                    //
                    // Pumping makes the carrier streaming, which disables
                    // reqwest's own HTTP/2 protocol-NACK replay, so the same
                    // replay Ferrum reproduces for the H1/H2 buffered arms is
                    // applied here too. Precedence is unchanged: the raced
                    // future is polled FIRST, so an authorization/client
                    // deadline, a peer-gone, and a completed exchange all still
                    // win over the watermark.
                    //
                    // The attempt is handed to the backend once this request is
                    // built, so a gRPC-Web retry restarts the rule's attempt
                    // budget (#5646) folded into its RPC deadline first, and the
                    // request tells the backend that attempt's remaining budget
                    // in `grpc-timeout` (#5734). The gateway-local bound is not
                    // consulted again before this attempt ends, so only the
                    // dispatch bounds move.
                    if attempt > 0 {
                        (grpc_web_deadline_at, plain_write_bound, _) = begin_plain_route_attempt(
                            ctx,
                            policy_flavor,
                            plain_auth_deadline_plan,
                            route,
                        );
                    }
                    // The attempt's `otel_tracing` CLIENT span (issue #5875): the
                    // request carries the attempt's own `traceparent`, and the
                    // exchange is polled in the attempt's scope below.
                    let attempt_span = ctx.begin_backend_attempt_span(&current_url, proxy_headers);
                    let plain_request_builder = build_plain_request_builder(
                        &client,
                        state,
                        dispatch_proxy,
                        req_method.clone(),
                        attempt_span.headers(proxy_headers),
                        dial_url,
                        effective_host,
                        dispatch_dial_port,
                        client_ip,
                        xff_append_ip,
                        ctx.request_is_secure,
                        ctx.is_early_data,
                        grpc_web_deadline_at,
                    );
                    let plain_upload_bytes = buffered_body.clone();
                    let (plain_upload_body, mut plain_upload_pump) =
                        install_buffered_upload_write_watermark(
                            plain_upload_bytes.clone(),
                            dispatch_proxy.backend_write_timeout_ms,
                        );
                    let mut plain_buffered_replay = if plain_upload_pump.is_some() {
                        BufferedUploadReplay::capture(
                            &plain_request_builder,
                            &plain_upload_bytes,
                            dispatch_proxy.backend_write_timeout_ms,
                        )
                    } else {
                        None
                    };
                    // ONE absolute header instant, so a protocol-NACK replay
                    // cannot re-arm the operator's response-header bound.
                    // The attempt is handed to the backend here, so the matched
                    // route rule's attempt budget (#5646) starts now. It and the
                    // route's total deadline end the response-head wait below
                    // like the operator's header bound; see the typed arms. A
                    // gRPC-Web retry restarted the budget folded into its RPC
                    // deadline above instead, which the write bound below races.
                    route_attempt_deadline = route.start_attempt();
                    let operator_header_deadline_at =
                        absolute_response_header_read_bound(dispatch_proxy.backend_read_timeout_ms);
                    let plain_header_deadline_at = crate::proxy::earliest_deadline(
                        operator_header_deadline_at,
                        route.body_deadline(route_attempt_deadline),
                    );
                    let plain_upload_deadline = plain_write_bound.deadline();
                    let plain_peer_signal = ctx.peer_connection.as_ref();
                    // Set by the response-cancellation watcher when a peer
                    // `STOP_SENDING` ended the wait (issue #6772).
                    let plain_stop_sending = AtomicBool::new(false);
                    let mut plain_attempt_builder = plain_request_builder.body(plain_upload_body);
                    // Every way this attempt can end, classified before anything
                    // acts on it, so it is recorded at ONE point below (issue
                    // #5875) and then handled exactly as before. The raw wait
                    // result ends with this block, so the terminals' awaits below
                    // do not carry it in this already-large coroutine.
                    let attempt_end: PlainAttemptEnd<_> = {
                        // The H3 STOP_SENDING future must be constructed directly
                        // for each attempt. Retaining `stream` inside the generic
                        // replay closure would either require the transport to be
                        // `Sync` or let an `FnMut` future borrow its capture. The
                        // returned cancellation future is `'static`, so this local
                        // construction releases the stream reborrow before the
                        // attempt is awaited and the stream remains available for
                        // the eventual response.
                        let header_bound = loop {
                            let stream_cancelled =
                                crate::http3::stream_util::peer_response_cancelled(
                                    crate::http3::stream_util::peer_response_stopped(stream),
                                    &plain_stop_sending,
                                );
                            let attempt = crate::plugins::await_deadline_first(
                                plain_header_deadline_at,
                                await_h3_backend_or_peer(
                                    plain_upload_deadline,
                                    plain_peer_signal,
                                    stream_cancelled,
                                    plain_attempt_builder.send(),
                                ),
                            );
                            // Polled in the attempt's scope, which hands the attempt
                            // to the backend. A protocol-NACK replay stays in it.
                            let outcome = {
                                let attempt = await_upload_write_watermark_first(
                                    attempt,
                                    plain_upload_pump.as_mut(),
                                );
                                tokio::pin!(attempt);
                                attempt_span.scope(attempt).await
                            };
                            let should_replay =
                                outcome.as_ref().is_ok_and(plain_send_is_protocol_nack);
                            if !should_replay {
                                break outcome;
                            }
                            let Some(replay) = plain_buffered_replay.as_mut() else {
                                break outcome;
                            };
                            let Some(next) = replay
                                .replay_after_protocol_nack(&mut plain_upload_pump)
                                .await
                            else {
                                break outcome;
                            };
                            plain_attempt_builder = next;
                        };
                        drop(pending_slot);
                        // The outer header timer or a backend failure observed
                        // at/after a bound is owned by the EARLIER captured
                        // bound, not by timer nesting (issue #6976).
                        let late_owner = match &header_bound {
                            Ok(Err(()))
                            | Ok(Ok(H3BackendOrPeer::Ready(Err(_))))
                            | Ok(Ok(H3BackendOrPeer::Deadline)) => {
                                crate::proxy::elapsed_owning_bound(
                                    plain_upload_deadline,
                                    plain_header_deadline_at,
                                    tokio::time::Instant::now(),
                                )
                            }
                            _ => None,
                        };
                        match header_bound {
                            Err(()) => PlainAttemptEnd::WriteWatermark,
                            Ok(Err(()) | Ok(H3BackendOrPeer::Ready(Err(_))))
                                if late_owner == Some(crate::proxy::OwningBound::Dispatch) =>
                            {
                                match plain_write_bound.expired_authorization() {
                                    Some(termination) => {
                                        PlainAttemptEnd::AuthorizationExpired(termination)
                                    }
                                    None => PlainAttemptEnd::GrpcWebDeadline { handed_off: true },
                                }
                            }
                            // The route attempt budget (#5646) ended this attempt
                            // before its response head: the ordinary backend
                            // timeout, charged to this backend and retryable.
                            Ok(
                                Err(())
                                | Ok(H3BackendOrPeer::Ready(Err(_)))
                                | Ok(H3BackendOrPeer::Deadline),
                            ) if late_owner == Some(crate::proxy::OwningBound::ResponseHeader)
                                && route.attempt_budget_owns(
                                    route_attempt_deadline,
                                    operator_header_deadline_at,
                                ) =>
                            {
                                if let Some(pump) = plain_upload_pump.as_mut() {
                                    pump.cancel();
                                }
                                PlainAttemptEnd::Settled(Err(PlainAttemptFailure::AttemptBudget))
                            }
                            Ok(
                                Err(())
                                | Ok(H3BackendOrPeer::Ready(Err(_)))
                                | Ok(H3BackendOrPeer::Deadline),
                            ) if late_owner == Some(crate::proxy::OwningBound::ResponseHeader) => {
                                PlainAttemptEnd::HeaderTimeout
                            }
                            // The outer header timer fired, so `late_owner` is
                            // always `Some` here; kept total for the compiler.
                            Ok(Err(())) => PlainAttemptEnd::HeaderTimeout,
                            // A buffered body is part of its attempt (#5738): collect
                            // it here when a failure during collection could be
                            // retried, so a route attempt budget expiry, read timeout
                            // or reset there reaches the retry policy below like one
                            // before the head. Without an attempt budget the head
                            // passes straight through.
                            Ok(Ok(H3BackendOrPeer::Ready(Ok(response))))
                                if route_attempt_deadline.is_some() =>
                            {
                                let response = collect_plain_response_within_attempt(
                                    state,
                                    proxy,
                                    plugins,
                                    ctx,
                                    method,
                                    retry_config,
                                    route_retry_ceiling,
                                    current_target.as_deref(),
                                    attempt,
                                    route,
                                    route_attempt_deadline,
                                    should_buffer_response,
                                    effective_max_response_body_size_bytes,
                                    response,
                                )
                                .await;
                                PlainAttemptEnd::Settled(Ok(response))
                            }
                            Ok(Ok(H3BackendOrPeer::Ready(result))) => {
                                let result =
                                    result.map(PlainAttemptResponse::Live).map_err(|error| {
                                        PlainAttemptFailure::Transport(PlainExchangeFailure::new(
                                            state,
                                            proxy,
                                            current_target.as_deref(),
                                            error,
                                        ))
                                    });
                                PlainAttemptEnd::Settled(result)
                            }
                            Ok(Ok(H3BackendOrPeer::Deadline)) => {
                                match plain_write_bound.expired_authorization() {
                                    Some(termination) => {
                                        PlainAttemptEnd::AuthorizationExpired(termination)
                                    }
                                    None => PlainAttemptEnd::GrpcWebDeadline { handed_off: true },
                                }
                            }
                            Ok(Ok(H3BackendOrPeer::PeerGone)) => PlainAttemptEnd::PeerGone,
                        }
                    };
                    // The attempt's one record point: whichever way it ended,
                    // before a retry replaces it or a terminal answers it.
                    attempt_end.record(ctx);
                    // Each terminal arm below that owns no payload ends `attempt_end`
                    // first, so the terminal's await does not carry it in this
                    // already-large coroutine.
                    let send_result = match attempt_end {
                        PlainAttemptEnd::Settled(send_result) => send_result,
                        PlainAttemptEnd::WriteWatermark => {
                            drop(attempt_end);
                            if let Some(pump) = plain_upload_pump.as_mut() {
                                pump.cancel();
                            }
                            crate::http3::stream_util::halt_request_body(stream);
                            warn!(
                                proxy_id = %proxy.id,
                                watermark = "backend_write_timeout_ms",
                                watermark_ms = dispatch_proxy.backend_write_timeout_ms,
                                "cross-protocol H3 to HTTP: backend stopped reading the prebuffered request body before response headers"
                            );
                            return write_plain_backend_timeout_terminal(
                                stream,
                                ctx,
                                &mut backend_admission_permits,
                                PlainBackendTimeoutTerminalCtx {
                                    state,
                                    proxy,
                                    epoch,
                                    upstream_balancer,
                                    current_target: current_target.as_deref(),
                                    cb_target_key: current_cb_target_key.as_deref(),
                                    cb_probe,
                                    backend_start,
                                    backend_admission_elapsed: backend_admission_start.elapsed(),
                                    bytes_sent,
                                    current_url: &current_url,
                                    plugins,
                                    client_upload_stalled: false,
                                },
                            )
                            .await;
                        }
                        PlainAttemptEnd::HeaderTimeout => {
                            drop(attempt_end);
                            crate::http3::stream_util::halt_request_body(stream);
                            warn!(
                                proxy_id = %proxy.id,
                                watermark = "backend_read_timeout_ms",
                                watermark_ms = dispatch_proxy.backend_read_timeout_ms,
                                "cross-protocol H3 to HTTP: read timeout waiting for backend response headers"
                            );
                            return write_plain_backend_timeout_terminal(
                                stream,
                                ctx,
                                &mut backend_admission_permits,
                                PlainBackendTimeoutTerminalCtx {
                                    state,
                                    proxy,
                                    epoch,
                                    upstream_balancer,
                                    current_target: current_target.as_deref(),
                                    cb_target_key: current_cb_target_key.as_deref(),
                                    cb_probe,
                                    backend_start,
                                    backend_admission_elapsed: backend_admission_start.elapsed(),
                                    bytes_sent,
                                    current_url: &current_url,
                                    plugins,
                                    client_upload_stalled: false,
                                },
                            )
                            .await;
                        }
                        PlainAttemptEnd::AuthorizationExpired(termination) => {
                            drop(attempt_end);
                            ctx.record_authorization_termination_once(
                                termination,
                                crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
                            );
                            record_cross_protocol_backend_admission_outcome(
                                &mut backend_admission_permits,
                                401,
                                false,
                                Some(ErrorClass::ClientDisconnect),
                                backend_admission_start.elapsed(),
                            );
                            record_backend_outcome_no_conn_end(
                                state,
                                proxy,
                                &epoch.load_balancer,
                                upstream_balancer,
                                current_target.as_deref(),
                                current_cb_target_key.as_deref(),
                                401,
                                false,
                                Some(ErrorClass::ClientDisconnect),
                                cb_probe.settle(),
                                false,
                                backend_start.elapsed(),
                            );
                            return write_plain_authorization_expired_terminal(
                                stream,
                                ctx,
                                backend_start,
                                bytes_sent,
                            )
                            .await;
                        }
                        PlainAttemptEnd::GrpcWebDeadline { .. } => {
                            drop(attempt_end);
                            // The attempt was handed to the backend: a gRPC-Web
                            // route attempt budget expiry is charged to it.
                            let charged = record_plain_grpc_web_deadline_after_handoff(
                                ctx,
                                state,
                                epoch,
                                proxy,
                                upstream_balancer,
                                current_target.as_deref(),
                                current_cb_target_key.as_deref(),
                                cb_probe,
                                backend_start,
                                &mut backend_admission_permits,
                                backend_admission_start.elapsed(),
                            );
                            return write_plain_grpc_web_deadline_after_handoff(
                                stream,
                                plugins,
                                ctx,
                                response_committed_plugins,
                                initial_response_header_policy_plugins,
                                backend_start,
                                bytes_sent,
                                &current_url,
                                charged,
                                None,
                            )
                            .await;
                        }
                        PlainAttemptEnd::PeerGone => {
                            drop(attempt_end);
                            crate::http3::stream_util::halt_request_body(stream);
                            // Only the watchers can end this wait; nothing is
                            // written, the response direction is reset.
                            let cause = PlainPeerGone::from_watcher(
                                plain_stop_sending.load(Ordering::Acquire),
                                ctx.peer_connection.as_ref(),
                            );
                            cause.reset_response(stream);
                            return Ok(plain_peer_gone_before_response_headers(
                                PlainPeerGoneBeforeResponseHeadersCtx {
                                    state,
                                    proxy,
                                    epoch,
                                    upstream_balancer,
                                    current_target: current_target.as_ref(),
                                    cb_target_key: current_cb_target_key.as_deref(),
                                    cb_probe,
                                    backend_start,
                                    backend_admission_permits: &mut backend_admission_permits,
                                    backend_admission_elapsed: backend_admission_start.elapsed(),
                                    bytes_sent,
                                    current_url: &current_url,
                                    response_streamed: false,
                                    cause,
                                },
                            ));
                        }
                        // The prebuffered upload was read before the attempt.
                        PlainAttemptEnd::UploadTooLarge(never) => match never {},
                    };
                    match send_result {
                        Ok(response) => {
                            let attempt_result = response.attempt_result();
                            if let Some(retry_config) = retry_config
                                && crate::retry::should_retry(
                                    retry_config,
                                    method,
                                    &attempt_result,
                                    attempt,
                                )
                                && crate::proxy::current_retry_attempt_allowed(
                                    route_retry_ceiling,
                                    proxy,
                                    current_target.as_deref(),
                                    attempt,
                                )
                            {
                                let retry_target = select_next_cross_protocol_retry_target(
                                    state,
                                    epoch,
                                    proxy,
                                    lb_hash_key,
                                    current_target.as_ref(),
                                    strip_len,
                                    backend_path_is_policy_bound,
                                    path,
                                    query_string,
                                    client_ip,
                                    proxy_headers,
                                    request_authority,
                                    route_retry_ceiling,
                                    attempt,
                                );
                                if !matches!(
                                    &retry_target,
                                    CrossProtocolRetryTarget::BackendPathMismatch
                                        | CrossProtocolRetryTarget::RetryBudgetExceeded
                                ) {
                                    record_cross_protocol_backend_admission_outcome(
                                        &mut backend_admission_permits,
                                        attempt_result.status_code,
                                        attempt_result.connection_error,
                                        attempt_result.error_class,
                                        backend_admission_start.elapsed(),
                                    );
                                    record_cross_protocol_retry_failure(
                                        state,
                                        proxy,
                                        &mut lb_connection_guard,
                                        current_cb_target_key.as_deref(),
                                        attempt_result.status_code,
                                        attempt_result.connection_error,
                                        attempt_result.error_class,
                                        cb_probe,
                                    );
                                    // Reported to passive health and least-latency only once it is
                                    // known not to be served (#7742).
                                    let unserved_attempt_elapsed =
                                        backend_admission_start.elapsed();
                                    let record_unserved_attempt_health = || {
                                        record_cross_protocol_unserved_attempt_health(
                                            state,
                                            proxy,
                                            epoch,
                                            upstream_balancer,
                                            current_target.as_deref(),
                                            current_cb_target_key.as_deref(),
                                            attempt_result.status_code,
                                            attempt_result.connection_error,
                                            attempt_result.error_class,
                                            unserved_attempt_elapsed,
                                        );
                                    };
                                    // A gRPC-Web route attempt budget (#5646) ends with the failed
                                    // attempt, so backoff is bounded by the total deadline alone.
                                    (grpc_web_deadline_at, plain_write_bound, plain_local_bound) =
                                        end_plain_route_attempt(
                                            ctx,
                                            policy_flavor,
                                            plain_auth_deadline_plan,
                                            route,
                                        );
                                    let delay = crate::retry::retry_delay(retry_config, attempt);
                                    if crate::plugins::await_deadline_first(
                                        plain_local_bound.deadline(),
                                        tokio::time::sleep(delay),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        record_unserved_attempt_health();
                                        if let Some(termination) =
                                            plain_local_bound.expired_authorization()
                                        {
                                            ctx.record_authorization_termination_once(
                                                termination,
                                                crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
                                            );
                                            return write_plain_authorization_expired_terminal(
                                                stream,
                                                ctx,
                                                backend_start,
                                                bytes_sent,
                                            )
                                            .await;
                                        }
                                        // Backoff is gateway-local: a route total expiry here is
                                        // health-neutral and logged under `retry_backoff`.
                                        mark_plain_route_backoff_expiry(ctx);
                                        return write_plain_grpc_web_client_deadline(
                                            stream,
                                            plugins,
                                            ctx,
                                            response_committed_plugins,
                                            initial_response_header_policy_plugins,
                                            backend_start,
                                            bytes_sent,
                                            &current_url,
                                        )
                                        .await;
                                    }
                                    // Admit the next attempt after the backoff, through the breaker
                                    // of the target it will dial (issue #6799), as the H1/H2 retry
                                    // loops do. An OPEN breaker ends the retries: this attempt,
                                    // already recorded, is served below, and the retired guard keeps
                                    // the terminal record from settling it twice.
                                    let next_cb_target_key = match &retry_target {
                                        CrossProtocolRetryTarget::Selected(
                                            _,
                                            next_cb_target_key,
                                            _,
                                        ) => Some(next_cb_target_key.as_str()),
                                        _ => current_cb_target_key.as_deref(),
                                    };
                                    if crate::proxy::admit_retry_attempt(
                                        state,
                                        proxy,
                                        next_cb_target_key,
                                        cb_probe,
                                    ) {
                                        record_unserved_attempt_health();
                                        attempt += 1;
                                        if let CrossProtocolRetryTarget::Selected(
                                            next_target,
                                            next_cb_target_key,
                                            next_url,
                                        ) = retry_target
                                        {
                                            current_target = Some(next_target);
                                            current_cb_target_key = Some(next_cb_target_key);
                                            current_url = next_url;
                                        }
                                        warn!(
                                            proxy_id = %proxy.id,
                                            attempt = attempt,
                                            max_retries = retry_config.max_retries,
                                            connection_error = false,
                                            "Retrying cross-protocol H3→HTTP backend request"
                                        );
                                        continue;
                                    }
                                }
                            }
                            final_backend_admission_elapsed = backend_admission_start.elapsed();
                            final_backend_admission_permits = backend_admission_permits;
                            break response.into_bridge_response();
                        }
                        Err(e) => {
                            let attempt_result = e.attempt_result(state);
                            e.warn_https_to_plaintext_backend(proxy, &current_url);
                            warn!(
                                proxy_id = %proxy.id,
                                error = %e,
                                class = ?attempt_result.error_class,
                                "cross-protocol H3→HTTP: backend request failed"
                            );
                            if let Some(retry_config) = retry_config
                                && crate::retry::should_retry(
                                    retry_config,
                                    method,
                                    &attempt_result,
                                    attempt,
                                )
                                && crate::proxy::current_retry_attempt_allowed(
                                    route_retry_ceiling,
                                    proxy,
                                    current_target.as_deref(),
                                    attempt,
                                )
                            {
                                let retry_target = select_next_cross_protocol_retry_target(
                                    state,
                                    epoch,
                                    proxy,
                                    lb_hash_key,
                                    current_target.as_ref(),
                                    strip_len,
                                    backend_path_is_policy_bound,
                                    path,
                                    query_string,
                                    client_ip,
                                    proxy_headers,
                                    request_authority,
                                    route_retry_ceiling,
                                    attempt,
                                );
                                if !matches!(
                                    &retry_target,
                                    CrossProtocolRetryTarget::BackendPathMismatch
                                        | CrossProtocolRetryTarget::RetryBudgetExceeded
                                ) {
                                    record_cross_protocol_backend_admission_outcome(
                                        &mut backend_admission_permits,
                                        attempt_result.status_code,
                                        attempt_result.connection_error,
                                        attempt_result.error_class,
                                        backend_admission_start.elapsed(),
                                    );
                                    record_cross_protocol_retry_failure(
                                        state,
                                        proxy,
                                        &mut lb_connection_guard,
                                        current_cb_target_key.as_deref(),
                                        attempt_result.status_code,
                                        attempt_result.connection_error,
                                        attempt_result.error_class,
                                        cb_probe,
                                    );
                                    // Reported to passive health and least-latency only once it is
                                    // known not to be served (#7742).
                                    let unserved_attempt_elapsed =
                                        backend_admission_start.elapsed();
                                    let record_unserved_attempt_health = || {
                                        record_cross_protocol_unserved_attempt_health(
                                            state,
                                            proxy,
                                            epoch,
                                            upstream_balancer,
                                            current_target.as_deref(),
                                            current_cb_target_key.as_deref(),
                                            attempt_result.status_code,
                                            attempt_result.connection_error,
                                            attempt_result.error_class,
                                            unserved_attempt_elapsed,
                                        );
                                    };
                                    // A gRPC-Web route attempt budget (#5646) ends with the failed
                                    // attempt, so backoff is bounded by the total deadline alone.
                                    (grpc_web_deadline_at, plain_write_bound, plain_local_bound) =
                                        end_plain_route_attempt(
                                            ctx,
                                            policy_flavor,
                                            plain_auth_deadline_plan,
                                            route,
                                        );
                                    let delay = crate::retry::retry_delay(retry_config, attempt);
                                    if crate::plugins::await_deadline_first(
                                        plain_local_bound.deadline(),
                                        tokio::time::sleep(delay),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        record_unserved_attempt_health();
                                        if let Some(termination) =
                                            plain_local_bound.expired_authorization()
                                        {
                                            ctx.record_authorization_termination_once(
                                                termination,
                                                crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
                                            );
                                            return write_plain_authorization_expired_terminal(
                                                stream,
                                                ctx,
                                                backend_start,
                                                bytes_sent,
                                            )
                                            .await;
                                        }
                                        // Backoff is gateway-local: a route total expiry here is
                                        // health-neutral and logged under `retry_backoff`.
                                        mark_plain_route_backoff_expiry(ctx);
                                        return write_plain_grpc_web_client_deadline(
                                            stream,
                                            plugins,
                                            ctx,
                                            response_committed_plugins,
                                            initial_response_header_policy_plugins,
                                            backend_start,
                                            bytes_sent,
                                            &current_url,
                                        )
                                        .await;
                                    }
                                    // Admit the next attempt after the backoff, through the breaker
                                    // of the target it will dial (issue #6799), as the H1/H2 retry
                                    // loops do. An OPEN breaker ends the retries: this attempt,
                                    // already recorded, is served below, and the retired guard keeps
                                    // the terminal record from settling it twice.
                                    let next_cb_target_key = match &retry_target {
                                        CrossProtocolRetryTarget::Selected(
                                            _,
                                            next_cb_target_key,
                                            _,
                                        ) => Some(next_cb_target_key.as_str()),
                                        _ => current_cb_target_key.as_deref(),
                                    };
                                    if crate::proxy::admit_retry_attempt(
                                        state,
                                        proxy,
                                        next_cb_target_key,
                                        cb_probe,
                                    ) {
                                        record_unserved_attempt_health();
                                        attempt += 1;
                                        if let CrossProtocolRetryTarget::Selected(
                                            next_target,
                                            next_cb_target_key,
                                            next_url,
                                        ) = retry_target
                                        {
                                            current_target = Some(next_target);
                                            current_cb_target_key = Some(next_cb_target_key);
                                            current_url = next_url;
                                        }
                                        warn!(
                                            proxy_id = %proxy.id,
                                            attempt = attempt,
                                            max_retries = retry_config.max_retries,
                                            connection_error = attempt_result.connection_error,
                                            "Retrying cross-protocol H3→HTTP backend request"
                                        );
                                        continue;
                                    }
                                }
                            }

                            let final_backend_resolved_ip = resolve_cross_protocol_backend_ip(
                                state,
                                proxy,
                                current_target.as_deref(),
                            )
                            .await;
                            record_cross_protocol_backend_admission_outcome(
                                &mut backend_admission_permits,
                                attempt_result.status_code,
                                attempt_result.connection_error,
                                attempt_result.error_class,
                                backend_admission_start.elapsed(),
                            );
                            record_backend_outcome_no_conn_end(
                                state,
                                proxy,
                                &epoch.load_balancer,
                                upstream_balancer,
                                current_target.as_deref(),
                                current_cb_target_key.as_deref(),
                                attempt_result.status_code,
                                attempt_result.connection_error,
                                attempt_result.error_class,
                                cb_probe.settle(),
                                false,
                                backend_start.elapsed(),
                            );
                            let mut outcome = write_classified_backend_dispatch_error(
                                stream,
                                plugins,
                                ctx,
                                &attempt_result,
                                backend_start,
                                bytes_sent,
                            )
                            .await?;
                            outcome.backend_target =
                                Some(strip_query_from_backend_url(&current_url));
                            outcome.backend_resolved_ip = final_backend_resolved_ip;
                            return Ok(outcome);
                        }
                    }
                };
                (
                    response,
                    bytes_sent,
                    final_backend_admission_permits,
                    final_backend_admission_elapsed,
                )
            }
            None => {
                // 413 on an oversized declared Content-Length BEFORE admission, so a
                // saturated limiter cannot mask the size violation as a 503. The
                // streaming reader below enforces the limit mid-body (recording the
                // admission outcome as a client-side overflow there), but admission
                // runs before the first read — mirror the reqwest/direct-H2/H3/HBONE
                // ordering so an oversized H3 upload still gets the local 413. No
                // admission permits exist yet, but the initial circuit-breaker check
                // may have reserved a HALF_OPEN probe, so neutralize it here (the
                // reader-loop 413 below does the same) or one oversized body wedges
                // the breaker's half-open slot.
                // Parsed per comma-folded member so a standards-valid repeated
                // identical declaration is compared against the ceiling instead
                // of failing to parse and skipping this reject
                // (`GHSA-xrfj-852f-645j`).
                if crate::proxy::declared_request_content_length_over_limit(
                    proxy_headers,
                    effective_max_request_body_size_bytes,
                ) {
                    cb_probe.release_neutral();
                    // No backend I/O happened, so committed observers release any
                    // pre-wire request ownership (e.g. `request_deduplication`).
                    ctx.metadata.insert(
                        crate::plugins::RELEASE_INFLIGHT_ON_COMMIT_METADATA_KEY.to_string(),
                        "true".to_string(),
                    );
                    return boxed_write_plain_gateway_error_terminal(
                        stream,
                        plugins,
                        ctx,
                        StatusCode::PAYLOAD_TOO_LARGE,
                        Bytes::from_static(br#"{"error":"Request body exceeds maximum size"}"#),
                        false,
                        true,
                        crate::diagnostic_ref::REQUEST_BODY_REFUSED_BEFORE_DISPATCH_PHASE,
                        backend_start,
                        0,
                    )
                    .await;
                }
                // Re-resolve the effective proxy for this (single-attempt)
                // streaming dispatch's target port — same per-target resolution
                // the buffered retry loop performs (findings 4 & 5). Resolve
                // before backend admission so local dispatch-policy rejects
                // preserve H1/H2 ordering on the H3 bridge too.
                let attempt_effective_proxy = crate::proxy::resolve_effective_proxy_for_target(
                    base_proxy,
                    current_target.as_deref(),
                );
                let dispatch_proxy: &Proxy = attempt_effective_proxy.as_ref();

                let effective_host = current_target
                    .as_deref()
                    .map(|t| t.host.as_str())
                    .unwrap_or(dispatch_proxy.backend_host.as_str());
                let dispatch_dial_port = current_target
                    .as_deref()
                    .map(|t| t.port)
                    .unwrap_or(dispatch_proxy.backend_port);
                // Same DR policy-port identity the H1/reqwest path uses, so the
                // streaming H3→plain bridge shares one H1 admission lane per
                // destination instead of opening a dial-port-keyed second one.
                // Direct H2 does not consume this gate.
                let dispatch_policy_port = crate::proxy::dispatch_policy_port_for_target(
                    dispatch_proxy,
                    current_target.as_deref(),
                );

                // Also resolves this attempt's backend-TLS-SNI dial, and fails
                // closed (502, `gateway-error-reason`) when a requested override
                // cannot be expressed. `halt_request_body_before_reject` is
                // `true` here, so a streaming request body is terminated on that
                // rejection exactly as on every other local-policy rejection.
                let PlainAttemptDispatch {
                    mut pending_slot,
                    sni_dial,
                } = match run_plain_attempt_local_policy_or_reject(
                    state,
                    epoch,
                    dispatch_proxy,
                    stream,
                    upstream_balancer,
                    current_target.as_deref(),
                    current_cb_target_key.as_deref(),
                    cb_probe,
                    backend_start,
                    &current_url,
                    effective_host,
                    dispatch_dial_port,
                    dispatch_policy_port,
                    0,
                    true,
                    ctx,
                )
                .await?
                {
                    Ok(dispatch) => dispatch,
                    Err(outcome) => return Ok(outcome),
                };

                let backend_admission_start = Instant::now();
                let mut backend_admission_permits =
                    match run_cross_protocol_backend_admission_or_reject(
                        backend_admission_plugins,
                        plugins,
                        ctx,
                        dispatch_proxy,
                        current_target.as_deref(),
                        policy_flavor,
                        stream,
                        backend_start,
                        0,
                        state,
                        cb_probe,
                        Some(&mut pending_slot),
                    )
                    .await?
                    {
                        Ok(permits) => permits,
                        // Probe release happens inside the helper, before the reject write.
                        Err(outcome) => return Ok(outcome),
                    };
                record_cross_protocol_connection_start(
                    &mut lb_connection_guard,
                    upstream_balancer,
                    current_target.as_deref(),
                );

                // Same backend-TLS-SNI dial as the buffered attempt above; see
                // `run_plain_attempt_local_policy_or_reject` for the rationale.
                let (dial_proxy, dial_url): (&Proxy, &str) = match sni_dial.as_ref() {
                    Some((sni_proxy, sni_url)) => (sni_proxy.as_ref(), sni_url.as_str()),
                    None => (dispatch_proxy, current_url.as_str()),
                };

                let client_result = match crate::plugins::await_deadline_first(
                    plain_local_bound.deadline(),
                    get_cross_protocol_client(
                        state,
                        dial_proxy,
                        epoch,
                        upstream_balancer,
                        current_target.as_deref(),
                        current_cb_target_key.as_deref(),
                        cb_probe,
                        backend_start,
                        &mut backend_admission_permits,
                        backend_admission_start.elapsed(),
                        stream,
                        plugins,
                        ctx,
                        Some(&mut pending_slot),
                    ),
                )
                .await
                {
                    Ok(result) => result?,
                    Err(()) => {
                        drop(pending_slot);
                        crate::http3::stream_util::halt_request_body(stream);
                        if let Some(termination) = plain_local_bound.expired_authorization() {
                            ctx.record_authorization_termination_once(
                                termination,
                                crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
                            );
                            record_cross_protocol_backend_admission_outcome(
                                &mut backend_admission_permits,
                                401,
                                false,
                                Some(ErrorClass::ClientDisconnect),
                                backend_admission_start.elapsed(),
                            );
                            record_backend_outcome_no_conn_end(
                                state,
                                proxy,
                                &epoch.load_balancer,
                                upstream_balancer,
                                current_target.as_deref(),
                                current_cb_target_key.as_deref(),
                                401,
                                false,
                                Some(ErrorClass::ClientDisconnect),
                                cb_probe.settle(),
                                false,
                                backend_start.elapsed(),
                            );
                            return write_plain_authorization_expired_terminal(
                                stream,
                                ctx,
                                backend_start,
                                0,
                            )
                            .await;
                        }
                        record_plain_grpc_web_client_deadline(
                            state,
                            epoch,
                            proxy,
                            upstream_balancer,
                            current_target.as_deref(),
                            current_cb_target_key.as_deref(),
                            cb_probe,
                            backend_start,
                            &mut backend_admission_permits,
                            backend_admission_start.elapsed(),
                        );
                        return write_plain_grpc_web_client_deadline(
                            stream,
                            plugins,
                            ctx,
                            response_committed_plugins,
                            initial_response_header_policy_plugins,
                            backend_start,
                            0,
                            &current_url,
                        )
                        .await;
                    }
                };
                let client = match client_result {
                    Ok(client) => client,
                    Err(outcome) => return Ok(outcome),
                };

                // An upload the composed bound (`plain_write_bound`) has already
                // ended is refused below without polling the race: it is never
                // handed to the backend, so it begins no attempt (issue #5875).
                // The refusal re-checks the bound where it is taken, so a bound
                // that ends between here and there still refuses the upload;
                // that attempt was begun but never polled, so it was never
                // handed off and is not exported.
                let bound_elapsed_before_attempt = plain_write_bound
                    .deadline()
                    .is_some_and(|at| tokio::time::Instant::now() >= at);
                // The attempt's `otel_tracing` CLIENT span (issue #5875): the
                // request carries the attempt's own `traceparent`, and the
                // backend exchange is polled in the attempt's scope below.
                let attempt_span = if bound_elapsed_before_attempt {
                    crate::plugins::otel_tracing::BackendAttemptSpan::INACTIVE
                } else {
                    ctx.begin_backend_attempt_span(&current_url, proxy_headers)
                };
                let req_builder = build_plain_request_builder(
                    &client,
                    state,
                    dispatch_proxy,
                    req_method,
                    attempt_span.headers(proxy_headers),
                    dial_url,
                    effective_host,
                    dispatch_dial_port,
                    client_ip,
                    xff_append_ip,
                    ctx.request_is_secure,
                    ctx.is_early_data,
                    grpc_web_deadline_at,
                );

                let max_req_bytes = effective_max_request_body_size_bytes;
                // `mpsc::channel(0)` panics. The env parser clamps to >= 1, but
                // `EnvConfig` is also built in code, so both H3 bridges guard
                // the capacity the same way.
                let capacity = state.env_config.http3_request_body_channel_capacity.max(1);
                let (tx, rx) =
                    tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(capacity);
                // `tx` is borrowed by `reader_future` below, so the receiver cannot
                // rely on sender drop to observe EOF. Signal completion explicitly
                // once H3 DATA is drained so reqwest emits the final chunk marker.
                let reader_finished = Arc::new(AtomicBool::new(false));
                let reader_done_notify = Arc::new(tokio::sync::Notify::new());
                let write_timed_out = Arc::new(AtomicBool::new(false));
                // `backend_write_timeout_ms` must not charge reqwest's DNS /
                // TCP / TLS connection acquisition (issue #4074). reqwest polls
                // this stream only once it owns a connection and has written
                // the request head, so the first poll is the first proof that
                // the transport is consuming the upload — before it, a full
                // bridge channel means "not connected yet", not "backend
                // stopped reading". `backend_connect_timeout_ms` bounds that
                // window.
                let transport_consuming = Arc::new(AtomicBool::new(false));
                // Set when the upload must not end cleanly at the backend
                // (issue #6022): by the reader when the client's upload ended
                // without its clean FIN (a reset or lost connection, mid-body
                // or after the trailer section), and by the dispatch loop when
                // it gives up on the request before a backend response. The
                // body stream then ends with an error, never the clean end that
                // would complete a truncated request at the backend.
                let reader_peer_reset = Arc::new(AtomicBool::new(false));
                let body_stream = plain_upload_body_stream(
                    rx,
                    PlainUploadBodySignals {
                        reader_finished: Arc::clone(&reader_finished),
                        reader_done_notify: Arc::clone(&reader_done_notify),
                        write_timed_out: Arc::clone(&write_timed_out),
                        transport_consuming: Arc::clone(&transport_consuming),
                        upload_aborted: Arc::clone(&reader_peer_reset),
                    },
                );
                // Set while the transport is parked on this body for its next
                // chunk. An empty bridge alone does not
                // prove that: reqwest may still be connecting, or hyper may be
                // holding a chunk while it waits for HTTP/2 flow control.
                let transport_waiting = Arc::new(AtomicBool::new(false));
                let body_stream =
                    track_upload_transport_wait(body_stream, Arc::clone(&transport_waiting));
                let req_body = reqwest::Body::wrap_stream(body_stream);
                let send_future = req_builder.body(req_body).send();

                let bytes_read = Arc::new(AtomicU64::new(0));
                let reader_bytes = Arc::clone(&bytes_read);
                let oversized = Arc::new(AtomicBool::new(false));
                let reader_oversized = Arc::clone(&oversized);
                // When the backend resolves first, the outer `select!`
                // notifies the reader, which halts the recv half
                // (STOP_SENDING + H3_NO_ERROR) and exits. Without this,
                // dropping `reader_future` would close the mpsc sender
                // mid-stream — reqwest surfaces it as a connection error
                // AND the H3 recv half is left dangling, which the peer
                // observes as RESET_STREAM(0x0).
                let halt_notify = Arc::new(tokio::sync::Notify::new());
                let reader_halt = Arc::clone(&halt_notify);
                // The reader_future loops on (halt | recv_data). After it
                // receives a chunk it has to push it through the bounded mpsc
                // — and that `tx.send().await` is its own await point that
                // does NOT observe `halt_notify`. If the backend wins the
                // race while the channel is full (reqwest already saw the
                // response and stopped draining), the reader stays parked in
                // tx.send(); the outer drain + halt timeouts elapse without
                // progress and `reader_future` is dropped. To make sure the
                // halt is observable in that backpressure window, every
                // tx.send() is wrapped in its own select against
                // `reader_halt.notified()`. The unconditional
                // `halt_request_body` call after the bridge (below) is the
                // final safety net for any await that remains uncancellable.
                let reader_finished_for_reader = Arc::clone(&reader_finished);
                let reader_done_notify_for_reader = Arc::clone(&reader_done_notify);
                let reader_write_timed_out = Arc::clone(&write_timed_out);
                let reader_transport_consuming = Arc::clone(&transport_consuming);
                let reader_write_timeout_ms = dispatch_proxy.backend_write_timeout_ms;
                // Capture STOP_SENDING before the reader borrows the stream.
                // The future is `'static` and does not hold `&mut` on either
                // half, so the upload pump can keep polling recv_data.
                // Set by the response-cancellation watcher when a peer
                // `STOP_SENDING` ended the wait (issue #6772).
                let response_stop_sending = AtomicBool::new(false);
                let stream_cancelled = crate::http3::stream_util::peer_response_cancelled(
                    crate::http3::stream_util::peer_response_stopped(stream),
                    &response_stop_sending,
                );
                let reader_reset_flag = Arc::clone(&reader_peer_reset);
                // Set by the reader beside `reader_reset_flag` with the
                // classified cause of its failed read, so the terminal can tell
                // a client abort (`499`) from malformed input (`400`) and the
                // gateway's own close (`503`, issue #6772). A borrowed local:
                // the reader runs on this task.
                let reader_upload_failure = AtomicU8::new(PLAIN_READER_OK);
                // Set while the reader waits on the client's next DATA frame.
                // With the bridge drained, a
                // response-header bound that fires then fired on the client.
                // A borrowed local: the reader runs on this task.
                let reader_awaiting_client = AtomicBool::new(false);
                // gRPC request-message accounting for the streamed upload, read
                // in its own framing: a pass-through gRPC-Web upload counts its
                // decoded message frames, never its trailer frame or its
                // `grpc-web-text` base64 (#5819).
                let mut reader_grpc_tap =
                    crate::plugins::grpc_web::request_stream_grpc_message_tap(ctx);
                // The client's declared `content-length`: DATA that does not add
                // up to it is malformed and must not reach the backend as a
                // complete upload (RFC 9114 §4.1.2, issue #7679).
                let mut reader_declared_length =
                    crate::http3::stream_util::H3RequestBodyLength::new(
                        ctx.h3_wire_request_content_length(),
                    );
                let reader_future = async {
                    let finish_reader = || {
                        reader_finished_for_reader.store(true, Ordering::Release);
                        reader_done_notify_for_reader.notify_waiters();
                    };
                    // Configured vs ARMED: the bound exists as soon as the
                    // operator sets it, but it only starts once reqwest has
                    // begun consuming this body (issue #4074). Constructed only
                    // when configured, so the disabled path allocates no timer
                    // state and reads no clock.
                    let write_timeout_configured = reader_write_timeout_ms > 0;
                    let write_deadline = write_timeout_configured.then(|| {
                        tokio::time::sleep(Duration::from_millis(reader_write_timeout_ms))
                    });
                    tokio::pin!(write_deadline);
                    let mut total: usize = 0;
                    loop {
                        reader_awaiting_client.store(true, Ordering::Release);
                        tokio::select! {
                            biased;
                            _ = reader_halt.notified() => {
                                crate::http3::stream_util::halt_request_body(stream);
                                finish_reader();
                                return;
                            }
                            chunk = stream.recv_data() => {
                                reader_awaiting_client.store(false, Ordering::Release);
                                match chunk {
                                    Ok(Some(mut chunk)) => {
                                        let len = chunk.remaining();
                                        // Before the chunk is handed on: an
                                        // overrun of the declared length is
                                        // malformed. The body stream then ends
                                        // with an error, so the backend upload
                                        // is aborted, never completed.
                                        if reader_declared_length.on_data(len).is_err() {
                                            crate::http3::stream_util::refuse_malformed_request_body(
                                                stream,
                                            );
                                            reader_upload_failure
                                                .store(PLAIN_READER_MALFORMED, Ordering::Release);
                                            reader_reset_flag.store(true, Ordering::Release);
                                            finish_reader();
                                            return;
                                        }
                                        if max_req_bytes > 0 && total + len > max_req_bytes {
                                            reader_oversized.store(true, Ordering::Relaxed);
                                            crate::http3::stream_util::halt_request_body(stream);
                                            tokio::select! {
                                                biased;
                                                _ = reader_halt.notified() => {}
                                                _ = tx.send(Err(std::io::Error::new(
                                                    std::io::ErrorKind::InvalidData,
                                                    "request body exceeds max_request_body_size_bytes",
                                                ))) => {}
                                            }
                                            finish_reader();
                                            return;
                                        }
                                        total += len;
                                        reader_bytes.store(total as u64, Ordering::Relaxed);
                                        // `Buf::copy_to_bytes` is zero-copy when the
                                        // underlying buffer is already `bytes::Bytes`
                                        // (always true with h3-quinn). Mirrors the
                                        // pattern used by the native H3 backend pool
                                        // in `src/http3/client.rs`.
                                        let body_bytes = chunk.copy_to_bytes(len);
                                        // A refcount bump, only when the metric is
                                        // observed: the send moves the buffer, and a
                                        // message counts only once it is handed on.
                                        let metric_data =
                                            reader_grpc_tap.as_ref().map(|_| body_bytes.clone());
                                        let write_timeout_active = write_timeout_configured
                                            && reader_transport_consuming.load(Ordering::Acquire);
                                        if write_timeout_active
                                            && let Some(deadline) =
                                                write_deadline.as_mut().as_pin_mut()
                                        {
                                            deadline.reset(
                                                tokio::time::Instant::now()
                                                    + Duration::from_millis(
                                                        reader_write_timeout_ms,
                                                    ),
                                            );
                                        }
                                        let send_outcome = tokio::select! {
                                            biased;
                                            _ = reader_halt.notified() => {
                                                crate::http3::stream_util::halt_request_body(stream);
                                                finish_reader();
                                                return;
                                            }
                                            _ = optional_sleep_elapsed(
                                                write_deadline.as_mut(),
                                            ), if write_timeout_active => {
                                                reader_write_timed_out
                                                    .store(true, Ordering::Release);
                                                crate::http3::stream_util::halt_request_body(
                                                    stream,
                                                );
                                                finish_reader();
                                                return;
                                            }
                                            res = tx.send(Ok(body_bytes)) => res,
                                        };
                                        if send_outcome.is_err() {
                                            finish_reader();
                                            return;
                                        }
                                        if let (Some(tap), Some(metric_data)) =
                                            (reader_grpc_tap.as_mut(), metric_data.as_ref())
                                        {
                                            tap.push(metric_data);
                                        }
                                    }
                                    Ok(None) => {
                                        // `recv_data` also ends at a trailer
                                        // section, which ends the body but not
                                        // the request stream. Read on to the
                                        // stream's own end before the body may
                                        // end cleanly, so a reset or a lost
                                        // connection after the trailers aborts
                                        // the backend upload instead of
                                        // completing it (issue #6022).
                                        // `recv_trailers` waits for the FIN and
                                        // refuses any known frame after the
                                        // trailers, an empty DATA frame or a
                                        // second HEADERS frame included (RFC
                                        // 9114 §4.1), so those abort it too.
                                        // The trailers themselves are not
                                        // forwarded. After a clean FIN this
                                        // returns at once.
                                        //
                                        // The DATA frames have ended first: a
                                        // body short of its declared length is
                                        // malformed (issue #7679).
                                        if reader_declared_length.on_end().is_err() {
                                            crate::http3::stream_util::refuse_malformed_request_body(
                                                stream,
                                            );
                                            reader_upload_failure
                                                .store(PLAIN_READER_MALFORMED, Ordering::Release);
                                            reader_reset_flag.store(true, Ordering::Release);
                                            finish_reader();
                                            return;
                                        }
                                        // Still the client's upload: the
                                        // backend body has not ended yet.
                                        reader_awaiting_client.store(true, Ordering::Release);
                                        let end = tokio::select! {
                                            biased;
                                            _ = reader_halt.notified() => {
                                                crate::http3::stream_util::halt_request_body(stream);
                                                finish_reader();
                                                return;
                                            }
                                            end = stream.recv_trailers() => end,
                                        };
                                        reader_awaiting_client.store(false, Ordering::Release);
                                        if let Err(error) = &end {
                                            reader_upload_failure.store(
                                                plain_reader_failure_code(error),
                                                Ordering::Release,
                                            );
                                        }
                                        if end.is_err() {
                                            reader_reset_flag.store(true, Ordering::Release);
                                        }
                                        finish_reader();
                                        return;
                                    }
                                    Err(error) => {
                                        // Request-stream reset/termination while
                                        // headers are still outstanding is
                                        // downstream cancellation, not a
                                        // backend body error. The flag also
                                        // makes the body stream end with an
                                        // error, so the backend upload is
                                        // aborted rather than cleanly ended.
                                        // The cause is classified positively
                                        // (issue #6772).
                                        reader_upload_failure.store(
                                            plain_reader_failure_code(&error),
                                            Ordering::Release,
                                        );
                                        reader_reset_flag.store(true, Ordering::Release);
                                        finish_reader();
                                        return;
                                    }
                                }
                            }
                        }
                    }
                };

                // Race resolution: the reader_future MUST stay polled until
                // it exits cleanly, otherwise dropping it closes the mpsc
                // sender mid-stream and reqwest surfaces the aborted body as
                // a connection error — AND the H3 recv half is left
                // dangling, which the peer observes as RESET_STREAM(0x0).
                // When the backend resolves first (common for early errors
                // and small 2xx responses while the client is still
                // uploading) we notify the reader so it halts the recv
                // half itself and exits naturally. A short grace deadline
                // caps the time we wait for the reader after the backend
                // has already answered.
                //
                // The drain budget only applies on backend success — error
                // responses (Bad Gateway, transport failure) halt
                // immediately, matching the explicit ferrum.conf promise
                // for FERRUM_H3_REQUEST_BODY_DRAIN_MS.
                let drain_ms = state.env_config.h3_request_body_drain_ms;
                // Authorization lifetime for this admitted upload (issue #3815).
                // Composed ONCE with the client's optional RPC deadline so a
                // strictly earlier grpc-timeout keeps its own terminal when the
                // task wakes after both instants. Response headers are NOT
                // committed in this phase, so the protocol-correct authorization
                // terminal is a fixed `401`.
                let mut upload_auth_expired: Option<
                    crate::proxy::auth_lifetime::StreamAuthTermination,
                > = None;
                let mut header_wait_expired = false;
                // Snapshotted where the header bound fires, before the reader
                // is halted.
                let mut client_upload_stalled_at_header_expiry = false;
                let client_upload_stalled_now = || {
                    reader_awaiting_client.load(Ordering::Acquire)
                        && tx.capacity() == tx.max_capacity()
                        && transport_waiting.load(Ordering::Acquire)
                };
                let mut backend_write_watermark_expired = false;
                // Whether the composed bound fired after the upload was handed
                // to the backend, where a gRPC-Web route attempt budget (#5646)
                // expiry is charged to it.
                let mut upload_deadline_after_handoff = false;
                // Set by every pre-header terminal that leaves the request-body
                // reader running. The halt sequence itself is hoisted BELOW the
                // loop so it exists once rather than once per arm: this
                // dispatcher's state machine is already the largest on the H3
                // path, and a debug/coverage build overflows a tokio worker
                // stack if each terminal carries its own copy of the
                // `timeout(.., &mut reader_future)` await.
                let mut halt_reader_after_loop = false;
                // Set by every pre-header terminal that is not a backend
                // response: the gateway gave up on the request, so the upload
                // must not end cleanly at the backend (issue #6022). Applied
                // once, with the halt below. The halt after an early successful
                // backend response leaves it unset: that body ends cleanly,
                // because erroring it would cut the HTTP/1.1 response the
                // backend has already committed.
                let mut abort_backend_upload = false;
                let peer_signal = ctx.peer_connection.clone();
                let mut peer_gone = peer_signal
                    .as_ref()
                    .is_some_and(crate::plugins::PeerConnectionSignal::is_closed);
                // No await separates this check from the refusal it decides.
                let upload_bound_elapsed = plain_write_bound
                    .deadline()
                    .is_some_and(|at| tokio::time::Instant::now() >= at);
                let send_result = if upload_bound_elapsed {
                    upload_auth_expired = plain_write_bound.expired_authorization();
                    drop(pending_slot.take());
                    drop(send_future);
                    drop(reader_future);
                    None
                } else {
                    tokio::pin!(send_future);
                    // Polled in the attempt's scope, which hands the attempt to
                    // the backend.
                    let mut send_future = attempt_span.scope(send_future);
                    tokio::pin!(reader_future);
                    let upload_deadline_at = plain_write_bound.deadline();
                    let upload_deadline_active = upload_deadline_at.is_some();
                    let upload_deadline =
                        tokio::time::sleep_until(upload_deadline_at.unwrap_or_else(|| {
                            tokio::time::Instant::now() + Duration::from_secs(86_400)
                        }));
                    tokio::pin!(upload_deadline);
                    tokio::pin!(stream_cancelled);
                    // The streamed upload is handed to the backend here, so the
                    // matched route rule's attempt budget (#5646) starts now.
                    // It and the route's total deadline end the response-head
                    // wait exactly like the operator's header bound: a `504`
                    // charged to this backend (this arm never retries).
                    route_attempt_deadline = route.start_attempt();
                    let operator_header_wait_at =
                        absolute_response_header_read_bound(dispatch_proxy.backend_read_timeout_ms);
                    let header_wait_at = crate::proxy::earliest_deadline(
                        operator_header_wait_at,
                        route.body_deadline(route_attempt_deadline),
                    );
                    let header_wait_active = header_wait_at.is_some();
                    // Only the operator's read bound, strictly earlier than the
                    // route's attempt / total budget, may settle as the
                    // client's stalled upload. A route
                    // budget keeps its charged `504` contract (#5646).
                    let operator_owns_header_wait = match (
                        operator_header_wait_at,
                        route.body_deadline(route_attempt_deadline),
                    ) {
                        (Some(operator), Some(route_bound)) => operator < route_bound,
                        (Some(_), None) => true,
                        (None, _) => false,
                    };
                    // Built only when a bound is live: no timer at all on the
                    // operator's `0` opt-out without a route deadline (issue
                    // #4074).
                    let header_wait = header_wait_at.map(tokio::time::sleep_until);
                    tokio::pin!(header_wait);
                    let peer_closed = async {
                        if let Some(signal) = peer_signal.as_ref() {
                            signal.closed().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    };
                    tokio::pin!(peer_closed);
                    let mut reader_done = false;
                    let mut send_done = false;
                    let resolved = loop {
                        tokio::select! {
                            biased;
                            // The captured earliest bound is FIRST so an already-
                            // elapsed or exactly-tied deadline wins over a ready
                            // backend response. Attribution comes from the
                            // composition, not from arm order between two sleeps.
                            _ = &mut upload_deadline, if upload_deadline_active => {
                                drop(pending_slot.take());
                                abort_backend_upload = true;
                                // Both timers can be ready on a late wake: the
                                // strictly earlier header bound keeps its own
                                // terminal (issue #6976).
                                if crate::proxy::elapsed_owning_bound(
                                    upload_deadline_at,
                                    header_wait_at,
                                    tokio::time::Instant::now(),
                                ) == Some(crate::proxy::OwningBound::ResponseHeader)
                                {
                                    header_wait_expired = true;
                                    client_upload_stalled_at_header_expiry = operator_owns_header_wait
                                        && !reader_done
                                        && client_upload_stalled_now();
                                    halt_reader_after_loop = true;
                                    break None;
                                }
                                upload_auth_expired = plain_write_bound.expired_authorization();
                                upload_deadline_after_handoff = true;
                                break None;
                            }
                            _ = optional_sleep_elapsed(header_wait.as_mut()), if header_wait_active => {
                                drop(pending_slot.take());
                                abort_backend_upload = true;
                                // A strictly earlier elapsed write bound keeps its
                                // own terminal, whichever timer fired first (issue
                                // #6976).
                                if crate::proxy::elapsed_owning_bound(
                                    upload_deadline_at,
                                    header_wait_at,
                                    tokio::time::Instant::now(),
                                ) == Some(crate::proxy::OwningBound::Dispatch)
                                {
                                    upload_auth_expired = plain_write_bound.expired_authorization();
                                    upload_deadline_after_handoff = true;
                                    break None;
                                }
                                header_wait_expired = true;
                                client_upload_stalled_at_header_expiry = operator_owns_header_wait
                                    && !reader_done
                                    && client_upload_stalled_now();
                                halt_reader_after_loop = true;
                                break None;
                            }
                            // STOP_SENDING on the response, or the connection
                            // lost: either can win this biased race before the
                            // reader sees its own read error.
                            _ = &mut stream_cancelled => {
                                drop(pending_slot.take());
                                peer_gone = true;
                                halt_reader_after_loop = true;
                                abort_backend_upload = true;
                                break None;
                            }
                            _ = &mut peer_closed => {
                                drop(pending_slot.take());
                                peer_gone = true;
                                abort_backend_upload = true;
                                break None;
                            }
                            result = &mut send_future => {
                                // The instant `send()` was observed, before the
                                // reader drain/halt below can await: a failure
                                // ready before a bound stays the backend's
                                // (issue #6976).
                                let observed_at = tokio::time::Instant::now();
                                // Judged before the reader is drained or
                                // halted below.
                                let client_upload_stalled_at_send =
                                    operator_owns_header_wait
                                        && !reader_done
                                        && client_upload_stalled_now();
                                send_done = true;
                                drop(pending_slot.take());
                                if !reader_done {
                                    let backend_succeeded = result.is_ok();
                                    if backend_succeeded && drain_ms > 0 {
                                        let drain_deadline = Duration::from_millis(drain_ms);
                                        if let Ok(()) =
                                            tokio::time::timeout(drain_deadline, &mut reader_future)
                                                .await
                                        {
                                            reader_done = true;
                                        }
                                    }
                                    if !reader_done {
                                        halt_notify.notify_one();
                                        let halt_deadline = Duration::from_millis(100);
                                        // A completed reader must never be polled
                                        // again by the post-loop halt.
                                        if tokio::time::timeout(halt_deadline, &mut reader_future)
                                            .await
                                            .is_ok()
                                        {
                                            reader_done = true;
                                        }
                                    }
                                }
                                // Biased select checks send_future before
                                // reader_future. A recv_data() error sets
                                // reader_peer_reset and drops the body sender,
                                // which can make send() ready (error or early
                                // backend response) in the same poll. Honor the
                                // flag before classifying a backend outcome.
                                if reader_peer_reset.load(Ordering::Acquire) {
                                    peer_gone = true;
                                    break None;
                                }
                                // Same ordering hazard for the write watermark:
                                // the reader's `TimedOut` bridge item can make
                                // send() ready with a transport error in the
                                // same poll. The gateway ended that upload, so
                                // the terminal is the watermark's 504, not
                                // whatever class the resulting reqwest error
                                // happens to map to (#4055). A SUCCESSFUL
                                // response still wins — the backend answered.
                                if result.is_err() && write_timed_out.load(Ordering::Acquire) {
                                    backend_write_watermark_expired = true;
                                    break None;
                                }
                                // A backend failure observed at/after a bound is
                                // that bound, exactly as its timer arm settles it
                                // (issue #6976). A SUCCESSFUL response still wins.
                                // An oversized upload keeps its `413` (issue #6976).
                                if result.is_err() && !oversized.load(Ordering::Relaxed) {
                                    match crate::proxy::elapsed_owning_bound(
                                        upload_deadline_at,
                                        header_wait_at,
                                        observed_at,
                                    ) {
                                        Some(crate::proxy::OwningBound::Dispatch) => {
                                            upload_auth_expired =
                                                plain_write_bound.expired_authorization();
                                            upload_deadline_after_handoff = true;
                                            abort_backend_upload = true;
                                            break None;
                                        }
                                        // The reader was already halted above.
                                        Some(crate::proxy::OwningBound::ResponseHeader) => {
                                            header_wait_expired = true;
                                            client_upload_stalled_at_header_expiry =
                                                client_upload_stalled_at_send;
                                            abort_backend_upload = true;
                                            break None;
                                        }
                                        None => {}
                                    }
                                }
                                break Some(result);
                            }
                            _ = &mut reader_future, if !reader_done => {
                                reader_done = true;
                                if reader_peer_reset.load(Ordering::Acquire) {
                                    drop(pending_slot.take());
                                    peer_gone = true;
                                    break None;
                                }
                                // The reader gave up handing the client upload
                                // to reqwest for `backend_write_timeout_ms`
                                // (#4055). It queued a `TimedOut` item on the
                                // bridge, but reqwest's connection task is
                                // parked on socket writability — the exact
                                // state a backend that never reads puts it in —
                                // so it will not poll the body stream to see
                                // it. End the exchange on the write watermark
                                // here instead of running on to whatever
                                // `backend_read_timeout_ms` happens to be.
                                if write_timed_out.load(Ordering::Acquire) {
                                    drop(pending_slot.take());
                                    backend_write_watermark_expired = true;
                                    break None;
                                }
                            }
                        }
                    };
                    // Published before the halt and while `send_future` is
                    // still alive, so the body stream ends with an error rather
                    // than the clean end the halted reader's finish would give
                    // it, whichever hyper task polls it next.
                    if abort_backend_upload {
                        reader_peer_reset.store(true, Ordering::Release);
                        reader_done_notify.notify_waiters();
                    }
                    if reader_peer_reset.load(Ordering::Acquire) {
                        debug_plain_upload_aborted_before_response(
                            transport_consuming.load(Ordering::Acquire),
                        );
                    }
                    // The one halt sequence shared by every pre-header terminal
                    // that left the reader running. `halt_notify` makes the
                    // reader stop the recv half itself (STOP_SENDING +
                    // H3_NO_ERROR) rather than having its future dropped, which
                    // the peer would see as RESET_STREAM(0x0).
                    if halt_reader_after_loop && !reader_done {
                        halt_notify.notify_one();
                        let halt_deadline = Duration::from_millis(100);
                        let _ = tokio::time::timeout(halt_deadline, &mut reader_future).await;
                    }
                    // Publishing an abort only wakes the body consumer. Keep
                    // the exchange alive while hyper consumes that terminal:
                    // dropping the response future in this same poll can win
                    // the cancellation race before the body error is polled,
                    // leaving a partial HTTP/1 request open at the backend.
                    // This is teardown only: never accept its response, never
                    // poll a completed send twice, and bound a stalled peer.
                    if !send_done
                        && (reader_peer_reset.load(Ordering::Acquire)
                            || write_timed_out.load(Ordering::Acquire))
                    {
                        let abort_grace = Duration::from_millis(100);
                        let _ = tokio::time::timeout(abort_grace, &mut send_future).await;
                    }
                    resolved
                };
                // Final safety net: regardless of how the reader exited
                // (notified, naturally, oversized, recv error, or dropped
                // because the halt_notify never reached an uncancellable
                // await), call STOP_SENDING on the recv half before any
                // success path proceeds to write the response. Without
                // this, a reader parked in `tx.send()` under backpressure
                // would have its future dropped after the halt deadline
                // and the recv half would surface as RESET_STREAM(0x0) on
                // the wire — the exact failure mode this PR removes from
                // the early-response paths. STOP_SENDING is idempotent in
                // h3-quinn (subsequent calls return ClosedStream which is
                // ignored), so any inner halts already issued by the
                // reader cost only one extra frame.
                crate::http3::stream_util::halt_request_body(stream);
                let bytes_sent = bytes_read.load(Ordering::Relaxed);
                // Every way this attempt can end, classified before anything
                // acts on it, so it is recorded at ONE point below (issue
                // #5875) and then handled exactly as before.
                let attempt_end = match send_result {
                    Some(result) if oversized.load(Ordering::Relaxed) => {
                        PlainAttemptEnd::UploadTooLarge(result)
                    }
                    Some(result) => PlainAttemptEnd::Settled(result.map_err(|error| {
                        PlainExchangeFailure::new(state, proxy, current_target.as_deref(), error)
                    })),
                    None => match upload_auth_expired {
                        Some(termination) => PlainAttemptEnd::AuthorizationExpired(termination),
                        None if backend_write_watermark_expired => PlainAttemptEnd::WriteWatermark,
                        None if header_wait_expired => PlainAttemptEnd::HeaderTimeout,
                        None if peer_gone => PlainAttemptEnd::PeerGone,
                        None => PlainAttemptEnd::GrpcWebDeadline {
                            handed_off: upload_deadline_after_handoff,
                        },
                    },
                };
                // The attempt's one record point. An upload refused because the
                // composed bound had already ended was never handed to the
                // backend, so no attempt is recorded for it.
                if !upload_bound_elapsed {
                    attempt_end.record_after_header_bound(
                        ctx,
                        client_upload_stalled_at_header_expiry && !backend_write_watermark_expired,
                    );
                }
                // Each terminal arm below that owns no payload ends `attempt_end`
                // first, so the terminal's await does not carry it in this
                // already-large coroutine.
                let send_result = match attempt_end {
                    PlainAttemptEnd::Settled(send_result) => send_result,
                    // The authorization bound fired before any response header
                    // was committed, so the terminal is a fixed `401` — the
                    // pre-commitment case in issue #3815 — not the gRPC-Web
                    // client-deadline terminal below. The body is a compiled-in
                    // literal: no expiry value, claim, subject, certificate
                    // field, or provider detail reaches the client.
                    PlainAttemptEnd::AuthorizationExpired(termination) => {
                        drop(attempt_end);
                        ctx.record_authorization_termination_once(
                            termination,
                            crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
                        );
                        record_cross_protocol_backend_admission_outcome(
                            &mut backend_admission_permits,
                            401,
                            false,
                            Some(ErrorClass::ClientDisconnect),
                            backend_admission_start.elapsed(),
                        );
                        record_backend_outcome_no_conn_end(
                            state,
                            proxy,
                            &epoch.load_balancer,
                            upstream_balancer,
                            current_target.as_deref(),
                            current_cb_target_key.as_deref(),
                            401,
                            false,
                            Some(ErrorClass::ClientDisconnect),
                            cb_probe.settle(),
                            false,
                            backend_start.elapsed(),
                        );
                        return write_plain_authorization_expired_terminal(
                            stream,
                            ctx,
                            backend_start,
                            bytes_sent,
                        )
                        .await;
                    }
                    PlainAttemptEnd::HeaderTimeout | PlainAttemptEnd::WriteWatermark => {
                        drop(attempt_end);
                        // One macro, two attributions. At `opt-level = 0` each
                        // `warn!` invocation is its own set of allocas in this
                        // already-oversized coroutine, so the branch picks
                        // fields rather than duplicating the site.
                        let (watermark, watermark_ms) = if backend_write_watermark_expired {
                            (
                                "backend_write_timeout_ms",
                                dispatch_proxy.backend_write_timeout_ms,
                            )
                        } else {
                            (
                                "backend_read_timeout_ms",
                                dispatch_proxy.backend_read_timeout_ms,
                            )
                        };
                        // A header bound that fired on the client's own
                        // unfinished upload is logged at DEBUG by the `408`
                        // writer, like the other dispatchers' client stalls.
                        if backend_write_watermark_expired
                            || !client_upload_stalled_at_header_expiry
                        {
                            warn!(
                                proxy_id = %proxy.id,
                                watermark,
                                watermark_ms,
                                "cross-protocol H3 to HTTP: per-direction watermark expired before response headers"
                            );
                        }
                        return write_plain_backend_timeout_terminal(
                            stream,
                            ctx,
                            &mut backend_admission_permits,
                            PlainBackendTimeoutTerminalCtx {
                                state,
                                proxy,
                                epoch,
                                upstream_balancer,
                                current_target: current_target.as_deref(),
                                cb_target_key: current_cb_target_key.as_deref(),
                                cb_probe,
                                backend_start,
                                backend_admission_elapsed: backend_admission_start.elapsed(),
                                bytes_sent,
                                current_url: &current_url,
                                plugins,
                                client_upload_stalled: client_upload_stalled_at_header_expiry
                                    && !backend_write_watermark_expired,
                            },
                        )
                        .await;
                    }
                    PlainAttemptEnd::PeerGone => {
                        drop(attempt_end);
                        let cause = PlainPeerGone::from_reader(
                            reader_upload_failure.load(Ordering::Acquire),
                            response_stop_sending.load(Ordering::Acquire),
                            ctx.peer_connection.as_ref(),
                        );
                        // Nothing is written either way: the response direction
                        // is reset, never finished.
                        cause.reset_response(stream);
                        return Ok(plain_peer_gone_before_response_headers(
                            PlainPeerGoneBeforeResponseHeadersCtx {
                                state,
                                proxy,
                                epoch,
                                upstream_balancer,
                                current_target: current_target.as_ref(),
                                cb_target_key: current_cb_target_key.as_deref(),
                                cb_probe,
                                backend_start,
                                backend_admission_permits: &mut backend_admission_permits,
                                backend_admission_elapsed: backend_admission_start.elapsed(),
                                bytes_sent,
                                current_url: &current_url,
                                response_streamed: true,
                                cause,
                            },
                        ));
                    }
                    PlainAttemptEnd::GrpcWebDeadline { handed_off } => {
                        drop(attempt_end);
                        let charged = if handed_off {
                            record_plain_grpc_web_deadline_after_handoff(
                                ctx,
                                state,
                                epoch,
                                proxy,
                                upstream_balancer,
                                current_target.as_deref(),
                                current_cb_target_key.as_deref(),
                                cb_probe,
                                backend_start,
                                &mut backend_admission_permits,
                                backend_admission_start.elapsed(),
                            )
                        } else {
                            record_plain_grpc_web_client_deadline(
                                state,
                                epoch,
                                proxy,
                                upstream_balancer,
                                current_target.as_deref(),
                                current_cb_target_key.as_deref(),
                                cb_probe,
                                backend_start,
                                &mut backend_admission_permits,
                                backend_admission_start.elapsed(),
                            );
                            None
                        };
                        return write_plain_grpc_web_deadline_after_handoff(
                            stream,
                            plugins,
                            ctx,
                            response_committed_plugins,
                            initial_response_header_policy_plugins,
                            backend_start,
                            bytes_sent,
                            &current_url,
                            charged,
                            None,
                        )
                        .await;
                    }
                    // The backend's result is discarded with the upload.
                    PlainAttemptEnd::UploadTooLarge(discarded) => {
                        drop(discarded);
                        record_cross_protocol_backend_admission_outcome(
                            &mut backend_admission_permits,
                            413,
                            false,
                            Some(ErrorClass::ClientDisconnect),
                            backend_admission_start.elapsed(),
                        );
                        record_backend_outcome_no_conn_end(
                            state,
                            proxy,
                            &epoch.load_balancer,
                            upstream_balancer,
                            current_target.as_deref(),
                            current_cb_target_key.as_deref(),
                            413,
                            false,
                            Some(ErrorClass::RequestBodyTooLarge),
                            cb_probe.settle(),
                            false,
                            backend_start.elapsed(),
                        );
                        // Release the settled backend attempt's least-connections
                        // guard before awaiting the client terminal write.
                        drop(lb_connection_guard.take());
                        return boxed_write_plain_gateway_error_terminal(
                            stream,
                            plugins,
                            ctx,
                            StatusCode::PAYLOAD_TOO_LARGE,
                            Bytes::from_static(br#"{"error":"Request body exceeds maximum size"}"#),
                            false,
                            true,
                            crate::diagnostic_ref::REQUEST_BODY_REFUSED_DURING_DISPATCH_PHASE,
                            backend_start,
                            bytes_sent,
                        )
                        .await;
                    }
                };

                match send_result {
                    Ok(response) => (
                        PlainBridgeResponse::Reqwest(response),
                        bytes_sent,
                        backend_admission_permits,
                        backend_admission_start.elapsed(),
                    ),
                    Err(e) => {
                        let final_backend_resolved_ip = resolve_cross_protocol_backend_ip(
                            state,
                            proxy,
                            current_target.as_deref(),
                        )
                        .await;
                        let attempt_result = reqwest_error_response_for_cross_protocol(
                            state,
                            &e,
                            final_backend_resolved_ip.clone(),
                        );
                        crate::proxy::https_to_plaintext::maybe_warn_https_to_plaintext_backend(
                            proxy,
                            &current_url,
                            &e.error,
                        );
                        record_cross_protocol_backend_admission_outcome(
                            &mut backend_admission_permits,
                            attempt_result.status_code,
                            attempt_result.connection_error,
                            attempt_result.error_class,
                            backend_admission_start.elapsed(),
                        );
                        warn!(
                            proxy_id = %proxy.id,
                            error = %e,
                            class = ?attempt_result.error_class,
                            "cross-protocol H3→HTTP: backend request failed"
                        );
                        record_backend_outcome_no_conn_end(
                            state,
                            proxy,
                            &epoch.load_balancer,
                            upstream_balancer,
                            current_target.as_deref(),
                            current_cb_target_key.as_deref(),
                            attempt_result.status_code,
                            attempt_result.connection_error,
                            attempt_result.error_class,
                            cb_probe.settle(),
                            false,
                            backend_start.elapsed(),
                        );
                        let mut outcome = write_classified_backend_dispatch_error(
                            stream,
                            plugins,
                            ctx,
                            &attempt_result,
                            backend_start,
                            bytes_sent,
                        )
                        .await?;
                        outcome.backend_target = Some(strip_query_from_backend_url(&current_url));
                        return Ok(outcome);
                    }
                }
            }
        };

    let response_via = match &response {
        PlainBridgeResponse::Reqwest(response) => {
            crate::proxy::via_header_for_inbound_version(state, response.version()).as_deref()
        }
        PlainBridgeResponse::Collected(collected) => {
            crate::proxy::via_header_for_inbound_version(state, collected.version).as_deref()
        }
        // Preserve the shared H1/H2 buffered-response convention for mesh
        // dispatches whose retained response no longer carries a wire version.
        PlainBridgeResponse::MeshBuffered(_) => state.via_header_http11.as_deref(),
    };

    // Both dispatch arms converge on one client-facing pipeline. `terminal_*`
    // carries the mesh dispatch's backend classification so passive health,
    // admission, and the transaction record still see what the mesh transport
    // reported; a reqwest response reaching here already succeeded, so its
    // classification is the previous unconditional `false` / `None`.
    let (
        body_source,
        status,
        mut response_headers,
        terminal_connection_error,
        terminal_error_class,
        mesh_backend_resolved_ip,
    ) = match response {
        PlainBridgeResponse::Reqwest(response) => {
            let status = response.status().as_u16();
            let response_headers = collect_reqwest_response_headers(&response);
            (
                PlainBridgeBodySource::Reqwest(response),
                status,
                response_headers,
                false,
                None,
                None,
            )
        }
        PlainBridgeResponse::MeshBuffered(mesh) => {
            let PlainBridgeMeshResponse {
                status,
                headers,
                body,
                connection_error,
                error_class,
                backend_resolved_ip,
            } = mesh;
            (
                PlainBridgeBodySource::MeshBuffered(body),
                status,
                headers,
                connection_error,
                error_class,
                backend_resolved_ip,
            )
        }
        // Collected inside its attempt (#5738); the head succeeded like a live
        // reqwest response, and any collection failure is still in `body`.
        PlainBridgeResponse::Collected(collected) => (
            PlainBridgeBodySource::Collected(collected.body),
            collected.status,
            collected.headers,
            false,
            None,
            None,
        ),
    };
    let final_backend_resolved_ip = match mesh_backend_resolved_ip {
        Some(resolved_ip) => Some(resolved_ip),
        None => resolve_cross_protocol_backend_ip(state, proxy, current_target.as_deref()).await,
    };

    // Content-Length fast-path limit (mirrors the H3 pool path). Parsed per
    // comma-folded member so a repeated identical declaration is honored rather
    // than skipping this reject (`GHSA-xrfj-852f-645j`).
    if let Some(len) = crate::proxy::declared_response_length_exceeds_limit(
        method,
        status,
        &response_headers,
        effective_max_response_body_size_bytes,
    ) {
        let terminal_backend_failure = terminal_connection_error || terminal_error_class.is_some();
        warn!(
            proxy_id = %proxy.id,
            response_body_bytes = len,
            max_response_body_size_bytes = effective_max_response_body_size_bytes,
            "Cross-protocol backend response body exceeds configured size limit"
        );
        record_backend_outcome_no_conn_end(
            state,
            proxy,
            &epoch.load_balancer,
            upstream_balancer,
            current_target.as_deref(),
            current_cb_target_key.as_deref(),
            if terminal_backend_failure {
                status
            } else {
                502
            },
            terminal_connection_error,
            if terminal_backend_failure {
                terminal_error_class
            } else {
                None
            },
            cb_probe.settle(),
            false,
            backend_start.elapsed(),
        );
        record_cross_protocol_backend_admission_outcome(
            &mut backend_admission_permits,
            if terminal_backend_failure {
                status
            } else {
                502
            },
            terminal_connection_error,
            if terminal_backend_failure {
                terminal_error_class
            } else {
                Some(ErrorClass::ResponseBodyTooLarge)
            },
            backend_admission_elapsed,
        );
        // `after_proxy` has not run over this head: a gRPC-Web terminal is
        // decorated as a gateway error terminal (#5747). The writer adds the
        // HTTP/1.1 / HTTP/2 builder's token for the same refusal after those
        // hooks: not a connection error, so the `502` reads `backend_error`.
        let mut outcome = write_plain_gateway_error_terminal(
            stream,
            plugins,
            ctx,
            StatusCode::BAD_GATEWAY,
            Bytes::from_static(br#"{"error":"Backend response body exceeds maximum size"}"#),
            false,
            true,
            backend_start,
            bytes_sent,
        )
        .await?;
        outcome.backend_target = Some(strip_query_from_backend_url(&current_url));
        outcome.backend_resolved_ip = final_backend_resolved_ip.clone();
        outcome.connection_error = terminal_connection_error;
        outcome.error_class = terminal_error_class;
        outcome.body_error_class = Some(ErrorClass::ResponseBodyTooLarge);
        return Ok(outcome);
    }

    // Capture original response invariants before `after_proxy` rewrites the
    // headers below. On this H3 cross-protocol path the body is later either
    // streamed or buffered, so a response transformer that strips `Content-Range`
    // or `Cache-Control` ahead of compression would otherwise let compression
    // mislabel or rewrite a representation it must preserve.
    crate::http3::server::stamp_h3_original_response_metadata(ctx, status, &response_headers);

    // Refine the pre-header buffer/stream decision now that the content-type is
    // known — same downgrade the H1/H2 path applies. `inspect` mode buffers by
    // default (so a JSON response is inspected via `on_response_body`); this
    // downgrades only a response every active body plugin can release to the
    // windowed streaming path (see `plain_bridge_buffers_response`).
    //
    // Runs BEFORE `after_proxy`, exactly as the H1/H2 dispatch and the native
    // H3 refined path do, and over the same pristine backend header map the
    // stamp above captured. Refining afterwards asked the chain about a
    // representation the gateway itself had just relabelled: an `sse` instance
    // with `wrap_non_sse_responses` rewrites the `Content-Type` to
    // `text/event-stream` in `after_proxy` and then releases its own body
    // (nothing left to wrap in an already-SSE response), so the bytes streamed
    // out unframed under the event-stream label the wrap was supposed to fill.
    // A mesh-egress response is already fully retained, so it is pinned to the
    // buffered pipeline: there is no live body left to stream, and buffering is
    // the strictly more inspected of the two paths. A response collected inside
    // its attempt (#5738) was collected because this same decision buffers it.
    let should_buffer_response = match &body_source {
        PlainBridgeBodySource::MeshBuffered(_) | PlainBridgeBodySource::Collected(_) => true,
        PlainBridgeBodySource::Reqwest(_) => plain_bridge_buffers_response(
            proxy,
            plugins,
            ctx,
            method,
            route_retry_ceiling,
            current_target.as_deref(),
            should_buffer_response,
            status,
            &response_headers,
        ),
    };

    // Run `after_proxy` hooks so response-transformer, CORS, compression-
    // advertise, and other hooks that modify response headers see the
    // cross-protocol path. A rejection here cancels the backend response
    // before we buffer or stream the body — matches
    // `run_after_proxy_hooks` semantics in `proxy/mod.rs`. A body the retry
    // loop collected inside its attempt (#5738) is already read and is dropped
    // instead; the hooks still run exactly once, for the committed response.
    if !plugins.is_empty()
        && let Some(reject) =
            crate::proxy::run_after_proxy_hooks(plugins, ctx, status, &mut response_headers).await
    {
        record_backend_outcome_no_conn_end(
            state,
            proxy,
            &epoch.load_balancer,
            upstream_balancer,
            current_target.as_deref(),
            current_cb_target_key.as_deref(),
            status,
            terminal_connection_error,
            terminal_error_class,
            cb_probe.settle(),
            false,
            backend_start.elapsed(),
        );
        record_cross_protocol_backend_admission_outcome(
            &mut backend_admission_permits,
            status,
            terminal_connection_error,
            terminal_error_class,
            backend_admission_elapsed,
        );
        let reject_status =
            StatusCode::from_u16(reject.status_code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let (mut normalized, mut translated) =
            normalize_reject_for_client(ctx, reject_status, reject.body, &reject.headers, false);
        run_cross_protocol_reject_committed_hooks(
            response_committed_plugins,
            ctx,
            false,
            false,
            &mut normalized,
            &mut translated,
        )
        .await;
        let mut outcome = if let Some(translated) = translated {
            write_reject_with_headers(
                stream,
                StatusCode::OK,
                Bytes::from(translated.body),
                &translated.headers,
                backend_start,
                bytes_sent,
                RejectBodyDisposition::WireBody,
            )
            .await?
        } else {
            write_reject_with_headers(
                stream,
                normalized.http_status,
                normalized.body,
                &normalized.headers,
                backend_start,
                bytes_sent,
                normalized.body_disposition,
            )
            .await?
        };
        outcome.backend_target = Some(strip_query_from_backend_url(&current_url));
        outcome.backend_resolved_ip = final_backend_resolved_ip.clone();
        outcome.connection_error = terminal_connection_error;
        outcome.error_class = terminal_error_class;
        return Ok(outcome);
    }

    // Sticky session cookie injection — only runs if the LB selected a
    // sticky target.
    // `run_after_proxy_hooks` above already armed deadline provenance, so the
    // buffered variant can claim the affinity cookie as gateway-owned. The
    // buffered branch below hands this response to `response_committed` hooks
    // under `grpc_web_deadline_at`; a deadline rebuild there keeps gateway-owned
    // headers only, and an unrecorded cookie would be dropped.
    //
    // The binding decision is re-derived against `current_target`, the target
    // that actually produced this response: the retry loop above rotates it, and
    // every rotated candidate this bridge refuses to dial writes its refusal
    // straight to the stream and never reaches here. An honored cookie that
    // retry moved away from is reissued for the final backend.
    //
    // A route timeout `504` (#5646) — the mesh arm hands it here as a buffered
    // response — is gateway-authored: no backend answered within the rule's
    // deadline, so it names no served target and mints no affinity, exactly as
    // on the native path and in proxy core.
    let sticky_served_target = if crate::http3::route_deadline::total_expiry_recorded(route, ctx) {
        None
    } else {
        current_target.as_deref()
    };
    let sticky_reissue_target = crate::proxy::backend_dispatch::sticky_cookie_reissue_target(
        sticky_cookie_needed,
        upstream_target,
        sticky_served_target,
    );
    crate::http3::server::inject_sticky_cookie_with_deadline_provenance(
        ctx,
        epoch,
        proxy,
        sticky_reissue_target,
        sticky_reissue_target.is_some(),
        &mut response_headers,
    );

    if should_buffer_response {
        let mut response_status = status;
        // A mesh-egress response was retained by the mesh dispatch under the same
        // response-size ceiling and aggregate retention budget this collector
        // enforces, so it enters the plugin pipeline directly instead of being
        // re-collected.
        let collected_response_body = match body_source {
            PlainBridgeBodySource::MeshBuffered(body) => Ok(Ok(body)),
            PlainBridgeBodySource::Collected(body) => Ok(body),
            PlainBridgeBodySource::Reqwest(response) => {
                crate::plugins::await_grpc_deadline(
                    grpc_web_deadline_at,
                    collect_under_route_deadline(
                        ctx,
                        route,
                        route.body_deadline(route_attempt_deadline),
                        collect_reqwest_response_body_with_limit(
                            response,
                            effective_max_response_body_size_bytes,
                            proxy.backend_read_timeout_ms,
                        ),
                    ),
                )
                .await
            }
        };
        let mut response_body = match collected_response_body {
            Ok(Ok(body)) => body,
            Ok(Err((reject_status, error_body, error_class))) => {
                // `reject_status` distinguishes an origin-attributed refusal
                // (`502`) from an exhausted gateway retention budget (`503`);
                // outcome recording follows the same status so passive health
                // and admission see the classification actually returned.
                let reject_status_code =
                    StatusCode::from_u16(reject_status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
                record_backend_outcome_no_conn_end(
                    state,
                    proxy,
                    &epoch.load_balancer,
                    upstream_balancer,
                    current_target.as_deref(),
                    current_cb_target_key.as_deref(),
                    reject_status,
                    false,
                    error_class,
                    cb_probe.settle(),
                    false,
                    backend_start.elapsed(),
                );
                record_cross_protocol_backend_admission_outcome(
                    &mut backend_admission_permits,
                    reject_status,
                    error_class.is_some_and(|class| class != ErrorClass::ClientDisconnect),
                    error_class,
                    backend_admission_elapsed,
                );
                let mut reject_headers = plain_collect_failure_headers(ctx, reject_status);
                // `after_proxy` already decorated this head: a gRPC-Web terminal
                // carries its provenance-known gateway decorations (CORS)
                // instead of running the hooks a second time (#5747).
                if crate::plugins::grpc_web::client_uses_grpc_web(ctx) {
                    reject_headers = plain_grpc_web_gateway_error_after_head_headers(
                        ctx,
                        &response_headers,
                        reject_headers,
                    );
                }
                let mut outcome = write_plain_gateway_reject(
                    stream,
                    ctx,
                    reject_status_code,
                    bytes::Bytes::from(error_body),
                    &reject_headers,
                    backend_start,
                    bytes_sent,
                )
                .await?;
                outcome.backend_target = Some(strip_query_from_backend_url(&current_url));
                outcome.backend_resolved_ip = final_backend_resolved_ip.clone();
                outcome.error_class = error_class;
                return Ok(outcome);
            }
            Err(()) => {
                // The backend still held the attempt while its body was
                // collected: a gRPC-Web route attempt budget expiry is charged
                // to it, exactly as proxy core charges a buffered dispatch.
                let charged = record_plain_grpc_web_deadline_after_handoff(
                    ctx,
                    state,
                    epoch,
                    proxy,
                    upstream_balancer,
                    current_target.as_deref(),
                    current_cb_target_key.as_deref(),
                    cb_probe,
                    backend_start,
                    &mut backend_admission_permits,
                    backend_admission_elapsed,
                );
                return write_plain_grpc_web_deadline_after_handoff(
                    stream,
                    plugins,
                    ctx,
                    response_committed_plugins,
                    initial_response_header_policy_plugins,
                    backend_start,
                    bytes_sent,
                    &current_url,
                    charged,
                    Some(&response_headers),
                )
                .await;
            }
        };

        let plugin_pipeline = run_plain_buffered_response_plugin_pipeline(
            plugins,
            ctx,
            &mut response_status,
            &mut response_headers,
            &mut response_body,
            initial_response_header_policy_plugins,
            response_committed_plugins,
        );
        if crate::plugins::await_grpc_deadline(grpc_web_deadline_at, plugin_pipeline)
            .await
            .is_err()
        {
            record_plain_grpc_web_client_deadline_after_backend_response(
                state,
                epoch,
                proxy,
                upstream_balancer,
                current_target.as_deref(),
                current_cb_target_key.as_deref(),
                cb_probe,
                backend_start,
                &mut backend_admission_permits,
                backend_admission_elapsed,
                status,
                terminal_connection_error,
                terminal_error_class,
            );
            let mut outcome = write_plain_grpc_web_client_deadline(
                stream,
                plugins,
                ctx,
                response_committed_plugins,
                initial_response_header_policy_plugins,
                backend_start,
                bytes_sent,
                &current_url,
            )
            .await?;
            outcome.backend_resolved_ip = final_backend_resolved_ip.clone();
            outcome.connection_error = terminal_connection_error;
            outcome.error_class = terminal_error_class;
            return Ok(outcome);
        }

        // Buffered bridge response: `response_body` below IS the wire body, so
        // publish its exact length instead of preserving whatever the backend or
        // a plugin left on the map. `apply_buffered_plain_plugin_reject` installs
        // the plugin's own reject header map verbatim, so without an exact
        // derived length a plugin-authored `Content-Length` would reach the H3
        // wire disagreeing with the DATA frames actually sent (malformed per
        // RFC 9114 §4.1.2). `HEAD` selects `Head` framing so the backend
        // representation length survives instead of being overwritten with `0`
        // — same rule the native H3 buffered writer applies through the shared
        // constructor.
        let buffered_framing = ClientResponseFraming::for_buffered_response(
            &ctx.method,
            response_status,
            response_body.len(),
        );
        sanitize_client_response_headers_for_wire(&mut response_headers, buffered_framing);
        // Same post-hook / pre-wire token as the native H3 buffered writer and
        // the H1/H2 builder: a backend 5xx reads `backend_error`, an
        // output-ceiling refusal `overload`, and any copy a plugin or hook left
        // is replaced.
        super::server::finalize_h3_response_gateway_headers(
            ctx,
            response_via,
            &mut response_headers,
            terminal_connection_error,
            response_status,
        );
        // The backend exchange is settled: its whole body is in hand. Record
        // its outcome and release the admission permit and least-connections
        // count BEFORE the client write, as the native H3 buffered writer does,
        // so a client that parks the write in QUIC flow control cannot hold
        // them. Passive health takes `response_status` and the limiter the
        // ORIGINAL backend `status`: response-body/final-body plugin rejects
        // above may have rewritten `response_status` to a gateway policy code
        // (e.g. a 503/4xx reject of a healthy backend 200), and recording that
        // would make the adaptive limiter shrink/grow on a signal that does not
        // reflect backend health. Matches the streaming path below and the
        // H1/H2 path, which capture the backend status before response-body
        // hooks run. A downstream write outcome is the client's, not the
        // backend's, so no client terminal below can overwrite this record.
        record_backend_outcome_no_conn_end(
            state,
            proxy,
            &epoch.load_balancer,
            upstream_balancer,
            current_target.as_deref(),
            current_cb_target_key.as_deref(),
            response_status,
            terminal_connection_error,
            terminal_error_class,
            cb_probe.settle(),
            false,
            backend_start.elapsed(),
        );
        record_cross_protocol_backend_admission_outcome(
            &mut backend_admission_permits,
            status,
            terminal_connection_error,
            terminal_error_class,
            backend_admission_elapsed,
        );
        drop(lb_connection_guard.take());
        // A head the deadline cancels after h3 took it cannot be followed by
        // another write (#5745).
        let (head_write, head_offered) =
            crate::http3::stream_util::await_offered_response_write_before_deadline(
                plain_write_bound.deadline(),
                send_response_headers_with_framing(
                    stream,
                    response_status,
                    &response_headers,
                    buffered_framing,
                ),
            )
            .await;
        if let Err(error) = head_write {
            if matches!(
                error,
                crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded
            ) {
                if let Some(termination) = plain_write_bound.expired_authorization() {
                    // Pre-commitment: no response HEADERS reached the client, so
                    // the protocol-correct terminal is the FIXED redacted 401.
                    // The body is a compiled-in literal — no expiry value, claim,
                    // subject, certificate field, or provider detail.
                    ctx.record_authorization_termination_once(
                        termination,
                        crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
                    );
                    if head_offered {
                        return Ok(reset_offered_plain_authorization_head(
                            stream,
                            backend_start,
                            bytes_sent,
                        ));
                    }
                    return write_plain_authorization_expired_terminal(
                        stream,
                        ctx,
                        backend_start,
                        bytes_sent,
                    )
                    .await;
                }
                let mut outcome = if head_offered {
                    reset_offered_plain_grpc_web_deadline_head(
                        stream,
                        ctx,
                        backend_start,
                        bytes_sent,
                        &current_url,
                    )
                } else {
                    write_plain_grpc_web_client_deadline_without_hooks(
                        stream,
                        ctx,
                        backend_start,
                        bytes_sent,
                        &current_url,
                    )
                    .await?
                };
                outcome.backend_resolved_ip = final_backend_resolved_ip.clone();
                outcome.connection_error = terminal_connection_error;
                outcome.error_class = terminal_error_class;
                return Ok(outcome);
            }
            debug!(
                ?error,
                "cross-protocol H3 buffered response header write failed"
            );
            let mut outcome = cross_protocol_header_write_disconnect_outcome(
                response_status,
                false,
                bytes_sent,
                backend_start,
                Some(strip_query_from_backend_url(&current_url)),
                final_backend_resolved_ip.clone(),
            );
            outcome.connection_error = terminal_connection_error;
            outcome.error_class = terminal_error_class;
            return Ok(outcome);
        }
        // A `HEAD` response delivers no body bytes, so none are accounted.
        let omit_body = crate::http3::server::h3_request_is_head();
        let bytes_streamed = if omit_body {
            0
        } else {
            response_body.len() as u64
        };
        // Read before the body moves into the write: a pass-through gRPC-Web
        // response carries its status in the backend's own trailer frame.
        let passthrough_grpc_status = if ctx.request_is_grpc_web() {
            crate::plugins::grpc_web::passthrough_body_trailer_status(
                ctx,
                &response_headers,
                &response_body,
            )
        } else {
            None
        };
        let buffered_write = async {
            if !response_body.is_empty() && !omit_body {
                stream.send_data(response_body).await?;
            }
            stream.finish().await
        };
        // A body write the deadline cancels after h3 took a frame is never
        // followed by the gRPC-Web deadline terminal (#5745).
        let (body_write, body_offered) =
            crate::http3::stream_util::await_offered_response_write_before_deadline(
                plain_write_bound.deadline(),
                buffered_write,
            )
            .await;
        let (body_completed, client_disconnected) = match body_write {
            Ok(()) => (true, false),
            Err(crate::http3::stream_util::H3ResponseWriteError::Write(error)) => {
                debug!("cross-protocol H3 buffered body write failed: {error}");
                (false, true)
            }
            Err(crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded) => {
                if let Some(termination) = plain_write_bound.expired_authorization() {
                    // Post-commitment: response HEADERS are already on the
                    // wire, so the deterministic terminal is a RESET — never
                    // a fabricated clean finish and never an appended
                    // gateway frame the client is no longer authorized to
                    // receive. Recorded exactly once: this arm returns.
                    ctx.record_authorization_termination_once(
                        termination,
                        crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
                    );
                    crate::http3::stream_util::abort_response_stream(stream);
                    return Ok(CrossProtocolOutcome {
                        response_status,
                        response_streamed: false,
                        bytes_streamed: 0,
                        bytes_sent,
                        backend_target: Some(strip_query_from_backend_url(&current_url)),
                        backend_resolved_ip: final_backend_resolved_ip.clone(),
                        body_completed: false,
                        client_disconnected: false,
                        connection_error: false,
                        error_class: None,
                        // Health-neutral: a gateway policy expiry, not a
                        // backend fault.
                        body_error_class: Some(ErrorClass::ClientDisconnect),
                        backend_total_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
                        backend_ttfb_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
                        rejection_logged: false,
                        route_deadline_cut: false,
                    });
                }
                let (deadline_bytes, deadline_written) =
                    append_plain_grpc_web_client_deadline(stream, ctx, body_offered).await;
                return Ok(CrossProtocolOutcome {
                    response_status: StatusCode::OK.as_u16(),
                    response_streamed: false,
                    bytes_streamed: bytes_streamed.saturating_add(deadline_bytes),
                    bytes_sent,
                    backend_target: Some(strip_query_from_backend_url(&current_url)),
                    backend_resolved_ip: final_backend_resolved_ip.clone(),
                    body_completed: deadline_written,
                    client_disconnected: false,
                    connection_error: terminal_connection_error,
                    error_class: terminal_error_class,
                    body_error_class: Some(ErrorClass::ClientDisconnect),
                    backend_total_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
                    backend_ttfb_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
                    rejection_logged: false,
                    route_deadline_cut: false,
                });
            }
        };

        // A gateway-authored terminal keeps the status it recorded.
        if body_completed && let Some(passthrough) = passthrough_grpc_status {
            passthrough.record(&mut ctx.metadata);
        }
        return Ok(CrossProtocolOutcome {
            response_status,
            response_streamed: false,
            bytes_streamed,
            bytes_sent,
            backend_target: Some(strip_query_from_backend_url(&current_url)),
            backend_resolved_ip: final_backend_resolved_ip.clone(),
            body_completed,
            client_disconnected,
            connection_error: terminal_connection_error,
            error_class: terminal_error_class,
            body_error_class: if body_completed {
                None
            } else {
                Some(ErrorClass::ClientDisconnect)
            },
            backend_total_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
            backend_ttfb_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
            rejection_logged: false,
            route_deadline_cut: false,
        });
    }

    // Only a live reqwest body can be streamed. A mesh-egress response, and one
    // collected inside its attempt (#5738), is always buffered and the
    // refinement above pins it to the buffered pipeline, so reaching here means
    // that invariant broke: fail closed with a gateway error rather than
    // continue on a path that skips the buffered body-policy phases. The
    // backend's own classification is still recorded once, so a gateway-side
    // structural failure is not charged to backend health as a transport error.
    let response = match body_source {
        PlainBridgeBodySource::Reqwest(response) => response,
        PlainBridgeBodySource::MeshBuffered(_) | PlainBridgeBodySource::Collected(_) => {
            warn!(
                proxy_id = %proxy.id,
                status = status,
                "cross-protocol H3→HTTP buffered response reached streaming path; failing closed"
            );
            record_backend_outcome_no_conn_end(
                state,
                proxy,
                &epoch.load_balancer,
                upstream_balancer,
                current_target.as_deref(),
                current_cb_target_key.as_deref(),
                status,
                terminal_connection_error,
                terminal_error_class,
                cb_probe.settle(),
                false,
                backend_start.elapsed(),
            );
            record_cross_protocol_backend_admission_outcome(
                &mut backend_admission_permits,
                status,
                terminal_connection_error,
                terminal_error_class,
                backend_admission_elapsed,
            );
            let mut outcome = write_plain_gateway_error(
                stream,
                ctx,
                StatusCode::BAD_GATEWAY,
                r#"{"error":"Bad Gateway"}"#,
                None,
                backend_start,
                bytes_sent,
            )
            .await?;
            outcome.backend_target = Some(strip_query_from_backend_url(&current_url));
            outcome.backend_resolved_ip = final_backend_resolved_ip.clone();
            outcome.connection_error = terminal_connection_error;
            outcome.error_class = terminal_error_class;
            return Ok(outcome);
        }
    };

    // Resolve a response-stream inspector (e.g. ai_semantic_firewall `inspect`)
    // for this H3-client → non-H3-backend response. Without this, an H3 client
    // hitting an HTTP/1/2 SSE backend would stream uninspected. Chain every
    // opted-in plugin, gated to the response status.
    let response_inspector = if requires_response_stream_hooks {
        let content_type = response_headers.get("content-type").map(String::as_str);
        crate::plugins::create_response_stream_inspector_for_enabled_plugins(
            plugins,
            ctx,
            status,
            content_type,
        )
    } else {
        None
    };
    // Strip Content-Length when inspecting — the inspector transforms the body, so
    // the backend's declared length no longer matches what we send. Ordinary
    // Streaming framing inside `send_response_headers` removes the field anyway;
    // this case-insensitive omit additionally covers the `HEAD` case, where
    // `Head` framing would otherwise preserve a representation length the
    // inspector has invalidated.
    if response_inspector.is_some() {
        crate::proxy::headers::remove_content_length_header(&mut response_headers);
    }

    sanitize_client_response_headers_for_wire(
        &mut response_headers,
        ClientResponseFraming::for_streaming_response(&ctx.method, status),
    );
    super::server::finalize_h3_response_gateway_headers(
        ctx,
        response_via,
        &mut response_headers,
        terminal_connection_error,
        status,
    );

    // The matched route rule's body deadline (#5646): the earlier of its total
    // deadline and the committed attempt's budget. It bounds the HEADERS write
    // below as well as the relay, because QPACK/QUIC flow control can park
    // `send_response` exactly as it parks DATA or FIN. `None` for gRPC-Web,
    // whose route bounds are folded into `grpc_web_deadline_at` instead.
    let route_body_deadline = route.body_deadline(route_attempt_deadline);
    plain_write_bound = crate::proxy::auth_lifetime::ComposedAuthBound::compose(
        crate::proxy::earliest_deadline(grpc_web_deadline_at, route_body_deadline),
        plain_auth_deadline_plan,
    );
    // Send response headers, then stream the body. A head the deadline cancels
    // after h3 took it cannot be followed by another write (#5745).
    let (head_write, head_offered) =
        crate::http3::stream_util::await_offered_response_write_before_deadline(
            plain_write_bound.deadline(),
            send_response_headers(stream, &ctx.method, status, &response_headers),
        )
        .await;
    if let Err(error) = head_write {
        if matches!(
            error,
            crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded
        ) {
            // Authorization wins a tie; otherwise a plain request's only
            // non-authorization bound here is the route deadline.
            if route_body_deadline.is_some() && plain_write_bound.expired_authorization().is_none()
            {
                let mut outcome = cut_plain_response_head_at_route_deadline(
                    stream,
                    state,
                    proxy,
                    epoch,
                    upstream_balancer,
                    current_target.as_deref(),
                    current_cb_target_key.as_deref(),
                    status,
                    cb_probe,
                    backend_start,
                    &mut backend_admission_permits,
                    backend_admission_elapsed,
                );
                outcome.bytes_sent = bytes_sent;
                outcome.backend_target = Some(strip_query_from_backend_url(&current_url));
                outcome.backend_resolved_ip = final_backend_resolved_ip.clone();
                return Ok(outcome);
            }
            record_plain_grpc_web_client_deadline(
                state,
                epoch,
                proxy,
                upstream_balancer,
                current_target.as_deref(),
                current_cb_target_key.as_deref(),
                cb_probe,
                backend_start,
                &mut backend_admission_permits,
                backend_admission_elapsed,
            );
            if let Some(termination) = plain_write_bound.expired_authorization() {
                // Pre-commitment: no response HEADERS reached the client, so
                // the protocol-correct terminal is the FIXED redacted 401.
                // The body is a compiled-in literal — no expiry value, claim,
                // subject, certificate field, or provider detail.
                ctx.record_authorization_termination_once(
                    termination,
                    crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
                );
                if head_offered {
                    return Ok(reset_offered_plain_authorization_head(
                        stream,
                        backend_start,
                        bytes_sent,
                    ));
                }
                return write_plain_authorization_expired_terminal(
                    stream,
                    ctx,
                    backend_start,
                    bytes_sent,
                )
                .await;
            }
            if head_offered {
                return Ok(reset_offered_plain_grpc_web_deadline_head(
                    stream,
                    ctx,
                    backend_start,
                    bytes_sent,
                    &current_url,
                ));
            }
            return write_plain_grpc_web_client_deadline_without_hooks(
                stream,
                ctx,
                backend_start,
                bytes_sent,
                &current_url,
            )
            .await;
        }
        debug!(
            ?error,
            "cross-protocol H3 streaming response header write failed"
        );
        record_cross_protocol_header_write_disconnect(
            state,
            proxy,
            epoch,
            upstream_balancer,
            current_target.as_ref(),
            current_cb_target_key.as_deref(),
            status,
            status,
            cb_probe,
            backend_start,
            &mut backend_admission_permits,
            backend_admission_elapsed,
        );
        return Ok(cross_protocol_header_write_disconnect_outcome(
            status,
            true,
            bytes_sent,
            backend_start,
            Some(strip_query_from_backend_url(&current_url)),
            final_backend_resolved_ip.clone(),
        ));
    }

    let coalesce = CoalesceConfig::from_state(state);
    let max_resp_bytes = effective_max_response_body_size_bytes;
    // Authorization lifetime for this admitted H3 cross-protocol response
    // (issue #3815). Captured from the accepted `RequestContext` BEFORE the
    // relay borrows it, and never recomputed from relay activity. It composes
    // with the client `grpc-timeout` bound wrapped around the relay below —
    // whichever fires first ends the stream, and both paths return through a
    // single completion site, so there is no double completion.
    let auth_deadline_plan = crate::proxy::auth_lifetime::effective_request_auth_deadline(
        ctx,
        state.env_config.authenticated_stream_max_lifetime_seconds,
    );
    // Cloned once (an `Arc` bump) before the relay borrows the stream, so every
    // blocked-write exit inside it records through the REQUEST's shared latch
    // rather than the bare counter.
    let auth_latch = ctx.authorization_termination_latch();
    // The relay resets the stream with `H3_REQUEST_CANCELLED` when the route
    // body deadline fires, on its own arm or on a parked write, and reports
    // the cut here.
    let mut route_deadline_cut = false;
    // Set while the relay is inside a response write: the gRPC-Web deadline
    // below cancels the relay from outside, and a write it cut after h3 took
    // the frame must be answered with a reset, never an appended terminal
    // (#5745).
    let mut response_write_in_flight = false;
    // Pass-through gRPC-Web: the backend's body, trailer frame included, is
    // relayed unchanged. The relay reads that frame so the transaction log
    // records the status the client received instead of a synthesized UNKNOWN.
    let mut grpc_web_passthrough = if ctx.request_is_grpc_web() {
        crate::plugins::grpc_web::passthrough_trailer_status_observer(ctx, &response_headers)
    } else {
        None
    };
    let stream_response = async {
        if let Some(inspector) = response_inspector {
            stream_inspected_reqwest_response(
                stream,
                response,
                inspector,
                max_resp_bytes,
                proxy.backend_read_timeout_ms,
                auth_deadline_plan,
                &auth_latch,
                route_body_deadline,
                &mut route_deadline_cut,
                &mut response_write_in_flight,
                grpc_web_passthrough.as_deref_mut(),
            )
            .await
        } else {
            stream_reqwest_response(
                stream,
                response,
                coalesce,
                max_resp_bytes,
                proxy.backend_read_timeout_ms,
                auth_deadline_plan,
                &auth_latch,
                route_body_deadline,
                &mut route_deadline_cut,
                &mut response_write_in_flight,
                grpc_web_passthrough.as_deref_mut(),
            )
            .await
        }
    };
    let (bytes_streamed, body_completed, client_disconnected, body_error_class, auth_termination) =
        match await_relay_before_rpc_deadline(
            grpc_web_deadline_at,
            auth_deadline_plan,
            stream_response,
        )
        .await
        {
            Ok(result) => result,
            Err(()) => {
                record_plain_grpc_web_client_deadline(
                    state,
                    epoch,
                    proxy,
                    upstream_balancer,
                    current_target.as_deref(),
                    current_cb_target_key.as_deref(),
                    cb_probe,
                    backend_start,
                    &mut backend_admission_permits,
                    backend_admission_elapsed,
                );
                let (deadline_bytes, deadline_written) =
                    append_plain_grpc_web_client_deadline(stream, ctx, response_write_in_flight)
                        .await;
                return Ok(CrossProtocolOutcome {
                    response_status: StatusCode::OK.as_u16(),
                    response_streamed: true,
                    bytes_streamed: deadline_bytes,
                    bytes_sent,
                    backend_target: Some(strip_query_from_backend_url(&current_url)),
                    backend_resolved_ip: final_backend_resolved_ip.clone(),
                    body_completed: deadline_written,
                    client_disconnected: false,
                    connection_error: false,
                    error_class: None,
                    body_error_class: Some(ErrorClass::ClientDisconnect),
                    backend_total_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
                    backend_ttfb_ms: backend_admission_elapsed.as_secs_f64() * 1000.0,
                    rejection_logged: false,
                    route_deadline_cut: false,
                });
            }
        };

    // Bounded termination class for the transaction summary and stream hooks.
    // Latched once by the relay that actually terminated the stream; the
    // fixed-cardinality counter was already recorded there.
    if let Some(termination) = auth_termination {
        ctx.latch_authorization_termination(termination);
    }
    // A gateway-authored terminal keeps the status it recorded.
    let grpc_web_passthrough_status = grpc_web_passthrough
        .as_deref()
        .and_then(crate::plugins::grpc_web::GrpcWebTrailerStatusObserver::outcome);
    if body_completed && let Some(passthrough) = grpc_web_passthrough_status {
        passthrough.record(&mut ctx.metadata);
    }

    // A route deadline cut is the route's own total-duration policy, not
    // evidence about the backend (#5646): the body keeps its read-timeout class
    // in the log, while health and admission record it neutrally.
    let route_cut_class = if route_deadline_cut {
        Some(ErrorClass::DispatchPolicyRejected)
    } else {
        None
    };
    record_backend_outcome_no_conn_end(
        state,
        proxy,
        &epoch.load_balancer,
        upstream_balancer,
        current_target.as_deref(),
        current_cb_target_key.as_deref(),
        status,
        false,
        route_cut_class,
        cb_probe.settle(),
        false,
        backend_start.elapsed(),
    );
    let admission_error_class = route_cut_class.or(body_error_class);
    let backend_admission_connection_error = match admission_error_class {
        Some(ErrorClass::ClientDisconnect | ErrorClass::DispatchPolicyRejected) => false,
        Some(_) => true,
        None => false,
    };
    record_cross_protocol_backend_admission_outcome(
        &mut backend_admission_permits,
        status,
        backend_admission_connection_error,
        admission_error_class,
        backend_admission_elapsed,
    );

    Ok(CrossProtocolOutcome {
        response_status: status,
        response_streamed: true,
        bytes_streamed,
        bytes_sent,
        backend_target: Some(strip_query_from_backend_url(&current_url)),
        backend_resolved_ip: final_backend_resolved_ip.clone(),
        body_completed,
        client_disconnected,
        connection_error: false,
        error_class: None,
        body_error_class,
        backend_total_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
        backend_ttfb_ms: backend_admission_elapsed.as_secs_f64() * 1000.0,
        rejection_logged: false,
        route_deadline_cut,
    })
}

/// The buffered plain bridge's response-body plugin pipeline, shared by the
/// reqwest and mesh-egress arms: the protocol normalizers, `on_response_body`,
/// the representation transform gate, `on_final_response_body`, and the
/// response-committed observers.
///
/// A charged backend deadline terminal (#5744) is gateway-authored and written
/// after its deadline passed. As in proxy core, it skips the normalizers,
/// `on_response_body`, and the final-body validators: none may hold it, and
/// none may replace its `Backend deadline exceeded` wording (#5747). The
/// transform phase still runs so a translated gRPC-Web terminal gets its wire
/// shape, and the charged-terminal marker bounds the committed observers.
pub(crate) async fn run_plain_buffered_response_plugin_pipeline(
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    response_status: &mut u16,
    response_headers: &mut HashMap<String, String>,
    response_body: &mut Bytes,
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
    response_committed_plugins: &[Arc<dyn Plugin>],
) {
    if plugins.is_empty() {
        return;
    }
    let charged_backend_deadline_terminal = ctx.charged_backend_deadline_terminal();
    if !charged_backend_deadline_terminal {
        normalize_response_body_for_inspection(
            plugins,
            ctx,
            response_status,
            response_headers,
            response_body,
            initial_response_header_policy_plugins,
        )
        .await;
    }
    // Set once an earlier body phase selects a gateway-authored terminal
    // response. Transforms still run so presentation and protocol encoding
    // stays correct, but final-body validators must not replace the selected
    // error. A retained-response capacity terminal is already protocol-correct
    // and skips those later mutating phases.
    let mut response_body_rejected = ctx.gateway_capacity_response_selected();
    if !response_body_rejected && !charged_backend_deadline_terminal {
        for plugin in plugins {
            let result = plugin
                .on_response_body(ctx, *response_status, response_headers, response_body)
                .await;
            match result {
                PluginResult::Continue => {
                    if crate::proxy::install_pending_buffered_response_capacity_refusal(
                        ctx,
                        response_status,
                        response_headers,
                        response_body,
                        crate::proxy::InitialResponseHeaderPolicySource::Prefiltered(
                            initial_response_header_policy_plugins,
                        ),
                    ) {
                        response_body_rejected = true;
                        break;
                    }
                    ctx.record_deadline_response_header_plugin(plugin.as_ref(), response_headers);
                }
                reject @ PluginResult::Reject { .. }
                | reject @ PluginResult::RejectBinary { .. } => {
                    apply_buffered_plain_plugin_reject(
                        plugins,
                        ctx,
                        reject,
                        response_status,
                        response_headers,
                        response_body,
                    )
                    .await;
                    response_body_rejected = true;
                    break;
                }
            }
        }
    }

    // Shared representation gate — identical to H1/H2 and native H3. An H3
    // client bridged to an H1/H2 backend must not receive a protected
    // representation this gateway could not inspect just because the frontend
    // protocol differs.
    let owned_grpc_web_response_content_type =
        crate::plugins::grpc_web::retained_response_content_type(ctx).map(str::to_owned);
    let grpc_web_response_content_type = owned_grpc_web_response_content_type.as_deref();
    let (response_replaced, body_transformed) =
        crate::proxy::transform_buffered_response_body_with_deadline(
            plugins,
            ctx,
            crate::proxy::buffered_response_representation_origin(response_body_rejected),
            response_status,
            response_headers,
            response_body,
            grpc_web_response_content_type,
            initial_response_header_policy_plugins,
        )
        .await;
    if response_body_rejected && !response_replaced && body_transformed {
        // A response-body transform rewrote an earlier `on_response_body`
        // rejection without installing a gateway terminal: re-derive the
        // logged `grpc_status` from the final transformed rejection (#7811).
        crate::proxy::clear_replaced_response_grpc_status(&mut ctx.metadata);
        crate::proxy::record_final_rejection_grpc_status(
            &mut ctx.metadata,
            response_headers,
            response_body,
        );
    }
    response_body_rejected |= response_replaced;

    if !response_body_rejected && !charged_backend_deadline_terminal {
        for plugin in plugins {
            if plugin.enforces_final_client_visible_response_body(ctx) {
                continue;
            }
            let result = plugin
                .on_final_response_body(ctx, *response_status, response_headers, response_body)
                .await;
            match result {
                PluginResult::Continue => {}
                reject @ PluginResult::Reject { .. }
                | reject @ PluginResult::RejectBinary { .. } => {
                    apply_buffered_plain_plugin_reject(
                        plugins,
                        ctx,
                        reject,
                        response_status,
                        response_headers,
                        response_body,
                    )
                    .await;
                    break;
                }
            }
        }
    }

    // Every replacement and policy stage has run: a gateway-replaced `401`
    // gets its challenge before committed observers and the wire (#6774).
    crate::proxy::ensure_replaced_response_challenge(
        plugins,
        ctx,
        *response_status,
        response_headers,
    );

    if !response_committed_plugins.is_empty() {
        crate::proxy::run_deadline_bounded_response_committed_hooks(
            response_committed_plugins,
            ctx,
            response_status,
            response_headers,
            response_body,
            initial_response_header_policy_plugins,
        )
        .await;
    }
}

// ---------------------------------------------------------------------------
// gRPC flavor — HTTP/2 gRPC pool + streaming response + trailers
// ---------------------------------------------------------------------------

/// Build the backend-facing header map for an H3→gRPC dispatch. Mirrors the
/// H1/H2 gRPC path in `src/proxy/mod.rs::proxy_grpc_request_core` so gRPC
/// backends behind an H3 frontend see the same forwarding metadata
/// (X-Forwarded-For, -Proto, -Host, Via, Forwarded) as they would over H1/H2.
/// Hop-by-hop headers (RFC 9110 §7.6.1) plus client-supplied forwarding headers
/// are stripped before the canonical forwarding set is re-synthesized. Shared
/// by the buffered (`dispatch_grpc`) and streaming (`dispatch_grpc_streaming`)
/// request paths so they cannot drift.
///
/// Hot-path note: the HOST and X-FORWARDED-FOR lookups use the hyper
/// pre-interned HeaderName constants when we know the key — but here the source
/// is a `HashMap<String, String>` so we use `.get()` on the lowercase literal
/// (single string compare, no alloc). Forwarding header *insertion* below uses
/// the pre-interned constants to skip the name-parse on the hot path.
pub(crate) fn build_h3_grpc_backend_headers(
    state: &ProxyState,
    proxy_headers: &HashMap<String, String>,
    client_ip: &str,
    xff_append_ip: &str,
    request_is_secure: bool,
    is_early_data: bool,
) -> HeaderMap {
    let original_host_header = proxy_headers.get("host").map(|s| s.as_str());
    let original_xff = proxy_headers.get("x-forwarded-for").map(|s| s.as_str());
    let peer_trusted =
        crate::proxy::forwarding_peer_is_trusted(xff_append_ip, &state.trusted_proxies);
    // Pre-size the HeaderMap — each source entry produces at most one output
    // and we add up to 5 forwarding headers; `HeaderMap::with_capacity`
    // clamps to the power-of-two bucket count so extra slack is cheap.
    let mut hmap = HeaderMap::with_capacity(proxy_headers.len() + 5);
    for (k, v) in proxy_headers {
        if should_skip_cross_protocol_backend_header(k.as_str())
            || is_untrusted_real_ip_header(k.as_str(), peer_trusted)
        {
            continue;
        }
        // RFC 8470 §5.2: `Early-Data` is set by the intermediary that
        // forwarded the request over 0-RTT, never by the originating
        // client. Strip any client-supplied value and let the
        // `is_early_data` injection below produce the canonical form. Every
        // spelling a backend reads as `Early-Data` goes too (issue #8053).
        if crate::proxy::headers::is_early_data_request_header(k.as_str()) {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            crate::util::http_headers::header_value_from_text(v),
        ) {
            hmap.append(name, val);
        }
    }
    let xff_val = crate::proxy::build_xff_value_cow(
        original_xff,
        client_ip,
        xff_append_ip,
        &state.trusted_proxies,
    );
    if let Ok(val) = crate::util::http_headers::header_value_from_text(&xff_val) {
        hmap.insert("x-forwarded-for", val);
    }
    let request_scheme = if request_is_secure { "https" } else { "http" };
    hmap.insert(
        "x-forwarded-proto",
        HeaderValue::from_static(request_scheme),
    );
    if let Some(host) = original_host_header
        && let Ok(val) = crate::util::http_headers::header_value_from_text(host)
    {
        hmap.insert("x-forwarded-host", val);
    }
    if let Some(ref via) = state.via_header_http3
        && let Ok(val) = crate::util::http_headers::header_value_from_text(via)
    {
        hmap.insert(hyper::header::VIA, val);
    }
    if state.add_forwarded_header {
        let fwd =
            crate::proxy::build_forwarded_value(client_ip, request_scheme, original_host_header);
        if let Ok(val) = crate::util::http_headers::header_value_from_text(&fwd) {
            hmap.insert(hyper::header::FORWARDED, val);
        }
    }
    // RFC 8470 §5.2: signal to the origin that this request was carried
    // over TLS 1.3 0-RTT so the gRPC backend can apply its own
    // replay-safety policy (e.g. reject with `UNAVAILABLE` on a
    // non-idempotent unary call). The gateway has already gated by
    // `state.early_data_methods`; the backend may apply additional policy.
    if is_early_data {
        hmap.insert("early-data", HeaderValue::from_static("1"));
    }
    hmap
}

/// Extract the gateway-trusted plugin assertions (the `x-consumer-*`
/// namespace — in practice `x-consumer-username` / `x-consumer-custom-id` —
/// and `x-geo-country`) from the materialised `proxy_headers` into a minimal
/// map. `proxy_headers` has already been through
/// [`crate::proxy::refresh_backend_gateway_assertion_headers`], so every name
/// left in the namespace is gateway-authored.
///
/// The H3 gRPC dispatch builds its backend header set up-front
/// ([`build_h3_grpc_backend_headers`]). The shared gRPC core's
/// [`crate::proxy::headers::merge_proxy_headers_and_strip_for_grpc`] treats the
/// `proxy_headers` arg as the authoritative post-plugin view: absent keys are
/// plugin removals, not passthrough. Passing only assertions (or an empty map)
/// therefore wipes finalized application headers such as `content-type` and
/// `grpc-encoding` from the prebuilt map. Callers must pass
/// [`merge_proxy_headers_for_prebuilt_h3_grpc`], which folds the prebuilt map
/// into that authoritative view and layers trusted assertions on top so:
/// * forwarding headers already synthesised on the prebuilt map are retained
///   (and not re-merged from the original plugin map),
/// * reserved assertions are stripped from the base and re-added only when
///   gateway-verified,
/// * client-forged assertions still fail closed when none were produced.
fn trusted_plugin_assertion_proxy_headers(
    proxy_headers: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut assertions = HashMap::new();
    // The H3 server injects these post-auth as `X-Consumer-Username` /
    // `X-Consumer-Custom-Id` (capitalised — see `src/http3/server.rs`), so match
    // CASE-INSENSITIVELY: a case-sensitive lowercase lookup would miss them and
    // still drop the authenticated principal (codex P2). Stored lowercase — the
    // gRPC core's merge re-parses the name via `HeaderName` (which lowercases)
    // regardless. The reserved set mirrors
    // `proxy::headers::strip_reserved_gateway_assertion_headers`.
    for (key, value) in proxy_headers {
        if crate::proxy::headers::is_consumer_assertion_header(key)
            || key.eq_ignore_ascii_case("x-geo-country")
        {
            assertions.insert(key.to_ascii_lowercase(), value.clone());
        }
    }
    assertions
}

/// Authoritative merge view for an already-finalized H3→gRPC backend
/// [`HeaderMap`].
///
/// Folds every UTF-8 field line with the same separators plugin materialization
/// uses, then overlays [`trusted_plugin_assertion_proxy_headers`]. Matching
/// folded values keep the prebuilt raw lines (including repeated / `-bin`
/// metadata); reserved names on the prebuilt base are dropped and only trusted
/// assertions are layered back on.
fn merge_proxy_headers_for_prebuilt_h3_grpc(
    prebuilt: &HeaderMap,
    proxy_headers: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut view = HashMap::with_capacity(prebuilt.keys_len());
    for name in prebuilt.keys() {
        // Gateway assertions come ONLY from the trusted overlay below; a
        // reserved name on the prebuilt base must not survive into the
        // authoritative view when no trusted value replaces it.
        if crate::proxy::headers::is_gateway_assertion_header(name.as_str()) {
            continue;
        }
        let separator = crate::plugins::repeated_request_header_separator(name.as_str());
        let mut folded = String::new();
        let mut saw_value = false;
        for value in prebuilt.get_all(name) {
            let Ok(value) = std::str::from_utf8(value.as_bytes()) else {
                continue;
            };
            if saw_value {
                folded.push_str(separator);
            }
            folded.push_str(value);
            saw_value = true;
        }
        if saw_value {
            view.insert(name.as_str().to_string(), folded);
        }
    }
    for (key, value) in trusted_plugin_assertion_proxy_headers(proxy_headers) {
        view.insert(key, value);
    }
    view
}

/// Stream a live gRPC backend response (`GrpcResponseKind::Streaming`) onto an
/// H3 send half: run `after_proxy` + sticky-cookie on the headers, send the
/// response head, stream the body frame-by-frame through the coalescer, then
/// strip + forward the gRPC trailers — recording the backend / admission
/// outcome from the `grpc-status` trailer. Shared by the buffered-request
/// (`dispatch_grpc`, full bidi stream) and streaming-request
/// (`dispatch_grpc_streaming`, split send half) paths so the trailer handling
/// and health accounting cannot drift. Bounded `S: SendStream<Bytes>` so it
/// accepts both the full `RequestStream` and a `split()` send half.
#[allow(clippy::too_many_arguments)]
async fn handle_h3_grpc_streaming_response<S>(
    stream: &mut RequestStream<S, Bytes>,
    mut streaming: grpc_proxy::GrpcStreamingResponse,
    state: &ProxyState,
    epoch: &RequestEpoch,
    proxy: &Proxy,
    upstream_balancer: Option<&Arc<LoadBalancer>>,
    current_target: Option<&Arc<UpstreamTarget>>,
    current_cb_target_key: Option<&str>,
    cb_probe: &crate::proxy::HalfOpenProbeGuard,
    backend_start: Instant,
    backend_admission_permits: &mut Option<BackendAdmissionPermitSet>,
    backend_admission_start: Instant,
    plugins: &[Arc<dyn Plugin>],
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    sticky_cookie_needed: bool,
    bytes_sent: u64,
    backend_target_url: &str,
    final_backend_resolved_ip: Option<String>,
    // The streaming-request pump's upload evidence: a frontend failure the
    // channel body relayed to hyper classifies a resulting response-body error as
    // the frontend's terminal rather than a backend fault (codex P2), and a
    // proven client abort records `CANCELLED` (issue #6772). `None` on the
    // buffered-request path (no pump).
    frontend_upload: Option<GrpcBridgeUploadSignals<'_>>,
    // Config-time response-trailer governance. Native gRPC terminal metadata on
    // this bridge crosses the response-header policy boundary exactly like a
    // plain streaming relay's trailer section (GHSA-r78v-rc86-6r86); only the
    // three RESERVED terminal fields are exempt. Applied to BOTH terminal
    // shapes this bridge can emit: the forwarded TRAILERS frame and the
    // translated gRPC-Web terminal DATA frame.
    response_trailer_governance: ResponseTrailerGovernance<'_>,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: SendStream<Bytes>,
{
    // Effective client-facing response ceiling, with the global knob narrowed
    // by any active route ceiling and `0` still meaning unlimited
    // (`GHSA-xrfj-852f-645j`).
    let effective_max_response_body_size_bytes = ctx.effective_max_response_body_size_bytes();
    let current_target_ref: Option<&UpstreamTarget> = current_target.map(|t| t.as_ref());
    // Pre-head late-overflow guard (codex P2): if the client upload already tripped
    // `max_grpc_recv_size_bytes` by the time the backend response is ready — e.g. a
    // trailers-only success whose `grpc-status` rides the HEADER block — do NOT
    // forward that success: emit RESOURCE_EXHAUSTED before any response head reaches
    // the client. The post-body check further down covers overflows that trip while
    // the response body streams; a success already delivered in the header block
    // before the overflow trips cannot be retracted (accepted narrow-race limit).
    if streaming
        .request_body_exceeded
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::Acquire))
    {
        ctx.metadata.insert(
            "grpc_status".to_string(),
            grpc_proxy::grpc_status::RESOURCE_EXHAUSTED.to_string(),
        );
        record_backend_outcome_no_conn_end(
            state,
            proxy,
            &epoch.load_balancer,
            upstream_balancer,
            current_target_ref,
            current_cb_target_key,
            200,
            false,
            Some(ErrorClass::RequestBodyTooLarge),
            cb_probe.settle(),
            false,
            backend_start.elapsed(),
        );
        record_cross_protocol_backend_admission_outcome(
            backend_admission_permits,
            200,
            false,
            Some(ErrorClass::RequestBodyTooLarge),
            backend_admission_start.elapsed(),
        );
        let mut outcome = write_grpc_error_send_with_policy(
            stream,
            grpc_proxy::grpc_status::RESOURCE_EXHAUSTED,
            "Request payload exceeded backend limit",
            backend_start,
            bytes_sent,
            initial_response_header_policy_plugins,
        )
        .await?;
        outcome.backend_target = Some(strip_query_from_backend_url(backend_target_url));
        outcome.error_class = Some(ErrorClass::RequestBodyTooLarge);
        outcome.backend_resolved_ip = final_backend_resolved_ip.clone();
        return Ok(outcome);
    }
    let grpc_web_body_ended = http_body::Body::is_end_stream(&streaming.body);
    // Capture the response timing at header availability — before body relay,
    // trailers, or client backpressure can inflate admission-start elapsed. It
    // is both the logged TTFB and the adaptive-concurrency latency sample every
    // settlement below records (issue #6307); the permit itself is still held
    // until the terminal settlement, so full-body slot retention is unchanged.
    let backend_admission_response_elapsed = backend_admission_start.elapsed();
    let backend_ttfb_ms = backend_admission_response_elapsed.as_secs_f64() * 1000.0;
    let pristine_grpc_web_trailers_only_terminal_metadata =
        (crate::plugins::grpc_web::request_is_grpc_web_translated(ctx) && grpc_web_body_ended)
            .then(|| {
                crate::proxy::grpc_proxy::GrpcTerminalMetadataSnapshot::from_headers(
                    &streaming.headers,
                )
            });
    let pristine_grpc_web_terminal_names =
        (crate::plugins::grpc_web::request_is_grpc_web_translated(ctx) && grpc_web_body_ended)
            .then(|| {
                streaming
                    .headers
                    .keys()
                    .cloned()
                    .collect::<HashSet<String>>()
            });

    // Response-trailer policy boundary for the H3-to-H2 native gRPC STREAMING
    // bridge (GHSA-r78v-rc86-6r86), used by the forwarded-trailers branch and by
    // the translated gRPC-Web terminal-frame branch alike. Captured on the
    // PRISTINE backend header map,
    // before `after_proxy`, sticky-cookie injection, the gRPC-Web initial
    // metadata take, and the `content-length` strips below — all of which are on
    // the wire before the backend's TRAILERS frame is read.
    //
    // Same gate as the plain relays: with no plugin able to touch response
    // headers, no sticky cookie, and no `content-length` for the gateway to
    // strip, nothing here can mutate a header, so the #2941 pass-through stands.
    // Hop-by-hop names are stripped from the trailer section before
    // reconciliation and can never reach it, so they need no gate entry.
    let grpc_pre_policy_response_headers = PrePolicyResponseHeaders::capture_for_streaming(
        &streaming.headers,
        response_trailer_governance,
        !plugins.is_empty()
            || sticky_cookie_needed
            || ctx.h3_response_upstream_is_fallback
            || state.via_header_http2.is_some()
            || streaming.headers.contains_key("content-length"),
    );

    // Streaming variant: pool returned a live hyper Incoming. Run
    // after_proxy + sticky cookie on headers BEFORE streaming
    // begins — body-level hooks (`on_response_body`,
    // `on_final_response_body`) cannot run on streaming gRPC
    // responses because we don't hold the full body; the main
    // proxy path has the same limitation.
    if !plugins.is_empty()
        && let Some(reject) = crate::proxy::run_after_proxy_hooks(
            plugins,
            ctx,
            streaming.status,
            &mut streaming.headers,
        )
        .await
    {
        let reject_status = reject.status_code;
        let mut outcome = match write_final_grpc_body_reject_send(
            stream,
            plugins,
            ctx,
            PluginResult::RejectBinary {
                status_code: reject.status_code,
                body: reject.body,
                headers: reject.headers,
            },
            backend_start,
            bytes_sent,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                debug!(
                    "cross-protocol H3 gRPC streaming after_proxy reject header write failed: {error}"
                );
                record_cross_protocol_header_write_disconnect(
                    state,
                    proxy,
                    epoch,
                    upstream_balancer,
                    current_target,
                    current_cb_target_key,
                    reject_status,
                    streaming.status,
                    cb_probe,
                    backend_start,
                    backend_admission_permits,
                    backend_admission_response_elapsed,
                );
                return Ok(cross_protocol_header_write_disconnect_outcome(
                    reject_status,
                    true,
                    bytes_sent,
                    backend_start,
                    Some(strip_query_from_backend_url(backend_target_url)),
                    final_backend_resolved_ip.clone(),
                ));
            }
        };
        record_backend_outcome_no_conn_end(
            state,
            proxy,
            &epoch.load_balancer,
            upstream_balancer,
            current_target_ref,
            current_cb_target_key,
            outcome.response_status,
            false,
            None,
            cb_probe.settle(),
            false,
            backend_start.elapsed(),
        );
        // Backend status, not the gateway policy reject (see the buffered
        // reject path above): a locally-rejected response must not train the
        // limiter as a backend failure.
        record_cross_protocol_backend_admission_outcome(
            backend_admission_permits,
            streaming.status,
            false,
            None,
            backend_admission_response_elapsed,
        );
        outcome.backend_target = Some(strip_query_from_backend_url(backend_target_url));
        outcome.backend_resolved_ip = final_backend_resolved_ip.clone();
        return Ok(outcome);
    }
    crate::http3::server::inject_sticky_cookie(
        epoch,
        proxy,
        current_target_ref,
        sticky_cookie_needed,
        &mut streaming.headers,
    );
    let grpc_web_content_type = crate::plugins::grpc_web::request_is_grpc_web_translated(ctx)
        .then(|| crate::plugins::grpc_web::retained_response_content_type(ctx))
        .flatten()
        .map(str::to_owned);
    let grpc_web_translation_mode = grpc_web_content_type
        .as_deref()
        .filter(|_| crate::plugins::response_body_rewrite_allowed(streaming.status))
        .map(crate::plugins::grpc_web::is_grpc_web_text);
    // `after_proxy` above judged the PRISTINE backend labelling. A non-gRPC
    // HTTP error document is drained instead of being framed as gRPC-Web
    // message bytes, so the terminal frame stays parseable at byte 0.
    let grpc_web_suppress_backend_entity =
        crate::plugins::grpc_web::response_entity_is_unframed_backend_error(ctx);
    if grpc_web_translation_mode.is_some() {
        // Match the shared H1/H2 boundary: policies cannot manufacture or
        // replace terminal status in initial headers. Restore only a pristine
        // Trailers-Only status from an initial END_STREAM block.
        crate::proxy::grpc_proxy::apply_buffered_grpc_initial_response_policy(
            None,
            &mut streaming.headers,
            pristine_grpc_web_trailers_only_terminal_metadata.as_ref(),
        );
    }
    // Hooks may rewrite/remove a Trailers-Only status. Record their final
    // client-visible header result now; a real terminal trailer wins below.
    let client_header_grpc_status = streaming
        .headers
        .get("grpc-status")
        .map(|status| crate::proxy::grpc_proxy::parse_grpc_status_value(status));
    crate::proxy::grpc_proxy::refresh_grpc_status_metadata(
        &mut ctx.metadata,
        &HashMap::new(),
        &streaming.headers,
    );
    let mut grpc_web_initial_terminal_metadata = grpc_web_translation_mode.map(|_| {
        crate::plugins::grpc_web::take_streaming_initial_terminal_metadata(
            &mut streaming.headers,
            grpc_web_body_ended,
            pristine_grpc_web_terminal_names.as_ref(),
        )
    });
    if grpc_web_initial_terminal_metadata.is_some() {
        // gRPC-Web translation reframes the body. Streaming framing removes the
        // wire field; omit case-insensitively here so no later reader of this
        // map treats the untranslated length as authoritative.
        crate::proxy::headers::remove_content_length_header(&mut streaming.headers);
    }

    // The body relay may replace an empty backend stream with terminal
    // deadline trailers. Do not commit the backend's declared length across
    // that protocol-level replacement.
    crate::proxy::strip_content_length_for_streaming_grpc_deadline(
        &mut streaming.headers,
        streaming.grpc_deadline_at,
    );

    sanitize_client_response_headers_for_wire(
        &mut streaming.headers,
        ClientResponseFraming::Streaming,
    );
    let gateway_owned_headers = super::server::finalize_h3_response_gateway_headers(
        ctx,
        state.via_header_http2.as_deref(),
        &mut streaming.headers,
        false,
        streaming.status,
    );

    if let Some(termination) = crate::proxy::request_authorization_termination(
        ctx,
        state.env_config.authenticated_stream_max_lifetime_seconds,
    ) {
        cb_probe.release_neutral();
        drop(backend_admission_permits.take());
        return write_grpc_authorization_expired_send_terminal(
            stream,
            ctx,
            termination,
            backend_start,
            bytes_sent,
            initial_response_header_policy_plugins,
        )
        .await;
    }
    let header_bound = crate::proxy::auth_lifetime::ComposedAuthBound::compose(
        streaming.grpc_deadline_at,
        crate::proxy::auth_lifetime::effective_request_auth_deadline(
            ctx,
            state.env_config.authenticated_stream_max_lifetime_seconds,
        ),
    );
    if let Err(error) = crate::http3::stream_util::await_response_write_before_deadline(
        header_bound.deadline(),
        // Native gRPC / gRPC-Web streaming over the H3 bridge: gRPC has no HEAD
        // and never frames with Content-Length, so pass ordinary Streaming
        // framing explicitly rather than deriving a HEAD exemption from the
        // request method (a `HEAD` carrying `content-type: application/grpc`
        // must not buy a preserved length on a gRPC response).
        send_response_headers_with_framing(
            stream,
            streaming.status,
            &streaming.headers,
            ClientResponseFraming::Streaming,
        ),
    )
    .await
    {
        if let Some(termination) = header_bound.expired_authorization() {
            ctx.record_authorization_termination_once(termination, grpc_auth_family(ctx));
            cb_probe.release_neutral();
            drop(backend_admission_permits.take());
            ctx.note_gateway_grpc_terminal();
            crate::proxy::insert_grpc_error_metadata(
                &mut ctx.metadata,
                grpc_proxy::grpc_status::UNAUTHENTICATED,
                termination.grpc_message(),
            );
            crate::http3::stream_util::abort_response_stream(stream);
            return Ok(terminal_deadline_write_aborted_outcome(
                200,
                0,
                backend_start,
                bytes_sent,
                false,
            ));
        }
        if matches!(
            error,
            crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded
        ) {
            crate::proxy::insert_grpc_error_metadata(
                &mut ctx.metadata,
                grpc_proxy::grpc_status::DEADLINE_EXCEEDED,
                GATEWAY_DEADLINE_EXCEEDED_MESSAGE,
            );
            crate::http3::stream_util::abort_response_stream(stream);
        } else {
            debug!("cross-protocol H3 gRPC streaming response header write failed");
        }
        record_cross_protocol_header_write_disconnect(
            state,
            proxy,
            epoch,
            upstream_balancer,
            current_target,
            current_cb_target_key,
            streaming.status,
            streaming.status,
            cb_probe,
            backend_start,
            backend_admission_permits,
            backend_admission_response_elapsed,
        );
        return Ok(cross_protocol_header_write_disconnect_outcome(
            streaming.status,
            true,
            bytes_sent,
            backend_start,
            Some(strip_query_from_backend_url(backend_target_url)),
            final_backend_resolved_ip.clone(),
        ));
    }
    let coalesce = CoalesceConfig::from_state(state);
    let max_resp_bytes = effective_max_response_body_size_bytes;
    // Absolute authorization lifetime for this admitted stream (issue #3815),
    // captured from the accepted `RequestContext` BEFORE the relay borrows it
    // and never recomputed from relay activity.
    let auth_deadline_plan = crate::proxy::auth_lifetime::effective_request_auth_deadline(
        ctx,
        state.env_config.authenticated_stream_max_lifetime_seconds,
    );
    // The terminal trailer/FIN writes after the relay are as parkable as a DATA
    // frame, and the client `grpc-timeout` that used to bound them alone is
    // OPTIONAL. Bound them by the earliest of the two absolute plans.
    //
    // TYPED, not just the instant: a parked terminal write is exactly the case
    // where this task is not observed again until after BOTH instants have
    // passed, so attribution is taken here — where both are known — instead of
    // by re-reading the clock in the three deadline branches below.
    let terminal_write_bound = crate::proxy::auth_lifetime::ComposedAuthBound::compose(
        streaming.grpc_deadline_at,
        auth_deadline_plan,
    );
    // Cloned once (an `Arc` bump) before the relay borrows the context, so every
    // authorization exit inside it records through the REQUEST's shared latch
    // rather than the bare counter.
    let auth_latch = ctx.authorization_termination_latch();
    // Typed evidence that the gateway's own reset ended the backend body (issue
    // #6772); read with the relayed upload fault below.
    let body_error_local_reset = AtomicBool::new(false);
    let (
        mut bytes_streamed,
        body_completed,
        client_disconnected,
        mut body_error_class,
        trailers,
        mut client_deadline_expired,
        mut auth_termination,
    ) = stream_hyper_incoming(
        stream,
        streaming.body,
        StreamHyperIncomingOpts {
            coalesce,
            max_response_body_size_bytes: max_resp_bytes,
            response_read_timeout_ms: streaming.response_read_timeout_ms,
            grpc_deadline_at: streaming.grpc_deadline_at,
            grpc_web_translation_mode,
            grpc_web_suppress_backend_entity,
            grpc_response_messages: &ctx.grpc_response_messages_observed,
            // Authorization lifetime for this admitted stream (issue #3815),
            // captured from the accepted context before the relay borrows it
            // and never recomputed from relay activity.
            auth_deadline: auth_deadline_plan,
            auth_latch: &auth_latch,
            body_error_local_reset: &body_error_local_reset,
        },
    )
    .await;
    // Bounded termination class for the transaction summary and stream hooks.
    // Latched once; the fixed-cardinality counter was recorded in the relay.
    if let Some(termination) = auth_termination {
        ctx.latch_authorization_termination(termination);
    }
    // Bounded protocol family for this bridge's authorization counters.
    let terminal_auth_family = if grpc_web_translation_mode.is_some() {
        crate::proxy::auth_lifetime::StreamAuthProtocolFamily::GrpcWeb
    } else {
        crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Grpc
    };
    // A gateway-selected terminal — the client's RPC deadline OR the admitted
    // stream's authorization lifetime (issue #3815) — has already chosen the
    // trailers written below. Both are absolute bounds that have ALREADY fired,
    // so the deadline-biased helper would reject even an immediately-writable
    // frame. Use the write-biased helper for either, so a ready client still
    // receives the clean terminal status while a flow-control-blocked one is
    // cancelled at once.
    let gateway_terminal_selected = client_deadline_expired || auth_termination.is_some();

    let mut final_body_completed = body_completed;
    let mut final_client_disconnected = client_disconnected;
    // The gateway's own h3 encoder refused the trailer section: the client
    // did not cancel, whatever the disconnect accounting says.
    let mut trailers_refused_locally = false;
    // Late client-upload overflow (codex P2): on a bidi/early-response RPC the
    // channel body can trip `max_grpc_recv_size_bytes` AFTER the response headers
    // were forwarded, so `proxy_grpc_request_streaming_channel` could not surface
    // it. An oversized upload must NOT be delivered to the client as a successful
    // gRPC response: when the flag tripped, RST the H3 response (withholding the
    // backend's possibly-`grpc-status: 0` trailer) so the client observes an
    // aborted RPC rather than success. HEADERS/DATA already on the wire cannot be
    // unsent, but the success status is suppressed. Metrics below reclassify the
    // overrun as a client-side `RequestBodyTooLarge` (neutral for backend health
    // and adaptive concurrency, even if the backend finished first). No-op for the
    // buffered-request path, which size-checks before dispatch.
    let request_overflowed_late = streaming
        .request_body_exceeded
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::Acquire));
    // Capture the backend gRPC outcome from the trailers before they are
    // stripped/forwarded, so the admission sample below reflects a backend
    // gRPC failure (e.g. 14 -> 503) instead of the HTTP 200 status line.
    let mut grpc_trailer_status: Option<u32> = None;
    // The backend's terminal status when its trailers arrived but the client
    // went away before the relay finished delivering the body. A gateway-ended
    // relay (response size limit, read timeout) keeps its own terminal.
    // Recorded in the log only; backend health keeps reading
    // `grpc_trailer_status` exactly as before.
    let undelivered_trailer_status = (!body_completed && client_disconnected)
        .then(|| trailers.as_ref()?.get("grpc-status")?.to_str().ok())
        .flatten()
        .map(crate::proxy::grpc_proxy::parse_grpc_status_value);
    if request_overflowed_late {
        // Suppress the (possibly successful) backend status on an oversized upload.
        crate::http3::stream_util::abort_response_stream(stream);
        final_body_completed = false;
    } else if body_completed && let Some(text_mode) = grpc_web_translation_mode {
        // Translated gRPC-Web. The terminal metadata is adapted into a final
        // DATA frame instead of a TRAILERS frame, but WHERE it came from decides
        // whether the response-header policy already saw it:
        //
        //   * A genuine Trailers-Only response carries it in the initial
        //     END_STREAM HEADERS block, which `after_proxy` and the pristine
        //     snapshot above already governed — `grpc_web_initial_terminal_metadata`
        //     is that governed view, so it needs nothing more here.
        //   * A NON-EMPTY streaming response instead delivers it in a later
        //     TRAILERS frame, long after the header boundary closed. That block
        //     crosses exactly the boundary GHSA-r78v-rc86-6r86 reports, and the
        //     gRPC-Web encoding below makes it client-visible just as
        //     `send_trailers` would — so it gets the SAME reconciliation the
        //     native trailer-forwarding branch applies, on the same
        //     request-scoped boundary, before any of it can be encoded.
        let mut collected = grpc_web_initial_terminal_metadata
            .take()
            .unwrap_or_default();
        let mut pristine_trailer_status = None;
        if let Some(mut trailers) = trailers {
            // Latch the PRISTINE backend terminal status first, like the native
            // branch below, so backend health, admission, deadline, and
            // observability classification are decided by what the backend sent
            // rather than by anything governance did. Only a VALID numeric
            // status latches: a malformed or absent one keeps deriving from the
            // built frame (`build_streaming_trailer_data` maps it from the HTTP
            // status), so this latch cannot change any existing classification —
            // the reserved fields are exempt by section, so the two always
            // agree, and the latch simply makes that independent of governance.
            // The frame's own value checks decide what latches (#7811): a
            // status the frame would refuse (a tab-prefixed `grpc-status`, for
            // example) must not be recorded while the client receives another.
            pristine_trailer_status = trailers
                .get("grpc-status")
                .and_then(|value| value.to_str().ok())
                .and_then(crate::plugins::grpc_web::first_emittable_grpc_status);
            strip_response_hop_by_hop_trailers(&mut trailers);
            let removed = reconcile_streaming_backend_trailers(
                &mut trailers,
                &streaming.headers,
                &grpc_pre_policy_response_headers,
                response_trailer_governance,
                gateway_owned_headers,
                TrailerSectionKind::NativeGrpcTerminal,
            );
            if removed > 0 {
                debug!(
                    removed,
                    "cross-protocol H3 gRPC-Web streaming: dropped backend trailer application \
                     metadata governed by response header policy"
                );
            }
            collected.clear();
            crate::proxy::grpc_proxy::collect_buffered_grpc_trailers(&trailers, &mut collected);
        }
        let (terminal_data, terminal_status) =
            crate::plugins::grpc_web::build_streaming_trailer_data(
                &collected,
                streaming.status,
                text_mode,
            );
        // The generated terminal frame is client-visible DATA: charge it
        // against the same effective ceiling as the translated message bytes,
        // so an in-limit body cannot carry its trailer frame past the limit.
        // The headers are committed, so the cut is a stream reset.
        if crate::proxy::body::response_output_crosses_ceiling(
            max_resp_bytes,
            bytes_streamed,
            terminal_data.len(),
        ) {
            warn!(
                "Translated gRPC-Web terminal frame would exceed the {} byte response limit; \
                 resetting the cross-protocol H3 stream",
                max_resp_bytes
            );
            crate::http3::stream_util::abort_response_stream(stream);
            body_error_class = Some(ErrorClass::ResponseBodyTooLarge);
            final_body_completed = false;
        } else {
            grpc_trailer_status = Some(pristine_trailer_status.unwrap_or(terminal_status));
            let terminal_len = terminal_data.len() as u64;
            let terminal_write = if gateway_terminal_selected {
                crate::http3::stream_util::await_terminal_response_write_before_deadline(
                    terminal_write_bound.deadline(),
                    stream.send_data(terminal_data),
                )
                .await
            } else {
                crate::http3::stream_util::await_response_write_before_deadline(
                    terminal_write_bound.deadline(),
                    stream.send_data(terminal_data),
                )
                .await
            };
            let terminal_and_finish = match terminal_write {
                Ok(()) if gateway_terminal_selected => {
                    bytes_streamed += terminal_len;
                    crate::http3::stream_util::await_terminal_response_write_before_deadline(
                        terminal_write_bound.deadline(),
                        stream.finish(),
                    )
                    .await
                }
                Ok(()) => {
                    bytes_streamed += terminal_len;
                    crate::http3::stream_util::await_response_write_before_deadline(
                        terminal_write_bound.deadline(),
                        stream.finish(),
                    )
                    .await
                }
                Err(error) => Err(error),
            };
            if let Err(error) = terminal_and_finish {
                if matches!(
                    error,
                    crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded
                ) {
                    // Attribute the composed terminal bound. Authorization wins a
                    // tie, matching every relay's biased select ordering, and the
                    // fixed-cardinality counter is recorded only when the relay
                    // itself did not already record one for this stream.
                    match terminal_write_bound.expired_authorization() {
                        Some(termination) if auth_termination.is_none() => {
                            ctx.record_authorization_termination_once(
                                termination,
                                terminal_auth_family,
                            );
                            auth_termination = Some(termination);
                        }
                        Some(_) => {}
                        None => client_deadline_expired = true,
                    }
                    crate::http3::stream_util::abort_response_stream(stream);
                } else {
                    final_client_disconnected = true;
                    warn!("H3 gRPC-Web streaming terminal frame write failed");
                }
                final_body_completed = false;
            }
        }
    } else if body_completed && let Some(mut trailers) = trailers {
        grpc_trailer_status = trailers.get("grpc-status").map(|value| {
            value.to_str().map_or(u32::MAX, |value| {
                crate::proxy::grpc_proxy::parse_grpc_status_value(value)
            })
        });
        // Strip RFC 9110 §7.6.1 response-direction hop-by-hop names from
        // the backend gRPC trailers before forwarding to the H3 client,
        // via the shared helper so this site, the buffered path
        // (collect_buffered_grpc_trailers), and the H2 streaming wrapper
        // (body::StripHopByHopTrailers) cannot drift. Otherwise a
        // misbehaving/malicious backend can leak `trailer` /
        // `proxy-authenticate` / `connection` / `keep-alive` etc. to the
        // client through the TRAILERS frame.
        let had_trailers = !trailers.is_empty();
        strip_response_hop_by_hop_trailers(&mut trailers);
        // Last point where the response-header policy boundary can still bind
        // this RPC's terminal metadata (GHSA-r78v-rc86-6r86). `grpc_trailer_status`
        // is already latched from the pristine trailer block above, so backend
        // health / admission classification is unaffected, and the three reserved
        // terminal fields are exempt by section — a governed drop can never
        // truncate the RPC outcome. Runs once, on the trailer frame only.
        let removed = reconcile_streaming_backend_trailers(
            &mut trailers,
            &streaming.headers,
            &grpc_pre_policy_response_headers,
            response_trailer_governance,
            gateway_owned_headers,
            TrailerSectionKind::NativeGrpcTerminal,
        );
        if removed > 0 {
            debug!(
                removed,
                "cross-protocol H3 gRPC streaming: dropped backend trailer application metadata \
                 governed by response header policy"
            );
        }
        if !trailers.is_empty() {
            let trailer_write = if gateway_terminal_selected {
                // The timer already selected these canonical status-4 trailers.
                // Give an immediately-writable terminal frame one chance, but
                // still cancel it if QUIC flow control would block.
                crate::http3::stream_util::await_terminal_response_write_before_deadline(
                    terminal_write_bound.deadline(),
                    stream.send_trailers(trailers),
                )
                .await
            } else {
                crate::http3::stream_util::await_response_write_before_deadline(
                    terminal_write_bound.deadline(),
                    stream.send_trailers(trailers),
                )
                .await
            };
            let trailer_and_finish = match trailer_write {
                Ok(()) if gateway_terminal_selected => {
                    crate::http3::stream_util::await_terminal_response_write_before_deadline(
                        terminal_write_bound.deadline(),
                        stream.finish(),
                    )
                    .await
                }
                Ok(()) => {
                    crate::http3::stream_util::await_response_write_before_deadline(
                        terminal_write_bound.deadline(),
                        stream.finish(),
                    )
                    .await
                }
                Err(error) => Err(error),
            };
            if let Err(error) = trailer_and_finish {
                if matches!(
                    error,
                    crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded
                ) {
                    // Attribute the composed terminal bound. Authorization wins a
                    // tie, matching every relay's biased select ordering, and the
                    // fixed-cardinality counter is recorded only when the relay
                    // itself did not already record one for this stream.
                    match terminal_write_bound.expired_authorization() {
                        Some(termination) if auth_termination.is_none() => {
                            ctx.record_authorization_termination_once(
                                termination,
                                terminal_auth_family,
                            );
                            auth_termination = Some(termination);
                        }
                        Some(_) => {}
                        None => client_deadline_expired = true,
                    }
                    crate::http3::stream_util::abort_response_stream(stream);
                } else {
                    final_client_disconnected = true;
                    trailers_refused_locally =
                        crate::http3::stream_util::h3_trailer_write_refused_locally(&error);
                    // Reset like the native relay: a dropped QUIC send half
                    // FINs, so the client of a section the gateway's encoder
                    // refused would read a clean end with no terminal status.
                    crate::http3::stream_util::abort_response_stream(stream);
                    warn!("H3 gRPC streaming send_trailers failed");
                }
                final_body_completed = false;
            }
        } else if had_trailers
            && let Err(error) = crate::http3::stream_util::await_response_write_before_deadline(
                terminal_write_bound.deadline(),
                stream.finish(),
            )
            .await
        {
            // Every trailer was hop-by-hop and got stripped to empty. The
            // map was non-empty on return, so stream_hyper_incoming left
            // the QUIC stream open for the caller to finalize (its
            // contract: it only finish()es when it returns None/empty
            // trailers). FIN it here — mirroring the buffered path's
            // `else { finish() }` above — so the stream is cleanly closed
            // instead of left open until the client times out (only RESET
            // on drop). The had_trailers guard avoids a double-finish when
            // the backend sent an already-empty trailer frame that
            // stream_hyper_incoming already finished.
            if matches!(
                error,
                crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded
            ) {
                // Attribute the composed terminal bound. Authorization wins a
                // tie, matching every relay's biased select ordering, and the
                // fixed-cardinality counter is recorded only when the relay
                // itself did not already record one for this stream.
                match terminal_write_bound.expired_authorization() {
                    Some(termination) if auth_termination.is_none() => {
                        ctx.record_authorization_termination_once(
                            termination,
                            terminal_auth_family,
                        );
                        auth_termination = Some(termination);
                    }
                    Some(_) => {}
                    None => client_deadline_expired = true,
                }
                crate::http3::stream_util::abort_response_stream(stream);
            } else {
                final_client_disconnected = true;
                debug!("H3 gRPC streaming finish after trailer strip failed");
            }
            final_body_completed = false;
        }
    }

    // A client upload failure (recv-half error) the channel body relayed resets
    // the backend stream, and the response body then surfaces a hyper error here.
    // That is the frontend's terminal, not a backend fault — so classify it as
    // ClientDisconnect (neutral for backend health / adaptive concurrency) rather
    // than the protocol/timeout class hyper reports (codex P2).
    // The relay latch counts only together with the typed local-reset
    // evidence: a backend reset that beat hyper's own reset stays the
    // backend's failure.
    let relayed_upload_fault = if body_error_local_reset.load(Ordering::Relaxed) {
        grpc_bridge_upload_fault_with_peer(
            frontend_upload.map_or(
                GRPC_BRIDGE_UPLOAD_OK,
                GrpcBridgeUploadSignals::relayed_fault,
            ),
            ctx.peer_connection.as_ref(),
        )
    } else {
        GRPC_BRIDGE_UPLOAD_OK
    };
    let frontend_aborted = relayed_upload_fault != GRPC_BRIDGE_UPLOAD_OK;
    // Response headers are committed, so HTTP 200 stands; a PROVEN client abort
    // that ended the response body records `CANCELLED` and `client_disconnected`
    // (issue #6772). The relay already reset the response when the body failed,
    // so no further terminal frame can be written. Gateway-selected terminals
    // (an oversized upload, an authorization expiry, the client deadline) keep
    // their own status.
    let client_cancelled = relayed_upload_fault == GRPC_BRIDGE_UPLOAD_CLIENT_ABORT
        && body_error_class.is_some()
        && !final_body_completed
        && !request_overflowed_late
        && auth_termination.is_none()
        && !client_deadline_expired;
    if client_cancelled {
        final_client_disconnected = true;
    }
    // A malformed upload the gateway refused after the response head keeps the
    // terminal the native relay and the pre-header refusal record.
    let malformed_upload = matches!(
        relayed_upload_fault,
        GRPC_BRIDGE_UPLOAD_MALFORMED_TRAILERS | GRPC_BRIDGE_UPLOAD_MALFORMED_BODY
    ) && body_error_class.is_some()
        && !final_body_completed;
    let outcome_error_class = if request_overflowed_late {
        Some(ErrorClass::RequestBodyTooLarge)
    } else if client_deadline_expired || (frontend_aborted && body_error_class.is_some()) {
        Some(ErrorClass::ClientDisconnect)
    } else {
        body_error_class
    };
    // The backend-health sample (circuit breaker / passive health / least-latency)
    // must reflect the TRUE gRPC outcome, not just the HTTP 200 status line
    // (codex P2): a non-OK `grpc-status` trailer or a mid-stream body error is a
    // backend failure, while a client-side terminal (disconnect / oversized upload)
    // is neutral. Response headers already arrived here, so `connection_error` is
    // always false (no pre-wire connect failure) — the failure signal rides the
    // mapped status + error class. The adaptive-concurrency sample uses the same
    // triple so circuit-breaker / passive-health and admission cannot drift.
    let outcome_status = match grpc_trailer_status {
        Some(code) if code != 0 => crate::proxy::grpc_proxy::grpc_status_to_http_status(code),
        _ => streaming.status,
    };
    record_backend_outcome_no_conn_end(
        state,
        proxy,
        &epoch.load_balancer,
        upstream_balancer,
        current_target_ref,
        current_cb_target_key,
        outcome_status,
        false,
        outcome_error_class,
        cb_probe.settle(),
        false,
        backend_start.elapsed(),
    );
    record_cross_protocol_backend_admission_outcome(
        backend_admission_permits,
        outcome_status,
        false,
        outcome_error_class,
        backend_admission_response_elapsed,
    );
    let terminal_grpc_status = if request_overflowed_late {
        grpc_proxy::grpc_status::RESOURCE_EXHAUSTED
    } else if auth_termination.is_some() {
        // The gateway's authorization-lifetime terminal (issue #3815). Ranked
        // above the client deadline: when both are eligible, the security
        // decision is the one reported. The backend produced no trailer of its
        // own on this path, so without this branch the summary would record a
        // generic UNKNOWN.
        grpc_proxy::grpc_status::UNAUTHENTICATED
    } else if client_deadline_expired {
        grpc_proxy::grpc_status::DEADLINE_EXCEEDED
    } else if client_cancelled {
        ProvenClientAbort::latched_upload_abort()
            .pre_header_terminal()
            .grpc_status
    } else if malformed_upload {
        grpc_proxy::grpc_status::INVALID_ARGUMENT
    } else {
        // A backend trailer the relay received but could not deliver (the
        // final DATA flush failed) still reached the gateway first. With no
        // status at all, a client that went away after the response head (the
        // request already half-closed, so no upload fault was relayed)
        // cancelled the call (issue #7826).
        grpc_trailer_status
            .or(undelivered_trailer_status)
            .or(client_header_grpc_status)
            .unwrap_or_else(|| {
                crate::proxy::client_abort::missing_post_header_grpc_status(
                    crate::proxy::client_abort::h3_post_header_disconnect_is_client_cancel(
                        final_client_disconnected && !trailers_refused_locally,
                        ctx.peer_connection.as_ref(),
                    ),
                )
            })
    };
    ctx.metadata
        .insert("grpc_status".to_string(), terminal_grpc_status.to_string());
    Ok(CrossProtocolOutcome {
        response_status: streaming.status,
        response_streamed: true,
        bytes_streamed,
        bytes_sent,
        backend_target: Some(strip_query_from_backend_url(backend_target_url)),
        backend_resolved_ip: final_backend_resolved_ip.clone(),
        body_completed: final_body_completed,
        client_disconnected: final_client_disconnected,
        connection_error: false,
        error_class: None,
        body_error_class: outcome_error_class,
        backend_total_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
        backend_ttfb_ms,
        rejection_logged: false,
        route_deadline_cut: false,
    })
}

/// Resolve the gRPC dispatch transport for the H3→gRPC bridge's selected target
/// (issues #2003, #3284).
///
/// The bridge used to refuse EVERY mesh-transport-tagged target, because both
/// `dispatch_grpc` and `dispatch_grpc_streaming` could only dial
/// `target.host:target.port` directly through `GrpcConnectionPool` — and a
/// direct dial silently bypasses the secured mesh transport (unauthenticated
/// under PERMISSIVE PeerAuthentication, a confusing capture-listener failure
/// under STRICT).
///
/// Both paths now hand the shared `GrpcBody` to whichever authenticated
/// transport [`grpc_proxy::GrpcDispatchTransport::for_target`] materializes:
///
/// * A Sidecar `mesh.mtls` target — same-cluster (pinned peer SVID) or
///   cross-cluster east-west (trust-domain scope + destination-FQDN SNI
///   override) — rides the SVID-mTLS HTTP/2 pool.
/// * An Ambient `mesh.hbone` target — same-cluster (pinned peer SVID) or
///   cross-cluster east-west — rides a NESTED hyper HTTP/2 connection inside
///   the authenticated HBONE CONNECT byte tunnel. The destination relay
///   byte-copies the tunnel to the app socket, so the gRPC server sees an
///   ordinary h2c connection.
///
/// Either way it is HTTP/2 end to end, so framing, `grpc-status` trailers, flow
/// control, deadline propagation, and cancellation behave exactly as they do on
/// the direct gRPC pool.
///
/// Everything undispatchable still FAILS CLOSED with a gRPC UNAVAILABLE and
/// never falls back to a direct dial: a cross-cluster target with no transport
/// tag, a cross-cluster `mesh.mtls` target missing its SNI override / trust
/// domain, a corrupted target declaring BOTH mesh transports, and any target
/// whose pinned identity / dial metadata cannot be resolved are all refused
/// before any dial. A Sidecar `ingress[]` **Unix-socket** target (issue #3261)
/// is refused for the same reason: this bridge has no Unix transport, and its
/// `target.host:target.port` is a schema-only loopback placeholder, so a direct
/// dial would reach an unrelated listener instead of the socket.
fn resolve_h3_grpc_transport<'a>(
    state: &'a ProxyState,
    target: Option<&'a UpstreamTarget>,
    asserted_source_identity: Option<&crate::identity::SpiffeId>,
) -> Result<grpc_proxy::GrpcDispatchTransport<'a>, grpc_proxy::GrpcTransportError> {
    // Delegated to the SHARED resolver the standard H1/H2 native-gRPC branch
    // also uses (issue #3728), so the two frontends cannot drift on target
    // validation, dial-plan resolution, or error mapping.
    crate::proxy::resolve_grpc_dispatch_transport(state, target, asserted_source_identity)
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_grpc<S>(
    state: &ProxyState,
    epoch: &RequestEpoch,
    proxy: &Proxy,
    stream: &mut RequestStream<S, Bytes>,
    method: &str,
    proxy_headers: &HashMap<String, String>,
    path: &str,
    query_string: &str,
    backend_url: &str,
    strip_len: usize,
    backend_path_is_policy_bound: bool,
    lb_hash_key: Option<&str>,
    upstream_target: Option<&UpstreamTarget>,
    upstream_balancer: Option<&Arc<LoadBalancer>>,
    cb_target_key: Option<&str>,
    cb_probe: &crate::proxy::HalfOpenProbeGuard,
    prebuffered_body: Option<Vec<u8>>,
    prebuffered_body_charge: Option<crate::proxy::response_buffer_budget::RequestBufferPermit>,
    raw_prebuffered_body_bytes: u64,
    client_ip: &str,
    xff_append_ip: &str,
    backend_start: Instant,
    ctx: &mut RequestContext,
    plugins: &[Arc<dyn Plugin>],
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
    initial_response_header_policy_names: Arc<Vec<String>>,
    backend_admission_plugins: &[Arc<dyn Plugin>],
    mut preacquired_backend_admission: crate::proxy::PreacquiredBackendAdmission,
    requires_response_body_buffering: bool,
    response_committed_plugins: &[Arc<dyn Plugin>],
    sticky_cookie_needed: bool,
    request_authority: Option<&str>,
    response_trailer_governance: ResponseTrailerGovernance<'_>,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes> + Send,
{
    // Effective client-facing ceilings for this request: each global knob
    // narrowed by any active route ceiling, `0` still meaning unlimited. The H3
    // cross-protocol bridge buffers request bodies and coalesces responses, so
    // both directions must be bounded by the route policy the client was
    // admitted under (`GHSA-xrfj-852f-645j`).
    let route_request_body_limit = ctx.route_request_body_limit();
    let effective_max_grpc_recv_size_bytes = crate::proxy::effective_request_body_limit(
        state.max_grpc_recv_size_bytes,
        route_request_body_limit,
    );
    let effective_max_response_body_size_bytes = ctx.effective_max_response_body_size_bytes();
    let hyper_method = match hyper::Method::from_bytes(method.as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            return write_grpc_error_for_request(
                stream,
                ctx,
                grpc_proxy::grpc_status::UNIMPLEMENTED,
                "Method Not Allowed",
                backend_start,
                0,
                initial_response_header_policy_plugins,
            )
            .await;
        }
    };
    let mut current_target = upstream_target.cloned().map(Arc::new);
    let mut current_cb_target_key = cb_target_key.map(str::to_owned);
    let mut current_url = backend_url.to_string();

    // FAIL CLOSED on a target whose mesh transport this bridge cannot dispatch
    // over, BEFORE reading the request body or dialing (issues #2003, #3284,
    // see `resolve_h3_grpc_transport`). A `mesh.mtls` target resolves to the
    // SVID-mTLS transport and a `mesh.hbone` target to the nested-HTTP/2 HBONE
    // transport, both of which continue; a malformed cross-cluster,
    // ambiguous-transport, or unmaterializable-identity target is refused here.
    // The probe slot a HALF_OPEN breaker may have admitted is released,
    // mirroring the pre-dispatch rejects below.
    //
    // The attempt behind `result`, for the caller's destination labels
    // (issue #8114). Every retry dispatch replaces it.
    let mut mesh_attempt = ctx.begin_mesh_attempt(current_target.as_ref());
    let initial_grpc_transport = match resolve_h3_grpc_transport(
        state,
        current_target.as_deref(),
        ctx.peer_spiffe_id.as_ref(),
    ) {
        Ok(transport) => transport.for_attempt(&mesh_attempt),
        Err(transport_error) => {
            let message = transport_error.message();
            let diagnostic = transport_error.diagnostic().as_str();
            warn!(
                proxy_id = %proxy.id,
                target_host = current_target.as_deref().map(|t| t.host.as_str()).unwrap_or(""),
                target_port = current_target.as_deref().map(|t| t.port).unwrap_or(0),
                diagnostic,
                refusal = ?transport_error,
                message,
                "cross-protocol H3→gRPC: no dispatchable mesh transport for the selected target; \
                 failing closed with gRPC UNAVAILABLE instead of an unauthenticated direct dial"
            );
            cb_probe.release_neutral();
            return write_grpc_error_for_request(
                stream,
                ctx,
                grpc_proxy::grpc_status::UNAVAILABLE,
                message,
                backend_start,
                0,
                initial_response_header_policy_plugins,
            )
            .await;
        }
    };

    let grpc_auth = crate::proxy::request_upload_auth_deadline(
        Some(ctx),
        state.env_config.authenticated_stream_max_lifetime_seconds,
    );
    let upload_bound = crate::proxy::auth_lifetime::ComposedAuthBound::compose(
        ctx.grpc_deadline_at(),
        grpc_auth.as_ref().map(|(plan, _, _)| *plan),
    );
    // This path is intentionally replayable: body-mutating plugins and retry
    // policy require a complete request before the first upstream attempt.
    // Streaming-safe calls are routed through `dispatch_grpc_streaming`, whose
    // channel-backed `GrpcBody` commits DATA incrementally and disables retry.
    // The size ceiling uses `max_grpc_recv_size_bytes` (not
    // `max_request_body_size_bytes`) so H3 gRPC matches the H1/H2 gRPC limit —
    // an `https` proxy serves any client HTTP version uniformly.
    let body_was_prebuffered = prebuffered_body.is_some();
    // The shared request-buffer charge for the body (#6009): handed in with a
    // prebuffered body, or taken by the drain below. Published with the body.
    let mut bridge_upload_charge = prebuffered_body_charge;
    let body = if let Some(buffered) = prebuffered_body {
        buffered
    } else {
        let upload = H3RetainedUpload::admit(
            effective_max_grpc_recv_size_bytes,
            ctx.h3_wire_request_content_length(),
        );
        match super::server::collect_h3_request_body_under_authorization(
            drain_h3_body(stream, upload, &mut bridge_upload_charge),
            upload_bound,
            proxy.backend_read_timeout_ms,
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(crate::proxy::response_buffer_budget::RetainRejection::BudgetExhausted)) => {
                cb_probe.release_neutral();
                return boxed_write_bridge_upload_refusal(
                    stream,
                    HttpFlavor::Grpc,
                    plugins,
                    ctx,
                    BridgeUploadRefusal::BufferCapacity,
                    response_committed_plugins,
                    initial_response_header_policy_plugins,
                    backend_start,
                )
                .await;
            }
            Ok(Err(crate::proxy::response_buffer_budget::RetainRejection::TooLarge)) => {
                // The reject writer emits HEADERS then STOP_SENDING; do not reverse
                // that order with a pre-write halt (would duplicate STOP_SENDING).
                cb_probe.release_neutral();
                return boxed_write_bridge_upload_refusal(
                    stream,
                    HttpFlavor::Grpc,
                    plugins,
                    ctx,
                    BridgeUploadRefusal::TooLarge,
                    response_committed_plugins,
                    initial_response_header_policy_plugins,
                    backend_start,
                )
                .await;
            }
            Err(super::server::H3RequestBodyReadError::Read(e)) => {
                warn!(
                    proxy_id = %proxy.id,
                    error = %e,
                    "cross-protocol H3→gRPC: request body read failed"
                );
                cb_probe.release_neutral();
                if let Some(abort) = e.proven_client_abort_with_peer(ctx.peer_connection.as_ref()) {
                    return Box::pin(write_bridge_upload_client_disconnect(
                        stream,
                        abort,
                        HttpFlavor::Grpc,
                        plugins,
                        ctx,
                        response_committed_plugins,
                        initial_response_header_policy_plugins,
                        backend_start,
                    ))
                    .await;
                }
                if e.failure() == H3RequestReadFailure::GatewayTerminated {
                    return Ok(bridge_upload_gateway_closed_outcome(
                        stream,
                        ctx,
                        true,
                        backend_start,
                    ));
                }
                return write_grpc_error_for_request(
                    stream,
                    ctx,
                    grpc_proxy::grpc_status::INVALID_ARGUMENT,
                    "Request body read error",
                    backend_start,
                    0,
                    initial_response_header_policy_plugins,
                )
                .await;
            }
            Err(super::server::H3RequestBodyReadError::TimedOut) => {
                cb_probe.release_neutral();
                // Request-aware writer with halt_recv=false so the bounded
                // terminal write completes before STOP_SENDING. The vendored
                // h3-quinn transport keeps the receive stream reachable after
                // this mid-recv_data cancel, so halt it explicitly once the
                // shared grace settles. Keep gRPC-Web shaping via ctx.
                let write = write_grpc_error_for_request_with_recv_halt(
                    stream,
                    ctx,
                    grpc_proxy::grpc_status::DEADLINE_EXCEEDED,
                    "Request body read timed out",
                    backend_start,
                    0,
                    initial_response_header_policy_plugins,
                    false,
                );
                let result =
                    match crate::http3::stream_util::await_post_deadline_terminal_response_write(
                        write,
                    )
                    .await
                    {
                        Ok(outcome) => Ok(outcome),
                        Err(crate::http3::stream_util::H3ResponseWriteError::Write(_)) => {
                            // Client reset the response half after rejection was
                            // selected — keep accounting rather than dropping the
                            // already-rejected request as a bare transport Err.
                            crate::http3::stream_util::abort_response_stream(stream);
                            Ok(terminal_deadline_write_aborted_outcome(
                                StatusCode::OK.as_u16(),
                                0,
                                backend_start,
                                0,
                                true,
                            ))
                        }
                        Err(crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded) => {
                            crate::http3::stream_util::abort_response_stream(stream);
                            Ok(terminal_deadline_write_aborted_outcome(
                                StatusCode::OK.as_u16(),
                                0,
                                backend_start,
                                0,
                                false,
                            ))
                        }
                    };
                crate::http3::stream_util::halt_request_body(stream);
                return result;
            }
            Err(super::server::H3RequestBodyReadError::DeadlineExceeded(Some(termination))) => {
                ctx.record_authorization_termination_once(termination, grpc_auth_family(ctx));
                cb_probe.release_neutral();
                return write_grpc_authorization_expired_terminal(
                    stream,
                    ctx,
                    termination,
                    backend_start,
                    0,
                    initial_response_header_policy_plugins,
                )
                .await;
            }
            Err(super::server::H3RequestBodyReadError::DeadlineExceeded(None)) => {
                ctx.mark_gateway_deadline_response_selected();
                cb_probe.release_neutral();
                let mut outcome = write_final_body_reject(
                    stream,
                    HttpFlavor::Grpc,
                    plugins,
                    ctx,
                    crate::plugins::grpc_deadline_exceeded_plugin_result(),
                    response_committed_plugins,
                    initial_response_header_policy_plugins,
                    RejectWriteAccounting {
                        backend_start,
                        bytes_sent: 0,
                    },
                    FinalRejectHooks::Standard,
                )
                .await?;
                crate::proxy::log_rejected_request(
                    plugins,
                    ctx,
                    outcome.response_status,
                    backend_start,
                    "grpc_deadline_buffered_h3_bridge_upload",
                    0,
                )
                .await;
                outcome.rejection_logged = true;
                return Ok(outcome);
            }
        }
    };
    let bytes_sent = if body_was_prebuffered {
        raw_prebuffered_body_bytes
    } else {
        body.len() as u64
    };
    if ctx.native_grpc_incremental_framing_check() {
        let mut validator = crate::plugins::utils::json_sniff::NativeGrpcStreamFrameValidator::new(
            effective_max_grpc_recv_size_bytes,
        );
        if validator.push(&body).is_err() || validator.finish().is_err() {
            drop(body);
            drop(bridge_upload_charge);
            cb_probe.release_neutral();
            drop(preacquired_backend_admission.take_if_acquired());
            return write_grpc_error_for_request(
                stream,
                ctx,
                grpc_proxy::grpc_status::INVALID_ARGUMENT,
                "gRPC request body is not a valid sequence of gRPC frames",
                backend_start,
                bytes_sent,
                initial_response_header_policy_plugins,
            )
            .await;
        }
    }
    // `body` is already the backend-visible native representation: a prebuffered
    // body went through `apply_request_body_plugins_with_context` in
    // `cross_protocol::run` (that is where gRPC-Web text base64 is decoded and
    // the terminal trailer frame is split off), and the non-prebuffered arm is
    // reachable only when no body-transforming plugin is configured. `bytes_sent`
    // above stays the raw client-wire length.
    crate::plugins::mesh::prometheus_helpers::record_native_grpc_message_count(
        ctx,
        &ctx.grpc_request_messages_observed,
        &body,
    );

    // Build the backend-facing header map (X-Forwarded-*, Via, Forwarded,
    // Early-Data) via the shared helper so the buffered and streaming H3 gRPC
    // paths cannot drift on forwarding-header synthesis.
    let hmap = build_h3_grpc_backend_headers(
        state,
        proxy_headers,
        client_ip,
        xff_append_ip,
        ctx.request_is_secure,
        ctx.is_early_data,
    );

    // Stream the response whenever the per-request streaming policy
    // permits it. The previous `!grpc_has_retry &&` gate forced buffering
    // any time retry was configured, even though the retry loop below
    // only fires on CONNECTION errors that surface BEFORE any response
    // headers arrive (`BackendUnavailable` / `BackendTimeout::Connect`).
    // Once a response begins flowing the loop breaks out and never has to
    // inspect the body, so the streaming-vs-buffering choice for the
    // RESPONSE is orthogonal to whether the REQUEST body needs to be
    // replayable. Coupling them silently downgraded server-streaming /
    // bidi gRPC responses to "wait for the whole body" — the same
    // trailer-stall PR #497 fixed on the H1/H2 path.
    let grpc_has_retry = crate::retry::can_retry_connection_failures(proxy.retry.as_ref());
    let stream_grpc_response = crate::proxy::should_stream_response_body(
        proxy,
        plugins,
        ctx,
        requires_response_body_buffering,
    );
    // Every attempt shares the one charged allocation; the charge is released
    // when the last copy drops, once dispatch and every retry are done (#6009).
    // A body a request-body plugin grew past what the budget can cover is
    // refused rather than retained uncharged.
    let Some(body_bytes) = publish_h3_retained_body(body, bridge_upload_charge.take()) else {
        cb_probe.release_neutral();
        return boxed_write_bridge_upload_refusal(
            stream,
            HttpFlavor::Grpc,
            plugins,
            ctx,
            BridgeUploadRefusal::BufferCapacity,
            response_committed_plugins,
            initial_response_header_policy_plugins,
            backend_start,
        )
        .await;
    };
    let (initial_hmap, initial_body, retry_hmap, retry_body) = if grpc_has_retry {
        (
            hmap.clone(),
            body_bytes.clone(),
            Some(hmap),
            Some(body_bytes),
        )
    } else {
        (hmap, body_bytes, None, None)
    };
    let mut backend_admission_start = Instant::now();
    let mut backend_admission_permits =
        if let Some(permits) = preacquired_backend_admission.take_if_acquired() {
            permits
        } else {
            match run_cross_protocol_backend_admission_or_reject(
                backend_admission_plugins,
                plugins,
                ctx,
                proxy,
                current_target.as_deref(),
                HttpFlavor::Grpc,
                stream,
                backend_start,
                bytes_sent,
                state,
                cb_probe,
                None,
            )
            .await?
            {
                Ok(permits) => permits,
                // Probe release happens inside the helper, before the reject write.
                Err(outcome) => return Ok(outcome),
            }
        };
    // Held for the whole dispatch: its drop is the one least-connections
    // release for the current attempt (issue #5693).
    let mut lb_connection_guard = None;
    record_cross_protocol_connection_start(
        &mut lb_connection_guard,
        upstream_balancer,
        current_target.as_deref(),
    );
    // `initial_hmap` already contains the complete backend-bound header set
    // (plugin-transformed end-to-end headers + canonical forwarding headers
    // synthesized by this bridge). The shared gRPC core merge treats its
    // `proxy_headers` arg as authoritative — absent keys are removals — so
    // pass a folded view of the prebuilt map plus trusted assertions rather
    // than assertions alone (which would wipe `content-type` / metadata).
    let merge_proxy_headers =
        merge_proxy_headers_for_prebuilt_h3_grpc(&initial_hmap, proxy_headers);
    let grpc_connection_proxy =
        crate::proxy::resolve_backend_connection_proxy_for_target(proxy, current_target.as_deref());
    let grpc_dispatch_proxy = grpc_connection_proxy.as_ref();
    let peeked_native_trailers = ctx.take_native_grpc_peeked_prefix().1.and_then(|trailers| {
        crate::proxy::body::sanitize_peeked_request_trailers(
            trailers,
            &ctx.request_trailer_credential_header_names(),
        )
    });
    // The attempt's `otel_tracing` CLIENT span (issue #5867).
    let attempt_span = ctx.begin_backend_attempt_span(&current_url, &merge_proxy_headers);
    let mut result = {
        let attempt = proxy_grpc_request_from_bytes(
            hyper_method.clone(),
            initial_hmap,
            initial_body,
            crate::plugins::grpc_web::staged_request_trailers(&ctx.grpc_web_request_trailers)
                .or_else(|| peeked_native_trailers.clone()),
            grpc_dispatch_proxy,
            &current_url,
            &initial_grpc_transport,
            attempt_span.headers(&merge_proxy_headers),
            stream_grpc_response,
            effective_max_response_body_size_bytes,
            ctx.grpc_deadline_at(),
            grpc_auth.as_ref(),
        );
        tokio::pin!(attempt);
        attempt_span.scope(attempt).await
    };
    // A stall the matched rule's per-attempt budget (`backendRequest`) cut is
    // the backend's, exactly as on the H1/H2 gRPC path (#5646).
    crate::proxy::charge_grpc_route_attempt_budget_expiry(ctx, &mut result);
    // Set once the retry loop recorded the attempt behind `result`, and
    // cleared by every retry dispatch, so a loop that stops without
    // dispatching again records no attempt twice (issue #5867).
    let mut last_attempt_recorded = false;

    if grpc_has_retry
        && let Some(retry_config) = &proxy.retry
        && let (Some(hmap), Some(body_bytes)) = (retry_hmap, retry_body)
    {
        let route_retry_ceiling = crate::proxy::route_retry_ceiling(proxy).unwrap_or(0);
        let mut attempt = 0u32;
        loop {
            // Pre-wire predicate for the H3→gRPC retry loop, derived from
            // the typed kind (NOT a wildcard match on `BackendUnavailable`).
            // The retry-on-connect-failure path bypasses `retry_on_methods`,
            // which is only safe when the request bytes never reached the
            // backend's application layer — i.e. when the kind is in the
            // `is_connect_class()` set (DNS / TCP connect / TLS handshake /
            // H2 handshake / H2c handshake / InvalidServerName).
            // `BackendUnavailable::BackendRequest` is post-wire by definition
            // (emitted from `sender.send_request().await` after H2 / ALPN)
            // and MUST be excluded so non-idempotent gRPC POSTs aren't
            // silently replayed on a mid-stream failure. `BackendTimeout::Connect`
            // is the connect-timeout timer — pre-wire by construction.
            // A regression test
            // (`test_every_connect_class_kind_classifies_as_pre_wire`)
            // structurally enforces that every kind in `is_connect_class()`
            // also satisfies `request_reached_wire(class) == false`, so the
            // predicate here cannot drift from the unified wire boundary in
            // [`crate::retry::request_reached_wire`].
            let is_connection_error = match &result {
                // A gateway-side egress denial dialed no backend, so it is not a
                // connect-class failure even though its kind is (issue #7811;
                // the H1/H2 native-gRPC loops apply the same exclusion).
                Err(e @ grpc_proxy::GrpcProxyError::BackendUnavailable { kind, .. }) => {
                    kind.is_connect_class() && !crate::retry::grpc_error_is_egress_policy_denial(e)
                }
                Err(grpc_proxy::GrpcProxyError::BackendTimeout {
                    kind: grpc_proxy::GrpcTimeoutKind::Connect,
                    ..
                }) => true,
                _ => false,
            };
            if !is_connection_error
                || !retry_config.retry_on_connect_failure
                || attempt >= route_retry_ceiling
                || !crate::proxy::current_retry_attempt_allowed(
                    route_retry_ceiling,
                    proxy,
                    current_target.as_deref(),
                    attempt,
                )
            {
                break;
            }

            let retry_target = select_next_cross_protocol_retry_target(
                state,
                epoch,
                proxy,
                lb_hash_key,
                current_target.as_ref(),
                strip_len,
                backend_path_is_policy_bound,
                path,
                query_string,
                client_ip,
                proxy_headers,
                request_authority,
                route_retry_ceiling,
                attempt,
            );
            if matches!(
                &retry_target,
                CrossProtocolRetryTarget::BackendPathMismatch
                    | CrossProtocolRetryTarget::RetryBudgetExceeded
            ) {
                break;
            }

            let retry_error_class = result
                .as_ref()
                .err()
                .map(crate::retry::classify_grpc_proxy_error);
            if let Some(error_class) = retry_error_class {
                crate::proxy::record_port_exhaustion_if_class(&state.overload, error_class);
            }
            record_cross_protocol_backend_admission_outcome(
                &mut backend_admission_permits,
                502,
                true,
                retry_error_class,
                backend_admission_start.elapsed(),
            );
            record_cross_protocol_retry_failure(
                state,
                proxy,
                &mut lb_connection_guard,
                current_cb_target_key.as_deref(),
                502,
                true,
                retry_error_class,
                cb_probe,
            );
            // Reported to passive health and least-latency only once it is
            // known not to be served (#7742), against the target that failed.
            let unserved_attempt_elapsed = backend_admission_start.elapsed();
            // This attempt is settled and a retry replaces it (issue #5867),
            // with its TLS failure detail as the other gRPC paths note it
            // (issue #5875).
            if retry_error_class == Some(crate::retry::ErrorClass::TlsError)
                && let Err(error) = &result
            {
                crate::diagnostic_ref::note_backend_tls_failure(ctx.diagnostic_slot(), error);
            }
            let retry_on_wire = grpc_proxy::grpc_dispatch_reached_wire(&result, retry_error_class);
            ctx.record_backend_dispatch_outcome(retry_error_class, retry_on_wire);
            ctx.record_backend_attempt(retry_error_class, retry_on_wire, None);
            last_attempt_recorded = true;

            // The failed attempt's route budget ends here: backoff is bounded
            // by the RPC's total deadline alone (H1/H2 parity, #5646).
            ctx.end_grpc_route_attempt();
            let delay = crate::retry::retry_delay(retry_config, attempt);
            if let Some(deadline) = ctx.grpc_deadline_at() {
                if tokio::time::timeout_at(deadline, tokio::time::sleep(delay))
                    .await
                    .is_err()
                {
                    record_cross_protocol_unserved_attempt_health(
                        state,
                        proxy,
                        epoch,
                        upstream_balancer,
                        current_target.as_deref(),
                        current_cb_target_key.as_deref(),
                        502,
                        true,
                        retry_error_class,
                        unserved_attempt_elapsed,
                    );
                    result = Err(grpc_proxy::GrpcProxyError::ClientDeadlineExceeded(
                        grpc_proxy::GrpcDeadlinePhase::RetryBackoff,
                    ));
                    // No attempt was served, so the sample names no peer.
                    mesh_attempt = MeshAttempt::default();
                    break;
                }
            } else {
                tokio::time::sleep(delay).await;
            }
            attempt += 1;

            // Kept so a breaker refusal below can restore the target that
            // produced the result being served.
            let pre_rotation_target = current_target.clone();
            let pre_rotation_cb_target_key = current_cb_target_key.clone();
            let pre_rotation_url = current_url.clone();
            if let CrossProtocolRetryTarget::Selected(next_target, next_cb_target_key, next_url) =
                retry_target
            {
                current_target = Some(next_target);
                current_cb_target_key = Some(next_cb_target_key);
                current_url = next_url;
            }

            // Re-resolve the transport for the ROTATED target (issues #2003,
            // #3284): the pre-dispatch resolution above only classified the
            // FIRST selected target, so a mixed mesh/non-mesh upstream can
            // rotate onto a target with a different transport. Rotation onto a
            // `mesh.mtls` target re-dials over ITS mesh transport (a fresh
            // pinned peer / east-west plan, never the previous target's
            // session); rotation onto an undispatchable one still fails closed
            // rather than direct-dialing past the secured transport. The prior
            // attempt's failure was already recorded and the probe slot
            // released above, so only the refusal is written here.
            let retry_mesh_attempt = ctx.begin_mesh_attempt(current_target.as_ref());
            let grpc_retry_transport = match resolve_h3_grpc_transport(
                state,
                current_target.as_deref(),
                ctx.peer_spiffe_id.as_ref(),
            ) {
                Ok(transport) => transport.for_attempt(&retry_mesh_attempt),
                Err(transport_error) => {
                    let message = transport_error.message();
                    let diagnostic = transport_error.diagnostic().as_str();
                    warn!(
                        proxy_id = %proxy.id,
                        target_host = current_target
                            .as_deref()
                            .map(|t| t.host.as_str())
                            .unwrap_or(""),
                        target_port = current_target.as_deref().map(|t| t.port).unwrap_or(0),
                        diagnostic,
                        refusal = ?transport_error,
                        message,
                        "cross-protocol H3→gRPC: retry rotated onto a target with no \
                         dispatchable mesh transport; failing closed with gRPC UNAVAILABLE"
                    );
                    record_cross_protocol_unserved_attempt_health(
                        state,
                        proxy,
                        epoch,
                        upstream_balancer,
                        pre_rotation_target.as_deref(),
                        pre_rotation_cb_target_key.as_deref(),
                        502,
                        true,
                        retry_error_class,
                        unserved_attempt_elapsed,
                    );
                    return write_grpc_error_for_request(
                        stream,
                        ctx,
                        grpc_proxy::grpc_status::UNAVAILABLE,
                        message,
                        backend_start,
                        bytes_sent,
                        initial_response_header_policy_plugins,
                    )
                    .await;
                }
            };

            // Admit this attempt through the breaker of the target it will dial
            // (issue #6799) after the backoff and the rotated target's transport
            // screen, immediately before backend admission — the H1/H2 gRPC
            // retry loop's order. An OPEN breaker ends the retries: the previous
            // attempt, already recorded, is served against the target that
            // produced it, and the retired guard keeps the terminal record from
            // settling it twice.
            if !crate::proxy::admit_retry_attempt(
                state,
                proxy,
                current_cb_target_key.as_deref(),
                cb_probe,
            ) {
                current_target = pre_rotation_target;
                current_cb_target_key = pre_rotation_cb_target_key;
                current_url = pre_rotation_url;
                break;
            }
            record_cross_protocol_unserved_attempt_health(
                state,
                proxy,
                epoch,
                upstream_balancer,
                pre_rotation_target.as_deref(),
                pre_rotation_cb_target_key.as_deref(),
                502,
                true,
                retry_error_class,
                unserved_attempt_elapsed,
            );

            warn!(
                proxy_id = %proxy.id,
                attempt = attempt,
                max_retries = retry_config.max_retries,
                "Retrying cross-protocol H3→gRPC backend request"
            );
            backend_admission_start = Instant::now();
            backend_admission_permits = match run_cross_protocol_backend_admission_or_reject(
                backend_admission_plugins,
                plugins,
                ctx,
                proxy,
                current_target.as_deref(),
                HttpFlavor::Grpc,
                stream,
                backend_start,
                bytes_sent,
                state,
                cb_probe,
                None,
            )
            .await?
            {
                Ok(permits) => permits,
                // Probe release happens inside the helper, before the reject write.
                Err(outcome) => return Ok(outcome),
            };
            record_cross_protocol_connection_start(
                &mut lb_connection_guard,
                upstream_balancer,
                current_target.as_deref(),
            );

            // Stream the retry response under the same conditions as the
            // initial attempt. Hard-coding `false` here would silently
            // downgrade a server-streaming RPC to fully buffered the
            // moment a transient TCP RST hit the very first attempt —
            // exactly the trailer-stall PR #497 fixed on the H1/H2 path.
            // Safe because this loop only retries pre-headers connection
            // errors; once a response begins it breaks out untouched.
            let grpc_retry_connection_proxy =
                crate::proxy::resolve_backend_connection_proxy_for_target(
                    proxy,
                    current_target.as_deref(),
                );
            let grpc_retry_dispatch_proxy = grpc_retry_connection_proxy.as_ref();
            let retry_merge_proxy_headers =
                merge_proxy_headers_for_prebuilt_h3_grpc(&hmap, proxy_headers);
            // A fresh route attempt budget for this retry (a no-op unless the
            // matched rule carries one), still capped by the total deadline.
            ctx.begin_grpc_route_attempt();
            // This retry's own `otel_tracing` CLIENT span (issue #5867).
            let attempt_span =
                ctx.begin_backend_attempt_span(&current_url, &retry_merge_proxy_headers);
            result = {
                let attempt = proxy_grpc_request_from_bytes(
                    hyper_method.clone(),
                    hmap.clone(),
                    body_bytes.clone(),
                    // A retry replays the complete request, trailers included.
                    crate::plugins::grpc_web::staged_request_trailers(
                        &ctx.grpc_web_request_trailers,
                    )
                    .or_else(|| peeked_native_trailers.clone()),
                    grpc_retry_dispatch_proxy,
                    &current_url,
                    &grpc_retry_transport,
                    attempt_span.headers(&retry_merge_proxy_headers),
                    stream_grpc_response,
                    effective_max_response_body_size_bytes,
                    ctx.grpc_deadline_at(),
                    grpc_auth.as_ref(),
                );
                tokio::pin!(attempt);
                attempt_span.scope(attempt).await
            };
            last_attempt_recorded = false;
            mesh_attempt = retry_mesh_attempt;
            crate::proxy::charge_grpc_route_attempt_budget_expiry(ctx, &mut result);
        }
    }
    // The final attempt's dispatch provenance, as proxy core's gRPC path
    // records it; re-recording an attempt the loop already recorded leaves the
    // state unchanged. The port-exhaustion counter would count it twice.
    let dispatch_error = result
        .as_ref()
        .err()
        .map(crate::retry::classify_grpc_proxy_error);
    if let Some(error_class) = dispatch_error
        && !last_attempt_recorded
    {
        crate::proxy::record_port_exhaustion_if_class(&state.overload, error_class);
    }
    let dispatch_on_wire = grpc_proxy::grpc_dispatch_reached_wire(&result, dispatch_error);
    ctx.record_backend_dispatch_outcome(dispatch_error, dispatch_on_wire);
    if !last_attempt_recorded {
        if dispatch_error == Some(crate::retry::ErrorClass::TlsError)
            && let Err(error) = &result
        {
            crate::diagnostic_ref::note_backend_tls_failure(ctx.diagnostic_slot(), error);
        }
        ctx.record_backend_attempt(dispatch_error, dispatch_on_wire, None);
    }
    ctx.end_mesh_attempt();
    if dispatch_on_wire {
        annotate_mesh_attempt(ctx, &mesh_attempt);
    }

    let final_backend_resolved_ip =
        resolve_cross_protocol_backend_ip(state, proxy, current_target.as_deref()).await;

    // Re-derive the sticky-affinity binding decision against the target that
    // actually produced this response: the retry loop above rotates
    // `current_target`, and every rotated candidate this bridge refuses to dial
    // (mesh-transport screen, backend-path mismatch) returns before reaching
    // here, so `current_target` is the served backend. Without this an honored
    // cookie would survive a rotation and steer the next request straight back
    // to the endpoint that just failed.
    let sticky_cookie_needed = crate::proxy::backend_dispatch::sticky_cookie_reissue_target(
        sticky_cookie_needed,
        upstream_target,
        current_target.as_deref(),
    )
    .is_some();

    if (result.is_ok()
        || matches!(
            &result,
            Err(grpc_proxy::GrpcProxyError::AuthorizationExpired { .. })
        ))
        && let Some(termination) = crate::proxy::request_authorization_termination(
            ctx,
            state.env_config.authenticated_stream_max_lifetime_seconds,
        )
    {
        cb_probe.release_neutral();
        drop(backend_admission_permits.take());
        return write_grpc_authorization_expired_terminal(
            stream,
            ctx,
            termination,
            backend_start,
            bytes_sent,
            initial_response_header_policy_plugins,
        )
        .await;
    }
    match result {
        Ok(GrpcResponseKind::Buffered(resp)) => {
            // Buffered variant: pool extracted trailers up front. Run the full
            // response-hook pipeline (after_proxy, sticky cookie,
            // on_response_body, transform, on_final_response_body) on a merged
            // header+trailer VIEW, exactly like the main gRPC buffered path, so
            // a response hook that edits or removes a (header-shadowed or
            // trailer-only) gRPC trailer is reconciled onto the wire identically
            // on H1/H2 and H3 (#1614). `resp.headers` is left untouched as the
            // pristine backend initial-header reference for that reconciliation.
            //
            // Capture the backend's true gRPC terminal status for the
            // admission/adaptive-concurrency sample BEFORE building the plugin
            // view or running ANY response hook — exactly like the main gRPC
            // buffered path (`proxy::handle_proxy_request`, which snapshots
            // `grpc_backend_dispatch_status` before its merge/writeback). gRPC
            // application failures ride in the `grpc-status` trailer under
            // HTTP 200, and a sanitizing/rejecting hook may later rewrite, drop,
            // or reject on that trailer; sampling the limiter from post-hook
            // output (or the raw HTTP 200) would mislabel an UNAVAILABLE/INTERNAL
            // backend as healthy. `resp.trailers` / `resp.headers` are the
            // untouched backend maps here, so this is the backend result, not
            // plugin output.
            let grpc_backend_dispatch_status =
                crate::proxy::grpc_proxy::grpc_admission_status_from_maps(
                    &resp.trailers,
                    &resp.headers,
                    resp.status,
                );
            if let Some(grpc_status) =
                crate::proxy::grpc_proxy::grpc_status_from_maps(&resp.trailers, &resp.headers)
            {
                ctx.metadata
                    .insert("grpc_status".to_string(), grpc_status.to_string());
            }
            let (mut plugin_response_headers, header_shadowed_trailer_keys) =
                crate::proxy::grpc_proxy::build_grpc_plugin_header_view(
                    &resp.headers,
                    &resp.trailers,
                );
            // Same gRPC-Web trailer-frame provenance as the H1/H2 buffered path:
            // record backend trailer names and collision values so the body
            // frame neither copies initial-header-only fields nor substitutes
            // an initial value for a same-name backend trailer.
            if crate::plugins::grpc_web::request_is_grpc_web_translated(ctx) {
                crate::plugins::grpc_web::record_backend_trailer_provenance_for_frame(
                    &mut ctx.metadata,
                    &resp.headers,
                    &resp.trailers,
                );
            }
            let mut authoritative_trailers_only_terminal_metadata = (resp.body.is_empty()
                && resp.trailers.is_empty())
            .then(|| {
                crate::proxy::grpc_proxy::GrpcTerminalMetadataSnapshot::from_headers(&resp.headers)
            });
            // A gRPC-Web client's terminal metadata rides in the BODY trailer
            // frame, and the gateway-authored replacements below empty the
            // header/trailer maps of `grpc-status` on purpose because that is the
            // shape the client must receive. Track when that happened so the
            // metadata refresh does not read the emptied maps as a hook-removed
            // status and overwrite the status the replacement recorded with the
            // synthesized UNKNOWN(2). Same rule, same reason, as the buffered
            // H1/H2 gRPC path in `proxy::handle_proxy_request`.
            let client_terminal_metadata_is_body_framed =
                crate::plugins::grpc_web::client_uses_grpc_web(ctx);
            let mut terminal_metadata_is_body_framed = false;
            // Capture original response invariants before `after_proxy` rewrites
            // the header view below, exactly as `dispatch_plain` and the native
            // H3 path do. `resp.headers` is the untouched backend initial header
            // map, so the shared representation gate can prove this response's
            // original content coding and range/delta state instead of reading a
            // header map a hook may already have rewritten.
            crate::http3::server::stamp_h3_original_response_metadata(
                ctx,
                resp.status,
                &resp.headers,
            );
            ctx.begin_buffered_initial_response_header_policy(
                initial_response_header_policy_names,
                &resp.headers,
                &plugin_response_headers,
            );
            let after_proxy_reject = if !plugins.is_empty() {
                crate::proxy::run_after_proxy_hooks(
                    plugins,
                    ctx,
                    resp.status,
                    &mut plugin_response_headers,
                )
                .await
            } else {
                None
            };
            // Keep policy state on `ctx` through body transforms so gRPC-Web
            // trailer framing sees BufferedInitialResponseHeaderPolicyState
            // outcomes; take it after transform for wire reconciliation.
            if let Some(reject) = after_proxy_reject {
                let _ = ctx.take_buffered_initial_response_header_policy();
                let reject_status = reject.status_code;
                let mut outcome = match write_final_body_reject(
                    stream,
                    HttpFlavor::Grpc,
                    plugins,
                    ctx,
                    PluginResult::RejectBinary {
                        status_code: reject.status_code,
                        body: reject.body,
                        headers: reject.headers,
                    },
                    response_committed_plugins,
                    initial_response_header_policy_plugins,
                    RejectWriteAccounting {
                        backend_start,
                        bytes_sent,
                    },
                    FinalRejectHooks::Standard,
                )
                .await
                {
                    Ok(outcome) => outcome,
                    Err(error) => {
                        debug!(
                            "cross-protocol H3 gRPC buffered after_proxy reject header write failed: {error}"
                        );
                        record_cross_protocol_header_write_disconnect(
                            state,
                            proxy,
                            epoch,
                            upstream_balancer,
                            current_target.as_ref(),
                            current_cb_target_key.as_deref(),
                            reject_status,
                            resp.status,
                            cb_probe,
                            backend_start,
                            &mut backend_admission_permits,
                            backend_admission_start.elapsed(),
                        );
                        return Ok(cross_protocol_header_write_disconnect_outcome(
                            reject_status,
                            false,
                            bytes_sent,
                            backend_start,
                            Some(strip_query_from_backend_url(&current_url)),
                            final_backend_resolved_ip.clone(),
                        ));
                    }
                };
                record_backend_outcome_no_conn_end(
                    state,
                    proxy,
                    &epoch.load_balancer,
                    upstream_balancer,
                    current_target.as_deref(),
                    current_cb_target_key.as_deref(),
                    outcome.response_status,
                    false,
                    None,
                    cb_probe.settle(),
                    false,
                    backend_start.elapsed(),
                );
                // Feed the limiter the BACKEND result, not the gateway policy reject
                // in `outcome.response_status`: an after_proxy hook rejected locally,
                // so training on the policy status would wrongly shrink the backend
                // limit. But the backend result is the gRPC terminal status, not the
                // raw HTTP 200 — gRPC failures ride on HTTP 200, and a hook can reject
                // *because* of a backend `grpc-status: 14`. Use the pre-hook
                // `grpc_backend_dispatch_status` (mapped from the untouched backend
                // trailers) so a failing backend still shrinks, matching the main path.
                record_cross_protocol_backend_admission_outcome(
                    &mut backend_admission_permits,
                    grpc_backend_dispatch_status,
                    false,
                    None,
                    backend_admission_start.elapsed(),
                );
                outcome.backend_target = Some(strip_query_from_backend_url(&current_url));
                outcome.backend_resolved_ip = final_backend_resolved_ip.clone();
                return Ok(outcome);
            }
            // Run the buffered response-body hook pipeline in the same order as
            // the main gRPC proxy path so reject/transform semantics stay
            // transport-independent. Hooks operate on the merged view; the wire
            // `response_headers` is assembled from it after trailer
            // reconciliation below, and the sticky-affinity cookie is injected
            // onto those final initial headers (matching the main path) so a
            // trailer-only backend `set-cookie` cannot divert it into the wire
            // trailers.
            let mut response_status = resp.status;
            let mut response_body = resp.body;
            // Preserve the native gRPC representation for message accounting.
            // A later gRPC-Web transform may base64/reframe the client-visible
            // bytes, which are not themselves native length-prefixed frames.
            let backend_response_body_for_message_count = response_body.clone();
            let mut response_trailers = resp.trailers;
            if normalize_response_body_for_inspection(
                plugins,
                ctx,
                &mut response_status,
                &mut plugin_response_headers,
                &mut response_body,
                initial_response_header_policy_plugins,
            )
            .await
            {
                if ctx.gateway_deadline_response_selected() {
                    crate::proxy::grpc_proxy::select_buffered_grpc_terminal_response(
                        &plugin_response_headers,
                        &mut response_trailers,
                        &mut authoritative_trailers_only_terminal_metadata,
                    );
                    terminal_metadata_is_body_framed |= client_terminal_metadata_is_body_framed;
                } else if ctx.gateway_capacity_response_selected() {
                    crate::proxy::grpc_proxy::select_buffered_grpc_terminal_response(
                        &plugin_response_headers,
                        &mut response_trailers,
                        &mut authoritative_trailers_only_terminal_metadata,
                    );
                    let _ = ctx.take_buffered_initial_response_header_policy();
                    terminal_metadata_is_body_framed |= client_terminal_metadata_is_body_framed;
                } else {
                    // Same ordering contract as the transform phase below: the
                    // decode-only normalize rewrite must not let the trailer
                    // retirement masquerade as a policy-owned header removal.
                    ctx.record_buffered_initial_response_header_later_mutations(
                        &mut plugin_response_headers,
                    );
                    crate::proxy::grpc_proxy::discard_grpc_application_trailers_after_body_rewrite(
                        &mut plugin_response_headers,
                        &mut response_trailers,
                        &header_shadowed_trailer_keys,
                    );
                }
            }
            // Set once an earlier body phase selects a gateway-authored terminal
            // response. Transforms still run so gRPC-Web can emit the correct
            // client wire shape, but final-body validators must not replace the
            // selected error. A retained-response capacity terminal is already
            // protocol-correct and skips those later mutating phases.
            let mut response_body_rejected = ctx.gateway_capacity_response_selected();
            if !response_body_rejected {
                for plugin in plugins.iter() {
                    let result = match crate::plugins::await_grpc_deadline(
                        ctx.grpc_deadline_at(),
                        plugin.on_response_body(
                            ctx,
                            response_status,
                            &mut plugin_response_headers,
                            &response_body,
                        ),
                    )
                    .await
                    {
                        Ok(result) => result,
                        Err(()) => {
                            ctx.mark_gateway_deadline_response_selected();
                            crate::plugins::grpc_deadline_exceeded_plugin_result()
                        }
                    };
                    match result {
                        PluginResult::Continue => {
                            if crate::proxy::install_pending_buffered_response_capacity_refusal(
                                ctx,
                                &mut response_status,
                                &mut plugin_response_headers,
                                &mut response_body,
                                crate::proxy::InitialResponseHeaderPolicySource::Prefiltered(
                                    initial_response_header_policy_plugins,
                                ),
                            ) {
                                crate::proxy::grpc_proxy::select_buffered_grpc_terminal_response(
                                    &plugin_response_headers,
                                    &mut response_trailers,
                                    &mut authoritative_trailers_only_terminal_metadata,
                                );
                                let _ = ctx.take_buffered_initial_response_header_policy();
                                terminal_metadata_is_body_framed |=
                                    client_terminal_metadata_is_body_framed;
                                response_body_rejected = true;
                                break;
                            }
                            ctx.record_deadline_response_header_plugin(
                                plugin.as_ref(),
                                &plugin_response_headers,
                            );
                        }
                        reject @ PluginResult::Reject { .. }
                        | reject @ PluginResult::RejectBinary { .. } => {
                            debug!(
                                plugin = plugin.name(),
                                "Plugin rejected buffered H3 gRPC response body"
                            );
                            apply_buffered_grpc_plugin_reject(
                                plugins,
                                ctx,
                                reject,
                                &mut response_status,
                                &mut plugin_response_headers,
                                &mut response_body,
                                &mut response_trailers,
                            )
                            .await;
                            crate::proxy::grpc_proxy::select_buffered_grpc_terminal_response(
                                &plugin_response_headers,
                                &mut response_trailers,
                                &mut authoritative_trailers_only_terminal_metadata,
                            );
                            let _ = ctx.take_buffered_initial_response_header_policy();
                            response_body_rejected = true;
                            break;
                        }
                    }
                }
            }
            // Capture normalize / inspect header mutations before gRPC-Web
            // frames trailers from the live compatibility view.
            ctx.record_buffered_initial_response_header_later_mutations(
                &mut plugin_response_headers,
            );
            // A response-body transform like grpc_web reads the gRPC status from
            // the headers map it is handed. The merged view already carries the
            // gRPC trailers (grpc-status / grpc-message and any trailer-only
            // keys; a trailer never overrides a real header), so the transform
            // sees the true terminal status instead of synthesizing UNKNOWN(2),
            // while the wire trailers stay separate for the split H3 wire shape.
            // content-length updates land on the view and flow into the wire
            // headers after reconciliation below.
            //
            // The shared representation gate runs first, on the same merged view
            // the transforms see. A rejection here replaces the response, so the
            // backend trailers no longer describe the bytes being sent and are
            // dropped — the same rule the deadline replacement below follows.
            let owned_grpc_web_response_content_type =
                crate::plugins::grpc_web::retained_response_content_type(ctx).map(str::to_owned);
            let grpc_web_response_content_type = owned_grpc_web_response_content_type.as_deref();
            let (response_replaced, representation_rewritten) =
                crate::proxy::transform_buffered_response_body_with_deadline(
                    plugins,
                    ctx,
                    crate::proxy::buffered_response_representation_origin(response_body_rejected),
                    &mut response_status,
                    &mut plugin_response_headers,
                    &mut response_body,
                    grpc_web_response_content_type,
                    initial_response_header_policy_plugins,
                )
                .await;
            if response_replaced {
                crate::proxy::grpc_proxy::select_buffered_grpc_terminal_response(
                    &plugin_response_headers,
                    &mut response_trailers,
                    &mut authoritative_trailers_only_terminal_metadata,
                );
                let _ = ctx.take_buffered_initial_response_header_policy();
                terminal_metadata_is_body_framed |= grpc_web_response_content_type.is_some();
                response_body_rejected = true;
            }
            // Mirror the main buffered gRPC path: take policy state for wire
            // reconciliation and record genuine transform-phase edits before
            // later trailer retirement. Discarding application trailers here
            // (before reconcile + gRPC-Web body-frame sync) would leave only
            // reserved terminal keys and sync would rebuild a sparse frame
            // that drops ASCII/binary custom metadata on properly framed
            // H3→H2 bodies.
            let mut buffered_initial_response_header_policy_state =
                ctx.take_buffered_initial_response_header_policy();
            if let Some(policy_state) = buffered_initial_response_header_policy_state.as_mut() {
                Arc::make_mut(policy_state)
                    .record_later_response_header_mutations(&mut plugin_response_headers);
            }
            let defer_application_trailer_discard = representation_rewritten;
            if !response_body_rejected {
                for plugin in plugins.iter() {
                    if plugin.enforces_final_client_visible_response_body(ctx) {
                        continue;
                    }
                    let result = match crate::plugins::await_grpc_deadline(
                        ctx.grpc_deadline_at(),
                        plugin.on_final_response_body(
                            ctx,
                            response_status,
                            &plugin_response_headers,
                            &response_body,
                        ),
                    )
                    .await
                    {
                        Ok(result) => result,
                        Err(()) => {
                            ctx.mark_gateway_deadline_response_selected();
                            crate::plugins::grpc_deadline_exceeded_plugin_result()
                        }
                    };
                    match result {
                        PluginResult::Continue => {}
                        reject @ PluginResult::Reject { .. }
                        | reject @ PluginResult::RejectBinary { .. } => {
                            debug!(
                                plugin = plugin.name(),
                                "Plugin rejected finalized buffered H3 gRPC response body"
                            );
                            apply_buffered_grpc_plugin_reject(
                                plugins,
                                ctx,
                                reject,
                                &mut response_status,
                                &mut plugin_response_headers,
                                &mut response_body,
                                &mut response_trailers,
                            )
                            .await;
                            crate::proxy::grpc_proxy::select_buffered_grpc_terminal_response(
                                &plugin_response_headers,
                                &mut response_trailers,
                                &mut authoritative_trailers_only_terminal_metadata,
                            );
                            buffered_initial_response_header_policy_state = None;
                            response_body_rejected = true;
                            break;
                        }
                    }
                }
            }

            // Reconcile hook edits/removals from the merged view back into the
            // wire trailers, then assemble the initial HEADERS frame from the
            // view. H3 keeps the split wire shape whenever the backend supplied
            // real trailers. A backend Trailers-Only response instead already
            // carries terminal metadata in an END_STREAM initial HEADERS block;
            // when the body and trailer map are empty, preserve those existing
            // terminal fields across policy replay. `resp.headers` still holds
            // the pristine backend initial headers for the shadowed-key edit
            // detection. Strip merged trailer copies (and any trailer-only keys)
            // out of the initial headers; header-shadowed keys stay real headers
            // whose true trailing value rides the wire trailer.
            //
            // Capture the backend's original trailer `set-cookie` (issue #1638)
            // before reconciliation overwrites it, mirroring the main gRPC path.
            let original_trailer_set_cookie = response_trailers.get("set-cookie").cloned();
            crate::proxy::grpc_proxy::reconcile_grpc_trailers_from_view(
                &mut response_trailers,
                &plugin_response_headers,
                &resp.headers,
                &header_shadowed_trailer_keys,
                buffered_initial_response_header_policy_state.as_deref(),
            );
            // Status of the reframed translated gRPC-Web trailer frame,
            // recorded over the map-based refresh below (#7811, #8099).
            let mut translated_frame_terminal: Option<crate::plugins::grpc_web::GrpcWebTerminal> =
                None;
            // Body-framed gRPC-Web trailers must match reconciled wire trailers.
            if !terminal_metadata_is_body_framed
                && crate::plugins::grpc_web::request_is_grpc_web_translated(ctx)
            {
                let http_status = ctx
                    .metadata
                    .get(crate::plugins::grpc_web::META_GRPC_WEB_HTTP_STATUS)
                    .and_then(|value| value.parse::<u16>().ok());
                // Owned: the reframe runs inside a call that also takes
                // `&mut plugin_response_headers`, so the content type cannot
                // stay borrowed from that map.
                let content_type = plugin_response_headers.get("content-type").cloned();
                // Keep the charged original body alive while the covering window
                // builds any replacement through a bounded sink
                // (GHSA-pwcm-6rh8-f2gh).
                let retained_ceiling = ctx.retained_response_body_ceiling();
                let stored = crate::proxy::store_charged_grpc_web_reframed_body(
                    ctx,
                    &mut response_status,
                    &mut response_body,
                    &mut plugin_response_headers,
                    retained_ceiling,
                    content_type.as_deref(),
                    &response_trailers,
                    http_status,
                    initial_response_header_policy_plugins,
                );
                if let Some((synced_len, true)) = stored {
                    // The body's trailer frame now is exactly the one built
                    // from these trailers: record its status and message, not
                    // the looser map parse, so the log matches the client
                    // (#7811, #8099).
                    translated_frame_terminal =
                        Some(crate::plugins::grpc_web::translated_trailer_frame_terminal(
                            &response_trailers,
                            http_status,
                        ));
                    plugin_response_headers
                        .insert("content-length".to_string(), synced_len.to_string());
                } else if stored.is_none() {
                    // The shared capacity refusal is already a complete
                    // gRPC-Web body-framed terminal. Do not let the backend's
                    // old native trailers or policy snapshot overwrite it.
                    terminal_metadata_is_body_framed = true;
                    response_trailers.clear();
                    buffered_initial_response_header_policy_state = None;
                    let _ = ctx.take_buffered_initial_response_header_policy();
                }
            }
            // Retire compatibility-view application trailers only after the
            // body frame has been synced from the reconciled map.
            if defer_application_trailer_discard {
                crate::proxy::grpc_proxy::discard_grpc_application_trailers_after_body_rewrite(
                    &mut plugin_response_headers,
                    &mut response_trailers,
                    &header_shadowed_trailer_keys,
                );
            }
            // Admission retains the pristine backend status; transaction
            // metadata follows the post-hook status that the H3 client sees.
            crate::proxy::grpc_proxy::refresh_grpc_status_metadata_with_body_framed_terminal(
                &mut ctx.metadata,
                &response_trailers,
                &plugin_response_headers,
                terminal_metadata_is_body_framed,
            );
            if let Some(emitted) = translated_frame_terminal {
                emitted.record(&mut ctx.metadata);
            }
            let mut response_headers = plugin_response_headers;
            let authoritative_terminal_metadata =
                if response_body.is_empty() && response_trailers.is_empty() {
                    authoritative_trailers_only_terminal_metadata.as_ref()
                } else {
                    None
                };
            crate::proxy::grpc_proxy::finalize_buffered_grpc_split_response(
                &mut response_headers,
                &mut response_trailers,
                &header_shadowed_trailer_keys,
                buffered_initial_response_header_policy_state.as_deref(),
                authoritative_terminal_metadata,
                original_trailer_set_cookie.as_deref(),
            );
            // Inject the sticky-affinity cookie onto the final initial headers,
            // matching the main gRPC path's ordering. Doing it here rather than on
            // the merged view ensures it lands in the wire HEADERS frame even when
            // the backend sent a trailer-only `set-cookie` (a non-shadowed trailer
            // key that the strip loop above just removed from the headers).
            // The buffered variant also records the affinity cookie as
            // gateway-owned before the `response_committed` hooks below can
            // rebuild this response as a gRPC deadline error, which retains
            // gateway-owned headers only.
            crate::http3::server::inject_sticky_cookie_with_deadline_provenance(
                ctx,
                epoch,
                proxy,
                current_target.as_deref(),
                sticky_cookie_needed,
                &mut response_headers,
            );
            // The backend's true gRPC terminal status for the admission sample was
            // captured as `grpc_backend_dispatch_status` at the top of this arm,
            // before any hook could rewrite/drop `grpc-status` and before the
            // grpc_web trailer-clear just below — adaptive concurrency trains on the
            // backend result, not plugin output (matching the main gRPC path).
            //
            // A transform that converted away from native gRPC (grpc_web appends
            // a gRPC-Web trailer frame to the body and relabels the content-type)
            // must not ALSO emit native H3 trailers, or terminal status would be
            // double-signalled — mirror the main gRPC path's guard.
            if !response_trailers.is_empty()
                && response_headers.get("content-type").is_some_and(|ct| {
                    !crate::proxy::backend_dispatch::is_native_grpc_content_type(ct.as_bytes())
                })
            {
                response_trailers.clear();
            }

            if !response_committed_plugins.is_empty()
                && crate::proxy::run_deadline_bounded_response_committed_hooks(
                    response_committed_plugins,
                    ctx,
                    &mut response_status,
                    &mut response_headers,
                    &mut response_body,
                    initial_response_header_policy_plugins,
                )
                .await
            {
                response_trailers.clear();
            }

            if let Some(termination) = crate::proxy::request_authorization_termination(
                ctx,
                state.env_config.authenticated_stream_max_lifetime_seconds,
            ) {
                cb_probe.release_neutral();
                drop(backend_admission_permits.take());
                return write_grpc_authorization_expired_terminal(
                    stream,
                    ctx,
                    termination,
                    backend_start,
                    bytes_sent,
                    initial_response_header_policy_plugins,
                )
                .await;
            }
            let response_bound = crate::proxy::auth_lifetime::ComposedAuthBound::compose(
                ctx.grpc_deadline_at(),
                grpc_auth.as_ref().map(|(plan, _, _)| *plan),
            );
            let terminal_gateway_deadline = ctx.gateway_deadline_response_selected();
            // Buffered bridge response: `response_body` below IS the wire body,
            // so framing is derived from it rather than from which plugin phase
            // produced the response. `apply_buffered_grpc_plugin_reject` replaces
            // `response_headers` with `normalize_h3_grpc_reject` output, which
            // copies every plugin-supplied field except content-type /
            // grpc-status / grpc-message — without a body-derived decision a
            // plugin-authored `Content-Length` would survive onto a
            // trailers-only response that sends no DATA frames, which RFC 9114
            // §4.1.2 makes malformed. Mirrors the main buffered gRPC path.
            let grpc_framing =
                ClientResponseFraming::for_buffered_grpc(response_status, response_body.len());
            sanitize_client_response_headers_for_wire(&mut response_headers, grpc_framing);
            let gateway_owned_headers = super::server::finalize_h3_response_gateway_headers(
                ctx,
                state.via_header_http2.as_deref(),
                &mut response_headers,
                false,
                response_status,
            );
            response_trailers
                .retain(|name, _| !gateway_owned_headers.owns(&name.to_ascii_lowercase()));
            let header_write = if terminal_gateway_deadline {
                crate::http3::stream_util::await_terminal_response_write_before_deadline(
                    response_bound.deadline(),
                    send_response_headers_with_framing(
                        stream,
                        response_status,
                        &response_headers,
                        grpc_framing,
                    ),
                )
                .await
            } else {
                crate::http3::stream_util::await_response_write_before_deadline(
                    response_bound.deadline(),
                    send_response_headers_with_framing(
                        stream,
                        response_status,
                        &response_headers,
                        grpc_framing,
                    ),
                )
                .await
            };
            if let Err(error) = header_write {
                if let Some(termination) = response_bound.expired_authorization() {
                    ctx.record_authorization_termination_once(termination, grpc_auth_family(ctx));
                    cb_probe.release_neutral();
                    drop(backend_admission_permits.take());
                    crate::proxy::insert_grpc_error_metadata(
                        &mut ctx.metadata,
                        grpc_proxy::grpc_status::UNAUTHENTICATED,
                        termination.grpc_message(),
                    );
                    crate::http3::stream_util::abort_response_stream(stream);
                    return Ok(terminal_deadline_write_aborted_outcome(
                        200,
                        0,
                        backend_start,
                        bytes_sent,
                        false,
                    ));
                }
                if matches!(
                    error,
                    crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded
                ) {
                    crate::proxy::insert_grpc_error_metadata(
                        &mut ctx.metadata,
                        grpc_proxy::grpc_status::DEADLINE_EXCEEDED,
                        GATEWAY_DEADLINE_EXCEEDED_MESSAGE,
                    );
                    crate::http3::stream_util::abort_response_stream(stream);
                } else {
                    debug!("cross-protocol H3 gRPC buffered response header write failed");
                }
                record_cross_protocol_header_write_disconnect(
                    state,
                    proxy,
                    epoch,
                    upstream_balancer,
                    current_target.as_ref(),
                    current_cb_target_key.as_deref(),
                    response_status,
                    response_status,
                    cb_probe,
                    backend_start,
                    &mut backend_admission_permits,
                    backend_admission_start.elapsed(),
                );
                return Ok(cross_protocol_header_write_disconnect_outcome(
                    response_status,
                    false,
                    bytes_sent,
                    backend_start,
                    Some(strip_query_from_backend_url(&current_url)),
                    final_backend_resolved_ip.clone(),
                ));
            }
            let mut bytes_streamed = 0;
            let mut body_completed = true;
            let mut client_disconnected = false;
            let mut authorization_terminated = false;
            // A `HEAD` response carries no body bytes (RFC 9110 §9.3.2).
            if !response_body.is_empty() && !crate::http3::server::h3_request_is_head() {
                let body_len = response_body.len() as u64;
                let body_write = if terminal_gateway_deadline {
                    crate::http3::stream_util::await_terminal_response_write_before_deadline(
                        response_bound.deadline(),
                        stream.send_data(response_body),
                    )
                    .await
                } else {
                    crate::http3::stream_util::await_response_write_before_deadline(
                        response_bound.deadline(),
                        stream.send_data(response_body),
                    )
                    .await
                };
                match body_write {
                    Ok(()) => {
                        bytes_streamed = body_len;
                        if !response_body_rejected && !terminal_gateway_deadline {
                            crate::plugins::mesh::prometheus_helpers::record_complete_grpc_message_count(
                                &ctx.grpc_response_messages_observed,
                                &backend_response_body_for_message_count,
                            );
                        }
                    }
                    Err(crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded) => {
                        if let Some(termination) = response_bound.expired_authorization() {
                            ctx.record_authorization_termination_once(
                                termination,
                                grpc_auth_family(ctx),
                            );
                            authorization_terminated = true;
                            crate::proxy::insert_grpc_error_metadata(
                                &mut ctx.metadata,
                                grpc_proxy::grpc_status::UNAUTHENTICATED,
                                termination.grpc_message(),
                            );
                        } else {
                            crate::proxy::insert_grpc_error_metadata(
                                &mut ctx.metadata,
                                grpc_proxy::grpc_status::DEADLINE_EXCEEDED,
                                GATEWAY_DEADLINE_EXCEEDED_MESSAGE,
                            );
                        }
                        crate::http3::stream_util::abort_response_stream(stream);
                        body_completed = false;
                    }
                    Err(crate::http3::stream_util::H3ResponseWriteError::Write(_)) => {
                        debug!("cross-protocol H3 gRPC body send_data failed");
                        client_disconnected = true;
                        body_completed = false;
                    }
                }
            }
            if body_completed && !response_trailers.is_empty() {
                // Split LF-joined duplicate metadata before HeaderValue
                // construction — same native buffered emit path as H2.
                let trailer_map = crate::proxy::grpc_proxy::buffered_grpc_trailers_to_header_map(
                    &response_trailers,
                );
                let trailer_write = if terminal_gateway_deadline {
                    crate::http3::stream_util::await_terminal_response_write_before_deadline(
                        response_bound.deadline(),
                        stream.send_trailers(trailer_map),
                    )
                    .await
                } else {
                    crate::http3::stream_util::await_response_write_before_deadline(
                        response_bound.deadline(),
                        stream.send_trailers(trailer_map),
                    )
                    .await
                };
                let trailer_and_finish = match trailer_write {
                    Ok(()) if terminal_gateway_deadline => {
                        crate::http3::stream_util::await_terminal_response_write_before_deadline(
                            response_bound.deadline(),
                            stream.finish(),
                        )
                        .await
                    }
                    Ok(()) => {
                        crate::http3::stream_util::await_response_write_before_deadline(
                            response_bound.deadline(),
                            stream.finish(),
                        )
                        .await
                    }
                    Err(error) => Err(error),
                };
                if let Err(error) = trailer_and_finish {
                    if matches!(
                        error,
                        crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded
                    ) {
                        if let Some(termination) = response_bound.expired_authorization() {
                            ctx.record_authorization_termination_once(
                                termination,
                                grpc_auth_family(ctx),
                            );
                            authorization_terminated = true;
                            crate::proxy::insert_grpc_error_metadata(
                                &mut ctx.metadata,
                                grpc_proxy::grpc_status::UNAUTHENTICATED,
                                termination.grpc_message(),
                            );
                        } else {
                            crate::proxy::insert_grpc_error_metadata(
                                &mut ctx.metadata,
                                grpc_proxy::grpc_status::DEADLINE_EXCEEDED,
                                GATEWAY_DEADLINE_EXCEEDED_MESSAGE,
                            );
                        }
                        crate::http3::stream_util::abort_response_stream(stream);
                    } else {
                        warn!("H3 gRPC trailer or FIN write failed");
                        // Never let the dropped send half FIN a response whose
                        // terminal trailers did not go out.
                        crate::http3::stream_util::abort_response_stream(stream);
                        client_disconnected = true;
                    }
                    body_completed = false;
                }
            } else if body_completed {
                let finish = if terminal_gateway_deadline {
                    crate::http3::stream_util::await_terminal_response_write_before_deadline(
                        response_bound.deadline(),
                        stream.finish(),
                    )
                    .await
                } else {
                    crate::http3::stream_util::await_response_write_before_deadline(
                        response_bound.deadline(),
                        stream.finish(),
                    )
                    .await
                };
                if let Err(error) = finish {
                    if matches!(
                        error,
                        crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded
                    ) {
                        if let Some(termination) = response_bound.expired_authorization() {
                            ctx.record_authorization_termination_once(
                                termination,
                                grpc_auth_family(ctx),
                            );
                            authorization_terminated = true;
                            crate::proxy::insert_grpc_error_metadata(
                                &mut ctx.metadata,
                                grpc_proxy::grpc_status::UNAUTHENTICATED,
                                termination.grpc_message(),
                            );
                        } else {
                            crate::proxy::insert_grpc_error_metadata(
                                &mut ctx.metadata,
                                grpc_proxy::grpc_status::DEADLINE_EXCEEDED,
                                GATEWAY_DEADLINE_EXCEEDED_MESSAGE,
                            );
                        }
                        crate::http3::stream_util::abort_response_stream(stream);
                    } else {
                        debug!("H3 stream finish failed");
                        client_disconnected = true;
                    }
                    body_completed = false;
                }
            }
            // A completed buffered gRPC response carries its backend outcome in the
            // grpc-status trailer (HTTP 200), captured pre-hook as
            // `grpc_backend_dispatch_status`, so an UNAVAILABLE/INTERNAL backend must
            // count as a failure, not look healthy, for the breaker, passive health,
            // least-latency AND the admission limiter — exactly as the streaming
            // arm and the H1/H2 gRPC path record it (issue #7189). An incomplete
            // stream stays a client disconnect, matching H1/H2.
            let backend_outcome_status = if body_completed {
                grpc_backend_dispatch_status
            } else {
                response_status
            };
            if authorization_terminated {
                cb_probe.release_neutral();
                drop(backend_admission_permits.take());
            } else {
                record_backend_outcome_no_conn_end(
                    state,
                    proxy,
                    &epoch.load_balancer,
                    upstream_balancer,
                    current_target.as_deref(),
                    current_cb_target_key.as_deref(),
                    backend_outcome_status,
                    false,
                    None,
                    cb_probe.settle(),
                    false,
                    backend_start.elapsed(),
                );
            }
            record_cross_protocol_backend_admission_outcome(
                &mut backend_admission_permits,
                backend_outcome_status,
                false,
                if body_completed {
                    None
                } else {
                    Some(ErrorClass::ClientDisconnect)
                },
                backend_admission_start.elapsed(),
            );
            Ok(CrossProtocolOutcome {
                response_status,
                response_streamed: false,
                bytes_streamed,
                bytes_sent,
                backend_target: Some(strip_query_from_backend_url(&current_url)),
                backend_resolved_ip: final_backend_resolved_ip.clone(),
                body_completed,
                client_disconnected,
                connection_error: false,
                error_class: authorization_terminated.then_some(ErrorClass::ClientDisconnect),
                body_error_class: if body_completed {
                    None
                } else {
                    Some(ErrorClass::ClientDisconnect)
                },
                backend_total_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
                backend_ttfb_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
                rejection_logged: false,
                route_deadline_cut: false,
            })
        }
        Ok(GrpcResponseKind::Streaming(streaming)) => {
            handle_h3_grpc_streaming_response(
                stream,
                streaming,
                state,
                epoch,
                proxy,
                upstream_balancer,
                current_target.as_ref(),
                current_cb_target_key.as_deref(),
                cb_probe,
                backend_start,
                &mut backend_admission_permits,
                backend_admission_start,
                plugins,
                initial_response_header_policy_plugins,
                ctx,
                sticky_cookie_needed,
                bytes_sent,
                &current_url,
                final_backend_resolved_ip.clone(),
                // Buffered-request path: the body was fully drained + size-checked
                // before dispatch, so there is no streaming pump / client-abort flag.
                None,
                response_trailer_governance,
            )
            .await
        }
        Err(err) => {
            // Preserve DEADLINE_EXCEEDED / RESOURCE_EXHAUSTED / INTERNAL
            // semantics from the main gRPC path rather than collapsing
            // every failure to UNAVAILABLE. Also call the shared
            // `classify_grpc_proxy_error` so `body_error_class` on the
            // outcome matches what the H1/H2 gRPC path would emit for
            // the same failure mode (timeout vs connect-refused vs TLS).
            let error_class = crate::retry::classify_grpc_proxy_error(&err);
            let (grpc_status_code, grpc_message): (u32, &str) = match &err {
                grpc_proxy::GrpcProxyError::ClientDeadlineExceeded(_) => (
                    grpc_proxy::grpc_status::DEADLINE_EXCEEDED,
                    GATEWAY_DEADLINE_EXCEEDED_MESSAGE,
                ),
                // Raised only by a dispatch whose transport reads the client
                // body itself; this bridge's reader does, and keeps its own
                // record. Listed for exhaustiveness.
                grpc_proxy::GrpcProxyError::ClientUploadFailed { disconnected } => {
                    grpc_proxy::client_upload_failure_terminal(*disconnected)
                }
                grpc_proxy::GrpcProxyError::BackendTimeout { .. } => (
                    grpc_proxy::grpc_status::DEADLINE_EXCEEDED,
                    "Backend deadline exceeded",
                ),
                grpc_proxy::GrpcProxyError::ResourceExhausted(_) => (
                    grpc_proxy::grpc_status::RESOURCE_EXHAUSTED,
                    "Request payload exceeded backend limit",
                ),
                grpc_proxy::GrpcProxyError::InvalidArgument(_) => (
                    grpc_proxy::grpc_status::INVALID_ARGUMENT,
                    "Invalid gRPC framing",
                ),
                grpc_proxy::GrpcProxyError::ResponseTooLarge(_) => (
                    grpc_proxy::grpc_status::RESOURCE_EXHAUSTED,
                    "Response payload exceeded limit",
                ),
                // Gateway-local retention capacity, not an oversized payload:
                // same resource/capacity status, distinct fixed message, and a
                // health-neutral error class (GHSA-pwcm-6rh8-f2gh).
                grpc_proxy::GrpcProxyError::ResponseBufferCapacity(_) => (
                    crate::proxy::response_buffer_budget::RESPONSE_BUFFER_OVERLOAD_GRPC_STATUS,
                    crate::proxy::response_buffer_budget::RESPONSE_BUFFER_OVERLOAD_GRPC_MESSAGE,
                ),
                grpc_proxy::GrpcProxyError::Internal(_) => (
                    grpc_proxy::grpc_status::INTERNAL,
                    grpc_proxy::GRPC_INTERNAL_GATEWAY_ERROR_MESSAGE,
                ),
                grpc_proxy::GrpcProxyError::BackendUnavailable { .. } => err
                    .protocol_mismatch_status()
                    .unwrap_or((grpc_proxy::grpc_status::UNAVAILABLE, "Service unavailable")),
                grpc_proxy::GrpcProxyError::AuthorizationExpired { termination, .. } => (
                    grpc_proxy::grpc_status::UNAUTHENTICATED,
                    termination.grpc_message(),
                ),
            };
            // Derive `connection_error` from the unified
            // `request_reached_wire` boundary instead of hard-coding `true`.
            // Hard-coding it tripped the circuit breaker / passive-health
            // counter as a connect-class failure for post-wire errors
            // (BackendRequest now `ConnectionReset`, read timeouts,
            // ResourceExhausted/Internal where the request bytes already
            // crossed the wire). Mirrors the H1/H2 gRPC path so a single
            // predicate governs `connection_error` everywhere.
            let connection_error =
                !matches!(&err, grpc_proxy::GrpcProxyError::ClientDeadlineExceeded(_))
                    && !crate::retry::request_reached_wire(error_class);
            let (health_status, health_class) = grpc_bridge_failure_health(&err, error_class);
            warn!(
                proxy_id = %proxy.id,
                error = %err,
                class = ?error_class,
                grpc_status = grpc_status_code,
                connection_error,
                "cross-protocol H3→gRPC backend call failed"
            );
            record_backend_outcome_no_conn_end(
                state,
                proxy,
                &epoch.load_balancer,
                upstream_balancer,
                current_target.as_deref(),
                current_cb_target_key.as_deref(),
                health_status,
                connection_error,
                Some(health_class),
                cb_probe.settle(),
                false,
                backend_start.elapsed(),
            );
            record_cross_protocol_backend_admission_outcome(
                &mut backend_admission_permits,
                health_status,
                connection_error,
                Some(health_class),
                backend_admission_start.elapsed(),
            );
            // A gateway-authored backend failure names its phase in the
            // transaction log, as on HTTP/1.1 and HTTP/2 (#7824); the writer
            // records the status itself.
            if !matches!(
                &err,
                grpc_proxy::GrpcProxyError::AuthorizationExpired { .. }
            ) {
                ctx.metadata.insert(
                    "rejection_phase".to_string(),
                    GRPC_BACKEND_ERROR_REJECTION_PHASE.to_string(),
                );
            }
            let mut outcome = write_grpc_error_for_request(
                stream,
                ctx,
                grpc_status_code,
                grpc_message,
                backend_start,
                bytes_sent,
                initial_response_header_policy_plugins,
            )
            .await?;
            outcome.backend_target = Some(strip_query_from_backend_url(&current_url));
            outcome.connection_error = connection_error;
            outcome.error_class = Some(error_class);
            outcome.backend_resolved_ip = final_backend_resolved_ip.clone();
            Ok(outcome)
        }
    }
}

/// Backend-health `(status, class)` for an H3→gRPC bridge dispatch failure.
///
/// `GrpcProxyError::Internal` is a gateway-side construction failure before
/// any dial (backend TLS config, backend URL/authority could not be built), so
/// it must not trip the breaker, ding passive health or shrink adaptive
/// concurrency: it is recorded as a health-neutral, non-retryable
/// `DispatchPolicyRejected` `500`, as the HTTP/1.1-HTTP/2 path (which settles
/// it neutrally) and the native-HTTP/3 dispatch do (#6773). The transaction
/// log keeps the granular class. Every other failure keeps `502` + its class.
pub(crate) fn grpc_bridge_failure_health(
    err: &grpc_proxy::GrpcProxyError,
    error_class: ErrorClass,
) -> (u16, ErrorClass) {
    if matches!(err, grpc_proxy::GrpcProxyError::Internal(_)) {
        (500, ErrorClass::DispatchPolicyRejected)
    } else {
        (502, error_class)
    }
}

/// Same output as [`BoxedPlainDispatchFuture`], named for the streaming gRPC
/// dispatcher so the two boxing factories stay legible side by side.
type BoxedGrpcStreamingDispatchFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = PlainDispatchResult> + Send + 'a>>;

/// Construct the streaming gRPC bridge dispatcher out of line and keep its
/// concrete coroutine on the heap.
///
/// Same stack-budget invariant as [`boxed_dispatch_plain`], one level up:
/// [`dispatch_grpc_streaming`] is awaited directly in `handle_h3_request`, the
/// ONE generic H3 request future every stream is polled through, so at
/// `opt-level = 0` its split-stream upload pump, channel-backed body, and
/// response relay occupy a fixed frame slot on every H3 request — including the
/// Plain-over-mesh-mTLS dispatch that never reaches it.
///
/// The thin `async move` trampoline is intentional for the same reason it is in
/// [`boxed_dispatch_plain`]: `Box::pin(dispatch_grpc_streaming(..))` would still
/// materialize the concrete future as a stack temporary in this factory.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(crate) fn boxed_dispatch_grpc_streaming<'a>(
    state: &'a ProxyState,
    epoch: &'a RequestEpoch,
    proxy: &'a Proxy,
    stream: RequestStream<H3FrontendStream, Bytes>,
    method: &'a str,
    proxy_headers: &'a HashMap<String, String>,
    backend_url: &'a str,
    upstream_target: Option<&'a UpstreamTarget>,
    upstream_balancer: Option<&'a Arc<LoadBalancer>>,
    cb_target_key: Option<&'a str>,
    cb_probe: &'a crate::proxy::HalfOpenProbeGuard,
    client_ip: &'a str,
    xff_append_ip: &'a str,
    backend_start: Instant,
    ctx: &'a mut RequestContext,
    plugins: &'a [Arc<dyn Plugin>],
    initial_response_header_policy_plugins: &'a [Arc<dyn Plugin>],
    backend_admission_plugins: &'a [Arc<dyn Plugin>],
    sticky_cookie_needed: bool,
    response_trailer_governance: ResponseTrailerGovernance<'a>,
) -> BoxedGrpcStreamingDispatchFuture<'a> {
    Box::pin(async move {
        dispatch_grpc_streaming(
            state,
            epoch,
            proxy,
            stream,
            method,
            proxy_headers,
            backend_url,
            upstream_target,
            upstream_balancer,
            cb_target_key,
            cb_probe,
            client_ip,
            xff_append_ip,
            backend_start,
            ctx,
            plugins,
            initial_response_header_policy_plugins,
            backend_admission_plugins,
            sticky_cookie_needed,
            response_trailer_governance,
        )
        .await
    })
}

/// The H3→gRPC bridge pump's ONE published upload fault (issue #6772): a
/// single atomic, so a reader can never pair one cause with another's failure.
/// Each failed read is classified positively by
/// `stream_util::classify_h3_request_read_error`.
const GRPC_BRIDGE_UPLOAD_OK: u8 = 0;
const GRPC_BRIDGE_UPLOAD_CLIENT_ABORT: u8 = 1;
const GRPC_BRIDGE_UPLOAD_MALFORMED_TRAILERS: u8 = 2;
const GRPC_BRIDGE_UPLOAD_MALFORMED_BODY: u8 = 3;
const GRPC_BRIDGE_UPLOAD_GATEWAY_TERMINATED: u8 = 4;

/// The bridge upload fault code for a failed read of the client's upload.
/// `trailers` is whether the read was the trailer section's.
fn grpc_bridge_upload_fault(error: &h3::error::StreamError, trailers: bool) -> u8 {
    match classify_h3_request_read_error(error) {
        H3RequestReadFailure::ClientAbort => GRPC_BRIDGE_UPLOAD_CLIENT_ABORT,
        H3RequestReadFailure::Malformed if trailers => GRPC_BRIDGE_UPLOAD_MALFORMED_TRAILERS,
        H3RequestReadFailure::Malformed => GRPC_BRIDGE_UPLOAD_MALFORMED_BODY,
        H3RequestReadFailure::GatewayTerminated => GRPC_BRIDGE_UPLOAD_GATEWAY_TERMINATED,
    }
}

/// Refuse an H3→gRPC bridge upload whose DATA did not add up to its declared
/// `content-length` (RFC 9114 §4.1.2, issue #7679): `STOP_SENDING
/// (H3_MESSAGE_ERROR)` on the client's request direction and the malformed-body
/// fault, published before the pump hands the failure to the channel body.
fn pump_frontend_content_length_fault(
    recv_half: &mut RequestStream<h3_quinn::RecvStream, Bytes>,
    fault: &AtomicU8,
) {
    crate::http3::stream_util::refuse_malformed_request_body(recv_half);
    fault.store(GRPC_BRIDGE_UPLOAD_MALFORMED_BODY, Ordering::Release);
}

/// Settle a published bridge upload fault against the client's connection: a
/// gateway-terminated read on a connection the client closed is its abort,
/// because such a read can fail as an unclassified closed stream rather than
/// as the connection error (issue #6772). Every other code is unchanged.
fn grpc_bridge_upload_fault_with_peer(
    fault: u8,
    peer: Option<&crate::plugins::PeerConnectionSignal>,
) -> u8 {
    if fault == GRPC_BRIDGE_UPLOAD_GATEWAY_TERMINATED
        && ProvenClientAbort::from_peer_connection(peer).is_some()
    {
        GRPC_BRIDGE_UPLOAD_CLIENT_ABORT
    } else {
        fault
    }
}

/// Whether a backend error chain ends in the gateway's OWN HTTP/2 stream reset
/// (issue #6772): an `h2` reset that the backend did not send (`is_remote`) and
/// that h2 did not raise for a backend protocol violation (`is_library`). That
/// is the reset hyper issues when the channel body hands it the client's
/// upload failure. Whichever side reset the stream first owns it: a backend
/// reset that arrived first stays remote, so it, a connection failure, and an
/// I/O failure all return `false` and stay backend failures. Typed only, and
/// allocation-free.
fn error_chain_is_local_h2_reset(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(node) = current {
        if let Some(h2_err) = node.downcast_ref::<h2::Error>() {
            return h2_err.is_reset() && !h2_err.is_remote() && !h2_err.is_library();
        }
        current = node.source();
    }
    false
}

/// The streaming bridge's frontend upload evidence, read together.
#[derive(Clone, Copy)]
struct GrpcBridgeUploadSignals<'a> {
    /// The pump's published fault code.
    fault: &'a AtomicU8,
    /// Set by `GrpcBody::Channel` when it handed the pump's failure to hyper.
    relayed: &'a AtomicBool,
}

impl GrpcBridgeUploadSignals<'_> {
    /// The upload fault that ENDED the backend exchange, or
    /// `GRPC_BRIDGE_UPLOAD_OK`. A fault counts only once the channel body
    /// relayed it to hyper (which resets the backend stream): that acquire is
    /// the publication flag, and the pump stored the fault before it sent the
    /// failure, so the cause read after it is the one that was relayed. A
    /// failure the body never relayed cannot have ended the exchange, so an
    /// independently selected backend failure keeps its own classification.
    fn relayed_fault(self) -> u8 {
        if self.relayed.load(Ordering::Acquire) {
            self.fault.load(Ordering::Acquire)
        } else {
            GRPC_BRIDGE_UPLOAD_OK
        }
    }
}

/// HTTP/3 → non-H3 gRPC backend with a STREAMING request body.
///
/// The streaming-safe counterpart to [`dispatch_grpc`] (which buffers the H3
/// request body before dispatch via `drain_h3_body`). Taken when the request is
/// gRPC and `can_stream_request_body` holds (no retry, no request/response body
/// buffering, no pre-buffered body — see `src/http3/server.rs`), so true
/// client-streaming / bidi RPCs forward request DATA to the backend
/// incrementally instead of waiting for the client half-close.
///
/// Owns the concrete `RequestStream` so it can `split()` into independent
/// send/recv halves (mirrors the H3 WebSocket bridge): a spawned pump owns the
/// recv half and feeds request DATA into a bounded channel that backs a
/// [`grpc_proxy::GrpcBody::Channel`] (hyper drives the upload from the channel
/// in the background), while this task streams the backend response onto the
/// send half. There is NO retry path — the request body is consumed on the wire
/// and cannot be replayed.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_grpc_streaming(
    state: &ProxyState,
    epoch: &RequestEpoch,
    proxy: &Proxy,
    stream: RequestStream<H3FrontendStream, Bytes>,
    method: &str,
    proxy_headers: &HashMap<String, String>,
    backend_url: &str,
    upstream_target: Option<&UpstreamTarget>,
    upstream_balancer: Option<&Arc<LoadBalancer>>,
    cb_target_key: Option<&str>,
    cb_probe: &crate::proxy::HalfOpenProbeGuard,
    client_ip: &str,
    xff_append_ip: &str,
    backend_start: Instant,
    ctx: &mut RequestContext,
    plugins: &[Arc<dyn Plugin>],
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
    backend_admission_plugins: &[Arc<dyn Plugin>],
    sticky_cookie_needed: bool,
    response_trailer_governance: ResponseTrailerGovernance<'_>,
) -> Result<CrossProtocolOutcome, anyhow::Error> {
    // Effective client-facing request ceiling, with the global knob narrowed by
    // any active route ceiling and `0` still meaning unlimited. The response
    // handler derives its own effective ceiling from this same request context
    // before streaming (`GHSA-xrfj-852f-645j`).
    let route_request_body_limit = ctx.route_request_body_limit();
    let effective_max_grpc_recv_size_bytes = crate::proxy::effective_request_body_limit(
        state.max_grpc_recv_size_bytes,
        route_request_body_limit,
    );
    let grpc_auth = crate::proxy::request_upload_auth_deadline(
        Some(ctx),
        state.env_config.authenticated_stream_max_lifetime_seconds,
    );
    let mut stream = stream;
    let current_target = upstream_target.cloned().map(Arc::new);
    let current_cb_target_key = cb_target_key.map(str::to_owned);

    // Resolve the dispatch transport BEFORE dialing (issues #2003, #3284, see
    // `resolve_h3_grpc_transport`). A `mesh.mtls` target streams over the
    // SVID-mTLS HTTP/2 pool and a `mesh.hbone` target over the nested HTTP/2
    // connection inside its CONNECT tunnel — the channel-backed `GrpcBody`
    // rides both unchanged, so request DATA still commits incrementally for
    // client-streaming / bidi RPCs and the peer can respond before the H3
    // client half-closes. Anything undispatchable FAILS CLOSED rather than
    // direct-dialing past the secured transport. No retry / rotation exists on
    // this path, so the single pre-dispatch resolution covers it. The probe slot
    // a HALF_OPEN breaker may have admitted is released, mirroring the buffered
    // path's pre-dispatch rejects.
    let mesh_attempt = ctx.begin_mesh_attempt(current_target.as_ref());
    let grpc_transport = match resolve_h3_grpc_transport(
        state,
        current_target.as_deref(),
        ctx.peer_spiffe_id.as_ref(),
    ) {
        Ok(transport) => transport.for_attempt(&mesh_attempt),
        Err(transport_error) => {
            let message = transport_error.message();
            let diagnostic = transport_error.diagnostic().as_str();
            warn!(
                proxy_id = %proxy.id,
                target_host = current_target.as_deref().map(|t| t.host.as_str()).unwrap_or(""),
                target_port = current_target.as_deref().map(|t| t.port).unwrap_or(0),
                diagnostic,
                refusal = ?transport_error,
                message,
                "cross-protocol H3→gRPC streaming: no dispatchable mesh transport for the \
                 selected target; failing closed with gRPC UNAVAILABLE instead of an \
                 unauthenticated direct dial"
            );
            cb_probe.release_neutral();
            return write_grpc_error_for_request(
                &mut stream,
                ctx,
                grpc_proxy::grpc_status::UNAVAILABLE,
                message,
                backend_start,
                0,
                initial_response_header_policy_plugins,
            )
            .await;
        }
    };

    let hyper_method = match hyper::Method::from_bytes(method.as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            return write_grpc_error_for_request(
                &mut stream,
                ctx,
                grpc_proxy::grpc_status::UNIMPLEMENTED,
                "Method Not Allowed",
                backend_start,
                0,
                initial_response_header_policy_plugins,
            )
            .await;
        }
    };

    // Forwarding headers — shared with the buffered path so an `https` proxy
    // forwards identical metadata regardless of the request-body mode.
    let hmap = build_h3_grpc_backend_headers(
        state,
        proxy_headers,
        client_ip,
        xff_append_ip,
        ctx.request_is_secure,
        ctx.is_early_data,
    );

    // Backend admission runs on the FULL stream (a reject write needs the send
    // half and a clean recv halt) BEFORE we split — mirrors `dispatch_grpc`.
    // `bytes_sent` is 0 here; the channel body counts DATA actually yielded to
    // hyper and the bridge reads that shared counter when the response completes.
    let backend_admission_start = Instant::now();
    let mut backend_admission_permits = match run_cross_protocol_backend_admission_or_reject(
        backend_admission_plugins,
        plugins,
        ctx,
        proxy,
        current_target.as_deref(),
        HttpFlavor::Grpc,
        &mut stream,
        backend_start,
        0,
        state,
        cb_probe,
        None,
    )
    .await?
    {
        Ok(permits) => permits,
        // Probe release happens inside the helper, before the reject write.
        Err(outcome) => return Ok(outcome),
    };
    // Held for the whole dispatch: its drop is the one least-connections
    // release (issue #5693).
    let mut lb_connection_guard = None;
    record_cross_protocol_connection_start(
        &mut lb_connection_guard,
        upstream_balancer,
        current_target.as_deref(),
    );

    // Split the QUIC stream so request DATA (recv half) and response DATA (send
    // half) flow concurrently — required for bidi, where the backend responds
    // before the client half-closes.
    let (mut send_half, mut recv_half) = stream.split();

    // Bounded channel bridges H3 request DATA and trailers to the gRPC pool's
    // streaming body. The capacity provides upload backpressure (same env knob
    // the plain bridge uses). `Err(())` signals a frontend upload failure so the
    // backend is RST rather than handed a truncated-but-clean END_STREAM.
    let capacity = state.env_config.http3_request_body_channel_capacity.max(1);
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<http_body::Frame<Bytes>, ()>>(capacity);
    // Count only DATA frames the channel body actually yields to hyper. Bytes
    // merely read from H3 but still queued when cancellation wins never reached
    // the backend request and must not inflate TransactionSummary.bytes_sent.
    let request_bytes_forwarded = Arc::new(AtomicU64::new(0));
    // Set by the pump when the H3 recv half errors, with the classified cause
    // (issue #6772), BEFORE it hands the failure to the channel body. The body
    // sets `frontend_failure_relayed` when it passes that failure to hyper, so a
    // resulting backend RST is recorded as the frontend's terminal, not a backend
    // fault (codex P2) — read together in the dispatch Err arm below.
    let frontend_upload_fault = Arc::new(AtomicU8::new(GRPC_BRIDGE_UPLOAD_OK));
    let pump_frontend_fault = Arc::clone(&frontend_upload_fault);
    let frontend_failure_relayed = Arc::new(AtomicBool::new(false));
    let upload_signals = GrpcBridgeUploadSignals {
        fault: &frontend_upload_fault,
        relayed: &frontend_failure_relayed,
    };
    // The pump sets this when response-side completion/cancellation stops it
    // before downstream request EOF. `GrpcBody::Channel` checks it before
    // queued DATA so the backend upload is reset, never cleanly truncated.
    let backend_upload_cancelled = Arc::new(AtomicBool::new(false));
    let pump_backend_cancelled = Arc::clone(&backend_upload_cancelled);
    // Lets the response side terminate the pump promptly once the RPC is over
    // (e.g. a bidi server that sends its status before the client half-closes),
    // so the recv half is closed via STOP_SENDING(H3_NO_ERROR) instead of
    // lingering parked on `recv_data()`.
    let pump_shutdown = Arc::new(tokio::sync::Notify::new());
    let pump_shutdown_signal = Arc::clone(&pump_shutdown);
    let pump_bound = crate::proxy::auth_lifetime::ComposedAuthBound::compose(
        ctx.grpc_deadline_at(),
        grpc_auth.as_ref().map(|(plan, _, _)| *plan),
    );
    let pump_auth = grpc_auth.clone();
    // The route's configured credential header locations, stripped from the
    // client's trailing metadata after the static late-boundary filter.
    let pump_trailer_credential_header_names = ctx.request_trailer_credential_header_names();
    // The client's declared `content-length`: DATA that does not add up to it
    // is malformed (RFC 9114 §4.1.2, issue #7679) and resets the backend
    // stream instead of ending it.
    let mut pump_declared_length =
        crate::http3::stream_util::H3RequestBodyLength::new(ctx.h3_wire_request_content_length());
    let (mut pump_peeked_prefix, mut pump_peeked_trailers) = ctx.take_native_grpc_peeked_prefix();
    let mut pump_framing = ctx.native_grpc_incremental_framing_check().then(|| {
        crate::plugins::utils::json_sniff::NativeGrpcStreamFrameValidator::new(
            effective_max_grpc_recv_size_bytes,
        )
    });
    // `true` only while this pump is waiting on the CLIENT for its next DATA
    // frame or trailers. Read when the response-header bound fires, together
    // with the channel body's own "found the queue empty" flag: both must hold
    // for the timeout to be the client's, so a frame queued but not yet polled
    // by hyper, or an upload this pump has finished, is never a client stall.
    // Written only by this pump.
    let channel_reader_waiting = Arc::new(AtomicBool::new(false));
    let pump_reader_waiting = Arc::clone(&channel_reader_waiting);
    let pump = tokio::spawn(async move {
        let mut cancelled_before_eof = false;
        let upload = async {
            loop {
                let body_bytes = if let Some(prefix) =
                    pump_peeked_prefix.take().filter(|p| !p.is_empty())
                {
                    prefix
                } else {
                    pump_reader_waiting.store(true, Ordering::Release);
                    tokio::select! {
                        biased;
                        _ = pump_shutdown_signal.notified() => {
                            cancelled_before_eof = true;
                            break;
                        },
                        recv = recv_half.recv_data() => {
                            pump_reader_waiting.store(false, Ordering::Release);
                            match recv {
                                Ok(Some(mut chunk)) => {
                                    let len = chunk.remaining();
                                    if len == 0 {
                                        continue;
                                    }
                                    // `Buf::copy_to_bytes` is zero-copy when the buffer is
                                    // already `bytes::Bytes` (always true with h3-quinn).
                                    chunk.copy_to_bytes(len)
                                }
                                // DATA EOF may be followed by one trailers HEADERS block.
                                // Preserve it as an H2 trailers frame so client-streaming
                                // gRPC metadata is not silently dropped at the protocol
                                // bridge. Malformed trailers fail the upload closed.
                                // `recv_trailers` reads on to the stream's own end, so a
                                // reset or lost connection after the trailers fails the
                                // upload as a client abort (issue #6022), never as a
                                // clean END_STREAM to the backend.
                                Ok(None) => {
                                    // The DATA frames have ended: a body short of its
                                    // declared length is malformed too.
                                    if pump_declared_length.on_end().is_err()
                                        || pump_framing
                                            .as_mut()
                                            .is_some_and(|validator| validator.finish().is_err())
                                    {
                                        pump_frontend_content_length_fault(
                                            &mut recv_half,
                                            &pump_frontend_fault,
                                        );
                                        tokio::select! {
                                            biased;
                                            _ = pump_shutdown_signal.notified() => {
                                                cancelled_before_eof = true;
                                            }
                                            _ = tx.send(Err(())) => {}
                                        }
                                        break;
                                    }
                                    // Waiting on the client for its trailers or
                                    // the end of the stream (unless an empty
                                    // pre-dispatch prefix peek already read and
                                    // verified the trailers before EOF).
                                    let trailer_result = if let Some(trailers) =
                                        pump_peeked_trailers.take()
                                    {
                                        Ok(Some(trailers))
                                    } else {
                                        pump_reader_waiting.store(true, Ordering::Release);
                                        let result = tokio::select! {
                                            biased;
                                            _ = pump_shutdown_signal.notified() => {
                                                cancelled_before_eof = true;
                                                break;
                                            },
                                            result = recv_half.recv_trailers() => result,
                                        };
                                        pump_reader_waiting.store(false, Ordering::Release);
                                        result
                                    };
                                    match trailer_result {
                                        Ok(Some(mut trailers)) if !trailers.is_empty() => {
                                            sanitize_backend_request_trailers(&mut trailers);
                                            crate::proxy::headers::strip_configured_credential_request_trailers(
                                                &mut trailers,
                                                crate::proxy::body::trailer_credential_names(
                                                    &pump_trailer_credential_header_names,
                                                ),
                                            );
                                            if !trailers.is_empty() {
                                                tokio::select! {
                                                    biased;
                                                    _ = pump_shutdown_signal.notified() => {
                                                        cancelled_before_eof = true;
                                                    }
                                                    _ = tx.send(Ok(http_body::Frame::trailers(
                                                        trailers,
                                                    ))) => {}
                                                }
                                            }
                                        }
                                        Ok(_) => {}
                                        Err(e) => {
                                            pump_frontend_fault.store(
                                                grpc_bridge_upload_fault(&e, true),
                                                Ordering::Release,
                                            );
                                            tokio::select! {
                                                biased;
                                                _ = pump_shutdown_signal.notified() => {
                                                    cancelled_before_eof = true;
                                                }
                                                _ = tx.send(Err(())) => {}
                                            }
                                        }
                                    }
                                    break;
                                }
                                Err(e) => {
                                    // Frontend upload failure: flag it (so the dispatch Err
                                    // arm records a client abort, not a backend fault) and
                                    // best-effort signal the channel body to RST the backend
                                    // instead of sending a clean END_STREAM. The send stays
                                    // cancellable for the same reason as the data send above.
                                    // The cause is classified positively (issue #6772).
                                    pump_frontend_fault.store(
                                        grpc_bridge_upload_fault(&e, false),
                                        Ordering::Release,
                                    );
                                    tokio::select! {
                                        biased;
                                        _ = pump_shutdown_signal.notified() => {
                                            cancelled_before_eof = true;
                                        }
                                        _ = tx.send(Err(())) => {}
                                    }
                                    break;
                                }
                            }
                        }
                    }
                };
                let len = body_bytes.len();
                // Before the chunk is handed on: an overrun of the declared
                // length or a malformed native-gRPC frame header is a malformed body.
                if pump_declared_length.on_data(len).is_err()
                    || pump_framing
                        .as_mut()
                        .is_some_and(|validator| validator.push(&body_bytes).is_err())
                {
                    pump_frontend_content_length_fault(&mut recv_half, &pump_frontend_fault);
                    tokio::select! {
                        biased;
                        _ = pump_shutdown_signal.notified() => {
                            cancelled_before_eof = true;
                        }
                        _ = tx.send(Err(())) => {}
                    }
                    break;
                }
                // The send MUST stay cancellable (codex P1): on bounded-channel
                // backpressure, a bidi backend that finished its response and
                // stopped polling the request body would otherwise park us
                // forever inside `tx.send(...).await`, and the post-response
                // `pump_shutdown.notify_one()` (observed only by this select)
                // could never unblock the awaited `pump`.
                let send_result = tokio::select! {
                    biased;
                    _ = pump_shutdown_signal.notified() => {
                        cancelled_before_eof = true;
                        break;
                    },
                    res = tx.send(Ok(http_body::Frame::data(body_bytes))) => res,
                };
                if send_result.is_err() {
                    // Backend dropped the request body (RPC done / RST):
                    // nothing left to feed.
                    break;
                }
            }
        };
        if crate::plugins::await_deadline_first(pump_bound.deadline(), upload)
            .await
            .is_err()
        {
            cancelled_before_eof = true;
            if let Some(termination) = pump_bound.expired_authorization()
                && let Some((_, family, latch)) = pump_auth.as_ref()
            {
                latch.record_once(termination, *family);
            }
        }
        // The upload is over (ended, failed or cancelled): nothing the
        // backend is still waiting for comes from the client.
        pump_reader_waiting.store(false, Ordering::Release);
        if cancelled_before_eof {
            pump_backend_cancelled.store(true, Ordering::Release);
        }
        // STOP_SENDING(H3_NO_ERROR): a bare recv-half drop surfaces as
        // RESET_STREAM(0x0) and makes clients log a spurious "Remote reset".
        // Unconditional even when shutdown cancelled a frontend `recv_data` /
        // `recv_trailers` mid-poll — reaching the QUIC stream while a read is in
        // flight is exactly what the vendored `h3-quinn` patch provides. See
        // `docs/upstream-h3-quinn-patches/001-stop-sending-during-in-flight-read/`.
        crate::http3::stream_util::halt_request_body(&mut recv_half);
    });
    let mut pump_shutdown_guard = H3RequestPumpShutdownGuard::new(
        Arc::clone(&pump_shutdown),
        Arc::clone(&backend_upload_cancelled),
    );

    // Dispatch with the channel-backed streaming body. No retry: the request
    // body is consumed on the wire. `hmap` already carries the canonical
    // forwarding headers; pass a folded prebuilt merge view (plus trusted
    // assertions) so the core's authoritative-removal merge cannot wipe
    // `content-type` / application metadata while still re-applying
    // gateway-verified identity assertions.
    let body_size_exceeded = Arc::new(AtomicBool::new(false));
    let merge_proxy_headers = merge_proxy_headers_for_prebuilt_h3_grpc(&hmap, proxy_headers);
    let grpc_connection_proxy =
        crate::proxy::resolve_backend_connection_proxy_for_target(proxy, current_target.as_deref());
    let grpc_dispatch_proxy = grpc_connection_proxy.as_ref();
    // Retain an unread channel upload across pre-wire dispatch failures so the
    // H3 Trailers-Only error is written before the upload side is dropped
    // (#2057 ordering contract, mirrored from the H2 streaming path).
    let mut held_frontend_grpc_upload = None;
    // The single attempt's `otel_tracing` CLIENT span (issue #5867).
    let attempt_span = ctx.begin_backend_attempt_span(backend_url, &merge_proxy_headers);
    // The client's response direction is watched until the response head
    // (issue #6772): after a clean upload FIN the pump has nothing left to
    // observe, so a `STOP_SENDING`, or a connection the client closed, while the
    // backend withholds its head is seen here and recorded with its typed
    // provenance, never left to surface as a backend timeout. A settled attempt
    // (including every deadline inside it) keeps precedence.
    let response_stopped = crate::http3::stream_util::peer_response_stopped(&send_half);
    let mut response_cancel: Option<bool> = None;
    let mut result = {
        let attempt = grpc_proxy::proxy_grpc_request_streaming_channel(
            hyper_method,
            hmap,
            rx,
            grpc_dispatch_proxy,
            backend_url,
            &grpc_transport,
            attempt_span.headers(&merge_proxy_headers),
            effective_max_grpc_recv_size_bytes,
            Arc::clone(&body_size_exceeded),
            Arc::clone(&backend_upload_cancelled),
            Arc::clone(&request_bytes_forwarded),
            Some(Arc::clone(&frontend_failure_relayed)),
            None,
            ctx.grpc_deadline_at(),
            &mut held_frontend_grpc_upload,
            (crate::plugins::mesh::prometheus_helpers::request_observes_grpc_messages(ctx)
                || plugins.iter().any(|p| {
                    let hooks = p.lifecycle_hooks();
                    hooks.contains(crate::plugins::PluginHooks::LOG)
                        || hooks
                            .contains(crate::plugins::PluginHooks::ON_RESPONSE_STREAM_TERMINATED)
                        || !crate::plugins::is_builtin_plugin(p.as_ref())
                }))
            .then(|| Arc::clone(&ctx.grpc_request_messages_observed)),
            grpc_auth.as_ref(),
            channel_reader_waiting,
        );
        tokio::pin!(attempt);
        let scoped = attempt_span.scope(attempt);
        tokio::pin!(scoped);
        tokio::pin!(response_stopped);
        tokio::select! {
            biased;
            result = &mut scoped => result,
            peer_stop_sending = &mut response_stopped => {
                response_cancel = Some(peer_stop_sending);
                Err(grpc_proxy::GrpcProxyError::backend_unavailable(
                    grpc_proxy::GrpcBackendUnavailableKind::DispatchCanceled,
                    "client response direction ended before the response head".to_string(),
                ))
            }
        }
    };
    // A stall the matched rule's per-attempt budget (`backendRequest`) cut is
    // the backend's, exactly as on the H1/H2 gRPC path (#5646).
    crate::proxy::charge_grpc_route_attempt_budget_expiry(ctx, &mut result);
    if (result.is_ok()
        || matches!(
            &result,
            Err(grpc_proxy::GrpcProxyError::AuthorizationExpired { .. })
        ))
        && let Some(termination) = crate::proxy::request_authorization_termination(
            ctx,
            state.env_config.authenticated_stream_max_lifetime_seconds,
        )
    {
        let handed_to_backend = grpc_proxy::grpc_dispatch_reached_wire(
            &result,
            result
                .as_ref()
                .err()
                .map(crate::retry::classify_grpc_proxy_error),
        );
        result = Err(grpc_proxy::GrpcProxyError::AuthorizationExpired {
            termination,
            handed_to_backend,
        });
    }
    let dispatch_error = result
        .as_ref()
        .err()
        .map(crate::retry::classify_grpc_proxy_error);
    if let Some(error_class) = dispatch_error {
        crate::proxy::record_port_exhaustion_if_class(&state.overload, error_class);
    }
    // Its TLS failure detail, as the other gRPC paths note it (issue #5875).
    if dispatch_error == Some(crate::retry::ErrorClass::TlsError)
        && let Err(error) = &result
    {
        crate::diagnostic_ref::note_backend_tls_failure(ctx.diagnostic_slot(), error);
    }
    let dispatch_on_wire = grpc_proxy::grpc_dispatch_reached_wire(&result, dispatch_error);
    // A client that gave up on the response while the attempt was in flight
    // leaves it possibly executed: the synthesized cancel's connect-class label
    // is not proof the request never reached the backend.
    ctx.record_backend_dispatch_outcome(
        dispatch_error,
        dispatch_on_wire || response_cancel.is_some(),
    );
    ctx.record_backend_attempt(dispatch_error, dispatch_on_wire, None);
    ctx.end_mesh_attempt();
    // The attempt itself knows whether the backend had the request when that
    // client left.
    if dispatch_on_wire || response_cancel.is_some() {
        annotate_mesh_attempt(ctx, &mesh_attempt);
    }

    let final_backend_resolved_ip =
        resolve_cross_protocol_backend_ip(state, proxy, current_target.as_deref()).await;

    let outcome_result: Result<CrossProtocolOutcome, anyhow::Error> = match result {
        Ok(GrpcResponseKind::Streaming(streaming)) => {
            let bytes_sent = request_bytes_forwarded.load(Ordering::Relaxed);
            handle_h3_grpc_streaming_response(
                &mut send_half,
                streaming,
                state,
                epoch,
                proxy,
                upstream_balancer,
                current_target.as_ref(),
                current_cb_target_key.as_deref(),
                cb_probe,
                backend_start,
                &mut backend_admission_permits,
                backend_admission_start,
                plugins,
                initial_response_header_policy_plugins,
                ctx,
                sticky_cookie_needed,
                bytes_sent,
                backend_url,
                final_backend_resolved_ip.clone(),
                Some(upload_signals),
                response_trailer_governance,
            )
            .await
        }
        // The channel entry always streams the response; a Buffered result is
        // unreachable, but handle it as an internal error rather than panicking.
        Ok(GrpcResponseKind::Buffered(_)) => {
            let bytes_sent = request_bytes_forwarded.load(Ordering::Relaxed);
            record_backend_outcome_no_conn_end(
                state,
                proxy,
                &epoch.load_balancer,
                upstream_balancer,
                current_target.as_deref(),
                current_cb_target_key.as_deref(),
                500,
                false,
                Some(ErrorClass::ProtocolError),
                cb_probe.settle(),
                false,
                backend_start.elapsed(),
            );
            record_cross_protocol_backend_admission_outcome(
                &mut backend_admission_permits,
                500,
                false,
                Some(ErrorClass::ProtocolError),
                backend_admission_start.elapsed(),
            );
            write_grpc_error_send_with_policy(
                &mut send_half,
                grpc_proxy::grpc_status::INTERNAL,
                "Internal gateway error",
                backend_start,
                bytes_sent,
                initial_response_header_policy_plugins,
            )
            .await
            .map(|mut outcome| {
                outcome.backend_target = Some(strip_query_from_backend_url(backend_url));
                outcome.error_class = Some(ErrorClass::ProtocolError);
                outcome.backend_resolved_ip = final_backend_resolved_ip.clone();
                outcome
            })
        }
        Err(err) => {
            let bytes_sent = request_bytes_forwarded.load(Ordering::Relaxed);
            // Only an upload failure the channel body RELAYED to hyper ended this
            // backend exchange (issue #6772); a backend failure that happened on
            // its own keeps its own classification even if the client also went
            // away. Deadline and authorization terminals keep their accounting.
            let gateway_terminal = matches!(
                &err,
                grpc_proxy::GrpcProxyError::ClientDeadlineExceeded(_)
                    | grpc_proxy::GrpcProxyError::BackendTimeout { .. }
                    | grpc_proxy::GrpcProxyError::AuthorizationExpired { .. }
            );
            // The relay latch alone does not prove the relay ended the exchange:
            // a backend reset can win before hyper's own reset, which h2 then
            // drops. So a relayed upload fault counts only when the returned
            // error is the gateway's own local reset as well.
            let upload_fault = if let Some(peer_stop_sending) = response_cancel {
                // The response-direction watcher above ended the dispatch.
                if ProvenClientAbort::from_response_cancellation(
                    peer_stop_sending,
                    ctx.peer_connection.as_ref(),
                )
                .is_some()
                {
                    GRPC_BRIDGE_UPLOAD_CLIENT_ABORT
                } else {
                    GRPC_BRIDGE_UPLOAD_GATEWAY_TERMINATED
                }
            } else if gateway_terminal || !error_chain_is_local_h2_reset(&err) {
                GRPC_BRIDGE_UPLOAD_OK
            } else {
                upload_signals.relayed_fault()
            };
            let upload_fault =
                grpc_bridge_upload_fault_with_peer(upload_fault, ctx.peer_connection.as_ref());
            let malformed_upload = matches!(
                upload_fault,
                GRPC_BRIDGE_UPLOAD_MALFORMED_TRAILERS | GRPC_BRIDGE_UPLOAD_MALFORMED_BODY
            );
            let gateway_closed = upload_fault == GRPC_BRIDGE_UPLOAD_GATEWAY_TERMINATED;
            // A client that reset or lost its upload before any response header
            // takes the shared client-abort terminal: `CANCELLED`, never the
            // `UNAVAILABLE` its backend reset would map to.
            let client_abort = if upload_fault == GRPC_BRIDGE_UPLOAD_CLIENT_ABORT {
                Some(ProvenClientAbort::latched_upload_abort().pre_header_terminal())
            } else {
                None
            };
            let frontend_aborted = client_abort.is_some() || gateway_closed;
            let upload_terminal_selected = upload_fault != GRPC_BRIDGE_UPLOAD_OK;
            let (grpc_status_code, grpc_message): (u32, &str) = if malformed_upload {
                (
                    grpc_proxy::grpc_status::INVALID_ARGUMENT,
                    if upload_fault == GRPC_BRIDGE_UPLOAD_MALFORMED_BODY {
                        crate::proxy::client_abort::MALFORMED_UPLOAD_GRPC_MESSAGE
                    } else {
                        "Malformed request trailers"
                    },
                )
            } else if let Some(terminal) = client_abort {
                (terminal.grpc_status, terminal.grpc_message)
            } else if gateway_closed {
                let terminal = crate::proxy::client_abort::GATEWAY_CLOSED_UPLOAD_TERMINAL;
                (terminal.grpc_status, terminal.grpc_message)
            } else {
                match &err {
                    grpc_proxy::GrpcProxyError::ClientDeadlineExceeded(_) => (
                        grpc_proxy::grpc_status::DEADLINE_EXCEEDED,
                        GATEWAY_DEADLINE_EXCEEDED_MESSAGE,
                    ),
                    // Raised only by a dispatch whose transport reads the
                    // client body itself. Listed for exhaustiveness.
                    grpc_proxy::GrpcProxyError::ClientUploadFailed { disconnected } => {
                        grpc_proxy::client_upload_failure_terminal(*disconnected)
                    }
                    grpc_proxy::GrpcProxyError::BackendTimeout { .. } => (
                        grpc_proxy::grpc_status::DEADLINE_EXCEEDED,
                        "Backend deadline exceeded",
                    ),
                    grpc_proxy::GrpcProxyError::ResourceExhausted(_) => (
                        grpc_proxy::grpc_status::RESOURCE_EXHAUSTED,
                        "Request payload exceeded backend limit",
                    ),
                    grpc_proxy::GrpcProxyError::InvalidArgument(_) => (
                        grpc_proxy::grpc_status::INVALID_ARGUMENT,
                        "Invalid gRPC framing",
                    ),
                    grpc_proxy::GrpcProxyError::ResponseTooLarge(_) => (
                        grpc_proxy::grpc_status::RESOURCE_EXHAUSTED,
                        "Response payload exceeded limit",
                    ),
                    // Gateway-local retention capacity, not an oversized payload:
                    // same resource/capacity status, distinct fixed message, and a
                    // health-neutral error class (GHSA-pwcm-6rh8-f2gh).
                    grpc_proxy::GrpcProxyError::ResponseBufferCapacity(_) => (
                        crate::proxy::response_buffer_budget::RESPONSE_BUFFER_OVERLOAD_GRPC_STATUS,
                        crate::proxy::response_buffer_budget::RESPONSE_BUFFER_OVERLOAD_GRPC_MESSAGE,
                    ),
                    grpc_proxy::GrpcProxyError::Internal(_) => (
                        grpc_proxy::grpc_status::INTERNAL,
                        grpc_proxy::GRPC_INTERNAL_GATEWAY_ERROR_MESSAGE,
                    ),
                    grpc_proxy::GrpcProxyError::BackendUnavailable { .. } => err
                        .protocol_mismatch_status()
                        .unwrap_or((grpc_proxy::grpc_status::UNAVAILABLE, "Service unavailable")),
                    grpc_proxy::GrpcProxyError::AuthorizationExpired { termination, .. } => (
                        grpc_proxy::grpc_status::UNAUTHENTICATED,
                        termination.grpc_message(),
                    ),
                }
            };
            // Three pre-headers failures on this path are CLIENT/gateway-side, not
            // backend faults, and must train neither backend health nor adaptive
            // concurrency (both neutralized by `client_side_no_backend_signal`):
            //   * `ResourceExhausted` — the gateway rejected an oversized client
            //     upload (the channel body tripped `max_grpc_recv_size_bytes`).
            //   * a frontend upload abort or gateway-closed stream — the H3 recv
            //     half errored, the pump published the fault, and the channel
            //     body relayed it and RST the backend; the resulting
            //     `BackendUnavailable` is a consequence of that reset.
            //   * malformed request trailers — the H3 decoder refused the
            //     trailing block and the channel body RST the backend upload.
            // All three mirror the buffered H3 path, which releases the probe without
            // training backend health (codex P2). Every other error keeps the
            // wire-boundary derivation so a real backend failure still trains the
            // limiter.
            let request_overflow = matches!(&err, grpc_proxy::GrpcProxyError::ResourceExhausted(_));
            let framing_invalid = matches!(&err, grpc_proxy::GrpcProxyError::InvalidArgument(_));
            let client_deadline =
                matches!(&err, grpc_proxy::GrpcProxyError::ClientDeadlineExceeded(_));
            let error_class = if request_overflow {
                ErrorClass::RequestBodyTooLarge
            } else if malformed_upload || framing_invalid {
                // Client-side malformed metadata/framing: backend-health neutral.
                // The distinct INVALID_ARGUMENT status above is the wire signal.
                ErrorClass::ClientDisconnect
            } else if frontend_aborted {
                ErrorClass::ClientDisconnect
            } else {
                crate::retry::classify_grpc_proxy_error(&err)
            };
            let connection_error = !client_deadline
                && !request_overflow
                && !malformed_upload
                && !framing_invalid
                && !frontend_aborted
                && !crate::retry::request_reached_wire(error_class);
            let (health_status, health_class) = grpc_bridge_failure_health(&err, error_class);
            warn!(
                proxy_id = %proxy.id,
                error = %err,
                class = ?error_class,
                grpc_status = grpc_status_code,
                connection_error,
                "cross-protocol H3→gRPC streaming backend call failed"
            );
            // A frontend terminal is recorded under its own status, never an
            // upstream `502`; its `ClientDisconnect` class keeps it neutral.
            // Every other failure keeps the shared bridge health mapping.
            let (health_status, health_class) = if let Some(terminal) = client_abort {
                (terminal.http_status, error_class)
            } else if gateway_closed {
                (
                    crate::proxy::client_abort::GATEWAY_CLOSED_UPLOAD_TERMINAL.http_status,
                    error_class,
                )
            } else if malformed_upload {
                (StatusCode::BAD_REQUEST.as_u16(), error_class)
            } else {
                (health_status, health_class)
            };
            record_backend_outcome_no_conn_end(
                state,
                proxy,
                &epoch.load_balancer,
                upstream_balancer,
                current_target.as_deref(),
                current_cb_target_key.as_deref(),
                health_status,
                connection_error,
                Some(health_class),
                cb_probe.settle(),
                false,
                backend_start.elapsed(),
            );
            record_cross_protocol_backend_admission_outcome(
                &mut backend_admission_permits,
                health_status,
                connection_error,
                Some(health_class),
                backend_admission_start.elapsed(),
            );
            // The transaction log and `prometheus_metrics` read the call's
            // status from `ctx.metadata`, so every terminal this arm selects is
            // recorded there, as the HTTP/1.1 and HTTP/2 gRPC path records it
            // (#7824). A gateway-authored backend failure also names its phase.
            // An expired credential's terminal records its own status in the
            // authorization writer below.
            if upload_terminal_selected
                || !matches!(
                    &err,
                    grpc_proxy::GrpcProxyError::AuthorizationExpired { .. }
                )
            {
                crate::proxy::insert_grpc_error_metadata(
                    &mut ctx.metadata,
                    grpc_status_code,
                    grpc_message,
                );
            }
            if !upload_terminal_selected
                && !matches!(
                    &err,
                    grpc_proxy::GrpcProxyError::AuthorizationExpired { .. }
                )
            {
                ctx.metadata.insert(
                    "rejection_phase".to_string(),
                    GRPC_BACKEND_ERROR_REJECTION_PHASE.to_string(),
                );
            }
            // Drop the held upload only after the Trailers-Only error is queued
            // on the H3 send half (#2057).
            let grpc_error_write = if let grpc_proxy::GrpcProxyError::AuthorizationExpired {
                termination,
                ..
            } = &err
            {
                write_grpc_authorization_expired_send_terminal(
                    &mut send_half,
                    ctx,
                    *termination,
                    backend_start,
                    bytes_sent,
                    initial_response_header_policy_plugins,
                )
                .await
            } else {
                let write = write_grpc_error_send_with_policy(
                    &mut send_half,
                    grpc_status_code,
                    grpc_message,
                    backend_start,
                    bytes_sent,
                    initial_response_header_policy_plugins,
                );
                // A frontend-selected terminal (`CANCELLED`, `INVALID_ARGUMENT`,
                // or the gateway-closed `UNAVAILABLE`) is best effort: a stream
                // that is already gone cannot take it, and a client that keeps
                // its response direction open without QUIC credit must not hold
                // it, so the write takes the shared terminal-write grace. Either
                // way the request reaches the transaction log once rather than
                // surface as a request-task error.
                let write = if upload_terminal_selected {
                    crate::http3::stream_util::await_post_deadline_terminal_response_write(write)
                        .await
                        .map_err(|_| anyhow::anyhow!("frontend terminal write did not complete"))
                } else {
                    write.await
                };
                let write = match write {
                    Err(_) if upload_terminal_selected => {
                        crate::http3::stream_util::abort_response_stream(&mut send_half);
                        Ok(terminal_deadline_write_aborted_outcome(
                            StatusCode::OK.as_u16(),
                            0,
                            backend_start,
                            bytes_sent,
                            client_abort.is_some(),
                        ))
                    }
                    write => write,
                };
                write.map(|mut outcome| {
                    outcome.backend_target = Some(strip_query_from_backend_url(backend_url));
                    outcome.connection_error = connection_error;
                    outcome.error_class = Some(error_class);
                    outcome.backend_resolved_ip = final_backend_resolved_ip.clone();
                    if let Some(terminal) = client_abort {
                        outcome.client_disconnected = terminal.client_disconnected;
                    } else if gateway_closed {
                        outcome.client_disconnected = false;
                    }
                    outcome
                })
            };

            drop(held_frontend_grpc_upload.take());
            grpc_error_write
        }
    };

    // Pump cleanup ALWAYS runs — even if the response / error write above failed
    // (the `?` is deferred until after this). `notify_one` stores a permit so
    // there is no lost wakeup, and the pump's data/abort sends are cancellable
    // (codex P1), so the join cannot hang on a full channel.
    // Publish cancellation before waking the pump so the channel body cannot
    // expose DATA that was already queued when response-side shutdown won.
    backend_upload_cancelled.store(true, Ordering::Release);
    pump_shutdown.notify_one();
    let _ = pump.await;
    pump_shutdown_guard.disarm();

    let mut outcome = outcome_result?;
    // Final upload byte count (codex P2): in bidi/client-streaming the pump can
    // forward request DATA while the response is streaming, so re-read after the
    // pump terminates rather than trusting the header-time snapshot.
    let forwarded_request_bytes = request_bytes_forwarded.load(Ordering::Relaxed);
    outcome.bytes_sent = forwarded_request_bytes;
    // Mirror the same count into the shared request-byte counter so every
    // consumer reading the request context — response-stream-termination hooks
    // and any summary builder that reloads the atomic — agrees with the
    // `bytes_sent` this outcome reports (GHSA-8x5h-g4xh-hgc9). `fetch_max`
    // matches every other writer and cannot lower an earlier observation.
    if forwarded_request_bytes > 0 {
        ctx.bytes_sent_observed
            .fetch_max(forwarded_request_bytes, Ordering::Release);
    }
    Ok(outcome)
}

async fn apply_buffered_plain_plugin_reject(
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    reject: PluginResult,
    response_status: &mut u16,
    response_headers: &mut HashMap<String, String>,
    response_body: &mut bytes::Bytes,
) {
    let Some(mut reject) = crate::proxy::plugin_result_into_reject_parts(reject) else {
        warn!("buffered plain reject helper received a non-reject plugin result");
        return;
    };
    let mut headers = reject.headers;
    crate::proxy::clear_replaced_response_grpc_status(&mut ctx.metadata);
    crate::proxy::apply_replaceable_after_proxy_hooks_to_rejection(
        plugins,
        ctx,
        &mut reject.status_code,
        &mut reject.body,
        &mut headers,
    )
    .await;
    if !headers
        .keys()
        .any(|key| key.eq_ignore_ascii_case("content-type"))
    {
        headers.insert("content-type".to_string(), "application/json".to_string());
    }
    crate::proxy::record_final_rejection_grpc_status(&mut ctx.metadata, &headers, &reject.body);
    *response_status = reject.status_code;
    *response_headers = headers;
    *response_body = reject.body;
}

async fn apply_buffered_grpc_plugin_reject(
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    reject: PluginResult,
    response_status: &mut u16,
    response_headers: &mut HashMap<String, String>,
    response_body: &mut bytes::Bytes,
    response_trailers: &mut HashMap<String, String>,
) {
    let Some(mut reject) = crate::proxy::plugin_result_into_reject_parts(reject) else {
        warn!("buffered gRPC reject helper received a non-reject plugin result");
        return;
    };
    let mut headers = reject.headers;
    crate::proxy::apply_replaceable_after_proxy_hooks_to_rejection(
        plugins,
        ctx,
        &mut reject.status_code,
        &mut reject.body,
        &mut headers,
    )
    .await;
    let normalized = normalize_h3_grpc_reject(
        StatusCode::from_u16(reject.status_code).unwrap_or(StatusCode::BAD_GATEWAY),
        reject.body,
        &headers,
    );
    apply_h3_grpc_reject_metadata(ctx, &normalized);
    // A rejection here replaces the backend response wholesale, so the backend's
    // trailers must not survive.
    //
    // This helper is the response-BODY reject path: it runs only after a backend
    // response was received, whereas `serverless_function` terminate
    // short-circuits in `before_proxy` before any backend dispatch. A framed
    // unary terminate representation can therefore never arrive here, and
    // `normalize_h3_grpc_reject` deliberately carries no framed provenance — so
    // the normalized rejection is always trailers-only and the clear is
    // unconditional. Every caller immediately follows with
    // `select_buffered_grpc_terminal_response`, which clears again from the
    // gateway-authored header view.
    *response_status = normalized.http_status.as_u16();
    *response_headers = normalized.headers;
    *response_body = normalized.body;
    response_trailers.clear();
}

fn normalized_h3_grpc_deadline() -> crate::proxy::NormalizedRejectResponse {
    normalize_h3_grpc_reject(
        StatusCode::OK,
        Bytes::new(),
        &HashMap::from([
            ("content-type".to_string(), "application/grpc".to_string()),
            (
                "grpc-status".to_string(),
                GATEWAY_DEADLINE_EXCEEDED_STATUS_HEADER.to_string(),
            ),
            (
                "grpc-message".to_string(),
                GATEWAY_DEADLINE_EXCEEDED_MESSAGE.to_string(),
            ),
        ]),
    )
}

// ---------------------------------------------------------------------------
// Streaming response writers — one per backend body type. Both implement
// the same coalesce-min / coalesce-max / flush-interval window as the
// native H3 pool write loop in `server.rs`, so operators see the
// same QUIC-level frame cadence across H3-pool and cross-protocol paths.
// ---------------------------------------------------------------------------

/// Stream a reqwest response body into the H3 stream with coalescing.
/// Returns `(bytes_streamed, body_completed, client_disconnected, body_error_class)`.
#[allow(clippy::too_many_arguments)]
async fn stream_reqwest_response<S>(
    stream: &mut RequestStream<S, Bytes>,
    mut response: reqwest::Response,
    coalesce: CoalesceConfig,
    max_response_body_size_bytes: usize,
    read_timeout_ms: u64,
    auth_deadline: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    // The REQUEST's shared once-only termination latch, so a write that parks
    // past the credential records through the same latch as the upload
    // direction, the pre-commitment gates, and this relay's own idle arm.
    auth_latch: &crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
    // The matched route rule's body deadline (#5646), or `None`; set
    // `route_deadline_cut` when it ends the body.
    route_body_deadline: Option<tokio::time::Instant>,
    route_deadline_cut: &mut bool,
    // Held set while a response write is in flight, for a caller that cancels
    // this relay from outside (#5745).
    write_in_flight: &mut bool,
    // Reads a pass-through gRPC-Web backend's own trailer frame; never alters
    // the relayed bytes.
    mut grpc_web_passthrough: Option<&mut crate::plugins::grpc_web::GrpcWebTrailerStatusObserver>,
) -> (
    u64,
    bool,
    bool,
    Option<ErrorClass>,
    Option<crate::proxy::auth_lifetime::StreamAuthTermination>,
)
where
    S: RecvStream + SendStream<Bytes>,
{
    let mut coalesce_buf = H3ResponseBuffer::new(coalesce.max_bytes);
    let mut total_streamed: usize = 0;
    let flush_timer = tokio::time::sleep(coalesce.flush_interval);
    tokio::pin!(flush_timer);
    // Absolute AUTHORIZATION deadline for this admitted H3 cross-protocol
    // response relay (issue #3815) — plain streaming HTTP and SSE. Anchored
    // once from the accepted credential by the caller; relayed chunks and
    // flushes never refresh it. Inert (arm guard permanently false) for an
    // unauthenticated request.
    let auth_deadline_active = auth_deadline.is_some();
    let auth_deadline_sleep =
        tokio::time::sleep_until(auth_deadline.map(|plan| plan.at).unwrap_or_else(|| {
            tokio::time::Instant::now() + std::time::Duration::from_secs(86_400)
        }));
    tokio::pin!(auth_deadline_sleep);
    // Absolute and armed once, like the authorization deadline beside it; no
    // timer exists without a route deadline.
    let route_body_sleep = route_body_deadline.map(tokio::time::sleep_until);
    tokio::pin!(route_body_sleep);
    let mut auth_termination: Option<crate::proxy::auth_lifetime::StreamAuthTermination> = None;
    let mut stream_done = false;
    let mut bytes_streamed: u64 = 0;
    let mut client_disconnected = false;
    let mut body_error_class: Option<ErrorClass> = None;
    // Built ONLY when the bound is live (issue #4074): `0` is the documented
    // opt-out long-lived SSE routes rely on, so an unconditional `Sleep` cost
    // every such relay timer state and a clock read for a timer it can never
    // poll. The enabled path is unchanged. `.max(1)` is gone — the active flag
    // already proves the value is nonzero.
    let read_timeout_active = read_timeout_ms > 0;
    let read_deadline = read_timeout_active
        .then(|| tokio::time::sleep(std::time::Duration::from_millis(read_timeout_ms)));
    tokio::pin!(read_deadline);
    let mut just_received_backend_frame = false;

    // The ONE downstream-write seam for this relay (issue #3815). The `select!`
    // arm below only bounds an IDLE stream: a client that stops reading parks
    // every `send_data`/`finish` in QUIC flow control, so the loop never
    // returns to its timer at all. Every write therefore races the same
    // absolute authorization plan. Returns `false` when the caller must end the
    // relay; the expired branch resets the stream because response HEADERS are
    // already committed and a fabricated clean finish would claim a complete
    // body.
    macro_rules! authorized_send {
        ($write:expr) => {
            match crate::http3::stream_util::await_authorized_response_write(
                auth_deadline,
                route_body_sleep.as_mut(),
                crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
                auth_latch,
                crate::http3::stream_util::track_response_write_in_flight(
                    &mut *write_in_flight,
                    $write,
                ),
            )
            .await
            {
                crate::http3::stream_util::H3AuthorizedWrite::Written => true,
                crate::http3::stream_util::H3AuthorizedWrite::ClientWriteFailed => {
                    client_disconnected = true;
                    body_error_class = Some(ErrorClass::ClientDisconnect);
                    false
                }
                crate::http3::stream_util::H3AuthorizedWrite::RouteDeadlineExceeded => {
                    coalesce_buf.clear();
                    crate::http3::route_deadline::cancel_response_stream(stream);
                    body_error_class = Some(ErrorClass::ReadWriteTimeout);
                    *route_deadline_cut = true;
                    false
                }
                crate::http3::stream_util::H3AuthorizedWrite::AuthorizationExpired(termination) => {
                    debug!(
                        "cross-protocol H3 streaming response reached its authorization \
                         lifetime while the client was not consuming; resetting the stream"
                    );
                    coalesce_buf.clear();
                    crate::http3::stream_util::abort_response_stream(stream);
                    // Health-neutral: a gateway policy expiry, not a backend fault.
                    body_error_class = Some(ErrorClass::ClientDisconnect);
                    auth_termination = Some(termination);
                    false
                }
            }
        };
    }

    'outer: loop {
        if just_received_backend_frame
            && coalesce_buf.is_empty()
            && let Some(deadline) = read_deadline.as_mut().as_pin_mut()
        {
            deadline.reset(
                tokio::time::Instant::now() + std::time::Duration::from_millis(read_timeout_ms),
            );
            just_received_backend_frame = false;
        }
        tokio::select! {
            chunk_result = response.chunk(), if !stream_done => {
                match chunk_result {
                    Ok(Some(chunk)) => {
                        just_received_backend_frame = true;
                        if max_response_body_size_bytes > 0 {
                            total_streamed += chunk.len();
                            if total_streamed > max_response_body_size_bytes {
                                warn!(
                                    "Backend response exceeded {} byte limit during cross-protocol H3 stream",
                                    max_response_body_size_bytes
                                );
                                crate::http3::stream_util::abort_response_stream(stream);
                                body_error_class = Some(ErrorClass::ResponseBodyTooLarge);
                                break 'outer;
                            }
                        }
                        if let Some(observer) = grpc_web_passthrough.as_deref_mut() {
                            observer.push(&chunk);
                        }
                        let chunk_len = chunk.len();
                        if crate::http3::config::should_direct_send_response_chunk(
                            coalesce_buf.len(),
                            chunk_len,
                            coalesce.min_bytes,
                        ) {
                            if !authorized_send!(stream.send_data(chunk)) {
                                break 'outer;
                            }
                            bytes_streamed += chunk_len as u64;
                            flush_timer
                                .as_mut()
                                .reset(tokio::time::Instant::now() + coalesce.flush_interval);
                            continue;
                        }

                        coalesce_buf.push(chunk);
                        if coalesce_buf.len() >= coalesce.min_bytes {
                            let data = coalesce_buf.take();
                            let data_len = data.len() as u64;
                            if !authorized_send!(stream.send_data(data)) {
                                break 'outer;
                            }
                            bytes_streamed += data_len;
                            flush_timer
                                .as_mut()
                                .reset(tokio::time::Instant::now() + coalesce.flush_interval);
                        }
                    }
                    Ok(None) => { stream_done = true; }
                    Err(e) => {
                        let class = crate::retry::classify_reqwest_error(&e);
                        coalesce_buf.clear();
                        crate::http3::stream_util::abort_response_stream(stream);
                        body_error_class = Some(class);
                        break 'outer;
                    }
                }
            }
            _ = &mut flush_timer, if !coalesce_buf.is_empty() && !stream_done => {
                let data = coalesce_buf.take();
                let data_len = data.len() as u64;
                if !authorized_send!(stream.send_data(data)) {
                    break 'outer;
                }
                bytes_streamed += data_len;
                flush_timer
                    .as_mut()
                    .reset(tokio::time::Instant::now() + coalesce.flush_interval);
            }
            // Authorization lifetime (issue #3815). Response HEADERS are already
            // committed on this bridge, so the deterministic protocol-correct
            // termination is a RESET of the H3 stream — never a fabricated
            // clean finish. The buffered coalesce tail is dropped rather than
            // flushed: those bytes are no longer authorized. Returning drops the
            // reqwest response, cancelling the backend body so no detached
            // producer survives. Health-neutral: a gateway policy expiry is not
            // a backend fault.
            _ = &mut auth_deadline_sleep, if auth_deadline_active && !stream_done => {
                let termination = auth_deadline
                    .map(|plan| plan.termination)
                    .unwrap_or(crate::proxy::auth_lifetime::StreamAuthTermination::CredentialExpired);
                debug!(
                    "cross-protocol H3 streaming response reached its authorization lifetime; \
                     resetting the stream"
                );
                coalesce_buf.clear();
                crate::http3::stream_util::abort_response_stream(stream);
                body_error_class = Some(ErrorClass::ClientDisconnect);
                // Through the REQUEST latch: `break 'outer` makes this arm
                // reachable at most once, and the latch keeps a concurrent
                // blocked-write exit from counting the same stream twice.
                auth_latch.record_once(
                    termination,
                    crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
                );
                auth_termination = Some(termination);
                break 'outer;
            }
            // The matched route rule's deadline (#5646): HEADERS are committed,
            // so the body is cut with an `H3_REQUEST_CANCELLED` reset, never a
            // clean finish, and the buffered tail is dropped.
            _ = optional_sleep_elapsed(route_body_sleep.as_mut()), if !stream_done => {
                coalesce_buf.clear();
                crate::http3::route_deadline::cancel_response_stream(stream);
                body_error_class = Some(ErrorClass::ReadWriteTimeout);
                *route_deadline_cut = true;
                break 'outer;
            }
            _ = optional_sleep_elapsed(read_deadline.as_mut()), if read_timeout_active && !stream_done && coalesce_buf.is_empty() => {
                warn!(
                    "Backend read timeout ({read_timeout_ms}ms) during cross-protocol \
                     H3 streaming response body; aborting"
                );
                crate::http3::stream_util::abort_response_stream(stream);
                body_error_class = Some(ErrorClass::ReadWriteTimeout);
                break 'outer;
            }
        }
        if stream_done {
            if !coalesce_buf.is_empty() {
                let data = coalesce_buf.take();
                let data_len = data.len() as u64;
                if !authorized_send!(stream.send_data(data)) {
                    break;
                }
                bytes_streamed += data_len;
            }
            // The terminal FIN is a write like any other: a non-reading client
            // parks `finish()` indefinitely, so it races the same plan.
            let _ = authorized_send!(stream.finish());
            break;
        }
    }

    // Unconditional post-relay fail-closed terminal (issue #3995). Every branch
    // above that ends a COMMITTED response without landing a clean FIN is
    // supposed to reset the send half, but "latch the termination" and "reset
    // the stream" were two separate steps, so a branch that only broke out of
    // the relay left the send half untouched — and `quinn::SendStream::drop`
    // then implicitly `finish()`es it, handing a stalled client a normal end of
    // response instead of an authorization failure. Re-asserting the reset here
    // makes credential expiry a RESET no matter which branch observed it.
    // `stop_stream` is idempotent (quinn rejects a redundant reset and h3
    // discards the result), and the predicate is false for a cleanly finished
    // body, so a successful `finish()` is never clobbered.
    if crate::http3::stream_util::committed_response_requires_reset(
        auth_termination.is_some(),
        body_error_class.is_some(),
        client_disconnected,
    ) {
        crate::http3::stream_util::abort_response_stream(stream);
    }
    let body_completed = body_error_class.is_none() && !client_disconnected;
    (
        bytes_streamed,
        body_completed,
        client_disconnected,
        body_error_class,
        auth_termination,
    )
}

fn inspected_emitted_response_limit_exceeded(
    bytes_streamed: u64,
    next_len: usize,
    max_response_body_size_bytes: usize,
) -> bool {
    // The one shared output-side boundary every inspector driver uses.
    crate::proxy::body::response_output_crosses_ceiling(
        max_response_body_size_bytes,
        bytes_streamed,
        next_len,
    )
}

/// Drive a response-stream [`ResponseStreamInspector`] over a reqwest backend
/// response, writing released bytes to the H3 client stream. The cross-protocol
/// (H3 client → HTTP/1/2 backend) counterpart of the native-H3 inspected loop and
/// the H1/H2 [`crate::proxy::body::run_response_inspection`].
///
/// No coalescing — the inspector already releases coherent windows. A policy
/// `Terminate` ends the stream cleanly (the optional terminal SSE event, then
/// FIN); `body_completed` is gated on a successful finish, so a client that has
/// already disconnected is recorded as a disconnect, not a clean completion.
/// Returns `(bytes_streamed, body_completed, client_disconnected, body_error_class,
/// authorization_termination)`.
#[allow(clippy::too_many_arguments)]
async fn stream_inspected_reqwest_response<S>(
    stream: &mut RequestStream<S, Bytes>,
    mut response: reqwest::Response,
    mut inspector: Box<dyn ResponseStreamInspector>,
    max_response_body_size_bytes: usize,
    read_timeout_ms: u64,
    auth_deadline: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    // The REQUEST's shared once-only termination latch, so a write that parks
    // past the credential records through the same latch as the upload
    // direction, the pre-commitment gates, and this relay's own idle arm.
    auth_latch: &crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
    // The matched route rule's body deadline (#5646), or `None`; set
    // `route_deadline_cut` when it ends the body.
    route_body_deadline: Option<tokio::time::Instant>,
    route_deadline_cut: &mut bool,
    // Held set while a response write is in flight, for a caller that cancels
    // this relay from outside (#5745).
    write_in_flight: &mut bool,
    // Reads a pass-through gRPC-Web trailer frame in the bytes this relay
    // emits; never alters them.
    mut grpc_web_passthrough: Option<&mut crate::plugins::grpc_web::GrpcWebTrailerStatusObserver>,
) -> (
    u64,
    bool,
    bool,
    Option<ErrorClass>,
    Option<crate::proxy::auth_lifetime::StreamAuthTermination>,
)
where
    S: RecvStream + SendStream<Bytes>,
{
    let mut bytes_streamed: u64 = 0;
    let mut total_streamed: usize = 0;
    let mut client_disconnected = false;
    let mut body_error_class: Option<ErrorClass> = None;
    let mut finished = false;
    // Absolute AUTHORIZATION deadline for this admitted, plugin-inspected H3
    // cross-protocol response relay (issue #3815). One `Sleep`, armed once
    // before the loop: allocating a timer per chunk would be a hot-path
    // regression, and re-arming would turn an absolute authorization bound into
    // an idle timeout. Inert for an unauthenticated request.
    let auth_deadline_active = auth_deadline.is_some();
    let auth_deadline_sleep =
        tokio::time::sleep_until(auth_deadline.map(|plan| plan.at).unwrap_or_else(|| {
            tokio::time::Instant::now() + std::time::Duration::from_secs(86_400)
        }));
    tokio::pin!(auth_deadline_sleep);
    // Absolute and armed once, like the authorization deadline beside it; no
    // timer exists without a route deadline.
    let route_body_sleep = route_body_deadline.map(tokio::time::sleep_until);
    tokio::pin!(route_body_sleep);
    let mut auth_termination: Option<crate::proxy::auth_lifetime::StreamAuthTermination> = None;
    // Built ONLY when the bound is live (issue #4074): `0` is the documented
    // opt-out long-lived SSE routes rely on, so an unconditional `Sleep` cost
    // every such relay timer state and a clock read for a timer it can never
    // poll. The enabled path is unchanged. `.max(1)` is gone — the active flag
    // already proves the value is nonzero.
    let read_timeout_active = read_timeout_ms > 0;
    let read_deadline = read_timeout_active
        .then(|| tokio::time::sleep(std::time::Duration::from_millis(read_timeout_ms)));
    tokio::pin!(read_deadline);

    // The two deadline cuts, one copy each for every place that can observe the
    // expiry: the `select!` arms, a parked write, and an inspector that has not
    // answered. Response HEADERS are committed, so each cut is a RESET, never a
    // clean finish; the route deadline (#5646) resets with
    // `H3_REQUEST_CANCELLED`.
    macro_rules! cut_at_authorization_lifetime {
        ($termination:expr) => {{
            crate::http3::stream_util::abort_response_stream(stream);
            body_error_class = Some(ErrorClass::ClientDisconnect);
            auth_termination = Some($termination);
        }};
    }
    macro_rules! cut_at_route_deadline {
        () => {{
            crate::http3::route_deadline::cancel_response_stream(stream);
            body_error_class = Some(ErrorClass::ReadWriteTimeout);
            *route_deadline_cut = true;
        }};
    }
    // The ONE downstream-write seam for this relay (issue #3815) — the same
    // helper the uninspected relay and the native-H3 relays use. The chunk race
    // below only bounds an IDLE stream; a client that stops reading parks every
    // inspector-emitted `send_data` and the terminal `finish` in QUIC flow
    // control instead. Response HEADERS are committed, so the expired branch
    // RESETS rather than fabricating a clean end of body.
    macro_rules! authorized_send {
        ($write:expr) => {
            match crate::http3::stream_util::await_authorized_response_write(
                auth_deadline,
                route_body_sleep.as_mut(),
                crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
                auth_latch,
                crate::http3::stream_util::track_response_write_in_flight(
                    &mut *write_in_flight,
                    $write,
                ),
            )
            .await
            {
                crate::http3::stream_util::H3AuthorizedWrite::Written => true,
                crate::http3::stream_util::H3AuthorizedWrite::ClientWriteFailed => {
                    client_disconnected = true;
                    body_error_class = Some(ErrorClass::ClientDisconnect);
                    false
                }
                crate::http3::stream_util::H3AuthorizedWrite::RouteDeadlineExceeded => {
                    cut_at_route_deadline!();
                    false
                }
                crate::http3::stream_util::H3AuthorizedWrite::AuthorizationExpired(termination) => {
                    debug!(
                        "inspected cross-protocol H3 streaming response reached its \
                         authorization lifetime while the client was not consuming; \
                         resetting the stream"
                    );
                    cut_at_authorization_lifetime!(termination);
                    false
                }
            }
        };
    }
    // Runs one inspector call under the same two deadlines; `None` ends the
    // relay loop. An inspector may wait for a remote verdict, and the loop polls
    // none of its timers until the call returns. The backend read timeout stays
    // out of the wait: that time is not the backend's.
    macro_rules! inspect_within_deadlines {
        ($inspection:expr) => {
            match crate::http3::stream_util::await_within_stream_deadlines(
                auth_deadline,
                route_body_sleep.as_mut(),
                crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
                auth_latch,
                $inspection,
            )
            .await
            {
                crate::http3::stream_util::H3BoundedWait::Finished(action) => Some(action),
                crate::http3::stream_util::H3BoundedWait::RouteDeadlineExceeded => {
                    cut_at_route_deadline!();
                    None
                }
                crate::http3::stream_util::H3BoundedWait::AuthorizationExpired(termination) => {
                    debug!(
                        "inspected cross-protocol H3 streaming response reached its \
                         authorization lifetime during response inspection; resetting the \
                         stream"
                    );
                    cut_at_authorization_lifetime!(termination);
                    None
                }
            }
        };
    }

    // Labelled so the authorization-deadline `select!` arm below breaks this
    // relay loop explicitly rather than relying on unlabelled resolution.
    'relay: loop {
        // Re-arm the idle watermark at the start of each wait so inspector
        // time is not charged against `backend_read_timeout_ms`.
        if let Some(deadline) = read_deadline.as_mut().as_pin_mut() {
            deadline.reset(
                tokio::time::Instant::now() + std::time::Duration::from_millis(read_timeout_ms),
            );
        }
        // Race the backend chunk against the authorization deadline and the
        // idle read watermark. `biased` makes an already-elapsed deadline win
        // over a simultaneously ready chunk, so a continuously active stream
        // is cut deterministically rather than relaying one more window.
        // Response HEADERS are committed, so termination is a RESET; dropping
        // `response` on return cancels the backend body.
        let chunk_result = tokio::select! {
            biased;
            () = &mut auth_deadline_sleep, if auth_deadline_active => {
                let termination = auth_deadline
                    .map(|plan| plan.termination)
                    .unwrap_or(
                        crate::proxy::auth_lifetime::StreamAuthTermination::CredentialExpired,
                    );
                debug!(
                    "inspected cross-protocol H3 streaming response reached its \
                     authorization lifetime; resetting the stream"
                );
                auth_latch.record_once(
                    termination,
                    crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
                );
                cut_at_authorization_lifetime!(termination);
                break 'relay;
            }
            // The matched route rule's deadline (#5646).
            _ = optional_sleep_elapsed(route_body_sleep.as_mut()) => {
                cut_at_route_deadline!();
                break 'relay;
            }
            _ = optional_sleep_elapsed(read_deadline.as_mut()), if read_timeout_active => {
                warn!(
                    "Backend read timeout ({read_timeout_ms}ms) during inspected \
                     cross-protocol H3 streaming response body; aborting"
                );
                crate::http3::stream_util::abort_response_stream(stream);
                body_error_class = Some(ErrorClass::ReadWriteTimeout);
                break 'relay;
            }
            chunk = response.chunk() => chunk,
        };
        match chunk_result {
            Ok(Some(chunk)) => {
                if max_response_body_size_bytes > 0 {
                    total_streamed += chunk.len();
                    if total_streamed > max_response_body_size_bytes {
                        warn!(
                            "Backend response exceeded {} byte limit during inspected cross-protocol H3 stream",
                            max_response_body_size_bytes
                        );
                        crate::http3::stream_util::abort_response_stream(stream);
                        body_error_class = Some(ErrorClass::ResponseBodyTooLarge);
                        break;
                    }
                }
                let Some(action) = inspect_within_deadlines!(inspector.on_chunk(&chunk)) else {
                    break 'relay;
                };
                match action {
                    ResponseStreamAction::Forward(out) => {
                        if !out.is_empty() {
                            if inspected_emitted_response_limit_exceeded(
                                bytes_streamed,
                                out.len(),
                                max_response_body_size_bytes,
                            ) {
                                warn!(
                                    "Inspected response exceeded {} byte emitted limit during cross-protocol H3 stream",
                                    max_response_body_size_bytes
                                );
                                crate::http3::stream_util::abort_response_stream(stream);
                                body_error_class = Some(ErrorClass::ResponseBodyTooLarge);
                                break;
                            }
                            let out_len = out.len() as u64;
                            if let Some(observer) = grpc_web_passthrough.as_deref_mut() {
                                observer.push(&out);
                            }
                            if !authorized_send!(stream.send_data(out)) {
                                break;
                            }
                            bytes_streamed += out_len;
                        }
                    }
                    ResponseStreamAction::Terminate(final_bytes) => {
                        if let Some(fb) = final_bytes
                            && !fb.is_empty()
                        {
                            if inspected_emitted_response_limit_exceeded(
                                bytes_streamed,
                                fb.len(),
                                max_response_body_size_bytes,
                            ) {
                                warn!(
                                    "Inspected response exceeded {} byte emitted limit during cross-protocol H3 stream termination",
                                    max_response_body_size_bytes
                                );
                                crate::http3::stream_util::abort_response_stream(stream);
                                body_error_class = Some(ErrorClass::ResponseBodyTooLarge);
                                break;
                            }
                            let fb_len = fb.len() as u64;
                            if let Some(observer) = grpc_web_passthrough.as_deref_mut() {
                                observer.push(&fb);
                            }
                            if !authorized_send!(stream.send_data(fb)) {
                                break;
                            }
                            bytes_streamed += fb_len;
                        }
                        // The terminal FIN races the same plan: a non-reading
                        // client would otherwise park it indefinitely.
                        finished = authorized_send!(stream.finish());
                        break;
                    }
                }
            }
            Ok(None) => {
                let Some(action) = inspect_within_deadlines!(inspector.on_end()) else {
                    break 'relay;
                };
                match action {
                    ResponseStreamAction::Forward(out) => {
                        if !out.is_empty() {
                            if inspected_emitted_response_limit_exceeded(
                                bytes_streamed,
                                out.len(),
                                max_response_body_size_bytes,
                            ) {
                                warn!(
                                    "Inspected response exceeded {} byte emitted limit at end of cross-protocol H3 stream",
                                    max_response_body_size_bytes
                                );
                                crate::http3::stream_util::abort_response_stream(stream);
                                body_error_class = Some(ErrorClass::ResponseBodyTooLarge);
                                break;
                            }
                            let out_len = out.len() as u64;
                            if let Some(observer) = grpc_web_passthrough.as_deref_mut() {
                                observer.push(&out);
                            }
                            if !authorized_send!(stream.send_data(out)) {
                                break;
                            }
                            bytes_streamed += out_len;
                        }
                    }
                    ResponseStreamAction::Terminate(final_bytes) => {
                        if let Some(fb) = final_bytes
                            && !fb.is_empty()
                        {
                            if inspected_emitted_response_limit_exceeded(
                                bytes_streamed,
                                fb.len(),
                                max_response_body_size_bytes,
                            ) {
                                warn!(
                                    "Inspected response exceeded {} byte emitted limit during end-of-stream termination",
                                    max_response_body_size_bytes
                                );
                                crate::http3::stream_util::abort_response_stream(stream);
                                body_error_class = Some(ErrorClass::ResponseBodyTooLarge);
                                break;
                            }
                            let fb_len = fb.len() as u64;
                            if let Some(observer) = grpc_web_passthrough.as_deref_mut() {
                                observer.push(&fb);
                            }
                            if !authorized_send!(stream.send_data(fb)) {
                                break;
                            }
                            bytes_streamed += fb_len;
                        }
                    }
                }
                // The terminal FIN races the same plan.
                finished = authorized_send!(stream.finish());
                break;
            }
            Err(e) => {
                body_error_class = Some(crate::retry::classify_reqwest_error(&e));
                crate::http3::stream_util::abort_response_stream(stream);
                break;
            }
        }
    }

    // Unconditional post-relay fail-closed terminal (issue #3995). Every branch
    // above that ends a COMMITTED response without landing a clean FIN is
    // supposed to reset the send half, but "latch the termination" and "reset
    // the stream" were two separate steps, so a branch that only broke out of
    // the relay left the send half untouched — and `quinn::SendStream::drop`
    // then implicitly `finish()`es it, handing a stalled client a normal end of
    // response instead of an authorization failure. Re-asserting the reset here
    // makes credential expiry a RESET no matter which branch observed it.
    // `stop_stream` is idempotent (quinn rejects a redundant reset and h3
    // discards the result), and the predicate is false for a cleanly finished
    // body, so a successful `finish()` is never clobbered.
    if crate::http3::stream_util::committed_response_requires_reset(
        auth_termination.is_some(),
        body_error_class.is_some(),
        client_disconnected,
    ) {
        crate::http3::stream_util::abort_response_stream(stream);
    }
    let body_completed = finished && body_error_class.is_none() && !client_disconnected;
    (
        bytes_streamed,
        body_completed,
        client_disconnected,
        body_error_class,
        auth_termination,
    )
}

/// Bundle streaming/policy knobs for [`stream_hyper_incoming`] so the helper
/// stays under clippy's argument limit after gRPC response-message accounting.
struct StreamHyperIncomingOpts<'a> {
    coalesce: CoalesceConfig,
    max_response_body_size_bytes: usize,
    response_read_timeout_ms: u64,
    grpc_deadline_at: Option<tokio::time::Instant>,
    grpc_web_translation_mode: Option<bool>,
    /// The backend answered with an HTTP error whose entity is not a gRPC
    /// message stream, so those bytes are drained rather than framed as
    /// gRPC-Web DATA. The synthesized terminal frame still carries the mapped
    /// status; see `grpc_web::response_entity_is_unframed_backend_error`.
    grpc_web_suppress_backend_entity: bool,
    grpc_response_messages: &'a AtomicU64,
    /// Absolute authorization lifetime for this admitted stream (issue #3815),
    /// captured once from the accepted `RequestContext` before the relay took
    /// ownership. `None` for an unauthenticated request.
    auth_deadline: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    /// The REQUEST's shared once-only termination latch. Every authorization
    /// exit inside the relay records through it, so the idle arm, the
    /// blocked-write seam, and the terminal FIN cannot double count one stream.
    auth_latch: &'a crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
    /// Set when the backend body failed with the gateway's OWN HTTP/2 reset
    /// (see [`error_chain_is_local_h2_reset`]), the typed evidence that a
    /// relayed client upload failure, not the backend, ended the body (issue
    /// #6772).
    body_error_local_reset: &'a AtomicBool,
}

/// Stream a hyper `Incoming` body into the H3 stream, separating trailer
/// frames for `send_trailers`. Returns
/// `(bytes_streamed, body_completed, client_disconnected, body_error_class,
/// trailers, client_deadline_expired, authorization_termination)`.
async fn stream_hyper_incoming<S>(
    stream: &mut RequestStream<S, Bytes>,
    mut incoming: Incoming,
    opts: StreamHyperIncomingOpts<'_>,
) -> (
    u64,
    bool,
    bool,
    Option<ErrorClass>,
    Option<HeaderMap>,
    bool,
    Option<crate::proxy::auth_lifetime::StreamAuthTermination>,
)
where
    // Send-only: this loop writes the response (`send_data` / `finish` /
    // `abort_response_stream`) and never reads the request half, so it accepts
    // both the full bidi `RequestStream` (buffered-request gRPC path) and a
    // `split()` send half (streaming-request gRPC path).
    S: SendStream<Bytes>,
{
    let StreamHyperIncomingOpts {
        coalesce,
        max_response_body_size_bytes,
        response_read_timeout_ms,
        grpc_deadline_at,
        grpc_web_translation_mode,
        grpc_web_suppress_backend_entity,
        grpc_response_messages,
        auth_deadline,
        auth_latch,
        body_error_local_reset,
    } = opts;
    let mut coalesce_buf = H3ResponseBuffer::new(coalesce.max_bytes);
    let mut total_streamed: usize = 0;
    let flush_timer = tokio::time::sleep(coalesce.flush_interval);
    tokio::pin!(flush_timer);
    let mut stream_done = false;
    let mut bytes_streamed: u64 = 0;
    // Bytes offered to h3 `send_data`, including a write that is still parked
    // in QUIC flow control. Completed-write `bytes_streamed` stays 0 until
    // `poll_ready` finishes, which is too late for the message-safe trailer
    // rule: the frame is queued on first poll of `send_data`. Charged only
    // when that write is actually polled, so an already-elapsed bound that
    // never starts the write still looks like pre-DATA.
    let mut bytes_offered: u64 = 0;
    let mut client_disconnected = false;
    let mut body_error_class: Option<ErrorClass> = None;
    let mut trailers: Option<HeaderMap> = None;
    let mut clean_deadline_completion = false;
    let mut client_deadline_expired = false;
    let mut grpc_response_scanner =
        crate::plugins::mesh::prometheus_helpers::GrpcLengthPrefixedScanner::default();
    // Frame boundaries of the native backend DATA, followed only while this
    // relay translates to gRPC-Web (see `BackendFrameBoundaryTracker`).
    let mut grpc_web_backend_frames =
        crate::plugins::grpc_web::BackendFrameBoundaryTracker::default();
    // Built ONLY when the bound is live (issue #4074): `0` is the documented
    // opt-out long-lived SSE routes rely on, so an unconditional `Sleep` cost
    // every such relay timer state and a clock read for a timer it can never
    // poll. The enabled path is unchanged. `.max(1)` is gone — the active flag
    // already proves the value is nonzero. A client RPC deadline does not
    // disarm it (issue #7810): the deadline arm below is an additional absolute
    // ceiling, and it wins a tie because it is polled first.
    let read_timeout_active = response_read_timeout_ms > 0;
    let read_deadline = read_timeout_active
        .then(|| tokio::time::sleep(std::time::Duration::from_millis(response_read_timeout_ms)));
    tokio::pin!(read_deadline);
    let mut just_received_backend_frame = false;
    let grpc_deadline_active = grpc_deadline_at.is_some();
    let grpc_deadline = tokio::time::sleep_until(
        grpc_deadline_at
            .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(86_400)),
    );
    tokio::pin!(grpc_deadline);
    // Absolute AUTHORIZATION deadline for this admitted H3 cross-protocol gRPC
    // / gRPC-Web relay (issue #3815). Anchored once from the accepted
    // credential; response DATA and gRPC messages never refresh it. Inert (arm
    // guard permanently false) for an unauthenticated request.
    let auth_deadline_active = auth_deadline.is_some();
    let auth_deadline_sleep = tokio::time::sleep_until(
        auth_deadline
            .map(|plan| plan.at)
            .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(86_400)),
    );
    tokio::pin!(auth_deadline_sleep);
    let mut auth_termination: Option<crate::proxy::auth_lifetime::StreamAuthTermination> = None;
    let auth_family = if grpc_web_translation_mode.is_some() {
        crate::proxy::auth_lifetime::StreamAuthProtocolFamily::GrpcWeb
    } else {
        crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Grpc
    };

    // Every downstream write remains cancellable by the same absolute RPC
    // deadline. `send_data`/`finish` can otherwise park forever waiting for
    // QUIC flow-control credit, preventing the select loop from polling its
    // timer and retaining the upstream H2 body indefinitely.
    //
    // The authorization bound (issue #3815) has to cancel a parked write too,
    // not just win the `select!`. A client that stops reading holds every
    // `send_data`/`finish` in flow control, so the loop never returns to its
    // timer — and a client `grpc-timeout` is optional, so `grpc_deadline_at`
    // alone leaves the common case completely unbounded. Race the EARLIEST of
    // the two absolute bounds; when both have elapsed the authorization bound
    // is the one attributed, matching the select-arm ordering above.
    //
    // TYPED, and composed in the shared helper rather than by a local `min`:
    // the winner has to be decided where both instants are known. A parked
    // write is precisely the case where this task is not observed again until
    // after BOTH have passed, and re-reading the clock there would turn a
    // strictly earlier client `grpc-timeout` into a security decision.
    let downstream_write_bound =
        crate::proxy::auth_lifetime::ComposedAuthBound::compose(grpc_deadline_at, auth_deadline);
    macro_rules! await_downstream_write {
        ($write:expr, $len:expr) => {{
            // Charge the offer only when this future is polled. h3 queues the
            // DATA frame on first poll, then `poll_ready` parks on flow
            // control; a cancelled write must not look like a zero-DATA
            // trailers-only completion. An already-elapsed bound that never
            // polls still looks like pre-DATA.
            let write = async {
                bytes_offered = bytes_offered.saturating_add($len);
                $write.await
            };
            match crate::http3::stream_util::await_response_write_before_deadline(
                downstream_write_bound.deadline(),
                write,
            )
            .await
            {
                Ok(()) => true,
                Err(crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded) => {
                    if let Some(termination) = downstream_write_bound.expired_authorization() {
                        debug!(
                            "cross-protocol H3 gRPC response reached its authorization lifetime \
                             while the client was not consuming; resetting the stream"
                        );
                        // The downstream demonstrably cannot accept bytes, so a
                        // clean terminal status cannot be written either — reset
                        // rather than park again on a trailer write.
                        coalesce_buf.clear();
                        trailers = None;
                        crate::http3::stream_util::abort_response_stream(stream);
                        // Every call site breaks the relay loop, so this is
                        // recorded exactly once and the select arm cannot also
                        // fire for the same stream.
                        auth_latch.record_once(termination, auth_family);
                        auth_termination = Some(termination);
                    } else {
                        client_deadline_expired = true;
                        coalesce_buf.clear();
                        if crate::http3::stream_util::grpc_deadline_can_send_terminal_status(
                            bytes_offered,
                        ) {
                            let mut deadline_trailers = HeaderMap::new();
                            deadline_trailers.insert(
                                "grpc-status",
                                HeaderValue::from_static(GATEWAY_DEADLINE_EXCEEDED_STATUS_HEADER),
                            );
                            deadline_trailers.insert(
                                "grpc-message",
                                HeaderValue::from_static(GATEWAY_DEADLINE_EXCEEDED_MESSAGE_HEADER),
                            );
                            trailers = Some(deadline_trailers);
                            clean_deadline_completion = true;
                        } else {
                            trailers = None;
                            crate::http3::stream_util::abort_response_stream(stream);
                        }
                    }
                    body_error_class = Some(ErrorClass::ClientDisconnect);
                    false
                }
                Err(crate::http3::stream_util::H3ResponseWriteError::Write(_)) => {
                    client_disconnected = true;
                    body_error_class = Some(ErrorClass::ClientDisconnect);
                    false
                }
            }
        }};
    }
    // Output-side response ceiling. `total_streamed` bounds the backend's own
    // DATA; translated gRPC-Web text mode base64-expands it, so the bytes the
    // client receives are charged separately before every write. Untranslated
    // output equals its input and can never trip this first. `true` means the
    // stream was reset and the caller must leave the relay loop.
    macro_rules! output_exceeds_ceiling {
        ($len:expr) => {{
            if crate::proxy::body::response_output_crosses_ceiling(
                max_response_body_size_bytes,
                bytes_offered,
                $len,
            ) {
                warn!(
                    "Translated response exceeded {} byte limit during cross-protocol H3 gRPC stream",
                    max_response_body_size_bytes
                );
                coalesce_buf.clear();
                crate::http3::stream_util::abort_response_stream(stream);
                body_error_class = Some(ErrorClass::ResponseBodyTooLarge);
                true
            } else {
                false
            }
        }};
    }

    'outer: loop {
        if just_received_backend_frame
            && coalesce_buf.is_empty()
            && let Some(deadline) = read_deadline.as_mut().as_pin_mut()
        {
            deadline.reset(
                tokio::time::Instant::now()
                    + std::time::Duration::from_millis(response_read_timeout_ms),
            );
            just_received_backend_frame = false;
        }
        tokio::select! {
            biased;
            // The absolute RPC ceiling owns a tie with a newly-ready backend
            // frame. Otherwise a continuously-ready backend could forward DATA
            // after the client deadline and change a clean trailers-only expiry
            // into a partial-body reset.
            // Authorization lifetime (issue #3815), placed BEFORE the client
            // `grpc-timeout` arm so the security bound is the one attributed
            // when both are ready. Message safety uses offered DATA, not
            // completed-write accounting: a clean `grpc-status: 16`
            // (UNAUTHENTICATED) terminal is emitted only while NO response
            // DATA has been queued on the H3 send half — gRPC-Web included,
            // because the caller translates this trailer map into the
            // equivalent bounded body-framed trailer — and the stream is RESET
            // once any byte has been offered, where a length-prefixed message
            // could be cut mid-frame. `break 'outer` retires the opposite
            // direction: the request pump is aborted by its guard and the
            // upstream `Incoming` is dropped with the relay.
            _ = &mut auth_deadline_sleep, if auth_deadline_active && !stream_done => {
                let termination = auth_deadline
                    .map(|plan| plan.termination)
                    .unwrap_or(
                        crate::proxy::auth_lifetime::StreamAuthTermination::CredentialExpired,
                    );
                coalesce_buf.clear();
                if crate::http3::stream_util::grpc_deadline_can_send_terminal_status(
                    bytes_offered,
                ) {
                    let mut auth_trailers = HeaderMap::new();
                    auth_trailers.insert(
                        "grpc-status",
                        HeaderValue::from_static(
                            crate::proxy::auth_lifetime::AUTHORIZATION_EXPIRED_GRPC_STATUS_HEADER,
                        ),
                    );
                    auth_trailers.insert(
                        "grpc-message",
                        HeaderValue::from_static(termination.grpc_message()),
                    );
                    trailers = Some(auth_trailers);
                    clean_deadline_completion = true;
                } else {
                    crate::http3::stream_util::abort_response_stream(stream);
                }
                // Health-neutral: a gateway policy expiry, not a backend fault.
                body_error_class = Some(ErrorClass::ClientDisconnect);
                auth_latch.record_once(termination, auth_family);
                auth_termination = Some(termination);
                break 'outer;
            }
            _ = &mut grpc_deadline, if grpc_deadline_active && !stream_done => {
                client_deadline_expired = true;
                coalesce_buf.clear();
                if crate::http3::stream_util::grpc_deadline_can_send_terminal_status(
                    bytes_offered,
                ) {
                    let mut deadline_trailers = HeaderMap::new();
                    deadline_trailers.insert(
                        "grpc-status",
                        HeaderValue::from_static(GATEWAY_DEADLINE_EXCEEDED_STATUS_HEADER),
                    );
                    deadline_trailers.insert(
                        "grpc-message",
                        HeaderValue::from_static(GATEWAY_DEADLINE_EXCEEDED_MESSAGE_HEADER),
                    );
                    trailers = Some(deadline_trailers);
                    clean_deadline_completion = true;
                } else {
                    crate::http3::stream_util::abort_response_stream(stream);
                }
                body_error_class = Some(ErrorClass::ClientDisconnect);
                break 'outer;
            }
            frame_result = incoming.frame(), if !stream_done => {
                match frame_result {
                    Some(Ok(frame)) => {
                        just_received_backend_frame = true;
                        if frame.is_data() {
                            let data = match frame.into_data() {
                                Ok(d) => d,
                                Err(_) => {
                                    body_error_class = Some(ErrorClass::ProtocolError);
                                    crate::http3::stream_util::abort_response_stream(stream);
                                    break 'outer;
                                }
                            };
                            if data.is_empty() { continue; }
                            if max_response_body_size_bytes > 0 {
                                total_streamed += data.len();
                                if total_streamed > max_response_body_size_bytes {
                                    warn!(
                                        "Backend response exceeded {} byte limit during cross-protocol H3 gRPC stream",
                                        max_response_body_size_bytes
                                    );
                                    crate::http3::stream_util::abort_response_stream(stream);
                                    body_error_class = Some(ErrorClass::ResponseBodyTooLarge);
                                    break 'outer;
                                }
                            }
                            // A non-gRPC HTTP error entity is drained, never
                            // framed as gRPC-Web message bytes: the terminal
                            // frame carries the mapped status on its own.
                            if grpc_web_suppress_backend_entity {
                                continue;
                            }
                            // A trailer frame the backend wrote into its native
                            // message stream would be read by the gRPC-Web
                            // client as the call's trailers, ahead of the
                            // governed terminal frame. Keep only the whole
                            // frames before it, end the relay here, and let the
                            // caller emit a gateway `INTERNAL` terminal in its
                            // place. The prefix goes through `coalesce_buf` so
                            // the `stream_done` flush below sends it: a direct
                            // send would `continue` into a `select!` whose
                            // every branch is now disabled.
                            let data = match grpc_web_translation_mode
                                .and_then(|_| grpc_web_backend_frames.find_trailer_frame(&data))
                            {
                                None => data,
                                Some(offset) => {
                                    crate::warn_sampled!(
                                        "cross-protocol H3 gRPC-Web translation ended the \
                                         response: backend wrote a trailer frame into its \
                                         message stream"
                                    );
                                    trailers = Some(grpc_web_backend_trailer_frame_rejection());
                                    stream_done = true;
                                    data.slice(..offset)
                                }
                            };
                            let data_len = data.len();
                            if !stream_done
                                && crate::http3::config::should_direct_send_response_chunk(
                                    coalesce_buf.len(),
                                    data_len,
                                    coalesce.min_bytes,
                                )
                            {
                                let metric_data = data.clone();
                                let out = if let Some(text_mode) = grpc_web_translation_mode {
                                    crate::plugins::grpc_web::encode_streaming_data(data, text_mode)
                                } else {
                                    data
                                };
                                if output_exceeds_ceiling!(out.len()) {
                                    break 'outer;
                                }
                                let out_len = out.len() as u64;
                                if !await_downstream_write!(stream.send_data(out), out_len) {
                                    break 'outer;
                                }
                                grpc_response_scanner
                                    .push(&metric_data, grpc_response_messages);
                                bytes_streamed += out_len;
                                flush_timer
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + coalesce.flush_interval);
                                continue;
                            }

                            coalesce_buf.push(data);
                            if coalesce_buf.len() >= coalesce.min_bytes {
                                let metric_data = coalesce_buf.take();
                                let out = if let Some(text_mode) = grpc_web_translation_mode {
                                    crate::plugins::grpc_web::encode_streaming_data(
                                        metric_data.clone(),
                                        text_mode,
                                    )
                                } else {
                                    metric_data.clone()
                                };
                                if output_exceeds_ceiling!(out.len()) {
                                    break 'outer;
                                }
                                let out_len = out.len() as u64;
                                if !await_downstream_write!(stream.send_data(out), out_len) {
                                    break 'outer;
                                }
                                grpc_response_scanner
                                    .push(&metric_data, grpc_response_messages);
                                bytes_streamed += out_len;
                                flush_timer
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + coalesce.flush_interval);
                            }
                        } else if frame.is_trailers() {
                            match frame.into_trailers() {
                                Ok(t) => trailers = Some(t),
                                Err(_) => body_error_class = Some(ErrorClass::ProtocolError),
                            }
                            stream_done = true;
                        }
                    }
                    Some(Err(e)) => {
                        body_error_class = Some(classify_hyper_error(&e));
                        if error_chain_is_local_h2_reset(&e) {
                            body_error_local_reset.store(true, Ordering::Relaxed);
                        }
                        coalesce_buf.clear();
                        crate::http3::stream_util::abort_response_stream(stream);
                        break 'outer;
                    }
                    None => { stream_done = true; }
                }
            }
            _ = &mut flush_timer, if !coalesce_buf.is_empty() && !stream_done => {
                let metric_data = coalesce_buf.take();
                let out = if let Some(text_mode) = grpc_web_translation_mode {
                    crate::plugins::grpc_web::encode_streaming_data(metric_data.clone(), text_mode)
                } else {
                    metric_data.clone()
                };
                if output_exceeds_ceiling!(out.len()) {
                    break 'outer;
                }
                let out_len = out.len() as u64;
                if !await_downstream_write!(stream.send_data(out), out_len) {
                    break 'outer;
                }
                grpc_response_scanner.push(&metric_data, grpc_response_messages);
                bytes_streamed += out_len;
                flush_timer
                    .as_mut()
                    .reset(tokio::time::Instant::now() + coalesce.flush_interval);
            }
            _ = optional_sleep_elapsed(read_deadline.as_mut()), if read_timeout_active && !stream_done && coalesce_buf.is_empty() => {
                warn!(
                    "Backend read timeout ({}ms) during cross-protocol H3 gRPC response body; aborting",
                    response_read_timeout_ms
                );
                crate::http3::stream_util::abort_response_stream(stream);
                body_error_class = Some(ErrorClass::ReadWriteTimeout);
                break 'outer;
            }
        }
        if stream_done {
            if !coalesce_buf.is_empty() {
                let metric_data = coalesce_buf.take();
                let out = if let Some(text_mode) = grpc_web_translation_mode {
                    crate::plugins::grpc_web::encode_streaming_data(metric_data.clone(), text_mode)
                } else {
                    metric_data.clone()
                };
                if output_exceeds_ceiling!(out.len()) {
                    break 'outer;
                }
                let out_len = out.len() as u64;
                if !await_downstream_write!(stream.send_data(out), out_len) {
                    break 'outer;
                }
                grpc_response_scanner.push(&metric_data, grpc_response_messages);
                bytes_streamed += out_len;
            }
            // When trailers are present, the caller writes the trailing
            // HEADERS and FIN. Empty trailers are equivalent to absent here:
            // no trailers frame is needed, but the QUIC stream still must be
            // closed with FIN.
            if grpc_web_translation_mode.is_none()
                && should_finish_h3_stream_without_trailers(trailers.as_ref())
                && let Err(error) = crate::http3::stream_util::await_response_write_before_deadline(
                    // The composed earliest-of bound, not the OPTIONAL client
                    // deadline alone: this terminal FIN is as parkable as a DATA
                    // frame (issue #3815).
                    downstream_write_bound.deadline(),
                    stream.finish(),
                )
                .await
            {
                if matches!(
                    error,
                    crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded
                ) {
                    // Attribute the CAPTURED composition: authorization wins a
                    // tie, matching this relay's biased select ordering.
                    // Reachable at most once — the authorization select arm and
                    // every `await_downstream_write!` end the relay before this
                    // terminal FIN, so the counter cannot double-count.
                    match downstream_write_bound.expired_authorization() {
                        Some(termination) => {
                            auth_latch.record_once(termination, auth_family);
                            auth_termination = Some(termination);
                        }
                        None => client_deadline_expired = true,
                    }
                    crate::http3::stream_util::abort_response_stream(stream);
                } else {
                    client_disconnected = true;
                }
                body_error_class = Some(ErrorClass::ClientDisconnect);
            }
            break;
        }
    }

    let body_completed =
        clean_deadline_completion || (body_error_class.is_none() && !client_disconnected);
    (
        bytes_streamed,
        body_completed,
        client_disconnected,
        body_error_class,
        trailers,
        client_deadline_expired,
        auth_termination,
    )
}

/// Terminal metadata that replaces a translated gRPC-Web response whose
/// backend wrote a trailer frame into its message stream: a fixed `INTERNAL`
/// status carrying none of that frame's metadata.
fn grpc_web_backend_trailer_frame_rejection() -> HeaderMap {
    let mut trailers = HeaderMap::with_capacity(2);
    trailers.insert("grpc-status", HeaderValue::from_static("13"));
    trailers.insert(
        "grpc-message",
        HeaderValue::from_static(crate::plugins::grpc_web::BACKEND_TRAILER_FRAME_REJECTED_MESSAGE),
    );
    trailers
}

fn should_finish_h3_stream_without_trailers(trailers: Option<&HeaderMap>) -> bool {
    match trailers {
        None => true,
        Some(trailers) => trailers.is_empty(),
    }
}

fn classify_hyper_error(e: &hyper::Error) -> ErrorClass {
    if e.is_timeout() {
        ErrorClass::ReadWriteTimeout
    } else if e.is_incomplete_message() {
        ErrorClass::ConnectionClosed
    } else if e.is_canceled() {
        ErrorClass::ClientDisconnect
    } else {
        ErrorClass::ProtocolError
    }
}

// ---------------------------------------------------------------------------
// Header helpers
// ---------------------------------------------------------------------------

pub(crate) fn collect_reqwest_response_headers(
    response: &reqwest::Response,
) -> HashMap<String, String> {
    let mut headers: HashMap<String, String> =
        HashMap::with_capacity(response.headers().keys_len());
    // RFC 9110 §7.6.1 also requires removing every header NAMED in the
    // response's `Connection` field. Snapshot the listed names before
    // iterating so we can strip them in the same pass as the canonical
    // predicate.
    let connection_listed = parse_connection_listed_headers(response.headers());
    for (k, v) in response.headers() {
        let name = k.as_str();
        // Strip hop-by-hop response headers per RFC 9110 §7.6.1 — see
        // `proxy::headers` for the canonical predicate. Response-direction
        // set differs from the request-direction set.
        if is_backend_response_strip_header(name) {
            continue;
        }
        if connection_listed.iter().any(|n| n == k) {
            continue;
        }
        if let Some(val) = crate::proxy::backend_response_field_value_str(k, v) {
            // `get_mut(name)` borrows the key as &str — no String alloc on
            // the multi-value case. Only the insert branch allocates the
            // owned key. Matches the H1/H2 path's pattern (see CLAUDE.md).
            match headers.get_mut(name) {
                Some(existing) => {
                    existing.push_str(if name == "set-cookie" { "\n" } else { ", " });
                    existing.push_str(val);
                }
                None => {
                    headers.insert(name.to_string(), val.to_string());
                }
            }
        }
    }
    headers
}

// ---------------------------------------------------------------------------
// H3 body drain + response writers
// ---------------------------------------------------------------------------

/// Drain the H3 stream body into a charged, capped `Vec<u8>` (#6009).
/// Returns `Ok(Err(TooLarge))` when the retained ceiling is exceeded (caller
/// emits 413) and `Ok(Err(BudgetExhausted))` when the shared request-buffer
/// budget refuses a growth (caller emits 503); on success the charge moves into
/// `charge`.
async fn drain_h3_body<S>(
    stream: &mut RequestStream<S, Bytes>,
    upload: H3RetainedUpload,
    charge: &mut Option<crate::proxy::response_buffer_budget::RequestBufferPermit>,
) -> super::server::H3RetainedUploadResult
where
    S: RecvStream,
{
    super::server::drain_h3_request_body(stream, upload, charge).await
}

/// Streaming-framed response headers: the final body length is not known here,
/// so `Content-Length` is removed unless the trusted request method makes the
/// wire body empty by protocol (`HEAD`, where a valid representation length is
/// preserved and an invalid one dropped). Buffered writers whose wire body is
/// already in hand must use [`send_response_headers_with_framing`] instead.
///
/// `method` is the request method the bridge dispatched, never a response
/// header: the HEAD exemption must not be purchasable by a backend or plugin.
async fn send_response_headers<S>(
    stream: &mut RequestStream<S, Bytes>,
    method: &str,
    status: u16,
    headers: &HashMap<String, String>,
) -> Result<(), anyhow::Error>
where
    // Send-only: emits `send_response` and nothing on the recv half, so it
    // accepts both the full bidi stream and a `split()` send half.
    S: SendStream<Bytes>,
{
    send_response_headers_with_framing(
        stream,
        status,
        headers,
        ClientResponseFraming::for_streaming_response(method, status),
    )
    .await
}

async fn send_response_headers_with_framing<S>(
    stream: &mut RequestStream<S, Bytes>,
    status: u16,
    headers: &HashMap<String, String>,
    framing: ClientResponseFraming,
) -> Result<(), anyhow::Error>
where
    // Send-only: emits `send_response` and nothing on the recv half, so it
    // accepts both the full bidi stream and a `split()` send half.
    S: SendStream<Bytes>,
{
    // Final protocol-aware strip after after_proxy: connection-specific fields
    // are malformed on HTTP/3 (RFC 9114 §4.2). Clone only when sanitization is
    // needed so the common clean map stays allocation-free on this path.
    let mut owned_headers;
    let headers =
        if crate::proxy::headers::needs_client_response_wire_sanitization(headers, framing) {
            owned_headers = headers.clone();
            sanitize_client_response_headers_for_wire(&mut owned_headers, framing);
            &owned_headers
        } else {
            headers
        };
    let status_code = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    let resp_builder = crate::proxy::headers::apply_response_headers(
        Response::builder().status(status_code),
        headers,
    );
    let resp = resp_builder
        .body(())
        .map_err(|e| anyhow::anyhow!("Failed to build H3 response: {}", e))?;
    let resp = crate::diagnostic_ref::stamp_h3_response(resp);
    stream.send_response(resp).await?;
    Ok(())
}

/// Write a fixed JSON error terminal for the one defensive arm that reaches
/// it (a WebSocket flavor that should have been routed to
/// `handle_h3_websocket`).
async fn write_error<S>(
    stream: &mut RequestStream<S, Bytes>,
    status: StatusCode,
    body: &'static str,
    backend_start: Instant,
    bytes_sent: u64,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", "application/json");
    // A `HEAD` response keeps its representation `Content-Length` and carries
    // no body bytes (RFC 9110 §9.3.2).
    let omit_body = crate::http3::server::h3_request_is_head() && !body.is_empty();
    if omit_body
        && !crate::plugins::utils::synthetic_response::status_forbids_response_body(status.as_u16())
    {
        builder = builder.header("content-length", body.len());
    }
    let resp = builder
        .body(())
        .map_err(|e| anyhow::anyhow!("Failed to build H3 error response: {}", e))?;
    let resp = crate::diagnostic_ref::stamp_h3_response(resp);
    stream.send_response(resp).await?;
    let bytes = Bytes::from_static(body.as_bytes());
    let len = if omit_body { 0 } else { bytes.len() as u64 };
    if !omit_body {
        let _ = stream.send_data(bytes).await;
    }
    let _ = stream.finish().await;
    crate::http3::stream_util::halt_request_body(stream);
    Ok(CrossProtocolOutcome {
        response_status: status.as_u16(),
        response_streamed: false,
        bytes_streamed: len,
        bytes_sent,
        backend_target: None,
        backend_resolved_ip: None,
        body_completed: true,
        client_disconnected: false,
        connection_error: false,
        error_class: None,
        body_error_class: None,
        backend_total_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
        backend_ttfb_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
        rejection_logged: false,
        route_deadline_cut: false,
    })
}

pub(crate) fn normalize_reject_for_client(
    ctx: &mut RequestContext,
    status: StatusCode,
    body: Bytes,
    headers: &HashMap<String, String>,
    native_grpc: bool,
) -> (
    crate::proxy::NormalizedRejectResponse,
    Option<crate::plugins::grpc_web::GrpcWebErrorResponse>,
) {
    let grpc_web = crate::plugins::grpc_web::client_uses_grpc_web(ctx);
    // Cross-protocol rejects run only after backend dispatch; `serverless_function`
    // terminate short-circuits in `before_proxy`, so framed unary provenance
    // never reaches this normalizer.
    let mut normalized =
        crate::proxy::normalize_reject_response(status, body, headers, native_grpc || grpc_web);
    // Single trusted chokepoint for the cross-protocol reject writers: derive
    // the body-omission signal from the request method plus the gateway-selected
    // status, never from the plugin-authored response header map.
    normalized.body_disposition = RejectBodyDisposition::for_request(&ctx.method, status.as_u16());
    if native_grpc || grpc_web {
        apply_h3_grpc_reject_metadata(ctx, &normalized);
    }
    let translated = if grpc_web {
        normalized.grpc_status.and_then(|grpc_status| {
            let mut translated = crate::plugins::grpc_web::translated_error_response(
                ctx,
                grpc_status,
                normalized.grpc_message.as_deref().unwrap_or(""),
            )?;
            crate::proxy::finalize_grpc_web_error_response_headers(
                &mut translated,
                &[],
                Some(&normalized.headers),
            );
            Some(translated)
        })
    } else {
        None
    };
    (normalized, translated)
}

fn reject_committed_response_view<'a>(
    normalized: &'a crate::proxy::NormalizedRejectResponse,
    translated: Option<&'a crate::plugins::grpc_web::GrpcWebErrorResponse>,
) -> (u16, &'a HashMap<String, String>, Bytes) {
    if let Some(translated) = translated {
        (
            StatusCode::OK.as_u16(),
            &translated.headers,
            Bytes::from(translated.body.clone()),
        )
    } else {
        (
            normalized.http_status.as_u16(),
            &normalized.headers,
            normalized.body.clone(),
        )
    }
}

/// Run the reject-path `response_committed` observers over a normalized
/// cross-protocol rejection. Returns whether a pending observer replaced it
/// with the gateway deadline terminal.
///
/// `charged_backend_deadline` (#5744) bounds the observers as over the gateway
/// deadline terminal — one poll each, pending work detached — even with no RPC
/// deadline in force, and never rewords the charged terminal.
pub(crate) async fn run_cross_protocol_reject_committed_hooks(
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    native_grpc: bool,
    charged_backend_deadline: bool,
    normalized: &mut crate::proxy::NormalizedRejectResponse,
    translated: &mut Option<crate::plugins::grpc_web::GrpcWebErrorResponse>,
) -> bool {
    run_cross_protocol_reject_committed_hooks_with(
        plugins,
        ctx,
        native_grpc,
        charged_backend_deadline,
        true,
        normalized,
        translated,
    )
    .await
}

/// [`run_cross_protocol_reject_committed_hooks`] with the deadline replacement
/// selectable: `replace_on_deadline = false` still races each observer to the
/// request's RPC / authorization deadline and detaches one still pending then,
/// but keeps the response the caller already selected (the plain bridge's
/// gateway error terminal is never swapped for a deadline terminal).
async fn run_cross_protocol_reject_committed_hooks_with(
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    native_grpc: bool,
    charged_backend_deadline: bool,
    replace_on_deadline: bool,
    normalized: &mut crate::proxy::NormalizedRejectResponse,
    translated: &mut Option<crate::plugins::grpc_web::GrpcWebErrorResponse>,
) -> bool {
    for (index, plugin) in plugins.iter().enumerate() {
        if !plugin.requires_response_committed_hook() {
            continue;
        }
        let (status, headers, body) =
            reject_committed_response_view(normalized, translated.as_ref());
        let terminal_gateway_deadline = ctx.gateway_deadline_response_selected();
        let (pending_hook, detached_bound) =
            match crate::proxy::run_response_committed_hook_until_deadline(
                Arc::clone(plugin),
                ctx,
                status,
                headers,
                body,
                terminal_gateway_deadline,
                charged_backend_deadline,
            )
            .await
            {
                crate::proxy::ResponseCommittedHookOutcome::Completed => continue,
                crate::proxy::ResponseCommittedHookOutcome::Detach(hook, bound) => (hook, bound),
                // Authorization expiry (issue #3815): the pending observer is
                // already dropped with the cloned request context and the
                // response body it owned, and every remaining observer is
                // skipped. Nothing protected is detached past the credential's
                // lifetime; the bounded class is already latched.
                crate::proxy::ResponseCommittedHookOutcome::AuthorizationExpired(_) => {
                    return false;
                }
            };

        let deadline_replaced =
            replace_on_deadline && !terminal_gateway_deadline && !charged_backend_deadline;
        if deadline_replaced {
            ctx.mark_gateway_deadline_response_selected();
            let deadline = normalized_h3_grpc_deadline();
            (*normalized, *translated) = normalize_reject_for_client(
                ctx,
                deadline.http_status,
                deadline.body.clone(),
                &deadline.headers,
                native_grpc,
            );
        }
        let (status, headers, body) =
            reject_committed_response_view(normalized, translated.as_ref());
        crate::proxy::spawn_detached_response_committed_hooks(
            pending_hook,
            plugins[index + 1..].to_vec(),
            status,
            Arc::new(headers.clone()),
            body,
            detached_bound,
        );
        return deadline_replaced;
    }
    false
}

pub(crate) fn plain_gateway_error_headers(
    ctx: &RequestContext,
    status: StatusCode,
    extra_header: Option<(&'static str, &'static str)>,
) -> HashMap<String, String> {
    let mut headers = extra_header
        .map(|(name, value)| HashMap::from([(name.to_string(), value.to_string())]))
        .unwrap_or_default();
    if status.as_u16() >= 500
        && !headers
            .keys()
            .any(|name| name.eq_ignore_ascii_case(crate::proxy::X_GATEWAY_ERROR_HEADER))
    {
        crate::proxy::apply_authoritative_gateway_error_header_for_response(
            &mut headers,
            ctx,
            false,
            status.as_u16(),
        );
    }
    headers
}

async fn write_plain_gateway_error<S>(
    stream: &mut RequestStream<S, Bytes>,
    ctx: &mut RequestContext,
    status: StatusCode,
    body: &'static str,
    extra_header: Option<(&'static str, &'static str)>,
    backend_start: Instant,
    bytes_sent: u64,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    let headers = plain_gateway_error_headers(ctx, status, extra_header);
    write_plain_gateway_reject(
        stream,
        ctx,
        status,
        Bytes::from_static(body.as_bytes()),
        &headers,
        backend_start,
        bytes_sent,
    )
    .await
}

/// Boxed trampoline for [`write_plain_gateway_error_terminal`] so cold
/// request-side terminal arms in `dispatch_plain` do not widen its poll frame.
/// Stages the caller's explicit compiled-in `rejection_phase` on `ctx` so
/// tokenless `408`/`413` refusals record accurate pre- vs during-dispatch
/// provenance before `stamp_h3_response` runs.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn boxed_write_plain_gateway_error_terminal<'a, S>(
    stream: &'a mut RequestStream<S, Bytes>,
    plugins: &'a [Arc<dyn Plugin>],
    ctx: &'a mut RequestContext,
    status: StatusCode,
    body: Bytes,
    connection_error: bool,
    run_committed_observers: bool,
    rejection_phase: &'static str,
    backend_start: Instant,
    bytes_sent: u64,
) -> BoxedPlainDispatchFuture<'a>
where
    S: RecvStream + SendStream<Bytes> + Send + 'a,
{
    ctx.pending_h3_terminal_rejection_phase = Some(rejection_phase);
    Box::pin(async move {
        write_plain_gateway_error_terminal(
            stream,
            plugins,
            ctx,
            status,
            body,
            connection_error,
            run_committed_observers,
            backend_start,
            bytes_sent,
        )
        .await
    })
}

/// A gateway-generated error terminal the plain bridge writes before
/// `after_proxy` ran (#5747): a classified backend dispatch failure (backend
/// unavailable, a backend timeout), the route's own deadline, an oversized
/// response, or a request-side upload terminal (`413` oversized declared
/// `Content-Length`, `413` mid-body streaming upload overflow, `408` upload
/// read timeout), or a backend timeout before the response head. It is a final
/// reject that the reject-path `after_proxy` decorators run over in the bounded
/// charged-terminal mode, for every client flavor this bridge serves (plain
/// HTTP and gRPC-Web), as HTTP/1.1 and HTTP/2 decorate the same gateway-built
/// failure (#7743): a browser client needs the CORS headers to read the status
/// (a gRPC-Web client its gRPC status), the correlation ID and security headers
/// belong on the gateway's own errors too, no replacer may rewrite the
/// terminal, and a hook still pending after its one poll detaches alone under
/// the credential's lifetime.
///
/// An elapsed credential makes the hooks select the authorization terminal in
/// place of the gateway's own. That terminal is written as every other
/// authorization terminal on this bridge is, under the bounded post-deadline
/// write grace, never through the unbounded gateway reject writer.
///
/// The gateway-owned `X-Gateway-Error` token is written after the `after_proxy`
/// hooks, from the typed `connection_error` signal and the post-hook status,
/// as HTTP/1.1 and HTTP/2 write it: an `after_proxy` hook can neither see,
/// erase, replace, nor duplicate it (#5807).
///
/// With `run_committed_observers`, the terminal ends the request, so its
/// `response_committed` observers run over the normalized client response,
/// token included (a read-only view), as proxy core runs them over its
/// gateway-built dispatch failure: `request_deduplication` releases a proven
/// pre-wire failure's in-flight lease there. Each is awaited up to the request's
/// RPC / authorization deadline, as on HTTP/1.1 and HTTP/2, so a Redis-backed
/// release lands before the response is written; one still pending then is
/// detached, never replaces the gateway's own terminal, and leaves that
/// terminal to the bounded post-deadline write grace. A caller that
/// writes this terminal inside a deadline race of its own passes `false`: a
/// race that fires mid-observer would drop the observer and write a second
/// terminal whose observers run again.
#[allow(clippy::too_many_arguments)]
async fn write_plain_gateway_error_terminal<S>(
    stream: &mut RequestStream<S, Bytes>,
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    status: StatusCode,
    mut body: Bytes,
    connection_error: bool,
    run_committed_observers: bool,
    backend_start: Instant,
    bytes_sent: u64,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    let mut status_code = status.as_u16();
    let mut headers = HashMap::new();
    if !plugins.is_empty() {
        // Boxed: the hook runner is large, and `dispatch_plain` awaits this
        // helper from cold arms whose inline temporaries are frame slots.
        Box::pin(
            crate::proxy::apply_after_proxy_hooks_to_gateway_error_terminal(
                plugins,
                ctx,
                &mut status_code,
                &mut body,
                &mut headers,
            ),
        )
        .await;
        if ctx.authorization_termination().is_some() {
            return write_plain_authorization_expired_terminal(
                stream,
                ctx,
                backend_start,
                bytes_sent,
            )
            .await;
        }
    }
    let status = StatusCode::from_u16(status_code).unwrap_or(status);
    // Strip decorator-authored gateway diagnostic headers (`X-Gateway-Error`,
    // `X-Gateway-Upstream-Status`, `X-Ferrum-Diagnostic-Ref`), gRPC terminal
    // metadata (`grpc-status`, `grpc-message`), and internal gRPC-Web bridge
    // markers so a reject-path `after_proxy` hook cannot spoof upstream status,
    // suppress gRPC-Web error framing, or rewrite a gateway refusal into
    // `grpc-status: 0`.
    crate::proxy::headers::strip_gateway_owned_diagnostic_response_headers(&mut headers);
    headers.retain(|name, _| {
        !name.eq_ignore_ascii_case("grpc-status")
            && !name.eq_ignore_ascii_case("grpc-message")
            && !crate::plugins::grpc_web::is_internal_grpc_web_bridge_header(name)
    });
    // Context-aware so a route-deadline `504` no backend held reads
    // `request_timeout`, as proxy core's builder does.
    crate::proxy::apply_authoritative_gateway_error_header_for_response(
        &mut headers,
        ctx,
        connection_error,
        status.as_u16(),
    );
    let (mut normalized, mut translated) =
        normalize_reject_for_client(ctx, status, body, &headers, false);
    let rejection_phase = ctx.pending_h3_terminal_rejection_phase.take();
    let write_bound = ctx.precommit_response_phase_bound();
    let write_deadline = write_bound.deadline();
    if run_committed_observers {
        run_cross_protocol_reject_committed_hooks_with(
            plugins,
            ctx,
            false,
            false,
            false,
            &mut normalized,
            &mut translated,
        )
        .await;
        // If authorization expired while a committed observer was pending,
        // replace the abandoned terminal with the fixed pre-commitment 401 so
        // no credential-dependent headers reach the client.
        if ctx.authorization_termination().is_some() {
            return write_plain_authorization_expired_terminal(
                stream,
                ctx,
                backend_start,
                bytes_sent,
            )
            .await;
        }
    }
    // Check `elapsed_authorization()` (not `expired_authorization()`): even if
    // an earlier RPC deadline won the composed bound before the observer
    // detached, an elapsed credential must still receive the fixed redacted
    // 401 terminal rather than the abandoned decorated error.
    if let Some(termination) = write_bound.elapsed_authorization() {
        ctx.record_authorization_termination_once(
            termination,
            crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
        );
        return write_plain_authorization_expired_terminal(stream, ctx, backend_start, bytes_sent)
            .await;
    }
    // Tokenless request-side upload refusals (`408` / `413`) carry no
    // `X-Gateway-Error` token; record their caller-supplied compiled-in phase
    // in the diagnostic slot before the head is written so
    // `FERRUM_DIAGNOSTIC_REFS=all` stamps the reference (and exposes it in
    // CORS `Access-Control-Expose-Headers` for gRPC-Web).
    if let Some(phase) = rejection_phase {
        let head_status = if translated.is_some() {
            StatusCode::OK.as_u16()
        } else {
            normalized.http_status.as_u16()
        };
        crate::diagnostic_ref::record_rejection(ctx, phase, head_status);
    }
    let now = tokio::time::Instant::now();
    let grace_at = now + crate::http3::stream_util::H3_POST_DEADLINE_TERMINAL_WRITE_GRACE;
    let auth_plan = crate::proxy::auth_lifetime::effective_request_auth_deadline(
        ctx,
        crate::proxy::auth_lifetime::authenticated_stream_max_lifetime_seconds(),
    );
    let rpc_expired = write_deadline.is_some_and(|at| at <= now);
    // An elapsed RPC deadline, or a post-timeout `408`, normally takes the
    // shared 1 s post-deadline grace. When an active authorization credential
    // expires sooner than that grace (even behind an already-expired RPC
    // deadline), cap the write with a composed grace+auth bound so the terminal
    // never outlives the credential and attributes expiry to authorization.
    if rpc_expired || status == StatusCode::REQUEST_TIMEOUT {
        if let Some(plan) = auth_plan.filter(|plan| plan.at < grace_at) {
            let grace_bound =
                crate::plugins::PrecommitResponsePhaseBound::compose(Some(grace_at), Some(plan));
            return write_normalized_plain_gateway_reject_before_deadline(
                stream,
                ctx,
                grace_bound,
                normalized,
                translated,
                plan.at,
                backend_start,
                bytes_sent,
            )
            .await;
        }
        if rpc_expired || !write_deadline.is_some_and(|at| at > now && at < grace_at) {
            return write_normalized_plain_gateway_reject_after_deadline(
                stream,
                normalized,
                translated,
                backend_start,
                bytes_sent,
            )
            .await;
        }
    }
    // A still-active RPC or authorization deadline bounds the wire write
    // itself with a deadline-first race so a flow-control stall cannot outlive
    // the deadline and captured-owner attribution stays exact.
    if let Some(deadline) = write_deadline {
        return write_normalized_plain_gateway_reject_before_deadline(
            stream,
            ctx,
            write_bound,
            normalized,
            translated,
            deadline,
            backend_start,
            bytes_sent,
        )
        .await;
    }
    write_normalized_plain_gateway_reject(
        stream,
        normalized,
        translated,
        backend_start,
        bytes_sent,
        true,
    )
    .await
}

/// Write a classified HTTP-family backend dispatch failure to the H3 client.
/// Preserves the status/body/`X-Gateway-Error` mapping H1/H2 already emit
/// instead of collapsing every classified failure to generic 502 Bad Gateway.
/// The terminal is decorated through [`write_plain_gateway_error_terminal`]
/// (#5747, #7743).
async fn write_classified_backend_dispatch_error<S>(
    stream: &mut RequestStream<S, Bytes>,
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    attempt_result: &crate::retry::BackendResponse,
    backend_start: Instant,
    bytes_sent: u64,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    let status =
        StatusCode::from_u16(attempt_result.status_code).unwrap_or(StatusCode::BAD_GATEWAY);
    let body = match &attempt_result.body {
        crate::retry::ResponseBody::Buffered(bytes) => bytes.clone(),
        crate::retry::ResponseBody::Streaming { .. }
        | crate::retry::ResponseBody::StreamingH2(_)
        | crate::retry::ResponseBody::StreamingH3(_) => {
            Bytes::from_static(br#"{"error":"Backend unavailable"}"#)
        }
    };
    // The token is written after the `after_proxy` hooks, inside the
    // terminal writer, from this typed dispatch signal.
    let mut outcome = write_plain_gateway_error_terminal(
        stream,
        plugins,
        ctx,
        status,
        body,
        attempt_result.connection_error,
        true,
        backend_start,
        bytes_sent,
    )
    .await?;
    outcome.connection_error = attempt_result.connection_error;
    outcome.error_class = attempt_result.error_class;
    outcome.backend_resolved_ip = attempt_result.backend_resolved_ip.clone();
    Ok(outcome)
}

async fn write_plain_gateway_reject<S>(
    stream: &mut RequestStream<S, Bytes>,
    ctx: &mut RequestContext,
    status: StatusCode,
    body: Bytes,
    headers: &HashMap<String, String>,
    backend_start: Instant,
    bytes_sent: u64,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    write_plain_gateway_reject_with_recv_halt(
        stream,
        ctx,
        status,
        body,
        headers,
        backend_start,
        bytes_sent,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn write_plain_gateway_reject_with_recv_halt<S>(
    stream: &mut RequestStream<S, Bytes>,
    ctx: &mut RequestContext,
    status: StatusCode,
    body: Bytes,
    headers: &HashMap<String, String>,
    backend_start: Instant,
    bytes_sent: u64,
    halt_recv: bool,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    let (normalized, translated) = normalize_reject_for_client(ctx, status, body, headers, false);
    write_normalized_plain_gateway_reject(
        stream,
        normalized,
        translated,
        backend_start,
        bytes_sent,
        halt_recv,
    )
    .await
}

/// [`write_normalized_plain_gateway_reject`] after the request's RPC or
/// authorization deadline: the write gets the shared post-deadline grace, a
/// write that fails or outlives it resets the response, and the receive half
/// is halted once the bounded write settles, as
/// [`write_plain_authorization_expired_terminal`] writes its terminal.
async fn write_normalized_plain_gateway_reject_after_deadline<S>(
    stream: &mut RequestStream<S, Bytes>,
    normalized: crate::proxy::NormalizedRejectResponse,
    translated: Option<crate::plugins::grpc_web::GrpcWebErrorResponse>,
    backend_start: Instant,
    bytes_sent: u64,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    let status = if translated.is_some() {
        StatusCode::OK.as_u16()
    } else {
        normalized.http_status.as_u16()
    };
    let write = write_normalized_plain_gateway_reject(
        stream,
        normalized,
        translated,
        backend_start,
        bytes_sent,
        false,
    );
    let result =
        match crate::http3::stream_util::await_post_deadline_terminal_response_write(write).await {
            Ok(outcome) => Ok(outcome),
            Err(crate::http3::stream_util::H3ResponseWriteError::Write(_)) => {
                crate::http3::stream_util::abort_response_stream(stream);
                Ok(terminal_deadline_write_aborted_outcome(
                    status,
                    0,
                    backend_start,
                    bytes_sent,
                    true,
                ))
            }
            Err(crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded) => {
                crate::http3::stream_util::abort_response_stream(stream);
                Ok(terminal_deadline_write_aborted_outcome(
                    status,
                    0,
                    backend_start,
                    bytes_sent,
                    false,
                ))
            }
        };
    crate::http3::stream_util::halt_request_body(stream);
    result
}

/// [`write_normalized_plain_gateway_reject`] raced deadline-first against a
/// still-active RPC or authorization deadline: if the client withholds QUIC
/// flow-control credit past `deadline`, cancel the write, record authorization
/// termination if an authorization bound elapsed, reset the response stream,
/// and halt the receive half so the terminal cannot outlive the deadline.
#[allow(clippy::too_many_arguments)]
async fn write_normalized_plain_gateway_reject_before_deadline<S>(
    stream: &mut RequestStream<S, Bytes>,
    ctx: &mut RequestContext,
    bound: crate::plugins::PrecommitResponsePhaseBound,
    normalized: crate::proxy::NormalizedRejectResponse,
    translated: Option<crate::plugins::grpc_web::GrpcWebErrorResponse>,
    deadline: tokio::time::Instant,
    backend_start: Instant,
    bytes_sent: u64,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    let status = if translated.is_some() {
        StatusCode::OK.as_u16()
    } else {
        normalized.http_status.as_u16()
    };
    let write = write_normalized_plain_gateway_reject(
        stream,
        normalized,
        translated,
        backend_start,
        bytes_sent,
        false,
    );
    let result = match crate::proxy::await_deadline_first(deadline, write).await {
        Ok(Ok(outcome)) => Ok(outcome),
        Ok(Err(_)) => {
            crate::http3::stream_util::abort_response_stream(stream);
            Ok(terminal_deadline_write_aborted_outcome(
                status,
                0,
                backend_start,
                bytes_sent,
                true,
            ))
        }
        Err(()) => {
            // Use `expired_authorization()` (captured-owner semantics): if an
            // earlier RPC deadline owned the race and the task woke late after
            // a later credential deadline also passed, do not misattribute the
            // RPC deadline win to authorization.
            if let Some(termination) = bound.expired_authorization() {
                ctx.record_authorization_termination_once(
                    termination,
                    crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
                );
            }
            crate::http3::stream_util::abort_response_stream(stream);
            Ok(terminal_deadline_write_aborted_outcome(
                status,
                0,
                backend_start,
                bytes_sent,
                false,
            ))
        }
    };
    crate::http3::stream_util::halt_request_body(stream);
    result
}

/// Write an already-normalized plain-bridge gateway reject: the gRPC-Web
/// translation when the client speaks gRPC-Web, else the normalized response.
async fn write_normalized_plain_gateway_reject<S>(
    stream: &mut RequestStream<S, Bytes>,
    normalized: crate::proxy::NormalizedRejectResponse,
    translated: Option<crate::plugins::grpc_web::GrpcWebErrorResponse>,
    backend_start: Instant,
    bytes_sent: u64,
    halt_recv: bool,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    if let Some(translated) = translated {
        return write_reject_with_headers_and_recv_halt(
            stream,
            StatusCode::OK,
            Bytes::from(translated.body),
            &translated.headers,
            backend_start,
            bytes_sent,
            halt_recv,
            RejectBodyDisposition::WireBody,
        )
        .await;
    }
    write_reject_with_headers_and_recv_halt(
        stream,
        normalized.http_status,
        normalized.body,
        &normalized.headers,
        backend_start,
        bytes_sent,
        halt_recv,
        normalized.body_disposition,
    )
    .await
}

/// Write the already-selected pre-commitment authorization-expiry 401 under a
/// fresh gateway-owned post-deadline write grace (issue #3815).
///
/// The authorization instant has already fired; racing the terminal against it
/// would cancel even an immediately-ready HEADERS/DATA/FIN. A client that
/// withholds H3/QPACK/QUIC response flow-control credit is cancelled when the
/// shared post-deadline grace expires, then the send half is reset so the
/// request task, upstream/accounting state, and stream cannot be retained
/// indefinitely.
///
/// The inner writer is send-only (`halt_recv = false`) so a terminal that can
/// still be written reaches the client before STOP_SENDING. The receive half is
/// halted after the bounded write settles — including after a cancelled or
/// failed write. Ordinary non-authorization `write_plain_gateway_error`
/// callers keep the unbounded writer.
async fn write_plain_authorization_expired_terminal<S>(
    stream: &mut RequestStream<S, Bytes>,
    ctx: &mut RequestContext,
    backend_start: Instant,
    bytes_sent: u64,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    // RFC 9110 §15.5.2 (issue #6774): the committing mechanism's scheme.
    let mut headers = HashMap::with_capacity(1);
    crate::proxy::insert_reauthentication_challenge(&mut headers, ctx);
    let write = write_plain_gateway_reject_with_recv_halt(
        stream,
        ctx,
        StatusCode::UNAUTHORIZED,
        Bytes::from_static(br#"{"error":"Unauthorized"}"#),
        &headers,
        backend_start,
        bytes_sent,
        false,
    );
    let result =
        match crate::http3::stream_util::await_post_deadline_terminal_response_write(write).await {
            Ok(outcome) => Ok(outcome),
            Err(crate::http3::stream_util::H3ResponseWriteError::Write(_)) => {
                crate::http3::stream_util::abort_response_stream(stream);
                Ok(terminal_deadline_write_aborted_outcome(
                    StatusCode::UNAUTHORIZED.as_u16(),
                    0,
                    backend_start,
                    bytes_sent,
                    true,
                ))
            }
            Err(crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded) => {
                crate::http3::stream_util::abort_response_stream(stream);
                Ok(terminal_deadline_write_aborted_outcome(
                    StatusCode::UNAUTHORIZED.as_u16(),
                    0,
                    backend_start,
                    bytes_sent,
                    false,
                ))
            }
        };
    crate::http3::stream_util::halt_request_body(stream);
    result
}

/// Write a plugin-driven rejection response (dynamic body + custom
/// headers). Used when `after_proxy` or `on_final_request_body` returns
/// `PluginResult::Reject` — the plugin's body/headers win over the
/// backend's response.
#[allow(clippy::too_many_arguments)]
async fn write_reject_with_headers<S>(
    stream: &mut RequestStream<S, Bytes>,
    status: StatusCode,
    body: Bytes,
    headers: &HashMap<String, String>,
    backend_start: Instant,
    bytes_sent: u64,
    disposition: RejectBodyDisposition,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    write_reject_with_headers_and_recv_halt(
        stream,
        status,
        body,
        headers,
        backend_start,
        bytes_sent,
        true,
        disposition,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn write_reject_with_headers_and_recv_halt<S>(
    stream: &mut RequestStream<S, Bytes>,
    status: StatusCode,
    body: Bytes,
    headers: &HashMap<String, String>,
    backend_start: Instant,
    bytes_sent: u64,
    halt_recv: bool,
    disposition: RejectBodyDisposition,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    let mut headers = headers.clone();
    // Emptiness is not the discriminator: an ordinary empty HTTP reject has an
    // authoritative length of exactly zero and must overwrite a plugin-authored
    // `Content-Length`. Only the trusted `disposition` (HEAD / no-body status,
    // derived from the request method) preserves the representation length that
    // `prepare_synthetic_response_wire` established.
    let framing = ClientResponseFraming::for_final_reject(status.as_u16(), body.len(), disposition);
    sanitize_client_response_headers_for_wire(&mut headers, framing);
    let mut resp_builder = Response::builder().status(status);
    let mut has_content_type = false;
    for (k, v) in &headers {
        if k.eq_ignore_ascii_case("content-type") {
            has_content_type = true;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            crate::util::http_headers::header_value_from_text(v),
        ) {
            resp_builder = resp_builder.header(name, val);
        }
    }
    if !has_content_type {
        resp_builder = resp_builder.header(hyper::header::CONTENT_TYPE, "application/json");
    }
    let resp = resp_builder
        .body(())
        .map_err(|e| anyhow::anyhow!("Failed to build H3 reject response: {}", e))?;
    let resp = crate::diagnostic_ref::stamp_h3_response(resp);
    stream.send_response(resp).await?;
    // A `HEAD` response keeps the `Content-Length` the framing above set and
    // carries no body bytes (RFC 9110 §9.3.2), so none are accounted.
    let omit_body = crate::http3::server::h3_request_is_head();
    let len = if omit_body { 0 } else { body.len() as u64 };
    if !body.is_empty() && !omit_body {
        let _ = stream.send_data(body).await;
    }
    let _ = stream.finish().await;
    if halt_recv {
        crate::http3::stream_util::halt_request_body(stream);
    }
    Ok(CrossProtocolOutcome {
        response_status: status.as_u16(),
        response_streamed: false,
        bytes_streamed: len,
        bytes_sent,
        backend_target: None,
        backend_resolved_ip: None,
        body_completed: true,
        client_disconnected: false,
        connection_error: false,
        error_class: None,
        body_error_class: None,
        backend_total_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
        backend_ttfb_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
        rejection_logged: false,
        route_deadline_cut: false,
    })
}

/// Byte and timing accounting carried into a final-body reject write.
struct RejectWriteAccounting {
    backend_start: Instant,
    bytes_sent: u64,
}

fn terminal_deadline_write_aborted_outcome(
    response_status: u16,
    bytes_streamed: u64,
    backend_start: Instant,
    bytes_sent: u64,
    client_disconnected: bool,
) -> CrossProtocolOutcome {
    CrossProtocolOutcome {
        response_status,
        response_streamed: false,
        bytes_streamed,
        bytes_sent,
        backend_target: None,
        backend_resolved_ip: None,
        body_completed: false,
        client_disconnected,
        connection_error: false,
        error_class: None,
        body_error_class: client_disconnected.then_some(ErrorClass::ClientDisconnect),
        backend_total_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
        backend_ttfb_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
        rejection_logged: false,
        route_deadline_cut: false,
    }
}

/// Terminal for a plain bridge response HEADERS write that a deadline cancelled
/// after h3 had already taken the frame (#5745): a stream reset, never a second
/// HEADERS.
///
/// h3-quinn still holds the cancelled frame in its `writing` buffer, so any
/// further write on this stream fails at `send_data` with a connection-level
/// error, and h3 closes the whole QUIC connection — every sibling stream with
/// it — with `H3_INTERNAL_ERROR`. A prefix of the cancelled head may also be on
/// the wire already. Resetting ends only this stream. The caller has already
/// recorded the expiry this answers; `response_status` is the terminal it
/// could no longer write.
fn reset_offered_plain_head<S>(
    stream: &mut RequestStream<S, Bytes>,
    response_status: StatusCode,
    backend_start: Instant,
    bytes_sent: u64,
) -> CrossProtocolOutcome
where
    S: RecvStream + SendStream<Bytes>,
{
    crate::http3::stream_util::abort_response_stream(stream);
    crate::http3::stream_util::halt_request_body(stream);
    terminal_deadline_write_aborted_outcome(
        response_status.as_u16(),
        0,
        backend_start,
        bytes_sent,
        false,
    )
}

/// [`reset_offered_plain_head`] for an authorization expiry: the fixed 401 is
/// the terminal it could no longer write.
fn reset_offered_plain_authorization_head<S>(
    stream: &mut RequestStream<S, Bytes>,
    backend_start: Instant,
    bytes_sent: u64,
) -> CrossProtocolOutcome
where
    S: RecvStream + SendStream<Bytes>,
{
    reset_offered_plain_head(stream, StatusCode::UNAUTHORIZED, backend_start, bytes_sent)
}

/// [`reset_offered_plain_head`] for a gRPC-Web client deadline: the canonical
/// deadline terminal is still the response selected, and the outcome is
/// recorded as [`write_plain_grpc_web_client_deadline_without_hooks`] records
/// an aborted one.
fn reset_offered_plain_grpc_web_deadline_head<S>(
    stream: &mut RequestStream<S, Bytes>,
    ctx: &mut RequestContext,
    backend_start: Instant,
    bytes_sent: u64,
    backend_target_url: &str,
) -> CrossProtocolOutcome
where
    S: RecvStream + SendStream<Bytes>,
{
    ctx.mark_gateway_deadline_response_selected();
    // The reset still answers the client deadline: the transaction log records
    // `DEADLINE_EXCEEDED`, as the native gRPC head-write abort does.
    crate::proxy::insert_grpc_error_metadata(
        &mut ctx.metadata,
        grpc_proxy::grpc_status::DEADLINE_EXCEEDED,
        GATEWAY_DEADLINE_EXCEEDED_MESSAGE,
    );
    let mut outcome = reset_offered_plain_head(stream, StatusCode::OK, backend_start, bytes_sent);
    outcome.backend_target = Some(strip_query_from_backend_url(backend_target_url));
    outcome.body_error_class = Some(ErrorClass::ClientDisconnect);
    outcome
}

/// A refusal of the bridge's own request-body drain (issue #6022).
#[derive(Clone, Copy)]
enum BridgeUploadRefusal {
    /// The shared request-buffer budget could not admit the upload (#6009).
    BufferCapacity,
    /// The upload exceeded the drain's retained ceiling.
    TooLarge,
}

/// [`write_bridge_upload_refusal`], constructed out of line and returned boxed
/// so no bridge dispatcher carries the reject pipeline as a frame slot: each
/// refusal arm then holds a pointer, not the concrete future. The thin `async
/// move` trampoline is intentional, as in [`boxed_dispatch_plain`]: boxing
/// the concrete refusal future at the call site still materializes it as a
/// stack temporary in the caller's poll frame.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn boxed_write_bridge_upload_refusal<'a, S>(
    stream: &'a mut RequestStream<S, Bytes>,
    flavor: HttpFlavor,
    plugins: &'a [Arc<dyn Plugin>],
    ctx: &'a mut RequestContext,
    refusal: BridgeUploadRefusal,
    response_committed_plugins: &'a [Arc<dyn Plugin>],
    initial_response_header_policy_plugins: &'a [Arc<dyn Plugin>],
    backend_start: Instant,
) -> BoxedPlainDispatchFuture<'a>
where
    S: RecvStream + SendStream<Bytes> + Send + 'a,
{
    Box::pin(async move {
        write_bridge_upload_refusal(
            stream,
            flavor,
            plugins,
            ctx,
            refusal,
            response_committed_plugins,
            initial_response_header_policy_plugins,
            backend_start,
        )
        .await
    })
}

/// Refuse the bridge's own request-body drain through the shared reject path
/// (issue #6022): the reject-path `after_proxy` hooks, the committed-response
/// observers, and the transaction log run as for the bridge's other terminal
/// request-body rejections and the native H3 drains. The gRPC status is
/// explicit, so it never falls back to the HTTP-status mapping. Callers box
/// it so the cold arms do not widen the dispatch frames.
#[allow(clippy::too_many_arguments)]
async fn write_bridge_upload_refusal<S>(
    stream: &mut RequestStream<S, Bytes>,
    flavor: HttpFlavor,
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    refusal: BridgeUploadRefusal,
    response_committed_plugins: &[Arc<dyn Plugin>],
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
    backend_start: Instant,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    use crate::proxy::response_buffer_budget as budget;
    let (status, body, grpc_status, grpc_message) = match refusal {
        BridgeUploadRefusal::BufferCapacity => (
            StatusCode::SERVICE_UNAVAILABLE,
            budget::REQUEST_BUFFER_OVERLOAD_BODY,
            budget::REQUEST_BUFFER_OVERLOAD_GRPC_STATUS,
            budget::REQUEST_BUFFER_OVERLOAD_GRPC_MESSAGE,
        ),
        BridgeUploadRefusal::TooLarge => (
            StatusCode::PAYLOAD_TOO_LARGE,
            crate::util::body_limit::REQUEST_BODY_TOO_LARGE_BODY,
            grpc_proxy::grpc_status::RESOURCE_EXHAUSTED,
            "Request body exceeds maximum size",
        ),
    };
    // A capacity refusal is the gateway-local capacity terminal: mark it so the
    // reject pipeline's response policy (route response-size limits,
    // rejection-replacement hooks) cannot replace the fixed `503` / capacity
    // message, exactly as the request-decode capacity refusal does.
    if matches!(refusal, BridgeUploadRefusal::BufferCapacity) {
        ctx.mark_gateway_capacity_response_selected();
    }
    let mut headers = HashMap::new();
    if matches!(flavor, HttpFlavor::Grpc) || crate::plugins::grpc_web::client_uses_grpc_web(ctx) {
        headers.insert("grpc-status".to_string(), grpc_status.to_string());
        headers.insert("grpc-message".to_string(), grpc_message.to_string());
    }
    // No backend I/O happened, so committed observers release any request
    // ownership rather than completing it, as the native drains do.
    ctx.metadata.insert(
        crate::plugins::RELEASE_INFLIGHT_ON_COMMIT_METADATA_KEY.to_string(),
        "true".to_string(),
    );
    let reject = PluginResult::Reject {
        status_code: status.as_u16(),
        body: body.to_string(),
        headers,
    };
    let mut outcome = write_final_body_reject(
        stream,
        flavor,
        plugins,
        ctx,
        reject,
        response_committed_plugins,
        initial_response_header_policy_plugins,
        RejectWriteAccounting {
            backend_start,
            bytes_sent: 0,
        },
        FinalRejectHooks::Standard,
    )
    .await?;
    crate::proxy::log_rejected_request(
        plugins,
        ctx,
        outcome.response_status,
        backend_start,
        "on_final_request_body",
        0,
    )
    .await;
    outcome.rejection_logged = true;
    Ok(outcome)
}

/// Settle an aborted bridge upload before any backend handoff. Logging happens
/// inside the shared finalizer after commit and before the bounded wire write,
/// so a failed response write cannot discard the cancellation summary.
#[allow(clippy::too_many_arguments)]
async fn write_bridge_upload_client_disconnect<S>(
    stream: &mut RequestStream<S, Bytes>,
    abort: ProvenClientAbort,
    flavor: HttpFlavor,
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    response_committed_plugins: &[Arc<dyn Plugin>],
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
    backend_start: Instant,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    ctx.metadata.insert(
        crate::plugins::RELEASE_INFLIGHT_ON_COMMIT_METADATA_KEY.to_string(),
        "true".to_string(),
    );
    // The shared pre-header client-abort terminal (issue #6772).
    let terminal = abort.pre_header_terminal();
    let mut headers = HashMap::new();
    if matches!(flavor, HttpFlavor::Grpc) || crate::plugins::grpc_web::client_uses_grpc_web(ctx) {
        headers.insert("grpc-status".to_string(), terminal.grpc_status.to_string());
        headers.insert(
            "grpc-message".to_string(),
            terminal.grpc_message.to_string(),
        );
    }
    let mut outcome = write_final_body_reject(
        stream,
        flavor,
        plugins,
        ctx,
        PluginResult::Reject {
            status_code: terminal.http_status,
            body: crate::proxy::client_abort::CLIENT_ABORT_HTTP_BODY.to_string(),
            headers,
        },
        response_committed_plugins,
        initial_response_header_policy_plugins,
        RejectWriteAccounting {
            backend_start,
            bytes_sent: 0,
        },
        FinalRejectHooks::UploadClientDisconnect,
    )
    .await?;
    outcome.client_disconnected = terminal.client_disconnected;
    outcome.error_class = Some(terminal.error_class);
    outcome.body_error_class = Some(terminal.error_class);
    outcome.body_completed = false;
    outcome.rejection_logged = true;
    Ok(outcome)
}

/// Settle a buffered bridge upload whose stream the GATEWAY ended (issue
/// #6772): not a client abort and not malformed input. The stream is reset and
/// nothing is written; the request is logged as the gateway-closed terminal
/// (`503`, or `UNAVAILABLE` under HTTP `200` for gRPC) and is not a client
/// disconnect.
fn bridge_upload_gateway_closed_outcome<S>(
    stream: &mut RequestStream<S, Bytes>,
    ctx: &mut RequestContext,
    grpc: bool,
    backend_start: Instant,
) -> CrossProtocolOutcome
where
    S: SendStream<Bytes>,
{
    let terminal = crate::proxy::client_abort::GATEWAY_CLOSED_UPLOAD_TERMINAL;
    crate::http3::stream_util::abort_response_stream(stream);
    let status = if grpc {
        crate::proxy::insert_grpc_error_metadata(
            &mut ctx.metadata,
            terminal.grpc_status,
            terminal.grpc_message,
        );
        StatusCode::OK.as_u16()
    } else {
        terminal.http_status
    };
    terminal_deadline_write_aborted_outcome(status, 0, backend_start, 0, false)
}

/// How [`write_final_body_reject`] runs the reject-path hooks over its terminal.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FinalRejectHooks {
    /// `after_proxy` and the committed observers, bounded by the RPC deadline
    /// in force, or as over the gateway deadline terminal once one is selected.
    Standard,
    /// An aborted upload commits and logs its cancellation before the
    /// best-effort terminal write, which receives a bounded grace period.
    UploadClientDisconnect,
    /// A charged backend deadline terminal (#5744): every hook is bounded as
    /// over the gateway deadline terminal even with no RPC deadline in force,
    /// and the terminal keeps its `Backend deadline exceeded` wording.
    ChargedBackendDeadline,
    /// [`Self::ChargedBackendDeadline`] for a response whose head `after_proxy`
    /// already decorated (#5744): the caller carries those decorations into
    /// the terminal, so only the committed observers run.
    ChargedAfterDecoratedHead,
}

/// Handle a `PluginResult::Reject` from `on_final_request_body` by
/// emitting the right wire format for the flavor: trailers-only gRPC for
/// Grpc, HTTP + headers for Plain, 501 is never reached (WebSocket is
/// rejected upstream).
#[allow(clippy::too_many_arguments)]
async fn write_final_body_reject<S>(
    stream: &mut RequestStream<S, Bytes>,
    flavor: HttpFlavor,
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    reject: PluginResult,
    response_committed_plugins: &[Arc<dyn Plugin>],
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
    accounting: RejectWriteAccounting,
    hooks: FinalRejectHooks,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    let charged_backend_deadline = matches!(
        hooks,
        FinalRejectHooks::ChargedBackendDeadline | FinalRejectHooks::ChargedAfterDecoratedHead
    );
    let RejectWriteAccounting {
        backend_start,
        bytes_sent,
    } = accounting;
    let Some(mut parts) = crate::proxy::plugin_result_into_reject_parts(reject) else {
        warn!("final body reject helper received a non-reject plugin result");
        return if matches!(flavor, HttpFlavor::Grpc) {
            write_grpc_error_for_request(
                stream,
                ctx,
                grpc_proxy::h3_http_reject_status_to_grpc_status(StatusCode::BAD_GATEWAY),
                "Plugin rejection normalization failed",
                backend_start,
                bytes_sent,
                initial_response_header_policy_plugins,
            )
            .await
        } else {
            write_plain_gateway_error(
                stream,
                ctx,
                StatusCode::BAD_GATEWAY,
                "{\"error\":\"Plugin rejection normalization failed\"}",
                None,
                backend_start,
                bytes_sent,
            )
            .await
        };
    };
    let mut headers = parts.headers;
    if matches!(
        hooks,
        FinalRejectHooks::Standard | FinalRejectHooks::UploadClientDisconnect
    ) {
        crate::proxy::apply_replaceable_after_proxy_hooks_to_rejection(
            plugins,
            ctx,
            &mut parts.status_code,
            &mut parts.body,
            &mut headers,
        )
        .await;
    } else if hooks == FinalRejectHooks::ChargedBackendDeadline
        || ctx.authorization_termination().is_some()
    {
        // After a decorated head `after_proxy` already ran and the caller
        // carried its decorations; an authorization expiry still takes this
        // runner, which answers it without polling any hook.
        crate::proxy::apply_after_proxy_hooks_to_charged_deadline_rejection(
            plugins,
            ctx,
            &mut parts.status_code,
            &mut parts.body,
            &mut headers,
        )
        .await;
    }
    let http_status = StatusCode::from_u16(parts.status_code).unwrap_or(StatusCode::BAD_REQUEST);
    let (mut normalized, mut grpc_web_reject) = normalize_reject_for_client(
        ctx,
        http_status,
        parts.body,
        &headers,
        matches!(flavor, HttpFlavor::Grpc),
    );
    run_cross_protocol_reject_committed_hooks(
        response_committed_plugins,
        ctx,
        matches!(flavor, HttpFlavor::Grpc),
        charged_backend_deadline,
        &mut normalized,
        &mut grpc_web_reject,
    )
    .await;
    if hooks == FinalRejectHooks::UploadClientDisconnect {
        let log_status = if grpc_web_reject.is_some() {
            StatusCode::OK.as_u16()
        } else {
            normalized.http_status.as_u16()
        };
        crate::proxy::log_client_disconnect_rejection_with_path(
            plugins,
            ctx,
            log_status,
            backend_start,
            "client_disconnect_buffered_h3_bridge_upload",
            0,
            None,
        )
        .await;
    }
    // Pending committed observers continue on owned state under a post-response
    // bound, while the downstream terminal write remains best-effort: it must
    // not park forever on exhausted QUIC flow-control credit. Already-selected
    // deadline rejections use the shared post-deadline grace (not the expired
    // absolute deadline) so HEADERS can become visible without unbounded
    // retention. The send-only inner writer keeps response-before-teardown
    // ordering; the full-stream branch halts the request direction after the
    // bounded write settles, including after a mid-recv_data cancel. A
    // charged backend deadline terminal (`charged_backend_deadline`) is not the
    // gateway's deadline response but is written after a deadline passed too,
    // so it takes the same bounded write.
    let terminal_gateway_deadline = charged_backend_deadline
        || ctx.gateway_deadline_response_selected()
        || hooks == FinalRejectHooks::UploadClientDisconnect;
    if let Some(translated) = grpc_web_reject {
        if terminal_gateway_deadline {
            let write = write_reject_with_headers_and_recv_halt(
                stream,
                StatusCode::OK,
                Bytes::from(translated.body),
                &translated.headers,
                backend_start,
                bytes_sent,
                false,
                RejectBodyDisposition::WireBody,
            );
            let result =
                match crate::http3::stream_util::await_post_deadline_terminal_response_write(write)
                    .await
                {
                    Ok(outcome) => Ok(outcome),
                    Err(crate::http3::stream_util::H3ResponseWriteError::Write(_)) => {
                        crate::http3::stream_util::abort_response_stream(stream);
                        Ok(terminal_deadline_write_aborted_outcome(
                            StatusCode::OK.as_u16(),
                            0,
                            backend_start,
                            bytes_sent,
                            true,
                        ))
                    }
                    Err(crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded) => {
                        crate::http3::stream_util::abort_response_stream(stream);
                        Ok(terminal_deadline_write_aborted_outcome(
                            StatusCode::OK.as_u16(),
                            0,
                            backend_start,
                            bytes_sent,
                            false,
                        ))
                    }
                };
            crate::http3::stream_util::halt_request_body(stream);
            return result;
        }
        write_reject_with_headers(
            stream,
            StatusCode::OK,
            Bytes::from(translated.body),
            &translated.headers,
            backend_start,
            bytes_sent,
            RejectBodyDisposition::WireBody,
        )
        .await
    } else if matches!(flavor, HttpFlavor::Grpc) {
        if terminal_gateway_deadline {
            // Send-only while the bounded terminal write is in flight; this
            // full-stream caller halts the receive direction afterward.
            let write =
                write_normalized_grpc_reject_send(stream, &normalized, backend_start, bytes_sent);
            let result =
                match crate::http3::stream_util::await_post_deadline_terminal_response_write(write)
                    .await
                {
                    Ok(outcome) => Ok(outcome),
                    Err(crate::http3::stream_util::H3ResponseWriteError::Write(_)) => {
                        crate::http3::stream_util::abort_response_stream(stream);
                        Ok(terminal_deadline_write_aborted_outcome(
                            normalized.http_status.as_u16(),
                            0,
                            backend_start,
                            bytes_sent,
                            true,
                        ))
                    }
                    Err(crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded) => {
                        crate::http3::stream_util::abort_response_stream(stream);
                        Ok(terminal_deadline_write_aborted_outcome(
                            normalized.http_status.as_u16(),
                            0,
                            backend_start,
                            bytes_sent,
                            false,
                        ))
                    }
                };
            crate::http3::stream_util::halt_request_body(stream);
            return result;
        }
        write_normalized_grpc_reject(stream, &normalized, backend_start, bytes_sent).await
    } else if hooks == FinalRejectHooks::UploadClientDisconnect {
        // Plain HTTP (issue #6772): `499` is log vocabulary, never written. The
        // cleanup hooks and the cancellation log already ran above; the
        // departed client's response is reset with `H3_REQUEST_CANCELLED` and
        // the request direction halted, never answered.
        stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        crate::http3::stream_util::halt_request_body(stream);
        Ok(terminal_deadline_write_aborted_outcome(
            normalized.http_status.as_u16(),
            0,
            backend_start,
            bytes_sent,
            true,
        ))
    } else if terminal_gateway_deadline {
        let write = write_reject_with_headers_and_recv_halt(
            stream,
            normalized.http_status,
            normalized.body,
            &normalized.headers,
            backend_start,
            bytes_sent,
            false,
            normalized.body_disposition,
        );
        let result =
            match crate::http3::stream_util::await_post_deadline_terminal_response_write(write)
                .await
            {
                Ok(outcome) => Ok(outcome),
                Err(crate::http3::stream_util::H3ResponseWriteError::Write(_)) => {
                    crate::http3::stream_util::abort_response_stream(stream);
                    Ok(terminal_deadline_write_aborted_outcome(
                        normalized.http_status.as_u16(),
                        0,
                        backend_start,
                        bytes_sent,
                        true,
                    ))
                }
                Err(crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded) => {
                    crate::http3::stream_util::abort_response_stream(stream);
                    Ok(terminal_deadline_write_aborted_outcome(
                        normalized.http_status.as_u16(),
                        0,
                        backend_start,
                        bytes_sent,
                        false,
                    ))
                }
            };
        crate::http3::stream_util::halt_request_body(stream);
        result
    } else {
        write_reject_with_headers(
            stream,
            normalized.http_status,
            normalized.body,
            &normalized.headers,
            backend_start,
            bytes_sent,
            normalized.body_disposition,
        )
        .await
    }
}

fn normalize_h3_grpc_reject(
    status: StatusCode,
    body: Bytes,
    headers: &HashMap<String, String>,
) -> crate::proxy::NormalizedRejectResponse {
    crate::proxy::normalize_reject_response(status, body, headers, true)
}

fn apply_h3_grpc_reject_metadata(
    ctx: &mut RequestContext,
    reject: &crate::proxy::NormalizedRejectResponse,
) {
    if let Some(grpc_status) = reject.grpc_status {
        ctx.note_gateway_grpc_terminal();
        crate::proxy::insert_grpc_error_metadata(
            &mut ctx.metadata,
            grpc_status,
            reject.grpc_message.as_deref().unwrap_or(""),
        );
    }
}

async fn write_normalized_grpc_reject<S>(
    stream: &mut RequestStream<S, Bytes>,
    reject: &crate::proxy::NormalizedRejectResponse,
    backend_start: Instant,
    bytes_sent: u64,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    let outcome =
        write_normalized_grpc_reject_send(stream, reject, backend_start, bytes_sent).await?;
    // Full-stream caller: STOP_SENDING the recv half. The send-only streaming
    // path halts the recv half from its pump instead.
    crate::http3::stream_util::halt_request_body(stream);
    Ok(outcome)
}

/// Send-only core of [`write_normalized_grpc_reject`]: writes the trailers-only
/// gRPC reject and FINs the send half WITHOUT touching the recv half. Bounded
/// `S: SendStream<Bytes>` so it accepts both the full `RequestStream` and a
/// `split()` send half.
async fn write_normalized_grpc_reject_send<S>(
    stream: &mut RequestStream<S, Bytes>,
    reject: &crate::proxy::NormalizedRejectResponse,
    backend_start: Instant,
    bytes_sent: u64,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: SendStream<Bytes>,
{
    debug_assert!(
        reject.body.is_empty(),
        "cross-protocol gRPC rejects must be trailers-only"
    );
    let mut headers = reject.headers.clone();
    // Trailers-only framing: strips hop-by-hop / Connection-listed fields AND
    // removes any `Content-Length` a plugin authored, so this cross-protocol
    // writer stays on the same fail-closed boundary as the H1/H2 reject builder.
    sanitize_client_response_headers_for_wire(&mut headers, ClientResponseFraming::TrailersOnly);
    if let Some(key) = headers
        .keys()
        .find(|name| name.eq_ignore_ascii_case("grpc-message"))
        .cloned()
    {
        let sanitized = sanitize_h3_grpc_message_for_header(&headers[&key]);
        if sanitized.is_empty() {
            headers.remove(&key);
        } else {
            headers.insert(key, sanitized);
        }
    }
    let resp = crate::proxy::headers::apply_response_headers(
        Response::builder().status(reject.http_status),
        &headers,
    )
    .body(())
    .map_err(|e| anyhow::anyhow!("Failed to build H3 gRPC reject response: {}", e))?;
    let resp = crate::diagnostic_ref::stamp_h3_response(resp);
    stream.send_response(resp).await?;
    let _ = stream.finish().await;
    Ok(CrossProtocolOutcome {
        response_status: reject.http_status.as_u16(),
        response_streamed: false,
        bytes_streamed: 0,
        bytes_sent,
        backend_target: None,
        backend_resolved_ip: None,
        body_completed: true,
        client_disconnected: false,
        connection_error: false,
        error_class: None,
        body_error_class: None,
        backend_total_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
        backend_ttfb_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
        rejection_logged: false,
        route_deadline_cut: false,
    })
}

/// Send-only gRPC variant of [`write_final_body_reject`]: normalize a plugin
/// reject (`after_proxy` on streaming gRPC response headers) into a
/// trailers-only gRPC error and write it on the send half WITHOUT halting the
/// recv half. Used by [`handle_h3_grpc_streaming_response`] so it works on both
/// the full `RequestStream` (buffered-request path) and a `split()` send half
/// (streaming-request path). gRPC-only because that helper is gRPC-only.
async fn write_final_grpc_body_reject_send<S>(
    stream: &mut RequestStream<S, Bytes>,
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    reject: PluginResult,
    backend_start: Instant,
    bytes_sent: u64,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: SendStream<Bytes>,
{
    let Some(mut parts) = crate::proxy::plugin_result_into_reject_parts(reject) else {
        warn!("final body reject helper received a non-reject plugin result");
        return write_grpc_error_send(
            stream,
            grpc_proxy::h3_http_reject_status_to_grpc_status(StatusCode::BAD_GATEWAY),
            "Plugin rejection normalization failed",
            backend_start,
            bytes_sent,
        )
        .await;
    };
    let mut headers = parts.headers;
    crate::proxy::apply_replaceable_after_proxy_hooks_to_rejection(
        plugins,
        ctx,
        &mut parts.status_code,
        &mut parts.body,
        &mut headers,
    )
    .await;
    let http_status = StatusCode::from_u16(parts.status_code).unwrap_or(StatusCode::BAD_REQUEST);
    let mut normalized = normalize_h3_grpc_reject(http_status, parts.body, &headers);
    apply_h3_grpc_reject_metadata(ctx, &normalized);
    for (index, plugin) in plugins.iter().enumerate() {
        if !plugin.requires_response_committed_hook() {
            continue;
        }
        let terminal_gateway_deadline = ctx.gateway_deadline_response_selected();
        let (pending_hook, detached_bound) =
            match crate::proxy::run_response_committed_hook_until_deadline(
                Arc::clone(plugin),
                ctx,
                normalized.http_status.as_u16(),
                &normalized.headers,
                normalized.body.clone(),
                terminal_gateway_deadline,
                false,
            )
            .await
            {
                crate::proxy::ResponseCommittedHookOutcome::Completed => continue,
                crate::proxy::ResponseCommittedHookOutcome::Detach(hook, bound) => (hook, bound),
                // Authorization expiry (issue #3815): the pending observer is
                // already dropped with the cloned request context and the
                // response body it owned, and every remaining observer is
                // skipped rather than detached. The bounded class is already
                // latched.
                crate::proxy::ResponseCommittedHookOutcome::AuthorizationExpired(_) => break,
            };
        if !terminal_gateway_deadline {
            ctx.mark_gateway_deadline_response_selected();
            normalized = normalized_h3_grpc_deadline();
            apply_h3_grpc_reject_metadata(ctx, &normalized);
        }
        crate::proxy::spawn_detached_response_committed_hooks(
            pending_hook,
            plugins[index + 1..].to_vec(),
            normalized.http_status.as_u16(),
            Arc::new(normalized.headers.clone()),
            normalized.body.clone(),
            detached_bound,
        );
        break;
    }
    let write = write_normalized_grpc_reject_send(stream, &normalized, backend_start, bytes_sent);
    if !ctx.gateway_deadline_response_selected() {
        return write.await;
    }
    // Post-deadline send-only reject: use the shared gateway grace so an
    // immediately-ready status-4 HEADERS can complete, while a Pending
    // flow-control wait cannot retain the task past the grace.
    match crate::http3::stream_util::await_post_deadline_terminal_response_write(write).await {
        Ok(outcome) => Ok(outcome),
        Err(crate::http3::stream_util::H3ResponseWriteError::Write(_)) => {
            crate::http3::stream_util::abort_response_stream(stream);
            Ok(terminal_deadline_write_aborted_outcome(
                normalized.http_status.as_u16(),
                0,
                backend_start,
                bytes_sent,
                true,
            ))
        }
        Err(crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded) => {
            crate::http3::stream_util::abort_response_stream(stream);
            Ok(terminal_deadline_write_aborted_outcome(
                normalized.http_status.as_u16(),
                0,
                backend_start,
                bytes_sent,
                false,
            ))
        }
    }
}

/// Test build of the plain bridge's pooled-client acquire: an armed
/// `pool_client_fault` fails it, otherwise it defers to the pool.
#[cfg(test)]
async fn acquire_cross_protocol_pool_client(
    state: &ProxyState,
    proxy: &Proxy,
) -> anyhow::Result<reqwest::Client> {
    if let Some(error) = pool_client_fault::injected(&proxy.id) {
        return Err(error);
    }
    state.connection_pool.get_client(proxy).await
}

/// Test-only fault injection for the plain bridge's pooled-client acquire
/// (#5824). It exists only in this crate's own test build, so release builds
/// carry no check and no configuration can reach it.
#[cfg(test)]
mod pool_client_fault {
    use std::sync::{Mutex, MutexGuard, PoisonError};

    /// Proxy ids whose pooled-client acquire fails. Keyed by proxy so tests
    /// running in parallel never see another test's fault.
    static FAILING_PROXY_IDS: Mutex<Vec<String>> = Mutex::new(Vec::new());

    fn failing_proxy_ids() -> MutexGuard<'static, Vec<String>> {
        FAILING_PROXY_IDS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Fails every pooled-client acquire for one proxy id until dropped.
    pub(super) struct Armed(String);

    impl Armed {
        pub(super) fn new(proxy_id: &str) -> Self {
            failing_proxy_ids().push(proxy_id.to_string());
            Self(proxy_id.to_string())
        }
    }

    impl Drop for Armed {
        fn drop(&mut self) {
            failing_proxy_ids().retain(|id| id != &self.0);
        }
    }

    /// The injected acquire error for `proxy_id`, when a test armed one.
    pub(super) fn injected(proxy_id: &str) -> Option<anyhow::Error> {
        failing_proxy_ids()
            .iter()
            .any(|id| id == proxy_id)
            .then(|| anyhow::anyhow!("injected pool client failure"))
    }
}

/// Keep H3 `grpc-message` header values builder-safe by normalizing CR/LF
/// to spaces and dropping NUL bytes before trim. `header_value_from_text`
/// accepts UTF-8 here, so we do not strip non-ASCII.
fn sanitize_h3_grpc_message_for_header(message: &str) -> String {
    let trimmed = message.trim();
    if !trimmed.contains(['\0', '\r', '\n']) {
        return trimmed.to_string();
    }
    trimmed
        .chars()
        .filter_map(|c| match c {
            '\r' | '\n' => Some(' '),
            '\0' => None,
            _ => Some(c),
        })
        .collect::<String>()
        .trim()
        .to_string()
}

async fn write_grpc_error_with_policy<S>(
    stream: &mut RequestStream<S, Bytes>,
    grpc_status: u32,
    grpc_message: &str,
    backend_start: Instant,
    bytes_sent: u64,
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    let outcome = write_grpc_error_send_with_policy(
        stream,
        grpc_status,
        grpc_message,
        backend_start,
        bytes_sent,
        initial_response_header_policy_plugins,
    )
    .await?;
    // Full-stream caller: STOP_SENDING the recv half so a bare drop is not seen
    // as RESET_STREAM(0x0). The send-only streaming-request path
    // (`dispatch_grpc_streaming`) calls `write_grpc_error_send` directly because
    // its spawned pump owns and halts the recv half.
    crate::http3::stream_util::halt_request_body(stream);
    Ok(outcome)
}

fn grpc_auth_family(ctx: &RequestContext) -> crate::proxy::auth_lifetime::StreamAuthProtocolFamily {
    if crate::plugins::grpc_web::client_uses_grpc_web(ctx) {
        crate::proxy::auth_lifetime::StreamAuthProtocolFamily::GrpcWeb
    } else {
        crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Grpc
    }
}

#[allow(clippy::too_many_arguments)]
async fn write_grpc_authorization_expired_terminal<S>(
    stream: &mut RequestStream<S, Bytes>,
    ctx: &mut RequestContext,
    termination: crate::proxy::auth_lifetime::StreamAuthTermination,
    backend_start: Instant,
    bytes_sent: u64,
    policy: &[Arc<dyn Plugin>],
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    let result = write_grpc_authorization_expired_send_terminal(
        stream,
        ctx,
        termination,
        backend_start,
        bytes_sent,
        policy,
    )
    .await;
    crate::http3::stream_util::halt_request_body(stream);
    result
}

async fn write_grpc_authorization_expired_send_terminal<S>(
    stream: &mut RequestStream<S, Bytes>,
    ctx: &mut RequestContext,
    termination: crate::proxy::auth_lifetime::StreamAuthTermination,
    backend_start: Instant,
    bytes_sent: u64,
    policy: &[Arc<dyn Plugin>],
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: SendStream<Bytes>,
{
    ctx.record_authorization_termination_once(termination, grpc_auth_family(ctx));
    ctx.note_gateway_grpc_terminal();
    crate::proxy::insert_grpc_error_metadata(
        &mut ctx.metadata,
        grpc_proxy::grpc_status::UNAUTHENTICATED,
        termination.grpc_message(),
    );
    let write = async {
        if let Some(mut translated) = crate::plugins::grpc_web::translated_error_response(
            ctx,
            grpc_proxy::grpc_status::UNAUTHENTICATED,
            termination.grpc_message(),
        ) {
            crate::proxy::finalize_grpc_web_error_response_headers(&mut translated, policy, None);
            send_response_headers(stream, "POST", 200, &translated.headers).await?;
            // A `HEAD` response carries no body bytes (RFC 9110 §9.3.2), so
            // none are accounted.
            let omit_body = crate::http3::server::h3_request_is_head();
            let body_len = if omit_body {
                0
            } else {
                translated.body.len() as u64
            };
            if !omit_body {
                stream.send_data(Bytes::from(translated.body)).await?;
            }
            stream.finish().await?;
            Ok(CrossProtocolOutcome {
                response_status: 200,
                response_streamed: false,
                bytes_streamed: body_len,
                bytes_sent,
                backend_target: None,
                backend_resolved_ip: None,
                body_completed: true,
                client_disconnected: false,
                connection_error: false,
                error_class: Some(ErrorClass::ClientDisconnect),
                body_error_class: None,
                backend_total_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
                backend_ttfb_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
                rejection_logged: false,
                route_deadline_cut: false,
            })
        } else {
            write_grpc_error_send_with_policy(
                stream,
                grpc_proxy::grpc_status::UNAUTHENTICATED,
                termination.grpc_message(),
                backend_start,
                bytes_sent,
                policy,
            )
            .await
        }
    };
    let result =
        crate::http3::stream_util::await_post_deadline_terminal_response_write(write).await;
    match result {
        Ok(mut outcome) => {
            outcome.error_class = Some(ErrorClass::ClientDisconnect);
            Ok(outcome)
        }
        Err(error) => {
            crate::http3::stream_util::abort_response_stream(stream);
            Ok(terminal_deadline_write_aborted_outcome(
                StatusCode::OK.as_u16(),
                0,
                backend_start,
                bytes_sent,
                matches!(
                    error,
                    crate::http3::stream_util::H3ResponseWriteError::Write(_)
                ),
            ))
        }
    }
}

/// Logged `rejection_phase` of a gateway-authored gRPC backend failure, the
/// label the HTTP/1.1 and HTTP/2 gRPC path writes (#7824).
const GRPC_BACKEND_ERROR_REJECTION_PHASE: &str = "grpc_backend_error";

/// Write a pre-response gRPC failure using the original client representation.
/// A translated gRPC-Web request keeps native gRPC framing toward the backend,
/// but browser clients require the terminal status in a gRPC-Web trailer frame
/// carried by the response body. Native gRPC keeps the trailers-only shape.
async fn write_grpc_error_for_request<S>(
    stream: &mut RequestStream<S, Bytes>,
    ctx: &mut RequestContext,
    grpc_status: u32,
    grpc_message: &str,
    backend_start: Instant,
    bytes_sent: u64,
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    write_grpc_error_for_request_with_recv_halt(
        stream,
        ctx,
        grpc_status,
        grpc_message,
        backend_start,
        bytes_sent,
        initial_response_header_policy_plugins,
        true,
    )
    .await
}

/// Request-aware gRPC error writer with explicit recv-half control.
/// Mid-`recv_data` cancel paths pass `halt_recv=false` so their post-deadline
/// wrapper can preserve response-before-teardown ordering, then halt the full
/// stream explicitly once the bounded write settles.
#[allow(clippy::too_many_arguments)]
async fn write_grpc_error_for_request_with_recv_halt<S>(
    stream: &mut RequestStream<S, Bytes>,
    ctx: &mut RequestContext,
    grpc_status: u32,
    grpc_message: &str,
    backend_start: Instant,
    bytes_sent: u64,
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
    halt_recv: bool,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: RecvStream + SendStream<Bytes>,
{
    // The status this writer sends is the call's recorded status, for native
    // gRPC as for gRPC-Web: the transaction log and `prometheus_metrics` read
    // it from `ctx.metadata` (#7824).
    ctx.note_gateway_grpc_terminal();
    crate::proxy::insert_grpc_error_metadata(&mut ctx.metadata, grpc_status, grpc_message);
    if let Some(mut translated) =
        crate::plugins::grpc_web::translated_error_response(ctx, grpc_status, grpc_message)
    {
        crate::proxy::finalize_grpc_web_error_response_headers(
            &mut translated,
            initial_response_header_policy_plugins,
            None,
        );
        return write_reject_with_headers_and_recv_halt(
            stream,
            StatusCode::OK,
            Bytes::from(translated.body),
            &translated.headers,
            backend_start,
            bytes_sent,
            halt_recv,
            RejectBodyDisposition::WireBody,
        )
        .await;
    }

    if halt_recv {
        write_grpc_error_with_policy(
            stream,
            grpc_status,
            grpc_message,
            backend_start,
            bytes_sent,
            initial_response_header_policy_plugins,
        )
        .await
    } else {
        write_grpc_error_send_with_policy(
            stream,
            grpc_status,
            grpc_message,
            backend_start,
            bytes_sent,
            initial_response_header_policy_plugins,
        )
        .await
    }
}

/// Send-only gRPC error writer: writes the trailers-only gRPC error
/// (HTTP 200 + `grpc-status` / `grpc-message`) and FINs the send half WITHOUT
/// touching the recv half. Bounded `S: SendStream<Bytes>` so it accepts both
/// the full `RequestStream` and a `split()` send half.
async fn write_grpc_error_send<S>(
    stream: &mut RequestStream<S, Bytes>,
    grpc_status: u32,
    grpc_message: &str,
    backend_start: Instant,
    bytes_sent: u64,
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: SendStream<Bytes>,
{
    write_grpc_error_send_with_policy(
        stream,
        grpc_status,
        grpc_message,
        backend_start,
        bytes_sent,
        &[],
    )
    .await
}

async fn write_grpc_error_send_with_policy<S>(
    stream: &mut RequestStream<S, Bytes>,
    grpc_status: u32,
    grpc_message: &str,
    backend_start: Instant,
    bytes_sent: u64,
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
) -> Result<CrossProtocolOutcome, anyhow::Error>
where
    S: SendStream<Bytes>,
{
    let grpc_message = sanitize_h3_grpc_message_for_header(grpc_message);
    let mut headers = HashMap::new();
    grpc_proxy::finalize_grpc_error_response_headers(
        &mut headers,
        grpc_status,
        &grpc_message,
        initial_response_header_policy_plugins,
    );
    sanitize_client_response_headers_for_wire(&mut headers, ClientResponseFraming::TrailersOnly);
    let resp = apply_response_headers(Response::builder().status(StatusCode::OK), &headers)
        .body(())
        .map_err(|e| anyhow::anyhow!("Failed to build H3 gRPC error response: {}", e))?;
    let resp = crate::diagnostic_ref::stamp_h3_response(resp);
    stream.send_response(resp).await?;
    let _ = stream.finish().await;
    Ok(CrossProtocolOutcome {
        response_status: 200,
        response_streamed: false,
        bytes_streamed: 0,
        bytes_sent,
        backend_target: None,
        backend_resolved_ip: None,
        body_completed: true,
        client_disconnected: false,
        connection_error: false,
        error_class: None,
        body_error_class: None,
        backend_total_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
        backend_ttfb_ms: backend_start.elapsed().as_secs_f64() * 1000.0,
        rejection_logged: false,
        route_deadline_cut: false,
    })
}

/// Local counterpart of `proxy/mod.rs::parse_reqwest_method` (returning
/// `Option` rather than `Result`), kept here so this module stays
/// self-contained without promoting the original to `pub(crate)` (it's a
/// hot-path leaf function that benefits from being inlined inside its home
/// module).
fn parse_reqwest_method(method: &str) -> Option<reqwest::Method> {
    match method {
        "GET" => Some(reqwest::Method::GET),
        "POST" => Some(reqwest::Method::POST),
        "PUT" => Some(reqwest::Method::PUT),
        "DELETE" => Some(reqwest::Method::DELETE),
        "PATCH" => Some(reqwest::Method::PATCH),
        "HEAD" => Some(reqwest::Method::HEAD),
        "OPTIONS" => Some(reqwest::Method::OPTIONS),
        other => reqwest::Method::from_bytes(other.as_bytes()).ok(),
    }
}

/// The forwarding-identity names this bridge strips IN ADDITION to the canonical
/// backend request inventory ([`BACKEND_REQUEST_STRIP_HEADER_NAMES`]).
/// Lowercase; the predicate below matches both inventories ASCII
/// case-insensitively.
const CROSS_PROTOCOL_BACKEND_SKIP_NAMES: &[&str] = &[
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "via",
    "forwarded",
];

/// Headers the H3 cross-protocol bridge must never forward to non-H3
/// backends. This is the shared filter for both the plain and gRPC
/// bridge paths so the two cannot drift.
///
/// It is the union of two inventories:
///
/// * the CANONICAL backend request strip set
///   ([`is_backend_request_strip_header`]) — RFC 9110 §7.6.1 hop-by-hop names,
///   transport-managed framing, `expect`, and the gateway's own internal
///   markers. Delegating rather than restating it is what keeps this bridge from
///   drifting away from the H1/H2 and native-H3 backend builders, which both
///   call that predicate: the bridge used to keep its own hand-written list and
///   consequently forwarded `x-ferrum-original-content-encoding` to the origin
///   after normalizing an upload, making an internal compression handoff marker
///   visible to backends on H3 alone (issue #5110);
/// * the forwarding-identity names (`x-forwarded-*`, `via`, `forwarded`), which
///   are the cross-protocol half of the ownership contract enforced on primary
///   dispatch by `proxy::headers::is_proxy_owned_forwarding_header`: the bridge
///   always strips them, then regenerates the gateway-owned values below.
///
/// Matching is ASCII case-insensitive because H3 wire names are lowercase but a
/// plugin-synthesised mixed-case key in the materialised
/// `HashMap<String, String>` would otherwise bypass the strip, and the plain
/// builder's `reqwest::RequestBuilder::header` APPENDS, so a spoofed
/// `Forwarded` would precede the gateway-owned element on the wire.
///
/// Hot path: the two lowercase `matches!` arms answer the names a real request
/// carries; a name they miss costs one allocation-free pass for the folded
/// (`_` / uppercase) forwarding spellings. The case-insensitive sweep is only
/// reached for a name that actually carries an uppercase ASCII byte, and it
/// allocates nothing.
pub(crate) fn should_skip_cross_protocol_backend_header(name: &str) -> bool {
    if is_backend_request_strip_header(name)
        || matches!(
            name,
            "x-forwarded-for" | "x-forwarded-proto" | "x-forwarded-host" | "via" | "forwarded"
        )
        // Backend-equivalent `_` spellings of the regenerated forwarding
        // family (`x_forwarded_for`), which the exact arm above misses.
        || is_proxy_owned_forwarding_header(name, true)
    {
        return true;
    }
    name.bytes().any(|b| b.is_ascii_uppercase())
        && BACKEND_REQUEST_STRIP_HEADER_NAMES
            .iter()
            .chain(CROSS_PROTOCOL_BACKEND_SKIP_NAMES.iter())
            .any(|candidate| name.eq_ignore_ascii_case(candidate))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Instant;

    use super::{
        apply_buffered_grpc_plugin_reject, apply_buffered_plain_plugin_reject,
        apply_h3_grpc_reject_metadata, build_h3_grpc_backend_headers, build_plain_request_builder,
        cross_protocol_header_write_disconnect_outcome, inspected_emitted_response_limit_exceeded,
        normalize_h3_grpc_reject, record_cross_protocol_client_acquire_failure,
        record_cross_protocol_connection_start, sanitize_h3_grpc_message_for_header,
        should_finish_h3_stream_without_trailers, should_skip_cross_protocol_backend_header,
    };
    use crate::config::EnvConfig;
    use crate::config::types::{CircuitBreakerConfig, GatewayConfig, Proxy, UpstreamTarget};
    use crate::dns::{DnsCache, DnsConfig};
    use crate::plugins::{Plugin, PluginResult, RequestContext, security_headers::SecurityHeaders};
    use crate::proxy::ProxyState;
    use crate::proxy::grpc_proxy::GATEWAY_DEADLINE_EXCEEDED_MESSAGE;
    use crate::retry::ErrorClass;
    use hyper::{HeaderMap, StatusCode};

    #[test]
    fn header_write_disconnect_outcome_marks_client_disconnect_without_backend_error() {
        let outcome = cross_protocol_header_write_disconnect_outcome(
            200,
            false,
            42,
            Instant::now(),
            Some("https://backend.example/path".to_string()),
            Some("192.0.2.10".to_string()),
        );

        assert_eq!(outcome.response_status, 200);
        assert!(!outcome.response_streamed);
        assert_eq!(outcome.bytes_streamed, 0);
        assert_eq!(outcome.bytes_sent, 42);
        assert_eq!(
            outcome.backend_target.as_deref(),
            Some("https://backend.example/path")
        );
        assert_eq!(outcome.backend_resolved_ip.as_deref(), Some("192.0.2.10"));
        assert!(!outcome.body_completed);
        assert!(outcome.client_disconnected);
        assert!(!outcome.connection_error);
        assert_eq!(outcome.error_class, None);
        assert_eq!(outcome.body_error_class, Some(ErrorClass::ClientDisconnect));
    }

    #[test]
    fn buffered_grpc_deadline_replacement_clears_body_and_backend_trailers() {
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/test.Service/Call".to_string(),
        );
        let mut headers =
            HashMap::from([("content-type".to_string(), "application/json".to_string())]);
        let mut body = bytes::Bytes::from_static(b"backend response");
        let mut trailers = HashMap::from([("grpc-status".to_string(), "0".to_string())]);

        let status = crate::http3::server::replace_buffered_h3_response_with_grpc_deadline(
            &mut ctx,
            None,
            &mut headers,
            &mut body,
            &[],
        )
        .as_u16();
        let mut authoritative_terminal_metadata = None;
        crate::proxy::grpc_proxy::select_buffered_grpc_terminal_response(
            &headers,
            &mut trailers,
            &mut authoritative_terminal_metadata,
        );

        assert_eq!(status, 200);
        assert_eq!(headers.len(), 3);
        assert_eq!(
            headers.get("content-type").map(String::as_str),
            Some("application/grpc")
        );
        assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
        assert_eq!(
            headers.get("grpc-message").map(String::as_str),
            Some(GATEWAY_DEADLINE_EXCEEDED_MESSAGE)
        );
        assert!(body.is_empty());
        assert!(trailers.is_empty());
        assert!(authoritative_terminal_metadata.is_some());
        assert_eq!(
            ctx.metadata.get("grpc_status").map(String::as_str),
            Some("4")
        );
    }

    #[test]
    fn header_write_disconnect_outcome_preserves_streamed_response_path() {
        let outcome = cross_protocol_header_write_disconnect_outcome(
            200,
            true,
            7,
            Instant::now(),
            None,
            None,
        );

        assert!(outcome.response_streamed);
        assert_eq!(outcome.bytes_streamed, 0);
        assert!(!outcome.body_completed);
        assert!(outcome.client_disconnected);
        assert_eq!(outcome.body_error_class, Some(ErrorClass::ClientDisconnect));
    }

    #[test]
    fn cross_protocol_backend_header_filter_strips_hop_by_hop_and_forwarding_headers() {
        for name in [
            "connection",
            "content-length",
            "transfer-encoding",
            "keep-alive",
            "te",
            "trailer",
            "proxy-authorization",
            "proxy-connection",
            "upgrade",
            "x-forwarded-for",
            "x-forwarded-proto",
            "x-forwarded-host",
            "via",
            "forwarded",
        ] {
            assert!(
                should_skip_cross_protocol_backend_header(name),
                "{name} should be stripped"
            );
        }

        for name in [
            "content-type",
            "grpc-timeout",
            "grpc-encoding",
            "user-agent",
        ] {
            assert!(
                !should_skip_cross_protocol_backend_header(name),
                "{name} should be forwarded"
            );
        }
    }

    #[test]
    fn cross_protocol_backend_header_filter_is_case_insensitive() {
        // Issue #2952 ownership parity: the plain bridge builder appends via
        // `reqwest::RequestBuilder::header`, so a mixed-case forwarding key
        // that escaped the strip would land BEFORE the gateway-owned element.
        for name in [
            "Forwarded",
            "FORWARDED",
            "X-Forwarded-For",
            "X-Forwarded-Proto",
            "X-Forwarded-Host",
            "Via",
            "Connection",
            "Transfer-Encoding",
        ] {
            assert!(
                should_skip_cross_protocol_backend_header(name),
                "{name} must be stripped regardless of case"
            );
        }
        for name in ["Content-Type", "User-Agent", "X-Forwarded"] {
            assert!(
                !should_skip_cross_protocol_backend_header(name),
                "{name} should be forwarded"
            );
        }
        // The lowercase inventory and the case-insensitive sweep are the same
        // closed set — neither may grow a name the other lacks.
        for name in super::CROSS_PROTOCOL_BACKEND_SKIP_NAMES {
            assert!(should_skip_cross_protocol_backend_header(name));
            assert!(should_skip_cross_protocol_backend_header(
                &name.to_ascii_uppercase()
            ));
        }
    }

    #[test]
    fn h3_grpc_message_sanitizer_strips_invalid_header_bytes() {
        assert_eq!(
            sanitize_h3_grpc_message_for_header("  bad\r\n\0message  "),
            "bad  message"
        );
    }

    #[test]
    fn empty_h3_trailers_finish_stream_like_absent_trailers() {
        let empty = HeaderMap::new();
        let mut non_empty = HeaderMap::new();
        non_empty.insert("grpc-status", "0".parse().unwrap());

        assert!(should_finish_h3_stream_without_trailers(None));
        assert!(should_finish_h3_stream_without_trailers(Some(&empty)));
        assert!(!should_finish_h3_stream_without_trailers(Some(&non_empty)));
    }

    #[test]
    fn inspected_emitted_response_limit_tracks_transformed_output() {
        assert!(!inspected_emitted_response_limit_exceeded(900, 200, 0));
        assert!(!inspected_emitted_response_limit_exceeded(900, 100, 1_000));
        assert!(inspected_emitted_response_limit_exceeded(900, 101, 1_000));
        assert!(inspected_emitted_response_limit_exceeded(
            u64::MAX - 1,
            10,
            1_024
        ));
    }

    #[tokio::test]
    async fn buffered_grpc_plugin_reject_normalizes_and_clears_backend_trailers() {
        let plugins: Vec<Arc<dyn Plugin>> = Vec::new();
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/grpc.Service/Method".to_string(),
        );
        let mut response_status = 200;
        let mut response_headers =
            HashMap::from([("content-type".to_string(), "application/grpc".to_string())]);
        let mut response_body = bytes::Bytes::from_static(b"backend-body");
        let mut response_trailers = HashMap::from([("grpc-status".to_string(), "0".to_string())]);

        apply_buffered_grpc_plugin_reject(
            &plugins,
            &mut ctx,
            PluginResult::Reject {
                status_code: 429,
                body: r#"{"error":"Rate limit exceeded"}"#.to_string(),
                headers: HashMap::from([("x-ratelimit-limit".to_string(), "5".to_string())]),
            },
            &mut response_status,
            &mut response_headers,
            &mut response_body,
            &mut response_trailers,
        )
        .await;

        assert_eq!(response_status, 200);
        assert!(response_body.is_empty());
        assert!(response_trailers.is_empty());
        assert_eq!(
            response_headers
                .get("content-type")
                .map(|value| value.as_str()),
            Some("application/grpc")
        );
        assert_eq!(
            response_headers
                .get("grpc-status")
                .map(|value| value.as_str()),
            Some("8")
        );
        assert_eq!(
            response_headers
                .get("grpc-message")
                .map(|value| value.as_str()),
            Some("Rate limit exceeded")
        );
        assert_eq!(
            response_headers
                .get("x-ratelimit-limit")
                .map(|value| value.as_str()),
            Some("5")
        );
        assert_eq!(
            ctx.metadata.get("grpc_status").map(|value| value.as_str()),
            Some("8")
        );
        assert_eq!(
            ctx.metadata.get("grpc_message").map(|value| value.as_str()),
            Some("Rate limit exceeded")
        );
    }

    #[tokio::test]
    async fn buffered_grpc_plugin_reject_runs_reject_aware_security_headers() {
        let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(
            SecurityHeaders::new(&serde_json::json!({})).unwrap(),
        )];
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/grpc.Service/Method".to_string(),
        );
        let mut response_status = 200;
        let mut response_headers =
            HashMap::from([("content-type".to_string(), "application/grpc".to_string())]);
        let mut response_body = bytes::Bytes::from_static(b"backend-body");
        let mut response_trailers = HashMap::from([("grpc-status".to_string(), "0".to_string())]);

        apply_buffered_grpc_plugin_reject(
            &plugins,
            &mut ctx,
            PluginResult::Reject {
                status_code: 403,
                body: r#"{"error":"Forbidden"}"#.to_string(),
                headers: HashMap::new(),
            },
            &mut response_status,
            &mut response_headers,
            &mut response_body,
            &mut response_trailers,
        )
        .await;

        assert_eq!(response_status, 200);
        assert_eq!(
            response_headers
                .get("x-content-type-options")
                .map(|value| value.as_str()),
            Some("nosniff")
        );
        assert_eq!(
            response_headers
                .get("x-frame-options")
                .map(|value| value.as_str()),
            Some("SAMEORIGIN")
        );
        assert_eq!(
            response_headers
                .get("grpc-status")
                .map(|value| value.as_str()),
            Some("7")
        );
    }

    #[tokio::test]
    async fn buffered_plain_plugin_reject_runs_reject_aware_security_headers() {
        let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(
            SecurityHeaders::new(&serde_json::json!({})).unwrap(),
        )];
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/plain".to_string(),
        );
        let mut response_status = 200;
        let mut response_headers =
            HashMap::from([("content-type".to_string(), "text/plain".to_string())]);
        let mut response_body = bytes::Bytes::from_static(b"backend-body");

        apply_buffered_plain_plugin_reject(
            &plugins,
            &mut ctx,
            PluginResult::Reject {
                status_code: 403,
                body: r#"{"error":"Forbidden"}"#.to_string(),
                headers: HashMap::new(),
            },
            &mut response_status,
            &mut response_headers,
            &mut response_body,
        )
        .await;

        assert_eq!(response_status, 403);
        assert_eq!(&*response_body, br#"{"error":"Forbidden"}"#);
        assert_eq!(
            response_headers
                .get("content-type")
                .map(|value| value.as_str()),
            Some("application/json")
        );
        assert_eq!(
            response_headers
                .get("x-content-type-options")
                .map(|value| value.as_str()),
            Some("nosniff")
        );
        assert_eq!(
            response_headers
                .get("x-frame-options")
                .map(|value| value.as_str()),
            Some("SAMEORIGIN")
        );
    }

    #[test]
    fn h3_grpc_reject_normalization_preserves_custom_headers_and_metadata() {
        let normalized = normalize_h3_grpc_reject(
            StatusCode::TOO_MANY_REQUESTS,
            bytes::Bytes::from_static(br#"{"error":"Rate limit exceeded"}"#),
            &HashMap::from([("x-ratelimit-limit".to_string(), "5".to_string())]),
        );
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/grpc.Service/Method".to_string(),
        );

        apply_h3_grpc_reject_metadata(&mut ctx, &normalized);

        assert_eq!(normalized.http_status, StatusCode::OK);
        assert!(normalized.body.is_empty());
        assert_eq!(
            normalized
                .headers
                .get("content-type")
                .map(|value| value.as_str()),
            Some("application/grpc")
        );
        assert_eq!(
            normalized
                .headers
                .get("grpc-status")
                .map(|value| value.as_str()),
            Some("8")
        );
        assert_eq!(
            normalized
                .headers
                .get("grpc-message")
                .map(|value| value.as_str()),
            Some("Rate limit exceeded")
        );
        assert_eq!(
            normalized
                .headers
                .get("x-ratelimit-limit")
                .map(|value| value.as_str()),
            Some("5")
        );
        assert_eq!(
            ctx.metadata.get("grpc_status").map(|value| value.as_str()),
            Some("8")
        );
        assert_eq!(
            ctx.metadata.get("grpc_message").map(|value| value.as_str()),
            Some("Rate limit exceeded")
        );
    }

    /// Regression guard: the H3 cross-protocol gRPC dispatch must compute
    /// the streaming-response decision independently of `grpc_has_retry`.
    ///
    /// Background (mirrors PR #497 on the H1/H2 path): the cross-protocol
    /// retry loop only re-fires on CONNECTION errors that surface BEFORE
    /// any response headers (`BackendUnavailable` /
    /// `BackendTimeout::Connect`). Once a response begins flowing the
    /// loop breaks out and never inspects the body, so the streaming-or-
    /// not choice for the response has no bearing on whether the request
    /// can be retried. The OLD pattern coupled the two:
    ///
    /// ```ignore
    /// let stream_grpc_response = !grpc_has_retry
    ///     && crate::proxy::should_stream_response_body(...);
    /// ```
    ///
    /// which silently downgraded server-streaming / bidi gRPC responses
    /// to fully buffered — the same trailer-stall PR #497 fixed on the
    /// H1/H2 path.
    #[test]
    fn h3_cross_protocol_grpc_stream_decision_does_not_gate_on_retry() {
        let src = include_str!("cross_protocol.rs");
        let assignment_marker = "let stream_grpc_response =";
        let assignment_idx = src
            .find(assignment_marker)
            .expect("assignment of stream_grpc_response not found");
        let tail = &src[assignment_idx..];
        let assignment_end = tail
            .find(";\n")
            .expect("end of stream_grpc_response assignment not found");
        let assignment = &tail[..assignment_end];

        assert!(
            !assignment.contains("!grpc_has_retry"),
            "regression: `stream_grpc_response` is gated on `!grpc_has_retry`. \
             Drop the gate — retry replay only needs the request body \
             preserved (which `body_bytes` already is), not the response \
             buffered. Offending assignment:\n{}",
            assignment
        );
    }

    /// Regression guard: the H3 cross-protocol gRPC retry loop must
    /// propagate the original streaming-response decision into each
    /// retry attempt.
    ///
    /// Same rationale as the H1/H2-path guard added in PR #497 (commit
    /// d09e776): hard-coding `false` on retry reintroduces the trailer
    /// stall on the very first transient connection error, since the
    /// successful retry response would then be fully buffered before any
    /// frame reaches the H3 client.
    #[test]
    fn h3_cross_protocol_grpc_retry_passes_streaming_decision_through() {
        let src = include_str!("cross_protocol.rs");
        let loop_start_marker =
            "&& let (Some(hmap), Some(body_bytes)) = (retry_hmap, retry_body)\n    {";
        let loop_start = src
            .find(loop_start_marker)
            .expect("cross-protocol gRPC retry loop start not found");
        let tail = &src[loop_start..];

        // Retry-call marker — the second `proxy_grpc_request_from_bytes(`
        // call lives inside the retry loop. We scope the search to the
        // loop body to be unambiguous.
        let call_marker = "proxy_grpc_request_from_bytes(";
        let call_idx = tail
            .find(call_marker)
            .expect("retry-loop call to proxy_grpc_request_from_bytes not found");
        let call_tail = &tail[call_idx..];
        // Anchored on the pin that follows the call, not on its indentation.
        let call_end = call_tail
            .find("tokio::pin!(attempt)")
            .expect("end of retry-loop call not found");
        let call_args = &call_tail[..call_end];

        for (i, line) in call_args.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") || trimmed.starts_with("///") {
                continue;
            }
            assert!(
                trimmed != "false," && trimmed != "false",
                "regression at relative line {} of H3 cross-protocol gRPC \
                 retry call: `proxy_grpc_request_from_bytes` is invoked \
                 with a hard-coded `false` streaming flag. Pass \
                 `stream_grpc_response` instead so successful retries \
                 keep the trailer-stall fix active. Offending line:\n  {}",
                i + 1,
                line
            );
        }
        assert!(
            call_args.contains("stream_grpc_response"),
            "expected `stream_grpc_response` to be threaded into the H3 \
             cross-protocol retry call; argument list was:\n{}",
            call_args
        );
        assert!(
            tail[..call_idx].contains("resolve_backend_connection_proxy_for_target(\n\
                 \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20proxy,\n\
                 \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20current_target.as_deref(),"),
            "retry attempt must resolve the backend connection proxy after target rotation"
        );
        assert!(
            call_args.contains("grpc_retry_dispatch_proxy"),
            "retry attempt must pass the target-effective backend connection proxy; \
             argument list was:\n{}",
            call_args
        );
    }

    // -----------------------------------------------------------------
    // RFC 8470 §5.2 `Early-Data: 1` injection on the H3→non-H3 plain
    // bridge (`build_plain_request_builder`). Tests cover:
    //   - injection when ctx.is_early_data == true
    //   - no injection when ctx.is_early_data == false
    //   - client-supplied Early-Data header is always stripped
    //
    // The gRPC bridge uses an inline `HeaderMap` rather than a shared
    // builder, so its injection is exercised end-to-end via the
    // integration / functional test suite alongside the rest of the
    // gRPC dispatch path.
    // -----------------------------------------------------------------

    fn minimal_proxy_state() -> ProxyState {
        let dns_cache = DnsCache::new(DnsConfig::default());
        let config = GatewayConfig {
            quarantined_plugin_configs: Vec::new(),
            quarantined_jwt_shared_secrets: Default::default(),
            version: "1".to_string(),
            proxies: vec![],
            consumers: vec![],
            plugin_configs: vec![],
            upstreams: vec![],
            loaded_at: crate::time_compat::UtcTimestamp::now(),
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
        ProxyState::new(config, dns_cache, EnvConfig::default(), None, None)
            .expect("minimal ProxyState should construct")
            .0
    }

    fn minimal_proxy() -> Proxy {
        serde_json::from_value(serde_json::json!({
            "backend_host": "backend.example",
            "backend_port": 443,
        }))
        .expect("minimal proxy should deserialize")
    }

    fn test_circuit_breaker_config() -> CircuitBreakerConfig {
        CircuitBreakerConfig {
            failure_threshold: 1,
            success_threshold: 1,
            timeout_seconds: 0,
            failure_status_codes: vec![500],
            half_open_max_requests: 1,
            trip_on_connection_errors: true,
        }
    }

    #[tokio::test]
    async fn client_fault_release_frees_half_open_probe_slot() {
        let state = minimal_proxy_state();
        let mut proxy = minimal_proxy();
        proxy.id = "h3-grpc-proxy".to_string();
        let config = test_circuit_breaker_config();
        proxy.circuit_breaker = Some(config.clone());
        let target_key = Some("backend.example:443");
        let cb = state.circuit_breaker_cache.get_or_create(
            &proxy.namespace,
            &proxy.id,
            target_key,
            &config,
        );

        cb.record_failure(500, false, false);
        assert_eq!(cb.state_name(), "open");

        let (admitted, probe_ticket, _admission_generation) = state
            .circuit_breaker_cache
            .can_execute(&proxy.namespace, &proxy.id, target_key, &config)
            .expect("half-open probe should be admitted");
        assert!(probe_ticket.is_probe());
        assert_eq!(cb.half_open_in_flight(), 1);
        assert!(
            state
                .circuit_breaker_cache
                .can_execute(&proxy.namespace, &proxy.id, target_key, &config)
                .is_err(),
            "single probe slot should be occupied before neutral release"
        );

        crate::proxy::HalfOpenProbeGuard::new(Some(&admitted), probe_ticket).release_neutral();

        assert_eq!(cb.half_open_in_flight(), 0);
        assert_eq!(cb.state_name(), "half_open");
        assert!(
            state
                .circuit_breaker_cache
                .can_execute(&proxy.namespace, &proxy.id, target_key, &config)
                .is_ok(),
            "neutral client-fault release must allow the next half-open probe"
        );
    }

    fn target_for_test(port: u16) -> UpstreamTarget {
        UpstreamTarget {
            host: "backend.example".to_string(),
            port,
            service_port_policy_key: None,
            weight: 1,
            tags: HashMap::new(),
            locality: None,
            path: None,
        }
    }

    /// #1806 codex r2 finding 1: both H3→HTTP plain-bridge callers run backend
    /// admission AND `record_cross_protocol_connection_start` for the selected
    /// target BEFORE acquiring the reqwest client. A client-build/pool failure
    /// must feed the 502 connection failure to the backend outcome path. Since
    /// #5693 the outcome record never ends the connection: the dispatch-scoped
    /// guard does, exactly once, whichever way the dispatch exits. A second,
    /// concurrent connection keeps the gauge above zero, so a double release
    /// or a lost start would show instead of saturating at zero.
    #[tokio::test]
    async fn client_acquire_failure_records_outcome_and_guard_releases_connection() {
        let mut config: GatewayConfig = serde_json::from_value(serde_json::json!({
            "version": "1",
            "consumers": [],
            "plugin_configs": [],
            "proxies": [{
                "id": "lc-proxy",
                "listen_path": "/",
                "backend_scheme": "http",
                "backend_host": "unused.local",
                "backend_port": 0,
                "upstream_id": "lc-upstream"
            }],
            "upstreams": [{
                "id": "lc-upstream",
                "targets": [{"host": "10.0.0.1", "port": 8080}],
                "algorithm": "least_connections"
            }]
        }))
        .expect("test config should deserialize");
        config.normalize_fields();
        let dns_cache = DnsCache::new(DnsConfig::default());
        let (state, _) = ProxyState::new(config, dns_cache, EnvConfig::default(), None, None)
            .expect("test proxy state should build");
        let epoch = state.request_epoch.load();
        let proxy = &epoch.config.proxies[0];

        let selection = crate::proxy::backend_dispatch::select_upstream_target(
            proxy,
            &state,
            &epoch,
            "192.0.2.10",
            &HashMap::new(),
            None,
        );
        let balancer = selection
            .balancer
            .clone()
            .expect("least-connections upstream proxy should resolve a balancer");
        let target = selection
            .target
            .clone()
            .expect("a target should be selected");

        let active = || {
            balancer
                .active_connection_counts()
                .iter()
                .map(|(_, count)| count)
                .sum::<i64>()
        };

        let mut concurrent = None;
        record_cross_protocol_connection_start(
            &mut concurrent,
            Some(&balancer),
            Some(target.as_ref()),
        );
        // The caller issues the connection-start before the client acquire.
        let mut lb_connection = None;
        record_cross_protocol_connection_start(
            &mut lb_connection,
            Some(&balancer),
            Some(target.as_ref()),
        );
        assert_eq!(active(), 2, "connection-start increments the gauge");
        // A retry re-arms the same slot: the previous attempt's count is
        // released, not stacked.
        record_cross_protocol_connection_start(
            &mut lb_connection,
            Some(&balancer),
            Some(target.as_ref()),
        );
        assert_eq!(active(), 2, "re-arming replaces, not adds, a count");

        // No admission permits in this minimal setup; the outcome record must
        // leave the connection to the guard.
        let mut permits = None;
        record_cross_protocol_client_acquire_failure(
            &state,
            proxy,
            &epoch,
            Some(&balancer),
            Some(target.as_ref()),
            None,
            &crate::proxy::HalfOpenProbeGuard::none(),
            Instant::now(),
            &mut permits,
            std::time::Duration::ZERO,
        );

        assert_eq!(
            active(),
            2,
            "the outcome record must not end the connection the guard owns"
        );

        drop(lb_connection);
        assert_eq!(active(), 1, "the guard's drop releases one count");
        drop(concurrent);
        assert_eq!(active(), 0);
    }

    /// #1806: the H3→HTTP plain bridge resolves the per-target effective proxy
    /// (the same `resolve_effective_proxy_for_target` the H1/H2 plain path uses)
    /// before building its reqwest client and request, so every
    /// `connectionPool.http` DR override applies on the bridge. This asserts the
    /// resolution `dispatch_plain` performs at entry: a per-port override wins
    /// for its port; a port with no explicit entry picks up the
    /// service-discovery top-level HTTP fallback. The fallback cannot carry TCP
    /// `connectTimeout`; that policy is projected onto the upstream/proxy
    /// posture instead of this derived HTTP-only slot.
    #[test]
    fn h3_plain_bridge_resolves_effective_proxy_for_selected_target() {
        let mut proxy = minimal_proxy();
        proxy.backend_connect_timeout_ms = 5_000;
        proxy.upstream_id = Some("u1".to_string());
        proxy.dispatch_port_overrides = Some(HashMap::from([(
            8080u16,
            crate::config::types::ResolvedPortOverride {
                connect_timeout_ms: Some(750),
                h2_max_concurrent_streams: Some(32),
                ..Default::default()
            },
        )]));
        proxy.dispatch_port_override_fallback = Some(crate::config::types::ResolvedPortOverride {
            http_idle_timeout_ms: Some(2_000),
            h2_max_concurrent_streams: Some(64),
            ..Default::default()
        });

        // Selected port 8080 → explicit per-port override applied.
        let target = target_for_test(8080);
        let effective = crate::proxy::resolve_effective_proxy_for_target(&proxy, Some(&target));
        assert_eq!(
            effective.backend_connect_timeout_ms, 750,
            "the bridge must apply the per-port connectTimeout that build_plain_request_builder reads"
        );
        assert_eq!(effective.pool_http2_max_concurrent_streams, Some(32));

        // A port with no explicit entry → service-discovery top-level fallback.
        let sd_target = target_for_test(9090);
        let effective_sd =
            crate::proxy::resolve_effective_proxy_for_target(&proxy, Some(&sd_target));
        assert_eq!(
            effective_sd.backend_connect_timeout_ms, 5_000,
            "the HTTP-only fallback must not manufacture a TCP connectTimeout"
        );
        assert_eq!(effective_sd.pool_idle_timeout_seconds, Some(2));
        assert_eq!(effective_sd.pool_http2_max_concurrent_streams, Some(64));
    }

    /// The H3→HTTP bridge's `http1MaxPendingRequests` admission must key by the
    /// DestinationRule POLICY port, not the dial port. For a `targetPort`-remapped
    /// Service (declared port 80 → workload port 8080) the dial port is not a
    /// policy source at all: an explicit `portLevelSettings[{port: 80}]` cap is
    /// invisible under it, and acquiring in a `host|8080|subset` lane while the
    /// H1/H2 frontend acquires in `host|80|subset` lets a cap of N admit 2N
    /// combined.
    #[test]
    fn h3_plain_bridge_pending_admission_keys_the_policy_port() {
        let mut proxy = minimal_proxy();
        proxy.upstream_id = Some("reviews".to_string());
        proxy.dispatch_port_overrides = Some(HashMap::from([(
            80u16,
            crate::config::types::ResolvedPortOverride {
                http1_max_pending_requests: Some(4),
                ..Default::default()
            },
        )]));

        // Declared Service port 80 remapped onto workload port 8080.
        let mut target = target_for_test(8080);
        target.service_port_policy_key = Some(80);

        let policy_port = crate::proxy::dispatch_policy_port_for_target(&proxy, Some(&target));
        assert_eq!(
            policy_port, 80,
            "the bridge's admission port must be the declared Service port"
        );
        assert_eq!(
            crate::proxy::resolve_backend_http1_max_pending_requests(&proxy, policy_port),
            Some(4),
            "an explicit portLevelSettings cap must be visible to the H3 bridge"
        );
        assert_eq!(
            crate::proxy::resolve_backend_http1_max_pending_requests(&proxy, target.port),
            None,
            "fixture guard: the dial port resolves NO cap, so keying by it silently uncaps the bridge"
        );

        // A target with no remapping keys by its own port, and a direct-backend
        // proxy with no selected target keys by `backend_port` — same fallbacks
        // `proxy_to_backend` uses.
        let plain = target_for_test(8443);
        assert_eq!(
            crate::proxy::dispatch_policy_port_for_target(&proxy, Some(&plain)),
            8443
        );
        assert_eq!(
            crate::proxy::dispatch_policy_port_for_target(&proxy, None),
            proxy.backend_port
        );
    }

    /// Count occurrences of a header (lowercase compare) in a built
    /// reqwest `Request`. reqwest header names are already lowercased
    /// by the http crate.
    fn count_header(req: &reqwest::Request, name: &str) -> usize {
        req.headers()
            .iter()
            .filter(|(n, _)| n.as_str().eq_ignore_ascii_case(name))
            .count()
    }

    fn header_value<'a>(req: &'a reqwest::Request, name: &str) -> Option<&'a [u8]> {
        req.headers()
            .iter()
            .find(|(n, _)| n.as_str().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_bytes())
    }

    #[tokio::test]
    async fn h3_cross_protocol_forwarding_uses_effective_request_scheme() {
        let mut state = minimal_proxy_state();
        state.add_forwarded_header = true;
        let proxy = minimal_proxy();
        let client = reqwest::Client::new();
        let headers = HashMap::from([("host".to_string(), "api.example".to_string())]);

        let request = build_plain_request_builder(
            &client,
            &state,
            &proxy,
            reqwest::Method::GET,
            &headers,
            "https://backend.example/path",
            "backend.example",
            443,
            "203.0.113.1",
            "203.0.113.1",
            /* request_is_secure = */ false,
            /* is_early_data = */ false,
            /* grpc_deadline_at = */ None,
        )
        .build()
        .expect("request should build");
        assert_eq!(
            header_value(&request, "x-forwarded-proto"),
            Some(&b"http"[..])
        );
        assert_eq!(
            header_value(&request, "forwarded"),
            Some(&b"for=203.0.113.1;proto=http;host=api.example"[..])
        );

        let grpc_headers = build_h3_grpc_backend_headers(
            &state,
            &headers,
            "203.0.113.1",
            "203.0.113.1",
            /* request_is_secure = */ false,
            /* is_early_data = */ false,
        );
        assert_eq!(
            grpc_headers
                .get("x-forwarded-proto")
                .map(|value| value.as_bytes()),
            Some(&b"http"[..])
        );
        assert_eq!(
            grpc_headers.get("forwarded").map(|value| value.as_bytes()),
            Some(&b"for=203.0.113.1;proto=http;host=api.example"[..])
        );
    }

    #[tokio::test]
    async fn build_plain_request_builder_injects_early_data_header_when_zero_rtt() {
        let state = minimal_proxy_state();
        let proxy = minimal_proxy();
        let client = reqwest::Client::new();

        let mut headers: HashMap<String, String> = HashMap::new();
        headers.insert("user-agent".to_string(), "test-client".to_string());

        let builder = build_plain_request_builder(
            &client,
            &state,
            &proxy,
            reqwest::Method::GET,
            &headers,
            "https://backend.example/path",
            "backend.example",
            443,
            "203.0.113.1",
            "203.0.113.1",
            /* request_is_secure = */ true,
            /* is_early_data = */ true,
            /* grpc_deadline_at = */ None,
        );

        let req = builder.build().expect("request should build");
        assert_eq!(
            header_value(&req, "early-data"),
            Some(&b"1"[..]),
            "RFC 8470 §5.2: Early-Data: 1 must be injected when ctx.is_early_data is true"
        );
        assert_eq!(
            count_header(&req, "early-data"),
            1,
            "exactly one Early-Data header expected"
        );
    }

    #[tokio::test]
    async fn build_plain_request_builder_does_not_inject_early_data_header_for_normal_request() {
        let state = minimal_proxy_state();
        let proxy = minimal_proxy();
        let client = reqwest::Client::new();

        let mut headers: HashMap<String, String> = HashMap::new();
        headers.insert("user-agent".to_string(), "test-client".to_string());

        let builder = build_plain_request_builder(
            &client,
            &state,
            &proxy,
            reqwest::Method::GET,
            &headers,
            "https://backend.example/path",
            "backend.example",
            443,
            "203.0.113.1",
            "203.0.113.1",
            /* request_is_secure = */ true,
            /* is_early_data = */ false,
            /* grpc_deadline_at = */ None,
        );

        let req = builder.build().expect("request should build");
        assert_eq!(
            count_header(&req, "early-data"),
            0,
            "Early-Data must NOT be injected when the request is not 0-RTT"
        );
    }

    #[tokio::test]
    async fn build_plain_request_builder_strips_client_supplied_early_data_when_zero_rtt() {
        // RFC 8470 §5.2: clients never set Early-Data; only intermediaries
        // do. The gateway must strip and re-inject so the value is
        // authoritative regardless of what the client sent.
        let state = minimal_proxy_state();
        let proxy = minimal_proxy();
        let client = reqwest::Client::new();

        let mut headers: HashMap<String, String> = HashMap::new();
        headers.insert("early-data".to_string(), "0".to_string());

        let builder = build_plain_request_builder(
            &client,
            &state,
            &proxy,
            reqwest::Method::GET,
            &headers,
            "https://backend.example/path",
            "backend.example",
            443,
            "203.0.113.1",
            "203.0.113.1",
            /* request_is_secure = */ true,
            /* is_early_data = */ true,
            /* grpc_deadline_at = */ None,
        );

        let req = builder.build().expect("request should build");
        assert_eq!(
            count_header(&req, "early-data"),
            1,
            "client-supplied Early-Data must not duplicate or survive — \
             expected exactly one Early-Data: 1 from the gateway"
        );
        assert_eq!(
            header_value(&req, "early-data"),
            Some(&b"1"[..]),
            "client's `0` must be replaced with the gateway's `1`"
        );
    }

    #[tokio::test]
    async fn build_plain_request_builder_strips_client_supplied_early_data_when_not_zero_rtt() {
        // Even when is_early_data is false, the gateway must strip a
        // client-supplied Early-Data header. A bogus client cannot
        // trick the backend into believing the request was 0-RTT.
        let state = minimal_proxy_state();
        let proxy = minimal_proxy();
        let client = reqwest::Client::new();

        let mut headers: HashMap<String, String> = HashMap::new();
        headers.insert("early-data".to_string(), "1".to_string());

        let builder = build_plain_request_builder(
            &client,
            &state,
            &proxy,
            reqwest::Method::GET,
            &headers,
            "https://backend.example/path",
            "backend.example",
            443,
            "203.0.113.1",
            "203.0.113.1",
            /* request_is_secure = */ true,
            /* is_early_data = */ false,
            /* grpc_deadline_at = */ None,
        );

        let req = builder.build().expect("request should build");
        assert_eq!(
            count_header(&req, "early-data"),
            0,
            "client-supplied Early-Data must be stripped, and no value \
             injected when is_early_data == false"
        );
    }

    /// H1/H2/H3 XFF parity on the cross-protocol bridge: drop a spoofed
    /// inbound chain from an untrusted peer, append the QUIC peer to a
    /// trusted inbound chain, and seed a generated chain with the resolved
    /// client when it differs from the peer (real-IP-header deployments).
    /// See `proxy::build_xff_value`.
    #[tokio::test]
    async fn build_plain_request_builder_xff_appends_peer_and_seeds_resolved_client() {
        let untrusted_state = minimal_proxy_state();
        let mut trusted_state = minimal_proxy_state();
        trusted_state.trusted_proxies = Arc::new(
            crate::proxy::client_ip::TrustedProxies::parse_strict("10.0.0.7", "test")
                .expect("valid trusted proxy list"),
        );
        let proxy = minimal_proxy();
        let client = reqwest::Client::new();

        // Untrusted peer (default empty trust list): spoofed inbound XFF
        // and X-Real-IP must not reach the backend.
        let mut headers: HashMap<String, String> = HashMap::new();
        headers.insert("x-forwarded-for".to_string(), "198.51.100.7".to_string());
        headers.insert("x-real-ip".to_string(), "8.8.8.8".to_string());
        let req = build_plain_request_builder(
            &client,
            &untrusted_state,
            &proxy,
            reqwest::Method::GET,
            &headers,
            "https://backend.example/path",
            "backend.example",
            443,
            "203.0.113.1",
            "203.0.113.1",
            true,
            false,
            None,
        )
        .build()
        .expect("request should build");
        assert_eq!(
            header_value(&req, "x-forwarded-for"),
            Some(&b"203.0.113.1"[..]),
            "untrusted inbound XFF must be dropped; outbound is the QUIC peer"
        );
        assert_eq!(
            count_header(&req, "x-real-ip"),
            0,
            "untrusted X-Real-IP must not reach the H3→H1/H2 backend"
        );

        let grpc_headers = build_h3_grpc_backend_headers(
            &untrusted_state,
            &headers,
            "203.0.113.1",
            "203.0.113.1",
            true,
            false,
        );
        assert_eq!(
            grpc_headers
                .get("x-forwarded-for")
                .map(|value| value.as_bytes()),
            Some(&b"203.0.113.1"[..]),
            "untrusted inbound XFF must be dropped on the H3→gRPC path"
        );
        assert!(
            grpc_headers.get("x-real-ip").is_none(),
            "untrusted X-Real-IP must not reach the H3→gRPC backend"
        );

        // Trusted LB sent a multi-hop XFF chain that seeding cannot fake.
        let mut headers: HashMap<String, String> = HashMap::new();
        headers.insert(
            "x-forwarded-for".to_string(),
            "1.1.1.1, 198.51.100.7".to_string(),
        );
        headers.insert("x-real-ip".to_string(), "1.1.1.1".to_string());
        let req = build_plain_request_builder(
            &client,
            &trusted_state,
            &proxy,
            reqwest::Method::GET,
            &headers,
            "https://backend.example/path",
            "backend.example",
            443,
            "198.51.100.7", // resolved client (already in the chain)
            "10.0.0.7",     // immediate QUIC peer (the LB)
            true,
            false,
            None,
        )
        .build()
        .expect("request should build");
        assert_eq!(
            header_value(&req, "x-forwarded-for"),
            Some(&b"1.1.1.1, 198.51.100.7, 10.0.0.7"[..]),
            "trusted inbound chain + appended QUIC peer; resolved client must not duplicate"
        );
        assert_eq!(
            header_value(&req, "x-real-ip"),
            Some(&b"1.1.1.1"[..]),
            "trusted X-Real-IP must still reach the backend"
        );

        let grpc_headers = build_h3_grpc_backend_headers(
            &trusted_state,
            &headers,
            "198.51.100.7",
            "10.0.0.7",
            true,
            false,
        );
        assert_eq!(
            grpc_headers
                .get("x-forwarded-for")
                .map(|value| value.as_bytes()),
            Some(&b"1.1.1.1, 198.51.100.7, 10.0.0.7"[..]),
            "trusted inbound chain must reach the H3→gRPC backend"
        );
        assert_eq!(
            grpc_headers.get("x-real-ip").map(|value| value.as_bytes()),
            Some(&b"1.1.1.1"[..]),
            "trusted X-Real-IP must still reach the H3→gRPC backend"
        );

        // Trusted LB sent only a real-IP header (no XFF): seed with the
        // resolved client, then the peer.
        let headers: HashMap<String, String> = HashMap::new();
        let req = build_plain_request_builder(
            &client,
            &trusted_state,
            &proxy,
            reqwest::Method::GET,
            &headers,
            "https://backend.example/path",
            "backend.example",
            443,
            "203.0.113.9", // resolved from FERRUM_REAL_IP_HEADER
            "10.0.0.7",    // immediate QUIC peer (the LB)
            true,
            false,
            None,
        )
        .build()
        .expect("request should build");
        assert_eq!(
            header_value(&req, "x-forwarded-for"),
            Some(&b"203.0.113.9, 10.0.0.7"[..]),
            "generated chain must carry the resolved real client before the peer"
        );

        // Trusted peer fell back to its own address (e.g. non-UTF-8 trailing
        // XFF line dropped during header materialization): replace the
        // surviving inbound chain with the peer alone on both H3→H1/H2 and
        // H3→gRPC paths (issue #7547).
        let mut fallback_headers: HashMap<String, String> = HashMap::new();
        fallback_headers.insert("x-forwarded-for".to_string(), "203.0.113.7".to_string());
        let req = build_plain_request_builder(
            &client,
            &trusted_state,
            &proxy,
            reqwest::Method::GET,
            &fallback_headers,
            "https://backend.example/path",
            "backend.example",
            443,
            "10.0.0.7",
            "10.0.0.7",
            true,
            false,
            None,
        )
        .build()
        .expect("request should build");
        assert_eq!(
            header_value(&req, "x-forwarded-for"),
            Some(&b"10.0.0.7"[..]),
            "fallback to peer must replace a disagreeing inbound XFF chain on H3→H1/H2"
        );
        let grpc_fallback_headers = build_h3_grpc_backend_headers(
            &trusted_state,
            &fallback_headers,
            "10.0.0.7",
            "10.0.0.7",
            true,
            false,
        );
        assert_eq!(
            grpc_fallback_headers
                .get("x-forwarded-for")
                .map(|value| value.as_bytes()),
            Some(&b"10.0.0.7"[..]),
            "fallback to peer must replace a disagreeing inbound XFF chain on H3→gRPC"
        );

        // Final H3→gRPC merge view (`merge_proxy_headers_for_prebuilt_h3_grpc`)
        // must preserve a reconciled XFF containing valid UTF-8 obs-text so the
        // authoritative removal pass in `merge_proxy_headers_and_strip_for_grpc`
        // does not drop XFF on the wire (issue #7547).
        let mut obs_headers: HashMap<String, String> = HashMap::new();
        obs_headers.insert(
            "x-forwarded-for".to_string(),
            "\u{00e9}, 203.0.113.50".to_string(),
        );
        let mut prebuilt_obs = build_h3_grpc_backend_headers(
            &trusted_state,
            &obs_headers,
            "203.0.113.50",
            "10.0.0.7",
            true,
            false,
        );
        let merged_view =
            super::merge_proxy_headers_for_prebuilt_h3_grpc(&prebuilt_obs, &obs_headers);
        crate::proxy::headers::merge_proxy_headers_and_strip_for_grpc(
            &mut prebuilt_obs,
            &merged_view,
        );
        assert_eq!(
            prebuilt_obs
                .get("x-forwarded-for")
                .map(http::HeaderValue::as_bytes),
            Some("\u{00e9}, 203.0.113.50, 10.0.0.7".as_bytes()),
            "H3→gRPC final merge must preserve reconciled UTF-8 obs-text XFF"
        );

        // Direct client (no proxy in front): client == peer, single entry.
        let req = build_plain_request_builder(
            &client,
            &untrusted_state,
            &proxy,
            reqwest::Method::GET,
            &headers,
            "https://backend.example/path",
            "backend.example",
            443,
            "203.0.113.1",
            "203.0.113.1",
            true,
            false,
            None,
        )
        .build()
        .expect("request should build");
        assert_eq!(
            header_value(&req, "x-forwarded-for"),
            Some(&b"203.0.113.1"[..]),
            "direct connections must not duplicate the peer"
        );
    }

    #[test]
    fn h3_cross_protocol_grpc_initial_dispatch_does_not_clone_without_retry() {
        let src = include_str!("cross_protocol.rs");
        assert!(
            src.contains(
                "let (initial_hmap, initial_body, retry_hmap, retry_body) = if grpc_has_retry"
            ),
            "retry replay buffers must be split from the initial dispatch inputs"
        );
        assert!(
            src.contains(
                "proxy_grpc_request_from_bytes(\n\
                 \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20hyper_method.clone(),\n\
                 \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20initial_hmap,\n\
                 \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20initial_body,\n\
                 \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20crate::plugins::grpc_web::staged_request_trailers(&ctx.grpc_web_request_trailers)\n\
                 \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20.or_else(|| peeked_native_trailers.clone()),\n\
                 \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20grpc_dispatch_proxy,"
            ),
            "initial gRPC dispatch must move the prepared headers/body and use the \
             target-effective backend connection proxy"
        );
        assert!(
            src.contains("let grpc_connection_proxy =\n\
                 \x20\x20\x20\x20\x20\x20\x20\x20crate::proxy::resolve_backend_connection_proxy_for_target(proxy, current_target.as_deref());"),
            "initial gRPC dispatch must resolve the backend connection proxy for the current target"
        );
        let forbidden_retry_hmap = ["retry_hmap", ".expect("].concat();
        let forbidden_retry_body = ["retry_body", ".expect("].concat();
        assert!(
            !src.contains(&forbidden_retry_hmap) && !src.contains(&forbidden_retry_body),
            "H3 gRPC retry replay buffers must not use panic-based extraction"
        );
    }

    /// Regression guard: the streaming-request gRPC bridge must forward the H3
    /// request body to the backend via the channel-backed streaming entry
    /// (`proxy_grpc_request_streaming_channel`) over a `split()` send/recv pair
    /// — NOT buffer it first via `drain_h3_body`. Request buffering is exactly
    /// the gap this path closes: client-streaming / bidi RPCs need the request
    /// DATA to reach the backend before the client half-closes.
    #[test]
    fn h3_grpc_streaming_dispatch_uses_channel_not_drain() {
        let src = include_str!("cross_protocol.rs");
        let start = src
            .find("pub(crate) async fn dispatch_grpc_streaming")
            .expect("dispatch_grpc_streaming not found");
        let tail = &src[start..];
        // Bound the search to the function body (up to the next free fn).
        let end = tail
            .find("\nasync fn apply_buffered_plain_plugin_reject")
            .expect("end of dispatch_grpc_streaming not found");
        let body = &tail[..end];

        assert!(
            body.contains("proxy_grpc_request_streaming_channel("),
            "dispatch_grpc_streaming must dispatch via the channel-backed streaming entry"
        );
        assert!(
            body.contains("let grpc_connection_proxy =\n\
                 \x20\x20\x20\x20\x20\x20\x20\x20crate::proxy::resolve_backend_connection_proxy_for_target(proxy, current_target.as_deref());"),
            "dispatch_grpc_streaming must resolve the backend connection proxy for the selected target"
        );
        assert!(
            body.contains(
                "proxy_grpc_request_streaming_channel(\n\
                 \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20hyper_method,\n\
                 \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20hmap,\n\
                 \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20rx,\n\
                 \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20grpc_dispatch_proxy,"
            ),
            "dispatch_grpc_streaming must pass the selected-target effective proxy to the gRPC pool"
        );
        assert!(
            body.contains("&mut held_frontend_grpc_upload"),
            "dispatch_grpc_streaming must retain unread uploads across pre-wire failures (#2057)"
        );
        assert!(
            body.contains("stream.split()"),
            "dispatch_grpc_streaming must split the QUIC stream for concurrent upload + response"
        );
        assert!(
            !body.contains("drain_h3_body"),
            "regression: dispatch_grpc_streaming must NOT buffer the request via drain_h3_body — \
             that reintroduces the client-streaming/bidi stall this path fixes"
        );
        assert!(
            !body.contains("proxy_grpc_request_from_bytes"),
            "regression: the streaming path must not fall back to the buffered-bytes dispatch"
        );
    }

    /// Regression guard (codex P2): an oversized CLIENT upload on the streaming
    /// path must be recorded as a client-side terminal (`RequestBodyTooLarge`),
    /// not a synthetic backend 502, so it can never trip the circuit breaker or
    /// shrink adaptive concurrency for a healthy backend.
    #[test]
    fn h3_grpc_streaming_request_overflow_is_client_side_not_backend_fault() {
        let src = include_str!("cross_protocol.rs");
        let start = src
            .find("pub(crate) async fn dispatch_grpc_streaming")
            .expect("dispatch_grpc_streaming not found");
        let tail = &src[start..];
        let end = tail
            .find("\nasync fn apply_buffered_plain_plugin_reject")
            .expect("end of dispatch_grpc_streaming not found");
        let body = &tail[..end];
        assert!(
            body.contains("ErrorClass::RequestBodyTooLarge"),
            "request-size overflow on the streaming path must classify as \
             RequestBodyTooLarge (client-side, neutralized by client_side_no_backend_signal) \
             so it trains neither backend health nor adaptive concurrency"
        );
        // A frontend upload abort must be recorded as a client disconnect, not a
        // backend fault (codex P2).
        assert!(
            body.contains("ErrorClass::ClientDisconnect"),
            "a frontend upload abort on the streaming path must classify as \
             ClientDisconnect so a client reset cannot poison backend health"
        );
    }

    /// Regression guard (codex P1): the request-body pump's channel send must be
    /// cancellable via the shutdown signal. A bare `tx.send(...).await` outside
    /// the `select!` lets a bidi backend that stops polling the request body while
    /// the bounded channel is full hang `pump.await` (and the request task) forever.
    #[test]
    fn h3_grpc_streaming_pump_send_is_shutdown_cancellable() {
        let src = include_str!("cross_protocol.rs");
        let start = src
            .find("pub(crate) async fn dispatch_grpc_streaming")
            .expect("dispatch_grpc_streaming not found");
        let tail = &src[start..];
        let end = tail
            .find("\nasync fn apply_buffered_plain_plugin_reject")
            .expect("end of dispatch_grpc_streaming not found");
        let body = &tail[..end];
        assert!(
            !body.contains("tx.send(Ok(body_bytes)).await"),
            "regression: the pump's data send is a bare await — it must be cancellable \
             via pump_shutdown or `pump.await` can hang on a full channel"
        );
        assert!(
            body.contains("res = tx.send(Ok(http_body::Frame::data(body_bytes))) => res"),
            "the pump's data send must be a cancellable select arm racing pump_shutdown"
        );
        assert!(
            body.contains("result = recv_half.recv_trailers() => result"),
            "the pump must forward H3 request trailers after request DATA EOF"
        );
        assert!(
            body.contains("sanitize_backend_request_trailers(&mut trailers)"),
            "H3-to-H2 request trailers must pass through the shared backend-trailer sanitizer"
        );
    }

    /// Regression guard: the H3 gRPC dispatch must forward gateway-trusted
    /// consumer identity and geo assertions to the backend WITHOUT wiping the
    /// prebuilt application headers. The shared gRPC core's
    /// `merge_proxy_headers_and_strip_for_grpc` treats absent proxy_headers keys
    /// as removals, so both the buffered and streaming paths must pass
    /// `merge_proxy_headers_for_prebuilt_h3_grpc` (prebuilt fold + assertions),
    /// never assertions alone or an empty map.
    #[test]
    fn h3_grpc_dispatch_preserves_trusted_plugin_assertions() {
        let src = include_str!("cross_protocol.rs");
        assert!(
            src.contains("fn trusted_plugin_assertion_proxy_headers"),
            "the trusted-assertion extraction helper must exist"
        );
        assert!(
            src.contains("fn merge_proxy_headers_for_prebuilt_h3_grpc"),
            "prebuilt H3 gRPC dispatch must fold the finalized HeaderMap into the merge view"
        );
        assert!(
            src.contains("merge_proxy_headers_for_prebuilt_h3_grpc(&initial_hmap, proxy_headers)"),
            "buffered H3 gRPC dispatch must use the prebuilt merge view"
        );
        assert!(
            src.contains("merge_proxy_headers_for_prebuilt_h3_grpc(&hmap, proxy_headers)"),
            "streaming H3 gRPC dispatch must use the prebuilt merge view"
        );
        // Build the forbidden pattern from parts so this assertion's own source
        // text does not trip the `include_str!` self-scan.
        let forbidden_empty = ["let empty", "_proxy_headers"].concat();
        assert!(
            !src.contains(&forbidden_empty),
            "regression: an H3 gRPC dispatch declares an empty proxy_headers map for the \
             gRPC core, whose merge would then DROP finalized application headers and \
             trusted x-consumer-* / x-geo-country assertions"
        );
        let forbidden_assertions_only = [
            "let trusted_assertion_headers = trusted_plugin",
            "_assertion_proxy_headers",
        ]
        .concat();
        assert!(
            !src.contains(&forbidden_assertions_only),
            "regression: passing assertions alone to the gRPC core merge wipes \
             prebuilt content-type / metadata under authoritative-removal semantics"
        );
    }

    /// The H3 server and plugins may materialise trusted assertions with
    /// capitalised names, so extraction must match case-insensitively.
    #[test]
    fn trusted_plugin_assertion_headers_match_case_insensitively() {
        let mut proxy_headers = HashMap::new();
        proxy_headers.insert("X-Consumer-Username".to_string(), "alice".to_string());
        proxy_headers.insert("X-Consumer-Custom-Id".to_string(), "cid-1".to_string());
        proxy_headers.insert("X-Geo-Country".to_string(), "SE".to_string());
        proxy_headers.insert("x-forwarded-for".to_string(), "1.2.3.4".to_string());

        let assertions = super::trusted_plugin_assertion_proxy_headers(&proxy_headers);

        assert_eq!(
            assertions.get("x-consumer-username").map(String::as_str),
            Some("alice"),
            "capitalised X-Consumer-Username must be matched case-insensitively"
        );
        assert_eq!(
            assertions.get("x-consumer-custom-id").map(String::as_str),
            Some("cid-1")
        );
        assert_eq!(
            assertions.get("x-geo-country").map(String::as_str),
            Some("SE")
        );
        assert!(
            !assertions.contains_key("x-forwarded-for"),
            "only reserved plugin assertions are extracted"
        );
        assert_eq!(assertions.len(), 3);
    }

    #[test]
    fn trusted_plugin_assertion_headers_empty_without_assertions() {
        // No resolved assertion: the merge strips client-forged values and
        // re-adds nothing, preserving the spoof protection.
        let mut proxy_headers = HashMap::new();
        proxy_headers.insert("host".to_string(), "example.test".to_string());
        assert!(super::trusted_plugin_assertion_proxy_headers(&proxy_headers).is_empty());
    }

    #[test]
    fn prebuilt_h3_grpc_merge_view_keeps_content_type_and_assertions() {
        let mut prebuilt = HeaderMap::new();
        prebuilt.insert(
            hyper::header::CONTENT_TYPE,
            "application/grpc".parse().unwrap(),
        );
        prebuilt.append("x-repeated", "one".parse().unwrap());
        prebuilt.append("x-repeated", "two".parse().unwrap());
        prebuilt.insert("x-consumer-username", "forged-client".parse().unwrap());
        let mut proxy_headers = HashMap::new();
        proxy_headers.insert("content-type".to_string(), "application/grpc".to_string());
        proxy_headers.insert("X-Consumer-Username".to_string(), "alice".to_string());
        proxy_headers.insert("grpc-encoding".to_string(), "gzip".to_string());

        let view = super::merge_proxy_headers_for_prebuilt_h3_grpc(&prebuilt, &proxy_headers);

        assert_eq!(
            view.get("content-type").map(String::as_str),
            Some("application/grpc")
        );
        assert_eq!(
            view.get("x-repeated").map(String::as_str),
            Some("one, two"),
            "unchanged repeated metadata must fold with the materialization separator"
        );
        assert_eq!(
            view.get("x-consumer-username").map(String::as_str),
            Some("alice"),
            "gateway-verified assertion must replace any client-forged base value"
        );
        assert!(
            !view.contains_key("grpc-encoding"),
            "headers absent from the prebuilt map must not be resurrected from the plugin map"
        );

        let mut merged = prebuilt.clone();
        crate::proxy::headers::merge_proxy_headers_and_strip_for_grpc(&mut merged, &view);
        assert_eq!(
            merged
                .get(hyper::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/grpc")
        );
        assert_eq!(
            merged
                .get_all("x-repeated")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect::<Vec<_>>(),
            vec!["one", "two"]
        );
        assert_eq!(
            merged
                .get("x-consumer-username")
                .and_then(|v| v.to_str().ok()),
            Some("alice")
        );
        assert_eq!(
            merged.get(hyper::header::TE).and_then(|v| v.to_str().ok()),
            Some("trailers")
        );
    }

    #[test]
    fn assertion_only_merge_view_would_wipe_prebuilt_content_type() {
        // Documents the failure mode this PR repairs: assertions-only overlay
        // under authoritative-removal semantics clears finalized application
        // headers from the prebuilt H3 gRPC map.
        let mut prebuilt = HeaderMap::new();
        prebuilt.insert(
            hyper::header::CONTENT_TYPE,
            "application/grpc".parse().unwrap(),
        );
        let assertions = HashMap::new();
        let mut wiped = prebuilt.clone();
        crate::proxy::headers::merge_proxy_headers_and_strip_for_grpc(&mut wiped, &assertions);
        assert!(
            wiped.get(hyper::header::CONTENT_TYPE).is_none(),
            "assertions-only merge must not be used for prebuilt H3 gRPC headers"
        );
    }

    /// Regression guard (codex P2): a late client-upload overflow on the streaming
    /// path must abort the H3 response rather than forward the backend's
    /// (possibly successful) gRPC status to the client.
    #[test]
    fn h3_grpc_streaming_late_overflow_aborts_response() {
        let src = include_str!("cross_protocol.rs");
        let start = src
            .find("async fn handle_h3_grpc_streaming_response")
            .expect("handle_h3_grpc_streaming_response not found");
        let tail = &src[start..];
        let end = tail
            .find("\n#[allow(clippy::too_many_arguments)]\nasync fn dispatch_grpc<S>")
            .expect("end of handle_h3_grpc_streaming_response not found");
        let body = &tail[..end];
        assert!(
            body.contains("if request_overflowed_late {")
                && body.contains("abort_response_stream(stream)"),
            "a late request overflow must RST the response (abort_response_stream) \
             instead of forwarding the backend's success trailer"
        );
    }

    /// Regression guard: the H3 server must route streaming-safe gRPC requests
    /// (gRPC flavor + `can_stream_request_body`) to the streaming-request bridge
    /// rather than the buffering `cross_protocol::run`. `can_stream_request_body`
    /// already excludes retry / request-body plugins / response buffering / a
    /// pre-buffered body, so this gate is exactly the streaming-safe set.
    #[test]
    fn h3_server_routes_streaming_safe_grpc_to_streaming_dispatch() {
        let src = include_str!("server.rs");
        assert!(
            src.contains(
                "matches!(backend_http_flavor, HttpFlavor::Grpc) && can_stream_request_body"
            ),
            "H3 server must gate the streaming gRPC bridge on flavor + can_stream_request_body"
        );
        // The relay is constructed out of line and boxed so it is not a frame
        // slot in `handle_h3_request` (see `boxed_dispatch_grpc_streaming`).
        assert!(
            src.contains("cross_protocol::boxed_dispatch_grpc_streaming("),
            "H3 server must dispatch streaming-safe gRPC through boxed_dispatch_grpc_streaming"
        );
    }

    /// Retry-enabled H3-to-HTTP dispatch must pass the marked response decision
    /// context used by the H1/H2 path. Passing `None` here pins an MCP SSE
    /// response to buffering until EOF even though every active plugin permits
    /// header-time release.
    #[test]
    fn h3_plain_retry_response_refinement_uses_retry_context() {
        let src = include_str!("cross_protocol.rs");
        let start = src
            .find("async fn dispatch_plain<S>")
            .expect("dispatch_plain not found");
        let tail = &src[start..];
        let end = tail
            .find("\n#[allow(clippy::too_many_arguments)]\nasync fn dispatch_grpc<S>")
            .expect("end of dispatch_plain not found");
        let dispatch = &tail[..end];
        assert!(
            dispatch
                .contains("PlainBridgeBodySource::Reqwest(_) => plain_bridge_buffers_response(",),
            "H3 plain dispatch must refine a live response through the shared decision"
        );

        // The shared decision also gates the retry loop's in-attempt
        // collection (#5738), so both sites refine under the same context.
        let start = src
            .find("fn plain_bridge_buffers_response(")
            .expect("plain_bridge_buffers_response not found");
        let tail = &src[start..];
        let end = tail
            .find("\n}\n")
            .expect("end of refinement helper not found");
        let body = &tail[..end];

        assert!(
            body.contains("crate::proxy::retry_response_decision_context(ctx)"),
            "retry-enabled H3 plain dispatch must construct the shared marked context"
        );
        assert!(
            body.contains("let response_decision_ctx = retry_ctx.as_ref().unwrap_or(ctx)"),
            "H3 plain dispatch must select the marked retry context after response headers"
        );
        assert!(
            body.contains("Some(response_decision_ctx)"),
            "H3 plain response refinement must receive the marked retry context"
        );
        assert!(
            !body.contains("if has_retry { None } else { Some(ctx) }"),
            "retry-enabled H3 plain dispatch must not suppress content-type refinement"
        );
    }

    #[test]
    fn h3_plain_grpc_web_pass_through_uses_the_absolute_rpc_deadline() {
        let server = include_str!("server.rs");
        assert!(server.contains("deadline_bound_grpc_web_pass_through"));

        let src = include_str!("cross_protocol.rs");
        let start = src
            .find("async fn dispatch_plain<S>")
            .expect("dispatch_plain not found");
        let tail = &src[start..];
        let end = tail
            .find("\n#[allow(clippy::too_many_arguments)]\nasync fn dispatch_grpc<S>")
            .expect("end of dispatch_plain not found");
        let body = &tail[..end];

        for required in [
            "mut grpc_web_deadline_at",
            "build_plain_request_builder(",
            "tokio::time::sleep(delay)",
            "collect_reqwest_response_body_with_limit(",
            "stream_response",
            "await_response_write_before_deadline(",
            "write_plain_grpc_web_client_deadline(",
            "append_plain_grpc_web_client_deadline(",
        ] {
            assert!(
                body.contains(required),
                "missing deadline guard: {required}"
            );
        }
    }

    /// #5824: the plain bridge's pooled-client failure terminal, driven over a
    /// real loopback HTTP/3 request stream through the test-only acquire fault.
    mod pool_client_failure_terminal {
        use std::collections::HashMap;
        use std::net::{Ipv4Addr, SocketAddr};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};

        use async_trait::async_trait;
        use bytes::{Buf, Bytes};
        use http::StatusCode;
        use rustls::pki_types::pem::PemObject;

        use super::{minimal_proxy, minimal_proxy_state};
        use crate::config::types::Proxy;
        use crate::http3::cross_protocol::{
            CrossProtocolOutcome, get_cross_protocol_client, pool_client_fault,
        };
        use crate::http3::frontend_stream::{H3FrontendConnection, H3FrontendStream};
        use crate::plugins::{Plugin, PluginResult, RequestContext};
        use crate::proxy::ProxyState;

        type ServerStream = h3::server::RequestStream<H3FrontendStream, Bytes>;
        pub(super) type ClientStream =
            h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

        /// One HTTP/3 request on loopback: the gateway-side stream the bridge
        /// answers on, and the client stream that reads the answer.
        pub(super) struct H3Exchange {
            pub(super) server_stream: ServerStream,
            pub(super) client_stream: ClientStream,
            // Held so both connections stay open for the exchange.
            _server_connection: h3::server::Connection<H3FrontendConnection, Bytes>,
            _send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
            _endpoints: (quinn::Endpoint, quinn::Endpoint),
            client_driver: tokio::task::JoinHandle<()>,
        }

        impl Drop for H3Exchange {
            fn drop(&mut self) {
                self.client_driver.abort();
            }
        }

        /// Open a loopback HTTP/3 connection and send one bodyless POST.
        pub(super) async fn h3_exchange(content_type: &str) -> H3Exchange {
            h3_exchange_with_fin(content_type, true).await
        }

        /// Open a loopback HTTP/3 connection and send one POST, optionally
        /// leaving the request stream open (no FIN) for stalled-upload tests.
        async fn h3_exchange_with_fin(content_type: &str, finish_request: bool) -> H3Exchange {
            let _ = crate::fips::base_crypto_provider().install_default();
            let key_pair =
                rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key pair");
            let params =
                rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("cert params");
            let cert = params.self_signed(&key_pair).expect("self-sign cert");
            let cert_pem = cert.pem();
            let cert_der = rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .next()
                .expect("one certificate")
                .expect("read certificate");
            let key_pem = key_pair.serialize_pem();
            let key_der = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
                .expect("read private key");

            let mut server_crypto = rustls::ServerConfig::builder_with_provider(
                std::sync::Arc::new(crate::fips::base_crypto_provider()),
            )
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 is supported")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .expect("server TLS config");
            server_crypto.alpn_protocols = vec![b"h3".to_vec()];
            let quic_server = quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto)
                .expect("QUIC server config");
            let server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
            let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
            // `Endpoint::server`/`client` are gated on quinn's non-FIPS crypto
            // features, so build the endpoints explicitly (as the listener does).
            let runtime = quinn::default_runtime().expect("tokio runtime");
            let server_socket = std::net::UdpSocket::bind(loopback).expect("bind server");
            server_socket
                .set_nonblocking(true)
                .expect("nonblocking server socket");
            let server = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(server_config),
                server_socket,
                Arc::clone(&runtime),
            )
            .expect("server endpoint");
            let server_addr = server.local_addr().expect("server address");

            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert_der).expect("trust the certificate");
            let mut client_crypto = rustls::ClientConfig::builder_with_provider(
                std::sync::Arc::new(crate::fips::base_crypto_provider()),
            )
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 is supported")
            .with_root_certificates(roots)
            .with_no_client_auth();
            client_crypto.alpn_protocols = vec![b"h3".to_vec()];
            let quic_client = quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto)
                .expect("QUIC client config");
            let client_socket = std::net::UdpSocket::bind(loopback).expect("bind client");
            client_socket
                .set_nonblocking(true)
                .expect("nonblocking client socket");
            let mut client = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                None,
                client_socket,
                runtime,
            )
            .expect("client endpoint");
            client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client)));

            let accept_endpoint = server.clone();
            let accept = tokio::spawn(async move {
                let connection = accept_endpoint
                    .accept()
                    .await
                    .expect("incoming connection")
                    .await
                    .expect("server handshake");
                let mut server_connection: h3::server::Connection<H3FrontendConnection, Bytes> =
                    h3::server::builder()
                        .build(H3FrontendConnection::new(connection, 0))
                        .await
                        .expect("h3 server");
                let resolver = server_connection
                    .accept()
                    .await
                    .expect("accept request")
                    .expect("one request");
                let (_request, stream) = resolver.resolve_request().await.expect("request head");
                (server_connection, stream)
            });

            let connection = client
                .connect(server_addr, "localhost")
                .expect("client connect")
                .await
                .expect("client handshake");
            let (mut driver, mut send_request) =
                h3::client::new(h3_quinn::Connection::new(connection))
                    .await
                    .expect("h3 client");
            let client_driver = tokio::spawn(async move {
                let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            });
            let request = http::Request::builder()
                .method(http::Method::POST)
                .uri("https://localhost/echo.Echo/Unary")
                .header("content-type", content_type)
                .body(())
                .expect("request head");
            let mut client_stream = send_request
                .send_request(request)
                .await
                .expect("send request");
            if finish_request {
                client_stream.finish().await.expect("finish request");
            }
            let (server_connection, server_stream) = accept.await.expect("server task");

            H3Exchange {
                server_stream,
                client_stream,
                _server_connection: server_connection,
                _send_request: send_request,
                _endpoints: (server, client),
                client_driver,
            }
        }

        /// The response head and body the client reads.
        async fn read_response(stream: &mut ClientStream) -> (http::Response<()>, Vec<u8>) {
            let response = stream.recv_response().await.expect("response head");
            let mut body = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.expect("response body") {
                let len = chunk.remaining();
                body.extend_from_slice(&chunk.copy_to_bytes(len));
            }
            (response, body)
        }

        fn gateway_tokens(response: &http::Response<()>) -> Vec<&str> {
            response
                .headers()
                .get_all("x-gateway-error")
                .iter()
                .filter_map(|value| value.to_str().ok())
                .collect()
        }

        /// Acquire `proxy`'s pooled client with the fault armed, and return
        /// the outcome of the terminal written on `stream`.
        async fn fail_pool_client_acquire(
            state: &ProxyState,
            proxy: &Proxy,
            stream: &mut ServerStream,
            plugins: &[Arc<dyn Plugin>],
            ctx: &mut RequestContext,
        ) -> CrossProtocolOutcome {
            let _fault = pool_client_fault::Armed::new(&proxy.id);
            let epoch = state.request_epoch.load();
            let mut permits = None;
            let result = get_cross_protocol_client(
                state,
                proxy,
                &epoch,
                None,
                None,
                None,
                &crate::proxy::HalfOpenProbeGuard::none(),
                Instant::now(),
                &mut permits,
                Duration::ZERO,
                stream,
                plugins,
                ctx,
                None,
            )
            .await
            .expect("the terminal is written");
            let Err(outcome) = result else {
                panic!("the injected fault must fail the pooled-client acquire");
            };
            outcome
        }

        /// An `after_proxy` hook that records whether the gateway token was
        /// already on the terminal it decorates, then authors its own.
        struct GatewayTokenProbe {
            ran: Arc<AtomicBool>,
            saw_token: Arc<AtomicBool>,
        }

        #[async_trait]
        impl Plugin for GatewayTokenProbe {
            fn name(&self) -> &str {
                "gateway_token_probe"
            }

            fn applies_after_proxy_on_reject(&self) -> bool {
                true
            }

            async fn after_proxy(
                &self,
                _ctx: &mut RequestContext,
                _response_status: u16,
                response_headers: &mut HashMap<String, String>,
            ) -> PluginResult {
                self.ran.store(true, Ordering::Release);
                let saw_token = response_headers
                    .keys()
                    .any(|name| name.eq_ignore_ascii_case("x-gateway-error"));
                self.saw_token.store(saw_token, Ordering::Release);
                response_headers.insert("x-gateway-error".to_string(), "spoofed".to_string());
                PluginResult::Continue
            }
        }

        fn probe() -> (Vec<Arc<dyn Plugin>>, Arc<AtomicBool>, Arc<AtomicBool>) {
            let ran = Arc::new(AtomicBool::new(false));
            let saw_token = Arc::new(AtomicBool::new(false));
            let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(GatewayTokenProbe {
                ran: Arc::clone(&ran),
                saw_token: Arc::clone(&saw_token),
            })];
            (plugins, ran, saw_token)
        }

        /// A gRPC-Web client's pool-failure `502` is a gateway error terminal:
        /// the hooks decorate it without seeing the token, and the terminal
        /// then carries exactly the `connection_failure` token, whatever a hook
        /// wrote, with the `502` as gRPC `UNAVAILABLE` in its trailer frame.
        #[tokio::test]
        async fn grpc_web_pool_client_failure_writes_the_token_after_the_hooks() {
            let state = minimal_proxy_state();
            let mut proxy = minimal_proxy();
            proxy.id = "h3-pool-client-fault-grpc-web".to_string();
            let (plugins, ran, saw_token) = probe();
            let mut ctx = RequestContext::new(
                "127.0.0.1".to_string(),
                "POST".to_string(),
                "/echo.Echo/Unary".to_string(),
            );
            crate::plugins::grpc_web::retain_negotiated_response_content_type(
                &mut ctx,
                "application/grpc-web+proto",
            );
            let mut exchange = h3_exchange("application/grpc-web+proto").await;

            let outcome = fail_pool_client_acquire(
                &state,
                &proxy,
                &mut exchange.server_stream,
                &plugins,
                &mut ctx,
            )
            .await;
            let (response, body) = read_response(&mut exchange.client_stream).await;

            assert!(outcome.connection_error);
            assert!(
                ran.load(Ordering::Acquire),
                "a gRPC-Web terminal runs the after_proxy hooks"
            );
            assert!(
                !saw_token.load(Ordering::Acquire),
                "the hooks must run before the gateway token is written"
            );
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                gateway_tokens(&response),
                ["connection_failure"],
                "a hook must not see, replace, duplicate, or erase the gateway token"
            );
            let body = String::from_utf8_lossy(&body);
            assert!(
                body.contains("grpc-status: 14"),
                "the 502 is gRPC UNAVAILABLE in the trailer frame: {body:?}"
            );
        }

        /// A `response_committed` observer that never finishes.
        struct PendingCommittedObserver {
            started_at: Arc<std::sync::Mutex<Option<tokio::time::Instant>>>,
        }

        #[async_trait]
        impl Plugin for PendingCommittedObserver {
            fn name(&self) -> &str {
                "pending_committed_observer"
            }

            fn requires_response_committed_hook(&self) -> bool {
                true
            }

            async fn on_response_committed(
                &self,
                _ctx: &mut RequestContext,
                _response_status: u16,
                _response_headers: &HashMap<String, String>,
                _body: &[u8],
            ) {
                if let Ok(mut started_at) = self.started_at.lock() {
                    started_at.get_or_insert_with(tokio::time::Instant::now);
                }
                std::future::pending::<()>().await;
            }
        }

        /// The gateway error terminal races its committed observers to the
        /// request's RPC deadline: one still pending then is detached, the
        /// terminal does not wait on it, and the client receives the gateway's
        /// own `502` unchanged rather than a deadline terminal.
        #[tokio::test]
        async fn pending_committed_observer_at_the_deadline_keeps_the_gateway_terminal() {
            let started_at = Arc::new(std::sync::Mutex::new(None));
            let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(PendingCommittedObserver {
                started_at: Arc::clone(&started_at),
            })];
            let mut ctx = RequestContext::new(
                "127.0.0.1".to_string(),
                "POST".to_string(),
                "/operation".to_string(),
            );
            let mut exchange = h3_exchange("application/json").await;
            // Armed after the loopback setup, so the observer is polled inline
            // before the deadline rather than first in detached cleanup.
            let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
            ctx.grpc_deadline_at = Some(deadline);

            let outcome = tokio::time::timeout(
                Duration::from_secs(5),
                crate::http3::cross_protocol::write_plain_gateway_error_terminal(
                    &mut exchange.server_stream,
                    &plugins,
                    &mut ctx,
                    StatusCode::BAD_GATEWAY,
                    Bytes::from_static(br#"{"error":"Backend unavailable"}"#),
                    true,
                    true,
                    Instant::now(),
                    0,
                ),
            )
            .await
            .expect("the terminal must not wait on a pending observer past the deadline")
            .expect("the terminal is written");
            let (response, body) = read_response(&mut exchange.client_stream).await;

            let started_at = started_at
                .lock()
                .expect("observer start record")
                .expect("the observer ran");
            assert!(
                started_at < deadline,
                "the observer must be pending inline when the deadline passes"
            );
            assert!(
                tokio::time::Instant::now() >= deadline,
                "the terminal is written only once the observer's deadline passed"
            );
            assert_eq!(outcome.response_status, 502);
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(gateway_tokens(&response), ["connection_failure"]);
            assert_eq!(body, br#"{"error":"Backend unavailable"}"#);
        }

        /// Past the observers' deadline the gateway terminal is written under
        /// the bounded post-deadline grace: a client that withholds stream
        /// credit (here, never reading a terminal larger than its receive
        /// window) cannot hold the request, and the response is reset.
        #[tokio::test]
        async fn terminal_after_the_observer_deadline_is_written_under_the_bounded_grace() {
            let started_at = Arc::new(std::sync::Mutex::new(None));
            let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(PendingCommittedObserver {
                started_at: Arc::clone(&started_at),
            })];
            let mut ctx = RequestContext::new(
                "127.0.0.1".to_string(),
                "POST".to_string(),
                "/operation".to_string(),
            );
            let mut exchange = h3_exchange("application/json").await;
            ctx.grpc_deadline_at = Some(tokio::time::Instant::now() + Duration::from_millis(100));
            let oversized = Bytes::from(vec![b'x'; 16 * 1024 * 1024]);

            let outcome = tokio::time::timeout(
                Duration::from_secs(5),
                crate::http3::cross_protocol::write_plain_gateway_error_terminal(
                    &mut exchange.server_stream,
                    &plugins,
                    &mut ctx,
                    StatusCode::BAD_GATEWAY,
                    oversized,
                    true,
                    true,
                    Instant::now(),
                    0,
                ),
            )
            .await
            .expect("a client withholding credit must not hold the terminal past the grace")
            .expect("the bounded write settles");

            assert!(
                started_at.lock().expect("observer start record").is_some(),
                "the observer ran"
            );
            assert!(
                !outcome.body_completed,
                "the withheld terminal must be reset, not completed"
            );
        }

        /// Request-side `408` upload timeout and `413` upload oversize
        /// terminals written through `boxed_write_plain_gateway_error_terminal`
        /// run reject-path `after_proxy` decorators (emitting CORS headers),
        /// strip any spoofed `X-Gateway-Error` without synthesizing a 5xx
        /// token, map to gRPC `DEADLINE_EXCEEDED` (4) and `RESOURCE_EXHAUSTED`
        /// (8), and run committed observers.
        #[tokio::test]
        async fn grpc_web_request_side_408_and_413_terminals_decorate_and_strip_spoofed_token() {
            struct CorsAndCommittedProbe {
                committed_saw_release_flag: Arc<AtomicBool>,
                committed_ran: Arc<AtomicBool>,
            }

            #[async_trait]
            impl Plugin for CorsAndCommittedProbe {
                fn name(&self) -> &str {
                    "cors_and_committed_probe"
                }

                fn applies_after_proxy_on_reject(&self) -> bool {
                    true
                }

                fn requires_response_committed_hook(&self) -> bool {
                    true
                }

                async fn after_proxy(
                    &self,
                    _ctx: &mut RequestContext,
                    _response_status: u16,
                    response_headers: &mut HashMap<String, String>,
                ) -> PluginResult {
                    response_headers.insert(
                        "access-control-allow-origin".to_string(),
                        "https://app.example".to_string(),
                    );
                    // Attempt to forge all three gateway-owned diagnostic
                    // headers (mixed case), override gRPC status to OK (0),
                    // and inject an internal gRPC-Web bridge marker.
                    response_headers.insert("X-Gateway-Error".to_string(), "spoofed".to_string());
                    response_headers
                        .insert("X-Gateway-Upstream-Status".to_string(), "503".to_string());
                    response_headers
                        .insert("X-Ferrum-Diagnostic-Ref".to_string(), "forged".to_string());
                    response_headers.insert("Grpc-Status".to_string(), "0".to_string());
                    response_headers.insert("Grpc-Message".to_string(), "fake ok".to_string());
                    response_headers.insert(
                        "X-Ferrum-Grpc-Web-Accept-Rejected".to_string(),
                        "1".to_string(),
                    );
                    PluginResult::Continue
                }

                async fn on_response_committed(
                    &self,
                    ctx: &mut RequestContext,
                    _response_status: u16,
                    _response_headers: &HashMap<String, String>,
                    _body: &[u8],
                ) {
                    self.committed_ran.store(true, Ordering::Release);
                    if ctx
                        .metadata
                        .contains_key(crate::plugins::RELEASE_INFLIGHT_ON_COMMIT_METADATA_KEY)
                    {
                        self.committed_saw_release_flag
                            .store(true, Ordering::Release);
                    }
                }
            }

            for (status, body, expected_grpc_status, pre_wire) in [
                (
                    StatusCode::REQUEST_TIMEOUT,
                    Bytes::from_static(br#"{"error":"Request timeout"}"#),
                    "grpc-status: 4",
                    true,
                ),
                (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Bytes::from_static(br#"{"error":"Request body exceeds maximum size"}"#),
                    "grpc-status: 8",
                    false,
                ),
            ] {
                let committed_ran = Arc::new(AtomicBool::new(false));
                let committed_saw_release_flag = Arc::new(AtomicBool::new(false));
                let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(CorsAndCommittedProbe {
                    committed_saw_release_flag: Arc::clone(&committed_saw_release_flag),
                    committed_ran: Arc::clone(&committed_ran),
                })];
                let mut ctx = RequestContext::new(
                    "127.0.0.1".to_string(),
                    "POST".to_string(),
                    "/echo.Echo/Upload".to_string(),
                );
                crate::plugins::grpc_web::retain_negotiated_response_content_type(
                    &mut ctx,
                    "application/grpc-web+proto",
                );
                if pre_wire {
                    ctx.metadata.insert(
                        crate::plugins::RELEASE_INFLIGHT_ON_COMMIT_METADATA_KEY.to_string(),
                        "true".to_string(),
                    );
                }
                let mut exchange = h3_exchange("application/grpc-web+proto").await;

                let outcome =
                    crate::http3::cross_protocol::boxed_write_plain_gateway_error_terminal(
                        &mut exchange.server_stream,
                        &plugins,
                        &mut ctx,
                        status,
                        body,
                        false,
                        true,
                        if pre_wire {
                            crate::diagnostic_ref::REQUEST_BODY_REFUSED_BEFORE_DISPATCH_PHASE
                        } else {
                            crate::diagnostic_ref::REQUEST_BODY_REFUSED_DURING_DISPATCH_PHASE
                        },
                        Instant::now(),
                        0,
                    )
                    .await
                    .expect("terminal write succeeds");
                let (response, wire_body) = read_response(&mut exchange.client_stream).await;

                assert_eq!(outcome.response_status, StatusCode::OK.as_u16());
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(
                    response
                        .headers()
                        .get("access-control-allow-origin")
                        .and_then(|v| v.to_str().ok()),
                    Some("https://app.example"),
                    "{status} gRPC-Web terminal must carry CORS decoration"
                );
                assert!(
                    gateway_tokens(&response).is_empty(),
                    "{status} must strip spoofed X-Gateway-Error and emit no 5xx token"
                );
                assert!(
                    !response.headers().contains_key("x-gateway-upstream-status")
                        && !response.headers().contains_key("x-ferrum-diagnostic-ref")
                        && !response.headers().contains_key("grpc-status")
                        && !response.headers().contains_key("grpc-message"),
                    "{status} must strip forged gateway diagnostic and gRPC terminal headers: {:?}",
                    response.headers()
                );
                assert!(
                    committed_ran.load(Ordering::Acquire),
                    "{status} must run committed observers"
                );
                assert_eq!(
                    committed_saw_release_flag.load(Ordering::Acquire),
                    pre_wire,
                    "{status} pre-wire release flag propagation mismatch"
                );
                let wire_body = String::from_utf8_lossy(&wire_body);
                assert!(
                    wire_body.contains(expected_grpc_status),
                    "{status} must encode {expected_grpc_status} in trailer frame: {wire_body:?}"
                );
                assert!(
                    !wire_body.contains("grpc-status: 0") && !wire_body.contains("fake ok"),
                    "{status} decorator must never convert refusal into gRPC OK: {wire_body:?}"
                );
            }
        }

        /// If the request's authorization credential expires while a committed
        /// observer is pending, `write_plain_gateway_error_terminal` must
        /// replace the decorated `413` with the fixed pre-commitment `401`
        /// (gRPC `16` `UNAUTHENTICATED`), strip decorator CORS headers, and
        /// record the termination exactly once.
        #[tokio::test]
        async fn committed_observer_authorization_expiry_replaces_terminal_with_401() {
            struct CorsDecoratorAndPendingObserver;

            #[async_trait]
            impl Plugin for CorsDecoratorAndPendingObserver {
                fn name(&self) -> &str {
                    "cors_and_pending_observer"
                }

                fn applies_after_proxy_on_reject(&self) -> bool {
                    true
                }

                fn requires_response_committed_hook(&self) -> bool {
                    true
                }

                async fn after_proxy(
                    &self,
                    _ctx: &mut RequestContext,
                    _response_status: u16,
                    response_headers: &mut HashMap<String, String>,
                ) -> PluginResult {
                    response_headers.insert(
                        "access-control-allow-origin".to_string(),
                        "https://app.example".to_string(),
                    );
                    PluginResult::Continue
                }

                async fn on_response_committed(
                    &self,
                    _ctx: &mut RequestContext,
                    _response_status: u16,
                    _response_headers: &HashMap<String, String>,
                    _body: &[u8],
                ) {
                    std::future::pending::<()>().await;
                }
            }

            let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(CorsDecoratorAndPendingObserver)];
            let mut ctx = RequestContext::new(
                "127.0.0.1".to_string(),
                "POST".to_string(),
                "/echo.Echo/Upload".to_string(),
            );
            ctx.authenticated_identity = Some("alice".to_string());
            crate::plugins::grpc_web::retain_negotiated_response_content_type(
                &mut ctx,
                "application/grpc-web+proto",
            );
            let mut exchange = h3_exchange("application/grpc-web+proto").await;
            ctx.credential_deadline_at =
                Some(tokio::time::Instant::now() + Duration::from_millis(80));

            let outcome = tokio::time::timeout(
                Duration::from_secs(5),
                crate::http3::cross_protocol::boxed_write_plain_gateway_error_terminal(
                    &mut exchange.server_stream,
                    &plugins,
                    &mut ctx,
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Bytes::from_static(br#"{"error":"Request body exceeds maximum size"}"#),
                    false,
                    true,
                    crate::diagnostic_ref::REQUEST_BODY_REFUSED_BEFORE_DISPATCH_PHASE,
                    Instant::now(),
                    0,
                ),
            )
            .await
            .expect("terminal must not wait past credential expiry")
            .expect("authorization terminal settles");
            let (response, wire_body) = read_response(&mut exchange.client_stream).await;

            assert_eq!(outcome.response_status, StatusCode::OK.as_u16());
            assert_eq!(response.status(), StatusCode::OK);
            assert!(
                !response
                    .headers()
                    .contains_key("access-control-allow-origin"),
                "authorization expiry must strip decorator headers from the abandoned 413"
            );
            assert!(
                ctx.authorization_termination().is_some(),
                "authorization termination must be recorded"
            );
            let wire_body = String::from_utf8_lossy(&wire_body);
            assert!(
                wire_body.contains("grpc-status: 16"),
                "expired credential must emit gRPC UNAUTHENTICATED (16): {wire_body:?}"
            );
        }

        /// When an active deadline has not yet passed before transmission
        /// starts but expires while the client withholds QUIC flow-control
        /// credit, `write_plain_gateway_error_terminal` must cancel and reset
        /// the stream rather than hanging unboundedly.
        #[tokio::test]
        async fn terminal_write_bounded_when_deadline_expires_during_transmission() {
            let mut ctx = RequestContext::new(
                "127.0.0.1".to_string(),
                "POST".to_string(),
                "/operation".to_string(),
            );
            let mut exchange = h3_exchange("application/json").await;
            ctx.grpc_deadline_at = Some(tokio::time::Instant::now() + Duration::from_millis(120));
            let oversized = Bytes::from(vec![b'x'; 16 * 1024 * 1024]);

            let outcome = tokio::time::timeout(
                Duration::from_secs(5),
                crate::http3::cross_protocol::write_plain_gateway_error_terminal(
                    &mut exchange.server_stream,
                    &[],
                    &mut ctx,
                    StatusCode::PAYLOAD_TOO_LARGE,
                    oversized,
                    false,
                    false,
                    Instant::now(),
                    0,
                ),
            )
            .await
            .expect("a stalled client must not hold a deadline-bound terminal write")
            .expect("bounded write settles");

            assert!(
                !outcome.body_completed,
                "a flow-control-blocked write cancelled at the deadline must reset"
            );
        }

        /// Even when an earlier RPC deadline wins the composed bound and NO
        /// eligible `after_proxy` hook runs, an elapsed authorization
        /// credential must still be caught by the pre-write
        /// `elapsed_authorization()` gate and emit the fixed `401`
        /// (`UNAUTHENTICATED`) terminal rather than the abandoned error.
        #[tokio::test]
        async fn elapsed_authorization_behind_earlier_rpc_deadline_still_emits_401() {
            let mut ctx = RequestContext::new(
                "127.0.0.1".to_string(),
                "POST".to_string(),
                "/echo.Echo/Upload".to_string(),
            );
            ctx.authenticated_identity = Some("alice".to_string());
            crate::plugins::grpc_web::retain_negotiated_response_content_type(
                &mut ctx,
                "application/grpc-web+proto",
            );
            let mut exchange = h3_exchange("application/grpc-web+proto").await;
            let now = tokio::time::Instant::now();
            // Earlier RPC deadline + slightly later credential deadline, both
            // elapsed with NO plugins (so the `after_proxy` hook gate never
            // runs; only the pre-write `elapsed_authorization()` gate catches it).
            ctx.grpc_deadline_at = Some(now - Duration::from_millis(20));
            ctx.credential_deadline_at = Some(now - Duration::from_millis(10));

            let outcome = tokio::time::timeout(
                Duration::from_secs(5),
                crate::http3::cross_protocol::boxed_write_plain_gateway_error_terminal(
                    &mut exchange.server_stream,
                    &[],
                    &mut ctx,
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Bytes::from_static(br#"{"error":"Request body exceeds maximum size"}"#),
                    false,
                    false,
                    crate::diagnostic_ref::REQUEST_BODY_REFUSED_BEFORE_DISPATCH_PHASE,
                    Instant::now(),
                    0,
                ),
            )
            .await
            .expect("terminal settles promptly")
            .expect("authorization terminal writes");
            let (response, wire_body) = read_response(&mut exchange.client_stream).await;

            assert_eq!(outcome.response_status, StatusCode::OK.as_u16());
            assert_eq!(response.status(), StatusCode::OK);
            assert!(
                ctx.authorization_termination().is_some(),
                "pre-write elapsed_authorization() gate must record authorization termination"
            );
            let wire_body = String::from_utf8_lossy(&wire_body);
            assert!(
                wire_body.contains("grpc-status: 16"),
                "elapsed credential must emit gRPC UNAUTHENTICATED (16): {wire_body:?}"
            );
        }

        /// When an RPC deadline has already expired while a shorter active
        /// credential deadline remains, the post-deadline grace must be capped
        /// by the credential deadline and record authorization termination if
        /// the stalled write hits it.
        #[tokio::test]
        async fn expired_rpc_deadline_grace_is_capped_by_shorter_active_credential() {
            let mut ctx = RequestContext::new(
                "127.0.0.1".to_string(),
                "POST".to_string(),
                "/operation".to_string(),
            );
            ctx.authenticated_identity = Some("alice".to_string());
            let mut exchange = h3_exchange("application/json").await;
            let now = tokio::time::Instant::now();
            ctx.grpc_deadline_at = Some(now - Duration::from_millis(20));
            ctx.credential_deadline_at = Some(now + Duration::from_millis(120));
            let oversized = Bytes::from(vec![b'x'; 16 * 1024 * 1024]);
            let started = Instant::now();

            let outcome = tokio::time::timeout(
                Duration::from_secs(5),
                crate::http3::cross_protocol::boxed_write_plain_gateway_error_terminal(
                    &mut exchange.server_stream,
                    &[],
                    &mut ctx,
                    StatusCode::PAYLOAD_TOO_LARGE,
                    oversized,
                    false,
                    false,
                    crate::diagnostic_ref::REQUEST_BODY_REFUSED_BEFORE_DISPATCH_PHASE,
                    Instant::now(),
                    0,
                ),
            )
            .await
            .expect("expired-RPC grace write must not outlive shorter active credential")
            .expect("capped write settles");

            assert!(
                started.elapsed() < Duration::from_millis(700),
                "grace write must cancel at the 120ms credential deadline, not wait 1s (elapsed {:?})",
                started.elapsed()
            );
            assert!(
                !outcome.body_completed,
                "stalled write cancelled at credential expiry must reset"
            );
            assert!(
                ctx.authorization_termination().is_some(),
                "credential expiry capping expired-RPC grace must record authorization termination"
            );
        }

        /// A flow-control-blocked `408` upload-timeout terminal must be capped
        /// by a shorter remaining authorization lifetime rather than taking the
        /// full 1 s post-deadline grace, and must record authorization
        /// termination when that credential expires mid-write.
        #[tokio::test]
        async fn timeout_408_terminal_write_capped_by_shorter_authorization_deadline() {
            let mut ctx = RequestContext::new(
                "127.0.0.1".to_string(),
                "POST".to_string(),
                "/operation".to_string(),
            );
            ctx.authenticated_identity = Some("alice".to_string());
            let mut exchange = h3_exchange("application/json").await;
            ctx.credential_deadline_at =
                Some(tokio::time::Instant::now() + Duration::from_millis(120));
            let oversized = Bytes::from(vec![b'x'; 16 * 1024 * 1024]);
            let started = Instant::now();

            let outcome = tokio::time::timeout(
                Duration::from_secs(5),
                crate::http3::cross_protocol::boxed_write_plain_gateway_error_terminal(
                    &mut exchange.server_stream,
                    &[],
                    &mut ctx,
                    StatusCode::REQUEST_TIMEOUT,
                    oversized,
                    false,
                    false,
                    crate::diagnostic_ref::REQUEST_BODY_REFUSED_BEFORE_DISPATCH_PHASE,
                    Instant::now(),
                    0,
                ),
            )
            .await
            .expect("408 write must not outlive shorter credential lifetime")
            .expect("capped write settles");

            assert!(
                started.elapsed() < Duration::from_millis(700),
                "408 write should cancel at the 120ms credential deadline, not wait for the 1s grace (elapsed {:?})",
                started.elapsed()
            );
            assert!(
                !outcome.body_completed,
                "stalled 408 write cancelled at credential expiry must reset"
            );
            assert!(
                ctx.authorization_termination().is_some(),
                "credential expiry winning the active-deadline write must record authorization termination"
            );
        }

        /// End-to-end behavioral test of `dispatch_plain`'s force-buffered mesh
        /// upload `408` timeout arm: an open H3 gRPC-Web stream targeting a
        /// mesh-tagged upstream times out after `backend_read_timeout_ms`,
        /// receives CORS-decorated `grpc-status: 4` (`DEADLINE_EXCEEDED`), and
        /// releases the real `request_deduplication` in-flight lease so a
        /// retry with the same `Idempotency-Key` is immediately admitted.
        #[tokio::test]
        async fn dispatch_plain_mesh_upload_timeout_408_decorates_and_releases_dedup_lease() {
            let state = minimal_proxy_state();
            let epoch = state.request_epoch.load();
            let mut proxy = minimal_proxy();
            proxy.id = "h3-mesh-upload-timeout-408".to_string();
            proxy.backend_read_timeout_ms = 80;

            let cors = Arc::new(
                crate::plugins::cors::CorsPlugin::new(&serde_json::json!({
                    "allowed_origins": ["https://app.example"],
                    "allowed_methods": ["POST", "OPTIONS"],
                    "allowed_headers": ["content-type", "idempotency-key"],
                    "exposed_headers": ["grpc-status", "grpc-message"]
                }))
                .expect("cors plugin"),
            );
            let dedup = Arc::new(
                crate::plugins::request_deduplication::RequestDeduplication::new(
                    &serde_json::json!({
                        "header_name": "idempotency-key",
                        "ttl_seconds": 60,
                        "inflight_ttl_seconds": 60
                    }),
                    state.plugin_http_client.clone(),
                )
                .expect("dedup plugin"),
            );
            let plugins: Vec<Arc<dyn Plugin>> = vec![cors.clone(), dedup.clone()];
            let response_committed_plugins: Vec<Arc<dyn Plugin>> = vec![dedup.clone()];

            let mut proxy_headers = HashMap::from([
                (
                    "content-type".to_string(),
                    "application/grpc-web+proto".to_string(),
                ),
                ("origin".to_string(), "https://app.example".to_string()),
                (
                    "idempotency-key".to_string(),
                    "mesh-upload-timeout-key".to_string(),
                ),
            ]);
            let mut ctx = RequestContext::new(
                "127.0.0.1".to_string(),
                "POST".to_string(),
                "/echo.Echo/Upload".to_string(),
            );
            ctx.matched_proxy = Some(Arc::new(proxy.clone()));
            ctx.headers = proxy_headers.clone();
            crate::plugins::grpc_web::retain_negotiated_response_content_type(
                &mut ctx,
                "application/grpc-web+proto",
            );

            // Run pre-dispatch hooks so `cors` records the origin and
            // `request_deduplication` acquires the real in-flight lease.
            assert!(matches!(
                cors.on_request_received(&mut ctx).await,
                PluginResult::Continue
            ));
            assert!(matches!(
                dedup.before_proxy(&mut ctx, &mut proxy_headers).await,
                PluginResult::Continue
            ));

            let target = crate::http3::cross_protocol::UpstreamTarget {
                host: "127.0.0.1".to_string(),
                port: 18080,
                service_port_policy_key: None,
                weight: 1,
                tags: HashMap::from([("mesh.hbone".to_string(), "true".to_string())]),
                locality: None,
                path: None,
            };

            // Open an H3 stream WITHOUT sending FIN so the mesh upload drain
            // hits `H3RequestBodyReadError::TimedOut` after 80 ms.
            let mut exchange = h3_exchange_with_fin("application/grpc-web+proto", false).await;

            let outcome = tokio::time::timeout(
                Duration::from_secs(5),
                crate::http3::cross_protocol::dispatch_plain(
                    &state,
                    &epoch,
                    &proxy,
                    &mut exchange.server_stream,
                    "POST",
                    &proxy_headers,
                    "/echo.Echo/Upload",
                    "",
                    "http://127.0.0.1:18080/echo.Echo/Upload",
                    0,
                    false,
                    None,
                    Some(&target),
                    None,
                    None,
                    &crate::proxy::HalfOpenProbeGuard::none(),
                    None,
                    None,
                    0,
                    "127.0.0.1",
                    "127.0.0.1",
                    Instant::now(),
                    &mut ctx,
                    &plugins,
                    &[],
                    &[],
                    crate::proxy::PreacquiredBackendAdmission::default(),
                    false,
                    &response_committed_plugins,
                    false,
                    false,
                    Some("localhost"),
                ),
            )
            .await
            .expect("408 mesh upload timeout must complete promptly")
            .expect("408 terminal write succeeds");

            let (response, wire_body) = read_response(&mut exchange.client_stream).await;
            assert_eq!(outcome.response_status, StatusCode::OK.as_u16());
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response
                    .headers()
                    .get("access-control-allow-origin")
                    .and_then(|v| v.to_str().ok()),
                Some("https://app.example"),
                "real dispatch_plain 408 timeout must carry CORS decoration"
            );
            let wire_body = String::from_utf8_lossy(&wire_body);
            assert!(
                wire_body.contains("grpc-status: 4"),
                "real dispatch_plain 408 timeout must emit gRPC DEADLINE_EXCEEDED (4): {wire_body:?}"
            );

            // Verify the real `request_deduplication` in-flight lease was
            // released: a fresh request with the same Idempotency-Key must be
            // admitted (`Continue`) rather than rejected with 409 Conflict.
            let mut retry_headers = proxy_headers.clone();
            let mut retry_ctx = RequestContext::new(
                "127.0.0.1".to_string(),
                "POST".to_string(),
                "/echo.Echo/Upload".to_string(),
            );
            retry_ctx.matched_proxy = Some(Arc::new(proxy.clone()));
            retry_ctx.headers = retry_headers.clone();
            assert!(
                matches!(
                    dedup.before_proxy(&mut retry_ctx, &mut retry_headers).await,
                    PluginResult::Continue
                ),
                "pre-wire 408 upload timeout must release request_deduplication in-flight lease"
            );
        }

        /// A plain client's pool-failure terminal is the fixed `502` with the
        /// `connection_failure` token. Like the gRPC-Web terminal, it runs the
        /// reject-path `after_proxy` hooks first (#7743), and they never see
        /// the gateway token.
        #[tokio::test]
        async fn plain_pool_client_failure_writes_the_connection_failure_502() {
            let state = minimal_proxy_state();
            let mut proxy = minimal_proxy();
            proxy.id = "h3-pool-client-fault-plain".to_string();
            let (plugins, ran, saw_token) = probe();
            let mut ctx = RequestContext::new(
                "127.0.0.1".to_string(),
                "POST".to_string(),
                "/echo.Echo/Unary".to_string(),
            );
            let mut exchange = h3_exchange("application/json").await;

            let outcome = fail_pool_client_acquire(
                &state,
                &proxy,
                &mut exchange.server_stream,
                &plugins,
                &mut ctx,
            )
            .await;
            let (response, body) = read_response(&mut exchange.client_stream).await;

            assert!(outcome.connection_error);
            assert_eq!(outcome.response_status, 502);
            assert!(
                ran.load(Ordering::Acquire),
                "a plain terminal runs the after_proxy hooks"
            );
            assert!(
                !saw_token.load(Ordering::Acquire),
                "the hooks must run before the gateway token is written"
            );
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(gateway_tokens(&response), ["connection_failure"]);
            assert_eq!(
                body,
                crate::proxy::CONNECTION_POOL_CLIENT_ERROR_BODY.as_bytes()
            );
        }

        /// The seam is keyed by proxy and disarmed on drop.
        #[test]
        fn pool_client_fault_is_scoped_to_its_proxy_and_its_guard() {
            let armed = pool_client_fault::Armed::new("h3-fault-scoped");
            assert!(pool_client_fault::injected("h3-fault-scoped").is_some());
            assert!(pool_client_fault::injected("h3-fault-other").is_none());
            drop(armed);
            assert!(pool_client_fault::injected("h3-fault-scoped").is_none());
        }
    }

    /// The inspected relay keeps its deadlines while a stream inspector has not
    /// answered, driven over a real loopback HTTP/3 request stream. The relay's
    /// `select!` polls no timer during an inspector call, so without a bound of
    /// its own that call would hold the stream open past both deadlines.
    mod inspected_relay_deadlines {
        use std::collections::HashMap;
        use std::time::Duration;

        use async_trait::async_trait;
        use bytes::{Buf, Bytes};
        use h3::error::{Code, StreamError};
        use tokio::time::Instant;

        use super::pool_client_failure_terminal::{ClientStream, H3Exchange, h3_exchange};
        use crate::http3::cross_protocol::{
            await_relay_before_rpc_deadline, send_response_headers,
            stream_inspected_reqwest_response,
        };
        use crate::plugins::{ResponseStreamAction as Action, ResponseStreamInspector};
        use crate::proxy::auth_lifetime::{
            StreamAuthDeadline, StreamAuthTermination, StreamAuthTerminationLatch,
        };
        use crate::retry::ErrorClass;

        const CHUNK: &str = "data: one\n\n";
        const TAIL: &str = "data: two\n\n";
        const DEADLINE: Duration = Duration::from_millis(300);
        const FAR_DEADLINE: Duration = Duration::from_secs(60);

        #[derive(Clone, Copy, Debug)]
        enum Verdict {
            Now,
            After(Duration),
            Never,
        }

        impl Verdict {
            async fn wait(self) {
                match self {
                    Self::Now => {}
                    Self::After(delay) => tokio::time::sleep(delay).await,
                    Self::Never => std::future::pending().await,
                }
            }
        }

        /// Releases every chunk, and `TAIL` at the end, once its verdict is in.
        struct SlowInspector {
            on_chunk: Verdict,
            on_end: Verdict,
        }

        #[async_trait]
        impl ResponseStreamInspector for SlowInspector {
            async fn on_chunk(&mut self, chunk: &Bytes) -> Action {
                self.on_chunk.wait().await;
                Action::Forward(chunk.clone())
            }

            async fn on_end(&mut self) -> Action {
                self.on_end.wait().await;
                Action::Forward(Bytes::from_static(TAIL.as_bytes()))
            }
        }

        struct RelayEnd {
            bytes_streamed: u64,
            body_completed: bool,
            client_disconnected: bool,
            error_class: Option<ErrorClass>,
            auth_termination: Option<StreamAuthTermination>,
            latched: Option<StreamAuthTermination>,
            route_deadline_cut: bool,
            elapsed: Duration,
            client_body: Vec<u8>,
            client_reset: Option<Code>,
        }

        /// The body the client reads, and the reset code when no FIN ends it.
        async fn read_body(stream: &mut ClientStream) -> (Vec<u8>, Option<Code>) {
            let mut body = Vec::new();
            loop {
                match stream.recv_data().await {
                    Ok(Some(mut chunk)) => {
                        let len = chunk.remaining();
                        body.extend_from_slice(&chunk.copy_to_bytes(len));
                    }
                    Ok(None) => return (body, None),
                    Err(StreamError::RemoteTerminate { code }) => return (body, Some(code)),
                    Err(error) => panic!("the response must end with a FIN or a reset: {error}"),
                }
            }
        }

        /// Relay a backend body of one `CHUNK` through `inspector`, with the
        /// deadlines counted from the start of the relay.
        async fn relay(
            inspector: SlowInspector,
            authorization: Option<Duration>,
            route: Option<Duration>,
        ) -> RelayEnd {
            let mut exchange = h3_exchange("application/json").await;
            let H3Exchange {
                server_stream,
                client_stream,
                ..
            } = &mut exchange;
            let head = HashMap::from([("content-type".into(), "text/event-stream".into())]);
            send_response_headers(server_stream, "POST", 200, &head)
                .await
                .expect("send the response head");
            // Read before the relay runs: a reset discards what the client has
            // not read yet.
            client_stream
                .recv_response()
                .await
                .expect("read the response head");

            let backend = reqwest::Response::from(http::Response::new(reqwest::Body::from(CHUNK)));
            let latch = StreamAuthTerminationLatch::default();
            let mut route_deadline_cut = false;
            let mut write_in_flight = false;
            let started = Instant::now();
            let relayed = stream_inspected_reqwest_response(
                server_stream,
                backend,
                Box::new(inspector),
                0,
                0,
                authorization.map(|after| StreamAuthDeadline {
                    at: started + after,
                    termination: StreamAuthTermination::CredentialExpired,
                }),
                &latch,
                route.map(|after| started + after),
                &mut route_deadline_cut,
                &mut write_in_flight,
                None,
            );
            let relayed = async {
                let end = relayed.await;
                (end, started.elapsed())
            };
            let ((end, elapsed), (client_body, client_reset)) =
                tokio::time::timeout(Duration::from_secs(20), async {
                    tokio::join!(relayed, read_body(client_stream))
                })
                .await
                .expect("an inspector that has not answered must not outlive the deadline");
            let (
                bytes_streamed,
                body_completed,
                client_disconnected,
                error_class,
                auth_termination,
            ) = end;
            RelayEnd {
                bytes_streamed,
                body_completed,
                client_disconnected,
                error_class,
                auth_termination,
                latched: latch.observed(),
                route_deadline_cut,
                elapsed,
                client_body,
                client_reset,
            }
        }

        /// Inspectors that never answer: on the first chunk, and at the end.
        fn stalled_inspectors() -> [SlowInspector; 2] {
            [
                SlowInspector {
                    on_chunk: Verdict::Never,
                    on_end: Verdict::Now,
                },
                SlowInspector {
                    on_chunk: Verdict::Now,
                    on_end: Verdict::Never,
                },
            ]
        }

        /// The bytes released before the wait, and no byte after the cut.
        fn assert_only_released_bytes(case: &str, end: &RelayEnd, released: &str) {
            assert_eq!(end.bytes_streamed, released.len() as u64, "{case}");
            // A reset may discard bytes that the client had not read.
            assert!(
                released.as_bytes().starts_with(&end.client_body),
                "{case}: the client read {:?}",
                String::from_utf8_lossy(&end.client_body)
            );
            assert!(!end.body_completed, "{case}");
            assert!(!end.client_disconnected, "{case}");
            assert!(end.elapsed >= DEADLINE, "{case}: {:?}", end.elapsed);
        }

        #[tokio::test]
        async fn a_stalled_inspector_is_cut_at_the_route_deadline() {
            for (inspector, released) in stalled_inspectors().into_iter().zip(["", CHUNK]) {
                let case = format!("{:?}/{:?}", inspector.on_chunk, inspector.on_end);
                let end = relay(inspector, Some(FAR_DEADLINE), Some(DEADLINE)).await;

                assert_only_released_bytes(&case, &end, released);
                assert_eq!(end.client_reset, Some(Code::H3_REQUEST_CANCELLED), "{case}");
                assert_eq!(
                    end.error_class,
                    Some(ErrorClass::ReadWriteTimeout),
                    "{case}"
                );
                assert!(end.route_deadline_cut, "{case}");
                assert_eq!(end.auth_termination, None, "{case}");
                assert_eq!(end.latched, None, "{case}");
            }
        }

        #[tokio::test]
        async fn a_stalled_inspector_is_cut_at_the_authorization_lifetime() {
            for (inspector, released) in stalled_inspectors().into_iter().zip(["", CHUNK]) {
                let case = format!("{:?}/{:?}", inspector.on_chunk, inspector.on_end);
                let end = relay(inspector, Some(DEADLINE), Some(FAR_DEADLINE)).await;

                assert_only_released_bytes(&case, &end, released);
                assert_eq!(end.client_reset, Some(Code::H3_INTERNAL_ERROR), "{case}");
                assert_eq!(
                    end.error_class,
                    Some(ErrorClass::ClientDisconnect),
                    "{case}"
                );
                assert!(!end.route_deadline_cut, "{case}");
                let expired = Some(StreamAuthTermination::CredentialExpired);
                assert_eq!(end.auth_termination, expired, "{case}");
                assert_eq!(end.latched, expired, "{case}");
            }
        }

        #[tokio::test]
        async fn an_inspector_that_answers_inside_the_deadlines_is_relayed() {
            let answers_late = Verdict::After(Duration::from_millis(50));
            let inspector = SlowInspector {
                on_chunk: answers_late,
                on_end: answers_late,
            };
            let end = relay(inspector, Some(FAR_DEADLINE), Some(FAR_DEADLINE)).await;

            let whole = [CHUNK, TAIL].concat();
            assert_eq!(end.client_body, whole.as_bytes());
            assert_eq!(end.client_reset, None);
            assert_eq!(end.bytes_streamed, whole.len() as u64);
            assert!(end.body_completed);
            assert!(!end.client_disconnected);
            assert_eq!(end.error_class, None);
            assert_eq!(end.auth_termination, None);
            assert_eq!(end.latched, None);
            assert!(!end.route_deadline_cut);
        }

        /// A pass-through gRPC-Web relay that becomes ready together with its RPC
        /// deadline is not polled again, so it cannot send what it held. An
        /// authorization lifetime that ends no later belongs to the relay.
        #[tokio::test(start_paused = true)]
        async fn a_relay_that_is_ready_at_the_rpc_deadline_is_not_resumed() {
            for (rpc_after, auth_after, resumed) in [
                (Some(1), None, false),
                (Some(1), Some(5), false),
                (Some(1), Some(1), true),
                (Some(5), Some(1), true),
                (None, None, true),
            ] {
                let started = Instant::now();
                let after = |seconds| started + Duration::from_secs(seconds);
                let relay = async {
                    tokio::time::sleep_until(after(1)).await;
                    "sent"
                };
                let outcome = await_relay_before_rpc_deadline(
                    rpc_after.map(after),
                    auth_after.map(|seconds| StreamAuthDeadline {
                        at: after(seconds),
                        termination: StreamAuthTermination::CredentialExpired,
                    }),
                    relay,
                )
                .await;
                assert_eq!(
                    outcome,
                    if resumed { Ok("sent") } else { Err(()) },
                    "RPC deadline {rpc_after:?}, authorization {auth_after:?}"
                );
                assert_eq!(started.elapsed(), Duration::from_secs(1));
            }
        }
    }
}
