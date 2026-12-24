//! Proxy response body type that supports both buffered and streaming modes.
//!
//! [`ProxyBody`] is a sum type over [`Full<Bytes>`] (buffered) and a boxed
//! streaming body. The buffered variant is zero-cost (no allocation beyond
//! the data itself); the streaming variant allocates one `Box` to erase the
//! concrete stream type.

use bytes::{Bytes, BytesMut};
use http::HeaderMap;
use http_body::Frame;
use http_body_util::Full;
use hyper::body::Incoming;
use pin_project_lite::pin_project;
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tracing::debug;

use crate::plugins::BackendAdmissionOutcome;
use crate::proxy::grpc_proxy::{
    GATEWAY_DEADLINE_EXCEEDED_MESSAGE, GATEWAY_DEADLINE_EXCEEDED_MESSAGE_HEADER,
    GATEWAY_DEADLINE_EXCEEDED_STATUS_HEADER,
};
use crate::retry::ErrorClass;

pub type ProxyBodyError = Box<dyn std::error::Error + Send + Sync>;

use crate::plugins::grpc_web::{PassthroughFraming, PassthroughGrpcStatus};
use crate::proxy::auth_lifetime::AUTHORIZATION_EXPIRED_GRPC_STATUS_HEADER;
use crate::proxy::auth_lifetime::AuthorizationConnectionCloser;
use crate::proxy::response_watchdog::{
    AuthorizationCancellableBody, AuthorizationTerminalOwner, ResponsePumpGuard,
    SettledWatchdogGuard,
};
use crate::proxy::upload_pump::{h2_error_in_chain, is_h2_client_no_error_reset};

/// Authorization-lifetime state carried on a client-visible response body.
///
/// `fired` is shared with the wrapper that owns the timer; `termination` is the
/// bounded class that wrapper will publish. Neither carries credential material.
#[derive(Clone)]
struct StreamAuthDeadlineState {
    /// Set when the bound fired, by the adapter OR by the gateway-owned pump
    /// from another task. Health-neutral classification only: see
    /// [`ClientGrpcDeadlineState::fired`].
    fired: Arc<AtomicBool>,
    /// Set only by the adapter itself when it emits its terminal: see
    /// [`ClientGrpcDeadlineState::terminal_emitted`].
    terminal_emitted: Arc<AtomicBool>,
    termination: crate::proxy::auth_lifetime::StreamAuthTermination,
}

/// Replace a response-body error that carries the HTTP/2 reason `NO_ERROR`.
///
/// hyper resets the client's HTTP/2 stream with the h2 reason it finds in the
/// body error. A backend that resets a response with `NO_ERROR` before its
/// END_STREAM cut that response short, but `RST_STREAM(NO_ERROR)` tells the
/// client that the response was complete (RFC 9113 §8.1). The client gets
/// `INTERNAL_ERROR` instead. The logged class comes from the original error.
#[cold]
#[inline(never)]
fn replace_h2_no_error(error: &mut ProxyBodyError) {
    let no_error = h2_error_in_chain(&**error)
        .is_some_and(|error| error.reason() == Some(h2::Reason::NO_ERROR));
    if no_error {
        *error = h2::Error::from(h2::Reason::INTERNAL_ERROR).into();
    }
}

/// Client RPC deadline state carried on a client-visible response body.
#[derive(Clone)]
struct ClientGrpcDeadlineState {
    /// Set when the client RPC deadline fired: by the adapter
    /// ([`TotalDeadlineBody`]) on the polling task, or by the gateway-owned
    /// response pump / settled-response watchdog from ANOTHER task. It can
    /// therefore flip between the adapter returning an ordinary backend frame
    /// and a reader loading it, so it drives health-neutral classification
    /// only, never "this frame is the gateway's terminal".
    fired: Arc<AtomicBool>,
    /// Set ONLY by [`TotalDeadlineBody::emit_deadline_terminal`], on the
    /// polling task and before it returns the synthesized terminal. The one
    /// positive identification of that frame (issue #7177).
    terminal_emitted: Arc<AtomicBool>,
}

impl ClientGrpcDeadlineState {
    fn new() -> Self {
        Self {
            fired: Arc::new(AtomicBool::new(false)),
            terminal_emitted: Arc::new(AtomicBool::new(false)),
        }
    }
}

pub(crate) type BoxError = ProxyBodyError;

/// A response body that is either fully buffered or streamed from the backend.
///
/// Optionally carries a [`RequestGuard`] that keeps the `active_requests`
/// overload counter incremented for the lifetime of the response body — not
/// just the handler function scope. This is critical for H2/H3/gRPC streaming
/// responses where hyper drives the body to completion *after*
/// `handle_proxy_request` returns.
///
/// Optionally also carries a [`DeferredTransactionLogger`] that fires
/// `log_with_mirror` when the body reaches a terminal state — success
/// (Ready(None)), streaming error (Ready(Some(Err))), or Drop safety net
/// (client disconnected before completion). `bytes_streamed` is
/// tracked via an atomic counter incremented on each data frame.
pub struct ProxyBody {
    kind: ProxyBodyKind,
    /// Dropped when hyper finishes sending the body (or the connection closes),
    /// decrementing `OverloadState.active_requests`.
    _request_guard: Option<crate::overload::RequestGuard>,
    /// Dropped when a reqwest-backed response body finishes, so the
    /// runtime port-pressure estimate tracks streaming backend sockets too.
    _reqwest_backend_guard: Option<crate::runtime_metrics::ReqwestBackendRequestGuard>,
    /// Dropped when the client-visible response body finishes, decrementing
    /// per-IP in-flight request accounting.
    _per_ip_request_guard: Option<super::PerIpRequestGuard>,
    /// Closes this response's HTTP/2 frontend stream for gRPC backend-shard
    /// affinity when dropped, i.e. when the response terminates.
    _frontend_stream: Option<super::frontend_affinity::FrontendStream>,
    /// Dropped when a streaming backend response body reaches terminal state
    /// (EOF, error, or client disconnect), ensuring least-connections
    /// accounting decrements when the backend stream actually ends.
    _lb_connection_guard: Option<super::LoadBalancerConnectionGuard>,
    /// Dropped when the client-visible response body finishes, releasing
    /// backend-admission slots such as adaptive concurrency permits.
    _backend_admission_permits: Option<crate::plugins::BackendAdmissionPermitSet>,
    backend_admission_outcome: Option<DeferredBackendAdmissionOutcome>,
    backend_dispatch_outcome: Option<DeferredBackendDispatchOutcome>,
    /// Shared with the absolute client-RPC deadline wrapper. Its `fired` flag
    /// keeps a client-chosen expiry neutral in deferred backend accounting;
    /// its `terminal_emitted` flag identifies the synthesized terminal frame.
    client_grpc_deadline: Option<ClientGrpcDeadlineState>,
    /// The client RPC deadline's gateway-owned response pump, held HERE — on
    /// the body hyper owns — rather than by the adapter that reads it, so its
    /// post-deadline transport-close grace survives an outer authorization
    /// pump or adapter consuming the deadline terminal before the stalled
    /// client has drained it. Dropping this body (hyper finished or abandoned
    /// the stream) is what cancels it.
    client_grpc_deadline_pump: Option<ResponsePumpGuard>,
    /// Set by the NON-gRPC route request deadline wrapper
    /// ([`Self::with_route_request_deadline`]) when it cuts the body. The cut
    /// is the route's own total-duration policy, not evidence about the
    /// backend: deferred backend accounting stays health-neutral, while the
    /// deferred logger keeps the timeout class and records no disconnect.
    route_request_deadline_fired: Option<Arc<AtomicBool>>,
    /// Absolute deadline instant installed by [`Self::with_route_request_deadline`],
    /// retained so an outer authorization wrapper can enforce an earlier route
    /// deadline at dequeue before yielding any pump-queued frame.
    route_request_deadline_at: Option<tokio::time::Instant>,
    /// Set by the authorization-lifetime wrapper when the accepted credential's
    /// deadline (or the finite authenticated-stream maximum) fired. Deferred
    /// backend accounting treats it exactly like a client-chosen expiry —
    /// health-neutral, never a backend fault — and the deferred logger records
    /// the bounded termination class instead of a generic transport timeout.
    /// Carries no token, claim, identity, or absolute expiry.
    stream_auth_deadline: Option<StreamAuthDeadlineState>,
    /// Registration on the client connection's reusable settled-body watchdog
    /// hub when `with_authorization_deadline` settled a complete response from
    /// memory without spawning a per-request pump task. Dropped when hyper
    /// finishes or abandons this client-facing response body.
    auth_settled_watchdog: Option<SettledWatchdogGuard>,
    /// Set by the streaming gRPC-Web adapter immediately before it yields the
    /// terminal body-framed trailer. The outer body uses this to finish
    /// deferred logging and backend outcome classification with the real gRPC
    /// status even though the downstream frame is DATA rather than native HTTP
    /// trailers.
    grpc_web_terminal_status: Option<Arc<AtomicU64>>,
    /// Set by the pass-through gRPC-Web relay to the `grpc-status` of the
    /// backend's own final body trailer frame. Read only when the body ends, so
    /// the deferred logger and backend outcome classification report the status
    /// the client actually received without a synthesized trailer.
    grpc_web_passthrough_status: Option<Arc<AtomicU64>>,
    /// Deferred logger that fires after body completion, allowing
    /// `TransactionSummary.body_completed` / `body_error_class` /
    /// `client_disconnected` / `bytes_streamed` to reflect the
    /// client-visible outcome rather than values at header-flush time.
    logger: Option<Arc<crate::proxy::deferred_log::DeferredTransactionLogger>>,
    /// Monotonic byte count streamed to the client. Updated on each
    /// successful data frame when a deferred logger is attached or a drop-time
    /// declared-length success hint needs it. Otherwise the counter has no
    /// consumer, so the hot path skips the atomic RMW. Read when firing the
    /// deferred logger (on success, streaming error, or Drop
    /// client-disconnect safety net) and when evaluating
    /// `success_on_drop_after_bytes`.
    ///
    /// **Counting invariant**: bytes are counted ONCE per outer frame at this
    /// `ProxyBody::poll_frame` site, never on inner adapter frames and never
    /// on buffer drain. If a future change adds metrics to `Coalescing<S>`,
    /// `DirectH2Body`, or `DirectH3Body`, those inner
    /// adapters MUST count bytes only on receipt from the backend (never on
    /// the flush side of the coalescing buffer). Double-counting on drain
    /// inflates `bytes_streamed` / `bytes_received` by the
    /// coalescing overlap — matches the design rule preserved from the
    /// original deferred-log investigation.
    bytes_streamed: AtomicU64,
    /// Optional gRPC length-prefixed response message counter shared with
    /// `RequestContext.grpc_response_messages_observed`.
    grpc_messages: Option<Arc<AtomicU64>>,
    grpc_scanner: Option<crate::plugins::mesh::prometheus_helpers::GrpcLengthPrefixedScanner>,
    /// Treat Drop after exactly this many yielded response-body DATA bytes as a
    /// successful backend body completion instead of a client disconnect. Used
    /// for native H3 responses with a trusted `Content-Length` on an HTTP/1.x
    /// downstream: hyper may stop polling once the client receives the declared
    /// byte count, before the H3 source yields its terminal FIN/trailer poll.
    /// Partial or overlong bodies still fall through to the normal
    /// disconnect/error classification.
    success_on_drop_after_bytes: Option<u64>,
    /// Whether `poll_frame` was ever called. Used by the `Drop` safety net
    /// to distinguish "hyper decided not to stream this body" (HEAD / 204 /
    /// zero-length responses where hyper drops without polling) from "hyper
    /// abandoned us mid-stream" (client disconnect). Never polled == success,
    /// polled-but-not-completed == client_disconnect. `is_end_stream()`
    /// cannot be used as the success signal because streaming wrappers may
    /// still report `false` before their terminal poll even when the stream
    /// will complete successfully on the next wake. Cheap — one atomic RMW
    /// on the first poll per body, zero cost thereafter.
    polled: AtomicBool,
    /// Unread frontend gRPC upload retained across a synthesized Trailers-Only
    /// gateway error (#2057). With the pinned h2 0.4.x transport, response
    /// HEADERS are already serialized before the permitted NO_ERROR request
    /// cancellation; retaining the upload couples its lifetime to the response
    /// body as defense-in-depth rather than claiming a stronger wire-order
    /// guarantee. Raw clients must still accept that legal residual reset after
    /// an explicit Trailers-Only `grpc-status`.
    /// Boxed so this rare error-path hold remains pointer-sized on every
    /// ordinary response body. `GrpcBody` contains an `Incoming` or mpsc
    /// receiver and must not inflate the proxy hot-path response envelope.
    _held_frontend_grpc_upload: Option<Box<crate::proxy::grpc_proxy::GrpcBody>>,
    /// Shared with `GrpcBody::Streaming` when incremental native-gRPC framing
    /// validation is active: signaled if a later frame header or EOF alignment
    /// is malformed. Causes this response body to wake immediately and
    /// terminate with a gRPC `INVALID_ARGUMENT` trailer rather than hanging or
    /// delivering a stale status.
    request_framing_invalid: Option<Arc<crate::proxy::grpc_proxy::GrpcRequestFramingSignal>>,
    /// Ensures the synthesized `INVALID_ARGUMENT` trailer is emitted at most
    /// once and the subsequent poll ends the response stream cleanly.
    framing_error_trailers_emitted: bool,
    /// Exclusive backend-connection lease whose return to its idle pool is
    /// anchored to THIS body's terminal frame (issue #3731).
    ///
    /// Set only by the sidecar-ingress Unix HTTP/1.1 dispatch, which leases a
    /// physical connection exclusively for one request/response exchange. The
    /// lease may be returned only after a clean end-of-stream — either
    /// `Ready(None)` or a successful terminal frame after the inner body has
    /// already consumed backend EOF. Every other terminal (body error, client
    /// disconnect, early drop, timeout, abort, deadline expiry, shutdown)
    /// leaves it in place, so the field's own `Drop` retires the physical
    /// connection. Fail-closed by construction: forgetting to release costs one
    /// reused connection, never a mid-body handoff.
    ///
    /// `None` on every other dispatch path, so this is one pointer-sized
    /// `Option` on the ordinary response envelope.
    pooled_backend_lease: Option<Box<dyn PooledBackendLease>>,
}

/// An exclusive backend-connection lease held by a streaming response body
/// until the body reaches a terminal state (issue #3731).
///
/// Implemented by [`crate::proxy::unix_backend_pool`]'s HTTP/1.1 lease guard.
/// The contract has exactly two outcomes:
///
/// * [`Self::release_on_clean_eof`] — the body yielded `Ready(None)`, or yielded
///   a successful final frame while `Body::is_end_stream()` proved that the
///   backend EOF had already been consumed. The carrier may re-enter the idle
///   pool after the implementation confirms the wire dispatcher re-armed.
/// * `Drop` without that call — anything else. The implementation MUST retire
///   the connection rather than pool it.
pub trait PooledBackendLease: Send + 'static {
    /// Clean end-of-stream observed on the backend-owning body. Consumes the
    /// lease; the implementation decides whether the carrier is still healthy
    /// enough to pool.
    fn release_on_clean_eof(self: Box<Self>);
}

/// Transport for a [`PooledBackendLease`] from a backend dispatch function to
/// the response-body builder, carried in `http::Extensions` on the backend
/// `hyper::Response`.
///
/// `Extensions::insert` requires `Clone + Send + Sync`, which a lease itself is
/// not, so the lease lives behind an `Arc<Mutex<Option<..>>>`. Only one clone
/// is ever created (the insert), and [`Self::take`] moves the lease out at the
/// single consumption site. If the response is discarded before that site — an
/// `after_proxy` plugin replacing the body, a reject, a panic — the last `Arc`
/// drops the lease and the connection is retired, which is the fail-closed
/// direction.
#[derive(Clone)]
pub struct PooledBackendLeaseSlot(Arc<std::sync::Mutex<Option<Box<dyn PooledBackendLease>>>>);

impl PooledBackendLeaseSlot {
    pub fn new(lease: Box<dyn PooledBackendLease>) -> Self {
        Self(Arc::new(std::sync::Mutex::new(Some(lease))))
    }

    /// Move the lease out. Returns `None` if it was already taken.
    pub fn take(&self) -> Option<Box<dyn PooledBackendLease>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }
}

#[derive(Clone)]
struct DeferredBackendAdmissionOutcome {
    response_status: u16,
    backend_elapsed: Duration,
    /// Set on the gRPC fully-streaming path: a late client-upload overflow
    /// (`> max_grpc_recv_size_bytes`) RSTs the backend response stream after
    /// headers, surfacing as a body error. That is a client/gateway-side size
    /// violation, not a backend fault, so when this flag has tripped the limiter
    /// outcome is forced to `RequestBodyTooLarge` (which the limiter ignores)
    /// rather than letting the body error shrink the limit.
    request_body_exceeded: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// gRPC streaming responses finish HTTP 200 and carry the real outcome in a
    /// `grpc-status` trailer. When set, `poll_frame` inspects forwarded trailer
    /// frames and records the HTTP-mapped status of a non-OK gRPC status into
    /// `grpc_trailer_http_status`, so a backend gRPC failure (e.g. 14 -> 503)
    /// shrinks the limit instead of recording a healthy success at EOF.
    classify_grpc_trailer: bool,
    grpc_trailer_http_status: Option<u16>,
}

/// Notified when a gRPC streaming RESPONSE body reaches its terminal state, with
/// the same `(response_status, connection_error, error_class)` the deferred
/// backend-dispatch outcome would record. Implemented by the gRPC streaming probe
/// recorder (`proxy::mod`), which owns the circuit-breaker outcome and settles it
/// at the join of response completion + request-upload termination (#1649 item 3)
/// — recording a failure promptly but deferring a clean success until upload
/// termination so a late client-upload overflow cannot falsely heal the breaker.
pub(crate) trait GrpcResponseTerminalObserver: Send + Sync {
    fn on_response_terminal(
        &self,
        response_status: u16,
        connection_error: bool,
        error_class: Option<ErrorClass>,
    );
}

struct DeferredBackendDispatchOutcome {
    state: Arc<super::ProxyState>,
    proxy: Arc<crate::config::types::Proxy>,
    lb_snapshot: Arc<crate::load_balancer::LoadBalancerCacheInner>,
    selected_balancer: Option<Arc<crate::load_balancer::LoadBalancer>>,
    upstream_target: Option<Arc<crate::config::types::UpstreamTarget>>,
    final_cb_target_key: Option<String>,
    response_status: u16,
    connection_error: bool,
    error_class: Option<ErrorClass>,
    /// The breaker instance that admitted the attempt (issue #6799); the
    /// deferred record settles only on it, and only while it is still cached.
    cb_settlement: super::BreakerSettlement,
    skip_circuit_breaker_record: bool,
    backend_elapsed: Duration,
    request_body_exceeded: Option<Arc<std::sync::atomic::AtomicBool>>,
    classify_grpc_trailer: bool,
    grpc_trailer_http_status: Option<u16>,
    /// gRPC streaming: the recorder that owns the circuit-breaker outcome at the
    /// upload-termination join. When set, the CB is NOT recorded by
    /// `record_backend_outcome_no_conn_end` here (`skip_circuit_breaker_record`
    /// is `true`); instead the terminal `(status, connection_error, error_class)`
    /// is handed to the recorder, which settles the breaker.
    grpc_response_observer: Option<Arc<dyn GrpcResponseTerminalObserver>>,
    /// Direct-H2/HBONE: the breaker's open generation captured at admission. When
    /// `Some`, the deferred CB record is SKIPPED if the breaker has since opened a
    /// new cycle (`open_epoch` advanced) — a stream admitted while the breaker was
    /// CLOSED must not heal/reopen a later HALF_OPEN cycle it never probed (#1649
    /// round-4 B). Passive-health + least-latency still record (per-target, not
    /// per-cycle). `None` on the gRPC path, where the recorder does the check.
    deferred_admission_open_epoch: Option<u64>,
}

/// Inner body variant — buffered, streaming, or tracked-streaming.
enum ProxyBodyKind {
    /// Complete body already in memory.
    Full(Full<Bytes>),
    /// Streaming body passed through without tracking (zero overhead).
    Stream(Pin<Box<dyn http_body::Body<Data = Bytes, Error = ProxyBodyError> + Send + 'static>>),
    /// Streaming body with lightweight completion tracking.
    /// Records the timestamp of the last frame via a shared atomic —
    /// no closures, no string cloning, no per-request allocations beyond
    /// a single `Arc<StreamingMetrics>`.
    Tracked(TrackedBody),
}

/// Lightweight metrics shared between a streaming response body and a
/// deferred log task. Only an atomic timestamp and a completion flag —
/// no strings, no closures, no allocations per frame.
///
/// # Atomic ordering discipline
///
/// * `last_frame_nanos` — `Release` on every store (from `TrackedBody::poll_frame`
///   and from `record_bytes_sent`), paired with `Acquire` loads from the
///   observer (`last_frame_elapsed_ms`). `Release`/`Acquire` establishes
///   happens-before so any state the writer produced before the store is
///   visible to a reader that observes the store.
/// * `completed` — `Release` on the single store (from `mark_completed`,
///   or `poll_frame` on `Ready(None)`), paired with `Acquire` loads from
///   the observer (`completed()`). Same rationale as above.
///
/// `Relaxed` is intentionally NOT used: the observer typically reads both
/// `last_frame_nanos` and `completed` in sequence to form a coherent
/// "completion snapshot," and `Release`/`Acquire` ensures the reader sees
/// both values as a consistent pair.
pub struct StreamingMetrics {
    /// Reference `Instant` — stored once at creation. The atomic stores
    /// elapsed nanos relative to this baseline to avoid u64 overflow.
    baseline: Instant,
    /// Elapsed nanos from `baseline` when the last frame was sent (or 0
    /// if no frame has been sent yet).
    last_frame_nanos: AtomicU64,
    /// Whether the body completed successfully (all frames sent).
    completed: AtomicBool,
}

impl StreamingMetrics {
    pub fn new(baseline: Instant) -> Self {
        Self {
            baseline,
            last_frame_nanos: AtomicU64::new(0),
            completed: AtomicBool::new(false),
        }
    }

    /// Total elapsed milliseconds from baseline to the last frame, or `None`
    /// if no frame was ever sent.
    pub fn last_frame_elapsed_ms(&self) -> Option<f64> {
        let nanos = self.last_frame_nanos.load(Ordering::Acquire);
        if nanos == 0 {
            None
        } else {
            Some(nanos as f64 / 1_000_000.0)
        }
    }

    /// Whether the body finished sending all frames (vs client disconnect / drop).
    pub fn completed(&self) -> bool {
        self.completed.load(Ordering::Acquire)
    }
}

/// A streaming body wrapper that records completion timing via a shared
/// `Arc<StreamingMetrics>`. Cost per frame: one `Instant::now()` +
/// one atomic store. No closures, no string cloning, no `tokio::spawn`.
pub struct TrackedBody {
    inner: Pin<Box<dyn http_body::Body<Data = Bytes, Error = ProxyBodyError> + Send + 'static>>,
    metrics: Arc<StreamingMetrics>,
    /// DATA bytes still owed by a body with an exact size hint. hyper stops
    /// polling a length-framed body once those bytes are written, before its
    /// `Ready(None)`, so reaching zero is completion too (issue #5588).
    remaining: Option<u64>,
}

impl TrackedBody {
    pub fn new(
        inner: Pin<Box<dyn http_body::Body<Data = Bytes, Error = ProxyBodyError> + Send + 'static>>,
        metrics: Arc<StreamingMetrics>,
    ) -> Self {
        let remaining = inner.size_hint().exact().filter(|len| *len > 0);
        Self {
            inner,
            metrics,
            remaining,
        }
    }
}

impl http_body::Body for TrackedBody {
    type Data = Bytes;
    type Error = ProxyBodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(None) => {
                // Body complete — record final timestamp
                let elapsed = this.metrics.baseline.elapsed().as_nanos() as u64;
                this.metrics
                    .last_frame_nanos
                    .store(elapsed, Ordering::Release);
                this.metrics.completed.store(true, Ordering::Release);
                Poll::Ready(None)
            }
            Poll::Ready(Some(Ok(frame))) => {
                // Frame sent — update last-frame timestamp (one atomic store)
                let elapsed = this.metrics.baseline.elapsed().as_nanos() as u64;
                this.metrics
                    .last_frame_nanos
                    .store(elapsed, Ordering::Release);
                if let (Some(remaining), Some(data)) = (this.remaining.as_mut(), frame.data_ref()) {
                    *remaining = remaining.saturating_sub(data.len() as u64);
                    if *remaining == 0 {
                        this.metrics.completed.store(true, Ordering::Release);
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// Buffered gRPC response body that preserves wire trailers.
///
/// The proxy may need the full gRPC response body in memory for body plugins or
/// `response_body_mode = Buffer`, but a non-empty gRPC response must still end
/// with an HTTP/2 trailers frame carrying `grpc-status`. `Full<Bytes>` cannot
/// emit that terminal frame, so this tiny body yields the buffered DATA once,
/// then the sanitized trailers collected from the backend. Buffered plain-HTTP
/// responses that carried trailers use the same shape
/// ([`ProxyBody::buffered_with_trailers`]).
struct BufferedGrpcBody {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl BufferedGrpcBody {
    fn new(data: Bytes, trailers: HeaderMap) -> Self {
        Self {
            data: Some(data),
            trailers: Some(trailers),
        }
    }
}

impl http_body::Body for BufferedGrpcBody {
    type Data = Bytes;
    type Error = ProxyBodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(data) = this.data.take()
            && !data.is_empty()
        {
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        if let Some(trailers) = this.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none() && self.trailers.is_none()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        let mut hint = http_body::SizeHint::new();
        let len = self.data.as_ref().map_or(0, Bytes::len) as u64;
        hint.set_exact(len);
        hint
    }
}

const GRPC_WEB_TERMINAL_STATUS_UNSET: u64 = u64::MAX;
/// Pass-through outcomes that name no readable status. They share the atomic
/// that carries a readable `u32` status, so both lie above `u32::MAX`.
const GRPC_WEB_PASSTHROUGH_COMPRESSED_TRAILER: u64 = u64::MAX - 1;
const GRPC_WEB_PASSTHROUGH_CONTENT_ENCODED: u64 = u64::MAX - 2;

fn encode_passthrough_grpc_status(outcome: Option<PassthroughGrpcStatus>) -> u64 {
    use crate::plugins::grpc_web::GrpcWebTrailerUnreadable::{
        CompressedTrailerFrame, ContentEncodedBody,
    };
    match outcome {
        None => GRPC_WEB_TERMINAL_STATUS_UNSET,
        Some(PassthroughGrpcStatus::Status(code)) => u64::from(code),
        Some(PassthroughGrpcStatus::Unreadable(CompressedTrailerFrame)) => {
            GRPC_WEB_PASSTHROUGH_COMPRESSED_TRAILER
        }
        Some(PassthroughGrpcStatus::Unreadable(ContentEncodedBody)) => {
            GRPC_WEB_PASSTHROUGH_CONTENT_ENCODED
        }
    }
}

fn decode_passthrough_grpc_status(value: u64) -> Option<PassthroughGrpcStatus> {
    use crate::plugins::grpc_web::GrpcWebTrailerUnreadable::{
        CompressedTrailerFrame, ContentEncodedBody,
    };
    let reason = match value {
        GRPC_WEB_TERMINAL_STATUS_UNSET => return None,
        GRPC_WEB_PASSTHROUGH_COMPRESSED_TRAILER => CompressedTrailerFrame,
        GRPC_WEB_PASSTHROUGH_CONTENT_ENCODED => ContentEncodedBody,
        // Every other stored value came from a `u32` status.
        code => return Some(PassthroughGrpcStatus::Status(code as u32)),
    };
    Some(PassthroughGrpcStatus::Unreadable(reason))
}

/// Incremental native-gRPC to gRPC-Web response adapter.
///
/// Native DATA is forwarded immediately (or independently base64-encoded in
/// text mode). A native trailer frame is consumed and replaced by exactly one
/// gRPC-Web trailer DATA frame. Clean EOF without trailers also emits one
/// synthesized terminal frame, while backend errors propagate unchanged and
/// never gain a false clean status.
///
/// Every DATA frame it releases — translated (base64-expanded in text mode)
/// message bytes, a gateway deadline terminal, and the generated trailer frame
/// — is charged against the effective response ceiling through
/// [`response_output_crosses_ceiling`]. The backend body below is already
/// bounded on its own bytes; this bounds the translated representation the
/// client actually receives. A frame that would cross ends the body with the
/// shared `ResponseBodyTooLarge` error instead (an H1 abort / H2 reset), and no
/// terminal status is recorded for a trailer frame that was never sent.
struct GrpcWebStreamingBody {
    inner: ProxyBody,
    text_mode: bool,
    http_status: u16,
    initial_terminal_metadata: Option<std::collections::HashMap<String, String>>,
    terminal_status: Arc<AtomicU64>,
    terminal_emitted: bool,
    failed: bool,
    /// Effective client-facing response ceiling (`0` = unlimited).
    max_response_body_size_bytes: usize,
    /// Translated DATA bytes released to the client so far.
    emitted_bytes: u64,
    /// The backend/intermediary answered with an HTTP error whose entity is not
    /// a gRPC message stream (a `text/plain` or `text/html` error document).
    ///
    /// gRPC-Web bodies are a frame sequence, so those bytes cannot be forwarded:
    /// prepended to the synthesized terminal frame they make the WHOLE response
    /// unparseable, and a client then cannot read the mapped status it is being
    /// told about. The entity is drained and dropped; the terminal frame alone
    /// is emitted. Decided once from the pristine backend response by
    /// `grpc_web::unframed_backend_error_entity` — never from these bytes.
    suppress_backend_entity: bool,
    /// Frame boundaries of the native backend DATA relayed so far, as the
    /// gRPC-Web client will parse them.
    backend_frames: crate::plugins::grpc_web::BackendFrameBoundaryTracker,
    /// The backend wrote a trailer frame into its message stream. Nothing from
    /// that frame on is relayed; the next poll emits the gateway's `INTERNAL`
    /// terminal instead, so the client never reads backend-authored trailers
    /// in place of the governed trailer frame.
    backend_trailer_frame_rejected: bool,
}

impl GrpcWebStreamingBody {
    /// Charge `len` translated bytes against the output ceiling. `false` means
    /// the frame must not be released; the body is then failed.
    fn charge_output(&mut self, len: usize) -> bool {
        if response_output_crosses_ceiling(
            self.max_response_body_size_bytes,
            self.emitted_bytes,
            len,
        ) {
            self.failed = true;
            return false;
        }
        self.emitted_bytes = self.emitted_bytes.saturating_add(len as u64);
        true
    }

    /// Release one translated message DATA frame under the output ceiling.
    fn release_data(&mut self, data: Bytes) -> Poll<Option<Result<Frame<Bytes>, ProxyBodyError>>> {
        if !self.charge_output(data.len()) {
            return Poll::Ready(Some(Err(response_body_too_large_error())));
        }
        Poll::Ready(Some(Ok(Frame::data(data))))
    }

    fn terminal_data(
        &mut self,
        trailers: std::collections::HashMap<String, String>,
    ) -> Poll<Option<Result<Frame<Bytes>, ProxyBodyError>>> {
        let (data, grpc_status) = crate::plugins::grpc_web::build_streaming_trailer_data(
            &trailers,
            self.http_status,
            self.text_mode,
        );
        // The generated trailer frame is client-visible DATA too: an in-limit
        // message body cannot carry it past the ceiling.
        if !self.charge_output(data.len()) {
            return Poll::Ready(Some(Err(response_body_too_large_error())));
        }
        self.terminal_status
            .store(u64::from(grpc_status), Ordering::Release);
        self.terminal_emitted = true;
        Poll::Ready(Some(Ok(Frame::data(data))))
    }

    /// Terminal for a backend that wrote a trailer frame into its message
    /// stream: a fixed `INTERNAL` status that carries none of its metadata.
    fn backend_trailer_frame_terminal(
        &mut self,
    ) -> Poll<Option<Result<Frame<Bytes>, ProxyBodyError>>> {
        let trailers = std::collections::HashMap::from([
            (
                "grpc-status".to_string(),
                crate::proxy::grpc_proxy::grpc_status::INTERNAL.to_string(),
            ),
            (
                "grpc-message".to_string(),
                crate::plugins::grpc_web::BACKEND_TRAILER_FRAME_REJECTED_MESSAGE.to_string(),
            ),
        ]);
        self.terminal_data(trailers)
    }
}

impl http_body::Body for GrpcWebStreamingBody {
    type Data = Bytes;
    type Error = ProxyBodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.terminal_emitted || this.failed {
            return Poll::Ready(None);
        }
        if this.backend_trailer_frame_rejected {
            return this.backend_trailer_frame_terminal();
        }

        loop {
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(error))) => {
                    this.failed = true;
                    return Poll::Ready(Some(Err(error)));
                }
                Poll::Ready(Some(Ok(frame))) if frame.is_data() => {
                    let data = match frame.into_data() {
                        Ok(data) => data,
                        Err(_) => {
                            this.failed = true;
                            return Poll::Ready(Some(Err(Box::new(std::io::Error::other(
                                "gRPC-Web streaming adapter received an invalid DATA frame",
                            )))));
                        }
                    };
                    // An inner client-deadline or authorization-lifetime wrapper may
                    // already have produced a body-framed gRPC-Web terminal status.
                    // Preserve it verbatim (especially text mode, which is already
                    // base64-encoded) and expose its status to the outer deferred
                    // logger. Keyed on the wrapper's own emission, not on `fired`,
                    // which the response pump can set while an ordinary backend
                    // frame is on its way up (issue #7177).
                    if let Some(terminal_status) = this.inner.emitted_deadline_terminal_status() {
                        if !this.charge_output(data.len()) {
                            return Poll::Ready(Some(Err(response_body_too_large_error())));
                        }
                        this.terminal_status
                            .store(u64::from(terminal_status), Ordering::Release);
                        this.terminal_emitted = true;
                        return Poll::Ready(Some(Ok(Frame::data(data))));
                    }
                    // A non-gRPC HTTP error entity is drained, never forwarded:
                    // see `suppress_backend_entity`. Keep polling so the
                    // terminal frame is still emitted from EOF or trailers.
                    if this.suppress_backend_entity {
                        continue;
                    }
                    // A frame the client would read as trailers never leaves
                    // the gateway: relay the whole frames ahead of it, then end
                    // with the gateway's own terminal (see
                    // `BackendFrameBoundaryTracker`).
                    let data = match this.backend_frames.find_trailer_frame(&data) {
                        None => data,
                        Some(offset) => {
                            this.backend_trailer_frame_rejected = true;
                            crate::warn_sampled!(
                                "gRPC-Web translation ended the response: backend wrote a \
                                 trailer frame into its message stream"
                            );
                            if offset == 0 {
                                return this.backend_trailer_frame_terminal();
                            }
                            data.slice(..offset)
                        }
                    };
                    let encoded =
                        crate::plugins::grpc_web::encode_streaming_data(data, this.text_mode);
                    return this.release_data(encoded);
                }
                Poll::Ready(Some(Ok(frame))) if frame.is_trailers() => {
                    let trailers = match frame.into_trailers() {
                        Ok(trailers) => trailers,
                        Err(_) => {
                            this.failed = true;
                            return Poll::Ready(Some(Err(Box::new(std::io::Error::other(
                                "gRPC-Web streaming adapter received an invalid trailer frame",
                            )))));
                        }
                    };
                    let mut collected = std::collections::HashMap::new();
                    super::grpc_proxy::collect_buffered_grpc_trailers(&trailers, &mut collected);
                    return this.terminal_data(collected);
                }
                Poll::Ready(Some(Ok(_))) => {
                    this.failed = true;
                    return Poll::Ready(Some(Err(Box::new(std::io::Error::other(
                        "gRPC-Web streaming adapter received an unsupported frame",
                    )))));
                }
                Poll::Ready(None) => {
                    let trailers = this.initial_terminal_metadata.take().unwrap_or_default();
                    return this.terminal_data(trailers);
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.terminal_emitted || self.failed
    }

    fn size_hint(&self) -> http_body::SizeHint {
        // Text encoding and the terminal trailer frame make the final length
        // unknown until the backend completes.
        http_body::SizeHint::new()
    }
}

/// Pass-through gRPC-Web response relay.
///
/// The route has no `grpc_web` translator and the backend already answers in
/// gRPC-Web, so every backend DATA byte, including the backend's own trailer
/// frame, is forwarded unchanged and a clean EOF adds nothing. Synthesizing a
/// terminal here would append a second trailer frame after the backend's and
/// misreport the RPC status.
///
/// The backend's trailer frame is read, never rewritten, so the outer body can
/// log and classify the status the client actually received. The only frame
/// this relay authors is a gateway terminal: when a client-deadline or
/// authorization-lifetime wrapper below it ends the stream with native
/// trailers, those become one gRPC-Web trailer frame, because a gRPC-Web client
/// cannot read HTTP trailers.
///
/// The authoritative gRPC message counter, when one is attached, is fed from
/// the same observer: it counts decoded message frames, never the backend's
/// trailer frame or the base64 text of `grpc-web-text`.
struct GrpcWebPassthroughBody {
    inner: ProxyBody,
    text_mode: bool,
    http_status: u16,
    observer: crate::plugins::grpc_web::GrpcWebTrailerStatusObserver,
    observed_status: Arc<AtomicU64>,
    grpc_messages: Option<Arc<AtomicU64>>,
    messages_published: u64,
    terminal_status: Arc<AtomicU64>,
    terminal_emitted: bool,
    failed: bool,
}

impl GrpcWebPassthroughBody {
    /// Status of a gateway terminal that a deadline wrapper below this relay
    /// has emitted, or `None` while the backend still owns the stream. The
    /// authorization deadline wins over a client-chosen deadline.
    fn gateway_terminal_status(&self) -> Option<u32> {
        self.inner.emitted_deadline_terminal_status()
    }
}

impl http_body::Body for GrpcWebPassthroughBody {
    type Data = Bytes;
    type Error = ProxyBodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.terminal_emitted || this.failed {
            return Poll::Ready(None);
        }
        let frame = match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => return Poll::Ready(None),
            Poll::Ready(Some(Err(error))) => {
                this.failed = true;
                return Poll::Ready(Some(Err(error)));
            }
            Poll::Ready(Some(Ok(frame))) => frame,
        };
        let gateway_terminal = this.gateway_terminal_status();
        if let Some(data) = frame.data_ref() {
            if let Some(status) = gateway_terminal {
                // The wrapper below already framed its terminal as gRPC-Web
                // DATA; forward it verbatim and expose its status.
                this.terminal_status
                    .store(u64::from(status), Ordering::Release);
                this.terminal_emitted = true;
            } else {
                this.observer.push(data);
                let observed = encode_passthrough_grpc_status(this.observer.outcome());
                this.observed_status.store(observed, Ordering::Release);
                if let Some(messages) = this.grpc_messages.as_ref() {
                    let counted = this.observer.messages();
                    if counted > this.messages_published {
                        messages.fetch_add(counted - this.messages_published, Ordering::Release);
                        this.messages_published = counted;
                    }
                }
            }
            return Poll::Ready(Some(Ok(frame)));
        }
        if gateway_terminal.is_some() && frame.is_trailers() {
            let trailers = match frame.into_trailers() {
                Ok(trailers) => trailers,
                Err(_) => {
                    this.failed = true;
                    return Poll::Ready(Some(Err(Box::new(std::io::Error::other(
                        "gRPC-Web pass-through relay received an invalid trailer frame",
                    )))));
                }
            };
            let mut collected = std::collections::HashMap::new();
            super::grpc_proxy::collect_buffered_grpc_trailers(&trailers, &mut collected);
            let (data, grpc_status) = crate::plugins::grpc_web::build_streaming_trailer_data(
                &collected,
                this.http_status,
                this.text_mode,
            );
            this.terminal_status
                .store(u64::from(grpc_status), Ordering::Release);
            this.terminal_emitted = true;
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        // Backend-authored HTTP trailers are part of the pass-through response.
        Poll::Ready(Some(Ok(frame)))
    }

    fn is_end_stream(&self) -> bool {
        self.terminal_emitted || self.failed || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        // The relay forwards the backend's bytes unchanged. The deadline
        // wrappers below it own their hints for the terminals they can emit.
        self.inner.size_hint()
    }
}

/// Immediately-EOF body that never advertises an exact length.
///
/// Used for HTTP 205 responses so Hyper does not synthesize
/// `Content-Length: 0` the way it does for ordinary empty `Full` bodies.
struct EmptyUnknownLengthBody {
    done: bool,
}

impl http_body::Body for EmptyUnknownLengthBody {
    type Data = Bytes;
    type Error = ProxyBodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.done = true;
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        self.done
    }

    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::new()
    }
}

impl ProxyBody {
    /// Create a buffered body from bytes.
    pub fn full(data: impl Into<Bytes>) -> Self {
        Self {
            kind: ProxyBodyKind::Full(Full::new(data.into())),
            _request_guard: None,
            _reqwest_backend_guard: None,
            _per_ip_request_guard: None,
            _frontend_stream: None,
            _lb_connection_guard: None,
            _backend_admission_permits: None,
            backend_admission_outcome: None,
            backend_dispatch_outcome: None,
            client_grpc_deadline: None,
            client_grpc_deadline_pump: None,
            route_request_deadline_fired: None,
            route_request_deadline_at: None,
            stream_auth_deadline: None,
            auth_settled_watchdog: None,
            grpc_web_terminal_status: None,
            grpc_web_passthrough_status: None,
            logger: None,
            bytes_streamed: AtomicU64::new(0),
            grpc_messages: None,
            grpc_scanner: None,
            success_on_drop_after_bytes: None,
            polled: AtomicBool::new(false),
            _held_frontend_grpc_upload: None,
            request_framing_invalid: None,
            framing_error_trailers_emitted: false,
            pooled_backend_lease: None,
        }
    }

    /// Create a buffered body from a string slice.
    pub fn from_string(s: &str) -> Self {
        Self::full(Bytes::from(s.to_string()))
    }

    /// `HEAD` wire contract at the frontend response boundary: drop the bytes
    /// of a buffered, non-empty body and return their length, so the caller
    /// can keep the representation `Content-Length`. Every guard the body
    /// carries is kept. Streaming bodies are untouched; a backend's `HEAD`
    /// response is already empty.
    pub(crate) fn take_buffered_head_body(&mut self) -> Option<u64> {
        use http_body::Body as _;
        let ProxyBodyKind::Full(body) = &self.kind else {
            return None;
        };
        let len = body.size_hint().exact().filter(|len| *len > 0)?;
        self.kind = ProxyBodyKind::Full(Full::default());
        Some(len)
    }

    /// Create an empty body.
    pub fn empty() -> Self {
        Self {
            kind: ProxyBodyKind::Full(Full::default()),
            _request_guard: None,
            _reqwest_backend_guard: None,
            _per_ip_request_guard: None,
            _frontend_stream: None,
            _lb_connection_guard: None,
            _backend_admission_permits: None,
            backend_admission_outcome: None,
            backend_dispatch_outcome: None,
            client_grpc_deadline: None,
            client_grpc_deadline_pump: None,
            route_request_deadline_fired: None,
            route_request_deadline_at: None,
            stream_auth_deadline: None,
            auth_settled_watchdog: None,
            grpc_web_terminal_status: None,
            grpc_web_passthrough_status: None,
            logger: None,
            bytes_streamed: AtomicU64::new(0),
            grpc_messages: None,
            grpc_scanner: None,
            success_on_drop_after_bytes: None,
            polled: AtomicBool::new(false),
            _held_frontend_grpc_upload: None,
            request_framing_invalid: None,
            framing_error_trailers_emitted: false,
            pooled_backend_lease: None,
        }
    }

    /// Empty body for a finalized response status.
    ///
    /// Hyper's HTTP/1 server auto-inserts `Content-Length: 0` for empty
    /// `is_end_stream()` bodies on every status except 204/304 (and 1xx /
    /// successful CONNECT). RFC 9110 forbids content on 205 as well, and
    /// Ferrum's synthetic contract strips `Content-Length` for 204/205/304.
    /// For 205, use an immediately-EOF body with an unknown size hint so
    /// Hyper frames with chunked TE (H1) or END_STREAM without synthesizing
    /// `Content-Length` (H2) instead of advertising `Content-Length: 0`.
    pub fn empty_for_response_status(status: u16) -> Self {
        if status == 205 {
            Self::streaming(Box::pin(EmptyUnknownLengthBody { done: false }))
        } else {
            Self::empty()
        }
    }

    /// Create a buffered gRPC response body that emits DATA followed by
    /// trailers. Callers should use trailers-only headers instead when `data`
    /// is empty.
    pub(crate) fn buffered_grpc_with_trailers(data: impl Into<Bytes>, trailers: HeaderMap) -> Self {
        Self::streaming(Box::pin(BufferedGrpcBody::new(data.into(), trailers)))
    }

    /// Create a buffered plain-HTTP response body that emits DATA followed by
    /// the backend's already-sanitized trailer section (issue #5760). Same
    /// frame shape as [`Self::buffered_grpc_with_trailers`]; the separate name
    /// keeps plain-response callers from reading as gRPC.
    pub(crate) fn buffered_with_trailers(data: Bytes, trailers: HeaderMap) -> Self {
        Self::streaming(Box::pin(BufferedGrpcBody::new(data, trailers)))
    }

    /// Translate a live native-gRPC body into an incremental gRPC-Web body.
    ///
    /// Backend-connection and request-lifetime guards remain on the inner body.
    /// Admission/dispatch outcome classifiers and client-visible logging move
    /// to the returned outer body, where the body-framed terminal status can
    /// classify synthesized missing-trailer errors and encoded deadlines while
    /// text expansion and terminal DATA bytes are counted exactly once.
    /// `suppress_backend_entity` drops a non-gRPC HTTP error entity instead of
    /// framing it; see [`GrpcWebStreamingBody::suppress_backend_entity`].
    /// `max_response_body_size_bytes` is the request's effective response
    /// ceiling (`0` = unlimited), charged against the TRANSLATED bytes the
    /// client receives, including the generated trailer frame.
    pub(crate) fn into_grpc_web_streaming(
        self,
        content_type: &str,
        http_status: u16,
        initial_terminal_metadata: Option<std::collections::HashMap<String, String>>,
        suppress_backend_entity: bool,
        max_response_body_size_bytes: usize,
    ) -> Self {
        let mut inner = self;
        let client_grpc_deadline = inner.client_grpc_deadline.clone();
        let stream_auth_deadline = inner.stream_auth_deadline.clone();
        let auth_settled_watchdog = inner.auth_settled_watchdog.take();
        let logger = inner.logger.take();
        let backend_admission_permits = inner._backend_admission_permits.take();
        let backend_admission_outcome = inner.backend_admission_outcome.take();
        let backend_dispatch_outcome = inner.backend_dispatch_outcome.take();
        let terminal_status = Arc::new(AtomicU64::new(GRPC_WEB_TERMINAL_STATUS_UNSET));
        let adapter = GrpcWebStreamingBody {
            inner,
            text_mode: crate::plugins::grpc_web::is_grpc_web_text(content_type),
            http_status,
            initial_terminal_metadata,
            terminal_status: Arc::clone(&terminal_status),
            terminal_emitted: false,
            failed: false,
            max_response_body_size_bytes,
            emitted_bytes: 0,
            suppress_backend_entity,
            backend_frames: crate::plugins::grpc_web::BackendFrameBoundaryTracker::default(),
            backend_trailer_frame_rejected: false,
        };
        let mut body = Self::streaming(Box::pin(adapter));
        body._backend_admission_permits = backend_admission_permits;
        body.backend_admission_outcome = backend_admission_outcome;
        body.backend_dispatch_outcome = backend_dispatch_outcome;
        body.client_grpc_deadline = client_grpc_deadline;
        body.stream_auth_deadline = stream_auth_deadline;
        body.auth_settled_watchdog = auth_settled_watchdog;
        body.grpc_web_terminal_status = Some(terminal_status);
        body.logger = logger;
        body
    }

    /// Wrap a PASS-THROUGH gRPC-Web response: the backend already answers in
    /// gRPC-Web, so its bytes and its own trailer frame reach the client
    /// unchanged and nothing is appended at EOF (see
    /// [`GrpcWebPassthroughBody`]). `framing` names the response framing the
    /// backend's trailer frame is read in, and whether a content-coding hides
    /// it.
    ///
    /// Ownership moves exactly as in [`Self::into_grpc_web_streaming`]: guards
    /// stay on the inner body, while outcome classifiers and the deferred
    /// logger move to the returned outer body so the backend's terminal status
    /// is logged and classified once, at the end of the client-visible body.
    ///
    /// A gRPC message counter attached below moves into the relay: the inner
    /// body's native length-prefix scanner would count the backend's `0x80`
    /// trailer frame as a message and would scan `grpc-web-text` base64 as if
    /// it were frames, so the relay counts decoded message frames instead.
    pub(crate) fn into_grpc_web_passthrough_streaming(
        self,
        framing: PassthroughFraming,
        http_status: u16,
    ) -> Self {
        let mut inner = self;
        let grpc_messages = inner.grpc_messages.take();
        inner.grpc_scanner = None;
        let client_grpc_deadline = inner.client_grpc_deadline.clone();
        let stream_auth_deadline = inner.stream_auth_deadline.clone();
        let auth_settled_watchdog = inner.auth_settled_watchdog.take();
        let logger = inner.logger.take();
        let backend_admission_permits = inner._backend_admission_permits.take();
        let backend_admission_outcome = inner.backend_admission_outcome.take();
        let backend_dispatch_outcome = inner.backend_dispatch_outcome.take();
        let terminal_status = Arc::new(AtomicU64::new(GRPC_WEB_TERMINAL_STATUS_UNSET));
        let observer = framing.observer();
        let initial_status = encode_passthrough_grpc_status(observer.outcome());
        let observed_status = Arc::new(AtomicU64::new(initial_status));
        let relay = GrpcWebPassthroughBody {
            inner,
            text_mode: framing.text_mode,
            http_status,
            observer,
            observed_status: Arc::clone(&observed_status),
            grpc_messages,
            messages_published: 0,
            terminal_status: Arc::clone(&terminal_status),
            terminal_emitted: false,
            failed: false,
        };
        let mut body = Self::streaming(Box::pin(relay));
        body._backend_admission_permits = backend_admission_permits;
        body.backend_admission_outcome = backend_admission_outcome;
        body.backend_dispatch_outcome = backend_dispatch_outcome;
        body.client_grpc_deadline = client_grpc_deadline;
        body.stream_auth_deadline = stream_auth_deadline;
        body.auth_settled_watchdog = auth_settled_watchdog;
        body.grpc_web_terminal_status = Some(terminal_status);
        body.grpc_web_passthrough_status = Some(observed_status);
        body.logger = logger;
        body
    }

    /// Terminal status of the backend's final body frame on a pass-through
    /// gRPC-Web response, when one has been observed.
    fn grpc_web_passthrough_outcome(&self) -> Option<PassthroughGrpcStatus> {
        self.grpc_web_passthrough_status
            .as_ref()
            .and_then(|status| decode_passthrough_grpc_status(status.load(Ordering::Acquire)))
    }

    /// Whether a body dropped without its terminal poll is nevertheless proven
    /// to have ended: a protocol adapter's declared byte count was reached, or
    /// an inner wrapper already reports end-of-stream.
    fn proved_complete_on_drop(&self, client_deadline_fired: bool) -> bool {
        self.success_on_drop_after_bytes
            .is_some_and(|expected| self.bytes_streamed.load(Ordering::Relaxed) == expected)
            || (!client_deadline_fired && self.proved_end_of_stream_on_drop())
    }

    /// Feed a terminal gRPC status into deferred admission and dispatch
    /// accounting. gRPC failures complete under HTTP 200, so a non-OK status is
    /// mapped once and recorded for both classifiers.
    fn classify_grpc_terminal_status(&mut self, code: u32) {
        if code == 0 {
            return;
        }
        let status = crate::proxy::grpc_proxy::grpc_status_to_http_status(code);
        if let Some(outcome) = self.backend_admission_outcome.as_mut()
            && outcome.classify_grpc_trailer
        {
            outcome.grpc_trailer_http_status = Some(status);
        }
        if let Some(outcome) = self.backend_dispatch_outcome.as_mut()
            && outcome.classify_grpc_trailer
        {
            outcome.grpc_trailer_http_status = Some(status);
        }
    }

    /// Attach a [`RequestGuard`] to this body so the `active_requests`
    /// counter stays incremented until hyper finishes sending the response.
    pub fn with_request_guard(mut self, guard: crate::overload::RequestGuard) -> Self {
        self._request_guard = Some(guard);
        self
    }

    pub fn with_reqwest_backend_guard(
        mut self,
        guard: crate::runtime_metrics::ReqwestBackendRequestGuard,
    ) -> Self {
        self._reqwest_backend_guard = Some(guard);
        self
    }

    /// Retain an unread frontend gRPC upload until this response body is
    /// dropped. This keeps request ownership coupled to the synthesized
    /// Trailers-Only response lifecycle as an H2 defense-in-depth measure;
    /// the client still handles the legal post-response NO_ERROR reset (#2057).
    pub(crate) fn with_held_frontend_grpc_upload(
        mut self,
        upload: crate::proxy::grpc_proxy::GrpcBody,
    ) -> Self {
        self._held_frontend_grpc_upload = Some(Box::new(upload));
        self
    }

    pub(crate) fn with_per_ip_request_guard(mut self, guard: super::PerIpRequestGuard) -> Self {
        self._per_ip_request_guard = Some(guard);
        self
    }

    pub(crate) fn with_frontend_stream(
        mut self,
        stream: super::frontend_affinity::FrontendStream,
    ) -> Self {
        self._frontend_stream = Some(stream);
        self
    }

    pub(crate) fn with_lb_connection_guard(
        mut self,
        guard: super::LoadBalancerConnectionGuard,
    ) -> Self {
        self._lb_connection_guard = Some(guard);
        self
    }

    /// Anchor an exclusive pooled backend-connection lease to this body's
    /// terminal frame (issue #3731).
    ///
    /// Must be applied to the body that OWNS the backend stream, so that this
    /// body's `Ready(None)` really is the backend's end-of-stream. The
    /// coalescer, size limiter and deadline wrapper all decorate that same
    /// `ProxyBody`, so they are covered; a bridge that moves the backend body
    /// into a separate task and feeds the client from a channel (the response
    /// inspector) is NOT — its channel closes on policy cuts and task
    /// cancellation too, neither of which is a backend EOF. The lease is
    /// returned only after [`ProxyBody::poll_frame`] proves a clean backend end:
    /// either `Ready(None)` or a successful terminal frame whose inner body now
    /// reports `is_end_stream()`. Every other exit drops it, which retires the
    /// physical connection.
    pub fn with_pooled_backend_lease(mut self, lease: Box<dyn PooledBackendLease>) -> Self {
        self.pooled_backend_lease = Some(lease);
        self
    }

    /// Hold the backend-admission permit for the lifetime of a streamed response
    /// body and record its outcome when the body reaches a terminal state.
    ///
    /// `backend_elapsed` is TTFB (captured at header arrival), so the adaptive
    /// limiter's latency signal is TTFB even though the in-flight slot is held
    /// for the full body. Unlike a WebSocket session this slot is still
    /// transient (it frees at body completion), so this deliberately uses the
    /// growth-allowing `record_backend_outcome`, not the holding variant — see
    /// `AdaptiveConcurrencyPermit::record_success_latency`.
    pub(crate) fn with_deferred_backend_admission_outcome(
        mut self,
        permits: crate::plugins::BackendAdmissionPermitSet,
        response_status: u16,
        backend_elapsed: Duration,
    ) -> Self {
        self._backend_admission_permits = Some(permits);
        self.backend_admission_outcome = Some(DeferredBackendAdmissionOutcome {
            response_status,
            backend_elapsed,
            request_body_exceeded: None,
            classify_grpc_trailer: false,
            grpc_trailer_http_status: None,
        });
        self
    }

    /// Enable gRPC trailer classification for the deferred admission outcome:
    /// `poll_frame` will read the `grpc-status` from forwarded trailer frames and
    /// (for a non-OK status) record the HTTP-mapped status so a backend gRPC
    /// failure on a streaming response shrinks the limit instead of recording a
    /// healthy success at EOF. No-op when no deferred admission outcome is set.
    pub(crate) fn with_grpc_trailer_admission_classification(mut self) -> Self {
        if let Some(outcome) = self.backend_admission_outcome.as_mut() {
            outcome.classify_grpc_trailer = true;
        }
        self
    }

    /// Record backend health and load-balancer latency when a streaming response
    /// reaches a terminal state. Connection-end accounting is still owned by
    /// `LoadBalancerConnectionGuard`, so this uses the no-connection-end outcome
    /// path just like HTTP streaming responses.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_deferred_backend_dispatch_outcome(
        mut self,
        state: Arc<super::ProxyState>,
        proxy: Arc<crate::config::types::Proxy>,
        lb_snapshot: Arc<crate::load_balancer::LoadBalancerCacheInner>,
        selected_balancer: Option<Arc<crate::load_balancer::LoadBalancer>>,
        upstream_target: Option<Arc<crate::config::types::UpstreamTarget>>,
        final_cb_target_key: Option<String>,
        response_status: u16,
        connection_error: bool,
        error_class: Option<ErrorClass>,
        cb_settlement: super::BreakerSettlement,
        skip_circuit_breaker_record: bool,
        backend_elapsed: Duration,
    ) -> Self {
        self.backend_dispatch_outcome = Some(DeferredBackendDispatchOutcome {
            state,
            proxy,
            lb_snapshot,
            selected_balancer,
            upstream_target,
            final_cb_target_key,
            response_status,
            connection_error,
            error_class,
            cb_settlement,
            skip_circuit_breaker_record,
            backend_elapsed,
            request_body_exceeded: None,
            classify_grpc_trailer: false,
            grpc_trailer_http_status: None,
            grpc_response_observer: None,
            deferred_admission_open_epoch: None,
        });
        self
    }

    /// Tag the deferred backend-dispatch outcome with the breaker's open
    /// generation captured at admission (direct-H2/HBONE #1649 round-4 B). The CB
    /// is skipped at completion if the breaker has since opened a new cycle.
    /// No-op when no deferred dispatch outcome is attached.
    pub(crate) fn with_deferred_dispatch_admission_open_epoch(mut self, epoch: u64) -> Self {
        if let Some(outcome) = self.backend_dispatch_outcome.as_mut() {
            outcome.deferred_admission_open_epoch = Some(epoch);
        }
        self
    }

    /// Enable gRPC trailer classification for deferred backend dispatch outcome:
    /// passive health and least-latency should see `grpc-status: 14` as a 503
    /// backend result, not a healthy HTTP 200.
    pub(crate) fn with_grpc_trailer_backend_dispatch_classification(mut self) -> Self {
        if let Some(outcome) = self.backend_dispatch_outcome.as_mut() {
            outcome.classify_grpc_trailer = true;
        }
        self
    }

    /// Hand the gRPC streaming circuit-breaker outcome to `observer` (the probe
    /// recorder) at response-body completion instead of recording it here.
    /// Pairs with `skip_circuit_breaker_record = true` so the deferred outcome
    /// still records passive-health + least-latency but the recorder settles the
    /// breaker at the upload-termination join. No-op when no deferred dispatch
    /// outcome is attached.
    pub(crate) fn with_grpc_response_terminal_observer(
        mut self,
        observer: Arc<dyn GrpcResponseTerminalObserver>,
    ) -> Self {
        if let Some(outcome) = self.backend_dispatch_outcome.as_mut() {
            outcome.grpc_response_observer = Some(observer);
        }
        self
    }

    /// Attach the gRPC streaming request-body-overflow flag to an already-set
    /// deferred backend dispatch outcome. A late client upload overflow is not
    /// backend health signal, so dispatch accounting is skipped when this flag
    /// trips before body termination.
    pub(crate) fn with_deferred_dispatch_request_body_exceeded_flag(
        mut self,
        flag: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Self {
        if let Some(outcome) = self.backend_dispatch_outcome.as_mut() {
            outcome.request_body_exceeded = flag;
        }
        self
    }

    /// Classify a dropped, already-polled streaming body as successful if it has
    /// yielded exactly the declared response length. This is intentionally
    /// opt-in: only protocol adapters whose downstream framing can complete from
    /// the declared byte count should use it.
    pub(crate) fn with_success_on_drop_after_response_bytes(mut self, bytes: Option<u64>) -> Self {
        self.success_on_drop_after_bytes = bytes.filter(|bytes| *bytes > 0);
        self
    }

    /// Apply one absolute client gRPC deadline to an already-built streaming
    /// body. Before any response DATA this emits the protocol-appropriate
    /// terminal status: native gRPC uses HTTP trailers, while gRPC-Web uses an
    /// encoded trailer frame in DATA. After partial DATA it aborts safely,
    /// because a complete gRPC message boundary cannot be proven.
    ///
    /// `closer` is the client connection's close signal (`Some` on hyper-driven
    /// HTTP/1.1 and HTTP/2 frontends). With it the deadline releases the
    /// backend and, after a bounded grace, the client connection even while the
    /// transport polls nothing: an upstream whose terminal is already ready is
    /// released at once and settled from memory under a close-only watchdog,
    /// anything else moves into the gateway-owned response pump — see
    /// [`ClientGrpcResponseDeadline`] and [`client_grpc_deadline_body`].
    pub(crate) fn with_client_grpc_deadline(
        mut self,
        deadline: tokio::time::Instant,
        grpc_web_response_content_type: Option<&str>,
        closer: Option<AuthorizationConnectionCloser>,
    ) -> Self {
        let deadline_frame = grpc_web_response_content_type.map(|content_type| {
            let response = crate::plugins::grpc_web::error_response_for_content_type(
                content_type,
                crate::proxy::grpc_proxy::grpc_status::DEADLINE_EXCEEDED,
                GATEWAY_DEADLINE_EXCEEDED_MESSAGE,
            );
            Frame::data(Bytes::from(response.body))
        });
        let state = ClientGrpcDeadlineState::new();
        let deadline = ClientGrpcResponseDeadline::new(deadline, closer);
        let placeholder = ProxyBodyKind::Full(Full::default());
        let previous = std::mem::replace(&mut self.kind, placeholder);
        let (kind, pump) = match previous {
            ProxyBodyKind::Stream(body) => {
                let (timed, pump) =
                    client_grpc_deadline_body(body, deadline, deadline_frame, &state);
                (ProxyBodyKind::Stream(Box::pin(timed)), pump)
            }
            ProxyBodyKind::Tracked(body) => {
                let (timed, pump) =
                    client_grpc_deadline_body(body, deadline, deadline_frame, &state);
                (ProxyBodyKind::Stream(Box::pin(timed)), pump)
            }
            full @ ProxyBodyKind::Full(_) => (full, None),
        };
        self.kind = kind;
        self.client_grpc_deadline = Some(state);
        self.retain_client_grpc_deadline_pump(pump);
        self
    }

    /// Whether a frame-relaying client RPC deadline response pump is held on
    /// this body. A response settled from memory by the construction-time
    /// read-ahead holds at most a close-only watchdog.
    pub(crate) fn holds_client_grpc_deadline_pump(&self) -> bool {
        self.client_grpc_deadline_pump
            .as_ref()
            .is_some_and(ResponsePumpGuard::relays_frames)
    }

    /// Whether any client RPC deadline guard (a pump, or the close-only
    /// watchdog of a response settled from memory) is held on this body.
    pub(crate) fn holds_client_grpc_deadline_guard(&self) -> bool {
        self.client_grpc_deadline_pump.is_some()
    }

    /// Hold a client RPC deadline pump on this (client-facing) body. An
    /// earlier pump on the same body is kept alive with it, never dropped.
    fn retain_client_grpc_deadline_pump(&mut self, pump: Option<ResponsePumpGuard>) {
        if let Some(pump) = pump {
            let earlier = self.client_grpc_deadline_pump.take();
            self.client_grpc_deadline_pump = Some(pump.retaining(earlier));
        }
    }

    /// Bound a NON-gRPC streaming response by the matched route rule's total
    /// request deadline (`mesh_route_dispatch` `request_timeout_ms`, Gateway API
    /// `HTTPRoute.rules[].timeouts.request`).
    ///
    /// The instant is absolute and armed once, so a backend that streams
    /// continuously or trickles frames under the per-frame idle bound is still
    /// cut at the deadline. HTTP has no legal terminal metadata once the head
    /// is committed, so expiry ends the body with a `TimedOut` transport error
    /// before or after response DATA alike: hyper resets the HTTP/2 stream and
    /// closes the HTTP/1.1 connection rather than presenting a clean EOF a
    /// client could mistake for a complete response. Because that terminal
    /// never substitutes bytes, the wrapper keeps the inner body's exact size
    /// hint, so a response with a known length keeps `Content-Length` framing
    /// and a cut shows up as a short body rather than a silently chunked one.
    ///
    /// A cut here is NOT a backend-health signal: the backend already answered
    /// with a response head, and the route's total budget ends a long healthy
    /// download or a slow-reading client exactly as it ends a slow backend.
    /// Deferred backend accounting therefore records it health-neutrally (as
    /// the client RPC deadline does), while the deferred logger keeps
    /// `body_error_class: read_write_timeout` without claiming a disconnect.
    ///
    /// A buffered (`Full`) body is already complete and is returned unchanged,
    /// as is a body already at end of stream under a deadline that has not
    /// elapsed, so a finished response keeps its framing.
    pub(crate) fn with_route_request_deadline(mut self, deadline: tokio::time::Instant) -> Self {
        if matches!(self.kind, ProxyBodyKind::Full(_))
            || (http_body::Body::is_end_stream(&self) && tokio::time::Instant::now() < deadline)
        {
            return self;
        }
        let fired = Arc::new(AtomicBool::new(false));
        let placeholder = ProxyBodyKind::Full(Full::default());
        let previous = std::mem::replace(&mut self.kind, placeholder);
        self.kind = match previous {
            ProxyBodyKind::Stream(body) => {
                ProxyBodyKind::Stream(Box::pin(TotalDeadlineBody::with_terminal(
                    body,
                    Some(deadline),
                    None,
                    Arc::clone(&fired),
                    DeadlineTerminal::ROUTE_REQUEST_TIMEOUT,
                    None,
                )))
            }
            ProxyBodyKind::Tracked(body) => {
                ProxyBodyKind::Stream(Box::pin(TotalDeadlineBody::with_terminal(
                    body,
                    Some(deadline),
                    None,
                    Arc::clone(&fired),
                    DeadlineTerminal::ROUTE_REQUEST_TIMEOUT,
                    None,
                )))
            }
            full @ ProxyBodyKind::Full(_) => full,
        };
        self.route_request_deadline_fired = Some(fired);
        self.route_request_deadline_at = Some(deadline);
        self
    }

    fn with_client_grpc_deadline_state(
        mut self,
        state: ClientGrpcDeadlineState,
        pump: Option<ResponsePumpGuard>,
    ) -> Self {
        self.client_grpc_deadline = Some(state);
        self.retain_client_grpc_deadline_pump(pump);
        self
    }

    /// The gRPC status of the terminal a deadline adapter below this body has
    /// EMITTED, or `None` while the backend still owns the stream. The
    /// authorization deadline wins over a client-chosen deadline.
    ///
    /// Reads the adapters' `terminal_emitted` flags, never `fired`: the
    /// gateway-owned response pump stores `fired` from another task, so a
    /// claim landing between the adapter returning an ordinary backend DATA
    /// frame and this load would otherwise take that frame for the
    /// gateway's terminal (issue #7177).
    fn emitted_deadline_terminal_status(&self) -> Option<u32> {
        if self
            .stream_auth_deadline
            .as_ref()
            .is_some_and(|state| state.terminal_emitted.load(Ordering::Acquire))
        {
            return Some(crate::proxy::grpc_proxy::grpc_status::UNAUTHENTICATED);
        }
        self.client_grpc_deadline
            .as_ref()
            .is_some_and(|state| state.terminal_emitted.load(Ordering::Acquire))
            .then_some(crate::proxy::grpc_proxy::grpc_status::DEADLINE_EXCEEDED)
    }

    /// Bound this client-visible response body by the accepted credential's
    /// authorization lifetime (issue #3815).
    ///
    /// The deadline is absolute and armed once: response DATA, gRPC messages,
    /// and SSE events never reset it. Stacking is intentional — a client
    /// `grpc-timeout` wrapper may already be installed inside or outside this
    /// one, and whichever deadline is earlier fires first, cancels the inner
    /// body, and marks the stream done, so the later one can never produce a
    /// second completion.
    ///
    /// Termination is protocol-correct:
    /// * before any response DATA, native gRPC gets `grpc-status: 16`
    ///   (`UNAUTHENTICATED`) trailers and gRPC-Web gets the equivalent bounded
    ///   trailer frame in DATA;
    /// * after response DATA — where a complete gRPC message boundary cannot be
    ///   proven — the body ends with a boxed `TimedOut` error, which resets the
    ///   HTTP/2 or HTTP/3 stream and ends an HTTP/1.1 or SSE body deterministically
    ///   rather than fabricating a successful terminal status.
    ///
    /// A buffered (`Full`) body is already committed in its entirety and is
    /// returned unchanged: there is no relay left to bound.
    ///
    /// # The adapter is not sufficient on its own
    ///
    /// Everything above only happens when the transport POLLS this body, and
    /// hyper does not poll a response body while its HTTP/2 pipe is parked on
    /// stream send capacity (`PipeToSendStream` awaits `poll_capacity` first) or
    /// its HTTP/1.1 connection is parked flushing a socket the client stopped
    /// reading. Both are client-controlled, so the adapter alone is not an
    /// enforceable authorization lifetime.
    ///
    /// The inner body is therefore MOVED into a gateway-owned response pump
    /// (`response_watchdog::AuthorizationCancellableBody`), armed from the same
    /// absolute plan and settling through the same once-only latch. That pump
    /// is the upstream's sole owner and sole poller, and it runs in a task the
    /// gateway schedules, so at the deadline it releases the backend body — and
    /// with it the upstream stream, its pooled connection, and every guard
    /// rooted in that body — regardless of what the transport is doing, and
    /// then, after a bounded grace in which the downstream may still drain the
    /// terminal above, asks `closer` to close the client connection so the
    /// request/session accounting held by `ProxyBody` itself is released too.
    ///
    /// The terminal winner is authoritative because BOTH observers settle one
    /// shared compare-and-swap
    /// (`response_watchdog::AuthorizationTerminalOwner`) carrying the single
    /// absolute deadline instant, rather than each running its own clock:
    ///
    /// * the pump may claim the upstream's own terminal only while that instant
    ///   is still in the future, so a completed response can never be
    ///   reclassified by a downstream that parks past the deadline;
    /// * the [`TotalDeadlineBody`] wrapped around the pump may claim the bound
    ///   the moment a poll reaches it, so enforcement never waits on the pump's
    ///   timer task being scheduled;
    /// * whichever claim lands first is final, so `fired`, the shared latch, and
    ///   the fixed-cardinality counter describe exactly one outcome.
    ///
    /// That wrapper still carries no timer of its own: it owns the
    /// client-visible terminal SHAPES (native `grpc-status: 16` trailers, the
    /// bounded gRPC-Web frame, the deterministic HTTP/SSE transport error) and
    /// the deferred-accounting classification. The client `grpc-timeout` wrapper
    /// installed INSIDE this one keeps its own timer and is unaffected.
    ///
    /// `closer` is `None` for frontends that own their own downstream writes and
    /// already bound every one of them (the native HTTP/3 relays), where a
    /// transport close would be both unnecessary and wrong.
    ///
    /// A body that is already at end of stream, under a bound that has not yet
    /// elapsed, is returned untouched — see the comment in the body for why the
    /// wrapper must not change a complete response's framing.
    pub(crate) fn with_authorization_deadline(
        mut self,
        deadline: crate::proxy::auth_lifetime::StreamAuthDeadline,
        grpc_web_response_content_type: Option<&str>,
        family: crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
        auth_latch: Option<crate::proxy::auth_lifetime::StreamAuthTerminationLatch>,
        closer: Option<crate::proxy::auth_lifetime::AuthorizationConnectionCloser>,
    ) -> Self {
        // A response that is ALREADY complete carries no remaining frame for
        // this bound to protect, and wrapping it would change its FRAMING: the
        // pump-backed `AuthorizationCancellableBody` reports
        // `is_end_stream() == false` until it has delivered a terminal, so a
        // transport that reads the predicate before writing the head drops
        // `END_STREAM` from the initial HEADERS and appends an empty DATA frame
        // instead. That turns a backend's Trailers-Only gRPC answer — HEADERS
        // with `grpc-status` and END_STREAM, no body at all — into a two-frame
        // response. The request-upload seam declines for exactly this reason;
        // see `UploadSource::install_pump`.
        //
        // Narrowed to a bound that has NOT already elapsed: an elapsed one
        // replaces the upstream's answer with the gateway's own terminal, so
        // the upstream's framing is not the thing being written.
        if http_body::Body::is_end_stream(&self) {
            let expired = crate::proxy::auth_lifetime::expired_authorization(Some(deadline));
            if expired.is_none() {
                return self;
            }
        }
        let terminal = DeadlineTerminal {
            grpc_status_header: AUTHORIZATION_EXPIRED_GRPC_STATUS_HEADER,
            grpc_message_header: deadline.termination.grpc_message(),
            post_data_message: deadline.termination.post_commit_message(),
            // Native `grpc-status: 16` trailers are legal ONLY for native gRPC.
            // Ordinary HTTP/SSE has no terminal metadata, and gRPC-Web's legal
            // terminal is the bounded body-framed `deadline_frame` built below,
            // which takes precedence over both branches. This is what keeps the
            // shared H1/H2/H3-downstream funnel — which carries chunked HTTP
            // and SSE, not just gRPC — from fabricating gRPC terminal metadata
            // on a response that is not gRPC.
            native_grpc_trailers: matches!(
                family,
                crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Grpc
            ),
            pre_data_message: deadline.termination.http_termination_message(),
            auth_termination: Some((deadline.termination, family)),
        };
        let deadline_frame = grpc_web_response_content_type.map(|content_type| {
            let response = crate::plugins::grpc_web::error_response_for_content_type(
                content_type,
                crate::proxy::grpc_proxy::grpc_status::UNAUTHENTICATED,
                deadline.termination.grpc_message(),
            );
            Frame::data(Bytes::from(response.body))
        });
        let fired = Arc::new(AtomicBool::new(false));
        let terminal_emitted = Arc::new(AtomicBool::new(false));
        // The adapter and the gateway-owned watchdog settle through ONE latch,
        // so the pair records exactly one fixed-cardinality termination for this
        // stream whichever of them fires first — including when the caller
        // supplied no request-level latch to share with the upload direction.
        let auth_latch = auth_latch.unwrap_or_default();
        // Do not read ahead when an inner response-deadline wrapper (client
        // `grpc-timeout` or route `timeouts.request`) is already installed:
        // draining frames here could exhaust the inner wrapper before the
        // client polls, causing it to claim completion and drop its own
        // earlier deadline and close grace.
        let allow_read_ahead =
            self.client_grpc_deadline.is_none() && self.route_request_deadline_fired.is_none();
        let inner_route_deadline = self
            .route_request_deadline_at
            .zip(self.route_request_deadline_fired.as_ref())
            .filter(|(route_at, _)| *route_at < deadline.at)
            .map(|(route_at, fired)| (route_at, Arc::clone(fired)));
        let placeholder = ProxyBodyKind::Full(Full::default());
        let previous = std::mem::replace(&mut self.kind, placeholder);
        let (kind, settled_watchdog, clean_backend_eof, backend_errored) = match previous {
            ProxyBodyKind::Stream(body) => wrap_authorization_deadline_body(
                body,
                deadline,
                family,
                auth_latch,
                Arc::clone(&fired),
                Arc::clone(&terminal_emitted),
                deadline_frame,
                terminal,
                closer,
                allow_read_ahead,
                inner_route_deadline,
            ),
            ProxyBodyKind::Tracked(body) => wrap_authorization_deadline_body(
                body,
                deadline,
                family,
                auth_latch,
                Arc::clone(&fired),
                Arc::clone(&terminal_emitted),
                deadline_frame,
                terminal,
                closer,
                allow_read_ahead,
                inner_route_deadline,
            ),
            full @ ProxyBodyKind::Full(_) => (full, None, false, false),
        };
        if clean_backend_eof {
            if let Some(lease) = self.pooled_backend_lease.take() {
                lease.release_on_clean_eof();
            }
        } else if backend_errored {
            // The backend stream ended with an error during read-ahead; drop
            // the exclusive connection lease now so the physical connection is
            // retired fail-closed immediately.
            drop(self.pooled_backend_lease.take());
        }
        self.kind = kind;
        self.auth_settled_watchdog = settled_watchdog;
        if matches!(self.kind, ProxyBodyKind::Stream(_)) {
            self.stream_auth_deadline = Some(StreamAuthDeadlineState {
                fired,
                terminal_emitted,
                termination: deadline.termination,
            });
        }
        self
    }

    /// Attach the gRPC streaming request-body-overflow flag to an already-set
    /// deferred backend-admission outcome. When the flag has tripped by the time
    /// the body terminates, the recorded outcome is forced to `RequestBodyTooLarge`
    /// so a client-upload overflow that RSTs the response stream is ignored by the
    /// adaptive limiter instead of being counted as a backend fault. No-op when no
    /// deferred admission outcome is attached or the flag is `None`.
    pub(crate) fn with_deferred_admission_request_body_exceeded_flag(
        mut self,
        flag: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Self {
        if let Some(outcome) = self.backend_admission_outcome.as_mut() {
            outcome.request_body_exceeded = flag;
        }
        self
    }

    /// Attach the shared incremental gRPC framing-error signal so a late
    /// malformed client frame wakes and terminates this native-gRPC streaming
    /// response with `INVALID_ARGUMENT` instead of hanging or delivering a
    /// stale backend status.
    pub(crate) fn with_request_framing_invalid_flag(
        mut self,
        flag: Option<Arc<crate::proxy::grpc_proxy::GrpcRequestFramingSignal>>,
    ) -> Self {
        self.request_framing_invalid = flag;
        self
    }

    fn emit_request_framing_invalid_trailers(&mut self) -> Frame<Bytes> {
        self.framing_error_trailers_emitted = true;
        if let Some(logger) = self.logger.take() {
            let bytes = self.bytes_streamed.load(Ordering::Relaxed);
            logger.fire(
                crate::proxy::deferred_log::BodyOutcome::success(bytes).with_grpc_status(Some(
                    crate::proxy::grpc_proxy::grpc_status::INVALID_ARGUMENT,
                )),
            );
        }
        self.record_deferred_backend_admission(Some(ErrorClass::ClientDisconnect), true);
        self.record_deferred_backend_dispatch(Some(ErrorClass::ClientDisconnect), true);
        let mut trailers = hyper::HeaderMap::new();
        trailers.insert(
            hyper::header::HeaderName::from_static("grpc-status"),
            hyper::header::HeaderValue::from_static("3"),
        );
        trailers.insert(
            hyper::header::HeaderName::from_static("grpc-message"),
            hyper::header::HeaderValue::from_static("Invalid%20gRPC%20framing"),
        );
        Frame::trailers(trailers)
    }

    /// Attach a [`DeferredTransactionLogger`] to this body so
    /// `log_with_mirror` fires after the body reaches a terminal state
    /// (successful completion, streaming error, or client disconnect)
    /// rather than at the moment response headers are flushed.
    pub fn with_logger(
        mut self,
        logger: Arc<crate::proxy::deferred_log::DeferredTransactionLogger>,
    ) -> Self {
        self.logger = Some(logger);
        self
    }

    /// Enable authoritative gRPC length-prefixed response message counting.
    pub fn with_grpc_message_counter(mut self, messages: Arc<AtomicU64>) -> Self {
        self.grpc_messages = Some(messages);
        self.grpc_scanner =
            Some(crate::plugins::mesh::prometheus_helpers::GrpcLengthPrefixedScanner::default());
        self
    }

    /// Detach the deferred logger so the caller can fire it explicitly with a
    /// specific outcome. Used on response-builder failure paths where dropping
    /// the body would otherwise be misclassified as a client disconnect.
    pub fn take_logger(
        &mut self,
    ) -> Option<Arc<crate::proxy::deferred_log::DeferredTransactionLogger>> {
        self.logger.take()
    }

    /// Re-attach a deferred logger to an existing body. Pair with
    /// [`take_logger`] around `http::response::Builder::body()` calls so the
    /// logger survives the detach/rebuild round-trip on success and fires a
    /// caller-supplied outcome on failure.
    pub fn set_logger(
        &mut self,
        logger: Arc<crate::proxy::deferred_log::DeferredTransactionLogger>,
    ) {
        self.logger = Some(logger);
    }

    /// Create a streaming body (no completion tracking).
    pub(crate) fn streaming(
        body: Pin<Box<dyn http_body::Body<Data = Bytes, Error = ProxyBodyError> + Send + 'static>>,
    ) -> Self {
        Self {
            kind: ProxyBodyKind::Stream(body),
            _request_guard: None,
            _reqwest_backend_guard: None,
            _per_ip_request_guard: None,
            _frontend_stream: None,
            _lb_connection_guard: None,
            _backend_admission_permits: None,
            backend_admission_outcome: None,
            backend_dispatch_outcome: None,
            client_grpc_deadline: None,
            client_grpc_deadline_pump: None,
            route_request_deadline_fired: None,
            route_request_deadline_at: None,
            stream_auth_deadline: None,
            auth_settled_watchdog: None,
            grpc_web_terminal_status: None,
            grpc_web_passthrough_status: None,
            logger: None,
            bytes_streamed: AtomicU64::new(0),
            grpc_messages: None,
            grpc_scanner: None,
            success_on_drop_after_bytes: None,
            polled: AtomicBool::new(false),
            _held_frontend_grpc_upload: None,
            request_framing_invalid: None,
            framing_error_trailers_emitted: false,
            pooled_backend_lease: None,
        }
    }

    /// Wrap a streaming body in lightweight completion tracking.
    ///
    /// Returns the tracked body and a shared `Arc<StreamingMetrics>` that a
    /// deferred task can read to get the final transfer time after
    /// `read_timeout + buffer`. Cost per frame: one `Instant::now()` + one
    /// atomic store.
    ///
    /// Composes with the protocol-agnostic body builders
    /// (`coalescing_body`, `direct_streaming_body`,
    /// `size_limited_streaming_body`, `coalescing_h2_body_strip_hop_by_hop_trailers`,
    /// `direct_streaming_h2_body_strip_hop_by_hop_trailers`, `coalescing_h3_body`,
    /// `direct_streaming_h3_body`) — pick the right base body for the
    /// dispatch path, then call `into_tracked()` so the tracked path inherits
    /// the same coalescing / size-limit / fast-path behaviour as the default
    /// streaming path. No-op (returns unchanged kind) on `Full` or
    /// already-tracked bodies; in those cases the returned `metrics` are
    /// inert.
    pub fn into_tracked(mut self, baseline: Instant) -> (Self, Arc<StreamingMetrics>) {
        let metrics = Arc::new(StreamingMetrics::new(baseline));
        // `ProxyBody: Drop` blocks destructuring, so swap the kind out via
        // `mem::replace` (cheap — `Full(Full::default())` allocates nothing).
        let placeholder = ProxyBodyKind::Full(Full::default());
        let prev = std::mem::replace(&mut self.kind, placeholder);
        self.kind = match prev {
            ProxyBodyKind::Stream(body) => {
                ProxyBodyKind::Tracked(TrackedBody::new(body, Arc::clone(&metrics)))
            }
            other => {
                // Latent-trap diagnostic: production callers should only
                // reach here from `ResponseBody::Streaming` arms (which
                // produce `Stream` variants). If a future refactor passes
                // a `Full` or already-`Tracked` body here, the returned
                // metrics stay inert — the deferred log task will then
                // warn "Streaming response incomplete" after
                // `read_timeout + 5s`. Surfacing it as a debug line makes
                // that failure mode trivial to diagnose.
                debug!(
                    kind = match &other {
                        ProxyBodyKind::Full(_) => "Full",
                        ProxyBodyKind::Tracked(_) => "Tracked",
                        ProxyBodyKind::Stream(_) => "Stream",
                    },
                    "ProxyBody::into_tracked called on non-Stream body — returning unchanged with inert metrics"
                );
                other
            }
        };
        (self, metrics)
    }

    /// Positive end-of-stream proof for the `Drop` safety net.
    ///
    /// "Polled but never drained" is normally a client disconnect, but it is
    /// also the ordinary shape of a *successful* finite stream: a streaming
    /// adapter may consume the backend's `Ready(None)`, mark itself done, and
    /// yield its final buffered DATA frame, after which hyper is permitted to
    /// observe `is_end_stream()` and drop the body without one redundant EOF
    /// poll. `poll_frame` already trusts exactly that proof to return a pooled
    /// HTTP/1.1 carrier (`clean_backend_end`), which is a strictly more
    /// dangerous decision than a log classification.
    ///
    /// Classifying that case as a disconnect made a fully delivered finite
    /// stream — a length-delimited `text/event-stream` response on H1/H2 —
    /// report `body_completed: false`, which kept `request_deduplication`'s
    /// in-flight lease until `inflight_ttl_seconds` and trained the adaptive
    /// limiter on a client disconnect that never happened.
    ///
    /// Only the `true` direction is trusted, which is what makes this safe: a
    /// wrapper that has not terminated may still report `false` before its
    /// terminal poll, so this can never turn a real mid-stream disconnect into
    /// a success. A synthesized client/authorization deadline terminal is
    /// excluded by the caller, exactly as in `poll_frame`.
    ///
    /// Streaming kinds only. A `Full` body reports end-of-stream as soon as its
    /// single buffered frame has been handed over, which says nothing about
    /// whether the client was still there — that case keeps the existing
    /// "polled but never drained is a disconnect" reading, the same asymmetry
    /// the never-polled branch below already applies.
    fn proved_end_of_stream_on_drop(&self) -> bool {
        match &self.kind {
            ProxyBodyKind::Full(_) => false,
            ProxyBodyKind::Stream(body) => body.is_end_stream(),
            ProxyBodyKind::Tracked(body) => body.inner.is_end_stream(),
        }
    }

    fn record_deferred_backend_admission(
        &mut self,
        error_class: Option<ErrorClass>,
        client_disconnected: bool,
    ) {
        let Some(permits) = self._backend_admission_permits.take() else {
            return;
        };
        let Some(outcome) = self.backend_admission_outcome.take() else {
            return;
        };
        let error_class = if outcome
            .request_body_exceeded
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            // Late gRPC client-upload overflow RST the backend response stream:
            // a client/gateway-side size violation, not a backend fault. Force
            // RequestBodyTooLarge so the limiter ignores it (no shrink), matching
            // how the circuit breaker neutralizes the same overflow.
            Some(ErrorClass::RequestBodyTooLarge)
        } else if client_disconnected {
            Some(ErrorClass::ClientDisconnect)
        } else {
            error_class
        };
        // `connection_error` means exactly "the request body never reached the
        // backend's application layer" (see the Connection-Error Classification
        // Boundary). By the time a streaming body is producing deferred
        // outcomes the response headers have already arrived, so a terminal
        // body error — including the `ReadWriteTimeout` raised by
        // `IdleReadTimeoutBody` — is post-wire and must NOT be flagged as a
        // connection error. Derive it from the canonical `request_reached_wire`
        // predicate instead of "anything that isn't a client disconnect", which
        // wrongly painted mid-stream read timeouts / resets as connect failures.
        let connection_error =
            error_class.is_some_and(|class| !crate::retry::request_reached_wire(class));
        // Prefer the gRPC trailer's mapped status (a non-OK grpc-status finishes
        // HTTP 200) so a backend gRPC failure shrinks the limit; falls back to the
        // header status for non-gRPC streams or an OK/absent trailer.
        let response_status = outcome
            .grpc_trailer_http_status
            .unwrap_or(outcome.response_status);
        permits.record_backend_outcome(BackendAdmissionOutcome {
            response_status,
            connection_error,
            error_class,
            backend_elapsed: outcome.backend_elapsed,
        });
    }

    fn record_deferred_backend_dispatch(
        &mut self,
        error_class: Option<ErrorClass>,
        client_disconnected: bool,
    ) {
        let Some(outcome) = self.backend_dispatch_outcome.take() else {
            return;
        };
        let request_body_exceeded = outcome
            .request_body_exceeded
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire));

        let error_class = if client_disconnected {
            Some(ErrorClass::ClientDisconnect)
        } else {
            error_class.or(outcome.error_class)
        };
        // Post-wire body errors (mid-stream read timeout, reset, close) are not
        // connection errors — the request already reached the backend's
        // application layer. Preserve any dispatch-phase connection error
        // recorded at construction, but derive the body-error contribution from
        // the canonical `request_reached_wire` predicate rather than treating
        // every non-disconnect class as a connect failure. See the matching
        // note in `record_deferred_backend_admission`.
        let connection_error = outcome.connection_error
            || error_class.is_some_and(|class| !crate::retry::request_reached_wire(class));
        let response_status = outcome
            .grpc_trailer_http_status
            .unwrap_or(outcome.response_status);

        // gRPC streaming (#1649 item 3): hand the terminal outcome to the probe
        // recorder, which owns the circuit breaker and settles it at the
        // upload-termination join (overflow-aware). Signal it unconditionally —
        // it reads the shared overflow flag itself — even when the overflow short
        // circuit below skips passive-health / least-latency.
        if let Some(observer) = &outcome.grpc_response_observer {
            observer.on_response_terminal(response_status, connection_error, error_class);
        }

        // A late client-upload overflow is a client/gateway-side size violation,
        // not a backend fault — skip passive-health, least-latency, and the
        // breaker (the recorder records NEUTRAL via the shared flag above).
        if request_body_exceeded {
            return;
        }

        // Direct-H2/HBONE (#1649 round-4 B): skip the deferred CB record if the
        // breaker has opened a new generation since this request was admitted —
        // this completion is stale for the current cycle and must not heal/reopen
        // a HALF_OPEN cycle it never probed. Passive-health + least-latency still
        // record (per-target, not per-cycle). The gRPC path leaves this `None`
        // (its recorder does the epoch check).
        let cb_stale = outcome.deferred_admission_open_epoch.is_some_and(|epoch| {
            super::backend_dispatch::deferred_circuit_breaker_is_stale(
                &outcome.state,
                &outcome.proxy,
                outcome.final_cb_target_key.as_deref(),
                epoch,
            )
        });

        super::backend_dispatch::record_backend_outcome_no_conn_end(
            &outcome.state,
            &outcome.proxy,
            &outcome.lb_snapshot,
            outcome.selected_balancer.as_ref(),
            outcome.upstream_target.as_deref(),
            outcome.final_cb_target_key.as_deref(),
            response_status,
            connection_error,
            error_class,
            outcome.cb_settlement,
            outcome.skip_circuit_breaker_record || cb_stale,
            outcome.backend_elapsed,
        );
    }
}

impl ProxyBody {
    fn poll_kind(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, ProxyBodyError>>> {
        use http_body::Body as _;

        match &mut self.kind {
            ProxyBodyKind::Full(body) => Pin::new(body)
                .poll_frame(cx)
                .map(|opt| opt.map(|result| result.map_err(|never| match never {}))),
            ProxyBodyKind::Stream(body) => body.as_mut().poll_frame(cx),
            ProxyBodyKind::Tracked(body) => Pin::new(body).poll_frame(cx),
        }
    }
}

impl http_body::Body for ProxyBody {
    type Data = Bytes;
    type Error = ProxyBodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        // SAFETY: Both `Full<Bytes>` and `Pin<Box<...>>` are `Unpin`, so
        // `get_mut` is safe and we can re-pin the inner value.
        let this = self.get_mut();
        // Mark "polled at least once" so the Drop safety net can distinguish
        // an honest client-disconnect (polled but not drained to Ready(None))
        // from a body hyper never chose to stream (HEAD / 204 / zero-length —
        // dropped without a single poll). Relaxed is safe: Drop happens-after
        // the final poll on the same hyper task, so ordering is guaranteed
        // by the send/await chain even without Acquire/Release.
        this.polled.store(true, Ordering::Relaxed);
        if this.framing_error_trailers_emitted {
            return Poll::Ready(None);
        }
        if this
            .request_framing_invalid
            .as_ref()
            .is_some_and(|signal| signal.register_and_is_invalid(cx))
        {
            return Poll::Ready(Some(Ok(this.emit_request_framing_invalid_trailers())));
        }
        #[cfg(feature = "bench-h1-profile")]
        let mut result = crate::h1_profile::in_scope(crate::h1_profile::Scope::BodyOutput, || {
            this.poll_kind(cx)
        });
        #[cfg(not(feature = "bench-h1-profile"))]
        let mut result = this.poll_kind(cx);
        if this
            .request_framing_invalid
            .as_ref()
            .is_some_and(|signal| signal.is_invalid())
            && matches!(
                &result,
                Poll::Ready(Some(Ok(frame))) if frame.trailers_ref().is_some()
            )
        {
            return Poll::Ready(Some(Ok(this.emit_request_framing_invalid_trailers())));
        }
        if this
            .request_framing_invalid
            .as_ref()
            .is_some_and(|signal| signal.is_invalid())
            && matches!(&result, Poll::Ready(Some(Err(_))) | Poll::Ready(None))
        {
            return Poll::Ready(Some(Ok(this.emit_request_framing_invalid_trailers())));
        }
        #[cfg(feature = "bench-h1-profile")]
        crate::h1_profile::body_poll(2, &result);
        // The authorization-lifetime wrapper is classified exactly like the
        // client-chosen gRPC deadline: health-neutral for backend accounting
        // (the backend did nothing wrong) and terminal for this body.
        let auth_deadline_termination = this
            .stream_auth_deadline
            .as_ref()
            .filter(|state| state.fired.load(Ordering::Acquire))
            .map(|state| state.termination);
        let client_deadline_fired = this
            .client_grpc_deadline
            .as_ref()
            .is_some_and(|state| state.fired.load(Ordering::Acquire))
            || auth_deadline_termination.is_some();
        let grpc_web_terminal_status = this
            .grpc_web_terminal_status
            .as_ref()
            .map(|status| status.load(Ordering::Acquire))
            .filter(|status| *status != GRPC_WEB_TERMINAL_STATUS_UNSET)
            .map(|status| status as u32);

        // Fast path: when no deferred logger is attached, the byte counter
        // has no consumer — skip the atomic fetch_add entirely. The vast
        // majority of requests do not attach a logger (only streaming
        // responses via `with_logger` do), so this saves one atomic RMW per
        // frame on the common path. Error / end-of-stream hooks that fire
        // the logger still observe the counter, because their `take()` only
        // succeeds when a logger was attached.
        match &result {
            Poll::Ready(Some(Ok(frame))) => {
                if (this.logger.is_some() || this.success_on_drop_after_bytes.is_some())
                    && let Some(data) = frame.data_ref()
                {
                    this.bytes_streamed
                        .fetch_add(data.len() as u64, Ordering::Relaxed);
                }
                let is_trailers = frame.trailers_ref().is_some();
                // A client-deadline wrapper emits gRPC-Web terminal metadata as
                // an encoded DATA frame rather than native HTTP trailers. Only
                // the wrapper's own emission identifies that frame: the shared
                // `fired` flag can be stored by the response pump from another
                // task after the wrapper returned an ordinary backend DATA
                // frame (issue #7177). A partial-body expiry returns an error
                // instead, so emission plus DATA is the terminal frame.
                let is_grpc_web_deadline_terminal =
                    frame.data_ref().is_some() && this.emitted_deadline_terminal_status().is_some();
                let is_grpc_web_streaming_terminal =
                    grpc_web_terminal_status.is_some() && frame.data_ref().is_some();
                if !is_grpc_web_deadline_terminal
                    && !is_grpc_web_streaming_terminal
                    && let (Some(messages), Some(scanner)) =
                        (this.grpc_messages.as_ref(), this.grpc_scanner.as_mut())
                    && let Some(data) = frame.data_ref()
                {
                    scanner.push(data, messages);
                }
                let grpc_status = frame
                    .trailers_ref()
                    .and_then(|trailers| trailers.get("grpc-status"))
                    .map(|value| {
                        value.to_str().map_or(u32::MAX, |value| {
                            crate::proxy::grpc_proxy::parse_grpc_status_value(value)
                        })
                    })
                    .or(grpc_web_terminal_status);
                // Pass-through gRPC-Web carries its status in the backend's body
                // trailer frame; HTTP trailers without one fall back to it.
                let passthrough = if is_trailers && grpc_status.is_none() {
                    this.grpc_web_passthrough_outcome()
                } else {
                    None
                };
                let grpc_status =
                    grpc_status.or_else(|| passthrough.and_then(PassthroughGrpcStatus::status));
                // gRPC streaming: the response can finish HTTP 200 while the real
                // outcome rides in the grpc-status trailer. Capture a non-OK status
                // once and feed both deferred admission and backend dispatch
                // accounting from the same mapped value.
                if let Some(code) = grpc_status {
                    this.classify_grpc_terminal_status(code);
                }
                if is_trailers || is_grpc_web_deadline_terminal || is_grpc_web_streaming_terminal {
                    if let Some(logger) = this.logger.take() {
                        let bytes = this.bytes_streamed.load(Ordering::Relaxed);
                        let terminal_grpc_status = if auth_deadline_termination.is_some() {
                            Some(crate::proxy::grpc_proxy::grpc_status::UNAUTHENTICATED)
                        } else if is_grpc_web_deadline_terminal {
                            Some(crate::proxy::grpc_proxy::grpc_status::DEADLINE_EXCEEDED)
                        } else {
                            grpc_status
                        };
                        // A gateway terminal names its own status; otherwise an
                        // unreadable pass-through status stays unset.
                        let grpc_status_unreadable = passthrough
                            .and_then(PassthroughGrpcStatus::unreadable)
                            .filter(|_| terminal_grpc_status.is_none());
                        logger.fire(
                            crate::proxy::deferred_log::BodyOutcome::success(bytes)
                                .with_grpc_status(terminal_grpc_status)
                                .with_grpc_status_unreadable(grpc_status_unreadable)
                                .with_authorization_termination(auth_deadline_termination),
                        );
                    }
                    let terminal_class =
                        client_deadline_fired.then_some(ErrorClass::ClientDisconnect);
                    this.record_deferred_backend_admission(terminal_class, client_deadline_fired);
                    this.record_deferred_backend_dispatch(terminal_class, client_deadline_fired);
                }
            }
            Poll::Ready(Some(Err(e))) => {
                let (class, disconnected) = if client_deadline_fired {
                    (ErrorClass::ClientDisconnect, true)
                } else {
                    crate::retry::classify_body_error(&**e as &dyn std::error::Error)
                };
                // A route request deadline cut is the route's own policy, not
                // a backend fault (see `with_route_request_deadline`): keep the
                // logged timeout class but settle backend accounting as
                // neutrally as a client RPC deadline, and hand the typed cut to
                // termination hooks so plugin-side breakers can do the same.
                // Read only on this error arm, so the frame hot path pays
                // nothing for it.
                // An authorization terminal that won ownership over a racing
                // inner route deadline supersedes `route_policy_cut`, so hooks
                // never observe both outcomes for the same stream.
                let route_policy_cut = auth_deadline_termination.is_none()
                    && this
                        .route_request_deadline_fired
                        .as_ref()
                        .is_some_and(|flag| flag.load(Ordering::Acquire));
                if let Some(logger) = this.logger.take() {
                    let bytes = this.bytes_streamed.load(Ordering::Relaxed);
                    let grpc_status = if auth_deadline_termination.is_some() {
                        Some(crate::proxy::grpc_proxy::grpc_status::UNAUTHENTICATED)
                    } else {
                        client_deadline_fired
                            .then_some(crate::proxy::grpc_proxy::grpc_status::DEADLINE_EXCEEDED)
                    };
                    logger.fire(
                        crate::proxy::deferred_log::BodyOutcome::error(class, bytes, disconnected)
                            .with_grpc_status(grpc_status)
                            .with_authorization_termination(auth_deadline_termination)
                            .with_route_policy_cut(route_policy_cut),
                    );
                }
                let health_neutral = disconnected || route_policy_cut;
                this.record_deferred_backend_admission(Some(class), health_neutral);
                this.record_deferred_backend_dispatch(Some(class), health_neutral);
                // A body error leaves the backend carrier in an unknown framing
                // state. Drop the lease so the connection is retired, never
                // pooled (issue #3731).
                this.pooled_backend_lease = None;
            }
            Poll::Ready(None) => {
                // A pass-through gRPC-Web body ends on the backend's own trailer
                // frame, so its status is known only once the body has ended.
                let passthrough = this.grpc_web_passthrough_outcome();
                let passthrough_grpc_status = passthrough.and_then(PassthroughGrpcStatus::status);
                if let Some(code) = passthrough_grpc_status {
                    this.classify_grpc_terminal_status(code);
                }
                if let Some(logger) = this.logger.take() {
                    let bytes = this.bytes_streamed.load(Ordering::Relaxed);
                    let passthrough_unreadable =
                        passthrough.and_then(PassthroughGrpcStatus::unreadable);
                    logger.fire(
                        crate::proxy::deferred_log::BodyOutcome::success(bytes)
                            .with_grpc_status(passthrough_grpc_status)
                            .with_grpc_status_unreadable(passthrough_unreadable)
                            .with_authorization_termination(auth_deadline_termination),
                    );
                }
                let terminal_class = client_deadline_fired.then_some(ErrorClass::ClientDisconnect);
                this.record_deferred_backend_admission(terminal_class, client_deadline_fired);
                this.record_deferred_backend_dispatch(terminal_class, client_deadline_fired);
            }
            Poll::Pending => {}
        }

        // Return a Unix H1 carrier only after this backend-owning body proves a
        // clean message end. `Ready(None)` is the ordinary proof. The second
        // proof matters for coalesced bodies: the coalescer may consume the
        // backend's `Ready(None)`, mark itself done, and yield its final buffered
        // DATA frame. Hyper is then permitted to observe `is_end_stream()` and
        // drop the body without one redundant EOF poll. Requiring that extra
        // poll would retire a fully drained carrier nondeterministically.
        //
        // This remains fail-closed: non-terminal frames report false, errors and
        // Pending never enter this branch, inspector termination drops the
        // backend-owning body before it reaches either proof, and a synthesized
        // client-deadline terminal is explicitly excluded even if its wrapper
        // reports end-of-stream.
        let clean_backend_end = !client_deadline_fired
            && match &result {
                Poll::Ready(None) => true,
                Poll::Ready(Some(Ok(_))) => http_body::Body::is_end_stream(&*this),
                Poll::Ready(Some(Err(_))) | Poll::Pending => false,
            };
        if clean_backend_end && let Some(lease) = this.pooled_backend_lease.take() {
            lease.release_on_clean_eof();
        }

        if let Poll::Ready(Some(Err(error))) = &mut result {
            replace_h2_no_error(error);
        }
        result
    }

    fn is_end_stream(&self) -> bool {
        if self.framing_error_trailers_emitted {
            return true;
        }
        match &self.kind {
            ProxyBodyKind::Full(body) => body.is_end_stream(),
            ProxyBodyKind::Stream(body) => body.is_end_stream(),
            ProxyBodyKind::Tracked(body) => body.inner.is_end_stream(),
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match &self.kind {
            ProxyBodyKind::Full(body) => body.size_hint(),
            ProxyBodyKind::Stream(body) => body.size_hint(),
            ProxyBodyKind::Tracked(body) => body.inner.size_hint(),
        }
    }
}

impl Drop for ProxyBody {
    /// Note on `pooled_backend_lease` (issue #3731): this `Drop` deliberately
    /// does NOT release it. If the field is still populated here, the body
    /// never reached a proven clean end (`Ready(None)` or a successful terminal
    /// frame after backend EOF) — client disconnect, hyper abandoning the
    /// stream, a shutdown cancel, or a response hyper chose not to poll at all
    /// — so the exclusive HTTP/1.1 carrier is in an unknown framing state.
    /// Letting the field drop with the struct retires it.
    fn drop(&mut self) {
        let mut deferred_admission_error_class = None;
        let mut deferred_admission_client_disconnected = false;
        let auth_deadline_termination = self
            .stream_auth_deadline
            .as_ref()
            .filter(|state| state.fired.load(Ordering::Acquire))
            .map(|state| state.termination);
        let client_deadline_fired = self
            .client_grpc_deadline
            .as_ref()
            .is_some_and(|state| state.fired.load(Ordering::Acquire))
            || auth_deadline_termination.is_some();
        if let Some(logger) = self.logger.take() {
            let bytes = self.bytes_streamed.load(Ordering::Relaxed);

            // Decide the outcome for a body that was dropped without firing
            // the logger via the poll_frame terminal branches. Two signals:
            //
            // 1. `polled` — was `poll_frame` ever called?
            //    * **Never polled**: hyper chose not to stream this body
            //      (HEAD, 204 No Content, 304 Not Modified, or any response
            //      with a `content-length: 0`/`END_STREAM` known at header
            //      time). These are successful responses; do NOT mark as
            //      client_disconnect.
            //    * **Polled but not drained**: hyper started streaming and
            //      stopped before we yielded `Ready(None)` or `Ready(Some(Err))`.
            //      Either the client dropped the connection or hyper aborted
            //      for another reason we can't observe — treat as client
            //      disconnect.
            //
            // 2. For the never-polled case we also consult `is_end_stream()`
            //    to cover a subtlety for `Full<Bytes>` bodies: a `Full<Bytes>`
            //    with non-empty data reports `is_end_stream() == false`
            //    before its single frame has been yielded. If such a body is
            //    dropped before any poll, that IS a client disconnect —
            //    hyper decided not to send data we had prepared. So for the
            //    never-polled + Full(non-empty) combination we still fire
            //    client_disconnect. For streaming wrappers (Stream / Tracked)
            //    `is_end_stream()` is still unreliable before terminal poll,
            //    so we trust `polled` exclusively and treat never-polled as
            //    success.
            let proved_complete = self.proved_complete_on_drop(client_deadline_fired);
            let outcome = if self.polled.load(Ordering::Relaxed) {
                // Polled at least once but never reached Ready(None) or an
                // error terminal. That's normally a client disconnect
                // mid-stream, except when the body itself proves it ended:
                // a protocol adapter's declared byte count, or an inner
                // wrapper already reporting end-of-stream.
                if proved_complete {
                    crate::proxy::deferred_log::BodyOutcome::success(bytes)
                } else {
                    crate::proxy::deferred_log::BodyOutcome::client_disconnect(bytes)
                }
            } else {
                match &self.kind {
                    // Never polled + Full: if Full has prepared data we never
                    // sent, that's a client disconnect. If Full is empty or
                    // already yielded, `is_end_stream()` is true and we count
                    // it as a healthy zero-length response.
                    ProxyBodyKind::Full(body) => {
                        if http_body::Body::is_end_stream(body) {
                            crate::proxy::deferred_log::BodyOutcome::success(bytes)
                        } else {
                            crate::proxy::deferred_log::BodyOutcome::client_disconnect(bytes)
                        }
                    }
                    // Never polled + streaming/tracked: hyper decided not to
                    // stream at all (HEAD / 204 / zero-length). Successful.
                    // Do NOT consult `is_end_stream()` — streaming wrappers
                    // may still report false here before their terminal poll,
                    // which would flip HEAD / 204 / zero-length streaming
                    // responses into false-positive client_disconnects.
                    ProxyBodyKind::Stream(_) | ProxyBodyKind::Tracked(_) => {
                        crate::proxy::deferred_log::BodyOutcome::success(bytes)
                    }
                }
            };
            if !outcome.body_completed {
                deferred_admission_error_class = outcome.body_error_class;
                deferred_admission_client_disconnected = outcome.client_disconnected;
            }
            // A proven-complete pass-through gRPC-Web body that hyper dropped
            // before the EOF poll still ended on the backend's trailer frame.
            let passthrough = if outcome.body_completed {
                self.grpc_web_passthrough_outcome()
            } else {
                None
            };
            if let Some(code) = passthrough.and_then(PassthroughGrpcStatus::status) {
                self.classify_grpc_terminal_status(code);
            }
            let outcome = if let Some(passthrough) = passthrough {
                outcome
                    .with_grpc_status(passthrough.status())
                    .with_grpc_status_unreadable(passthrough.unreadable())
            } else if !outcome.body_completed
                && auth_deadline_termination.is_none()
                && self
                    .client_grpc_deadline
                    .as_ref()
                    .is_some_and(|state| state.fired.load(Ordering::Acquire))
            {
                // The client's gRPC deadline (installed only on gRPC requests)
                // fired and hyper dropped the body before it polled the
                // terminal: that is the gateway's DEADLINE_EXCEEDED, as the
                // error arm records it, not the client-disconnect fallback
                // (issue #7826). An authorization terminal rides
                // `authorization_termination`, which the logger maps for gRPC
                // requests only.
                outcome.with_grpc_status(Some(
                    crate::proxy::grpc_proxy::grpc_status::DEADLINE_EXCEEDED,
                ))
            } else {
                outcome
            };
            // `fire` is single-fire, so a body whose terminal poll already
            // recorded the class cannot record it twice. This branch only
            // covers the Drop safety net.
            logger.fire(outcome.with_authorization_termination(auth_deadline_termination));
        } else if (self._backend_admission_permits.is_some()
            && self.backend_admission_outcome.is_some()
            || self.backend_dispatch_outcome.is_some())
            && self.polled.load(Ordering::Relaxed)
            // Same proof as the logger branch above: a body that reached its
            // declared byte count, or whose wrapper already reported
            // end-of-stream, completed, so backend admission and dispatch
            // accounting must not record a client disconnect.
            && !self.proved_complete_on_drop(client_deadline_fired)
        {
            deferred_admission_error_class = Some(ErrorClass::ClientDisconnect);
            deferred_admission_client_disconnected = true;
        } else if let Some(passthrough) = self.grpc_web_passthrough_outcome()
            && let Some(code) = passthrough.status()
            && self.proved_complete_on_drop(client_deadline_fired)
        {
            // No logger: a proven-complete pass-through gRPC-Web body still
            // feeds the backend's terminal status into admission and dispatch
            // accounting, exactly as its EOF poll would have.
            self.classify_grpc_terminal_status(code);
        }
        if client_deadline_fired {
            deferred_admission_error_class = Some(ErrorClass::ClientDisconnect);
            deferred_admission_client_disconnected = true;
        }
        // A never-polled *streaming* body is ambiguous between a legitimate empty
        // response (HEAD / 204 / zero-length, which the logger above optimistically
        // counts as success) and a client that dropped immediately after headers
        // before hyper polled a single frame. The adaptive limiter must not train
        // on that ambiguity as healthy backend latency — and so grow the limit —
        // so when the outcome would otherwise be recorded as success, ignore it
        // like a client disconnect. A `Full` body that already holds the complete
        // response is a real success and is intentionally left untouched.
        if deferred_admission_error_class.is_none()
            && !deferred_admission_client_disconnected
            && !self.polled.load(Ordering::Relaxed)
            && matches!(
                self.kind,
                ProxyBodyKind::Stream(_) | ProxyBodyKind::Tracked(_)
            )
        {
            deferred_admission_error_class = Some(ErrorClass::ClientDisconnect);
            deferred_admission_client_disconnected = true;
        }
        self.record_deferred_backend_admission(
            deferred_admission_error_class,
            deferred_admission_client_disconnected,
        );
        self.record_deferred_backend_dispatch(
            deferred_admission_error_class,
            deferred_admission_client_disconnected,
        );
    }
}

// -- SyncBody wrapper ---------------------------------------------------------

pin_project! {
    /// Wraps a request body handed to `reqwest::Body::wrap()` (which requires
    /// `Send + Sync + 'static`) and drops inbound request trailer frames.
    ///
    /// The wrapper is a thin `#[pin]`-projected newtype, so `Send`/`Sync` are
    /// the compiler's auto-trait derivation from `B`: no `unsafe impl` is
    /// needed or wanted.
    ///
    /// Use [`reqwest::Body::wrap_stream`] instead if `B` is `Send` but
    /// `!Sync`. That path loses the `size_hint()` from the underlying body
    /// (forcing chunked transfer encoding even when `Content-Length` is
    /// known), so it is only worth taking when the inner body genuinely
    /// cannot be made `Sync`.
    pub(crate) struct SyncBody<B> {
        #[pin]
        inner: B,
    }
}

/// How a [`ReplayableRequestBody`] reaches the backend transport.
enum ReplayableUploadSource {
    /// Straight to the transport: one DATA frame, then the optional validated
    /// terminal trailers frame. The exact pre-#4055 shape, kept as the
    /// allocation-, task-, and timer-free path taken whenever
    /// `backend_write_timeout_ms == 0` or there is nothing to write.
    Direct {
        data: Option<Bytes>,
        trailers: Option<http::HeaderMap>,
    },
    /// Through a gateway-owned upload pump (`crate::proxy::upload_pump`),
    /// which slices the DATA into bounded refcounted views and emits the
    /// trailers after them. Installed only when `backend_write_timeout_ms > 0`,
    /// because the specialized H1/H2 transports park OUTSIDE a body poll
    /// exactly when a backend accepts and stops reading, so a bound delivered
    /// through the body alone can never fire there (issue #4055).
    Pumped(crate::proxy::upload_pump::UploadPumpSource),
}

/// Immutable request DATA with an optional validated terminal trailers frame.
///
/// Mesh retries clone the `Bytes` and `HeaderMap` handles for each attempt.
/// Native inbound request trailers are not accepted into this type because the
/// generic intake path has no trailer-policy validation; callers may populate
/// `trailers` only from the gRPC-Web plugin's validated staging representation.
pub struct ReplayableRequestBody {
    source: ReplayableUploadSource,
}

impl ReplayableRequestBody {
    /// Build the replayable body, arming the backend write watermark when the
    /// operator configured one (issue #4055).
    ///
    /// The returned join is the dispatcher's race point: it must be retained
    /// through the response-header wait (`await_upload_write_watermark_first`)
    /// exactly like the adjacent streaming arm, or the watermark stays
    /// invisible while the transport is parked on flow control / socket
    /// writability.
    ///
    /// `write_timeout_ms == 0` — and an upload with neither DATA nor trailers
    /// — return `(Direct, None)`: no task, no channel, no timer.
    pub(crate) fn with_gateway_upload_pump(
        data: Bytes,
        trailers: Option<http::HeaderMap>,
        write_timeout_ms: u64,
    ) -> (Self, Option<crate::proxy::upload_pump::UploadPumpJoin>) {
        let trailers = trailers.filter(|trailers| !trailers.is_empty());
        match crate::proxy::upload_pump::spawn_replayable_upload_pump(
            data,
            trailers,
            write_timeout_ms,
        ) {
            Ok((source, join)) => (
                Self {
                    source: ReplayableUploadSource::Pumped(source),
                },
                Some(join),
            ),
            Err((data, trailers)) => (
                Self {
                    source: ReplayableUploadSource::Direct {
                        data: (!data.is_empty()).then_some(data),
                        trailers,
                    },
                },
                None,
            ),
        }
    }
}

impl http_body::Body for ReplayableRequestBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut self.get_mut().source {
            ReplayableUploadSource::Direct { data, trailers } => {
                if let Some(data) = data.take() {
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
                if let Some(trailers) = trailers.take() {
                    return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                }
                Poll::Ready(None)
            }
            ReplayableUploadSource::Pumped(source) => source.poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.source {
            ReplayableUploadSource::Direct { data, trailers } => {
                data.is_none() && trailers.is_none()
            }
            ReplayableUploadSource::Pumped(source) => source.is_end_stream(),
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match &self.source {
            ReplayableUploadSource::Direct { data, .. } => {
                let mut hint = http_body::SizeHint::new();
                let len = data.as_ref().map_or(0, Bytes::len) as u64;
                hint.set_exact(len);
                hint
            }
            // The pump snapshotted this same exact hint before the body moved
            // across the bridge, so `Content-Length` framing is unchanged.
            ReplayableUploadSource::Pumped(source) => source.size_hint(),
        }
    }
}

impl<B> SyncBody<B> {
    pub(crate) fn new(inner: B) -> Self {
        Self { inner }
    }
}

impl<B> http_body::Body for SyncBody<B>
where
    B: http_body::Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        // Security hardening: never forward inbound request trailer frames to
        // upstream backends on the generic streaming path. The gateway's
        // request validation/filtering operates on the initial header map; if
        // trailers are forwarded here, attacker-controlled metadata could
        // bypass those checks and be interpreted by downstream services.
        //
        // Loop until we see a data frame, error, end-of-stream, or Pending.
        // Trailer frames are simply consumed and dropped.
        loop {
            match self.as_mut().project().inner.poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) if frame.is_trailers() => continue,
                other => return other,
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

// -- Request-upload authorization lifetime ------------------------------------

/// Absolute authorization bound armed on a CLIENT REQUEST BODY (issue #3815).
///
/// The response-side `TotalDeadlineBody` can only bound bytes that flow after a
/// backend response head exists. A client-streaming or bidirectional upload
/// whose backend withholds response headers has no response body to bound at
/// all, so without this seam an admitted stream could keep uploading past the
/// expiry of the credential that admitted it.
///
/// This is the protocol-neutral H1/H2 counterpart: it wraps the client
/// `Incoming` where every streaming dispatch path already wraps it
/// ([`SizeLimitedIncoming`] / [`CountingIncoming`]), so reqwest H1/H2,
/// direct-H2, mesh mTLS, HBONE, and Unix-socket dispatch all inherit it from
/// the same two adapters.
///
/// Contract:
/// * The timer is armed ONCE from the absolute plan. Relayed request DATA,
///   gRPC request messages, and trailers never refresh it.
/// * On expiry the upload yields a redacted error. Hyper resets the backend
///   stream (`on_user_err` → `RST_STREAM`) and reqwest aborts the request, so
///   the backend work and the opposite relay direction are cancelled rather
///   than left detached.
/// * The fixed-cardinality counter is recorded through the request's shared
///   latch, so an upload and a response body racing the same plan on a
///   bidirectional stream still count exactly one termination.
#[doc(hidden)]
pub struct UploadAuthDeadline {
    sleep: Pin<Box<tokio::time::Sleep>>,
    termination: crate::proxy::auth_lifetime::StreamAuthTermination,
    family: crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
    latch: crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
    fired: bool,
}

impl UploadAuthDeadline {
    pub(crate) fn new(
        deadline: crate::proxy::auth_lifetime::StreamAuthDeadline,
        family: crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
        latch: crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
    ) -> Self {
        Self {
            sleep: Box::pin(tokio::time::sleep_until(deadline.at)),
            termination: deadline.termination,
            family,
            latch,
            fired: false,
        }
    }

    /// Poll the absolute bound. `true` once the authorization lifetime has
    /// elapsed; latched, so every later poll of an already-terminated upload
    /// keeps reporting expiry without registering a second termination.
    pub(crate) fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        if self.fired {
            return true;
        }
        if std::future::Future::poll(self.sleep.as_mut(), cx).is_pending() {
            return false;
        }
        self.fired = true;
        self.latch.record_once(self.termination, self.family);
        true
    }

    /// Fixed, redacted upload-termination message. A compiled-in literal: no
    /// expiry instant, claim, subject, certificate field, or provider detail.
    pub(crate) const fn message(&self) -> &'static str {
        "request upload terminated: authenticated stream authorization lifetime elapsed"
    }
}

/// The client RPC deadline (`grpc-timeout` / `grpc_deadline` budget) on a
/// native-gRPC streaming upload body (`GrpcBody::Streaming`): the same armed-
/// once, latched upload bound as [`UploadAuthDeadline`], without
/// authorization accounting. An expired bound ends the upload in an error, so
/// hyper resets the backend stream.
///
/// The timer is armed lazily (issue #6904). Until it is armed, every poll
/// compares the clock with the bound, so an upload polled at or after it ends
/// in the error exactly as before; once armed, polls check the latched timer.
/// The boxed `Sleep` is created only when the upload is about to WAIT
/// ([`Self::arm`] on `Pending`), the one case in which something must wake the
/// body at the deadline. A unary upload that hyper consumes in ready polls
/// therefore allocates and registers no timer at all.
#[doc(hidden)]
pub struct UploadRpcDeadline {
    at: tokio::time::Instant,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    fired: bool,
}

impl UploadRpcDeadline {
    pub(crate) fn new(at: tokio::time::Instant) -> Self {
        Self {
            at,
            sleep: None,
            fired: false,
        }
    }

    /// Check the absolute bound before a poll. `true` once it has elapsed;
    /// latched. Registers `cx` with the timer only if one is already armed.
    pub(crate) fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        if self.fired {
            return true;
        }
        let elapsed = match self.sleep.as_mut() {
            Some(sleep) => std::future::Future::poll(sleep.as_mut(), cx).is_ready(),
            None => tokio::time::Instant::now() >= self.at,
        };
        self.fired = elapsed;
        elapsed
    }

    /// The upload is about to return `Pending`: make sure the deadline wakes
    /// `cx`. Arms the timer on first use. `true` if the bound has already
    /// elapsed, in which case the caller ends the upload instead of waiting.
    pub(crate) fn arm(&mut self, cx: &mut Context<'_>) -> bool {
        if self.fired {
            return true;
        }
        let at = self.at;
        let sleep = self
            .sleep
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
        self.fired = std::future::Future::poll(sleep.as_mut(), cx).is_ready();
        self.fired
    }
}

// -- Request-trailer trust boundary -------------------------------------------

/// Apply the canonical backend request-trailer filter to one client request
/// body frame on the HTTP/1.1 and HTTP/2 dispatch paths.
///
/// Client request trailers are read AFTER the initial header block has been
/// stripped and sanitized (`strip_backend_request_headers`,
/// `strip_reserved_gateway_assertion_headers`), so a malicious client can
/// smuggle hop-by-hop fields (`connection`, `te`, ...), credentials
/// (`authorization`, `x-api-key`), forwarding identity (`x-forwarded-*`,
/// `forwarded`), or reserved gateway assertions (`x-consumer-*`,
/// `x-geo-country`, `x-ferrum-*`, `x-path-param-*`) here that the gateway
/// removed from the header block. HTTP/3 has always sanitized this boundary
/// (`http3::client`, `http3::server`, `http3::cross_protocol`); this is the
/// H1/H2 counterpart, and it shares the SAME predicate
/// ([`crate::proxy::headers::sanitize_backend_request_trailers`]) so the two
/// families cannot drift.
///
/// Mirrors the response-direction wrapper
/// ([`StripHopByHopTrailers`]): non-trailer frames are returned untouched
/// after one `is_trailers()` discriminant test, and the `Frame::trailers`
/// shape is preserved even when the filter empties the map, because hyper's
/// HTTP/2 writer still needs the END_STREAM trailers signal and an empty
/// trailer block is functionally equivalent to "no trailers" on the wire.
///
/// Hot-path cost: one enum-discriminant test per DATA frame and nothing else.
/// A trailer frame that is already clean allocates nothing —
/// `sanitize_backend_request_trailers` collects the removal list into a `Vec`
/// that stays empty, and an empty `Vec` never allocates.
#[inline]
pub(crate) fn sanitize_backend_request_trailer_frame(frame: Frame<Bytes>) -> Frame<Bytes> {
    if !frame.is_trailers() {
        return frame;
    }
    match frame.into_trailers() {
        Ok(mut trailers) => {
            crate::proxy::headers::sanitize_backend_request_trailers(&mut trailers);
            Frame::trailers(trailers)
        }
        // `is_trailers()` was true, so this arm is unreachable; return the
        // frame unchanged rather than panicking on the proxy request path.
        Err(other) => other,
    }
}

/// Remove the route's configured credential header locations and owned
/// gateway-assertion headers (`claim_headers` destinations) from a request
/// TRAILERS frame, after [`sanitize_backend_request_trailer_frame`] has
/// applied the static boundary.
///
/// The static predicate knows only the fixed names. A custom `key_auth`
/// `header:<name>` (or JWT / JWKS / OAuth token header) or a claim destination
/// is per-route configuration, so the streaming adapters carry the route's
/// precomputed list
/// (`RequestContext::request_trailer_credential_header_names`) and apply it
/// here ([`crate::proxy::headers::strip_configured_credential_request_trailers`]).
/// Nothing runs for a DATA frame or a route without configured names.
#[inline]
pub(crate) fn strip_configured_credential_trailer_frame(
    frame: &mut Frame<Bytes>,
    credential_header_names: &[String],
) {
    if credential_header_names.is_empty() {
        return;
    }
    if let Some(trailers) = frame.trailers_mut() {
        crate::proxy::headers::strip_configured_credential_request_trailers(
            trailers,
            credential_header_names,
        );
    }
}

/// Borrow an adapter's optional configured credential-header list as a slice.
#[inline]
pub(crate) fn trailer_credential_names(names: &Option<Arc<Vec<String>>>) -> &[String] {
    match names {
        Some(names) => names.as_slice(),
        None => &[],
    }
}

/// Sanitize a request trailer block observed during pre-dispatch native-gRPC
/// prefix inspection using the exact same static hop-by-hop / reserved-header
/// and configured-credential strip that [`UploadSource`] applies on the
/// streaming path. Returns `None` if nothing remains after sanitization.
pub(crate) fn sanitize_peeked_request_trailers(
    mut trailers: hyper::HeaderMap,
    credential_header_names: &Option<Arc<Vec<String>>>,
) -> Option<hyper::HeaderMap> {
    crate::proxy::headers::sanitize_backend_request_trailers(&mut trailers);
    let credential_names = trailer_credential_names(credential_header_names);
    if !credential_names.is_empty() {
        crate::proxy::headers::strip_configured_credential_request_trailers(
            &mut trailers,
            credential_names,
        );
    }
    (!trailers.is_empty()).then_some(trailers)
}

// -- Gateway-owned upload source ----------------------------------------------

/// Where a streaming client request-body adapter reads its frames from.
///
/// Unauthenticated traffic keeps [`Direct`](UploadSource::Direct) — the client
/// `Incoming` polled in place, exactly as before, with no task, channel, or
/// extra allocation — or [`Unpumped`](UploadSource::Unpumped), the same poll in
/// place over a body the dispatcher can release.
///
/// An AUTHENTICATED streaming upload is moved into a gateway-owned pump task
/// ([`Pumped`](UploadSource::Pumped), see `crate::proxy::upload_pump`) and the
/// adapter reads a bounded bridge instead. That is what makes the admitted
/// stream's authorization lifetime enforceable end to end: the deadline is
/// owned by a task the gateway schedules, so it fires — and releases the
/// inbound client body — even while the backend transport is parked on flow
/// control and is polling nothing at all.
///
/// The accounting stays exactly where it was: byte counting, the request-size
/// ceiling, and gRPC length-prefixed message counting all run in the adapter
/// above this enum, as frames are handed to the transport. The bridge changes
/// who owns the socket-side read, not what is authoritative.
pub enum UploadSource {
    Direct(Incoming),
    /// A client body polled in place, like `Direct`, but owned where the
    /// dispatcher's release guard can drop it: a transport that gave up on the
    /// request may keep this adapter without polling it again (issue #8096).
    Unpumped(crate::proxy::upload_pump::UnpumpedClientBody),
    Pumped(crate::proxy::upload_pump::UploadPumpSource),
    /// Transient placeholder used only while a pump is being installed. Never
    /// observable by a consumer.
    Exhausted,
}

impl UploadSource {
    /// Build a native-gRPC streaming source whose authorization lifetime
    /// starts immediately,
    /// while the backend-write watermark is deferred until `get_sender()` has
    /// completed and the dispatcher explicitly arms the returned join.
    pub(crate) fn for_streaming_upload_with_deferred_write(
        incoming: Incoming,
        auth: Option<&crate::proxy::RequestAuthLifetimePlan>,
        write_timeout_ms: u64,
        require_end_stream: bool,
    ) -> (Self, Option<crate::proxy::upload_pump::UploadPumpJoin>) {
        let mut source = UploadSource::Direct(incoming);
        let join = source.install_pump_with_write_start(
            auth,
            write_timeout_ms,
            true,
            require_end_stream,
            true,
        );
        (source, join)
    }

    /// Build the source for a fully streamed native-gRPC upload (issue #5588).
    ///
    /// An upload with an authorization lifetime keeps the gateway-owned pump
    /// ([`Self::for_streaming_upload_with_deferred_write`]): its absolute
    /// deadline must release the client body even while hyper's HTTP/2 pipe
    /// is parked on flow control. Without one, the pump's only job would be
    /// `backend_write_timeout_ms`, which hyper's pipe enforces itself, where
    /// the stall happens, from a [`hyper::ext::Http2BodyWriteTimeout`] on the
    /// backend request (vendored hyper patch 004). That keeps the client body
    /// polled in place, with no task, channel, or cross-task hop per frame.
    ///
    /// Returns the source, the pump join (authorization lifetime only), and
    /// the write timeout to attach to the backend request (otherwise).
    /// `require_end_stream` is captured from the frontend request version:
    /// the pump must inspect the original H2 receive state before EOF is
    /// converted to completion, while H1 chunked EOF needs no such proof.
    pub(crate) fn for_streaming_grpc_upload(
        incoming: Incoming,
        auth: Option<&crate::proxy::RequestAuthLifetimePlan>,
        write_timeout_ms: u64,
        require_end_stream: bool,
    ) -> (
        Self,
        Option<crate::proxy::upload_pump::UploadPumpJoin>,
        Option<hyper::ext::Http2BodyWriteTimeout>,
    ) {
        if auth.is_some() {
            let (source, join) = Self::for_streaming_upload_with_deferred_write(
                incoming,
                auth,
                write_timeout_ms,
                require_end_stream,
            );
            return (source, join, None);
        }
        let write_timeout = (write_timeout_ms > 0 && !http_body::Body::is_end_stream(&incoming))
            .then(|| {
                hyper::ext::Http2BodyWriteTimeout::new(std::time::Duration::from_millis(
                    write_timeout_ms,
                ))
            });
        (UploadSource::Direct(incoming), None, write_timeout)
    }

    pub(crate) fn poll_frame(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.poll_frame_with_trailer_credentials(cx, &[])
    }

    /// [`Self::poll_frame`], additionally removing the route's configured
    /// credential header locations from a TRAILERS frame
    /// ([`strip_configured_credential_trailer_frame`]). Every request-body
    /// adapter that carries a route's list polls through here.
    pub(crate) fn poll_frame_with_trailer_credentials(
        &mut self,
        cx: &mut Context<'_>,
        credential_header_names: &[String],
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let polled = match self {
            UploadSource::Direct(incoming) => {
                let frame = std::task::ready!(http_body::Body::poll_frame(Pin::new(incoming), cx));
                Poll::Ready(frame.map(|result| result.map_err(|e| Box::new(e) as BoxError)))
            }
            UploadSource::Unpumped(client) => client.poll_frame(cx),
            UploadSource::Pumped(pump) => pump.poll_frame(cx),
            UploadSource::Exhausted => Poll::Ready(None),
        };
        // The single late request-trailer trust boundary for every H1/H2
        // streaming dispatch: `SizeLimitedIncoming`, `CountingIncoming`, and
        // `GrpcBody::Streaming` all read their frames here, so the reqwest
        // pool, the direct-HTTP/2 pool, the native gRPC pool, the mesh-mTLS
        // pool, and the Unix-socket pool inherit it without a per-path copy.
        // Applying it at the SOURCE also covers the pumped arm, whose frames
        // come from the same client body across a bounded bridge.
        match polled {
            Poll::Ready(Some(Ok(frame))) => {
                let mut frame = sanitize_backend_request_trailer_frame(frame);
                strip_configured_credential_trailer_frame(&mut frame, credential_header_names);
                Poll::Ready(Some(Ok(frame)))
            }
            other => other,
        }
    }

    pub(crate) fn is_end_stream(&self) -> bool {
        match self {
            UploadSource::Direct(incoming) => http_body::Body::is_end_stream(incoming),
            UploadSource::Unpumped(client) => client.is_end_stream(),
            UploadSource::Pumped(pump) => pump.is_end_stream(),
            UploadSource::Exhausted => true,
        }
    }

    pub(crate) fn size_hint(&self) -> http_body::SizeHint {
        match self {
            UploadSource::Direct(incoming) => http_body::Body::size_hint(incoming),
            UploadSource::Unpumped(client) => client.size_hint(),
            UploadSource::Pumped(pump) => pump.size_hint(),
            UploadSource::Exhausted => http_body::SizeHint::with_exact(0),
        }
    }

    /// Move an unpumped client body into `wait`'s custody, so the dispatcher's
    /// release drops it whatever the transport is doing (issue #8096). A no-op
    /// for a pumped source, whose pump already owns the client body.
    fn hold_for_release(&mut self, wait: &Arc<crate::proxy::upload_pump::UnpumpedUploadWait>) {
        *self = match std::mem::replace(self, UploadSource::Exhausted) {
            UploadSource::Direct(incoming) => UploadSource::Unpumped(
                crate::proxy::upload_pump::UnpumpedClientBody::new(incoming, Arc::clone(wait)),
            ),
            other => other,
        };
    }

    /// Move the client body into a gateway-owned pump, returning the join
    /// point.
    ///
    /// Returns `None` — leaving the direct path untouched — when the body is
    /// already at end of stream (an empty upload has nothing to bound, and
    /// hyper relies on `is_end_stream()` being true up front to send
    /// `END_STREAM` with the request headers), when a pump is already
    /// installed, or when neither an authorization plan nor a live write
    /// timeout needs a gateway-owned task.
    fn install_pump(
        &mut self,
        plan: Option<&crate::proxy::RequestAuthLifetimePlan>,
        write_timeout_ms: u64,
        require_end_stream: bool,
    ) -> Option<crate::proxy::upload_pump::UploadPumpJoin> {
        self.install_pump_with_write_start(plan, write_timeout_ms, false, require_end_stream, true)
    }

    fn install_pump_inline_auth(
        &mut self,
        plan: Option<&crate::proxy::RequestAuthLifetimePlan>,
        write_timeout_ms: u64,
        require_end_stream: bool,
    ) -> Option<crate::proxy::upload_pump::UploadPumpJoin> {
        self.install_pump_with_write_start(plan, write_timeout_ms, false, require_end_stream, false)
    }

    fn install_pump_with_write_start(
        &mut self,
        plan: Option<&crate::proxy::RequestAuthLifetimePlan>,
        write_timeout_ms: u64,
        defer_write_start: bool,
        require_end_stream: bool,
        detach_auth_at_install: bool,
    ) -> Option<crate::proxy::upload_pump::UploadPumpJoin> {
        if plan.is_none() && write_timeout_ms == 0 {
            return None;
        }
        match std::mem::replace(self, UploadSource::Exhausted) {
            UploadSource::Direct(incoming) if !http_body::Body::is_end_stream(&incoming) => {
                let (source, join) = if defer_write_start {
                    crate::proxy::upload_pump::spawn_upload_pump_with_deferred_write(
                        incoming,
                        plan,
                        write_timeout_ms,
                        require_end_stream,
                    )
                } else if !detach_auth_at_install {
                    crate::proxy::upload_pump::spawn_upload_pump_inline_for_direct_h1(
                        incoming,
                        plan,
                        write_timeout_ms,
                        require_end_stream,
                    )
                } else {
                    crate::proxy::upload_pump::spawn_upload_pump(
                        incoming,
                        plan,
                        write_timeout_ms,
                        require_end_stream,
                    )
                };
                *self = UploadSource::Pumped(source);
                Some(join)
            }
            other => {
                *self = other;
                None
            }
        }
    }
}

// -- SizeLimitedIncoming ------------------------------------------------------

/// Terminal state of a client request body as observed by
/// [`SizeLimitedIncoming`].
///
/// Reported exactly once through the optional completion channel so a caller
/// that must not expose a backend response before the request-size decision is
/// final can distinguish a clean upload from a rejected or truncated one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestBodyOutcome {
    /// The client body was fully consumed, or it was already known to be
    /// end-of-stream so the consumer never needed to poll the adapter.
    Completed,
    /// The configured request body size limit was exceeded.
    Exceeded,
    /// The client body yielded a transport or protocol error.
    Errored,
    /// The adapter was dropped while the client body still had frames
    /// outstanding — the upload was abandoned, not completed.
    Abandoned,
}

/// A size-limited stream adapter over hyper's `Incoming` body.
///
/// Wraps `Incoming` and counts bytes as they flow through. If the
/// accumulated size exceeds `max_bytes`, sets a shared `exceeded` flag
/// and yields an error. This allows streaming request bodies to the
/// backend while still enforcing `max_request_body_size_bytes`.
///
/// The `exceeded` flag is checked after `reqwest::send()` completes
/// to distinguish a size-limit error from other request failures and
/// return the correct HTTP 413 status.
pub struct SizeLimitedIncoming {
    inner: UploadSource,
    max_bytes: usize,
    /// Running byte count, atomic so the caller can observe the final value
    /// after `into_reqwest_body()` has moved `self` into the outbound request.
    /// The caller supplies this `Arc` to
    /// [`new_with_counter`](Self::new_with_counter) and keeps a clone; reading
    /// the local field after the move is impossible because ownership has
    /// already transferred to reqwest's request builder.
    bytes_seen: Arc<std::sync::atomic::AtomicU64>,
    exceeded: Arc<AtomicBool>,
    completion: Option<tokio::sync::oneshot::Sender<RequestBodyOutcome>>,
    /// Wakes the detached hyper H2 upload pipe when the response-side gate
    /// times out after receiving early backend headers. Returning an error from
    /// `poll_frame` makes hyper reset the backend stream (`on_user_err` sends
    /// `RST_STREAM`) and drop the inbound client body instead of leaving that
    /// pipe task pinned in the pool.
    ///
    /// Best-effort by construction: it is only observed when hyper actually
    /// polls the body. `PipeToSendStream` reserves and awaits send capacity
    /// *before* calling `poll_frame`, so while the backend's stream send window
    /// is exhausted the pipe parks in `poll_capacity` and no body-side signal
    /// can reach it. Teardown then waits for window credit, a backend reset, or
    /// the connection closing. Resetting the stream directly is not reachable
    /// from here: the `h2::SendStream` that could do it is owned by hyper's
    /// detached task and never exposed.
    cancel: Option<tokio::sync::oneshot::Receiver<()>>,
    /// Optional gRPC length-prefixed request message counter shared with
    /// `RequestContext.grpc_request_messages_observed`.
    grpc_messages: Option<Arc<AtomicU64>>,
    grpc_scanner: Option<crate::plugins::mesh::prometheus_helpers::GrpcLengthPrefixedScanner>,
    /// Absolute authorization lifetime of the admitted stream, or `None` for an
    /// unauthenticated request (no timer is registered at all).
    auth_deadline: Option<UploadAuthDeadline>,
    /// A frontend HTTP/2 upload's EOF must be backed by the client's own
    /// END_STREAM. See [`SizeLimitedIncoming::with_h2_end_stream_required`].
    require_end_stream: bool,
    /// The route's configured credential header locations, removed from a
    /// request TRAILERS frame. See
    /// [`SizeLimitedIncoming::with_trailer_credential_header_names`].
    trailer_credential_header_names: Option<Arc<Vec<String>>>,
    /// Client-upload stall and failure evidence for an UNPUMPED adapter. See
    /// [`SizeLimitedIncoming::with_unpumped_upload_wait`].
    unpumped_wait: Option<Arc<crate::proxy::upload_pump::UnpumpedUploadWait>>,
    /// Fires when the transport drops this adapter (upload EOF, error, or
    /// abandonment). See [`SizeLimitedIncoming::with_upload_end_guard`].
    upload_end: Option<crate::proxy::grpc_proxy::UploadEndGuard>,
}

/// The error a frontend HTTP/2 upload yields when its end is not backed by the
/// client's own END_STREAM (issue #6022): an EOF that h2's receive state tells
/// apart from END_STREAM, or the client's `RST_STREAM(NO_ERROR)`, which hyper
/// reports as a body error since 1.13.1 and masked as that EOF before
/// ([`is_h2_client_no_error_reset`]). Returning this error makes the backend
/// transport reset its stream, so the backend never sees the truncated upload
/// as a complete request. Out of line: only a reset client reaches it.
#[cold]
#[inline(never)]
pub(crate) fn h2_upload_reset_error() -> BoxError {
    h2::Error::from(h2::Reason::CANCEL).into()
}

/// A frontend request body read by a BUFFERED collect, with the same
/// END_STREAM rule as [`SizeLimitedIncoming::with_h2_end_stream_required`]
/// (issue #6022).
///
/// The buffered collectors (the early `before_proxy` prebuffer, the H1/H2
/// retry/body-plugin collect, and the native gRPC collect) must not accept an
/// HTTP/2 client's upload that ended without END_STREAM as a complete body.
/// hyper's server does drop the service future when it sees the client's
/// reset, but only if that future is still pending: when the last DATA and the
/// reset are read in the same poll, the collect finishes first. With the gate
/// set, an EOF without END_STREAM and a client `RST_STREAM(NO_ERROR)` both
/// yield [`h2_upload_reset_error`], which every collector already reports as a
/// client disconnect.
///
/// Never set for HTTP/1.1: a valid chunked EOF need not update
/// `is_end_stream()`. One bool and no allocation; the check runs once, at EOF.
pub(crate) struct H2EndStreamGated<B> {
    inner: B,
    require_end_stream: bool,
}

impl<B> H2EndStreamGated<B> {
    #[inline]
    pub(crate) fn new(inner: B, require_end_stream: bool) -> Self {
        Self {
            inner,
            require_end_stream,
        }
    }

    #[inline]
    pub(crate) fn into_inner(self) -> B {
        self.inner
    }
}

impl<B> http_body::Body for H2EndStreamGated<B>
where
    B: http_body::Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
            Poll::Ready(Some(Err(error))) => {
                let error: BoxError = error.into();
                if this.require_end_stream && is_h2_client_no_error_reset(error.as_ref()) {
                    return Poll::Ready(Some(Err(h2_upload_reset_error())));
                }
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(None) if this.require_end_stream && !this.inner.is_end_stream() => {
                Poll::Ready(Some(Err(h2_upload_reset_error())))
            }
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// Outcome to report when the adapter is dropped without having reached a
/// terminal poll.
///
/// Hyper's HTTP/2 client sends `END_STREAM` alongside the request headers when
/// `Body::is_end_stream()` is already true, then drops the body without ever
/// polling it. That is a normal empty upload, so it must report
/// [`RequestBodyOutcome::Completed`]; only a body that still had frames
/// outstanding was genuinely abandoned. `is_end_stream()` is the same predicate
/// hyper used to skip polling, and it can only be true once every DATA frame
/// has already been counted.
#[inline]
pub(crate) fn request_body_drop_outcome(inner_is_end_stream: bool) -> RequestBodyOutcome {
    if inner_is_end_stream {
        RequestBodyOutcome::Completed
    } else {
        RequestBodyOutcome::Abandoned
    }
}

impl SizeLimitedIncoming {
    /// Construct with a caller-supplied byte counter.
    ///
    /// Typical usage pattern (summary builder needing `bytes_sent`):
    /// ```ignore
    /// let limited = SizeLimitedIncoming::new_with_counter(
    ///     body,
    ///     max_bytes,
    ///     exceeded,
    ///     Arc::clone(&ctx.bytes_sent_observed),
    /// );
    /// req_builder.body(limited.into_reqwest_body());
    /// // ... request completes; ctx.bytes_sent_observed now reflects the
    /// // total bytes polled out of the client body.
    /// ```
    ///
    /// The counter uses `Release` on stores (in `poll_frame`) and pairs with
    /// `Acquire` loads by observers. Reading before the final frame has been
    /// polled returns an in-flight snapshot, not the total — callers that
    /// need the total must wait for the backend request to complete (which
    /// implies the body was fully polled).
    pub fn new_with_counter(
        incoming: Incoming,
        max_bytes: usize,
        exceeded: Arc<AtomicBool>,
        bytes_seen: Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        Self {
            inner: UploadSource::Direct(incoming),
            max_bytes,
            bytes_seen,
            exceeded,
            completion: None,
            cancel: None,
            grpc_messages: None,
            grpc_scanner: None,
            auth_deadline: None,
            require_end_stream: false,
            trailer_credential_header_names: None,
            unpumped_wait: None,
            upload_end: None,
        }
    }

    /// Construct with a signal that resolves when the client body reaches a
    /// terminal state. Direct-H2 callers use this to avoid exposing early
    /// backend response headers before a request-size decision is final.
    ///
    /// The signal is delivered from every terminal poll path and, failing that,
    /// from `Drop` — so a consumer that never polls the adapter (a known
    /// end-of-stream body) still resolves the receiver rather than leaving it
    /// pending or cancelled.
    pub fn new_with_counter_and_completion(
        incoming: Incoming,
        max_bytes: usize,
        exceeded: Arc<AtomicBool>,
        bytes_seen: Arc<std::sync::atomic::AtomicU64>,
        completion: tokio::sync::oneshot::Sender<RequestBodyOutcome>,
        cancel: tokio::sync::oneshot::Receiver<()>,
    ) -> Self {
        Self {
            inner: UploadSource::Direct(incoming),
            max_bytes,
            bytes_seen,
            exceeded,
            completion: Some(completion),
            cancel: Some(cancel),
            grpc_messages: None,
            grpc_scanner: None,
            auth_deadline: None,
            require_end_stream: false,
            trailer_credential_header_names: None,
            unpumped_wait: None,
            upload_end: None,
        }
    }

    /// Arm the upload cancellation channel without installing a completion
    /// signal.
    ///
    /// Ordinary unlimited unauthenticated direct-H2 does **not** use this
    /// (issue #3942): that path is [`DirectH2RequestBody::Passthrough`], which
    /// owns the cancel receiver itself. This builder is for
    /// [`SizeLimitedIncoming`] arms that still need the limiter (gRPC message
    /// observation with no size cap and no auth deadline) but have no
    /// response-side completion gate. An early return after `send_request` (a
    /// response-header timeout) must still tear down hyper's detached HTTP/2
    /// upload pipe instead of leaving it draining the client body toward a
    /// response nobody will read.
    #[must_use]
    pub fn with_cancel(mut self, cancel: tokio::sync::oneshot::Receiver<()>) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// Bound this client request-body upload by the accepted credential's
    /// authorization lifetime (issue #3815).
    ///
    /// Absolute and armed once: relayed request DATA, gRPC request messages,
    /// and trailers never reset it. On expiry the adapter yields a redacted
    /// error, which makes hyper reset the backend stream (and reqwest abort the
    /// request), cancelling the backend work and the opposite relay direction.
    /// The termination is reported once per REQUEST through the shared latch.
    #[must_use]
    pub(crate) fn with_authorization_deadline(
        mut self,
        deadline: crate::proxy::auth_lifetime::StreamAuthDeadline,
        family: crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
        latch: crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
    ) -> Self {
        self.auth_deadline = Some(UploadAuthDeadline::new(deadline, family, latch));
        self
    }

    /// Move the inbound client body into a gateway-owned upload pump (issue
    /// #3815), returning the dispatcher's join point.
    ///
    /// This is the half of the authorization-lifetime contract that a body
    /// adapter alone cannot provide. The adapter's own deadline only fires when
    /// the backend transport polls it, and an HTTP/2 pipe parked on send
    /// capacity — or an HTTP/1.1 connection task parked on socket writability —
    /// does not. The pump's deadline is owned by a task the gateway schedules,
    /// so on expiry the client body is dropped and the transport body is
    /// terminated with an error regardless of what the backend is doing.
    ///
    /// Both bounds are armed from the SAME absolute plan and record through the
    /// same per-request latch, so whichever fires first counts the single
    /// termination for the stream.
    ///
    /// `None` when the upload needs no pump: an already-ended (empty) client
    /// body, which hyper must still see as `is_end_stream()` up front.
    #[must_use]
    pub(crate) fn with_gateway_upload_pump(
        mut self,
        plan: Option<&crate::proxy::RequestAuthLifetimePlan>,
        write_timeout_ms: u64,
    ) -> (Self, Option<crate::proxy::upload_pump::UploadPumpJoin>) {
        let join = self
            .inner
            .install_pump(plan, write_timeout_ms, self.require_end_stream);
        (self, join)
    }

    #[must_use]
    pub(crate) fn with_gateway_upload_pump_inline_for_direct_h1(
        mut self,
        plan: Option<&crate::proxy::RequestAuthLifetimePlan>,
        write_timeout_ms: u64,
    ) -> (Self, Option<crate::proxy::upload_pump::UploadPumpJoin>) {
        let join =
            self.inner
                .install_pump_inline_auth(plan, write_timeout_ms, self.require_end_stream);
        (self, join)
    }

    /// Require a frontend HTTP/2 upload's EOF to be backed by the client's own
    /// END_STREAM (issue #6022). With this set, an EOF without it and the
    /// client's `RST_STREAM(NO_ERROR)` ([`is_h2_client_no_error_reset`]) reach
    /// the backend as [`h2_upload_reset_error`] instead of a complete
    /// request. Set it BEFORE [`Self::with_gateway_upload_pump`], which hands
    /// the requirement to the pump that then owns the client body. Never set
    /// for HTTP/1.1: a valid chunked EOF need not update `is_end_stream()`.
    #[must_use]
    pub(crate) fn with_h2_end_stream_required(mut self, required: bool) -> Self {
        self.require_end_stream = required;
        self
    }

    /// Fire `guard`'s upload-end signal when the transport drops this adapter,
    /// which it does at upload EOF, on an upload error, or when it abandons the
    /// body. The sidecar mesh-mTLS native-gRPC header wait arms the operator
    /// read bound from that moment (issue #7810).
    pub(crate) fn with_upload_end_guard(
        mut self,
        guard: crate::proxy::grpc_proxy::UploadEndGuard,
    ) -> Self {
        self.upload_end = Some(guard);
        self
    }

    /// Record, on every transport poll, whether the client's body had a frame
    /// ready, and why that body failed if it did
    /// ([`crate::proxy::upload_pump::UnpumpedUploadWait`]), and move the client
    /// body into the wait's custody so the dispatcher can release it. Only for
    /// an adapter that no gateway-owned pump will feed: a pump keeps the same
    /// evidence itself, and an adapter over a pumped source would report the
    /// bridge, not the client. The client's error itself is never retained.
    #[must_use]
    pub(crate) fn with_unpumped_upload_wait(
        mut self,
        wait: Arc<crate::proxy::upload_pump::UnpumpedUploadWait>,
    ) -> Self {
        self.inner.hold_for_release(&wait);
        self.unpumped_wait = Some(wait);
        self
    }

    /// Remove the route's configured credential header locations
    /// (`RequestContext::request_trailer_credential_header_names`) from the
    /// client's request TRAILERS frame, in addition to the static late
    /// request-trailer boundary every adapter already applies. `None` keeps
    /// the static boundary only.
    #[must_use]
    pub(crate) fn with_trailer_credential_header_names(
        mut self,
        names: Option<Arc<Vec<String>>>,
    ) -> Self {
        self.trailer_credential_header_names = names;
        self
    }

    /// Enable authoritative gRPC length-prefixed message counting while
    /// streaming the request body under a size limit. Incomplete trailing
    /// frames are ignored. Hostile declared lengths never allocate.
    #[must_use]
    pub fn with_grpc_message_counter(mut self, messages: Arc<AtomicU64>) -> Self {
        self.grpc_messages = Some(messages);
        self.grpc_scanner =
            Some(crate::plugins::mesh::prometheus_helpers::GrpcLengthPrefixedScanner::default());
        self
    }

    /// [`Self::with_grpc_message_counter`] reading the tap's own framing, so a
    /// pass-through gRPC-Web upload counts its decoded message frames only.
    #[must_use]
    pub fn with_grpc_message_tap(
        mut self,
        tap: crate::plugins::mesh::prometheus_helpers::GrpcMessageTap,
    ) -> Self {
        let (messages, scanner) = tap.into_parts();
        self.grpc_messages = Some(messages);
        self.grpc_scanner = Some(scanner);
        self
    }

    /// Convert this size-limited body into a `reqwest::Body` for streaming
    /// to the backend without collecting the full body into memory.
    ///
    /// Uses `reqwest::Body::wrap()` instead of `wrap_stream()` to preserve
    /// the `size_hint()` from the underlying `Incoming` body. When the client
    /// sends `Content-Length`, this enables reqwest to forward a length-delimited
    /// body instead of chunked Transfer-Encoding — avoiding per-chunk framing
    /// overhead and enabling single-buffer receive on the backend.
    ///
    /// **Ownership caveat**: this method consumes `self`, so any caller that
    /// wants to read `bytes_seen` after the request completes must keep the
    /// counter it passed to [`new_with_counter`](Self::new_with_counter).
    pub fn into_reqwest_body(self) -> reqwest::Body {
        reqwest::Body::wrap(SyncBody::new(self))
    }

    pub(crate) fn poll_pre_prefix_abort(&mut self, cx: &mut Context<'_>) -> Option<BoxError> {
        if let Some(deadline) = self.auth_deadline.as_mut()
            && deadline.expired(cx)
        {
            let message = deadline.message();
            self.signal_completion(RequestBodyOutcome::Abandoned);
            return Some(message.into());
        }
        if poll_upload_cancel(&mut self.cancel, cx) == UploadCancelSignal::Cancelled {
            self.signal_completion(RequestBodyOutcome::Abandoned);
            return Some("request body forwarding cancelled after upload timeout".into());
        }
        if unpumped_upload_released(self.unpumped_wait.as_deref(), cx) {
            self.inner = UploadSource::Exhausted;
            self.signal_completion(RequestBodyOutcome::Abandoned);
            return Some(crate::proxy::upload_pump::UNPUMPED_UPLOAD_RELEASED.into());
        }
        None
    }

    /// Report the terminal outcome once. Later calls are no-ops because the
    /// sender has already been taken, so `Drop` cannot overwrite a decision
    /// that `poll_frame` already made.
    #[inline]
    fn signal_completion(&mut self, outcome: RequestBodyOutcome) {
        if let Some(completion) = self.completion.take() {
            let _ = completion.send(outcome);
        }
    }
}

/// Result of one poll of the direct-H2 upload cancellation channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UploadCancelSignal {
    /// The response-side gate timed out and asked for the detached upload pipe
    /// to be torn down.
    Cancelled,
    /// Nothing to do: either no channel is armed, the gate finished normally
    /// and dropped its sender, or no signal has arrived yet.
    Idle,
}

/// Poll the cancellation channel, disarming it once it reaches a terminal
/// state so a completed `oneshot::Receiver` is never polled twice.
///
/// A dropped sender is *not* a cancellation — it means the response-side gate
/// resolved on its own — so it only disarms the channel. A pending channel
/// stays armed and leaves `cx`'s waker registered, which is what lets an upload
/// parked in `poll_frame` (waiting on the *client*) wake up when the gate later
/// signals. An upload parked on backend send capacity is not reachable this way;
/// see the `cancel` field docs on [`SizeLimitedIncoming`].
#[inline]
fn poll_upload_cancel(
    cancel: &mut Option<tokio::sync::oneshot::Receiver<()>>,
    cx: &mut Context<'_>,
) -> UploadCancelSignal {
    let Some(receiver) = cancel.as_mut() else {
        return UploadCancelSignal::Idle;
    };
    match Pin::new(receiver).poll(cx) {
        Poll::Ready(Ok(())) => {
            *cancel = None;
            UploadCancelSignal::Cancelled
        }
        Poll::Ready(Err(_)) => {
            *cancel = None;
            UploadCancelSignal::Idle
        }
        Poll::Pending => UploadCancelSignal::Idle,
    }
}

/// Whether ordinary direct-H2 must wrap the client upload in
/// [`SizeLimitedIncoming`].
///
/// Operator `FERRUM_MAX_REQUEST_BODY_SIZE_BYTES=0` is unlimited. Wrapping
/// that spelling as `usize::MAX` still pays a per-DATA-frame atomic and
/// limit compare on every echo POST — a tax that scales with payload size
/// and showed up as the Jun 19 → Aug 15 HTTP/2 regression (issue #3942).
/// Skip the limiter when none of the enforcement / observation features
/// are required; keep it whenever a real cap, an upload-completion gate,
/// or gRPC message counting is on. Early-return cancel stays on the
/// passthrough arm so hyper's detached pipe still resets.
#[inline]
pub(crate) fn direct_h2_uses_limit_adapter(
    max_request_body_bytes: usize,
    needs_upload_completion_gate: bool,
    observes_grpc_messages: bool,
) -> bool {
    max_request_body_bytes > 0 || needs_upload_completion_gate || observes_grpc_messages
}

/// One-shot join for unlimited direct-H2 passthrough byte publication.
///
/// Hyper can resolve backend response headers while the detached HTTP/2
/// upload pipe is still running (`body_completion_rx` is `None` on this
/// arm). Transaction summaries and `api_chargeback` must wait for this
/// latch instead of snapshotting `bytes_sent_observed` at header flush.
/// The hot path still tallies frames into a plain `u64`; this notify is
/// signaled once at EOS / error / cancel / Drop, not per DATA frame.
///
/// It also carries the passthrough upload's client-upload stall and failure
/// evidence (`crate::proxy::upload_pump::UnpumpedUploadWait`): this arm has no pump,
/// and the latch is the one per-request object it already shares with the
/// dispatcher, so the evidence costs no extra allocation on this hot path.
/// For the same reason it holds the client body until the transport first
/// polls it: a request the backend has no stream capacity for sits in hyper's
/// HTTP/2 client unpolled, and the dispatcher must still be able to drop its
/// upload when it answers without the backend (issue #8096).
pub struct DirectH2BytesLatch {
    done: std::sync::atomic::AtomicBool,
    notify: tokio::sync::Notify,
    upload_wait: crate::proxy::upload_pump::UnpumpedUploadWait,
}

impl Default for DirectH2BytesLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl DirectH2BytesLatch {
    pub fn new() -> Self {
        Self {
            done: std::sync::atomic::AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
            upload_wait: crate::proxy::upload_pump::UnpumpedUploadWait::default(),
        }
    }

    /// The passthrough upload's client-upload stall and failure evidence, and
    /// the client body until the transport's first poll.
    pub(crate) fn upload_wait(&self) -> &crate::proxy::upload_pump::UnpumpedUploadWait {
        &self.upload_wait
    }

    pub fn is_done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    pub fn finish(&self) {
        if !self.done.swap(true, Ordering::AcqRel) {
            self.notify.notify_waiters();
        }
    }

    pub async fn wait(&self) {
        let notified = self.notify.notified();
        if self.is_done() {
            return;
        }
        notified.await;
    }
}

/// Publish passthrough forwarded bytes once and release waiters.
///
/// `fetch_max` matches [`SizeLimitedIncoming`]'s contract: a retry whose
/// plugin transforms shrink the body must not lower an earlier observation.
/// `seen == 0` still finishes the latch so GET / empty-body waiters cannot
/// hang.
pub(crate) fn publish_passthrough_request_bytes(
    observed: &AtomicU64,
    seen: u64,
    published: &mut bool,
    latch: &DirectH2BytesLatch,
) {
    if *published {
        return;
    }
    *published = true;
    if seen > 0 {
        observed.fetch_max(seen, Ordering::Release);
    }
    latch.finish();
}

/// Poll `body` past zero-length DATA frames (issue #5588).
///
/// An H2 client's END_STREAM often arrives as an empty DATA frame after the
/// last payload frame. Relayed as-is, hyper can send it upstream as an empty
/// DATA frame WITHOUT END_STREAM whenever the source does not yet report end
/// of stream, and h2 >= 0.4.16 peers answer the 101st such frame on a
/// connection with GOAWAY(ENHANCE_YOUR_CALM), failing every stream on it. An
/// empty frame carries no content, so skipping it is lossless; the end of the
/// body is still relayed as `None` (hyper's END_STREAM) or as trailers.
fn poll_nonempty_frame<B>(
    mut body: Pin<&mut B>,
    cx: &mut Context<'_>,
) -> Poll<Option<Result<Frame<Bytes>, B::Error>>>
where
    B: http_body::Body<Data = Bytes> + ?Sized,
{
    loop {
        match body.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(frame)))
                if frame.data_ref().is_some_and(|data| data.is_empty()) => {}
            other => return other,
        }
    }
}

/// Request body for the ordinary direct-H2 pool ([`super::http2_pool::Http2Sender`]).
///
/// [`Self::Passthrough`] is the Jun 19 hot path: hyper polls `Incoming`
/// (plus the early-return cancel oneshot that tears down the detached
/// pipe). [`Self::Limited`] preserves in-path 413 / upload-gate /
/// gRPC-message counting when those features are actually configured.
pub enum DirectH2RequestBody {
    Passthrough {
        /// The client body once the transport polled it. `None` until then: it
        /// waits in `latch`'s custody, where the dispatcher can release it while
        /// the request is queued for a backend stream (issue #8096). The first
        /// poll takes it out, so no later frame costs a lock.
        inner: Option<Incoming>,
        cancel: Option<tokio::sync::oneshot::Receiver<()>>,
        /// Bytes polled out of the client body so far. A PLAIN counter, not an
        /// atomic: skipping the per-frame atomic is the whole point of this
        /// arm (issue #3942). It is published once, in
        /// [`publish_passthrough_request_bytes`].
        seen: u64,
        /// `ctx.bytes_sent_observed`. `TransactionSummary.bytes_sent` and the
        /// `api_chargeback` plugin bill on this, so the passthrough arm must
        /// still report the bytes it actually forwarded — seeding from
        /// `Content-Length` would report nothing for a streaming H2 upload
        /// that omits it, and would over-report an aborted one.
        observed: Arc<AtomicU64>,
        /// Guards against double publication when end-of-stream is followed by
        /// `Drop`.
        published: bool,
        /// Signaled from the same publication as `observed` so a summary
        /// built after an early backend response can wait for the real tally.
        latch: Arc<DirectH2BytesLatch>,
        /// The frontend is HTTP/2, so EOF must be backed by the client's own
        /// END_STREAM (issue #6022); see [`h2_upload_reset_error`].
        require_end_stream: bool,
        /// The route's configured credential header locations, removed from
        /// the client's request TRAILERS frame
        /// ([`strip_configured_credential_trailer_frame`]).
        trailer_credential_header_names: Option<Arc<Vec<String>>>,
    },
    /// Boxed so the enum stays the size of the passthrough arm: that arm is
    /// the common unlimited-upload path and is moved into hyper's detached
    /// pipe task per request, while `SizeLimitedIncoming` carries the upload
    /// source, its watermark controls and the authorization deadline and is
    /// several times larger. The box costs one allocation only on requests
    /// that actually configure a size cap, an upload gate or gRPC message
    /// counting, which already allocate their shared counters.
    Limited(Box<SizeLimitedIncoming>),
    /// No body. Only the pool's capability probe builds it, for a request that
    /// is never sent (`pool::pooled_h2_connection_accepts_streams`).
    Empty,
}

impl Drop for DirectH2RequestBody {
    fn drop(&mut self) {
        // A client that aborts mid-upload, or an early return that drops the
        // body before end-of-stream, still has to account for what was
        // forwarded. The clean-EOS path has already published by this point.
        if let DirectH2RequestBody::Passthrough {
            inner,
            seen,
            observed,
            published,
            latch,
            ..
        } = self
        {
            // Never polled: the client body must not outlive its transport
            // handle in the latch, which the request log keeps for longer.
            if inner.is_none() {
                drop(latch.upload_wait().take_client_body());
            }
            publish_passthrough_request_bytes(observed, *seen, published, latch);
        }
    }
}

impl http_body::Body for DirectH2RequestBody {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            DirectH2RequestBody::Passthrough {
                inner,
                cancel,
                seen,
                observed,
                published,
                latch,
                require_end_stream,
                trailer_credential_header_names,
            } => {
                if poll_upload_cancel(cancel, cx) == UploadCancelSignal::Cancelled {
                    publish_passthrough_request_bytes(observed, *seen, published, latch);
                    return Poll::Ready(Some(Err(
                        "request body forwarding cancelled after upload timeout".into(),
                    )));
                }
                if inner.is_none() {
                    *inner = latch.upload_wait().take_client_body();
                }
                let Some(inner) = inner.as_mut() else {
                    // The dispatcher answered the client and released this
                    // upload before the backend had a stream for it.
                    publish_passthrough_request_bytes(observed, *seen, published, latch);
                    return Poll::Ready(Some(Err(
                        crate::proxy::upload_pump::UNPUMPED_UPLOAD_RELEASED.into(),
                    )));
                };
                // `Incoming` implements BOTH this module's `FrameSource` and
                // `http_body::Body`, so the call must name the trait (E0034).
                // `http_body::Body` is the one whose error converts into
                // `BoxError` below.
                let polled = poll_nonempty_frame(Pin::new(inner), cx);
                // Client-upload stall evidence; see `DirectH2BytesLatch`.
                latch.upload_wait().record_poll(polled.is_pending());
                match polled {
                    Poll::Ready(Some(Ok(frame))) => {
                        if let Some(data) = frame.data_ref() {
                            *seen = seen.saturating_add(data.len() as u64);
                        }
                        // The one direct-HTTP/2 arm that does NOT read through
                        // `UploadSource` — it polls the client `Incoming` in
                        // place — so the late request-trailer trust boundary
                        // has to be applied here too.
                        let mut frame = sanitize_backend_request_trailer_frame(frame);
                        strip_configured_credential_trailer_frame(
                            &mut frame,
                            trailer_credential_names(trailer_credential_header_names),
                        );
                        // The clean end the release guard reads (issue #8062):
                        // the pipe may stop polling before `Ready(None)`.
                        if frame.is_trailers() || http_body::Body::is_end_stream(&*inner) {
                            latch.upload_wait().record_end();
                        }
                        Poll::Ready(Some(Ok(frame)))
                    }
                    // Ends like the EOF without END_STREAM below.
                    Poll::Ready(Some(Err(e)))
                        if *require_end_stream && is_h2_client_no_error_reset(&e) =>
                    {
                        latch.upload_wait().record_client_truncation();
                        publish_passthrough_request_bytes(observed, *seen, published, latch);
                        Poll::Ready(Some(Err(h2_upload_reset_error())))
                    }
                    Poll::Ready(Some(Err(e))) => {
                        latch.upload_wait().record_client_failure(&e);
                        publish_passthrough_request_bytes(observed, *seen, published, latch);
                        Poll::Ready(Some(Err(e.into())))
                    }
                    Poll::Ready(None) => {
                        let truncated =
                            *require_end_stream && !http_body::Body::is_end_stream(&*inner);
                        if truncated {
                            latch.upload_wait().record_client_truncation();
                        }
                        publish_passthrough_request_bytes(observed, *seen, published, latch);
                        if truncated {
                            return Poll::Ready(Some(Err(h2_upload_reset_error())));
                        }
                        latch.upload_wait().record_end();
                        Poll::Ready(None)
                    }
                    Poll::Pending => Poll::Pending,
                }
            }
            DirectH2RequestBody::Limited(limited) => Pin::new(limited).poll_frame(cx),
            DirectH2RequestBody::Empty => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            DirectH2RequestBody::Passthrough { inner, latch, .. } => match inner {
                Some(incoming) => incoming.is_end_stream(),
                None => latch.upload_wait().held_client_body_is_end_stream(),
            },
            DirectH2RequestBody::Limited(limited) => limited.is_end_stream(),
            DirectH2RequestBody::Empty => true,
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match self {
            DirectH2RequestBody::Passthrough { inner, latch, .. } => match inner {
                Some(incoming) => incoming.size_hint(),
                None => latch.upload_wait().held_client_body_size_hint(),
            },
            DirectH2RequestBody::Limited(limited) => limited.size_hint(),
            DirectH2RequestBody::Empty => http_body::SizeHint::with_exact(0),
        }
    }
}

/// Request body for the direct HTTP/1.1 pool (issue #5588).
///
/// One enum rather than a boxed trait object so the per-request dispatch does
/// not allocate for the body. Every arm is a body the reqwest path already
/// builds; only the transport changed.
pub enum DirectH1RequestBody {
    /// No body (GET/HEAD and other requests without framing).
    Empty,
    /// A fully prepared, already-charged buffered body.
    Full(Option<Bytes>),
    /// A buffered body relayed through the gateway write-watermark pump.
    Pumped(crate::proxy::upload_pump::PumpedUploadBody),
    /// Streaming client body under a request-size ceiling.
    Limited(SizeLimitedIncoming),
    /// Streaming client body without a ceiling; still counts forwarded bytes.
    Counting(CountingIncoming),
}

impl http_body::Body for DirectH1RequestBody {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            DirectH1RequestBody::Empty => Poll::Ready(None),
            DirectH1RequestBody::Full(data) => Poll::Ready(
                data.take()
                    .filter(|b| !b.is_empty())
                    .map(|b| Ok(Frame::data(b))),
            ),
            DirectH1RequestBody::Pumped(body) => Pin::new(body).poll_frame(cx),
            DirectH1RequestBody::Limited(body) => Pin::new(body).poll_frame(cx),
            DirectH1RequestBody::Counting(body) => Pin::new(body).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            DirectH1RequestBody::Empty => true,
            DirectH1RequestBody::Full(data) => data.as_ref().is_none_or(|b| b.is_empty()),
            DirectH1RequestBody::Pumped(body) => body.is_end_stream(),
            DirectH1RequestBody::Limited(body) => body.is_end_stream(),
            DirectH1RequestBody::Counting(body) => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match self {
            DirectH1RequestBody::Empty => http_body::SizeHint::with_exact(0),
            DirectH1RequestBody::Full(data) => {
                http_body::SizeHint::with_exact(data.as_ref().map_or(0, |b| b.len() as u64))
            }
            DirectH1RequestBody::Pumped(body) => body.size_hint(),
            DirectH1RequestBody::Limited(body) => body.size_hint(),
            DirectH1RequestBody::Counting(body) => body.size_hint(),
        }
    }
}

/// Test hook: drive exactly one [`poll_upload_cancel`] with a no-op waker.
///
/// Reached only through `crate::_test_support`, which the binary target does
/// not compile, so it is dead code there.
pub(crate) fn poll_upload_cancel_once(
    cancel: &mut Option<tokio::sync::oneshot::Receiver<()>>,
) -> UploadCancelSignal {
    let mut cx = Context::from_waker(std::task::Waker::noop());
    poll_upload_cancel(cancel, &mut cx)
}

impl Drop for SizeLimitedIncoming {
    fn drop(&mut self) {
        if self.completion.is_none() {
            return;
        }
        let outcome = request_body_drop_outcome(self.inner.is_end_stream());
        self.signal_completion(outcome);
    }
}

/// Register the polling transport task with an unpumped upload's wait, then
/// report whether the dispatcher released the upload (issue #8062). The order
/// is the `AtomicWaker` contract: a release that lands after this read wakes
/// the task just registered.
#[inline]
fn unpumped_upload_released(
    wait: Option<&crate::proxy::upload_pump::UnpumpedUploadWait>,
    cx: &Context<'_>,
) -> bool {
    wait.is_some_and(|wait| {
        wait.register_transport(cx);
        wait.client_body_released()
    })
}

impl http_body::Body for SizeLimitedIncoming {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        // Authorization lifetime FIRST and on EVERY poll (issue #3815). The
        // bound is absolute and never re-armed, so it must fire even for a
        // client that uploads continuously and therefore never yields a
        // `Pending` inner poll. `Abandoned` is the honest outcome: the upload
        // did not complete, so a response-side gate that depends on a final
        // size decision fails closed rather than forwarding an unvetted backend
        // response.
        if let Some(deadline) = this.auth_deadline.as_mut()
            && deadline.expired(cx)
        {
            let message = deadline.message();
            this.signal_completion(RequestBodyOutcome::Abandoned);
            return Poll::Ready(Some(Err(message.into())));
        }
        if poll_upload_cancel(&mut this.cancel, cx) == UploadCancelSignal::Cancelled {
            this.signal_completion(RequestBodyOutcome::Abandoned);
            return Poll::Ready(Some(Err(
                "request body forwarding cancelled after upload timeout".into(),
            )));
        }
        // The dispatcher left this unpumped upload's backend attempt before the
        // backend answered (issue #8062). Its release already dropped the
        // client body, so the client's HTTP/1.1 connection stops waiting on
        // it; fail the transport body so the backend never sees the upload as
        // complete. The polling task registers BEFORE the release is read, so a
        // release that lands after the read still finds a waker to wake.
        if unpumped_upload_released(this.unpumped_wait.as_deref(), cx) {
            this.inner = UploadSource::Exhausted;
            this.signal_completion(RequestBodyOutcome::Abandoned);
            return Poll::Ready(Some(Err(
                crate::proxy::upload_pump::UNPUMPED_UPLOAD_RELEASED.into(),
            )));
        }
        let polled = loop {
            match this.inner.poll_frame_with_trailer_credentials(
                cx,
                trailer_credential_names(&this.trailer_credential_header_names),
            ) {
                // See `poll_nonempty_frame` (issue #5588).
                Poll::Ready(Some(Ok(frame)))
                    if frame.data_ref().is_some_and(|data| data.is_empty()) => {}
                other => break other,
            }
        };
        // Client-upload stall evidence: `Pending` here means the transport
        // has taken everything the client sent and is waiting for more.
        if let Some(wait) = this.unpumped_wait.as_ref() {
            wait.record_poll(polled.is_pending());
        }
        match polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    // Single atomic RMW: fetch_add returns the pre-increment
                    // value, so we can cheaply derive the post-increment total
                    // for the threshold check without a separate load. Release
                    // ordering so an `Acquire` load of the shared counter by
                    // an external observer sees every write.
                    let data_len = data.len() as u64;
                    let prev = this
                        .bytes_seen
                        .fetch_add(data_len, std::sync::atomic::Ordering::Release);
                    let total = prev.saturating_add(data_len);
                    if total > this.max_bytes as u64 {
                        this.exceeded.store(true, Ordering::Release);
                        this.signal_completion(RequestBodyOutcome::Exceeded);
                        return Poll::Ready(Some(Err("request body exceeds maximum size".into())));
                    }
                    if let (Some(messages), Some(scanner)) =
                        (this.grpc_messages.as_ref(), this.grpc_scanner.as_mut())
                    {
                        scanner.push(data, messages);
                    }
                }
                if let Some(wait) = this.unpumped_wait.as_ref() {
                    // hyper's clients stop polling once `is_end_stream()`
                    // holds after a DATA frame, or after trailers, so
                    // `Ready(None)` may never come: record the clean end here.
                    if frame.is_trailers() || this.inner.is_end_stream() {
                        wait.record_end();
                    }
                }
                // Nothing can follow a trailer section, so the upload is
                // complete here. The transport drops the body once it has
                // taken the trailers, and an HTTP/1.1 chunked body does not
                // report end of stream after yielding them, so `Drop` alone
                // would read a complete upload as an abandoned one.
                if frame.is_trailers() {
                    this.signal_completion(RequestBodyOutcome::Completed);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            // A release that landed after the check above took the body out
            // from under this poll: the gateway's own doing, not a client fault.
            Poll::Ready(Some(Err(e)))
                if this
                    .unpumped_wait
                    .as_ref()
                    .is_some_and(|wait| wait.client_body_released()) =>
            {
                this.signal_completion(RequestBodyOutcome::Abandoned);
                Poll::Ready(Some(Err(e)))
            }
            // Ends like the EOF without END_STREAM below.
            Poll::Ready(Some(Err(e)))
                if this.require_end_stream && is_h2_client_no_error_reset(e.as_ref()) =>
            {
                if let Some(wait) = this.unpumped_wait.as_deref() {
                    wait.record_client_truncation();
                }
                this.signal_completion(RequestBodyOutcome::Errored);
                Poll::Ready(Some(Err(h2_upload_reset_error())))
            }
            Poll::Ready(Some(Err(e))) => {
                if let Some(wait) = this.unpumped_wait.as_deref() {
                    wait.record_client_failure(e.as_ref());
                }
                this.signal_completion(RequestBodyOutcome::Errored);
                Poll::Ready(Some(Err(e)))
            }
            // See `with_h2_end_stream_required` (issue #6022). A pumped source
            // already ran this check against the original client body, and
            // reports end of stream once it ended cleanly.
            Poll::Ready(None) if this.require_end_stream && !this.inner.is_end_stream() => {
                if let Some(wait) = this.unpumped_wait.as_deref() {
                    wait.record_client_truncation();
                }
                this.signal_completion(RequestBodyOutcome::Errored);
                Poll::Ready(Some(Err(h2_upload_reset_error())))
            }
            Poll::Ready(None) => {
                if let Some(wait) = this.unpumped_wait.as_ref() {
                    wait.record_end();
                }
                this.signal_completion(RequestBodyOutcome::Completed);
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// Streaming request-body wrapper for native gRPC uploads that peeked a
/// bounded prefix/trailers or require incremental gRPC framing validation on
/// the generic mesh-mTLS / Unix-socket h2c path.
///
/// Sits around [`SizeLimitedIncoming`] only when native-gRPC prefix replay,
/// staged peeked trailers, or incremental framing validation is active, so
/// routes without a prefix-sniffing guard pay zero overhead.
pub struct NativeGrpcStreamingBody {
    inner: SizeLimitedIncoming,
    prefix: Option<Bytes>,
    trailers: Option<hyper::HeaderMap>,
    framing_guard: Option<crate::proxy::grpc_proxy::GrpcStreamingFrameGuard>,
    max_bytes: usize,
    bytes_seen: Arc<std::sync::atomic::AtomicU64>,
    exceeded: Arc<AtomicBool>,
    trailer_credential_header_names: Option<Arc<Vec<String>>>,
    grpc_messages: Option<Arc<AtomicU64>>,
    grpc_scanner: Option<crate::plugins::mesh::prometheus_helpers::GrpcLengthPrefixedScanner>,
}

impl NativeGrpcStreamingBody {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        inner: SizeLimitedIncoming,
        prefix: Option<Bytes>,
        trailers: Option<hyper::HeaderMap>,
        framing_guard: Option<crate::proxy::grpc_proxy::GrpcStreamingFrameGuard>,
        max_bytes: usize,
        bytes_seen: Arc<std::sync::atomic::AtomicU64>,
        exceeded: Arc<AtomicBool>,
        trailer_credential_header_names: Option<Arc<Vec<String>>>,
        grpc_tap: Option<crate::plugins::mesh::prometheus_helpers::GrpcMessageTap>,
    ) -> Self {
        let (grpc_messages, grpc_scanner) = match grpc_tap {
            Some(tap) => {
                let (messages, scanner) = tap.into_parts();
                (Some(messages), Some(scanner))
            }
            None => (None, None),
        };
        Self {
            inner,
            prefix: prefix.filter(|p| !p.is_empty()),
            trailers: trailers.filter(|t| !t.is_empty()),
            framing_guard,
            max_bytes,
            bytes_seen,
            exceeded,
            trailer_credential_header_names,
            grpc_messages,
            grpc_scanner,
        }
    }
}

impl http_body::Body for NativeGrpcStreamingBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(data) = this.prefix.take() {
            if let Some(err) = this.inner.poll_pre_prefix_abort(cx) {
                return Poll::Ready(Some(Err(err)));
            }
            let data_len = data.len() as u64;
            let prev = this.bytes_seen.fetch_add(data_len, Ordering::Release);
            let total = prev.saturating_add(data_len);
            if total > this.max_bytes as u64 {
                this.exceeded.store(true, Ordering::Release);
                return Poll::Ready(Some(Err("request body exceeds maximum size".into())));
            }
            if let Some(guard) = this.framing_guard.as_mut()
                && let Err(msg) = guard.push(&data)
            {
                return Poll::Ready(Some(Err(msg.into())));
            }
            if let (Some(messages), Some(scanner)) =
                (this.grpc_messages.as_ref(), this.grpc_scanner.as_mut())
            {
                scanner.push(&data, messages);
            }
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }

        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    if let Some(guard) = this.framing_guard.as_mut()
                        && let Err(msg) = guard.push(data)
                    {
                        return Poll::Ready(Some(Err(msg.into())));
                    }
                    if let (Some(messages), Some(scanner)) =
                        (this.grpc_messages.as_ref(), this.grpc_scanner.as_mut())
                    {
                        scanner.push(data, messages);
                    }
                } else if frame.trailers_ref().is_some()
                    && let Some(guard) = this.framing_guard.as_mut()
                    && let Err(msg) = guard.finish()
                {
                    return Poll::Ready(Some(Err(msg.into())));
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e))),
            Poll::Ready(None) => {
                if let Some(guard) = this.framing_guard.as_mut()
                    && let Err(msg) = guard.finish()
                {
                    return Poll::Ready(Some(Err(msg.into())));
                }
                if let Some(trailers) = this.trailers.take()
                    && let Some(trailers) = sanitize_peeked_request_trailers(
                        trailers,
                        &this.trailer_credential_header_names,
                    )
                {
                    return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                }
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.prefix.is_none()
            && self.trailers.is_none()
            && self
                .framing_guard
                .as_ref()
                .is_none_or(crate::proxy::grpc_proxy::GrpcStreamingFrameGuard::is_clean_boundary)
            && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        if self.prefix.is_some() || self.trailers.is_some() {
            http_body::SizeHint::default()
        } else {
            self.inner.size_hint()
        }
    }
}

// -- CountingIncoming ---------------------------------------------------------

/// A body adapter that counts bytes as they pass through, without enforcing
/// any size limit.
///
/// Used on streaming request paths where no size cap applies (or where the
/// cap is enforced elsewhere) but the summary builder still needs to observe
/// the total request body size via `TransactionSummary.bytes_sent`.
///
/// Share the counter through [`CountingIncoming::new_with_counter`] before
/// moving `self` into a downstream body consumer (e.g., reqwest's request
/// builder). Read the final count once the request has completed — reading
/// while polling is in flight returns a partial snapshot.
///
/// Zero-cost when not observed: `Arc<AtomicU64>` allocation is the only
/// overhead beyond a single `fetch_add(Relaxed)` per frame. The increments
/// use `Release` to pair with external `Acquire` loads on the cloned handle.
pub struct CountingIncoming {
    inner: UploadSource,
    bytes_seen: Arc<std::sync::atomic::AtomicU64>,
    grpc_messages: Option<Arc<std::sync::atomic::AtomicU64>>,
    grpc_scanner: Option<crate::plugins::mesh::prometheus_helpers::GrpcLengthPrefixedScanner>,
    /// Absolute authorization lifetime of the admitted stream, or `None` for an
    /// unauthenticated request (no timer is registered at all).
    auth_deadline: Option<UploadAuthDeadline>,
    /// A frontend HTTP/2 upload's EOF must be backed by the client's own
    /// END_STREAM. See [`SizeLimitedIncoming::with_h2_end_stream_required`].
    require_end_stream: bool,
    /// The route's configured credential header locations. See
    /// [`SizeLimitedIncoming::with_trailer_credential_header_names`].
    trailer_credential_header_names: Option<Arc<Vec<String>>>,
    /// See [`SizeLimitedIncoming::with_unpumped_upload_wait`].
    unpumped_wait: Option<Arc<crate::proxy::upload_pump::UnpumpedUploadWait>>,
}

impl CountingIncoming {
    /// Wrap an `Incoming` body with a caller-supplied shared byte counter.
    /// Typical usage:
    /// ```ignore
    /// let counting = CountingIncoming::new_with_counter(
    ///     incoming,
    ///     Arc::clone(&ctx.bytes_sent_observed),
    /// );
    /// req_builder.body(counting.into_reqwest_body());
    /// ```
    pub fn new_with_counter(
        incoming: Incoming,
        bytes_seen: Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        Self {
            inner: UploadSource::Direct(incoming),
            bytes_seen,
            grpc_messages: None,
            grpc_scanner: None,
            auth_deadline: None,
            require_end_stream: false,
            trailer_credential_header_names: None,
            unpumped_wait: None,
        }
    }

    /// Bound this client request-body upload by the accepted credential's
    /// authorization lifetime (issue #3815). See
    /// [`SizeLimitedIncoming::with_authorization_deadline`] — identical
    /// contract, for the unlimited-size streaming upload path.
    #[must_use]
    pub(crate) fn with_authorization_deadline(
        mut self,
        deadline: crate::proxy::auth_lifetime::StreamAuthDeadline,
        family: crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
        latch: crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
    ) -> Self {
        self.auth_deadline = Some(UploadAuthDeadline::new(deadline, family, latch));
        self
    }

    /// Move the inbound client body into a gateway-owned upload pump (issue
    /// #3815). Identical contract to
    /// [`SizeLimitedIncoming::with_gateway_upload_pump`], for the
    /// unlimited-size streaming upload path.
    #[must_use]
    pub(crate) fn with_gateway_upload_pump(
        mut self,
        plan: Option<&crate::proxy::RequestAuthLifetimePlan>,
        write_timeout_ms: u64,
    ) -> (Self, Option<crate::proxy::upload_pump::UploadPumpJoin>) {
        let join = self
            .inner
            .install_pump(plan, write_timeout_ms, self.require_end_stream);
        (self, join)
    }

    #[must_use]
    pub(crate) fn with_gateway_upload_pump_inline_for_direct_h1(
        mut self,
        plan: Option<&crate::proxy::RequestAuthLifetimePlan>,
        write_timeout_ms: u64,
    ) -> (Self, Option<crate::proxy::upload_pump::UploadPumpJoin>) {
        let join =
            self.inner
                .install_pump_inline_auth(plan, write_timeout_ms, self.require_end_stream);
        (self, join)
    }

    /// Require a frontend HTTP/2 upload's EOF to be backed by the client's own
    /// END_STREAM (issue #6022). Identical contract to
    /// [`SizeLimitedIncoming::with_h2_end_stream_required`], for the
    /// unlimited-size streaming upload path. Set it BEFORE
    /// [`Self::with_gateway_upload_pump`].
    #[must_use]
    pub(crate) fn with_h2_end_stream_required(mut self, required: bool) -> Self {
        self.require_end_stream = required;
        self
    }

    /// Identical contract to
    /// [`SizeLimitedIncoming::with_trailer_credential_header_names`], for the
    /// unlimited-size streaming upload path.
    #[must_use]
    pub(crate) fn with_trailer_credential_header_names(
        mut self,
        names: Option<Arc<Vec<String>>>,
    ) -> Self {
        self.trailer_credential_header_names = names;
        self
    }

    /// Identical contract to [`SizeLimitedIncoming::with_unpumped_upload_wait`],
    /// for the unlimited-size streaming upload path.
    #[must_use]
    pub(crate) fn with_unpumped_upload_wait(
        mut self,
        wait: Arc<crate::proxy::upload_pump::UnpumpedUploadWait>,
    ) -> Self {
        self.inner.hold_for_release(&wait);
        self.unpumped_wait = Some(wait);
        self
    }

    /// Enable authoritative gRPC length-prefixed message counting while
    /// streaming the request body. Incomplete trailing frames are ignored.
    pub fn with_grpc_message_counter(
        mut self,
        messages: Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        self.grpc_messages = Some(messages);
        self.grpc_scanner =
            Some(crate::plugins::mesh::prometheus_helpers::GrpcLengthPrefixedScanner::default());
        self
    }

    /// [`Self::with_grpc_message_counter`] reading the tap's own framing, so a
    /// pass-through gRPC-Web upload counts its decoded message frames only.
    #[must_use]
    pub fn with_grpc_message_tap(
        mut self,
        tap: crate::plugins::mesh::prometheus_helpers::GrpcMessageTap,
    ) -> Self {
        let (messages, scanner) = tap.into_parts();
        self.grpc_messages = Some(messages);
        self.grpc_scanner = Some(scanner);
        self
    }

    /// Convert into a `reqwest::Body` for streaming to the backend.
    ///
    /// **Ownership caveat**: consumes `self`. Keep the counter passed to
    /// [`new_with_counter`](Self::new_with_counter) to read the final byte
    /// count after the request completes.
    pub fn into_reqwest_body(self) -> reqwest::Body {
        reqwest::Body::wrap(SyncBody::new(self))
    }
}

impl http_body::Body for CountingIncoming {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        // Absolute authorization lifetime, checked first and on every poll. See
        // `SizeLimitedIncoming::poll_frame` for why this cannot wait for a
        // `Pending` inner poll.
        if let Some(deadline) = this.auth_deadline.as_mut()
            && deadline.expired(cx)
        {
            return Poll::Ready(Some(Err(deadline.message().into())));
        }
        // See `SizeLimitedIncoming::poll_frame` (issue #8062).
        if unpumped_upload_released(this.unpumped_wait.as_deref(), cx) {
            this.inner = UploadSource::Exhausted;
            return Poll::Ready(Some(Err(
                crate::proxy::upload_pump::UNPUMPED_UPLOAD_RELEASED.into(),
            )));
        }
        let polled = loop {
            match this.inner.poll_frame_with_trailer_credentials(
                cx,
                trailer_credential_names(&this.trailer_credential_header_names),
            ) {
                // See `poll_nonempty_frame` (issue #5588).
                Poll::Ready(Some(Ok(frame)))
                    if frame.data_ref().is_some_and(|data| data.is_empty()) => {}
                other => break other,
            }
        };
        // Client-upload stall evidence: `Pending` here means the transport
        // has taken everything the client sent and is waiting for more.
        if let Some(wait) = this.unpumped_wait.as_ref() {
            wait.record_poll(polled.is_pending());
        }
        match polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    // Release ordering pairs with the summary builder's
                    // Acquire load of the shared counter
                    // so the final count is visible across the threads that
                    // may poll the body vs read the handle.
                    this.bytes_seen
                        .fetch_add(data.len() as u64, std::sync::atomic::Ordering::Release);
                    if let (Some(messages), Some(scanner)) =
                        (this.grpc_messages.as_ref(), this.grpc_scanner.as_mut())
                    {
                        scanner.push(data, messages);
                    }
                }
                if let Some(wait) = this.unpumped_wait.as_ref() {
                    // hyper's clients stop polling once `is_end_stream()`
                    // holds after a DATA frame, or after trailers, so
                    // `Ready(None)` may never come: record the clean end here.
                    if frame.is_trailers() || this.inner.is_end_stream() {
                        wait.record_end();
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                // A release that landed after the check above took the body out
                // from under this poll: the gateway's own doing, not a client
                // fault.
                let released = this
                    .unpumped_wait
                    .as_deref()
                    .is_some_and(|wait| wait.client_body_released());
                // Ends like the EOF without END_STREAM below.
                if !released && this.require_end_stream && is_h2_client_no_error_reset(e.as_ref()) {
                    if let Some(wait) = this.unpumped_wait.as_deref() {
                        wait.record_client_truncation();
                    }
                    return Poll::Ready(Some(Err(h2_upload_reset_error())));
                }
                if let Some(wait) = this.unpumped_wait.as_deref()
                    && !released
                {
                    wait.record_client_failure(e.as_ref());
                }
                Poll::Ready(Some(Err(e)))
            }
            // See `SizeLimitedIncoming::with_h2_end_stream_required` (issue
            // #6022). A pumped source already ran this check against the
            // original client body, and reports end of stream once it ended
            // cleanly.
            Poll::Ready(None) if this.require_end_stream && !this.inner.is_end_stream() => {
                if let Some(wait) = this.unpumped_wait.as_deref() {
                    wait.record_client_truncation();
                }
                Poll::Ready(Some(Err(h2_upload_reset_error())))
            }
            Poll::Ready(None) => {
                if let Some(wait) = this.unpumped_wait.as_ref() {
                    wait.record_end();
                }
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

// -- SizeLimitedStreamingResponse ---------------------------------------------

/// A size-limited streaming adapter over a reqwest response frame stream.
///
/// Counts DATA bytes as they flow through; trailer frames pass untouched. If
/// the accumulated size exceeds `max_bytes`, yields an error frame.
/// This allows streaming response bodies to the client while still enforcing
/// `max_response_body_size_bytes` without buffering the entire body into memory.
///
/// Used when Content-Length is absent (chunked/unknown size) and a response
/// size limit is configured. Without this, the entire response would be
/// buffered via `collect_response_with_limit()` to enforce the limit.
pub(crate) struct SizeLimitedStreamingResponse<S> {
    inner: S,
    max_bytes: usize,
    bytes_seen: usize,
}

/// Wraps a reqwest response into a size-limited coalescing body.
///
/// Applies both size limiting and chunk coalescing (128 KB target) in a single
/// adapter chain. The size limiter sits outside the coalescer so the byte count
/// reflects the actual backend payload, not coalesced chunks.
pub(crate) fn size_limited_streaming_body(
    response: reqwest::Response,
    max_bytes: usize,
    content_length: Option<u64>,
    read_timeout_ms: u64,
    trailers: ReqwestResponseTrailers,
) -> ProxyBody {
    let stream = reqwest_response_frames(response, trailers);
    size_limited_frame_stream_body(stream, max_bytes, content_length, read_timeout_ms)
}

/// The adapter chain behind [`size_limited_streaming_body`], over any backend
/// frame stream: size limit, coalescing, the idle read timeout, then a flush
/// of the committed head before the terminal error.
pub(crate) fn size_limited_frame_stream_body<S>(
    stream: S,
    max_bytes: usize,
    content_length: Option<u64>,
    read_timeout_ms: u64,
) -> ProxyBody
where
    S: futures_util::Stream<Item = Result<Frame<Bytes>, BoxError>> + Send + Unpin + 'static,
{
    let limited = SizeLimitedStreamingResponse {
        inner: stream,
        max_bytes,
        bytes_seen: 0,
    };
    let coalescing = Coalescing::new(
        ReqwestFrameSource { inner: limited },
        COALESCE_TARGET,
        content_length,
    );
    wrap_idle_read_timeout_and_error_hold(coalescing, read_timeout_ms)
}

/// Yields once before handing a committed streaming response's terminal error
/// to the frontend.
///
/// A streaming response is committed before its first body poll: the status
/// and headers are already with the frontend. Hyper's HTTP/1.1 server queues
/// that head together with every body frame it takes in the same write pass.
/// It flushes the queue when the body returns `Pending` or when its write
/// buffer fills; a body error in that pass aborts the connection with the
/// queue unflushed. When the backend delivers its whole over-limit body at
/// once (one read, one segment), the limit trips inside that first pass, so
/// the client saw the connection close before any status line instead of the
/// committed status followed by a truncated body. A backend error or reset
/// that arrives with the first bytes ends the response the same way. HTTP/2
/// likewise resets the stream before its HEADERS frame can leave.
///
/// Returning `Pending` once, with an immediate self-wake, hands the frontend a
/// write pass that ends without the error. On HTTP/1.1 the same connection
/// task flushes the head and every accepted byte at the end of that pass, so
/// once the socket accepts the write, a reading client deterministically sees
/// them first. On HTTP/2 and HTTP/3 the flush runs on another task (h2's
/// connection task, quinn's driver), so the turn is best effort: under tokio
/// it almost always lets the head and the data leave first, but it does not
/// prove they did. Data frames pass straight through; only the terminal error
/// path pays the extra scheduler turn.
///
/// Wraps every committed streaming response body: the reqwest bodies
/// (size-limited, coalescing, direct), the plugin-inspected body, and the
/// direct-H2/gRPC and native-H3 bodies (size-limited, coalescing, direct).
///
/// The hold sits OUTSIDE the builder-level idle read timeout and gRPC deadline.
/// Those wrappers read an inner `Pending` as a backend wait and check their
/// deadline on it, so a hold inside them could lose its error to a deadline
/// that expired on the held turn. Outer client, route, and stream-auth deadlines
/// wrap the finished `ProxyBody` on generic H2 and H3 paths, so they can still
/// win on the held turn.
struct FlushBeforeTerminalError<B> {
    inner: B,
    stashed_error: Option<BoxError>,
}

impl<B> FlushBeforeTerminalError<B> {
    fn new(inner: B) -> Self {
        Self {
            inner,
            stashed_error: None,
        }
    }
}

impl<B> http_body::Body for FlushBeforeTerminalError<B>
where
    B: http_body::Body<Data = Bytes, Error = BoxError> + Unpin,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(error) = this.stashed_error.take() {
            return Poll::Ready(Some(Err(error)));
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Err(error))) => {
                this.stashed_error = Some(error);
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.stashed_error.is_none() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

impl<S> futures_util::Stream for SizeLimitedStreamingResponse<S>
where
    S: futures_util::Stream<Item = Result<Frame<Bytes>, ProxyBodyError>> + Unpin,
{
    type Item = Result<Frame<Bytes>, ProxyBodyError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_next(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.bytes_seen += data.len();
                    if this.bytes_seen > this.max_bytes {
                        return Poll::Ready(Some(Err("response body exceeds maximum size".into())));
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            other => other,
        }
    }
}

struct SizeLimitedFrameSource<S> {
    inner: S,
    max_bytes: usize,
    bytes_seen: usize,
}

impl<S> SizeLimitedFrameSource<S> {
    fn new(inner: S, max_bytes: usize) -> Self {
        Self {
            inner,
            max_bytes,
            bytes_seen: 0,
        }
    }
}

impl<S: FrameSource + Unpin> FrameSource for SizeLimitedFrameSource<S> {
    fn source_is_end_stream(&self) -> bool {
        self.inner.source_is_end_stream()
    }

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.bytes_seen = this.bytes_seen.saturating_add(data.len());
                    if this.bytes_seen > this.max_bytes {
                        return Poll::Ready(Some(Err("response body exceeds maximum size".into())));
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            other => other,
        }
    }
}

/// Default flush target for the [`Coalescing`] adapter when no explicit
/// target is supplied (HTTP/1.1 + HTTP/2-via-reqwest path).
pub(crate) const COALESCE_TARGET: usize = 128 * 1024;

pub(crate) trait FrameSource {
    /// A source may prove that no further frames exist before its first poll.
    /// Unknown stream sources remain conservative; a zero content length alone
    /// cannot prove completion because trailers or errors may still follow.
    fn source_is_end_stream(&self) -> bool {
        false
    }

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>>;
}

pub(crate) struct ReqwestFrameSource<S> {
    inner: S,
}

impl<S> FrameSource for ReqwestFrameSource<S>
where
    S: futures_util::Stream<Item = Result<Frame<Bytes>, BoxError>> + Unpin,
{
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        futures_util::Stream::poll_next(Pin::new(&mut self.get_mut().inner), cx)
    }
}

impl FrameSource for Incoming {
    fn source_is_end_stream(&self) -> bool {
        http_body::Body::is_end_stream(self)
    }

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        http_body::Body::poll_frame(self, cx)
            .map(|opt| opt.map(|r| r.map_err(|e| Box::new(e) as BoxError)))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum H3FrameSourceState {
    Data,
    Trailers,
    Done,
}

/// The backend half of a native-H3 request stream an [`H3FrameSource`] reads:
/// h3's request stream in production, a scripted stream in tests.
pub(crate) trait H3RecvStream {
    fn poll_recv_data_bytes(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, BoxError>>;

    fn poll_recv_trailers_map(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<http::HeaderMap>, BoxError>>;

    fn peek_recv_trailers_map(&self) -> Result<Option<http::HeaderMap>, BoxError> {
        Ok(None)
    }
}

impl H3RecvStream for crate::http3::client::H3RequestStream {
    fn poll_recv_data_bytes(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, BoxError>> {
        use bytes::Buf;

        match self.poll_recv_data(cx) {
            Poll::Ready(Ok(Some(mut buf))) => {
                let data = buf.copy_to_bytes(buf.remaining());
                Poll::Ready(Ok(Some(data)))
            }
            Poll::Ready(Ok(None)) => Poll::Ready(Ok(None)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(Box::new(err) as BoxError)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_recv_trailers_map(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<http::HeaderMap>, BoxError>> {
        match self.poll_recv_trailers(cx) {
            Poll::Ready(Ok(trailers)) => Poll::Ready(Ok(trailers)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(Box::new(err) as BoxError)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn peek_recv_trailers_map(&self) -> Result<Option<http::HeaderMap>, BoxError> {
        self.peek_recv_trailers()
            .map_err(|err| Box::new(err) as BoxError)
    }
}

/// Shared read-progress signal between an [`H3FrameSource`] and the outer
/// [`IdleReadTimeoutBody`] that wraps it.
///
/// Native-H3 coalescing can BUFFER a backend frame (returning `Pending` to the
/// outer wrapper) instead of yielding it downstream, so the outer cannot infer
/// backend progress from its own poll results alone. The source bumps `epoch`
/// on every backend read event — a DATA chunk received, or the FIN that ends the
/// body — so the outer can reset its inactivity deadline on real progress rather
/// than firing a false read timeout while a frame sits buffered. This mirrors the
/// buffered drain, where each `recv_data` / `recv_trailers` gets a fresh
/// `tokio::time::timeout` budget.
#[derive(Default)]
struct H3ReadProgress {
    /// Monotonic counter bumped on each backend read event (data chunk or FIN).
    epoch: AtomicU64,
    /// Set once the DATA body is complete (FIN) and only an OPTIONAL trailer
    /// frame remains. A fired outer deadline then COLLAPSES to a clean EOS
    /// instead of erroring — parity with the buffered drain's
    /// `read_h3_trailers_with_timeout`. Because the FIN also bumps `epoch`, the
    /// outer re-arms a fresh trailer-wait budget first, so trailers arriving
    /// shortly after FIN are still delivered rather than dropped.
    trailer_phase: AtomicBool,
    /// Trailers that h3 has already buffered but is withholding until the
    /// terminal stream FIN arrives. If the caller's trailer-phase timeout fires
    /// before that FIN, the outer timeout wrapper can still forward these
    /// trailers before ending the downstream body.
    ///
    /// Stored ALREADY hop-by-hop stripped and ALREADY governed by the source's
    /// `trailer_governor`: the outer wrapper forwards this map verbatim as the
    /// response's trailer section and applies no policy of its own, so this slot
    /// only ever holds a map that is safe to put on the wire.
    pending_trailers: std::sync::Mutex<Option<http::HeaderMap>>,
}

impl H3ReadProgress {
    /// A DATA chunk was read from the backend — reset the inactivity clock.
    fn record_backend_progress(&self) {
        self.epoch.fetch_add(1, Ordering::Release);
    }

    /// FIN seen on a COMPLETE body: re-arm the inactivity clock (epoch bump) for
    /// the trailer wait AND enable collapse-on-timeout. The caller only reaches
    /// this after the Data-phase FIN check has confirmed completeness — a
    /// truncated body surfaces an error there and never enters the trailer phase
    /// — so this is unconditional.
    fn enter_trailer_phase(&self) {
        self.trailer_phase.store(true, Ordering::Release);
        self.epoch.fetch_add(1, Ordering::Release);
    }

    fn store_pending_trailers(&self, trailers: http::HeaderMap) {
        if let Ok(mut slot) = self.pending_trailers.lock()
            && slot.is_none()
        {
            *slot = Some(trailers);
        }
    }

    fn take_pending_trailers(&self) -> Option<http::HeaderMap> {
        self.pending_trailers
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
    }
}

pub(crate) struct H3FrameSource<S = crate::http3::client::H3RequestStream> {
    recv_stream: S,
    state: H3FrameSourceState,
    /// Request method (`Arc<str>` so construction clones cheaply, not per
    /// frame). Threaded in alongside `status` so the graceful-close recovery
    /// gate can call `is_response_body_complete`, which also treats HEAD/204/304
    /// (no-body) responses as complete when empty.
    method: Arc<str>,
    /// Response status code. See `method`.
    status: u16,
    /// Declared response Content-Length, if any. Used only to recognize a
    /// connection-level graceful close that arrives after a COMPLETE body.
    content_length: Option<u64>,
    /// Total response body bytes yielded so far.
    received: u64,
    /// Shared read-progress signal with the outer [`IdleReadTimeoutBody`]. The
    /// source bumps it on each DATA chunk and on FIN so the outer can reset its
    /// inactivity deadline on backend progress (even when Coalescing buffers the
    /// frame) and collapse — rather than error — a fired deadline once only
    /// optional trailers remain. `None` when no read timeout is configured (the
    /// outer wrapper is absent).
    progress: Option<Arc<H3ReadProgress>>,
    /// Response-trailer policy boundary for the H1/H2 frontend → native-H3
    /// backend STREAMING relay (`ResponseBody::StreamingH3`).
    ///
    /// This source sends nothing itself, but the response it feeds committed
    /// its initial header block long before the backend's TRAILERS frame is
    /// read, so the trailer section crosses the response-header policy boundary
    /// exactly as the direct-H2 relay's does (GHSA-r78v-rc86-6r86). Owned
    /// rather than borrowed because the body outlives
    /// `handle_proxy_request_inner`. `None` on every path with nothing to
    /// enforce (and in tests), which keeps this a pure hop-by-hop filter.
    trailer_governor: Option<crate::proxy::headers::StreamingResponseTrailerGovernor>,
    /// Set once a trailer-phase `peek_recv_trailers_map()` has handed the
    /// buffered map to [`H3ReadProgress::store_pending_trailers`]. The peek
    /// CLONES a `HeaderMap` and the governor pass over it is not free, while
    /// `store_pending_trailers` keeps only the first map — so without this flag
    /// every subsequent trailer-phase `Pending` poll would re-clone, re-strip,
    /// and re-govern a snapshot that is then thrown away, double-counting the
    /// removal telemetry on the way.
    peeked_pending_trailers: bool,
}

impl<S> H3FrameSource<S> {
    fn new(
        recv_stream: S,
        method: Arc<str>,
        status: u16,
        content_length: Option<u64>,
        progress: Option<Arc<H3ReadProgress>>,
    ) -> Self {
        Self {
            recv_stream,
            state: H3FrameSourceState::Data,
            method,
            status,
            content_length,
            received: 0,
            progress,
            trailer_governor: None,
            peeked_pending_trailers: false,
        }
    }

    /// Attach the streaming response-trailer policy boundary. Chained from the
    /// public constructors so every existing `new` call site (and the source
    /// tests) keeps the ungoverned pass-through shape.
    fn with_trailer_governor(
        mut self,
        governor: Option<crate::proxy::headers::StreamingResponseTrailerGovernor>,
    ) -> Self {
        self.trailer_governor = governor;
        self
    }

    fn is_done(&self) -> bool {
        matches!(self.state, H3FrameSourceState::Done)
    }

    /// Bind the trailer section to the response-header policy boundary.
    ///
    /// Both trailer-delivery routes out of this source funnel through here so
    /// the boundary cannot be closed on one and left open on the other: the
    /// ordinary `Ready` frame yielded after the terminal FIN, and the buffered
    /// map peeked before that FIN which the outer [`IdleReadTimeoutBody`]
    /// forwards when its trailer-phase deadline collapses the stream. Call it
    /// AFTER hop-by-hop stripping.
    ///
    /// `route` is a two-value static label (`"fin"` / `"timeout_peek"`), not
    /// request-derived data, so it adds no log cardinality — it only keeps the
    /// two lines from reading as one response's trailers being governed twice.
    /// A `None` governor (every path with nothing to enforce, and the source
    /// tests) skips the work entirely and leaves this a pure hop-by-hop filter.
    fn govern_trailers(&self, trailers: &mut http::HeaderMap, route: &'static str) {
        if let Some(governor) = self.trailer_governor.as_ref() {
            let removed = governor.reconcile(trailers);
            if removed > 0 {
                debug!(
                    removed,
                    route, "H3 backend stream: dropped governed trailer fields"
                );
            }
        }
    }

    /// Mark the DATA body complete (a clean FIN that satisfied any declared
    /// Content-Length — the caller runs the truncation check first): re-arm the
    /// outer inactivity deadline (epoch bump) and enable collapse-on-timeout
    /// while only optional trailers remain.
    fn enter_trailer_phase(&mut self) {
        self.state = H3FrameSourceState::Trailers;
        if let Some(p) = &self.progress {
            p.enter_trailer_phase();
        }
    }
}

impl<S: H3RecvStream + Unpin> FrameSource for H3FrameSource<S> {
    fn source_is_end_stream(&self) -> bool {
        self.state == H3FrameSourceState::Done
    }

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        loop {
            match this.state {
                H3FrameSourceState::Data => {
                    match Pin::new(&mut this.recv_stream).poll_recv_data_bytes(cx) {
                        Poll::Ready(Ok(Some(data))) => {
                            this.received = this.received.saturating_add(data.len() as u64);
                            // Backend progress — reset the outer inactivity clock
                            // even if Coalescing buffers this chunk instead of
                            // yielding it downstream.
                            if let Some(p) = &this.progress {
                                p.record_backend_progress();
                            }
                            return Poll::Ready(Some(Ok(Frame::data(data))));
                        }
                        Poll::Ready(Ok(None)) => {
                            // Clean FIN. If a declared Content-Length was NOT
                            // satisfied (truncation or overlong), that is a framing
                            // violation: surface it as a backend error rather than
                            // entering the trailer phase, where a subsequent
                            // Ok(None) / trailers / graceful-close / read-timeout
                            // branch would emit a clean EOS to the client. With
                            // native-H3 dispatch accounting intentionally eager
                            // until #1901, this streaming check is about framing
                            // correctness: the client must see the truncated body
                            // as an error instead of a complete response. An absent
                            // Content-Length is FIN-delimited and complete here.
                            if !crate::http3::client::is_response_body_complete_after_fin(
                                this.received,
                                &this.method,
                                this.status,
                                this.content_length,
                            ) {
                                this.state = H3FrameSourceState::Done;
                                return Poll::Ready(Some(Err(Box::new(std::io::Error::new(
                                    std::io::ErrorKind::UnexpectedEof,
                                    format!(
                                        "h3 backend FIN after {} of {} declared Content-Length bytes",
                                        this.received,
                                        this.content_length.map_or_else(
                                            || "unknown".to_string(),
                                            |c| c.to_string(),
                                        ),
                                    ),
                                ))
                                    as BoxError)));
                            }
                            // Complete body: flag the trailer phase so a fired outer
                            // read-timeout collapses to a clean EOS instead of
                            // erroring while only optional trailers remain.
                            this.enter_trailer_phase();
                        }
                        Poll::Ready(Err(err)) => {
                            this.state = H3FrameSourceState::Done;
                            // Recover a connection-level graceful close that arrives
                            // AFTER a complete body, matching the buffered path
                            // (drain_h3_response_body): CONNECTION_CLOSE(H3_NO_ERROR)
                            // or a coalesced GOAWAY/RemoteClosing is not a real
                            // stream error once the body is complete, so emit clean
                            // EOS instead of a spurious mid-stream error.
                            //
                            // `is_response_body_complete` is the SAME completeness
                            // predicate the buffered path uses, so the two paths
                            // recover identically:
                            //   * Content-Length known: recovers ONLY on exact
                            //     satisfaction. `received < cl` (truncation) never
                            //     recovers, so no truncation is masked; `received >
                            //     cl` (overlong) never recovers either — an
                            //     over-declared body is a framing violation that must
                            //     surface, not be laundered into a clean EOS.
                            //   * HEAD / 204 / 304: no-body responses are complete
                            //     when `received == 0`, so a graceful close after the
                            //     (empty) body recovers here too.
                            //   * Unknown length (chunked, no Content-Length) stays
                            //     OUT OF SCOPE: completeness can't be proven without
                            //     the FIN, so the close still surfaces as an error.
                            if crate::http3::client::is_response_body_complete(
                                this.received,
                                &this.method,
                                this.status,
                                this.content_length,
                            ) && err
                                .downcast_ref::<h3::error::StreamError>()
                                .is_some_and(crate::http3::client::is_h3_graceful_close)
                            {
                                return Poll::Ready(None);
                            }
                            return Poll::Ready(Some(Err(err)));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                H3FrameSourceState::Trailers => {
                    // DATA body already finished (a clean FIN took us here), so a
                    // missing/slow optional trailer frame must NOT fail the
                    // response. The TIMING is owned by the single outer
                    // `IdleReadTimeoutBody`: while we wait here it sees `Pending`,
                    // and if its deadline fires it COLLAPSES to a clean EOS (rather
                    // than erroring) because `trailer_phase` is set — parity with
                    // the buffered drain's `read_h3_trailers_with_timeout`. Using
                    // that one deadline (instead of a second source-level timer)
                    // avoids a race where a data-phase deadline armed before the
                    // FIN expires mid-trailer-wait. A trailer frame that has
                    // already arrived is still delivered here (we poll it before
                    // ever yielding `Pending`), so a delayed final poll cannot drop
                    // valid trailers.
                    match Pin::new(&mut this.recv_stream).poll_recv_trailers_map(cx) {
                        Poll::Ready(Ok(Some(mut trailers))) => {
                            this.state = H3FrameSourceState::Done;
                            // A preceding delayed-FIN peek already stripped and
                            // governed the exact buffered trailer block. Reuse
                            // that safe snapshot when FIN arrives before the
                            // outer timeout instead of governing and logging the
                            // same backend metadata twice. If the progress slot
                            // was unavailable (for example, a poisoned mutex),
                            // fall back to the authoritative map returned here.
                            let governed_peek = if this.peeked_pending_trailers {
                                this.progress
                                    .as_ref()
                                    .and_then(|progress| progress.take_pending_trailers())
                            } else {
                                None
                            };
                            if let Some(governed_peek) = governed_peek {
                                trailers = governed_peek;
                            } else {
                                crate::proxy::headers::strip_response_hop_by_hop_trailers(
                                    &mut trailers,
                                );
                                // Last point on this relay where the
                                // response-header policy boundary can still bind
                                // the trailer section: the initial header block
                                // went to the client before the first DATA frame,
                                // so `after_proxy`, sticky-cookie injection, and
                                // the gateway's own builder writes are all
                                // already committed. Runs once per response, on
                                // the trailer frame only, and is skipped entirely
                                // (`None`) whenever no signal could drop a field.
                                this.govern_trailers(&mut trailers, "fin");
                            }
                            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                        }
                        Poll::Ready(Ok(None)) => {
                            this.state = H3FrameSourceState::Done;
                            return Poll::Ready(None);
                        }
                        Poll::Ready(Err(err)) => {
                            this.state = H3FrameSourceState::Done;
                            // The body is already COMPLETE here — truncation is
                            // surfaced at the DATA-phase FIN check before this state
                            // is ever entered — so a graceful connection-level close
                            // (H3_NO_ERROR / GOAWAY) at the trailer phase just means
                            // the backend finished without trailers: emit a clean
                            // EOS rather than a spurious stream error, matching the
                            // buffered drain's `read_h3_trailers_with_timeout` ("no
                            // trailers"). Any non-graceful error still surfaces.
                            if err
                                .downcast_ref::<h3::error::StreamError>()
                                .is_some_and(crate::http3::client::is_h3_graceful_close)
                            {
                                return Poll::Ready(None);
                            }
                            return Poll::Ready(Some(Err(err)));
                        }
                        Poll::Pending => {
                            // h3 can hold a fully-received TRAILERS frame back
                            // until the terminal stream FIN arrives. If the outer
                            // trailer-phase deadline fires during that wait, the
                            // outer wrapper forwards THIS snapshot as the
                            // response's trailer section — and it carries no
                            // governor of its own — so the policy boundary has to
                            // be applied here too, or a governed field reaches the
                            // client on exactly the delayed-FIN/timeout-collapse
                            // path. Peeked at most once per response; see
                            // `peeked_pending_trailers`.
                            if let Some(p) = &this.progress
                                && !this.peeked_pending_trailers
                            {
                                match this.recv_stream.peek_recv_trailers_map() {
                                    Ok(Some(mut trailers)) => {
                                        crate::proxy::headers::strip_response_hop_by_hop_trailers(
                                            &mut trailers,
                                        );
                                        this.govern_trailers(&mut trailers, "timeout_peek");
                                        p.store_pending_trailers(trailers);
                                        // Set after the store so `p`'s borrow of
                                        // `this.progress` has ended.
                                        this.peeked_pending_trailers = true;
                                    }
                                    Ok(None) => {}
                                    Err(err) => {
                                        this.state = H3FrameSourceState::Done;
                                        return Poll::Ready(Some(Err(err)));
                                    }
                                }
                            }
                            return Poll::Pending;
                        }
                    }
                }
                H3FrameSourceState::Done => return Poll::Ready(None),
            }
        }
    }
}

/// Lazily-allocated accumulator behind the [`Coalescing`] adapter.
///
/// A response that yields exactly one DATA frame — the common case for a small
/// streamed RPC message — never allocates an aggregation buffer at all: the
/// frame's own `Bytes` is held by value and handed straight back on flush, so
/// the storage the backend produced is the storage the client receives. The
/// `BytesMut` appears only when a SECOND frame actually has to be merged with
/// the first (issue #5040).
///
/// `Single` and `Merged` are never empty: [`Coalescing::buffer_data`] drops
/// empty frames before they reach [`CoalesceBuffer::push`], so `is_empty()` is
/// exactly `matches!(self, CoalesceBuffer::Empty)` and any flush of a
/// non-`Empty` state yields a non-empty frame — the invariant the trailer- and
/// error-stashing paths depend on.
///
/// Flushing a `Merged` state hands the region's unused tail back to
/// `Coalescing::spare`, so a stream that repeatedly flushes below the target
/// keeps the pre-#5040 amortization (one region shared by several flushes,
/// promoted to shared storage once) instead of allocating a fresh region per
/// flush.
enum CoalesceBuffer {
    Empty,
    Single(Bytes),
    Merged(BytesMut),
}

impl CoalesceBuffer {
    fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Single(data) => data.len(),
            Self::Merged(merged) => merged.len(),
        }
    }

    /// Append a NON-EMPTY payload, reaching for an aggregation region only on
    /// the transition from one held frame to two merged frames: `spare` (the
    /// tail of a previously flushed region) when it still fits, otherwise a
    /// fresh region of the adapter's configured `capacity` — or of what the
    /// pair needs, when that is larger.
    fn push(&mut self, data: Bytes, capacity: usize, spare: &mut Option<BytesMut>) {
        match std::mem::replace(self, Self::Empty) {
            Self::Empty => {
                #[cfg(feature = "bench-h1-profile")]
                crate::h1_profile::count(crate::h1_profile::schema::SINGLE_HOLD, 1);
                *self = Self::Single(data);
            }
            Self::Single(first) => {
                let needed = first.len().saturating_add(data.len());
                let mut merged = match spare.take() {
                    Some(region) if region.capacity() >= needed => {
                        #[cfg(feature = "bench-h1-profile")]
                        crate::h1_profile::count(crate::h1_profile::schema::SPARE_REUSE, 1);
                        region
                    }
                    _ => {
                        #[cfg(feature = "bench-h1-profile")]
                        crate::h1_profile::count(crate::h1_profile::schema::NEW_REGION, 1);
                        BytesMut::with_capacity(capacity.max(needed))
                    }
                };
                merged.extend_from_slice(&first);
                #[cfg(feature = "bench-h1-profile")]
                crate::h1_profile::count(crate::h1_profile::schema::COPY_PROMOTE, first.len());
                merged.extend_from_slice(&data);
                #[cfg(feature = "bench-h1-profile")]
                crate::h1_profile::count(crate::h1_profile::schema::COPY_PROMOTE, data.len());
                *self = Self::Merged(merged);
            }
            Self::Merged(mut merged) => {
                #[cfg(feature = "bench-h1-profile")]
                if merged.capacity().saturating_sub(merged.len()) < data.len() {
                    crate::h1_profile::count(crate::h1_profile::schema::GROWTH, 1);
                }
                merged.extend_from_slice(&data);
                #[cfg(feature = "bench-h1-profile")]
                crate::h1_profile::count(crate::h1_profile::schema::COPY_MERGE, data.len());
                *self = Self::Merged(merged);
            }
        }
    }

    fn state_name(&self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Single(_) => "single",
            Self::Merged(_) => "merged",
        }
    }

    fn aggregation_capacity(&self) -> usize {
        match self {
            Self::Merged(merged) => merged.capacity(),
            Self::Empty | Self::Single(_) => 0,
        }
    }
}

pub(crate) struct Coalescing<S: FrameSource> {
    inner: S,
    target_bytes: usize,
    /// Capacity requested for the aggregation `BytesMut` the first time two
    /// frames must be merged. Nothing is reserved up front (issue #5040).
    buffer_capacity: usize,
    buffer: CoalesceBuffer,
    /// Unused tail of the last flushed aggregation region, reused by the next
    /// merge. Only a merge ever fills it, so a body that never merges — one
    /// frame, or none — holds no region at all.
    spare: Option<BytesMut>,
    stashed_trailer: Option<Frame<Bytes>>,
    stashed_error: Option<BoxError>,
    done: bool,
    content_length: Option<u64>,
    flush_after: Option<Duration>,
    flush_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    flush_timer_armed: bool,
}

impl<S: FrameSource> Coalescing<S> {
    pub(crate) fn new(inner: S, target_bytes: usize, content_length: Option<u64>) -> Self {
        Self::with_flush_after(inner, target_bytes, content_length, None)
    }

    pub(crate) fn with_flush_after(
        inner: S,
        target_bytes: usize,
        content_length: Option<u64>,
        flush_after: Option<Duration>,
    ) -> Self {
        Self::with_flush_after_and_capacity(
            inner,
            target_bytes,
            target_bytes.min(COALESCE_TARGET),
            content_length,
            flush_after,
        )
    }

    pub(crate) fn with_flush_after_and_capacity(
        inner: S,
        target_bytes: usize,
        buffer_capacity: usize,
        content_length: Option<u64>,
        flush_after: Option<Duration>,
    ) -> Self {
        Self {
            inner,
            target_bytes,
            buffer_capacity,
            buffer: CoalesceBuffer::Empty,
            spare: None,
            stashed_trailer: None,
            stashed_error: None,
            done: false,
            content_length,
            flush_after,
            flush_timer: None,
            flush_timer_armed: false,
        }
    }

    fn arm_flush_timer(&mut self) {
        let Some(flush_after) = self.flush_after else {
            return;
        };
        let deadline = tokio::time::Instant::now() + flush_after;
        if let Some(timer) = self.flush_timer.as_mut() {
            timer.as_mut().reset(deadline);
        } else {
            self.flush_timer = Some(Box::pin(tokio::time::sleep_until(deadline)));
        }
        self.flush_timer_armed = true;
    }

    fn poll_flush_timer(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if !self.flush_timer_armed {
            debug_assert!(
                self.buffer.is_empty() || self.flush_after.is_none(),
                "non-empty coalescing buffer must arm a flush timer when flush_after is configured",
            );
            return Poll::Pending;
        }

        match self.flush_timer.as_mut() {
            Some(timer) => match std::future::Future::poll(timer.as_mut(), cx) {
                Poll::Ready(()) => {
                    self.flush_timer_armed = false;
                    Poll::Ready(())
                }
                Poll::Pending => Poll::Pending,
            },
            None => Poll::Pending,
        }
    }

    fn flush_buffer(&mut self) -> Option<Frame<Bytes>> {
        #[cfg(feature = "bench-h1-profile")]
        if !self.buffer.is_empty() {
            crate::h1_profile::count(crate::h1_profile::schema::FLUSH, 1);
        }
        self.flush_timer_armed = false;
        match std::mem::replace(&mut self.buffer, CoalesceBuffer::Empty) {
            CoalesceBuffer::Empty => None,
            // The one-frame flush: the backend's own storage, uncopied.
            CoalesceBuffer::Single(data) => Some(Frame::data(data)),
            CoalesceBuffer::Merged(mut merged) => {
                let flushed = merged.split().freeze();
                // `merged` is now the region's unused tail. Keeping it lets the
                // next merge reuse the region (and its one shared-storage
                // promotion) instead of allocating per flush.
                if merged.capacity() > 0 {
                    self.spare = Some(merged);
                }
                Some(Frame::data(flushed))
            }
        }
    }

    fn buffer_data(&mut self, data: Bytes) {
        if data.is_empty() {
            return;
        }
        self.buffer
            .push(data, self.buffer_capacity, &mut self.spare);
        if self.flush_after.is_some() && !self.flush_timer_armed {
            self.arm_flush_timer();
        }
    }

    /// Test-only introspection of the lazy accumulator: `"empty"`, `"single"`
    /// (one frame held with no aggregation buffer) or `"merged"`.
    ///
    /// Reached only through `crate::_test_support`, so the issue #5040
    /// laziness contract is asserted on the production adapter.
    pub(crate) fn buffer_state_name(&self) -> &'static str {
        self.buffer.state_name()
    }

    /// Test-only introspection: capacity of the aggregation `BytesMut`, or `0`
    /// while none has been allocated.
    #[allow(dead_code)]
    pub(crate) fn aggregation_capacity(&self) -> usize {
        self.buffer.aggregation_capacity()
    }

    /// Test-only introspection: bytes currently held pending a flush.
    #[allow(dead_code)]
    pub(crate) fn buffered_len(&self) -> usize {
        self.buffer.len()
    }

    /// Test-only introspection: capacity of the retained aggregation region the
    /// next merge would reuse, or `0` when the adapter holds no region.
    #[allow(dead_code)]
    pub(crate) fn retained_region_capacity(&self) -> usize {
        match self.spare.as_ref() {
            Some(region) => region.capacity(),
            None => 0,
        }
    }
}

impl<S: FrameSource + Unpin> http_body::Body for Coalescing<S> {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();

        if let Some(trailer) = this.stashed_trailer.take() {
            this.done = true;
            return Poll::Ready(Some(Ok(trailer)));
        }

        if this.done {
            if let Some(frame) = this.flush_buffer() {
                return Poll::Ready(Some(Ok(frame)));
            }
            if let Some(err) = this.stashed_error.take() {
                return Poll::Ready(Some(Err(err)));
            }
            return Poll::Ready(None);
        }

        if !this.buffer.is_empty()
            && matches!(this.poll_flush_timer(cx), Poll::Ready(()))
            && let Some(frame) = this.flush_buffer()
        {
            return Poll::Ready(Some(Ok(frame)));
        }

        loop {
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    let frame = match frame.into_data() {
                        Ok(data) => {
                            if this.buffer.is_empty() && data.len() >= this.target_bytes {
                                // Large-frame bypass: hand the backend's own
                                // storage downstream without ever allocating
                                // an aggregation buffer.
                                #[cfg(feature = "bench-h1-profile")]
                                crate::h1_profile::count(crate::h1_profile::schema::BYPASS, 1);
                                return Poll::Ready(Some(Ok(Frame::data(data))));
                            }

                            this.buffer_data(data);
                            if this.buffer.len() >= this.target_bytes
                                && let Some(flushed) = this.flush_buffer()
                            {
                                return Poll::Ready(Some(Ok(flushed)));
                            }
                            continue;
                        }
                        Err(frame) => frame,
                    };

                    // A trailer (or any other non-DATA frame) ends aggregation:
                    // flush what is held first and stash the frame so the next
                    // poll still delivers it.
                    if let Some(flushed) = this.flush_buffer() {
                        this.stashed_trailer = Some(frame);
                        return Poll::Ready(Some(Ok(flushed)));
                    }

                    this.done = true;
                    return Poll::Ready(Some(Ok(frame)));
                }
                Poll::Ready(Some(Err(err))) => {
                    this.done = true;
                    if let Some(flushed) = this.flush_buffer() {
                        this.stashed_error = Some(err);
                        return Poll::Ready(Some(Ok(flushed)));
                    }
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(None) => {
                    this.done = true;
                    if let Some(flushed) = this.flush_buffer() {
                        return Poll::Ready(Some(Ok(flushed)));
                    }
                    return Poll::Ready(None);
                }
                Poll::Pending => {
                    if this.buffer.is_empty() {
                        return Poll::Pending;
                    }
                    if this.flush_after.is_some() {
                        if matches!(this.poll_flush_timer(cx), Poll::Ready(()))
                            && let Some(flushed) = this.flush_buffer()
                        {
                            return Poll::Ready(Some(Ok(flushed)));
                        }
                        return Poll::Pending;
                    }
                    if let Some(flushed) = this.flush_buffer() {
                        return Poll::Ready(Some(Ok(flushed)));
                    }
                    return Poll::Pending;
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        (self.done || self.inner.source_is_end_stream())
            && self.buffer.is_empty()
            && self.stashed_trailer.is_none()
            && self.stashed_error.is_none()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        content_length_hint(self.content_length)
    }
}

#[rustfmt::skip]
fn content_length_hint(content_length: Option<u64>) -> http_body::SizeHint {
    content_length.map(http_body::SizeHint::with_exact).unwrap_or_default()
}

struct DirectStreamBody<S> {
    inner: S,
    content_length: Option<u64>,
}

impl<S> http_body::Body for DirectStreamBody<S>
where
    S: futures_util::Stream<Item = Result<Frame<Bytes>, BoxError>> + Unpin,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let inner = &mut self.get_mut().inner;
        loop {
            match futures_util::Stream::poll_next(Pin::new(&mut *inner), cx) {
                // An H2 backend's END_STREAM often arrives as a zero-length
                // DATA frame. This body cannot report end of stream ahead of
                // `None`, so relaying it would put an empty DATA frame without
                // END_STREAM on an H2 client connection, which h2 peers bound
                // per connection (issue #5588). It carries no content: skip it.
                Poll::Ready(Some(Ok(frame)))
                    if frame.data_ref().is_some_and(|data| data.is_empty()) => {}
                other => return other,
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        false
    }

    fn size_hint(&self) -> http_body::SizeHint {
        content_length_hint(self.content_length)
    }
}

struct DirectH2Body<B = Incoming> {
    inner: B,
    content_length: Option<u64>,
}

impl<B> http_body::Body for DirectH2Body<B>
where
    B: http_body::Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        http_body::Body::poll_frame(Pin::new(&mut self.get_mut().inner), cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        // Honor only the gateway's advertised length. Falling through to
        // `Incoming`'s exact hint when `content_length` is `None` would re-arm
        // a wire `Content-Length` after Streaming framing stripped it, and let
        // hyper finish an H1 response without polling `Ready(None)` — the
        // terminal the Unix pool lease is returned from (#3731).
        content_length_hint(self.content_length)
    }
}

/// Wraps a streaming HTTP/2 response body with a per-frame idle read deadline.
///
/// After the response headers have arrived, a backend can stop producing body
/// frames while keeping the H2 connection alive. Without a deadline the
/// streaming relay stays parked on the next `poll_frame`, pinning the request's
/// lifetime guards (overload `RequestGuard`, per-IP request accounting, the
/// least-connections LB guard, backend-admission permits) until the client
/// disconnects or the backend eventually resumes.
///
/// This wrapper arms a pinned `Sleep` only while it is actually waiting on the
/// backend (a `Pending` inner poll); if no frame arrives within
/// `backend_read_timeout_ms` of beginning that wait, `poll_frame` yields a
/// `std::io::Error` of kind `TimedOut`. That kind is mapped to
/// `ErrorClass::ReadWriteTimeout` (post-wire) by `retry::classify_typed_chain`,
/// so deferred backend/admission accounting records a read timeout (and, being
/// post-wire, NOT a connection error) rather than an indefinite in-flight
/// stream — matching the buffered H2 body collection
/// (`collect_hyper_body_and_trailers_with_limit`) and the native-H3 streaming
/// read timeout.
///
/// The deadline is (re)armed only on the transition from "have a frame" to
/// "waiting on the backend" — NOT on every received frame. A slow downstream
/// client can keep the relay from polling this body for an arbitrary interval
/// (H2 flow-control backpressure), and that interval is the client's latency,
/// not the backend's. Arming on the false→true `waiting` edge measures
/// contiguous backend-read latency and avoids charging downstream stalls to the
/// backend, which would spuriously time out a healthy-but-flow-controlled
/// stream.
///
/// `backend_read_timeout_ms == 0` keeps the unbounded opt-out: the call sites
/// skip this wrapper entirely in that case.
struct IdleReadTimeoutBody<B> {
    inner: B,
    timeout: std::time::Duration,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    /// Set after the wrapper has returned EOF. This fuses synthetic EOFs (the
    /// H3 trailer-timeout collapse) so a re-poll does not touch the still-live
    /// source and `is_end_stream()` reports terminal state.
    done: bool,
    /// `true` once an inner `Pending` poll has begun a backend-read wait, reset
    /// to `false` whenever a frame is delivered. The deadline is re-armed only
    /// on the `false -> true` edge so it never counts downstream-drain time.
    waiting: bool,
    /// Shared read-progress signal with the inner native-H3 `H3FrameSource`
    /// (`None` for non-H3 paths). Two roles: (1) `epoch` lets the wrapper RESET
    /// its inactivity deadline whenever the backend made progress — a DATA chunk
    /// the coalescer buffered, or FIN — even though no frame was yielded, so a
    /// buffered-but-not-flushed frame is never misread as a stall; (2)
    /// `trailer_phase` makes a fired deadline COLLAPSE to a clean EOS (rather than
    /// error) once the body is complete and only an optional trailer remains
    /// (parity with the buffered drain's `read_h3_trailers_with_timeout`).
    progress: Option<Arc<H3ReadProgress>>,
    /// Last `progress.epoch` observed; a change means backend progress, so the
    /// deadline is reset before the next inactivity wait.
    last_progress_epoch: u64,
}

impl<B> IdleReadTimeoutBody<B> {
    fn new(inner: B, timeout_ms: u64) -> Self {
        Self::with_progress(inner, timeout_ms, None)
    }

    /// Like [`Self::new`] but shares an [`H3ReadProgress`] with the inner
    /// `H3FrameSource`: the deadline resets on backend progress and a fired
    /// deadline collapses to a clean EOS while only optional trailers remain.
    /// See the `progress` field.
    ///
    /// The deadline starts unarmed: the first inner `Pending` is always a
    /// `false -> true` edge of `waiting`, which arms it, so a response whose
    /// frames are all ready never allocates the boxed `Sleep` (issue #7166).
    fn with_progress(inner: B, timeout_ms: u64, progress: Option<Arc<H3ReadProgress>>) -> Self {
        let timeout = std::time::Duration::from_millis(timeout_ms);
        let last_progress_epoch = progress
            .as_ref()
            .map(|p| p.epoch.load(Ordering::Acquire))
            .unwrap_or(0);
        Self {
            inner,
            timeout,
            deadline: None,
            done: false,
            waiting: false,
            progress,
            last_progress_epoch,
        }
    }

    fn reset_deadline(&mut self) {
        // `reset_deadline` runs on every "delivered a frame → waiting on the
        // backend again" transition, i.e. once per inter-frame gap on a
        // streaming response — the proxy hot path. Reuse the already-pinned
        // `Sleep` in place (no per-rearm `Box` allocation or timer-wheel
        // churn), matching the original `reset()` behavior, while keeping the
        // overflow guard: a pathologically large client-controlled deadline
        // that exceeds Tokio's representable `Instant` range collapses to
        // `None` (effectively unbounded) instead of panicking the proxy path.
        match tokio::time::Instant::now().checked_add(self.timeout) {
            Some(deadline_at) => match self.deadline.as_mut() {
                Some(sleep) => sleep.as_mut().reset(deadline_at),
                None => self.deadline = Some(Box::pin(tokio::time::sleep_until(deadline_at))),
            },
            None => self.deadline = None,
        }
    }
}

impl<B> http_body::Body for IdleReadTimeoutBody<B>
where
    B: http_body::Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    // `BoxError` (not a concrete enum) because this wrapper is placed OUTERMOST
    // — directly around the `Coalescing` adapter (whose `Error` is already
    // `BoxError`) — rather than inside it; only the terminal-error flush hold
    // (`FlushBeforeTerminalError`) sits outside it. The outermost placement
    // keeps the deadline from elapsing while a buffered sub-target frame waits
    // on a SLOW DOWNSTREAM CLIENT: under client backpressure hyper stops
    // polling this wrapper entirely, and when polling resumes the coalescer
    // delivers the buffered frame as `Ready` (resetting `waiting`) before any
    // deadline check.
    // Placing the timer INSIDE the coalescer would instead let a client-drain
    // stall elapse a deadline armed during an earlier backend-pending — a false
    // positive the outermost placement avoids.
    //
    // Outermost placement cannot see backend progress that the H3 coalescer
    // BUFFERS instead of yielding (a sub-target DATA chunk, or the FIN that ends
    // the body), so the inner `H3FrameSource` shares an `H3ReadProgress` epoch
    // with this wrapper: the `Pending` arm resets the deadline whenever that
    // epoch advances, mirroring the buffered drain where each `recv_data` /
    // `recv_trailers` gets a fresh timeout budget. The epoch advances at chunk
    // RECEIPT, but the coalescer may then hold that chunk for `flush_after`
    // before yielding it (no further epoch bump in that window), so the H3
    // builders ALSO clamp the flush interval below the read timeout
    // (`h3_effective_flush_interval`); the two together ensure a buffered frame
    // is never timed out while it is ready to send. A boxed `dyn Error` does not
    // implement `Error`, but that no
    // longer matters: the wrapper is no longer a `FrameSource` inner, so it needs
    // no concrete error type. The timeout is emitted as a boxed `io::Error` of
    // kind `TimedOut`, which `retry::classify_typed_chain` maps to
    // `ErrorClass::ReadWriteTimeout`.
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                // A backend frame arrived — we are no longer waiting on the
                // backend. Do NOT arm the deadline here: the interval until the
                // next `poll_frame` can be dominated by a slow client draining
                // this frame (H2 flow-control backpressure), which is downstream
                // latency, not backend latency. The deadline is armed on the
                // next `Pending` instead, so it only ever measures contiguous
                // backend-read wait time.
                this.waiting = false;
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e.into()))),
            Poll::Ready(None) => {
                this.done = true;
                Poll::Ready(None)
            }
            Poll::Pending => {
                // Reset the inactivity deadline if the backend made progress
                // since the last poll — a DATA chunk Coalescing BUFFERED (so no
                // frame was yielded above) or the FIN that ends the body —
                // otherwise a frame sitting buffered while the backend is briefly
                // idle would be misread as a stall. Mirrors the buffered drain,
                // where each recv_data / recv_trailers gets a fresh budget.
                if let Some(p) = &this.progress {
                    let epoch = p.epoch.load(Ordering::Acquire);
                    if epoch != this.last_progress_epoch {
                        this.last_progress_epoch = epoch;
                        this.waiting = false;
                    }
                }
                if !this.waiting {
                    // First `Pending` since the last delivered frame or backend
                    // progress: begin the backend-read wait now so any
                    // downstream-drain interval that just elapsed is excluded from
                    // the timeout budget.
                    this.waiting = true;
                    this.reset_deadline();
                }
                match this.deadline.as_mut() {
                    Some(deadline) => match std::future::Future::poll(deadline.as_mut(), cx) {
                        Poll::Ready(()) => {
                            // Collapse to a clean EOS instead of erroring when the
                            // inner H3 source signals the body is complete and only
                            // an optional trailer frame is still pending — parity
                            // with the buffered drain's trailer-timeout collapse.
                            if this
                                .progress
                                .as_ref()
                                .is_some_and(|p| p.trailer_phase.load(Ordering::Acquire))
                            {
                                if let Some(trailers) = this
                                    .progress
                                    .as_ref()
                                    .and_then(|p| p.take_pending_trailers())
                                {
                                    this.done = true;
                                    return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                                }
                                this.done = true;
                                return Poll::Ready(None);
                            }
                            // A backend read timeout is terminal. Fuse the body
                            // before returning the error so an unusual consumer
                            // re-poll cannot emit the same timeout repeatedly and
                            // `is_end_stream()` reflects the terminal state.
                            this.done = true;
                            Poll::Ready(Some(Err(Box::new(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                format!(
                                    "backend response body read timeout after {}ms",
                                    this.timeout.as_millis()
                                ),
                            )) as BoxError)))
                        }
                        Poll::Pending => Poll::Pending,
                    },
                    // A pathologically large client-controlled deadline can
                    // exceed Tokio's representable `Instant` range. Treat it as
                    // effectively unbounded rather than panicking the proxy path.
                    None => Poll::Pending,
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        if self.done {
            http_body::SizeHint::with_exact(0)
        } else {
            self.inner.size_hint()
        }
    }
}

/// Wraps a streaming response body with an ABSOLUTE end-to-end deadline that
/// fires at a fixed [`tokio::time::Instant`] regardless of frame cadence.
///
/// Used for the gRPC client-`grpc-timeout` regime (issue #1649). `grpc-timeout`
/// is an end-to-end RPC deadline, so a backend that sends response headers just
/// before the deadline then trickles body frames — each inter-frame gap under a
/// per-frame idle timeout — must still be cut at the client's deadline. The
/// per-frame [`IdleReadTimeoutBody`] cannot bound that: it only measures
/// inter-frame gaps and re-arms on every delivered frame, so a steady trickle
/// (or a continuous fast stream) never trips it. This wrapper arms the timer
/// ONCE and never re-arms, bounding the total streaming duration. The
/// `backend_read_timeout_ms` fallback regime (no client deadline) keeps the
/// per-frame `IdleReadTimeoutBody` instead — the two regimes are distinguished
/// by the dispatch handler from `grpc_proxy::parse_grpc_timeout_ms`.
///
/// `deadline == None` means the client deadline was unrepresentable (a
/// pathologically large `grpc-timeout` overflowing Tokio's `Instant` range);
/// the timer is inert (effectively unbounded) rather than panicking the proxy
/// path, matching the buffered gRPC path's `tokio::time::timeout` behavior.
struct TotalDeadlineBody<B> {
    inner: Option<B>,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    deadline_frame: Option<Frame<Bytes>>,
    deadline_fired: Arc<AtomicBool>,
    /// Set only by [`Self::emit_deadline_terminal`], so a reader above can tell
    /// this adapter's synthesized terminal from an ordinary frame even when
    /// another task stores `deadline_fired` concurrently (issue #7177). `None`
    /// where no reader needs it (the route request deadline, whose terminal is
    /// always an error).
    terminal_emitted: Option<Arc<AtomicBool>>,
    terminal: DeadlineTerminal,
    /// Shared once-only termination latch for this request. Present only for
    /// the authorization-lifetime regime, where the request-upload body may be
    /// racing the same absolute plan in the opposite direction.
    auth_latch: Option<crate::proxy::auth_lifetime::StreamAuthTerminationLatch>,
    /// The ONE terminal owner this adapter shares with the gateway-owned
    /// response pump.
    ///
    /// Present ONLY in the authorization-lifetime regime, and when it is
    /// present `deadline` is deliberately `None`: an independent sleep here
    /// would be a SECOND owner, and would overwrite a response that reached its
    /// own terminal BEFORE the deadline with an authorization terminal whenever
    /// the transport did not poll this body until after it. Deferring the
    /// decision to the pump alone is equally wrong in the other direction, so
    /// this adapter settles the shared CAS itself — see
    /// `crate::proxy::response_watchdog`.
    authorization_terminal: Option<AuthorizationTerminalOwner>,
    /// Optional earlier inner route request deadline (`route_at < auth_at`)
    /// enforced at dequeue before releasing any frame queued by the outer
    /// authorization pump, preserving health-neutral route-timeout accounting.
    inner_route_deadline: Option<(tokio::time::Instant, Arc<AtomicBool>)>,
    saw_data: bool,
    done: bool,
}

/// Protocol-correct terminal an absolute-deadline wrapper emits when it fires.
///
/// Every field is a compiled-in literal. No expiry value, claim, subject,
/// certificate field, or provider detail can reach the wire through this type.
#[derive(Debug, Clone, Copy)]
struct DeadlineTerminal {
    /// `grpc-status` value emitted as native trailers before any response DATA.
    grpc_status_header: &'static str,
    /// `grpc-message` emitted alongside `grpc_status_header`. Already in the
    /// percent-encoded-safe ASCII subset.
    grpc_message_header: &'static str,
    /// Message carried by the boxed `TimedOut` error when the deadline fires
    /// AFTER response DATA, where a clean gRPC message boundary cannot be
    /// proven and the stream must be reset instead.
    post_data_message: &'static str,
    /// Whether native `grpc-status`/`grpc-message` trailers are a LEGAL
    /// terminal for this response.
    ///
    /// True only for native gRPC. An ordinary HTTP or SSE response carries no
    /// gRPC terminal metadata, so synthesizing trailers there would fabricate a
    /// protocol the client never spoke (and, on HTTP/1.1, trailers the client
    /// never advertised support for). Those flavors terminate with
    /// `pre_data_message` instead — a transport error that resets H2/H3 and
    /// deterministically ends an H1/SSE body. gRPC-Web is also `false`: its
    /// legal terminal is the bounded body-framed `deadline_frame`, which is
    /// preferred over both branches when present.
    native_grpc_trailers: bool,
    /// Message carried by the boxed `TimedOut` error when the deadline fires
    /// BEFORE any response DATA on a flavor with no legal terminal metadata
    /// (`native_grpc_trailers == false` and no `deadline_frame`).
    pre_data_message: &'static str,
    /// Fixed-cardinality authorization-lifetime termination recorded exactly
    /// once when this deadline fires. `None` for the client `grpc-timeout`
    /// deadline, which is a client-chosen RPC bound rather than an
    /// authorization decision.
    auth_termination: Option<(
        crate::proxy::auth_lifetime::StreamAuthTermination,
        crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
    )>,
}

impl DeadlineTerminal {
    /// The client `grpc-timeout` terminal (`DEADLINE_EXCEEDED`).
    const CLIENT_GRPC_TIMEOUT: Self = Self {
        grpc_status_header: GATEWAY_DEADLINE_EXCEEDED_STATUS_HEADER,
        grpc_message_header: GATEWAY_DEADLINE_EXCEEDED_MESSAGE_HEADER,
        post_data_message: "gRPC streaming response exceeded the client grpc-timeout deadline after response data",
        // A `grpc-timeout` deadline is established only for gRPC-flavored
        // requests, so native trailers are the correct terminal here.
        native_grpc_trailers: true,
        pre_data_message: "gRPC streaming response exceeded the client grpc-timeout deadline",
        auth_termination: None,
    };

    /// The matched route rule's total request deadline on a NON-gRPC response
    /// (Gateway API `HTTPRoute.rules[].timeouts.request`). A gRPC request folds
    /// that deadline into its client RPC deadline instead, so this terminal
    /// never carries gRPC metadata: both arms end the body with a `TimedOut`
    /// transport error, and the `grpc-*` fields are never emitted.
    const ROUTE_REQUEST_TIMEOUT: Self = Self {
        grpc_status_header: GATEWAY_DEADLINE_EXCEEDED_STATUS_HEADER,
        grpc_message_header: GATEWAY_DEADLINE_EXCEEDED_MESSAGE_HEADER,
        post_data_message: "response exceeded the route request timeout after response data",
        native_grpc_trailers: false,
        pre_data_message: "response exceeded the route request timeout",
        auth_termination: None,
    };
}

impl<B> TotalDeadlineBody<B> {
    /// Production adapters construct through [`client_grpc_deadline_body`],
    /// which shares the `fired` flag with `ProxyBody`; this shorthand remains
    /// for the in-module wrapper tests.
    #[cfg(test)]
    fn new(inner: B, deadline: Option<tokio::time::Instant>) -> Self {
        Self::with_deadline_frame(inner, deadline, None, Arc::new(AtomicBool::new(false)))
    }

    fn with_deadline_frame(
        inner: B,
        deadline: Option<tokio::time::Instant>,
        deadline_frame: Option<Frame<Bytes>>,
        deadline_fired: Arc<AtomicBool>,
    ) -> Self {
        Self::with_terminal(
            inner,
            deadline,
            deadline_frame,
            deadline_fired,
            DeadlineTerminal::CLIENT_GRPC_TIMEOUT,
            None,
        )
    }

    fn with_terminal(
        inner: B,
        deadline: Option<tokio::time::Instant>,
        deadline_frame: Option<Frame<Bytes>>,
        deadline_fired: Arc<AtomicBool>,
        terminal: DeadlineTerminal,
        auth_latch: Option<crate::proxy::auth_lifetime::StreamAuthTerminationLatch>,
    ) -> Self {
        Self {
            inner: Some(inner),
            deadline: deadline.map(tokio::time::sleep_until).map(Box::pin),
            deadline_frame,
            deadline_fired,
            terminal_emitted: None,
            terminal,
            auth_latch,
            authorization_terminal: None,
            inner_route_deadline: None,
            saw_data: false,
            done: false,
        }
    }

    /// Settle this adapter's authorization terminal through the ONE shared
    /// terminal owner instead of a timer of its own.
    fn with_authorization_terminal_owner(mut self, owner: AuthorizationTerminalOwner) -> Self {
        debug_assert!(
            self.deadline.is_none(),
            "the shared owner settles the authorization bound; this adapter must not also arm \
             a timer"
        );
        self.deadline = None;
        self.authorization_terminal = Some(owner);
        self
    }

    /// Publish on `flag` that THIS adapter emitted its terminal. Set on the
    /// polling task before the terminal is returned, and by nothing else.
    fn reporting_terminal_emission(mut self, flag: Arc<AtomicBool>) -> Self {
        self.terminal_emitted = Some(flag);
        self
    }

    fn with_inner_route_deadline(
        mut self,
        route_deadline: Option<(tokio::time::Instant, Arc<AtomicBool>)>,
    ) -> Self {
        self.inner_route_deadline = route_deadline;
        self
    }

    /// Whether this adapter's deadline can only END the body with a transport
    /// `Err(io::Error)` — no body-framed gRPC-Web terminal DATA frame and no
    /// native gRPC trailers — so it never emits additional wire bytes or
    /// trailers. (`pre_data_message` and `post_data_message` are `io::Error`
    /// strings, never body bytes.)
    fn deadline_only_errors(&self) -> bool {
        self.deadline_frame.is_none() && !self.terminal.native_grpc_trailers
    }

    /// Emit this regime's protocol-correct terminal for a bound that has been
    /// decided to have fired — either by this adapter's own timer (the client
    /// `grpc-timeout` regime) or by the gateway-owned response pump (the
    /// authorization regime).
    ///
    /// Reachable at most once per body: the `done` flag is set here and checked
    /// at the top of `poll_frame`.
    fn emit_deadline_terminal(&mut self) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.done = true;
        self.deadline = None;
        self.deadline_fired.store(true, Ordering::Release);
        if let Some(emitted) = self.terminal_emitted.as_ref() {
            emitted.store(true, Ordering::Release);
        }
        // The `done` guard makes this reachable at most once per body. The
        // shared latch additionally makes it at most once per REQUEST: a
        // bidirectional stream whose request-upload body is racing the same
        // absolute plan records the class from whichever direction fires first,
        // and the pump that owns this decision already recorded through the same
        // latch, so the fixed-cardinality counter is incremented exactly once
        // per terminated stream.
        if let Some((termination, family)) = self.terminal.auth_termination {
            match self.auth_latch.as_ref() {
                Some(latch) => {
                    latch.record_once(termination, family);
                }
                None => crate::proxy::auth_lifetime::record_termination(termination, family),
            }
        }
        // Cancel upstream work and release its stream/accounting guards as soon
        // as the deadline fires, before the downstream polls again.
        self.inner.take();
        if !self.saw_data {
            if let Some(frame) = self.deadline_frame.take() {
                return Poll::Ready(Some(Ok(frame)));
            }
            if !self.terminal.native_grpc_trailers {
                // Ordinary HTTP or SSE: the response head is already committed
                // and there is no legal terminal metadata for this flavor. End
                // with a transport error — which resets H2/H3 and terminates an
                // H1 chunked/SSE body — rather than fabricating `grpc-status`
                // trailers for a client that never spoke gRPC, and rather than a
                // clean EOF that would be indistinguishable from a complete
                // response.
                return Poll::Ready(Some(Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    self.terminal.pre_data_message,
                )) as BoxError)));
            }
            let mut trailers = http::HeaderMap::new();
            trailers.insert(
                "grpc-status",
                http::HeaderValue::from_static(self.terminal.grpc_status_header),
            );
            trailers.insert(
                "grpc-message",
                http::HeaderValue::from_static(self.terminal.grpc_message_header),
            );
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }
        Poll::Ready(Some(Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            self.terminal.post_data_message,
        )) as BoxError)))
    }
}

impl<B> http_body::Body for TotalDeadlineBody<B>
where
    B: http_body::Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    // Boxed error for the same reason as `IdleReadTimeoutBody`: this wrapper sits
    // OUTERMOST around the coalescer (whose `Error` is already `BoxError`). The
    // deadline is emitted as a boxed `io::Error` of kind `TimedOut`, which
    // retains the transport-level timeout signal after partial DATA. The shared
    // `deadline_fired` flag lets the outer `ProxyBody` override that generic
    // classification to a health-neutral client expiry for deferred backend and
    // admission accounting.
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        // If an earlier inner route request deadline has already elapsed,
        // atomically claim the shared terminal owner before yielding any frame
        // the outer authorization pump queued ahead of the deadline. If the
        // authorization pump already won ownership, fall through to
        // `observe_expiry()` so wire terminal and accounting agree.
        if let Some((route_at, route_fired)) = this.inner_route_deadline.as_ref()
            && tokio::time::Instant::now() >= *route_at
            && this
                .authorization_terminal
                .as_ref()
                .is_none_or(AuthorizationTerminalOwner::claim_inner_terminal)
        {
            this.done = true;
            this.deadline = None;
            this.inner.take();
            route_fired.store(true, Ordering::Release);
            let msg = if this.saw_data {
                DeadlineTerminal::ROUTE_REQUEST_TIMEOUT.post_data_message
            } else {
                DeadlineTerminal::ROUTE_REQUEST_TIMEOUT.pre_data_message
            };
            return Poll::Ready(Some(Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                msg,
            )) as BoxError)));
        }
        // The AUTHORIZATION regime settles through the ONE shared terminal
        // owner, ahead of the inner body. `observe()` claims the bound itself
        // when this poll arrives at/after it, so enforcement never waits on the
        // pump's timer task being scheduled, and a frame the pump queued while
        // the credential was still authorized is never delivered after it.
        if this
            .authorization_terminal
            .as_ref()
            .is_some_and(AuthorizationTerminalOwner::observe_expiry)
        {
            return this.emit_deadline_terminal();
        }
        // Check the absolute deadline FIRST and on EVERY poll. Unlike the
        // per-frame idle timer it is armed once and never reset, so it must fire
        // at the client deadline even for a backend that streams frames
        // continuously (which would never yield a `Pending` inner poll to drive
        // an idle check). A `None` deadline (unrepresentable, or owned by the
        // shared CAS above) is inert.
        if let Some(deadline) = this.deadline.as_mut()
            && std::future::Future::poll(deadline.as_mut(), cx).is_ready()
        {
            return this.emit_deadline_terminal();
        }
        let Some(inner) = this.inner.as_mut() else {
            this.done = true;
            return Poll::Ready(None);
        };
        let polled = Pin::new(inner).poll_frame(cx);
        // RE-OBSERVE after the inner poll. A concurrent pump can claim the
        // bound while this poll is in flight, and whatever the inner body just
        // produced — a queued protected frame, or its own generic
        // released-upstream error — must lose to the protocol-correct
        // authorization terminal. One acquire load: the clock was already read
        // above, so it cannot decide anything new here.
        if this
            .authorization_terminal
            .as_ref()
            .is_some_and(AuthorizationTerminalOwner::expiry_claimed)
        {
            return this.emit_deadline_terminal();
        }
        match polled {
            Poll::Ready(Some(Ok(frame))) => {
                if frame.data_ref().is_some_and(|data| !data.is_empty()) {
                    this.saw_data = true;
                }
                if frame.trailers_ref().is_some() {
                    this.done = true;
                    this.deadline = None;
                    this.inner.take();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                // An upstream failure observed at/after this adapter's own
                // deadline is settled as that deadline, exactly as the check
                // above does once the timer wheel has fired the sleep (issue
                // #6022): the outcome must not depend on timer scheduling. In
                // the client `grpc-timeout` regime that keeps a backend
                // enforcing the forwarded deadline with `CANCEL` uncharged; in
                // the route request regime it is the route's health-neutral
                // cut. One clock read, on the error path only.
                if this
                    .deadline
                    .as_ref()
                    .is_some_and(|deadline| tokio::time::Instant::now() >= deadline.deadline())
                {
                    return this.emit_deadline_terminal();
                }
                this.done = true;
                this.deadline = None;
                this.inner.take();
                Poll::Ready(Some(Err(e.into())))
            }
            Poll::Ready(None) => {
                this.done = true;
                this.deadline = None;
                this.inner.take();
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done
            || self
                .inner
                .as_ref()
                .is_none_or(http_body::Body::is_end_stream)
    }

    fn size_hint(&self) -> http_body::SizeHint {
        if self.done {
            http_body::SizeHint::with_exact(0)
        } else if (self.deadline.is_some() || self.authorization_terminal.is_some())
            && !self.deadline_only_errors()
        {
            // The deadline may replace the remaining body with native trailers
            // or a differently-sized gRPC-Web terminal DATA frame. Do not let
            // hyper reconstruct the stripped backend Content-Length from an
            // exact inner size hint before that decision is known — whether the
            // bound lives here or in the gateway-owned pump.
            http_body::SizeHint::default()
        } else {
            // No deadline, or one whose only terminal is a transport error
            // (ordinary HTTP/SSE authorization or route request deadline): that
            // terminal adds no bytes, so the inner hint stays exact and a known
            // length keeps its framing. A cut then ends the body short of the
            // advertised length, which every client detects as an incomplete
            // response.
            self.inner
                .as_ref()
                .map(http_body::Body::size_hint)
                .unwrap_or_else(|| http_body::SizeHint::with_exact(0))
        }
    }
}

/// The request's absolute client RPC deadline (`grpc-timeout`, or a
/// `grpc_deadline` policy budget) as a streaming gRPC response adapter applies
/// it, together with the client connection's close signal.
///
/// `closer` is `Some` on the hyper-driven HTTP/1.1 and HTTP/2 frontends, where
/// a client that withholds response flow-control credit (or stops reading the
/// socket) parks hyper BEFORE it polls the response body, so a body-side timer
/// alone can never fire. There the upstream is moved into the gateway-owned
/// response pump (`response_watchdog::AuthorizationCancellableBody::
/// for_client_rpc_deadline`), which releases the backend response AT the
/// deadline and, after a bounded grace in which the client may still drain the
/// `DEADLINE_EXCEEDED` terminal, closes the client connection so the request
/// accounting held by `ProxyBody` is released too. An upstream whose terminal
/// is already ready when the response is built is instead released at once
/// and settled from memory, with only the pump's expiry and close-grace half
/// kept by `response_watchdog::rpc_deadline_settled_watchdog` (issue #6904,
/// see [`client_grpc_deadline_body`]). The pump or watchdog task is owned by
/// the client-facing `ProxyBody` (see `ProxyBody::client_grpc_deadline_pump`),
/// so an outer adapter or authorization pump consuming the terminal cannot
/// cancel that grace. `None` keeps the inline body-side timer: frontends
/// without a closer own and bound their own downstream writes (the native
/// HTTP/3 relays).
///
/// Dropping the backend RESPONSE alone does not reset an HTTP/2 stream whose
/// UPLOAD half is still open (hyper's request pipe keeps a stream reference);
/// the upload therefore carries the same absolute deadline into hyper's own
/// request-body pipe (`grpc_proxy::attach_grpc_upload_deadline`, hyper patch
/// 007), which resets the whole backend stream even while parked on backend
/// flow control; the native-gRPC streaming body also ends in an error at it
/// (`GrpcBody::Streaming::rpc_deadline`).
#[derive(Clone, Debug)]
pub(crate) struct ClientGrpcResponseDeadline {
    at: tokio::time::Instant,
    closer: Option<AuthorizationConnectionCloser>,
}

impl ClientGrpcResponseDeadline {
    pub(crate) fn new(
        at: tokio::time::Instant,
        closer: Option<AuthorizationConnectionCloser>,
    ) -> Self {
        Self { at, closer }
    }
}

/// The body under a client RPC deadline: polled inline (left), already complete
/// and served from the frames read ahead at construction (middle), or owned by
/// the gateway-scheduled response pump (right). See
/// [`ClientGrpcResponseDeadline`] and [`client_grpc_deadline_body`].
type ClientGrpcDeadlineSource<B> = http_body_util::Either<
    http_body_util::Either<B, ReadAheadBody<B>>,
    AuthorizationCancellableBody,
>;

/// Most frames a deadline-bearing gRPC response reads ahead at construction
/// (issue #6904). Ready frames past this bound stay with the upstream.
const CLIENT_RPC_READ_AHEAD_MAX_FRAMES: usize = 16;

/// Most DATA bytes a deadline-bearing gRPC response reads ahead at
/// construction. The read-ahead may cross it by at most one frame; past it the
/// response goes to the pump, whose one-frame channel restores backpressure.
const CLIENT_RPC_READ_AHEAD_MAX_BYTES: usize = 64 * 1024;

/// How a construction-time read-ahead ended.
enum ReadAheadEnd {
    /// The upstream reached its own terminal: a trailers frame, a clean end
    /// of stream, or the error carried here.
    Complete(Option<BoxError>),
    /// The upstream is still open: it returned `Pending`, or a bound was hit.
    Open,
}

/// Take every frame `body` has ready NOW, without waiting, up to the read-ahead
/// bounds, and report whether its terminal was among them.
///
/// Polled with a no-op waker: a `Pending` result registers nothing that must
/// fire. Whoever polls the body next — the pump, or nobody once the terminal
/// has been read — registers its own waker on that poll, as every `Body`
/// contract requires.
fn read_ahead_ready_frames<B>(body: &mut B) -> (VecDeque<Frame<Bytes>>, ReadAheadEnd)
where
    B: http_body::Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut frames = VecDeque::new();
    let mut bytes = 0usize;
    loop {
        if frames.len() >= CLIENT_RPC_READ_AHEAD_MAX_FRAMES
            || bytes >= CLIENT_RPC_READ_AHEAD_MAX_BYTES
        {
            return (frames, ReadAheadEnd::Open);
        }
        match Pin::new(&mut *body).poll_frame(&mut cx) {
            Poll::Pending => return (frames, ReadAheadEnd::Open),
            Poll::Ready(None) => return (frames, ReadAheadEnd::Complete(None)),
            Poll::Ready(Some(Err(error))) => {
                return (frames, ReadAheadEnd::Complete(Some(error.into())));
            }
            Poll::Ready(Some(Ok(frame))) => {
                // Trailers are the body's LAST frame (the `http-body`
                // contract), so they are the upstream's own terminal — the
                // same rule the pump applies.
                let terminal = frame.is_trailers();
                if let Some(data) = frame.data_ref() {
                    bytes = bytes.saturating_add(data.len());
                }
                frames.push_back(frame);
                if terminal {
                    return (frames, ReadAheadEnd::Complete(None));
                }
            }
        }
    }
}

/// A deadline-bearing gRPC response whose leading frames were read ahead at
/// construction: those frames first, then the upstream's read-ahead terminal
/// error, then whatever remains of the upstream (`None` once its terminal was
/// read ahead, in which case the backend was already released).
struct ReadAheadBody<B> {
    frames: VecDeque<Frame<Bytes>>,
    terminal_error: Option<BoxError>,
    inner: Option<B>,
    /// Set once a terminal has been delivered (see `is_end_stream`).
    finished: bool,
    /// Settled from memory only: the shared terminal owner, until this body
    /// has decided its completion claim (see [`Self::claim_completion_when_due`]).
    completion: Option<AuthorizationTerminalOwner>,
    /// Whether this body won the completion claim.
    completion_claimed: bool,
    /// Exact remaining DATA byte count for settled HTTP responses whose
    /// upstream already had an exact `SizeHint` and no trailers, so HTTP/1.1
    /// preserves `Content-Length` framing. `None` for gRPC / unknown length.
    remaining_exact_bytes: Option<u64>,
}

impl<B> ReadAheadBody<B> {
    fn new(
        frames: VecDeque<Frame<Bytes>>,
        terminal_error: Option<BoxError>,
        inner: Option<B>,
    ) -> Self {
        Self {
            frames,
            terminal_error,
            inner,
            finished: false,
            completion: None,
            completion_claimed: false,
            remaining_exact_bytes: None,
        }
    }

    /// A response whose upstream terminal was read ahead (the backend already
    /// released), served from memory under the pump's completion rule.
    fn settled(
        frames: VecDeque<Frame<Bytes>>,
        terminal_error: Option<BoxError>,
        owner: AuthorizationTerminalOwner,
    ) -> Self {
        Self::settled_with_exact_bytes(frames, terminal_error, owner, None)
    }

    /// Same as [`Self::settled`], optionally preserving an exact remaining
    /// `SizeHint` for settled non-trailer HTTP responses.
    fn settled_with_exact_bytes(
        frames: VecDeque<Frame<Bytes>>,
        terminal_error: Option<BoxError>,
        owner: AuthorizationTerminalOwner,
        remaining_exact_bytes: Option<u64>,
    ) -> Self {
        let mut body = Self::new(frames, terminal_error, None);
        body.completion = Some(owner);
        body.remaining_exact_bytes = remaining_exact_bytes;
        body.claim_completion_when_due();
        body
    }

    /// Whether this settled response has already claimed its own completion.
    fn completion_claimed(&self) -> bool {
        self.completion_claimed
    }

    /// The pump's completion rule: it reads the upstream's terminal only once
    /// the client has taken every frame before it (its channel holds one
    /// frame), and claims completion there, refused at/after the deadline. A
    /// settled body claims at the same point: when only the terminal remains.
    fn claim_completion_when_due(&mut self) {
        let Some(owner) = self.completion.as_ref() else {
            return;
        };
        let terminal_frames = usize::from(self.frames.back().is_some_and(Frame::is_trailers));
        if self.frames.len() > terminal_frames {
            return;
        }
        self.completion_claimed = owner.claim_inner_completion();
        self.completion = None;
    }
}

impl<B> http_body::Body for ReadAheadBody<B>
where
    B: http_body::Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(None);
        }
        if let Some(frame) = this.frames.pop_front() {
            if let Some(data) = frame.data_ref()
                && let Some(remaining) = this.remaining_exact_bytes.as_mut()
            {
                *remaining = remaining.saturating_sub(data.len() as u64);
            }
            if frame.is_trailers() && this.inner.is_none() {
                this.finished = true;
            }
            this.claim_completion_when_due();
            return Poll::Ready(Some(Ok(frame)));
        }
        if let Some(error) = this.terminal_error.take() {
            this.finished = true;
            return Poll::Ready(Some(Err(error)));
        }
        let polled = match this.inner.as_mut() {
            Some(inner) => Pin::new(inner).poll_frame(cx).map_err(Into::into),
            None => Poll::Ready(None),
        };
        if match &polled {
            Poll::Ready(Some(Ok(frame))) => frame.is_trailers(),
            Poll::Ready(None) | Poll::Ready(Some(Err(_))) => true,
            Poll::Pending => false,
        } {
            this.finished = true;
        }
        polled
    }

    /// Only a DELIVERED terminal ends this stream, exactly as the pump reports
    /// it. Reporting end of stream for a body whose terminal is merely queued
    /// would let hyper finish the response on its HEADERS frame without
    /// polling, skipping any terminal an outer adapter adds at end of stream.
    fn is_end_stream(&self) -> bool {
        self.finished
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match self.remaining_exact_bytes {
            Some(remaining) => http_body::SizeHint::with_exact(remaining),
            None => http_body::SizeHint::default(),
        }
    }
}

/// Wrap an authenticated streaming response body under `deadline`.
///
/// Mirrors [`client_grpc_deadline_body`] (issue #6904): when a client
/// connection closer is present and the bound has not yet elapsed, reads ahead
/// any frames the upstream already has ready without blocking (up to
/// `CLIENT_RPC_READ_AHEAD_MAX_FRAMES` / `CLIENT_RPC_READ_AHEAD_MAX_BYTES`).
/// When the upstream has already reached its terminal, the backend body is
/// dropped immediately and the frames are served from memory under the same
/// [`AuthorizationTerminalOwner`] completion rule, registering at most one
/// entry on the connection's reusable settled-body watchdog hub (zero
/// per-request `tokio::spawn`, zero `mpsc::channel`, zero cross-task hop, and
/// exact `Content-Length` preserved for HTTP/1.1). Otherwise the body moves into
/// the gateway-owned [`AuthorizationCancellableBody`] pump with any read-ahead
/// frames delivered first.
#[allow(clippy::too_many_arguments)]
fn wrap_authorization_deadline_body<B>(
    mut body: B,
    deadline: crate::proxy::auth_lifetime::StreamAuthDeadline,
    family: crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
    auth_latch: crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
    fired: Arc<AtomicBool>,
    terminal_emitted: Arc<AtomicBool>,
    deadline_frame: Option<Frame<Bytes>>,
    terminal: DeadlineTerminal,
    closer: Option<crate::proxy::auth_lifetime::AuthorizationConnectionCloser>,
    allow_read_ahead: bool,
    inner_route_deadline: Option<(tokio::time::Instant, Arc<AtomicBool>)>,
) -> (ProxyBodyKind, Option<SettledWatchdogGuard>, bool, bool)
where
    B: http_body::Body<Data = Bytes, Error = ProxyBodyError> + Send + Unpin + 'static,
{
    if allow_read_ahead
        && let Some(closer_ref) = closer.as_ref()
        && tokio::time::Instant::now() < deadline.at
    {
        let original_exact = http_body::Body::size_hint(&body).exact();
        let (frames, end) = read_ahead_ready_frames(&mut body);
        if let ReadAheadEnd::Complete(terminal_error) = end {
            let clean_eof = terminal_error.is_none()
                && (!frames.back().is_some_and(Frame::is_trailers)
                    || http_body::Body::is_end_stream(&body));
            let errored = terminal_error.is_some();
            let exact_bytes = if matches!(
                family,
                crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http
            ) && terminal_error.is_none()
                && !frames.iter().any(Frame::is_trailers)
                && let Some(expected) = original_exact
            {
                let total: u64 = frames
                    .iter()
                    .filter_map(|f| f.data_ref().map(|d| d.len() as u64))
                    .sum();
                (total == expected).then_some(total)
            } else {
                None
            };
            let owner = AuthorizationTerminalOwner::new(deadline.at);
            let settled = ReadAheadBody::<B>::settled_with_exact_bytes(
                frames,
                terminal_error,
                owner.clone(),
                exact_bytes,
            );
            drop(body);
            let watchdog = (!settled.completion_claimed()).then(|| {
                crate::proxy::response_watchdog::auth_deadline_settled_watchdog(
                    owner.clone(),
                    deadline,
                    family,
                    auth_latch.clone(),
                    Arc::clone(&fired),
                    closer_ref,
                )
            });
            let bounded = TotalDeadlineBody::with_terminal(
                settled,
                None,
                deadline_frame,
                fired,
                terminal,
                Some(auth_latch),
            )
            .with_authorization_terminal_owner(owner)
            .reporting_terminal_emission(terminal_emitted);
            return (
                ProxyBodyKind::Stream(Box::pin(bounded)),
                watchdog,
                clean_eof,
                errored,
            );
        }
        let owned = ReadAheadBody::new(frames, None, Some(body));
        let guarded = AuthorizationCancellableBody::new(
            owned,
            deadline,
            family,
            auth_latch.clone(),
            Arc::clone(&fired),
            closer,
        );
        let owner = guarded.terminal_owner();
        let bounded = TotalDeadlineBody::with_terminal(
            guarded,
            None,
            deadline_frame,
            fired,
            terminal,
            Some(auth_latch),
        )
        .with_authorization_terminal_owner(owner)
        .reporting_terminal_emission(terminal_emitted);
        return (ProxyBodyKind::Stream(Box::pin(bounded)), None, false, false);
    }

    let guarded = AuthorizationCancellableBody::new(
        body,
        deadline,
        family,
        auth_latch.clone(),
        Arc::clone(&fired),
        closer,
    );
    let owner = guarded.terminal_owner();
    let bounded = TotalDeadlineBody::with_terminal(
        guarded,
        None,
        deadline_frame,
        fired,
        terminal,
        Some(auth_latch),
    )
    .with_authorization_terminal_owner(owner)
    .with_inner_route_deadline(inner_route_deadline)
    .reporting_terminal_emission(terminal_emitted);
    (ProxyBodyKind::Stream(Box::pin(bounded)), None, false, false)
}

/// Wrap `body` in the client RPC deadline terminal adapter (`DEADLINE_EXCEEDED`
/// trailers / the bounded gRPC-Web frame before response DATA, a reset after
/// it).
///
/// With a connection closer the upstream moves into the gateway-owned response
/// pump and the adapter settles the bound through the pump's shared terminal
/// owner, with no timer of its own, so:
///
/// * the backend body is dropped at the deadline whether or not hyper polls
///   the response body — a backend that ignores the forwarded `grpc-timeout`
///   cannot outlive the RPC deadline behind a client that grants no credit;
/// * a response that reached its own terminal before the deadline keeps it,
///   however late the parked transport drains it.
///
/// A body that is already at end of stream (a Trailers-Only answer) is never
/// moved into the pump: the pump reports `is_end_stream() == false` until it
/// delivers a terminal, which would change the response's framing, and there
/// is no remaining frame to bound.
///
/// Before installing the pump, the frames the upstream already has ready are
/// read ahead without waiting (issue #6904), stopping at
/// [`CLIENT_RPC_READ_AHEAD_MAX_FRAMES`] or once
/// [`CLIENT_RPC_READ_AHEAD_MAX_BYTES`] is reached. A unary response's DATA and
/// trailers usually arrive with its headers. When the upstream's terminal is
/// among them, the backend body is dropped at once, so the backend is released
/// before any client could stall, and the response is served from memory with
/// no channel and no per-frame hop. It still settles through the pump's shared
/// terminal owner and completion rule: it claims completion only once the
/// client has taken every frame before the terminal (refused at/after the
/// deadline, which also settles a terminal observed late as the deadline).
/// Until then [`crate::proxy::response_watchdog::rpc_deadline_settled_watchdog`]
/// keeps the pump's expiry half: status 4 or a reset for a client that has
/// not drained by the deadline, and a connection close after the grace. A
/// response still open after the read-ahead goes to the pump with the frames
/// already read delivered first. The pump costs one task, one channel and a
/// cross-task hop per frame, which measured as a 17–21% throughput loss on
/// deadline-bearing unary gRPC.
///
/// "Taken by the client" in the completion rule means consumed by the next
/// reader of this body, which can be an outer authorization pump rather than
/// the network client, exactly as for the pump's one-frame channel.
///
/// The returned [`ResponsePumpGuard`] (the pump, or the close-only watchdog of
/// a response settled from memory; absent for the inline path and for a
/// settled response that claimed its completion at construction) must be
/// stored on the client-facing `ProxyBody`.
fn client_grpc_deadline_body<B>(
    body: B,
    deadline: ClientGrpcResponseDeadline,
    deadline_frame: Option<Frame<Bytes>>,
    state: &ClientGrpcDeadlineState,
) -> (
    TotalDeadlineBody<ClientGrpcDeadlineSource<B>>,
    Option<ResponsePumpGuard>,
)
where
    B: http_body::Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError>,
{
    let ClientGrpcResponseDeadline { at, closer } = deadline;
    match closer {
        Some(closer) if !http_body::Body::is_end_stream(&body) => {
            let mut body = body;
            // An elapsed deadline is never bypassed: the pump settles it at once.
            let (frames, end) = if tokio::time::Instant::now() < at {
                read_ahead_ready_frames(&mut body)
            } else {
                (VecDeque::new(), ReadAheadEnd::Open)
            };
            let ReadAheadEnd::Complete(terminal_error) = end else {
                let owned = ReadAheadBody::new(frames, None, Some(body));
                return pumped_client_grpc_deadline_body(owned, at, closer, deadline_frame, state);
            };
            // The upstream reached its own terminal: settle the response from
            // memory under the pump's terminal owner and completion rule. The
            // owner's clock check also settles a terminal the read-ahead
            // observed AFTER the deadline as the deadline, exactly as the pump
            // refuses it. Claim BEFORE releasing the backend, as the pump does:
            // backend teardown (an H2 stream drop takes the connection lock)
            // must not be able to turn an on-time terminal into an expiry.
            let owner = AuthorizationTerminalOwner::new(at);
            let settled = ReadAheadBody::settled(frames, terminal_error, owner.clone());
            drop(body);
            let watchdog = (!settled.completion_claimed()).then(|| {
                crate::proxy::response_watchdog::rpc_deadline_settled_watchdog(
                    owner.clone(),
                    Arc::clone(&state.fired),
                    closer,
                )
            });
            let timed = TotalDeadlineBody::with_deadline_frame(
                http_body_util::Either::Left(http_body_util::Either::Right(settled)),
                // No timer here: the shared terminal owner settles the bound.
                None,
                deadline_frame,
                Arc::clone(&state.fired),
            )
            .with_authorization_terminal_owner(owner)
            .reporting_terminal_emission(Arc::clone(&state.terminal_emitted));
            (timed, watchdog)
        }
        _ => (
            TotalDeadlineBody::with_deadline_frame(
                http_body_util::Either::Left(http_body_util::Either::Left(body)),
                Some(at),
                deadline_frame,
                Arc::clone(&state.fired),
            )
            .reporting_terminal_emission(Arc::clone(&state.terminal_emitted)),
            None,
        ),
    }
}

/// Move a deadline-bearing response that is still open into the
/// gateway-owned response pump. See [`client_grpc_deadline_body`].
fn pumped_client_grpc_deadline_body<B>(
    owned: ReadAheadBody<B>,
    at: tokio::time::Instant,
    closer: AuthorizationConnectionCloser,
    deadline_frame: Option<Frame<Bytes>>,
    state: &ClientGrpcDeadlineState,
) -> (
    TotalDeadlineBody<ClientGrpcDeadlineSource<B>>,
    Option<ResponsePumpGuard>,
)
where
    B: http_body::Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError>,
{
    let (pumped, pump) = AuthorizationCancellableBody::for_client_rpc_deadline(
        owned,
        at,
        Arc::clone(&state.fired),
        Some(closer),
    );
    let owner = pumped.terminal_owner();
    let timed = TotalDeadlineBody::with_deadline_frame(
        http_body_util::Either::Right(pumped),
        // No timer here: the pump's shared terminal owner settles it.
        None,
        deadline_frame,
        Arc::clone(&state.fired),
    )
    .with_authorization_terminal_owner(owner)
    .reporting_terminal_emission(Arc::clone(&state.terminal_emitted));
    (timed, Some(pump))
}

struct DirectH3Body<S = crate::http3::client::H3RequestStream> {
    source: H3FrameSource<S>,
    content_length: Option<u64>,
}

impl<S: H3RecvStream + Unpin> http_body::Body for DirectH3Body<S> {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.get_mut().source).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.source.is_done()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        content_length_hint(self.content_length)
    }
}

/// What a reqwest-dispatched streaming response does with the backend's trailer
/// section.
///
/// `Response::bytes_stream()` yields DATA only, so the reqwest relay used to
/// drop every trailer while the direct HTTP/2 relay forwarded them — whether a
/// client saw its trailers depended on which dispatch path the backend's
/// capability record selected (issue #5760). The relay now reads real frames,
/// and this decides what happens to the trailer frame.
pub(crate) struct ReqwestResponseTrailers {
    relay: bool,
    /// Keep a trailer frame that stripping and governance emptied. Only a
    /// gRPC terminal section needs it: a translated gRPC-Web adapter reads an
    /// empty trailer frame differently from a clean EOF.
    keep_empty_section: bool,
    /// Response-header policy boundary, applied after hop-by-hop stripping.
    /// `None` when the chain has nothing that could govern a trailer.
    governor: Option<crate::proxy::headers::StreamingResponseTrailerGovernor>,
}

impl ReqwestResponseTrailers {
    /// The client cannot receive a trailer section on this response, or the
    /// backend response cannot carry one, so no response-policy evidence was
    /// captured for it. Drop it at the source rather than forward an
    /// ungoverned section.
    pub(crate) fn drop_all() -> Self {
        Self {
            relay: false,
            keep_empty_section: false,
            governor: None,
        }
    }

    /// Forward a plain-HTTP trailer section after hop-by-hop stripping and,
    /// when present, the response-header policy boundary. A section left
    /// empty by those ends the body on its last DATA frame instead.
    pub(crate) fn relay(
        governor: Option<crate::proxy::headers::StreamingResponseTrailerGovernor>,
    ) -> Self {
        Self {
            relay: true,
            keep_empty_section: false,
            governor,
        }
    }

    /// Forward a gRPC terminal section like [`Self::relay`], keeping the
    /// trailer frame even when nothing in it survives.
    pub(crate) fn relay_grpc_terminal(
        governor: Option<crate::proxy::headers::StreamingResponseTrailerGovernor>,
    ) -> Self {
        Self {
            relay: true,
            keep_empty_section: true,
            governor,
        }
    }
}

/// Frame-level view of a reqwest response body: DATA frames pass through and
/// the trailer frame is sanitized or dropped per [`ReqwestResponseTrailers`].
struct ReqwestResponseFrames {
    body: StripHopByHopTrailers<reqwest::Body>,
    relay_trailers: bool,
    keep_empty_section: bool,
}

impl ReqwestResponseFrames {
    /// Whether a frame read from the backend is withheld from the client: a
    /// trailer section the client cannot receive, or one left empty.
    fn withholds(&self, frame: &Frame<Bytes>) -> bool {
        match frame.trailers_ref() {
            Some(section) => {
                !self.relay_trailers || (section.is_empty() && !self.keep_empty_section)
            }
            None => false,
        }
    }
}

impl futures_util::Stream for ReqwestResponseFrames {
    type Item = Result<Frame<Bytes>, BoxError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            match http_body::Body::poll_frame(Pin::new(&mut this.body), cx) {
                Poll::Ready(Some(Ok(frame))) if this.withholds(&frame) => {}
                Poll::Ready(Some(Ok(frame))) => return Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Some(Err(Box::new(err) as BoxError)));
                }
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Read a reqwest response as HTTP frames, trailers included.
fn reqwest_response_frames(
    response: reqwest::Response,
    trailers: ReqwestResponseTrailers,
) -> ReqwestResponseFrames {
    let body = http::Response::<reqwest::Body>::from(response).into_body();
    ReqwestResponseFrames {
        body: StripHopByHopTrailers::with_trailer_governor(body, trailers.governor),
        relay_trailers: trailers.relay,
        keep_empty_section: trailers.keep_empty_section,
    }
}

/// Outer wrappers for a committed streaming body: the idle
/// `backend_read_timeout_ms` deadline (`0` skips it so long-lived streams stay
/// unbounded), then [`FlushBeforeTerminalError`] around it.
fn wrap_idle_read_timeout_and_error_hold<B>(body: B, read_timeout_ms: u64) -> ProxyBody
where
    B: http_body::Body<Data = Bytes, Error = BoxError> + Send + Unpin + 'static,
{
    if read_timeout_ms > 0 {
        let timed = IdleReadTimeoutBody::new(body, read_timeout_ms);
        ProxyBody::streaming(Box::pin(FlushBeforeTerminalError::new(timed)))
    } else {
        ProxyBody::streaming(Box::pin(FlushBeforeTerminalError::new(body)))
    }
}

pub(crate) fn coalescing_body(
    response: reqwest::Response,
    content_length: Option<u64>,
    read_timeout_ms: u64,
    flush_after: Option<Duration>,
    trailers: ReqwestResponseTrailers,
) -> ProxyBody {
    let stream = reqwest_response_frames(response, trailers);
    #[cfg(feature = "bench-h1-profile")]
    let stream = crate::h1_profile::ObservedStream::new(stream, 1);
    coalescing_frame_stream_body(stream, content_length, read_timeout_ms, flush_after)
}

/// The adapter chain behind [`coalescing_body`], over any backend frame
/// stream: coalescing, the idle read timeout, then a flush of the committed
/// head before a terminal error.
pub(crate) fn coalescing_frame_stream_body<S>(
    stream: S,
    content_length: Option<u64>,
    read_timeout_ms: u64,
    flush_after: Option<Duration>,
) -> ProxyBody
where
    S: futures_util::Stream<Item = Result<Frame<Bytes>, BoxError>> + Send + Unpin + 'static,
{
    // `flush_after: None` makes the adapter flush on the first `Pending`, so on
    // a backend leg that yields one frame per read it never reaches
    // `COALESCE_TARGET`. On an HTTP/1.1 frontend every such chunk is charged its
    // own chunked-framing TLS record (issue #5588). A window lets it aggregate,
    // at a per-frame latency cost on low-rate streams — hence off by default.
    let body = Coalescing::with_flush_after(
        ReqwestFrameSource { inner: stream },
        COALESCE_TARGET,
        content_length,
        flush_after,
    );
    wrap_idle_read_timeout_and_error_hold(body, read_timeout_ms)
}

pub(crate) fn direct_streaming_body(
    response: reqwest::Response,
    content_length: Option<u64>,
    read_timeout_ms: u64,
    trailers: ReqwestResponseTrailers,
) -> ProxyBody {
    let stream = reqwest_response_frames(response, trailers);
    #[cfg(feature = "bench-h1-profile")]
    let stream = crate::h1_profile::ObservedStream::new(stream, 0);
    direct_frame_stream_body(stream, content_length, read_timeout_ms)
}

/// The adapter chain behind [`direct_streaming_body`], over any backend frame
/// stream: pass-through frames, the idle read timeout, then a flush of the
/// committed head before a terminal error.
pub(crate) fn direct_frame_stream_body<S>(
    stream: S,
    content_length: Option<u64>,
    read_timeout_ms: u64,
) -> ProxyBody
where
    S: futures_util::Stream<Item = Result<Frame<Bytes>, BoxError>> + Send + Unpin + 'static,
{
    let body = DirectStreamBody {
        inner: stream,
        content_length,
    };
    wrap_idle_read_timeout_and_error_hold(body, read_timeout_ms)
}

/// Build a streaming response body fed by [`run_response_inspection`] over an
/// mpsc channel.
///
/// The inspection task drives a plugin's per-chunk [`ResponseStreamInspector`]
/// and sends the bytes to release; this body passes them through to the client
/// unmodified — **no coalescing**, because the inspector already releases
/// coherent windows and `inspect` mode exists to preserve low-latency streaming
/// (re-coalescing would batch windows and defeat that). It is the poll/async
/// bridge for H1/H2: the async inspection runs in a detached task while this
/// poll-based body just drains the channel.
///
/// The inspection task can queue released bytes and its terminal error (size
/// limit, backend error, idle read timeout) before the frontend's first poll,
/// so the error is held for one scheduler turn like every other committed
/// streaming body.
pub(crate) fn inspected_streaming_body(
    rx: tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, BoxError>>,
) -> ProxyBody {
    let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
    let body = DirectStreamBody {
        inner: stream,
        content_length: None,
    };
    ProxyBody::streaming(Box::pin(FlushBeforeTerminalError::new(body)))
}

/// Build a streaming response body from a gateway-owned frame source.
///
/// Used by the aggregate MCP SSE multiplexer, whose body IS the session's
/// retained event ring rather than a channel: there is no intermediate queue to
/// duplicate events into, and the stream's own `Drop` is what releases the
/// session's single-listener slot. `content_length` is deliberately `None` —
/// the reject builder pairs this with `ClientResponseFraming::Streaming`, so no
/// length is published for bytes that have not been written yet.
///
/// The source may end with a terminal body error (the aggregate SSE body's
/// response-size ceiling), so its committed head is flushed before that error
/// exactly like every other committed streaming body.
pub(crate) fn gateway_streaming_body<S>(stream: S) -> ProxyBody
where
    S: futures_util::Stream<Item = Result<Frame<Bytes>, BoxError>> + Send + Unpin + 'static,
{
    let body = DirectStreamBody {
        inner: stream,
        content_length: None,
    };
    ProxyBody::streaming(Box::pin(FlushBeforeTerminalError::new(body)))
}

/// Drive a streaming-response [`crate::plugins::ResponseStreamInspector`] over a
/// reqwest backend response, forwarding released bytes to `tx` (which backs an
/// [`inspected_streaming_body`]).
///
/// Spawned as a detached task so async inspection (which may call the embedding
/// provider) runs independently of the poll-based downstream body. Owns the
/// backend connection guards, so they release exactly when streaming ends —
/// backend EOF, a policy `Terminate`, a backend error, or the client dropping
/// the receiver (`tx.send` then fails and the task returns, dropping the backend
/// stream). A policy cut ends the body cleanly (EOF), not as an error.
///
/// `max_response_body_size_bytes` (`0` = unlimited) bounds total bytes received
/// from the backend, mirroring the non-inspected `size_limited_streaming_body`
/// path: an SSE response that exceeds it is terminated with a body error rather
/// than forwarded unbounded just because each window was clean. The same
/// ceiling independently bounds the bytes the inspector RELEASES (every
/// `Forward`, every `Terminate` payload, and the `on_end()` flush), exactly as
/// [`run_proxy_body_response_inspection`] does: a normalizer that expands its
/// input (an envelope per delta) cannot deliver more than the operator limit
/// just because the backend's own bytes fit. A live
/// `backend_read_timeout_ms` is an idle-between-chunks bound on `stream.next()`
/// only — inspector time is not charged, and `0` leaves the wait unbounded.
///
/// A relayed backend trailer section is sent after the inspector's final
/// `on_end()` release, never ahead of bytes it still holds.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_response_inspection(
    response: reqwest::Response,
    mut inspector: Box<dyn crate::plugins::ResponseStreamInspector>,
    tx: tokio::sync::mpsc::Sender<Result<Frame<Bytes>, BoxError>>,
    max_response_body_size_bytes: usize,
    read_timeout_ms: u64,
    _reqwest_backend_guard: Option<crate::runtime_metrics::ReqwestBackendRequestGuard>,
    _lb_connection_guard: super::LoadBalancerConnectionGuard,
    trailers: ReqwestResponseTrailers,
) {
    use crate::plugins::ResponseStreamAction;
    use futures_util::StreamExt;

    let mut stream = reqwest_response_frames(response, trailers);
    let mut total_received: usize = 0;
    // Client-visible DATA released so far (the output-side ceiling).
    let mut emitted_bytes: u64 = 0;
    let mut trailing_frame: Option<Frame<Bytes>> = None;
    // Built ONLY when the bound is live (issue #4074): `0` is the documented
    // opt-out that long-lived SSE routes rely on, and an unconditional `Sleep`
    // made every such relay construct timer state and read the clock for a
    // timer it can never poll. The enabled path is unchanged — same stack slot,
    // same `reset()`. `.max(1)` is gone: `read_timeout_active` already proves
    // the value is nonzero.
    let read_timeout_active = read_timeout_ms > 0;
    let read_deadline = read_timeout_active
        .then(|| tokio::time::sleep(std::time::Duration::from_millis(read_timeout_ms)));
    tokio::pin!(read_deadline);
    loop {
        // Watch for client disconnect WHILE awaiting the next backend chunk: an
        // idle long-lived SSE stream may not produce another chunk for a long
        // time (or ever), and without this the backend connection + LB guard would
        // stay open until a chunk or read timeout arrives. `tx.closed()` resolves
        // as soon as the downstream body drops the receiver; returning here drops
        // `stream` (cancelling the backend request) and the guards.
        //
        // Re-arm the idle watermark at the start of each wait so inspection
        // time is not charged against `backend_read_timeout_ms`.
        if let Some(deadline) = read_deadline.as_mut().as_pin_mut() {
            deadline.reset(
                tokio::time::Instant::now() + std::time::Duration::from_millis(read_timeout_ms),
            );
        }
        let frame = tokio::select! {
            biased;
            _ = tx.closed() => return,
            _ = super::optional_sleep_elapsed(read_deadline.as_mut()), if read_timeout_active => {
                let _ = tx
                    .send(Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!(
                            "backend response body read timeout after {read_timeout_ms}ms"
                        ),
                    )) as BoxError))
                    .await;
                return;
            }
            next = stream.next() => next,
        };
        let Some(frame) = frame else { break };
        let bytes = match frame {
            Ok(frame) => match frame.into_data() {
                Ok(bytes) => bytes,
                Err(frame) => {
                    // The backend's trailer frame must stay behind any bytes the
                    // inspector still holds for `on_end()`.
                    trailing_frame = Some(frame);
                    continue;
                }
            },
            Err(e) => {
                let _ = tx.send(Err(e)).await;
                return;
            }
        };
        total_received = total_received.saturating_add(bytes.len());
        if max_response_body_size_bytes > 0 && total_received > max_response_body_size_bytes {
            // Operator response-size cap exceeded: stop and surface a body
            // error, instead of forwarding an unbounded stream. Use the
            // SAME message as the non-inspected size-limited path so
            // `classify_body_error` tags it `ResponseBodyTooLarge`.
            let _ = tx
                .send(Err(Box::<dyn std::error::Error + Send + Sync>::from(
                    "response body exceeds maximum size",
                ) as BoxError))
                .await;
            return;
        }
        let action = tokio::select! {
            biased;
            _ = tx.closed() => return,
            action = inspector.on_chunk(&bytes) => action,
        };
        match action {
            ResponseStreamAction::Forward(out) => {
                if !out.is_empty() {
                    if response_output_crosses_ceiling(
                        max_response_body_size_bytes,
                        emitted_bytes,
                        out.len(),
                    ) {
                        let _ = tx.send(Err(response_body_too_large_error())).await;
                        return;
                    }
                    emitted_bytes = emitted_bytes.saturating_add(out.len() as u64);
                    if tx.send(Ok(Frame::data(out))).await.is_err() {
                        return; // client dropped the receiver
                    }
                }
            }
            ResponseStreamAction::Terminate(final_bytes) => {
                if let Some(fb) = final_bytes
                    && !fb.is_empty()
                {
                    if response_output_crosses_ceiling(
                        max_response_body_size_bytes,
                        emitted_bytes,
                        fb.len(),
                    ) {
                        let _ = tx.send(Err(response_body_too_large_error())).await;
                        return;
                    }
                    let _ = tx.send(Ok(Frame::data(fb))).await;
                }
                return; // drop tx → downstream EOF; drop stream → cancel backend
            }
        }
    }
    // Backend stream ended cleanly: flush / inspect the trailing partial window.
    let action = tokio::select! {
        biased;
        _ = tx.closed() => return,
        action = inspector.on_end() => action,
    };
    match action {
        ResponseStreamAction::Forward(out) => {
            if !out.is_empty() {
                if response_output_crosses_ceiling(
                    max_response_body_size_bytes,
                    emitted_bytes,
                    out.len(),
                ) {
                    // The backend's trailer section never follows a size cut.
                    let _ = tx.send(Err(response_body_too_large_error())).await;
                    return;
                }
                if tx.send(Ok(Frame::data(out))).await.is_err() {
                    return;
                }
            }
            if let Some(frame) = trailing_frame {
                let _ = tx.send(Ok(frame)).await;
            }
        }
        // A policy cut ends the body without the backend's trailer section.
        ResponseStreamAction::Terminate(final_bytes) => {
            if let Some(fb) = final_bytes
                && !fb.is_empty()
            {
                if response_output_crosses_ceiling(
                    max_response_body_size_bytes,
                    emitted_bytes,
                    fb.len(),
                ) {
                    let _ = tx.send(Err(response_body_too_large_error())).await;
                    return;
                }
                let _ = tx.send(Ok(Frame::data(fb))).await;
            }
        }
    }
}

/// Whether releasing `len` more client-visible DATA bytes, after `emitted`
/// bytes already released, would cross the effective response ceiling
/// `max_response_body_size_bytes` (`0` = unlimited).
///
/// This is the OUTPUT-side boundary every response rewrite that can change the
/// byte count shares: every response-inspector driver (reqwest, proxy-body,
/// the native H3 frontend relay, the H3 cross-protocol relay), the incremental
/// gRPC-Web translator (base64 text expansion and the generated terminal
/// trailer frame), the native-H3 cross-protocol gRPC-Web relay, and the
/// gateway-generated aggregate MCP SSE body. The source adapters still bound
/// the backend's own bytes; this bounds what the client receives after
/// inspection and protocol translation, so an in-limit source cannot expand
/// past the operator limit. The boundary is inclusive: exactly
/// `max_response_body_size_bytes` bytes pass.
#[inline]
pub(crate) fn response_output_crosses_ceiling(
    max_response_body_size_bytes: usize,
    emitted: u64,
    len: usize,
) -> bool {
    max_response_body_size_bytes > 0
        && emitted.saturating_add(len as u64) > max_response_body_size_bytes as u64
}

/// The body error a committed streaming response ends with when its
/// client-visible DATA would cross the effective response ceiling. The message
/// is the one `classify_body_error` maps to `ResponseBodyTooLarge`, shared with
/// the source-side size-limited adapters.
pub(crate) fn response_body_too_large_error() -> BoxError {
    Box::<dyn std::error::Error + Send + Sync>::from("response body exceeds maximum size")
}

/// Drive a response-stream inspector over an already constructed proxy body.
///
/// This is the transport-independent counterpart of [`run_response_inspection`]
/// for direct HTTP/2 and native HTTP/3 backend responses. The source body keeps
/// its protocol-specific timeout and trailer filtering (plus source-side size
/// limiting where that transport builder requires it); this task owns it and
/// the least-connections guard until backend EOF, policy termination, error, or
/// downstream cancellation. Deferred admission and dispatch outcomes remain on
/// the client-visible outer body. DATA frames are held until the inspector
/// releases them, while sanitized trailer frames pass through unchanged on a
/// clean stream. This driver independently caps released inspector output, so
/// expansion and terminal events cannot bypass the operator limit.
pub(crate) async fn run_proxy_body_response_inspection(
    mut body: ProxyBody,
    mut inspector: Box<dyn crate::plugins::ResponseStreamInspector>,
    tx: tokio::sync::mpsc::Sender<Result<Frame<Bytes>, BoxError>>,
    max_response_body_size_bytes: usize,
    _lb_connection_guard: super::LoadBalancerConnectionGuard,
) {
    use crate::plugins::ResponseStreamAction;
    use http_body_util::BodyExt;

    let mut trailing_frame: Option<Frame<Bytes>> = None;
    let mut emitted_bytes: u64 = 0;
    loop {
        let frame = tokio::select! {
            biased;
            _ = tx.closed() => return,
            next = body.frame() => next,
        };
        let Some(frame) = frame else { break };
        match frame {
            Ok(frame) => match frame.into_data() {
                Ok(bytes) => match tokio::select! {
                    biased;
                    _ = tx.closed() => return,
                    action = inspector.on_chunk(&bytes) => action,
                } {
                    ResponseStreamAction::Forward(out) => {
                        if !out.is_empty() {
                            if response_output_crosses_ceiling(
                                max_response_body_size_bytes,
                                emitted_bytes,
                                out.len(),
                            ) {
                                let _ = tx.send(Err(response_body_too_large_error())).await;
                                return;
                            }
                            emitted_bytes = emitted_bytes.saturating_add(out.len() as u64);
                            if tx.send(Ok(Frame::data(out))).await.is_err() {
                                return;
                            }
                        }
                    }
                    ResponseStreamAction::Terminate(final_bytes) => {
                        if let Some(bytes) = final_bytes
                            && !bytes.is_empty()
                        {
                            if response_output_crosses_ceiling(
                                max_response_body_size_bytes,
                                emitted_bytes,
                                bytes.len(),
                            ) {
                                let _ = tx.send(Err(response_body_too_large_error())).await;
                                return;
                            }
                            let _ = tx.send(Ok(Frame::data(bytes))).await;
                        }
                        return;
                    }
                },
                Err(frame) => {
                    // A trailing frame must stay behind bytes the inspector is
                    // still holding for `on_end()`. Sending trailers now and a
                    // final released DATA frame afterward would violate HTTP
                    // frame ordering. Policy termination deliberately drops it.
                    trailing_frame = Some(frame);
                }
            },
            Err(error) => {
                let _ = tx.send(Err(error)).await;
                return;
            }
        }
    }

    let action = tokio::select! {
        biased;
        _ = tx.closed() => return,
        action = inspector.on_end() => action,
    };
    match action {
        ResponseStreamAction::Forward(out) => {
            if !out.is_empty() {
                if response_output_crosses_ceiling(
                    max_response_body_size_bytes,
                    emitted_bytes,
                    out.len(),
                ) {
                    let _ = tx.send(Err(response_body_too_large_error())).await;
                    return;
                }
                if tx.send(Ok(Frame::data(out))).await.is_err() {
                    return;
                }
            }
            if let Some(frame) = trailing_frame {
                let _ = tx.send(Ok(frame)).await;
            }
        }
        ResponseStreamAction::Terminate(final_bytes) => {
            if let Some(bytes) = final_bytes
                && !bytes.is_empty()
            {
                if response_output_crosses_ceiling(
                    max_response_body_size_bytes,
                    emitted_bytes,
                    bytes.len(),
                ) {
                    let _ = tx.send(Err(response_body_too_large_error())).await;
                    return;
                }
                let _ = tx.send(Ok(Frame::data(bytes))).await;
            }
        }
    }
}

/// HTTP/2 streaming body wrapped in a [`StripHopByHopTrailers`] filter so
/// hop-by-hop names (RFC 9110 §7.6.1, response-direction set) cannot leak
/// downstream via TRAILERS frames. Used for the gRPC streaming response path
/// — gRPC always rides on HTTP/2 and the backend's `grpc-status` /
/// `grpc-message` arrive as trailers, so a backend that puts `connection`,
/// `keep-alive`, `proxy-authenticate`, or `proxy-connection` in the trailer
/// map would otherwise punch a hole in the proxy boundary. See
/// `proxy::headers::is_backend_response_strip_header`.
///
/// The wrapper is interposed BEFORE the `Coalescing` adapter so the stash-
/// then-flush trailer logic in `Coalescing<Incoming>` still works on the
/// already-filtered map.
///
/// `body` is hyper's `Incoming` in production; tests drive the same chain
/// with a scripted body.
pub(crate) fn coalescing_h2_body_strip_hop_by_hop_trailers<B>(
    body: B,
    content_length: Option<u64>,
    coalesce_target: usize,
    read_timeout_ms: u64,
    total_deadline: Option<ClientGrpcResponseDeadline>,
    trailer_governor: Option<crate::proxy::headers::StreamingResponseTrailerGovernor>,
) -> ProxyBody
where
    B: http_body::Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    // Bound the backend read so a backend that sends headers then stalls cannot
    // pin the streaming relay indefinitely. Two bounds, either or both armed:
    // `read_timeout_ms` (`backend_read_timeout_ms`) is a PER-FRAME idle timeout
    // via `IdleReadTimeoutBody`, and `total_deadline` (a client `grpc-timeout`,
    // issue #1649) is an ABSOLUTE end-to-end deadline via `TotalDeadlineBody`
    // around it. A client deadline never disarms the operator's idle bound
    // (issue #7810). The idle deadline wraps the coalescer (not the raw body
    // inside it): the coalescer only reports `Pending` once it has no buffered
    // frame left to flush AND the backend is pending, so a per-frame idle
    // deadline measures genuine backend-read waits and never fires while a
    // sub-target frame is buffered waiting on a slow downstream client. Only
    // the terminal-error flush hold sits outside the deadlines.
    coalescing_h2_body_strip_hop_by_hop_trailers_with_flush(
        body,
        content_length,
        coalesce_target,
        read_timeout_ms,
        total_deadline,
        trailer_governor,
        None,
    )
}

/// [`coalescing_h2_body_strip_hop_by_hop_trailers`] with the operator's
/// `FERRUM_RESPONSE_COALESCE_FLUSH_MS` aggregation window, which the reqwest
/// HTTP/1.1 arm already honours; HTTP/1.x backend bodies on this arm (the
/// direct pool, Unix-socket and HBONE inner dispatch) apply it too (#5588).
pub(crate) fn coalescing_h2_body_strip_hop_by_hop_trailers_with_flush<B>(
    body: B,
    content_length: Option<u64>,
    coalesce_target: usize,
    read_timeout_ms: u64,
    total_deadline: Option<ClientGrpcResponseDeadline>,
    trailer_governor: Option<crate::proxy::headers::StreamingResponseTrailerGovernor>,
    flush_after: Option<Duration>,
) -> ProxyBody
where
    B: http_body::Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let stripped = StripHopByHopTrailers::with_trailer_governor(body, trailer_governor);
    let coalescing =
        Coalescing::with_flush_after(stripped, coalesce_target, content_length, flush_after);
    wrap_h2_deadline_and_error_hold(coalescing, read_timeout_ms, total_deadline)
}

/// The boxed streaming body [`ProxyBody::streaming`] takes.
type StreamingBoxBody =
    Pin<Box<dyn http_body::Body<Data = Bytes, Error = ProxyBodyError> + Send + 'static>>;

/// Outer wrappers for a committed coalescing direct-H2/gRPC streaming body:
/// the per-frame idle `backend_read_timeout_ms` bound (`0` skips it), the
/// client's absolute RPC deadline around it when there is one (issues #1649,
/// #7810), then [`FlushBeforeTerminalError`] around both.
fn wrap_h2_deadline_and_error_hold<B>(
    body: B,
    read_timeout_ms: u64,
    total_deadline: Option<ClientGrpcResponseDeadline>,
) -> ProxyBody
where
    B: http_body::Body<Data = Bytes, Error = BoxError> + Send + Unpin + 'static,
{
    if let Some(deadline) = total_deadline {
        let state = ClientGrpcDeadlineState::new();
        let (held, pump) = if read_timeout_ms > 0 {
            let idle = IdleReadTimeoutBody::new(body, read_timeout_ms);
            let (timed, pump) = client_grpc_deadline_body(idle, deadline, None, &state);
            let held: StreamingBoxBody = Box::pin(FlushBeforeTerminalError::new(timed));
            (held, pump)
        } else {
            let (timed, pump) = client_grpc_deadline_body(body, deadline, None, &state);
            let held: StreamingBoxBody = Box::pin(FlushBeforeTerminalError::new(timed));
            (held, pump)
        };
        ProxyBody::streaming(held).with_client_grpc_deadline_state(state, pump)
    } else {
        wrap_idle_read_timeout_and_error_hold(body, read_timeout_ms)
    }
}

/// Size-limited coalescing HTTP/2 streaming body with hop-by-hop trailer
/// stripping. Used by the gRPC streaming response path when
/// `max_response_body_size_bytes > 0` to enforce the operator's size cap on
/// streaming gRPC responses.
pub(crate) fn size_limited_coalescing_h2_body_strip_hop_by_hop_trailers(
    body: Incoming,
    max_bytes: usize,
    content_length: Option<u64>,
    coalesce_target: usize,
    read_timeout_ms: u64,
    total_deadline: Option<ClientGrpcResponseDeadline>,
    trailer_governor: Option<crate::proxy::headers::StreamingResponseTrailerGovernor>,
) -> ProxyBody {
    // See `coalescing_h2_body_strip_hop_by_hop_trailers` for the two
    // mutually-exclusive deadline regimes (issue #1649). Either wraps the
    // coalescer so a per-frame idle deadline never fires while a buffered
    // sub-target frame is waiting on a slow downstream client.
    size_limited_coalescing_h2_body_strip_hop_by_hop_trailers_with_flush(
        body,
        max_bytes,
        content_length,
        coalesce_target,
        read_timeout_ms,
        total_deadline,
        trailer_governor,
        None,
    )
}

/// [`size_limited_coalescing_h2_body_strip_hop_by_hop_trailers`] with a
/// `FERRUM_RESPONSE_COALESCE_FLUSH_MS` window (see
/// [`coalescing_h2_body_strip_hop_by_hop_trailers_with_flush`]).
#[allow(clippy::too_many_arguments)]
pub(crate) fn size_limited_coalescing_h2_body_strip_hop_by_hop_trailers_with_flush(
    body: Incoming,
    max_bytes: usize,
    content_length: Option<u64>,
    coalesce_target: usize,
    read_timeout_ms: u64,
    total_deadline: Option<ClientGrpcResponseDeadline>,
    trailer_governor: Option<crate::proxy::headers::StreamingResponseTrailerGovernor>,
    flush_after: Option<Duration>,
) -> ProxyBody {
    let stripped = StripHopByHopTrailers::with_trailer_governor(body, trailer_governor);
    let limited = SizeLimitedFrameSource::new(stripped, max_bytes);
    let coalescing =
        Coalescing::with_flush_after(limited, coalesce_target, content_length, flush_after);
    wrap_h2_deadline_and_error_hold(coalescing, read_timeout_ms, total_deadline)
}

/// `bench-h1-profile` input boundary for an HTTP/1.x backend body streamed on
/// the `StreamingH2` arm (the direct HTTP/1.1 pool, issue #5588): `0` before
/// the direct adapter, `1` before the coalescer, mirroring the reqwest arm's
/// [`direct_streaming_body`] / [`coalescing_body`]. HTTP/2 backend bodies
/// (`h1_backend == false`) pass through unobserved. Without the feature this
/// is the identity, so default builds construct exactly the same body.
#[cfg(feature = "bench-h1-profile")]
pub(crate) fn observe_h1_backend_input<B>(
    body: B,
    h1_backend: bool,
    boundary: usize,
) -> crate::h1_profile::ObservedBody<B> {
    crate::h1_profile::ObservedBody::new(body, h1_backend.then_some(boundary))
}

#[cfg(not(feature = "bench-h1-profile"))]
#[inline]
pub(crate) fn observe_h1_backend_input<B>(body: B, _h1_backend: bool, _boundary: usize) -> B {
    body
}

/// Direct (non-coalesced) HTTP/2 streaming body wrapped in
/// [`StripHopByHopTrailers`]. Counterpart of
/// [`coalescing_h2_body_strip_hop_by_hop_trailers`] for the gRPC streaming
/// path's `response_buffer_cutoff_bytes == 0 && max_response_body_size_bytes
/// == 0` zero-buffering branch.
///
/// `body` is hyper's `Incoming` in production; tests drive the same chain
/// with a scripted body.
pub(crate) fn direct_streaming_h2_body_strip_hop_by_hop_trailers<B>(
    body: B,
    content_length: Option<u64>,
    read_timeout_ms: u64,
    total_deadline: Option<ClientGrpcResponseDeadline>,
    trailer_governor: Option<crate::proxy::headers::StreamingResponseTrailerGovernor>,
) -> ProxyBody
where
    B: http_body::Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    use http_body_util::BodyExt;

    let direct = DirectH2Body {
        inner: body,
        content_length,
    };
    // The direct path has no coalescing buffer, so the deadline can wrap the
    // direct body directly — `Strip` forwards frames without buffering. Both
    // `TotalDeadlineBody` (absolute client `grpc-timeout`, issue #1649) and
    // `IdleReadTimeoutBody` (per-frame `backend_read_timeout_ms`) already yield
    // `BoxError`, so no `map_err` is needed in those branches. Under a client
    // deadline the idle bound stays armed inside it (issue #7810). The
    // terminal-error flush hold wraps each branch outermost, outside the
    // deadline.
    if let Some(deadline) = total_deadline {
        let state = ClientGrpcDeadlineState::new();
        let (held, pump) = if read_timeout_ms > 0 {
            let idle = IdleReadTimeoutBody::new(direct, read_timeout_ms);
            let (timed, pump) = client_grpc_deadline_body(idle, deadline, None, &state);
            let stripped = StripHopByHopTrailers::with_trailer_governor(timed, trailer_governor);
            let held: StreamingBoxBody = Box::pin(FlushBeforeTerminalError::new(stripped));
            (held, pump)
        } else {
            let (timed, pump) = client_grpc_deadline_body(direct, deadline, None, &state);
            let stripped = StripHopByHopTrailers::with_trailer_governor(timed, trailer_governor);
            let held: StreamingBoxBody = Box::pin(FlushBeforeTerminalError::new(stripped));
            (held, pump)
        };
        ProxyBody::streaming(held).with_client_grpc_deadline_state(state, pump)
    } else if read_timeout_ms > 0 {
        let timed = IdleReadTimeoutBody::new(direct, read_timeout_ms);
        let stripped = StripHopByHopTrailers::with_trailer_governor(timed, trailer_governor);
        ProxyBody::streaming(Box::pin(FlushBeforeTerminalError::new(stripped)))
    } else {
        let stripped = StripHopByHopTrailers::with_trailer_governor(direct, trailer_governor);
        let stripped = stripped.map_err(|e| Box::new(e) as BoxError);
        ProxyBody::streaming(Box::pin(FlushBeforeTerminalError::new(stripped)))
    }
}

/// A body wrapper that filters hop-by-hop response headers out of any
/// [`Frame::trailers`] frames as they pass through. DATA frames pass
/// through unchanged. The predicate is
/// [`crate::proxy::headers::is_backend_response_strip_header`] (RFC 9110
/// §7.6.1 response-direction fields plus Ferrum-owned internal response
/// controls).
///
/// This is intentionally generic over any body whose `Data` is `Bytes` so
/// the same wrapper can be composed over `hyper::body::Incoming`,
/// `DirectH2Body`, or future stream types — there is one strip predicate
/// and one filter implementation, regardless of dispatch path.
///
/// The wrapper preserves the `Frame::trailers` shape even when the strip
/// would leave the trailer map empty, because hyper's HTTP/2 server-side
/// writer still needs the END_STREAM trailers signal. An empty trailer
/// frame is functionally equivalent to "no trailers" on the wire and
/// matches what hyper does when a backend emits an empty trailer frame
/// natively, so this is safe.
pub(crate) struct StripHopByHopTrailers<B> {
    inner: B,
    /// Response-trailer policy boundary for a streaming HTTP/2 response.
    ///
    /// Plain HTTP uses `TrailerSectionKind::PlainResponse`; native gRPC and
    /// translated gRPC-Web install a governor with
    /// `TrailerSectionKind::NativeGrpcTerminal`, which always preserves the
    /// three protocol-reserved status fields and governs the remaining metadata
    /// before the outer gRPC-Web adapter can encode it. `None` keeps paths with
    /// no actionable policy as a pure hop-by-hop filter.
    governor: Option<crate::proxy::headers::StreamingResponseTrailerGovernor>,
}

impl<B> StripHopByHopTrailers<B> {
    /// Same filter, plus the streaming HTTP/2 response-trailer policy
    /// boundary. See [`crate::proxy::headers::StreamingResponseTrailerGovernor`].
    pub(crate) fn with_trailer_governor(
        inner: B,
        governor: Option<crate::proxy::headers::StreamingResponseTrailerGovernor>,
    ) -> Self {
        Self { inner, governor }
    }
}

impl<B> http_body::Body for StripHopByHopTrailers<B>
where
    B: http_body::Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if frame.is_trailers() {
                    let mut trailers = match frame.into_trailers() {
                        Ok(map) => map,
                        // Frame reported `is_trailers()` so this branch is
                        // unreachable; preserve the frame defensively.
                        Err(other) => return Poll::Ready(Some(Ok(other))),
                    };
                    crate::proxy::headers::strip_response_hop_by_hop_trailers(&mut trailers);
                    // Last point on a streaming HTTP/2 relay where the
                    // response-header policy boundary can still bind the
                    // trailer section: the initial HEADERS frame went on the
                    // wire before the first body frame, so `after_proxy`,
                    // sticky-cookie injection, and the gateway's own builder
                    // writes are all already committed. Runs once per response,
                    // on the trailer frame only — DATA frames never reach this
                    // branch — and is skipped entirely (`None`) for every path
                    // that is not a plain streaming HTTP/2 response.
                    if let Some(governor) = this.governor.as_ref() {
                        let removed = governor.reconcile(&mut trailers);
                        if removed > 0 {
                            debug!(
                                removed,
                                "streaming H2: dropped backend trailer fields governed by response header policy"
                            );
                        }
                    }
                    Poll::Ready(Some(Ok(Frame::trailers(trailers))))
                } else {
                    Poll::Ready(Some(Ok(frame)))
                }
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

// `StripHopByHopTrailers<B>` is also a `FrameSource` so it composes
// directly into `Coalescing<S>`. The production wrapper interposes
// `StripHopByHopTrailers<Incoming>` before `Coalescing` on the gRPC
// streaming response path; the test harness composes it over
// `FrameSourceAsBody<MockSource>`. Both satisfy the `B::Error: Error`
// bound (`hyper::Error` and `std::io::Error` respectively), so the
// single generic impl covers both call sites.
impl<B> FrameSource for StripHopByHopTrailers<B>
where
    B: http_body::Body<Data = Bytes> + Unpin,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    fn source_is_end_stream(&self) -> bool {
        http_body::Body::is_end_stream(self)
    }

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        match http_body::Body::poll_frame(self, cx) {
            Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(Box::new(err) as BoxError))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Clamp the H3 coalescer flush interval so a buffered sub-target frame always
/// flushes BEFORE the outer [`IdleReadTimeoutBody`] read deadline could fire.
///
/// `Coalescing` (with `flush_after`) returns `Pending` while holding a sub-target
/// frame awaiting its flush timer; the outer idle timer treats that as a
/// backend-read wait. With `FERRUM_HTTP3_FLUSH_INTERVAL_MICROS` configured
/// at/above `backend_read_timeout_ms`, the deadline could fire before the flush
/// timer releases an already-ready frame, aborting the response as a backend
/// read timeout even though a frame was ready to send (#1940 review). Capping the
/// flush at half the read timeout guarantees the flush wins. `read_timeout_ms == 0`
/// (unbounded) keeps the configured interval; sane configs (e.g. a 2 ms flush vs
/// a 30 s timeout) are unaffected.
///
/// This is kept ALONGSIDE the `H3ReadProgress` epoch reset, not in place of it:
/// the epoch re-arms the deadline when a chunk is RECEIVED, but `Coalescing` can
/// then hold that chunk for up to `flush_after` before yielding it, and no new
/// backend event bumps the epoch during that window — so the clamp is what keeps
/// a late-arriving sub-target frame from being timed out while it sits buffered
/// (#1940 round-5 review).
fn h3_effective_flush_interval(flush_interval: Duration, read_timeout_ms: u64) -> Duration {
    if read_timeout_ms == 0 {
        return flush_interval;
    }
    flush_interval.min(Duration::from_millis(read_timeout_ms) / 2)
}

/// Allocate the [`H3ReadProgress`] shared between `H3FrameSource` and the outer
/// [`IdleReadTimeoutBody`]. `Some` only when a read timeout is configured (and
/// thus an `IdleReadTimeoutBody` actually wraps the body); `None` otherwise,
/// since with no timeout there is no deadline to reset or collapse.
fn h3_read_progress(read_timeout_ms: u64) -> Option<Arc<H3ReadProgress>> {
    (read_timeout_ms > 0).then(|| Arc::new(H3ReadProgress::default()))
}

/// `completeness_content_length` is the backend's declared length, used ONLY by
/// [`H3FrameSource`] to tell a complete body followed by a graceful QUIC close
/// from a truncation. `advertised_content_length` is what the body may expose as
/// an exact `Body::size_hint()`, which hyper turns back into a wire
/// `Content-Length` when the header is absent — so an ordinary streamed response
/// passes `None` there even though the completeness gate still gets the value.
#[allow(clippy::too_many_arguments)]
pub(crate) fn coalescing_h3_body<S>(
    recv_stream: S,
    method: Arc<str>,
    status: u16,
    completeness_content_length: Option<u64>,
    advertised_content_length: Option<u64>,
    coalesce_min_bytes: usize,
    coalesce_max_bytes: usize,
    flush_interval: Duration,
    read_timeout_ms: u64,
    trailer_governor: Option<crate::proxy::headers::StreamingResponseTrailerGovernor>,
) -> ProxyBody
where
    S: H3RecvStream + Send + Unpin + 'static,
{
    let progress = h3_read_progress(read_timeout_ms);
    let source = H3FrameSource::new(
        recv_stream,
        method,
        status,
        completeness_content_length,
        progress.clone(),
    )
    .with_trailer_governor(trailer_governor);
    let buffer_capacity = coalesce_max_bytes.clamp(
        crate::http3::config::H3_COALESCE_MIN_FLOOR,
        crate::http3::config::H3_COALESCE_MAX_CAP,
    );
    let target_bytes =
        coalesce_min_bytes.clamp(crate::http3::config::H3_COALESCE_MIN_FLOOR, buffer_capacity);
    let body = Coalescing::with_flush_after_and_capacity(
        source,
        target_bytes,
        buffer_capacity,
        advertised_content_length,
        Some(h3_effective_flush_interval(flush_interval, read_timeout_ms)),
    );
    wrap_h3_idle_read_timeout_and_error_hold(body, read_timeout_ms, progress)
}

/// Outer wrappers for a committed native-H3 streaming body: the idle read
/// deadline that shares `progress` with the [`H3FrameSource`] (absent when no
/// read timeout is configured), then [`FlushBeforeTerminalError`] around it.
fn wrap_h3_idle_read_timeout_and_error_hold<B>(
    body: B,
    read_timeout_ms: u64,
    progress: Option<Arc<H3ReadProgress>>,
) -> ProxyBody
where
    B: http_body::Body<Data = Bytes, Error = BoxError> + Send + Unpin + 'static,
{
    match progress {
        Some(p) => {
            let timed = IdleReadTimeoutBody::with_progress(body, read_timeout_ms, Some(p));
            ProxyBody::streaming(Box::pin(FlushBeforeTerminalError::new(timed)))
        }
        None => ProxyBody::streaming(Box::pin(FlushBeforeTerminalError::new(body))),
    }
}

/// `completeness_content_length` is the backend's declared length, used ONLY by
/// [`H3FrameSource`] to tell a complete body followed by a graceful QUIC close
/// from a truncation. `advertised_content_length` is what the body may expose as
/// an exact `Body::size_hint()`, which hyper turns back into a wire
/// `Content-Length` when the header is absent — so an ordinary streamed response
/// passes `None` there even though the completeness gate still gets the value.
#[allow(clippy::too_many_arguments)]
pub(crate) fn size_limited_streaming_h3_body(
    recv_stream: crate::http3::client::H3RequestStream,
    max_bytes: usize,
    method: Arc<str>,
    status: u16,
    completeness_content_length: Option<u64>,
    advertised_content_length: Option<u64>,
    coalesce_min_bytes: usize,
    coalesce_max_bytes: usize,
    flush_interval: Duration,
    read_timeout_ms: u64,
    trailer_governor: Option<crate::proxy::headers::StreamingResponseTrailerGovernor>,
) -> ProxyBody {
    let progress = h3_read_progress(read_timeout_ms);
    let source = H3FrameSource::new(
        recv_stream,
        method,
        status,
        completeness_content_length,
        progress.clone(),
    )
    .with_trailer_governor(trailer_governor);
    let limited = SizeLimitedFrameSource::new(source, max_bytes);
    let buffer_capacity = coalesce_max_bytes.clamp(
        crate::http3::config::H3_COALESCE_MIN_FLOOR,
        crate::http3::config::H3_COALESCE_MAX_CAP,
    );
    let target_bytes =
        coalesce_min_bytes.clamp(crate::http3::config::H3_COALESCE_MIN_FLOOR, buffer_capacity);
    let body = Coalescing::with_flush_after_and_capacity(
        limited,
        target_bytes,
        buffer_capacity,
        advertised_content_length,
        Some(h3_effective_flush_interval(flush_interval, read_timeout_ms)),
    );
    wrap_h3_idle_read_timeout_and_error_hold(body, read_timeout_ms, progress)
}

/// `completeness_content_length` is the backend's declared length, used ONLY by
/// [`H3FrameSource`] to tell a complete body followed by a graceful QUIC close
/// from a truncation. `advertised_content_length` is what the body may expose as
/// an exact `Body::size_hint()`, which hyper turns back into a wire
/// `Content-Length` when the header is absent — so an ordinary streamed response
/// passes `None` there even though the completeness gate still gets the value.
#[allow(clippy::too_many_arguments)]
pub(crate) fn direct_streaming_h3_body<S>(
    recv_stream: S,
    method: Arc<str>,
    status: u16,
    completeness_content_length: Option<u64>,
    advertised_content_length: Option<u64>,
    read_timeout_ms: u64,
    trailer_governor: Option<crate::proxy::headers::StreamingResponseTrailerGovernor>,
) -> ProxyBody
where
    S: H3RecvStream + Send + Unpin + 'static,
{
    let progress = h3_read_progress(read_timeout_ms);
    let source = H3FrameSource::new(
        recv_stream,
        method,
        status,
        completeness_content_length,
        progress.clone(),
    )
    .with_trailer_governor(trailer_governor);
    let body = DirectH3Body {
        source,
        content_length: advertised_content_length,
    };
    wrap_h3_idle_read_timeout_and_error_hold(body, read_timeout_ms, progress)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::Stream;
    use futures_util::task::noop_waker;
    use http_body::Body;

    enum MockStep {
        Frame(Result<Frame<Bytes>, BoxError>),
        End,
        Pending,
    }

    struct MockSource {
        steps: VecDeque<MockStep>,
    }

    struct MockPooledBackendLease {
        released: Arc<AtomicBool>,
        retired: Arc<AtomicBool>,
        armed: bool,
    }

    impl MockPooledBackendLease {
        fn new(released: Arc<AtomicBool>, retired: Arc<AtomicBool>) -> Self {
            Self {
                released,
                retired,
                armed: true,
            }
        }
    }

    impl PooledBackendLease for MockPooledBackendLease {
        fn release_on_clean_eof(mut self: Box<Self>) {
            self.released.store(true, Ordering::Release);
            self.armed = false;
        }
    }

    impl Drop for MockPooledBackendLease {
        fn drop(&mut self) {
            if self.armed {
                self.retired.store(true, Ordering::Release);
            }
        }
    }

    impl MockSource {
        fn new(steps: Vec<MockStep>) -> Self {
            Self {
                steps: steps.into(),
            }
        }
    }

    struct DropTrackedPendingBody {
        drops: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Drop for DropTrackedPendingBody {
        fn drop(&mut self) {
            self.drops
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    impl http_body::Body for DropTrackedPendingBody {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Pending
        }
    }

    enum MockH3DataStep {
        Data(Bytes),
        End,
        Pending,
    }

    enum MockH3TrailerStep {
        Trailers(http::HeaderMap),
        End,
        Pending,
        PendingWithBuffered(http::HeaderMap),
    }

    struct MockH3RecvStream {
        data_steps: VecDeque<MockH3DataStep>,
        trailer_steps: VecDeque<MockH3TrailerStep>,
        buffered_trailers: Option<http::HeaderMap>,
    }

    impl MockH3RecvStream {
        fn new(data_steps: Vec<MockH3DataStep>, trailer_steps: Vec<MockH3TrailerStep>) -> Self {
            Self {
                data_steps: data_steps.into(),
                trailer_steps: trailer_steps.into(),
                buffered_trailers: None,
            }
        }
    }

    impl H3RecvStream for MockH3RecvStream {
        fn poll_recv_data_bytes(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<Option<Bytes>, BoxError>> {
            match self
                .get_mut()
                .data_steps
                .pop_front()
                .unwrap_or(MockH3DataStep::End)
            {
                MockH3DataStep::Data(bytes) => Poll::Ready(Ok(Some(bytes))),
                MockH3DataStep::End => Poll::Ready(Ok(None)),
                MockH3DataStep::Pending => Poll::Pending,
            }
        }

        fn poll_recv_trailers_map(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<Option<http::HeaderMap>, BoxError>> {
            let this = self.get_mut();
            match this
                .trailer_steps
                .pop_front()
                .unwrap_or(MockH3TrailerStep::End)
            {
                MockH3TrailerStep::Trailers(trailers) => Poll::Ready(Ok(Some(trailers))),
                MockH3TrailerStep::End => Poll::Ready(Ok(None)),
                MockH3TrailerStep::Pending => Poll::Pending,
                MockH3TrailerStep::PendingWithBuffered(trailers) => {
                    this.buffered_trailers = Some(trailers);
                    Poll::Pending
                }
            }
        }

        fn peek_recv_trailers_map(&self) -> Result<Option<http::HeaderMap>, BoxError> {
            Ok(self.buffered_trailers.clone())
        }
    }

    impl FrameSource for MockSource {
        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            match self.get_mut().steps.pop_front().unwrap_or(MockStep::End) {
                MockStep::Frame(frame) => Poll::Ready(Some(frame)),
                MockStep::End => Poll::Ready(None),
                MockStep::Pending => Poll::Pending,
            }
        }
    }

    impl Stream for MockSource {
        type Item = Result<Frame<Bytes>, BoxError>;

        fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            match self.get_mut().steps.pop_front().unwrap_or(MockStep::End) {
                MockStep::Frame(frame) => Poll::Ready(Some(frame)),
                MockStep::End => Poll::Ready(None),
                MockStep::Pending => Poll::Pending,
            }
        }
    }

    #[rustfmt::skip]
    fn poll_all<B: http_body::Body<Data = Bytes, Error = BoxError> + Unpin>(body: &mut B) -> Vec<Result<Frame<Bytes>, BoxError>> {
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut frames = Vec::new();
        while let Poll::Ready(Some(frame)) = Pin::new(&mut *body).poll_frame(&mut cx) {
            frames.push(frame);
        }
        frames
    }

    #[rustfmt::skip]
    fn poll_source<S: FrameSource + Unpin>(
        source: &mut S,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        Pin::new(source).poll_frame(&mut cx)
    }

    #[test]
    fn reqwest_frame_source_forwards_data_trailer_and_end() {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());

        let mut source = ReqwestFrameSource {
            inner: MockSource::new(vec![
                MockStep::Frame(Ok(Frame::data(Bytes::from("hello")))),
                MockStep::Frame(Ok(Frame::trailers(trailers))),
                MockStep::End,
            ]),
        };

        match poll_source(&mut source) {
            Poll::Ready(Some(Ok(frame))) => {
                assert_eq!(frame.data_ref().unwrap().as_ref(), b"hello");
            }
            other => panic!("expected first data frame, got {other:?}"),
        }

        match poll_source(&mut source) {
            Poll::Ready(Some(Ok(frame))) => {
                let trailers = frame.trailers_ref().expect("expected trailers frame");
                assert_eq!(trailers.get("grpc-status").unwrap(), "0");
            }
            other => panic!("expected trailer frame, got {other:?}"),
        }

        assert!(matches!(poll_source(&mut source), Poll::Ready(None)));
    }

    #[test]
    fn size_limited_frame_source_errors_before_forwarding_oversized_frame() {
        let mut source = SizeLimitedFrameSource::new(
            MockSource::new(vec![
                MockStep::Frame(Ok(Frame::data(Bytes::from_static(b"1234")))),
                MockStep::Frame(Ok(Frame::data(Bytes::from_static(b"5678")))),
                MockStep::End,
            ]),
            6,
        );

        match poll_source(&mut source) {
            Poll::Ready(Some(Ok(frame))) => {
                assert_eq!(frame.data_ref().unwrap().as_ref(), b"1234");
            }
            other => panic!("expected first frame within limit, got {other:?}"),
        }

        match poll_source(&mut source) {
            Poll::Ready(Some(Err(err))) => {
                assert_eq!(err.to_string(), "response body exceeds maximum size");
            }
            other => panic!("expected size-limit error before oversized frame, got {other:?}"),
        }
    }

    #[test]
    fn coalescing_preserves_initial_end_stream_through_size_limit() {
        struct EndedSource;
        impl FrameSource for EndedSource {
            fn source_is_end_stream(&self) -> bool {
                true
            }

            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
                panic!("initial end-stream inspection must not poll the source");
            }
        }

        let body = Coalescing::new(SizeLimitedFrameSource::new(EndedSource, 1024), 128, None);
        assert!(http_body::Body::is_end_stream(&body));
        let unknown = Coalescing::new(MockSource::new(vec![MockStep::Pending]), 128, Some(0));
        assert!(!http_body::Body::is_end_stream(&unknown));
    }

    #[test]
    fn coalescing_buffer_fills_to_threshold() {
        let mut body = Coalescing::new(
            MockSource::new(vec![
                MockStep::Frame(Ok(Frame::data(Bytes::from(vec![1u8; 4])))),
                MockStep::Frame(Ok(Frame::data(Bytes::from(vec![2u8; 4])))),
                MockStep::Frame(Ok(Frame::data(Bytes::from(vec![3u8; 4])))),
                MockStep::End,
            ]),
            10,
            None,
        );

        let frames = poll_all(&mut body);
        assert_eq!(frames.len(), 1);
        let first = frames[0].as_ref().unwrap().data_ref().unwrap().len();
        assert_eq!(first, 12);
        assert!(first >= 10);
    }

    /// Issue #5588: with no window the adapter emits a short chunk the moment
    /// the source has nothing more ready, so a backend leg that yields one
    /// frame per read can never reach the coalescing target. This is the
    /// shipped default — it never holds a delivered byte — and the test exists
    /// so a change to that trade-off is deliberate rather than incidental.
    #[test]
    fn coalescing_without_flush_window_flushes_on_first_pending() {
        let mut body = Coalescing::new(
            MockSource::new(vec![
                MockStep::Frame(Ok(Frame::data(Bytes::from(vec![1u8; 4])))),
                MockStep::Pending,
                MockStep::Frame(Ok(Frame::data(Bytes::from(vec![2u8; 4])))),
                MockStep::End,
            ]),
            // Far above the 8 bytes the source will ever produce, so any flush
            // here is the Pending path rather than the target being met.
            64,
            None,
        );

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        match Pin::new(&mut body).poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                assert_eq!(
                    frame.data_ref().expect("data frame").len(),
                    4,
                    "the first frame is flushed alone when the source parks"
                );
            }
            other => panic!("expected an early flush on Pending, got {other:?}"),
        }
    }

    /// Issue #5588: a configured window makes the adapter hold a short buffer
    /// across a `Pending` and aggregate the next frame, which is what lets it
    /// reach the coalescing target on a backend leg that delivers one frame at
    /// a time. Time is paused, so the window never elapses during the test and
    /// the aggregation is what is being observed, not a timer race.
    #[tokio::test(start_paused = true)]
    async fn coalescing_with_flush_window_aggregates_across_a_pending() {
        let mut body = Coalescing::with_flush_after(
            MockSource::new(vec![
                MockStep::Frame(Ok(Frame::data(Bytes::from(vec![1u8; 4])))),
                MockStep::Pending,
                MockStep::Frame(Ok(Frame::data(Bytes::from(vec![2u8; 4])))),
                MockStep::End,
            ]),
            // Reached only by combining both frames.
            6,
            None,
            Some(Duration::from_secs(30)),
        );

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(
            matches!(Pin::new(&mut body).poll_frame(&mut cx), Poll::Pending),
            "a buffered short chunk must be held while the window is open"
        );
        match Pin::new(&mut body).poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                assert_eq!(
                    frame.data_ref().expect("data frame").len(),
                    8,
                    "both frames must be delivered as one aggregated chunk"
                );
            }
            other => panic!("expected one aggregated chunk, got {other:?}"),
        }
    }

    #[test]
    fn coalescing_trailer_with_buffered_data_flushes_data_first() {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());

        let mut body = Coalescing::new(
            MockSource::new(vec![
                MockStep::Frame(Ok(Frame::data(Bytes::from("hello")))),
                MockStep::Frame(Ok(Frame::trailers(trailers))),
                MockStep::End,
            ]),
            100,
            None,
        );

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let first = match Pin::new(&mut body).poll_frame(&mut cx) {
            Poll::Ready(Some(frame)) => frame,
            other => panic!("expected buffered data first, got {other:?}"),
        };
        assert!(
            !body.is_end_stream(),
            "a stashed terminal frame must still be delivered"
        );
        let mut frames = vec![first];
        frames.extend(poll_all(&mut body));
        assert_eq!(frames.len(), 2);
        assert!(frames[0].as_ref().unwrap().data_ref().is_some());
        let trailer_map = frames[1]
            .as_ref()
            .unwrap()
            .trailers_ref()
            .expect("expected trailer frame");
        assert_eq!(trailer_map.get("grpc-status").unwrap(), "0");
    }

    #[test]
    fn coalescing_trailer_with_empty_buffer_emits_immediately() {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());

        let mut body = Coalescing::new(
            MockSource::new(vec![
                MockStep::Frame(Ok(Frame::trailers(trailers))),
                MockStep::End,
            ]),
            100,
            None,
        );

        let frames = poll_all(&mut body);
        assert_eq!(frames.len(), 1);
        assert!(frames[0].as_ref().unwrap().trailers_ref().is_some());
    }

    #[test]
    fn coalescing_error_with_buffered_data_flushes_data_first() {
        let err = std::io::Error::other("backend reset");
        let mut body = Coalescing::new(
            MockSource::new(vec![
                MockStep::Frame(Ok(Frame::data(Bytes::from("hello")))),
                MockStep::Frame(Err(Box::new(err))),
            ]),
            100,
            None,
        );

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let first = match Pin::new(&mut body).poll_frame(&mut cx) {
            Poll::Ready(Some(frame)) => frame,
            other => panic!("expected buffered data first, got {other:?}"),
        };
        assert!(
            !body.is_end_stream(),
            "a stashed terminal frame must still be delivered"
        );
        let mut frames = vec![first];
        frames.extend(poll_all(&mut body));
        assert_eq!(frames.len(), 2);
        assert_eq!(
            frames[0].as_ref().unwrap().data_ref().unwrap().as_ref(),
            b"hello"
        );
        let err = frames[1].as_ref().expect_err("expected stashed error");
        assert_eq!(err.to_string(), "backend reset");
    }

    #[test]
    fn coalescing_end_of_stream_flushes_partial_buffer() {
        let mut body = Coalescing::new(
            MockSource::new(vec![
                MockStep::Frame(Ok(Frame::data(Bytes::from("partial")))),
                MockStep::End,
            ]),
            1_000,
            None,
        );

        let frames = poll_all(&mut body);
        assert_eq!(frames.len(), 1);
        assert_eq!(
            frames[0].as_ref().unwrap().data_ref().unwrap().as_ref(),
            b"partial"
        );
    }

    #[test]
    fn pooled_backend_lease_releases_on_terminal_coalesced_frame_without_extra_eof_poll() {
        let released = Arc::new(AtomicBool::new(false));
        let retired = Arc::new(AtomicBool::new(false));
        let inner = Coalescing::new(
            MockSource::new(vec![
                MockStep::Frame(Ok(Frame::data(Bytes::from_static(b"tail")))),
                MockStep::End,
            ]),
            1_000,
            None,
        );
        let lease = MockPooledBackendLease::new(Arc::clone(&released), Arc::clone(&retired));
        let mut body =
            ProxyBody::streaming(Box::pin(inner)).with_pooled_backend_lease(Box::new(lease));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        match Pin::new(&mut body).poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                assert_eq!(frame.data_ref().unwrap().as_ref(), b"tail");
            }
            other => panic!("expected terminal buffered frame, got {other:?}"),
        }

        assert!(body.is_end_stream());
        assert!(released.load(Ordering::Acquire));
        assert!(!retired.load(Ordering::Acquire));

        // Deliberately do not poll `Ready(None)`: this is the exact hyper
        // behavior that previously retired a fully drained Unix H1 carrier.
        drop(body);
        assert!(!retired.load(Ordering::Acquire));
    }

    #[test]
    fn pooled_backend_lease_retires_when_dropped_after_non_terminal_frame() {
        let released = Arc::new(AtomicBool::new(false));
        let retired = Arc::new(AtomicBool::new(false));
        let inner = Coalescing::new(
            MockSource::new(vec![
                MockStep::Frame(Ok(Frame::data(Bytes::from_static(b"chunk")))),
                MockStep::End,
            ]),
            1,
            None,
        );
        let lease = MockPooledBackendLease::new(Arc::clone(&released), Arc::clone(&retired));
        let mut body =
            ProxyBody::streaming(Box::pin(inner)).with_pooled_backend_lease(Box::new(lease));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(Some(Ok(_)))
        ));
        assert!(!body.is_end_stream());
        assert!(!released.load(Ordering::Acquire));

        drop(body);
        assert!(retired.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn coalescing_flush_after_waits_for_timer() {
        let mut body = std::pin::pin!(Coalescing::with_flush_after(
            MockSource::new(vec![
                MockStep::Frame(Ok(Frame::data(Bytes::from("tail")))),
                MockStep::Pending,
            ]),
            1_000,
            None,
            Some(Duration::from_millis(2)),
        ));

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        assert!(matches!(body.as_mut().poll_frame(&mut cx), Poll::Pending));

        tokio::time::sleep(Duration::from_millis(5)).await;

        match body.as_mut().poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                assert_eq!(frame.data_ref().unwrap().as_ref(), b"tail");
            }
            other => panic!("expected timer-driven flush, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn coalescing_flush_timer_rearms_after_expiry() {
        // Simulate: frame A arrives (timer armed), timer fires, buffer flushed,
        // then frames B+C arrive into a non-empty buffer. The timer must be
        // re-armed after the first flush so B+C are flushed by the timer
        // rather than sitting in the buffer indefinitely.
        let mut body = std::pin::pin!(Coalescing::with_flush_after(
            MockSource::new(vec![
                // Phase 1: single frame, then source stalls.
                MockStep::Frame(Ok(Frame::data(Bytes::from("aaa")))),
                MockStep::Pending,
                // Phase 2: two frames in rapid succession, then source stalls.
                MockStep::Frame(Ok(Frame::data(Bytes::from("bbb")))),
                MockStep::Frame(Ok(Frame::data(Bytes::from("ccc")))),
                MockStep::Pending,
            ]),
            1_000, // high threshold — never hit by these small frames
            None,
            Some(Duration::from_millis(2)),
        ));

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        // Phase 1: poll buffers "aaa", returns Pending (timer not yet expired).
        assert!(matches!(body.as_mut().poll_frame(&mut cx), Poll::Pending));

        // Let the timer fire.
        tokio::time::sleep(Duration::from_millis(5)).await;

        // Timer-driven flush of "aaa".
        match body.as_mut().poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                assert_eq!(frame.data_ref().unwrap().as_ref(), b"aaa");
            }
            other => panic!("expected timer-driven flush of phase-1 data, got {other:?}"),
        }

        // Phase 2: next poll picks up "bbb" and "ccc", then source stalls.
        // Timer must be re-armed for this new batch.
        assert!(matches!(body.as_mut().poll_frame(&mut cx), Poll::Pending));

        // Let the re-armed timer fire.
        tokio::time::sleep(Duration::from_millis(5)).await;

        // Timer-driven flush of "bbb"+"ccc".
        match body.as_mut().poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                assert_eq!(frame.data_ref().unwrap().as_ref(), b"bbbccc");
            }
            other => panic!("expected timer-driven flush of phase-2 data, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn coalescing_empty_frame_does_not_stale_arm_flush_timer() {
        let mut body = std::pin::pin!(Coalescing::with_flush_after(
            MockSource::new(vec![
                MockStep::Frame(Ok(Frame::data(Bytes::new()))),
                MockStep::Pending,
                MockStep::Frame(Ok(Frame::data(Bytes::from("real")))),
                MockStep::Pending,
            ]),
            1_000,
            None,
            Some(Duration::from_millis(2)),
        ));

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        assert!(matches!(body.as_mut().poll_frame(&mut cx), Poll::Pending));
        tokio::time::sleep(Duration::from_millis(5)).await;

        assert!(
            matches!(body.as_mut().poll_frame(&mut cx), Poll::Pending),
            "real data after an empty frame must arm a fresh timer instead of inheriting the stale one"
        );

        tokio::time::sleep(Duration::from_millis(5)).await;
        match body.as_mut().poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                assert_eq!(frame.data_ref().unwrap().as_ref(), b"real");
            }
            other => panic!("expected timer-driven flush of real data, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn coalescing_append_to_unarmed_non_empty_buffer_arms_flush_timer() {
        let mut body = Box::pin(Coalescing::with_flush_after(
            MockSource::new(vec![MockStep::Pending]),
            1_000,
            None,
            Some(Duration::from_millis(2)),
        ));

        // Hold one frame, then clear the armed flag by hand: this is the state
        // a fired-but-unflushed timer leaves behind while data is still held.
        body.buffer_data(Bytes::from_static(b"stashed-"));
        body.flush_timer_armed = false;
        assert!(!body.buffer.is_empty());
        assert_eq!(body.buffer_state_name(), "single");

        body.buffer_data(Bytes::from_static(b"tail"));
        assert!(body.flush_timer_armed);
        assert_eq!(
            body.buffer_state_name(),
            "merged",
            "a second frame must allocate the aggregation buffer"
        );

        tokio::time::sleep(Duration::from_millis(5)).await;

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        match body.as_mut().poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                assert_eq!(frame.data_ref().unwrap().as_ref(), b"stashed-tail");
            }
            other => panic!("expected timer-driven flush from rearmed buffer, got {other:?}"),
        }
    }

    #[test]
    fn into_tracked_swaps_stream_kind_to_tracked_and_drives_metrics() {
        use std::time::Instant;

        // Build a streaming ProxyBody from a coalescing source over the
        // shared MockSource — this is the same path the production
        // reqwest dispatch takes (`coalescing_body` → `Coalescing<S>`).
        let mock = MockSource::new(vec![
            MockStep::Frame(Ok(Frame::data(Bytes::from("alpha")))),
            MockStep::Frame(Ok(Frame::data(Bytes::from("beta")))),
            MockStep::End,
        ]);
        let inner = Coalescing::new(mock, COALESCE_TARGET, None);
        let base = ProxyBody::streaming(Box::pin(inner));
        assert!(matches!(base.kind, ProxyBodyKind::Stream(_)));

        let baseline = Instant::now();
        let (mut tracked, metrics) = base.into_tracked(baseline);

        // Kind transitioned Stream → Tracked.
        assert!(matches!(tracked.kind, ProxyBodyKind::Tracked(_)));

        // Drive the body to completion via repeated polls.
        let mut frames: Vec<Bytes> = Vec::new();
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        loop {
            match Pin::new(&mut tracked).poll_frame(&mut cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    if let Some(data) = frame.data_ref() {
                        frames.push(data.clone());
                    }
                }
                Poll::Ready(Some(Err(e))) => panic!("unexpected error: {e:?}"),
                Poll::Ready(None) => break,
                Poll::Pending => panic!("MockSource never returns Pending here"),
            }
        }

        // Coalescer batched both data frames into a single buffered output.
        assert_eq!(frames.len(), 1, "coalescer should fold both frames");
        assert_eq!(&frames[0][..], b"alphabeta");

        // Metrics observed completion via TrackedBody's poll_frame.
        assert!(metrics.completed());
        assert!(metrics.last_frame_elapsed_ms().is_some());
    }

    #[test]
    fn into_tracked_on_already_tracked_body_is_noop() {
        use std::time::Instant;

        // First wrap: Stream → Tracked drives the original metrics.
        let mock = MockSource::new(vec![MockStep::End]);
        let inner = Coalescing::new(mock, COALESCE_TARGET, None);
        let base = ProxyBody::streaming(Box::pin(inner));

        let baseline_a = Instant::now();
        let (tracked, metrics_a) = base.into_tracked(baseline_a);
        assert!(matches!(tracked.kind, ProxyBodyKind::Tracked(_)));

        // Second wrap: Tracked → Tracked must be a no-op. The kind stays
        // `Tracked` (the inner `TrackedBody` keeps reporting into
        // `metrics_a`); the freshly-allocated `metrics_b` is inert.
        let baseline_b = Instant::now();
        let (rewrapped, metrics_b) = tracked.into_tracked(baseline_b);
        assert!(matches!(rewrapped.kind, ProxyBodyKind::Tracked(_)));
        assert!(!Arc::ptr_eq(&metrics_a, &metrics_b));
        assert_eq!(Arc::strong_count(&metrics_b), 1);
    }

    #[test]
    fn h3_frame_source_transitions_from_data_to_trailers_to_done() {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());

        let mut source = H3FrameSource::new(
            MockH3RecvStream::new(
                vec![
                    MockH3DataStep::Pending,
                    MockH3DataStep::Data(Bytes::from("chunk")),
                    MockH3DataStep::End,
                ],
                vec![
                    MockH3TrailerStep::Pending,
                    MockH3TrailerStep::Trailers(trailers),
                ],
            ),
            Arc::from("GET"),
            200,
            None,
            None,
        );

        assert!(matches!(poll_source(&mut source), Poll::Pending));
        assert!(!source.is_done());

        match poll_source(&mut source) {
            Poll::Ready(Some(Ok(frame))) => {
                assert_eq!(frame.data_ref().unwrap().as_ref(), b"chunk");
                assert!(!source.is_done());
            }
            other => panic!("expected first data frame, got {other:?}"),
        }

        assert!(matches!(poll_source(&mut source), Poll::Pending));
        assert!(!source.is_done());

        match poll_source(&mut source) {
            Poll::Ready(Some(Ok(frame))) => {
                let trailers = frame.trailers_ref().expect("expected trailers frame");
                assert_eq!(trailers.get("grpc-status").unwrap(), "0");
                assert!(source.is_done());
            }
            other => panic!("expected trailer frame, got {other:?}"),
        }

        assert!(matches!(poll_source(&mut source), Poll::Ready(None)));
    }

    #[test]
    fn h3_frame_source_strips_hop_by_hop_trailers_and_preserves_frame() {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());
        trailers.insert("x-custom-trailer", "ok".parse().unwrap());
        trailers.insert("connection", "close".parse().unwrap());
        trailers.insert("keep-alive", "timeout=5".parse().unwrap());
        trailers.insert(
            "proxy-authenticate",
            "Basic realm=internal".parse().unwrap(),
        );
        trailers.insert("transfer-encoding", "chunked".parse().unwrap());

        let mut source = H3FrameSource::new(
            MockH3RecvStream::new(
                vec![MockH3DataStep::End],
                vec![MockH3TrailerStep::Trailers(trailers)],
            ),
            Arc::from("GET"),
            200,
            None,
            None,
        );

        match poll_source(&mut source) {
            Poll::Ready(Some(Ok(frame))) => {
                let trailers = frame.trailers_ref().expect("expected trailers frame");
                assert_eq!(trailers.get("grpc-status").unwrap(), "0");
                assert_eq!(trailers.get("x-custom-trailer").unwrap(), "ok");
                for hop_by_hop in [
                    "connection",
                    "keep-alive",
                    "proxy-authenticate",
                    "transfer-encoding",
                ] {
                    assert!(
                        trailers.get(hop_by_hop).is_none(),
                        "hop-by-hop H3 trailer `{hop_by_hop}` must be stripped",
                    );
                }
                assert!(source.is_done());
            }
            other => panic!("expected stripped trailer frame, got {other:?}"),
        }
    }

    #[test]
    fn h3_frame_source_emits_empty_trailer_frame_when_all_hop_by_hop() {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("connection", "close".parse().unwrap());
        trailers.insert("keep-alive", "timeout=5".parse().unwrap());

        let mut source = H3FrameSource::new(
            MockH3RecvStream::new(
                vec![MockH3DataStep::End],
                vec![MockH3TrailerStep::Trailers(trailers)],
            ),
            Arc::from("GET"),
            200,
            None,
            None,
        );

        match poll_source(&mut source) {
            Poll::Ready(Some(Ok(frame))) => {
                let trailers = frame.trailers_ref().expect("expected trailers frame");
                assert!(trailers.is_empty(), "all hop-by-hop trailers stripped");
            }
            other => panic!("expected empty trailer frame, got {other:?}"),
        }
    }

    #[test]
    fn h3_frame_source_bumps_progress_and_flags_trailer_phase_on_fin() {
        // Each DATA chunk bumps `epoch` (so a buffered chunk resets the outer
        // inactivity clock), and a clean FIN bumps `epoch` AND sets
        // `trailer_phase` (so the outer re-arms a fresh trailer budget and a fired
        // deadline then collapses to a clean EOS). An available trailer is still
        // delivered (polled before any collapse).
        let progress = Arc::new(H3ReadProgress::default());
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-trace", "abc".parse().unwrap());
        let mut source = H3FrameSource::new(
            MockH3RecvStream::new(
                vec![
                    MockH3DataStep::Data(Bytes::from("body")),
                    MockH3DataStep::End,
                ],
                vec![
                    MockH3TrailerStep::Pending,
                    MockH3TrailerStep::Trailers(trailers),
                ],
            ),
            Arc::from("GET"),
            200,
            Some(4),
            Some(Arc::clone(&progress)),
        );

        // DATA frame: bumps epoch, still in the DATA phase (no collapse flag).
        match poll_source(&mut source) {
            Poll::Ready(Some(Ok(frame))) => {
                assert_eq!(frame.data_ref().unwrap().as_ref(), b"body");
            }
            other => panic!("expected data frame, got {other:?}"),
        }
        assert_eq!(
            progress.epoch.load(Ordering::Acquire),
            1,
            "a DATA chunk must bump the progress epoch",
        );
        assert!(
            !progress.trailer_phase.load(Ordering::Acquire),
            "DATA phase must not flag trailer-collapse",
        );

        // recv_data End → Trailers: FIN bumps epoch AND sets trailer_phase.
        assert!(matches!(poll_source(&mut source), Poll::Pending));
        assert_eq!(
            progress.epoch.load(Ordering::Acquire),
            2,
            "FIN must bump the progress epoch (re-arm the trailer budget)",
        );
        assert!(
            progress.trailer_phase.load(Ordering::Acquire),
            "a clean FIN must flag the trailer phase for collapse-on-timeout",
        );

        // The now-available trailer frame is delivered, never dropped.
        match poll_source(&mut source) {
            Poll::Ready(Some(Ok(frame))) => {
                let t = frame.trailers_ref().expect("trailer frame");
                assert_eq!(t.get("x-trace").unwrap(), "abc");
            }
            other => panic!("expected trailer frame, got {other:?}"),
        }
        assert!(source.is_done());
    }

    #[test]
    fn h3_frame_source_reuses_governed_peek_when_delayed_fin_arrives() {
        let progress = Arc::new(H3ReadProgress::default());
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-trace", "abc".parse().unwrap());
        trailers.insert("transfer-encoding", "chunked".parse().unwrap());
        let authoritative = trailers.clone();
        let mut source = H3FrameSource::new(
            MockH3RecvStream::new(
                vec![MockH3DataStep::End],
                vec![
                    MockH3TrailerStep::PendingWithBuffered(trailers),
                    MockH3TrailerStep::Trailers(authoritative),
                ],
            ),
            Arc::from("GET"),
            200,
            None,
            Some(Arc::clone(&progress)),
        );

        // The first trailer poll peeks the fully decoded map while h3 is still
        // withholding it for the delayed stream FIN. The stored snapshot is
        // already stripped and governed.
        assert!(matches!(poll_source(&mut source), Poll::Pending));
        {
            let slot = progress
                .pending_trailers
                .lock()
                .expect("pending trailer slot");
            let peeked = slot.as_ref().expect("peeked trailer snapshot");
            assert_eq!(peeked.get("x-trace").unwrap(), "abc");
            assert!(peeked.get("transfer-encoding").is_none());
        }

        // FIN makes the authoritative map available. The source must consume
        // the already-safe snapshot instead of governing the same block again.
        match poll_source(&mut source) {
            Poll::Ready(Some(Ok(frame))) => {
                let emitted = frame.trailers_ref().expect("trailer frame");
                assert_eq!(emitted.get("x-trace").unwrap(), "abc");
                assert!(emitted.get("transfer-encoding").is_none());
            }
            other => panic!("expected delayed-FIN trailer frame, got {other:?}"),
        }
        assert!(
            progress.take_pending_trailers().is_none(),
            "the governed peek must be consumed when the authoritative frame arrives",
        );
        assert!(source.is_done());
    }

    #[test]
    fn h3_frame_source_truncated_fin_surfaces_error() {
        // A backend that declares Content-Length but FINs early (fewer bytes) is a
        // framing violation: the FIN must surface a backend error (not enter the
        // trailer phase and be laundered into a clean EOS). Native-H3 dispatch
        // accounting is intentionally eager until #1901, so this streaming
        // validation preserves client-visible framing correctness rather than
        // training backend health.
        let progress = Arc::new(H3ReadProgress::default());
        let mut source = H3FrameSource::new(
            MockH3RecvStream::new(
                vec![
                    MockH3DataStep::Data(Bytes::from("body")),
                    MockH3DataStep::End,
                ],
                vec![MockH3TrailerStep::Pending],
            ),
            Arc::from("GET"),
            200,
            Some(8), // declares 8 bytes but only 4 ("body") are sent → truncated
            Some(Arc::clone(&progress)),
        );

        // DATA frame (4 bytes) is delivered, then the FIN surfaces the truncation.
        assert!(matches!(poll_source(&mut source), Poll::Ready(Some(Ok(_)))));
        match poll_source(&mut source) {
            Poll::Ready(Some(Err(e))) => {
                let io = e
                    .downcast_ref::<std::io::Error>()
                    .expect("truncated FIN surfaces an io::Error");
                assert_eq!(io.kind(), std::io::ErrorKind::UnexpectedEof);
            }
            other => panic!("expected truncation error, got {other:?}"),
        }
        // The truncation never enters the trailer phase.
        assert!(
            !progress.trailer_phase.load(Ordering::Acquire),
            "a truncated FIN must surface an error, not flag the trailer phase",
        );
        assert!(source.is_done());
    }

    #[test]
    fn h3_frame_source_fin_delimited_body_flags_trailer_collapse() {
        // A FIN-delimited body (no Content-Length, i.e. chunked/streaming) is
        // COMPLETE once it cleanly FINs, so collapse-on-timeout IS enabled — a
        // subsequent trailer timeout / graceful close forwards the complete
        // response without trailers, matching the buffered drain (#1940 review).
        let progress = Arc::new(H3ReadProgress::default());
        let mut source = H3FrameSource::new(
            MockH3RecvStream::new(
                vec![
                    MockH3DataStep::Data(Bytes::from("body")),
                    MockH3DataStep::End,
                ],
                vec![MockH3TrailerStep::Pending],
            ),
            Arc::from("GET"),
            200,
            None, // no Content-Length → FIN-delimited, complete on FIN
            Some(Arc::clone(&progress)),
        );
        assert!(matches!(poll_source(&mut source), Poll::Ready(Some(Ok(_)))));
        assert!(matches!(poll_source(&mut source), Poll::Pending));
        assert!(
            progress.trailer_phase.load(Ordering::Acquire),
            "a FIN-delimited (no Content-Length) body must enable trailer-collapse",
        );
    }

    #[tokio::test]
    async fn idle_read_timeout_collapses_to_eos_in_trailer_phase() {
        // With `trailer_phase` set (H3 body complete, only an optional trailer
        // still pending), a fired read deadline COLLAPSES to a clean EOS instead
        // of erroring — parity with the buffered drain's trailer-timeout collapse.
        let progress = Arc::new(H3ReadProgress::default());
        progress.enter_trailer_phase(); // body complete, only trailers pending
        let inner = Coalescing::new(
            MockSource::new(vec![
                MockStep::Pending,
                MockStep::Pending,
                MockStep::Pending,
            ]),
            100,
            None,
        );
        let mut body = IdleReadTimeoutBody::with_progress(inner, 1, Some(Arc::clone(&progress)));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Pending
        ));
        // Real-time margin; Tokio timers never fire early (no `test-util`).
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(None)
        ));
        assert!(
            body.is_end_stream(),
            "collapsed trailer-timeout EOF must report terminal state"
        );
        assert_eq!(body.size_hint().exact(), Some(0));
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(None)
        ));
    }

    #[tokio::test]
    async fn idle_read_timeout_forwards_buffered_h3_trailers_before_delayed_fin() {
        let progress = Arc::new(H3ReadProgress::default());
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-trace", "abc".parse().unwrap());
        trailers.insert("transfer-encoding", "chunked".parse().unwrap());

        let source = H3FrameSource::new(
            MockH3RecvStream::new(
                vec![
                    MockH3DataStep::Data(Bytes::from("body")),
                    MockH3DataStep::End,
                ],
                vec![
                    MockH3TrailerStep::PendingWithBuffered(trailers),
                    MockH3TrailerStep::Pending,
                ],
            ),
            Arc::from("GET"),
            200,
            Some(4),
            Some(Arc::clone(&progress)),
        );
        let direct = DirectH3Body {
            source,
            content_length: Some(4),
        };
        let mut body = IdleReadTimeoutBody::with_progress(direct, 1, Some(Arc::clone(&progress)));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        match Pin::new(&mut body).poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                assert_eq!(frame.data_ref().unwrap().as_ref(), b"body");
            }
            other => panic!("expected data frame, got {other:?}"),
        }
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Pending
        ));
        assert!(
            progress.trailer_phase.load(Ordering::Acquire),
            "body FIN must put the source into trailer phase",
        );

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        match Pin::new(&mut body).poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                let trailers = frame.trailers_ref().expect("expected trailer frame");
                assert_eq!(trailers.get("x-trace").unwrap(), "abc");
                assert!(
                    trailers.get("transfer-encoding").is_none(),
                    "hop-by-hop trailers must still be stripped before timeout forwarding",
                );
            }
            other => panic!("expected buffered trailers on timeout, got {other:?}"),
        }
        assert!(body.is_end_stream());
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(None)
        ));
    }

    #[tokio::test]
    async fn idle_read_timeout_errors_on_data_phase_stall() {
        // No trailer phase (a genuine DATA-phase stall, or a non-H3 path) → a
        // fired deadline is a real read-timeout error, not a silent EOS.
        let progress = Arc::new(H3ReadProgress::default()); // trailer_phase = false
        let inner = Coalescing::new(
            MockSource::new(vec![
                MockStep::Pending,
                MockStep::Pending,
                MockStep::Pending,
            ]),
            100,
            None,
        );
        let mut body = IdleReadTimeoutBody::with_progress(inner, 1, Some(Arc::clone(&progress)));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Pending
        ));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let Poll::Ready(Some(Err(e))) = Pin::new(&mut body).poll_frame(&mut cx) else {
            panic!("expected a read-timeout error on a DATA-phase stall");
        };
        let io = e
            .downcast_ref::<std::io::Error>()
            .expect("read timeout must be an io::Error");
        assert_eq!(io.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            body.is_end_stream(),
            "a data-phase read timeout must fuse the body",
        );
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(None)
        ));
    }

    #[tokio::test]
    async fn idle_read_timeout_resets_deadline_on_buffered_backend_progress() {
        // Backend progress the coalescer BUFFERS (no frame yielded) bumps the
        // shared epoch; the wrapper must reset its inactivity deadline so the
        // progress is not misread as a stall (#1940 review). Without the reset, a
        // 30ms deadline would fire at ~40ms despite real progress at ~20ms.
        let progress = Arc::new(H3ReadProgress::default());
        let inner = Coalescing::new(
            MockSource::new(vec![
                MockStep::Pending,
                MockStep::Pending,
                MockStep::Pending,
                MockStep::Pending,
            ]),
            100,
            None,
        );
        let mut body = IdleReadTimeoutBody::with_progress(inner, 30, Some(Arc::clone(&progress)));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        // Arm the 30ms deadline.
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Pending
        ));
        // Backend makes progress (a chunk the coalescer buffered) at ~20ms...
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        progress.record_backend_progress();
        // ...then wait past the ORIGINAL 30ms deadline (now ~40ms total).
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        // The epoch advance reset the deadline, so this is still Pending — NOT a
        // false read-timeout error.
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Pending
        ));
    }

    // ── StripHopByHopTrailers ───────────────────────────────────────────────
    //
    // The wrapper sits between the backend body (`Incoming`, `DirectH2Body`,
    // any `Body<Data = Bytes>`) and the downstream-facing layer (`Coalescing`
    // for the gRPC streaming response, or directly into `ProxyBody` for the
    // small-buffer fast path). It must:
    //
    //   1. Strip RFC 9110 §7.6.1 response-direction hop-by-hop names from
    //      `Frame::trailers` frames as they pass through.
    //   2. Pass DATA frames through unchanged — no copy, no reorder.
    //   3. Preserve legitimate gRPC trailers (`grpc-status`, `grpc-message`,
    //      `grpc-status-details-bin`, custom `x-*` trailers).
    //
    // We exercise it via a small helper that wraps a `MockSource`-backed body.
    // `MockSource` only impls `FrameSource`, not `http_body::Body`, so we use
    // a thin shim that adapts `FrameSource` to `Body`. The shim is local to
    // the test mod — it would be unused in production.

    use std::marker::PhantomData;

    /// Adapter: any `FrameSource` becomes a `Body<Data = Bytes>`. Used by
    /// tests to feed a synthetic frame stream into `StripHopByHopTrailers`
    /// without needing a real `Incoming`. Errors use `std::io::Error` —
    /// `Sized + Error + Send + Sync` — so the wrapper composes with
    /// `Coalescing<S>` via the test-only `FrameSource` impl below.
    struct FrameSourceAsBody<S> {
        inner: S,
        _marker: PhantomData<()>,
    }

    impl<S: FrameSource + Unpin> http_body::Body for FrameSourceAsBody<S> {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            match Pin::new(&mut self.get_mut().inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(_))) => {
                    Poll::Ready(Some(Err(std::io::Error::other("test FrameSource error"))))
                }
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            }
        }
    }

    fn make_strip_wrapper(
        steps: Vec<MockStep>,
    ) -> StripHopByHopTrailers<FrameSourceAsBody<MockSource>> {
        let body = FrameSourceAsBody {
            inner: MockSource::new(steps),
            _marker: PhantomData,
        };
        StripHopByHopTrailers::with_trailer_governor(body, None)
    }

    /// Drive a `Body` to `Ready(None)`, returning the collected frames.
    /// Generic over `Error: Display` so the same helper handles both
    /// `Error = std::io::Error` (the test `FrameSourceAsBody`) and
    /// `Error = BoxError` (the Coalescing wrapper). Errors are recorded as
    /// their `Display` rendering — none of the tests below intentionally
    /// emit errors.
    fn poll_all_strip<B>(body: &mut B) -> Vec<Frame<Bytes>>
    where
        B: http_body::Body<Data = Bytes> + Unpin,
        B::Error: std::fmt::Display,
    {
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut frames = Vec::new();
        loop {
            match Pin::new(&mut *body).poll_frame(&mut cx) {
                Poll::Ready(Some(Ok(frame))) => frames.push(frame),
                Poll::Ready(Some(Err(e))) => panic!("unexpected body error: {e}"),
                Poll::Ready(None) => return frames,
                Poll::Pending => panic!("MockSource never returns Pending here"),
            }
        }
    }

    // --- SyncBody trait-bound assertions -------------------------------------
    //
    // `SyncBody` is `Sync` only through auto-trait derivation from its inner
    // body. This compile-time assertion fails to build if a current call-site
    // type (`SizeLimitedIncoming`, `CountingIncoming`) gains a `!Sync` field,
    // which `reqwest::Body::wrap()` would then refuse.
    fn must_be_sync<T: Sync>() {}
    fn must_be_send<T: Send>() {}

    #[test]
    fn sync_body_preserves_send_sync_for_current_callers() {
        // Both wrapped types must remain `Send + Sync` — they are the only
        // current consumers of `SyncBody::new(...)` (in `into_reqwest_body`).
        must_be_send::<SyncBody<SizeLimitedIncoming>>();
        must_be_sync::<SyncBody<SizeLimitedIncoming>>();
        must_be_send::<SyncBody<CountingIncoming>>();
        must_be_sync::<SyncBody<CountingIncoming>>();
    }

    #[test]
    fn per_ip_request_guard_releases_only_when_proxy_body_drops() {
        // F15 regression: streaming gRPC now attaches the PerIpRequestGuard to
        // the ProxyBody (via with_per_ip_request_guard) so the per-IP concurrency
        // slot is held for the FULL streaming-response lifetime instead of being
        // released at response-header time (the limit-evasion this PR closes).
        // This pins the guard->body lifetime coupling that the fix relies on: the
        // count must stay held while the body is alive and decrement exactly once
        // when the body drops (stream completion or client-disconnect Drop).
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};

        let ip = "203.0.113.7".to_string();
        let counts: Arc<dashmap::DashMap<String, AtomicU64>> = Arc::new(dashmap::DashMap::new());
        counts.insert(ip.clone(), AtomicU64::new(1));
        let load = || counts.get(&ip).unwrap().value().load(Ordering::Relaxed);

        let guard = crate::proxy::PerIpRequestGuard {
            ip: ip.clone(),
            counts: Arc::clone(&counts),
        };

        // Attaching the guard to the body must NOT release the slot.
        let body = ProxyBody::full(Bytes::from_static(b"streaming-grpc-response"))
            .with_per_ip_request_guard(guard);
        assert_eq!(load(), 1, "slot must stay held while the body is alive");

        // The slot is released only when the body (and thus its guard) drops.
        drop(body);
        assert_eq!(
            load(),
            0,
            "dropping the body must release the per-IP slot exactly once"
        );
    }

    #[test]
    fn strip_hop_by_hop_trailers_passes_through_data_frames_unchanged() {
        let mut body = make_strip_wrapper(vec![
            MockStep::Frame(Ok(Frame::data(Bytes::from("hello")))),
            MockStep::Frame(Ok(Frame::data(Bytes::from(" world")))),
            MockStep::End,
        ]);

        let frames = poll_all_strip(&mut body);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].data_ref().unwrap().as_ref(), b"hello");
        assert_eq!(frames[1].data_ref().unwrap().as_ref(), b" world");
    }

    #[test]
    fn sync_body_drops_trailer_frames_on_request_streaming_path() {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("authorization", "Bearer attacker".parse().unwrap());

        let inner = FrameSourceAsBody {
            inner: MockSource::new(vec![
                MockStep::Frame(Ok(Frame::data(Bytes::from("body")))),
                MockStep::Frame(Ok(Frame::trailers(trailers))),
                MockStep::End,
            ]),
            _marker: PhantomData,
        };
        let mut body = SyncBody::new(inner);

        let frames = poll_all_strip(&mut body);
        assert_eq!(
            frames.len(),
            1,
            "request trailer frames must not be forwarded by SyncBody",
        );
        assert_eq!(frames[0].data_ref().unwrap().as_ref(), b"body");
    }

    #[test]
    fn strip_hop_by_hop_trailers_removes_connection_close_from_trailer_map() {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());
        trailers.insert("grpc-message", "ok".parse().unwrap());
        // Hop-by-hop directives a malicious / misbehaving backend might emit:
        trailers.insert("connection", "close".parse().unwrap());
        trailers.insert(
            "proxy-authenticate",
            "Basic realm=internal".parse().unwrap(),
        );
        trailers.insert("keep-alive", "timeout=5".parse().unwrap());
        trailers.insert("transfer-encoding", "chunked".parse().unwrap());
        trailers.insert("upgrade", "h2c".parse().unwrap());
        trailers.insert("proxy-connection", "close".parse().unwrap());
        trailers.insert("te", "trailers".parse().unwrap());
        trailers.insert("trailer", "grpc-status".parse().unwrap());

        let mut body = make_strip_wrapper(vec![
            MockStep::Frame(Ok(Frame::trailers(trailers))),
            MockStep::End,
        ]);

        let frames = poll_all_strip(&mut body);
        assert_eq!(frames.len(), 1, "exactly one trailer frame after strip");
        let trailer_map = frames[0].trailers_ref().expect("expected trailer frame");
        assert_eq!(
            trailer_map.get("grpc-status").map(|v| v.to_str().unwrap()),
            Some("0"),
            "grpc-status must be preserved",
        );
        assert_eq!(
            trailer_map.get("grpc-message").map(|v| v.to_str().unwrap()),
            Some("ok"),
            "grpc-message must be preserved",
        );
        for hop_by_hop in [
            "connection",
            "proxy-authenticate",
            "keep-alive",
            "transfer-encoding",
            "upgrade",
            "proxy-connection",
            "te",
            "trailer",
        ] {
            assert!(
                trailer_map.get(hop_by_hop).is_none(),
                "hop-by-hop trailer `{hop_by_hop}` must be stripped",
            );
        }
    }

    #[test]
    fn strip_hop_by_hop_trailers_preserves_grpc_and_custom_trailers() {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());
        trailers.insert("grpc-message", "ok".parse().unwrap());
        trailers.insert("grpc-status-details-bin", "abc==".parse().unwrap());
        trailers.insert("x-custom-trailer", "v".parse().unwrap());
        trailers.insert("x-trace-id", "abc-123".parse().unwrap());

        let mut body = make_strip_wrapper(vec![
            MockStep::Frame(Ok(Frame::trailers(trailers))),
            MockStep::End,
        ]);

        let frames = poll_all_strip(&mut body);
        assert_eq!(frames.len(), 1);
        let trailer_map = frames[0].trailers_ref().expect("expected trailer frame");
        assert_eq!(trailer_map.len(), 5, "all legitimate trailers preserved");
        for name in [
            "grpc-status",
            "grpc-message",
            "grpc-status-details-bin",
            "x-custom-trailer",
            "x-trace-id",
        ] {
            assert!(
                trailer_map.get(name).is_some(),
                "legitimate trailer `{name}` must be preserved",
            );
        }
    }

    #[test]
    fn strip_hop_by_hop_trailers_emits_empty_trailer_frame_when_all_stripped() {
        // Edge case: backend trailer map contained ONLY hop-by-hop names.
        // After strip, the trailer map is empty. We still emit the trailer
        // frame so hyper signals END_STREAM to the client; an empty trailer
        // map is functionally equivalent to "no trailers" on the wire.
        let mut trailers = http::HeaderMap::new();
        trailers.insert("connection", "close".parse().unwrap());
        trailers.insert("keep-alive", "timeout=5".parse().unwrap());

        let mut body = make_strip_wrapper(vec![
            MockStep::Frame(Ok(Frame::trailers(trailers))),
            MockStep::End,
        ]);

        let frames = poll_all_strip(&mut body);
        assert_eq!(frames.len(), 1);
        let trailer_map = frames[0].trailers_ref().expect("expected trailer frame");
        assert!(trailer_map.is_empty(), "all hop-by-hop names stripped");
    }

    #[test]
    fn strip_hop_by_hop_trailers_composes_with_coalescing() {
        // The production gRPC streaming dispatch wraps `Incoming` in
        // `StripHopByHopTrailers`, then in `Coalescing<S>`. Verify the
        // stash-then-flush trailer logic in `Coalescing` still works on the
        // already-stripped trailer map: data frames must be flushed BEFORE
        // the trailer frame is emitted, even when the strip leaves the
        // trailer map non-empty.
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());
        trailers.insert("connection", "close".parse().unwrap()); // stripped

        let stripped = make_strip_wrapper(vec![
            MockStep::Frame(Ok(Frame::data(Bytes::from("first")))),
            MockStep::Frame(Ok(Frame::data(Bytes::from("second")))),
            MockStep::Frame(Ok(Frame::trailers(trailers))),
            MockStep::End,
        ]);
        let mut body = Coalescing::new(stripped, 100, None);

        let frames = poll_all_strip(&mut body);
        // Coalescer batched both data frames into one buffered output, then
        // emitted the (stripped) trailer frame.
        assert_eq!(frames.len(), 2, "data flushed before trailer frame");
        assert_eq!(frames[0].data_ref().unwrap().as_ref(), b"firstsecond",);
        let trailer_map = frames[1].trailers_ref().expect("expected trailer frame");
        assert_eq!(trailer_map.get("grpc-status").unwrap(), "0");
        assert!(
            trailer_map.get("connection").is_none(),
            "hop-by-hop name stripped before reaching Coalescing",
        );
    }

    /// Issue #7810: a client RPC deadline is an absolute ceiling beside the
    /// operator's per-frame idle bound, never a replacement for it. A backend
    /// that sent headers and then stalls is cut at `backend_read_timeout_ms`
    /// even when the client deadline is an hour away, on both the coalescing
    /// and the direct streaming gRPC constructors.
    #[tokio::test(start_paused = true)]
    async fn grpc_streamed_response_keeps_idle_bound_under_a_long_client_deadline() {
        use http_body_util::BodyExt;
        fn stalled_backend() -> http_body_util::StreamBody<
            futures_util::stream::Pending<Result<Frame<Bytes>, std::io::Error>>,
        > {
            http_body_util::StreamBody::new(futures_util::stream::pending())
        }
        for direct in [false, true] {
            let far = tokio::time::Instant::now() + Duration::from_secs(3_600);
            let deadline = Some(ClientGrpcResponseDeadline::new(far, None));
            let mut body = if direct {
                direct_streaming_h2_body_strip_hop_by_hop_trailers(
                    stalled_backend(),
                    None,
                    100,
                    deadline,
                    None,
                )
            } else {
                coalescing_h2_body_strip_hop_by_hop_trailers(
                    stalled_backend(),
                    None,
                    1024,
                    100,
                    deadline,
                    None,
                )
            };
            let started = tokio::time::Instant::now();
            let frame = tokio::time::timeout(Duration::from_secs(10), body.frame())
                .await
                .unwrap_or_else(|_| {
                    panic!("direct={direct}: the idle bound must fire before the client deadline")
                })
                .expect("a terminal frame");
            let error = frame.expect_err("a stalled backend read is an error");
            let io = error
                .downcast_ref::<std::io::Error>()
                .unwrap_or_else(|| panic!("direct={direct}: unexpected error {error}"));
            assert_eq!(io.kind(), std::io::ErrorKind::TimedOut, "direct={direct}");
            assert_eq!(
                started.elapsed(),
                Duration::from_millis(100),
                "direct={direct}: cut at backend_read_timeout_ms"
            );
        }
    }

    /// `0` stays the operator's opt-out under a client deadline: only the
    /// absolute deadline bounds the stalled stream.
    #[tokio::test(start_paused = true)]
    async fn grpc_streamed_response_zero_read_timeout_leaves_only_the_client_deadline() {
        use http_body_util::BodyExt;
        let at = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut body = coalescing_h2_body_strip_hop_by_hop_trailers(
            http_body_util::StreamBody::new(futures_util::stream::pending::<
                Result<Frame<Bytes>, std::io::Error>,
            >()),
            None,
            1024,
            0,
            Some(ClientGrpcResponseDeadline::new(at, None)),
            None,
        );
        let started = tokio::time::Instant::now();
        let frame = tokio::time::timeout(Duration::from_secs(10), body.frame())
            .await
            .expect("the client deadline bounds the stream")
            .expect("a terminal frame")
            .expect("before any DATA the deadline is DEADLINE_EXCEEDED trailers");
        let trailers = frame.into_trailers().expect("deadline trailers");
        assert_eq!(trailers.get("grpc-status").unwrap(), "4");
        assert_eq!(started.elapsed(), Duration::from_secs(5));
    }

    #[tokio::test]
    async fn idle_read_timeout_pathological_deadline_never_panics() {
        // A client-controlled `grpc-timeout` (e.g. `18446744073709551615m`)
        // reaches the streaming response body as `u64::MAX` ms. Whether
        // `Instant::now() + Duration::from_millis(u64::MAX)` overflows is
        // platform-dependent: it overflows on macOS/Windows (where `Instant`
        // spans only ~584 years) but NOT on Linux (where `Instant` is backed by
        // `CLOCK_MONOTONIC` and spans billions of years). The guard must never
        // panic on either platform — an unrepresentable deadline collapses to
        // `None` (effectively unbounded), a representable one arms a live timer.
        let overflows = tokio::time::Instant::now()
            .checked_add(std::time::Duration::from_millis(u64::MAX))
            .is_none();

        let inner = Coalescing::new(MockSource::new(vec![MockStep::Pending]), 100, None);
        let mut body = IdleReadTimeoutBody::new(inner, u64::MAX);
        assert!(
            body.deadline.is_none(),
            "the deadline is armed lazily, on the first backend-read wait",
        );

        // Polling a pending inner must stay live (Pending) without panicking on
        // either platform: either the (far-future) timer is pending, or the
        // unbounded `None` arm returns Pending and relies on the inner waker.
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(
            matches!(Pin::new(&mut body).poll_frame(&mut cx), Poll::Pending),
            "pathological deadline must poll Pending, never panic or time out",
        );
        // The first `Pending` poll began the backend-read wait and re-armed the
        // deadline via `reset_deadline()`, which must hold the same
        // representability invariant without panicking.
        assert!(
            body.waiting,
            "first Pending poll must begin the backend-read wait",
        );
        assert_eq!(
            body.deadline.is_none(),
            overflows,
            "reset_deadline() must preserve the representability invariant",
        );
    }

    #[tokio::test]
    async fn idle_read_timeout_representable_deadline_arms_live_timer() {
        // A normal, representable timeout must still arm a live deadline so the
        // idle-read watchdog continues to bound stalled backends. It is armed on
        // the first backend-read wait, not at construction (issue #7166), so an
        // all-ready response never allocates the timer.
        let inner = Coalescing::new(MockSource::new(vec![MockStep::Pending]), 100, None);
        let mut body = IdleReadTimeoutBody::new(inner, 1_000);
        assert!(
            body.deadline.is_none(),
            "construction must not allocate the deadline",
        );
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Pending
        ));
        assert!(
            body.deadline.is_some(),
            "a representable timeout must arm a live deadline on the first wait",
        );
    }

    #[tokio::test]
    async fn total_deadline_body_emits_status_four_trailers_before_response_data() {
        // A deadline already in the past fires on the first poll regardless of
        // the inner's state — the absolute cap is checked before the inner, so
        // it bounds the stream independent of frame cadence, the case a per-frame
        // idle timer can never catch because it re-arms on every frame (#1649).
        // (Uses an already-elapsed instant rather than Tokio's paused-time test
        // clock, which requires the `test-util` feature this crate does not
        // enable.)
        let deadline = tokio::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(3600))
            .expect("an hour before now is representable");
        let inner = Coalescing::new(MockSource::new(vec![MockStep::Pending]), 100, None);
        let mut body = TotalDeadlineBody::new(inner, Some(deadline));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let polled = Pin::new(&mut body).poll_frame(&mut cx);
        let Poll::Ready(Some(Ok(frame))) = polled else {
            panic!("expected terminal gRPC trailers for an already-elapsed deadline");
        };
        let trailers = frame.trailers_ref().expect("deadline frame is trailers");
        assert_eq!(trailers.get("grpc-status").unwrap(), "4");
        assert_eq!(
            trailers.get("grpc-message").unwrap(),
            GATEWAY_DEADLINE_EXCEEDED_MESSAGE_HEADER
        );
        assert!(body.is_end_stream(), "deadline trailers terminate the body");
    }

    #[tokio::test]
    async fn total_deadline_body_cancels_upstream_exactly_once_before_emitting_trailers() {
        let drops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let deadline = tokio::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(1))
            .expect("one second before now is representable");
        let mut body = TotalDeadlineBody::new(
            DropTrackedPendingBody {
                drops: std::sync::Arc::clone(&drops),
            },
            Some(deadline),
        );
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        let Poll::Ready(Some(Ok(frame))) = Pin::new(&mut body).poll_frame(&mut cx) else {
            panic!("elapsed deadline must emit terminal trailers");
        };
        assert!(frame.trailers_ref().is_some());
        assert_eq!(
            drops.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "upstream body must be cancelled before the trailer is returned"
        );
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(None)
        ));
        drop(body);
        assert_eq!(
            drops.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "terminal polls and wrapper drop must not cancel upstream twice"
        );
    }

    #[tokio::test]
    async fn total_deadline_body_errors_after_response_data() {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3600);
        let inner = Coalescing::new(
            MockSource::new(vec![
                MockStep::Frame(Ok(Frame::data(Bytes::from_static(b"partial")))),
                MockStep::Pending,
            ]),
            100,
            None,
        );
        let mut body = TotalDeadlineBody::new(inner, Some(deadline));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let Poll::Ready(Some(Ok(frame))) = Pin::new(&mut body).poll_frame(&mut cx) else {
            panic!("expected the response data before deadline expiry");
        };
        assert_eq!(frame.data_ref().unwrap(), &Bytes::from_static(b"partial"));

        body.deadline = Some(Box::pin(tokio::time::sleep_until(
            tokio::time::Instant::now()
                .checked_sub(std::time::Duration::from_secs(1))
                .expect("one second before now is representable"),
        )));
        let Poll::Ready(Some(Err(error))) = Pin::new(&mut body).poll_frame(&mut cx) else {
            panic!("partial response expiry must abort with a transport error");
        };
        let io = error
            .downcast_ref::<std::io::Error>()
            .expect("deadline error must be an io::Error");
        assert_eq!(io.kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn total_deadline_body_none_is_unbounded() {
        // An unrepresentable client deadline collapses to None and must be inert
        // (effectively unbounded): the wrapper injects no timeout and simply
        // reflects the inner's Pending.
        let inner = Coalescing::new(MockSource::new(vec![MockStep::Pending]), 100, None);
        let mut body = TotalDeadlineBody::new(inner, None);
        assert!(body.deadline.is_none());

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(
            matches!(Pin::new(&mut body).poll_frame(&mut cx), Poll::Pending),
            "a None deadline must never inject a timeout",
        );
    }

    #[tokio::test]
    async fn total_deadline_body_passes_frames_before_deadline() {
        // A stream that completes before a far-future deadline forwards its
        // frames and ends cleanly — the deadline never interferes.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3600);
        let inner = Coalescing::new(
            MockSource::new(vec![
                MockStep::Frame(Ok(Frame::data(Bytes::from("hello")))),
                MockStep::End,
            ]),
            100,
            None,
        );
        let mut body = TotalDeadlineBody::new(inner, Some(deadline));
        let frames = poll_all(&mut body);
        assert_eq!(frames.len(), 1, "one data frame, then clean end-of-stream");
        assert_eq!(
            frames[0].as_ref().unwrap().data_ref().unwrap().as_ref(),
            b"hello",
        );
    }

    /// Yields its DATA frames and, in the same poll, stores the shared deadline
    /// `fired` flag: the response pump claiming the bound after the deadline
    /// adapter's re-observe and before a reader above loads the flag (issue
    /// #7177). The adapter itself never emits a terminal here.
    struct FiresWhileYieldingBody {
        frames: VecDeque<Bytes>,
        fired: Arc<AtomicBool>,
    }

    impl http_body::Body for FiresWhileYieldingBody {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            let this = self.get_mut();
            match this.frames.pop_front() {
                Some(data) => {
                    this.fired.store(true, Ordering::Release);
                    Poll::Ready(Some(Ok(Frame::data(data))))
                }
                None => Poll::Ready(None),
            }
        }
    }

    /// A client RPC deadline body whose adapter forwards `frames` untouched
    /// while the shared `fired` flag is set from "another task" each time.
    fn racing_client_deadline_body(frames: Vec<Bytes>) -> ProxyBody {
        let state = ClientGrpcDeadlineState::new();
        let inner = FiresWhileYieldingBody {
            frames: frames.into(),
            fired: Arc::clone(&state.fired),
        };
        let timed = TotalDeadlineBody::with_deadline_frame(
            inner,
            None,
            Some(Frame::data(Bytes::from_static(b"gateway-terminal"))),
            Arc::clone(&state.fired),
        )
        .reporting_terminal_emission(Arc::clone(&state.terminal_emitted));
        ProxyBody::streaming(Box::pin(timed)).with_client_grpc_deadline_state(state, None)
    }

    #[tokio::test]
    async fn concurrent_deadline_claim_leaves_backend_data_encoded_for_grpc_web() {
        let message = Bytes::from_static(b"\x00\x00\x00\x00\x02hi");
        let mut body = racing_client_deadline_body(vec![message.clone()]).into_grpc_web_streaming(
            "application/grpc-web-text",
            200,
            None,
            false,
            0,
        );
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        let Poll::Ready(Some(Ok(frame))) = Pin::new(&mut body).poll_frame(&mut cx) else {
            panic!("the backend DATA frame must be released");
        };
        assert_eq!(
            frame.data_ref().expect("DATA frame"),
            &crate::plugins::grpc_web::encode_streaming_data(message, true),
            "a backend frame is translated, never forwarded raw as the deadline terminal"
        );
        let Poll::Ready(Some(Ok(trailer))) = Pin::new(&mut body).poll_frame(&mut cx) else {
            panic!("the stream must continue to its own terminal trailer frame");
        };
        assert!(
            trailer.data_ref().is_some(),
            "gRPC-Web trailer frame in DATA"
        );
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(None)
        ));
    }

    #[tokio::test]
    async fn concurrent_deadline_claim_still_counts_the_backend_grpc_message() {
        let message = Bytes::from_static(b"\x00\x00\x00\x00\x02hi");
        let messages = Arc::new(AtomicU64::new(0));
        let mut body = racing_client_deadline_body(vec![message.clone()])
            .with_grpc_message_counter(Arc::clone(&messages));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        let Poll::Ready(Some(Ok(frame))) = Pin::new(&mut body).poll_frame(&mut cx) else {
            panic!("the backend DATA frame must be released");
        };
        assert_eq!(frame.data_ref().expect("DATA frame"), &message);
        assert_eq!(
            messages.load(Ordering::Acquire),
            1,
            "a backend message is scanned even when the pump fired concurrently"
        );
    }

    #[tokio::test]
    async fn emitted_deadline_terminal_is_still_recognised_for_grpc_web() {
        // The positive case: the adapter's own terminal is forwarded verbatim
        // as the gRPC-Web deadline terminal.
        let deadline = tokio::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(1))
            .expect("one second before now is representable");
        let state = ClientGrpcDeadlineState::new();
        let timed = TotalDeadlineBody::with_deadline_frame(
            FiresWhileYieldingBody {
                frames: VecDeque::new(),
                fired: Arc::clone(&state.fired),
            },
            Some(deadline),
            Some(Frame::data(Bytes::from_static(b"gateway-terminal"))),
            Arc::clone(&state.fired),
        )
        .reporting_terminal_emission(Arc::clone(&state.terminal_emitted));
        let mut body = ProxyBody::streaming(Box::pin(timed))
            .with_client_grpc_deadline_state(state, None)
            .into_grpc_web_streaming("application/grpc-web-text", 200, None, false, 0);
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        let Poll::Ready(Some(Ok(frame))) = Pin::new(&mut body).poll_frame(&mut cx) else {
            panic!("an elapsed deadline must emit its terminal");
        };
        assert_eq!(
            frame.data_ref().expect("DATA frame").as_ref(),
            b"gateway-terminal",
            "the adapter's terminal frame is forwarded verbatim"
        );
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(None)
        ));
    }
}
