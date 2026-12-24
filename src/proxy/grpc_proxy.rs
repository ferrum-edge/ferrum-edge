//! gRPC reverse proxy handler using hyper's HTTP/2 client directly.
//!
//! Unlike the standard HTTP proxy path (which uses reqwest and may drop trailers),
//! this module uses hyper's HTTP/2 client to get:
//! - HTTP/2 trailer forwarding (`grpc-status`, `grpc-message`)
//! - h2c (cleartext HTTP/2) via prior knowledge handshake
//! - Proper gRPC error responses when the backend is unavailable
//!
//! Connection pool features (matching the HTTP `ConnectionPool`):
//! - Connect timeout from `proxy.backend_connect_timeout_ms`
//! - Read timeout from `proxy.backend_read_timeout_ms`
//! - TCP keepalive from `PoolConfig.tcp_keepalive_seconds`
//! - HTTP/2 PING keepalive from `PoolConfig.http2_keep_alive_interval/timeout`
//! - Idle connection cleanup via background task
//! - Per-proxy pool configuration overrides
//! - mTLS client certificates (global + per-proxy)
//! - Custom CA bundles via `FERRUM_TLS_CA_BUNDLE_PATH`
//!
//! gRPC metadata maps to HTTP/2 headers, so existing auth plugins work unchanged.

use crate::plugins::utils::log_sampling::warn_sampled;

use anyhow::Result;
use async_trait::async_trait;
use bytes::Bytes;
use dashmap::DashMap;
use http::StatusCode;
use http_body::Frame;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper::body::Incoming;
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tracing::{debug, error, warn};

use crate::backend_conn_limit::{
    PooledConnectionAdmission, SharedBackendConnectionGuard, SharedBackendConnectionLimiter,
};
use crate::config::PoolConfig;
use crate::config::types::{BackendScheme, GatewayConfig, Proxy};
use crate::dns::{DnsCache, DnsConfig};
use crate::plugins::{BufferedInitialResponseHeaderPolicyState, Plugin};
use crate::pool::shard_fill::{ShardCreateBackoff, ShardCreateGuard, ShardFill, ShardRing};
use crate::pool::{
    CoalescedCreateAttempt, GenericPool, PoolCreateCaller, PoolManager, SenderOrigin,
    pooled_h2_connection_accepts_streams,
};
use crate::proxy::backend_capabilities::SharedBackendCapabilityRegistry;
use crate::proxy::client_abort::CLIENT_CLOSED_REQUEST_STATUS;
use crate::proxy::hbone_pool::HbonePoolError;
use crate::proxy::headers::{
    is_backend_response_strip_header, merge_proxy_headers_and_strip_for_grpc,
    parse_connection_listed_headers,
};
use crate::proxy::mesh_egress_observability::MeshAttemptPeer;
use crate::tls::TlsPolicy;
use crate::tls::backend::{
    BackendSvidGeneration, BackendTlsConfigCache, OwnedBackendTlsConfigInputs,
    SvidGenerationMatcher, TlsError, append_backend_tls_pool_key_fields,
    append_http2_max_concurrent_streams_pool_key, append_optional_pool_key_component,
    append_pool_key_component, backend_svid_generation_for_client_cert,
    backend_tls_config_cache_key, pool_key_host_port_prefix, write_backend_host_port_prefix,
};

/// Canonical terminal message for a gateway-owned client RPC deadline.
///
/// Response builders and the terminal-response ownership guard must share this
/// exact value; otherwise a wording change could let a later response replacer
/// overwrite `DEADLINE_EXCEEDED` after the gateway has selected it.
pub(crate) const GATEWAY_DEADLINE_EXCEEDED_MESSAGE: &str = "Deadline exceeded at gateway";
/// Canonical percent-encoded `grpc-message` header representation.
pub(crate) const GATEWAY_DEADLINE_EXCEEDED_MESSAGE_HEADER: &str =
    "Deadline%20exceeded%20at%20gateway";
/// Canonical serialized `grpc-status` paired with the gateway message above.
pub(crate) const GATEWAY_DEADLINE_EXCEEDED_STATUS_HEADER: &str = "4";

/// Fixed, redaction-safe `grpc-message` for a [`GrpcProxyError::Internal`]
/// terminal (`INTERNAL`). Shared by the HTTP/1.1-HTTP/2 and HTTP/3 native-gRPC
/// builders so the same gateway-side failure reads the same on every frontend
/// (#6773); the underlying error (TLS material source, URL parse text) is only
/// logged for operators.
pub(crate) const GRPC_INTERNAL_GATEWAY_ERROR_MESSAGE: &str = "Internal gateway error";

/// Observer fired exactly when the streaming gRPC **request source** reaches a
/// terminal state — clean EOF, overflow abort, or stream drop (client/backend
/// reset). Attached to the `GrpcBody::Streaming` request-body wrapper and
/// invoked from its `Drop`, when hyper finishes polling the source or abandons
/// it. h2 may still own queued DATA then; this is not transport completion.
///
/// The gRPC transport layer stays agnostic to what the observer does. The proxy
/// layer wires it to circuit-breaker probe accounting (`GrpcStreamingProbeRecorder`
/// in `proxy::mod`) so a client-upload overflow at ANY point in the RPC — even
/// one that only trips during response-body streaming — is classified at upload
/// termination instead of at response-header time.
pub trait GrpcUploadTerminationObserver: Send + Sync {
    /// Called once, when the request-body upload terminates. Implementations
    /// must be cheap and non-blocking (this runs inside `Drop` on hyper's
    /// connection task): no `.await`, no locks held across work.
    fn on_upload_terminated(&self);
}

/// Shared request-byte accounting for a gRPC upload that is forwarded frame by
/// frame instead of being collected first.
///
/// The buffered gRPC arms publish `ctx.bytes_sent_observed` from the collected
/// request length, so `TransactionSummary.bytes_sent` — and everything that
/// bills on it, `api_chargeback` included — sees the uploaded bytes. A fully
/// streamed upload never collects, so without this it publishes nothing and the
/// summary reports zero uploaded bytes for an RPC that really did send a body.
///
/// The hot path tallies frames into the body's plain `bytes_seen` counter; this
/// publishes once at upload termination (clean EOF, overflow abort, transport
/// error, or `Drop`) rather than paying an atomic per DATA frame. `latch`
/// releases summary builders that were constructed while the upload was still
/// in flight — an early backend response can flush headers, and therefore build
/// the deferred summary, long before a client-streaming upload finishes.
pub struct GrpcUploadByteAccounting {
    /// `ctx.bytes_sent_observed` for the request being forwarded.
    observed: Arc<AtomicU64>,
    /// Signaled by the same publication that writes `observed`.
    latch: Arc<crate::proxy::body::DirectH2BytesLatch>,
    /// Guards against double publication when EOF is followed by `Drop`.
    published: bool,
}

impl GrpcUploadByteAccounting {
    pub fn new(
        observed: Arc<AtomicU64>,
        latch: Arc<crate::proxy::body::DirectH2BytesLatch>,
    ) -> Self {
        Self {
            observed,
            latch,
            published: false,
        }
    }

    /// Publish `seen` forwarded DATA bytes exactly once and release waiters.
    ///
    /// `fetch_max` matches every other `bytes_sent_observed` writer, so a
    /// publication can never lower an earlier observation.
    fn publish(&mut self, seen: u64) {
        crate::proxy::body::publish_passthrough_request_bytes(
            &self.observed,
            seen,
            &mut self.published,
            &self.latch,
        );
    }
}

fn publish_grpc_upload_bytes(
    request_bytes: &mut Option<GrpcUploadByteAccounting>,
    bytes_seen: usize,
) {
    if let Some(acct) = request_bytes.as_mut() {
        acct.publish(bytes_seen as u64);
    }
}

/// Shared signal between `GrpcBody::Streaming` and `ProxyBody` for incremental
/// native-gRPC framing validation. Wakes the response stream immediately when a
/// late malformed client frame or truncated EOF is detected so a bidi/streaming
/// RPC never hangs waiting on the backend.
#[derive(Debug, Default)]
pub struct GrpcRequestFramingSignal {
    invalid: AtomicBool,
    response_waker: futures_util::task::AtomicWaker,
}

impl GrpcRequestFramingSignal {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn mark_invalid(&self) {
        self.invalid.store(true, Ordering::Release);
        self.response_waker.wake();
    }

    pub(crate) fn is_invalid(&self) -> bool {
        self.invalid.load(Ordering::Acquire)
    }

    pub(crate) fn register_and_is_invalid(&self, cx: &std::task::Context<'_>) -> bool {
        self.response_waker.register(cx.waker());
        self.invalid.load(Ordering::Acquire)
    }
}

/// Incremental native-gRPC framing validator and shared error signal attached
/// to a streaming upload when a plugin requires frame validation without
/// buffering the full request stream.
pub struct GrpcStreamingFrameGuard {
    validator: crate::plugins::utils::json_sniff::NativeGrpcStreamFrameValidator,
    signal: Arc<GrpcRequestFramingSignal>,
}

impl GrpcStreamingFrameGuard {
    pub(crate) fn new(max_frame_bytes: usize) -> (Self, Arc<GrpcRequestFramingSignal>) {
        let signal = Arc::new(GrpcRequestFramingSignal::new());
        (
            Self {
                validator: crate::plugins::utils::json_sniff::NativeGrpcStreamFrameValidator::new(
                    max_frame_bytes,
                ),
                signal: Arc::clone(&signal),
            },
            signal,
        )
    }

    pub(crate) fn push(&mut self, data: &[u8]) -> Result<(), &'static str> {
        if let Err(err) = self.validator.push(data) {
            self.signal.mark_invalid();
            return Err(err);
        }
        Ok(())
    }

    pub(crate) fn finish(&mut self) -> Result<(), &'static str> {
        if let Err(err) = self.validator.finish() {
            self.signal.mark_invalid();
            return Err(err);
        }
        Ok(())
    }

    pub(crate) fn is_clean_boundary(&self) -> bool {
        self.validator.is_clean_boundary()
    }
}

/// Optional bounded prefix bytes (read during pre-dispatch native-gRPC prefix
/// inspection) and incremental framing validation toggle for
/// [`proxy_grpc_request_streaming`].
#[derive(Default)]
pub struct GrpcStreamingPrefixOptions {
    pub prefix: Option<Bytes>,
    pub trailers: Option<hyper::HeaderMap>,
    pub enforce_framing: bool,
}

/// Boxed state attached to [`GrpcBody::Streaming`] only when pre-dispatch
/// native-gRPC prefix inspection or incremental framing validation is active,
/// keeping the `GrpcBody` enum compact on the common path.
pub struct GrpcStreamingNativePrefix {
    prefix: Option<Bytes>,
    trailers: Option<hyper::HeaderMap>,
    framing_guard: Option<GrpcStreamingFrameGuard>,
}

/// What an UNPUMPED native gRPC upload tells its dispatcher, which no longer
/// holds the body once hyper's HTTP/2 request pipe owns it. One allocation per
/// such upload; a gateway-owned upload pump keeps the same evidence itself.
#[derive(Debug, Default)]
pub struct GrpcUploadEvidence {
    /// True while hyper's latest poll of the body found no frame: the backend
    /// transport has taken everything the client sent and is waiting on the
    /// CLIENT's upload, not holding unsent data of its own (hyper's HTTP/2
    /// pipe polls the body first and reserves flow-control capacity for the
    /// frame it got afterwards). Read when the response-header bound fires, so
    /// a header timeout on a request whose upload is still open is not charged
    /// to the backend.
    waiting: AtomicBool,
    /// Why the client's own body failed, if it did. Read when the send fails:
    /// hyper resets the backend stream when the request body fails, and that
    /// reset is the client's doing, not the backend's.
    client_fault: crate::proxy::upload_pump::ClientUploadFaultLatch,
}

/// The evidence of an unpumped streaming upload, as the dispatcher reads it.
pub(crate) enum UnpumpedGrpcUpload {
    /// The transport body reads the client directly.
    Client(Arc<GrpcUploadEvidence>),
    /// The HTTP/3-to-gRPC bridge's channel. Its reader owns the client stream
    /// and keeps its own typed record of why the upload ended, which the
    /// bridge applies to the dispatch's error itself.
    Channel(Arc<AtomicBool>),
}

impl UnpumpedGrpcUpload {
    /// Whether the transport's latest poll of the body found no frame.
    fn is_waiting(&self) -> bool {
        match self {
            Self::Client(evidence) => evidence.waiting.load(Ordering::Acquire),
            Self::Channel(waiting) => waiting.load(Ordering::Acquire),
        }
    }

    /// Why the client's own body failed, where this body read it directly.
    fn client_fault(&self) -> Option<crate::proxy::upload_pump::ClientUploadFault> {
        match self {
            Self::Client(evidence) => evidence.client_fault.observed(),
            Self::Channel(_) => None,
        }
    }
}

/// Sum type for gRPC request bodies: either pre-buffered or streaming from the
/// client. This allows a single pool type (`SendRequest<GrpcBody>`) to handle
/// both buffered (retries, plugins) and streaming (zero-copy fast path) bodies.
pub enum GrpcBody {
    /// Complete body in memory (retries, plugin transforms).
    Buffered(Full<Bytes>),
    /// Complete body in memory that terminates with an HTTP/2 TRAILERS frame.
    ///
    /// `Full<Bytes>` cannot emit a terminal trailers frame, so a request whose
    /// end-of-stream metadata arrived out-of-band — today, a gRPC-Web client
    /// that encoded its trailers as a `0x80` body frame the `grpc_web` plugin
    /// split off — uses this variant instead. The DATA is emitted first and the
    /// trailers exactly once, so the backend observes the native gRPC request
    /// representation rather than a body with framing bytes appended to it.
    BufferedWithTrailers {
        data: Option<Bytes>,
        trailers: Option<hyper::HeaderMap>,
    },
    /// A fully collected body relayed through a gateway-owned upload pump.
    ///
    /// Same bytes and same framing as [`GrpcBody::Buffered`] /
    /// [`GrpcBody::BufferedWithTrailers`] — bounded refcounted DATA slices, then
    /// the validated terminal trailers frame — but sourced from a capacity-1
    /// bridge the GATEWAY schedules, so `backend_write_timeout_ms` is
    /// enforceable while hyper's HTTP/2 pipe is parked in `poll_capacity` and is
    /// polling nothing (issue #4055). Installed only when the operator
    /// configured a write watermark AND there is DATA or trailers to write;
    /// otherwise the direct variants above stay, with no task, channel, or
    /// timer.
    ///
    /// No authorization lifetime is armed here: these bytes were already
    /// collected under `collect_request_body_under_authorization`, and the
    /// response-header wait still composes the admitted stream's deadline.
    Pumped(crate::proxy::upload_pump::UploadPumpSource),
    /// Streaming body from the client with inline size enforcement.
    /// When `max_bytes > 0`, tracks accumulated bytes and sets the shared
    /// `exceeded` flag if the limit is breached. The caller checks the flag
    /// after `send_request()` completes to return a proper gRPC error.
    ///
    /// `bytes_seen` accumulates unconditionally, not only under a configured
    /// limit: it is also the forwarded-byte tally `request_bytes` publishes
    /// into `ctx.bytes_sent_observed` at upload termination, which is what
    /// `TransactionSummary.bytes_sent` and `api_chargeback` bill on.
    ///
    /// **Thread-safety of `bytes_seen: usize`**: this counter is only read
    /// and written inside `poll_frame()`, which requires `Pin<&mut Self>`.
    /// The mutable-borrow requirement guarantees exclusive ownership, making
    /// concurrent polling structurally impossible regardless of which task
    /// drives the poll. Cross-task signaling uses the
    /// separate `exceeded: Arc<AtomicBool>` flag. This matches the
    /// `SizeLimitedStreamingResponse` pattern in `body.rs`, which also
    /// uses a plain `usize` for the same reason. Contrast with
    /// `SizeLimitedIncoming`, which needs `Arc<AtomicU64>` because callers
    /// observe `bytes_seen` from another task after `into_reqwest_body()`
    /// moves ownership — `GrpcBody` has no such cross-task read path.
    Streaming {
        /// Only H2 receive state proves END_STREAM after body EOF. A clean
        /// H1 chunked body can yield `None` without `is_end_stream()` becoming
        /// true, so that transport must not use this reset check.
        require_end_stream: bool,
        /// The client body, or — for an AUTHENTICATED request — a bounded
        /// bridge fed by a gateway-owned pump task (issue #3815).
        ///
        /// Native gRPC keeps its full-duplex semantics: the pump is a
        /// capacity-1 bridge, not a buffer-first collect, so a bidirectional
        /// RPC still commits each request message as it arrives. What it adds
        /// is an absolute authorization bound owned by a task the GATEWAY
        /// schedules, so it fires even while hyper's HTTP/2 pipe is parked on
        /// backend send capacity and is polling nothing. On expiry the client
        /// body is dropped and this body ends in an ERROR, so hyper emits
        /// RST_STREAM — never a clean END_STREAM the backend could mistake for
        /// a complete request stream.
        incoming: crate::proxy::body::UploadSource,
        /// Optional boxed state for pre-dispatch native-gRPC prefix replay and
        /// incremental framing validation (`None` on the common path).
        native_prefix: Option<Box<GrpcStreamingNativePrefix>>,
        /// Transport-side deadline guard. The pump owns the inbound body when
        /// hyper stops polling, while this guard prevents a frame already in
        /// the bounded bridge from crossing the authorization deadline.
        auth_deadline: Option<crate::proxy::body::UploadAuthDeadline>,
        /// The request's absolute client RPC deadline (`grpc-timeout` /
        /// `grpc_deadline` budget), armed once. Dropping the backend RESPONSE
        /// at the deadline does not reset an HTTP/2 stream whose upload half is
        /// still open — hyper's request pipe holds its own stream reference and
        /// h2 only cancels a stream once every reference is gone — so a
        /// client- or bidirectional-streaming upload would otherwise keep the
        /// backend exchange alive past the RPC budget. At the deadline this
        /// body ends in an ERROR, so hyper sends RST_STREAM and both halves of
        /// the backend stream end. `None` without a deadline.
        rpc_deadline: Option<crate::proxy::body::UploadRpcDeadline>,
        bytes_seen: usize,
        max_bytes: usize,
        exceeded: Arc<AtomicBool>,
        /// Publishes `bytes_seen` into the request's shared request-byte
        /// counter once the upload terminates. `None` only where no request
        /// context owns the dispatch (mesh/test entries that build the body
        /// directly).
        request_bytes: Option<GrpcUploadByteAccounting>,
        /// Fired from `Drop` when this request body terminates. Carries the
        /// deferred circuit-breaker probe accounting so a late upload overflow
        /// is recorded at upload termination, not at response-header time.
        /// `None` when no circuit breaker is configured for the proxy.
        upload_observer: Option<Arc<dyn GrpcUploadTerminationObserver>>,
        /// Authoritative gRPC length-prefixed message counter shared with
        /// `RequestContext.grpc_request_messages_observed`.
        grpc_messages: Option<Arc<AtomicU64>>,
        grpc_scanner: Option<crate::plugins::mesh::prometheus_helpers::GrpcLengthPrefixedScanner>,
        /// The route's configured credential header locations, removed from
        /// the client's request TRAILERS frame in addition to the static late
        /// request-trailer boundary `UploadSource` applies
        /// (`crate::proxy::body::strip_configured_credential_trailer_frame`).
        trailer_credential_header_names: Option<Arc<Vec<String>>>,
        /// Whether the transport is waiting on the client, and why the client's
        /// upload failed if it did. `None` when a gateway-owned upload pump
        /// carries the body: the pump's own evidence
        /// (`UploadPumpJoin::client_upload_stalled`, `published_terminal`) is
        /// read instead.
        client_wait: Option<Arc<GrpcUploadEvidence>>,
    },
    /// Streaming body sourced from a channel rather than a hyper `Incoming`.
    ///
    /// Used by the HTTP/3 cross-protocol gRPC bridge: H3's
    /// `h3::server::RequestStream` cannot be expressed as a hyper `Incoming`,
    /// so a pump task reads request DATA and trailing metadata and pushes
    /// `Frame<Bytes>` values — or `Err(())` on a frontend upload failure (so a
    /// truncated upload becomes a backend RST rather than a clean END_STREAM
    /// the backend would mistake for a completed stream) — into the bounded
    /// sender. This body polls the receiver. Inline size enforcement (`bytes_seen` /
    /// `max_bytes` / `exceeded`) and the upload observer match `Streaming`
    /// exactly; only the source differs. The same `Pin<&mut Self>` exclusivity
    /// argument as `Streaming` makes the plain `usize` counter safe.
    Channel {
        auth_deadline: Option<super::RequestAuthLifetimePlan>,
        grpc_deadline_at: Option<tokio::time::Instant>,
        receiver: tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, ()>>,
        bytes_seen: usize,
        max_bytes: usize,
        exceeded: Arc<AtomicBool>,
        /// Set when the H3 response side terminates before the request pump
        /// reaches a clean downstream EOF. Checked before queued DATA so the
        /// H2 backend sees RST_STREAM rather than a truncated clean END_STREAM.
        cancelled: Arc<AtomicBool>,
        /// Local terminal state after the cancellation error has been emitted.
        /// Prevents a defensive re-poll from exposing any queued DATA.
        cancelled_terminal: bool,
        /// DATA bytes actually yielded to hyper for the H2 backend. Queued or
        /// cancellation-discarded frames are deliberately not counted.
        forwarded_bytes: Arc<AtomicU64>,
        /// Set the moment this body hands the pump's frontend-failure error to
        /// hyper, which resets the backend stream (issue #6772). It is the
        /// typed evidence that the CLIENT's upload failure, not an independent
        /// backend fault, ended the backend exchange. `None` when unobserved.
        frontend_failure_relayed: Option<Arc<AtomicBool>>,
        /// Fired from `Drop` when this request body terminates — same contract
        /// as [`GrpcBody::Streaming::upload_observer`]. `None` for the H3
        /// bridge, which records the circuit-breaker outcome at response time.
        upload_observer: Option<Arc<dyn GrpcUploadTerminationObserver>>,
        /// Authoritative gRPC length-prefixed message counter shared with
        /// `RequestContext.grpc_request_messages_observed`.
        grpc_messages: Option<Arc<AtomicU64>>,
        grpc_scanner: Option<crate::plugins::mesh::prometheus_helpers::GrpcLengthPrefixedScanner>,
        /// Same evidence as [`GrpcUploadEvidence::waiting`], always
        /// present: no gateway-owned upload pump feeds a channel body. It
        /// says only that this body found the queue empty; the dispatcher
        /// also requires the channel's producer to be waiting on the client
        /// (`proxy_grpc_request_streaming_channel`'s `reader_waiting`), so a
        /// frame queued but not yet polled, or an upload the producer has
        /// already finished, never reads as a client stall.
        client_wait: Arc<AtomicBool>,
    },
}

/// Latch for the end of a streaming gRPC request upload (issue #7810).
///
/// Installed as the body's [`GrpcUploadTerminationObserver`] (wrapping any
/// observer already there), or held by an [`UploadEndGuard`] inside another
/// request-body type, so it fires from the same `Drop` that ends the upload:
/// clean EOF, an error, or hyper abandoning the body. A streaming dispatch's
/// response-header wait starts the operator read bound from it.
pub(crate) struct GrpcUploadEndSignal {
    inner: Option<Arc<dyn GrpcUploadTerminationObserver>>,
    /// When the upload terminated: the post-upload bound counts from here,
    /// not from when a waiter observed it.
    ended_at: std::sync::OnceLock<tokio::time::Instant>,
    notify: tokio::sync::Notify,
}

impl GrpcUploadEndSignal {
    /// A signal with no chained observer.
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: None,
            ended_at: std::sync::OnceLock::new(),
            notify: tokio::sync::Notify::new(),
        })
    }

    fn fire(&self) {
        let _ = self.ended_at.set(tokio::time::Instant::now());
        self.notify.notify_waiters();
    }

    /// Resolves once the upload has terminated, including before the first
    /// poll.
    pub(crate) async fn ended(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.ended_at.get().is_some() {
                return;
            }
            notified.await;
        }
    }
}

impl GrpcUploadTerminationObserver for GrpcUploadEndSignal {
    fn on_upload_terminated(&self) {
        if let Some(inner) = self.inner.as_ref() {
            inner.on_upload_terminated();
        }
        self.fire();
    }
}

/// Fires a [`GrpcUploadEndSignal`] when dropped, for request-body types that
/// carry no upload observer (the sidecar mesh-mTLS upload adapter).
pub(crate) struct UploadEndGuard(Arc<GrpcUploadEndSignal>);

impl UploadEndGuard {
    pub(crate) fn new(signal: Arc<GrpcUploadEndSignal>) -> Self {
        Self(signal)
    }
}

impl Drop for UploadEndGuard {
    fn drop(&mut self) {
        self.0.fire();
    }
}

impl GrpcBody {
    /// Install a [`GrpcUploadEndSignal`] on a streaming upload, chaining any
    /// existing upload observer. `None` for a body that is not a streaming
    /// upload (it is already complete).
    pub(crate) fn attach_upload_end_signal(&mut self) -> Option<Arc<GrpcUploadEndSignal>> {
        let observer = match self {
            GrpcBody::Streaming {
                upload_observer, ..
            }
            | GrpcBody::Channel {
                upload_observer, ..
            } => upload_observer,
            GrpcBody::Buffered(_) | GrpcBody::BufferedWithTrailers { .. } | GrpcBody::Pumped(_) => {
                return None;
            }
        };
        let signal = Arc::new(GrpcUploadEndSignal {
            inner: observer.take(),
            ended_at: std::sync::OnceLock::new(),
            notify: tokio::sync::Notify::new(),
        });
        let chained: Arc<dyn GrpcUploadTerminationObserver> = signal.clone();
        *observer = Some(chained);
        Some(signal)
    }

    /// The streaming upload's evidence about its client ([`UnpumpedGrpcUpload`]).
    /// `None` for a buffered body, and for a streaming body a gateway-owned
    /// upload pump carries (the pump keeps that evidence itself).
    pub(crate) fn unpumped_upload(&self) -> Option<UnpumpedGrpcUpload> {
        match self {
            GrpcBody::Streaming { client_wait, .. } => client_wait
                .as_ref()
                .map(|evidence| UnpumpedGrpcUpload::Client(Arc::clone(evidence))),
            GrpcBody::Channel { client_wait, .. } => {
                Some(UnpumpedGrpcUpload::Channel(Arc::clone(client_wait)))
            }
            _ => None,
        }
    }
}

/// Terminal error of a native-gRPC streaming upload cut by the client RPC
/// deadline. A compiled-in literal; hyper turns it into RST_STREAM.
const GRPC_UPLOAD_RPC_DEADLINE_MESSAGE: &str =
    "gRPC request upload ended: client RPC deadline exceeded";

/// Attach the client RPC deadline to an HTTP/2 backend request as hyper's
/// `Http2BodyDeadline` (hyper patch 007). The request body pipe then resets the
/// stream at the deadline from its own task, whatever it is parked on — the
/// client upload, or backend flow control with a chunk it cannot yet send —
/// so a still-open upload cannot keep either half of the backend exchange
/// alive past the RPC budget. A body that has already been sent in full arms
/// nothing.
pub(crate) fn attach_grpc_upload_deadline(
    extensions: &mut http::Extensions,
    deadline: Option<tokio::time::Instant>,
) {
    if let Some(deadline) = deadline {
        extensions.insert(hyper::ext::Http2BodyDeadline::new(deadline.into_std()));
    }
}

/// Arm [`GrpcBody::Streaming`]'s client RPC deadline. Its timer is created only
/// if the upload has to wait (see `UploadRpcDeadline`), so an upload consumed
/// in ready polls registers none; any timer is dropped with the body as soon as
/// the upload completes.
pub(crate) fn streaming_upload_rpc_deadline(
    deadline: Option<tokio::time::Instant>,
) -> Option<crate::proxy::body::UploadRpcDeadline> {
    deadline.map(crate::proxy::body::UploadRpcDeadline::new)
}

impl Drop for GrpcBody {
    fn drop(&mut self) {
        // Publish whatever the streamed upload actually forwarded before it was
        // abandoned. `Drop` is the only terminal signal a cancelled, reset, or
        // never-polled upload reaches, so without this a partial upload would
        // bill zero uploaded bytes. Idempotent with the EOF/error publications
        // in `poll_frame`.
        if let GrpcBody::Streaming {
            bytes_seen,
            request_bytes,
            ..
        } = self
            && let Some(accounting) = request_bytes.as_mut()
        {
            accounting.publish(*bytes_seen as u64);
        }
        // Preserve the source observer for probe/accounting publication. Hyper
        // can drop this body with final DATA still queued inside h2; backend
        // stream affinity is owned separately by the request extension.
        let upload_observer = match self {
            GrpcBody::Streaming {
                upload_observer, ..
            }
            | GrpcBody::Channel {
                upload_observer, ..
            } => upload_observer.as_ref(),
            GrpcBody::Buffered(_) | GrpcBody::BufferedWithTrailers { .. } | GrpcBody::Pumped(_) => {
                None
            }
        };
        if let Some(observer) = upload_observer {
            observer.on_upload_terminated();
        }
    }
}

impl http_body::Body for GrpcBody {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            GrpcBody::Buffered(full) => Pin::new(full)
                .poll_frame(cx)
                .map_err(|never| match never {}),
            GrpcBody::BufferedWithTrailers { data, trailers } => {
                // Skip an empty DATA frame so hyper does not emit a zero-length
                // frame before the trailers block.
                if let Some(bytes) = data.take()
                    && !bytes.is_empty()
                {
                    return Poll::Ready(Some(Ok(Frame::data(bytes))));
                }
                match trailers.take() {
                    Some(trailers) => Poll::Ready(Some(Ok(Frame::trailers(trailers)))),
                    None => Poll::Ready(None),
                }
            }
            GrpcBody::Pumped(source) => source.poll_frame(cx),
            GrpcBody::Streaming {
                require_end_stream,
                incoming,
                native_prefix,
                bytes_seen,
                max_bytes,
                exceeded,
                request_bytes,
                grpc_messages,
                grpc_scanner,
                auth_deadline,
                rpc_deadline,
                trailer_credential_header_names,
                client_wait,
                ..
            } => {
                if let Some(deadline) = auth_deadline
                    && deadline.expired(cx)
                {
                    // Terminal: the authorization bound replaced the rest of
                    // the upload with an error, so publish what was forwarded.
                    if let Some(accounting) = request_bytes.as_mut() {
                        accounting.publish(*bytes_seen as u64);
                    }
                    return Poll::Ready(Some(Err(deadline.message().into())));
                }
                // The client RPC deadline ends a still-open upload the same way:
                // an error here makes hyper reset the backend stream, which is
                // the only way to end BOTH halves of a duplex exchange.
                if let Some(deadline) = rpc_deadline.as_mut()
                    && deadline.expired(cx)
                {
                    if let Some(accounting) = request_bytes.as_mut() {
                        accounting.publish(*bytes_seen as u64);
                    }
                    return Poll::Ready(Some(Err(GRPC_UPLOAD_RPC_DEADLINE_MESSAGE.into())));
                }
                if let Some(state) = native_prefix.as_deref_mut()
                    && let Some(data) = state.prefix.take()
                    && !data.is_empty()
                {
                    *bytes_seen = bytes_seen.saturating_add(data.len());
                    if *max_bytes > 0 && *bytes_seen > *max_bytes {
                        exceeded.store(true, Ordering::Release);
                        publish_grpc_upload_bytes(request_bytes, *bytes_seen);
                        return Poll::Ready(Some(Err(format!(
                            "gRPC request payload exceeds maximum of {} bytes",
                            max_bytes
                        )
                        .into())));
                    }
                    if let Some(guard) = state.framing_guard.as_mut()
                        && let Err(msg) = guard.push(&data)
                    {
                        publish_grpc_upload_bytes(request_bytes, *bytes_seen);
                        return Poll::Ready(Some(Err(msg.into())));
                    }
                    if let (Some(messages), Some(scanner)) =
                        (grpc_messages.as_ref(), grpc_scanner.as_mut())
                    {
                        scanner.push(&data, messages);
                    }
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
                let polled = loop {
                    match incoming.poll_frame_with_trailer_credentials(
                        cx,
                        crate::proxy::body::trailer_credential_names(
                            trailer_credential_header_names,
                        ),
                    ) {
                        // A zero-length DATA frame carries no message content;
                        // forwarding it would put an empty DATA frame without
                        // END_STREAM on the backend connection, which h2 peers
                        // bound per connection (issue #5588). Read past it.
                        Poll::Ready(Some(Ok(frame)))
                            if frame.data_ref().is_some_and(|data| data.is_empty()) => {}
                        other => break other,
                    }
                };
                // Single writer (this body), so a relaxed load reads its own
                // last store; store only on change, so a flowing upload pays a
                // load per poll and nothing else.
                if let Some(evidence) = client_wait.as_deref() {
                    let flag = &evidence.waiting;
                    let waiting = polled.is_pending();
                    if flag.load(Ordering::Relaxed) != waiting {
                        flag.store(waiting, Ordering::Release);
                    }
                }
                match polled {
                    Poll::Ready(Some(Ok(frame))) => {
                        if let Some(data) = frame.data_ref() {
                            // Tally every forwarded DATA frame, limit or not:
                            // this counter is the request-byte observation the
                            // terminal summary bills on.
                            *bytes_seen = bytes_seen.saturating_add(data.len());
                            if *max_bytes > 0 && *bytes_seen > *max_bytes {
                                exceeded.store(true, Ordering::Release);
                                if let Some(accounting) = request_bytes.as_mut() {
                                    accounting.publish(*bytes_seen as u64);
                                }
                                // Return an error to RST_STREAM the request,
                                // preventing the backend from treating a truncated
                                // prefix as a completed stream.
                                return Poll::Ready(Some(Err(format!(
                                    "gRPC request payload exceeds maximum of {} bytes",
                                    max_bytes
                                )
                                .into())));
                            }
                            if let Some(state) = native_prefix.as_deref_mut()
                                && let Some(guard) = state.framing_guard.as_mut()
                                && let Err(msg) = guard.push(data)
                            {
                                publish_grpc_upload_bytes(request_bytes, *bytes_seen);
                                return Poll::Ready(Some(Err(msg.into())));
                            }
                            if let (Some(messages), Some(scanner)) =
                                (grpc_messages.as_ref(), grpc_scanner.as_mut())
                            {
                                scanner.push(data, messages);
                            }
                        } else if frame.trailers_ref().is_some()
                            && let Some(state) = native_prefix.as_deref_mut()
                            && let Some(guard) = state.framing_guard.as_mut()
                            && let Err(msg) = guard.finish()
                        {
                            publish_grpc_upload_bytes(request_bytes, *bytes_seen);
                            return Poll::Ready(Some(Err(msg.into())));
                        }
                        Poll::Ready(Some(Ok(frame)))
                    }
                    Poll::Ready(Some(Err(e))) => {
                        if let Some(accounting) = request_bytes.as_mut() {
                            accounting.publish(*bytes_seen as u64);
                        }
                        // Ends like the EOF without END_STREAM below.
                        if *require_end_stream
                            && crate::proxy::upload_pump::is_h2_client_no_error_reset(e.as_ref())
                        {
                            if let Some(evidence) = client_wait.as_deref() {
                                evidence.client_fault.record_truncation();
                            }
                            let reset = crate::proxy::body::h2_upload_reset_error();
                            return Poll::Ready(Some(Err(reset)));
                        }
                        if let Some(evidence) = client_wait.as_deref() {
                            evidence.client_fault.record_error(e.as_ref());
                        }
                        Poll::Ready(Some(Err(e)))
                    }
                    Poll::Ready(None) => {
                        if let Some(accounting) = request_bytes.as_mut() {
                            accounting.publish(*bytes_seen as u64);
                        }
                        // h2's receive state tells an EOF backed by the client's
                        // END_STREAM apart from any other end of the body. The
                        // authenticated pump checks that original receive state
                        // before converting EOF into its own terminal; this
                        // check covers the bare Incoming.
                        if *require_end_stream && !incoming.is_end_stream() {
                            if let Some(evidence) = client_wait.as_deref() {
                                evidence.client_fault.record_truncation();
                            }
                            let reset = crate::proxy::body::h2_upload_reset_error();
                            return Poll::Ready(Some(Err(reset)));
                        }
                        if let Some(state) = native_prefix.as_deref_mut() {
                            if let Some(guard) = state.framing_guard.as_mut()
                                && let Err(msg) = guard.finish()
                            {
                                return Poll::Ready(Some(Err(msg.into())));
                            }
                            if let Some(trailers) = state.trailers.take()
                                && let Some(trailers) =
                                    crate::proxy::body::sanitize_peeked_request_trailers(
                                        trailers,
                                        trailer_credential_header_names,
                                    )
                            {
                                return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                            }
                        }
                        // Clean source EOF: h2 may still hold queued upload DATA.
                        Poll::Ready(None)
                    }
                    Poll::Pending => {
                        // The upload is about to wait: only now does the RPC
                        // deadline need a timer to wake it (armed lazily).
                        if let Some(deadline) = rpc_deadline.as_mut()
                            && deadline.arm(cx)
                        {
                            if let Some(accounting) = request_bytes.as_mut() {
                                accounting.publish(*bytes_seen as u64);
                            }
                            return Poll::Ready(Some(Err(GRPC_UPLOAD_RPC_DEADLINE_MESSAGE.into())));
                        }
                        Poll::Pending
                    }
                }
            }
            GrpcBody::Channel {
                auth_deadline,
                grpc_deadline_at,
                receiver,
                bytes_seen,
                max_bytes,
                exceeded,
                cancelled,
                cancelled_terminal,
                forwarded_bytes,
                frontend_failure_relayed,
                grpc_messages,
                grpc_scanner,
                client_wait,
                ..
            } => {
                if *cancelled_terminal {
                    return Poll::Ready(None);
                }
                // The H3 pump owns the expiry timer and wakes this queue on
                // cancellation. This clock-only gate also rejects queued DATA
                // without allocating a second timer on the ready-frame path.
                if let Some((deadline, family, latch)) = auth_deadline {
                    let bound = super::auth_lifetime::ComposedAuthBound::compose(
                        *grpc_deadline_at,
                        Some(*deadline),
                    );
                    if bound
                        .deadline()
                        .is_some_and(|at| tokio::time::Instant::now() >= at)
                    {
                        let message = match bound.expired_authorization() {
                            Some(termination) => {
                                latch.record_once(termination, *family);
                                termination.grpc_message()
                            }
                            None => "gRPC client deadline exceeded",
                        };
                        *cancelled_terminal = true;
                        cancelled.store(true, Ordering::Release);
                        return Poll::Ready(Some(Err(message.into())));
                    }
                }
                // Poll the queue before the cancellation acquire. This makes
                // the acquire below the linearization point for a ready frame:
                // shutdown published while `poll_recv` is observing queued
                // DATA discards that frame instead of letting one final chunk
                // cross the backend boundary. If the queue is pending, the
                // response-side shutdown also wakes the pump, whose sender
                // drop wakes this receiver.
                //
                // `client_wait` is cleared before the poll: taking a frame
                // frees queue capacity, so the reader can be back on the
                // client before this poll returns it. Single writer (this
                // body), so a relaxed load reads its own last store and a poll
                // that follows a ready one writes nothing.
                if client_wait.load(Ordering::Relaxed) {
                    client_wait.store(false, Ordering::Release);
                }
                let next_frame = loop {
                    match receiver.poll_recv(cx) {
                        // Never relay a zero-length DATA frame to the backend
                        // (see the `Streaming` arm, issue #5588).
                        Poll::Ready(Some(Ok(frame)))
                            if frame.data_ref().is_some_and(|data| data.is_empty()) => {}
                        other => break other,
                    }
                };
                if next_frame.is_pending() {
                    client_wait.store(true, Ordering::Release);
                    // A frame queued between the empty poll above and the
                    // store must not leave the flag set: re-check the queue
                    // (the waker is registered, so that frame is taken on the
                    // next poll).
                    if !receiver.is_empty() {
                        client_wait.store(false, Ordering::Release);
                    }
                }
                if cancelled.load(Ordering::Acquire) {
                    *cancelled_terminal = true;
                    return Poll::Ready(Some(Err(
                        "gRPC request body upload cancelled before downstream EOF".into(),
                    )));
                }
                match next_frame {
                    Poll::Ready(Some(Ok(frame))) => {
                        if let Some(data) = frame.data_ref() {
                            if *max_bytes > 0 {
                                *bytes_seen = bytes_seen.saturating_add(data.len());
                                if *bytes_seen > *max_bytes {
                                    exceeded.store(true, Ordering::Release);
                                    // RST_STREAM the request so the backend cannot
                                    // treat the truncated prefix as a complete stream —
                                    // identical to the `Streaming` overflow branch.
                                    return Poll::Ready(Some(Err(format!(
                                        "gRPC request payload exceeds maximum of {} bytes",
                                        max_bytes
                                    )
                                    .into())));
                                }
                            }
                            forwarded_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                            if let (Some(messages), Some(scanner)) =
                                (grpc_messages.as_ref(), grpc_scanner.as_mut())
                            {
                                scanner.push(data, messages);
                            }
                        }
                        Poll::Ready(Some(Ok(frame)))
                    }
                    // The pump task signals a frontend upload failure with `Err(())`
                    // so we RST the backend instead of sending a clean END_STREAM
                    // that the backend would mistake for a completed request.
                    Poll::Ready(Some(Err(()))) => {
                        if let Some(relayed) = frontend_failure_relayed {
                            relayed.store(true, Ordering::Release);
                        }
                        Poll::Ready(Some(Err(
                            "gRPC request body upload failed (frontend stream error)".into(),
                        )))
                    }
                    Poll::Ready(None) => Poll::Ready(None),
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            GrpcBody::Buffered(full) => full.is_end_stream(),
            GrpcBody::BufferedWithTrailers { data, trailers } => {
                data.is_none() && trailers.is_none()
            }
            GrpcBody::Pumped(source) => source.is_end_stream(),
            GrpcBody::Streaming {
                incoming,
                native_prefix,
                exceeded,
                ..
            } => {
                let prefix_clear = native_prefix.as_deref().is_none_or(|state| {
                    state.prefix.is_none()
                        && state.trailers.is_none()
                        && state
                            .framing_guard
                            .as_ref()
                            .is_none_or(GrpcStreamingFrameGuard::is_clean_boundary)
                });
                prefix_clear && (incoming.is_end_stream() || exceeded.load(Ordering::Relaxed))
            }
            // No cheap "channel closed" probe without polling; `false` is always
            // safe (hyper polls once more to observe `None`/overflow). The
            // `exceeded` short-circuit mirrors `Streaming`.
            GrpcBody::Channel {
                exceeded,
                cancelled_terminal,
                ..
            } => *cancelled_terminal || exceeded.load(Ordering::Relaxed),
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match self {
            GrpcBody::Buffered(full) => full.size_hint(),
            GrpcBody::BufferedWithTrailers { data, .. } => {
                // Exact DATA length only. The trailers block is header bytes,
                // not content, so it must not appear in the size hint hyper
                // uses to frame (and length-declare) the request body.
                let mut hint = http_body::SizeHint::new();
                hint.set_exact(data.as_ref().map_or(0, Bytes::len) as u64);
                hint
            }
            // The pump snapshotted the same exact DATA hint before the buffer
            // moved across the bridge, so `Content-Length` framing is unchanged.
            GrpcBody::Pumped(source) => source.size_hint(),
            GrpcBody::Streaming {
                incoming,
                native_prefix,
                ..
            } => {
                if native_prefix
                    .as_deref()
                    .is_some_and(|state| state.prefix.is_some() || state.trailers.is_some())
                {
                    http_body::SizeHint::default()
                } else {
                    incoming.size_hint()
                }
            }
            GrpcBody::Channel { .. } => http_body::SizeHint::default(),
        }
    }
}

thread_local! {
    /// Reused per-thread buffer for gRPC pool-key construction on the
    /// request hot path. Mirrors the zero-allocation strategy used by
    /// `HTTP2_POOL_KEY_BUF` in `http2_pool.rs` so `get_sender()` performs
    /// zero `String` allocations on cache-hit calls from the same tokio
    /// worker thread.
    ///
    /// The buffer is reset before each lookup. Owned `String` keys are still
    /// produced via `.clone()` on the cache-miss path (cold start, new
    /// backends), so the allocation moves off the cache-hit fast path
    /// entirely.
    ///
    /// Cannot be borrowed across `await`. `with_grpc_pool_key` and the
    /// pre-/post-await scopes in `get_sender` keep every `borrow_mut()`
    /// inside a synchronous block.
    static GRPC_POOL_KEY_BUF: RefCell<String> = RefCell::new(String::with_capacity(128));
}

/// Run `f` against a thread-local buffer pre-populated with the gRPC pool
/// key for `proxy` (no shard suffix). Callers can append `#<shard>` via
/// `write_grpc_shard_key_inplace` using `buf.len()` as `base_len`.
///
/// The closure must be synchronous -- the underlying `RefCell::borrow_mut`
/// cannot cross an `.await`. `now_or_never(...)` polling and DashMap
/// lookups are fine.
fn with_grpc_pool_key<R>(
    proxy: &Proxy,
    global_pool_config: &PoolConfig,
    client_cert_path: Option<&str>,
    client_key_path: Option<&str>,
    svid_generation: Option<u64>,
    f: impl FnOnce(&mut String) -> R,
) -> R {
    GRPC_POOL_KEY_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        write_grpc_pool_key(
            &mut buf,
            &proxy.backend_host,
            proxy.backend_port,
            proxy,
            global_pool_config,
            client_cert_path,
            client_key_path,
            svid_generation,
        );
        f(&mut buf)
    })
}

#[allow(clippy::too_many_arguments)]
fn write_grpc_pool_key(
    buf: &mut String,
    host: &str,
    port: u16,
    proxy: &Proxy,
    global_pool_config: &PoolConfig,
    client_cert_path: Option<&str>,
    client_key_path: Option<&str>,
    svid_generation: Option<u64>,
) {
    use std::fmt::Write;
    buf.clear();
    // TLS intent comes from the backend scheme; flavor (gRPC vs plain HTTP)
    // is detected at request time and doesn't affect pool identity — an
    // Https pool entry serves both gRPC and Plain requests.
    let tls = matches!(proxy.backend_scheme, Some(BackendScheme::Https)) as u8;
    append_pool_key_component(buf, host);
    let _ = write!(buf, "|{port}|{tls}|");
    append_optional_pool_key_component(buf, proxy.dns_override.as_deref());
    buf.push('|');
    // Subset name partitions gRPC pools so two proxies that share
    // `(host, port, scheme, dns_override)` but select different
    // DestinationRule subsets cannot share an H2 gRPC sender even when their
    // TLS material is byte-identical. Empty when the proxy has no
    // `upstream_subset`.
    append_optional_pool_key_component(buf, proxy.upstream_subset.as_deref());
    buf.push('|');
    // Effective `PoolConfig::for_proxy(...).http2_max_concurrent_streams` is
    // baked into the hyper builder (`max_concurrent_streams` +
    // `initial_max_send_streams`), so it must participate in pool identity.
    // Resolved here without cloning `PoolConfig`. Placed after subset and
    // before TLS fields so `SvidGenerationMatcher` still sees `|svidg=…` as
    // the final (pre-shard) segment. Effective `None` → `none` (unlimited)
    // so update/delete of a finite cap cannot reuse a connection built
    // under the prior limit; inherit-global and an explicit equal value
    // share a key.
    append_http2_max_concurrent_streams_pool_key(
        buf,
        global_pool_config.effective_http2_max_concurrent_streams(proxy),
    );
    buf.push('|');
    append_backend_tls_pool_key_fields(
        buf,
        &proxy.resolved_tls,
        client_cert_path,
        client_key_path,
        proxy.resolved_tls.verify_server_cert,
        svid_generation,
    );
}

fn grpc_pool_key_owned(
    proxy: &Proxy,
    svid_generation: Option<u64>,
    global_pool_config: &PoolConfig,
) -> String {
    let mut buf = String::with_capacity(128);
    write_grpc_pool_key(
        &mut buf,
        &proxy.backend_host,
        proxy.backend_port,
        proxy,
        global_pool_config,
        proxy.resolved_tls.client_cert_path.as_deref(),
        proxy.resolved_tls.client_key_path.as_deref(),
        svid_generation,
    );
    buf
}

fn write_grpc_shard_key_inplace(buf: &mut String, base_len: usize, shard: usize) {
    buf.truncate(base_len);
    buf.push('#');
    if shard < 10 {
        buf.push((b'0' + shard as u8) as char);
    } else {
        use std::fmt::Write;
        let _ = write!(buf, "{shard}");
    }
}

/// gRPC-specific HTTP/2 connection pool.
///
/// Manages reusable HTTP/2 connections to gRPC backends. Unlike the reqwest-based
/// `ConnectionPool`, this uses hyper's HTTP/2 client directly to support h2c
/// (cleartext HTTP/2) and trailer forwarding.
///
/// Honors the same configuration as the HTTP pool:
/// - Global `PoolConfig` from environment variables
/// - Per-proxy overrides (`pool_*` fields on `Proxy`)
/// - Global mTLS and CA bundle settings from `EnvConfig`
/// - Background idle connection cleanup
pub struct GrpcConnectionPool {
    pool: Arc<GenericPool<GrpcPoolManager>>,
    rr_counters: Arc<DashMap<String, Arc<AtomicUsize>>>,
    /// Shard keys whose affinity or spill create failed or was cancelled, with the
    /// failure time (issue #5588). Until [`SHARD_CREATE_BACKOFF`] passes, a
    /// missing or closed shard listed here is treated like any other missing
    /// shard: the probe borrows a ready neighbour without starting another
    /// create (a DestinationRule `maxConnections` below the shard count, or a
    /// backend refusing new connections). Consulted only when the preferred
    /// shard is missing or closed. Shared with the detached shard fills.
    shard_create_backoff: Arc<ShardCreateBackoff>,
    /// Shard keys with a detached background create in flight: a call whose
    /// affinity or spill shard is missing or closed borrows a ready sibling
    /// and starts at most one create per key here. Entries live only while
    /// their create runs, and each holds one permit of the pool's small
    /// background-create budget, so the set never outgrows that budget.
    shard_fills: Arc<DashMap<String, ()>>,
    /// Live HTTP/2 frontend connections per affinity slot for this pool's
    /// gateway (`frontend_affinity`). Per pool rather than process-global, so
    /// separate gateways and in-process tests never share balance state.
    frontend_slots: Arc<crate::proxy::frontend_affinity::SlotTable>,
    /// Per-gateway debug counters proving whether native gRPC dispatches used
    /// the direct `Prebuilt` passthrough lane or a `Materialized` header map.
    /// Compiled out in release builds.
    #[cfg(debug_assertions)]
    pub(crate) streaming_prebuilt_dispatches: Arc<AtomicU64>,
    #[cfg(debug_assertions)]
    pub(crate) materialized_dispatches: Arc<AtomicU64>,
}

#[derive(Clone)]
struct GrpcPoolManager {
    global_pool_config: PoolConfig,
    global_env_config: crate::config::EnvConfig,
    dns_cache: DnsCache,
    tls_policy: Option<Arc<TlsPolicy>>,
    crls: crate::tls::SharedCrlList,
    tls_configs: BackendTlsConfigCache,
    backend_svid_generation: BackendSvidGeneration,
    workload_svid_cert_path: Option<String>,
    /// Shared gateway-wide DestinationRule `connectionPool.tcp.maxConnections`
    /// counter, installed once by `ProxyState` via
    /// [`GrpcConnectionPool::attach_backend_conn_limit`]. Unset for focused
    /// tests and standalone callers, in which case no cap is enforced. Read
    /// only on the cold connection-establishment path.
    backend_conn_limit: OnceLock<SharedBackendConnectionLimiter>,
    /// The gateway's backend capability registry, installed once by
    /// `ProxyState` via [`GrpcConnectionPool::attach_backend_capabilities`].
    /// Unset for focused tests and standalone callers, in which case a failed
    /// handshake is judged by its own bytes alone. Read and written only on the
    /// cold connection-establishment path.
    backend_capabilities: OnceLock<SharedBackendCapabilityRegistry>,
}

impl Default for GrpcConnectionPool {
    fn default() -> Self {
        Self::new(
            PoolConfig::default(),
            crate::config::EnvConfig::default(),
            DnsCache::new(DnsConfig::default()),
            None,
            Arc::new(Vec::new()),
        )
    }
}

impl GrpcConnectionPool {
    pub fn new(
        global_pool_config: PoolConfig,
        global_env_config: crate::config::EnvConfig,
        dns_cache: DnsCache,
        tls_policy: Option<Arc<TlsPolicy>>,
        crls: crate::tls::CrlList,
    ) -> Self {
        Self::new_with_svid_generation(
            global_pool_config,
            global_env_config,
            dns_cache,
            tls_policy,
            crls,
            Arc::new(std::sync::atomic::AtomicU64::new(0)),
        )
    }

    pub fn new_with_svid_generation(
        global_pool_config: PoolConfig,
        global_env_config: crate::config::EnvConfig,
        dns_cache: DnsCache,
        tls_policy: Option<Arc<TlsPolicy>>,
        crls: crate::tls::CrlList,
        backend_svid_generation: BackendSvidGeneration,
    ) -> Self {
        Self::new_with_svid_generation_and_shared_crls(
            global_pool_config,
            global_env_config,
            dns_cache,
            tls_policy,
            crate::tls::shared_crl_list(crls),
            backend_svid_generation,
        )
    }

    pub fn new_with_svid_generation_and_shared_crls(
        global_pool_config: PoolConfig,
        global_env_config: crate::config::EnvConfig,
        dns_cache: DnsCache,
        tls_policy: Option<Arc<TlsPolicy>>,
        crls: crate::tls::SharedCrlList,
        backend_svid_generation: BackendSvidGeneration,
    ) -> Self {
        let cleanup_interval =
            Duration::from_secs(global_env_config.pool_cleanup_interval_seconds.max(1));
        let shards = crate::util::sharding::pool_shard_amount(global_env_config.pool_shard_amount);
        let workload_svid_cert_path = global_env_config.gateway_svid_cert_path.clone();
        let manager = Arc::new(GrpcPoolManager {
            global_pool_config: global_pool_config.clone(),
            global_env_config,
            dns_cache,
            tls_policy,
            crls,
            tls_configs: BackendTlsConfigCache::with_shards(shards),
            backend_svid_generation,
            workload_svid_cert_path,
            backend_conn_limit: OnceLock::new(),
            backend_capabilities: OnceLock::new(),
        });

        Self {
            pool: GenericPool::new(manager, global_pool_config, cleanup_interval, shards),
            rr_counters: Arc::new(DashMap::with_shard_amount(shards)),
            shard_create_backoff: Arc::new(ShardCreateBackoff::new(shards)),
            shard_fills: Arc::new(DashMap::with_shard_amount(shards)),
            frontend_slots: Arc::new(crate::proxy::frontend_affinity::SlotTable::new()),
            #[cfg(debug_assertions)]
            streaming_prebuilt_dispatches: Arc::new(AtomicU64::new(0)),
            #[cfg(debug_assertions)]
            materialized_dispatches: Arc::new(AtomicU64::new(0)),
        }
    }

    /// The affinity slot table HTTP/2 frontend connections of this gateway
    /// draw from.
    pub fn frontend_slot_table(&self) -> &Arc<crate::proxy::frontend_affinity::SlotTable> {
        &self.frontend_slots
    }

    /// Install the gateway-wide `connectionPool.tcp.maxConnections` counter so
    /// this pool's physical H2 connections are admitted against the same
    /// per-destination ceiling as WebSocket, raw TCP, and the other pooled
    /// transports. Idempotent; later calls are ignored.
    pub fn attach_backend_conn_limit(&self, limiter: SharedBackendConnectionLimiter) {
        let _ = self.pool.manager().backend_conn_limit.set(limiter);
    }

    /// Install the backend capability registry, so a failed HTTP/2 handshake is
    /// judged against the HTTP versions the target has already served, and a
    /// completed one is recorded there. Idempotent; later calls are ignored.
    pub fn attach_backend_capabilities(&self, registry: SharedBackendCapabilityRegistry) {
        let _ = self.pool.manager().backend_capabilities.set(registry);
    }

    /// Number of connections in the pool (for metrics).
    pub fn pool_size(&self) -> usize {
        self.pool.pool_size()
    }

    /// Drain generation-keyed TLS configs **and** `rr_counters` for a
    /// retired SVID generation.
    ///
    /// Called from the rotation consumer's unconditional retirement loop
    /// (`BackendPoolFamily::drain_tls_config_cache`), including when
    /// `FERRUM_MESH_SVID_ROTATION_DRAIN_SECONDS=0`. This `retain` is a
    /// release of already-unreachable entries, not a connection
    /// withdrawal. Live pooled senders stay until idle prune or
    /// `force_drain_*`.
    ///
    /// A cold `rr_counters` insert that captured generation `N` can still
    /// race this sweep. That race is closed on the cold-insert path by
    /// `get_or_seed_rr_counter`: after inserting, it drops the exact key when
    /// the live SVID generation has already moved on. The `Arc` counter
    /// already handed to the in-flight request is kept.
    pub fn drain_backend_tls_config_cache_svid_generation(&self, generation: u64) {
        self.pool
            .manager()
            .tls_configs
            .drain_svid_generation(generation);
        let matcher = SvidGenerationMatcher::new(generation);
        self.rr_counters.retain(|key, _| !matcher.matches(key));
    }

    pub fn clear_backend_tls_config_cache(&self) {
        self.pool.manager().tls_configs.clear();
    }

    pub fn force_drain_svid_generation(&self, generation: u64) {
        let matcher = SvidGenerationMatcher::new(generation);
        self.pool.invalidate_matching(|key| matcher.matches(key));
        self.rr_counters.retain(|key, _| !matcher.matches(key));
    }

    pub fn force_drain_all(&self) {
        self.pool.clear();
        self.rr_counters.clear();
    }

    /// Drop every cached sender for `proxy` so the next acquisition dials fresh.
    ///
    /// Call after a pooled `send_request` fails with hyper `is_canceled`
    /// (request never left the client) while racing a backend GOAWAY /
    /// connection-age close. Waiting for `is_closed()` on the next
    /// `cached()` probe is racy — the dying sender can still look healthy
    /// for one more poll — so the whole host shard ring is cleared.
    /// Sibling shards reconnect lazily on the next miss.
    pub fn invalidate_shards_for_proxy(&self, proxy: &Proxy) {
        let pool_config = self.pool.manager().global_pool_config.for_proxy(proxy);
        let shard_count = pool_config.http2_connections_per_host.max(1);
        let svid_generation = self.pool.manager().svid_generation_for_proxy(proxy);
        self.with_pool_key(proxy, svid_generation, |key_buf| {
            let base_len = key_buf.len();
            for shard in 0..shard_count {
                Self::write_shard_key_inplace(key_buf, base_len, shard);
                self.pool.invalidate(key_buf);
            }
        });
    }

    /// Allocating version of the pool key, used by [`Self::pool_key_for_warmup`]
    /// where the key must outlive the thread-local buffer.
    #[allow(dead_code)]
    fn pool_key_owned(proxy: &Proxy) -> String {
        grpc_pool_key_owned(proxy, None, &PoolConfig::default())
    }

    /// Expose the base pool key for warmup deduplication (without shard suffix).
    /// `pub` for parity with `Http2ConnectionPool::pool_key_for_warmup` so
    /// external integration/unit tests can verify pool-key partitioning
    /// behavior (e.g., GAP-3B subset partitioning regression guard in
    /// `tests/unit/gateway_core/pool_key_tests.rs`).
    pub fn pool_key_for_warmup(proxy: &Proxy) -> String {
        Self::pool_key_owned(proxy)
    }

    /// Unsharded gRPC base key using `global` as the `PoolConfig` layer
    /// `for_proxy` / `effective_http2_max_concurrent_streams` resolve against.
    ///
    /// `pool_key_for_warmup` is this with `svid_generation = None` and
    /// `PoolConfig::default()`. Runtime `get_sender` uses the pool manager's
    /// global instead of reconstructing `PoolConfig` a second time.
    pub fn pool_key_with_global(
        proxy: &Proxy,
        svid_generation: Option<u64>,
        global: &PoolConfig,
    ) -> String {
        grpc_pool_key_owned(proxy, svid_generation, global)
    }

    /// TLS-config cache key (no host/port). Used by unit tests to prove two
    /// endpoints sharing trust material reuse one `ClientConfig`.
    pub fn tls_config_cache_key_for_warmup(proxy: &Proxy, svid_generation: Option<u64>) -> String {
        backend_tls_config_cache_key(
            &proxy.resolved_tls,
            proxy.resolved_tls.client_cert_path.as_deref(),
            proxy.resolved_tls.client_key_path.as_deref(),
            proxy.resolved_tls.verify_server_cert,
            svid_generation,
        )
    }

    /// Drop `rr_counters` for withdrawn endpoints and TLS configs whose
    /// identity is no longer in `config`. Cold-path only (config publication);
    /// live endpoints and TLS identities are retained.
    pub fn retain_live_from_config(&self, config: &GatewayConfig) {
        let mut live_prefixes = HashSet::new();
        let mut live_tls_keys = HashSet::new();
        let mut prefix_buf = String::with_capacity(64);

        for proxy in &config.proxies {
            write_backend_host_port_prefix(
                &mut prefix_buf,
                &proxy.backend_host,
                proxy.backend_port,
            );
            live_prefixes.insert(prefix_buf.clone());
            let svid = self.pool.manager().svid_generation_for_proxy(proxy);
            live_tls_keys.insert(self.pool.manager().tls_config_cache_key_owned(proxy, svid));
        }
        for upstream in &config.upstreams {
            for target in &upstream.targets {
                write_backend_host_port_prefix(&mut prefix_buf, &target.host, target.port);
                live_prefixes.insert(prefix_buf.clone());
            }
        }

        self.rr_counters.retain(|key, _| {
            pool_key_host_port_prefix(key)
                .map(|prefix| live_prefixes.contains(prefix))
                .unwrap_or(true)
        });
        self.pool.manager().tls_configs.retain_keys(&live_tls_keys);
    }

    pub fn insert_rr_counter_for_tests(&self, key: impl Into<String>) {
        self.rr_counters
            .insert(key.into(), Arc::new(AtomicUsize::new(0)));
    }

    /// Production cold-insert path for `rr_counters`, including the
    /// post-insert stale-generation removal. Used by integration tests to
    /// prove insert-before-retire and retire-before-insert without a live
    /// backend handshake.
    pub fn get_or_seed_rr_counter_for_tests(
        &self,
        key: &str,
        captured_svid_generation: Option<u64>,
    ) -> Arc<AtomicUsize> {
        crate::proxy::http2_pool::get_or_seed_rr_counter(
            &self.rr_counters,
            key,
            captured_svid_generation,
            &self.pool.manager().backend_svid_generation,
        )
    }

    pub fn rr_counter_len(&self) -> usize {
        self.rr_counters.len()
    }

    /// Shard keys currently backed off after a failed affinity or spill
    /// create.
    pub fn shard_create_backoff_len(&self) -> usize {
        self.shard_create_backoff.backed_off_keys()
    }

    /// Physical failure records and bounded FIFO eviction operations. Exposed
    /// for outage/fanout regression coverage, not logical request counts.
    #[doc(hidden)]
    pub fn shard_create_backoff_work(&self) -> (usize, usize) {
        self.shard_create_backoff.work()
    }

    /// Background shard creates currently in flight. Exposed for borrow and
    /// fill regression coverage.
    #[doc(hidden)]
    pub fn shard_fills_in_flight(&self) -> usize {
        self.shard_fills.len()
    }

    /// Available request-path and background creation permits. Exposed for
    /// background-fill budget regression coverage.
    #[doc(hidden)]
    pub fn creation_permits_for_test(&self) -> (usize, usize) {
        self.pool.creation_permits_for_test()
    }

    fn shard_create_backed_off(&self, key: &str) -> bool {
        self.shard_create_backoff.backed_off(key)
    }

    fn round_robin_start(
        &self,
        base_key: &str,
        svid_generation: Option<u64>,
        shard_count: usize,
    ) -> usize {
        let rr = crate::proxy::http2_pool::get_or_seed_rr_counter(
            &self.rr_counters,
            base_key,
            svid_generation,
            &self.pool.manager().backend_svid_generation,
        );
        rr.fetch_add(1, Ordering::Relaxed) % shard_count
    }

    /// One synchronous sweep of the shard ring from `start`. Any shard whose
    /// cached sender is immediately ready wins; `now_or_never` never awaits,
    /// so there is no per-shard stall.
    ///
    /// With `create_if_missing`, a missing or closed `start` shard (not on a
    /// create cooldown) is still swept past: a ready sibling is returned as
    /// [`GrpcProbe::Borrowed`] so the caller fills the shard in the
    /// background, and only a ring with no ready shard falls through to the
    /// awaited create.
    fn probe_shards(
        &self,
        key_buf: &mut String,
        base_len: usize,
        start: usize,
        shard_count: usize,
        create_if_missing: bool,
        affinity_open_streams: Option<usize>,
    ) -> GrpcProbe {
        #[cfg(feature = "bench-pool-profile")]
        let mut saw_busy = false;
        let mut fill_start = false;
        for offset in 0..shard_count {
            let shard = (start + offset) % shard_count;
            Self::write_shard_key_inplace(key_buf, base_len, shard);

            crate::profile_pool_event!(Probe);
            let cached = crate::profile_pool_sync!(Probe, self.pool.cached(key_buf));
            if let Some(mut sender) = cached {
                match crate::profile_pool_ready!(futures_util::FutureExt::now_or_never(
                    sender.ready()
                )) {
                    Some(Ok(())) => {
                        let peer_max = sender.peer_max_streams();
                        // A backend allowing no new streams (a draining
                        // `SETTINGS_MAX_CONCURRENT_STREAMS` of 0) would queue
                        // the call inside h2: skip it like a busy shard, so
                        // a sibling serves the call and nothing pins to it.
                        if peer_max == 0 {
                            #[cfg(feature = "bench-pool-profile")]
                            {
                                saw_busy = true;
                            }
                            continue;
                        }
                        if offset == 0 && Self::over_peer_limit(peer_max, affinity_open_streams) {
                            return GrpcProbe::OverPeerLimit;
                        }
                        crate::profile_pool_event!(WarmHit);
                        return if fill_start {
                            GrpcProbe::Borrowed(sender)
                        } else {
                            GrpcProbe::Ready(sender)
                        };
                    }
                    Some(Err(_)) => {
                        self.pool.invalidate(key_buf);
                        // A closed preferred shard is refilled, as a missing
                        // one is below.
                        if offset == 0 && create_if_missing {
                            fill_start = !self.shard_create_backed_off(key_buf);
                        }
                    }
                    // Not ready yet. A hyper HTTP/2 sender reports ready
                    // whenever its connection is open, however many streams it
                    // carries, so this arm is not a load signal (the affinity
                    // bound is what limits one client's share of a shard).
                    // Skip — it falls through to phase 2, where
                    // `create_or_get_existing_owned` checks `cached()` first;
                    // the existing sender is still healthy (`!is_closed()`), so
                    // the create closure never runs and the pool does NOT grow
                    // beyond the shard ring.
                    None => {
                        #[cfg(feature = "bench-pool-profile")]
                        {
                            saw_busy = true;
                        }
                    }
                }
            } else if offset == 0 && create_if_missing {
                // The preferred shard does not exist yet. A shard whose create
                // failed recently is borrowed around without a new create.
                fill_start = !self.shard_create_backed_off(key_buf);
            }
        }

        #[cfg(feature = "bench-pool-profile")]
        crate::pool_profile::event(if saw_busy {
            crate::pool_profile::Event::BusyFallback
        } else {
            crate::pool_profile::Event::MissFallback
        });
        GrpcProbe::Miss
    }

    /// Whether a frontend connection with `affinity_open_streams` open streams
    /// (this call included) has more than a backend currently allowing
    /// `peer_max` concurrent streams lets it pin there.
    fn over_peer_limit(peer_max: usize, affinity_open_streams: Option<usize>) -> bool {
        use crate::proxy::frontend_affinity::affinity_stream_limit;
        match affinity_open_streams {
            Some(open_streams) => open_streams > affinity_stream_limit(peer_max),
            None => false,
        }
    }

    /// Create the missing or closed shard `key` on a detached task while the
    /// current call is served by a ready sibling. Single-flight per key, and
    /// only while the pool's small background-create budget has a free
    /// permit: a fill already in flight, or no free permit, makes this a
    /// no-op and a later borrow tries again. A fill never waits for or holds a
    /// request-path creation permit, so slow or blackholed fills cannot delay
    /// a request-path create of another shard or backend. The create goes
    /// through the pool's coalesced creation path (so it also joins, or is
    /// joined by, an awaited create of the same key), re-checks the shard's
    /// create cooldown before dialling, and records a failure on that
    /// cooldown. Runs only on the borrow path, never for a warm hit.
    fn spawn_shard_fill(
        &self,
        proxy: &Proxy,
        svid_generation: Option<u64>,
        purpose: GrpcEstablishmentPurpose,
        key: &str,
        ring: ShardRing,
    ) {
        // A create of this key already pending (an awaited request-path create
        // or another fill) will publish the shard anyway: joining it would
        // only hold a background permit that another key's fill could use.
        if self.shard_fills.contains_key(key) || self.pool.has_pending_creation(key) {
            return;
        }
        // Sample the drain epoch now, not when the detached task first runs,
        // and make sure the captured SVID generation is still current (see
        // the direct HTTP/2 pool's `spawn_shard_fill`).
        let drain_epoch = self.pool.drain_epoch();
        if self.pool.manager().svid_generation_for_proxy(proxy) != svid_generation {
            return;
        }
        let Some(permit) = self.pool.try_background_create_permit() else {
            return;
        };
        match self.shard_fills.entry(key.to_owned()) {
            dashmap::mapref::entry::Entry::Occupied(_) => return,
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                vacant.insert(());
            }
        }
        let fill = ShardFill {
            fills: Arc::clone(&self.shard_fills),
            key: key.to_owned(),
        };
        let pool = Arc::clone(&self.pool);
        let backoff = Arc::clone(&self.shard_create_backoff);
        // Cold path: at most one clone per in-flight fill, not per request.
        let proxy = proxy.clone();
        tokio::spawn(async move {
            let key = fill.key.clone();
            let manager = Arc::clone(pool.manager());
            let create_backoff = Arc::clone(&backoff);
            let filled = pool
                .create_or_get_existing_owned_in_background(
                    key,
                    permit,
                    drain_epoch,
                    purpose.pool_caller(),
                    |attempt| note_grpc_establishment_join(attempt, purpose),
                    |attempt| note_grpc_establishment_waiter_failure(attempt, purpose),
                    // A create of this shard that failed after the fill was
                    // started leaves the sibling serving: no second dial.
                    |key| {
                        if backoff.backed_off(key) {
                            Self::ready_sibling(&pool, key, ring)
                        } else {
                            None
                        }
                    },
                    |key, attempt| async move {
                        let mut guard = ShardCreateGuard {
                            backoff: &create_backoff,
                            key: Some(key),
                        };
                        let created = manager
                            .create_connection(&proxy, svid_generation, purpose, Some(attempt))
                            .await;
                        if created.is_ok() {
                            guard.key = None;
                        }
                        created
                    },
                )
                .await;
            if let Err(error) = filled {
                debug!("gRPC pool: background shard create failed: {}", error);
            }
            drop(fill);
        });
    }

    fn ready_sibling(
        pool: &GenericPool<GrpcPoolManager>,
        key: &str,
        ring: ShardRing,
    ) -> Option<GrpcPooledSender> {
        let ShardRing {
            base_len,
            start,
            shards,
        } = ring;
        // Cold creator recheck only. Reuse the thread-local key buffer rather
        // than allocating one key per sibling, and never alias the borrowed
        // sender into the failed shard's cache entry.
        GRPC_POOL_KEY_BUF.with(|buf| {
            let mut buf = buf.borrow_mut();
            buf.clear();
            buf.push_str(&key[..base_len]);
            for offset in 1..shards {
                Self::write_shard_key_inplace(&mut buf, base_len, (start + offset) % shards);
                // Skip a sibling allowing no new streams, as the probe does:
                // the call would queue inside h2.
                if let Some(mut sender) = pool.cached(&buf)
                    && matches!(
                        futures_util::FutureExt::now_or_never(sender.ready()),
                        Some(Ok(()))
                    )
                    && sender.peer_max_streams() != 0
                {
                    return Some(sender);
                }
            }
            None
        })
    }

    pub fn contains_rr_counter(&self, key: &str) -> bool {
        self.rr_counters.contains_key(key)
    }

    pub fn backend_tls_config_cache(&self) -> &BackendTlsConfigCache {
        &self.pool.manager().tls_configs
    }

    /// Append a shard suffix in-place by truncating to `base_len` first.
    /// Avoids clearing and rewriting the base key on every shard iteration.
    fn write_shard_key_inplace(buf: &mut String, base_len: usize, shard: usize) {
        write_grpc_shard_key_inplace(buf, base_len, shard);
    }

    fn with_pool_key<R>(
        &self,
        proxy: &Proxy,
        svid_generation: Option<u64>,
        f: impl FnOnce(&mut String) -> R,
    ) -> R {
        let manager = self.pool.manager();
        with_grpc_pool_key(
            proxy,
            &manager.global_pool_config,
            manager.effective_client_cert_path(proxy),
            manager.effective_client_key_path(proxy),
            svid_generation,
            f,
        )
    }

    pub async fn get_sender(&self, proxy: &Proxy) -> Result<GrpcPooledSender, GrpcProxyError> {
        self.get_sender_with_purpose(proxy, GrpcEstablishmentPurpose::Request)
            .await
            .map(|(sender, _)| sender)
    }

    /// Acquire a sender for startup/reload backend capability classification.
    ///
    /// Same pool and handshake as [`Self::get_sender`]. Probe purpose quiets
    /// only an expected HTTP/1.1 h2c miss, and only when no live request
    /// participates in the coalesced create. A request waiter on the same
    /// pool key upgrades that attempt to the request-time WARN/ERROR.
    ///
    /// As in the direct HTTP/2 pool's probe, a pooled connection the backend is
    /// draining (`GOAWAY`) is dropped and the next is tried, so the verdict
    /// never rests on a connection that can take no new request.
    pub async fn get_sender_for_capability_probe(
        &self,
        proxy: &Proxy,
    ) -> Result<GrpcPooledSender, GrpcProxyError> {
        let pool_config = self.pool.manager().global_pool_config.for_proxy(proxy);
        // A draining connection leaves the pool once it is checked, so each
        // round looks at another shard and one more round always dials.
        for _ in 0..pool_config.http2_connections_per_host.max(1) {
            let (mut sender, origin) = self
                .get_sender_with_purpose(proxy, GrpcEstablishmentPurpose::CapabilityProbe)
                .await?;
            if origin == SenderOrigin::Dialed
                || pooled_h2_connection_accepts_streams(
                    &mut sender.inner,
                    GrpcBody::Buffered(Full::new(Bytes::new())),
                )
                .await
            {
                return Ok(sender);
            }
        }
        self.get_sender_with_purpose(proxy, GrpcEstablishmentPurpose::CapabilityProbe)
            .await
            .map(|(sender, _)| sender)
    }

    async fn get_sender_with_purpose(
        &self,
        proxy: &Proxy,
        purpose: GrpcEstablishmentPurpose,
    ) -> Result<(GrpcPooledSender, SenderOrigin), GrpcProxyError> {
        let future = self.get_sender_with_purpose_unprofiled(proxy, purpose);
        #[cfg(feature = "bench-pool-profile")]
        let future = crate::pool_profile::acquisition(
            crate::pool_profile::Family::Grpc,
            match purpose {
                GrpcEstablishmentPurpose::Request => crate::pool_profile::Purpose::Request,
                GrpcEstablishmentPurpose::CapabilityProbe => {
                    crate::pool_profile::Purpose::Capability
                }
            },
            future,
        );
        future.await
    }

    async fn get_sender_with_purpose_unprofiled(
        &self,
        proxy: &Proxy,
        purpose: GrpcEstablishmentPurpose,
    ) -> Result<(GrpcPooledSender, SenderOrigin), GrpcProxyError> {
        // A refused destination's TLS fails before the pool lookup and the
        // bounded TLS build queue; `get_tls_config` keeps the builder's own
        // check as a backstop. Cleartext h2c carries no TLS and is unaffected.
        if matches!(proxy.backend_scheme, Some(BackendScheme::Https)) {
            crate::tls::backend::refuse_backend_tls_if_refused(&proxy.resolved_tls)
                .map_err(grpc_backend_tls_config_error)?;
        }
        let pool_config = self.pool.manager().global_pool_config.for_proxy(proxy);
        let shard_count = pool_config.http2_connections_per_host.max(1);

        // Phase 1 (synchronous): build the pool key in the thread-local
        // buffer, pick a starting shard (the frontend connection's affinity
        // shard, or the per-host RR counter), and probe the shards for an
        // immediately-ready sender. On a cache hit
        // we return early without ever cloning the key. On a miss we clone
        // the buffer once into `selected_key` so the await below has an
        // owned String to hand to `create_or_get_existing_owned`.
        //
        // The closure body is synchronous — `now_or_never(sender.ready())`
        // polls once without yielding, and DashMap lookups never await — so
        // the `RefCell::borrow_mut()` lifetime stays inside this block.
        //
        // The drain epoch is sampled BEFORE the SVID generation is read (see
        // the direct HTTP/2 pool's `get_sender_unprofiled`).
        let drain_epoch = self.pool.drain_epoch();
        let svid_generation = self.pool.manager().svid_generation_for_proxy(proxy);
        let phase1 = crate::profile_pool_sync!(Phase1, {
            self.with_pool_key(proxy, svid_generation, |key_buf| -> GrpcPhase1 {
                let base_len = key_buf.len();

                // Where the probe starts (issue #5588, `frontend_affinity`): an
                // HTTP/2 frontend connection under its affinity bound goes to its
                // own shard, and one over it spills to the round-robin shard.
                // When that shard is missing or closed, a ready sibling serves
                // the call and the shard is created in the background, so the
                // pool still widens without the call waiting on a dial. A call
                // with no frontend connection in scope keeps the original
                // round-robin probe below.
                //
                // Round-robin counter is per-host, but on FIRST access we seed it
                // with a thread-local PRNG offset so a burst of concurrent
                // requests on a cold pool does not land all on shard 0 before
                // the atomic counter wraps around. `AtomicUsize::fetch_add(1,
                // Relaxed)` is wait-free after the seed — the seed only matters
                // for the first `shard_count` picks per host on this gateway.
                let (mut start, mut create_if_missing, mut affinity_open_streams) =
                    crate::profile_pool_sync!(Rr, {
                        use crate::proxy::frontend_affinity::{ShardStart, shard_start};
                        match shard_start(shard_count) {
                            ShardStart::Affinity {
                                shard,
                                open_streams,
                            } => (shard, true, Some(open_streams)),
                            preference => (
                                self.round_robin_start(
                                    &key_buf[..base_len],
                                    svid_generation,
                                    shard_count,
                                ),
                                preference == ShardStart::Spill,
                                None,
                            ),
                        }
                    });

                loop {
                    match self.probe_shards(
                        key_buf,
                        base_len,
                        start,
                        shard_count,
                        create_if_missing,
                        affinity_open_streams,
                    ) {
                        GrpcProbe::Ready(sender) => return GrpcPhase1::Hit(sender),
                        GrpcProbe::Borrowed(sender) => {
                            Self::write_shard_key_inplace(key_buf, base_len, start);
                            let ring = ShardRing {
                                base_len,
                                start,
                                shards: shard_count,
                            };
                            self.spawn_shard_fill(proxy, svid_generation, purpose, key_buf, ring);
                            return GrpcPhase1::Hit(sender);
                        }
                        // The connection's own shard is ready, but the
                        // connection already has as many open streams as that
                        // backend allows: spill this call round-robin.
                        GrpcProbe::OverPeerLimit => {
                            start = crate::profile_pool_sync!(Rr, {
                                self.round_robin_start(
                                    &key_buf[..base_len],
                                    svid_generation,
                                    shard_count,
                                )
                            });
                            create_if_missing = true;
                            affinity_open_streams = None;
                        }
                        GrpcProbe::Miss => break,
                    }
                }

                Self::write_shard_key_inplace(key_buf, base_len, start);
                // Clone the selected key for the asynchronous fallback. Cold
                // pending-registration and creation paths can allocate further keys.
                GrpcPhase1::Miss {
                    selected_key: key_buf.clone(),
                    base_len,
                    start,
                    create_if_missing,
                }
            })
        });

        let (selected_key, base_len, start, create_if_missing) = match phase1 {
            GrpcPhase1::Hit(sender) => {
                crate::plugins::otel_tracing::note_backend_connection_reused();
                return Ok((sender, SenderOrigin::Pooled));
            }
            GrpcPhase1::Miss {
                selected_key,
                base_len,
                start,
                create_if_missing,
            } => (selected_key, base_len, start, create_if_missing),
        };

        crate::profile_pool_event!(Fallback);
        let manager = Arc::clone(self.pool.manager());
        let acquired = crate::profile_pool_future!(FallbackPoll, {
            self.pool.create_or_get_existing_owned_with_recovery(
                selected_key,
                drain_epoch,
                purpose.pool_caller(),
                |attempt| note_grpc_establishment_join(attempt, purpose),
                |attempt| note_grpc_establishment_waiter_failure(attempt, purpose),
                |key| {
                    if create_if_missing && self.shard_create_backed_off(key) {
                        let ring = ShardRing {
                            base_len,
                            start,
                            shards: shard_count,
                        };
                        Self::ready_sibling(&self.pool, key, ring)
                    } else {
                        None
                    }
                },
                |key, attempt| async move {
                    let mut guard = ShardCreateGuard {
                        backoff: &self.shard_create_backoff,
                        key: create_if_missing.then_some(key),
                    };
                    // Only the creator runs this closure, so the connection
                    // this attempt waits on is one it set up (issue #5864).
                    let setup_started =
                        crate::plugins::otel_tracing::backend_connection_setup_clock();
                    let created = manager
                        .create_connection(proxy, svid_generation, purpose, Some(attempt))
                        .await;
                    if created.is_ok() {
                        guard.key = None;
                        crate::plugins::otel_tracing::note_backend_connection_established_since(
                            setup_started,
                        );
                    }
                    created
                },
            )
        });
        match acquired {
            Ok(sender) => Ok((sender, SenderOrigin::Dialed)),
            // Only a `maxConnections` refusal (the creator's, or a coalesced
            // waiter's rebuilt from `SharedPoolCreateKind::MaxConnections`)
            // reuses an already-established shard, so a cap below the shard
            // count converges on `cap` connections. Any other create failure
            // (TLS, ALPN, refused connect, ...) surfaces, rather than being
            // masked by a still-open sibling for as long as one lives — which
            // would also answer a capability probe `Ok` for a target whose
            // new connections fail (issue #7181).
            Err(err)
                if matches!(
                    err,
                    GrpcProxyError::BackendUnavailable {
                        kind: GrpcBackendUnavailableKind::MaxConnections,
                        ..
                    }
                ) =>
            {
                // Phase 2 (synchronous re-borrow): rebuild the pool key in
                // the same thread-local buffer and probe alternative shards.
                // The proxy outlives this future and is read-only, so the
                // build is identical to phase 1's prelude.
                crate::profile_pool_event!(Recovery);
                let recovered = self.with_pool_key(proxy, svid_generation, |key_buf| {
                    debug_assert_eq!(key_buf.len(), base_len);
                    for offset in 1..shard_count {
                        let shard = (start + offset) % shard_count;
                        Self::write_shard_key_inplace(key_buf, base_len, shard);
                        crate::profile_pool_event!(Probe);
                        if let Some(sender) =
                            crate::profile_pool_sync!(Probe, self.pool.cached(key_buf))
                        {
                            crate::profile_pool_event!(Recovered);
                            return Some(sender);
                        }
                    }
                    None
                });
                match recovered {
                    Some(sender) => Ok((sender, SenderOrigin::Pooled)),
                    None => Err(err),
                }
            }
            Err(err) => Err(err),
        }
    }
}

/// Outcome of one shard-ring sweep in `get_sender`.
enum GrpcProbe {
    /// A shard was immediately ready; nothing to fill.
    Ready(GrpcPooledSender),
    /// The start shard was missing or closed and a ready sibling serves the
    /// call; the start shard is created in the background.
    Borrowed(GrpcPooledSender),
    /// The affinity shard is ready but its backend allows fewer concurrent
    /// streams than the frontend connection has open; spill instead.
    OverPeerLimit,
    /// No shard was immediately ready.
    Miss,
}

/// Outcome of the synchronous phase-1 sweep in `get_sender`.
enum GrpcPhase1 {
    /// A cached sender was immediately ready — short-circuit to the caller
    /// without cloning the pool key or hitting `create_or_get_existing_owned`.
    Hit(GrpcPooledSender),
    /// No shard was immediately ready. Carry the cloned shard key (with
    /// `#<start_shard>` appended) plus the unsharded `base_len` and
    /// `start` so the post-await error fallback can reconstruct shard
    /// keys without recomputing them.
    Miss {
        /// Whether the start shard is an affinity or spill target, whose
        /// failed create is backed off.
        create_if_missing: bool,
        selected_key: String,
        base_len: usize,
        start: usize,
    },
}

/// [`GrpcProxyError`] for a backend TLS config that could not be built,
/// including a refused destination ([`TlsError::Refused`]).
fn grpc_backend_tls_config_error(e: TlsError) -> GrpcProxyError {
    GrpcProxyError::Internal(format!("Failed to build backend TLS config: {}", e))
}

impl GrpcPoolManager {
    /// Cached backend rustls config for this proxy's TLS identity. A miss is
    /// built once on the bounded TLS source executor and shared by every
    /// concurrent miss for the same identity; this Tokio worker never reads
    /// material.
    async fn get_tls_config(
        &self,
        proxy: &Proxy,
        svid_generation: Option<u64>,
    ) -> Result<Arc<rustls::ClientConfig>, GrpcProxyError> {
        let cache_key = self.tls_config_cache_key_owned(proxy, svid_generation);
        self.tls_configs
            .get_or_build(cache_key, || {
                let inputs = OwnedBackendTlsConfigInputs::for_pool(
                    proxy,
                    self.tls_policy.as_ref(),
                    &self.global_env_config,
                    &self.crls,
                );
                move || -> Result<rustls::ClientConfig, TlsError> {
                    let mut tls_config = inputs.builder().build_rustls()?;
                    tls_config.alpn_protocols = vec![b"h2".to_vec()];
                    Ok(tls_config)
                }
            })
            .await
            .map_err(grpc_backend_tls_config_error)
    }

    async fn create_connection(
        &self,
        proxy: &Proxy,
        svid_generation: Option<u64>,
        purpose: GrpcEstablishmentPurpose,
        attempt: Option<CoalescedCreateAttempt>,
    ) -> Result<GrpcPooledSender, GrpcProxyError> {
        let host = &proxy.backend_host;
        let port = proxy.backend_port;
        let dial_started = Instant::now();

        // Resolve backend hostname via the shared DNS cache. Errors propagate
        // — no silent fallback to raw hostname that would bypass the cache.
        let dns_started = crate::plugins::otel_tracing::backend_attempt_clock();
        let candidates = self
            .dns_cache
            .resolve_candidates(
                host,
                proxy.dns_override.as_deref(),
                proxy.dns_cache_ttl_seconds,
            )
            .await
            .map_err(|e| {
                let message = format!("DNS resolution failed for {}: {}", host, e);
                // An egress-policy denial keeps its typed marker as the source,
                // which is what classifies it (issue #7811).
                match crate::dns::egress_policy_denial_in_chain(e.as_ref()) {
                    Some(denial) => GrpcProxyError::backend_unavailable_with_source(
                        GrpcBackendUnavailableKind::DnsResolution,
                        message,
                        denial.clone(),
                    ),
                    None => GrpcProxyError::backend_unavailable(
                        GrpcBackendUnavailableKind::DnsResolution,
                        message,
                    ),
                }
            })?;
        crate::plugins::otel_tracing::note_backend_dns_resolution_since(dns_started);

        let connect_timeout = Duration::from_millis(proxy.backend_connect_timeout_ms);
        let pool_config = self.global_pool_config.for_proxy(proxy);
        let keepalive_override = proxy
            .dispatch_port_overrides
            .as_ref()
            .and_then(|m| m.get(&port))
            .and_then(|o| o.tcp_keepalive.as_ref());
        // DestinationRule `connectionPool.tcp.maxConnections`. Reserved BEFORE
        // any dial and handed to the spawned connection driver below, so the
        // slot lives exactly as long as this physical H2 connection: it is
        // released on idle eviction, pool drain/clear, SVID drain,
        // reload/update/delete, shutdown, or peer GOAWAY, and NOT when the
        // request that happened to create the connection finishes. Reuse takes
        // no slot, so unlimited multiplexed gRPC streams ride one admitted
        // connection.
        let conn_admission = PooledConnectionAdmission::resolve(
            self.backend_conn_limit.get().map(|limiter| &**limiter),
            proxy,
            host,
            port,
        );
        let conn_slot = match conn_admission {
            Some(admission) => match admission.acquire() {
                Ok(slot) => Some(slot),
                Err(limit) => {
                    return Err(GrpcProxyError::backend_unavailable(
                        GrpcBackendUnavailableKind::MaxConnections,
                        format!(
                            "gRPC pool: {limit} for backend {}:{}",
                            admission.host(),
                            admission.policy_port()
                        ),
                    ));
                }
            },
            None => None,
        };
        let use_tls = matches!(proxy.backend_scheme, Some(BackendScheme::Https));

        // The candidate attempt includes TCP socket setup, negotiated ALPN h2
        // when TLS is configured, and the Hyper H2 handshake. Cleartext h2c
        // additionally waits for the peer's initial SETTINGS, since it has no
        // ALPN proof. A peer that accepts TCP but cannot establish the
        // requested protocol must not pin this pool to that DNS address.
        //
        // Whether the last address tried accepted the TCP connection, which a
        // timeout around the whole attempt cannot tell.
        let tcp_accepted = AtomicBool::new(false);
        let tcp_accepted = &tcp_accepted;
        let result = if use_tls {
            let tls_config = self.get_tls_config(proxy, svid_generation).await?;
            let connector = tokio_rustls::TlsConnector::from(tls_config);
            let server_name =
                crate::tls::backend::backend_tls_server_name_owned(&proxy.resolved_tls, host)
                    .map_err(|e| {
                        GrpcProxyError::backend_unavailable(
                            GrpcBackendUnavailableKind::InvalidServerName,
                            format!("Invalid server name: {}", e),
                        )
                    })?;

            crate::dns::connect_candidates(&candidates, port, connect_timeout, |sock_addr| {
                let connector = connector.clone();
                let server_name = server_name.clone();
                let pool_config = &pool_config;
                // One reservation, cloned per candidate: a failed attempt drops
                // its clone, so only an established connection keeps the slot.
                let conn_slot = conn_slot.clone();
                async move {
                    let connect_started = crate::plugins::otel_tracing::backend_attempt_clock();
                    tcp_accepted.store(false, Ordering::Relaxed);
                    let tcp = crate::socket_opts::connect_with_socket_opts(sock_addr)
                        .await
                        .map_err(|e| {
                            GrpcProxyError::backend_unavailable_with_source(
                                GrpcBackendUnavailableKind::Connect,
                                format!("Connection failed: {}", e),
                                e,
                            )
                        })?;
                    tcp_accepted.store(true, Ordering::Relaxed);
                    crate::plugins::otel_tracing::note_backend_tcp_connect_since(connect_started);
                    let _ = tcp.set_nodelay(true);
                    crate::socket_opts::apply_pooled_tcp_keepalive(
                        "grpc_proxy",
                        &tcp,
                        keepalive_override,
                        pool_config.enable_http_keep_alive,
                        pool_config.tcp_keepalive_seconds,
                    );
                    self.create_tls_connection(tcp, connector, server_name, pool_config, conn_slot)
                        .await
                }
            })
            .await
        } else {
            crate::dns::connect_candidates(&candidates, port, connect_timeout, |sock_addr| {
                let pool_config = &pool_config;
                let conn_slot = conn_slot.clone();
                async move {
                    let connect_started = crate::plugins::otel_tracing::backend_attempt_clock();
                    tcp_accepted.store(false, Ordering::Relaxed);
                    let tcp = crate::socket_opts::connect_with_socket_opts(sock_addr)
                        .await
                        .map_err(|e| {
                            GrpcProxyError::backend_unavailable_with_source(
                                GrpcBackendUnavailableKind::Connect,
                                format!("Connection failed: {}", e),
                                e,
                            )
                        })?;
                    tcp_accepted.store(true, Ordering::Relaxed);
                    crate::plugins::otel_tracing::note_backend_tcp_connect_since(connect_started);
                    let _ = tcp.set_nodelay(true);
                    crate::socket_opts::apply_pooled_tcp_keepalive(
                        "grpc_proxy",
                        &tcp,
                        keepalive_override,
                        pool_config.enable_http_keep_alive,
                        pool_config.tcp_keepalive_seconds,
                    );
                    self.create_h2c_connection(tcp, pool_config, conn_slot)
                        .await
                }
            })
            .await
        };

        if result.is_ok() {
            self.note_http2_handshake(proxy, None);
        }

        result
            .map(|(sender, _)| sender)
            .map_err(|error| match error {
                crate::dns::CandidateConnectError::TimedOut { last_addr } => {
                    // Timeouts stay WARN for both request-time dials and capability
                    // probes: a hung origin is not an expected HTTP/1.1 miss.
                    warn!(
                        "gRPC: protocol establishment budget exhausted ({}ms) for backend {} \
                         (last={})",
                        proxy.backend_connect_timeout_ms, host, last_addr
                    );
                    self.attribute_establishment_timeout(
                        proxy,
                        None,
                        tcp_accepted.load(Ordering::Relaxed),
                        format!(
                            "Connect timeout after {}ms establishing gRPC HTTP/2 to {}",
                            proxy.backend_connect_timeout_ms, last_addr
                        ),
                    )
                }
                crate::dns::CandidateConnectError::Failed { last_addr, source } => {
                    let plain_kind = if use_tls {
                        GrpcBackendUnavailableKind::TlsHandshake
                    } else {
                        GrpcBackendUnavailableKind::H2cHandshake
                    };
                    let source = self.attribute_handshake_failure(
                        proxy,
                        None,
                        dial_started,
                        plain_kind,
                        source,
                    );
                    match attempt {
                        Some(attempt) => {
                            log_grpc_coalesced_establishment_failure(
                                &attempt, purpose, host, last_addr, &source,
                            );
                        }
                        None => {
                            log_grpc_protocol_establishment_failure(
                                purpose, host, last_addr, &source,
                            );
                        }
                    }
                    source
                }
            })
    }

    /// Record that the target serves HTTP/2, so an HTTP/1.1 request it cannot
    /// answer is judged accordingly. Called once per new connection. `target` is
    /// `None` when `proxy` already carries the target's own host and port.
    fn note_http2_handshake(
        &self,
        proxy: &Proxy,
        target: Option<&crate::config::types::UpstreamTarget>,
    ) {
        if let Some(registry) = self.backend_capabilities.get() {
            crate::proxy::note_http2_handshake_for_backend_target(registry, proxy, target);
        }
    }

    /// Decide whose failure an HTTP/2 handshake is that ended before the target
    /// had established HTTP/2 (`ProtocolMismatch`, `ProtocolUnproven`).
    ///
    /// * The target has completed an HTTP/2 handshake before: the same request
    ///   used to work, so the target changed, not the request. The failure takes
    ///   `plain_kind`, the transport's ordinary handshake kind, and counts.
    ///
    ///   A definite answer in another protocol (`ProtocolMismatch`) counts once:
    ///   the target then no longer counts as serving HTTP/2, and of all requests
    ///   that meet the change only the one that ended the evidence is charged
    ///   ([`StoppedServingHttp2`] keeps it from those that shared its dial).
    ///   `dial_started` is when this dial began: a handshake completed since then
    ///   stands, and the late failure counts against nobody.
    /// * It has not: the client's gRPC `Content-Type` asked for a protocol the
    ///   target has never shown that it serves, so the failure counts against
    ///   nobody. A target that has answered HTTP/1.1 and drops the HTTP/2 preface
    ///   without a reply, as several HTTP/1.x servers do, is a
    ///   `ProtocolMismatch`; one that has shown nothing stays `ProtocolUnproven`.
    ///
    /// Every other failure passes through: a refused, timed-out or
    /// unauthenticated connection keeps its own kind, and so does a handshake
    /// that failed after the peer's own `SETTINGS`.
    fn attribute_handshake_failure(
        &self,
        proxy: &Proxy,
        target: Option<&crate::config::types::UpstreamTarget>,
        dial_started: Instant,
        plain_kind: GrpcBackendUnavailableKind,
        error: GrpcProxyError,
    ) -> GrpcProxyError {
        use GrpcBackendUnavailableKind::{ProtocolMismatch, ProtocolUnproven};
        match error {
            GrpcProxyError::BackendUnavailable {
                kind: kind @ (ProtocolMismatch | ProtocolUnproven),
                message,
                source,
            } => {
                let registry = self.backend_capabilities.get();
                if kind == ProtocolMismatch {
                    let stopped_serving_http2 = registry.is_some_and(|registry| {
                        crate::proxy::note_http2_refusal_for_backend_target(
                            registry,
                            proxy,
                            target,
                            dial_started,
                        )
                    });
                    return if stopped_serving_http2 {
                        GrpcProxyError::backend_unavailable_with_source(
                            plain_kind,
                            message,
                            StoppedServingHttp2 { source },
                        )
                    } else {
                        GrpcProxyError::BackendUnavailable {
                            kind,
                            message,
                            source,
                        }
                    };
                }
                let served = registry
                    .map(|registry| {
                        crate::proxy::served_http_versions_for_backend_target(
                            registry, proxy, target,
                        )
                    })
                    .unwrap_or_default();
                let kind = if served.http2 {
                    plain_kind
                } else if served.only_http1() {
                    ProtocolMismatch
                } else {
                    kind
                };
                GrpcProxyError::BackendUnavailable {
                    kind,
                    message,
                    source,
                }
            }
            other => other,
        }
    }

    /// The error of an HTTP/2 setup that ran out of time.
    ///
    /// A connect timeout, which counts, with one exception: the target accepted
    /// the connection (`accepted`), has answered HTTP/1.1 and has never completed
    /// an HTTP/2 handshake. Such a server may wait for the rest of a request it
    /// cannot parse, so its silence says what the request asked for.
    ///
    /// A target that has shown nothing still counts: a backend that hangs looks
    /// the same.
    fn attribute_establishment_timeout(
        &self,
        proxy: &Proxy,
        target: Option<&crate::config::types::UpstreamTarget>,
        accepted: bool,
        message: String,
    ) -> GrpcProxyError {
        let serves_only_http1 = accepted
            && self.backend_capabilities.get().is_some_and(|registry| {
                crate::proxy::served_http_versions_for_backend_target(registry, proxy, target)
                    .only_http1()
            });
        if serves_only_http1 {
            GrpcProxyError::backend_unavailable(
                GrpcBackendUnavailableKind::ProtocolMismatch,
                message,
            )
        } else {
            GrpcProxyError::BackendTimeout {
                kind: GrpcTimeoutKind::Connect,
                message,
            }
        }
    }

    /// The gRPC pool's HTTP/2 client builder: the shared `PoolConfig` builder
    /// every H2 pool family uses.
    fn build_h2_builder(pool_config: &PoolConfig) -> http2::Builder<TokioExecutor> {
        crate::pool::hyper_h2_client_builder(pool_config)
    }

    /// Create an h2c (cleartext HTTP/2) connection using prior knowledge.
    ///
    /// Unlike TLS-backed H2, h2c has no ALPN proof, so a peer that merely
    /// accepts TCP must not pin this pool to its DNS address. `handshake()`
    /// resolves once the *client* preface is written; establishment is the
    /// peer's own initial SETTINGS frame, observed by
    /// `h2c_preface::await_peer_settings`. That wait is bounded by the
    /// per-candidate share of `backend_connect_timeout_ms` that
    /// `dns::connect_candidates` already enforces around this call.
    async fn create_h2c_connection(
        &self,
        tcp: TcpStream,
        pool_config: &PoolConfig,
        conn_slot: Option<SharedBackendConnectionGuard>,
    ) -> Result<GrpcPooledSender, GrpcProxyError> {
        let settings_received = Arc::new(AtomicBool::new(false));
        let text_answer = Arc::new(AtomicBool::new(false));
        let io = TokioIo::new(
            crate::proxy::h2c_preface::H2cPrefaceIo::new(tcp, Arc::clone(&settings_received))
                .reporting_text_answer(Arc::clone(&text_answer)),
        );
        let builder = Self::build_h2_builder(pool_config);

        let (sender, mut conn) = builder.handshake(io).await.map_err(|e| {
            GrpcProxyError::backend_unavailable_with_source(
                h2c_establishment_failure_kind(
                    &settings_received,
                    &text_answer,
                    h2_peer_requires_http11(&e),
                ),
                format!("h2c handshake failed: {}", e),
                e,
            )
        })?;

        let established =
            crate::proxy::h2c_preface::await_peer_settings(&mut conn, &settings_received).await;
        if let Err(failure) = established {
            let message = failure.to_string();
            return Err(GrpcProxyError::backend_unavailable_with_source(
                h2c_establishment_failure_kind(
                    &settings_received,
                    &text_answer,
                    preface_failure_requires_http11(&failure),
                ),
                message.clone(),
                std::io::Error::new(std::io::ErrorKind::InvalidData, message),
            ));
        }

        let observation = super::http2_pool::H2DriverObservation::new("backend_grpc_h2c");
        let peer_max_streams = Arc::new(AtomicUsize::new(conn.current_max_send_streams()));
        let driver_peer_max_streams = Arc::clone(&peer_max_streams);
        tokio::spawn(async move {
            // The `maxConnections` slot lives exactly as long as the connection
            // driver, i.e. as long as the socket is open.
            let _conn_slot = conn_slot;
            let result = drive_sampling_peer_max_streams(
                &mut conn,
                |conn| conn.current_max_send_streams(),
                &driver_peer_max_streams,
            )
            .await;
            observation.finish(result.as_ref().err().map(|e| e as &dyn std::error::Error));
            if let Err(e) = result {
                debug!("gRPC h2c connection closed: {}", e);
            }
        });

        Ok(GrpcPooledSender::direct(sender, peer_max_streams))
    }

    /// Create an h2 (TLS) connection with ALPN negotiation, mTLS, and custom CA bundles.
    async fn create_tls_connection(
        &self,
        tcp: TcpStream,
        connector: tokio_rustls::TlsConnector,
        server_name: rustls::pki_types::ServerName<'static>,
        pool_config: &PoolConfig,
        conn_slot: Option<SharedBackendConnectionGuard>,
    ) -> Result<GrpcPooledSender, GrpcProxyError> {
        let tls_started = crate::plugins::otel_tracing::backend_attempt_clock();
        let mut tls_stream = connector.connect(server_name, tcp).await.map_err(|e| {
            // `h2` is the only ALPN protocol this pool offers, so a peer that
            // refuses the offer is up and speaks something else. One that just
            // closes has shown nothing. Everything else (a certificate, another
            // alert, bytes that are not TLS) is a failure of the TLS setup.
            let kind = if crate::retry::error_is_alpn_refusal(&e) {
                GrpcBackendUnavailableKind::ProtocolMismatch
            } else if !crate::retry::rustls_error_in_chain(&e)
                && crate::retry::io_error_is_dropped_connection(&e)
            {
                GrpcBackendUnavailableKind::ProtocolUnproven
            } else {
                GrpcBackendUnavailableKind::TlsHandshake
            };
            GrpcProxyError::backend_unavailable_with_source(
                kind,
                format!("TLS handshake failed: {}", e),
                e,
            )
        })?;
        crate::plugins::otel_tracing::note_backend_tls_handshake_since(tls_started);
        crate::tls::raise_http_write_buffer_limit(tls_stream.get_mut().1);
        if !matches!(tls_stream.get_ref().1.alpn_protocol(), Some(b"h2")) {
            // The handshake completed, certificate verification included; the
            // backend just does not serve HTTP/2.
            let message = "TLS peer did not negotiate ALPN h2".to_string();
            return Err(GrpcProxyError::backend_unavailable_with_source(
                GrpcBackendUnavailableKind::ProtocolMismatch,
                message.clone(),
                std::io::Error::new(std::io::ErrorKind::InvalidData, message),
            ));
        }

        let io = TokioIo::new(tls_stream);
        let builder = Self::build_h2_builder(pool_config);
        let (sender, mut conn) = builder.handshake(io).await.map_err(|e| {
            GrpcProxyError::backend_unavailable_with_source(
                GrpcBackendUnavailableKind::H2Handshake,
                format!("h2 handshake failed: {}", e),
                e,
            )
        })?;

        // TLS negotiation already proved H2 via ALPN.
        let observation = super::http2_pool::H2DriverObservation::new("backend_grpc_tls");
        let peer_max_streams = Arc::new(AtomicUsize::new(conn.current_max_send_streams()));
        let driver_peer_max_streams = Arc::clone(&peer_max_streams);
        tokio::spawn(async move {
            // The `maxConnections` slot lives exactly as long as the connection
            // driver, i.e. as long as the socket is open.
            let _conn_slot = conn_slot;
            let result = drive_sampling_peer_max_streams(
                &mut conn,
                |conn| conn.current_max_send_streams(),
                &driver_peer_max_streams,
            )
            .await;
            observation.finish(result.as_ref().err().map(|e| e as &dyn std::error::Error));
            if let Err(e) = result {
                debug!("gRPC h2 TLS connection closed: {}", e);
            }
        });

        Ok(GrpcPooledSender::direct(sender, peer_max_streams))
    }
}

/// What a failed cleartext HTTP/2 establishment says about the peer, before
/// [`GrpcPoolManager::attribute_handshake_failure`] decides whom it counts
/// against.
///
/// * The peer's own bytes say that it does not serve HTTP/2 here: a text answer
///   to the preface (`text_answer`, see
///   [`crate::proxy::h2c_preface::H2cPrefaceIo::reporting_text_answer`]), or an
///   HTTP/2 `HTTP_1_1_REQUIRED` error, the refusal some HTTP/1.1 servers send on
///   purpose (RFC 9113 §7).
/// * The peer sent its `SETTINGS`: it serves HTTP/2, and the failure is its own.
/// * Neither: the connection ended before HTTP/2 was established.
fn h2c_establishment_failure_kind(
    settings_received: &AtomicBool,
    text_answer: &AtomicBool,
    requires_http11: bool,
) -> GrpcBackendUnavailableKind {
    if requires_http11 || text_answer.load(Ordering::Acquire) {
        GrpcBackendUnavailableKind::ProtocolMismatch
    } else if settings_received.load(Ordering::Acquire) {
        GrpcBackendUnavailableKind::H2cHandshake
    } else {
        GrpcBackendUnavailableKind::ProtocolUnproven
    }
}

/// [`h2_peer_requires_http11`] for a connection that ended while the peer's
/// `SETTINGS` were awaited.
fn preface_failure_requires_http11(failure: &crate::proxy::h2c_preface::H2cPrefaceFailure) -> bool {
    match failure {
        crate::proxy::h2c_preface::H2cPrefaceFailure::Connection(error) => {
            h2_peer_requires_http11(error)
        }
        crate::proxy::h2c_preface::H2cPrefaceFailure::ClosedBeforeSettings
        | crate::proxy::h2c_preface::H2cPrefaceFailure::ClosedAfterSettings => false,
    }
}

/// Whether the PEER ended the HTTP/2 connection with `HTTP_1_1_REQUIRED`.
fn h2_peer_requires_http11(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(err) = current {
        if let Some(h2_err) = err.downcast_ref::<h2::Error>() {
            return h2_err.is_remote() && h2_err.reason() == Some(h2::Reason::HTTP_1_1_REQUIRED);
        }
        current = err.source();
    }
    false
}

/// Driver polls after which the backend's stream limit is always sampled:
/// they cover the initial SETTINGS exchange.
const PEER_MAX_STREAMS_EAGER_POLLS: u32 = 32;

/// After the eager polls, the driver samples the backend's stream limit once
/// per this many polls. A power of two.
const PEER_MAX_STREAMS_SAMPLE_INTERVAL: u32 = 64;

/// How often the driver samples again while the backend allows no streams.
///
/// Both pools skip a connection whose published limit is 0, so no request
/// reaches its driver, and hyper polls the driver only when one does (the
/// backend's SETTINGS wake hyper's separate I/O task, not this future).
/// Without this timer a backend that raises its limit again would stay
/// skipped for as long as the connection lives. Armed only while the
/// published limit is 0.
const PEER_MAX_STREAMS_ZERO_RESAMPLE: Duration = Duration::from_millis(100);

/// Whether driver poll number `poll` (counting from 1) samples the backend's
/// stream limit.
fn samples_peer_max_streams(poll: u32) -> bool {
    poll <= PEER_MAX_STREAMS_EAGER_POLLS || (poll & (PEER_MAX_STREAMS_SAMPLE_INTERVAL - 1)) == 0
}

/// Drive a pooled gRPC or direct HTTP/2 backend connection to completion,
/// publishing the backend's current `SETTINGS_MAX_CONCURRENT_STREAMS`.
///
/// hyper exposes the value only on the `Connection`, never on the
/// `SendRequest` the pool hands out, and h2 applies the peer's SETTINGS only
/// once it acknowledges them, so a single sample at handshake would still read
/// the pre-settings default. Frontend affinity reads it to cap how many of one
/// frontend connection's streams it pins to this backend connection.
///
/// Each sample takes h2's per-connection streams mutex, which request tasks
/// also take, so the driver samples after each of its first
/// [`PEER_MAX_STREAMS_EAGER_POLLS`] polls and then once every
/// [`PEER_MAX_STREAMS_SAMPLE_INTERVAL`] polls. A backend that changes its
/// limit mid-connection is seen within 64 driver polls (up to 63 polls after
/// the eager window); until then each frontend connection may still pin up to
/// the previous bound, and h2 queues any excess. A TLS connection is handed
/// out once its handshake completes, before the backend's SETTINGS arrive, so
/// a burst on a fresh TLS connection can exhaust the eager window on the
/// pre-SETTINGS default. The store is skipped while the value is unchanged.
///
/// hyper polls this future when a request reaches the connection, so the
/// polls above are request-driven. A connection published at a limit of 0 is
/// skipped by its pool and gets no request, so while the published limit is
/// 0 the driver also samples every [`PEER_MAX_STREAMS_ZERO_RESAMPLE`] on a
/// timer of its own, and a backend that raises its limit is used again.
pub(crate) async fn drive_sampling_peer_max_streams<C>(
    conn: &mut C,
    current_max_send_streams: impl Fn(&C) -> usize,
    peer_max_streams: &AtomicUsize,
) -> hyper::Result<()>
where
    C: std::future::Future<Output = hyper::Result<()>> + Unpin,
{
    drive_sampling_peer_max_streams_with(conn, current_max_send_streams, peer_max_streams, || {
        Box::pin(tokio::time::sleep(PEER_MAX_STREAMS_ZERO_RESAMPLE))
    })
    .await
}

/// [`drive_sampling_peer_max_streams`] with each zero-limit re-sample timer
/// supplied by the caller, so a test can hand it one that has already
/// expired.
async fn drive_sampling_peer_max_streams_with<C>(
    conn: &mut C,
    current_max_send_streams: impl Fn(&C) -> usize,
    peer_max_streams: &AtomicUsize,
    mut zero_resample_timer: impl FnMut() -> Pin<Box<tokio::time::Sleep>>,
) -> hyper::Result<()>
where
    C: std::future::Future<Output = hyper::Result<()>> + Unpin,
{
    let mut polls: u32 = 0;
    // `Some` only while the published limit is 0.
    let mut zero_resample: Option<Pin<Box<tokio::time::Sleep>>> = None;
    std::future::poll_fn(|cx| {
        let polled = std::future::Future::poll(Pin::new(&mut *conn), cx);
        polls = polls.wrapping_add(1);
        // Polling the timer also keeps this task registered for its expiry.
        let resample_due = match zero_resample.as_mut() {
            Some(timer) => std::future::Future::poll(timer.as_mut(), cx).is_ready(),
            None => false,
        };
        if resample_due || samples_peer_max_streams(polls) {
            let current = current_max_send_streams(&*conn);
            if peer_max_streams.load(Ordering::Relaxed) != current {
                peer_max_streams.store(current, Ordering::Relaxed);
            }
            if current != 0 || polled.is_ready() {
                zero_resample = None;
            } else if resample_due || zero_resample.is_none() {
                let mut timer = zero_resample_timer();
                // The first poll registers this task for the timer's expiry.
                // A timer that has already expired (this thread was held up
                // between creating and polling it) registers nothing, so ask
                // for another poll: it finds the timer ready and samples.
                if std::future::Future::poll(timer.as_mut(), cx).is_ready() {
                    cx.waker().wake_by_ref();
                }
                zero_resample = Some(timer);
            }
        }
        polled
    })
    .await
}

#[async_trait]
impl PoolManager for GrpcPoolManager {
    type Connection = GrpcPooledSender;

    fn build_key(&self, proxy: &Proxy, host: &str, port: u16, shard: usize, buf: &mut String) {
        self.write_pool_key(
            buf,
            host,
            port,
            proxy,
            self.svid_generation_for_proxy(proxy),
        );
        let base_len = buf.len();
        write_grpc_shard_key_inplace(buf, base_len, shard);
    }

    async fn create(&self, _key: &str, proxy: &Proxy) -> Result<GrpcPooledSender> {
        self.create_connection(
            proxy,
            self.svid_generation_for_proxy(proxy),
            GrpcEstablishmentPurpose::Request,
            None,
        )
        .await
        .map_err(anyhow::Error::from)
    }

    fn is_healthy(&self, conn: &Self::Connection) -> bool {
        !conn.is_closed()
    }

    fn destroy(&self, conn: Self::Connection) {
        drop(conn);
    }

    fn runtime_metrics_kind(&self) -> Option<crate::runtime_metrics::PoolKind> {
        Some(crate::runtime_metrics::PoolKind::Grpc)
    }
}

impl GrpcPoolManager {
    fn current_svid_generation(&self) -> u64 {
        self.backend_svid_generation.load(Ordering::Acquire)
    }

    fn effective_client_cert_path<'a>(&'a self, proxy: &'a Proxy) -> Option<&'a str> {
        proxy.resolved_tls.effective_client_cert_path(
            self.global_env_config
                .backend_tls_client_cert_path
                .as_deref(),
        )
    }

    fn effective_client_key_path<'a>(&'a self, proxy: &'a Proxy) -> Option<&'a str> {
        proxy.resolved_tls.effective_client_key_path(
            self.global_env_config
                .backend_tls_client_key_path
                .as_deref(),
        )
    }

    fn write_pool_key(
        &self,
        buf: &mut String,
        host: &str,
        port: u16,
        proxy: &Proxy,
        svid_generation: Option<u64>,
    ) {
        write_grpc_pool_key(
            buf,
            host,
            port,
            proxy,
            &self.global_pool_config,
            self.effective_client_cert_path(proxy),
            self.effective_client_key_path(proxy),
            svid_generation,
        );
    }

    fn tls_config_cache_key_owned(&self, proxy: &Proxy, svid_generation: Option<u64>) -> String {
        backend_tls_config_cache_key(
            &proxy.resolved_tls,
            self.effective_client_cert_path(proxy),
            self.effective_client_key_path(proxy),
            proxy.resolved_tls.verify_server_cert,
            svid_generation,
        )
    }

    fn svid_generation_for_proxy(&self, proxy: &Proxy) -> Option<u64> {
        backend_svid_generation_for_client_cert(
            self.effective_client_cert_path(proxy),
            self.workload_svid_cert_path.as_deref(),
            self.current_svid_generation(),
        )
    }
}

/// Why a gRPC HTTP/2 connection is being established.
///
/// Capability probes share the request-time pool and handshake, but an
/// expected plaintext HTTP/1.1 classification miss must not be logged as a
/// live gRPC outage. Request-time dials keep the existing WARN/ERROR surface.
///
/// Coalesced creates share one [`crate::pool::CoalescedCreateAttempt`]: if any live request
/// participates in a failing attempt, request-time WARN/ERROR dominates.
/// Probe-only expected h2c misses stay DEBUG. A request that joins after a
/// probe-only DEBUG may upgrade that one diagnostic once; waiters do not each
/// emit. A create a capability probe owns keeps the probe's severity even when
/// requests joined it: its failure is not theirs, and they re-dial and log
/// their own outcome (issue #6032).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcEstablishmentPurpose {
    /// Live request-time gRPC dispatch, pool create, or any other production dial.
    Request,
    /// Startup, SIGHUP, or periodic backend capability classification.
    CapabilityProbe,
}

impl GrpcEstablishmentPurpose {
    /// The pool caller for this purpose. A probe dials with a capped connect
    /// budget, so its failed create is not broadcast to request waiters
    /// (issue #6032).
    fn pool_caller(self) -> PoolCreateCaller {
        match self {
            Self::Request => PoolCreateCaller::Request,
            Self::CapabilityProbe => PoolCreateCaller::CapabilityProbe,
        }
    }
}

/// Tracing severity for a gRPC protocol-establishment failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcEstablishmentLogLevel {
    Error,
    Warn,
    Debug,
}

impl GrpcEstablishmentLogLevel {
    fn rank(self) -> u8 {
        match self {
            Self::Debug => CoalescedCreateAttempt::LOG_RANK_DEBUG,
            Self::Warn => CoalescedCreateAttempt::LOG_RANK_WARN,
            Self::Error => CoalescedCreateAttempt::LOG_RANK_ERROR,
        }
    }
}

/// Classify how loudly a gRPC establishment failure should be logged.
///
/// Port exhaustion is always `ERROR`. An expected h2c handshake miss during a
/// capability probe is `DEBUG` (ordinary HTTP/1.1 origins), whether the origin
/// answered in HTTP/1.x or just closed the connection. Timeouts, TLS failures,
/// connect/DNS failures, and request-time gRPC misses stay `WARN`.
pub fn grpc_establishment_failure_log_level(
    purpose: GrpcEstablishmentPurpose,
    error: &GrpcProxyError,
) -> GrpcEstablishmentLogLevel {
    if crate::retry::is_port_exhaustion(error) {
        return GrpcEstablishmentLogLevel::Error;
    }
    match (purpose, error) {
        (
            GrpcEstablishmentPurpose::CapabilityProbe,
            GrpcProxyError::BackendUnavailable {
                kind:
                    GrpcBackendUnavailableKind::H2cHandshake
                    | GrpcBackendUnavailableKind::ProtocolMismatch
                    | GrpcBackendUnavailableKind::ProtocolUnproven,
                ..
            },
        ) => GrpcEstablishmentLogLevel::Debug,
        _ => GrpcEstablishmentLogLevel::Warn,
    }
}

/// Record live-request participation on a coalesced create join.
pub fn note_grpc_establishment_join(
    attempt: &CoalescedCreateAttempt,
    purpose: GrpcEstablishmentPurpose,
) {
    if purpose == GrpcEstablishmentPurpose::Request {
        attempt.mark_request_participant();
    }
}

/// Upgrade a probe-only DEBUG if this waiter is a live request.
pub fn note_grpc_establishment_waiter_failure(
    attempt: &CoalescedCreateAttempt,
    purpose: GrpcEstablishmentPurpose,
) {
    if purpose == GrpcEstablishmentPurpose::Request {
        upgrade_grpc_coalesced_establishment_log(attempt);
    }
}

/// Emit the establishment-failure diagnostic at the classified severity.
///
/// Messages name only host and socket address — never secrets, bearer tokens,
/// cookies, or credential metadata.
pub fn log_grpc_protocol_establishment_failure(
    purpose: GrpcEstablishmentPurpose,
    host: &str,
    last_addr: impl std::fmt::Display,
    error: &GrpcProxyError,
) {
    emit_grpc_establishment_failure(
        grpc_establishment_failure_log_level(purpose, error),
        host,
        last_addr,
        error,
    );
}

/// Creator-side coalesced logger: one diagnostic per failed attempt, with
/// request participation dominating probe-only DEBUG.
pub fn log_grpc_coalesced_establishment_failure(
    attempt: &CoalescedCreateAttempt,
    purpose: GrpcEstablishmentPurpose,
    host: &str,
    last_addr: impl std::fmt::Display,
    error: &GrpcProxyError,
) {
    note_grpc_establishment_join(attempt, purpose);
    let last_addr = last_addr.to_string();
    attempt.store_log_context(host, &last_addr, error.to_string());
    // Requests that joined a probe-owned create re-dial instead of returning
    // this failure (issue #6032), and their own attempt logs at request
    // severity. Upgrading here too would log one outage twice.
    let effective = if attempt.request_participant() && !attempt.probe_owned() {
        GrpcEstablishmentPurpose::Request
    } else {
        purpose
    };
    let level = grpc_establishment_failure_log_level(effective, error);
    if attempt.claim_log_rank(level.rank()) {
        emit_grpc_establishment_failure(level, host, last_addr, error);
    }
}

/// Late live-request upgrade of a probe-only DEBUG on the same attempt.
///
/// A probe-owned attempt is never upgraded: its failure is not delivered to
/// request waiters, which re-dial under their own budget (issue #6032).
pub fn upgrade_grpc_coalesced_establishment_log(attempt: &CoalescedCreateAttempt) {
    if attempt.probe_owned() {
        return;
    }
    let Some((host, last_addr, error)) = attempt.log_context() else {
        return;
    };
    let host = host.to_owned();
    let last_addr = last_addr.to_owned();
    let error = error.to_owned();
    if !attempt.try_upgrade_from_debug(GrpcEstablishmentLogLevel::Warn.rank()) {
        return;
    }
    emit_grpc_establishment_failure(GrpcEstablishmentLogLevel::Warn, &host, last_addr, error);
}

fn emit_grpc_establishment_failure(
    level: GrpcEstablishmentLogLevel,
    host: &str,
    last_addr: impl std::fmt::Display,
    error: impl std::fmt::Display,
) {
    match level {
        GrpcEstablishmentLogLevel::Error => {
            error!(
                "gRPC: PORT EXHAUSTION connecting to backend {}: {} — \
                 reduce outbound connection rate or increase net.ipv4.ip_local_port_range",
                last_addr, error
            );
        }
        GrpcEstablishmentLogLevel::Debug => {
            debug!(
                "gRPC capability probe: expected h2c classification miss for backend {} \
                 (last={}): {}",
                host, last_addr, error
            );
        }
        GrpcEstablishmentLogLevel::Warn => {
            warn!(
                "gRPC: all DNS candidates failed protocol establishment for backend {} \
                 (last={}): {}",
                host, last_addr, error
            );
        }
    }
}

/// Which phase of a gRPC backend interaction timed out.
///
/// Distinguishes connection establishment from read/write on an already-open
/// connection so retry and classification logic can branch on the variant
/// rather than parsing `BackendTimeout`'s human-readable message string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcTimeoutKind {
    /// Timeout while establishing a TCP connection to the backend. Eligible
    /// for retry under `retry_on_connect_failure`; classifies as
    /// [`crate::retry::ErrorClass::ConnectionTimeout`].
    Connect,
    /// Timeout while waiting for the backend to respond or while reading the
    /// response body. Classifies as
    /// [`crate::retry::ErrorClass::ReadWriteTimeout`].
    Read,
}

/// Why a gRPC backend connection failed.
///
/// Attached to [`GrpcProxyError::BackendUnavailable`] so the classifier
/// ([`crate::retry::classify_grpc_proxy_error`]) reads the cause directly
/// from the typed kind instead of substring-matching the error message —
/// the legacy approach that broke whenever `tonic`/`hyper` reworded its
/// errors.
///
/// **Adding a new variant**: extend [`GrpcBackendUnavailableKind`], update
/// the classifier match arm, and pass the new kind at every relevant
/// construction site. Drift between construction site and classifier is
/// now a compile error rather than a silent miscategorisation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcBackendUnavailableKind {
    /// DNS resolution failed for the backend hostname. Maps to
    /// [`crate::retry::ErrorClass::DnsLookupError`].
    DnsResolution,
    /// TCP connect refused / failed (post-DNS, pre-handshake). Maps to
    /// [`crate::retry::ErrorClass::ConnectionRefused`] (or
    /// `ConnectionTimeout` when wrapped via the timeout variant — see
    /// [`GrpcTimeoutKind::Connect`]).
    Connect,
    /// rustls TLS handshake failed (e.g., certificate verification, ALPN
    /// mismatch, alert from peer). Maps to
    /// [`crate::retry::ErrorClass::TlsError`].
    TlsHandshake,
    /// HTTP/2 handshake failed over an established TLS connection (post-ALPN
    /// `h2`). Maps to [`crate::retry::ErrorClass::TlsError`] because the
    /// handshake error is rooted in the secure transport setup.
    H2Handshake,
    /// HTTP/2 cleartext (h2c) handshake failed (no TLS) with a target that has
    /// completed one before, or after the peer had sent its `SETTINGS`. Maps to
    /// [`crate::retry::ErrorClass::ConnectionRefused`] — the TCP connection
    /// was established but the H2 protocol negotiation failed BEFORE any
    /// stream was opened, so the request never reached the backend's
    /// application layer. Pre-wire under the unified
    /// [`crate::retry::request_reached_wire`] boundary, which keeps the
    /// classifier consistent with [`Self::is_connect_class`] (a regression
    /// test in `tests/unit/gateway_core/retry_tests.rs` enforces that
    /// every connect-class kind classifies to `request_reached_wire ==
    /// false`).
    H2cHandshake,
    /// The backend is up and answered the HTTP/2 connection attempt in another
    /// protocol: an HTTP/1.x reply to the cleartext preface, an HTTP/2
    /// `HTTP_1_1_REQUIRED` refusal, a TLS handshake that settled on something
    /// other than ALPN `h2`, or a dropped preface from a target that has served
    /// HTTP/1.1. Never a target that has completed an HTTP/2 handshake before.
    /// The client's gRPC `Content-Type` selected HTTP/2, so this describes the
    /// request, not the backend's health. Maps to
    /// [`crate::retry::ErrorClass::BackendProtocolMismatch`]: pre-wire like the
    /// handshake kinds above, so `retry_on_connect_failure` may rotate to a
    /// target that does speak HTTP/2, and neutral to the target's circuit
    /// breaker, passive health, and adaptive concurrency. A connection that was
    /// refused, timed out, or failed certificate verification keeps its own kind
    /// and still counts.
    ProtocolMismatch,
    /// The backend accepted the TCP connection and closed or reset it before
    /// HTTP/2 was established, or sent bytes that are neither text nor HTTP/2,
    /// and it has never completed an HTTP/2 handshake or answered HTTP/1.1. It
    /// may serve another protocol or may still be starting, so it is accounted
    /// for as [`Self::ProtocolMismatch`]; only the client's status differs
    /// ([`GrpcProxyError::protocol_mismatch_status`]).
    ProtocolUnproven,
    /// `rustls::pki_types::ServerName::try_from` rejected the host. Maps to
    /// [`crate::retry::ErrorClass::DnsLookupError`] because the failure is
    /// rooted in the configured/looked-up name, before any wire activity.
    InvalidServerName,
    /// The backend rejected an outbound request after the H2 connection was
    /// established and ALPN had succeeded — e.g., `hyper::Error` from
    /// `sender.send_request(...).await`. Unless a buffered request has a typed
    /// [`Self::ProtocolNack`] proof, this is **post-wire by definition:** the
    /// request headers may already have been forwarded, so this kind must
    /// NEVER be treated as a pre-wire failure. Maps to
    /// [`crate::retry::ErrorClass::ConnectionReset`] (mid-stream reset) so
    /// `request_reached_wire` returns true and the connect-failure retry
    /// path does not replay non-idempotent POSTs across the same stream.
    BackendRequest,
    /// The response headers arrived, but reading the buffered response body
    /// failed. Post-wire like [`Self::BackendRequest`]. Maps to
    /// [`crate::retry::ErrorClass::ProtocolError`] when the backend ended the
    /// stream with `RST_STREAM` or `GOAWAY`, as for a streamed response, and to
    /// [`crate::retry::ErrorClass::ConnectionReset`] otherwise.
    ResponseBody,
    /// A pooled H2 `send_request` failed with hyper `is_canceled() == true`
    /// while the outbound body was still fully buffered and replayable.
    /// hyper's contract for that flag is that the request was **never
    /// dispatched onto the wire** (typical race: backend GOAWAY /
    /// `MaxConnectionAge` while the pool still handed out a sender that
    /// passed a single `ready()` probe). Pre-wire under the unified
    /// [`crate::retry::request_reached_wire`] boundary — maps to
    /// [`crate::retry::ErrorClass::ConnectionPoolError`] so
    /// `retry_on_connect_failure` can redial. Streaming / channel bodies
    /// keep [`Self::BackendRequest`] even on `is_canceled` because the
    /// upload may already be unreplayable.
    DispatchCanceled,
    /// A buffered request was rejected before response headers by a remote
    /// RFC 9113 GOAWAY(NO_ERROR) excluding its stream or REFUSED_STREAM reset.
    /// The peer guarantees no application processing, even if DATA crossed
    /// the transport. Maps to [`crate::retry::ErrorClass::ConnectionPoolError`]
    /// so the existing retry budget/backoff can replay the retained body.
    ProtocolNack,
    /// Gateway trust changed while a mesh transport was being established, or
    /// after a pooled transport was checked out but before it opened a stream.
    /// The request never reached the destination, and the retired transport is
    /// not reused. Maps to [`crate::retry::ErrorClass::TrustWithdrawn`], which
    /// is pre-wire (a retry re-dials under the freshly published trust
    /// generation) and backend-health neutral (withdrawing a root is gateway
    /// policy, not evidence about the destination workload).
    TrustWithdrawn,
    /// The destination is already at its DestinationRule
    /// `connectionPool.tcp.maxConnections` ceiling, so no NEW physical H2
    /// connection may be opened. Nothing was dialed — pre-wire, and mapped to
    /// [`crate::retry::ErrorClass::BackendConnectionLimit`] so
    /// `retry_on_connect_failure` can rotate to another LB target with its own
    /// admission lane while the refusal stays neutral to the destination's
    /// circuit breaker, passive health, and adaptive concurrency — the full
    /// raw-TCP over-cap posture. `get_sender()` first falls back to an
    /// already-established shard, so a capped destination keeps serving by
    /// multiplexing rather than failing.
    MaxConnections,
}

impl GrpcBackendUnavailableKind {
    /// Returns `true` for kinds that represent a pre-wire failure (DNS,
    /// connect, handshake, never-dispatched pooled send) — safe to replay
    /// regardless of HTTP method idempotency.
    ///
    /// Returns `false` for [`Self::BackendRequest`], which is emitted
    /// post-handshake from `send_request().await` and may have committed the
    /// request headers / body bytes to the wire, and for
    /// [`Self::ResponseBody`], which follows it. The outer gRPC retry loops
    /// match on this predicate so `retry_on_connect_failure` doesn't bypass
    /// `retry_on_methods` for post-wire failures.
    pub fn is_connect_class(self) -> bool {
        match self {
            Self::DnsResolution
            | Self::Connect
            | Self::TlsHandshake
            | Self::H2Handshake
            | Self::H2cHandshake
            | Self::ProtocolMismatch
            | Self::ProtocolUnproven
            | Self::InvalidServerName
            | Self::DispatchCanceled
            | Self::ProtocolNack
            | Self::TrustWithdrawn
            // Over-cap refusal happens before any dial, so it is pre-wire and
            // `retry_on_connect_failure` may rotate to another LB target (with
            // its own admission lane) — the same posture the raw-TCP path takes.
            | Self::MaxConnections => true,
            Self::BackendRequest | Self::ResponseBody => false,
        }
    }
}

/// Client message for a gRPC request to a backend that does not speak HTTP/2.
pub const GRPC_BACKEND_PROTOCOL_MISMATCH_MESSAGE: &str =
    "Backend does not support HTTP/2, which gRPC requires";

/// Client message for a gRPC request to a backend that ended the connection
/// before HTTP/2 was established and has never been seen to speak it.
pub const GRPC_BACKEND_PROTOCOL_UNPROVEN_MESSAGE: &str =
    "Backend did not establish HTTP/2, which gRPC requires";

/// Source of the one failure that is charged to a target which answered an HTTP/2
/// setup in another protocol after it had served HTTP/2.
///
/// Requests that waited for the same dial met the same change, so the shared form
/// of the error ([`crate::pool::ShareablePoolCreateError::to_shared`]) tells them
/// `ProtocolMismatch`, which counts against nobody.
#[derive(Debug)]
struct StoppedServingHttp2 {
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl std::fmt::Display for StoppedServingHttp2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("backend no longer serves HTTP/2")
    }
}

impl std::error::Error for StoppedServingHttp2 {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn std::error::Error + 'static))
    }
}

/// Errors specific to gRPC proxying.
///
/// `BackendUnavailable` carries a typed [`GrpcBackendUnavailableKind`] and
/// an optional source so the classifier can downcast typed errors
/// (`io::Error`, `hyper::Error`, `rustls::Error`) instead of formatting and
/// substring-matching the message. Construction sites attach the source via
/// [`GrpcProxyError::backend_unavailable`].
#[derive(Debug)]
pub enum GrpcProxyError {
    BackendUnavailable {
        kind: GrpcBackendUnavailableKind,
        message: String,
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    BackendTimeout {
        kind: GrpcTimeoutKind,
        message: String,
    },
    /// The client RPC deadline expired. [`GrpcDeadlinePhase`] records where:
    /// before the current attempt's request was handed to the backend
    /// (connection acquisition, the handoff gate, or retry backoff), or after
    /// it was sent (response headers or a buffered response body). Health,
    /// circuit-breaker, and adaptive-concurrency accounting treat it as
    /// neutral while the client still receives DEADLINE_EXCEEDED.
    ClientDeadlineExceeded(GrpcDeadlinePhase),
    /// The CLIENT request payload exceeded the configured maximum (detected
    /// before the backend produced response headers). Client-side — the
    /// circuit breaker treats this as neutral, like an HTTP client disconnect.
    ResourceExhausted(String),
    /// The CLIENT request body carried malformed native gRPC framing (detected
    /// incrementally on a streaming upload before backend response headers).
    /// Client-side — health-neutral, maps to gRPC `INVALID_ARGUMENT`.
    InvalidArgument(String),
    /// The CLIENT's own request stream failed before the backend response
    /// head, and hyper reset the backend stream because of it. Client-side:
    /// health-neutral and never retried. `disconnected` is typed proof that
    /// the client went away (`CANCELLED`); a stream that broke without that
    /// proof is malformed input (`INVALID_ARGUMENT`), because its client may
    /// still be reading.
    ClientUploadFailed {
        disconnected: bool,
    },
    /// The BACKEND response payload exceeded `max_response_body_size_bytes`.
    /// Backend-side — the circuit breaker treats this as a 502-class failure,
    /// mirroring the HTTP path's `ErrorClass::ResponseBodyTooLarge`.
    ResponseTooLarge(String),
    /// The gateway's process-wide budget for RETAINED response bodies could not
    /// admit this payload (GHSA-pwcm-6rh8-f2gh). Distinct from
    /// [`Self::ResponseTooLarge`]: the backend's payload was within every
    /// configured per-response ceiling and the origin behaved correctly, so this
    /// is gateway-local transient capacity. It surfaces as `RESOURCE_EXHAUSTED`
    /// with the health-neutral
    /// [`crate::proxy::response_buffer_budget::RESPONSE_BUFFER_OVERLOAD_ERROR_CLASS`],
    /// so it trips no circuit breaker and dings no passive health.
    ResponseBufferCapacity(String),
    Internal(String),
    /// The admitted request's authorization lifetime elapsed before the backend
    /// response head reached the gateway: while the sender was being acquired,
    /// at the request handoff, or while the response headers were awaited
    /// (GHSA-xcg4-wj3x-gjj2). This is the gateway's own security decision. It
    /// has already been latched and counted exactly once for the request, it
    /// is never retried, and it is neutral to backend health
    /// ([`crate::retry::ErrorClass::ClientDisconnect`]). The caller answers it
    /// with the fixed pre-commitment authorization terminal
    /// (`grpc-status: 16`), never with `DEADLINE_EXCEEDED`.
    AuthorizationExpired {
        termination: crate::proxy::auth_lifetime::StreamAuthTermination,
        /// Whether the request had passed the handoff gate, and so may have
        /// reached the backend. `false` for an expiry during the sender
        /// acquisition or at the gate: nothing was handed to the connection.
        handed_to_backend: bool,
    },
}

/// Failure while collecting a buffered client gRPC request before dispatch.
///
/// Upload failures are kept separate from [`GrpcProxyError`] because they occur
/// before backend dispatch. The typed timeout source preserves the distinct
/// operator stall-timeout and client RPC-deadline wire messages while both let
/// their pre-dispatch probe guard settle neutrally.
pub(crate) enum GrpcRequestBodyCollectError {
    /// The upload exceeded the gRPC receive ceiling.
    ResourceExhausted(String),
    /// The aggregate buffered-request budget refused to grow the buffer: the
    /// gateway-local `gateway_buffer_capacity` refusal (gRPC
    /// `RESOURCE_EXHAUSTED` with the fixed capacity message). Always before
    /// any backend dispatch, so it is never retried and never a backend
    /// failure.
    BufferCapacityExceeded,
    TimedOut,
    DeadlineExceeded,
    /// The admitted stream's authorization lifetime elapsed while the gateway was
    /// still collecting the buffered client upload (issue #3815). Already latched
    /// and counted exactly once for the request; the caller emits the fixed
    /// pre-commitment gRPC terminal.
    AuthorizationExpired(crate::proxy::auth_lifetime::StreamAuthTermination),
    /// The client ended the upload before its END_STREAM: an HTTP/2 `CANCEL`
    /// reset, a `NO_ERROR` reset the END_STREAM gate refuses, a dropped
    /// connection, or any other failed read of the frontend body (issue
    /// #6022). A client disconnect, never a gateway fault: the caller answers
    /// `CANCELLED` with client-disconnect accounting, and no backend is dialed.
    ClientDisconnected,
}

fn map_authorized_upload_wait_error(
    error: super::AuthorizedUploadWaitError,
) -> GrpcRequestBodyCollectError {
    match error {
        super::AuthorizedUploadWaitError::Wait(super::RequestBodyWaitError::TimedOut) => {
            GrpcRequestBodyCollectError::TimedOut
        }
        super::AuthorizedUploadWaitError::Wait(super::RequestBodyWaitError::DeadlineExceeded) => {
            GrpcRequestBodyCollectError::DeadlineExceeded
        }
        super::AuthorizedUploadWaitError::AuthorizationExpired(termination) => {
            GrpcRequestBodyCollectError::AuthorizationExpired(termination)
        }
    }
}

impl GrpcProxyError {
    /// Build a `BackendUnavailable` variant with no typed source.
    pub fn backend_unavailable(kind: GrpcBackendUnavailableKind, message: String) -> Self {
        Self::BackendUnavailable {
            kind,
            message,
            source: None,
        }
    }

    /// Build a `BackendUnavailable` variant with a typed source for chain
    /// walkers (port-exhaustion detection, classification).
    pub fn backend_unavailable_with_source<E>(
        kind: GrpcBackendUnavailableKind,
        message: String,
        source: E,
    ) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::BackendUnavailable {
            kind,
            message,
            source: Some(Box::new(source)),
        }
    }

    /// The `grpc-status` and fixed client message of a backend that did not
    /// serve the HTTP/2 this request needs, or `None` for every other error.
    ///
    /// * `UNIMPLEMENTED` when the backend is known not to speak HTTP/2: the same
    ///   call cannot succeed there. A gateway in front of this one reads the
    ///   status as an answer about the call, not as an unavailable destination
    ///   (`UNAVAILABLE` is an HTTP 503 to it, which counts against this gateway).
    /// * `UNAVAILABLE` when that is not proven: the backend may be starting, and
    ///   the client may try again.
    pub fn protocol_mismatch_status(&self) -> Option<(u32, &'static str)> {
        match self {
            Self::BackendUnavailable {
                kind: GrpcBackendUnavailableKind::ProtocolMismatch,
                ..
            } => Some((
                grpc_status::UNIMPLEMENTED,
                GRPC_BACKEND_PROTOCOL_MISMATCH_MESSAGE,
            )),
            Self::BackendUnavailable {
                kind: GrpcBackendUnavailableKind::ProtocolUnproven,
                ..
            } => Some((
                grpc_status::UNAVAILABLE,
                GRPC_BACKEND_PROTOCOL_UNPROVEN_MESSAGE,
            )),
            _ => None,
        }
    }

    /// Whether the gateway itself ended this attempt before its request was
    /// handed to the backend connection (GHSA-xcg4-wj3x-gjj2): an
    /// authorization expiry during the sender acquisition or at the handoff
    /// gate, or a client RPC deadline that elapsed there. Such a request never
    /// reached the wire.
    pub(crate) fn refused_before_handoff(&self) -> bool {
        match self {
            Self::AuthorizationExpired {
                handed_to_backend, ..
            } => !handed_to_backend,
            Self::ClientDeadlineExceeded(phase) => phase.is_before_handoff(),
            _ => false,
        }
    }

    /// Whether this is an RPC-deadline expiry raised after the request was
    /// sent to the backend: while waiting for its response headers, or while
    /// collecting its buffered response body. The backend held the attempt
    /// then, so proxy core charges the expiry to it when the deadline in force
    /// was the matched rule's per-attempt budget rather than the client's.
    pub(crate) fn is_deadline_after_request_sent(&self) -> bool {
        matches!(self, Self::ClientDeadlineExceeded(phase) if phase.is_after_request_sent())
    }
}

/// Where a client RPC deadline ended a native gRPC attempt
/// ([`GrpcProxyError::ClientDeadlineExceeded`]). Typed so the dispatch-outcome
/// records and the per-attempt deadline attribution read the phase directly
/// instead of matching diagnostic text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrpcDeadlinePhase {
    /// The sender acquisition (pool wait, dial, TLS and HTTP/2 handshakes).
    /// Pre-wire.
    ConnectionAcquisition,
    /// The handoff gate, immediately before the request is handed over.
    /// Pre-wire.
    Handoff,
    /// The backoff between two retry attempts. No attempt is in flight.
    RetryBackoff,
    /// A streaming-upload RPC waiting for its response headers.
    StreamingResponseHeaders,
    /// A buffered-upload RPC waiting for its response headers.
    ResponseHeaders,
    /// Collecting the buffered response body.
    ResponseBody,
}

impl GrpcDeadlinePhase {
    /// The diagnostic message for a deadline that expired in this phase.
    pub fn message(self) -> &'static str {
        match self {
            Self::ConnectionAcquisition => {
                "gRPC deadline exceeded during backend connection acquisition"
            }
            Self::Handoff => "gRPC deadline exceeded before the request was handed to the backend",
            Self::RetryBackoff => "gRPC deadline exceeded during retry backoff",
            Self::StreamingResponseHeaders => {
                "gRPC deadline exceeded waiting for streaming RPC response headers"
            }
            Self::ResponseHeaders => "gRPC deadline exceeded waiting for backend response headers",
            Self::ResponseBody => "gRPC deadline exceeded while collecting response body",
        }
    }

    /// Whether the gateway refused the attempt before its request was handed
    /// to the backend connection, so it never reached the wire.
    pub fn is_before_handoff(self) -> bool {
        matches!(self, Self::ConnectionAcquisition | Self::Handoff)
    }

    /// Whether the request had been sent to the backend when the deadline
    /// expired: while its response headers or buffered body were awaited.
    pub fn is_after_request_sent(self) -> bool {
        matches!(
            self,
            Self::StreamingResponseHeaders | Self::ResponseHeaders | Self::ResponseBody
        )
    }
}

impl std::fmt::Display for GrpcProxyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BackendUnavailable { message, .. }
            | Self::ResourceExhausted(message)
            | Self::InvalidArgument(message)
            | Self::ResponseTooLarge(message)
            | Self::ResponseBufferCapacity(message)
            | Self::Internal(message) => write!(f, "{}", message),
            Self::ClientDeadlineExceeded(phase) => f.write_str(phase.message()),
            Self::ClientUploadFailed { disconnected } => {
                f.write_str(client_upload_failure_terminal(*disconnected).1)
            }
            Self::BackendTimeout { message, .. } => write!(f, "{}", message),
            Self::AuthorizationExpired { termination, .. } => {
                f.write_str(termination.grpc_message())
            }
        }
    }
}

impl std::error::Error for GrpcProxyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::BackendUnavailable { source, .. } => {
                source.as_deref().map(|s| s as &dyn std::error::Error)
            }
            _ => None,
        }
    }
}

impl From<crate::pool::SharedPoolCreateError> for GrpcProxyError {
    fn from(err: crate::pool::SharedPoolCreateError) -> Self {
        use crate::pool::SharedPoolCreateKind;
        use crate::retry::ErrorClass;

        let message = err.message().to_string();
        match err.kind() {
            SharedPoolCreateKind::TimedOut => Self::BackendTimeout {
                // Pool create failures are connect-phase.
                kind: match err.error_class() {
                    ErrorClass::ReadWriteTimeout => GrpcTimeoutKind::Read,
                    _ => GrpcTimeoutKind::Connect,
                },
                message,
            },
            SharedPoolCreateKind::Internal => Self::Internal(message),
            // Coalesced waiters must see the SAME typed over-cap refusal the
            // creator produced, so `get_sender`'s already-established-shard
            // fallback and the pre-wire `BackendConnectionLimit` classification
            // apply to them identically.
            SharedPoolCreateKind::MaxConnections => {
                Self::backend_unavailable(GrpcBackendUnavailableKind::MaxConnections, message)
            }
            // The two share an ErrorClass and differ in the client's status, so
            // waiters rebuild the creator's kind.
            SharedPoolCreateKind::ProtocolMismatch => Self::backend_unavailable_with_source(
                GrpcBackendUnavailableKind::ProtocolMismatch,
                message,
                err,
            ),
            SharedPoolCreateKind::ProtocolUnproven => Self::backend_unavailable_with_source(
                GrpcBackendUnavailableKind::ProtocolUnproven,
                message,
                err,
            ),
            // NegotiatedHttp1 is an H2-pool signal; gRPC create never emits it.
            // Fall through to unavailable reconstruction so waiters still fail.
            SharedPoolCreateKind::NegotiatedHttp1
            | SharedPoolCreateKind::Dns
            | SharedPoolCreateKind::Tls
            | SharedPoolCreateKind::ConnectionRefused
            | SharedPoolCreateKind::ConnectionClosed
            | SharedPoolCreateKind::Protocol
            | SharedPoolCreateKind::PortExhaustion
            | SharedPoolCreateKind::DispatchPolicyRejected
            | SharedPoolCreateKind::Unavailable
            | SharedPoolCreateKind::Other => {
                // Structural kind for logs / is_connect_class. The authoritative
                // ErrorClass lives on `err` and is restored via the source chain
                // in `classify_grpc_proxy_error`. DispatchPolicyRejected creators
                // use DnsResolution (egress denial before dial); preserve that
                // shape. The retry/CB guards read the captured class through
                // `retry::grpc_error_is_egress_policy_denial`, so waiters and the
                // creator stay aligned.
                let kind = match err.error_class() {
                    ErrorClass::DnsLookupError | ErrorClass::DispatchPolicyRejected => {
                        GrpcBackendUnavailableKind::DnsResolution
                    }
                    ErrorClass::TlsError | ErrorClass::ProtocolError => {
                        GrpcBackendUnavailableKind::TlsHandshake
                    }
                    // Coalesced waiters must see the SAME typed pre-wire,
                    // health-neutral refusal the creator produced (issue #3859).
                    ErrorClass::TrustWithdrawn => GrpcBackendUnavailableKind::TrustWithdrawn,
                    ErrorClass::BackendProtocolMismatch => {
                        GrpcBackendUnavailableKind::ProtocolMismatch
                    }
                    ErrorClass::ConnectionRefused
                    | ErrorClass::ConnectionClosed
                    | ErrorClass::ConnectionReset
                    | ErrorClass::PortExhaustion
                    | ErrorClass::ConnectionPoolError
                    | ErrorClass::ConnectionTimeout
                    | ErrorClass::ReadWriteTimeout
                    | ErrorClass::ClientDisconnect
                    | ErrorClass::ResponseBodyTooLarge
                    | ErrorClass::GatewayBufferCapacity
                    | ErrorClass::RequestBodyTooLarge
                    | ErrorClass::RequestHeaderTooLarge
                    | ErrorClass::GracefulRemoteClose
                    | ErrorClass::BackendConnectionLimit
                    | ErrorClass::RequestError => GrpcBackendUnavailableKind::Connect,
                };
                // Retain the shared classification payload as the typed source so
                // classifiers recover the creator's ErrorClass without substring
                // heuristics (port exhaustion, egress denial, ConnectionClosed, …).
                Self::backend_unavailable_with_source(kind, message, err)
            }
        }
    }
}

impl crate::pool::ShareablePoolCreateError for GrpcProxyError {
    fn to_shared(&self) -> crate::pool::SharedPoolCreateError {
        use crate::pool::{SharedPoolCreateError, SharedPoolCreateKind};
        use crate::retry::ErrorClass;

        // Canonical classifier — preserves DNS/TLS/timeout/refused/port-exhaustion
        // /egress without new substring heuristics on the shared path.
        let error_class = crate::retry::classify_grpc_proxy_error(self);
        match self {
            Self::BackendTimeout { message, .. } => SharedPoolCreateError::new(
                message.clone(),
                SharedPoolCreateKind::TimedOut,
                error_class,
                None,
            ),
            Self::Internal(message) => SharedPoolCreateError::new(
                message.clone(),
                SharedPoolCreateKind::Internal,
                error_class,
                None,
            ),
            // Raised by the dispatch, never by a pool create; mapped for
            // exhaustiveness only.
            Self::AuthorizationExpired { termination, .. } => SharedPoolCreateError::new(
                termination.grpc_message(),
                SharedPoolCreateKind::from_error_class(error_class),
                error_class,
                None,
            ),
            // Raised by the dispatch, never by a pool create; mapped for
            // exhaustiveness only.
            Self::ClientUploadFailed { disconnected } => SharedPoolCreateError::new(
                client_upload_failure_terminal(*disconnected).1,
                SharedPoolCreateKind::from_error_class(error_class),
                error_class,
                None,
            ),
            // Always `ClientDisconnect`, which the class-driven arm below would
            // also map through `from_error_class`.
            Self::ClientDeadlineExceeded(phase) => SharedPoolCreateError::new(
                phase.message(),
                SharedPoolCreateKind::from_error_class(error_class),
                error_class,
                None,
            ),
            // Preserve the over-cap refusal as a STRUCTURAL kind so coalesced
            // waiters rebuild the same typed variant. Its ErrorClass alone
            // (`ConnectionPoolError`) is shared with unrelated pool faults and
            // would collapse to `Unavailable` in the class-driven arm below.
            Self::BackendUnavailable {
                kind: GrpcBackendUnavailableKind::MaxConnections,
                message,
                ..
            } => SharedPoolCreateError::new(
                message.clone(),
                SharedPoolCreateKind::MaxConnections,
                error_class,
                None,
            ),
            // The creator's failure is charged for this change of protocol; the
            // waiters' is not charged again.
            Self::BackendUnavailable {
                message,
                source: Some(source),
                ..
            } if source.is::<StoppedServingHttp2>() => SharedPoolCreateError::new(
                message.clone(),
                SharedPoolCreateKind::ProtocolMismatch,
                ErrorClass::BackendProtocolMismatch,
                None,
            ),
            // Structural too: `BackendProtocolMismatch` covers both kinds.
            Self::BackendUnavailable {
                kind: GrpcBackendUnavailableKind::ProtocolUnproven,
                message,
                ..
            } => SharedPoolCreateError::new(
                message.clone(),
                SharedPoolCreateKind::ProtocolUnproven,
                error_class,
                None,
            ),
            Self::BackendUnavailable { message, .. }
            | Self::ResourceExhausted(message)
            | Self::InvalidArgument(message)
            | Self::ResponseTooLarge(message)
            | Self::ResponseBufferCapacity(message) => {
                let kind = match error_class {
                    ErrorClass::DnsLookupError => SharedPoolCreateKind::Dns,
                    ErrorClass::TlsError => SharedPoolCreateKind::Tls,
                    ErrorClass::ConnectionRefused => SharedPoolCreateKind::ConnectionRefused,
                    ErrorClass::ConnectionClosed => SharedPoolCreateKind::ConnectionClosed,
                    ErrorClass::ProtocolError => SharedPoolCreateKind::Protocol,
                    ErrorClass::PortExhaustion => SharedPoolCreateKind::PortExhaustion,
                    ErrorClass::DispatchPolicyRejected => {
                        SharedPoolCreateKind::DispatchPolicyRejected
                    }
                    ErrorClass::ConnectionTimeout | ErrorClass::ReadWriteTimeout => {
                        SharedPoolCreateKind::TimedOut
                    }
                    ErrorClass::ConnectionPoolError => SharedPoolCreateKind::Unavailable,
                    _ => SharedPoolCreateKind::from_error_class(error_class),
                };
                SharedPoolCreateError::new(message.clone(), kind, error_class, None)
            }
        }
    }
}

/// Transaction metadata key naming why a gRPC exchange's terminal status is
/// present on the wire but unreadable by the gateway (a pass-through gRPC-Web
/// body ending on a compressed trailer frame, or a content-encoded one). While
/// it is set and no `grpc_status` is recorded, the status stays unset rather
/// than defaulting to `UNKNOWN` (2), which the client never received.
pub const GRPC_STATUS_UNREADABLE_METADATA_KEY: &str = "grpc_status_unreadable";

/// Transaction metadata key (`"true"`) for a request the client declared as
/// gRPC or gRPC-Web that the backend answered with an ordinary HTTP response:
/// no gRPC `Content-Type` and no `grpc-status` in the response head. A gRPC
/// client reads that as `UNKNOWN`, which `grpc_status` still reports, but the
/// delivered response is the HTTP one, so billing prices its HTTP status.
/// Projected from typed request state, never read back from request metadata.
pub const NON_GRPC_RESPONSE_METADATA_KEY: &str = "non_grpc_response";

/// gRPC status codes for gateway-generated errors.
pub mod grpc_status {
    pub const OK: u32 = 0;
    pub const CANCELLED: u32 = 1;
    pub const UNKNOWN: u32 = 2;
    pub const INVALID_ARGUMENT: u32 = 3;
    pub const DEADLINE_EXCEEDED: u32 = 4;
    pub const NOT_FOUND: u32 = 5;
    pub const PERMISSION_DENIED: u32 = 7;
    pub const RESOURCE_EXHAUSTED: u32 = 8;
    pub const FAILED_PRECONDITION: u32 = 9;
    pub const ABORTED: u32 = 10;
    pub const UNIMPLEMENTED: u32 = 12;
    pub const INTERNAL: u32 = 13;
    pub const UNAVAILABLE: u32 = 14;
    pub const UNAUTHENTICATED: u32 = 16;
}

/// Map an HTTP rejection status to the closest gRPC status code for
/// gateway-generated trailers-only errors.
///
/// HTTP 404 maps to [`grpc_status::UNIMPLEMENTED`], matching the official
/// gRPC HTTP↔status table
/// (<https://github.com/grpc/grpc/blob/master/doc/http-grpc-status-mapping.md>)
/// and Gateway API `GRPCExactMethodMatching` (unmatched methods must surface
/// `codes.Unimplemented`, not `NotFound`). Route misses, GRPCRoute
/// `reject_unmatched`, and other Ferrum-authored 404 refusals therefore stay
/// client-parseable as "this method is not routed/implemented here."
pub(crate) fn http_reject_status_to_grpc_status(status: StatusCode) -> u32 {
    match status {
        StatusCode::BAD_REQUEST => grpc_status::INVALID_ARGUMENT,
        StatusCode::METHOD_NOT_ALLOWED => grpc_status::UNIMPLEMENTED,
        StatusCode::UNAUTHORIZED => grpc_status::UNAUTHENTICATED,
        StatusCode::FORBIDDEN => grpc_status::PERMISSION_DENIED,
        StatusCode::NOT_FOUND => grpc_status::UNIMPLEMENTED,
        StatusCode::REQUEST_TIMEOUT | StatusCode::GATEWAY_TIMEOUT => grpc_status::DEADLINE_EXCEEDED,
        StatusCode::CONFLICT => grpc_status::ABORTED,
        StatusCode::PRECONDITION_FAILED => grpc_status::FAILED_PRECONDITION,
        StatusCode::PAYLOAD_TOO_LARGE
        | StatusCode::URI_TOO_LONG
        | StatusCode::TOO_MANY_REQUESTS => grpc_status::RESOURCE_EXHAUSTED,
        StatusCode::NOT_IMPLEMENTED => grpc_status::UNIMPLEMENTED,
        StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE => grpc_status::UNAVAILABLE,
        // The gateway's `499` client-disconnect terminal: the client cancelled,
        // which gRPC reports as CANCELLED, never a gateway INTERNAL. The
        // inverse of `grpc_status_to_http_status` (issue #6022).
        _ if status.as_u16() == CLIENT_CLOSED_REQUEST_STATUS => grpc_status::CANCELLED,
        _ => grpc_status::INTERNAL,
    }
}

/// Map a gRPC status code to the closest HTTP status — the reverse of
/// [`http_reject_status_to_grpc_status`]. Used to feed the adaptive-concurrency
/// limiter a backend-health signal for gRPC responses whose failure rides in the
/// `grpc-status` trailer under HTTP 200: server-side failures (UNAVAILABLE,
/// INTERNAL, DEADLINE_EXCEEDED, UNKNOWN, DATA_LOSS) map to 5xx so the limiter
/// shrinks, while client-side statuses map to 4xx and stay healthy. Consistent
/// with how the limiter already treats any HTTP 5xx as a backend fault.
pub(crate) fn grpc_status_to_http_status(grpc_status: u32) -> u16 {
    match grpc_status {
        0 => 200,  // OK
        1 => 499,  // CANCELLED (client closed request)
        2 => 500,  // UNKNOWN
        3 => 400,  // INVALID_ARGUMENT
        4 => 504,  // DEADLINE_EXCEEDED
        5 => 404,  // NOT_FOUND
        6 => 409,  // ALREADY_EXISTS
        7 => 403,  // PERMISSION_DENIED
        8 => 429,  // RESOURCE_EXHAUSTED
        9 => 400,  // FAILED_PRECONDITION
        10 => 409, // ABORTED
        11 => 400, // OUT_OF_RANGE
        12 => 501, // UNIMPLEMENTED
        13 => 500, // INTERNAL
        14 => 503, // UNAVAILABLE
        15 => 500, // DATA_LOSS
        16 => 401, // UNAUTHENTICATED
        _ => 500,  // unknown code — treat as a server error
    }
}

/// Derive the HTTP status the adaptive-concurrency limiter should see for a
/// gRPC response whose outcome rides in the `grpc-status` trailer (normal
/// responses) or header (trailers-only) under HTTP 200. Returns the mapped HTTP
/// status for a non-OK gRPC status, else `http_status`. Shared by the buffered
/// H1/H2 and H3 gRPC admission paths so they cannot drift.
pub(crate) fn grpc_admission_status_from_maps(
    trailers: &HashMap<String, String>,
    headers: &HashMap<String, String>,
    http_status: u16,
) -> u16 {
    grpc_status_from_maps(trailers, headers)
        .filter(|&code| code != 0)
        .map(grpc_status_to_http_status)
        .unwrap_or(http_status)
}

/// Extract the terminal gRPC application status without mapping it onto HTTP.
/// Trailers take precedence over trailers-only initial headers, matching the
/// wire protocol. Callers use this for transaction metadata and metrics while
/// retaining HTTP 200 as the transport status.
///
/// Buffered collection joins duplicate `grpc-status` occurrences with LF (see
/// [`collect_buffered_grpc_trailers`]). Prefer the first numeric occurrence and
/// reject CR-bearing fields so a hostile value cannot inject an additional
/// logical status line into the parse of a single joined field. This parse is
/// looser than the gRPC-Web trailer frame, which also refuses non-printable
/// occurrences: a translated gRPC-Web response records the frame's own status
/// ([`crate::plugins::grpc_web::translated_trailer_frame_terminal`]), #7811.
pub(crate) fn grpc_status_from_maps(
    trailers: &HashMap<String, String>,
    headers: &HashMap<String, String>,
) -> Option<u32> {
    trailers
        .get("grpc-status")
        .or_else(|| headers.get("grpc-status"))
        .map(|status| parse_grpc_status_joined_value(status))
}

/// [`grpc_status_from_maps`] for a caller that only holds the initial HEADERS
/// block and has no separate wire-trailer view — the Trailers-Only encoding,
/// where the terminal status rides in the initial headers with END_STREAM.
pub(crate) fn grpc_status_from_headers(headers: &HashMap<String, String>) -> Option<u32> {
    headers
        .get("grpc-status")
        .map(|status| parse_grpc_status_joined_value(status))
}

/// Parse a peer-supplied gRPC status without allowing malformed values to look
/// like success. `u32::MAX` is outside the standard 0..=16 range, maps to an
/// HTTP 500 health outcome, and is rendered in the bounded `OTHER` metric
/// bucket.
pub(crate) fn parse_grpc_status_value(status: &str) -> u32 {
    status.trim().parse::<u32>().unwrap_or(u32::MAX)
}

/// Parse a possibly LF-joined `grpc-status` field from the buffered string map.
fn parse_grpc_status_joined_value(status: &str) -> u32 {
    // CR is never part of the LF-join representation, so its presence means a
    // hostile/malformed field.
    if status.contains('\r') {
        return u32::MAX;
    }
    for occurrence in status.split('\n') {
        if let Ok(code) = occurrence.trim().parse::<u32>() {
            return code;
        }
    }
    u32::MAX
}

/// Refresh transaction metadata from the final client-visible gRPC response.
///
/// Response hooks can rewrite or remove terminal metadata after the backend
/// status was captured for health accounting. Missing terminal status is
/// gRPC UNKNOWN for the client, so it must not leave a stale backend status in
/// Prometheus/log metadata. A recorded `grpc_message` described the previous
/// status, so it is dropped when the status changes (#8099).
pub(crate) fn refresh_grpc_status_metadata<MS: std::hash::BuildHasher>(
    metadata: &mut HashMap<String, String, MS>,
    trailers: &HashMap<String, String>,
    headers: &HashMap<String, String>,
) {
    let status = grpc_status_from_maps(trailers, headers).unwrap_or(grpc_status::UNKNOWN);
    let previous = metadata.insert("grpc_status".to_string(), status.to_string());
    if previous.and_then(|recorded| recorded.parse::<u32>().ok()) != Some(status) {
        metadata.remove("grpc_message");
    }
}

/// [`refresh_grpc_status_metadata`] for a buffered response whose terminal
/// metadata may ride in the BODY rather than in either map.
///
/// gRPC-Web carries `grpc-status`/`grpc-message` in a body trailer frame, and
/// the gateway-authored terminal responses that use it — the representation
/// gate's `unparseable_document` refusal, the deadline replacement, and a
/// finalized body rejection — clear the wire trailers and strip the terminal
/// fields from the initial header block on purpose, because that is the shape
/// the client must see. Both maps are therefore legitimately silent, and the
/// plain refresh would read that silence as "the hooks removed the status" and
/// overwrite the status the replacement just recorded with the synthesized
/// `UNKNOWN(2)` — reporting `2` in logs, transaction summaries, and the
/// Prometheus status bucket for a fail-closed `INTERNAL(13)` error the client
/// actually received.
///
/// So when the terminal metadata is body-framed and neither map names a status,
/// an already-recorded status stands, and so does a body-framed status recorded
/// as present but unreadable ([`GRPC_STATUS_UNREADABLE_METADATA_KEY`]), which
/// stays unset. A status present in either map is still authoritative and still
/// refreshes, so a genuine post-hook edit is never ignored, and a request with
/// no recorded status at all still falls back to `UNKNOWN`.
pub(crate) fn refresh_grpc_status_metadata_with_body_framed_terminal<MS: std::hash::BuildHasher>(
    metadata: &mut HashMap<String, String, MS>,
    trailers: &HashMap<String, String>,
    headers: &HashMap<String, String>,
    terminal_metadata_is_body_framed: bool,
) {
    if terminal_metadata_is_body_framed
        && grpc_status_from_maps(trailers, headers).is_none()
        && (metadata.contains_key("grpc_status")
            || metadata.contains_key(GRPC_STATUS_UNREADABLE_METADATA_KEY))
    {
        return;
    }
    refresh_grpc_status_metadata(metadata, trailers, headers);
}

/// Effective request-body cap for the sidecar mesh-mTLS dispatch path (issue
/// #2003 codex r1-3): gRPC-flavored uploads — native `application/grpc` or
/// gRPC-Web translated to it by the `grpc_web` plugin; both are wire-native
/// gRPC framing by dispatch time — are bounded by `max_grpc_recv_size_bytes`,
/// mirroring the direct gRPC pool's receive limit. Everything else keeps the
/// general `max_request_body_size_bytes`. `0` means unlimited for whichever
/// knob is selected (never cross-inherited).
pub fn mesh_request_body_limit(
    is_grpc: bool,
    max_request_body_size_bytes: usize,
    max_grpc_recv_size_bytes: usize,
) -> usize {
    if is_grpc {
        max_grpc_recv_size_bytes
    } else {
        max_request_body_size_bytes
    }
}

/// Trailers-Only `RESOURCE_EXHAUSTED` refusal for a gRPC request body that
/// exceeds `max_grpc_recv_size_bytes` on a mesh dispatch path, mirroring the
/// direct gRPC pool's oversize rejection (same gRPC status and message shape;
/// gRPC errors ride HTTP 200 with the outcome in `grpc-status`).
///
/// `ErrorClass::RequestBodyTooLarge` keeps backend-health accounting NEUTRAL:
/// a client-side upload overflow carries no signal about the backend, so the
/// circuit breaker and passive health skip it via
/// `client_side_no_backend_signal` and the adaptive-concurrency limiter
/// ignores it the same way — instead of banking the HTTP 200 as a phantom
/// success for a backend that was never dialed (or never finished the RPC).
pub fn grpc_request_body_too_large_backend_response(
    proxy_id: &str,
    resolved_ip: Option<String>,
    observed_size: Option<usize>,
    max_size: usize,
) -> crate::retry::BackendResponse {
    match observed_size {
        Some(size) => warn_sampled!(
            proxy_id = %proxy_id,
            request_body_bytes = size,
            max_grpc_recv_size_bytes = max_size,
            "gRPC request body exceeds configured receive limit on mesh dispatch"
        ),
        None => warn_sampled!(
            proxy_id = %proxy_id,
            max_grpc_recv_size_bytes = max_size,
            "gRPC streaming request body exceeded configured receive limit on mesh dispatch"
        ),
    }
    let mut headers = HashMap::with_capacity(3);
    headers.insert("content-type".to_string(), "application/grpc".to_string());
    headers.insert(
        "grpc-status".to_string(),
        grpc_status::RESOURCE_EXHAUSTED.to_string(),
    );
    headers.insert(
        "grpc-message".to_string(),
        format!("gRPC request payload size exceeds maximum of {max_size} bytes"),
    );
    crate::retry::BackendResponse {
        status_code: 200, // gRPC errors ride HTTP 200 + grpc-status
        body: crate::retry::ResponseBody::buffered(Vec::new()),
        headers,
        connection_error: false,
        backend_resolved_ip: resolved_ip,
        error_class: Some(crate::retry::ErrorClass::RequestBodyTooLarge),
        request_on_wire: true,
        buffered_trailers: None,
    }
}

/// Reserved gRPC terminal-status metadata keys (`grpc-status`,
/// `grpc-message`, `grpc-status-details-bin`). Per the gRPC HTTP/2 mapping,
/// a non-Trailers-Only response must carry these ONLY in the terminal
/// TRAILERS frame — a copy in the initial HEADERS is malformed backend
/// output. The buffered writeback path uses this to (a) let the trailing
/// value win in the merged plugin view and (b) always strip the initial
/// header copy on the non-empty wire path, even when the key would
/// otherwise be header-shadowed. Keys are compared lowercase (hyper
/// normalizes header names).
pub(crate) fn is_reserved_grpc_terminal_metadata(key: &str) -> bool {
    matches!(
        key,
        "grpc-status" | "grpc-message" | "grpc-status-details-bin"
    )
}

/// Authoritative terminal metadata captured from a pristine gRPC header map.
///
/// A genuine Trailers-Only backend response carries these fields in its first
/// and only HEADERS block. Buffered response hooks operate later, so the
/// preserve path must restore this pre-hook snapshot instead of whatever a
/// policy left in the compatibility view.
#[derive(Debug, Default)]
pub struct GrpcTerminalMetadataSnapshot {
    grpc_status: Option<String>,
    grpc_message: Option<String>,
    grpc_status_details: Option<String>,
}

impl GrpcTerminalMetadataSnapshot {
    pub fn from_headers(headers: &HashMap<String, String>) -> Self {
        Self {
            grpc_status: headers.get("grpc-status").cloned(),
            grpc_message: headers.get("grpc-message").cloned(),
            grpc_status_details: headers.get("grpc-status-details-bin").cloned(),
        }
    }

    fn is_empty(&self) -> bool {
        self.grpc_status.is_none()
            && self.grpc_message.is_none()
            && self.grpc_status_details.is_none()
    }

    pub fn grpc_status(&self) -> Option<&str> {
        self.grpc_status.as_deref()
    }

    pub fn grpc_message(&self) -> Option<&str> {
        self.grpc_message.as_deref()
    }

    pub fn grpc_status_details(&self) -> Option<&str> {
        self.grpc_status_details.as_deref()
    }

    fn restore_into(&self, headers: &mut HashMap<String, String>) {
        for (name, value) in [
            ("grpc-status", self.grpc_status.as_ref()),
            ("grpc-message", self.grpc_message.as_ref()),
            ("grpc-status-details-bin", self.grpc_status_details.as_ref()),
        ] {
            if let Some(value) = value {
                headers.insert(name.to_string(), value.clone());
            }
        }
    }
}

/// Select gateway-authored terminal metadata after a buffered response is
/// replaced and retire every stale backend trailer in one transition.
///
/// Callers pass the replacement header view after it has been normalized into
/// the client's gRPC flavor. Capturing before split finalization is essential:
/// non-empty backend responses otherwise have no pristine Trailers-Only
/// snapshot, and finalization correctly strips an unsourced `grpc-status` from
/// initial HEADERS.
pub fn select_buffered_grpc_terminal_response(
    response_headers: &HashMap<String, String>,
    response_trailers: &mut HashMap<String, String>,
    authoritative_terminal_metadata: &mut Option<GrpcTerminalMetadataSnapshot>,
) {
    *authoritative_terminal_metadata =
        Some(GrpcTerminalMetadataSnapshot::from_headers(response_headers));
    response_trailers.clear();
}

/// Discard application trailers after buffered response bytes are rewritten,
/// while retaining the reserved gRPC terminal status on its wire channel.
///
/// Buffered hooks see a merged header/trailer compatibility map. Removing only
/// the wire trailer map would accidentally promote trailer-only application
/// metadata into initial HEADERS, so this also removes those compatibility
/// copies. A key that the backend supplied in both channels remains as its real
/// initial header; only its trailing copy is retired. `grpc-status`,
/// `grpc-message`, and status details survive because they describe RPC
/// completion, not the discarded byte representation.
pub fn discard_grpc_application_trailers_after_body_rewrite(
    response_headers: &mut HashMap<String, String>,
    response_trailers: &mut HashMap<String, String>,
    header_shadowed_trailer_keys: &HashSet<String>,
) {
    response_headers.retain(|name, _| {
        is_reserved_grpc_terminal_metadata(name)
            || !response_trailers.contains_key(name)
            || header_shadowed_trailer_keys.contains(name)
    });
    response_trailers.retain(|name, _| is_reserved_grpc_terminal_metadata(name));
}

/// Build the merged header+trailer view buffered gRPC response-hook plugins run
/// on, plus the set of trailer keys the backend ALSO sent as real initial
/// headers ("header-shadowed" keys).
///
/// Plugins historically saw a single merged map because trailers were inserted
/// into the response headers before hooks ran. This reproduces that view: a
/// trailer-only key is merged in so hooks can see and sanitize it; a key the
/// backend also sent as a real header is recorded in the returned set instead
/// of overriding the header value (a trailer never overrides a real header in
/// the view), so post-hook writeback can tell a genuine hook edit from the
/// backend's distinct trailer value. The reserved gRPC terminal-status keys
/// (`grpc-status` / `grpc-message` / `grpc-status-details-bin`) are
/// trailer-authoritative and never treated as shadowed.
///
/// Shared by the main buffered gRPC path (`proxy::handle_proxy_request`) and the
/// HTTP/3 cross-protocol bridge (`http3::cross_protocol`) so a response-hook
/// sanitizer reaches the wire trailers identically on both — see
/// [`reconcile_grpc_trailers_from_view`] for the writeback half.
pub fn build_grpc_plugin_header_view(
    response_headers: &HashMap<String, String>,
    response_trailers: &HashMap<String, String>,
) -> (HashMap<String, String>, HashSet<String>) {
    let mut plugin_response_headers = response_headers.clone();
    let mut header_shadowed_trailer_keys: HashSet<String> = HashSet::new();
    for (k, v) in response_trailers {
        if response_headers.contains_key(k) && !is_reserved_grpc_terminal_metadata(k) {
            header_shadowed_trailer_keys.insert(k.clone());
        } else {
            plugin_response_headers.insert(k.clone(), v.clone());
        }
    }
    (plugin_response_headers, header_shadowed_trailer_keys)
}

/// Reconcile response-hook mutations made on the merged plugin view (built by
/// [`build_grpc_plugin_header_view`]) back into the wire `response_trailers`.
///
/// `original_response_headers` must be the backend's initial headers as they
/// were before hooks ran. A trailer key now absent from the view was removed by
/// a hook (drop it). A header-shadowed key was merged into the view at the
/// *header* value, so its view value is not comparable to the trailer's own
/// value — detect a genuine hook edit by comparing the view value against the
/// original header value and only then copy the sanitized value into the hidden
/// wire trailer (a sanitizer must scrub every client-visible copy); an
/// untouched shadowed trailer keeps the backend's true trailing value. A
/// non-shadowed (trailer-only) key whose view value changed was edited by a
/// hook; copy it. Initial-header policy provenance is handled separately: a
/// final set/override preserves the pre-policy application trailer, while a
/// final removal suppresses it. Reserved gRPC terminal metadata is the sole
/// removal exception and retains its authoritative pre-policy trailer value.
pub fn reconcile_grpc_trailers_from_view(
    response_trailers: &mut HashMap<String, String>,
    plugin_response_headers: &HashMap<String, String>,
    original_response_headers: &HashMap<String, String>,
    header_shadowed_trailer_keys: &HashSet<String>,
    policy_state: Option<&BufferedInitialResponseHeaderPolicyState>,
) {
    response_trailers.retain(|k, v| {
        if let Some((pre_policy_value, final_policy_value_present)) = policy_state
            .and_then(|state| state.application_trailer_initial_response_policy_outcome(k))
        {
            if !final_policy_value_present && !is_reserved_grpc_terminal_metadata(k) {
                return false;
            }
            if let Some(pre_policy_value) = pre_policy_value {
                if !header_shadowed_trailer_keys.contains(k)
                    || original_response_headers.get(k).map(String::as_str)
                        != Some(pre_policy_value)
                {
                    *v = pre_policy_value.to_string();
                }
                return true;
            }
            return false;
        }
        match plugin_response_headers.get(k) {
            Some(plugin_value) => {
                if header_shadowed_trailer_keys.contains(k) {
                    if original_response_headers.get(k) != Some(plugin_value) {
                        *v = plugin_value.clone();
                    }
                } else if plugin_value != v {
                    *v = plugin_value.clone();
                }
                true
            }
            None => false,
        }
    });
}

/// Remove compatibility-view trailer copies from buffered gRPC initial headers
/// before the ordered response-policy outcome is applied to the initial map.
///
/// Buffered response hooks historically receive one merged header+trailer map.
/// After trailer reconciliation, ordinary trailer-only fields must return to the
/// trailer channel. Callers then apply the policy provenance state so policy
/// values land in initial HEADERS without ever promoting an application
/// trailer value.
///
/// Header-shadowed trailers already have a genuine initial-header copy and are
/// left alone. Reserved gRPC terminal metadata is never considered shadowed by
/// the collector and therefore remains trailer-authoritative for non-empty
/// responses.
pub fn strip_non_initial_grpc_trailer_fields(
    response_headers: &mut HashMap<String, String>,
    response_trailers: &HashMap<String, String>,
    header_shadowed_trailer_keys: &HashSet<String>,
) {
    for name in response_trailers.keys() {
        if !header_shadowed_trailer_keys.contains(name) {
            response_headers.remove(name);
        }
    }
}

/// Keep gRPC terminal metadata out of initial HEADERS on non-empty responses.
///
/// Initial-response policy is reapplied after trailer provenance is restored.
/// An operator may deliberately name a gRPC metadata field in a generic header
/// policy, but the protocol boundary must still keep terminal status on the
/// trailer channel.
pub fn strip_grpc_terminal_metadata_from_initial(response_headers: &mut HashMap<String, String>) {
    response_headers.remove("grpc-status");
    response_headers.remove("grpc-message");
    response_headers.remove("grpc-status-details-bin");
}

/// Apply the buffered initial-header policy outcome while protecting gRPC terminal
/// metadata owned by a legitimate Trailers-Only initial HEADERS block.
///
/// Policy-supplied terminal fields are always discarded. A caller preserving
/// true Trailers-Only metadata supplies the snapshot captured from pristine
/// backend initial headers before hooks ran; otherwise terminal metadata
/// remains exclusive to the wire trailer channel. The transform-owned
/// `content-length` is preserved across the policy overlay.
pub fn apply_buffered_grpc_initial_response_policy(
    policy_state: Option<&BufferedInitialResponseHeaderPolicyState>,
    response_headers: &mut HashMap<String, String>,
    authoritative_terminal_metadata: Option<&GrpcTerminalMetadataSnapshot>,
) {
    let content_length = response_headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| value.clone());
    // Drop every case variant before the policy overlay so a mixed-case leftover
    // cannot co-exist with the restored transform-owned length.
    crate::proxy::headers::remove_content_length_header(response_headers);
    strip_grpc_terminal_metadata_from_initial(response_headers);

    if let Some(policy_state) = policy_state {
        policy_state.apply_to_initial_headers(response_headers);
    }
    crate::proxy::headers::remove_content_length_header(response_headers);
    if let Some(value) = content_length {
        response_headers.insert("content-length".to_string(), value);
    }
    strip_grpc_terminal_metadata_from_initial(response_headers);

    if let Some(authoritative_terminal_metadata) = authoritative_terminal_metadata {
        authoritative_terminal_metadata.restore_into(response_headers);
    }
}

/// Restore the split gRPC wire channels and apply the final initial-header
/// policy outcome in one order-preserving boundary operation.
///
/// Trailer-derived compatibility fields are removed from initial HEADERS
/// first. A hook-mutated trailer-only `set-cookie` is then re-homed so the
/// ordered policy overlay gets the final decision: a later removal suppresses
/// it, while a later set/override wins without bypassing hook priority. Other
/// application trailers remain on the trailer channel unless the provenance
/// state records a final policy removal.
///
/// Shared by the H1/H2 buffered response path and the H3 cross-protocol bridge
/// so channel ownership and policy order cannot drift between frontends.
pub fn finalize_buffered_grpc_split_response(
    response_headers: &mut HashMap<String, String>,
    response_trailers: &mut HashMap<String, String>,
    header_shadowed_trailer_keys: &HashSet<String>,
    policy_state: Option<&BufferedInitialResponseHeaderPolicyState>,
    authoritative_terminal_metadata: Option<&GrpcTerminalMetadataSnapshot>,
    original_trailer_set_cookie: Option<&str>,
) {
    strip_non_initial_grpc_trailer_fields(
        response_headers,
        response_trailers,
        header_shadowed_trailer_keys,
    );
    rehome_hook_mutated_trailer_set_cookie(
        response_headers,
        response_trailers,
        original_trailer_set_cookie,
    );
    apply_buffered_grpc_initial_response_policy(
        policy_state,
        response_headers,
        authoritative_terminal_metadata,
    );
}

/// Collapse a buffered gRPC Trailers-Only response into its initial HEADERS
/// while keeping trailer provenance from defeating initial-header policy.
///
/// Trailer-only fields are removed before the first replay, so a policy using
/// `override_existing: false` evaluates against genuine initial headers. When
/// trailers are collapsed, policy-produced values retain precedence; a second
/// replay applies configured removals to application trailers. Reserved gRPC
/// terminal metadata is always restored from the authoritative trailer value.
/// A trailer-originated `content-length` is never promoted: framing remains
/// owned by the final buffered representation.
pub fn collapse_grpc_trailers_only_with_initial_response_policies(
    response_headers: &mut HashMap<String, String>,
    response_trailers: &mut HashMap<String, String>,
    header_shadowed_trailer_keys: &HashSet<String>,
    policy_state: Option<&BufferedInitialResponseHeaderPolicyState>,
    pristine_initial_terminal_metadata: Option<&GrpcTerminalMetadataSnapshot>,
) {
    let trailer_terminal_metadata = GrpcTerminalMetadataSnapshot::from_headers(response_trailers);
    let authoritative_terminal_metadata = if trailer_terminal_metadata.is_empty() {
        pristine_initial_terminal_metadata
    } else {
        Some(&trailer_terminal_metadata)
    };
    strip_non_initial_grpc_trailer_fields(
        response_headers,
        response_trailers,
        header_shadowed_trailer_keys,
    );
    apply_buffered_grpc_initial_response_policy(
        policy_state,
        response_headers,
        authoritative_terminal_metadata,
    );

    for (name, value) in response_trailers.drain() {
        if name == "content-length" {
            continue;
        }
        if is_reserved_grpc_terminal_metadata(&name) || header_shadowed_trailer_keys.contains(&name)
        {
            response_headers.insert(name, value);
        } else {
            response_headers.entry(name).or_insert(value);
        }
    }

    apply_buffered_grpc_initial_response_policy(
        policy_state,
        response_headers,
        authoritative_terminal_metadata,
    );
}

/// Re-home a hook-mutated trailer-only `set-cookie` onto the buffered gRPC
/// initial HEADERS (issue #1638).
///
/// On the buffered gRPC path response hooks run on a merged header+trailer view
/// ([`build_grpc_plugin_header_view`]). If the backend sent `set-cookie` only as
/// a gRPC **trailer** and a hook then mutates it, [`reconcile_grpc_trailers_from_view`]
/// writes the hook's value back into the wire trailer and the non-empty-body
/// strip loop removes it from the initial HEADERS — so the cookie rides a
/// trailer and browsers / gRPC-Web clients never store it. A hook that touches
/// `set-cookie` clearly intends a client-visible cookie, so move the hook's
/// value onto the initial HEADERS, mirroring the post-strip treatment the
/// sticky-affinity cookie already gets.
///
/// Scope guards (match issue #1638 exactly, to minimize wire-shape change):
/// - Acts only when `set-cookie` is **trailer-only** after the strip loop
///   (absent from `response_headers`). A header-shadowed `set-cookie` already
///   reaches the client as a real header, so its faithful (sanitized) trailer
///   copy is left alone; the empty-body Trailers-Only collapse is likewise a
///   no-op (the cookie is already a header there).
/// - Acts only when a hook actually **changed** the value
///   (`original_trailer_set_cookie` differs from the current wire trailer). An
///   untouched backend trailer keeps the backend's faithful split wire shape.
///
/// Must be called AFTER the strip loop and BEFORE the final initial-header
/// policy overlay, sticky-cookie injection (so an injected sticky `set-cookie`
/// cannot mask the trailer-only check), and the gRPC-Web trailer-clear guard.
/// [`finalize_buffered_grpc_split_response`] owns this ordering for both the
/// main buffered gRPC path and the H3 cross-protocol bridge (#1614).
pub fn rehome_hook_mutated_trailer_set_cookie(
    response_headers: &mut HashMap<String, String>,
    response_trailers: &mut HashMap<String, String>,
    original_trailer_set_cookie: Option<&str>,
) {
    if response_headers.contains_key("set-cookie") {
        return;
    }
    let Some(current) = response_trailers.get("set-cookie") else {
        return;
    };
    if original_trailer_set_cookie == Some(current.as_str()) {
        return;
    }
    if let Some(value) = response_trailers.remove("set-cookie") {
        response_headers.insert("set-cookie".to_string(), value);
    }
}

/// HTTP/3 admission rejects use `425 Too Early` for 0-RTT policy failures.
/// gRPC clients should see that transport retry signal as UNAVAILABLE.
pub(crate) fn h3_http_reject_status_to_grpc_status(status: StatusCode) -> u32 {
    if status == StatusCode::TOO_EARLY {
        grpc_status::UNAVAILABLE
    } else {
        http_reject_status_to_grpc_status(status)
    }
}

/// How a gRPC-flavored request may dispatch for an LB-selected target with
/// respect to mesh transports (issue #2003).
///
/// The direct-dial gRPC pool (`GrpcConnectionPool`) speaks plaintext h2c /
/// plain TLS straight to `target.host:target.port`. For a mesh-tagged target
/// that dial BYPASSES the secured mesh transport: under STRICT
/// PeerAuthentication it fails confusingly at the destination's capture
/// listener, and under PERMISSIVE it succeeds **unauthenticated**, silently
/// skipping SVID-mTLS/HBONE, identity pinning, and mesh authz identity. Every
/// gRPC dispatch surface must therefore classify the selected target through
/// this helper and never direct-dial a non-[`Direct`](GrpcMeshDispatch::Direct)
/// target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcMeshDispatch {
    /// No mesh transport tag: the direct `GrpcConnectionPool` dial is correct.
    Direct,
    /// Same-cluster Sidecar `mesh.mtls=true` target: dispatch through the
    /// generic SVID-mTLS HTTP/2 path (`proxy_to_backend_mesh_mtls`), which is
    /// hyper h2 end-to-end and preserves gRPC trailers. Surfaces that dispatch
    /// through [`GrpcDispatchTransport`] (the H3 cross-protocol bridge, issue
    /// #3284) ride the SAME SVID-mTLS pool directly instead.
    MeshMtls,
    /// CROSS-CLUSTER Sidecar `mesh.mtls` east-west target that is WELL-FORMED
    /// (carries `mesh.cross_cluster=true`, a destination-FQDN SNI override
    /// `mesh.eastwest_sni`, and a remote trust domain `mesh.trust_domain`):
    /// dispatch through the SAME generic SVID-mTLS HTTP/2 path
    /// (`proxy_to_backend_mesh_mtls`) as [`MeshMtls`](Self::MeshMtls) — its
    /// cross-cluster branch dials the east-west gateway, overrides the
    /// ClientHello SNI to the destination service FQDN, and verifies the peer
    /// SVID trust-domain-only (no pinned pod SPIFFE). gRPC is HTTP/2 with
    /// trailers and rides that path natively, exactly like the HTTP family
    /// already does cross-cluster (issue #2010). Falls through on the H1/H2
    /// frontend path (like `MeshMtls`); [`GrpcDispatchTransport`] surfaces ride
    /// the same pool directly (issue #3284).
    MeshMtlsCrossCluster,
    /// A Sidecar `ingress[]` **Unix-socket** backend whose listener declared an
    /// h2c protocol (`http2` / `https` / `grpc`): dispatch through the generic
    /// HTTP-family path, whose Unix branch reuses `proxy_to_backend_mesh_mtls`
    /// over an h2c `UnixStream` — hyper h2 end-to-end, so gRPC request/response
    /// streaming, deadlines, cancellation, and trailers ride it natively, the
    /// same way [`MeshMtls`](Self::MeshMtls) does over TLS (issue #3261). Falls
    /// through only on the H1/H2 frontend path; the H3 bridge and the direct
    /// gRPC retry loop have no Unix transport and fail closed.
    UnixSocketH2c,
    /// A Sidecar `ingress[]` Unix-socket backend whose listener declared plain
    /// **`http`**, i.e. HTTP/1.1 on the socket: refuse. gRPC requires HTTP/2
    /// trailers, and downgrading it onto an HTTP/1.1 socket would silently
    /// corrupt the RPC — the same reason the generic HTTP-family mesh path
    /// cannot carry native gRPC over the HBONE byte tunnel's HTTP/1.1 inner
    /// client (see [`Hbone`](Self::Hbone)). Refused rather than dialed, and
    /// never downgraded to the target's placeholder `host:port`.
    RefuseUnixSocketHttp1,
    /// CROSS-CLUSTER Ambient `mesh.hbone` east-west target: dispatch through the
    /// nested-HTTP/2 HBONE transport, exactly like [`Hbone`](Self::Hbone), over
    /// the cross-cluster dial (remote east-west gateway + destination-FQDN SNI
    /// override + trust-domain-only verification). A corrupted target carrying
    /// BOTH transport tags also lands here and is refused at transport
    /// materialization — the two topologies are mutually exclusive and a
    /// mixed-tag target must never pick one silently (issues #2010, #3284).
    ///
    /// This class does NOT fall through to the generic HTTP-family mesh path
    /// (that path's HBONE dispatch runs an HTTP/1.1 client inside the byte
    /// tunnel and would drop gRPC trailers), so `grpc_mesh_dispatch_falls_through`
    /// still refuses the fall-through for native gRPC. That refusal is about the
    /// GENERIC path only: native gRPC dispatches IN-BRANCH over
    /// [`GrpcDispatchTransport`] on both the H1/H2 and H3 frontends (issue
    /// #3728).
    HboneCrossCluster,
    /// Cross-cluster Sidecar `mesh.mtls` east-west target that is MALFORMED —
    /// missing the destination-FQDN SNI override (`mesh.eastwest_sni`) or the
    /// remote trust domain (`mesh.trust_domain`) the cross-cluster mesh-mTLS
    /// dial requires: fail closed. The transport tag is present but the target
    /// cannot be dialed safely (`proxy_to_backend_mesh_mtls`'s cross-cluster
    /// branch would itself fail closed on the missing metadata), so refuse
    /// here with a clean gRPC UNAVAILABLE rather than let it reach a 502
    /// (issue #2010).
    RefuseCrossClusterMalformed,
    /// Malformed cross-cluster target with no mesh transport tag: fail
    /// closed. It is not a valid pass-through gRPC-Web mesh transport either,
    /// so it must not use the plain HTTP-family fallback.
    RefuseCrossClusterNoTransport,
    /// Same-cluster Ambient `mesh.hbone=true` target: dispatch through the
    /// nested-HTTP/2 HBONE transport (issue #3284 for the H3 frontend, #3728 for
    /// the standard H1/H2 frontend).
    ///
    /// The GENERIC HTTP-family HBONE path runs `hyper::client::conn::http1`
    /// inside the CONNECT byte tunnel, which cannot carry the HTTP/2 trailers
    /// `grpc-status` needs — which is why native gRPC was refused here before.
    /// The gRPC transport instead runs a `hyper::client::conn::http2` client
    /// over the SAME authenticated byte tunnel: the destination's HBONE relay
    /// byte-copies the stream to the local app, so an HTTP/2 gRPC server sees an
    /// ordinary h2c connection and DATA, HEADERS, TRAILERS, flow control, and
    /// RST_STREAM all survive end to end.
    ///
    /// Still does NOT fall through to the generic HTTP-family mesh path for
    /// native gRPC (see [`HboneCrossCluster`](Self::HboneCrossCluster)) — the
    /// native-gRPC branch on EVERY frontend materializes
    /// [`GrpcDispatchTransport`] itself instead (issue #3728).
    Hbone,
}

/// Classify how a gRPC request may dispatch for `target`. See
/// [`GrpcMeshDispatch`]. A target that carries BOTH transport tags (should not
/// happen — topologies are mutually exclusive) is classified into an HBONE
/// class so it can never fall through to a direct dial or silently pick one of
/// the two transports; [`GrpcDispatchTransport::for_target`] then REFUSES it
/// outright. The cross-cluster check runs FIRST so the east-west variants are
/// distinguished from their same-cluster siblings: a WELL-FORMED Sidecar
/// mesh-mTLS cross-cluster target (SNI override + trust domain present) rides
/// the mesh-mTLS pool's cross-cluster branch (issue #2010) and an Ambient HBONE
/// cross-cluster target rides the nested-HTTP/2 HBONE transport's cross-cluster
/// dial (issue #3284) — the same east-west transports the HTTP family already
/// uses. A cross-cluster target with no transport tag, or a Sidecar one missing
/// its SNI/trust-domain metadata, still fails closed.
pub fn classify_grpc_mesh_dispatch(
    target: &crate::config::types::UpstreamTarget,
) -> GrpcMeshDispatch {
    let hbone = crate::proxy::hbone_pool::target_hbone_enabled(target);
    let mesh_mtls = crate::proxy::mesh_mtls_pool::target_mesh_mtls_enabled(target);
    let cross_cluster = crate::proxy::hbone_pool::target_hbone_cross_cluster(target)
        || crate::proxy::mesh_mtls_pool::target_mesh_mtls_cross_cluster(target);
    if cross_cluster {
        // HBONE cross-cluster (or a corrupted BOTH-tags target) is checked
        // FIRST so `hbone` wins over `mesh_mtls`: a mixed-tag target must never
        // fall through to the mesh-mTLS pool, and the HBONE class is the one
        // `GrpcDispatchTransport::for_target` re-screens for mixed tags before
        // materializing anything.
        if hbone {
            return GrpcMeshDispatch::HboneCrossCluster;
        }
        // Sidecar cross-cluster mesh-mTLS is allowed to ride the mesh-mTLS
        // pool's cross-cluster branch (east-west gateway dial + destination-FQDN
        // SNI override + trust-domain-only verification) ONLY when the target is
        // WELL-FORMED — it MUST carry the SNI override AND the remote trust
        // domain the dial scopes verification to. A missing/empty/unparseable
        // one fails closed here (the dispatch path would itself fail closed) so
        // the gRPC caller sees a clean UNAVAILABLE instead of a 502.
        if mesh_mtls {
            if crate::proxy::mesh_mtls_pool::target_mesh_mtls_eastwest_sni(target).is_some()
                && crate::proxy::mesh_mtls_pool::target_mesh_mtls_cross_cluster_trust_domain(target)
                    .is_some()
            {
                return GrpcMeshDispatch::MeshMtlsCrossCluster;
            }
            return GrpcMeshDispatch::RefuseCrossClusterMalformed;
        }
        return GrpcMeshDispatch::RefuseCrossClusterNoTransport;
    }
    if hbone {
        return GrpcMeshDispatch::Hbone;
    }
    if mesh_mtls {
        return GrpcMeshDispatch::MeshMtls;
    }
    // A Unix-socket backend is checked LAST because it is a strictly local
    // transport that never carries a cross-cluster or peer-identity tag; a
    // target carrying BOTH a mesh transport tag and the Unix tag is corrupted
    // and resolves to the stricter mesh transport above, never to the socket.
    if crate::proxy::unix_backend::target_is_unix_backend(target) {
        return if crate::proxy::unix_backend::target_unix_backend_is_h2c(target) {
            GrpcMeshDispatch::UnixSocketH2c
        } else {
            GrpcMeshDispatch::RefuseUnixSocketHttp1
        };
    }
    GrpcMeshDispatch::Direct
}

/// Whether a protocol-classified gRPC request may fall through the direct-dial
/// gRPC branch onto the generic HTTP-family dispatch path for a mesh-tagged
/// target (issue #2003).
///
/// * `Direct` never falls through — the direct `GrpcConnectionPool` serves it.
/// * `MeshMtls` / `MeshMtlsCrossCluster` fall through to the generic mesh-mTLS
///   path (the cross-cluster variant rides the SAME pool, just its east-west
///   branch). The pool accepts both streamed bodies and finalized replayable
///   bytes, so request transforms and retry buffering do not change transport.
/// * `RefuseCrossClusterMalformed` never falls through: the cross-cluster
///   Sidecar mesh-mTLS transport tag is present but the target lacks the SNI
///   override / trust domain the dial needs, so even pass-through gRPC-Web
///   would fail closed at the mesh-mTLS dispatch — refuse cleanly in-branch.
/// * `HboneCrossCluster` / `Hbone` fall through ONLY for PASS-THROUGH
///   gRPC-Web (body-framed trailers, rides the HTTP-family transport like
///   plain HTTP). This is about the GENERIC HTTP-family mesh path, which runs
///   an HTTP/1.1 client inside the HBONE byte tunnel and so cannot carry
///   `grpc-status` trailers; it is unrelated to
///   [`GrpcDispatchTransport`]'s nested-HTTP/2 HBONE transport, which native
///   gRPC surfaces use directly instead of falling through (issue #3284).
///   Native gRPC must therefore stay inside the native branch, where it uses
///   [`GrpcDispatchTransport`]'s nested-HTTP/2 HBONE transport (issues #3284,
///   #3728), and so must gRPC-Web the `grpc_web` plugin TRANSLATED (codex r2-1):
///   by dispatch time the outbound request is wire-native gRPC (`content-type:
///   application/grpc`), so letting either shape ride the generic HBONE
///   HTTP/1.1 inner tunnel would hit the exact no-trailer corruption this gate
///   prevents. The original request content-type
///   (`request_uses_grpc_content_type`) alone cannot see the translation —
///   pair it with the plugin's spoof-proof context marker
///   (`grpc_web::request_is_grpc_web_translated`).
/// * `RefuseCrossClusterNoTransport` never falls through because the target
///   is malformed: there is no HBONE or mesh-mTLS transport for the HTTP path
///   to use.
/// * `UnixSocketH2c` ALWAYS falls through, for every gRPC flavor: the generic
///   path's Unix branch IS the h2c dispatch (issue #3261).
/// * `RefuseUnixSocketHttp1` falls through on the same pass-through-gRPC-Web
///   terms as the HBONE classes — the socket speaks HTTP/1.1, so ordinary HTTP
///   rides it and native / translated gRPC is refused in-branch.
pub fn grpc_mesh_dispatch_falls_through(
    dispatch: GrpcMeshDispatch,
    request_uses_grpc_content_type: bool,
    grpc_web_translated: bool,
) -> bool {
    match dispatch {
        GrpcMeshDispatch::Direct => false,
        GrpcMeshDispatch::MeshMtls | GrpcMeshDispatch::MeshMtlsCrossCluster => true,
        // The generic path's Unix branch IS the h2c dispatch, so it must be
        // reached for every gRPC flavor — including wire-native
        // `application/grpc` and plugin-translated gRPC-Web, whose responses
        // both need the streaming trailer channel only that branch provides.
        GrpcMeshDispatch::UnixSocketH2c => true,
        GrpcMeshDispatch::RefuseCrossClusterNoTransport
        | GrpcMeshDispatch::RefuseCrossClusterMalformed => false,
        // Pass-through gRPC-Web only. For HBONE that is because the generic
        // HTTP-family path runs an HTTP/1.1 client inside the byte tunnel;
        // native / translated gRPC stays in-branch and uses the nested-HTTP/2
        // transport. For an HTTP/1.1 Unix socket, native / translated gRPC also
        // stays in-branch but is refused because this dispatch surface has no
        // trailer-preserving Unix transport. A non-gRPC-content-type request is
        // ordinary HTTP in either case and rides the generic path.
        GrpcMeshDispatch::HboneCrossCluster
        | GrpcMeshDispatch::Hbone
        | GrpcMeshDispatch::RefuseUnixSocketHttp1 => {
            !request_uses_grpc_content_type && !grpc_web_translated
        }
    }
}

/// The concrete HTTP/2 transport a gRPC dispatch uses to reach its selected
/// target (issue #3284).
///
/// Every gRPC dispatch surface classifies its target through
/// [`classify_grpc_mesh_dispatch`] and then materializes exactly ONE of these.
/// There is deliberately no "direct dial anyway" arm for a mesh-tagged target:
/// [`Self::for_target`] either returns the authenticated mesh transport or an
/// error, so a resolution failure fails closed instead of silently bypassing
/// SVID-mTLS, identity pinning, and mesh authz identity.
pub enum GrpcDispatchTransport<'a> {
    /// Untagged target: the direct `GrpcConnectionPool` h2c / TLS dial.
    Direct(&'a GrpcConnectionPool),
    /// Sidecar `mesh.mtls` target (same-cluster pinned peer or well-formed
    /// cross-cluster east-west): the SVID-mTLS HTTP/2 pool. Hyper h2
    /// end-to-end, so gRPC framing, trailers, flow control, and cancellation
    /// ride it exactly as they do the direct pool.
    MeshMtls(MeshMtlsGrpcTransport<'a>),
    /// Ambient `mesh.hbone` target (same-cluster pinned peer or cross-cluster
    /// east-west): a hyper HTTP/2 client run over the authenticated HBONE
    /// CONNECT byte tunnel. The destination's HBONE relay byte-copies the
    /// tunnel to the local app socket, so the inner connection is an ordinary
    /// h2c connection to the gRPC server and DATA, HEADERS, TRAILERS, flow
    /// control, and RST_STREAM survive end to end.
    Hbone(HboneGrpcTransport<'a>),
}

/// A materialized Sidecar mesh-mTLS gRPC transport: the pool, the target it was
/// resolved for, and the fail-closed dial plan (pinned peer OR trust-domain
/// scope + destination-FQDN SNI override).
///
/// `baggage_strip_prefixes` borrows the configured egress strip list so dispatch
/// can apply the same reserved-identity + configured-prefix hygiene as HBONE
/// without cloning the vector on each resolve/attempt. Direct transports never
/// see this list.
pub struct MeshMtlsGrpcTransport<'a> {
    pool: &'a crate::proxy::mesh_mtls_pool::MeshMtlsConnectionPool,
    target: &'a crate::config::types::UpstreamTarget,
    plan: crate::proxy::mesh_mtls_pool::MeshMtlsDialPlan<'a>,
    baggage_strip_prefixes: &'a [String],
    /// See [`GrpcDispatchTransport::attempt_peer`].
    attempt_peer: OnceLock<MeshAttemptPeer>,
}

/// A materialized Ambient HBONE gRPC transport: the pool, the target it was
/// resolved for, and the fail-closed dial plan (dial host + CONNECT authority
/// host + HBONE port, plus either a pinned peer OR a trust-domain scope +
/// destination-FQDN SNI override).
///
/// `asserted_source_identity` is owned so the transport does not borrow
/// `RequestContext`. Both native-gRPC frontends mutate `ctx` after materializing
/// the transport (admission, body hooks, deadline selection); a borrow of
/// `ctx.peer_spiffe_id` would not survive that. Clone is once per attempt, not
/// per frame. Only the authenticated frontend workload SPIFFE is stored here —
/// never a caller header and never the gateway SVID (the pool falls back to the
/// gateway SVID at CONNECT time only when this field is `None`).
///
/// `baggage_strip_prefixes` borrows the configured egress list. Reserved
/// identity prefixes are combined with it during the one dispatch-time filter
/// pass; they are not cloned into a new vector at resolve time.
pub struct HboneGrpcTransport<'a> {
    pool: &'a crate::proxy::hbone_pool::HboneConnectionPool,
    /// Holds the capability registry the nested handshake is judged against,
    /// like a direct dial's. The nested connection never enters this pool.
    grpc_pool: &'a GrpcConnectionPool,
    target: &'a crate::config::types::UpstreamTarget,
    plan: crate::proxy::hbone_pool::HboneDialPlan<'a>,
    asserted_source_identity: Option<crate::identity::SpiffeId>,
    baggage_strip_prefixes: &'a [String],
    /// See [`GrpcDispatchTransport::attempt_peer`].
    attempt_peer: OnceLock<MeshAttemptPeer>,
}

/// Record the mesh connection an acquired sender rides in its transport's
/// `attempt_peer` slot. A transport serves one attempt, so the slot is set once.
fn note_attempt_peer(
    slot: &OnceLock<MeshAttemptPeer>,
    target: &crate::config::types::UpstreamTarget,
    verified_peer: Option<&Arc<str>>,
) {
    if let Some(peer) = MeshAttemptPeer::verified(target, verified_peer) {
        let _ = slot.set(peer);
    }
}

/// Client-visible refusal when a `mesh.mtls` target's destination identity
/// cannot be materialized (missing / corrupt `mesh.spiffe_id` pin, or a
/// cross-cluster target whose SNI / trust-domain tags did not survive
/// re-resolution). Deliberately names the failed contract and nothing else.
const UNRESOLVABLE_MESH_MTLS_IDENTITY: &str =
    "gRPC over the sidecar mesh mTLS transport requires a resolvable destination identity";

/// Client-visible refusal when a `mesh.hbone` target's dial metadata cannot be
/// materialized: a corrupt dial-host / CONNECT-authority-host tag, a corrupt
/// `mesh.spiffe_id` pin, or a cross-cluster target missing its SNI override /
/// remote trust domain. Names the failed contract and nothing else.
const UNRESOLVABLE_HBONE_IDENTITY: &str =
    "gRPC over the Ambient HBONE mesh transport requires a resolvable destination identity";

/// Client-visible refusal for a target carrying BOTH mesh transport tags. The
/// topologies are mutually exclusive, so this is a corrupted target and picking
/// either transport would be a guess about which secured hop the operator meant.
const AMBIGUOUS_MESH_TRANSPORT: &str =
    "gRPC dispatch refused: the selected target declares two conflicting mesh transports";

/// Client-visible refusal for a cross-cluster Sidecar mesh-mTLS target whose
/// east-west SNI / trust-domain metadata is incomplete. Fixed wording — which
/// field failed is carried only by [`GrpcTransportDiagnostic`].
const CROSS_CLUSTER_MALFORMED_METADATA: &str = "gRPC over cross-cluster east-west routing requires a destination SNI override \
     and a remote trust domain";

/// Client-visible refusal for a cross-cluster target with no mesh transport tag.
const CROSS_CLUSTER_MISSING_TRANSPORT: &str =
    "gRPC over cross-cluster east-west routing requires a mesh transport tag";

/// Client-visible refusal for a Sidecar `ingress[]` Unix-socket target (issue
/// #3261). [`GrpcDispatchTransport`] materializes network transports only, and
/// a Unix target's `host:port` is a schema-only loopback placeholder — so BOTH
/// Unix classes fail closed here rather than dialing something else. The h2c
/// Unix transport is reachable only through the generic HTTP-family path on the
/// H1/H2 frontend; mesh capture is TCP-only, so an H3 frontend cannot reach a
/// Sidecar ingress listener in practice. Names no socket path.
const UNIX_SOCKET_TRANSPORT_UNSUPPORTED: &str =
    "gRPC over a unix-socket backend is not supported on this dispatch path";

/// Redacted, field-shaped diagnostic for a gRPC transport materialization
/// refusal (issue #3284). Identifies WHICH mesh tag / contract failed without
/// echoing any tag value, SPIFFE ID, SNI name, trust domain, dial address,
/// credential, or other target secret. Safe to log on every H3→gRPC refusal
/// path; the client-visible [`GrpcTransportError::message`] stays a fixed
/// metadata-free constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcTransportDiagnostic {
    /// `mesh.spiffe_id` (or HBONE peer-SPIFFE override) missing or unparseable.
    MeshSpiffeId,
    /// `mesh.hbone_dial_host` present but empty / invalid.
    MeshHboneDialHost,
    /// `mesh.hbone_authority_host` missing (cross-cluster) or empty / invalid.
    MeshHboneAuthorityHost,
    /// `mesh.eastwest_sni` missing or empty.
    MeshEastwestSni,
    /// `mesh.trust_domain` missing, empty, or unparseable.
    MeshTrustDomain,
    /// Target declares both `mesh.mtls` and `mesh.hbone`.
    ConflictingMeshTransports,
    /// `mesh.cross_cluster` without any mesh transport tag.
    CrossClusterMissingTransport,
    /// `mesh.unix_socket`: the target names a Unix-domain socket, which this
    /// dispatch surface has no transport for (issue #3261). The tag NAME only —
    /// the configured socket path is never part of a diagnostic.
    MeshUnixSocket,
    /// The gateway's OWN mesh identity is not authenticating for the request's
    /// admitted configuration generation (issue #3727): either no gateway SVID
    /// is loaded at all, or an accepted trust rotation/revocation is still
    /// being published and the generation is fenced. A contract id, not a tag —
    /// it says nothing about the target.
    GatewayTrustNotLive,
}

impl GrpcTransportDiagnostic {
    /// Stable, redacted label for structured logs and metrics. Tag *names* only —
    /// never tag values.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MeshSpiffeId => "mesh.spiffe_id",
            Self::MeshHboneDialHost => "mesh.hbone_dial_host",
            Self::MeshHboneAuthorityHost => "mesh.hbone_authority_host",
            Self::MeshEastwestSni => "mesh.eastwest_sni",
            Self::MeshTrustDomain => "mesh.trust_domain",
            Self::ConflictingMeshTransports => "conflicting_mesh_transports",
            Self::CrossClusterMissingTransport => "cross_cluster_missing_transport",
            Self::MeshUnixSocket => crate::proxy::unix_backend::MESH_UNIX_SOCKET_TAG,
            Self::GatewayTrustNotLive => "gateway_trust_not_live",
        }
    }
}

/// Client-visible refusal for a mesh-tagged gRPC dispatch attempted while the
/// admitted configuration generation has no live gateway mesh identity.
///
/// Fixed and metadata-free like every other transport refusal: it names
/// neither the gateway's SPIFFE ID nor the target's identity metadata.
pub(crate) const GATEWAY_MESH_IDENTITY_NOT_LIVE: &str = "mesh transport is unavailable: the gateway has no live mesh identity for this configuration \
     generation";

/// Why a gRPC dispatch could not materialize a transport for its selected
/// target. Every variant is FAIL CLOSED — the caller answers with a gRPC
/// UNAVAILABLE and never falls back to an unauthenticated direct dial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcTransportError {
    /// The target is not dispatchable at all: cross-cluster with no transport
    /// tag, a cross-cluster `mesh.mtls` target missing its SNI override / trust
    /// domain, or a corrupted target declaring BOTH mesh transports. Carries
    /// the client-visible reason plus a redacted field/contract diagnostic.
    Unsupported {
        message: &'static str,
        diagnostic: GrpcTransportDiagnostic,
    },
    /// The transport class IS supported but the target's identity / dial
    /// metadata is unmaterializable: a missing / corrupt `mesh.spiffe_id` pin,
    /// a corrupt HBONE dial-host / authority-host tag, or a cross-cluster
    /// target whose SNI / trust-domain tags did not survive re-resolution.
    /// Field-specific detail is the redacted [`GrpcTransportDiagnostic`];
    /// nothing identity-bearing reaches the client via [`Self::message`].
    UnmaterializableIdentity {
        message: &'static str,
        diagnostic: GrpcTransportDiagnostic,
    },
}

impl GrpcTransportError {
    /// Client-visible gRPC status message. Deliberately free of tag values,
    /// SPIFFE IDs, SNI names, and trust domains — a refusal must not leak the
    /// mesh identity metadata of a target the caller could not reach.
    pub fn message(self) -> &'static str {
        match self {
            Self::Unsupported { message, .. } | Self::UnmaterializableIdentity { message, .. } => {
                message
            }
        }
    }

    /// Redacted field/contract category for operator diagnostics. Safe to log;
    /// never contains raw tag values or identity secrets.
    pub fn diagnostic(self) -> GrpcTransportDiagnostic {
        match self {
            Self::Unsupported { diagnostic, .. }
            | Self::UnmaterializableIdentity { diagnostic, .. } => diagnostic,
        }
    }
}

/// Map a Sidecar mesh-mTLS dial-plan failure onto a fail-closed transport error
/// whose diagnostic names the failed tag and whose client message stays fixed.
fn grpc_transport_error_from_mesh_mtls_dial(
    err: crate::proxy::mesh_mtls_pool::MeshMtlsDialError,
) -> GrpcTransportError {
    use crate::proxy::mesh_mtls_pool::MeshMtlsDialError;
    let diagnostic = match &err {
        MeshMtlsDialError::PinnedPeer(_) => GrpcTransportDiagnostic::MeshSpiffeId,
        MeshMtlsDialError::MissingCrossClusterSni => GrpcTransportDiagnostic::MeshEastwestSni,
        MeshMtlsDialError::MissingCrossClusterTrustDomain => {
            GrpcTransportDiagnostic::MeshTrustDomain
        }
    };
    GrpcTransportError::UnmaterializableIdentity {
        message: UNRESOLVABLE_MESH_MTLS_IDENTITY,
        diagnostic,
    }
}

/// Map an Ambient HBONE dial-plan failure onto a fail-closed transport error
/// whose diagnostic names the failed tag and whose client message stays fixed.
/// Dial-plan resolve only surfaces identity / dial-tag shapes; any other
/// [`HbonePoolError`] variant is treated as an unmaterializable dial contract
/// without inventing a field name that did not fail.
fn grpc_transport_error_from_hbone_dial(
    err: crate::proxy::hbone_pool::HbonePoolError,
) -> GrpcTransportError {
    use crate::proxy::hbone_pool::HbonePoolError;
    let diagnostic = match &err {
        HbonePoolError::InvalidDialHostTag { .. } => GrpcTransportDiagnostic::MeshHboneDialHost,
        HbonePoolError::InvalidAuthorityHostTag { .. }
        | HbonePoolError::MissingCrossClusterAuthorityHost => {
            GrpcTransportDiagnostic::MeshHboneAuthorityHost
        }
        HbonePoolError::InvalidPeerSpiffeTag { .. } => GrpcTransportDiagnostic::MeshSpiffeId,
        HbonePoolError::MissingCrossClusterSni => GrpcTransportDiagnostic::MeshEastwestSni,
        HbonePoolError::MissingCrossClusterTrustDomain => GrpcTransportDiagnostic::MeshTrustDomain,
        // `HboneDialPlan::resolve` only surfaces the dial-plan / identity arms
        // above. Keep fail-closed if a non-dial-plan shape ever appears, and pin
        // the diagnostic to the first resolve check (`mesh.hbone_dial_host`)
        // rather than inventing a secret-bearing label.
        _ => GrpcTransportDiagnostic::MeshHboneDialHost,
    };
    GrpcTransportError::UnmaterializableIdentity {
        message: UNRESOLVABLE_HBONE_IDENTITY,
        diagnostic,
    }
}

/// Field-specific diagnostic for a classifier-level
/// [`GrpcMeshDispatch::RefuseCrossClusterMalformed`]: re-check SNI then trust
/// domain (same order as the classifier) so the H3 warning names the missing
/// contract without echoing its value.
fn cross_cluster_malformed_diagnostic(
    target: &crate::config::types::UpstreamTarget,
) -> GrpcTransportDiagnostic {
    if crate::proxy::mesh_mtls_pool::target_mesh_mtls_eastwest_sni(target).is_none() {
        GrpcTransportDiagnostic::MeshEastwestSni
    } else {
        GrpcTransportDiagnostic::MeshTrustDomain
    }
}

impl<'a> GrpcDispatchTransport<'a> {
    /// Resolve the transport for `target`, or a fail-closed
    /// [`GrpcTransportError`].
    ///
    /// `None` (no LB-selected target) keeps the direct pool: the proxy's own
    /// backend host is the destination and no mesh tag exists to honor.
    pub fn for_target(
        grpc_pool: &'a GrpcConnectionPool,
        mesh_mtls_pool: &'a crate::proxy::mesh_mtls_pool::MeshMtlsConnectionPool,
        hbone_pool: &'a crate::proxy::hbone_pool::HboneConnectionPool,
        target: Option<&'a crate::config::types::UpstreamTarget>,
    ) -> Result<Self, GrpcTransportError> {
        Self::for_target_with_hbone_context(
            grpc_pool,
            mesh_mtls_pool,
            hbone_pool,
            target,
            None,
            &[],
        )
    }

    /// Resolve a transport while binding request-scoped secured-mesh identity
    /// context. The asserted identity is used only by HBONE and is cloned into
    /// the transport so callers can keep mutating `RequestContext` after
    /// resolve. The configured strip list is borrowed into HBONE and mesh-mTLS
    /// transports and combined with reserved identity prefixes at dispatch,
    /// before trusted proxy headers are merged. Direct transports ignore both
    /// so they do not inherit secured-mesh semantics.
    pub fn for_target_with_hbone_context(
        grpc_pool: &'a GrpcConnectionPool,
        mesh_mtls_pool: &'a crate::proxy::mesh_mtls_pool::MeshMtlsConnectionPool,
        hbone_pool: &'a crate::proxy::hbone_pool::HboneConnectionPool,
        target: Option<&'a crate::config::types::UpstreamTarget>,
        asserted_source_identity: Option<&crate::identity::SpiffeId>,
        baggage_strip_prefixes: &'a [String],
    ) -> Result<Self, GrpcTransportError> {
        let Some(target) = target else {
            return Ok(Self::Direct(grpc_pool));
        };
        match classify_grpc_mesh_dispatch(target) {
            GrpcMeshDispatch::Direct => Ok(Self::Direct(grpc_pool)),
            GrpcMeshDispatch::MeshMtls | GrpcMeshDispatch::MeshMtlsCrossCluster => {
                // The classifier already proved the cross-cluster metadata is
                // present; re-resolving here is what actually binds it, so a
                // target that mutated between classification and dispatch still
                // fails closed rather than dialing with a missing pin/scope.
                let plan = match crate::proxy::mesh_mtls_pool::MeshMtlsDialPlan::resolve(target) {
                    Ok(plan) => plan,
                    Err(err) => {
                        return Err(grpc_transport_error_from_mesh_mtls_dial(err));
                    }
                };
                Ok(Self::MeshMtls(MeshMtlsGrpcTransport {
                    pool: mesh_mtls_pool,
                    target,
                    plan,
                    baggage_strip_prefixes,
                    attempt_peer: OnceLock::new(),
                }))
            }
            GrpcMeshDispatch::Hbone | GrpcMeshDispatch::HboneCrossCluster => {
                // A target carrying BOTH transport tags lands in an HBONE class
                // by classifier precedence. Refuse it outright rather than
                // dialing HBONE: the topologies are mutually exclusive, so this
                // is a corrupted target and either choice would be a guess.
                if crate::proxy::mesh_mtls_pool::target_mesh_mtls_enabled(target) {
                    return Err(GrpcTransportError::Unsupported {
                        message: AMBIGUOUS_MESH_TRANSPORT,
                        diagnostic: GrpcTransportDiagnostic::ConflictingMeshTransports,
                    });
                }
                // Same re-resolution contract as the mesh-mTLS arm: this is what
                // binds the dial host, CONNECT authority host, pinned peer, and
                // (cross-cluster) SNI + trust-domain scope, so a corrupt or
                // incomplete tag set fails closed here instead of dialing.
                let plan = match crate::proxy::hbone_pool::HboneDialPlan::resolve(target) {
                    Ok(plan) => plan,
                    Err(err) => {
                        return Err(grpc_transport_error_from_hbone_dial(err));
                    }
                };
                Ok(Self::Hbone(HboneGrpcTransport {
                    pool: hbone_pool,
                    grpc_pool,
                    target,
                    plan,
                    asserted_source_identity: asserted_source_identity.cloned(),
                    baggage_strip_prefixes,
                    attempt_peer: OnceLock::new(),
                }))
            }
            GrpcMeshDispatch::RefuseCrossClusterMalformed => Err(GrpcTransportError::Unsupported {
                message: CROSS_CLUSTER_MALFORMED_METADATA,
                diagnostic: cross_cluster_malformed_diagnostic(target),
            }),
            GrpcMeshDispatch::RefuseCrossClusterNoTransport => {
                Err(GrpcTransportError::Unsupported {
                    message: CROSS_CLUSTER_MISSING_TRANSPORT,
                    diagnostic: GrpcTransportDiagnostic::CrossClusterMissingTransport,
                })
            }
            // Both Unix classes fail closed (issue #3261). This enum models
            // NETWORK transports; a Unix target's `host:port` is a schema-only
            // loopback placeholder, so falling back to `Self::Direct` would dial
            // an unrelated listener instead of the socket — the exact
            // placeholder-TCP fallback the Unix ingress work forbids. The
            // supported h2c Unix dispatch lives on the generic HTTP-family path
            // (`GrpcMeshDispatch::UnixSocketH2c` falls through there), which
            // never routes through this resolver.
            GrpcMeshDispatch::UnixSocketH2c | GrpcMeshDispatch::RefuseUnixSocketHttp1 => {
                Err(GrpcTransportError::Unsupported {
                    message: UNIX_SOCKET_TRANSPORT_UNSUPPORTED,
                    diagnostic: GrpcTransportDiagnostic::MeshUnixSocket,
                })
            }
        }
    }

    /// Short transport label for structured logs. Never carries target metadata.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Direct(_) => "direct",
            Self::MeshMtls(_) => "mesh_mtls",
            Self::Hbone(_) => "hbone",
        }
    }

    /// The mesh connection the attempt over this transport rode, for the
    /// caller's destination labels (issue #8114). `None` until a sender was
    /// acquired, so a failed dial names no peer, and always `None` for the
    /// direct pool. Both frontends materialize a new transport per attempt, so
    /// a retry never reads an earlier attempt's peer.
    pub(crate) fn attempt_peer(&self) -> Option<MeshAttemptPeer> {
        match self {
            Self::Direct(_) => None,
            Self::MeshMtls(mesh) => mesh.attempt_peer.get().cloned(),
            Self::Hbone(hbone) => hbone.attempt_peer.get().cloned(),
        }
    }

    /// Authenticated frontend workload identity asserted on HBONE CONNECT.
    /// `None` for non-HBONE transports, and for HBONE when the frontend did not
    /// authenticate a mesh peer (the pool then falls back to the gateway SVID).
    pub fn asserted_source_identity(&self) -> Option<&crate::identity::SpiffeId> {
        match self {
            Self::Hbone(hbone) => hbone.asserted_source_identity.as_ref(),
            Self::Direct(_) | Self::MeshMtls(_) => None,
        }
    }

    /// Sanitize inner-request headers for this transport. Secured mesh
    /// transports (HBONE and mesh-mTLS) strip reserved identity baggage
    /// prefixes plus any configured egress prefixes once per dispatch (not per
    /// frame), combining the borrowed configured slice with the static reserved
    /// rules in one filtering pass. Direct returns the input unchanged.
    pub fn proxy_headers_for_dispatch<'b>(
        &self,
        headers: &'b HashMap<String, String>,
    ) -> std::borrow::Cow<'b, HashMap<String, String>> {
        let Some(configured) = self.secured_mesh_baggage_strip_prefixes() else {
            return std::borrow::Cow::Borrowed(headers);
        };
        if !crate::modes::mesh::hbone::has_baggage_header_in_map(headers) {
            return std::borrow::Cow::Borrowed(headers);
        }
        let mut owned = headers.clone();
        crate::proxy::strip_secured_mesh_inner_baggage_in_map(&mut owned, configured);
        std::borrow::Cow::Owned(owned)
    }

    fn secured_mesh_baggage_strip_prefixes(&self) -> Option<&[String]> {
        match self {
            Self::Direct(_) => None,
            Self::MeshMtls(mesh) => Some(mesh.baggage_strip_prefixes),
            Self::Hbone(hbone) => Some(hbone.baggage_strip_prefixes),
        }
    }

    /// Acquire an HTTP/2 sender. Pool acquisition is the caller's connect
    /// budget; deadline handling stays at the call site so both dispatch paths
    /// keep their existing regimes.
    async fn get_sender(&self, proxy: &Proxy) -> Result<GrpcDispatchSender, GrpcProxyError> {
        match self {
            Self::Direct(pool) => pool.get_sender(proxy).await.map(GrpcDispatchSender::H2),
            Self::MeshMtls(mesh) => {
                let mtls_port = crate::proxy::mesh_mtls_pool::target_mesh_mtls_port(mesh.target);
                mesh.pool
                    .get_sender(
                        proxy,
                        &mesh.target.host,
                        mesh.target.port,
                        mesh.target.dispatch_policy_port(),
                        mtls_port,
                        mesh.plan.expected_peer.as_ref(),
                        mesh.plan.expected_trust_domain.as_ref(),
                        mesh.plan.sni_override,
                    )
                    .await
                    .map(|sender| {
                        note_attempt_peer(
                            &mesh.attempt_peer,
                            mesh.target,
                            sender.verified_peer_spiffe_id(),
                        );
                        GrpcDispatchSender::MeshMtls(sender)
                    })
                    .map_err(mesh_mtls_pool_error_to_grpc)
            }
            Self::Hbone(hbone) => {
                // Bound the WHOLE Ambient acquisition, including the nested
                // HTTP/2 handshake after CONNECT succeeds. Without this outer
                // deadline, an app that accepted the relayed TCP connection
                // but never sent HTTP/2 SETTINGS could retain a request
                // forever when the client supplied no grpc-timeout.
                let timeout_ms =
                    crate::proxy::hbone_pool::effective_connect_timeout_ms_for_policy_port(
                        proxy,
                        hbone.target.dispatch_policy_port(),
                    );
                let dial_started = Instant::now();
                let tunnel_open = AtomicBool::new(false);
                match tokio::time::timeout(
                    std::time::Duration::from_millis(timeout_ms),
                    open_hbone_grpc_sender(hbone, proxy, &tunnel_open),
                )
                .await
                {
                    Ok(result) => result
                        .map(|sender| {
                            note_attempt_peer(
                                &hbone.attempt_peer,
                                hbone.target,
                                sender.verified_peer_spiffe_id(),
                            );
                            GrpcDispatchSender::H2(sender)
                        })
                        .map_err(|error| {
                            hbone.grpc_pool.pool.manager().attribute_handshake_failure(
                                proxy,
                                Some(hbone.target),
                                dial_started,
                                GrpcBackendUnavailableKind::H2cHandshake,
                                error,
                            )
                        }),
                    Err(_) => Err(hbone
                        .grpc_pool
                        .pool
                        .manager()
                        .attribute_establishment_timeout(
                            proxy,
                            Some(hbone.target),
                            tunnel_open.load(Ordering::Relaxed),
                            format!("Ambient HBONE connect timeout after {timeout_ms}ms"),
                        )),
                }
            }
        }
    }

    /// Resolve the outbound request URI for this transport from the
    /// gateway-built `backend_url`.
    ///
    /// The direct pool dials the URL's own authority, so it is parsed and then
    /// `apply_outbound_h2_preserve_to_uri` makes that authority the final
    /// `:authority` (validated client Host when `preserve_host_header` is on,
    /// otherwise the backend URI with default ports omitted). A mesh transport
    /// instead dials a peer listener, and the request `:authority` is what
    /// selects the destination on the far side, so only the PATH and QUERY are
    /// taken from `backend_url` and the authority is replaced — including a
    /// pinned `mesh.mtls_authority_host`, which wins over
    /// `preserve_host_header`. Call sites then only sync `Host` from this URI
    /// and must not run a second preserve pass:
    ///
    /// * Sidecar mesh-mTLS routes on the peer sidecar's materialized inbound
    ///   route, which matches the destination SERVICE (see
    ///   `mesh_mtls_dispatch_authority`) — the same resolver the generic
    ///   HTTP-family mesh path uses, so the two cannot drift.
    /// * Ambient HBONE has already selected the destination in the CONNECT
    ///   `:authority`, so the inner request carries the destination's own
    ///   app address:port (or a preserved client `Host`), matching the HBONE
    ///   inner-request Host fallback on the generic HTTP-family path.
    ///
    /// Reading the path TEXTUALLY rather than from a parsed URL is load-bearing
    /// for CROSS-CLUSTER Ambient targets: their `target.host` is a scoped
    /// SYNTHETIC identity carrying `|` separators (so LB / health / circuit
    /// breaker / retry keys cannot collapse two remote pods that share an IP
    /// behind different gateways), which is NOT a valid URI authority — parsing
    /// the whole URL would fail before the authority was ever replaced. The
    /// generic HTTP-family HBONE path solves the same problem by rewriting the
    /// authority before parsing (`rewrite_backend_url_authority_host`).
    fn resolve_backend_uri(
        &self,
        backend_url: &str,
        preserve_host_header: bool,
        client_host: Option<&str>,
    ) -> Result<hyper::Uri, GrpcProxyError> {
        let (scheme, authority, what) = match self {
            Self::Direct(_) => {
                let mut uri: hyper::Uri = backend_url
                    .parse()
                    .map_err(|e| GrpcProxyError::Internal(format!("Invalid backend URL: {}", e)))?;
                crate::proxy::apply_outbound_h2_preserve_to_uri(
                    &mut uri,
                    preserve_host_header,
                    client_host,
                );
                return Ok(uri);
            }
            Self::MeshMtls(mesh) => (
                "https",
                crate::proxy::mesh_mtls_dispatch_authority(
                    mesh.target,
                    preserve_host_header,
                    client_host,
                ),
                "sidecar mTLS",
            ),
            Self::Hbone(hbone) => (
                // The authenticated CONNECT is the secured OUTER hop. The
                // nested HTTP/2 connection is h2c to the destination app, so
                // its request semantics must remain `http` rather than
                // claiming end-to-end TLS to the application.
                "http",
                hbone_dispatch_authority(hbone, preserve_host_header, client_host),
                "Ambient HBONE",
            ),
        };
        let path_and_query: http::uri::PathAndQuery = backend_url_path_and_query(backend_url)
            .parse()
            .map_err(|e| GrpcProxyError::Internal(format!("Invalid backend URL path: {}", e)))?;
        hyper::Uri::builder()
            .scheme(scheme)
            .authority(authority.as_ref())
            .path_and_query(path_and_query)
            .build()
            .map_err(|e| {
                GrpcProxyError::Internal(format!("Invalid {} request authority: {}", what, e))
            })
    }

    /// Drop a stale pooled sender after a provably pre-wire cancellation or
    /// protocol NACK. The direct pool invalidates the proxy's shards. The
    /// HBONE gRPC transport retires the shared nested HTTP/2 carrier the
    /// failed dispatch rode, when it came from
    /// [`crate::proxy::hbone_inner_pool`] (`inner_carrier`, from
    /// [`GrpcDispatchSender::hbone_inner_carrier`]), so a retry cannot check
    /// out the same dying carrier while it still reports open (issue #7180).
    /// The mesh-mTLS cached-sender scans skip `is_closed()` senders.
    fn invalidate_on_pre_wire_cancel(
        &self,
        proxy: &Proxy,
        inner_carrier: Option<&HboneInnerCarrier>,
    ) {
        match self {
            Self::Direct(pool) => pool.invalidate_shards_for_proxy(proxy),
            Self::Hbone(_) => {
                if let Some(carrier) = inner_carrier {
                    carrier.retire_carrier();
                }
            }
            Self::MeshMtls(_) => {}
        }
    }
}

/// The path + query of a gateway-built backend URL, read TEXTUALLY so a target
/// whose host is not a valid URI authority (a cross-cluster Ambient synthetic
/// identity) can still have its request line rebuilt — see
/// [`GrpcDispatchTransport::resolve_backend_uri`].
///
/// The gateway builds `backend_url` itself, so the shape is always
/// `scheme://authority[/path][?query]`; a URL with no path yields `/`, and the
/// caller still PARSES the result so a malformed path fails closed rather than
/// riding through unvalidated.
fn backend_url_path_and_query(backend_url: &str) -> &str {
    let after_scheme = match backend_url.find("://") {
        Some(index) => &backend_url[index + 3..],
        None => backend_url,
    };
    match after_scheme.find('/') {
        Some(index) => &after_scheme[index..],
        None => "/",
    }
}

/// The request `:authority` an Ambient HBONE gRPC dispatch presents to the
/// destination workload, INSIDE the CONNECT tunnel.
///
/// The outer CONNECT `:authority` already pinned the destination (the relay
/// byte-copies to exactly that address), so this only has to be an authority the
/// destination app accepts. A preserved client `Host` wins when the route asks
/// for it; otherwise fall back to the destination's own app address:port —
/// byte-for-byte the same fallback the generic HTTP-family HBONE path uses for
/// its inner request Host.
fn hbone_dispatch_authority<'a>(
    hbone: &'a HboneGrpcTransport<'_>,
    preserve_host_header: bool,
    client_host: Option<&'a str>,
) -> std::borrow::Cow<'a, str> {
    if preserve_host_header && let Some(host) = client_host.filter(|host| !host.is_empty()) {
        return std::borrow::Cow::Borrowed(host);
    }
    std::borrow::Cow::Owned(crate::proxy::hbone_pool::authority_for_host_port(
        hbone.plan.app_host,
        hbone.target.port,
    ))
}

/// Open the authenticated HBONE CONNECT byte tunnel and run a NESTED hyper
/// HTTP/2 client over it (issue #3284).
///
/// The outer hop is the ordinary pooled Ambient HBONE dial — SVID-mTLS to the
/// peer's `:15008` (or the remote east-west gateway with the destination-FQDN
/// SNI override and trust-domain scope), with the destination identity pinned.
/// The destination's HBONE relay byte-copies the tunnel to the local app socket,
/// so the INNER connection is an ordinary h2c connection to the gRPC server and
/// carries HEADERS, DATA, TRAILERS, flow control, and RST_STREAM unmodified.
///
/// Since issue #5042 step 2 the inner connection is REUSED across RPCs when the
/// destination advertises the receiver-side admission fence on its CONNECT
/// `200`: a small BOUNDED set of shared multiplexed senders per
/// [`crate::proxy::hbone_inner_pool`] key, cloned per RPC. Nothing about the
/// wire changes — the reuse decision is the destination's to grant, the key is
/// the complete transport and admission identity (so an SVID rotation or a
/// different asserted principal partitions the pool rather than sharing across
/// it), and a peer that does not advertise the fence keeps the previous 1:1
/// model of one CONNECT and one nested handshake per RPC.
///
/// The returned sender carries its carrier's load hold for the lifetime of this
/// dispatch, which is how the pool knows a carrier has reached the nested
/// peer's `SETTINGS_MAX_CONCURRENT_STREAMS` and must be widened rather than
/// queued on. That cap is not sampled once: the load is created here BEFORE the
/// connection driver is spawned and the driver refreshes it from
/// `Connection::current_max_send_streams()` after every poll, because the value
/// available immediately after `await_peer_settings` is still the pre-settings
/// bound (the configured stream cap, else hyper's default). The width ceiling is
/// `FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST` clamped by
/// `hbone_inner_pool::MAX_SHARED_H2_PER_KEY`; see `docs/mesh.md`.
///
/// The inner connection is built by the shared `pool::hyper_h2_client_builder`
/// (issue #7071), so when `enable_http2` is set it sends the pool's HTTP/2 PING
/// keepalive while an RPC is in flight (never while idle) and is torn down when
/// a PING goes unanswered for `http2_keep_alive_timeout_seconds`. The outer
/// pooled HBONE connection runs its own keepalive, which proves only the tunnel
/// to the destination relay; the inner PINGs also prove the destination app is
/// still serving this connection. Either way a dead sender reports closed and
/// is evicted on the next checkout.
///
/// The inner connection is admitted only once the destination app's OWN HTTP/2
/// connection preface has been observed (`h2c_preface::await_peer_settings`,
/// shared with the direct-dial h2c pool and the Unix h2c transport). hyper's
/// handshake resolves as soon as the CLIENT preface is written, and the outer
/// CONNECT only proves the relay reached the app socket — so without that gate
/// an app that is not an HTTP/2 server would be misreported as an established
/// sender and an app that answers nothing would stall the RPC outside the
/// connect budget.
///
/// When the frontend authenticated a mesh workload, its identity is asserted
/// on CONNECT so downstream authorization and telemetry see the caller rather
/// than this gateway's SVID.
///
/// `tunnel_open` is set once the destination's relay has accepted the CONNECT,
/// for a caller whose deadline ends this future: the nested counterpart of an
/// accepted TCP connection.
async fn open_hbone_grpc_sender(
    hbone: &HboneGrpcTransport<'_>,
    proxy: &Proxy,
    tunnel_open: &AtomicBool,
) -> Result<GrpcPooledSender, GrpcProxyError> {
    let plan = &hbone.plan;
    // Source-side reuse of the NESTED HTTP/2 connection (issue #5042 step 2).
    //
    // One shared multiplexed sender per key, cloned per RPC, so a warm
    // intra-cluster call pays neither the CONNECT nor the nested
    // preface/SETTINGS exchange the destination relay carries — the two round
    // trips the unpooled path adds before the first request byte leaves.
    //
    // `inner_key` is `None` when this gateway has no resolvable SVID identity,
    // which is already fatal for the dial below; it simply means there is no
    // key to file a connection under and this RPC keeps per-request behaviour.
    let inner_credential = hbone.pool.source_credential_identity().ok();
    let inner_pool_config = hbone.pool.pool_config_for(proxy);
    let inner_lifecycle_generation = hbone.pool.proxy_lifecycle_generation(proxy);
    let inner_key = inner_credential.as_ref().map(|credential| {
        crate::proxy::hbone_inner_pool::HboneInnerKeyParts {
            protocol: crate::proxy::hbone_inner_pool::HboneInnerProtocol::H2,
            namespace: proxy.namespace.as_str(),
            proxy_id: proxy.id.as_str(),
            upstream_id: proxy.upstream_id.as_deref(),
            proxy_lifecycle_generation: inner_lifecycle_generation,
            app_host: plan.app_host,
            app_port: hbone.target.port,
            dial_host: plan.dial_host,
            hbone_port: plan.hbone_port,
            expected_peer: plan.expected_peer.as_ref(),
            expected_trust_domain: plan.expected_trust_domain.as_ref(),
            sni_override: plan.sni_override,
            source_principal: hbone
                .asserted_source_identity
                .as_ref()
                .unwrap_or(&credential.identity),
            source_principal_asserted: hbone.asserted_source_identity.is_some(),
            credential,
            pool_config: &inner_pool_config,
        }
    });
    // A lease can never outlive the SOURCE credential that admitted it. This
    // path has no `RequestContext` to fold a per-request credential deadline
    // from — the transport is materialized before the gRPC frontends finish
    // mutating `ctx` — so the bound is this gateway's SVID leaf `notAfter`,
    // which is the credential the CONNECT actually presents.
    let inner_credential_deadline = inner_credential
        .as_ref()
        .and_then(|credential| credential.leaf_deadline);
    if let Some(parts) = inner_key.as_ref()
        && let Some(checkout) = hbone.pool.inner_pool().checkout_h2(parts)
    {
        return Ok(GrpcPooledSender::pooled_inner(
            checkout.sender,
            checkout.lease,
        ));
    }

    // Snapshot the retirement generation and the source TLS material BEFORE
    // the dial (issue #5042 step 2 review). A drain or an SVID/CRL rotation
    // that lands while the CONNECT and the nested handshake are in flight must
    // not be laundered by publishing afterwards: the outer pool already
    // refuses to pool a transport under those conditions, and the nested
    // sender rides that very transport.
    let inner_drain_generation = hbone.pool.inner_pool().drain_generation();
    let inner_dial_fence = hbone.pool.source_dial_fence();

    let tunnel = hbone
        .pool
        .get_tunnel_via(
            proxy,
            plan.dial_host,
            plan.app_host,
            hbone.target.port,
            hbone.target.dispatch_policy_port(),
            plan.hbone_port,
            plan.expected_peer.as_ref(),
            plan.expected_trust_domain.as_ref(),
            plan.sni_override,
            hbone.asserted_source_identity.as_ref(),
        )
        .await
        .map_err(hbone_pool_error_to_grpc)?;
    tunnel_open.store(true, Ordering::Relaxed);

    // Read the destination's fence advertisement BEFORE the tunnel is consumed
    // by the preface adapter and the handshake. It is a capability flag and
    // nothing else: the only thing it decides is whether this nested HTTP/2
    // connection may be held open across RPCs.
    let peer_advertises_fence = tunnel.peer_advertises_inner_reuse();
    // Also read before the tunnel is consumed, and kept on the nested carrier so
    // an RPC that reuses it reports the same destination (issue #8114).
    let tunnel_peer_spiffe_id = tunnel.verified_peer_spiffe_id().cloned();
    // The same effective pool configuration the inner key was built from, and
    // the same shared builder as the direct gRPC pool, so a pooled carrier's
    // wire settings and its key can never disagree (issue #7071). That
    // includes the pool's HTTP/2 PING keepalive: the outer HBONE carrier's own
    // PINGs prove only the tunnel to the destination relay, while these prove
    // the destination app behind it is still serving this connection.
    let builder = crate::pool::hyper_h2_client_builder(&inner_pool_config);

    // The inner connection is CLEARTEXT HTTP/2 to the destination app, so — as
    // on the direct-dial h2c path — nothing about the outer hop proves the app
    // speaks HTTP/2 at all: the destination relay byte-copies the tunnel to the
    // app socket, so a successful CONNECT only proves the relay reached it.
    // Observe the app's own connection preface before treating the sender as
    // usable, so a non-HTTP/2 app fails the handshake here (`ProtocolMismatch`
    // when it answered, `ProtocolUnproven` when it just closed) and a silent one
    // is bounded by the caller's connect deadline instead of stalling the RPC.
    let settings_received = Arc::new(AtomicBool::new(false));
    let text_answer = Arc::new(AtomicBool::new(false));
    let io = TokioIo::new(
        crate::proxy::h2c_preface::H2cPrefaceIo::new(tunnel, Arc::clone(&settings_received))
            .reporting_text_answer(Arc::clone(&text_answer)),
    );
    let (sender, mut connection) = builder.handshake(io).await.map_err(|error| {
        let message =
            format!("nested HTTP/2 gRPC handshake inside the HBONE tunnel failed: {error}");
        // The secured OUTER HBONE session is already established here;
        // this is the cleartext h2c handshake with the destination app.
        // Keep it distinct from an outer TLS/H2 handshake so retry and
        // backend-health accounting classify the failure accurately.
        GrpcProxyError::backend_unavailable_with_source(
            h2c_establishment_failure_kind(
                &settings_received,
                &text_answer,
                h2_peer_requires_http11(&error),
            ),
            message,
            error,
        )
    })?;

    let established =
        crate::proxy::h2c_preface::await_peer_settings(&mut connection, &settings_received).await;
    if let Err(failure) = established {
        let message =
            format!("nested HTTP/2 gRPC handshake inside the HBONE tunnel failed: {failure}");
        return Err(GrpcProxyError::backend_unavailable_with_source(
            h2c_establishment_failure_kind(
                &settings_received,
                &text_answer,
                preface_failure_requires_http11(&failure),
            ),
            message.clone(),
            std::io::Error::new(std::io::ErrorKind::InvalidData, message),
        ));
    }
    hbone
        .grpc_pool
        .pool
        .manager()
        .note_http2_handshake(proxy, Some(hbone.target));

    // The nested peer's `SETTINGS_MAX_CONCURRENT_STREAMS` is what lets the
    // inner pool widen a key instead of queueing every RPC to one destination
    // behind one carrier, and it has to stay CURRENT (issue #5042 step 2
    // re-review). hyper exposes `current_max_send_streams()` on the
    // `Connection`, never on the `SendRequest` the pool holds, so the driver
    // task below is the only place that can keep reading it — and a single
    // sample taken right here would be wrong: `await_peer_settings` proves only
    // that the peer's SETTINGS BYTES arrived, while `h2` defers applying them
    // until it writes the SETTINGS ACK, so this early read still reports the
    // pre-settings bound (the configured stream cap, else hyper's
    // `DEFAULT_INITIAL_MAX_SEND_STREAMS` of 100). Recording 100 for a
    // destination advertising 8 left `is_saturated()` permanently false and
    // queued RPCs 9..100 pending-open inside `h2`.
    //
    // The load is therefore created BEFORE the spawn and shared with the pool,
    // and the driver stores the connection's current value after every poll.
    let inner_h2_load =
        crate::proxy::hbone_inner_pool::HboneInnerH2Load::for_peer(tunnel_peer_spiffe_id);
    let inner_h2_cap = inner_h2_load.clone();
    tokio::spawn(async move {
        let driven = std::future::poll_fn(|cx| {
            let polled = std::future::Future::poll(Pin::new(&mut connection), cx);
            inner_h2_cap.set_peer_max_streams(connection.current_max_send_streams());
            polled
        })
        .await;
        if let Err(e) = driven {
            debug!("hbone_pool: nested gRPC HTTP/2 connection closed: {}", e);
        }
    });
    // Publish the freshly established sender for later RPCs (issue #5042 step
    // 2). Never an error and never a refusal: this RPC is served on it either
    // way. A peer that did not advertise the admission fence, an elapsed
    // credential deadline, the global ceiling, or losing the race to a
    // concurrent cold miss all leave it unpooled — which is exactly the
    // per-request behaviour this replaces.
    let inner_lease = inner_key.as_ref().map(|parts| {
        let source_material_unchanged = inner_dial_fence
            .as_ref()
            .is_some_and(|fence| hbone.pool.source_dial_fence_intact(fence));
        hbone.pool.inner_pool().publish_h2(
            parts,
            &sender,
            crate::proxy::hbone_inner_pool::HboneInnerH2Publication {
                peer_advertises_fence,
                source_material_unchanged,
                load: inner_h2_load.clone(),
                credential_deadline: inner_credential_deadline,
                generation: inner_drain_generation,
            },
        )
    });
    // The socket underneath this sender is the OUTER HBONE session, shared by
    // every tunnel multiplexed on it and owned by the HBONE pool, so no
    // per-request send-queue bound is published here (issue #4411).
    Ok(match inner_lease {
        Some(lease) => GrpcPooledSender::pooled_inner(sender, lease),
        None => GrpcPooledSender::new(sender),
    })
}

/// One pooled native-gRPC HTTP/2 transport.
///
/// Its socket is deliberately not exposed for a per-request post-EOS drain
/// check. The connection is multiplexed, so its send queue includes bytes from
/// every stream and cannot safely provide a write-timeout verdict for any one
/// request.
///
/// Deref/DerefMut to the sender, so every existing `ready()` / `send_request()`
/// / `is_closed()` call site is unchanged.
#[derive(Clone, Debug)]
pub struct GrpcPooledSender {
    inner: http2::SendRequest<GrpcBody>,
    /// The backend's current `SETTINGS_MAX_CONCURRENT_STREAMS`, kept current
    /// by the direct-dial pool's connection driver. `None` for transports
    /// outside that pool, which never pin frontend affinity.
    peer_max_streams: Option<Arc<AtomicUsize>>,
    /// The nested-HBONE carrier's load accounting for THIS dispatch, when the
    /// sender came from `hbone_inner_pool` (issue #5042 step 2 review).
    ///
    /// Behind an `Arc` so cloning the dispatch sender shares ONE hold instead
    /// of double-counting, and dropped when the dispatch releases the carrier —
    /// which is what lets the inner pool see a carrier at its nested peer's
    /// `SETTINGS_MAX_CONCURRENT_STREAMS` and open a sibling rather than queue
    /// every RPC to one destination behind one connection. `None` for the
    /// direct-dial gRPC pool, which is bounded by its own pool. Also the
    /// handle a pre-wire failure retires the carrier through (issue #7180).
    inner_lease: Option<Arc<crate::proxy::hbone_inner_pool::HboneInnerH2StreamLease>>,
}

impl GrpcPooledSender {
    fn new(inner: http2::SendRequest<GrpcBody>) -> Self {
        Self {
            inner,
            peer_max_streams: None,
            inner_lease: None,
        }
    }

    /// A direct-dial pool sender whose driver samples the backend's
    /// concurrent-stream limit into `peer_max_streams`.
    fn direct(inner: http2::SendRequest<GrpcBody>, peer_max_streams: Arc<AtomicUsize>) -> Self {
        Self {
            inner,
            peer_max_streams: Some(peer_max_streams),
            inner_lease: None,
        }
    }

    /// The backend's current `SETTINGS_MAX_CONCURRENT_STREAMS` as the
    /// connection driver last saw it, when this sender's pool tracks it.
    pub fn peer_max_concurrent_streams(&self) -> Option<usize> {
        self.peer_max_streams
            .as_ref()
            .map(|max| max.load(Ordering::Relaxed))
    }

    fn peer_max_streams(&self) -> usize {
        self.peer_max_concurrent_streams().unwrap_or(usize::MAX)
    }

    /// A sender taken from the source-side HBONE inner pool, carrying that
    /// carrier's load accounting for the lifetime of this dispatch.
    fn pooled_inner(
        inner: http2::SendRequest<GrpcBody>,
        lease: crate::proxy::hbone_inner_pool::HboneInnerH2StreamLease,
    ) -> Self {
        Self {
            inner,
            peer_max_streams: None,
            inner_lease: Some(Arc::new(lease)),
        }
    }

    /// The SPIFFE ID verified for the HBONE connection under this sender.
    /// `None` for a direct-dial sender.
    fn verified_peer_spiffe_id(&self) -> Option<&Arc<str>> {
        self.inner_lease.as_ref()?.verified_peer_spiffe_id()
    }
}

impl std::ops::Deref for GrpcPooledSender {
    type Target = http2::SendRequest<GrpcBody>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl std::ops::DerefMut for GrpcPooledSender {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

/// The source-side HBONE inner-pool carrier hold of one dispatch; see
/// [`GrpcPooledSender::inner_lease`].
type HboneInnerCarrier = Arc<crate::proxy::hbone_inner_pool::HboneInnerH2StreamLease>;

/// An acquired HTTP/2 sender for one gRPC dispatch attempt.
pub(crate) enum GrpcDispatchSender {
    /// A hyper h2 sender carrying [`GrpcBody`] directly. Used by the direct-dial
    /// gRPC pool AND by the nested HTTP/2 connection the HBONE transport runs
    /// inside its CONNECT byte tunnel — the wire shape is identical, so the
    /// request path cannot diverge between them.
    H2(GrpcPooledSender),
    MeshMtls(crate::proxy::mesh_mtls_pool::MeshMtlsSender),
}

/// Pre-wire vs hyper send failure for [`GrpcDispatchSender::send_request`].
enum GrpcDispatchSendError {
    TrustWithdrawn,
    Hyper(hyper::Error),
}

impl std::fmt::Display for GrpcDispatchSendError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TrustWithdrawn => {
                formatter.write_str(crate::proxy::mesh_trust_registry::MESH_TRUST_WITHDRAWN_MESSAGE)
            }
            Self::Hyper(err) => write!(formatter, "{err}"),
        }
    }
}

impl GrpcDispatchSender {
    /// The pooled nested-HBONE carrier this sender rides, when it was taken
    /// from or published to [`crate::proxy::hbone_inner_pool`]. Captured
    /// before the send so a pre-wire failure can retire exactly that carrier
    /// (issue #7180); sharing the `Arc` adds no second load hold.
    fn hbone_inner_carrier(&self) -> Option<HboneInnerCarrier> {
        match self {
            Self::H2(sender) => sender.inner_lease.clone(),
            Self::MeshMtls(_) => None,
        }
    }

    /// Send the outbound gRPC request. The mesh-mTLS arm wraps the SHARED
    /// [`GrpcBody`] rather than re-encoding it, so request framing (DATA plus a
    /// terminal TRAILERS frame), inline receive-limit accounting, upload
    /// cancellation, and gRPC message counting are byte-identical across
    /// transports; the HBONE arm hands the very same `GrpcBody` to hyper.
    ///
    /// Mesh-mTLS consults the transport retirement gate synchronously before
    /// hyper queues a stream, so a trust withdrawal is
    /// `GrpcDispatchSendError::TrustWithdrawn` (pre-wire) rather than a
    /// post-wire hyper error.
    async fn send_request(
        &mut self,
        request: Request<GrpcBody>,
        handed_to_backend: &AtomicBool,
    ) -> Result<hyper::Response<Incoming>, GrpcDispatchSendError> {
        match self {
            Self::H2(sender) => {
                handed_to_backend.store(true, Ordering::Relaxed);
                sender
                    .send_request(request)
                    .await
                    .map_err(GrpcDispatchSendError::Hyper)
            }
            Self::MeshMtls(sender) => {
                let (parts, body) = request.into_parts();
                let request = Request::from_parts(
                    parts,
                    crate::proxy::mesh_mtls_pool::MeshMtlsRequestBody::Grpc(body),
                );
                match sender.send_request(request) {
                    Err(_) => Err(GrpcDispatchSendError::TrustWithdrawn),
                    Ok(fut) => {
                        handed_to_backend.store(true, Ordering::Relaxed);
                        fut.await.map_err(GrpcDispatchSendError::Hyper)
                    }
                }
            }
        }
    }
}

fn map_grpc_dispatch_send_error(
    error: GrpcDispatchSendError,
    on_hyper: impl FnOnce(hyper::Error) -> GrpcProxyError,
) -> GrpcProxyError {
    match error {
        GrpcDispatchSendError::TrustWithdrawn => {
            mesh_mtls_pool_error_to_grpc(HbonePoolError::TrustWithdrawn)
        }
        GrpcDispatchSendError::Hyper(err) => on_hyper(err),
    }
}

/// Map an Ambient HBONE dial / nested-handshake failure onto the gRPC transport
/// error taxonomy. Shares the mesh-mTLS mapping (both pools raise the same
/// [`HbonePoolError`]) so the two mesh transports keep one pre-wire / post-wire
/// boundary, retry eligibility, and health-accounting story; only the
/// connect-timeout message names its own transport.
fn hbone_pool_error_to_grpc(error: HbonePoolError) -> GrpcProxyError {
    if let HbonePoolError::ConnectTimeout { timeout_ms, .. } = &error {
        return GrpcProxyError::BackendTimeout {
            kind: GrpcTimeoutKind::Connect,
            message: format!("Ambient HBONE connect timeout after {}ms", timeout_ms),
        };
    }
    mesh_mtls_pool_error_to_grpc(error)
}

/// Map a mesh-mTLS pool failure onto the gRPC transport error taxonomy so the
/// mesh transport shares the direct pool's pre-wire / post-wire boundary, retry
/// eligibility, and health accounting.
fn mesh_mtls_pool_error_to_grpc(error: HbonePoolError) -> GrpcProxyError {
    use HbonePoolError as E;
    let message = error.to_string();
    match error {
        E::ConnectTimeout { timeout_ms, .. } => GrpcProxyError::BackendTimeout {
            kind: GrpcTimeoutKind::Connect,
            message: format!("sidecar mTLS connect timeout after {}ms", timeout_ms),
        },
        // A mesh-mTLS resolve refused by the backend egress policy keeps its
        // typed marker, which classifies it `DispatchPolicyRejected` (#7811).
        E::DnsLookup {
            egress_policy_denied: true,
            ..
        } => GrpcProxyError::backend_unavailable_with_source(
            GrpcBackendUnavailableKind::DnsResolution,
            message.clone(),
            crate::dns::EgressPolicyDenied::new(message),
        ),
        E::DnsLookup { .. } => GrpcProxyError::backend_unavailable_with_source(
            GrpcBackendUnavailableKind::DnsResolution,
            message,
            error,
        ),
        E::Connect { .. } => GrpcProxyError::backend_unavailable_with_source(
            GrpcBackendUnavailableKind::Connect,
            message,
            error,
        ),
        E::InvalidServerName { .. }
        | E::InvalidDialHostTag { .. }
        | E::InvalidAuthorityHostTag { .. }
        | E::InvalidPeerSpiffeTag { .. }
        | E::MissingCrossClusterSni
        | E::MissingCrossClusterTrustDomain
        | E::MissingCrossClusterAuthorityHost => GrpcProxyError::backend_unavailable_with_source(
            GrpcBackendUnavailableKind::InvalidServerName,
            message,
            error,
        ),
        E::NoSvid | E::NoLeafCert | E::TlsConfig(_) | E::TlsHandshake { .. } => {
            GrpcProxyError::backend_unavailable_with_source(
                GrpcBackendUnavailableKind::TlsHandshake,
                message,
                error,
            )
        }
        E::H2Handshake { .. } => GrpcProxyError::backend_unavailable_with_source(
            GrpcBackendUnavailableKind::H2Handshake,
            message,
            error,
        ),
        E::MaxConnectionsExceeded { .. } => GrpcProxyError::backend_unavailable_with_source(
            GrpcBackendUnavailableKind::MaxConnections,
            message,
            error,
        ),
        E::TrustWithdrawn => GrpcProxyError::backend_unavailable_with_source(
            GrpcBackendUnavailableKind::TrustWithdrawn,
            message,
            error,
        ),
        // CONNECT-tunnel and Extended-CONNECT shapes belong to the raw-TCP /
        // WebSocket egress paths and are unreachable from `get_sender`; classify
        // them pre-wire connect-class rather than inventing a post-wire kind.
        E::InvalidConnectRequest { .. }
        | E::ConnectStream { .. }
        | E::ConnectRejected { .. }
        | E::WebSocketUpgradeRefused { .. }
        | E::ExtendedConnectUnsupported { .. } => GrpcProxyError::backend_unavailable_with_source(
            GrpcBackendUnavailableKind::Connect,
            message,
            error,
        ),
    }
}

/// Timeout regime for a STREAMING gRPC response body:
/// `(per_frame_read_timeout_ms, absolute_total_deadline)`.
///
/// The typed absolute deadline was established once at request receipt, before
/// plugin work. Consumers must pass it through unchanged; reconstructing it
/// from the relative upstream header would deduct gateway elapsed time twice
/// and re-arm every retry.
///
/// The operator's `backend_read_timeout_ms` per-frame idle bound (`0` =
/// unbounded) applies whether or not the client set an RPC deadline (issue
/// #7810). The client deadline is an additional absolute ceiling, never a
/// replacement for the operator's stall guard: otherwise a client-chosen
/// `grpc-timeout` (up to `99999999H`) would decide how long a backend that
/// sent headers and then stalled keeps the stream open.
pub fn grpc_streaming_response_deadline(
    request_deadline: Option<tokio::time::Instant>,
    operator_read_timeout_ms: u64,
) -> (u64, Option<tokio::time::Instant>) {
    (operator_read_timeout_ms, request_deadline)
}

const GRPC_ERROR_TRANSPORT_MANAGED_HEADERS: [&str; 13] = [
    "connection",
    "content-length",
    "content-type",
    "grpc-message",
    "grpc-status",
    "grpc-status-details-bin",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Apply initial-response policy to a synthesized Trailers-Only gRPC response,
/// then restore the protocol-owned terminal metadata and framing fields.
///
/// Callers may seed `response_headers` with legitimate gateway metadata such
/// as `allow`; configured policy is applied to that initial-header surface.
/// A hostile policy cannot replace the authoritative gRPC outcome or add
/// Content-Length / transfer framing to the empty response.
pub fn finalize_grpc_error_response_headers(
    response_headers: &mut HashMap<String, String>,
    status: u32,
    message: &str,
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
) {
    crate::plugins::apply_initial_response_header_policies(
        initial_response_header_policy_plugins,
        response_headers,
    );
    response_headers.retain(|name, _| {
        !GRPC_ERROR_TRANSPORT_MANAGED_HEADERS
            .iter()
            .any(|managed| name.eq_ignore_ascii_case(managed))
    });
    response_headers.insert("content-type".to_string(), "application/grpc".to_string());
    response_headers.insert("grpc-status".to_string(), status.to_string());
    if !message.is_empty() {
        response_headers.insert("grpc-message".to_string(), message.to_string());
    }
}

/// Build a gRPC error response with proper Trailers-Only encoding and the
/// precomputed initial-response policy for the resolved route.
pub fn build_grpc_error_response_with_policy(
    status: u32,
    message: &str,
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
) -> hyper::Response<super::ProxyBody> {
    let mut response_headers = HashMap::new();
    finalize_grpc_error_response_headers(
        &mut response_headers,
        status,
        message,
        initial_response_header_policy_plugins,
    );
    // Trailers-only gRPC error: no DATA frames, and gRPC never frames with
    // Content-Length. Remove the field outright so a policy-authored value can
    // neither survive nor be replaced by a misleading `0`.
    crate::proxy::headers::sanitize_client_response_headers_for_wire(
        &mut response_headers,
        crate::proxy::headers::ClientResponseFraming::TrailersOnly,
    );
    crate::proxy::headers::apply_response_headers(
        hyper::Response::builder().status(StatusCode::OK),
        &response_headers,
    )
    .body(super::ProxyBody::empty())
    .unwrap_or_else(|_| {
        let mut response = hyper::Response::new(super::ProxyBody::empty());
        *response.status_mut() = StatusCode::OK;
        response
    })
}

/// Attach an unread frontend gRPC upload to a synthesized Trailers-Only error
/// so its ownership follows the response-body lifecycle (#2057). This is
/// defense-in-depth on the pinned h2 0.4.x transport: h2 already writes the
/// response HEADERS before its permitted NO_ERROR request cancellation, and a
/// raw client can still observe that reset after the complete response.
///
/// #3422 re-confirmed the emitted shape is terminal: the synthesized error body
/// is `ProxyBody::empty()`, whose `is_end_stream()` makes hyper's h2 server take
/// the `send_response(res, end_of_stream = true)` branch, so `grpc-status` ships
/// in a single Trailers-Only HEADERS frame that precedes any reset. A client
/// must therefore treat the observed HEADERS END_STREAM bit — not h2 stream
/// state it can no longer trust after the reset — as the terminal-shape signal.
pub fn attach_held_frontend_grpc_upload(
    mut response: hyper::Response<super::ProxyBody>,
    held_frontend_upload: Option<GrpcBody>,
) -> hyper::Response<super::ProxyBody> {
    if let Some(upload) = held_frontend_upload {
        let body = std::mem::replace(response.body_mut(), super::ProxyBody::empty());
        *response.body_mut() = body.with_held_frontend_grpc_upload(upload);
    }
    response
}

/// Build a gRPC error response without route policy. Pre-routing callers use
/// this form because no resolved plugin configuration exists yet.
pub fn build_grpc_error_response(status: u32, message: &str) -> hyper::Response<super::ProxyBody> {
    build_grpc_error_response_with_policy(status, message, &[])
}

/// Collected gRPC response with body and trailers.
pub struct GrpcResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    /// The collected payload, published as cheaply cloneable [`Bytes`] whose
    /// owner also holds the retained-response budget permit that paid for it
    /// (GHSA-pwcm-6rh8-f2gh). Cloning shares the one charge; the budget is
    /// returned when the last handle drops.
    pub body: Bytes,
    /// Trailers (grpc-status, grpc-message, etc.) forwarded from backend
    pub trailers: HashMap<String, String>,
}

const DEFAULT_GRPC_BUFFERED_CAPACITY: usize = 16 * 1024;
const MAX_GRPC_BUFFERED_PREALLOC_CAPACITY: usize = 1024 * 1024;

pub fn grpc_buffered_body_capacity_hint(headers: &hyper::HeaderMap) -> usize {
    headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .map(|len| len.min(MAX_GRPC_BUFFERED_PREALLOC_CAPACITY))
        .unwrap_or(DEFAULT_GRPC_BUFFERED_CAPACITY)
}

/// Streaming gRPC response — headers received, body streams frame-by-frame with trailers.
///
/// The `body` field is an `Incoming` body from hyper. When passed through as
/// a `Coalescing<S>` body, hyper's HTTP/2 server forwards coalesced DATA frames
/// and TRAILERS frames to the downstream client as they arrive,
/// preserving gRPC streaming semantics without buffering the full response.
pub struct GrpcStreamingResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Incoming,
    /// Set to `true` if the streaming request body exceeded
    /// `max_grpc_recv_size_bytes`. The response body consumer should check
    /// this flag and abort the response if set — the backend received a
    /// truncated request so the response is likely invalid.
    pub request_body_exceeded: Option<Arc<AtomicBool>>,
    /// Signaled if incremental native-gRPC framing validation failed on the
    /// streaming request upload. The response body consumer should wake and
    /// terminate the response with `INVALID_ARGUMENT` rather than hanging or
    /// delivering a stale backend status.
    pub request_framing_invalid: Option<Arc<GrpcRequestFramingSignal>>,
    /// Per-frame idle read timeout (ms) the response-body consumer applies to
    /// the streaming `body` in the FALLBACK regime (no client `grpc-timeout`):
    /// `backend_read_timeout_ms`, or `0` for unbounded. Ignored when
    /// [`Self::grpc_deadline_at`] is `Some` — that regime uses an absolute
    /// end-to-end deadline instead. Without a bound a backend that sends headers
    /// then stalls would pin the streaming guards until the client disconnects.
    pub response_read_timeout_ms: u64,
    /// The request-scoped absolute deadline established before plugin awaits.
    /// Every attempt and response-body wrapper shares this exact instant.
    pub grpc_deadline_at: Option<tokio::time::Instant>,
}

/// Either a fully-buffered or streaming gRPC response.
pub enum GrpcResponseKind {
    /// Response body was fully collected into memory (with trailers extracted).
    Buffered(GrpcResponse),
    /// Response headers received; body and trailers stream frame-by-frame.
    Streaming(GrpcStreamingResponse),
}

/// Proxy a gRPC request using pre-collected body bytes.
///
/// Used for retry attempts where the request body has already been buffered,
/// and by the HTTP/3 cross-protocol bridge where the body was drained from
/// an H3 recv stream before dispatching. When `stream_response` is `true`,
/// the response `Incoming` body is returned live (frame-by-frame streaming,
/// trailers arrive as a terminal frame); otherwise the response is fully
/// buffered and trailers are extracted up-front.
///
/// Retry attempts can safely pass `stream_response = true`: the gateway's
/// gRPC retry loop only re-fires on CONNECTION errors that surface BEFORE
/// any response headers (`BackendUnavailable` / `BackendTimeout::Connect`),
/// so once a streaming response begins flowing the loop breaks out and
/// never has to inspect the body. Buffering the retry response would
/// silently downgrade a server-streaming RPC into "wait for the whole
/// body" the moment a transient TCP RST hits the very first attempt — the
/// exact trailer-stall this path is meant to avoid. The cross-protocol
/// bridge passes the same streaming decision through for the same reason.
#[allow(clippy::too_many_arguments)]
pub async fn proxy_grpc_request_from_bytes(
    method: hyper::Method,
    headers: hyper::HeaderMap,
    body_bytes: Bytes,
    request_trailers: Option<hyper::HeaderMap>,
    proxy: &Proxy,
    backend_url: &str,
    transport: &GrpcDispatchTransport<'_>,
    proxy_headers: &HashMap<String, String>,
    stream_response: bool,
    max_response_body_size_bytes: usize,
    grpc_deadline_at: Option<tokio::time::Instant>,
    auth: Option<&crate::proxy::RequestAuthLifetimePlan>,
) -> Result<GrpcResponseKind, GrpcProxyError> {
    proxy_grpc_request_core(
        method,
        headers,
        body_bytes,
        request_trailers,
        proxy,
        backend_url,
        transport,
        proxy_headers,
        stream_response,
        max_response_body_size_bytes,
        grpc_deadline_at,
        auth,
    )
    .await
}

/// Proxy a gRPC request by streaming the request body directly to the backend
/// without collecting it into memory first.
///
/// Used on the fast path when no plugins need the request body and no retries
/// are configured. The response is always streamed (since no retries are possible
/// when the request body has already been consumed).
///
/// Request body size limits (`max_grpc_recv_size_bytes`) are enforced inline via
/// byte counting in `GrpcBody::Streaming`. Each frame's size is accumulated and
/// the stream errors if the limit is exceeded, causing the H2 connection to reset.
///
/// `body_size_exceeded` is the shared overflow flag the request body sets on
/// limit breach; the caller owns it (and a matching `upload_observer`) so the
/// circuit-breaker probe outcome can be deferred to request-upload termination.
/// `upload_observer`, when present, is fired from the request body's `Drop` once
/// the upload terminates (clean EOF or overflow abort) — see
/// `GrpcUploadTerminationObserver`.
///
/// `request_bytes` carries `ctx.bytes_sent_observed` plus the publication latch
/// the deferred summary waits on. Unlike the buffered arms there is no collected
/// length to report, so this is the only place the fully-streamed upload's
/// forwarded byte count reaches `TransactionSummary.bytes_sent` (and therefore
/// `api_chargeback`'s sent-bandwidth billing).
///
/// `transport` is the ALREADY-MATERIALIZED [`GrpcDispatchTransport`] the caller
/// resolved for its LB-selected target (issue #3728). It is a parameter rather
/// than a hard-wired direct pool so the H1/H2 frontend's fully-streaming fast
/// path can carry native gRPC over the Ambient HBONE transport's nested HTTP/2
/// connection — the SAME transport the H3 bridge uses — instead of being
/// limited to the direct-dial pool. The request body is consumed on the wire
/// here, so this entry is never replayable and its caller never retries it.
/// Crate-sealed wrapper around an already-built direct-transport gRPC
/// `HeaderMap` produced by [`crate::proxy::build_direct_grpc_passthrough_headers`].
///
/// Keeping construction `pub(crate)` prevents external callers from supplying
/// an unsanitized `HeaderMap` directly to [`proxy_grpc_request_streaming`];
/// `proxy_grpc_streaming_dispatch` also enforces at runtime that prebuilt
/// headers are only accepted for [`GrpcDispatchTransport::Direct`].
#[derive(Debug)]
pub struct DirectGrpcPrebuiltHeaders(hyper::HeaderMap);

impl DirectGrpcPrebuiltHeaders {
    #[inline]
    pub(crate) fn new(headers: hyper::HeaderMap) -> Self {
        Self(headers)
    }

    #[inline]
    pub(crate) fn as_header_map(&self) -> &hyper::HeaderMap {
        &self.0
    }

    #[inline]
    pub(crate) fn into_inner(self) -> hyper::HeaderMap {
        self.0
    }
}

/// Request-header source for [`proxy_grpc_request_streaming`].
pub enum GrpcStreamingRequestHeaders<'a> {
    /// Merge the materialized plugin/proxy map on top of the inbound request's
    /// wire headers and run [`merge_proxy_headers_and_strip_for_grpc`].
    Materialized(&'a HashMap<String, String>),
    /// Already-built outbound gRPC `HeaderMap` produced directly from a
    /// passthrough view with gateway-owned forwarding headers regenerated,
    /// hop-by-hop headers stripped, and `te: trailers` present (Direct
    /// transport only).
    Prebuilt(DirectGrpcPrebuiltHeaders),
}

impl<'a> From<&'a HashMap<String, String>> for GrpcStreamingRequestHeaders<'a> {
    fn from(headers: &'a HashMap<String, String>) -> Self {
        Self::Materialized(headers)
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn proxy_grpc_request_streaming(
    req: Request<Incoming>,
    proxy: &Proxy,
    backend_url: &str,
    transport: &GrpcDispatchTransport<'_>,
    proxy_headers: impl Into<GrpcStreamingRequestHeaders<'_>>,
    max_grpc_recv_size_bytes: usize,
    body_size_exceeded: Arc<AtomicBool>,
    upload_observer: Option<Arc<dyn GrpcUploadTerminationObserver>>,
    grpc_deadline_at: Option<tokio::time::Instant>,
    held_frontend_upload: &mut Option<GrpcBody>,
    grpc_request_messages: Option<crate::plugins::mesh::prometheus_helpers::GrpcMessageTap>,
    request_bytes: Option<GrpcUploadByteAccounting>,
    auth: Option<&crate::proxy::RequestAuthLifetimePlan>,
    prefix_options: GrpcStreamingPrefixOptions,
    // The route's configured credential header locations, stripped from the
    // client's request trailers (`RequestContext::request_trailer_credential_header_names`).
    trailer_credential_header_names: Option<Arc<Vec<String>>>,
) -> Result<GrpcResponseKind, GrpcProxyError> {
    let (parts, body) = req.into_parts();
    // The tap's scanner reads the upload's own framing (a pass-through
    // gRPC-Web upload counts decoded message frames only).
    let (grpc_messages, grpc_scanner) = match grpc_request_messages {
        Some(tap) => {
            let (messages, scanner) = tap.into_parts();
            (Some(messages), Some(scanner))
        }
        None => (None, None),
    };
    // Authorization lifetime for the fully-streamed native-gRPC upload (issue
    // #3815). Retain the join through the response-header wait so the backend
    // write watermark remains observable while hyper is parked outside a body
    // poll. After headers, the RPC's response side can keep streaming and the
    // transport body plus `UploadPumpSource` abort guard own upload teardown.
    // An upload with no authorization lifetime needs no pump: hyper's HTTP/2
    // pipe bounds the write itself (issue #5588).
    let require_end_stream = parts.version == hyper::Version::HTTP_2;
    let has_prefix = prefix_options
        .prefix
        .as_ref()
        .is_some_and(|prefix| !prefix.is_empty());
    let (body, upload_pump, body_write_timeout) =
        crate::proxy::body::UploadSource::for_streaming_grpc_upload(
            body,
            auth,
            proxy.backend_write_timeout_ms,
            require_end_stream,
        );
    let body_write_timeout = body_write_timeout.or_else(|| {
        (has_prefix && auth.is_none() && proxy.backend_write_timeout_ms > 0).then(|| {
            hyper::ext::Http2BodyWriteTimeout::new(std::time::Duration::from_millis(
                proxy.backend_write_timeout_ms,
            ))
        })
    });
    let (framing_guard, framing_invalid) = if prefix_options.enforce_framing {
        let (guard, flag) = GrpcStreamingFrameGuard::new(max_grpc_recv_size_bytes);
        (Some(guard), Some(flag))
    } else {
        (None, None)
    };
    let auth_deadline = auth.map(|(deadline, family, latch)| {
        crate::proxy::body::UploadAuthDeadline::new(*deadline, *family, latch.clone())
    });
    let native_prefix = if prefix_options.prefix.is_some()
        || prefix_options.trailers.is_some()
        || framing_guard.is_some()
    {
        Some(Box::new(GrpcStreamingNativePrefix {
            prefix: prefix_options.prefix,
            trailers: prefix_options.trailers,
            framing_guard,
        }))
    } else {
        None
    };
    let grpc_body = GrpcBody::Streaming {
        require_end_stream,
        incoming: body,
        native_prefix,
        auth_deadline,
        rpc_deadline: streaming_upload_rpc_deadline(grpc_deadline_at),
        bytes_seen: 0,
        max_bytes: max_grpc_recv_size_bytes,
        exceeded: Arc::clone(&body_size_exceeded),
        request_bytes,
        upload_observer,
        grpc_messages,
        grpc_scanner,
        // Evidence for the response-header bound, only when no pump carries
        // the upload (a pump keeps its own).
        client_wait: upload_pump
            .is_none()
            .then(|| Arc::new(GrpcUploadEvidence::default())),
        trailer_credential_header_names,
    };
    proxy_grpc_streaming_dispatch(
        parts.method,
        parts.headers,
        proxy_headers.into(),
        grpc_body,
        proxy,
        backend_url,
        // The caller resolved this transport from the LB-selected target before
        // reading a byte of the body (issue #3728): `Direct` for an untagged
        // target, the nested-HTTP/2 HBONE transport for a `mesh.hbone` one. A
        // Sidecar `mesh.mtls` target still never reaches this entry — it falls
        // through to the generic mesh-mTLS path first.
        transport,
        max_grpc_recv_size_bytes,
        body_size_exceeded,
        grpc_deadline_at,
        held_frontend_upload,
        upload_pump,
        body_write_timeout,
        auth,
        None,
        framing_invalid,
    )
    .await
}

/// Proxy a gRPC request whose body streams in from a channel rather than a
/// hyper `Incoming`.
///
/// Used by the HTTP/3 cross-protocol gRPC bridge: H3's `RequestStream` cannot be
/// expressed as a hyper `Incoming`, so a pump task feeds request DATA and trailer
/// frames into `receiver` and this entry wraps it in a [`GrpcBody::Channel`].
/// Behaviour is otherwise identical to [`proxy_grpc_request_streaming`] — the
/// response is always streamed (the request body is consumed on the wire, so
/// retries are impossible), and request-size limits are enforced inline against
/// DATA via the same byte counting. `body_size_exceeded` is the shared overflow
/// flag the channel body sets on limit breach so the caller can surface
/// `RESOURCE_EXHAUSTED`; `body_cancelled` converts response-side shutdown into
/// a backend request-body error, `body_bytes_forwarded` counts only DATA
/// frames yielded across that boundary, and `body_frontend_failure_relayed` is
/// set when the body hands a frontend upload failure to hyper.
/// `reader_waiting` is the producer's evidence for the response-header bound:
/// `true` only while the task feeding `receiver` is waiting on the CLIENT for
/// its next DATA or trailers. A header bound that fires while it and the body's
/// own [`GrpcBody::Channel::client_wait`] both read `true` is the client's
/// timeout.
#[allow(clippy::too_many_arguments)]
pub async fn proxy_grpc_request_streaming_channel(
    method: hyper::Method,
    headers: hyper::HeaderMap,
    receiver: tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, ()>>,
    proxy: &Proxy,
    backend_url: &str,
    transport: &GrpcDispatchTransport<'_>,
    proxy_headers: &HashMap<String, String>,
    max_grpc_recv_size_bytes: usize,
    body_size_exceeded: Arc<AtomicBool>,
    body_cancelled: Arc<AtomicBool>,
    body_bytes_forwarded: Arc<AtomicU64>,
    body_frontend_failure_relayed: Option<Arc<AtomicBool>>,
    upload_observer: Option<Arc<dyn GrpcUploadTerminationObserver>>,
    grpc_deadline_at: Option<tokio::time::Instant>,
    held_frontend_upload: &mut Option<GrpcBody>,
    grpc_request_messages: Option<Arc<AtomicU64>>,
    auth: Option<&crate::proxy::RequestAuthLifetimePlan>,
    reader_waiting: Arc<AtomicBool>,
) -> Result<GrpcResponseKind, GrpcProxyError> {
    let (grpc_messages, grpc_scanner) = match grpc_request_messages {
        Some(messages) => (
            Some(messages),
            Some(crate::plugins::mesh::prometheus_helpers::GrpcLengthPrefixedScanner::default()),
        ),
        None => (None, None),
    };
    let grpc_body = GrpcBody::Channel {
        auth_deadline: auth.cloned(),
        grpc_deadline_at,
        receiver,
        bytes_seen: 0,
        max_bytes: max_grpc_recv_size_bytes,
        exceeded: Arc::clone(&body_size_exceeded),
        cancelled: body_cancelled,
        cancelled_terminal: false,
        forwarded_bytes: body_bytes_forwarded,
        frontend_failure_relayed: body_frontend_failure_relayed,
        upload_observer,
        grpc_messages,
        grpc_scanner,
        client_wait: Arc::new(AtomicBool::new(false)),
    };
    proxy_grpc_streaming_dispatch(
        method,
        headers,
        GrpcStreamingRequestHeaders::Materialized(proxy_headers),
        grpc_body,
        proxy,
        backend_url,
        transport,
        max_grpc_recv_size_bytes,
        body_size_exceeded,
        grpc_deadline_at,
        held_frontend_upload,
        None,
        None,
        auth,
        Some(reader_waiting),
        None,
    )
    .await
}

/// The terminal for a backend that stopped taking the request body for
/// `backend_write_timeout_ms`, whether the upload pump or hyper's HTTP/2 pipe
/// detected it.
fn grpc_backend_write_timeout_error(write_timeout_ms: u64) -> GrpcProxyError {
    GrpcProxyError::BackendTimeout {
        kind: GrpcTimeoutKind::Read,
        message: format!(
            "gRPC backend request body write timeout after {}ms",
            write_timeout_ms
        ),
    }
}

/// The bounds one native gRPC dispatch attempt is held to before its request
/// is handed to the connection (GHSA-xcg4-wj3x-gjj2): the client RPC deadline
/// composed with the admitted request's authorization lifetime.
///
/// Composed ONCE per attempt, BEFORE the sender is acquired, from absolute
/// instants. A retry composes the same instants again, so it never re-arms
/// either one. The winning source is decided here and never re-derived from
/// the clock. An unauthenticated request composes the client deadline alone,
/// exactly as before.
#[derive(Clone, Copy, Debug)]
pub(crate) struct GrpcDispatchBounds {
    dispatch: crate::proxy::DispatchPhaseBound,
    handoff: crate::proxy::BackendHandoffBound,
}

impl GrpcDispatchBounds {
    #[inline]
    pub(crate) fn compose(
        client_deadline_at: Option<tokio::time::Instant>,
        auth: Option<&crate::proxy::RequestAuthLifetimePlan>,
    ) -> Self {
        let dispatch = super::compose_dispatch_phase_auth_bound(client_deadline_at, auth);
        Self {
            dispatch,
            handoff: super::compose_backend_handoff_bound(None, dispatch),
        }
    }

    /// Hold the sender acquisition (pool wait, dial, TLS and HTTP/2
    /// handshakes) to the composed bound, through the shared backend checkout
    /// combinator ([`super::await_backend_handoff_bound`]).
    ///
    /// An already-elapsed bound refuses without starting the acquisition. A
    /// sender that is ready on its first poll completes before any timer
    /// exists, so the authenticated success path takes no timer-wheel lock. A
    /// sender that completes at or after the instant on a later wake is
    /// returned, and the handoff gate ([`Self::admit_handoff`]) then refuses
    /// it before anything is handed over.
    #[inline]
    pub(crate) fn acquire<F, T, E>(
        self,
        auth: Option<&crate::proxy::RequestAuthLifetimePlan>,
        acquisition: F,
    ) -> impl std::future::Future<Output = Result<F::Output, GrpcProxyError>>
    where
        F: std::future::Future<Output = Result<T, E>>,
    {
        let bounded = super::await_backend_handoff_bound(self.handoff, acquisition);
        futures_util::FutureExt::map(bounded, move |bounded| {
            let phase = GrpcDeadlinePhase::ConnectionAcquisition;
            match bounded {
                // A completed error has no following handoff gate. Recheck only
                // this cold arm: a late connect error cannot bypass the bound.
                Ok(Err(error)) => match self.handoff.elapsed() {
                    Some(source) => Err(self.expired(source, auth, phase)),
                    None => Ok(Err(error)),
                },
                other => other.map_err(|source| self.expired(source, auth, phase)),
            }
        })
    }

    /// The fail-closed handoff gate.
    ///
    /// hyper enqueues a request on its connection task as soon as its
    /// `send_request` is called, before any wait on the response. Every
    /// dispatch therefore runs this synchronously before it builds the send
    /// future, with nothing awaited in between: the streaming dispatch through
    /// [`Self::admit_upload_handoff`], before it builds the outbound request
    /// around its frontend upload. A bound that elapsed while the sender was
    /// acquired refuses the request with nothing handed to the connection. One
    /// clock read, and none when no bound applies.
    #[inline]
    pub(crate) fn admit_handoff(
        self,
        auth: Option<&crate::proxy::RequestAuthLifetimePlan>,
    ) -> Result<(), GrpcProxyError> {
        match self.handoff.elapsed() {
            None => Ok(()),
            Some(source) => Err(self.expired(source, auth, GrpcDeadlinePhase::Handoff)),
        }
    }

    /// The handoff gate ([`Self::admit_handoff`]) for a dispatch that owns an
    /// unreplayable frontend upload. Run BEFORE the upload is moved into the
    /// outbound request: a refusal is pre-wire, so it returns the unread upload
    /// through `held_frontend_upload` exactly as a failed acquisition does, and
    /// the caller still controls its termination relative to the synthesized
    /// Trailers-Only response (#2057). An admitted upload is handed back
    /// unchanged.
    #[inline]
    pub(crate) fn admit_upload_handoff(
        self,
        auth: Option<&crate::proxy::RequestAuthLifetimePlan>,
        upload: GrpcBody,
        held_frontend_upload: &mut Option<GrpcBody>,
    ) -> Result<GrpcBody, GrpcProxyError> {
        match self.admit_handoff(auth) {
            Ok(()) => Ok(upload),
            Err(error) => {
                *held_frontend_upload = Some(upload);
                Err(error)
            }
        }
    }

    /// Settle an acquisition or handoff whose composed bound elapsed. Nothing
    /// was handed to the connection. An authorization expiry becomes the
    /// health-neutral [`GrpcProxyError::AuthorizationExpired`]. An earlier
    /// client RPC deadline keeps its pre-wire `DEADLINE_EXCEEDED`, which is not
    /// charged to the backend. Out of line because it is a cold arm.
    #[inline(never)]
    fn expired(
        self,
        source: crate::proxy::BackendHandoffBoundSource,
        auth: Option<&crate::proxy::RequestAuthLifetimePlan>,
        phase: GrpcDeadlinePhase,
    ) -> GrpcProxyError {
        if source == crate::proxy::BackendHandoffBoundSource::Authorization {
            return grpc_dispatch_authorization_expired(self.dispatch, auth, false);
        }
        GrpcProxyError::ClientDeadlineExceeded(phase)
    }
}

/// Whether a native gRPC dispatch attempt's request may have reached the
/// backend, for the request's dispatch-outcome and attempt records.
///
/// `error_class` is the attempt's already-classified error. A refusal the
/// gateway made before the request was handed to the connection never reached
/// it, whatever its class: a health-neutral class alone would otherwise record
/// a refused request as an ambiguous on-the-wire failure.
pub(crate) fn grpc_dispatch_reached_wire(
    result: &Result<GrpcResponseKind, GrpcProxyError>,
    error_class: Option<crate::retry::ErrorClass>,
) -> bool {
    match result {
        Err(error) if error.refused_before_handoff() => false,
        _ => error_class.is_none_or(crate::retry::request_reached_wire),
    }
}

/// The authorization bound for a native gRPC response-header wait
/// (GHSA-xcg4-wj3x-gjj2).
///
/// Bounded only for an authenticated request whose authorization lifetime
/// expires no later than the wait's own protocol bound (`phase_at`: the client
/// RPC deadline or the operator read bound). Composed from absolute instants,
/// so a wait that is not observed until after both instants have passed still
/// keeps the attribution of the bound that was actually earlier. Otherwise
/// unbounded, which leaves the wait to its existing protocol shapes.
#[inline]
pub(crate) fn grpc_header_wait_authorization_bound(
    auth: Option<&crate::proxy::RequestAuthLifetimePlan>,
    phase_at: Option<tokio::time::Instant>,
) -> crate::proxy::DispatchPhaseBound {
    let bound = super::compose_dispatch_phase_auth_bound(phase_at, auth);
    if bound.authorization_wins {
        return bound;
    }
    crate::proxy::DispatchPhaseBound {
        at: None,
        authorization_wins: false,
    }
}

/// Hold a native gRPC response-header wait to its authorization bound
/// (GHSA-xcg4-wj3x-gjj2). An expiry becomes the health-neutral
/// [`GrpcProxyError::AuthorizationExpired`], and the wait (and the request it
/// was carrying) is dropped. The adapter's flag distinguishes a wrapper that
/// has never polled the send from a request actually enqueued to the backend.
#[inline]
pub(crate) fn grpc_header_wait_under_authorization<F, T>(
    bound: crate::proxy::DispatchPhaseBound,
    auth: Option<&crate::proxy::RequestAuthLifetimePlan>,
    handed_to_backend: &AtomicBool,
    wait: F,
) -> impl std::future::Future<Output = Result<T, GrpcProxyError>>
where
    F: std::future::Future<Output = Result<T, GrpcProxyError>>,
{
    // The bound polled first on every wake: no handoff gate follows this
    // wait, so an exact-deadline tie must go to the bound.
    let bounded = crate::plugins::await_deadline_first(bound.at, wait);
    futures_util::FutureExt::map(bounded, move |bounded| {
        let expired = || {
            grpc_dispatch_authorization_expired(
                bound,
                auth,
                handed_to_backend.load(Ordering::Relaxed),
            )
        };
        match bounded {
            Ok(Err(_)) if bound.at.is_some_and(|at| tokio::time::Instant::now() >= at) => {
                Err(expired())
            }
            other => other.unwrap_or_else(|()| Err(expired())),
        }
    })
}

/// The streaming dispatch's own response-header bound as one absolute instant:
/// the client RPC deadline, or else the operator fallback timeout armed from
/// now, matching the wait's protocol shapes. Only an authenticated request
/// needs it, so an unauthenticated one pays no clock read.
fn streaming_header_wait_protocol_at(
    auth: Option<&crate::proxy::RequestAuthLifetimePlan>,
    grpc_deadline_at: Option<tokio::time::Instant>,
    effective_timeout_ms: Option<u64>,
) -> Option<tokio::time::Instant> {
    auth?;
    if grpc_deadline_at.is_some() {
        return grpc_deadline_at;
    }
    let timeout_ms = effective_timeout_ms?;
    tokio::time::Instant::now().checked_add(Duration::from_millis(timeout_ms))
}

/// Attribute a native gRPC dispatch phase whose composed bound was won by the
/// admitted request's authorization lifetime (GHSA-xcg4-wj3x-gjj2).
///
/// The termination is latched and counted exactly once for the request
/// through its shared latch. First writer wins, so an upload pump that fired
/// first keeps its classification. Out of line because it is a cold arm.
#[inline(never)]
fn grpc_dispatch_authorization_expired(
    bound: crate::proxy::DispatchPhaseBound,
    auth: Option<&crate::proxy::RequestAuthLifetimePlan>,
    handed_to_backend: bool,
) -> GrpcProxyError {
    // An authorization-won bound fires only once its plan has elapsed, so the
    // fallback is not reached in practice. If it were, it fails closed on the
    // plan's own class, and still counts the expiry exactly once.
    let termination =
        crate::proxy::dispatch_phase_authorization_expiry(bound, auth).or_else(|| {
            let (plan, family, latch) = auth?;
            latch.record_once(plan.termination, *family);
            Some(plan.termination)
        });
    match termination {
        Some(termination) => GrpcProxyError::AuthorizationExpired {
            termination,
            handed_to_backend,
        },
        // Without a plan, authorization cannot have won the composition.
        None => GrpcProxyError::ClientDeadlineExceeded(GrpcDeadlinePhase::ConnectionAcquisition),
    }
}

/// Shared dispatch for the streaming gRPC request entry points
/// ([`proxy_grpc_request_streaming`] over a hyper `Incoming`, and
/// [`proxy_grpc_request_streaming_channel`] over an mpsc channel). Takes a
/// pre-built `GrpcBody` — the only difference between the two paths is the body
/// source — plus the request `method`/`headers`, merges + strips headers,
/// applies the per-route Host override, sends to the gRPC pool with the
/// streaming-aware timeout, and returns the live streaming response. One core
/// keeps the two paths from drifting on header handling, timeout policy, or
/// size-overflow classification. `channel_reader_waiting` is the channel
/// producer's "waiting on the client" evidence (`None` for an `Incoming`
/// body, whose own flag is polled on the transport's task).
#[allow(clippy::too_many_arguments)]
async fn proxy_grpc_streaming_dispatch(
    method: hyper::Method,
    headers: hyper::HeaderMap,
    proxy_headers: GrpcStreamingRequestHeaders<'_>,
    grpc_body: GrpcBody,
    proxy: &Proxy,
    backend_url: &str,
    transport: &GrpcDispatchTransport<'_>,
    max_grpc_recv_size_bytes: usize,
    body_size_exceeded: Arc<AtomicBool>,
    grpc_deadline_at: Option<tokio::time::Instant>,
    held_frontend_upload: &mut Option<GrpcBody>,
    mut upload_pump: Option<crate::proxy::upload_pump::UploadPumpJoin>,
    body_write_timeout: Option<hyper::ext::Http2BodyWriteTimeout>,
    auth: Option<&crate::proxy::RequestAuthLifetimePlan>,
    channel_reader_waiting: Option<Arc<AtomicBool>>,
    framing_invalid: Option<Arc<GrpcRequestFramingSignal>>,
) -> Result<GrpcResponseKind, GrpcProxyError> {
    // Build headers: merge plugin/proxy headers on top of the inbound
    // request's headers, then run the gRPC-specific strip on the union.
    // The helper encapsulates the merge-then-strip ordering so this
    // path and `proxy_grpc_request_core` cannot drift, and so neither
    // can call the steps in the wrong order. See `proxy::headers` for
    // why merging FIRST is required and why `te: trailers` is
    // synthesised at the end. On the direct passthrough fast path, the
    // caller already constructed the sanitized outbound `HeaderMap`
    // directly from the wire view without materializing a `HashMap`.
    let mut headers = match proxy_headers {
        GrpcStreamingRequestHeaders::Materialized(proxy_headers) => {
            let mut headers = headers;
            let proxy_headers = transport.proxy_headers_for_dispatch(proxy_headers);
            merge_proxy_headers_and_strip_for_grpc(&mut headers, proxy_headers.as_ref());
            headers
        }
        GrpcStreamingRequestHeaders::Prebuilt(prebuilt) => {
            if !matches!(transport, GrpcDispatchTransport::Direct(_)) {
                *held_frontend_upload = Some(grpc_body);
                return Err(GrpcProxyError::Internal(
                    "prebuilt passthrough gRPC headers require direct transport".to_string(),
                ));
            }
            prebuilt.into_inner()
        }
    };

    // Bind the request line to the selected transport BEFORE the Host sync,
    // mirroring `proxy_grpc_request_core` (issue #3284). Direct parses
    // `backend_url` and applies a validated preserve rewrite so the URI
    // authority is already final; a mesh dispatch keeps its path/query and
    // presents the authority its peer routes on (pinned mesh service host
    // wins over preserve). A failure here is pre-dial, so retain the
    // unread frontend upload so the caller controls its termination relative to
    // the synthesized Trailers-Only response: response-body ownership on H2 and
    // post-HEADERS+FIN on H3 (#2057).
    let client_host_header = headers
        .get(hyper::header::HOST)
        .and_then(|value| value.to_str().ok());
    let resolved_uri =
        transport.resolve_backend_uri(backend_url, proxy.preserve_host_header, client_host_header);
    let uri = match resolved_uri {
        Ok(uri) => uri,
        Err(e) => {
            *held_frontend_upload = Some(grpc_body);
            return Err(e);
        }
    };

    // Apply per-route Host AFTER the strip, mirroring
    // `proxy_grpc_request_core` and the plain HTTP path in
    // `proxy::proxy_to_backend`. Without this, an H2 or H3 frontend that
    // synthesized `host` from `:authority` would forward the client's
    // external authority to the gRPC backend even when
    // `preserve_host_header == false`. (Host is not in the hop-by-hop
    // strip set, so order vs strip is safe — but Host MUST be applied
    // after the synthesise step so it's not accidentally targeted by a
    // future strip predicate change.)
    //
    // RFC 9113 §8.3.1: Host must equal the `:authority` Hyper derives from
    // this URI, including a non-default port. Authority was already resolved
    // by `resolve_backend_uri` (mesh-mTLS / HBONE / Direct preserve). Sync
    // Host from that URI and never rewrite it — a second preserve pass would
    // clobber a pinned mesh service authority and drop the mesh service port.
    crate::proxy::sync_outbound_h2_host_to_authority(&mut headers, &uri);

    // For the streaming path, send_request() covers both body upload and
    // response header wait. Unlike the buffered path (where body sends
    // instantly so backend_read_timeout_ms ≈ response wait), the streaming
    // timeout must account for upload time.
    //
    // When a gRPC deadline is set: it bounds the whole wait, upload included,
    // WITHOUT being capped by backend_read_timeout_ms there. The client's
    // deadline covers the entire RPC lifecycle including upload — capping the
    // upload phase would penalize large uploads that the client explicitly
    // budgeted time for. Once the upload has ended, though, the rest of the
    // wait is the backend's alone, so backend_read_timeout_ms bounds it from
    // that moment (`post_upload_read_timeout_ms`, issue #7810): a client
    // deadline never removes the operator's stall guard, as on the buffered
    // path, which takes the earlier of the two.
    //
    // When no gRPC deadline is set: fall back to backend_read_timeout_ms
    // as a safety net against indefinitely stalled backends. Slow uploads
    // without deadlines should be bounded.
    let operator_read_timeout_ms = streaming_operator_read_timeout_ms(proxy);
    let effective_timeout_ms = if grpc_deadline_at.is_none() {
        operator_read_timeout_ms
    } else {
        None
    };
    let post_upload_read_timeout_ms = if grpc_deadline_at.is_some() {
        operator_read_timeout_ms
    } else {
        None
    };

    // The admitted request's authorization lifetime, composed ONCE and BEFORE
    // sender acquisition with the client RPC deadline (GHSA-xcg4-wj3x-gjj2).
    let dispatch_bounds = GrpcDispatchBounds::compose(grpc_deadline_at, auth);

    // Acquire the backend sender BEFORE moving the frontend upload into the
    // outbound request. A connect/handshake failure (accept-then-RST) must
    // return the unread Incoming/Channel body so the caller owns termination:
    // H2 retains it with the response as defense-in-depth, while H3 must defer
    // channel drop/STOP_SENDING until after Trailers-Only HEADERS+FIN (#2057).
    // An expiry of the composed bound is pre-wire too, so it returns the body
    // the same way.
    let acquired = dispatch_bounds
        .acquire(auth, transport.get_sender(proxy))
        .await;
    let mut sender = match acquired {
        Ok(Ok(sender)) => sender,
        Ok(Err(e)) | Err(e) => {
            *held_frontend_upload = Some(grpc_body);
            return Err(e);
        }
    };
    // The nested-HBONE carrier this attempt rides, if pooled, so a pre-wire
    // failure can retire exactly it (issue #7180).
    let inner_carrier = sender.hbone_inner_carrier();

    // Remaining-budget rewrite AFTER acquisition, for the same reason as the
    // buffered path: a cold dial must not be re-added to the client's budget.
    if let Some(deadline) = grpc_deadline_at {
        apply_remaining_grpc_timeout_header(&mut headers, deadline);
    }

    // Fail closed BEFORE the handoff (GHSA-xcg4-wj3x-gjj2), and before the
    // unread frontend upload is moved into the outbound request, so a refusal
    // returns it to the caller like a failed acquisition (#2057). hyper
    // enqueues the request on its connection task as soon as `send_request` is
    // called. Everything between this gate and that call below is synchronous,
    // with nothing awaited in between, whether or not the dispatch adapter
    // defers the call to its first poll. A client RPC deadline or
    // authorization lifetime that elapsed while the sender was acquired is
    // therefore refused here, with nothing handed over.
    // Read when the response-header bound fires or the send fails; the body
    // itself moves into hyper's pipe below.
    let client_wait = grpc_body.unpumped_upload();
    // Latched by the upload's own termination (EOF, error, or hyper dropping
    // it), so the post-upload operator read bound can start then. Only a
    // client-deadline wait with an operator bound needs it.
    let mut grpc_body = grpc_body;
    let upload_end = post_upload_read_timeout_ms.and_then(|_| grpc_body.attach_upload_end_signal());
    let grpc_body = dispatch_bounds.admit_upload_handoff(auth, grpc_body, held_frontend_upload)?;
    let mut backend_req = Request::new(grpc_body);
    *backend_req.method_mut() = method;
    *backend_req.uri_mut() = uri;
    *backend_req.headers_mut() = headers;
    // `backend_write_timeout_ms` without a pump: hyper's HTTP/2 pipe runs it
    // while a ready chunk cannot be written, and resets the stream when it
    // fires (issue #5588). The clone reports whether it fired.
    if let Some(write_timeout) = body_write_timeout.as_ref() {
        backend_req.extensions_mut().insert(write_timeout.clone());
    }
    // The client RPC deadline also bounds the upload from hyper's own body
    // pipe (hyper patch 007), which outlives this future and, while it holds a
    // chunk the backend granted no window for, polls nothing the gateway owns.
    attach_grpc_upload_deadline(backend_req.extensions_mut(), grpc_deadline_at);

    // Authorization ownership was armed before pool acquisition, but a slow
    // connect is not backend-body write inactivity. Start the write watermark
    // only now that a sender exists and immediately before dispatch.
    if let Some(pump) = upload_pump.as_mut() {
        // No backend socket is bound: gRPC rides multiplexed HTTP/2 (and
        // mesh-mTLS owns its socket outside this dispatcher), so there is no
        // per-request post-EOS send-queue drain bound (issue #4411).
        pump.arm_write_watermark();
    }
    // The response-header wait is held to the authorization lifetime as well
    // (GHSA-xcg4-wj3x-gjj2) when the credential expires before the wait's own
    // client or operator bound.
    let header_phase_at =
        streaming_header_wait_protocol_at(auth, grpc_deadline_at, effective_timeout_ms);
    let header_auth_bound = grpc_header_wait_authorization_bound(auth, header_phase_at);
    let handed_to_backend = AtomicBool::new(false);
    let protocol_send_wait = async {
        // Gated above, before the upload was moved into `backend_req`.
        let send_fut = sender.send_request(backend_req, &handed_to_backend);
        let send_result = if let Some(deadline) = grpc_deadline_at {
            let bounded = send_with_post_upload_read_bound(
                send_fut,
                upload_end,
                post_upload_read_timeout_ms,
                deadline,
                |result| match result {
                    // The gateway's own upload terminals keep their shape in
                    // the error mapping below.
                    Err(GrpcDispatchSendError::Hyper(err)) => {
                        !body_size_exceeded.load(Ordering::Acquire)
                            && !body_write_timeout
                                .as_ref()
                                .is_some_and(hyper::ext::Http2BodyWriteTimeout::expired)
                            && !crate::proxy::upload_pump::hyper_send_error_ended_by_gateway_upload(
                                err,
                            )
                    }
                    Err(GrpcDispatchSendError::TrustWithdrawn) | Ok(_) => false,
                },
            );
            match tokio::time::timeout_at(deadline, bounded).await {
                Ok(Ok(result)) => result,
                Ok(Err(timeout_ms)) => {
                    warn_sampled!(
                        "gRPC: timeout ({}ms after the upload ended) waiting for streaming RPC response headers",
                        timeout_ms
                    );
                    return Err(GrpcProxyError::BackendTimeout {
                        kind: GrpcTimeoutKind::Read,
                        message: format!("gRPC streaming RPC timeout after {}ms", timeout_ms),
                    });
                }
                Err(_) => {
                    warn_sampled!(
                        "gRPC deadline exceeded waiting for streaming RPC response headers"
                    );
                    return Err(GrpcProxyError::ClientDeadlineExceeded(
                        GrpcDeadlinePhase::StreamingResponseHeaders,
                    ));
                }
            }
        } else if let Some(timeout_ms) = effective_timeout_ms {
            tokio::time::timeout(Duration::from_millis(timeout_ms), send_fut)
                .await
                .map_err(|_| {
                    warn_sampled!(
                        "gRPC: timeout ({}ms) waiting for streaming RPC completion",
                        timeout_ms
                    );
                    GrpcProxyError::BackendTimeout {
                        kind: GrpcTimeoutKind::Read,
                        message: format!("gRPC streaming RPC timeout after {}ms", timeout_ms),
                    }
                })?
        } else {
            send_fut.await
        };
        send_result.map_err(|e| {
            map_grpc_dispatch_send_error(e, |e| {
                if framing_invalid
                    .as_ref()
                    .is_some_and(|signal| signal.is_invalid())
                {
                    return GrpcProxyError::InvalidArgument(
                        "gRPC request body is not a valid sequence of gRPC frames".to_string(),
                    );
                }
                if body_size_exceeded.load(Ordering::Acquire) {
                    return GrpcProxyError::ResourceExhausted(format!(
                        "gRPC request payload size exceeds maximum of {} bytes",
                        max_grpc_recv_size_bytes
                    ));
                }
                // hyper's pipe reset the stream because the backend stopped
                // taking the upload: the same terminal as the pump's write
                // watermark below.
                if body_write_timeout
                    .as_ref()
                    .is_some_and(hyper::ext::Http2BodyWriteTimeout::expired)
                {
                    warn_sampled!(
                        watermark_ms = proxy.backend_write_timeout_ms,
                        write_bound = "h2_pipe",
                        "gRPC backend write watermark expired before response headers"
                    );
                    return grpc_backend_write_timeout_error(proxy.backend_write_timeout_ms);
                }
                // The upload's own RPC deadline (`GrpcBody::Streaming::
                // rpc_deadline`) resets the stream at the same instant the
                // header wait's `timeout_at` expires; whichever hyper reports
                // first, a failure at/after the deadline is that deadline, not
                // a backend fault.
                if client_deadline_owns_failure(grpc_deadline_at, tokio::time::Instant::now()) {
                    return GrpcProxyError::ClientDeadlineExceeded(
                        GrpcDeadlinePhase::StreamingResponseHeaders,
                    );
                }
                // Streaming / channel uploads are unreplayable — keep post-wire
                // classification even when hyper reports `is_canceled`, but still
                // drop the stale pooled sender so the next RPC dials fresh.
                if e.is_canceled() {
                    transport.invalidate_on_pre_wire_cancel(proxy, inner_carrier.as_ref());
                }
                // A send the request's own upload ended is logged once it is
                // attributed (`settle_client_ended_upload`).
                if !crate::proxy::upload_pump::hyper_send_error_ended_by_gateway_upload(&e) {
                    error!("gRPC backend request failed (streaming body): {}", e);
                }
                GrpcProxyError::backend_unavailable_with_source(
                    GrpcBackendUnavailableKind::BackendRequest,
                    format!("Backend request failed: {}", e),
                    e,
                )
            })
        })
    };
    let send_wait = grpc_header_wait_under_authorization(
        header_auth_bound,
        auth,
        &handed_to_backend,
        protocol_send_wait,
    );
    let response = match crate::proxy::await_upload_write_watermark_first(
        send_wait,
        upload_pump.as_mut(),
    )
    .await
    {
        // The operator read bound fired while hyper was waiting on the
        // client's own unfinished request stream: the client stalled, not
        // the backend. Settled as the neutral
        // client-side deadline terminal, never a backend
        // `DEADLINE_EXCEEDED` that trains the breaker and passive health.
        Ok(Err(GrpcProxyError::BackendTimeout {
            kind: GrpcTimeoutKind::Read,
            ..
        })) if match upload_pump.as_ref() {
            // A pumped upload: only the pump knows whether it is parked on
            // the client with the transport waiting. The body's own flag
            // can still read "waiting" after the pump queued another frame.
            // Unpumped: the transport's last poll found nothing and, for a
            // channel body, its producer is itself waiting on the client (a
            // frame it queued that hyper has not polled yet, or an upload it
            // has finished, is not a client stall).
            Some(pump) => pump.client_upload_stalled(),
            None => {
                client_wait
                    .as_ref()
                    .is_some_and(UnpumpedGrpcUpload::is_waiting)
                    && channel_reader_waiting
                        .as_ref()
                        .is_none_or(|reader| reader.load(Ordering::Acquire))
            }
        } =>
        {
            if let Some(pump) = upload_pump.take() {
                pump.cancel_and_join().await;
            }
            debug!(
                proxy_id = %proxy.id,
                "gRPC client had not finished its request stream when the response-header bound expired"
            );
            return Err(GrpcProxyError::ClientDeadlineExceeded(
                GrpcDeadlinePhase::StreamingResponseHeaders,
            ));
        }
        Ok(result) => result.map_err(|error| {
            settle_client_ended_upload(&proxy.id, error, upload_pump.as_ref(), client_wait.as_ref())
        })?,
        Err(()) => {
            if let Some(pump) = upload_pump.take() {
                pump.cancel_and_join().await;
            }
            if framing_invalid
                .as_ref()
                .is_some_and(|signal| signal.is_invalid())
            {
                return Err(GrpcProxyError::InvalidArgument(
                    "gRPC request body is not a valid sequence of gRPC frames".to_string(),
                ));
            }
            if body_size_exceeded.load(Ordering::Acquire) {
                return Err(GrpcProxyError::ResourceExhausted(format!(
                    "gRPC request payload size exceeds maximum of {} bytes",
                    max_grpc_recv_size_bytes
                )));
            }
            warn_sampled!(
                watermark_ms = proxy.backend_write_timeout_ms,
                write_bound = "upload_pump",
                "gRPC backend write watermark expired before response headers"
            );
            return Err(grpc_backend_write_timeout_error(
                proxy.backend_write_timeout_ms,
            ));
        }
    };

    // Check if the request body already exceeded the limit before response
    // headers arrived. If so, fail immediately with a clear error.
    if framing_invalid
        .as_ref()
        .is_some_and(|signal| signal.is_invalid())
    {
        return Err(GrpcProxyError::InvalidArgument(
            "gRPC request body is not a valid sequence of gRPC frames".to_string(),
        ));
    }
    if body_size_exceeded.load(Ordering::Acquire) {
        return Err(GrpcProxyError::ResourceExhausted(format!(
            "gRPC request payload size exceeds maximum of {} bytes",
            max_grpc_recv_size_bytes
        )));
    }

    // Return streaming response with the exceeded flag so the response body
    // consumer can detect late-arriving size violations (bidi/client-streaming
    // RPCs where request frames continue after response headers arrive).
    //
    // Strip hop-by-hop response headers per RFC 9110 §7.6.1 — see
    // `proxy::headers`. This is the always-streaming entry point (used
    // when there are no body plugins and no retry); without filtering
    // here, hop-by-hop response headers (`proxy-authenticate`,
    // `proxy-connection`, `te`, `trailer`, etc.) leak downstream past
    // the proxy boundary. Mirrors `proxy_grpc_request_core` so the two
    // gRPC response paths cannot drift.
    let status = response.status().as_u16();
    // Collect backend response headers through the shared collector that the
    // plain-HTTP path uses, instead of a bespoke `insert` loop that overwrote
    // duplicate names. Repeated `Set-Cookie` values are newline-joined (RFC 6265
    // — they MUST be emitted as separate header lines, never comma-folded), other
    // repeated headers are comma-folded, and both the canonical hop-by-hop set
    // (RFC 9110 §7.6.1) and any `Connection`-listed names are stripped.
    // `apply_response_headers()` in the consuming path later splits the
    // newline-joined `Set-Cookie` back into individual header lines. Reusing the
    // shared collector keeps the gRPC and generic paths from drifting and stops
    // duplicate response headers (e.g. multiple `Set-Cookie`) from collapsing to
    // a single value. Hyper rejects `Connection` on H2 frames (RFC 9113 §8.2.2),
    // so the Connection-listed strip is typically a no-op for valid gRPC backends
    // — present for defence in depth.
    let mut resp_headers = HashMap::new();
    let connection_listed = parse_connection_listed_headers(response.headers());
    super::collect_response_headers_generic(
        response.headers().keys_len(),
        response.headers().iter(),
        &mut resp_headers,
        &connection_listed,
    );
    Ok(GrpcResponseKind::Streaming(GrpcStreamingResponse {
        status,
        headers: resp_headers,
        body: response.into_body(),
        request_body_exceeded: if max_grpc_recv_size_bytes > 0 {
            Some(body_size_exceeded)
        } else {
            None
        },
        request_framing_invalid: framing_invalid,
        // The operator's per-frame idle bound applies beside any client
        // deadline (issue #7810); see `grpc_streaming_response_deadline`.
        response_read_timeout_ms: operator_read_timeout_ms.unwrap_or(0),
        grpc_deadline_at,
    }))
}

/// Attribute a failed streaming dispatch that the request's own upload ended.
///
/// hyper resets the backend stream when the request body fails, so a client
/// that abandons or breaks its upload surfaces here as a failed send. The
/// typed local reset proves the gateway's side ended the exchange, and the
/// upload's own evidence (its pump, or the body that read the client directly)
/// says whether the client's stream was why. Both are needed: a backend reset
/// that arrived first stays the backend's, and a body the gateway ended itself
/// (an authorization expiry, or the HTTP/3 bridge's channel, which attributes
/// its own reader's record) keeps its error.
#[cold]
#[inline(never)]
fn settle_client_ended_upload(
    proxy_id: &str,
    error: GrpcProxyError,
    upload_pump: Option<&crate::proxy::upload_pump::UploadPumpJoin>,
    unpumped: Option<&UnpumpedGrpcUpload>,
) -> GrpcProxyError {
    let GrpcProxyError::BackendUnavailable {
        kind: GrpcBackendUnavailableKind::BackendRequest,
        source: Some(source),
        ..
    } = &error
    else {
        return error;
    };
    if !crate::proxy::upload_pump::wrapped_send_error_ended_by_gateway_upload(&**source) {
        return error;
    }
    let fault = match upload_pump {
        Some(pump) => pump.published_terminal().1,
        None => unpumped.and_then(UnpumpedGrpcUpload::client_fault),
    };
    let Some(fault) = fault else {
        error!("gRPC backend request failed (streaming body): {}", error);
        return error;
    };
    let disconnected = fault == crate::proxy::upload_pump::ClientUploadFault::Disconnected;
    debug!(
        proxy_id = %proxy_id,
        client_disconnected = disconnected,
        "gRPC client upload failed before the backend response head"
    );
    GrpcProxyError::ClientUploadFailed { disconnected }
}

/// The gRPC status and fixed message for [`GrpcProxyError::ClientUploadFailed`]:
/// the shared client-abort terminal for a client that is gone, and the shared
/// malformed-upload refusal otherwise (issue #6772).
pub(crate) const fn client_upload_failure_terminal(disconnected: bool) -> (u32, &'static str) {
    if disconnected {
        (
            crate::proxy::client_abort::CLIENT_ABORT_GRPC_STATUS,
            crate::proxy::client_abort::CLIENT_ABORT_MESSAGE,
        )
    } else {
        (
            grpc_status::INVALID_ARGUMENT,
            crate::proxy::client_abort::MALFORMED_UPLOAD_GRPC_MESSAGE,
        )
    }
}

/// Await a streaming dispatch's response headers, bounded by the operator read
/// timeout once the request upload has ended (issue #7810).
///
/// Under a client RPC deadline the caller bounds the whole wait by that
/// deadline, upload included, so a large upload the client budgeted time for is
/// not cut at `backend_read_timeout_ms`. After the upload ends, the remaining
/// wait is on the backend alone: `read_timeout_ms` arms then, as it would for a
/// buffered request, so a long client deadline cannot hold a stalled backend
/// stream open. A bound that would land at or after `client_deadline` is not
/// armed, so the client deadline keeps its own terminal.
///
/// `Err(timeout_ms)` is the post-upload bound firing. A send outcome that
/// `backend_failure` accepts, observed at/after that bound but before its timer
/// fired (a lagged timer wheel), settles as the bound too (the issue #6976
/// cutoff rule), unless the client deadline has also passed and owns it.
/// `backend_failure` must reject the gateway's own typed terminals (a request
/// size or upload-write cutoff, a client abort) so they keep their shape.
pub(crate) async fn send_with_post_upload_read_bound<F, T>(
    send_fut: F,
    upload_end: Option<Arc<GrpcUploadEndSignal>>,
    read_timeout_ms: Option<u64>,
    client_deadline: tokio::time::Instant,
    backend_failure: impl FnOnce(&T) -> bool,
) -> Result<T, u64>
where
    F: std::future::Future<Output = T>,
{
    let (Some(upload_end), Some(read_timeout_ms)) = (upload_end, read_timeout_ms) else {
        return Ok(send_fut.await);
    };
    // Counted from the upload's own end, not from when this waiter observed
    // it; `None` while the upload is open or when it would land at or after
    // the client deadline.
    let read_at = || {
        upload_end
            .ended_at
            .get()?
            .checked_add(Duration::from_millis(read_timeout_ms))
            .filter(|read_at| *read_at < client_deadline)
    };
    tokio::pin!(send_fut);
    let observed = tokio::select! {
        biased;
        result = &mut send_fut => Some(result),
        () = upload_end.ended() => None,
    };
    let result = match observed {
        Some(result) => result,
        None => match read_at() {
            Some(read_at) => tokio::time::timeout_at(read_at, send_fut)
                .await
                .map_err(|_| read_timeout_ms)?,
            None => send_fut.await,
        },
    };
    let now = tokio::time::Instant::now();
    if now < client_deadline
        && read_at().is_some_and(|read_at| now >= read_at)
        && backend_failure(&result)
    {
        return Err(read_timeout_ms);
    }
    Ok(result)
}

/// Collect the incoming gRPC request body and split the `Request<Incoming>` into
/// its constituent parts for separate validation and dispatch.
///
/// This is used when plugins or retry replay require request body buffering for
/// gRPC proxies. The body bytes, method, and headers are returned so the caller
/// can run plugin hooks before dispatching via `proxy_grpc_request_core`.
///
/// The collect is charged against the buffered-request budget by the bytes it
/// retains, exactly like every other buffered client upload: a stalled upload
/// holds only what it has sent. The ceiling is `max_grpc_recv_size_bytes`
/// (`0` folds to the fail-closed buffered fallback). Over the ceiling the
/// upload is `RESOURCE_EXHAUSTED`; a budget refusal is the distinct
/// gateway-local `BufferCapacityExceeded`, answered before dispatch. The charge
/// is returned with the body so the caller can grow it over request-body
/// transforms and publish it with the dispatched bytes.
///
/// `auth` is the admitted stream's authorization-lifetime plan (issue #3815).
/// A buffered gRPC upload never reaches the streaming upload adapters, so this
/// collect is the only seam that can stop a continuously active client-streaming
/// RPC on a buffering route from outliving the credential that admitted it.
pub(crate) async fn collect_grpc_request_body(
    req: Request<Incoming>,
    max_grpc_recv_size_bytes: usize,
    request_body_read_timeout_ms: u64,
    grpc_deadline_at: Option<tokio::time::Instant>,
    auth: Option<&crate::proxy::RequestAuthLifetimePlan>,
) -> Result<GrpcCollectedRequestBody, GrpcRequestBodyCollectError> {
    use super::response_buffer_budget::{ChargedRequestCollector, buffered_request_body_ceiling};
    let (parts, body) = req.into_parts();
    // An HTTP/2 client's masked reset is a failed read, never a complete
    // request (issue #6022); see `body::H2EndStreamGated`.
    let require_end_stream = parts.version == hyper::Version::HTTP_2;
    let body = super::body::H2EndStreamGated::new(body, require_end_stream);
    let ceiling = buffered_request_body_ceiling(max_grpc_recv_size_bytes);
    let collected = collect_grpc_upload(
        body,
        ChargedRequestCollector::new(ceiling),
        ceiling,
        request_body_read_timeout_ms,
        grpc_deadline_at,
        auth,
    )
    .await?;
    Ok(GrpcCollectedRequestBody {
        method: parts.method,
        headers: parts.headers,
        body: collected.body,
        charge: collected.permit,
    })
}

/// The charged collect behind [`collect_grpc_request_body`], over any client
/// body: `collector` charges the buffered-request budget as the body is
/// retained, within `ceiling`.
pub(crate) async fn collect_grpc_upload<B>(
    body: B,
    collector: super::response_buffer_budget::ChargedRequestCollector,
    ceiling: usize,
    request_body_read_timeout_ms: u64,
    grpc_deadline_at: Option<tokio::time::Instant>,
    auth: Option<&crate::proxy::RequestAuthLifetimePlan>,
) -> Result<super::ChargedRequestCollect, GrpcRequestBodyCollectError>
where
    B: http_body::Body<Data = Bytes, Error = super::body::BoxError>,
{
    use super::ChargedRequestCollectError;
    let collected = super::collect_request_body_under_authorization(
        super::collect_charged_request_body(body, collector),
        grpc_deadline_at,
        request_body_read_timeout_ms,
        auth,
    )
    .await
    .map_err(map_authorized_upload_wait_error)?;
    match collected {
        Ok(collected) => Ok(collected),
        Err(ChargedRequestCollectError::TooLarge) => {
            let message = format!("gRPC request payload size exceeds maximum of {ceiling} bytes");
            Err(GrpcRequestBodyCollectError::ResourceExhausted(message))
        }
        Err(ChargedRequestCollectError::BufferCapacityExceeded) => {
            Err(GrpcRequestBodyCollectError::BufferCapacityExceeded)
        }
        Err(ChargedRequestCollectError::Body(e)) => {
            Err(grpc_request_body_client_disconnected(e.as_ref()))
        }
    }
}

/// A buffered native-gRPC upload and the buffered-request charge that covers
/// it.
pub(crate) struct GrpcCollectedRequestBody {
    pub(crate) method: hyper::Method,
    pub(crate) headers: hyper::HeaderMap,
    pub(crate) body: Vec<u8>,
    pub(crate) charge: super::response_buffer_budget::RequestBufferPermit,
}

/// [`collect_grpc_request_body`], published as charged [`Bytes`] for a caller
/// that runs no request-body transform: the charge is released when the last
/// dispatch or replay copy drops.
pub(crate) async fn collect_grpc_request_body_published(
    req: Request<Incoming>,
    max_grpc_recv_size_bytes: usize,
    request_body_read_timeout_ms: u64,
    grpc_deadline_at: Option<tokio::time::Instant>,
    auth: Option<&crate::proxy::RequestAuthLifetimePlan>,
) -> Result<(hyper::Method, hyper::HeaderMap, Bytes), GrpcRequestBodyCollectError> {
    let collected = collect_grpc_request_body(
        req,
        max_grpc_recv_size_bytes,
        request_body_read_timeout_ms,
        grpc_deadline_at,
        auth,
    )
    .await?;
    let Some(body) = collected.charge.into_charged_bytes(collected.body) else {
        return Err(GrpcRequestBodyCollectError::BufferCapacityExceeded);
    };
    Ok((collected.method, collected.headers, body))
}

/// A failed read of the client's buffered gRPC upload. Every such failure is
/// the client's: the frontend body yields only the client's own transport
/// errors and the END_STREAM gate's refusal of a masked reset (issue #6022).
/// Out of line: only a client that reset or dropped its upload reaches it.
#[cold]
#[inline(never)]
fn grpc_request_body_client_disconnected(
    error: &(dyn std::error::Error + Send + Sync + 'static),
) -> GrpcRequestBodyCollectError {
    debug!(error = %error, "Client disconnected while buffering a gRPC request body");
    GrpcRequestBodyCollectError::ClientDisconnected
}

/// Build the backend request body for a fully collected gRPC upload, arming the
/// gateway-owned backend write watermark when the operator configured one
/// (issue #4055).
///
/// A buffered native-gRPC request used to hand hyper one potentially
/// multi-megabyte DATA frame (plus, for a gRPC-Web request, one terminal
/// TRAILERS frame) and race only the response/read deadlines. An HTTP/2 backend
/// that accepts the stream and stops reading parks hyper's pipe in
/// `poll_capacity`, where no bound delivered THROUGH the body can be observed,
/// so the request ran on to whatever later deadline happened to be configured
/// instead of ending at `backend_write_timeout_ms`.
///
/// The pump fixes that with the same machinery the replayable HBONE / mesh-mTLS
/// / Unix dispatches use: the DATA becomes bounded refcounted `Bytes` views on a
/// capacity-1 bridge, so backpressure stays coupled to what the transport has
/// actually taken, and the validated terminal trailers frame still rides
/// strictly after the last DATA slice. The DATA size hint stays exact, so
/// `Content-Length` framing is unchanged.
///
/// The returned join is the dispatcher's race point: it must be retained
/// through the response-header wait (`await_upload_write_watermark_first`), or
/// the watermark stays invisible while hyper is parked on flow control. Its
/// timer is deliberately dormant at construction: call
/// `UploadPumpJoin::arm_write_watermark` only after backend sender acquisition
/// and immediately before `send_request`, so connect latency is not charged to
/// a per-direction write policy.
///
/// `backend_write_timeout_ms == 0` — and an upload with neither DATA nor
/// trailers — returns the previous direct variants with no task, channel, or
/// timer, and no join to retain.
pub(crate) fn buffered_grpc_request_body_with_write_watermark(
    body_bytes: Bytes,
    request_trailers: Option<hyper::HeaderMap>,
    write_timeout_ms: u64,
) -> (GrpcBody, Option<crate::proxy::upload_pump::UploadPumpJoin>) {
    let request_trailers = request_trailers.filter(|trailers| !trailers.is_empty());
    match crate::proxy::upload_pump::spawn_replayable_upload_pump_with_deferred_write(
        body_bytes,
        request_trailers,
        write_timeout_ms,
    ) {
        Ok((source, join)) => (GrpcBody::Pumped(source), Some(join)),
        Err((body_bytes, request_trailers)) => (
            match request_trailers {
                Some(trailers) => GrpcBody::BufferedWithTrailers {
                    data: Some(body_bytes),
                    trailers: Some(trailers),
                },
                None => GrpcBody::Buffered(Full::new(body_bytes)),
            },
            None,
        ),
    }
}

/// Core gRPC proxy logic shared by initial requests and retries.
///
/// When `stream_response` is true, returns `GrpcResponseKind::Streaming` with
/// the live `Incoming` body instead of buffering the full response. The caller
/// is responsible for ensuring this is only used when retries are not needed.
///
/// `request_trailers` carries validated end-of-stream request metadata that did
/// not arrive as HTTP/2 trailers — today, a gRPC-Web body trailer frame. It is
/// sent as a real TRAILERS frame after the buffered DATA, and it is passed to
/// every attempt because a retry replays the same complete request.
///
/// `auth` is the admitted request's authorization-lifetime plan
/// (GHSA-xcg4-wj3x-gjj2). It bounds the sender acquisition, the request
/// handoff, and the response-header wait, and every attempt (a retry included)
/// is held to the same absolute instant. `None` for an unauthenticated request
/// and for a caller that carries no plan, which leaves those phases exactly as
/// they were.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn proxy_grpc_request_core(
    method: hyper::Method,
    mut headers: hyper::HeaderMap,
    body_bytes: Bytes,
    request_trailers: Option<hyper::HeaderMap>,
    proxy: &Proxy,
    backend_url: &str,
    transport: &GrpcDispatchTransport<'_>,
    proxy_headers: &HashMap<String, String>,
    stream_response: bool,
    max_response_body_size_bytes: usize,
    grpc_deadline_at: Option<tokio::time::Instant>,
    auth: Option<&crate::proxy::RequestAuthLifetimePlan>,
) -> Result<GrpcResponseKind, GrpcProxyError> {
    // Build headers: merge plugin/proxy headers on top of the inbound
    // request's headers, then run the gRPC-specific strip on the union.
    // Mirrors `proxy_grpc_request_streaming` via the shared helper so
    // the two gRPC dispatch paths cannot drift on header handling. See
    // `proxy::headers` for the rationale.
    let proxy_headers = transport.proxy_headers_for_dispatch(proxy_headers);
    merge_proxy_headers_and_strip_for_grpc(&mut headers, proxy_headers.as_ref());

    // Bind the request line to the selected transport BEFORE the Host sync
    // below. Mesh dispatch presents the authority its peer routes on (a
    // pinned `mesh.mtls_authority_host` wins over preserve). Direct parses
    // `backend_url` and applies a validated preserve rewrite so the URI
    // authority is already final (issue #3284 / #4410).
    let client_host_header = headers
        .get(hyper::header::HOST)
        .and_then(|value| value.to_str().ok());
    let uri = transport.resolve_backend_uri(
        backend_url,
        proxy.preserve_host_header,
        client_host_header,
    )?;

    // Apply per-route Host AFTER the proxy_headers merge, mirroring the
    // plain HTTP path in `proxy::proxy_to_backend`. Without this, an H2 or
    // H3 frontend that synthesized `host` from `:authority` (see
    // `src/http3/server.rs` and `src/proxy/mod.rs`) would forward the
    // client's external authority to the gRPC backend even when
    // `preserve_host_header == false`. RFC 9113 §8.3.1 requires Host to
    // equal the `:authority` Hyper derives from this URI, including a
    // non-default port. Authority was already resolved by
    // `resolve_backend_uri`; sync Host from that URI and never rewrite it
    // — a second preserve pass would clobber a pinned mesh service
    // authority and drop the mesh service port.
    crate::proxy::sync_outbound_h2_host_to_authority(&mut headers, &uri);

    // Carry forward the receipt-anchored absolute deadline from
    // `prepare_request_deadline` (parsed before before_proxy plugins and
    // body awaits). Post-merge header mutations do not re-arm this budget;
    // before_proxy plugins cannot extend or re-anchor RPC time limits via
    // grpc-timeout. Two distinct timeout regimes:
    //  * client_grpc_deadline_at — a client-supplied absolute end-to-end
    //    deadline established once at request receipt (via
    //    `prepare_request_deadline`, independent of the `grpc_deadline`
    //    plugin). Pool acquisition consumes it together with the pool's own
    //    connect timeout. After acquisition, backend_read_timeout_ms may impose
    //    an earlier response ceiling, but it never acts as a connect timeout.
    //    The resulting response deadline bounds the header wait + body
    //    collection as ONE shared budget — otherwise a slow backend gets up to
    //    ~2x the client's stated deadline (the F11 bug this PR fixes).
    //    Retries and backoff consume the SAME Instant; the relative
    //    `grpc-timeout` header is rewritten to the remaining budget before
    //    each attempt and is never re-anchored from the original relative
    //    value at dispatch time.
    //  * per_phase_read_ms — the operator backend_read_timeout_ms safety net
    //    used when the client set no deadline. This is a PER-READ stall guard,
    //    not an RPC budget, so each phase (header wait, body collection) gets a
    //    FRESH full budget. Folding it into a single end-to-end budget would
    //    newly time out a large buffered response from a slow-but-progressing
    //    backend that previously succeeded, so the two phases stay independent —
    //    matching the long-standing operator semantics and the streaming path.
    let client_grpc_deadline_at = grpc_deadline_at;
    let per_phase_read_ms =
        if client_grpc_deadline_at.is_none() && proxy.backend_read_timeout_ms > 0 {
            Some(proxy.backend_read_timeout_ms)
        } else {
            None
        };

    // Per-frame idle read timeout for the STREAMING response body: the
    // operator's backend_read_timeout_ms, whether or not the client set an RPC
    // deadline (issue #7810), so a backend that streams headers then stalls
    // cannot pin the streaming guards until a client-chosen deadline or the
    // client disconnects. The client deadline still applies as the absolute
    // ceiling beside it. Unused on the buffered path. 0 = unbounded.
    let streaming_response_read_timeout_ms = streaming_operator_read_timeout_ms(proxy).unwrap_or(0);

    // The admitted request's authorization lifetime, composed ONCE and BEFORE
    // sender acquisition with the client deadline (GHSA-xcg4-wj3x-gjj2). The
    // acquisition and the handoff gate are both held to these absolute
    // instants, so a retry never re-arms them.
    let dispatch_bounds = GrpcDispatchBounds::compose(client_grpc_deadline_at, auth);

    // Pool acquisition is bounded by the end-to-end client deadline, the
    // admitted request's authorization lifetime, and the pool's own
    // backend_connect_timeout_ms. backend_read_timeout_ms starts only after a
    // sender exists; applying it here would turn a read-stall policy into an
    // unintended shorter connect timeout.
    let mut sender = dispatch_bounds
        .acquire(auth, transport.get_sender(proxy))
        .await??;
    // The nested-HBONE carrier this attempt rides, if pooled, so a pre-wire
    // failure can retire exactly it (issue #7180).
    let inner_carrier = sender.hbone_inner_carrier();

    // Rewrite the outbound `grpc-timeout` to the remaining budget AFTER pool
    // acquisition. Computing it before the dial would forward a value that
    // over-states the budget by however long the connect/handshake took (up to
    // `backend_connect_timeout_ms` on a cold pool, or the whole retry backoff
    // on a redial), which is the same re-arming class of error #2933 fixes,
    // just at a smaller scale. Every attempt still gets exactly one rewrite.
    if let Some(deadline) = client_grpc_deadline_at {
        apply_remaining_grpc_timeout_header(&mut headers, deadline);
    }

    // A validated end-of-stream metadata block (today: a gRPC-Web request
    // trailer frame the `grpc_web` plugin split off the body) is re-emitted as
    // a native HTTP/2 TRAILERS frame after the DATA. An empty map is treated as
    // "no trailers" so a stray empty block cannot cost the backend a frame.
    //
    // Install the write pump only AFTER sender acquisition. Its timer is also
    // explicitly armed immediately before dispatch below, so connection work
    // can never be misreported as backend-body write inactivity.
    let (grpc_request_body, mut upload_pump) = buffered_grpc_request_body_with_write_watermark(
        body_bytes,
        request_trailers,
        proxy.backend_write_timeout_ms,
    );
    let mut backend_req = Request::new(grpc_request_body);
    *backend_req.method_mut() = method;
    *backend_req.uri_mut() = uri;
    *backend_req.headers_mut() = headers;

    // A client deadline remains one absolute end-to-end ceiling. Layer the
    // operator read timeout over response processing only, after connection
    // acquisition, and keep the earlier source typed for accounting.
    let backend_read_deadline_at = if proxy.backend_read_timeout_ms > 0 {
        tokio::time::Instant::now()
            .checked_add(Duration::from_millis(proxy.backend_read_timeout_ms))
    } else {
        None
    };
    let response_deadline_at = match (client_grpc_deadline_at, backend_read_deadline_at) {
        (Some(client), Some(read)) => Some(client.min(read)),
        (Some(client), None) => Some(client),
        (None, _) => None,
    };
    let response_deadline_is_client = client_grpc_deadline_at
        .is_some_and(|client| response_deadline_at.is_some_and(|effective| client <= effective));
    let response_deadline_ms = response_deadline_at.map(|deadline| {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        crate::plugins::grpc_deadline::duration_millis_ceil_saturating(remaining).unwrap_or(1)
    });
    if let Some(pump) = upload_pump.as_mut() {
        // No backend socket is bound: gRPC rides multiplexed HTTP/2 (and
        // mesh-mTLS owns its socket outside this dispatcher), so there is no
        // per-request post-EOS send-queue drain bound (issue #4411).
        pump.arm_write_watermark();
    }
    let map_send_err = |e: GrpcDispatchSendError| {
        map_grpc_dispatch_send_error(e, |e| {
            // `hyper::Error::is_canceled()` is a wire-boundary proof, not a
            // statement about the body carrier: every `Kind::Canceled`
            // producer in the vendored hyper fires before the request is handed
            // to the h2 layer (patch 014 keeps that true for a request that
            // waits in h2 for a stream slot), and a request that reached h2
            // surfaces as `Kind::Http2` instead. Slicing the SAME fully collected buffer
            // across a capacity-1 bridge (issue #4055) does not move that
            // boundary, and the caller still owns the buffered `Bytes` it
            // cloned into this attempt, so a redial replays the identical
            // request. Classify pre-wire and drop the stale pooled sender for
            // the next attempt / RPC. Only genuinely unreplayable
            // streaming/channel uploads keep `BackendRequest` — see
            // `proxy_grpc_request_streaming`.
            let protocol_nack = crate::retry::error_chain_is_protocol_nack(&e);
            if e.is_canceled() || protocol_nack {
                transport.invalidate_on_pre_wire_cancel(proxy, inner_carrier.as_ref());
            }
            // A failure at/after the shared response deadline is that deadline,
            // settled exactly as its `timeout_at` arm below, whichever of hyper
            // and the timer reports first (issues #6022, #6976): the client's
            // `DEADLINE_EXCEEDED`, or an earlier operator read bound's
            // `BackendTimeout`.
            if client_deadline_owns_failure(response_deadline_at, tokio::time::Instant::now()) {
                return if response_deadline_is_client {
                    GrpcProxyError::ClientDeadlineExceeded(GrpcDeadlinePhase::ResponseHeaders)
                } else {
                    GrpcProxyError::BackendTimeout {
                        kind: GrpcTimeoutKind::Read,
                        message: format!(
                            "Read timeout after {}ms (end-to-end)",
                            response_deadline_ms.unwrap_or(1)
                        ),
                    }
                };
            }
            error!(
                transport = transport.label(),
                error = %e,
                "gRPC: backend request failed"
            );
            if e.is_timeout() {
                GrpcProxyError::BackendTimeout {
                    kind: GrpcTimeoutKind::Read,
                    message: format!("Backend timeout: {}", e),
                }
            } else {
                let kind = if protocol_nack {
                    GrpcBackendUnavailableKind::ProtocolNack
                } else if e.is_canceled() {
                    GrpcBackendUnavailableKind::DispatchCanceled
                } else {
                    GrpcBackendUnavailableKind::BackendRequest
                };
                GrpcProxyError::backend_unavailable_with_source(
                    kind,
                    format!("Backend error: {}", e),
                    e,
                )
            }
        })
    };
    // When a client deadline exists, compute ONE absolute effective response
    // deadline shared via timeout_at by both the header wait here and the body
    // collection below. The operator fallback (`per_phase_read_ms`) instead
    // arms a fresh per-phase timer in each phase when no client deadline exists,
    // preserving the prior per-read stall-guard semantics.
    let shared_response_deadline =
        response_deadline_at.map(|deadline| (response_deadline_ms.unwrap_or(1), deadline));
    // The response-header wait is held to the authorization lifetime as well
    // (GHSA-xcg4-wj3x-gjj2) when the credential expires before the wait's own
    // bound: the shared response deadline, or else the operator per-phase read
    // timeout, which arms now.
    let header_phase_at = response_deadline_at.or(backend_read_deadline_at);
    let header_auth_bound = grpc_header_wait_authorization_bound(auth, header_phase_at);
    // Every header-wait shape below is raced against the pump's write
    // watermark, not just one of them: the pump terminates the transport BODY
    // on expiry, and hyper's HTTP/2 pipe is parked in `poll_capacity` — polling
    // nothing — exactly when a backend accepts and stops reading. Without the
    // race, a configured `backend_write_timeout_ms` would keep surfacing as the
    // later client deadline or `backend_read_timeout_ms` (issue #4055).
    let handed_to_backend = AtomicBool::new(false);
    let protocol_header_wait = async {
        // Fail closed BEFORE the handoff (GHSA-xcg4-wj3x-gjj2). hyper enqueues
        // the request on its connection task as soon as `send_request` is
        // called, so the gate runs first and the send future is built only
        // after it, with nothing awaited in between, whether or not the
        // dispatch adapter defers the call to its first poll. A client
        // deadline or authorization lifetime that elapsed while the sender was
        // acquired is therefore refused here, with nothing handed over.
        dispatch_bounds.admit_handoff(auth)?;
        let send_fut = sender.send_request(backend_req, &handed_to_backend);
        if let Some((timeout_ms, deadline)) = shared_response_deadline {
            tokio::time::timeout_at(deadline, send_fut)
                .await
                .map_err(|_| {
                    if response_deadline_is_client {
                        warn_sampled!(
                            "gRPC client deadline exceeded waiting for backend response headers"
                        );
                        GrpcProxyError::ClientDeadlineExceeded(GrpcDeadlinePhase::ResponseHeaders)
                    } else {
                        warn_sampled!(
                            "gRPC: read timeout ({}ms, end-to-end) waiting for backend response",
                            timeout_ms
                        );
                        GrpcProxyError::BackendTimeout {
                            kind: GrpcTimeoutKind::Read,
                            message: format!("Read timeout after {}ms (end-to-end)", timeout_ms),
                        }
                    }
                })?
                .map_err(map_send_err)
        } else if let Some(timeout_ms) = per_phase_read_ms {
            tokio::time::timeout(Duration::from_millis(timeout_ms), send_fut)
                .await
                .map_err(|_| {
                    warn_sampled!(
                        "gRPC: read timeout ({}ms) waiting for backend response",
                        timeout_ms
                    );
                    GrpcProxyError::BackendTimeout {
                        kind: GrpcTimeoutKind::Read,
                        message: format!("Read timeout after {}ms", timeout_ms),
                    }
                })?
                .map_err(map_send_err)
        } else {
            send_fut.await.map_err(map_send_err)
        }
    };
    let header_wait = grpc_header_wait_under_authorization(
        header_auth_bound,
        auth,
        &handed_to_backend,
        protocol_header_wait,
    );
    let response =
        match crate::proxy::await_upload_write_watermark_first(header_wait, upload_pump.as_mut())
            .await
        {
            Ok(result) => result?,
            Err(()) => {
                // Stop reading the collected buffer now rather than leaving the
                // task to notice when hyper eventually drops its source, then
                // surface the same typed backend-timeout family the streaming
                // gRPC dispatch uses so this classifies as `ReadWriteTimeout`.
                if let Some(pump) = upload_pump.take() {
                    pump.cancel_and_join().await;
                }
                warn_sampled!(
                    watermark_ms = proxy.backend_write_timeout_ms,
                    write_bound = "upload_pump",
                    "gRPC buffered backend write watermark expired before response headers"
                );
                return Err(grpc_backend_write_timeout_error(
                    proxy.backend_write_timeout_ms,
                ));
            }
        };

    // Extract response status and headers through the shared collector the
    // plain-HTTP path uses, instead of a bespoke `insert` loop that overwrote
    // duplicate names. Repeated `Set-Cookie` values are newline-joined (RFC 6265
    // — emitted as separate header lines, never comma-folded), other repeated
    // headers are comma-folded, and both the canonical hop-by-hop set (RFC 9110
    // §7.6.1) and any `Connection`-listed names are stripped.
    // `apply_response_headers()` later splits the newline-joined `Set-Cookie`
    // back into individual lines. Reusing the shared collector keeps the two
    // gRPC paths and the generic path from drifting and stops duplicate response
    // headers from collapsing to a single value.
    let status = response.status().as_u16();
    let mut resp_headers = HashMap::new();
    let connection_listed = parse_connection_listed_headers(response.headers());
    super::collect_response_headers_generic(
        response.headers().keys_len(),
        response.headers().iter(),
        &mut resp_headers,
        &connection_listed,
    );

    // Streaming mode: return the live Incoming body without buffering.
    // The caller (mod.rs) wraps it in a `Coalescing<S>` body so hyper
    // forwards DATA frames and TRAILERS to the downstream client as they arrive.
    if stream_response {
        return Ok(GrpcResponseKind::Streaming(GrpcStreamingResponse {
            status,
            headers: resp_headers,
            body: response.into_body(),
            // Buffered request body: already collected, size-checked, and
            // message-counted before dispatch, so there is no late overflow to
            // report even while a pumped upload is still crossing the bridge.
            request_body_exceeded: None,
            request_framing_invalid: None,
            response_read_timeout_ms: streaming_response_read_timeout_ms,
            grpc_deadline_at: client_grpc_deadline_at,
        }));
    }

    // Buffered mode: collect body and extract trailers (also under read timeout).
    //
    // Pre-sizing: honour `content-length` exactly when present (backend
    // promised the size). When absent, start at 16 KiB — previously 256
    // bytes, which caused ~14 reallocations for a 5 MB response
    // (256 → 512 → 1 KiB → 2 KiB → ... → 8 MiB) and showed up as
    // userspace copy overhead on the HTTP/2 large-payload benchmark.
    // 16 KiB absorbs most small unary responses in a single allocation
    // and cuts the realloc chain from 14 to 9 for 5 MB responses.
    //
    // NOTE: the collected bytes are published as `GrpcResponse.body: Bytes`
    // whose owner also holds the budget permit, so collecting into a `Vec` and
    // moving it into that owner stays copy-free on the return path.
    // `Vec::with_capacity` uses the same amortised-doubling growth as
    // `BytesMut::put_slice`, so only the starting capacity matters for the
    // allocation count — which is the actual fix.
    //
    // This arm RETAINS the whole gRPC payload, so a `0` ("unlimited") ceiling is
    // folded to the fail-closed fallback and the retained bytes are charged
    // against the process-wide aggregate budget (GHSA-pwcm-6rh8-f2gh). The
    // charge is handed to the returned `Bytes` on success, so it survives for as
    // long as the payload is resident; on every failure path the reservation
    // simply drops and the blocks return.
    use crate::proxy::response_buffer_budget;
    let max_response_body_size_bytes =
        response_buffer_budget::buffered_response_body_ceiling(max_response_body_size_bytes);

    // The preallocation is resident memory the instant it is requested, so it
    // is charged BEFORE the allocation rather than after the first DATA frame.
    // Otherwise a flood of `content-length`-advertising responses that send no
    // data (or stall) could each hold up to
    // `MAX_GRPC_BUFFERED_PREALLOC_CAPACITY` completely uncharged. Growth past
    // the hint is charged as a delta against this same reservation, so a
    // preallocated response is never charged twice.
    let body_capacity = grpc_buffered_body_capacity_hint(response.headers());
    let mut body_bytes = response_buffer_budget::ChargedBodyCollector::with_preallocation(
        response_buffer_budget::BudgetRef::global(),
        max_response_body_size_bytes,
        body_capacity,
    )
    .map_err(|rejection| grpc_body_retain_error(rejection, max_response_body_size_bytes))?;
    let mut trailers = HashMap::new();

    let body_collection = async {
        let mut body = response.into_body();
        while let Some(frame_result) = body.frame().await {
            match frame_result {
                Ok(frame) => {
                    if let Some(data) = frame.data_ref() {
                        // The collector owns the ceiling check and the aggregate
                        // charge, and charges the growth target BEFORE
                        // allocating it, so a reallocation cannot leave capacity
                        // resident outside the budget (GHSA-pwcm-6rh8-f2gh).
                        if let Err(rejection) = body_bytes.append(data) {
                            return Err(grpc_body_retain_error(
                                rejection,
                                max_response_body_size_bytes,
                            ));
                        }
                    } else if let Ok(trailer_map) = frame.into_trailers() {
                        // Strip RFC 9110 §7.6.1 response-direction
                        // hop-by-hop names from gRPC trailers — same
                        // predicate used for response headers above.
                        // Without this, a misbehaving / malicious
                        // backend can leak `connection: close`,
                        // `proxy-authenticate`, `keep-alive`,
                        // `transfer-encoding`, `upgrade`, etc. to the
                        // downstream client through TRAILERS frames.
                        // gRPC encodes trailers as response headers in
                        // the trailers-only forward path further up the
                        // call stack (see `mod.rs` Buffered branch),
                        // which is exactly where the hop-by-hop
                        // distinction matters.
                        collect_buffered_grpc_trailers(&trailer_map, &mut trailers);
                    }
                }
                Err(e) => {
                    // Propagate instead of break: swallowing a mid-body frame
                    // error (backend RST_STREAM / GOAWAY / connection reset)
                    // would forward a silently truncated body as HTTP 200 with
                    // no grpc-status anywhere, and the caller would record a
                    // circuit-breaker/admission SUCCESS for a failed exchange.
                    // h2 trailers are the final frame, so an error here always
                    // means the response never completed. A failure at/after
                    // the shared response deadline is that deadline, settled
                    // as its `timeout_at` arm (issues #6022, #6976).
                    if client_deadline_owns_failure(
                        response_deadline_at,
                        tokio::time::Instant::now(),
                    ) {
                        return Err(if response_deadline_is_client {
                            GrpcProxyError::ClientDeadlineExceeded(GrpcDeadlinePhase::ResponseBody)
                        } else {
                            GrpcProxyError::BackendTimeout {
                                kind: GrpcTimeoutKind::Read,
                                message: format!(
                                    "Body read timeout after {}ms (end-to-end)",
                                    response_deadline_ms.unwrap_or(1)
                                ),
                            }
                        });
                    }
                    warn_sampled!("gRPC: error reading backend response frame: {}", e);
                    return Err(GrpcProxyError::backend_unavailable_with_source(
                        GrpcBackendUnavailableKind::ResponseBody,
                        format!("Error reading backend response body: {}", e),
                        e,
                    ));
                }
            }
        }
        Ok(())
    };

    // Collection has its own operator phase budget, but inherits the same
    // receipt-anchored authorization lifetime as acquisition and headers.
    let body_phase_at = response_deadline_at.or_else(|| {
        per_phase_read_ms.and_then(|millis| {
            tokio::time::Instant::now().checked_add(Duration::from_millis(millis))
        })
    });
    let body_auth_bound = grpc_header_wait_authorization_bound(auth, body_phase_at);
    let protocol_body_wait = async {
        if let Some((timeout_ms, deadline)) = shared_response_deadline {
            // Same effective deadline as the header wait above — when a client
            // deadline exists the header wait and body collection share one budget,
            // not two.
            tokio::time::timeout_at(deadline, body_collection)
                .await
                .map_err(|_| {
                    if response_deadline_is_client {
                        warn_sampled!(
                            "gRPC client deadline exceeded while collecting response body"
                        );
                        GrpcProxyError::ClientDeadlineExceeded(GrpcDeadlinePhase::ResponseBody)
                    } else {
                        warn_sampled!(
                            "gRPC: read timeout ({}ms, end-to-end) while collecting response body",
                            timeout_ms
                        );
                        GrpcProxyError::BackendTimeout {
                            kind: GrpcTimeoutKind::Read,
                            message: format!(
                                "Body read timeout after {}ms (end-to-end)",
                                timeout_ms
                            ),
                        }
                    }
                })?
        } else if let Some(timeout_ms) = per_phase_read_ms {
            // Operator fallback: a FRESH per-phase budget for body collection,
            // independent of the header wait — preserves the prior per-read stall
            // guard so a slow-but-progressing large buffered response is not newly
            // timed out by a shared end-to-end budget.
            tokio::time::timeout(Duration::from_millis(timeout_ms), body_collection)
                .await
                .map_err(|_| {
                    warn_sampled!(
                        "gRPC: read timeout ({}ms) while collecting response body",
                        timeout_ms
                    );
                    GrpcProxyError::BackendTimeout {
                        kind: GrpcTimeoutKind::Read,
                        message: format!("Body read timeout after {}ms", timeout_ms),
                    }
                })?
        } else {
            body_collection.await
        }
    };
    grpc_header_wait_under_authorization(
        body_auth_bound,
        auth,
        &handed_to_backend,
        protocol_body_wait,
    )
    .await?;

    // Hand the charge to the retained allocation. From here the permit is owned
    // by the `Bytes` (and by every cheap clone of it, exactly once), so it is
    // returned when the payload is actually dropped rather than when this
    // function returns. Publication is gated on the charge covering the buffer's
    // real CAPACITY, so bytes the budget does not bound are never forwarded.
    let Some(body) = body_bytes.into_charged_bytes() else {
        return Err(GrpcProxyError::ResponseBufferCapacity(
            response_buffer_budget::RESPONSE_BUFFER_OVERLOAD_GRPC_MESSAGE.to_string(),
        ));
    };
    Ok(GrpcResponseKind::Buffered(GrpcResponse {
        status,
        headers: resp_headers,
        body,
        trailers,
    }))
}

/// Map a retained-allocation refusal onto the buffered gRPC error shape.
///
/// A ceiling overrun stays `ResponseTooLarge` (a backend attribution), while an
/// exhausted aggregate budget stays `ResponseBufferCapacity`, which the caller
/// renders as the health-neutral `RESOURCE_EXHAUSTED` terminal
/// (GHSA-pwcm-6rh8-f2gh).
fn grpc_body_retain_error(
    rejection: crate::proxy::response_buffer_budget::RetainRejection,
    limit: usize,
) -> GrpcProxyError {
    use crate::proxy::response_buffer_budget::{self, RetainRejection};
    match rejection {
        RetainRejection::TooLarge => GrpcProxyError::ResponseTooLarge(format!(
            "gRPC response payload size exceeds maximum of {} bytes",
            limit
        )),
        RetainRejection::BudgetExhausted => GrpcProxyError::ResponseBufferCapacity(
            response_buffer_budget::RESPONSE_BUFFER_OVERLOAD_GRPC_MESSAGE.to_string(),
        ),
    }
}

/// Drain a backend `HeaderMap` of gRPC trailers into the buffered-response
/// `HashMap<String, String>` carried in [`GrpcResponse::trailers`], filtering
/// RFC 9110 §7.6.1 response-direction hop-by-hop names.
///
/// gRPC carries `grpc-status` / `grpc-message` / `grpc-status-details-bin` in
/// trailers, and the forward boundary in `mod.rs` emits them as true trailers
/// when a buffered response has a non-empty body. Empty-body responses still
/// use gRPC trailers-only encoding in initial headers. A misbehaving or
/// malicious backend that puts hop-by-hop directives like `connection:
/// close`, `proxy-authenticate`, `keep-alive`, `transfer-encoding`, or
/// `upgrade` in the trailer map would otherwise leak past the proxy
/// boundary, because the response-headers strip earlier in this function
/// only sees response *headers*, not trailers. Hyper's H2 trailer encoder
/// rejects some hop-by-hop names at the frame layer but
/// `proxy-authenticate`, `proxy-connection`, and `keep-alive` are not
/// blocked, so the proxy must filter them itself.
///
/// Mirrors the streaming-path filter in `proxy::body::StripHopByHopTrailers`
/// so both gRPC response paths apply the same predicate.
pub(crate) fn collect_buffered_grpc_trailers(
    trailer_map: &hyper::HeaderMap,
    out: &mut HashMap<String, String>,
) {
    for (k, v) in trailer_map {
        if is_backend_response_strip_header(k.as_str()) {
            continue;
        }
        if let Some(vs) = super::backend_response_field_value_str(k, v) {
            // Preserve gRPC duplicate metadata semantics: HeaderMap yields each
            // value separately, and the string-map representation joins them
            // with newlines (same convention as multi-value Set-Cookie) so the
            // gRPC-Web trailer-frame encoder can emit one `key: value\r\n` line
            // per occurrence.
            out.entry(k.as_str().to_string())
                .and_modify(|existing| {
                    existing.push('\n');
                    existing.push_str(vs);
                })
                .or_insert_with(|| vs.to_string());
        }
    }
}

/// Append one buffered string-map trailer entry onto a native wire `HeaderMap`.
///
/// [`collect_buffered_grpc_trailers`] joins duplicate metadata with LF.
/// `header_value_from_text` rejects embedded LF, so H2/H3 buffered emitters must
/// split and [`HeaderMap::append`] each occurrence. A CR-bearing field is
/// skipped entirely (matching gRPC-Web trailer-frame encoding) so injection
/// cannot create an additional logical trailer line from a single map value.
pub(crate) fn append_buffered_grpc_trailer_entry(
    trailers: &mut hyper::HeaderMap,
    name: &str,
    joined_value: &str,
) {
    let Ok(header_name) = hyper::header::HeaderName::from_bytes(name.as_bytes()) else {
        return;
    };
    if joined_value.contains('\r') {
        return;
    }
    for occurrence in joined_value.split('\n') {
        if let Ok(value) = crate::util::http_headers::header_value_from_text(occurrence) {
            trailers.append(header_name.clone(), value);
        }
    }
}

/// Build a native trailer `HeaderMap` from the buffered LF-joined string map.
pub(crate) fn buffered_grpc_trailers_to_header_map(
    map: &HashMap<String, String>,
) -> hyper::HeaderMap {
    let mut trailers = hyper::HeaderMap::new();
    for (name, value) in map {
        append_buffered_grpc_trailer_entry(&mut trailers, name, value);
    }
    trailers
}

/// Check if headers indicate a native gRPC request.
///
/// Delegates to the canonical [`super::backend_dispatch::is_native_grpc_content_type`]
/// classifier so the H1/H2 dispatch path and this helper can never diverge. The
/// shared helper works on raw bytes, so a malformed value such as
/// `application/grpc+\xff` classifies identically in both places, and we avoid a
/// per-request `to_str()` UTF-8 scan on the hot path.
pub fn is_grpc_content_type(headers: &hyper::HeaderMap) -> bool {
    headers
        .get(hyper::header::CONTENT_TYPE)
        .is_some_and(|v| super::backend_dispatch::is_native_grpc_content_type(v.as_bytes()))
}

/// Parse the `grpc-timeout` header value into milliseconds.
///
/// Format: `{value}{unit}` where unit is one of:
///   H (hours), M (minutes), S (seconds), m (milliseconds),
///   u (microseconds), n (nanoseconds)
///
/// Returns `None` if the header is absent, malformed, or the value is 0.
/// Per the gRPC spec, the timeout is a positive integer followed by a unit suffix.
pub fn parse_grpc_timeout_ms(headers: &hyper::HeaderMap) -> Option<u64> {
    parse_grpc_timeout_value(headers.get("grpc-timeout")?.to_str().ok()?)
}

/// Rewrite the outbound `grpc-timeout` header to the remaining budget of a
/// receipt-anchored absolute deadline.
///
/// Call once per backend attempt (including the first), as late as possible —
/// after the sender has been acquired — so the dial/handshake time is not
/// silently handed back to the backend. Retries must forward
/// the decremented remaining timeout rather than re-arming the client's
/// original relative value. Formatting (millisecond precision when it fits the
/// gRPC 8-digit wire limit, otherwise coarsened to seconds/minutes/hours) is
/// shared with the `grpc_deadline` plugin so the two cannot drift.
///
/// An already-expired deadline forwards the minimum legal value `1m` rather
/// than the invalid `0m`; the gateway's own `timeout_at` guards still terminate
/// the RPC, so this only avoids handing the backend a malformed header.
pub(crate) fn apply_remaining_grpc_timeout_header(
    headers: &mut hyper::HeaderMap,
    deadline: tokio::time::Instant,
) {
    let value = remaining_grpc_timeout_header_value(deadline);
    headers.insert("grpc-timeout", value);
}

/// Whether a backend failure observed at `now` is settled as the client RPC
/// deadline rather than charged to the backend (issue #6022).
///
/// This is a cutoff, not proof of what caused the failure: once the client's
/// deadline instant has passed, the deadline owns the attempt's outcome
/// (`DEADLINE_EXCEEDED`, health-neutral), exactly as if the gateway's own
/// timer had fired first. Without the clock read, accounting would depend on
/// whether the timer wheel or the failure was polled first. The case it exists
/// for is a backend enforcing the forwarded `grpc-timeout` (grpc-java resets
/// the stream with `CANCEL`): the gateway forwards the remaining budget,
/// rounded up to the millisecond and measured after sender acquisition
/// ([`apply_remaining_grpc_timeout_header`]), so that reset can only beat the
/// gateway's terminal when the gateway's timer fires late. Budgets beyond the
/// eight-digit millisecond wire limit are coarsened down to whole seconds or
/// larger units, where a backend may legitimately expire up to one unit early
/// and is then still charged. A failure observed before the deadline,
/// including an unexplained backend `CANCEL`, stays a backend failure. The
/// cost is that a fault generated just before the deadline but observed after
/// it, within the same scheduling lag, is not charged. `None` (no client
/// deadline) never claims a failure.
pub(crate) fn client_deadline_owns_failure(
    deadline: Option<tokio::time::Instant>,
    now: tokio::time::Instant,
) -> bool {
    deadline.is_some_and(|deadline| now >= deadline)
}

/// Build the wire value for the remaining portion of a receipt-anchored gRPC
/// deadline. Shared by native gRPC (`HeaderMap`) and pass-through gRPC-Web
/// (`reqwest::RequestBuilder`) so neither transport can re-arm the original
/// relative header on a later attempt.
pub(crate) fn remaining_grpc_timeout_header_value(
    deadline: tokio::time::Instant,
) -> hyper::header::HeaderValue {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    let ms = crate::plugins::grpc_deadline::duration_millis_ceil_saturating(remaining).unwrap_or(1);
    let timeout_val = crate::plugins::grpc_deadline::format_grpc_timeout_ms(ms.max(1));
    // The shared formatter only emits ASCII digits plus one unit letter, all
    // accepted by HeaderValue. Avoid unwrap/expect on the request path anyway;
    // the minimum legal gRPC timeout is a safe fail-closed fallback.
    crate::util::http_headers::header_value_from_text(&timeout_val)
        .unwrap_or_else(|_| hyper::header::HeaderValue::from_static("1m"))
}

/// Parse a raw `grpc-timeout` header value (e.g. `"100m"`, `"1S"`) into
/// milliseconds. Shared by [`parse_grpc_timeout_ms`] (hyper `HeaderMap` callers)
/// and the native-H3 gRPC path, whose headers are a `HashMap<String, String>`.
///
/// The grammar (at most 8 ASCII digits plus one ASCII unit letter) is owned by
/// [`crate::plugins::grpc_deadline::parse_grpc_timeout`], and the millisecond
/// projection by [`crate::plugins::grpc_deadline::duration_millis_ceil_saturating`],
/// so a route with and without the `grpc_deadline` plugin gives the same client
/// deadline the same budget (issue #7072). Sub-millisecond values round UP
/// (`1500u` is 2 ms), matching the forwarded-budget rule documented on
/// [`client_deadline_owns_failure`].
///
/// `None` means "absent or invalid", and the caller then applies the operator's
/// `backend_read_timeout_ms` fallback. A zero timeout (`0m`) is `None` too, so a
/// malformed or zero header can never become a present-but-unbounded deadline.
pub(crate) fn parse_grpc_timeout_value(val: &str) -> Option<u64> {
    crate::plugins::grpc_deadline::parse_grpc_timeout(val)
        .and_then(crate::plugins::grpc_deadline::duration_millis_ceil_saturating)
}

/// The operator's `backend_read_timeout_ms` stall guard for a streaming gRPC
/// dispatch (`None` when `0` disables it).
///
/// It never reads the request's `grpc-timeout` header (issue #7810). The
/// client's deadline is honored only through the typed absolute budget that
/// `prepare_request_deadline` anchors at receipt (`grpc_deadline_at`), which a
/// `grpc_deadline` policy can cap. A header the gateway did not accept as that
/// budget must not loosen the operator bound either: a repeated `grpc-timeout`
/// folds to an unparseable value, so no budget is set, yet `HeaderMap::get`
/// still returns the first raw line.
#[inline]
pub(crate) fn streaming_operator_read_timeout_ms(proxy: &Proxy) -> Option<u64> {
    (proxy.backend_read_timeout_ms > 0).then_some(proxy.backend_read_timeout_ms)
}

/// Timeout for the post-header upload guard used by HALF_OPEN streaming probes.
///
/// Unlike the end-to-end streaming RPC timeout, this guard only limits how long
/// a circuit-breaker probe slot can remain deferred after backend response
/// headers arrive while the client upload stays open. Cap client-supplied
/// `grpc-timeout` by `backend_read_timeout_ms` when configured so a remote
/// client cannot pin the single default HALF_OPEN probe slot for an
/// attacker-selected deadline.
pub(crate) fn streaming_post_header_upload_timeout_ms(
    headers: &hyper::HeaderMap,
    proxy: &Proxy,
) -> Option<u64> {
    match parse_grpc_timeout_ms(headers) {
        Some(grpc_ms) if proxy.backend_read_timeout_ms > 0 => {
            Some(grpc_ms.min(proxy.backend_read_timeout_ms))
        }
        Some(grpc_ms) => Some(grpc_ms),
        None if proxy.backend_read_timeout_ms > 0 => Some(proxy.backend_read_timeout_ms),
        None => None,
    }
}

/// Build the same post-plugin header view that [`proxy_grpc_request_streaming`]
/// uses, then derive the capped post-header upload guard timeout for HALF_OPEN
/// streaming probes.
pub(crate) fn streaming_post_header_upload_timeout_ms_after_proxy_headers(
    request_headers: &hyper::HeaderMap,
    proxy_headers: &HashMap<String, String>,
    proxy: &Proxy,
) -> Option<u64> {
    let mut headers = request_headers.clone();
    merge_proxy_headers_and_strip_for_grpc(&mut headers, proxy_headers);
    streaming_post_header_upload_timeout_ms(&headers, proxy)
}

#[cfg(test)]
mod tests {
    //! Inline tests for private internals of the gRPC proxy.

    // -----------------------------------------------------------------------
    // GRPC_POOL_KEY_BUF thread-local helper tests
    //
    // Mirrors the HTTP/2 pool-key tests in `http2_pool.rs`. The gRPC pool
    // uses the same thread-local `String` buffer strategy for zero-allocation
    // cache hits on the proxy hot path.
    // -----------------------------------------------------------------------

    use super::*;
    use crate::config::types::{
        AuthMode, BackendScheme, BackendTlsConfig, DispatchKind, ResponseBodyMode,
    };
    use crate::time_compat::UtcTimestamp;

    /// A zero-limit re-sample timer that has already expired when it is first
    /// polled registers no wake-up. The driver must then ask for another poll
    /// itself, or it never samples again: the connection here never wakes its
    /// task, as an idle hyper connection does not. Inline because the timer
    /// hook is private.
    #[tokio::test]
    async fn zero_limit_resample_survives_a_timer_already_expired_at_its_first_poll() {
        struct IdleConnection {
            limit: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        }
        impl std::future::Future for IdleConnection {
            type Output = hyper::Result<()>;
            fn poll(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Self::Output> {
                std::task::Poll::Pending
            }
        }

        // A timer created now and first polled a second later has already
        // expired at its first poll. `probe` checks that premise; `stale` is
        // the first timer the driver gets. Every later one is an ordinary
        // pending timer, so the driver does not spin.
        tokio::time::pause();
        let probe = Box::pin(tokio::time::sleep(std::time::Duration::from_millis(1)));
        let mut stale = Some(Box::pin(tokio::time::sleep(
            std::time::Duration::from_millis(1),
        )));
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        assert!(
            futures_util::FutureExt::now_or_never(probe).is_some(),
            "a timer created before the clock advanced is ready at its first poll"
        );

        let limit = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let published = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX));
        let driver_limit = std::sync::Arc::clone(&limit);
        let driver_published = std::sync::Arc::clone(&published);
        let driver = tokio::spawn(async move {
            let mut conn = IdleConnection {
                limit: driver_limit,
            };
            let _ = drive_sampling_peer_max_streams_with(
                &mut conn,
                |conn| conn.limit.load(std::sync::atomic::Ordering::Relaxed),
                &driver_published,
                move || match stale.take() {
                    Some(timer) => timer,
                    None => Box::pin(tokio::time::sleep(std::time::Duration::from_secs(3600))),
                },
            )
            .await;
        });

        // The driver's first poll publishes the limit and is handed the
        // expired timer. Only the wake-up it then asks for gets it polled
        // again, to arm a timer that can actually fire.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(published.load(std::sync::atomic::Ordering::Relaxed), 0);

        // The limit rises. No request and no wake-up from the connection
        // arrives: the paused clock runs on to the driver's next timer, if
        // the driver armed one.
        limit.store(7, std::sync::atomic::Ordering::Relaxed);
        tokio::time::sleep(std::time::Duration::from_secs(7200)).await;
        assert_eq!(
            published.load(std::sync::atomic::Ordering::Relaxed),
            7,
            "an already-expired timer must still lead to another sample"
        );
        driver.abort();
    }

    #[test]
    fn terminal_grpc_status_prefers_trailers_and_preserves_ok() {
        let headers = HashMap::from([("grpc-status".to_string(), "14".to_string())]);
        let trailers = HashMap::from([("grpc-status".to_string(), "0".to_string())]);
        assert_eq!(grpc_status_from_maps(&trailers, &headers), Some(0));
        assert_eq!(
            grpc_admission_status_from_maps(&trailers, &headers, 200),
            200
        );

        let malformed = HashMap::from([("grpc-status".to_string(), "hostile".to_string())]);
        assert_eq!(
            grpc_status_from_maps(&malformed, &HashMap::new()),
            Some(u32::MAX)
        );
        assert_eq!(
            grpc_admission_status_from_maps(&malformed, &HashMap::new(), 200),
            500
        );
    }

    #[test]
    fn grpc_status_from_maps_uses_first_valid_lf_joined_occurrence() {
        // collect_buffered_grpc_trailers joins duplicate grpc-status with LF.
        // Prefer the first valid occurrence (matching gRPC-Web frame emit).
        let trailers = HashMap::from([("grpc-status".to_string(), "0\n14".to_string())]);
        assert_eq!(grpc_status_from_maps(&trailers, &HashMap::new()), Some(0));

        let trailers = HashMap::from([("grpc-status".to_string(), "hostile\n7".to_string())]);
        assert_eq!(grpc_status_from_maps(&trailers, &HashMap::new()), Some(7));

        // CR injection must not yield a success parse of a smuggled suffix.
        let trailers = HashMap::from([("grpc-status".to_string(), "0\r\n14".to_string())]);
        assert_eq!(
            grpc_status_from_maps(&trailers, &HashMap::new()),
            Some(u32::MAX)
        );
    }

    #[test]
    fn final_grpc_status_metadata_tracks_rewrites_and_missing_status() {
        let mut metadata = HashMap::from([
            ("grpc_status".to_string(), "14".to_string()),
            ("grpc_message".to_string(), "unavailable".to_string()),
        ]);
        let unchanged = HashMap::from([("grpc-status".to_string(), "14".to_string())]);
        refresh_grpc_status_metadata(&mut metadata, &unchanged, &HashMap::new());
        assert_eq!(
            metadata.get("grpc_message").map(String::as_str),
            Some("unavailable")
        );

        let rewritten = HashMap::from([("grpc-status".to_string(), "7".to_string())]);
        refresh_grpc_status_metadata(&mut metadata, &rewritten, &HashMap::new());
        assert_eq!(metadata.get("grpc_status").map(String::as_str), Some("7"));
        assert!(!metadata.contains_key("grpc_message"));

        refresh_grpc_status_metadata(&mut metadata, &HashMap::new(), &HashMap::new());
        assert_eq!(metadata.get("grpc_status").map(String::as_str), Some("2"));
    }

    /// Build a minimal `Proxy` for thread-local key tests. Uses HTTPS so the
    /// gRPC pool path is the realistic codepath (gRPC over TLS).
    fn grpc_pool_test_proxy() -> Proxy {
        let now = UtcTimestamp::now();
        Proxy {
            labels: Default::default(),
            id: "p-grpc".to_string(),
            namespace: crate::config::types::default_namespace(),
            name: None,
            hosts: vec![],
            listen_path: Some("/".to_string()),
            backend_scheme: Some(BackendScheme::Https),
            dispatch_kind: DispatchKind::from(BackendScheme::Https),
            backend_host: "grpc-backend.test".to_string(),
            backend_port: 443,
            backend_path: None,
            strip_listen_path: true,
            preserve_host_header: false,
            backend_connect_timeout_ms: 5_000,
            backend_read_timeout_ms: 30_000,
            backend_write_timeout_ms: 30_000,
            backend_tls_client_cert_path: None,
            backend_tls_client_key_path: None,
            backend_tls_verify_server_cert: true,
            backend_tls_server_ca_cert_path: None,
            resolved_tls: BackendTlsConfig::default_verify(),
            dispatch_port_overrides: None,
            dispatch_port_override_fallback: None,
            dns_override: None,
            dns_cache_ttl_seconds: None,
            auth_mode: AuthMode::Single,
            plugins: vec![],
            pool_idle_timeout_seconds: None,
            pool_enable_http_keep_alive: None,
            pool_enable_http2: None,
            pool_tcp_keepalive_seconds: None,
            pool_http2_keep_alive_interval_seconds: None,
            pool_http2_keep_alive_timeout_seconds: None,
            pool_http2_initial_stream_window_size: None,
            pool_http2_initial_connection_window_size: None,
            pool_http2_adaptive_window: None,
            pool_http2_max_frame_size: None,
            pool_http2_max_concurrent_streams: None,
            pool_http3_connections_per_backend: None,
            h2_upgrade_policy: None,
            pool_http1_max_pending_requests: None,
            upstream_id: None,
            upstream_subset: None,
            api_spec_id: None,
            circuit_breaker: None,
            retry: None,
            response_body_mode: ResponseBodyMode::default(),
            listen_port: None,
            frontend_tls: false,
            passthrough: false,
            udp_idle_timeout_seconds: 60,
            tcp_idle_timeout_seconds: Some(300),
            websocket_idle_timeout_seconds: None,
            websocket_permessage_deflate: Default::default(),
            allow_path_parameters: false,
            allowed_methods: None,
            allowed_ws_origins: vec![],
            udp_max_response_amplification_factor: None,
            stream_proxy_protocol: None,
            backend_proxy_protocol: None,
            stream_match: None,
            compiled_stream_match: None,
            created_at: now,
            updated_at: now,
            pending_limit_scope: None,
        }
    }

    #[test]
    fn grpc_pool_key_can_partition_on_svid_generation() {
        let proxy = grpc_pool_test_proxy();
        let key = grpc_pool_key_owned(&proxy, Some(23), &PoolConfig::default());

        assert!(
            key.ends_with("|svidg=23"),
            "workload SVID generation must be represented in the gRPC pool key: {key}"
        );
    }

    #[tokio::test]
    async fn grpc_manager_pool_key_uses_global_mtls_fallback() {
        let proxy = grpc_pool_test_proxy();
        let env_config = crate::config::EnvConfig {
            backend_tls_client_cert_path: Some("/global/grpc-client.pem".to_string()),
            backend_tls_client_key_path: Some("/global/grpc-client.key".to_string()),
            ..Default::default()
        };
        let pool = GrpcConnectionPool::new(
            PoolConfig::default(),
            env_config,
            DnsCache::new(DnsConfig::default()),
            None,
            Arc::new(Vec::new()),
        );

        let key = pool.with_pool_key(&proxy, None, |buf| buf.clone());

        assert!(
            key.contains("|/global/grpc-client.pem|/global/grpc-client.key|"),
            "runtime gRPC pool key must include global backend mTLS fallback: {key}"
        );
    }

    /// Issue #7810: under a client deadline the operator read bound starts
    /// only once the upload has ended, and never lands at or after the client
    /// deadline (which keeps its own terminal).
    #[tokio::test(start_paused = true)]
    async fn post_upload_read_bound_arms_only_after_the_upload_ends() {
        let far = tokio::time::Instant::now() + Duration::from_secs(3_600);

        // Upload still open: the bound never arms.
        let open = GrpcUploadEndSignal::new();
        let waited = tokio::time::timeout(
            Duration::from_secs(60),
            send_with_post_upload_read_bound(
                std::future::pending::<()>(),
                Some(Arc::clone(&open)),
                Some(100),
                far,
                |_| true,
            ),
        )
        .await;
        assert!(
            waited.is_err(),
            "an open upload keeps the client deadline alone"
        );

        // Upload ended (signal fired before the first poll, through the guard):
        // cut 100 ms after.
        let ended = GrpcUploadEndSignal::new();
        drop(UploadEndGuard::new(Arc::clone(&ended)));
        let started = tokio::time::Instant::now();
        let result = send_with_post_upload_read_bound(
            std::future::pending::<()>(),
            Some(ended),
            Some(100),
            far,
            |_| true,
        )
        .await;
        assert_eq!(result, Err(100));
        assert_eq!(started.elapsed(), Duration::from_millis(100));

        // A ready response wins.
        let ended = GrpcUploadEndSignal::new();
        drop(UploadEndGuard::new(Arc::clone(&ended)));
        let result = send_with_post_upload_read_bound(
            std::future::ready(7),
            Some(ended),
            Some(100),
            far,
            |_| true,
        )
        .await;
        assert_eq!(result, Ok(7));

        // A bound at/after the client deadline is not armed.
        let near = tokio::time::Instant::now() + Duration::from_millis(50);
        let ended = GrpcUploadEndSignal::new();
        drop(UploadEndGuard::new(Arc::clone(&ended)));
        let waited = tokio::time::timeout(
            Duration::from_secs(60),
            send_with_post_upload_read_bound(
                std::future::pending::<()>(),
                Some(ended),
                Some(100),
                near,
                |_| true,
            ),
        )
        .await;
        assert!(
            waited.is_err(),
            "the client deadline owns an earlier expiry"
        );

        // A send outcome that lands at the bound, before the timer's own arm is
        // polled (a lagged timer wheel), settles as the bound when the caller
        // calls it a backend failure (the issue #6976 cutoff rule); a success
        // at that instant, or one of the gateway's own terminals, keeps its
        // shape.
        for (outcome, backend, expected) in [
            (Err(()), true, Err(100)),
            (Ok(()), true, Ok(Ok(()))),
            (Err(()), false, Ok(Err(()))),
        ] {
            let ended = GrpcUploadEndSignal::new();
            drop(UploadEndGuard::new(Arc::clone(&ended)));
            let at = tokio::time::Instant::now() + Duration::from_millis(100);
            let send = std::future::poll_fn(move |_| {
                if tokio::time::Instant::now() >= at {
                    std::task::Poll::Ready(outcome)
                } else {
                    std::task::Poll::Pending
                }
            });
            let result = send_with_post_upload_read_bound(
                send,
                Some(ended),
                Some(100),
                far,
                |result: &Result<(), ()>| backend && result.is_err(),
            )
            .await;
            assert_eq!(result, expected, "outcome {outcome:?}, backend {backend}");
        }

        // The bound counts from the upload's own end, not from when the waiter
        // first observed it.
        let ended = GrpcUploadEndSignal::new();
        drop(UploadEndGuard::new(Arc::clone(&ended)));
        tokio::time::advance(Duration::from_millis(60)).await;
        let started = tokio::time::Instant::now();
        let result = send_with_post_upload_read_bound(
            std::future::pending::<()>(),
            Some(ended),
            Some(100),
            far,
            |_| true,
        )
        .await;
        assert_eq!(result, Err(100));
        assert_eq!(started.elapsed(), Duration::from_millis(40));
    }

    /// The signal chained onto a streaming body's upload observer fires from
    /// the body's `Drop` and still runs the observer it wrapped.
    #[tokio::test]
    async fn upload_end_signal_chains_the_existing_upload_observer() {
        struct Count(AtomicUsize);
        impl GrpcUploadTerminationObserver for Count {
            fn on_upload_terminated(&self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let (_tx, receiver) = tokio::sync::mpsc::channel(1);
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let observer: Arc<dyn GrpcUploadTerminationObserver> = count.clone();
        let mut body = GrpcBody::Channel {
            auth_deadline: None,
            grpc_deadline_at: None,
            receiver,
            bytes_seen: 0,
            max_bytes: 0,
            exceeded: Arc::new(AtomicBool::new(false)),
            cancelled: Arc::new(AtomicBool::new(false)),
            cancelled_terminal: false,
            forwarded_bytes: Arc::new(AtomicU64::new(0)),
            frontend_failure_relayed: None,
            upload_observer: Some(observer),
            grpc_messages: None,
            grpc_scanner: None,
            client_wait: Arc::new(AtomicBool::new(false)),
        };
        let signal = body.attach_upload_end_signal().expect("streaming body");
        drop(body);
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        tokio::time::timeout(Duration::from_secs(1), signal.ended())
            .await
            .expect("the upload-end signal fired on drop");
        assert!(
            GrpcBody::Buffered(Full::new(Bytes::new()))
                .attach_upload_end_signal()
                .is_none()
        );
    }

    #[test]
    fn streaming_operator_read_timeout_is_the_operator_bound_alone() {
        let mut proxy = grpc_pool_test_proxy();
        proxy.backend_read_timeout_ms = 250;
        assert_eq!(
            streaming_operator_read_timeout_ms(&proxy),
            Some(250),
            "the streaming stall guard is backend_read_timeout_ms, whatever grpc-timeout the request carries (#7810)"
        );
        proxy.backend_read_timeout_ms = 0;
        assert_eq!(streaming_operator_read_timeout_ms(&proxy), None);
    }

    #[test]
    fn streaming_post_header_upload_timeout_caps_post_plugin_grpc_timeout() {
        let mut proxy = grpc_pool_test_proxy();
        proxy.backend_read_timeout_ms = 250;
        let mut request_headers = hyper::HeaderMap::new();
        request_headers.insert(
            "grpc-timeout",
            hyper::header::HeaderValue::from_static("10S"),
        );
        let mut proxy_headers = HashMap::new();
        proxy_headers.insert("grpc-timeout".to_string(), "3S".to_string());

        assert_eq!(
            streaming_post_header_upload_timeout_ms_after_proxy_headers(
                &request_headers,
                &proxy_headers,
                &proxy,
            ),
            Some(250),
            "the HALF_OPEN probe upload guard must cap client-controlled grpc-timeout by backend_read_timeout_ms"
        );
    }

    #[test]
    fn streaming_post_header_upload_timeout_falls_back_to_backend_read_timeout() {
        let mut proxy = grpc_pool_test_proxy();
        proxy.backend_read_timeout_ms = 750;
        let request_headers = hyper::HeaderMap::new();
        let proxy_headers = HashMap::new();

        assert_eq!(
            streaming_post_header_upload_timeout_ms_after_proxy_headers(
                &request_headers,
                &proxy_headers,
                &proxy,
            ),
            Some(750),
        );
    }

    #[test]
    fn streaming_post_header_upload_timeout_disabled_read_timeout_is_opt_out() {
        // `backend_read_timeout_ms == 0` is an explicit operator opt-out of the
        // read timeout. With it disabled the guard cannot cap by it, so a client
        // `grpc-timeout` passes through uncapped, and with no client deadline at
        // all no guard is installed — the probe slot is then bounded only by the
        // RPC itself, matching the operator's "no read timeout" choice.
        let mut proxy = grpc_pool_test_proxy();
        proxy.backend_read_timeout_ms = 0;

        let mut request_headers = hyper::HeaderMap::new();
        request_headers.insert(
            "grpc-timeout",
            hyper::header::HeaderValue::from_static("3S"),
        );
        // The post-plugin materialized view must carry an unchanged client
        // `grpc-timeout`; an empty `proxy_headers` represents a plugin removal,
        // not passthrough of the pristine inbound header.
        let proxy_headers = HashMap::from([("grpc-timeout".to_string(), "3S".to_string())]);
        assert_eq!(
            streaming_post_header_upload_timeout_ms_after_proxy_headers(
                &request_headers,
                &proxy_headers,
                &proxy,
            ),
            Some(3_000),
            "with backend_read_timeout_ms == 0 the client grpc-timeout is not capped"
        );

        assert_eq!(
            streaming_post_header_upload_timeout_ms_after_proxy_headers(
                &hyper::HeaderMap::new(),
                &HashMap::new(),
                &proxy,
            ),
            None,
            "with backend_read_timeout_ms == 0 and no client deadline the guard is disabled (documented opt-out)"
        );
    }

    #[tokio::test]
    async fn force_drain_svid_generation_removes_rr_counter_keys() {
        let pool = GrpcConnectionPool::default();

        pool.rr_counters.insert(
            "backend|443|fields|svidg=23".to_string(),
            Arc::new(AtomicUsize::new(1)),
        );
        pool.rr_counters.insert(
            "backend|443|fields|svidg=24".to_string(),
            Arc::new(AtomicUsize::new(1)),
        );
        pool.rr_counters.insert(
            "backend|443|fields|svidg=static".to_string(),
            Arc::new(AtomicUsize::new(1)),
        );

        pool.force_drain_svid_generation(23);

        assert!(!pool.rr_counters.contains_key("backend|443|fields|svidg=23"));
        assert!(pool.rr_counters.contains_key("backend|443|fields|svidg=24"));
        assert!(
            pool.rr_counters
                .contains_key("backend|443|fields|svidg=static")
        );
    }

    /// Correctness: the thread-local helper must produce the same byte string
    /// as `grpc_pool_key_owned()`. If these ever diverge the gRPC pool would
    /// silently fragment (one allocation path inserts keys, the other looks
    /// them up -- a mismatch would never hit a cached connection).
    fn with_grpc_test_pool_key<R>(
        proxy: &Proxy,
        svid_generation: Option<u64>,
        f: impl FnOnce(&mut String) -> R,
    ) -> R {
        with_grpc_pool_key(
            proxy,
            &PoolConfig::default(),
            proxy.resolved_tls.client_cert_path.as_deref(),
            proxy.resolved_tls.client_key_path.as_deref(),
            svid_generation,
            f,
        )
    }

    #[test]
    fn with_grpc_pool_key_matches_grpc_pool_key_owned() {
        let proxy = grpc_pool_test_proxy();
        let owned = grpc_pool_key_owned(&proxy, None, &PoolConfig::default());
        let from_thread_local = with_grpc_test_pool_key(&proxy, None, |buf| buf.clone());
        assert_eq!(
            owned, from_thread_local,
            "thread-local key must equal grpc_pool_key_owned bytes — \
             divergence would split the cache"
        );
    }

    #[test]
    fn grpc_pool_key_distinguishes_backend_tls_sni_and_sans() {
        let mut p1 = grpc_pool_test_proxy();
        p1.resolved_tls.sni = Some("reviews.mesh.internal".to_string());
        p1.resolved_tls.san_allow_list = vec!["reviews.mesh.internal".to_string()];
        p1.resolved_tls.recompute_san_digest();
        let mut p2 = p1.clone();
        p2.resolved_tls.sni = Some("ratings.mesh.internal".to_string());

        assert_ne!(
            grpc_pool_key_owned(&p1, None, &PoolConfig::default()),
            grpc_pool_key_owned(&p2, None, &PoolConfig::default()),
            "backend TLS SNI must separate gRPC pool keys"
        );

        p2.resolved_tls.sni = p1.resolved_tls.sni.clone();
        p2.resolved_tls.san_allow_list = vec!["ratings.mesh.internal".to_string()];
        p2.resolved_tls.recompute_san_digest();
        assert_ne!(
            grpc_pool_key_owned(&p1, None, &PoolConfig::default()),
            grpc_pool_key_owned(&p2, None, &PoolConfig::default()),
            "backend TLS SAN allow-list must separate gRPC pool keys"
        );
    }

    /// Correctness across runs: a second `with_grpc_pool_key` invocation
    /// against the same `Proxy` must produce the identical key even after
    /// a different proxy with a longer host grows the buffer. Catches a
    /// future bug where stale buffer contents leak through if `clear()` is
    /// dropped from `write_grpc_pool_key`.
    #[test]
    fn with_grpc_pool_key_is_idempotent_after_buffer_growth() {
        let proxy = grpc_pool_test_proxy();
        let k1 = with_grpc_test_pool_key(&proxy, None, |buf| buf.clone());
        // Force the buffer to grow in between by running a different proxy
        // with a longer host through the helper.
        let mut other = grpc_pool_test_proxy();
        other.backend_host =
            "very-long-grpc-backend-hostname-that-grows-the-buffer.subdomain.example.com"
                .to_string();
        let _ = with_grpc_test_pool_key(&other, None, |buf| buf.clone());
        let k2 = with_grpc_test_pool_key(&proxy, None, |buf| buf.clone());
        assert_eq!(k1, k2, "same proxy must always yield the same key");
    }

    /// Reuse: repeated `with_grpc_pool_key` calls on the same thread must
    /// reuse the underlying heap buffer, not allocate a fresh one each call.
    /// We capture the heap pointer of the buffer's storage between
    /// invocations and assert it never moves once the capacity is large
    /// enough to hold the key. This is the load-bearing assertion for the
    /// CLAUDE.md "zero-allocation hot path" rule.
    #[test]
    fn with_grpc_pool_key_reuses_heap_buffer_across_calls() {
        let proxy = grpc_pool_test_proxy();

        // Prime the buffer once so the initial capacity is sized to hold
        // the key. The thread-local was constructed with capacity 128
        // (well above the typical key length), so this should not realloc.
        let (first_ptr, first_capacity) =
            with_grpc_test_pool_key(&proxy, None, |buf| (buf.as_ptr() as usize, buf.capacity()));
        assert!(
            first_capacity >= 128,
            "expected pre-sized capacity (>=128), got {first_capacity}"
        );

        // Run a tight loop and assert the heap pointer NEVER moves. If the
        // optimization regresses to per-call `String::with_capacity(...)`,
        // the pointer would change on every iteration.
        for i in 0..1024 {
            let (ptr, cap) = with_grpc_test_pool_key(&proxy, None, |buf| {
                (buf.as_ptr() as usize, buf.capacity())
            });
            assert_eq!(
                ptr, first_ptr,
                "iteration {i}: heap pointer changed (was {first_ptr:#x}, now {ptr:#x}) — \
                 thread-local buffer was reallocated, defeating the optimization"
            );
            assert_eq!(
                cap, first_capacity,
                "iteration {i}: capacity changed without a heap move — \
                 unexpected, would imply ZST or alias chicanery"
            );
        }
    }

    /// Phase-2 (post-await fallback) compatibility: the `debug_assert_eq!`
    /// in `get_sender`'s error path requires that re-running
    /// `write_grpc_pool_key` against the same proxy produces a buffer
    /// whose `len()` equals the `base_len` captured pre-await. If a future
    /// refactor adds non-deterministic content to the key (e.g. timestamps)
    /// the assertion would fire under -C debug-assertions=on.
    #[test]
    fn with_grpc_pool_key_base_len_is_stable() {
        let proxy = grpc_pool_test_proxy();
        let len1 = with_grpc_test_pool_key(&proxy, None, |buf| buf.len());
        let len2 = with_grpc_test_pool_key(&proxy, None, |buf| buf.len());
        assert_eq!(
            len1, len2,
            "base_len must be deterministic across calls — \
             the post-await fallback in get_sender relies on this"
        );
    }

    /// The buffered-response collector's starting capacity for a response with
    /// no `content-length` must not regress to the old 256-byte default: a
    /// 5 MB gRPC response would then grow through ~14 reallocations.
    #[test]
    fn grpc_buffered_default_capacity_is_not_tiny() {
        const _: () = assert!(DEFAULT_GRPC_BUFFERED_CAPACITY >= 16 * 1024);
        assert_eq!(
            grpc_buffered_body_capacity_hint(&hyper::HeaderMap::new()),
            DEFAULT_GRPC_BUFFERED_CAPACITY,
            "a response without content-length must preallocate the default capacity"
        );
    }

    /// F11: the buffered gRPC path must apply a CLIENT-SUPPLIED `grpc-timeout`
    /// as ONE end-to-end budget (a single shared `timeout_at` deadline spanning
    /// the header wait + body collection), while the OPERATOR
    /// `backend_read_timeout_ms` fallback keeps a FRESH per-phase
    /// `tokio::time::timeout` in each phase.
    ///
    /// Guarded structurally because the unit harness has no mock H2 backend to
    /// drive paused-clock timing.
    #[test]
    fn proxy_grpc_request_core_shares_one_client_deadline_but_per_phase_fallback() {
        let src = include_str!("grpc_proxy.rs");
        let fn_start = src
            .find("pub(crate) async fn proxy_grpc_request_core(")
            .expect("proxy_grpc_request_core signature not found");
        let tail = &src[fn_start..];
        let fn_end = tail
            .find("\n}\n")
            .expect("failed to locate end of proxy_grpc_request_core body");
        let body = &tail[..fn_end];

        // The caller-supplied typed deadline is the sole absolute budget.
        // Reconstructing from the relative header at dispatch would re-arm
        // a fresh full budget on every retry attempt.
        assert!(
            body.contains("let client_grpc_deadline_at = grpc_deadline_at;"),
            "the request-scoped typed deadline must be the sole absolute source"
        );
        assert!(
            body.contains("apply_remaining_grpc_timeout_header(&mut headers, deadline)"),
            "each attempt must forward a decremented remaining grpc-timeout, \
             measured after pool acquisition"
        );
        assert!(
            !body.contains("grpc_deadline_at.or_else(||"),
            "must not re-parse and re-anchor grpc-timeout at dispatch time"
        );
        // Pool acquisition is bounded by the client deadline composed with the
        // admitted request's authorization lifetime (GHSA-xcg4-wj3x-gjj2),
        // composed BEFORE the acquisition. The operator read timeout is not
        // part of it.
        let composed = body
            .find("GrpcDispatchBounds::compose(client_grpc_deadline_at, auth)")
            .expect("the acquisition bound must compose the client deadline and authorization");
        let bounded_acquisition = body
            .find(".acquire(auth, transport.get_sender(proxy))")
            .expect("pool acquisition must be awaited under the composed bound");
        assert!(
            composed < bounded_acquisition,
            "the authorization lifetime must be composed before the sender is acquired"
        );
        let sender_acquisition = body
            .find("let mut sender =")
            .expect("sender acquisition not found");
        let timeout_rewrite = body
            .find("apply_remaining_grpc_timeout_header(&mut headers, deadline)")
            .expect("remaining grpc-timeout rewrite not found");
        let backend_read_deadline = body
            .find("let backend_read_deadline_at =")
            .expect("backend read deadline not found");
        assert!(
            sender_acquisition < timeout_rewrite && timeout_rewrite < backend_read_deadline,
            "grpc-timeout must be rewritten after connection acquisition, and the \
             backend_read_timeout_ms budget must start afterward"
        );
        assert!(
            body.contains("let shared_response_deadline =")
                && body.contains("response_deadline_at.map(|deadline|"),
            "one effective response deadline must be shared by response phases"
        );
        let timeout_at = body.matches("tokio::time::timeout_at(").count();
        assert_eq!(
            timeout_at, 2,
            "header wait and body collection must consume the same response \
             deadline (pool acquisition uses the composed expiry-first bound); \
             found {timeout_at} timeout_at calls."
        );

        // Operator backend_read_timeout Instant add must stay overflow-guarded.
        assert!(
            body.contains("checked_add(Duration::from_millis(proxy.backend_read_timeout_ms)"),
            "backend_read_timeout_ms must use checked_add to avoid an Instant overflow panic"
        );

        // The operator `backend_read_timeout_ms` fallback must stay PER-PHASE:
        // a fresh `tokio::time::timeout` in BOTH the header-wait and
        // body-collection arms (two independent timers, not one shared budget).
        let per_phase = body
            .matches("tokio::time::timeout(Duration::from_millis(")
            .count();
        assert_eq!(
            per_phase, 2,
            "the operator backend_read_timeout_ms fallback must arm a FRESH \
             per-phase `tokio::time::timeout` in each phase (header wait + body \
             collection); found {per_phase}. Folding it into the shared \
             end-to-end deadline regresses slow-but-progressing buffered \
             responses."
        );
    }

    // ── collect_buffered_grpc_trailers ─────────────────────────────────────
    //
    // Buffered-path companion to `proxy::body::StripHopByHopTrailers` for the
    // streaming gRPC response path. Both must apply the identical RFC 9110
    // §7.6.1 response-direction strip predicate so a backend cannot leak
    // hop-by-hop names through TRAILERS regardless of which response mode
    // (`Buffered` vs `Streaming`) the proxy negotiated.

    #[test]
    fn collect_buffered_grpc_trailers_strips_hop_by_hop_names() {
        let mut trailer_map = hyper::HeaderMap::new();
        trailer_map.insert("grpc-status", "0".parse().unwrap());
        trailer_map.insert("grpc-message", "ok".parse().unwrap());
        // Hop-by-hop directives a misbehaving / malicious backend might emit:
        trailer_map.insert("connection", "close".parse().unwrap());
        trailer_map.insert(
            "proxy-authenticate",
            "Basic realm=internal".parse().unwrap(),
        );
        trailer_map.insert("keep-alive", "timeout=5".parse().unwrap());
        trailer_map.insert("transfer-encoding", "chunked".parse().unwrap());
        trailer_map.insert("upgrade", "h2c".parse().unwrap());
        trailer_map.insert("proxy-connection", "close".parse().unwrap());
        trailer_map.insert("te", "trailers".parse().unwrap());
        trailer_map.insert("trailer", "grpc-status".parse().unwrap());

        let mut out: HashMap<String, String> = HashMap::new();
        collect_buffered_grpc_trailers(&trailer_map, &mut out);

        assert_eq!(out.get("grpc-status").map(String::as_str), Some("0"));
        assert_eq!(out.get("grpc-message").map(String::as_str), Some("ok"));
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
                !out.contains_key(hop_by_hop),
                "buffered-path trailer `{hop_by_hop}` must be stripped — it \
                 would otherwise be merged into the gRPC trailers-only \
                 forward in mod.rs and leak past the proxy boundary",
            );
        }
    }

    #[test]
    fn collect_buffered_grpc_trailers_preserves_legitimate_grpc_and_custom_trailers() {
        let mut trailer_map = hyper::HeaderMap::new();
        trailer_map.insert("grpc-status", "0".parse().unwrap());
        trailer_map.insert("grpc-message", "ok".parse().unwrap());
        trailer_map.insert("grpc-status-details-bin", "abc==".parse().unwrap());
        trailer_map.insert("x-custom-trailer", "v".parse().unwrap());
        trailer_map.insert("x-trace-id", "abc-123".parse().unwrap());

        let mut out: HashMap<String, String> = HashMap::new();
        collect_buffered_grpc_trailers(&trailer_map, &mut out);

        assert_eq!(out.len(), 5);
        for name in [
            "grpc-status",
            "grpc-message",
            "grpc-status-details-bin",
            "x-custom-trailer",
            "x-trace-id",
        ] {
            assert!(
                out.contains_key(name),
                "legitimate gRPC trailer `{name}` must be preserved",
            );
        }
    }

    #[test]
    fn collect_buffered_grpc_trailers_preserves_duplicate_metadata() {
        let mut trailer_map = hyper::HeaderMap::new();
        trailer_map.insert("grpc-status", "0".parse().unwrap());
        trailer_map.insert("request-id", "first".parse().unwrap());
        trailer_map.append("request-id", "second".parse().unwrap());

        let mut out: HashMap<String, String> = HashMap::new();
        collect_buffered_grpc_trailers(&trailer_map, &mut out);

        assert_eq!(
            out.get("request-id").map(String::as_str),
            Some("first\nsecond"),
            "duplicate gRPC metadata must be newline-joined for trailer-frame encoding"
        );
    }

    #[test]
    fn buffered_native_emit_splits_lf_joined_duplicates_including_grpc_status() {
        // Native H2/H3 buffered emit must append each LF-separated occurrence;
        // header_value_from_text would otherwise drop the entire multi-value.
        let joined = HashMap::from([
            ("grpc-status".to_string(), "0\n14".to_string()),
            ("request-id".to_string(), "first\nsecond".to_string()),
        ]);
        let wire = buffered_grpc_trailers_to_header_map(&joined);

        let status: Vec<_> = wire
            .get_all("grpc-status")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(status, vec!["0", "14"]);

        let request_ids: Vec<_> = wire
            .get_all("request-id")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(request_ids, vec!["first", "second"]);

        // CR-bearing fields are skipped entirely (no partial injection).
        let hostile = HashMap::from([("x-meta".to_string(), "ok\r\ninjected".to_string())]);
        let wire = buffered_grpc_trailers_to_header_map(&hostile);
        assert!(wire.get("x-meta").is_none());
    }

    #[test]
    fn collect_buffered_grpc_trailers_keeps_utf8_and_skips_non_utf8_values() {
        // GHSA-j26x-88q2-wq5m: values that are valid UTF-8, obs-text
        // included, are preserved byte for byte
        // (`backend_response_field_value_str`). `x-bin-trailer` here is
        // invalid UTF-8, which the `HashMap<String, String>` representation
        // cannot carry, so it is dropped, counted, and reported by a
        // rate-limited warning that names the field and never the value.
        // Legitimate binary trailers (e.g. `grpc-status-details-bin`) are
        // base64-encoded by gRPC convention, so they are always ASCII.
        let mut trailer_map = hyper::HeaderMap::new();
        trailer_map.insert("grpc-status", "0".parse().unwrap());
        trailer_map.insert(
            "x-bin-trailer",
            http::HeaderValue::from_bytes(&[0x80, 0x81]).unwrap(),
        );
        trailer_map.insert(
            "x-detail",
            http::HeaderValue::from_bytes("détail".as_bytes()).unwrap(),
        );

        let mut out: HashMap<String, String> = HashMap::new();
        collect_buffered_grpc_trailers(&trailer_map, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out.get("grpc-status").map(String::as_str), Some("0"));
        assert_eq!(out.get("x-detail").map(String::as_str), Some("détail"));
        assert!(!out.contains_key("x-bin-trailer"));
    }

    #[test]
    fn grpc_response_header_collection_preserves_duplicate_set_cookie() {
        // Regression for the bug where the gRPC response-header copy used a
        // HashMap `insert` loop and collapsed duplicate header values — notably
        // multiple `Set-Cookie` — to the last value, breaking session
        // stickiness / auth flows. Both the streaming and buffered gRPC paths
        // now delegate to `collect_response_headers_generic`, matching the
        // plain-HTTP path: `Set-Cookie` is newline-joined (so the consuming
        // `apply_response_headers` re-emits separate header lines), other
        // duplicates are comma-folded, and hop-by-hop names are stripped. This
        // test exercises the collector exactly as the two gRPC paths now call it.
        let mut source = http::HeaderMap::new();
        source.append("set-cookie", http::HeaderValue::from_static("session=a"));
        source.append("set-cookie", http::HeaderValue::from_static("theme=dark"));
        source.append("x-multi", http::HeaderValue::from_static("1"));
        source.append("x-multi", http::HeaderValue::from_static("2"));
        // Response-direction hop-by-hop header — must be stripped.
        source.insert("keep-alive", http::HeaderValue::from_static("timeout=5"));

        let mut out: HashMap<String, String> = HashMap::new();
        let connection_listed = crate::proxy::headers::parse_connection_listed_headers(&source);
        crate::proxy::collect_response_headers_generic(
            source.keys_len(),
            source.iter(),
            &mut out,
            &connection_listed,
        );

        assert_eq!(
            out.get("set-cookie").map(String::as_str),
            Some("session=a\ntheme=dark"),
            "duplicate Set-Cookie must be newline-joined, not collapsed to the last value"
        );
        assert_eq!(
            out.get("x-multi").map(String::as_str),
            Some("1, 2"),
            "other duplicate response headers are comma-folded"
        );
        assert!(
            !out.contains_key("keep-alive"),
            "hop-by-hop response headers must be stripped"
        );
    }

    #[test]
    fn rehome_moves_hook_mutated_trailer_only_set_cookie_to_headers() {
        // Backend sent set-cookie only as a gRPC trailer ("a=1"); a response
        // hook appended a session cookie, so the post-reconcile wire trailer
        // ("a=1\nsession=x") differs from the captured original ("a=1"). The
        // strip loop already removed set-cookie from the initial headers
        // (issue #1638): it must be re-homed onto the headers so clients store
        // it, and must not also ride the wire trailer.
        let mut headers: HashMap<String, String> = HashMap::new();
        headers.insert("content-type".into(), "application/grpc".into());
        let mut trailers: HashMap<String, String> = HashMap::new();
        trailers.insert("grpc-status".into(), "0".into());
        trailers.insert("set-cookie".into(), "a=1\nsession=x".into());

        rehome_hook_mutated_trailer_set_cookie(&mut headers, &mut trailers, Some("a=1"));

        assert_eq!(
            headers.get("set-cookie").map(String::as_str),
            Some("a=1\nsession=x"),
            "hook-mutated trailer-only set-cookie must be re-homed onto the initial HEADERS",
        );
        assert!(
            !trailers.contains_key("set-cookie"),
            "the re-homed cookie must not also ride the wire trailer",
        );
        assert_eq!(
            trailers.get("grpc-status").map(String::as_str),
            Some("0"),
            "the terminal status trailer is untouched",
        );
    }

    #[test]
    fn rehome_leaves_untouched_backend_trailer_set_cookie_as_a_trailer() {
        // No hook touched the backend's trailer set-cookie (original == current
        // wire value), so the faithful split wire shape is preserved — issue
        // #1638 scopes the re-homing to hook-contributed values only.
        let mut headers: HashMap<String, String> = HashMap::new();
        let mut trailers: HashMap<String, String> = HashMap::new();
        trailers.insert("set-cookie".into(), "a=1".into());

        rehome_hook_mutated_trailer_set_cookie(&mut headers, &mut trailers, Some("a=1"));

        assert!(
            !headers.contains_key("set-cookie"),
            "an untouched backend trailer set-cookie is not re-homed",
        );
        assert_eq!(
            trailers.get("set-cookie").map(String::as_str),
            Some("a=1"),
            "an untouched backend trailer set-cookie keeps its wire shape",
        );
    }

    #[test]
    fn rehome_skips_header_shadowed_set_cookie() {
        // set-cookie already reaches the client as a real header (shadowed); its
        // faithful (sanitized) trailer copy is left alone and never duplicated
        // onto the header, even though the trailer value "changed".
        let mut headers: HashMap<String, String> = HashMap::new();
        headers.insert("set-cookie".into(), "h=1".into());
        let mut trailers: HashMap<String, String> = HashMap::new();
        trailers.insert("set-cookie".into(), "h=1".into());

        rehome_hook_mutated_trailer_set_cookie(&mut headers, &mut trailers, Some("t=1"));

        assert_eq!(
            headers.get("set-cookie").map(String::as_str),
            Some("h=1"),
            "an already-present header set-cookie must not be appended to",
        );
        assert_eq!(
            trailers.get("set-cookie").map(String::as_str),
            Some("h=1"),
            "the trailer copy is left untouched when set-cookie is already a header",
        );
    }

    #[test]
    fn rehome_is_noop_without_a_trailer_set_cookie() {
        let mut headers: HashMap<String, String> = HashMap::new();
        headers.insert("content-type".into(), "application/grpc".into());
        let mut trailers: HashMap<String, String> = HashMap::new();
        trailers.insert("grpc-status".into(), "0".into());

        rehome_hook_mutated_trailer_set_cookie(&mut headers, &mut trailers, None);

        assert!(!headers.contains_key("set-cookie"));
        assert!(!trailers.contains_key("set-cookie"));
        assert_eq!(trailers.len(), 1, "unrelated trailers are untouched");
    }
}
