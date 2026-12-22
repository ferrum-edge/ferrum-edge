//! HTTP/3 client connection pool for proxying to HTTP/3 backends.
//!
//! Uses `connections_per_backend` QUIC connections per target to distribute
//! frame processing across driver tasks (prevents CPU bottleneck on a single
//! QUIC connection). The pool key includes a connection index for sharding.
//!
//! TLS config is constructed lazily via closure to avoid cloning root cert
//! stores on every request. On connection failure, a fallback scan checks
//! other cached connection indices before creating a new connection.
//!
//! This pool is used by both the main hyper-based proxy path (`proxy/mod.rs`)
//! for H3 backend targets and the H3 frontend server (`http3/server.rs`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use bytes::Buf;
use futures_util::{FutureExt as _, StreamExt as _};
use http::Request;
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use quinn::crypto::rustls::QuicClientConfig;
use tracing::debug;

use crate::config::PoolConfig;
use crate::config::types::Proxy;
use crate::http3::stream_util::H3RequestBodyLength;
use crate::http3::upload_batch::{
    H3BackendData, H3UploadBatch, H3UploadProgress, may_join_batch, owned_request_data,
};
use crate::pool::{GenericPool, PoolCreateCaller, PoolManager};
use crate::proxy::client_abort::ProvenClientAbort;
use crate::proxy::headers::{
    is_backend_request_strip_header, is_backend_response_strip_header,
    parse_connection_listed_headers, sanitize_backend_request_trailers,
};
use crate::tls::backend::{
    BackendSvidGeneration, SvidGenerationMatcher, append_backend_tls_pool_key_fields,
    append_optional_pool_key_component, append_pool_key_component,
    backend_svid_generation_for_client_cert,
};

/// Construct a bounded per-request exchange without a heap allocation.
/// Connection setup keeps its separate boxed boundaries; exchanges retain
/// their original task, stream ownership, and cancellation guards.
///
/// The exchange is returned by value, so the caller copies its whole state
/// out of a temporary. The HTTP/1.1 and HTTP/2 dispatch path builds the same
/// kind of child in place (`construct_proxy_future_in` in `proxy/mod.rs`);
/// this factory has not been converted because the HTTP/3 exchange has not
/// been profiled. `bounded_inline_children_are_constructed_in_their_final_slot`
/// names it as the one remaining by-value factory.
#[inline(never)]
fn construct_h3_future<F: std::future::Future>(construct: impl FnOnce() -> F) -> F {
    construct()
}

/// Construct a concrete child outside the caller's construction/poll frame.
/// An async boxing trampoline would still retain the wide child inline. Keep
/// the same task and guards: dropping the returned pointer cancels the child.
#[inline(never)]
fn boxed_h3_future<F>(construct: impl FnOnce() -> F) -> std::pin::Pin<Box<F>>
where
    F: std::future::Future,
{
    Box::pin(construct())
}

/// Classify an HTTP/3 backend error into the shared `ErrorClass` taxonomy.
///
/// Walks the error source chain looking for recognizable `quinn::ConnectionError`
/// variants, and falls back to string heuristics for `h3::Error` wrappers and
/// anyhow chains. Without this, H3-specific errors previously landed in the
/// transaction log with no `error_class` because `classify_boxed_error` only
/// knew about reqwest/hyper patterns.
pub fn classify_http3_error(err: &(dyn std::error::Error + 'static)) -> crate::retry::ErrorClass {
    use crate::retry::ErrorClass;

    // Gateway-side `connectionPool.tcp.maxConnections` refusal. Decided BEFORE
    // any packet is sent, so it is a pre-wire, health-NEUTRAL refusal —
    // `BackendConnectionLimit` (`request_reached_wire == false`, and a
    // `client_side_no_backend_signal` class), matching the typed direct-H2
    // (`Http2PoolError::MaxConnectionsExceeded`), gRPC
    // (`GrpcBackendUnavailableKind::MaxConnections`) and HBONE
    // (`HbonePoolError::MaxConnectionsExceeded`) classes. Checked FIRST: the
    // message carries no quinn/io type and the substring fallback below would
    // otherwise land it in the `RequestError` catch-all, which is treated as
    // POST-wire (charging backend health for a gateway ceiling) — and this
    // class is excluded from `is_h3_transport_error_class`, so it never
    // downgrades the cached H3 capability either.
    if crate::backend_conn_limit::is_backend_connection_limit_error(err) {
        return ErrorClass::BackendConnectionLimit;
    }

    // Coalesced GenericPool create waiters receive `anyhow` wrapping
    // `SharedPoolCreateError`. Prefer the captured ErrorClass before the
    // quinn/io/substring walk so fan-out preserves creator classification.
    let mut shared_walk: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(node) = shared_walk {
        if let Some(shared) = node.downcast_ref::<crate::pool::SharedPoolCreateError>() {
            return shared.error_class();
        }
        shared_walk = node.source();
    }

    // A DnsCacheResolver egress-policy denial (a hostname that resolves — or
    // rebinds — to a blocked IP) surfaces here as a resolve error carrying the
    // typed `dns::EgressPolicyDenied` marker. Classify it as the non-retryable,
    // backend-health-neutral DispatchPolicyRejected before the typed/DNS walk
    // below maps it to DnsLookupError (which would be retried and charged to
    // backend health even though no backend was dialed). Never read from text:
    // a backend's QUIC CONNECTION_CLOSE reason or GOAWAY debug data is part of
    // the formatted chain (issue #7811).
    if crate::dns::error_chain_is_egress_policy_denial(err) {
        return ErrorClass::DispatchPolicyRejected;
    }

    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(node) = current {
        if let Some(pool_err) = node.downcast_ref::<H3PoolError>() {
            if pool_err.is_request_header_section_too_large() {
                return ErrorClass::RequestHeaderTooLarge;
            }
            if let Some(code) = pool_err.backend_stream_termination() {
                return h3_stream_termination_error_class(code);
            }
        }
        if let Some(open_failed) = node.downcast_ref::<H3RequestStreamOpenFailed>() {
            match open_failed.kind {
                H3RequestStreamOpenFailure::HeaderSectionTooLarge => {
                    return ErrorClass::RequestHeaderTooLarge;
                }
                H3RequestStreamOpenFailure::StreamTerminatedByBackend { code } => {
                    return h3_stream_termination_error_class(code);
                }
                H3RequestStreamOpenFailure::ConnectionUnusable => {}
            }
        }
        // The backend ended this one request stream. What that says is in the
        // error code, not in the text: `h3_` in the message would match the
        // protocol-error fallback below for every code.
        if let Some(terminated) = node.downcast_ref::<H3BackendStreamTerminated>() {
            return h3_stream_termination_error_class(terminated.code);
        }
        if node.is::<H3RequestTrailersTooLarge>() {
            return ErrorClass::RequestHeaderTooLarge;
        }
        if let Some(ce) = node.downcast_ref::<quinn::ConnectionError>() {
            return match ce {
                quinn::ConnectionError::TimedOut => ErrorClass::ConnectionTimeout,
                quinn::ConnectionError::Reset => ErrorClass::ConnectionReset,
                quinn::ConnectionError::ApplicationClosed(_)
                | quinn::ConnectionError::ConnectionClosed(_)
                | quinn::ConnectionError::LocallyClosed => ErrorClass::ConnectionClosed,
                quinn::ConnectionError::VersionMismatch
                | quinn::ConnectionError::TransportError(_) => ErrorClass::ProtocolError,
                quinn::ConnectionError::CidsExhausted => ErrorClass::ConnectionPoolError,
            };
        }
        if let Some(ce) = node.downcast_ref::<quinn::ConnectError>() {
            return match ce {
                quinn::ConnectError::EndpointStopping
                | quinn::ConnectError::CidsExhausted
                | quinn::ConnectError::NoDefaultClientConfig => ErrorClass::ConnectionPoolError,
                quinn::ConnectError::UnsupportedVersion => ErrorClass::ProtocolError,
                quinn::ConnectError::InvalidRemoteAddress(_)
                | quinn::ConnectError::InvalidServerName(_) => ErrorClass::DnsLookupError,
            };
        }
        if let Some(io) = node.downcast_ref::<std::io::Error>() {
            if matches!(io.raw_os_error(), Some(99) | Some(49) | Some(10049)) {
                return ErrorClass::PortExhaustion;
            }
            match io.kind() {
                std::io::ErrorKind::TimedOut => return ErrorClass::ConnectionTimeout,
                std::io::ErrorKind::ConnectionRefused => return ErrorClass::ConnectionRefused,
                std::io::ErrorKind::ConnectionReset => return ErrorClass::ConnectionReset,
                std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::UnexpectedEof => {
                    return ErrorClass::ConnectionClosed;
                }
                // Generic kinds (Other, etc.) commonly wrap QUIC/H3 typed
                // errors — keep walking the source chain so typed variants
                // and string heuristics can still classify them.
                _ => {}
            }
        }
        current = node.source();
    }

    // Fallback string heuristics for h3::Error and anyhow-wrapped errors that
    // don't expose a typed chain.
    let msg = err.to_string().to_ascii_lowercase();
    if crate::retry::is_port_exhaustion_message(&msg) {
        ErrorClass::PortExhaustion
    } else if msg.contains("dns") || msg.contains("resolve") {
        ErrorClass::DnsLookupError
    } else if msg.contains("tls") || msg.contains("certificate") || msg.contains("handshake") {
        ErrorClass::TlsError
    } else if msg.contains("timed out") || msg.contains("timeout") {
        if msg.contains("connect") {
            ErrorClass::ConnectionTimeout
        } else {
            ErrorClass::ReadWriteTimeout
        }
    } else if msg.contains("refused") {
        ErrorClass::ConnectionRefused
    // IMPORTANT: H3/QUIC stream-protocol markers must be checked BEFORE the
    // generic "reset" / "closed" substrings below. `RESET_STREAM` (an H3
    // frame that aborts a single stream, not the whole connection) contains
    // "reset", and `stream_closed` contains "closed" — classifying these as
    // `ConnectionReset` / `ConnectionClosed` would hide the fact that they
    // are protocol-level stream errors. Also do NOT use the bare substring
    // "stream" here — it would match "upstream" (as in "upstream target",
    // "upstream id") and mislabel load-balancer / backend-selection failures
    // as protocol errors. Keep the matches anchored to tokens h3/quinn
    // actually emit.
    } else if msg.contains("goaway")
        || msg.contains("protocol")
        || msg.contains("reset_stream")
        || msg.contains("stream reset")
        || msg.contains("stream id")
        || msg.contains("stream_id")
        || msg.contains("stream_closed")
        || msg.contains("stream closed")
        // h3 (0.0.8, 0.0.9) emits typed `LocalError::Application { code: H3_*, ... }`
        // variants on protocol violations (e.g. stream finished without
        // response headers after a GOAWAY) that render with an `H3_` prefix
        // in the message. Treat any `h3_` token as a protocol error so the
        // downgrade path fires for the full family of H3 protocol faults
        // (H3_FRAME_UNEXPECTED, H3_FRAME_ERROR, H3_GENERAL_PROTOCOL_ERROR,
        // etc.). `h3::` is kept for typed errors that render with the
        // fully-qualified Rust path.
        || msg.contains("stream finished")
        || msg.contains("h3::")
        || msg.contains("h3_")
        || msg.contains("quic")
    {
        ErrorClass::ProtocolError
    } else if msg.contains("reset") {
        ErrorClass::ConnectionReset
    } else if msg.contains("broken pipe")
        || msg.contains("closed")
        // h3 (0.0.8, 0.0.9) renders `ConnectionErrorIncoming::ApplicationClose` as
        // `"ApplicationClose"` (no trailing 'd') — doesn't match the
        // `"closed"` substring above, leaving these as RequestError and
        // bypassing the H3 capability-registry downgrade. The typed chain
        // doesn't help either: h3's error types don't implement `source()`
        // so we never reach the quinn::ConnectionError downcast. Match
        // the h3 spelling explicitly.
        || msg.contains("applicationclose")
    {
        ErrorClass::ConnectionClosed
    } else {
        ErrorClass::RequestError
    }
}

/// The error class of a request the backend ended by terminating its stream
/// with `code` before the response head.
///
/// - `H3_REQUEST_REJECTED`: the backend did no processing of the request, so it
///   is safe to send again (RFC 9114 §4.1.1). It is HTTP/3's `REFUSED_STREAM`
///   and has the class the native gRPC protocol NACK has,
///   [`ConnectionPoolError`](crate::retry::ErrorClass::ConnectionPoolError).
/// - `H3_NO_ERROR`, and any code HTTP/3 does not define: the backend is done
///   with the stream and reports no fault. RFC 9114 §8 makes an unknown code
///   equivalent to `H3_NO_ERROR`; a QUIC stack that drops a stream sends `0`.
/// - Every other code reports a fault: a protocol error.
///
/// Only the last is evidence that HTTP/3 does not work for this target, so only
/// the last may downgrade the cached capability (`is_h3_transport_error_class`).
pub(crate) fn h3_stream_termination_error_class(code: h3::error::Code) -> crate::retry::ErrorClass {
    use crate::retry::ErrorClass;
    use h3::error::Code;

    if code == Code::H3_REQUEST_REJECTED {
        ErrorClass::ConnectionPoolError
    } else if code == Code::H3_NO_ERROR || !is_defined_h3_error_code(code.value()) {
        ErrorClass::GracefulRemoteClose
    } else {
        ErrorClass::ProtocolError
    }
}

/// Whether HTTP/3 (RFC 9114 §8.1), QPACK (RFC 9204 §8.3) or HTTP datagrams
/// (RFC 9297 §5.2) define `code`.
const fn is_defined_h3_error_code(code: u64) -> bool {
    matches!(code, 0x33 | 0x0100..=0x0110 | 0x0200..=0x0202)
}

/// Cap on Content-Length-driven `Vec` pre-allocation for buffered H3 response
/// bodies. Bounds the worst case when a malicious or misconfigured backend
/// sends a huge `content-length` header — the actual body can still grow past
/// this via `extend_from_slice`, but the initial reservation is capped.
pub(crate) const H3_BODY_PREALLOC_CAP_BYTES: u64 = 1024 * 1024;

#[derive(Debug)]
pub(crate) enum H3BodyDrainError {
    Stream(h3::error::StreamError),
    ResponseTooLarge {
        limit: usize,
    },
    /// The process-wide aggregate budget for retained response bodies could not
    /// admit this one. The origin behaved correctly, so this is transient
    /// gateway capacity rather than a backend fault (GHSA-pwcm-6rh8-f2gh).
    BufferBudgetExhausted,
    ReadTimeout {
        timeout_ms: u64,
    },
    /// The backend FIN'd the DATA stream before delivering its declared
    /// Content-Length (truncation) — a framing violation surfaced as a backend
    /// failure rather than a short-but-successful body.
    Truncated {
        received: u64,
        declared: Option<u64>,
    },
}

impl std::fmt::Display for H3BodyDrainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stream(err) => write!(f, "{err}"),
            Self::ResponseTooLarge { limit } => {
                write!(
                    f,
                    "Backend response body exceeds maximum size of {limit} bytes"
                )
            }
            Self::BufferBudgetExhausted => {
                write!(f, "Response buffering capacity exceeded")
            }
            Self::ReadTimeout { timeout_ms } => {
                write!(f, "Backend response read timeout after {timeout_ms}ms")
            }
            Self::Truncated { received, declared } => match declared {
                Some(d) => write!(
                    f,
                    "Backend FIN after {received} of {d} declared Content-Length bytes"
                ),
                None => write!(
                    f,
                    "Backend FIN after {received} of unknown declared Content-Length bytes"
                ),
            },
        }
    }
}

impl std::error::Error for H3BodyDrainError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Stream(err) => Some(err),
            Self::ResponseTooLarge { .. }
            | Self::BufferBudgetExhausted
            | Self::ReadTimeout { .. }
            | Self::Truncated { .. } => None,
        }
    }
}

impl From<h3::error::StreamError> for H3BodyDrainError {
    fn from(err: h3::error::StreamError) -> Self {
        Self::Stream(err)
    }
}

/// Map a retained-allocation refusal onto this transport's error shape.
///
/// The two arms are deliberately different attributions and must stay so: a
/// ceiling overrun is the BACKEND sending more than the operator allows to be
/// retained, while an exhausted aggregate budget is GATEWAY-LOCAL transient
/// capacity that must not ding the origin's health (GHSA-pwcm-6rh8-f2gh).
fn h3_body_retain_error(
    rejection: crate::proxy::response_buffer_budget::RetainRejection,
    limit: usize,
) -> H3BodyDrainError {
    use crate::proxy::response_buffer_budget::RetainRejection;
    match rejection {
        RetainRejection::TooLarge => H3BodyDrainError::ResponseTooLarge { limit },
        RetainRejection::BudgetExhausted => H3BodyDrainError::BufferBudgetExhausted,
    }
}

/// A fully buffered HTTP/3 backend response returned by the pool's buffered
/// request APIs (`Http3ConnectionPool::request` /
/// `Http3ConnectionPool::request_with_target`).
///
/// `headers` carries the response headers (hop-by-hop names already stripped
/// during collection). `trailers` carries any backend response trailers read
/// after the body (issue #1630), still unsanitized — the buffered native-H3
/// server send path either drops them when response plugins are active (plugins
/// cannot inspect trailers today) or strips response-direction hop-by-hop
/// trailer names before forwarding them to the client. `trailers` is `None`
/// when the backend sent none, the trailer read timed out, or it ended with a
/// graceful close.
#[derive(Debug)]
pub struct H3BufferedResponse {
    pub status: u16,
    /// The drained payload, published as cheaply cloneable [`bytes::Bytes`]
    /// whose owner also holds the retained-response budget permit that paid for
    /// it (GHSA-pwcm-6rh8-f2gh). Cloning shares the one charge; the budget is
    /// returned when the last handle drops.
    pub body: bytes::Bytes,
    pub headers: HashMap<String, String>,
    pub trailers: Option<http::HeaderMap>,
}

/// Drain an H3 response stream into a `Vec<u8>`, tolerating a post-body
/// graceful close signal. Two variants are recovered:
///
/// - `CONNECTION_CLOSE(H3_NO_ERROR)` — matched by `is_h3_no_error()`. The
///   common case: backend finishes the response and tears down the connection.
/// - `GOAWAY` — surfaces as `StreamError::RemoteClosing`. Per RFC 9114 §5.2,
///   GOAWAY is graceful and in-progress streams should complete. If FIN+GOAWAY
///   coalesce, recv_data returns `RemoteClosing` instead of `Ok(None)`.
///
/// Note: `StreamError::RemoteTerminate { code: H3_NO_ERROR }` (stream-level
/// reset) is NOT recovered — a stream reset means the server aborted this
/// particular stream, whereas the connection-level signals above don't
/// invalidate already-sent data.
///
/// Trailers (issue #1630): after the DATA-frame drain completes (FIN or a
/// recoverable graceful close), this helper reads backend response trailers
/// via `recv_trailers()`, bounded by the same `backend_read_timeout_ms`
/// deadline used for `recv_data`. The trailers are returned (unsanitized) as
/// the second tuple element so the buffered native-H3 server path can strip
/// response-direction hop-by-hop names and forward them to the client before
/// FIN — matching the streaming-path
/// `finish_h3_response_with_backend_trailers` in `http3/server.rs`. A trailer
/// read timeout, a graceful close at the trailer phase, or simply no trailers
/// yields `None` (not an error), mirroring the body-phase graceful-close
/// handling: trailers are optional and their absence must not fail a complete
/// response.
pub(crate) async fn drain_h3_response_body(
    stream: &mut H3RequestStream,
    method: &str,
    status: u16,
    content_length: Option<u64>,
    max_response_body_size_bytes: usize,
    backend_read_timeout_ms: u64,
) -> Result<(bytes::Bytes, Option<http::HeaderMap>), H3BodyDrainError> {
    use crate::proxy::response_buffer_budget;

    if cancel_bodyless_h3_response(stream, method, status) {
        return Ok((bytes::Bytes::new(), None));
    }

    // This helper only ever RETAINS the body, so the documented streaming
    // `0 = unlimited` cannot apply here: it is folded to the fail-closed
    // fallback ceiling, and retained bytes are additionally charged against the
    // process-wide aggregate budget (GHSA-pwcm-6rh8-f2gh). On success the charge
    // is handed to the returned `Bytes`, so it lives exactly as long as the
    // payload does; on every other exit — refusal, timeout, stream error, or the
    // caller dropping this future — the reservation drops and the blocks return.
    let max_response_body_size_bytes =
        response_buffer_budget::buffered_response_body_ceiling(max_response_body_size_bytes);
    if content_length.is_some_and(|len| len > max_response_body_size_bytes as u64) {
        return Err(H3BodyDrainError::ResponseTooLarge {
            limit: max_response_body_size_bytes,
        });
    }

    // Preallocation is resident the instant it is requested, so it is charged
    // BEFORE the allocation. Without this a flood of responses that advertise a
    // large `content-length` and then send nothing (or stall) could each hold up
    // to `H3_BODY_PREALLOC_CAP_BYTES` outside the budget. A declared zero length
    // allocates nothing and is deliberately left uncharged: rounding every empty
    // response up to a block would let bodyless traffic consume budget it never
    // occupies. Later growth is charged as a delta against the same reservation,
    // so a preallocated response is never charged twice.
    let prealloc = match content_length {
        Some(cl) if cl > 0 => cl.min(H3_BODY_PREALLOC_CAP_BYTES) as usize,
        _ => 0,
    };
    let mut body = response_buffer_budget::ChargedBodyCollector::with_preallocation(
        response_buffer_budget::BudgetRef::global(),
        max_response_body_size_bytes,
        prealloc,
    )
    .map_err(|rejection| h3_body_retain_error(rejection, max_response_body_size_bytes))?;
    loop {
        let recv_result = if backend_read_timeout_ms > 0 {
            match tokio::time::timeout(
                Duration::from_millis(backend_read_timeout_ms),
                stream.recv_data(),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => {
                    return Err(H3BodyDrainError::ReadTimeout {
                        timeout_ms: backend_read_timeout_ms,
                    });
                }
            }
        } else {
            stream.recv_data().await
        };
        match recv_result {
            Ok(Some(chunk)) => {
                // The collector owns both bounds: the per-response ceiling and
                // the aggregate charge, taken over the growth target it is about
                // to allocate rather than over the post-append length
                // (GHSA-pwcm-6rh8-f2gh).
                if let Err(rejection) = body.append(chunk.chunk()) {
                    return Err(h3_body_retain_error(
                        rejection,
                        max_response_body_size_bytes,
                    ));
                }
            }
            Ok(None) => {
                // Clean FIN. A declared Content-Length that the body did NOT
                // satisfy (truncation / overlong) is a framing violation: surface
                // it as a backend failure rather than returning a short body as a
                // success, mirroring the streaming `H3FrameSource` FIN check. An
                // absent Content-Length is FIN-delimited and complete here.
                if !is_response_body_complete_after_fin(
                    body.len() as u64,
                    method,
                    status,
                    content_length,
                ) {
                    return Err(H3BodyDrainError::Truncated {
                        received: body.len() as u64,
                        declared: content_length,
                    });
                }
                break;
            }
            Err(e) => {
                if is_h3_graceful_close(&e)
                    && is_response_body_complete(body.len() as u64, method, status, content_length)
                {
                    debug!(
                        bytes_received = body.len(),
                        "H3 recv_data hit graceful close after complete body; treating as success"
                    );
                    break;
                }
                return Err(e.into());
            }
        }
    }

    // Body fully drained (FIN or a recoverable graceful close). Read any
    // backend trailers so the buffered native-H3 server path can forward them
    // — the streaming path already does this via
    // `finish_h3_response_with_backend_trailers`. Bound by the same
    // `backend_read_timeout_ms` deadline as `recv_data`.
    //
    // Trailer absence is benign and yields `None` (not an error): a read
    // timeout (collapsed to `Ok(None)` inside the helper), a graceful close at
    // the trailer phase (`is_h3_graceful_close`), or simply no trailers must
    // NOT fail an otherwise-complete response. A genuine non-graceful
    // `recv_trailers()` error (malformed/oversized trailers, an invalid
    // post-body frame), however, is a real backend protocol violation and
    // propagates as `H3BodyDrainError::Stream` — the buffered path then
    // surfaces it as a backend failure (mapped to `H3PoolError::post_wire`,
    // driving CB / passive-health accounting), mirroring the streaming path's
    // `H3TrailerFinishError::Backend(...)` classification. Swallowing it to
    // `None` would hide the violation and keep an unhealthy H3 backend in
    // rotation.
    let trailers = match read_h3_trailers_with_timeout(stream, backend_read_timeout_ms).await {
        Ok(trailers) => trailers,
        Err(e) if is_h3_graceful_close(&e) => None,
        Err(e) => {
            debug!(
                error = %e,
                "H3 recv_trailers failed non-gracefully after complete body; propagating as backend failure"
            );
            return Err(e.into());
        }
    };
    // Hand the charge to the retained allocation: from here the permit belongs
    // to the returned `Bytes` (and to every cheap clone of it, exactly once),
    // so it is returned when the payload is dropped rather than when this
    // function returns. Publication is gated on the charge covering the buffer's
    // real CAPACITY, so bytes the budget does not bound are never returned.
    let Some(body) = body.into_charged_bytes() else {
        return Err(H3BodyDrainError::BufferBudgetExhausted);
    };
    Ok((body, trailers))
}

/// A response that ends at its headers has no DATA or trailers to drain.
/// Cancel only this QUIC receive direction; the pooled connection and sibling
/// streams remain usable. In particular, do not spend an unbounded amount of
/// time discarding a progressing peer's forbidden DATA when size/read limits
/// are disabled (or when an idle deadline keeps being refreshed).
pub(crate) fn cancel_bodyless_h3_response(
    stream: &mut H3RequestStream,
    method: &str,
    status: u16,
) -> bool {
    let omits_body =
        crate::plugins::utils::synthetic_response::synthetic_response_omits_body(method, status);
    if omits_body {
        stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
    }
    omits_body
}

/// Read backend response trailers, bounded by `backend_read_timeout_ms`.
///
/// A timeout collapses into `Ok(None)` (treated identically to "no trailers")
/// rather than a `StreamError`, so the buffered drain path can forward an
/// otherwise-complete response without trailers instead of failing it.
async fn read_h3_trailers_with_timeout(
    stream: &mut H3RequestStream,
    backend_read_timeout_ms: u64,
) -> Result<Option<http::HeaderMap>, h3::error::StreamError> {
    if backend_read_timeout_ms > 0 {
        match tokio::time::timeout(
            Duration::from_millis(backend_read_timeout_ms),
            stream.recv_trailers(),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => {
                if let Some(trailers) = stream.peek_recv_trailers()? {
                    debug!(
                        timeout_ms = backend_read_timeout_ms,
                        "H3 recv_trailers timed out after trailers were buffered; forwarding trailers without waiting for delayed FIN"
                    );
                    return Ok(Some(trailers));
                }
                debug!(
                    timeout_ms = backend_read_timeout_ms,
                    "H3 recv_trailers timed out after complete body; forwarding response without trailers"
                );
                Ok(None)
            }
        }
    } else {
        stream.recv_trailers().await
    }
}

/// Most interim (1xx) response heads accepted before the final one (issue
/// #7828). No real origin sends more than a few; a backend that streams them
/// fails the request instead of keeping it in the header wait.
const H3_MAX_INTERIM_RESPONSES: usize = 32;

/// Read the backend's FINAL response head, discarding interim ones (issue
/// #7828).
///
/// RFC 9114 §4.1: a response is zero or more interim (1xx) HEADERS frames
/// followed by exactly one final HEADERS frame, and RFC 9110 §15.2 requires a
/// client to parse 1xx responses it did not ask for. `h3`'s `recv_response`
/// returns the next HEADERS frame whatever its status, so a `103 Early Hints`,
/// `100 Continue` or `102 Processing` would otherwise be taken as the response
/// and the real one met where DATA was expected. Interim responses are not
/// forwarded to the client, exactly as on the HTTP/1.1 and HTTP/2 backend
/// paths. The caller's header-wait bound covers the whole loop: the task
/// yields after each interim head, so already-buffered frames cannot keep the
/// loop inside one poll past that bound, and more than
/// [`H3_MAX_INTERIM_RESPONSES`] fail the request.
async fn recv_h3_final_response<S>(
    stream: &mut h3::client::RequestStream<S, H3BackendData>,
) -> H3PoolResult<http::Response<()>>
where
    S: h3::quic::RecvStream,
{
    let mut interim_responses = 0usize;
    loop {
        let response = stream.recv_response().await.map_err(recv_response_err)?;
        if !response.status().is_informational() {
            return Ok(response);
        }
        interim_responses += 1;
        if interim_responses > H3_MAX_INTERIM_RESPONSES {
            return Err(H3PoolError::post_wire(anyhow::anyhow!(
                "HTTP/3 backend sent more than {H3_MAX_INTERIM_RESPONSES} interim (1xx) responses \
                 before a final response"
            )));
        }
        debug!(
            status = response.status().as_u16(),
            "HTTP/3 backend sent an interim response; waiting for the final response"
        );
        tokio::task::yield_now().await;
    }
}

/// Generic over the receive half so it serves both the whole bidirectional
/// request stream (the drain-then-read streaming paths) and the `split()` recv
/// half used by the full-duplex native-H3 gRPC bridge.
async fn recv_h3_response_with_timeout<S>(
    stream: &mut h3::client::RequestStream<S, H3BackendData>,
    backend_read_timeout_ms: u64,
) -> H3PoolResult<http::Response<()>>
where
    S: h3::quic::RecvStream,
{
    let recv = recv_h3_final_response(stream);
    if backend_read_timeout_ms > 0 {
        match tokio::time::timeout(Duration::from_millis(backend_read_timeout_ms), recv).await {
            Ok(result) => result,
            Err(_) => Err(H3PoolError::read_timeout(anyhow::anyhow!(
                "recv_response read timeout after {}ms",
                backend_read_timeout_ms
            ))),
        }
    } else {
        recv.await
    }
}

/// Bound one native-H3 request-body write (`send_data` / `send_trailers` /
/// `finish`) by `backend_write_timeout_ms`. `0` leaves the write unbounded.
/// A stall maps to [`H3PoolError::write_timeout`] so dispatch sites surface
/// the same 504 / `ReadWriteTimeout` as a response-side read timeout.
async fn await_h3_client_write_with_timeout<F, T, E>(
    backend_write_timeout_ms: u64,
    fut: F,
    op: &'static str,
) -> H3PoolResult<T>
where
    F: std::future::Future<Output = Result<T, E>>,
    E: std::error::Error + 'static,
{
    if backend_write_timeout_ms == 0 {
        return fut.await.map_err(|e| h3_write_stream_error(op, e));
    }
    match tokio::time::timeout(Duration::from_millis(backend_write_timeout_ms), fut).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => Err(h3_write_stream_error(op, e)),
        Err(_) => Err(H3PoolError::write_timeout(anyhow::anyhow!(
            "backend request body write timeout after {backend_write_timeout_ms}ms"
        ))),
    }
}

/// Slice size a fully buffered native-H3 request body is written in.
///
/// `backend_write_timeout_ms` is an IDLE watermark everywhere else in the
/// gateway: it bounds how long a backend may go without taking the next unit of
/// request body, not how long the whole upload may take. One `send_data` call
/// carrying a multi-megabyte buffer collapses that into a single per-BODY
/// ceiling, so an upload that is slow but continuously progressing is falsely
/// timed out after one interval. Writing in bounded slices restores the idle
/// semantics: every completed slice re-arms the wrapper's timer, so only an
/// actual stall expires it (issue #4055).
///
/// 64 KiB matches the granularity `crate::proxy::upload_pump` slices its
/// buffered H1/H2 uploads at, and costs no copy — `Bytes::split_to` hands out a
/// refcounted view of the same allocation.
const H3_BUFFERED_SEND_CHUNK_BYTES: usize = 64 * 1024;

/// Bounded, zero-copy cursor over a fully buffered native-H3 request body.
///
/// Shared by every buffered H3 send path, so slice boundaries, byte order, and
/// completeness cannot drift between them.
struct H3BufferedBodyChunks {
    remaining: bytes::Bytes,
}

impl H3BufferedBodyChunks {
    const fn new(remaining: bytes::Bytes) -> Self {
        Self { remaining }
    }
}

impl Iterator for H3BufferedBodyChunks {
    type Item = bytes::Bytes;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        let take = self.remaining.len().min(H3_BUFFERED_SEND_CHUNK_BYTES);
        Some(self.remaining.split_to(take))
    }
}

/// Write a fully buffered native-H3 request body under the backend write
/// watermark, one bounded slice at a time (issue #4055).
///
/// Each slice gets its OWN [`await_h3_client_write_with_timeout`] call, so a
/// completed write resets the effective idle window and only a genuine stall
/// expires it. `backend_write_timeout_ms == 0` stays unbounded and arms no
/// timer, and an empty body writes nothing — identical to the single-`send_data`
/// shape this replaces, minus the per-body ceiling. Classification is unchanged:
/// the wrapper still reports a stall as [`H3PoolError::write_timeout`] and a
/// transport failure as post-wire.
async fn send_h3_buffered_request_body<S>(
    stream: &mut h3::client::RequestStream<S, H3BackendData>,
    body: bytes::Bytes,
    backend_write_timeout_ms: u64,
) -> H3PoolResult<()>
where
    S: h3::quic::SendStream<H3BackendData>,
{
    for chunk in H3BufferedBodyChunks::new(body).map(H3BackendData::from) {
        await_h3_client_write_with_timeout(
            backend_write_timeout_ms,
            stream.send_data(chunk),
            "send_data",
        )
        .await?;
    }
    Ok(())
}

/// The bounded slices a buffered native-H3 request body is written in, in
/// order. Reached through `crate::_test_support`.
pub(crate) fn h3_buffered_body_chunks_for_test(body: bytes::Bytes) -> Vec<bytes::Bytes> {
    H3BufferedBodyChunks::new(body).collect()
}

/// The slice size each buffered native-H3 write is bounded at. Reached through
/// `crate::_test_support`.
pub(crate) const fn h3_buffered_send_chunk_bytes() -> usize {
    H3_BUFFERED_SEND_CHUNK_BYTES
}

/// Drive the buffered native-H3 send loop against a scripted sink so the
/// per-write watermark is provable without a live QUIC peer. Reached through
/// `crate::_test_support`.
///
/// Uses the production chunker AND the production per-write wrapper, so a pass
/// proves the shipped idle semantics rather than a re-implementation of them:
/// `per_chunk_delay_ms` is how long each simulated write takes, and a body whose
/// TOTAL write time far exceeds `backend_write_timeout_ms` still completes as
/// long as no single write does.
pub(crate) async fn drive_h3_buffered_body_send_for_test(
    body: bytes::Bytes,
    backend_write_timeout_ms: u64,
    per_chunk_delay_ms: u64,
) -> Result<Vec<usize>, String> {
    let mut written = Vec::new();
    for chunk in H3BufferedBodyChunks::new(body) {
        let len = chunk.len();
        let write = async {
            tokio::time::sleep(Duration::from_millis(per_chunk_delay_ms)).await;
            Ok::<(), std::convert::Infallible>(())
        };
        await_h3_client_write_with_timeout(backend_write_timeout_ms, write, "send_data")
            .await
            .map_err(|e| e.as_error().to_string())?;
        written.push(len);
    }
    Ok(written)
}

#[inline]
fn connection_listed_headers_if_present(headers: &http::HeaderMap) -> Vec<http::HeaderName> {
    if headers.contains_key(http::header::CONNECTION) {
        parse_connection_listed_headers(headers)
    } else {
        Vec::new()
    }
}

pub(crate) fn collect_h3_response_headers(source: &http::HeaderMap) -> HashMap<String, String> {
    let mut headers: HashMap<String, String> = HashMap::with_capacity(source.keys_len());
    // RFC 9110 §7.6.1: snapshot the Connection-listed names before
    // iterating so any header NAMED in `Connection` is also skipped during
    // collection. Hyper rejects `Connection` on H2/H3 frames (RFC 9114 §4.2),
    // so this is typically empty for native H3 backends; the snapshot exists
    // for defence in depth.
    let connection_listed = connection_listed_headers_if_present(source);
    for (name, value) in source {
        if is_backend_response_strip_header(name.as_str()) {
            continue;
        }
        // RFC 9110 §7.6.1: also skip every header NAMED in `Connection`.
        if connection_listed.iter().any(|n| n == name) {
            continue;
        }
        if let Some(value_str) = crate::proxy::backend_response_field_value_str(name, value) {
            let sep = if name == http::header::SET_COOKIE {
                "\n"
            } else {
                ", "
            };
            match headers.get_mut(name.as_str()) {
                Some(existing) => {
                    existing.push_str(sep);
                    existing.push_str(value_str);
                }
                None => {
                    headers.insert(name.as_str().to_string(), value_str.to_string());
                }
            }
        }
    }
    headers
}

/// Whether `e` is a connection-level graceful-close signal that may legally
/// follow a complete response body: `CONNECTION_CLOSE(H3_NO_ERROR)` or
/// `GOAWAY` (RFC 9114 §5.1, §5.2). Stream-level resets (`RemoteTerminate`)
/// are intentionally NOT considered graceful — the server aborted the stream.
///
/// h3 0.0.9's `StreamError::is_h3_no_error()` also matches
/// `RemoteTerminate { code: H3_NO_ERROR }` (0.0.8 did not), so the stream
/// reset is excluded explicitly before that predicate runs. Pinned by
/// `h3_stream_reset_after_complete_body_is_not_treated_as_graceful`.
///
/// Two distinct call sites use this predicate:
/// - [`drain_h3_response_body`] / streaming-response paths: a graceful close
///   AFTER a complete body is silently recovered into a successful response.
/// - The four `recv_response` `.map_err` sites (via
///   [`recv_response_err`]): a graceful close BEFORE headers are parsed
///   surfaces an unrecoverable 502 (no headers to forward), but is
///   wrapped via [`H3PoolError::graceful_close`] so gateway dispatch
///   sites suppress `mark_h3_unsupported` — `H3_NO_ERROR` is not a
///   transport-level capability failure even when the response is lost.
pub(crate) fn is_h3_graceful_close(e: &h3::error::StreamError) -> bool {
    if matches!(e, h3::error::StreamError::RemoteTerminate { .. }) {
        return false;
    }
    e.is_h3_no_error() || matches!(e, h3::error::StreamError::RemoteClosing)
}

/// Map an h3 [`StreamError`](h3::error::StreamError) returned by
/// `recv_response()` into the corresponding [`H3PoolError`] variant.
///
/// Centralises the mapping for the pool's response-head readers (all through
/// `recv_h3_final_response`: `recv_h3_response_with_timeout` and
/// `recv_h3_backend_response_head`) so
/// the graceful-close detection cannot drift between sites on future
/// edits.
///
/// - [`is_h3_graceful_close`] true → [`H3PoolError::graceful_close`]:
///   the request was committed (post-wire) and the backend chose to
///   tear down without an error code; gateway dispatch sites suppress
///   `mark_h3_unsupported`. The 502 still propagates because no headers
///   are available to forward.
/// - A reset of this one response stream → [`H3BackendStreamTerminated`],
///   post-wire. Its code decides the class and whether the request may be
///   sent again (see `h3_stream_termination_error_class`).
/// - Otherwise → [`H3PoolError::post_wire`]: a real transport / protocol
///   failure that should drive the H3 capability downgrade.
#[inline]
fn recv_response_err(e: h3::error::StreamError) -> H3PoolError {
    if is_h3_graceful_close(&e) {
        // Backend tore the connection down with `H3_NO_ERROR` (or sent
        // GOAWAY) before we could parse a usable response. The 502 still
        // propagates because no headers are available, but the gateway
        // must NOT treat this as an H3 capability failure — see
        // [`H3PoolError::graceful_close`] for the rationale.
        H3PoolError::graceful_close(anyhow::anyhow!(
            "recv_response after graceful remote close: {}",
            e
        ))
    } else {
        h3_request_stream_failure(format!("recv_response failed: {e}"), &e)
    }
}

/// Whether the received body is semantically complete for this response.
///
/// Uses exact equality for Content-Length-delimited bodies — an overlong body
/// (more bytes than declared) is malformed and must not be accepted as
/// "complete". HEAD, 204, and 304 responses have no body by definition
/// (RFC 9110 §6.4.1, §15.3.5, §15.4.5) and are complete when empty.
/// Returns `false` when Content-Length is absent and the response normally
/// carries a body, since completeness cannot be determined without the FIN.
pub(crate) fn is_response_body_complete(
    body_len: u64,
    method: &str,
    status: u16,
    content_length: Option<u64>,
) -> bool {
    if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
        return body_len == 0;
    }
    match content_length {
        Some(declared) => body_len == declared,
        None => false,
    }
}

/// Like [`is_response_body_complete`], but for the case where a clean FIN has
/// ALREADY ended the DATA stream — e.g. the native-H3 trailer phase, entered
/// only after `recv_data` returned `Ok(None)`.
///
/// The only difference is the absent-Content-Length case: a FIN-delimited
/// (chunked / unknown-length) body is COMPLETE once the FIN arrives, so an
/// absent length is accepted here (matching the buffered drain, which forwards a
/// FIN-delimited body without a length check). A DECLARED length must still
/// match exactly — a truncated or overlong body that FINs early is a framing
/// violation that must surface, not be laundered into a clean EOS.
pub(crate) fn is_response_body_complete_after_fin(
    body_len: u64,
    method: &str,
    status: u16,
    content_length: Option<u64>,
) -> bool {
    if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
        return body_len == 0;
    }
    content_length.is_none_or(|declared| body_len == declared)
}

/// Type alias for the h3 send request handle.
type H3SendRequest = h3::client::SendRequest<H3BackendOpenStreams, H3BackendData>;

tokio::task_local! {
    /// Raised by [`H3BackendOpenStreams`] the moment QUIC grants a request
    /// stream, while [`open_h3_backend_request_stream`] scopes it (issue
    /// #7866). h3's `send_request` opens the stream and then writes HEADERS in
    /// one future. The stream-credit bound must not cancel that write, because
    /// dropping the QUIC stream mid-frame finishes it after a truncated
    /// HEADERS frame, which the backend treats as a connection error.
    static H3_REQUEST_STREAM_OPENED: AtomicBool;
}

/// The `h3_quinn` connection for pooled backend sessions: identical, except
/// that its stream opener reports each opened request stream to the
/// stream-credit bound (issue #7866).
pub struct H3BackendQuicConnection {
    inner: h3_quinn::Connection,
}

impl H3BackendQuicConnection {
    /// Wrap an established QUIC connection for an h3 client session.
    pub fn new(connection: quinn::Connection) -> Self {
        Self {
            inner: h3_quinn::Connection::new(connection),
        }
    }
}

impl h3::quic::OpenStreams<H3BackendData> for H3BackendQuicConnection {
    type BidiStream = h3_quinn::BidiStream<H3BackendData>;
    type SendStream = h3_quinn::SendStream<H3BackendData>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<Self::BidiStream, h3::quic::StreamErrorIncoming>> {
        h3::quic::OpenStreams::<H3BackendData>::poll_open_bidi(&mut self.inner, cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<Self::SendStream, h3::quic::StreamErrorIncoming>> {
        h3::quic::OpenStreams::<H3BackendData>::poll_open_send(&mut self.inner, cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        h3::quic::OpenStreams::<H3BackendData>::close(&mut self.inner, code, reason);
    }
}

impl h3::quic::Connection<H3BackendData> for H3BackendQuicConnection {
    type RecvStream = h3_quinn::RecvStream;
    type OpenStreams = H3BackendOpenStreams;

    fn poll_accept_recv(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<Self::RecvStream, h3::quic::ConnectionErrorIncoming>> {
        h3::quic::Connection::<H3BackendData>::poll_accept_recv(&mut self.inner, cx)
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<Self::BidiStream, h3::quic::ConnectionErrorIncoming>> {
        h3::quic::Connection::<H3BackendData>::poll_accept_bidi(&mut self.inner, cx)
    }

    fn opener(&self) -> H3BackendOpenStreams {
        H3BackendOpenStreams {
            inner: h3::quic::Connection::<H3BackendData>::opener(&self.inner),
        }
    }
}

/// The request-stream opener of an [`H3BackendQuicConnection`].
#[derive(Clone)]
pub struct H3BackendOpenStreams {
    inner: h3_quinn::OpenStreams,
}

impl h3::quic::OpenStreams<H3BackendData> for H3BackendOpenStreams {
    type BidiStream = h3_quinn::BidiStream<H3BackendData>;
    type SendStream = h3_quinn::SendStream<H3BackendData>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<Self::BidiStream, h3::quic::StreamErrorIncoming>> {
        let opened = std::task::ready!(h3::quic::OpenStreams::<H3BackendData>::poll_open_bidi(
            &mut self.inner,
            cx
        ));
        if opened.is_ok() {
            // Outside `open_h3_backend_request_stream` (the full-duplex
            // opener, or after the bound took the flag) nothing listens.
            let _ = H3_REQUEST_STREAM_OPENED.try_with(|flag| flag.store(true, Ordering::Relaxed));
        }
        std::task::Poll::Ready(opened)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<Self::SendStream, h3::quic::StreamErrorIncoming>> {
        h3::quic::OpenStreams::<H3BackendData>::poll_open_send(&mut self.inner, cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        h3::quic::OpenStreams::<H3BackendData>::close(&mut self.inner, code, reason);
    }
}

/// Pool entry bundling an `H3SendRequest` with the underlying `quinn::Connection`.
///
/// `is_healthy()` needs to detect closed QUIC connections (peer GOAWAY,
/// transport-level reset, network blip, idle timeout from the QUIC layer)
/// so the cleanup task can evict dead handles before their idle deadline
/// — `h3::client::SendRequest` doesn't surface a `close_reason()` /
/// `is_closed()` query of its own, so we hold a clone of the source
/// `quinn::Connection` (cheap `Arc`-based clone via `ConnectionRef`) and
/// inspect that. Without this, closed connections stayed cached until
/// `idle_timeout_seconds` elapsed; the next request fetched a dead
/// handle, failed, and only then was invalidated by the per-request
/// retry logic — wasted handshake amortization plus an avoidable
/// fast-fail on the hot path.
///
/// Both fields are `Clone` and the clones share underlying state, so this
/// struct is `Clone` at the same cost as the original `H3SendRequest`.
///
/// It deliberately does NOT carry the destination's
/// `connectionPool.tcp.maxConnections` slot. The pooled value is only a handle:
/// the physical QUIC connection and its UDP socket are owned by the spawned h3
/// driver task. Active request streams retain a sender: dropping the last
/// `SendRequest` closes the h3 session even when a request stream still exists.
/// Parking the slot here
/// would release it as soon as the cached value and any in-flight clones dropped
/// — on a force-drain / eviction that happens while the old connection is still
/// open, so a replacement could be admitted past the cap. The slot therefore
/// lives in the driver task (see `create_connection`), which makes its lifetime
/// exactly the socket's lifetime in both directions: never shorter (a dead
/// pooled handle does not free a live socket) and never longer (a dead socket
/// does not stay charged because a handle lingers).
#[derive(Clone)]
struct H3PooledConnection {
    send_request: H3SendRequest,
    connection: quinn::Connection,
}

#[derive(Clone, Copy)]
struct H3ConnectionTarget<'a> {
    host: &'a str,
    port: u16,
    policy_port: u16,
}

impl H3PooledConnection {
    fn new(send_request: H3SendRequest, connection: quinn::Connection) -> Self {
        Self {
            send_request,
            connection,
        }
    }

    /// Returns `true` once the underlying QUIC connection has reached a
    /// terminal state (peer-initiated `CONNECTION_CLOSE`, transport reset,
    /// idle-timeout, or local close). Used by `Http3PoolManager::is_healthy`
    /// so the shared pool cleanup task evicts dead entries on its next pass.
    fn is_closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }

    /// Returns `true` once the backend sent `GOAWAY`: requests already open on
    /// the connection finish, but it takes no new one (RFC 9114 §5.2). One
    /// relaxed atomic load.
    fn is_draining(&self) -> bool {
        h3::ConnectionState::is_closing(&self.send_request)
    }
}

/// An opened backend stream owns the session sender until the stream is dropped.
/// Pool eviction retires the sender for new dispatch, while this private clone
/// preserves established traffic. The physical connection limit stays owned by
/// the driver, so an evicted connection remains charged while it is still open.
pub struct H3BackendStream<S> {
    stream: S,
    session: H3SendRequest,
}

impl<S> H3BackendStream<S> {
    fn new(stream: S, session: H3SendRequest) -> Self {
        Self { stream, session }
    }
}

impl<S> std::ops::Deref for H3BackendStream<S> {
    type Target = S;

    fn deref(&self) -> &Self::Target {
        &self.stream
    }
}

impl<S> std::ops::DerefMut for H3BackendStream<S> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.stream
    }
}

/// Guarded native h3 client request stream (bidirectional).
pub type H3RequestStream =
    H3BackendStream<h3::client::RequestStream<h3_quinn::BidiStream<H3BackendData>, H3BackendData>>;

impl H3RequestStream {
    /// Both independently driven directions retain the established session.
    pub fn split(self) -> (H3BackendSendStream, H3BackendRecvStream) {
        let Self { stream, session } = self;
        let (send, recv) = stream.split();
        (
            H3BackendStream::new(send, session.clone()),
            H3BackendStream::new(recv, session),
        )
    }
}

/// Quinn finishes a send stream on drop. Until the entire upload is finished,
/// every error or cancelled future must instead reset it, including cancellation
/// while waiting for the next frontend DATA frame after a successful write.
struct H3UploadResetGuard<'a, S: h3::quic::SendStream<H3BackendData>> {
    stream: &'a mut h3::client::RequestStream<S, H3BackendData>,
    completed: bool,
}

impl<'a, S: h3::quic::SendStream<H3BackendData>> H3UploadResetGuard<'a, S> {
    fn new(stream: &'a mut h3::client::RequestStream<S, H3BackendData>) -> Self {
        Self {
            stream,
            completed: false,
        }
    }

    /// Settle how the upload ended. `Ok` means the response is to be read next.
    ///
    /// A backend may answer before it has read the whole request and then stop
    /// the upload (`STOP_SENDING`), and a client must not discard that response
    /// because of it (RFC 9114 §4.1). So a stopped upload is not a failed
    /// request: the send side is closed with the backend's own code (RFC 9000
    /// §3.5) and the response side decides. If the backend gave up on the
    /// request altogether it reset that side too, and reading the response
    /// reports the reset.
    ///
    /// `H3_REQUEST_REJECTED` is the exception: the backend never processed the
    /// request, so no response follows.
    fn settle(&mut self, uploaded: H3PoolResult<()>) -> H3PoolResult<()> {
        if let Err(error) = uploaded {
            let Some(code) = error
                .backend_stream_termination()
                .filter(|code| *code != h3::error::Code::H3_REQUEST_REJECTED)
            else {
                return Err(error);
            };
            debug!(
                code = %code,
                "HTTP/3 backend stopped the request upload early; reading its response"
            );
            self.stream.stop_stream(code);
        }
        self.completed = true;
        Ok(())
    }
}

impl<S: h3::quic::SendStream<H3BackendData>> Drop for H3UploadResetGuard<'_, S> {
    fn drop(&mut self) {
        if !self.completed {
            self.stream
                .stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }
}

/// Build a typed `io::Error` of kind `TimedOut` for an H3 backend-connect
/// budget exhaustion. The shared classifier ([`classify_http3_error`])
/// downcasts to `std::io::Error` first and maps `ErrorKind::TimedOut` to
/// `ConnectionTimeout` — without the typed wrapper, the message-based
/// fallback matches `"handshake"` before `"timeout"` and misclassifies
/// these errors as `TlsError`. Mirrors the H2/gRPC pool pattern where
/// `BackendTimeout` carries an `io::Error::TimedOut` source.
fn h3_backend_connect_timeout(proxy: &Proxy, host: &str, port: u16, phase: &str) -> anyhow::Error {
    anyhow::Error::from(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!(
            "HTTP/3 backend connect timeout after {}ms during {} to {}:{} for proxy {}",
            proxy.backend_connect_timeout_ms, phase, host, port, proxy.id
        ),
    ))
}

/// Error returned by [`Http3ConnectionPool`] when an HTTP/3 request fails.
///
/// Carries the underlying [`anyhow::Error`] alongside `request_on_wire`, a
/// sticky boolean tracking whether the request was committed to the
/// backend's application layer on ANY attempt within this pool call —
/// including internal cached-then-fallback retries. Once `request_on_wire`
/// is `true`, gateway-level retries must respect `retry_on_methods` because
/// the backend may have processed the request; replaying it could cause
/// non-idempotent double-execution.
///
/// Set to `true` as soon as `send_request().await` succeeds (the QUIC
/// stream is opened and request headers are committed) — regardless of
/// whether `send_data` / `finish` / `recv_response` succeeds afterwards.
/// A post-wire failure is returned immediately rather than retried on another
/// connection inside the pool, so a later failed-connect attempt can never
/// mask an earlier wire commitment.
///
/// Also carries `graceful_close`, set when the underlying error is a
/// graceful remote close (`H3_NO_ERROR` `ApplicationClose` or
/// `GOAWAY`/`RemoteClosing`) at the response read boundary. The 502
/// propagates to the caller because we have no headers / partial body to
/// forward, but the gateway MUST NOT treat this as an H3 capability
/// failure — `H3_NO_ERROR` is by definition the peer's spec-legal
/// teardown signal (RFC 9114 §8.1), not a transport-level fault.
///
/// Constructors:
/// - [`H3PoolError::pre_wire`] — request never reached the backend (DNS,
///   TLS, connect, h3 session creation, or `send_request` itself failed).
/// - [`H3PoolError::post_wire`] — request was at least partially sent;
///   any failure here loses idempotency safety.
/// - [`H3PoolError::graceful_close`] — request reached the wire but the
///   backend closed gracefully before a usable response could be parsed.
///   Post-wire by construction; suppresses `mark_h3_unsupported` at
///   gateway dispatch sites.
/// - [`H3PoolError::route_deadline`] — a matched route rule's deadline, not
///   the backend transport, ended the attempt (#5646).
///
/// The wire state is stored as one `H3AttemptHandoff`, from which both
/// `request_on_wire` and the H3 `connection_error` are derived.
#[derive(Debug)]
pub struct H3PoolError {
    inner: anyhow::Error,
    handoff: H3AttemptHandoff,
    graceful_close: bool,
    read_timeout: bool,
    route_deadline: Option<crate::proxy::RouteDeadlineExpiry>,
    authorization_expiry: Option<crate::proxy::auth_lifetime::StreamAuthTermination>,
    client_deadline_expired: bool,
    client_request_fault: Option<H3ClientRequestFault>,
}

/// How far one failed native-H3 backend attempt got toward the backend.
///
/// Proxy core keeps two bits on `BackendResponse`: `connection_error` and
/// `request_on_wire`. The H3 outcomes derive both from this one value, so an H3
/// outcome cannot claim the backend may have executed a request that was never
/// dialed, and cannot count an attempt the gateway never started as a
/// connection failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum H3AttemptHandoff {
    /// The gateway ended the attempt before polling it, because a route
    /// deadline was already spent. Nothing was dialed, no request byte left
    /// the gateway, and it is not a connection failure. This matches proxy
    /// core's `route_deadline_expiry_response` with `handed_to_backend == false`.
    NotDialed,
    /// The client stack refused to send the request before any request byte
    /// reached the backend's application layer (for example a header section
    /// larger than the backend's advertised `SETTINGS_MAX_FIELD_SECTION_SIZE`,
    /// RFC 9114 §4.2.2). No request byte left the gateway, and it is not a
    /// connect-phase connection failure.
    RefusedPreWire,
    /// The request never reached the backend's application layer. DNS, TLS,
    /// connect, session setup, or `send_request` failed, or the gateway refused
    /// the target. The attempt is accounted as a connection failure.
    PreWire,
    /// The request was committed to the backend on an attempt this outcome
    /// covers, so the backend may have executed it.
    OnWire,
}

impl H3AttemptHandoff {
    /// The handoff for a plain wire flag: `true` is [`Self::OnWire`], `false`
    /// is [`Self::PreWire`].
    pub(crate) const fn from_request_on_wire(request_on_wire: bool) -> Self {
        if request_on_wire {
            Self::OnWire
        } else {
            Self::PreWire
        }
    }

    /// Whether the backend may have executed the request.
    pub(crate) const fn request_on_wire(self) -> bool {
        matches!(self, Self::OnWire)
    }

    /// Whether the outcome is a connect-phase (pre-wire) connection failure.
    /// The H3 `BackendResponse::connection_error` before any class-based
    /// neutralization. It is false for an attempt the gateway never started.
    pub(crate) const fn connection_error(self) -> bool {
        matches!(self, Self::PreWire)
    }
}

/// Why reading the CLIENT's HTTP/3 request upload failed while the native-H3
/// streaming dispatch was forwarding it (issue #6772).
///
/// Typed so the gateway terminal is keyed on the observed cause rather than on
/// the error text: only [`Self::Abort`] carries the
/// [`ProvenClientAbort`](crate::proxy::client_abort::ProvenClientAbort) that
/// reaches the `499` / `CANCELLED` client-abort terminal. None of the variants
/// is a backend fault, so all of them are neutral for backend health.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum H3ClientRequestFault {
    /// The client reset its request stream, or closed its connection.
    Abort(ProvenClientAbort),
    /// A request DATA read failed on a framing violation (`400`).
    MalformedBody,
    /// The trailer section could not be decoded, or a frame followed it (`400`).
    MalformedTrailers,
    /// The gateway ended the client's request stream or connection itself, or
    /// the cause is not observable: the gateway-closed `503` / `UNAVAILABLE`
    /// terminal, never a client abort.
    GatewayTerminated,
    /// The client's upload exceeded the effective request-body limit: `413`
    /// (gRPC `RESOURCE_EXHAUSTED`), typed so no consumer keys the refusal on
    /// the error text (issue #7187).
    BodyTooLarge,
    /// The client had not finished its upload when the response-header bound
    /// (`backend_read_timeout_ms`) expired, and the gateway was waiting for its
    /// next frame: `408`, as on every other streamed-upload dispatcher.
    UploadStalled,
}

/// The typed [`H3PoolError`] for a client that had not finished its upload when
/// the response-header bound expired.
fn h3_client_upload_stalled_error() -> H3PoolError {
    H3PoolError::client_request(
        H3ClientRequestFault::UploadStalled,
        anyhow::anyhow!(
            "client had not finished its request upload when the response-header bound expired"
        ),
    )
}

/// The typed [`H3PoolError`] for a client upload that exceeded the effective
/// request-body limit (issue #7187). The text is the operator-stable wording;
/// consumers read [`H3ClientRequestFault::BodyTooLarge`], never the text.
pub(crate) fn h3_request_body_too_large_error() -> H3PoolError {
    H3PoolError::client_request(
        H3ClientRequestFault::BodyTooLarge,
        anyhow::anyhow!("Request body exceeds maximum size"),
    )
}

/// The typed [`H3PoolError`] for an HTTP/3 client upload whose DATA did not
/// add up to its declared `content-length` (RFC 9114 §4.1.2, issue #7679): a
/// malformed body (`400`, gRPC `INVALID_ARGUMENT`), like a framing violation h3
/// detects itself.
fn h3_client_content_length_error(
    mismatch: crate::http3::stream_util::H3ContentLengthMismatch,
) -> H3PoolError {
    H3PoolError::client_request(
        H3ClientRequestFault::MalformedBody,
        anyhow::anyhow!("malformed client request body: {mismatch}"),
    )
}

/// The typed [`H3PoolError`] for a failed read of an HTTP/1.1 or HTTP/2
/// client's upload while it is forwarded to a native-H3 backend (issue #7187).
///
/// Classified by the one H1/H2 upload-fault predicate the relayed-upload paths
/// use (`upload_pump::client_upload_error_fault`): only typed proof the client
/// went away (a reset or `GOAWAY` it sent, or a reset, aborted, or broken
/// connection) is a client abort (`499`); anything else is a malformed or
/// incomplete upload (`400`), never a client-closed request.
fn h1h2_client_upload_read_error(error: &hyper::Error) -> H3PoolError {
    match crate::proxy::upload_pump::client_upload_error_fault(error) {
        crate::proxy::upload_pump::ClientUploadFault::Disconnected => H3PoolError::client_request(
            H3ClientRequestFault::Abort(ProvenClientAbort::latched_upload_abort()),
            anyhow::anyhow!("Client disconnected while sending request body: {}", error),
        ),
        crate::proxy::upload_pump::ClientUploadFault::Malformed => H3PoolError::client_request(
            H3ClientRequestFault::MalformedBody,
            anyhow::anyhow!("malformed client request body: {}", error),
        ),
    }
}

/// The typed [`H3PoolError`] for a failed read of the client's own upload.
///
/// The cause is classified positively by
/// [`crate::http3::stream_util::classify_h3_request_read_error`], the predicate
/// the buffered drains use too (issue #6772). `malformed` names the malformed
/// variant for the read that failed (DATA or the trailer section).
fn h3_client_upload_read_error(
    error: &h3::error::StreamError,
    malformed: H3ClientRequestFault,
) -> H3PoolError {
    use crate::http3::stream_util::H3RequestReadFailure;
    match crate::http3::stream_util::classify_h3_request_read_error(error) {
        H3RequestReadFailure::ClientAbort => H3PoolError::client_request(
            H3ClientRequestFault::Abort(ProvenClientAbort::latched_upload_abort()),
            anyhow::anyhow!("client disconnected while sending request body: {}", error),
        ),
        H3RequestReadFailure::Malformed => {
            if malformed == H3ClientRequestFault::MalformedTrailers {
                H3PoolError::client_request(
                    malformed,
                    anyhow::anyhow!("malformed client request trailers: {}", error),
                )
            } else {
                H3PoolError::client_request(
                    malformed,
                    anyhow::anyhow!("malformed client request body: {}", error),
                )
            }
        }
        H3RequestReadFailure::GatewayTerminated => H3PoolError::client_request(
            H3ClientRequestFault::GatewayTerminated,
            anyhow::anyhow!("client request stream closed by the gateway: {}", error),
        ),
    }
}

impl H3PoolError {
    /// Construct an error for a failure that occurred BEFORE the request
    /// reached the backend's application layer (DNS / TLS / handshake /
    /// `send_request` itself failed). Safe to retry regardless of
    /// idempotency.
    pub fn pre_wire(error: impl Into<anyhow::Error>) -> Self {
        Self {
            inner: error.into(),
            handoff: H3AttemptHandoff::PreWire,
            graceful_close: false,
            read_timeout: false,
            route_deadline: None,
            authorization_expiry: None,
            client_deadline_expired: false,
            client_request_fault: None,
        }
    }

    /// Construct an error for a failure that occurred AFTER the H3 stream
    /// was opened (request headers were committed). Even if the body is
    /// only partially sent, the backend may have processed the request,
    /// so retries must respect `retry_on_methods`.
    pub fn post_wire(error: impl Into<anyhow::Error>) -> Self {
        Self {
            inner: error.into(),
            handoff: H3AttemptHandoff::OnWire,
            graceful_close: false,
            read_timeout: false,
            route_deadline: None,
            authorization_expiry: None,
            client_deadline_expired: false,
            client_request_fault: None,
        }
    }

    /// Construct an error for a graceful remote close at the response
    /// read boundary (post-wire by definition: the request was sent;
    /// the backend started or completed the response and tore the
    /// connection down with `H3_NO_ERROR` / GOAWAY before headers
    /// could be parsed).
    ///
    /// The 502 still propagates to the caller because no headers are
    /// available to forward, but [`graceful_close`] returns `true` so
    /// gateway dispatch sites suppress `mark_h3_unsupported` —
    /// `H3_NO_ERROR` is the peer's spec-legal teardown signal, not a
    /// transport-level capability failure.
    pub fn graceful_close(error: impl Into<anyhow::Error>) -> Self {
        Self {
            inner: error.into(),
            handoff: H3AttemptHandoff::OnWire,
            graceful_close: true,
            read_timeout: false,
            route_deadline: None,
            authorization_expiry: None,
            client_deadline_expired: false,
            client_request_fault: None,
        }
    }

    /// Construct an error for a `backend_read_timeout_ms` deadline expiring
    /// while waiting for the backend's response (headers via
    /// `recv_response()` or buffered body frames via `recv_data()`).
    ///
    /// Post-wire by definition: the request was fully committed before the
    /// gateway started waiting on the response, so `request_on_wire=true`
    /// and gateway retries must respect `retry_on_methods`. The typed
    /// [`is_read_timeout`](Self::is_read_timeout) signal lets dispatch
    /// sites surface 504 Backend timeout (matching the direct-H2 / HBONE
    /// read-timeout arms) instead of a generic 502, and classify as
    /// [`ReadWriteTimeout`](crate::retry::ErrorClass::ReadWriteTimeout)
    /// without relying on string heuristics. A read timeout must NOT
    /// trigger `mark_h3_unsupported` — a stalled backend has not proved it
    /// lost QUIC/H3 support (`is_h3_transport_error_class` excludes
    /// `ReadWriteTimeout`).
    pub fn read_timeout(error: impl Into<anyhow::Error>) -> Self {
        Self {
            inner: error.into(),
            handoff: H3AttemptHandoff::OnWire,
            graceful_close: false,
            read_timeout: true,
            route_deadline: None,
            authorization_expiry: None,
            client_deadline_expired: false,
            client_request_fault: None,
        }
    }

    /// Alias of [`Self::read_timeout`] for a `backend_write_timeout_ms`
    /// stall while sending request-body DATA, trailers, or FIN. Dispatch
    /// sites keep the typed `is_read_timeout` flag so the client-visible
    /// 504 / `ReadWriteTimeout` mapping does not fork.
    pub fn write_timeout(error: impl Into<anyhow::Error>) -> Self {
        Self::read_timeout(error)
    }

    /// Construct the error for a native-H3 backend attempt that a matched
    /// route rule's deadline cancelled (#5646): the total request deadline
    /// (`mesh_route_dispatch` `request_timeout_ms`, Gateway API
    /// `timeouts.request`) or the per-attempt budget (`attempt_timeout_ms`,
    /// `timeouts.backendRequest`).
    ///
    /// It carries the typed read-timeout signal, so every native dispatch
    /// failure arm answers it with a `504` and never records it as a
    /// connection failure, exactly like proxy core's route deadline terminal
    /// (`connection_error: false`). Its handoff comes from the expiry
    /// (`route_deadline::expiry_handoff`). A total deadline spent before the
    /// attempt started is `NotDialed`, so it is not on the wire either. Every
    /// other expiry ended an attempt the backend held, so it is `OnWire`. Its
    /// class and client-visible body also come from the expiry instead of the
    /// transport: see `classify_h3_error` and `h3_backend_failure_status_body`.
    /// A route deadline never proves the backend lost QUIC, so it never
    /// downgrades the cached H3 capability.
    pub(crate) fn route_deadline(expiry: crate::proxy::RouteDeadlineExpiry) -> Self {
        let inner = if expiry == crate::proxy::RouteDeadlineExpiry::AttemptBudget {
            anyhow::anyhow!("route attempt budget exceeded before the backend response head")
        } else {
            anyhow::anyhow!("route request deadline exceeded before the backend response head")
        };
        Self {
            inner,
            handoff: crate::http3::route_deadline::expiry_handoff(expiry),
            graceful_close: false,
            read_timeout: true,
            route_deadline: Some(expiry),
            authorization_expiry: None,
            client_deadline_expired: false,
            client_request_fault: None,
        }
    }

    /// The route rule's deadline that ended this attempt, when one did (see
    /// [`Self::route_deadline`]).
    pub(crate) fn route_deadline_expiry(&self) -> Option<crate::proxy::RouteDeadlineExpiry> {
        self.route_deadline
    }

    pub(crate) fn lifetime_expired(&self) -> bool {
        self.authorization_expiry.is_some() || self.client_deadline_expired
    }

    pub(crate) fn client_deadline_expired(&self) -> bool {
        self.client_deadline_expired
    }

    /// A post-wire failure reading the client's own request upload (issue
    /// #6772). The backend stream is already open, so it is post-wire like any
    /// other mid-upload failure; the typed fault decides the gateway terminal.
    pub(crate) fn client_request(
        fault: H3ClientRequestFault,
        error: impl Into<anyhow::Error>,
    ) -> Self {
        let mut error = Self::post_wire(error);
        error.client_request_fault = Some(fault);
        error
    }

    /// [`Self::client_request`] for a client fault observed while the dispatch
    /// may not have handed the request to the backend yet: `request_on_wire`
    /// is whether the backend stream had opened.
    pub(crate) fn client_request_at_handoff(
        fault: H3ClientRequestFault,
        error: impl Into<anyhow::Error>,
        request_on_wire: bool,
    ) -> Self {
        let mut error = Self::client_request(fault, error);
        error.handoff = H3AttemptHandoff::from_request_on_wire(request_on_wire);
        error
    }

    /// The client-upload fault that ended this request, when one did.
    pub(crate) fn client_request_fault(&self) -> Option<H3ClientRequestFault> {
        self.client_request_fault
    }

    /// Settle a gateway-terminated upload read against the client's
    /// connection (issue #6772): when the client closed that connection, the
    /// fault is its abort. A read on a connection the client closed can fail
    /// as an unclassified closed stream rather than as the connection error,
    /// so the connection's own close reason is the proof. Every other error,
    /// and a connection the gateway closed or that timed out, is unchanged.
    pub(crate) fn with_peer_closed_upload(
        mut self,
        peer: Option<&crate::plugins::PeerConnectionSignal>,
    ) -> Self {
        if self.client_request_fault == Some(H3ClientRequestFault::GatewayTerminated)
            && let Some(abort) = ProvenClientAbort::from_peer_connection(peer)
        {
            self.client_request_fault = Some(H3ClientRequestFault::Abort(abort));
        }
        self
    }

    /// The proven client abort that ended this request, when one did. Only
    /// this, never the error class or text, selects the `499` / `CANCELLED`
    /// client-abort terminal.
    pub(crate) fn proven_client_abort(&self) -> Option<ProvenClientAbort> {
        match self.client_request_fault {
            Some(H3ClientRequestFault::Abort(abort)) => Some(abort),
            _ => None,
        }
    }

    pub(crate) fn authorization_expiry(
        &self,
    ) -> Option<crate::proxy::auth_lifetime::StreamAuthTermination> {
        self.authorization_expiry
    }

    /// Borrow the underlying error for downcast / display / `tracing` use.
    pub fn as_error(&self) -> &anyhow::Error {
        &self.inner
    }

    /// Returns `true` if the request was committed to the wire on any
    /// attempt covered by this error, so the backend may have executed it.
    pub fn request_on_wire(&self) -> bool {
        self.handoff.request_on_wire()
    }

    /// Whether this error is a connect-phase connection failure: the H3
    /// `BackendResponse::connection_error` before class-based neutralization.
    /// Equal to `!request_on_wire()` except for an attempt the gateway never
    /// started (a route deadline spent before dispatch) or refused locally
    /// before sending request bytes (a header section over the backend's
    /// advertised `SETTINGS_MAX_FIELD_SECTION_SIZE`), which are neither.
    pub(crate) fn connection_error(&self) -> bool {
        self.handoff.connection_error() && !self.is_request_header_section_too_large()
    }

    /// How far the failed attempt got toward the backend.
    pub(crate) fn handoff(&self) -> H3AttemptHandoff {
        self.handoff
    }

    /// Whether the failure is a gateway-side internal fault — the backend TLS
    /// client configuration could not be built
    /// ([`crate::connection_pool::BackendTlsConfigUnavailable`]) — rather than
    /// anything the backend did. Native gRPC maps it to `INTERNAL` and keeps
    /// it neutral for backend health (#6773).
    pub fn is_gateway_internal(&self) -> bool {
        self.inner
            .chain()
            .any(|cause| cause.is::<crate::connection_pool::BackendTlsConfigUnavailable>())
    }

    /// Returns `true` if this error originates from a graceful remote
    /// close (`H3_NO_ERROR` `ApplicationClose` or `GOAWAY`/`RemoteClosing`)
    /// at the response read boundary. Gateway dispatch sites use this
    /// signal to suppress `mark_h3_unsupported`: the in-flight request
    /// still 502s (no headers to forward), but the next request must
    /// stay on H3 — `H3_NO_ERROR` is the peer's spec-legal teardown
    /// signal, not a transport-level capability failure.
    pub fn is_graceful_close(&self) -> bool {
        self.graceful_close
    }

    /// Returns `true` if this error originates from a
    /// `backend_read_timeout_ms` or `backend_write_timeout_ms` deadline
    /// expiring (header wait, buffered body drain, or a parked request-body
    /// write). Gateway dispatch sites use this typed signal to return 504
    /// Backend timeout (consistent with the direct-H2 / HBONE timeout arms)
    /// and to classify as `ReadWriteTimeout` deterministically. These
    /// timeouts do not trigger `mark_h3_unsupported`.
    pub fn is_read_timeout(&self) -> bool {
        self.read_timeout
    }

    /// The read timeout that ended a wait for backend stream credit (issue
    /// #7866): the cached connection is healthy, only at the backend's
    /// concurrent-stream limit, so callers keep it pooled.
    pub fn is_stream_credit_timeout(&self) -> bool {
        self.read_timeout && self.inner.downcast_ref::<H3StreamCreditTimeout>().is_some()
    }

    /// The request's own header section — either the initial HEADERS frame or
    /// a client-supplied trailer section — exceeds the backend's advertised
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114 §4.2.2), so h3 refused to
    /// send it. The connection is unaffected and any other connection to the
    /// same backend refuses the same field section, so the pool neither evicts
    /// the connection nor reconnects for it.
    pub fn is_request_header_section_too_large(&self) -> bool {
        self.request_stream_open_failure()
            == Some(H3RequestStreamOpenFailure::HeaderSectionTooLarge)
            || self.is_request_trailers_too_large()
    }

    /// Client-supplied request trailers on an open backend stream exceeded the
    /// backend's advertised `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114 §4.2.2),
    /// so `RequestStream::send_trailers` refused to send them.
    pub(crate) fn is_request_trailers_too_large(&self) -> bool {
        self.inner
            .downcast_ref::<H3RequestTrailersTooLarge>()
            .is_some()
    }

    /// The code with which the backend ended this request's stream, when that
    /// is what ended the attempt: a reset of the response, or a stop of the
    /// request upload or of its HEADERS.
    fn backend_stream_termination(&self) -> Option<h3::error::Code> {
        if let Some(terminated) = self.inner.downcast_ref::<H3BackendStreamTerminated>() {
            return Some(terminated.code);
        }
        match self.request_stream_open_failure() {
            Some(H3RequestStreamOpenFailure::StreamTerminatedByBackend { code }) => Some(code),
            _ => None,
        }
    }

    /// The backend refused this request without processing it
    /// (`H3_REQUEST_REJECTED`, RFC 9114 §4.1.1).
    fn is_request_rejected_by_backend(&self) -> bool {
        self.backend_stream_termination() == Some(h3::error::Code::H3_REQUEST_REJECTED)
    }

    /// Settle the failure of a request whose whole body the caller still holds.
    ///
    /// Such a request can be sent again when the backend proves that it did not
    /// process it, so a rejected one counts as never having reached the
    /// backend's application layer: `retry_on_connect_failure` may replay any
    /// method, within `max_retries`. A streamed upload keeps its post-wire
    /// handoff, because the client's body is gone.
    fn with_replayable_body(mut self) -> Self {
        if self.is_request_rejected_by_backend() {
            self.handoff = H3AttemptHandoff::PreWire;
        }
        self
    }

    #[cfg(test)]
    pub(crate) fn request_header_section_too_large_for_test() -> Self {
        h3_request_stream_open_error(
            H3RequestStreamOpenFailure::HeaderSectionTooLarge,
            "send_request failed: Header too big: actual size 4096 exceeds max size 1024"
                .to_string(),
        )
    }

    #[cfg(test)]
    pub(crate) fn request_trailers_too_large_for_test() -> Self {
        h3_request_trailers_too_large_error(
            "send request trailers failed: Header too big: actual size 4096 exceeds max size 1024"
                .to_string(),
        )
    }
    /// Why h3 `send_request` failed to open this request's stream, when that
    /// is what ended the attempt.
    fn request_stream_open_failure(&self) -> Option<H3RequestStreamOpenFailure> {
        self.inner
            .downcast_ref::<H3RequestStreamOpenFailed>()
            .map(|failed| failed.kind)
    }

    /// The request stream could not be opened because the connection itself
    /// can no longer open streams: a connection error, a `GOAWAY`, or a QUIC
    /// failure of the open. The one pre-wire failure that proves a pooled
    /// connection stale.
    fn is_connection_level_open_failure(&self) -> bool {
        self.request_stream_open_failure() == Some(H3RequestStreamOpenFailure::ConnectionUnusable)
    }
}

/// Why h3 `send_request` failed to open one request stream (see
/// [`h3_send_request_error`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum H3RequestStreamOpenFailure {
    /// Request-scoped: h3 refused to send a header section larger than the
    /// backend's advertised `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114
    /// §4.2.2).
    HeaderSectionTooLarge,
    /// Request-scoped: the backend stopped or reset the new request stream
    /// with `code` (for example `H3_REQUEST_REJECTED`) before its HEADERS were
    /// fully written.
    StreamTerminatedByBackend { code: h3::error::Code },
    /// Connection-level: a connection error, the backend's `GOAWAY`, or a
    /// QUIC-layer failure of the open.
    ConnectionUnusable,
}

#[derive(Debug)]
struct H3RequestStreamOpenFailed {
    kind: H3RequestStreamOpenFailure,
    message: String,
}

impl std::fmt::Display for H3RequestStreamOpenFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for H3RequestStreamOpenFailed {}

/// The backend ended one open request stream with an HTTP/3 error code: it
/// reset its response, or stopped reading the request (`STOP_SENDING`). `h3`
/// reports both as `StreamError::RemoteTerminate`.
///
/// Typed so the code decides what the failure means for the request and for the
/// target's cached HTTP/3 capability (`h3_stream_termination_error_class`). The
/// connection, and every other request on it, is unaffected.
#[derive(Debug)]
struct H3BackendStreamTerminated {
    code: h3::error::Code,
    message: String,
}

impl std::fmt::Display for H3BackendStreamTerminated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for H3BackendStreamTerminated {}

/// The post-wire error for a failure on an open request stream, keeping the
/// code when the backend itself ended the stream.
fn h3_request_stream_failure(message: String, error: &h3::error::StreamError) -> H3PoolError {
    match error {
        h3::error::StreamError::RemoteTerminate { code, .. } => {
            H3PoolError::post_wire(H3BackendStreamTerminated {
                code: *code,
                message,
            })
        }
        _ => H3PoolError::post_wire(anyhow::anyhow!(message)),
    }
}

/// Client-supplied request trailers on an open backend stream exceeded the
/// backend's advertised `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114 §4.2.2).
///
/// Distinct from [`H3RequestStreamOpenFailed`]: the request stream already
/// opened (`request_on_wire() == true`, `connection_error() == false`), so it
/// is post-wire and must never be replayed, while remaining request-scoped,
/// non-retryable, and backend-health-neutral (`ErrorClass::RequestHeaderTooLarge`).
#[derive(Debug)]
struct H3RequestTrailersTooLarge {
    message: String,
}

impl std::fmt::Display for H3RequestTrailersTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for H3RequestTrailersTooLarge {}

/// Construct the typed post-wire [`H3PoolError`] for client-supplied request
/// trailers that exceeded the backend's advertised
/// `SETTINGS_MAX_FIELD_SECTION_SIZE`.
pub(crate) fn h3_request_trailers_too_large_error(message: String) -> H3PoolError {
    H3PoolError::post_wire(H3RequestTrailersTooLarge { message })
}

/// Map a backend request-stream write error (`send_data`, `send_trailers`,
/// `finish`) onto [`H3PoolError`]. A typed `h3::error::StreamError::HeaderTooBig`
/// from `send_trailers` becomes the health-neutral client refusal
/// ([`h3_request_trailers_too_large_error`]), and a stream the backend stopped
/// keeps its code ([`H3BackendStreamTerminated`]); every other write error stays
/// a generic post-wire failure.
fn h3_write_stream_error<E>(op: &'static str, error: E) -> H3PoolError
where
    E: std::error::Error + 'static,
{
    let message = format!("{op} failed: {error}");
    let err_ref: &(dyn std::error::Error + 'static) = &error;
    match err_ref.downcast_ref::<h3::error::StreamError>() {
        Some(h3::error::StreamError::HeaderTooBig { .. }) => {
            h3_request_trailers_too_large_error(message)
        }
        Some(stream_error) => h3_request_stream_failure(message, stream_error),
        None => H3PoolError::post_wire(anyhow::anyhow!(message)),
    }
}

fn h3_request_stream_open_error(kind: H3RequestStreamOpenFailure, message: String) -> H3PoolError {
    let handoff = match kind {
        H3RequestStreamOpenFailure::HeaderSectionTooLarge => H3AttemptHandoff::RefusedPreWire,
        H3RequestStreamOpenFailure::StreamTerminatedByBackend { .. }
        | H3RequestStreamOpenFailure::ConnectionUnusable => H3AttemptHandoff::PreWire,
    };
    let mut err = H3PoolError::pre_wire(H3RequestStreamOpenFailed { kind, message });
    err.handoff = handoff;
    err
}

/// The pre-wire error for a failed h3 `send_request`. The text is unchanged
/// for every cause; the cause is typed so the pool evicts a pooled connection
/// only when the connection itself failed the open (see
/// [`cached_h3_failure_evicts_connection`]), and so dispatchers classify an
/// oversized request header section as the health-neutral client refusal
/// (`ErrorClass::RequestHeaderTooLarge`, HTTP `431` / gRPC
/// `RESOURCE_EXHAUSTED`) with `connection_error() == false` rather than a
/// backend connect failure.
fn h3_send_request_error(error: h3::error::StreamError) -> H3PoolError {
    let message = format!("send_request failed: {error}");
    let kind = match error {
        h3::error::StreamError::HeaderTooBig { .. } => {
            H3RequestStreamOpenFailure::HeaderSectionTooLarge
        }
        h3::error::StreamError::RemoteTerminate { code, .. } => {
            H3RequestStreamOpenFailure::StreamTerminatedByBackend { code }
        }
        _ => H3RequestStreamOpenFailure::ConnectionUnusable,
    };
    h3_request_stream_open_error(kind, message)
}

/// Whether a failed request on a cached pooled connection proves that the
/// connection can no longer serve new requests, so it must leave the pool.
///
/// Only connection-level failures evict:
/// - the QUIC connection has closed (peer `CONNECTION_CLOSE`, a transport or
///   h3 connection error, idle timeout, or a local close);
/// - the backend closed the connection gracefully (`GOAWAY` / `H3_NO_ERROR`),
///   so it accepts no new streams;
/// - the request stream could not be opened because the connection failed
///   the open (a connection error, a `GOAWAY`, a QUIC failure of the open).
///
/// Eviction needs that positive evidence. Every other failure leaves the
/// connection pooled: a fault in the client's own upload (abort, malformed
/// body or trailers, a body over the limit, a gateway-closed client stream),
/// the request's authorization lifetime or client deadline, a route deadline,
/// a stream-credit wait, a header section over the backend's advertised
/// limit, a backend stop or reset of the new stream, a request the backend
/// rejected unprocessed (`H3_REQUEST_REJECTED`), a request the gateway could
/// not build, and any post-wire stream error (a backend reset of that
/// one stream, a read or write timeout) on a connection that is still open.
/// Such a failure says nothing about the connection the other requests
/// share, so it stays warm for them.
///
/// A request-scoped cause wins over a connection that closed while it was
/// being reported: the buffered and streaming-response callers reopen the
/// request on another connection whenever this returns `true`, and a
/// request-scoped failure goes back to the gateway's retry policy instead. The
/// closed connection does not linger: every pool lookup drops a closed or
/// draining connection.
fn cached_h3_failure_evicts_connection(
    error: &H3PoolError,
    connection: &quinn::Connection,
) -> bool {
    if cached_h3_failure_is_request_scoped(error) {
        return false;
    }
    connection.close_reason().is_some()
        || error.is_graceful_close()
        || error.is_connection_level_open_failure()
}

/// Whether a failed request ended for a reason scoped to that one request,
/// not to the connection it ran on (see [`cached_h3_failure_evicts_connection`]).
/// The pool does not reopen such a request on another connection itself; the
/// gateway's retry policy decides whether it is retried.
fn cached_h3_failure_is_request_scoped(error: &H3PoolError) -> bool {
    error.client_request_fault().is_some()
        || error.lifetime_expired()
        || error.is_stream_credit_timeout()
        || error.route_deadline_expiry().is_some()
        || error.is_request_trailers_too_large()
        || error.is_request_rejected_by_backend()
        || matches!(
            error.request_stream_open_failure(),
            Some(
                H3RequestStreamOpenFailure::HeaderSectionTooLarge
                    | H3RequestStreamOpenFailure::StreamTerminatedByBackend { .. }
            )
        )
}

/// A request waited longer than its bound for the backend to allow a new
/// request stream (issue #7866).
#[derive(Debug)]
struct H3StreamCreditTimeout {
    timeout_ms: u64,
}

impl std::fmt::Display for H3StreamCreditTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "timed out after {}ms waiting for the HTTP/3 backend to allow a new request \
             stream (the pooled connection is at the backend's concurrent-stream limit)",
            self.timeout_ms
        )
    }
}

impl std::error::Error for H3StreamCreditTimeout {}

impl std::fmt::Display for H3PoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.inner, f)
    }
}

impl std::error::Error for H3PoolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        // `anyhow::Error::source()` walks through the chain to the next
        // typed cause — exactly what classifiers expect.
        self.inner.source()
    }
}

/// Convenience: lets callers pass `&H3PoolError` directly to classifiers
/// that take `&(dyn std::error::Error + 'static)` (e.g.
/// [`classify_http3_error`] and the H3 dispatcher's `classify_h3_error`
/// wrapper).
///
/// Without this impl, every call site would need a manual
/// `e.as_error().as_ref()` to peel back to the inner anyhow chain —
/// `anyhow::Error::deref` returns `&(dyn Error + Send + Sync + 'static)`,
/// not the same trait-object shape the classifier signature expects, and
/// `H3PoolError::as_error()` returns the wrapper rather than a trait
/// object. Implementing `AsRef<dyn Error + Send + Sync + 'static>`
/// lets `e.as_ref()` flow through the wrapper to the inner anyhow's
/// `as_ref()` in one step, which the Rust trait-object upcast at the
/// classifier signature accepts.
///
/// Net effect at call sites: `classify_h3_error(e.as_ref())` reads as
/// "classify the underlying error chain" without leaking the
/// `H3PoolError` -> `anyhow::Error` -> `dyn Error` shuffle.
impl AsRef<dyn std::error::Error + Send + Sync + 'static> for H3PoolError {
    fn as_ref(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
        self.inner.as_ref()
    }
}

/// Result type alias for the H3 pool.
pub type H3PoolResult<T> = std::result::Result<T, H3PoolError>;

fn should_probe_selected_h3_cache_after_fast_path(fast_path_failed_pre_wire: bool) -> bool {
    !fast_path_failed_pre_wire
}

/// One admitted request's absolute lifetime, shared by cached and fresh attempts.
#[derive(Clone, Copy)]
pub(crate) struct H3Authorization<'a> {
    plan: Option<&'a crate::proxy::RequestAuthLifetimePlan>,
    client_deadline_at: Option<tokio::time::Instant>,
    /// When a streamed client upload must have reached the backend whole
    /// ([`Self::bounding_upload`]). `None` outside the upload phase, and for a
    /// route with no `backend_read_timeout_ms`.
    upload_at: Option<tokio::time::Instant>,
}

impl<'a> H3Authorization<'a> {
    pub(crate) fn new(
        client_deadline_at: Option<tokio::time::Instant>,
        plan: Option<&'a crate::proxy::RequestAuthLifetimePlan>,
    ) -> Self {
        Self {
            plan,
            client_deadline_at,
            upload_at: None,
        }
    }

    /// These bounds for the upload phase of a streamed request, which also has
    /// to end within the route's response-header bound (`timeout_ms`, `0` =
    /// unbounded), measured from now: the moment the backend stream opened.
    ///
    /// The other streamed-upload dispatchers count the client's upload time
    /// against that bound too, so an upload that stops arriving cannot hold a
    /// request stream on the shared backend connection. The bound is absolute,
    /// so frames that trickle in do not extend it.
    pub(crate) fn bounding_upload(self, timeout_ms: u64) -> Self {
        let upload_at = if timeout_ms > 0 {
            tokio::time::Instant::now().checked_add(Duration::from_millis(timeout_ms))
        } else {
            None
        };
        Self { upload_at, ..self }
    }

    /// Refuse an upload whose bound has passed, for a frame that carries no
    /// payload: it is no progress, and no backend write follows that would
    /// check the bound.
    fn refuse_elapsed_upload(self) -> H3PoolResult<()> {
        match self.upload_at {
            Some(at) if tokio::time::Instant::now() >= at => Err(h3_client_upload_stalled_error()),
            _ => Ok(()),
        }
    }

    /// No authorization plan and no client deadline: only the operator's own
    /// protocol timeouts bound this request.
    fn is_unbounded(self) -> bool {
        self.plan.is_none() && self.client_deadline_at.is_none()
    }

    fn compose(
        self,
        protocol_at: Option<tokio::time::Instant>,
    ) -> crate::proxy::DispatchPhaseBound {
        let earliest =
            |a: Option<tokio::time::Instant>, b: Option<tokio::time::Instant>| match (a, b) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        let phase_at = earliest(
            self.client_deadline_at,
            earliest(self.upload_at, protocol_at),
        );
        crate::proxy::compose_dispatch_phase_auth_bound(phase_at, self.plan)
    }
}

fn h3_authorization_error(
    bound: crate::proxy::DispatchPhaseBound,
    auth: H3Authorization<'_>,
    handed_to_backend: bool,
) -> H3PoolError {
    let termination = crate::proxy::dispatch_phase_authorization_expiry(bound, auth.plan);
    let mut error = if handed_to_backend {
        H3PoolError::post_wire(anyhow::anyhow!("authorization lifetime expired"))
    } else {
        H3PoolError::pre_wire(anyhow::anyhow!("authorization lifetime expired"))
    };
    error.authorization_expiry = termination;
    if !bound.authorization_wins && bound.at == auth.client_deadline_at && bound.at.is_some() {
        error.client_deadline_expired = true;
        error.inner = anyhow::anyhow!("client RPC deadline exceeded");
    }
    error
}

/// Pool hits finish before any timer is armed. Completed errors must still
/// yield to the captured authorization bound before transport classification.
pub(crate) async fn await_h3_checkout<F, T>(
    auth: H3Authorization<'_>,
    checkout: F,
) -> H3PoolResult<T>
where
    F: std::future::Future<Output = Result<T, anyhow::Error>>,
{
    let dispatch = auth.compose(None);
    let bound = crate::proxy::compose_backend_handoff_bound(None, dispatch);
    match crate::proxy::await_backend_handoff_result(bound, checkout).await {
        Ok(result) => result.map_err(H3PoolError::pre_wire),
        Err(_) => Err(h3_authorization_error(dispatch, auth, false)),
    }
}

/// Cold H3 checkout gives the admitted lifetime precedence over an equal
/// operator connect deadline. The response-header composer keeps its existing
/// operator-first ties for the other protocol paths.
fn compose_h3_connection_checkout_bound(
    connect_at: Option<tokio::time::Instant>,
    dispatch: crate::proxy::DispatchPhaseBound,
) -> crate::proxy::BackendHandoffBound {
    let lifetime = crate::proxy::compose_backend_handoff_bound(None, dispatch);
    match connect_at {
        Some(connect) if lifetime.at.is_none_or(|at| connect < at) => {
            crate::proxy::BackendHandoffBound {
                at: Some(connect),
                source: crate::proxy::BackendHandoffBoundSource::ResponseHeader,
            }
        }
        _ => lifetime,
    }
}

/// The creator keeps its typed source; waiters receive the pool's cloneable
/// class, context, and transport timing. Neither shape carries request auth.
#[derive(Debug)]
struct H3ConnectionCreateError {
    inner: anyhow::Error,
    shared: crate::pool::SharedPoolCreateError,
}

impl H3ConnectionCreateError {
    fn capture(inner: anyhow::Error, connect_at: Option<&OnceLock<tokio::time::Instant>>) -> Self {
        let occurred_at = tokio::time::Instant::now();
        let connect_deadline = connect_at.and_then(|at| at.get().copied());
        // Tokio's candidate timeout polls the dial before its elapsed timer.
        // A ready failure on a delayed poll can therefore be non-timeout even
        // after the operator bound. Capture the transport winner BEFORE pool
        // publication, independently of every caller's authorization/client
        // lifetime. Timely failures retain their original typed source/context.
        let inner = if connect_deadline.is_some_and(|at| at <= occurred_at) {
            std::io::Error::new(std::io::ErrorKind::TimedOut, inner).into()
        } else {
            inner
        };
        let shared = crate::pool::SharedPoolCreateError::capture(inner.as_ref());
        let deadline_at = if shared.error_class() == crate::retry::ErrorClass::ConnectionTimeout {
            connect_deadline
        } else {
            None
        };
        Self {
            inner,
            shared: shared.with_failure_timing(crate::pool::PoolCreateFailureTiming {
                occurred_at,
                deadline_at,
            }),
        }
    }
}

impl std::fmt::Display for H3ConnectionCreateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.inner, f)
    }
}

impl std::error::Error for H3ConnectionCreateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.inner.as_ref())
    }
}

impl crate::pool::ShareablePoolCreateError for H3ConnectionCreateError {
    fn to_shared(&self) -> crate::pool::SharedPoolCreateError {
        self.shared.clone()
    }
}

impl From<crate::pool::SharedPoolCreateError> for H3ConnectionCreateError {
    fn from(shared: crate::pool::SharedPoolCreateError) -> Self {
        Self {
            inner: anyhow::Error::new(shared.clone()),
            shared,
        }
    }
}

/// The cold-connect deadline starts after DNS, at the candidate dial, and
/// includes QUIC/TLS and H3 readiness. The creator publishes that instant before
/// polling the dial. A late checkout wake must keep this earlier winner rather
/// than reclassifying its connect error against a later authorization deadline.
async fn await_h3_connection_checkout<F, T>(
    auth: H3Authorization<'_>,
    connect_at: &OnceLock<tokio::time::Instant>,
    checkout: F,
    connect_error: impl FnOnce() -> anyhow::Error,
) -> H3PoolResult<T>
where
    F: std::future::Future<Output = Result<T, anyhow::Error>>,
{
    let dispatch = auth.compose(None);
    let initial = crate::proxy::compose_backend_handoff_bound(None, dispatch);
    let result = crate::proxy::await_backend_handoff_bound(initial, checkout).await;
    if let Ok(Err(error)) = &result
        && let Some(create_error) = error.downcast_ref::<H3ConnectionCreateError>()
        && let Some(timing) = create_error.shared.failure_timing()
    {
        // The adapter already selected the transport winner before publication:
        // an elapsed operator bound keeps its instant, while a timely failure
        // keeps its captured occurrence and original typed class/context.
        // Compare these facts with THIS caller's admitted lifetime, never with
        // the creator's plan or the waiter's wake clock. Lifetime wins ties.
        let failure_at = timing
            .deadline_at
            .map_or(timing.occurred_at, |at| at.min(timing.occurred_at));
        if dispatch.at.is_some_and(|at| at <= failure_at) {
            return Err(h3_authorization_error(dispatch, auth, false));
        }
        // Preserve the original typed/source error and shared context rather
        // than manufacturing a timeout from the waiter's own destination.
        return match result {
            Ok(result) => result.map_err(H3PoolError::pre_wire),
            Err(_) => Err(h3_authorization_error(dispatch, auth, false)),
        };
    }
    let bound = compose_h3_connection_checkout_bound(connect_at.get().copied(), dispatch);
    // Only the creator has a connect instant. Pool waiters keep their own
    // admitted lifetime; they do not inherit another request's authorization.
    // A connection that WAS established is never reclassified here: a late
    // scheduler wake past the connect instant must not report a successful
    // dial as `ConnectionTimeout` (tripping the breaker or marking the backend
    // H3-unsupported). Its authorization lifetime is still enforced by the
    // per-poll gate on the request send that follows.
    if !matches!(&result, Ok(Ok(_)))
        && let Some(source) = bound.elapsed()
    {
        return Err(match source {
            crate::proxy::BackendHandoffBoundSource::ResponseHeader => {
                H3PoolError::pre_wire(connect_error())
            }
            _ => h3_authorization_error(dispatch, auth, false),
        });
    }
    match result {
        Ok(result) => result.map_err(H3PoolError::pre_wire),
        Err(_) => Err(h3_authorization_error(dispatch, auth, false)),
    }
}

/// The captured cold-checkout class, handoff, and lifetime source.
#[doc(hidden)]
pub type H3ConnectionCheckoutErrorForTest = (
    Option<crate::proxy::auth_lifetime::StreamAuthTermination>,
    bool,
    bool,
    crate::retry::ErrorClass,
);

/// Controlled clock/checkout access to the production cold-connect composer.
#[doc(hidden)]
pub async fn await_h3_connection_checkout_for_test<F, T>(
    client_at: Option<tokio::time::Instant>,
    plan: Option<&crate::proxy::RequestAuthLifetimePlan>,
    connect_at: &OnceLock<tokio::time::Instant>,
    checkout: F,
) -> Result<T, H3ConnectionCheckoutErrorForTest>
where
    F: std::future::Future<Output = Result<T, anyhow::Error>>,
{
    await_h3_connection_checkout(
        H3Authorization::new(client_at, plan),
        connect_at,
        checkout,
        || {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "captured cold connect timeout",
            )
            .into()
        },
    )
    .await
    .map_err(h3_connection_checkout_error_for_test)
}

fn h3_connection_checkout_error_for_test(error: H3PoolError) -> H3ConnectionCheckoutErrorForTest {
    h3_connection_checkout_metadata_for_test(&error)
}

/// Borrow checkout metadata without consuming the typed error or its source chain.
/// Returns authorization expiry, wire commitment, client expiry, and the verified error class.
#[doc(hidden)]
pub fn h3_connection_checkout_metadata_for_test(
    error: &H3PoolError,
) -> H3ConnectionCheckoutErrorForTest {
    (
        error.authorization_expiry(),
        error.request_on_wire(),
        error.client_deadline_expired(),
        if error.lifetime_expired() {
            crate::retry::ErrorClass::ClientDisconnect
        } else {
            classify_http3_error(error.as_ref())
        },
    )
}

/// Check before EVERY poll, including the poll that opens a QUIC stream or
/// writes HEADERS after stream-credit readiness. No await separates the check
/// from that poll. An immediately-ready phase never arms a timer.
pub(crate) async fn await_h3_dispatch<F, T>(
    auth: H3Authorization<'_>,
    handed_to_backend: bool,
    protocol_at: Option<tokio::time::Instant>,
    work: F,
) -> H3PoolResult<T>
where
    F: std::future::Future<Output = H3PoolResult<T>>,
{
    let dispatch = auth.compose(protocol_at);
    let bound = crate::proxy::compose_backend_handoff_bound(None, dispatch);
    match crate::proxy::await_backend_dispatch_bound(bound, work).await {
        // The bound is checked before every poll, but a poll that began in time
        // can still complete with a failure after it. That failure settles as
        // the bound, exactly as the expiry arm below (issue #6976); an error
        // the work already typed as a lifetime expiry keeps its own terminal.
        Ok(Err(error)) if error.lifetime_expired() || bound.elapsed().is_none() => Err(error),
        Ok(Ok(value)) => Ok(value),
        Ok(Err(_)) | Err(_)
            if dispatch.authorization_wins || dispatch.at == auth.client_deadline_at =>
        {
            Err(h3_authorization_error(dispatch, auth, handed_to_backend))
        }
        Ok(Err(_)) | Err(_) => Err(H3PoolError::read_timeout(anyhow::anyhow!(
            "recv_response read timeout"
        ))),
    }
}

/// Wait for the client's next read of a streamed upload (a DATA frame, the
/// trailer section, or the end) under `auth`'s bounds, including the upload
/// bound ([`H3Authorization::bounding_upload`]).
///
/// The gateway has handed the backend everything the client sent when it waits
/// here, so an upload bound that ends this wait is the client's timeout
/// ([`H3ClientRequestFault::UploadStalled`]), never the backend's. A frame that
/// is already there is returned even at the bound: the write that relays it
/// checks the same bound and settles as the backend timeout, as an upload that
/// is still arriving does on the other dispatchers. An authorization lifetime
/// or client deadline is still checked before every poll.
///
/// `timer` belongs to the whole upload. Every instant `auth` composes is
/// absolute, so the first read that has to wait arms it, later reads poll the
/// same timer, and an upload that never waits arms none.
pub(crate) async fn await_h3_client_upload<F>(
    auth: H3Authorization<'_>,
    mut timer: std::pin::Pin<&mut Option<tokio::time::Sleep>>,
    read: F,
) -> H3PoolResult<F::Output>
where
    F: std::future::Future,
{
    let bound = auth.compose(None);
    let Some(at) = bound.at else {
        return Ok(read.await);
    };
    let lifetime_owns = bound.authorization_wins || bound.at == auth.client_deadline_at;
    tokio::pin!(read);
    let output = std::future::poll_fn(|cx| {
        if lifetime_owns && tokio::time::Instant::now() >= at {
            return std::task::Poll::Ready(None);
        }
        if let std::task::Poll::Ready(output) = std::future::Future::poll(read.as_mut(), cx) {
            return std::task::Poll::Ready(Some(output));
        }
        if timer.is_none() {
            timer.set(Some(tokio::time::sleep_until(at)));
        }
        match timer.as_mut().as_pin_mut() {
            Some(expiry) => std::future::Future::poll(expiry, cx).map(|()| None),
            None => std::task::Poll::Pending,
        }
    })
    .await;
    match output {
        Some(output) => Ok(output),
        None if lifetime_owns => Err(h3_authorization_error(bound, auth, true)),
        None => Err(h3_client_upload_stalled_error()),
    }
}

/// A write keeps its own idle watermark and the request's absolute lifetime.
/// Capturing their winner before polling preserves attribution on a late wake.
pub(crate) async fn await_h3_write_under_authorization<F, T, E>(
    auth: H3Authorization<'_>,
    timeout_ms: u64,
    write: F,
    op: &'static str,
) -> H3PoolResult<T>
where
    F: std::future::Future<Output = Result<T, E>>,
    E: std::error::Error + 'static,
{
    let protocol_at = if timeout_ms > 0 {
        tokio::time::Instant::now().checked_add(Duration::from_millis(timeout_ms))
    } else {
        None
    };
    let dispatch = auth.compose(protocol_at);
    let bound = crate::proxy::compose_backend_handoff_bound(None, dispatch);
    let work = async {
        write
            .await
            .map_err(|error| h3_write_stream_error(op, error))
    };
    match crate::proxy::await_backend_dispatch_bound(bound, work).await {
        // A write poll that began in time can still fail after the bound; that
        // failure settles as the bound, exactly as the expiry arms below (issue
        // #6976).
        Ok(Err(error)) if bound.elapsed().is_none() => Err(error),
        Ok(Ok(value)) => Ok(value),
        Ok(Err(_)) | Err(_)
            if dispatch.authorization_wins || dispatch.at == auth.client_deadline_at =>
        {
            Err(h3_authorization_error(dispatch, auth, true))
        }
        // The response-header bound passed while the backend still had upload
        // data to take: the backend's timeout, like the write watermark.
        Ok(Err(_)) | Err(_) if auth.upload_at.is_some() && dispatch.at == auth.upload_at => {
            Err(H3PoolError::write_timeout(anyhow::anyhow!(
                "the response-header bound expired while the request upload was still being relayed"
            )))
        }
        Ok(Err(_)) | Err(_) => Err(H3PoolError::write_timeout(anyhow::anyhow!(
            "backend request body write timeout after {timeout_ms}ms"
        ))),
    }
}

/// [`await_h3_write_under_authorization`] for streamed upload DATA, where
/// `timeout_ms` bounds how long the backend accepts nothing at all.
///
/// A batch is much larger than the packet-sized chunk it replaces. Each byte the
/// transport accepts from it starts a new idle wait, so a backend that grants
/// flow-control credit slowly is not timed out for the size of the batch. The
/// absolute bounds in `auth` are not extended.
pub(crate) async fn await_h3_upload_write_under_authorization<F, E>(
    auth: H3Authorization<'_>,
    timeout_ms: u64,
    progress: &H3UploadProgress,
    write: F,
) -> H3PoolResult<()>
where
    F: std::future::Future<Output = Result<(), E>>,
    E: std::error::Error + 'static,
{
    use std::task::Poll;

    tokio::pin!(write);
    loop {
        let accepted = progress.accepted();
        let written_or_advanced = std::future::poll_fn(|cx| match write.as_mut().poll(cx) {
            Poll::Ready(result) => Poll::Ready(result.map(|()| true)),
            Poll::Pending if progress.accepted() != accepted => Poll::Ready(Ok(false)),
            Poll::Pending => Poll::Pending,
        });
        if await_h3_write_under_authorization(auth, timeout_ms, written_or_advanced, "send_data")
            .await?
        {
            return Ok(());
        }
    }
}

async fn send_h3_buffered_body_under_authorization<S>(
    stream: &mut h3::client::RequestStream<S, H3BackendData>,
    body: bytes::Bytes,
    timeout_ms: u64,
    auth: H3Authorization<'_>,
) -> H3PoolResult<()>
where
    S: h3::quic::SendStream<H3BackendData>,
{
    for chunk in H3BufferedBodyChunks::new(body).map(H3BackendData::from) {
        await_h3_write_under_authorization(auth, timeout_ms, stream.send_data(chunk), "send_data")
            .await?;
    }
    Ok(())
}

/// Open the backend request stream, bounding the wait for stream credit
/// (issue #7866).
///
/// `send_request` opens a QUIC bidirectional stream, and that waits until the
/// backend's `MAX_STREAMS` credit allows one: a pooled connection whose
/// streams are all held by long responses (SSE, long polls) parks every
/// further request here. The response-header bound
/// (`backend_read_timeout_ms`, `0` = unbounded) caps that wait the way it caps
/// a pooled HTTP/1.1 checkout and an HTTP/2 stream parked at the peer's
/// concurrent-stream limit. The request's authorization lifetime and client
/// deadline still bound the whole open. Expiry is the typed read timeout
/// (`504`, `ReadWriteTimeout`), conservatively counted as on the wire so it is
/// never replayed on another connection, and it does not downgrade the
/// target's HTTP/3 capability.
///
/// The bound covers only the credit wait, checked before every poll. Once
/// QUIC grants the stream, h3 is writing the HEADERS frame, and cancelling
/// then would finish the stream after a truncated frame (a connection error
/// for every request on it), so the open runs to completion and the request
/// proceeds under its own write and header-wait bounds. An expiry observed
/// late is attributed to whichever of the credit bound and the authorization
/// lifetime / client deadline comes first. The full-duplex gRPC opener is bounded by its
/// caller's absolute dispatch deadline instead.
async fn open_h3_backend_request_stream(
    send_request: &mut H3SendRequest,
    req: Request<()>,
    stream_open_timeout_ms: u64,
    auth: H3Authorization<'_>,
) -> H3PoolResult<H3RequestStream> {
    let open = H3_REQUEST_STREAM_OPENED.scope(AtomicBool::new(false), async {
        send_request
            .send_request(req)
            .await
            .map(|stream| H3BackendStream::new(stream, send_request.clone()))
            .map_err(h3_send_request_error)
    });
    tokio::pin!(open);
    let credit_deadline = if stream_open_timeout_ms > 0 {
        tokio::time::Instant::now().checked_add(Duration::from_millis(stream_open_timeout_ms))
    } else {
        None
    };
    let Some(credit_deadline) = credit_deadline else {
        return await_h3_dispatch(auth, false, None, open).await;
    };
    // An expiry observed late belongs to the earlier bound. When the credit
    // bound is not later than the request's authorization lifetime and client
    // deadline, it is checked on its own first.
    let credit_first = auth
        .compose(None)
        .at
        .is_none_or(|lifetime_at| credit_deadline <= lifetime_at);
    if credit_first {
        if let Some(settled) =
            await_h3_stream_credit(open.as_mut(), credit_deadline, stream_open_timeout_ms).await
        {
            return settled;
        }
        // The stream is open and its HEADERS write is in progress: finish it
        // rather than truncate the frame.
        return await_h3_dispatch(auth, false, None, open).await;
    }
    await_h3_dispatch(auth, false, None, async {
        match await_h3_stream_credit(open.as_mut(), credit_deadline, stream_open_timeout_ms).await {
            Some(settled) => settled,
            None => open.await,
        }
    })
    .await
}

/// Wait for the request-stream open under the credit deadline. `Some` is the
/// settled result; `None` means the bound passed while the stream's HEADERS
/// write was in progress, which the caller lets finish.
///
/// The deadline is checked before every poll, so a wake that arrives after it
/// cannot open a stream past the bound. A failure that completes after the
/// deadline without a stream settles as the bound, like any late failure under
/// [`await_h3_dispatch`]; once the stream opened, a failure is the write's own.
async fn await_h3_stream_credit<F>(
    mut open: std::pin::Pin<&mut tokio::task::futures::TaskLocalFuture<AtomicBool, F>>,
    deadline: tokio::time::Instant,
    timeout_ms: u64,
) -> Option<H3PoolResult<H3RequestStream>>
where
    F: std::future::Future<Output = H3PoolResult<H3RequestStream>>,
{
    let expiry = tokio::time::sleep_until(deadline);
    tokio::pin!(expiry);
    let waited = std::future::poll_fn(|cx| {
        if tokio::time::Instant::now() >= deadline {
            return std::task::Poll::Ready(None);
        }
        if let std::task::Poll::Ready(output) = std::future::Future::poll(open.as_mut(), cx) {
            return std::task::Poll::Ready(Some(output));
        }
        std::future::Future::poll(expiry.as_mut(), cx).map(|()| None)
    })
    .await;
    let late = tokio::time::Instant::now() >= deadline;
    let timed_out = || {
        Err(H3PoolError::read_timeout(H3StreamCreditTimeout {
            timeout_ms,
        }))
    };
    match waited {
        Some(Ok(stream)) => Some(Ok(stream)),
        Some(Err(error)) if !late => Some(Err(error)),
        Some(Err(error)) => Some(if h3_request_stream_opened(open.as_mut()) {
            Err(error)
        } else {
            timed_out()
        }),
        None if h3_request_stream_opened(open.as_mut()) => None,
        None => Some(timed_out()),
    }
}

/// Whether the scoped open was granted its stream (see `H3_REQUEST_STREAM_OPENED`).
fn h3_request_stream_opened<F: std::future::Future>(
    open: std::pin::Pin<&mut tokio::task::futures::TaskLocalFuture<AtomicBool, F>>,
) -> bool {
    open.take_value().is_some_and(AtomicBool::into_inner)
}

async fn recv_h3_response_under_authorization(
    stream: &mut H3RequestStream,
    read_timeout_ms: u64,
    auth: H3Authorization<'_>,
) -> H3PoolResult<http::Response<()>> {
    await_h3_response_header_wait(
        auth,
        read_timeout_ms,
        recv_h3_response_with_timeout(stream, read_timeout_ms),
    )
    .await
}

/// Bound a response-header receive that already applies `read_timeout_ms`
/// itself by the request's authorization plan and client deadline.
async fn await_h3_response_header_wait<F, T>(
    auth: H3Authorization<'_>,
    read_timeout_ms: u64,
    recv: F,
) -> H3PoolResult<T>
where
    F: std::future::Future<Output = H3PoolResult<T>>,
{
    // With no authorization plan and no client deadline there is nothing to
    // compose with the read timeout `recv_h3_response_with_timeout` already
    // applies, so an unauthenticated request skips the outer bound and its
    // second timer.
    if auth.is_unbounded() {
        return recv.await;
    }
    let protocol_at = if read_timeout_ms > 0 {
        tokio::time::Instant::now().checked_add(Duration::from_millis(read_timeout_ms))
    } else {
        None
    };
    await_h3_dispatch(auth, true, protocol_at, recv).await
}

/// Controlled clock/receive access to the production response-header wait.
#[doc(hidden)]
pub async fn await_h3_response_header_wait_for_test<F, T>(
    client_at: Option<tokio::time::Instant>,
    plan: Option<&crate::proxy::RequestAuthLifetimePlan>,
    read_timeout_ms: u64,
    recv: F,
) -> H3PoolResult<T>
where
    F: std::future::Future<Output = H3PoolResult<T>>,
{
    let auth = H3Authorization::new(client_at, plan);
    await_h3_response_header_wait(auth, read_timeout_ms, recv).await
}

/// Collect a retained response under the same admitted lifetime as checkout,
/// HEADERS, and upload. A retry never replaces the plan's absolute instant.
pub(crate) async fn buffer_h3_response_under_authorization(
    mut response: H3StreamingResponse,
    method: &str,
    max_response_body_size_bytes: usize,
    read_timeout_ms: u64,
    auth: H3Authorization<'_>,
) -> H3PoolResult<H3BufferedResponse> {
    let content_length = response
        .headers
        .get("content-length")
        .and_then(|value| value.parse().ok());
    let collect = async {
        drain_h3_response_body(
            &mut response.recv_stream,
            method,
            response.status,
            content_length,
            max_response_body_size_bytes,
            read_timeout_ms,
        )
        .await
        .map_err(|error| match error {
            H3BodyDrainError::ReadTimeout { .. } => {
                H3PoolError::read_timeout(anyhow::anyhow!("recv_data failed: {error}"))
            }
            other => H3PoolError::post_wire(anyhow::anyhow!("recv_data failed: {other}")),
        })
    };
    let (body, trailers) = await_h3_dispatch(auth, true, None, collect).await?;
    Ok(H3BufferedResponse {
        status: response.status,
        body,
        headers: response.headers,
        trailers,
    })
}

/// A native-H3 streaming request may reconnect after a cached-connection
/// failure only while the request is still pre-wire. `do_request_streaming_body`
/// does not poll the borrowed frontend body until `send_request` opens the
/// backend stream, so a pre-wire failure leaves that body untouched and safe to
/// forward on a fresh connection. Once `request_on_wire` is true, replay would
/// risk double-executing a non-idempotent gRPC call.
///
/// Only a stale connection justifies the reconnect: the open failed because
/// the connection did (`is_connection_level_open_failure`). Any other
/// pre-wire failure, request-scoped or a request the gateway could not build,
/// left the connection pooled and would fail the same way on a fresh one; the
/// gateway's retry policy decides whether that request is retried.
fn should_reconnect_streaming_body_after_cached_failure(error: &H3PoolError) -> bool {
    !error.request_on_wire()
        && !cached_h3_failure_is_request_scoped(error)
        && error.is_connection_level_open_failure()
}

/// Reconnect gate for the hyper-`Incoming` streaming variants, where the body
/// is moved into `do_request_streaming_incoming_body` instead of borrowed:
/// fall through to a fresh connection only when the cached-connection failure
/// was pre-wire AND the callee handed the un-polled body back. The two
/// conditions agree by construction, but requiring both means a mislabeled
/// error can never replay a body that may already have reached the backend.
fn incoming_body_for_reconnect<B>(error: &H3PoolError, recovered_body: Option<B>) -> Option<B> {
    recovered_body.filter(|_| should_reconnect_streaming_body_after_cached_failure(error))
}

/// Whether an H3 pool create failed SPECIFICALLY because the destination is
/// already at its DestinationRule `connectionPool.tcp.maxConnections` ceiling.
///
/// Thin adapter over [`crate::pool::is_max_connections_refusal`] for the
/// `anyhow` create surface, so the creator's typed chain and a coalesced
/// waiter's structural kind are recognized by ONE predicate shared with the
/// capability-probe path.
fn is_h3_max_connections_refusal(err: &anyhow::Error) -> bool {
    let err: &(dyn std::error::Error + 'static) = err.as_ref();
    crate::pool::is_max_connections_refusal(err)
}

/// Result of a streaming HTTP/3 request — headers received, body still in flight.
///
/// The caller reads response body chunks via `recv_stream.recv_data()`.
pub struct H3StreamingResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub recv_stream: H3RequestStream,
}

/// Send half of a `split()` native-H3 backend request stream.
pub type H3BackendSendStream =
    H3BackendStream<h3::client::RequestStream<h3_quinn::SendStream<H3BackendData>, H3BackendData>>;

/// Receive half of a `split()` native-H3 backend request stream.
pub type H3BackendRecvStream =
    H3BackendStream<h3::client::RequestStream<h3_quinn::RecvStream, H3BackendData>>;

/// A native-H3 backend request stream whose HEADERS are on the wire but whose
/// request body has NOT been written yet, already split into independently
/// drivable halves.
///
/// This is the transport primitive for full-duplex gRPC over a native H3
/// backend: one task owns [`Self::send`] and forwards client request DATA /
/// trailers while another owns [`Self::recv`] and relays the backend response —
/// so the backend may answer before the client half-closes. The
/// drain-then-read `request_streaming_body` family cannot express that, because
/// it FINishes the backend send side before it reads response headers.
///
/// Opening is PRE-WIRE up to and including `send_request`; no frontend body
/// byte is consumed here, so a cached-connection failure is always safe to
/// retry on a fresh connection.
pub struct H3BidiBackendStream {
    pub send: H3BackendSendStream,
    pub recv: H3BackendRecvStream,
}

/// Response prelude read off the receive half of an [`H3BidiBackendStream`].
pub struct H3BackendResponseHead {
    pub status: u16,
    pub headers: HashMap<String, String>,
}

/// The `:authority` an outbound `Host` value can become (issue #7827): a
/// non-empty RFC 3986 authority without the deprecated userinfo subcomponent,
/// which RFC 9114 §4.3.1 forbids in `:authority` for `https` targets.
fn h3_backend_lifted_authority(value: &http::header::HeaderValue) -> Option<http::uri::Authority> {
    let host = value.to_str().ok()?;
    if host.is_empty() || host.contains('@') {
        return None;
    }
    host.parse().ok()
}

/// Begin the request head of a native-H3 backend request (issue #7827).
///
/// RFC 9114 §4.3.1: a client that generates HTTP/3 requests directly SHOULD
/// use `:authority` instead of `Host`, and common HTTP/3 origins (Envoy,
/// aioquic / hypercorn) reject a request that carries only `host`. The `h3`
/// crate derives `:authority` from the request target's authority alone, so
/// the one outbound `Host` value is lifted into an absolute `https://` target
/// and is not sent again as a regular field. A `Host` that is not exactly one
/// usable authority (absent, repeated, empty, non-ASCII, or carrying
/// userinfo) keeps the path-only target and travels as a field, as before.
///
/// Hop-by-hop headers are stripped (RFC 9110 §7.6.1, see `proxy::headers`);
/// `te: trailers` survives only with `preserve_te_trailers` (see
/// [`build_h3_backend_request_preserving_te`]).
fn h3_backend_request_builder(
    method: http::Method,
    path_and_query: &str,
    headers: &[(http::header::HeaderName, http::header::HeaderValue)],
    preserve_te_trailers: bool,
) -> http::request::Builder {
    let mut hosts = headers
        .iter()
        .filter(|(name, _)| name.as_str() == "host")
        .map(|(_, value)| value);
    let absolute_target = match (hosts.next(), hosts.next()) {
        (Some(value), None) => h3_backend_lifted_authority(value).and_then(|authority| {
            http::Uri::builder()
                .scheme(http::uri::Scheme::HTTPS)
                .authority(authority)
                .path_and_query(path_and_query)
                .build()
                .ok()
        }),
        _ => None,
    };
    let host_lifted = absolute_target.is_some();
    let mut req_builder = match absolute_target {
        Some(target) => Request::builder().method(method).uri(target),
        None => Request::builder().method(method).uri(path_and_query),
    };
    for (name, value) in headers {
        match name.as_str() {
            "host" if host_lifted => continue,
            "te" if preserve_te_trailers && value.as_bytes().eq_ignore_ascii_case(b"trailers") => {
                req_builder = req_builder.header(name, value);
            }
            n if is_backend_request_strip_header(n) => continue,
            _ => {
                req_builder = req_builder.header(name, value);
            }
        }
    }
    req_builder
}

/// The native-H3 backend request head for `headers` (issue #7827): exposes
/// `h3_backend_request_builder` to the external test suites.
#[doc(hidden)]
pub fn h3_backend_request_head_for_test(
    method: http::Method,
    path_and_query: &str,
    headers: &[(http::header::HeaderName, http::header::HeaderValue)],
) -> Result<Request<()>, http::Error> {
    h3_backend_request_builder(method, path_and_query, headers, false).body(())
}

/// Build the backend request head for a native-H3 streaming dispatch,
/// preserving the single legal `te: trailers` value.
///
/// `te` is hop-by-hop (RFC 9110 §7.6.1) and is stripped from every other
/// backend request, but HTTP/3 permits exactly the value `trailers`
/// (RFC 9114 §4.2) and strict gRPC backends require it. The gRPC dispatch paths
/// author that header themselves AFTER `build_h3_backend_headers` has removed
/// any client-supplied `te`, so the value forwarded here is always the
/// gateway's own. Shared by the drain-then-read streaming path and the
/// full-duplex opener so the two cannot drift. A typed gRPC deadline replaces
/// any relative timeout only at this final request-head construction step.
fn build_h3_backend_request_preserving_te(
    method: http::Method,
    path_and_query: &str,
    headers: &[(http::header::HeaderName, http::header::HeaderValue)],
    grpc_deadline_at: Option<tokio::time::Instant>,
) -> H3PoolResult<Request<()>> {
    let mut request = h3_backend_request_builder(method, path_and_query, headers, true)
        .body(())
        .map_err(H3PoolError::pre_wire)?;
    if let Some(deadline) = grpc_deadline_at {
        // This builder runs after pooled/cold connection acquisition and again
        // on a cached-connection replacement. Keep the original absolute budget.
        crate::proxy::grpc_proxy::apply_remaining_grpc_timeout_header(
            request.headers_mut(),
            deadline,
        );
    }
    Ok(request)
}

/// Await the backend response HEADERS on the receive half of a split
/// native-H3 stream.
///
/// Deliberately UNBOUNDED: the full-duplex caller owns one absolute deadline
/// (the client `grpc-timeout`, else `backend_read_timeout_ms`) covering the
/// backend connect and the header wait together, and races this future against
/// it so a single expiry can be attributed to the correct phase. Errors keep
/// the pool's classification (`recv_response_err`), including the
/// graceful-remote-close signal that must not be read as an H3 capability
/// failure.
pub async fn recv_h3_backend_response_head(
    recv: &mut H3BackendRecvStream,
) -> H3PoolResult<H3BackendResponseHead> {
    // Interim (1xx) heads are discarded here too (issue #7828).
    let response = recv_h3_final_response(recv).await?;
    Ok(H3BackendResponseHead {
        status: response.status().as_u16(),
        headers: collect_h3_response_headers(response.headers()),
    })
}

/// HTTP/3 connection pool for proxying requests to HTTP/3 backends.
///
/// Caches QUIC connections and h3 session handles per backend `host:port`,
/// avoiding the enormous overhead of creating a new UDP socket, QUIC handshake,
/// and h3 session for every request. Each cached connection supports full
/// HTTP/3 multiplexing (concurrent streams).
pub struct Http3ConnectionPool {
    pool: Arc<GenericPool<Http3PoolManager>>,
    env_config: Arc<crate::config::EnvConfig>,
    /// Shared DNS cache for backend hostname resolution.
    dns_cache: crate::dns::DnsCache,
    /// Round-robin counter for distributing streams across backend connections.
    conn_counter: AtomicU64,
    /// Number of QUIC connections to maintain per backend. Multiple connections
    /// distribute frame processing across QUIC driver tasks, preventing a
    /// single-driver CPU bottleneck at high concurrency.
    connections_per_backend: usize,
    /// Shared backend SVID revision. Pool keys include this so new requests
    /// after a rotation create fresh QUIC/TLS state without disturbing
    /// established connections.
    backend_svid_generation: BackendSvidGeneration,
    /// Shared QUIC endpoint for IPv4 backends. All IPv4 connections share a
    /// single UDP socket, reducing FD usage and enabling kernel-level port reuse.
    ipv4_endpoint: tokio::sync::OnceCell<quinn::Endpoint>,
    /// Shared QUIC endpoint for IPv6 backends.
    ipv6_endpoint: tokio::sync::OnceCell<quinn::Endpoint>,
    /// Shared gateway-wide DestinationRule `connectionPool.tcp.maxConnections`
    /// counter, installed once by `ProxyState` via
    /// [`Http3ConnectionPool::attach_backend_conn_limit`]. A QUIC connection is
    /// a physical backend connection, so it is admitted on the same
    /// per-destination lane as every other transport. Unset for focused tests
    /// and standalone callers, in which case no cap is enforced.
    backend_conn_limit: OnceLock<crate::backend_conn_limit::SharedBackendConnectionLimiter>,
}

/// How long after the pool dropped a draining connection a create refused by
/// `maxConnections` waits for that connection's slot. It covers one scheduling
/// of the connection's driver task and bounds the delay when requests still
/// open on the connection keep the slot.
const H3_DRAINED_SLOT_RELEASE_WINDOW: Duration = Duration::from_millis(50);

/// Pause between two attempts within [`H3_DRAINED_SLOT_RELEASE_WINDOW`].
const H3_DRAINED_SLOT_RETRY_INTERVAL: Duration = Duration::from_millis(1);

#[derive(Clone)]
struct Http3PoolManager {
    backend_svid_generation: BackendSvidGeneration,
    global_backend_client_cert_path: Option<String>,
    workload_svid_cert_path: Option<String>,
    /// Monotonic tick of the last draining connection the pool dropped, `0` for
    /// never. See [`Http3ConnectionPool::acquire_connection_slot`].
    draining_dropped_at_ms: Arc<AtomicU64>,
}

#[async_trait]
impl PoolManager for Http3PoolManager {
    type Connection = H3PooledConnection;

    fn build_key(&self, proxy: &Proxy, host: &str, port: u16, shard: usize, buf: &mut String) {
        Http3ConnectionPool::write_pool_key_with_host_and_generation(
            buf,
            host,
            port,
            proxy,
            shard,
            self.svid_generation_for_proxy(proxy),
        );
    }

    // HTTP/3 request paths establish new connections through
    // `GenericPool::create_or_get_existing_owned_sampled_as()` because QUIC
    // setup needs per-call TLS and H3 config objects that are not part of the
    // manager.
    async fn create(&self, _key: &str, _proxy: &Proxy) -> Result<Self::Connection> {
        Err(anyhow::anyhow!(
            "Http3ConnectionPool uses GenericPool::create_or_get_existing_owned_sampled_as for creation"
        ))
    }

    /// Reject pool entries whose underlying QUIC connection has already
    /// terminated, or that the backend is draining (`GOAWAY`). The shared
    /// cleanup task in `pool::GenericPool` evicts any entry where `is_healthy`
    /// returns `false` on its next pass, so dead handles no longer survive
    /// until `idle_timeout_seconds`, and every lookup evicts such an entry and
    /// moves on to another shard or a new connection. Requests already open on
    /// a draining connection hold their own sender and finish on it.
    /// Mirrors `Http2PoolManager::is_healthy` (which calls
    /// `!conn.is_closed()` on the hyper H2 sender).
    fn is_healthy(&self, conn: &Self::Connection) -> bool {
        !conn.is_closed() && !conn.is_draining()
    }

    fn destroy(&self, conn: Self::Connection) {
        if conn.is_draining() {
            self.draining_dropped_at_ms.store(
                crate::socket_opts::monotonic_now_ms().max(1),
                Ordering::Relaxed,
            );
        }
        drop(conn);
    }

    fn runtime_metrics_kind(&self) -> Option<crate::runtime_metrics::PoolKind> {
        Some(crate::runtime_metrics::PoolKind::Http3)
    }
}

impl Http3PoolManager {
    /// Whether the pool dropped a draining connection within the last
    /// [`H3_DRAINED_SLOT_RELEASE_WINDOW`].
    fn dropped_a_draining_connection_recently(&self) -> bool {
        let dropped_at_ms = self.draining_dropped_at_ms.load(Ordering::Relaxed);
        dropped_at_ms != 0
            && u128::from(crate::socket_opts::monotonic_now_ms().saturating_sub(dropped_at_ms))
                <= H3_DRAINED_SLOT_RELEASE_WINDOW.as_millis()
    }

    fn current_svid_generation(&self) -> u64 {
        self.backend_svid_generation.load(Ordering::Acquire)
    }

    fn svid_generation_for_proxy(&self, proxy: &Proxy) -> Option<u64> {
        let effective_client_cert_path = proxy
            .resolved_tls
            .effective_client_cert_path(self.global_backend_client_cert_path.as_deref());
        backend_svid_generation_for_client_cert(
            effective_client_cert_path,
            self.workload_svid_cert_path.as_deref(),
            self.current_svid_generation(),
        )
    }
}

impl Http3ConnectionPool {
    pub fn new(env_config: Arc<crate::config::EnvConfig>, dns_cache: crate::dns::DnsCache) -> Self {
        Self::new_with_svid_generation(env_config, dns_cache, Arc::new(AtomicU64::new(0)))
    }

    pub fn new_with_svid_generation(
        env_config: Arc<crate::config::EnvConfig>,
        dns_cache: crate::dns::DnsCache,
        backend_svid_generation: BackendSvidGeneration,
    ) -> Self {
        let connections_per_backend = env_config.http3_connections_per_backend;
        let cleanup_interval = Duration::from_secs(env_config.pool_cleanup_interval_seconds.max(1));
        let shards = crate::util::sharding::pool_shard_amount(env_config.pool_shard_amount);
        let pool_cfg = PoolConfig {
            idle_timeout_seconds: env_config.http3_pool_idle_timeout_seconds,
            max_idle_per_host: connections_per_backend.max(1),
            ..PoolConfig::default()
        };

        Self {
            pool: GenericPool::new(
                Arc::new(Http3PoolManager {
                    backend_svid_generation: backend_svid_generation.clone(),
                    global_backend_client_cert_path: env_config
                        .backend_tls_client_cert_path
                        .clone(),
                    workload_svid_cert_path: env_config.gateway_svid_cert_path.clone(),
                    draining_dropped_at_ms: Arc::new(AtomicU64::new(0)),
                }),
                pool_cfg,
                cleanup_interval,
                shards,
            ),
            env_config,
            dns_cache,
            conn_counter: AtomicU64::new(0),
            connections_per_backend,
            backend_svid_generation,
            ipv4_endpoint: tokio::sync::OnceCell::new(),
            ipv6_endpoint: tokio::sync::OnceCell::new(),
            backend_conn_limit: OnceLock::new(),
        }
    }

    /// Install the gateway-wide `connectionPool.tcp.maxConnections` counter so
    /// this pool's physical QUIC connections are admitted against the same
    /// per-destination ceiling as every other transport. Idempotent; later
    /// calls are ignored.
    pub fn attach_backend_conn_limit(
        &self,
        limiter: crate::backend_conn_limit::SharedBackendConnectionLimiter,
    ) {
        let _ = self.backend_conn_limit.set(limiter);
    }

    /// Get or lazily create the shared QUIC endpoint for the given address family.
    ///
    /// All connections to backends of the same address family share a single UDP
    /// socket, reducing FD usage from O(connections) to O(1) per address family.
    async fn get_shared_endpoint(&self, is_ipv6: bool) -> Result<quinn::Endpoint, anyhow::Error> {
        let cell = if is_ipv6 {
            &self.ipv6_endpoint
        } else {
            &self.ipv4_endpoint
        };
        let endpoint = cell
            .get_or_try_init(|| async { create_shared_quic_endpoint(is_ipv6) })
            .await?;
        Ok(endpoint.clone())
    }

    /// Number of connections in the pool (for metrics).
    pub fn pool_size(&self) -> usize {
        self.pool.pool_size()
    }

    pub fn force_drain_svid_generation(&self, generation: u64) {
        let matcher = SvidGenerationMatcher::new(generation);
        self.pool.invalidate_matching(|key| matcher.matches(key));
    }

    pub fn force_drain_all(&self) {
        self.pool.clear();
    }

    /// This pool's drain epoch (see [`GenericPool::drain_epoch`]).
    ///
    /// A checkout reads two dial inputs before it reaches the pool's create
    /// path: the SVID generation its pool key carries, and the backend TLS
    /// configuration its create closure holds. It therefore samples the epoch
    /// FIRST, before either read, and hands the sample to the create. A drain
    /// retires both inputs before it bumps the epoch (the generation counter
    /// has advanced, the TLS configuration cache is cleared), so an input
    /// read after the sample is either current, or the drain's bump comes
    /// after the sample and the connection is not published. One shared
    /// atomic load per checkout, warm or cold.
    pub(crate) fn drain_epoch(&self) -> u64 {
        self.pool.drain_epoch()
    }

    fn current_svid_generation(&self) -> u64 {
        self.backend_svid_generation.load(Ordering::Acquire)
    }

    fn svid_generation_for_proxy(&self, proxy: &Proxy) -> Option<u64> {
        let effective_client_cert_path = proxy
            .resolved_tls
            .effective_client_cert_path(self.env_config.backend_tls_client_cert_path.as_deref());
        backend_svid_generation_for_client_cert(
            effective_client_cert_path,
            self.env_config.gateway_svid_cert_path.as_deref(),
            self.current_svid_generation(),
        )
    }

    /// Pool key — includes TLS-differentiating fields (CA, mTLS, verify).
    /// Uses `|` as delimiter to avoid ambiguity with `:` in IPv6 addresses.
    pub fn pool_key(proxy: &Proxy, index: usize) -> String {
        let mut key = String::with_capacity(128);
        Self::write_pool_key(&mut key, proxy, index);
        key
    }

    /// Write pool key into the provided buffer, avoiding intermediate
    /// `format!()` allocations. Called from both the allocating `pool_key()`
    /// (cold path) and the thread-local buffer lookup (hot path).
    #[allow(dead_code)] // Paired with pool_key() for external tests/helpers.
    fn write_pool_key(buf: &mut String, proxy: &Proxy, index: usize) {
        Self::write_pool_key_with_host_and_generation(
            buf,
            &proxy.backend_host,
            proxy.backend_port,
            proxy,
            index,
            None,
        );
    }

    fn write_pool_key_with_host(
        buf: &mut String,
        host: &str,
        port: u16,
        proxy: &Proxy,
        index: usize,
    ) {
        Self::write_pool_key_with_host_and_generation(buf, host, port, proxy, index, None);
    }

    fn write_pool_key_with_host_and_generation(
        buf: &mut String,
        host: &str,
        port: u16,
        proxy: &Proxy,
        index: usize,
        svid_generation: Option<u64>,
    ) {
        use std::fmt::Write;
        buf.clear();
        // Key shape:
        //   host|port|index|dns_override|subset|ca|mtls_cert|mtls_key|sni|sans|verify|svidg=N
        // User/config-controlled components are escaped before delimiters are
        // appended so values containing `|`, `#`, or `%` cannot collide with
        // adjacent fields or shard suffixes.
        //
        // This must cover every dimension that affects QUIC connection
        // identity *and* matches the backend-capability registry key for
        // the same target (see `backend_capabilities::write_capability_key`).
        // Dropping `dns_override` or either mTLS path would let one proxy's
        // probed QUIC connection be reused for another proxy whose
        // resolver / cert material differs — the exact wrong-backend /
        // wrong-identity bug the reviewer flagged.
        //
        // `subset` partitions H3 pools so two proxies that share
        // `(host, port, dns_override)` but select different DestinationRule
        // subsets cannot share a QUIC connection even when their TLS
        // material is byte-identical. Empty when the proxy has no
        // `upstream_subset`.
        append_pool_key_component(buf, host);
        let _ = write!(buf, "|{port}|{index}|");
        append_optional_pool_key_component(buf, proxy.dns_override.as_deref());
        buf.push('|');
        append_optional_pool_key_component(buf, proxy.upstream_subset.as_deref());
        buf.push('|');
        append_backend_tls_pool_key_fields(
            buf,
            &proxy.resolved_tls,
            proxy.resolved_tls.client_cert_path.as_deref(),
            proxy.resolved_tls.client_key_path.as_deref(),
            proxy.resolved_tls.verify_server_cert,
            svid_generation,
        );
    }

    /// Pool key for the retry / upstream-target path.
    ///
    /// Takes `&Proxy` (not just host/port) so the key includes every
    /// dimension that affects QUIC connection identity —
    /// `dns_override`, CA, mTLS cert/key, verify flag — matching the
    /// backend-capability registry key for the same target. Without this,
    /// a capability probed through one proxy's resolver / cert material
    /// could be served by a pooled QUIC connection originated by a
    /// different proxy.
    pub fn pool_key_for_target(proxy: &Proxy, host: &str, port: u16, index: usize) -> String {
        let mut key = String::with_capacity(128);
        Self::write_pool_key_with_host(&mut key, host, port, proxy, index);
        key
    }

    fn pool_key_with_current_generation(&self, proxy: &Proxy, index: usize) -> String {
        self.pool_key_with_generation(proxy, index, self.svid_generation_for_proxy(proxy))
    }

    /// Build a pool key using a pre-snapshotted generation.
    ///
    /// Callers that issue multiple key constructions inside a single request
    /// should snapshot `svid_generation_for_proxy` once at the top and pass it
    /// in. This avoids redundant `Ordering::Acquire` atomic loads per shard
    /// and — more importantly — pins the generation across retry attempts so
    /// a rotation landing mid-request can't fragment the lookup window across
    /// two generations.
    fn pool_key_with_generation(
        &self,
        proxy: &Proxy,
        index: usize,
        svid_generation: Option<u64>,
    ) -> String {
        let mut key = String::with_capacity(128);
        Self::write_pool_key_with_host_and_generation(
            &mut key,
            &proxy.backend_host,
            proxy.backend_port,
            proxy,
            index,
            svid_generation,
        );
        key
    }

    fn pool_key_for_target_with_current_generation(
        &self,
        proxy: &Proxy,
        host: &str,
        port: u16,
        index: usize,
    ) -> String {
        let mut key = String::with_capacity(128);
        Self::write_pool_key_with_host_and_generation(
            &mut key,
            host,
            port,
            proxy,
            index,
            self.svid_generation_for_proxy(proxy),
        );
        key
    }

    /// Build a target-keyed pool key using a pre-snapshotted SVID generation.
    /// See [`pool_key_with_generation`] for the rationale (atomic-load
    /// amortization + generation pinning across retry shards).
    fn pool_key_for_target_with_generation(
        &self,
        proxy: &Proxy,
        host: &str,
        port: u16,
        index: usize,
        svid_generation: Option<u64>,
    ) -> String {
        let mut key = String::with_capacity(128);
        Self::write_pool_key_with_host_and_generation(
            &mut key,
            host,
            port,
            proxy,
            index,
            svid_generation,
        );
        key
    }

    /// Return the shard indices startup warmup should attempt for a proxy.
    #[doc(hidden)]
    pub fn warmup_shard_indices(
        proxy: &Proxy,
        default_connections_per_backend: usize,
    ) -> std::ops::Range<usize> {
        let conns_per_backend = proxy
            .pool_http3_connections_per_backend
            .unwrap_or(default_connections_per_backend)
            .max(1);
        0..conns_per_backend
    }

    /// Use one typed failure adapter for both H3 creation paths so the pool
    /// publishes transport facts before notifying any coalesced waiter.
    ///
    /// `drain_epoch` is the [`Self::drain_epoch`] sample the checkout took
    /// before it read the SVID generation in `key` and the TLS configuration
    /// `create` dials with.
    async fn create_or_get_sender<F>(
        &self,
        key: String,
        drain_epoch: u64,
        connect_at: Option<&OnceLock<tokio::time::Instant>>,
        create: F,
    ) -> Result<H3PooledConnection, anyhow::Error>
    where
        F: std::future::Future<Output = Result<H3PooledConnection, anyhow::Error>>,
    {
        self.create_or_get_sender_as(
            key,
            drain_epoch,
            connect_at,
            PoolCreateCaller::Request,
            create,
        )
        .await
    }

    async fn create_or_get_sender_as<F>(
        &self,
        key: String,
        drain_epoch: u64,
        connect_at: Option<&OnceLock<tokio::time::Instant>>,
        caller: PoolCreateCaller,
        create: F,
    ) -> Result<H3PooledConnection, anyhow::Error>
    where
        F: std::future::Future<Output = Result<H3PooledConnection, anyhow::Error>>,
    {
        self.pool
            .create_or_get_existing_owned_sampled_as(key, drain_epoch, caller, |_| async move {
                create
                    .await
                    .map_err(|error| H3ConnectionCreateError::capture(error, connect_at))
            })
            .await
            .map_err(anyhow::Error::new)
    }

    /// Controlled creation failure through the actual H3 pool, shared-error
    /// publication, coalescing, and cold-checkout lifetime arbitration.
    #[doc(hidden)]
    pub async fn await_coalesced_connection_failure_for_test<F>(
        &self,
        key: String,
        client_at: Option<tokio::time::Instant>,
        plan: Option<&crate::proxy::RequestAuthLifetimePlan>,
        connect_at: &OnceLock<tokio::time::Instant>,
        failure: F,
    ) -> Result<(), (H3ConnectionCheckoutErrorForTest, String)>
    where
        F: std::future::Future<Output = anyhow::Error>,
    {
        self.await_coalesced_connection_error_for_test(key, client_at, plan, connect_at, failure)
            .await
            .map_err(|error| {
                let message = error.to_string();
                (h3_connection_checkout_error_for_test(error), message)
            })
    }

    /// The same production pool/adapter path, retaining the creator's typed
    /// source chain for cold-connection regression assertions.
    #[doc(hidden)]
    pub async fn await_coalesced_connection_error_for_test<F>(
        &self,
        key: String,
        client_at: Option<tokio::time::Instant>,
        plan: Option<&crate::proxy::RequestAuthLifetimePlan>,
        connect_at: &OnceLock<tokio::time::Instant>,
        failure: F,
    ) -> H3PoolResult<()>
    where
        F: std::future::Future<Output = anyhow::Error>,
    {
        // No generation or TLS read precedes this create.
        let drain_epoch = self.drain_epoch();
        let create = self.create_or_get_sender(key, drain_epoch, Some(connect_at), async {
            Err(failure.await)
        });
        await_h3_connection_checkout(
            H3Authorization::new(client_at, plan),
            connect_at,
            create,
            || {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "captured cold connect timeout",
                )
                .into()
            },
        )
        .await
        .map(|_| ())
    }

    /// Pending creations and available permits for cold-path lifecycle tests.
    #[doc(hidden)]
    pub fn creation_state_for_test(&self) -> (usize, usize) {
        self.pool.creation_state_for_test()
    }

    async fn create_or_get_proxy_sender(
        &self,
        key: String,
        drain_epoch: u64,
        proxy: &Proxy,
        tls_config: Arc<rustls::ClientConfig>,
        h3_config: super::config::Http3ServerConfig,
    ) -> Result<H3PooledConnection, anyhow::Error> {
        self.create_or_get_proxy_sender_with_connect_deadline(
            key,
            drain_epoch,
            proxy,
            tls_config,
            h3_config,
            None,
        )
        .await
    }

    /// Capability-probe create (`warmup_connection`). The probe's connect
    /// budget is capped, so a request that joins this create re-dials under
    /// its own route budget if it fails (issue #6032).
    async fn create_or_get_probe_sender(
        &self,
        key: String,
        drain_epoch: u64,
        proxy: &Proxy,
        tls_config: Arc<rustls::ClientConfig>,
        h3_config: super::config::Http3ServerConfig,
    ) -> Result<H3PooledConnection, anyhow::Error> {
        let create = async {
            boxed_h3_future(|| self.create_connection(proxy, &tls_config, &h3_config, None)).await
        };
        self.create_or_get_sender_as(
            key,
            drain_epoch,
            None,
            PoolCreateCaller::CapabilityProbe,
            create,
        )
        .await
    }

    async fn create_or_get_proxy_sender_with_connect_deadline(
        &self,
        key: String,
        drain_epoch: u64,
        proxy: &Proxy,
        tls_config: Arc<rustls::ClientConfig>,
        h3_config: super::config::Http3ServerConfig,
        connect_at: Option<&OnceLock<tokio::time::Instant>>,
    ) -> Result<H3PooledConnection, anyhow::Error> {
        // H3 is the one pool that needs extra creation context beyond the
        // `Proxy`, so it uses the shared shell's explicit creation closure.
        let create = async {
            boxed_h3_future(|| self.create_connection(proxy, &tls_config, &h3_config, connect_at))
                .await
        };
        self.create_or_get_sender(key, drain_epoch, connect_at, create)
            .await
    }

    /// `policy_port` is the DestinationRule policy port for this dispatch; see
    /// [`Self::create_connection_to_target`]. It is threaded explicitly rather
    /// than re-derived from `port` because a `targetPort` remap makes the two
    /// differ and only the caller still holds the selected `UpstreamTarget`.
    async fn create_or_get_target_sender(
        &self,
        key: String,
        drain_epoch: u64,
        proxy: &Proxy,
        target: H3ConnectionTarget<'_>,
        tls_config: Arc<rustls::ClientConfig>,
        h3_config: super::config::Http3ServerConfig,
    ) -> Result<H3PooledConnection, anyhow::Error> {
        self.create_or_get_target_sender_with_connect_deadline(
            key,
            drain_epoch,
            proxy,
            target,
            tls_config,
            h3_config,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_or_get_target_sender_with_connect_deadline(
        &self,
        key: String,
        drain_epoch: u64,
        proxy: &Proxy,
        target: H3ConnectionTarget<'_>,
        tls_config: Arc<rustls::ClientConfig>,
        h3_config: super::config::Http3ServerConfig,
        connect_at: Option<&OnceLock<tokio::time::Instant>>,
    ) -> Result<H3PooledConnection, anyhow::Error> {
        let create = async {
            boxed_h3_future(|| {
                self.create_connection_to_target(
                    proxy,
                    target.host,
                    target.port,
                    target.policy_port,
                    &tls_config,
                    &h3_config,
                    connect_at,
                )
            })
            .await
        };
        self.create_or_get_sender(key, drain_epoch, connect_at, create)
            .await
    }

    /// Reserve the destination's `maxConnections` slot for one new connection.
    ///
    /// A connection keeps its slot until its driver task has closed it, also
    /// after the pool dropped it. When the pool has just dropped a draining
    /// connection (`GOAWAY`) that no request was using, that is a matter of
    /// scheduling the task once, but a create for its replacement would still be
    /// refused. So within [`H3_DRAINED_SLOT_RELEASE_WINDOW`] of such a drop a
    /// refused create tries again before it reports the refusal. A connection
    /// with requests still open on it keeps the slot past the window, and the
    /// refusal stands: the cap is never exceeded.
    async fn acquire_connection_slot(
        &self,
        admission: crate::backend_conn_limit::PooledConnectionAdmission<'_>,
    ) -> Result<crate::backend_conn_limit::SharedBackendConnectionGuard, anyhow::Error> {
        let refusal = match admission.acquire_or_typed_error("HTTP/3 pool") {
            Ok(slot) => return Ok(slot),
            Err(refusal) => refusal,
        };
        if self.pool.manager().dropped_a_draining_connection_recently() {
            let give_up_at = tokio::time::Instant::now() + H3_DRAINED_SLOT_RELEASE_WINDOW;
            while tokio::time::Instant::now() < give_up_at {
                tokio::time::sleep(H3_DRAINED_SLOT_RETRY_INTERVAL).await;
                if let Ok(slot) = admission.acquire() {
                    return Ok(slot);
                }
            }
        }
        Err(refusal)
    }

    /// Evict the pooled connection at `key` after a request on it failed, only
    /// when the failure is connection-level ([`cached_h3_failure_evicts_connection`]).
    /// A request-scoped failure leaves the connection serving the requests
    /// that share it.
    fn evict_after_cached_failure(
        &self,
        key: &str,
        error: &H3PoolError,
        connection: &quinn::Connection,
    ) {
        if cached_h3_failure_evicts_connection(error, connection) {
            debug!("HTTP/3 cached connection failed, evicting: {}", error);
            self.evict_cached_connection(key, connection);
        } else {
            debug!(
                "HTTP/3 request on a cached connection failed; keeping the connection pooled: {}",
                error
            );
        }
    }

    /// Evict `connection` from `key`, only while it is still the connection
    /// published there. A request that failed on a connection which another
    /// request has since replaced under the same key must not evict the
    /// replacement.
    fn evict_cached_connection(&self, key: &str, connection: &quinn::Connection) {
        let failed = connection.stable_id();
        self.pool
            .invalidate_if(key, |pooled| pooled.connection.stable_id() == failed);
    }

    /// Recover from a create the destination's `maxConnections` ceiling refused
    /// by reusing an already-established connection on another shard index.
    ///
    /// `http3_connections_per_backend` (default 4) is a SHARDING knob and can
    /// legitimately exceed a DestinationRule cap of 1. Without this, requests
    /// whose round-robin index maps to one of the never-created shards would
    /// fail forever even though one admitted, healthy, multiplexed QUIC
    /// connection is sitting in the pool — unlimited H3 streams ride one
    /// connection, so serving them there is exactly right. This converges the
    /// destination on `cap` connections and keeps serving, matching the
    /// already-established-shard fallback direct-H2 and gRPC take.
    ///
    /// Deliberately narrow on BOTH axes:
    ///
    /// * only a cap refusal takes this path
    ///   ([`is_h3_max_connections_refusal`]) — an unrelated create failure (DNS,
    ///   TLS, refused, timeout) still surfaces to the caller unchanged; and
    /// * only ALREADY-CACHED shards are considered, via `GenericPool::cached`,
    ///   which returns a connection only when the manager reports it healthy
    ///   (and evicts it otherwise), so a shard the backend is draining is
    ///   skipped for a live one. Nothing is created and no cap is bypassed.
    ///
    /// Replay safety is unchanged: every caller reaches its create only after
    /// proving every prior attempt was PRE-wire (each cached attempt returns
    /// immediately on `H3PoolError::request_on_wire`), so the request has not
    /// been delivered to any backend and may be sent on another connection.
    /// `key_for_index` is supplied by the caller so the proxy-keyed and
    /// explicit-target-keyed entry points each stay inside their own key space
    /// and their own pinned SVID generation.
    fn reuse_shard_after_max_connections(
        &self,
        err: &anyhow::Error,
        start: usize,
        conns_per_backend: usize,
        mut key_for_index: impl FnMut(usize) -> String,
    ) -> Option<H3PooledConnection> {
        if !is_h3_max_connections_refusal(err) {
            return None;
        }
        for offset in 1..conns_per_backend {
            let index = (start + offset) % conns_per_backend;
            if let Some(pooled) = self.pool.cached(&key_for_index(index)) {
                debug!(
                    "HTTP/3 pool: destination at maxConnections; serving on already-established shard {} instead of creating shard {}",
                    index, start
                );
                return Some(pooled);
            }
        }
        None
    }

    /// Pre-establish configured QUIC connections and cache them in the pool.
    ///
    /// Used at startup to warm the connection pool so the first request to each
    /// H3 backend does not pay the QUIC + TLS 1.3 handshake cost. Shard 0 is
    /// the capability probe and must succeed; additional shards are best-effort
    /// so one slow parallel connection does not mark an H3-capable backend
    /// unsupported.
    ///
    /// The caller read `tls_config` before this call, so it also supplies
    /// `drain_epoch`: the pool's drain epoch as it sampled it before that
    /// read. The SVID generation is read below, after the sample.
    pub async fn warmup_connection(
        &self,
        proxy: &Proxy,
        tls_config: &Arc<rustls::ClientConfig>,
        drain_epoch: u64,
    ) -> Result<(), anyhow::Error> {
        let conns_per_backend =
            Self::warmup_shard_indices(proxy, self.connections_per_backend).len();
        let h3_config = super::config::Http3ServerConfig::from_env_config(&self.env_config);

        let primary_key = self.pool_key_with_current_generation(proxy, 0);
        if self.pool.cached(&primary_key).is_none() {
            let _ = self
                .create_or_get_probe_sender(
                    primary_key,
                    drain_epoch,
                    proxy,
                    tls_config.clone(),
                    h3_config.clone(),
                )
                .await?;
        }

        if conns_per_backend == 1 {
            return Ok(());
        }

        futures_util::stream::iter(1..conns_per_backend)
            .for_each_concurrent(conns_per_backend.min(8), |index| {
                let tls_config = tls_config.clone();
                let h3_config = h3_config.clone();
                async move {
                    let key = self.pool_key_with_current_generation(proxy, index);
                    if self.pool.cached(&key).is_some() {
                        return;
                    }

                    if let Err(err) = self
                        .create_or_get_probe_sender(key, drain_epoch, proxy, tls_config, h3_config)
                        .await
                    {
                        debug!(
                            "HTTP/3 pool warmup: optional shard {} of {} failed for {}:{}: {}",
                            index, conns_per_backend, proxy.backend_host, proxy.backend_port, err
                        );
                    }
                }
            })
            .await;
        Ok(())
    }

    /// Send an HTTP/3 request, reusing a cached QUIC connection if available.
    ///
    /// Round-robins across `connections_per_backend` connections to distribute
    /// QUIC frame processing across multiple driver tasks.
    ///
    /// The `tls_config_fn` closure is only called on cache miss (when a new
    /// QUIC connection must be established), avoiding the overhead of cloning
    /// the TLS root certificate store on every request.
    ///
    /// Body-on-wire safety: the pool tries the cached connection first, then
    /// falls back across other cached indices, then opens a new connection —
    /// but ONLY for PRE-WIRE failures (the connection was dead before
    /// `send_request` committed the request). The moment an attempt reports a
    /// POST-WIRE failure ([`H3PoolError::request_on_wire`] is `true`) the error
    /// is returned immediately: the request (headers + body) already reached the
    /// backend on that stream, so replaying it on another connection would
    /// double-execute a possibly non-idempotent request and bypass the gateway's
    /// `retry_on_methods` policy. The gateway's own retry layer then decides
    /// whether the request (if idempotent) may be retried.
    ///
    /// No authorization lifetime bounds this path, so it is crate-private:
    /// production dispatch buffers through the `_under_authorization`
    /// streaming entry points, and the pool's shard and admission tests reach
    /// it through `_test_support` (issue #6022).
    pub(crate) async fn request<TlsFut>(
        &self,
        proxy: &Proxy,
        method: &str,
        backend_url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        body: bytes::Bytes,
        tls_config_fn: impl FnOnce() -> TlsFut,
    ) -> H3PoolResult<H3BufferedResponse>
    where
        TlsFut: std::future::Future<Output = Result<Arc<rustls::ClientConfig>, anyhow::Error>>,
    {
        // Per-proxy override takes priority over global default
        let conns_per_backend = proxy
            .pool_http3_connections_per_backend
            .unwrap_or(self.connections_per_backend)
            .max(1);
        // Before the generation and TLS reads below: see `Self::drain_epoch`.
        let drain_epoch = self.drain_epoch();
        let start = self.conn_counter.fetch_add(1, Ordering::Relaxed) as usize % conns_per_backend;

        // Snapshot the SVID generation once at the top of the request so all
        // pool key constructions (cache probe, slow-path build, retry shards)
        // see the same value. Pinning the generation across attempts is also
        // a correctness property: a rotation landing mid-`request()` could
        // otherwise have the cache probe target `svidg=N` and the retry probe
        // target `svidg=N+1`, fragmenting lookups across generations and
        // missing live entries on either side.
        let svid_generation = self.svid_generation_for_proxy(proxy);

        let cached = self.pool.cached_with(|buf| {
            Self::write_pool_key_with_host_and_generation(
                buf,
                &proxy.backend_host,
                proxy.backend_port,
                proxy,
                start,
                svid_generation,
            )
        });
        let max_response_body_size_bytes = self.env_config.max_response_body_size_bytes;

        // PRE-WIRE failures (the connection was dead before the request was
        // committed) are safe to retry on the next cached/fresh connection. A
        // POST-WIRE failure means the request (headers + body) already reached
        // the backend on this stream, so replaying it on another connection
        // would double-execute a possibly non-idempotent request and bypass the
        // gateway's retry_on_methods policy — surface it immediately instead.
        let mut fast_path_failed_connection = None;
        if let Some(pooled) = cached {
            let mut sr = pooled.send_request;
            match Self::construct_request(
                &mut sr,
                proxy,
                method,
                backend_url,
                headers,
                body.clone(),
                max_response_body_size_bytes,
            )
            .await
            {
                Ok(result) => return Ok(result),
                Err(e) if e.request_on_wire() => return Err(e),
                // A request-scoped failure leaves the connection pooled; the
                // gateway's retry policy decides whether it is retried.
                Err(e) if !cached_h3_failure_evicts_connection(&e, &pooled.connection) => {
                    return Err(e);
                }
                Err(_) => {
                    // Pre-wire cached failure — fall through to the full
                    // retry/reconnect path below which allocates pool keys.
                    fast_path_failed_connection = Some(pooled.connection);
                }
            }
        }

        // Slow path: allocate pool key String for cache miss, error recovery,
        // and new connection creation.
        let key = self.pool_key_with_generation(proxy, start, svid_generation);

        let fast_path_failed_pre_wire = fast_path_failed_connection.is_some();
        let mut try_fallback_indices = fast_path_failed_pre_wire;
        if let Some(connection) = &fast_path_failed_connection {
            self.evict_cached_connection(&key, connection);
        }

        // Try cached connection on the selected index first, unless the
        // thread-local fast path already tried that same entry and failed
        // before the request reached the wire.
        if should_probe_selected_h3_cache_after_fast_path(fast_path_failed_pre_wire)
            && let Some(pooled) = self.pool.cached(&key)
        {
            let mut sr = pooled.send_request;
            match Self::construct_request(
                &mut sr,
                proxy,
                method,
                backend_url,
                headers,
                body.clone(),
                max_response_body_size_bytes,
            )
            .await
            {
                Ok(result) => return Ok(result),
                Err(e) if e.request_on_wire() => return Err(e),
                // A request-scoped failure leaves the connection pooled; the
                // gateway's retry policy decides whether it is retried.
                Err(e) if !cached_h3_failure_evicts_connection(&e, &pooled.connection) => {
                    return Err(e);
                }
                Err(e) => {
                    debug!("HTTP/3 cached connection failed, reconnecting: {}", e);
                    self.evict_cached_connection(&key, &pooled.connection);
                    try_fallback_indices = true;
                }
            }
        }

        if try_fallback_indices {
            // Try other cached indices before creating a new connection.
            for offset in 1..conns_per_backend {
                let fallback_index = (start + offset) % conns_per_backend;
                let fallback_key =
                    self.pool_key_with_generation(proxy, fallback_index, svid_generation);
                if let Some(fallback_pooled) = self.pool.cached(&fallback_key) {
                    let mut fallback_sr = fallback_pooled.send_request;
                    match Self::construct_request(
                        &mut fallback_sr,
                        proxy,
                        method,
                        backend_url,
                        headers,
                        body.clone(),
                        max_response_body_size_bytes,
                    )
                    .await
                    {
                        Ok(result) => return Ok(result),
                        Err(e) if e.request_on_wire() => return Err(e),
                        // A request-scoped failure leaves the connection pooled; the
                        // gateway's retry policy decides whether it is retried.
                        Err(e)
                            if !cached_h3_failure_evicts_connection(
                                &e,
                                &fallback_pooled.connection,
                            ) =>
                        {
                            return Err(e);
                        }
                        Err(_) => {
                            self.evict_cached_connection(
                                &fallback_key,
                                &fallback_pooled.connection,
                            );
                        }
                    }
                }
            }
        }

        // Create new connection — only now do we need the TLS config. Any
        // post-wire failure on an earlier cached attempt has already returned
        // above, so reaching here means every prior attempt was pre-wire (the
        // request never reached a backend) and this fresh attempt is the
        // request's first delivery; connection-setup failures are therefore
        // genuinely pre-wire.
        let tls_config = tls_config_fn().await.map_err(H3PoolError::pre_wire)?;
        let h3_config = super::config::Http3ServerConfig::from_env_config(&self.env_config);
        // A create refused by the destination's `maxConnections` ceiling is not
        // a dead end: an already-established shard can serve this request by
        // multiplexing. Only a cap refusal takes that path — see
        // `reuse_shard_after_max_connections`.
        let pooled = match self
            .create_or_get_proxy_sender(key, drain_epoch, proxy, tls_config, h3_config)
            .await
        {
            Ok(pooled) => pooled,
            Err(err) => match self.reuse_shard_after_max_connections(
                &err,
                start,
                conns_per_backend,
                |index| self.pool_key_with_generation(proxy, index, svid_generation),
            ) {
                Some(pooled) => pooled,
                None => return Err(H3PoolError::pre_wire(err)),
            },
        };
        let mut sr_for_request = pooled.send_request;

        Self::construct_request(
            &mut sr_for_request,
            proxy,
            method,
            backend_url,
            headers,
            body,
            max_response_body_size_bytes,
        )
        .await
    }

    /// Send an HTTP/3 request to an explicit host/port target, independent of
    /// `proxy.backend_host`/`proxy.backend_port`. Used by the retry path to
    /// route to a different load-balanced upstream target.
    ///
    /// Pool entries are keyed by the explicit target host:port so connections
    /// are cached and reused per target, not per proxy.
    ///
    /// Crate-private for the same reason as `request()` (issue #6022).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn request_with_target<TlsFut>(
        &self,
        proxy: &Proxy,
        target_host: &str,
        target_port: u16,
        // DestinationRule policy port for this dispatch — the selected target's
        // `dispatch_policy_port()` via `crate::proxy::dispatch_policy_port_for_target`.
        // Equals `target_port` unless a `targetPort` remap applies. Used ONLY
        // for `connectionPool.tcp.maxConnections` admission; the dial address,
        // TLS/SNI and the pool key all stay on `target_host:target_port`.
        target_policy_port: u16,
        method: &str,
        backend_url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        body: bytes::Bytes,
        tls_config_fn: impl FnOnce() -> TlsFut,
    ) -> H3PoolResult<H3BufferedResponse>
    where
        TlsFut: std::future::Future<Output = Result<Arc<rustls::ClientConfig>, anyhow::Error>>,
    {
        let conns_per_backend = proxy
            .pool_http3_connections_per_backend
            .unwrap_or(self.connections_per_backend)
            .max(1);
        // Before the generation and TLS reads below: see `Self::drain_epoch`.
        let drain_epoch = self.drain_epoch();
        let start = self.conn_counter.fetch_add(1, Ordering::Relaxed) as usize % conns_per_backend;
        // Snapshot the SVID generation once; see `request()` for rationale —
        // pinning across the cache probe + retry-shard fan-out prevents a
        // mid-request rotation from fragmenting the lookup window across
        // two `|svidg=N` values.
        let svid_generation = self.svid_generation_for_proxy(proxy);
        let key = self.pool_key_for_target_with_generation(
            proxy,
            target_host,
            target_port,
            start,
            svid_generation,
        );

        let max_response_body_size_bytes = self.env_config.max_response_body_size_bytes;

        // Try cached connection on the selected index first. A PRE-WIRE failure
        // is safe to retry on another connection; a POST-WIRE failure means the
        // request already reached the backend on this stream, so return it
        // immediately to avoid double-executing a possibly non-idempotent
        // request and bypassing the gateway's retry_on_methods policy.
        if let Some(pooled) = self.pool.cached(&key) {
            let mut sr = pooled.send_request;
            match Self::construct_request(
                &mut sr,
                proxy,
                method,
                backend_url,
                headers,
                body.clone(),
                max_response_body_size_bytes,
            )
            .await
            {
                Ok(result) => return Ok(result),
                Err(e) if e.request_on_wire() => return Err(e),
                // A request-scoped failure leaves the connection pooled; the
                // gateway's retry policy decides whether it is retried.
                Err(e) if !cached_h3_failure_evicts_connection(&e, &pooled.connection) => {
                    return Err(e);
                }
                Err(e) => {
                    debug!(
                        "HTTP/3 cached connection to {}:{} failed, reconnecting: {}",
                        target_host, target_port, e
                    );
                    self.evict_cached_connection(&key, &pooled.connection);

                    // Try other cached indices before creating a new connection
                    for offset in 1..conns_per_backend {
                        let fallback_index = (start + offset) % conns_per_backend;
                        let fallback_key = self.pool_key_for_target_with_generation(
                            proxy,
                            target_host,
                            target_port,
                            fallback_index,
                            svid_generation,
                        );
                        if let Some(fallback_pooled) = self.pool.cached(&fallback_key) {
                            let mut fallback_sr = fallback_pooled.send_request;
                            match Self::construct_request(
                                &mut fallback_sr,
                                proxy,
                                method,
                                backend_url,
                                headers,
                                body.clone(),
                                max_response_body_size_bytes,
                            )
                            .await
                            {
                                Ok(result) => return Ok(result),
                                Err(e) if e.request_on_wire() => return Err(e),
                                // A request-scoped failure leaves the connection pooled; the
                                // gateway's retry policy decides whether it is retried.
                                Err(e)
                                    if !cached_h3_failure_evicts_connection(
                                        &e,
                                        &fallback_pooled.connection,
                                    ) =>
                                {
                                    return Err(e);
                                }
                                Err(_) => {
                                    self.evict_cached_connection(
                                        &fallback_key,
                                        &fallback_pooled.connection,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        // Create new connection to the explicit target. Any post-wire failure
        // on an earlier cached attempt has already returned above, so reaching
        // here means every prior attempt was pre-wire; connection-setup
        // failures are therefore genuinely pre-wire.
        let tls_config = tls_config_fn().await.map_err(H3PoolError::pre_wire)?;
        let h3_config = super::config::Http3ServerConfig::from_env_config(&self.env_config);
        // A create refused by the destination's `maxConnections` ceiling is not
        // a dead end: an already-established shard can serve this request by
        // multiplexing. Only a cap refusal takes that path — see
        // `reuse_shard_after_max_connections`.
        let pooled = match self
            .create_or_get_target_sender(
                key,
                drain_epoch,
                proxy,
                H3ConnectionTarget {
                    host: target_host,
                    port: target_port,
                    policy_port: target_policy_port,
                },
                tls_config,
                h3_config,
            )
            .await
        {
            Ok(pooled) => pooled,
            Err(err) => match self.reuse_shard_after_max_connections(
                &err,
                start,
                conns_per_backend,
                |index| {
                    self.pool_key_for_target_with_generation(
                        proxy,
                        target_host,
                        target_port,
                        index,
                        svid_generation,
                    )
                },
            ) {
                Some(pooled) => pooled,
                None => return Err(H3PoolError::pre_wire(err)),
            },
        };
        let mut sr_for_request = pooled.send_request;

        Self::construct_request(
            &mut sr_for_request,
            proxy,
            method,
            backend_url,
            headers,
            body,
            max_response_body_size_bytes,
        )
        .await
    }

    /// Create a new QUIC connection + h3 session using a shared endpoint.
    ///
    /// Reuses the pool's shared IPv4/IPv6 QUIC endpoint instead of creating
    /// a new UDP socket per connection, reducing FD usage from O(connections)
    /// to O(1) per address family.
    async fn create_connection(
        &self,
        proxy: &Proxy,
        tls_config: &Arc<rustls::ClientConfig>,
        h3_config: &super::config::Http3ServerConfig,
        connect_at: Option<&OnceLock<tokio::time::Instant>>,
    ) -> Result<H3PooledConnection, anyhow::Error> {
        let quic_client_config = QuicClientConfig::try_from(tls_config.clone()).map_err(|e| {
            anyhow::anyhow!(
                "Failed to create QUIC client config (ensure TLS 1.3 cipher suites are available): {}",
                e
            )
        })?;

        // Backend-plane QUIC transport tuning (issues #4755 and #4756): the
        // documented backend flow-control windows and the configured
        // `FERRUM_HTTP3_IDLE_TIMEOUT`, never the hardened frontend listener's
        // untrusted-client budgets and never quinn's 30 s idle default.
        let transport_config = crate::http3::config::build_backend_transport_config(h3_config)?;

        let mut client_config = quinn::ClientConfig::new(Arc::new(quic_client_config));
        client_config.transport_config(Arc::new(transport_config));

        // Hostile H3 backends can over-declare HEADERS/CONTROL/PUSH the same
        // way an unauthenticated frontend client can. Opt into the same
        // declared-frame ceiling the H3 listener uses, derived from
        // FERRUM_MAX_HEADER_SIZE_BYTES. Keep the decoded response field-section
        // ceiling distinct from the request-header policy while bounding QPACK
        // expansion from a hostile backend.
        // Computed once per connection setup from already-validated config:
        // plain integer reads, no request-path lock or allocation.
        // `h3::client::new` keeps the unbounded upstream frame-decoder default.
        let h3_max_buffered_frame_len =
            crate::http3::config::h3_max_buffered_frame_len(self.env_config.max_header_size_bytes);
        let h3_backend_response_max_field_section_size =
            crate::http3::config::h3_backend_response_max_field_section_size(
                self.env_config.max_header_size_bytes,
            );

        let host = &proxy.backend_host;
        let port = proxy.backend_port;
        // DestinationRule `connectionPool.tcp.maxConnections`. A QUIC
        // connection is a physical backend connection, so reserve the slot
        // BEFORE dialing and hand it to the spawned h3 DRIVER: the slot is
        // released when this QUIC connection actually ends (peer close,
        // transport error, idle timeout, endpoint shutdown), never per request
        // and never merely because the pooled handle was evicted or drained —
        // an evicted-but-still-open connection keeps occupying its slot, so a
        // replacement cannot push the destination past the cap. Unlimited
        // multiplexed H3 streams ride one admitted connection.
        //
        // Direct-backend dispatch, so `proxy.backend_port` IS the
        // DestinationRule policy port. The explicit-target path
        // (`create_connection_to_target`) must be handed the policy port
        // separately — see there.
        let conn_admission = crate::backend_conn_limit::PooledConnectionAdmission::resolve(
            self.backend_conn_limit.get().map(|limiter| &**limiter),
            proxy,
            host,
            port,
        );
        let conn_slot = match conn_admission {
            // A cap refusal must stay TYPED through the `anyhow` create surface:
            // `classify_http3_error` recognizes it as a pre-wire, health-neutral
            // `BackendConnectionLimit`, and `request()` recognizes it
            // structurally so it can fall back to an already-established shard
            // instead of failing a destination that is healthy but at its
            // ceiling.
            Some(admission) => Some(self.acquire_connection_slot(admission).await?),
            None => None,
        };
        let candidates = resolve_backend_addrs_cached(
            host,
            &self.dns_cache,
            proxy.dns_override.as_deref(),
            proxy.dns_cache_ttl_seconds,
        )
        .await?;

        let connect_timeout = Duration::from_millis(proxy.backend_connect_timeout_ms);
        if let Some(connect_at) = connect_at {
            let _ = connect_at.set(tokio::time::Instant::now() + connect_timeout);
        }
        let tls_server_name =
            crate::tls::backend::backend_tls_server_name(&proxy.resolved_tls, host);
        let (pooled, addr) =
            crate::dns::connect_candidates(&candidates, port, connect_timeout, |addr| {
                let client_config = client_config.clone();
                // One reservation, cloned per DNS candidate: a failed attempt
                // drops its clone, so only the established connection holds it.
                let conn_slot = conn_slot.clone();
                boxed_h3_future(|| async move {
                    let endpoint = self.get_shared_endpoint(addr.is_ipv6()).await?;
                    let connection = endpoint
                        .connect_with(client_config, addr, tls_server_name)?
                        .await
                        .map_err(|e| anyhow::anyhow!("QUIC connection failed: {}", e))?;

                    // Keep the H3 session setup inside the candidate attempt so a
                    // QUIC-successful peer that cannot speak HTTP/3 cannot pin
                    // this pool and suppress failover to a later DNS address.
                    let quic_conn = connection.clone();
                    let mut builder = h3::client::builder();
                    // GREASE off: every request clones the pooled
                    // `SendRequest`, whose "GREASE once" flag never clears, so
                    // each request stream would open with a reserved frame. An
                    // h3 >= 0.0.9 backend charges those against a per-connection
                    // budget of 4096 ignored frames per second and closes a busy
                    // pooled connection with H3_EXCESSIVE_LOAD.
                    builder
                        .max_field_section_size(h3_backend_response_max_field_section_size)
                        .max_buffered_frame_len(h3_max_buffered_frame_len)
                        .send_grease(false);
                    let (mut driver, send_request) =
                        boxed_h3_future(|| builder.build(H3BackendQuicConnection::new(connection)))
                            .await
                            .map_err(|e| anyhow::anyhow!("HTTP/3 handshake failed: {}", e))?;

                    tokio::spawn(async move {
                        // The `maxConnections` slot lives exactly as long as
                        // this driver, which owns the `h3_quinn::Connection`
                        // and therefore the QUIC connection and its socket.
                        // `poll_close` resolves on connection close/error, so
                        // the slot retires when the physical connection really
                        // ends — not when the pooled handle is evicted (the
                        // socket is still open then) and not only once some
                        // orphaned handle is finally dropped.
                        let _conn_slot = conn_slot;
                        let err = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
                        debug!("HTTP/3 pool connection driver closed: {}", err);
                    });
                    Ok(H3PooledConnection::new(send_request, quic_conn))
                })
            })
            .await
            .map_err(|error| match error {
                crate::dns::CandidateConnectError::TimedOut { .. } => {
                    h3_backend_connect_timeout(proxy, host, port, "HTTP/3")
                }
                crate::dns::CandidateConnectError::Failed { source, .. } => source,
            })?;

        debug!(
            "HTTP/3 pool: connected to {}:{} (resolved: {})",
            host, port, addr
        );

        Ok(pooled)
    }

    /// Create a new QUIC connection + h3 session to an explicit host/port
    /// using a shared endpoint.
    ///
    /// Used by `request_with_target` for load-balanced retries where the target
    /// differs from `proxy.backend_host`/`proxy.backend_port`. Honors the
    /// proxy's `dns_override` / `dns_cache_ttl_seconds` so retries resolve
    /// through the same path the capability probe used — otherwise a
    /// proxy pinning a specific IP via `dns_override` would silently dial
    /// the default DNS answer for the load-balanced target instead.
    ///
    /// `policy_port` is the DestinationRule policy port for this dispatch
    /// (`crate::proxy::dispatch_policy_port_for_target`, i.e. the selected
    /// target's `dispatch_policy_port()`). It equals `port` unless a
    /// `targetPort` remap applies, and it is the ONE source for
    /// `connectionPool.tcp.maxConnections` admission — the dial `port` remains
    /// a transport address.
    #[allow(clippy::too_many_arguments)]
    async fn create_connection_to_target(
        &self,
        proxy: &Proxy,
        host: &str,
        port: u16,
        policy_port: u16,
        tls_config: &Arc<rustls::ClientConfig>,
        h3_config: &super::config::Http3ServerConfig,
        connect_at: Option<&OnceLock<tokio::time::Instant>>,
    ) -> Result<H3PooledConnection, anyhow::Error> {
        let quic_client_config = QuicClientConfig::try_from(tls_config.clone()).map_err(|e| {
            anyhow::anyhow!(
                "Failed to create QUIC client config (ensure TLS 1.3 cipher suites are available): {}",
                e
            )
        })?;

        // Backend-plane QUIC transport tuning (issues #4755 and #4756): the
        // documented backend flow-control windows and the configured
        // `FERRUM_HTTP3_IDLE_TIMEOUT`, never the hardened frontend listener's
        // untrusted-client budgets and never quinn's 30 s idle default.
        let transport_config = crate::http3::config::build_backend_transport_config(h3_config)?;

        let mut client_config = quinn::ClientConfig::new(Arc::new(quic_client_config));
        client_config.transport_config(Arc::new(transport_config));

        // Same declared-frame ceiling as `create_connection`: a load-balanced
        // or retried target is still an untrusted H3 peer. Computed once per
        // connection setup; see that constructor for the rationale.
        let h3_max_buffered_frame_len =
            crate::http3::config::h3_max_buffered_frame_len(self.env_config.max_header_size_bytes);
        let h3_backend_response_max_field_section_size =
            crate::http3::config::h3_backend_response_max_field_section_size(
                self.env_config.max_header_size_bytes,
            );

        // DestinationRule `connectionPool.tcp.maxConnections`. A QUIC
        // connection is a physical backend connection, so reserve the slot
        // BEFORE dialing and hand it to the spawned h3 DRIVER: the slot retires
        // when this QUIC connection actually ends, not when the pooled handle
        // is evicted/drained. See `create_connection` for the full rationale.
        //
        // Lookup is by `policy_port`, NOT the dial `port`. This is the explicit
        // LB-selected-target path: the caller resolved its `Proxy` through
        // `resolve_effective_proxy_for_target`, whose `dispatch_port_overrides`
        // stay keyed by the DestinationRule/service port. With a `targetPort`
        // remap (Service 80 -> workload 8080) `port` is 8080 and has no entry,
        // so keying by it would resolve NO cap and let native H3 open unbounded
        // connections — while every other transport to that destination counts
        // on lane 80. Counting on the policy port keeps H3 on the one shared
        // destination lane. The dial address stays `host:port`, so TLS/SNI,
        // DNS and the pool key remain target-effective.
        let conn_admission = crate::backend_conn_limit::PooledConnectionAdmission::resolve(
            self.backend_conn_limit.get().map(|limiter| &**limiter),
            proxy,
            host,
            policy_port,
        );
        let conn_slot = match conn_admission {
            // A cap refusal must stay TYPED through the `anyhow` create surface:
            // `classify_http3_error` recognizes it as a pre-wire, health-neutral
            // `BackendConnectionLimit`, and `request()` recognizes it
            // structurally so it can fall back to an already-established shard
            // instead of failing a destination that is healthy but at its
            // ceiling.
            Some(admission) => Some(self.acquire_connection_slot(admission).await?),
            None => None,
        };
        let candidates = resolve_backend_addrs_cached(
            host,
            &self.dns_cache,
            proxy.dns_override.as_deref(),
            proxy.dns_cache_ttl_seconds,
        )
        .await?;

        let connect_timeout = Duration::from_millis(proxy.backend_connect_timeout_ms);
        if let Some(connect_at) = connect_at {
            let _ = connect_at.set(tokio::time::Instant::now() + connect_timeout);
        }
        let tls_server_name =
            crate::tls::backend::backend_tls_server_name(&proxy.resolved_tls, host);
        let (pooled, addr) =
            crate::dns::connect_candidates(&candidates, port, connect_timeout, |addr| {
                let client_config = client_config.clone();
                // One reservation, cloned per DNS candidate: a failed attempt
                // drops its clone, so only the established connection holds it.
                let conn_slot = conn_slot.clone();
                boxed_h3_future(|| async move {
                    let endpoint = self.get_shared_endpoint(addr.is_ipv6()).await?;
                    let connection = endpoint
                        .connect_with(client_config, addr, tls_server_name)?
                        .await
                        .map_err(|e| anyhow::anyhow!("QUIC connection failed: {}", e))?;

                    // Keep the H3 session setup inside the candidate attempt so a
                    // QUIC-successful peer that cannot speak HTTP/3 cannot pin
                    // this pool and suppress failover to a later DNS address.
                    let quic_conn = connection.clone();
                    let mut builder = h3::client::builder();
                    // GREASE off: every request clones the pooled
                    // `SendRequest`, whose "GREASE once" flag never clears, so
                    // each request stream would open with a reserved frame. An
                    // h3 >= 0.0.9 backend charges those against a per-connection
                    // budget of 4096 ignored frames per second and closes a busy
                    // pooled connection with H3_EXCESSIVE_LOAD.
                    builder
                        .max_field_section_size(h3_backend_response_max_field_section_size)
                        .max_buffered_frame_len(h3_max_buffered_frame_len)
                        .send_grease(false);
                    let (mut driver, send_request) =
                        boxed_h3_future(|| builder.build(H3BackendQuicConnection::new(connection)))
                            .await
                            .map_err(|e| anyhow::anyhow!("HTTP/3 handshake failed: {}", e))?;

                    tokio::spawn(async move {
                        // The `maxConnections` slot lives exactly as long as
                        // this driver, which owns the `h3_quinn::Connection`
                        // and therefore the QUIC connection and its socket.
                        // `poll_close` resolves on connection close/error, so
                        // the slot retires when the physical connection really
                        // ends — not when the pooled handle is evicted (the
                        // socket is still open then) and not only once some
                        // orphaned handle is finally dropped.
                        let _conn_slot = conn_slot;
                        let err = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
                        debug!("HTTP/3 pool connection driver closed: {}", err);
                    });
                    Ok(H3PooledConnection::new(send_request, quic_conn))
                })
            })
            .await
            .map_err(|error| match error {
                crate::dns::CandidateConnectError::TimedOut { .. } => {
                    h3_backend_connect_timeout(proxy, host, port, "HTTP/3")
                }
                crate::dns::CandidateConnectError::Failed { source, .. } => source,
            })?;

        debug!(
            "HTTP/3 pool: connected to {}:{} (resolved: {})",
            host, port, addr
        );

        Ok(pooled)
    }

    /// Execute an HTTP/3 request on an existing SendRequest handle.
    ///
    /// Returns [`H3PoolError`] on failure with `request_on_wire` set
    /// according to whether `send_request` had already opened the QUIC
    /// stream when the failure surfaced — once the stream is open, the
    /// request headers (and possibly body bytes) are committed and the
    /// backend may have processed the request, so the gateway must
    /// respect `retry_on_methods` instead of replaying blindly.
    fn construct_request<'a>(
        send_request: &'a mut H3SendRequest,
        proxy: &'a Proxy,
        method: &'a str,
        backend_url: &'a str,
        headers: &'a [(http::header::HeaderName, http::header::HeaderValue)],
        body: bytes::Bytes,
        max_response_body_size_bytes: usize,
    ) -> impl std::future::Future<Output = H3PoolResult<H3BufferedResponse>> + 'a {
        construct_h3_future(|| {
            Self::do_request(
                send_request,
                proxy,
                method,
                backend_url,
                headers,
                body,
                max_response_body_size_bytes,
            )
        })
    }

    async fn do_request(
        send_request: &mut H3SendRequest,
        proxy: &Proxy,
        method: &str,
        backend_url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        body: bytes::Bytes,
        max_response_body_size_bytes: usize,
    ) -> H3PoolResult<H3BufferedResponse> {
        let uri: http::Uri = backend_url
            .parse()
            .map_err(|e| H3PoolError::pre_wire(anyhow::anyhow!("Invalid backend URL: {}", e)))?;

        let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");

        let req_method: http::Method = method.parse().map_err(|_| {
            H3PoolError::pre_wire(anyhow::anyhow!("Invalid HTTP method: {}", method))
        })?;

        let req_builder = h3_backend_request_builder(req_method, path_and_query, headers, false);

        let req = req_builder.body(()).map_err(H3PoolError::pre_wire)?;
        // `send_request().await` opens the QUIC stream and commits the
        // request headers. A failure here is pre-wire (no stream, no body
        // delivery); a stream-credit wait past the read timeout is a read
        // timeout (issue #7866). Anything below this line is post-wire — the
        // backend may already be processing the request.
        let mut stream = open_h3_backend_request_stream(
            send_request,
            req,
            proxy.backend_read_timeout_ms,
            H3Authorization::new(None, None),
        )
        .await?;

        let mut upload = H3UploadResetGuard::new(&mut stream);
        let uploaded = async {
            send_h3_buffered_request_body(upload.stream, body, proxy.backend_write_timeout_ms)
                .await?;
            await_h3_client_write_with_timeout(
                proxy.backend_write_timeout_ms,
                upload.stream.finish(),
                "finish",
            )
            .await?;
            upload.completed = true;
            Ok::<(), H3PoolError>(())
        }
        .await;
        upload
            .settle(uploaded)
            .map_err(H3PoolError::with_replayable_body)?;
        drop(upload);

        let response = recv_h3_response_with_timeout(&mut stream, proxy.backend_read_timeout_ms)
            .await
            .map_err(H3PoolError::with_replayable_body)?;
        let status = response.status().as_u16();

        let response_headers = collect_h3_response_headers(response.headers());

        let content_length: Option<u64> = response_headers
            .get("content-length")
            .and_then(|v| v.parse().ok());

        // Body-on-wire semantics: `send_request` already returned Ok by this
        // point, so any recv_data error is post_wire. Recovery for graceful
        // CONNECTION_CLOSE(H3_NO_ERROR) / GOAWAY after a complete body lives
        // inside `drain_h3_response_body`, which also reads any backend
        // trailers (returned here so the buffered server path can forward
        // them — see issue #1630).
        let (response_body, response_trailers) = drain_h3_response_body(
            &mut stream,
            method,
            status,
            content_length,
            max_response_body_size_bytes,
            proxy.backend_read_timeout_ms,
        )
        .await
        .map_err(|e| match e {
            H3BodyDrainError::ReadTimeout { .. } => {
                // Preserve the typed read-timeout signal so the gateway
                // dispatch sites map it to 504 Backend timeout instead of
                // a generic 502 — see `H3PoolError::read_timeout`.
                H3PoolError::read_timeout(anyhow::anyhow!("recv_data failed: {}", e))
            }
            other => H3PoolError::post_wire(anyhow::anyhow!("recv_data failed: {}", other)),
        })?;

        Ok(H3BufferedResponse {
            status,
            body: response_body,
            headers: response_headers,
            trailers: response_trailers,
        })
    }

    /// Execute an HTTP/3 request, returning headers and a stream handle for the
    /// response body. Unlike `do_request`, this does NOT buffer the body — the
    /// caller reads chunks via `recv_stream.recv_data()`.
    ///
    /// Body-on-wire semantics match [`do_request`] — `request_on_wire`
    /// flips to `true` once `send_request().await` succeeds.
    fn construct_streaming_request<'a>(
        send_request: &'a mut H3SendRequest,
        proxy: &'a Proxy,
        method: &'a str,
        backend_url: &'a str,
        headers: &'a [(http::header::HeaderName, http::header::HeaderValue)],
        body: bytes::Bytes,
        auth: H3Authorization<'a>,
    ) -> impl std::future::Future<Output = H3PoolResult<H3StreamingResponse>> + 'a {
        construct_h3_future(|| {
            Self::do_request_streaming(
                send_request,
                proxy,
                method,
                backend_url,
                headers,
                body,
                auth,
            )
        })
    }

    async fn do_request_streaming(
        send_request: &mut H3SendRequest,
        proxy: &Proxy,
        method: &str,
        backend_url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        body: bytes::Bytes,
        auth: H3Authorization<'_>,
    ) -> H3PoolResult<H3StreamingResponse> {
        let uri: http::Uri = backend_url
            .parse()
            .map_err(|e| H3PoolError::pre_wire(anyhow::anyhow!("Invalid backend URL: {}", e)))?;

        let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");

        let req_method: http::Method = method.parse().map_err(|_| {
            H3PoolError::pre_wire(anyhow::anyhow!("Invalid HTTP method: {}", method))
        })?;

        let req_builder = h3_backend_request_builder(req_method, path_and_query, headers, false);

        let req = req_builder.body(()).map_err(H3PoolError::pre_wire)?;
        let mut stream =
            open_h3_backend_request_stream(send_request, req, proxy.backend_read_timeout_ms, auth)
                .await?;
        let mut upload = H3UploadResetGuard::new(&mut stream);
        let uploaded = async {
            send_h3_buffered_body_under_authorization(
                upload.stream,
                body,
                proxy.backend_write_timeout_ms,
                auth,
            )
            .await?;
            await_h3_write_under_authorization(
                auth,
                proxy.backend_write_timeout_ms,
                upload.stream.finish(),
                "finish",
            )
            .await?;
            upload.completed = true;
            Ok::<(), H3PoolError>(())
        }
        .await;
        upload
            .settle(uploaded)
            .map_err(H3PoolError::with_replayable_body)?;
        drop(upload);

        let response =
            recv_h3_response_under_authorization(&mut stream, proxy.backend_read_timeout_ms, auth)
                .await
                .map_err(H3PoolError::with_replayable_body)?;
        let status = response.status().as_u16();

        let response_headers = collect_h3_response_headers(response.headers());

        Ok(H3StreamingResponse {
            status,
            headers: response_headers,
            recv_stream: stream,
        })
    }

    /// Execute an HTTP/3 request, streaming the request body from an h3 server
    /// frontend stream directly to the backend without buffering into `Vec<u8>`.
    ///
    /// Returns headers and a stream handle for the response body. Body size
    /// limits are enforced inline during streaming. This is the zero-copy
    /// request body path for the H3 frontend when no plugins need body buffering
    /// and no retries are configured.
    ///
    /// Body-on-wire semantics: `request_on_wire` flips to `true` once the
    /// QUIC stream is opened (`send_request` succeeded). The size-limit
    /// rejection is post-wire and resets the incomplete backend upload. The
    /// H3 server callers translate it into a 413 status, which deliberately
    /// supplies no backend-health signal.
    #[allow(clippy::too_many_arguments)]
    async fn do_request_streaming_body(
        send_request: &mut H3SendRequest,
        proxy: &Proxy,
        method: &str,
        backend_url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        frontend_stream: &mut h3::server::RequestStream<
            crate::http3::frontend_stream::H3FrontendStream,
            bytes::Bytes,
        >,
        max_request_body_size: usize,
        // The client's own declared `content-length` (RFC 9114 §4.1.2, issue
        // #7679): DATA that does not add up to it is a malformed upload.
        declared_content_length: Option<u64>,
        bytes_seen: Arc<AtomicU64>,
        // Optional authoritative gRPC request message counter, scanning the
        // upload's own framing.
        grpc_messages: Option<crate::plugins::mesh::prometheus_helpers::GrpcMessageTap>,
        // Response-header wait bound (ms; `0` = unbounded). Normally
        // `proxy.backend_read_timeout_ms`, but the native-H3 gRPC path overrides it
        // with `0` when a client `grpc-timeout` is present so the outer absolute
        // deadline governs the header wait instead of the (shorter) read timeout.
        // It also bounds the upload phase, measured from the opened stream
        // (`H3Authorization::bounding_upload`).
        header_read_timeout_ms: u64,
        // Set to `true` the instant `send_request` opens the backend stream (the
        // request reaches the wire). The native-H3 gRPC dispatch wraps this future
        // in an outer `timeout_at`; when that fires it inspects this flag — NOT the
        // uploaded-byte count — to decide pre-wire (connect still in flight →
        // capability downgrade) vs post-wire (stream already open → read timeout).
        // A valid zero-message / trailers-only client-streaming RPC opens the stream
        // with no body bytes, so byte count alone would misclassify it as pre-wire.
        stream_opened: Arc<AtomicBool>,
        // Set to `true` once the client request upload is fully forwarded and the
        // backend stream is `finish`ed (i.e. we are now waiting on backend response
        // headers). The native-H3 gRPC dispatch reads this to separate an upload-phase
        // timeout (a stalled client — neutral for backend health) from a header-wait
        // timeout (a slow backend — a real read-timeout fault).
        upload_complete: Arc<AtomicBool>,
        // The route's configured credential header locations, removed from the
        // client's request trailers after the static late-boundary filter
        // (`RequestContext::request_trailer_credential_header_names`).
        trailer_credential_header_names: &[String],
        auth: H3Authorization<'_>,
    ) -> H3PoolResult<H3StreamingResponse> {
        let uri: http::Uri = backend_url
            .parse()
            .map_err(|e| H3PoolError::pre_wire(anyhow::anyhow!("Invalid backend URL: {}", e)))?;

        let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");

        let req_method: http::Method = method.parse().map_err(|_| {
            H3PoolError::pre_wire(anyhow::anyhow!("Invalid HTTP method: {}", method))
        })?;

        let req =
            build_h3_backend_request_preserving_te(req_method, path_and_query, headers, None)?;
        let mut backend_stream =
            open_h3_backend_request_stream(send_request, req, header_read_timeout_ms, auth).await?;
        // The stream is now open on the backend QUIC connection — the request has
        // reached the wire. Any failure from here on is post-wire (the caller's
        // dispatch `timeout_at` reads this to avoid misclassifying a slow upload /
        // zero-message client-streaming RPC as a pre-wire connect failure).
        stream_opened.store(true, Ordering::Release);

        let mut upload = H3UploadResetGuard::new(&mut backend_stream);
        // Stream request body: read what the frontend has delivered, forward it
        // to the backend. `carried` is the read that ended the last batch,
        // handled once that batch is sent.
        let mut carried = None;
        let progress = H3UploadProgress::default();
        let mut total_sent: usize = 0;
        let mut declared_length = H3RequestBodyLength::new(declared_content_length);
        let mut grpc_tap = grpc_messages;
        // The upload phase ends within the response-header bound; the wait for
        // the response head after it keeps its own.
        let response_auth = auth;
        let auth = auth.bounding_upload(header_read_timeout_ms);
        let upload_timer: Option<tokio::time::Sleep> = None;
        tokio::pin!(upload_timer);
        let uploaded = async {
            loop {
                let recv_res = await_h3_client_upload(auth, upload_timer.as_mut(), async {
                    match carried.take() {
                        Some(read) => read,
                        None => owned_request_data(frontend_stream.recv_data().await),
                    }
                })
                .await?;
                // Only a read failure the client caused (a reset or a lost
                // connection) is a client abort; anything else is input the gateway
                // refused (issue #6772), exactly as the buffered drains decide.
                let chunk_opt = match recv_res {
                    Ok(c) => c,
                    Err(e) => {
                        return Err(h3_client_upload_read_error(
                            &e,
                            H3ClientRequestFault::MalformedBody,
                        ));
                    }
                };
                let Some(chunk) = chunk_opt else { break };
                let len = chunk.len();
                // Before the chunk reaches the backend: an overrun of the declared
                // `content-length` is malformed (RFC 9114 §4.1.2, issue #7679), and
                // the upload guard resets the backend stream.
                if let Err(mismatch) = declared_length.on_data(len) {
                    crate::http3::stream_util::refuse_malformed_request_body(frontend_stream);
                    return Err(h3_client_content_length_error(mismatch));
                }
                if max_request_body_size > 0 {
                    total_sent += len;
                    if total_sent > max_request_body_size {
                        return Err(h3_request_body_too_large_error());
                    }
                }
                if len == 0 {
                    auth.refuse_elapsed_upload()?;
                    continue;
                }
                let mut batch = H3UploadBatch::new(chunk);
                carried = batch.top_up(
                    || {
                        let read = frontend_stream.recv_data().now_or_never()?;
                        Some(owned_request_data(read))
                    },
                    |read, room| match read {
                        Ok(Some(chunk))
                            if may_join_batch(
                                chunk.len(),
                                room,
                                &mut declared_length,
                                &mut total_sent,
                                max_request_body_size,
                            ) =>
                        {
                            Ok(chunk)
                        }
                        read => Err(read),
                    },
                );
                let data = batch.into_bytes();
                let len = data.len();
                let metric_data = grpc_tap.as_ref().map(|_| data.clone());
                await_h3_upload_write_under_authorization(
                    auth,
                    proxy.backend_write_timeout_ms,
                    &progress,
                    upload
                        .stream
                        .send_data(H3BackendData::tracked(data, &progress)),
                )
                .await?;
                if let (Some(tap), Some(metric_data)) = (grpc_tap.as_mut(), metric_data.as_ref()) {
                    tap.push(metric_data);
                }
                bytes_seen.fetch_add(len as u64, Ordering::Release);
            }
            // The DATA frames have ended: a body short of its declared length is
            // malformed too, and must never FIN the backend stream.
            if let Err(mismatch) = declared_length.on_end() {
                crate::http3::stream_util::refuse_malformed_request_body(frontend_stream);
                return Err(h3_client_content_length_error(mismatch));
            }
            // Forward client REQUEST trailers (trailing metadata) the client sent after
            // the final DATA frame, before FINishing the backend stream — client- /
            // bidi-streaming gRPC RPCs may carry them, and the H2 streaming gRPC path
            // forwards them too. A trailer DECODE error means the inbound request is
            // malformed (oversized / undecodable HEADERS block), so abort the request
            // rather than silently dropping the trailing metadata and finishing the
            // backend stream as if the client had sent none. Classified as a client
            // request-body fault (post-wire, neutral for backend health — see
            // `is_h3_client_request_body_disconnect`). Absent trailers are fine.
            //
            // `recv_trailers` also reads on to the request stream's own end, so the
            // backend stream is FINished only after the client's clean FIN. A reset
            // or a lost connection after the trailers is the client cancelling the
            // request (issue #6022): it takes the client-disconnect arm, and the
            // upload guard resets the backend stream instead of finishing it.
            let trailers = await_h3_client_upload(auth, upload_timer.as_mut(), async {
                frontend_stream.recv_trailers().await
            })
            .await?;
            match trailers {
                Ok(Some(mut trailers)) if !trailers.is_empty() => {
                    // Client request trailers are read AFTER the initial headers were
                    // stripped/sanitized, so a malicious client can smuggle hop-by-hop
                    // fields (`connection`, `te`, ...) or reserved gateway metadata
                    // (`x-consumer-*`, `x-geo-country`, `x-path-param-*`) here that
                    // the gateway removed from the initial header block. Apply the
                    // same backend-request strip + reserved-name filter before
                    // forwarding. HTTP/3 header names are always lowercase, so exact
                    // lowercase comparisons suffice.
                    sanitize_backend_request_trailers(&mut trailers);
                    crate::proxy::headers::strip_configured_credential_request_trailers(
                        &mut trailers,
                        trailer_credential_header_names,
                    );
                    // Only forward a still-non-empty block; an all-reserved trailer set
                    // collapses to nothing and must not emit an empty trailer frame.
                    if !trailers.is_empty() {
                        await_h3_write_under_authorization(
                            auth,
                            proxy.backend_write_timeout_ms,
                            upload.stream.send_trailers(trailers),
                            "send request trailers",
                        )
                        .await?;
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    return Err(h3_client_upload_read_error(
                        &e,
                        H3ClientRequestFault::MalformedTrailers,
                    ));
                }
            }
            await_h3_write_under_authorization(
                auth,
                proxy.backend_write_timeout_ms,
                upload.stream.finish(),
                "finish",
            )
            .await?;
            upload.completed = true;
            Ok::<(), H3PoolError>(())
        }
        .await;
        upload.settle(uploaded)?;
        drop(upload);
        // The client upload (body + trailers) is fully forwarded and the backend
        // send side is FINished, or the backend wants no more of it — any timeout
        // from here on is the backend being slow to return response headers, NOT a
        // stalled client upload.
        upload_complete.store(true, Ordering::Release);

        let response = recv_h3_response_under_authorization(
            &mut backend_stream,
            header_read_timeout_ms,
            response_auth,
        )
        .await?;
        let status = response.status().as_u16();

        let response_headers = collect_h3_response_headers(response.headers());

        Ok(H3StreamingResponse {
            status,
            headers: response_headers,
            recv_stream: backend_stream,
        })
    }

    /// Open a native-H3 backend request stream for FULL-DUPLEX use: send the
    /// request HEADERS, then hand back independently drivable send/recv halves
    /// without writing (or even polling) any request body.
    ///
    /// Everything this does is pre-wire up to `send_request`; the caller has not
    /// yet consumed a single frontend body byte when it fails, so a cached
    /// connection can always be replaced. Once it returns `Ok`, the request
    /// HEADERS are committed to the backend and nothing may be replayed.
    #[allow(clippy::too_many_arguments)]
    async fn do_open_bidi_backend_stream(
        send_request: &mut H3SendRequest,
        method: &str,
        backend_url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        grpc_deadline_at: Option<tokio::time::Instant>,
        auth: H3Authorization<'_>,
    ) -> H3PoolResult<H3BidiBackendStream> {
        let uri: http::Uri = backend_url
            .parse()
            .map_err(|e| H3PoolError::pre_wire(anyhow::anyhow!("Invalid backend URL: {}", e)))?;

        let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");

        let req_method: http::Method = method.parse().map_err(|_| {
            H3PoolError::pre_wire(anyhow::anyhow!("Invalid HTTP method: {}", method))
        })?;

        let req = build_h3_backend_request_preserving_te(
            req_method,
            path_and_query,
            headers,
            grpc_deadline_at,
        )?;
        let stream = await_h3_dispatch(auth, false, None, async {
            send_request
                .send_request(req)
                .await
                .map(|stream| H3BackendStream::new(stream, send_request.clone()))
                .map_err(h3_send_request_error)
        })
        .await?;
        let (send, recv) = stream.split();
        Ok(H3BidiBackendStream { send, recv })
    }

    /// Pooled entry point for [`Self::do_open_bidi_backend_stream`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn open_bidi_backend_stream<TlsFut>(
        &self,
        proxy: &Proxy,
        method: &str,
        backend_url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        grpc_deadline_at: Option<tokio::time::Instant>,
        auth: H3Authorization<'_>,
        tls_config_fn: impl FnOnce() -> TlsFut,
    ) -> H3PoolResult<H3BidiBackendStream>
    where
        TlsFut: std::future::Future<Output = Result<Arc<rustls::ClientConfig>, anyhow::Error>>,
    {
        let conns_per_backend = proxy
            .pool_http3_connections_per_backend
            .unwrap_or(self.connections_per_backend)
            .max(1);
        // Before the generation and TLS reads below: see `Self::drain_epoch`.
        let drain_epoch = self.drain_epoch();
        let start = self.conn_counter.fetch_add(1, Ordering::Relaxed) as usize % conns_per_backend;
        let key = self.pool_key_with_current_generation(proxy, start);

        if let Some(pooled) = self.pool.cached(&key) {
            let mut sr = pooled.send_request;
            match Self::do_open_bidi_backend_stream(
                &mut sr,
                method,
                backend_url,
                headers,
                grpc_deadline_at,
                auth,
            )
            .await
            {
                Ok(result) => return Ok(result),
                Err(e) => {
                    self.evict_after_cached_failure(&key, &e, &pooled.connection);
                    // Opening is pre-wire by construction, so the gate below can
                    // only reject a mislabeled error. Keep it anyway: a request
                    // that somehow reached the wire must never be reopened on a
                    // second connection.
                    if !should_reconnect_streaming_body_after_cached_failure(&e) {
                        return Err(e);
                    }
                }
            }
        }

        let tls_config = await_h3_checkout(auth, tls_config_fn()).await?;
        let h3_config = super::config::Http3ServerConfig::from_env_config(&self.env_config);
        // A create refused by the destination's `maxConnections` ceiling is not
        // a dead end: an already-established shard can serve this request by
        // multiplexing. Only a cap refusal takes that path — see
        // `reuse_shard_after_max_connections`. Opening is pre-wire by
        // construction, so nothing has been delivered to any backend yet.
        let connect_at = OnceLock::new();
        let create = self.create_or_get_proxy_sender_with_connect_deadline(
            key,
            drain_epoch,
            proxy,
            tls_config,
            h3_config,
            Some(&connect_at),
        );
        let pooled = match await_h3_connection_checkout(auth, &connect_at, create, || {
            h3_backend_connect_timeout(proxy, &proxy.backend_host, proxy.backend_port, "HTTP/3")
        })
        .await
        {
            Ok(pooled) => pooled,
            Err(err) if err.lifetime_expired() => return Err(err),
            Err(err) => match self.reuse_shard_after_max_connections(
                err.as_error(),
                start,
                conns_per_backend,
                |index| self.pool_key_with_current_generation(proxy, index),
            ) {
                Some(pooled) => pooled,
                None => return Err(err),
            },
        };
        let mut sr_for_request = pooled.send_request;
        Self::do_open_bidi_backend_stream(
            &mut sr_for_request,
            method,
            backend_url,
            headers,
            grpc_deadline_at,
            auth,
        )
        .await
    }

    /// [`Self::open_bidi_backend_stream`] against an explicit LB-selected target.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn open_bidi_backend_stream_with_target<TlsFut>(
        &self,
        proxy: &Proxy,
        target_host: &str,
        target_port: u16,
        // DestinationRule policy port for this dispatch — the selected target's
        // `dispatch_policy_port()` via `crate::proxy::dispatch_policy_port_for_target`.
        // Equals `target_port` unless a `targetPort` remap applies. Used ONLY
        // for `connectionPool.tcp.maxConnections` admission; the dial address,
        // TLS/SNI and the pool key all stay on `target_host:target_port`.
        target_policy_port: u16,
        method: &str,
        backend_url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        grpc_deadline_at: Option<tokio::time::Instant>,
        auth: H3Authorization<'_>,
        tls_config_fn: impl FnOnce() -> TlsFut,
    ) -> H3PoolResult<H3BidiBackendStream>
    where
        TlsFut: std::future::Future<Output = Result<Arc<rustls::ClientConfig>, anyhow::Error>>,
    {
        let conns_per_backend = proxy
            .pool_http3_connections_per_backend
            .unwrap_or(self.connections_per_backend)
            .max(1);
        // Before the generation and TLS reads below: see `Self::drain_epoch`.
        let drain_epoch = self.drain_epoch();
        let start = self.conn_counter.fetch_add(1, Ordering::Relaxed) as usize % conns_per_backend;
        let key = self.pool_key_for_target_with_current_generation(
            proxy,
            target_host,
            target_port,
            start,
        );

        if let Some(pooled) = self.pool.cached(&key) {
            let mut sr = pooled.send_request;
            match Self::do_open_bidi_backend_stream(
                &mut sr,
                method,
                backend_url,
                headers,
                grpc_deadline_at,
                auth,
            )
            .await
            {
                Ok(result) => return Ok(result),
                Err(e) => {
                    self.evict_after_cached_failure(&key, &e, &pooled.connection);
                    if !should_reconnect_streaming_body_after_cached_failure(&e) {
                        return Err(e);
                    }
                }
            }
        }

        let tls_config = await_h3_checkout(auth, tls_config_fn()).await?;
        let h3_config = super::config::Http3ServerConfig::from_env_config(&self.env_config);
        // Cap refusal falls back to an already-established shard, exactly like
        // the drain-then-read entry points — see `reuse_shard_after_max_connections`.
        let connect_at = OnceLock::new();
        let create = self.create_or_get_target_sender_with_connect_deadline(
            key,
            drain_epoch,
            proxy,
            H3ConnectionTarget {
                host: target_host,
                port: target_port,
                policy_port: target_policy_port,
            },
            tls_config,
            h3_config,
            Some(&connect_at),
        );
        let pooled = match await_h3_connection_checkout(auth, &connect_at, create, || {
            h3_backend_connect_timeout(proxy, target_host, target_port, "HTTP/3")
        })
        .await
        {
            Ok(pooled) => pooled,
            Err(err) if err.lifetime_expired() => return Err(err),
            Err(err) => match self.reuse_shard_after_max_connections(
                err.as_error(),
                start,
                conns_per_backend,
                |index| {
                    self.pool_key_for_target_with_current_generation(
                        proxy,
                        target_host,
                        target_port,
                        index,
                    )
                },
            ) {
                Some(pooled) => pooled,
                None => return Err(err),
            },
        };
        let mut sr_for_request = pooled.send_request;
        Self::do_open_bidi_backend_stream(
            &mut sr_for_request,
            method,
            backend_url,
            headers,
            grpc_deadline_at,
            auth,
        )
        .await
    }

    /// Execute an HTTP/3 request, streaming the request body from a hyper
    /// `Incoming` body directly to the backend without collecting into `Vec<u8>`.
    ///
    /// Used by the H1/H2 frontend -> H3 backend path when no request-body
    /// plugins need buffering and no retries can replay the body.
    ///
    /// Body-on-wire semantics: `request_on_wire` flips to `true` once
    /// `send_request` succeeds; subsequent client-disconnect / size-limit
    /// errors are post-wire because the backend already received headers.
    ///
    /// Unlike `do_request_streaming_body` (whose frontend stream is borrowed),
    /// the `Incoming` body is moved in. A failure before `send_request` opens
    /// the backend stream returns the still-unpolled body alongside the error
    /// so the caller can replay it on a fresh connection; failures at or past
    /// that boundary return `None` — the body may already be partially sent.
    ///
    /// `require_h2_end_stream` is set for an HTTP/2 frontend: see
    /// `forward_incoming_body_and_read_response`.
    #[allow(clippy::too_many_arguments)]
    async fn do_request_streaming_incoming_body(
        send_request: &mut H3SendRequest,
        proxy: &Proxy,
        method: &str,
        backend_url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        frontend_body: Incoming,
        require_h2_end_stream: bool,
        max_request_body_size: usize,
        bytes_seen: Arc<AtomicU64>,
        grpc_messages: Option<crate::plugins::mesh::prometheus_helpers::GrpcMessageTap>,
        auth: H3Authorization<'_>,
    ) -> Result<H3StreamingResponse, (H3PoolError, Option<Incoming>)> {
        let backend_stream = match Self::open_streaming_incoming_backend_stream(
            send_request,
            method,
            backend_url,
            headers,
            proxy.backend_read_timeout_ms,
            auth,
        )
        .await
        {
            Ok(stream) => stream,
            // Pre-wire: `frontend_body` has not been polled — hand it back so
            // the caller can forward it on a fresh connection.
            Err(e) => return Err((e, Some(frontend_body))),
        };

        Self::forward_incoming_body_and_read_response(
            backend_stream,
            proxy,
            frontend_body,
            require_h2_end_stream,
            max_request_body_size,
            bytes_seen,
            grpc_messages,
            auth,
        )
        .await
        .map_err(|e| (e, None))
    }

    /// Pre-wire phase of `do_request_streaming_incoming_body`: build the
    /// backend request and open the backend stream. Must not touch the
    /// frontend body — the caller relies on it being replayable when this
    /// fails.
    async fn open_streaming_incoming_backend_stream(
        send_request: &mut H3SendRequest,
        method: &str,
        backend_url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        // Bound of the stream-credit wait (issue #7866): the route's
        // `backend_read_timeout_ms`; `0` leaves it unbounded.
        stream_open_timeout_ms: u64,
        auth: H3Authorization<'_>,
    ) -> H3PoolResult<H3RequestStream> {
        let uri: http::Uri = backend_url
            .parse()
            .map_err(|e| H3PoolError::pre_wire(anyhow::anyhow!("Invalid backend URL: {}", e)))?;

        let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");

        let req_method: http::Method = method.parse().map_err(|_| {
            H3PoolError::pre_wire(anyhow::anyhow!("Invalid HTTP method: {}", method))
        })?;

        let req_builder = h3_backend_request_builder(req_method, path_and_query, headers, false);

        let req = req_builder.body(()).map_err(H3PoolError::pre_wire)?;
        open_h3_backend_request_stream(send_request, req, stream_open_timeout_ms, auth).await
    }

    /// Post-wire phase of `do_request_streaming_incoming_body`: forward the
    /// frontend body, FIN the send side, and read the response headers. The
    /// backend stream is already open, so nothing here may be replayed.
    ///
    /// hyper reports an HTTP/2 client's `RST_STREAM(NO_ERROR)` as a clean end
    /// of the request body (issue #6022). With `require_h2_end_stream` set (an
    /// HTTP/2 frontend), only the client's own END_STREAM may FIN the backend
    /// stream; a masked reset returns a post-wire client-disconnect error, so
    /// the reset guard cancels the backend stream with `H3_REQUEST_CANCELLED`
    /// instead of finishing a truncated upload. Never set for HTTP/1.1, whose
    /// valid chunked EOF need not update `is_end_stream()`.
    #[allow(clippy::too_many_arguments)]
    async fn forward_incoming_body_and_read_response(
        mut backend_stream: H3RequestStream,
        proxy: &Proxy,
        mut frontend_body: Incoming,
        require_h2_end_stream: bool,
        max_request_body_size: usize,
        bytes_seen: Arc<AtomicU64>,
        grpc_messages: Option<crate::plugins::mesh::prometheus_helpers::GrpcMessageTap>,
        auth: H3Authorization<'_>,
    ) -> H3PoolResult<H3StreamingResponse> {
        let mut upload = H3UploadResetGuard::new(&mut backend_stream);
        // The read that ended the last batch, handled once that batch is sent.
        let mut carried = None;
        let progress = H3UploadProgress::default();
        let mut total_sent: usize = 0;
        let mut grpc_tap = grpc_messages;
        // The upload phase ends within the response-header bound; the wait for
        // the response head after it keeps its own.
        let response_auth = auth;
        let auth = auth.bounding_upload(proxy.backend_read_timeout_ms);
        let upload_timer: Option<tokio::time::Sleep> = None;
        tokio::pin!(upload_timer);
        let uploaded = async {
            while let Some(frame_result) =
                await_h3_client_upload(auth, upload_timer.as_mut(), async {
                    match carried.take() {
                        Some(read) => read,
                        None => frontend_body.frame().await,
                    }
                })
                .await?
            {
                let frame = frame_result.map_err(|e| h1h2_client_upload_read_error(&e))?;
                let Ok(chunk) = frame.into_data() else {
                    continue;
                };
                let len = chunk.len();
                if max_request_body_size > 0 {
                    total_sent += len;
                    if total_sent > max_request_body_size {
                        return Err(h3_request_body_too_large_error());
                    }
                }
                if len == 0 {
                    auth.refuse_elapsed_upload()?;
                    continue;
                }
                let mut batch = H3UploadBatch::new(chunk);
                carried = batch.top_up(
                    || frontend_body.frame().now_or_never(),
                    |read, room| {
                        let Some(Ok(frame)) = read else {
                            return Err(read);
                        };
                        // hyper already held the client to its declared length.
                        let mut undeclared = H3RequestBodyLength::new(None);
                        match frame.into_data() {
                            Ok(chunk)
                                if may_join_batch(
                                    chunk.len(),
                                    room,
                                    &mut undeclared,
                                    &mut total_sent,
                                    max_request_body_size,
                                ) =>
                            {
                                Ok(chunk)
                            }
                            Ok(chunk) => Err(Some(Ok(hyper::body::Frame::data(chunk)))),
                            Err(frame) => Err(Some(Ok(frame))),
                        }
                    },
                );
                let data = batch.into_bytes();
                let len = data.len();
                let metric_data = grpc_tap.as_ref().map(|_| data.clone());
                await_h3_upload_write_under_authorization(
                    auth,
                    proxy.backend_write_timeout_ms,
                    &progress,
                    upload
                        .stream
                        .send_data(H3BackendData::tracked(data, &progress)),
                )
                .await?;
                if let (Some(tap), Some(metric_data)) = (grpc_tap.as_mut(), metric_data.as_ref()) {
                    tap.push(metric_data);
                }
                bytes_seen.fetch_add(len as u64, Ordering::Release);
            }
            if require_h2_end_stream && !hyper::body::Body::is_end_stream(&frontend_body) {
                // A reset hyper reported as a clean end carries no proof the
                // client left (issue #6776): an incomplete upload, `400`, never a
                // client-closed request.
                return Err(H3PoolError::client_request(
                    H3ClientRequestFault::MalformedBody,
                    anyhow::anyhow!(
                        "incomplete client request body: HTTP/2 stream ended before END_STREAM"
                    ),
                ));
            }
            await_h3_write_under_authorization(
                auth,
                proxy.backend_write_timeout_ms,
                upload.stream.finish(),
                "finish",
            )
            .await?;

            upload.completed = true;
            Ok::<(), H3PoolError>(())
        }
        .await;
        upload.settle(uploaded)?;
        drop(upload);

        let response = recv_h3_response_under_authorization(
            &mut backend_stream,
            proxy.backend_read_timeout_ms,
            response_auth,
        )
        .await?;
        let status = response.status().as_u16();

        let response_headers = collect_h3_response_headers(response.headers());

        Ok(H3StreamingResponse {
            status,
            headers: response_headers,
            recv_stream: backend_stream,
        })
    }

    /// Send an HTTP/3 request with a streaming request body from the frontend,
    /// returning headers and a stream handle for the response body.
    ///
    /// The request body is read from `frontend_stream.recv_data()` and forwarded
    /// directly to the backend without buffering. This avoids `Vec<u8>` allocation
    /// for large request bodies when no plugins need body inspection.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn request_streaming_body_under_authorization<TlsFut>(
        &self,
        proxy: &Proxy,
        method: &str,
        backend_url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        frontend_stream: &mut h3::server::RequestStream<
            crate::http3::frontend_stream::H3FrontendStream,
            bytes::Bytes,
        >,
        max_request_body_size: usize,
        // The client's own declared `content-length` (RFC 9114 §4.1.2, issue
        // #7679): DATA that does not add up to it is a malformed upload.
        declared_content_length: Option<u64>,
        bytes_seen: Arc<AtomicU64>,
        grpc_messages: Option<crate::plugins::mesh::prometheus_helpers::GrpcMessageTap>,
        // Response-header wait bound (ms; `0` = unbounded), forwarded to
        // `do_request_streaming_body`. Callers pass `proxy.backend_read_timeout_ms`
        // normally; the native-H3 gRPC path passes `0` under a client `grpc-timeout`
        // so the outer absolute deadline governs the header wait.
        header_read_timeout_ms: u64,
        // Flipped to `true` once the backend stream opens; the native-H3 gRPC
        // dispatch reads it to distinguish pre-wire connect failures from post-wire
        // read timeouts. Forwarded verbatim to `do_request_streaming_body`.
        stream_opened: Arc<AtomicBool>,
        // Flipped to `true` once the client upload is fully forwarded and the backend
        // stream is FINished; lets the dispatch separate an upload-phase stall (client
        // fault) from a header-wait timeout (backend fault). Forwarded verbatim.
        upload_complete: Arc<AtomicBool>,
        // Route-configured credential header locations stripped from request
        // trailers. Forwarded verbatim to `do_request_streaming_body`.
        trailer_credential_header_names: &[String],
        auth: H3Authorization<'_>,
        tls_config_fn: impl FnOnce() -> TlsFut,
    ) -> H3PoolResult<H3StreamingResponse>
    where
        TlsFut: std::future::Future<Output = Result<Arc<rustls::ClientConfig>, anyhow::Error>>,
    {
        let conns_per_backend = proxy
            .pool_http3_connections_per_backend
            .unwrap_or(self.connections_per_backend)
            .max(1);
        // Before the generation and TLS reads below: see `Self::drain_epoch`.
        let drain_epoch = self.drain_epoch();
        let start = self.conn_counter.fetch_add(1, Ordering::Relaxed) as usize % conns_per_backend;

        // No thread-local fast path for streaming body. A post-wire failure may
        // have consumed frontend bytes and cannot be replayed, but a cached
        // connection that fails before `send_request` opens the backend stream
        // leaves the borrowed frontend body untouched, so reconnecting is safe.
        let key = self.pool_key_with_current_generation(proxy, start);

        if let Some(pooled) = self.pool.cached(&key) {
            let mut sr = pooled.send_request;
            match Self::do_request_streaming_body(
                &mut sr,
                proxy,
                method,
                backend_url,
                headers,
                frontend_stream,
                max_request_body_size,
                declared_content_length,
                Arc::clone(&bytes_seen),
                grpc_messages.clone(),
                header_read_timeout_ms,
                Arc::clone(&stream_opened),
                Arc::clone(&upload_complete),
                trailer_credential_header_names,
                auth,
            )
            .await
            {
                Ok(result) => return Ok(result),
                Err(e) => {
                    // Only a connection-level failure evicts: a client upload
                    // fault or a stream-credit timeout (issue #7866) leaves a
                    // healthy connection that other requests still use.
                    self.evict_after_cached_failure(&key, &e, &pooled.connection);
                    if !should_reconnect_streaming_body_after_cached_failure(&e) {
                        return Err(e);
                    }
                    // `send_request` failed before opening a backend stream, so
                    // `frontend_stream` has not been polled. Fall through to a
                    // fresh connection instead of surfacing a spurious gRPC
                    // UNAVAILABLE for a stale warmed pool entry.
                }
            }
        }

        // Create a new connection. Reaching here after a cached failure is safe
        // only because the gate above proved it was pre-wire; therefore no sticky
        // `request_on_wire` state needs to be promoted into this attempt.
        let tls_config = await_h3_checkout(auth, tls_config_fn()).await?;
        let h3_config = super::config::Http3ServerConfig::from_env_config(&self.env_config);
        // A create refused by the destination's `maxConnections` ceiling is not
        // a dead end: an already-established shard can serve this request by
        // multiplexing. Only a cap refusal takes that path — see
        // `reuse_shard_after_max_connections`.
        let connect_at = OnceLock::new();
        let create = self.create_or_get_proxy_sender_with_connect_deadline(
            key,
            drain_epoch,
            proxy,
            tls_config,
            h3_config,
            Some(&connect_at),
        );
        let pooled = match await_h3_connection_checkout(auth, &connect_at, create, || {
            h3_backend_connect_timeout(proxy, &proxy.backend_host, proxy.backend_port, "HTTP/3")
        })
        .await
        {
            Ok(pooled) => pooled,
            Err(err) if err.lifetime_expired() => return Err(err),
            Err(err) => match self.reuse_shard_after_max_connections(
                err.as_error(),
                start,
                conns_per_backend,
                |index| self.pool_key_with_current_generation(proxy, index),
            ) {
                Some(pooled) => pooled,
                None => return Err(err),
            },
        };
        let mut sr_for_request = pooled.send_request;

        Self::do_request_streaming_body(
            &mut sr_for_request,
            proxy,
            method,
            backend_url,
            headers,
            frontend_stream,
            max_request_body_size,
            declared_content_length,
            bytes_seen,
            grpc_messages,
            header_read_timeout_ms,
            stream_opened,
            upload_complete,
            trailer_credential_header_names,
            auth,
        )
        .await
    }

    /// Send an HTTP/3 request with a streaming request body sourced from a
    /// hyper `Incoming` body, returning headers and a stream handle for the
    /// response body.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn request_streaming_incoming_body_under_authorization<TlsFut>(
        &self,
        proxy: &Proxy,
        method: &str,
        backend_url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        mut frontend_body: Incoming,
        require_h2_end_stream: bool,
        max_request_body_size: usize,
        bytes_seen: Arc<AtomicU64>,
        grpc_messages: Option<crate::plugins::mesh::prometheus_helpers::GrpcMessageTap>,
        auth: H3Authorization<'_>,
        tls_config_fn: impl FnOnce() -> TlsFut,
    ) -> H3PoolResult<H3StreamingResponse>
    where
        TlsFut: std::future::Future<Output = Result<Arc<rustls::ClientConfig>, anyhow::Error>>,
    {
        let conns_per_backend = proxy
            .pool_http3_connections_per_backend
            .unwrap_or(self.connections_per_backend)
            .max(1);
        // Before the generation and TLS reads below: see `Self::drain_epoch`.
        let drain_epoch = self.drain_epoch();
        let start = self.conn_counter.fetch_add(1, Ordering::Relaxed) as usize % conns_per_backend;
        let key = self.pool_key_with_current_generation(proxy, start);

        if let Some(pooled) = self.pool.cached(&key) {
            let mut sr = pooled.send_request;
            match Self::do_request_streaming_incoming_body(
                &mut sr,
                proxy,
                method,
                backend_url,
                headers,
                frontend_body,
                require_h2_end_stream,
                max_request_body_size,
                Arc::clone(&bytes_seen),
                grpc_messages.clone(),
                auth,
            )
            .await
            {
                Ok(result) => return Ok(result),
                Err((e, recovered_body)) => {
                    // Only a connection-level failure evicts: a client upload
                    // fault or a stream-credit timeout (issue #7866) leaves a
                    // healthy connection that other requests still use.
                    self.evict_after_cached_failure(&key, &e, &pooled.connection);
                    // A pre-wire failure hands the un-polled `Incoming` body
                    // back; fall through to a fresh connection with it instead
                    // of surfacing a spurious error for a stale warmed pool
                    // entry. Post-wire failures may have consumed body bytes
                    // and are never replayed.
                    match incoming_body_for_reconnect(&e, recovered_body) {
                        Some(body) => frontend_body = body,
                        None => return Err(e),
                    }
                }
            }
        }

        // Create a new connection. Any cached failure that reached this point
        // was pre-wire (the gate above recovered the un-polled body), so
        // replay safety is preserved and no sticky `request_on_wire` state
        // needs to be promoted into this attempt.
        let tls_config = await_h3_checkout(auth, tls_config_fn()).await?;
        let h3_config = super::config::Http3ServerConfig::from_env_config(&self.env_config);
        // A create refused by the destination's `maxConnections` ceiling is not
        // a dead end: an already-established shard can serve this request by
        // multiplexing. Only a cap refusal takes that path — see
        // `reuse_shard_after_max_connections`.
        let connect_at = OnceLock::new();
        let create = self.create_or_get_proxy_sender_with_connect_deadline(
            key,
            drain_epoch,
            proxy,
            tls_config,
            h3_config,
            Some(&connect_at),
        );
        let pooled = match await_h3_connection_checkout(auth, &connect_at, create, || {
            h3_backend_connect_timeout(proxy, &proxy.backend_host, proxy.backend_port, "HTTP/3")
        })
        .await
        {
            Ok(pooled) => pooled,
            Err(err) if err.lifetime_expired() => return Err(err),
            Err(err) => match self.reuse_shard_after_max_connections(
                err.as_error(),
                start,
                conns_per_backend,
                |index| self.pool_key_with_current_generation(proxy, index),
            ) {
                Some(pooled) => pooled,
                None => return Err(err),
            },
        };
        let mut sr_for_request = pooled.send_request;

        Self::do_request_streaming_incoming_body(
            &mut sr_for_request,
            proxy,
            method,
            backend_url,
            headers,
            frontend_body,
            require_h2_end_stream,
            max_request_body_size,
            bytes_seen,
            grpc_messages,
            auth,
        )
        .await
        .map_err(|(e, _)| e)
    }

    /// Send an HTTP/3 request with a streaming request body to an explicit
    /// host/port target.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn request_with_target_streaming_body_under_authorization<TlsFut>(
        &self,
        proxy: &Proxy,
        target_host: &str,
        target_port: u16,
        // DestinationRule policy port for this dispatch — the selected target's
        // `dispatch_policy_port()` via `crate::proxy::dispatch_policy_port_for_target`.
        // Equals `target_port` unless a `targetPort` remap applies. Used ONLY
        // for `connectionPool.tcp.maxConnections` admission; the dial address,
        // TLS/SNI and the pool key all stay on `target_host:target_port`.
        target_policy_port: u16,
        method: &str,
        backend_url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        frontend_stream: &mut h3::server::RequestStream<
            crate::http3::frontend_stream::H3FrontendStream,
            bytes::Bytes,
        >,
        max_request_body_size: usize,
        // The client's own declared `content-length` (RFC 9114 §4.1.2, issue
        // #7679): DATA that does not add up to it is a malformed upload.
        declared_content_length: Option<u64>,
        bytes_seen: Arc<AtomicU64>,
        grpc_messages: Option<crate::plugins::mesh::prometheus_helpers::GrpcMessageTap>,
        // Response-header wait bound (ms; `0` = unbounded), forwarded to
        // `do_request_streaming_body`. Callers pass `proxy.backend_read_timeout_ms`
        // normally; the native-H3 gRPC path passes `0` under a client `grpc-timeout`
        // so the outer absolute deadline governs the header wait.
        header_read_timeout_ms: u64,
        // Flipped to `true` once the backend stream opens; the native-H3 gRPC
        // dispatch reads it to distinguish pre-wire connect failures from post-wire
        // read timeouts. Forwarded verbatim to `do_request_streaming_body`.
        stream_opened: Arc<AtomicBool>,
        // Flipped to `true` once the client upload is fully forwarded and the backend
        // stream is FINished; lets the dispatch separate an upload-phase stall (client
        // fault) from a header-wait timeout (backend fault). Forwarded verbatim.
        upload_complete: Arc<AtomicBool>,
        // Route-configured credential header locations stripped from request
        // trailers. Forwarded verbatim to `do_request_streaming_body`.
        trailer_credential_header_names: &[String],
        auth: H3Authorization<'_>,
        tls_config_fn: impl FnOnce() -> TlsFut,
    ) -> H3PoolResult<H3StreamingResponse>
    where
        TlsFut: std::future::Future<Output = Result<Arc<rustls::ClientConfig>, anyhow::Error>>,
    {
        let conns_per_backend = proxy
            .pool_http3_connections_per_backend
            .unwrap_or(self.connections_per_backend)
            .max(1);
        // Before the generation and TLS reads below: see `Self::drain_epoch`.
        let drain_epoch = self.drain_epoch();
        let start = self.conn_counter.fetch_add(1, Ordering::Relaxed) as usize % conns_per_backend;
        let key = self.pool_key_for_target_with_current_generation(
            proxy,
            target_host,
            target_port,
            start,
        );

        if let Some(pooled) = self.pool.cached(&key) {
            let mut sr = pooled.send_request;
            match Self::do_request_streaming_body(
                &mut sr,
                proxy,
                method,
                backend_url,
                headers,
                frontend_stream,
                max_request_body_size,
                declared_content_length,
                Arc::clone(&bytes_seen),
                grpc_messages.clone(),
                header_read_timeout_ms,
                Arc::clone(&stream_opened),
                Arc::clone(&upload_complete),
                trailer_credential_header_names,
                auth,
            )
            .await
            {
                Ok(result) => return Ok(result),
                Err(e) => {
                    // Only a connection-level failure evicts: a client upload
                    // fault or a stream-credit timeout (issue #7866) leaves a
                    // healthy connection that other requests still use.
                    self.evict_after_cached_failure(&key, &e, &pooled.connection);
                    if !should_reconnect_streaming_body_after_cached_failure(&e) {
                        return Err(e);
                    }
                    // Pre-wire means the borrowed frontend stream is still
                    // untouched, so retry the same target on a fresh connection.
                }
            }
        }

        // Create a new connection. Any cached failure that reached this point
        // was pre-wire, so replay safety is preserved.
        let tls_config = await_h3_checkout(auth, tls_config_fn()).await?;
        let h3_config = super::config::Http3ServerConfig::from_env_config(&self.env_config);
        // A create refused by the destination's `maxConnections` ceiling is not
        // a dead end: an already-established shard can serve this request by
        // multiplexing. Only a cap refusal takes that path — see
        // `reuse_shard_after_max_connections`.
        let connect_at = OnceLock::new();
        let create = self.create_or_get_target_sender_with_connect_deadline(
            key,
            drain_epoch,
            proxy,
            H3ConnectionTarget {
                host: target_host,
                port: target_port,
                policy_port: target_policy_port,
            },
            tls_config,
            h3_config,
            Some(&connect_at),
        );
        let pooled = match await_h3_connection_checkout(auth, &connect_at, create, || {
            h3_backend_connect_timeout(proxy, target_host, target_port, "HTTP/3")
        })
        .await
        {
            Ok(pooled) => pooled,
            Err(err) if err.lifetime_expired() => return Err(err),
            Err(err) => match self.reuse_shard_after_max_connections(
                err.as_error(),
                start,
                conns_per_backend,
                |index| {
                    self.pool_key_for_target_with_current_generation(
                        proxy,
                        target_host,
                        target_port,
                        index,
                    )
                },
            ) {
                Some(pooled) => pooled,
                None => return Err(err),
            },
        };
        let mut sr_for_request = pooled.send_request;

        Self::do_request_streaming_body(
            &mut sr_for_request,
            proxy,
            method,
            backend_url,
            headers,
            frontend_stream,
            max_request_body_size,
            declared_content_length,
            bytes_seen,
            grpc_messages,
            header_read_timeout_ms,
            stream_opened,
            upload_complete,
            trailer_credential_header_names,
            auth,
        )
        .await
    }

    /// Send an HTTP/3 request with a streaming `Incoming` request body to an
    /// explicit host/port target.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn request_with_target_streaming_incoming_body_under_authorization<TlsFut>(
        &self,
        proxy: &Proxy,
        target_host: &str,
        target_port: u16,
        // DestinationRule policy port for this dispatch — the selected target's
        // `dispatch_policy_port()` via `crate::proxy::dispatch_policy_port_for_target`.
        // Equals `target_port` unless a `targetPort` remap applies. Used ONLY
        // for `connectionPool.tcp.maxConnections` admission; the dial address,
        // TLS/SNI and the pool key all stay on `target_host:target_port`.
        target_policy_port: u16,
        method: &str,
        backend_url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        mut frontend_body: Incoming,
        require_h2_end_stream: bool,
        max_request_body_size: usize,
        bytes_seen: Arc<AtomicU64>,
        grpc_messages: Option<crate::plugins::mesh::prometheus_helpers::GrpcMessageTap>,
        auth: H3Authorization<'_>,
        tls_config_fn: impl FnOnce() -> TlsFut,
    ) -> H3PoolResult<H3StreamingResponse>
    where
        TlsFut: std::future::Future<Output = Result<Arc<rustls::ClientConfig>, anyhow::Error>>,
    {
        let conns_per_backend = proxy
            .pool_http3_connections_per_backend
            .unwrap_or(self.connections_per_backend)
            .max(1);
        // Before the generation and TLS reads below: see `Self::drain_epoch`.
        let drain_epoch = self.drain_epoch();
        let start = self.conn_counter.fetch_add(1, Ordering::Relaxed) as usize % conns_per_backend;
        let key = self.pool_key_for_target_with_current_generation(
            proxy,
            target_host,
            target_port,
            start,
        );

        if let Some(pooled) = self.pool.cached(&key) {
            let mut sr = pooled.send_request;
            match Self::do_request_streaming_incoming_body(
                &mut sr,
                proxy,
                method,
                backend_url,
                headers,
                frontend_body,
                require_h2_end_stream,
                max_request_body_size,
                Arc::clone(&bytes_seen),
                grpc_messages.clone(),
                auth,
            )
            .await
            {
                Ok(result) => return Ok(result),
                Err((e, recovered_body)) => {
                    // Only a connection-level failure evicts: a client upload
                    // fault or a stream-credit timeout (issue #7866) leaves a
                    // healthy connection that other requests still use.
                    self.evict_after_cached_failure(&key, &e, &pooled.connection);
                    // Pre-wire means the un-polled `Incoming` body was handed
                    // back — retry the same target on a fresh connection.
                    // Post-wire failures may have consumed body bytes and are
                    // never replayed.
                    match incoming_body_for_reconnect(&e, recovered_body) {
                        Some(body) => frontend_body = body,
                        None => return Err(e),
                    }
                }
            }
        }

        // Create a new connection. Any cached failure that reached this point
        // was pre-wire (the gate above recovered the un-polled body), so
        // replay safety is preserved and no sticky `request_on_wire` state
        // needs to be promoted into this attempt.
        let tls_config = await_h3_checkout(auth, tls_config_fn()).await?;
        let h3_config = super::config::Http3ServerConfig::from_env_config(&self.env_config);
        // A create refused by the destination's `maxConnections` ceiling is not
        // a dead end: an already-established shard can serve this request by
        // multiplexing. Only a cap refusal takes that path — see
        // `reuse_shard_after_max_connections`.
        let connect_at = OnceLock::new();
        let create = self.create_or_get_target_sender_with_connect_deadline(
            key,
            drain_epoch,
            proxy,
            H3ConnectionTarget {
                host: target_host,
                port: target_port,
                policy_port: target_policy_port,
            },
            tls_config,
            h3_config,
            Some(&connect_at),
        );
        let pooled = match await_h3_connection_checkout(auth, &connect_at, create, || {
            h3_backend_connect_timeout(proxy, target_host, target_port, "HTTP/3")
        })
        .await
        {
            Ok(pooled) => pooled,
            Err(err) if err.lifetime_expired() => return Err(err),
            Err(err) => match self.reuse_shard_after_max_connections(
                err.as_error(),
                start,
                conns_per_backend,
                |index| {
                    self.pool_key_for_target_with_current_generation(
                        proxy,
                        target_host,
                        target_port,
                        index,
                    )
                },
            ) {
                Some(pooled) => pooled,
                None => return Err(err),
            },
        };
        let mut sr_for_request = pooled.send_request;

        Self::do_request_streaming_incoming_body(
            &mut sr_for_request,
            proxy,
            method,
            backend_url,
            headers,
            frontend_body,
            require_h2_end_stream,
            max_request_body_size,
            bytes_seen,
            grpc_messages,
            auth,
        )
        .await
        .map_err(|(e, _)| e)
    }

    /// Send an HTTP/3 request, returning headers and a stream handle for the
    /// response body. Same pool key / fallback / reconnect logic as the
    /// buffered `request()` path.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn request_streaming_under_authorization<TlsFut>(
        &self,
        proxy: &Proxy,
        method: &str,
        backend_url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        body: bytes::Bytes,
        auth: H3Authorization<'_>,
        tls_config_fn: impl FnOnce() -> TlsFut,
    ) -> H3PoolResult<H3StreamingResponse>
    where
        TlsFut: std::future::Future<Output = Result<Arc<rustls::ClientConfig>, anyhow::Error>>,
    {
        let conns_per_backend = proxy
            .pool_http3_connections_per_backend
            .unwrap_or(self.connections_per_backend)
            .max(1);
        // Before the generation and TLS reads below: see `Self::drain_epoch`.
        let drain_epoch = self.drain_epoch();
        let start = self.conn_counter.fetch_add(1, Ordering::Relaxed) as usize % conns_per_backend;

        // Snapshot the SVID generation once for the whole request. See
        // `request()` for the rationale (atomic-load amortization plus
        // generation pinning across retries).
        let svid_generation = self.svid_generation_for_proxy(proxy);

        let cached = self.pool.cached_with(|buf| {
            Self::write_pool_key_with_host_and_generation(
                buf,
                &proxy.backend_host,
                proxy.backend_port,
                proxy,
                start,
                svid_generation,
            )
        });
        // A PRE-WIRE failure is safe to retry on another connection; a
        // POST-WIRE failure means the request already reached the backend on
        // this stream, so return it immediately rather than replaying it (see
        // `request()`).
        let mut fast_path_failed_connection = None;
        if let Some(pooled) = cached {
            let mut sr = pooled.send_request;
            match Self::construct_streaming_request(
                &mut sr,
                proxy,
                method,
                backend_url,
                headers,
                body.clone(),
                auth,
            )
            .await
            {
                Ok(result) => return Ok(result),
                Err(e) if e.request_on_wire() || e.lifetime_expired() => return Err(e),
                // A request-scoped failure leaves the connection pooled; the
                // gateway's retry policy decides whether it is retried.
                Err(e) if !cached_h3_failure_evicts_connection(&e, &pooled.connection) => {
                    return Err(e);
                }
                Err(_) => {
                    fast_path_failed_connection = Some(pooled.connection);
                }
            }
        }

        // Slow path: allocate pool key String
        let key = self.pool_key_with_generation(proxy, start, svid_generation);

        let fast_path_failed_pre_wire = fast_path_failed_connection.is_some();
        let mut try_fallback_indices = fast_path_failed_pre_wire;
        if let Some(connection) = &fast_path_failed_connection {
            self.evict_cached_connection(&key, connection);
        }

        if should_probe_selected_h3_cache_after_fast_path(fast_path_failed_pre_wire)
            && let Some(pooled) = self.pool.cached(&key)
        {
            let mut sr = pooled.send_request;
            match Self::construct_streaming_request(
                &mut sr,
                proxy,
                method,
                backend_url,
                headers,
                body.clone(),
                auth,
            )
            .await
            {
                Ok(result) => return Ok(result),
                Err(e) if e.request_on_wire() || e.lifetime_expired() => return Err(e),
                // A request-scoped failure leaves the connection pooled; the
                // gateway's retry policy decides whether it is retried.
                Err(e) if !cached_h3_failure_evicts_connection(&e, &pooled.connection) => {
                    return Err(e);
                }
                Err(e) => {
                    debug!("HTTP/3 cached connection failed, reconnecting: {}", e);
                    self.evict_cached_connection(&key, &pooled.connection);
                    try_fallback_indices = true;
                }
            }
        }

        if try_fallback_indices {
            for offset in 1..conns_per_backend {
                let fallback_index = (start + offset) % conns_per_backend;
                let fallback_key =
                    self.pool_key_with_generation(proxy, fallback_index, svid_generation);
                if let Some(fallback_pooled) = self.pool.cached(&fallback_key) {
                    let mut fallback_sr = fallback_pooled.send_request;
                    match Self::construct_streaming_request(
                        &mut fallback_sr,
                        proxy,
                        method,
                        backend_url,
                        headers,
                        body.clone(),
                        auth,
                    )
                    .await
                    {
                        Ok(result) => return Ok(result),
                        Err(e) if e.request_on_wire() || e.lifetime_expired() => return Err(e),
                        // A request-scoped failure leaves the connection pooled; the
                        // gateway's retry policy decides whether it is retried.
                        Err(e)
                            if !cached_h3_failure_evicts_connection(
                                &e,
                                &fallback_pooled.connection,
                            ) =>
                        {
                            return Err(e);
                        }
                        Err(_) => {
                            self.evict_cached_connection(
                                &fallback_key,
                                &fallback_pooled.connection,
                            );
                        }
                    }
                }
            }
        }

        // Create a fresh connection. Post-wire failures on earlier cached
        // attempts have already returned above, so setup failures here are
        // genuinely pre-wire.
        let tls_config = await_h3_checkout(auth, tls_config_fn()).await?;
        let h3_config = super::config::Http3ServerConfig::from_env_config(&self.env_config);
        // A create refused by the destination's `maxConnections` ceiling is not
        // a dead end: an already-established shard can serve this request by
        // multiplexing. Only a cap refusal takes that path — see
        // `reuse_shard_after_max_connections`.
        let connect_at = OnceLock::new();
        let create = self.create_or_get_proxy_sender_with_connect_deadline(
            key,
            drain_epoch,
            proxy,
            tls_config,
            h3_config,
            Some(&connect_at),
        );
        let pooled = match await_h3_connection_checkout(auth, &connect_at, create, || {
            h3_backend_connect_timeout(proxy, &proxy.backend_host, proxy.backend_port, "HTTP/3")
        })
        .await
        {
            Ok(pooled) => pooled,
            Err(err) if err.lifetime_expired() => return Err(err),
            Err(err) => match self.reuse_shard_after_max_connections(
                err.as_error(),
                start,
                conns_per_backend,
                |index| self.pool_key_with_generation(proxy, index, svid_generation),
            ) {
                Some(pooled) => pooled,
                None => return Err(err),
            },
        };
        let mut sr_for_request = pooled.send_request;

        Self::construct_streaming_request(
            &mut sr_for_request,
            proxy,
            method,
            backend_url,
            headers,
            body,
            auth,
        )
        .await
    }

    /// Send an HTTP/3 request to an explicit host/port target, returning headers
    /// and a stream handle for the response body.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn request_with_target_streaming_under_authorization<TlsFut>(
        &self,
        proxy: &Proxy,
        target_host: &str,
        target_port: u16,
        // DestinationRule policy port for this dispatch — the selected target's
        // `dispatch_policy_port()` via `crate::proxy::dispatch_policy_port_for_target`.
        // Equals `target_port` unless a `targetPort` remap applies. Used ONLY
        // for `connectionPool.tcp.maxConnections` admission; the dial address,
        // TLS/SNI and the pool key all stay on `target_host:target_port`.
        target_policy_port: u16,
        method: &str,
        backend_url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        body: bytes::Bytes,
        auth: H3Authorization<'_>,
        tls_config_fn: impl FnOnce() -> TlsFut,
    ) -> H3PoolResult<H3StreamingResponse>
    where
        TlsFut: std::future::Future<Output = Result<Arc<rustls::ClientConfig>, anyhow::Error>>,
    {
        let conns_per_backend = proxy
            .pool_http3_connections_per_backend
            .unwrap_or(self.connections_per_backend)
            .max(1);
        // Before the generation and TLS reads below: see `Self::drain_epoch`.
        let drain_epoch = self.drain_epoch();
        let start = self.conn_counter.fetch_add(1, Ordering::Relaxed) as usize % conns_per_backend;
        // Pin the SVID generation across cache probe + retry shards. See
        // `request()` for the rationale.
        let svid_generation = self.svid_generation_for_proxy(proxy);
        let key = self.pool_key_for_target_with_generation(
            proxy,
            target_host,
            target_port,
            start,
            svid_generation,
        );

        // A PRE-WIRE failure is safe to retry on another connection; a
        // POST-WIRE failure means the request already reached the backend on
        // this stream, so return it immediately rather than replaying it (see
        // `request()`).
        if let Some(pooled) = self.pool.cached(&key) {
            let mut sr = pooled.send_request;
            match Self::construct_streaming_request(
                &mut sr,
                proxy,
                method,
                backend_url,
                headers,
                body.clone(),
                auth,
            )
            .await
            {
                Ok(result) => return Ok(result),
                Err(e) if e.request_on_wire() || e.lifetime_expired() => return Err(e),
                // A request-scoped failure leaves the connection pooled; the
                // gateway's retry policy decides whether it is retried.
                Err(e) if !cached_h3_failure_evicts_connection(&e, &pooled.connection) => {
                    return Err(e);
                }
                Err(e) => {
                    debug!(
                        "HTTP/3 cached connection to {}:{} failed, reconnecting: {}",
                        target_host, target_port, e
                    );
                    self.evict_cached_connection(&key, &pooled.connection);

                    for offset in 1..conns_per_backend {
                        let fallback_index = (start + offset) % conns_per_backend;
                        let fallback_key = self.pool_key_for_target_with_generation(
                            proxy,
                            target_host,
                            target_port,
                            fallback_index,
                            svid_generation,
                        );
                        if let Some(fallback_pooled) = self.pool.cached(&fallback_key) {
                            let mut fallback_sr = fallback_pooled.send_request;
                            match Self::construct_streaming_request(
                                &mut fallback_sr,
                                proxy,
                                method,
                                backend_url,
                                headers,
                                body.clone(),
                                auth,
                            )
                            .await
                            {
                                Ok(result) => return Ok(result),
                                Err(e) if e.request_on_wire() || e.lifetime_expired() => {
                                    return Err(e);
                                }
                                // A request-scoped failure leaves the connection pooled; the
                                // gateway's retry policy decides whether it is retried.
                                Err(e)
                                    if !cached_h3_failure_evicts_connection(
                                        &e,
                                        &fallback_pooled.connection,
                                    ) =>
                                {
                                    return Err(e);
                                }
                                Err(_) => {
                                    self.evict_cached_connection(
                                        &fallback_key,
                                        &fallback_pooled.connection,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        // Create a fresh connection to the explicit target. Post-wire failures
        // on earlier cached attempts have already returned above, so setup
        // failures here are genuinely pre-wire.
        let tls_config = await_h3_checkout(auth, tls_config_fn()).await?;
        let h3_config = super::config::Http3ServerConfig::from_env_config(&self.env_config);
        // A create refused by the destination's `maxConnections` ceiling is not
        // a dead end: an already-established shard can serve this request by
        // multiplexing. Only a cap refusal takes that path — see
        // `reuse_shard_after_max_connections`.
        let connect_at = OnceLock::new();
        let create = self.create_or_get_target_sender_with_connect_deadline(
            key,
            drain_epoch,
            proxy,
            H3ConnectionTarget {
                host: target_host,
                port: target_port,
                policy_port: target_policy_port,
            },
            tls_config,
            h3_config,
            Some(&connect_at),
        );
        let pooled = match await_h3_connection_checkout(auth, &connect_at, create, || {
            h3_backend_connect_timeout(proxy, target_host, target_port, "HTTP/3")
        })
        .await
        {
            Ok(pooled) => pooled,
            Err(err) if err.lifetime_expired() => return Err(err),
            Err(err) => match self.reuse_shard_after_max_connections(
                err.as_error(),
                start,
                conns_per_backend,
                |index| {
                    self.pool_key_for_target_with_generation(
                        proxy,
                        target_host,
                        target_port,
                        index,
                        svid_generation,
                    )
                },
            ) {
                Some(pooled) => pooled,
                None => return Err(err),
            },
        };
        let mut sr_for_request = pooled.send_request;

        Self::construct_streaming_request(
            &mut sr_for_request,
            proxy,
            method,
            backend_url,
            headers,
            body,
            auth,
        )
        .await
    }

    /// Concrete dispatch, pool-create, and candidate-owner states. Measuring
    /// their types does not construct or poll them, and catches an inline
    /// child reintroduced behind an otherwise pointer-sized boxing boundary.
    #[doc(hidden)]
    pub fn buffered_dispatch_future_sizes_for_test() -> [usize; 8] {
        fn measure<'a, F: std::future::Future>(
            _construct: impl FnOnce(
                &'a Http3ConnectionPool,
                &'a Proxy,
                &'a Arc<rustls::ClientConfig>,
                &'a super::config::Http3ServerConfig,
                &'a crate::proxy::RequestAuthLifetimePlan,
                &'a OnceLock<tokio::time::Instant>,
            ) -> F,
        ) -> usize {
            std::mem::size_of::<F>()
        }

        fn measure_exchange<'a, F: std::future::Future>(
            _construct: impl FnOnce(
                &'a mut H3SendRequest,
                &'a Proxy,
                &'a crate::proxy::RequestAuthLifetimePlan,
            ) -> F,
        ) -> usize {
            std::mem::size_of::<F>()
        }

        [
            measure(|pool, proxy, tls, _, auth, _| {
                pool.request_streaming_under_authorization(
                    proxy,
                    "POST",
                    "https://127.0.0.1/",
                    &[],
                    bytes::Bytes::new(),
                    H3Authorization::new(None, Some(auth)),
                    move || std::future::ready(Ok(tls.clone())),
                )
            }),
            measure(|pool, proxy, tls, _, auth, _| {
                pool.request_with_target_streaming_under_authorization(
                    proxy,
                    &proxy.backend_host,
                    proxy.backend_port,
                    proxy.backend_port,
                    "POST",
                    "https://127.0.0.1/",
                    &[],
                    bytes::Bytes::new(),
                    H3Authorization::new(None, Some(auth)),
                    move || std::future::ready(Ok(tls.clone())),
                )
            }),
            measure(|pool, proxy, tls, cfg, _, at| {
                pool.create_or_get_proxy_sender_with_connect_deadline(
                    String::new(),
                    0,
                    proxy,
                    tls.clone(),
                    cfg.clone(),
                    Some(at),
                )
            }),
            measure(|pool, proxy, tls, cfg, _, at| {
                pool.create_or_get_target_sender_with_connect_deadline(
                    String::new(),
                    0,
                    proxy,
                    H3ConnectionTarget {
                        host: &proxy.backend_host,
                        port: proxy.backend_port,
                        policy_port: proxy.backend_port,
                    },
                    tls.clone(),
                    cfg.clone(),
                    Some(at),
                )
            }),
            measure(|pool, proxy, tls, cfg, _, at| {
                pool.create_connection(proxy, tls, cfg, Some(at))
            }),
            measure(|pool, proxy, tls, cfg, _, at| {
                pool.create_connection_to_target(
                    proxy,
                    &proxy.backend_host,
                    proxy.backend_port,
                    proxy.backend_port,
                    tls,
                    cfg,
                    Some(at),
                )
            }),
            measure_exchange(|sender, proxy, _| {
                Self::do_request(
                    sender,
                    proxy,
                    "POST",
                    "https://127.0.0.1/",
                    &[],
                    bytes::Bytes::new(),
                    1024,
                )
            }),
            measure_exchange(|sender, proxy, auth| {
                Self::do_request_streaming(
                    sender,
                    proxy,
                    "POST",
                    "https://127.0.0.1/",
                    &[],
                    bytes::Bytes::new(),
                    H3Authorization::new(None, Some(auth)),
                )
            }),
        ]
    }
}

/// HTTP/3 client for connecting to backend services over QUIC.
///
/// Note: For the reverse proxy hot path, use `Http3ConnectionPool` instead.
/// This client creates a new QUIC endpoint per instance and a new connection
/// per `request()` call — suitable for integration tests but not for
/// high-throughput proxying.
#[derive(Clone)]
pub struct Http3Client {
    endpoint: quinn::Endpoint,
}

#[allow(dead_code)]
impl Http3Client {
    /// Create a new HTTP/3 client with the given TLS configuration.
    ///
    /// The `tls_config` must have ALPN protocols set (typically `b"h3"` for HTTP/3).
    /// The crypto provider must be installed before calling this function
    /// (typically once at application startup via `crate::fips::base_crypto_provider().install_default()`).
    ///
    /// The optional `h3_config` provides QUIC transport tuning parameters
    /// (stream/connection window sizes, send window). When `None`, uses
    /// the same optimized defaults as `Http3ServerConfig::default()`.
    pub fn new(
        tls_config: Arc<rustls::ClientConfig>,
        h3_config: Option<&super::config::Http3ServerConfig>,
    ) -> Result<Self, anyhow::Error> {
        // Convert rustls config to QUIC-compatible config.
        // This validates that the config has TLS 1.3 support with an appropriate
        // initial cipher suite (AES-128-GCM-SHA256).
        let quic_client_config = QuicClientConfig::try_from(tls_config)
            .map_err(|e| anyhow::anyhow!("Failed to create QUIC client config (ensure TLS 1.3 cipher suites are available): {}", e))?;

        let default_cfg = super::config::Http3ServerConfig::default();
        let cfg = h3_config.unwrap_or(&default_cfg);

        // Backend-plane QUIC transport tuning (issues #4755 and #4756): the
        // documented backend flow-control windows and the configured
        // `FERRUM_HTTP3_IDLE_TIMEOUT`, never the hardened frontend listener's
        // untrusted-client budgets and never quinn's 30 s idle default.
        let mut transport_config = crate::http3::config::build_backend_transport_config(cfg)?;
        // No backend keep-alive here (issue #7856): this client awaits its
        // response head and body without a read deadline, so the QUIC idle
        // timer stays the bound that ends a backend gone silent. Pooled
        // backend connections bound those waits with `backend_read_timeout_ms`
        // and keep the PINGs.
        transport_config.keep_alive_interval(None);

        let mut client_config = quinn::ClientConfig::new(Arc::new(quic_client_config));
        client_config.transport_config(Arc::new(transport_config));

        // Bind to any available local UDP port. Quinn's `Endpoint::client`
        // convenience constructor is gated on its `ring` or non-FIPS
        // `aws-lc-rs` feature. The validated provider uses the distinct
        // `aws-lc-rs-fips` feature, so construct the same endpoint explicitly
        // without compiling a second provider merely to expose the helper.
        let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        socket.set_nonblocking(true)?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| anyhow::anyhow!("HTTP/3 client requires a Tokio runtime"))?;
        let mut endpoint =
            quinn::Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime)?;
        endpoint.set_default_client_config(client_config);

        Ok(Self { endpoint })
    }

    /// Send an HTTP/3 request to the specified backend.
    pub async fn request(
        &self,
        proxy: &Proxy,
        method: &str,
        backend_url: &str,
        headers: Vec<(http::header::HeaderName, http::header::HeaderValue)>,
        body: bytes::Bytes,
    ) -> Result<(u16, Vec<u8>, std::collections::HashMap<String, String>), anyhow::Error> {
        // Parse URL to get host and port
        let uri: http::Uri = backend_url
            .parse()
            .map_err(|e| anyhow::anyhow!("Invalid backend URL: {}", e))?;

        let host = uri.host().unwrap_or(&proxy.backend_host);
        let port = uri.port_u16().unwrap_or(proxy.backend_port);
        let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");

        // Resolve the backend address
        let addr = resolve_backend_addr(host, port).await?;

        debug!(
            "HTTP/3 client connecting to {}:{} (resolved: {})",
            host, port, addr
        );

        // Establish QUIC connection
        let connection = self
            .endpoint
            .connect(addr, host)?
            .await
            .map_err(|e| anyhow::anyhow!("QUIC connection failed: {}", e))?;

        // Integration-test / standalone client: no EnvConfig, not a
        // production pooled backend path. Keep the stock h3 builder defaults
        // here rather than widening this API for symmetry.
        let (mut driver, mut send_request): (_, H3SendRequest) = h3::client::builder()
            .build(H3BackendQuicConnection::new(connection))
            .await?;

        // Drive the connection in background. The driver future completes when
        // the connection is closed, so we spawn it and let it clean up naturally.
        tokio::spawn(async move {
            let err = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
            debug!("HTTP/3 connection driver closed: {}", err);
        });

        // Build the request with the correct URI (path only, not full URL)
        let req_method: http::Method = method
            .parse()
            .map_err(|_| anyhow::anyhow!("Invalid HTTP method: {}", method))?;

        // Hop-by-hop headers are stripped and the single `Host` becomes
        // `:authority` (issue #7827), exactly as on the pooled paths.
        let req_builder = h3_backend_request_builder(req_method, path_and_query, &headers, false);

        let req = req_builder.body(())?;

        // Send request
        let mut stream =
            H3BackendStream::new(send_request.send_request(req).await?, send_request.clone());

        // Send the body in bounded slices, each under its own write watermark.
        //
        // The typed `H3PoolError` is preserved verbatim rather than flattened
        // into a formatted string (issue #4074): it implements `Error` with a
        // `source()` that walks straight through to the underlying cause, so a
        // caller can still downcast and read `is_read_timeout()` /
        // `request_on_wire()` instead of substring-matching a message.
        send_h3_buffered_request_body(&mut stream, body, proxy.backend_write_timeout_ms)
            .await
            .map_err(anyhow::Error::new)?;
        await_h3_client_write_with_timeout(
            proxy.backend_write_timeout_ms,
            stream.finish(),
            "finish",
        )
        .await
        .map_err(anyhow::Error::new)?;

        // Receive the final response, skipping interim 1xx heads (issue #7828).
        let response = recv_h3_final_response(&mut stream).await?;
        let status = response.status().as_u16();

        // Collect response headers
        let response_headers = collect_h3_response_headers(response.headers());

        // Collect response body
        let content_length: Option<u64> = response_headers
            .get("content-length")
            .and_then(|v| v.parse().ok());

        // This integration/test client does not surface trailers; discard the
        // trailer slot the shared drain helper now returns (issue #1630).
        let (response_body, _trailers) =
            drain_h3_response_body(&mut stream, method, status, content_length, 0, 0).await?;

        // This helper's callers want an owned `Vec`; the shared drain helper
        // returns budget-charged `Bytes`, so copy out here and let the charge
        // release with the temporary. This is a diagnostic/integration client,
        // not a proxy path.
        Ok((status, response_body.to_vec(), response_headers))
    }
}

/// Create a shared QUIC endpoint for one address family (IPv4 or IPv6).
///
/// The endpoint has no default client config — callers use `connect_with()`
/// to pass per-connection TLS config. On Linux, applies `IP_BIND_ADDRESS_NO_PORT`
/// to defer ephemeral port allocation to `connect()` time.
fn create_shared_quic_endpoint(is_ipv6: bool) -> Result<quinn::Endpoint, anyhow::Error> {
    use socket2::{Domain, Protocol, Socket, Type};

    let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let _ = crate::socket_opts::set_ip_bind_address_no_port(socket.as_raw_fd(), true);
    }

    let bind_addr: SocketAddr = if is_ipv6 {
        "[::]:0".parse()?
    } else {
        "0.0.0.0:0".parse()?
    };
    socket.bind(&bind_addr.into())?;
    socket.set_nonblocking(true)?;

    let std_socket: std::net::UdpSocket = socket.into();
    let runtime =
        quinn::default_runtime().ok_or_else(|| anyhow::anyhow!("No async runtime found"))?;
    let endpoint =
        quinn::Endpoint::new(quinn::EndpointConfig::default(), None, std_socket, runtime)?;
    Ok(endpoint)
}

/// Resolve a hostname to its rotated, policy-approved cached answer set.
///
/// Uses the gateway's `DnsCache` exclusively — no fallback to system DNS.
/// The cache is pre-warmed at startup and refreshes in the background.
async fn resolve_backend_addrs_cached(
    host: &str,
    dns_cache: &crate::dns::DnsCache,
    dns_override: Option<&str>,
    dns_cache_ttl_seconds: Option<u64>,
) -> Result<crate::dns::ResolvedAddresses, anyhow::Error> {
    dns_cache
        .resolve_candidates(host, dns_override, dns_cache_ttl_seconds)
        .await
        .map_err(|e| {
            let message = format!("DNS resolution failed for {}: {}", host, e);
            // Keep an egress-policy denial typed so it classifies (#7811).
            if crate::dns::is_egress_policy_denial(&e) {
                anyhow::Error::new(crate::dns::EgressPolicyDenied::new(message))
            } else {
                anyhow::anyhow!(message)
            }
        })
}

/// Resolve a hostname:port to a SocketAddr (system DNS, no cache).
///
/// Used only by `Http3Client` (test/integration client). The pool uses
/// `resolve_backend_addrs_cached` instead.
async fn resolve_backend_addr(host: &str, port: u16) -> Result<SocketAddr, anyhow::Error> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }

    let addr = tokio::net::lookup_host(format!("{}:{}", host, port))
        .await
        .map_err(|e| anyhow::anyhow!("DNS resolution failed for {}:{}: {}", host, port, e))?
        .next()
        .ok_or_else(|| {
            anyhow::anyhow!("DNS resolution returned no addresses for {}:{}", host, port)
        })?;

    Ok(addr)
}

#[cfg(test)]
mod h3_pool_error_tests {
    //! Inline tests for the body-on-wire signal carried by [`H3PoolError`].
    //!
    //! These cover the construction primitives and the sticky-promotion
    //! behaviour that the pool's internal retry chain relies on. The
    //! end-to-end body-on-wire integration is exercised by the new
    //! functional test in `tests/functional/`.

    use super::*;

    #[test]
    fn native_h3_request_head_uses_remaining_absolute_grpc_budget() {
        let headers = vec![
            (
                http::header::HeaderName::from_static("grpc-timeout"),
                http::HeaderValue::from_static("60S"),
            ),
            (
                http::header::HeaderName::from_static("grpc-timeout"),
                http::HeaderValue::from_static("70S"),
            ),
            (http::header::TE, http::HeaderValue::from_static("trailers")),
        ];
        // Model an original 60-second RPC after 20 seconds of gateway work.
        // No real sleep or tight scheduling tolerance is needed.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(40);
        let request = build_h3_backend_request_preserving_te(
            http::Method::POST,
            "/service/Call",
            &headers,
            Some(deadline),
        )
        .unwrap();
        let timeout = request
            .headers()
            .get("grpc-timeout")
            .unwrap()
            .to_str()
            .unwrap();
        let remaining = crate::proxy::grpc_proxy::parse_grpc_timeout_value(timeout).unwrap();
        assert!((1..=40_000).contains(&remaining), "{timeout}");
        assert_eq!(request.headers().get_all("grpc-timeout").iter().count(), 1);
        assert_eq!(request.headers().get("te").unwrap(), "trailers");

        let expired = build_h3_backend_request_preserving_te(
            http::Method::POST,
            "/service/Call",
            &headers,
            Some(tokio::time::Instant::now() - Duration::from_secs(1)),
        )
        .unwrap();
        assert_eq!(expired.headers().get("grpc-timeout").unwrap(), "1m");
    }

    #[test]
    fn h3_request_head_without_typed_deadline_preserves_existing_headers() {
        let headers = vec![(
            http::header::HeaderName::from_static("grpc-timeout"),
            http::HeaderValue::from_static("60S"),
        )];
        let request = build_h3_backend_request_preserving_te(
            http::Method::POST,
            "/service/Call",
            &headers,
            None,
        )
        .unwrap();
        assert_eq!(request.headers().get("grpc-timeout").unwrap(), "60S");
        let request =
            build_h3_backend_request_preserving_te(http::Method::GET, "/ordinary", &[], None)
                .unwrap();
        assert!(!request.headers().contains_key("grpc-timeout"));
    }

    #[test]
    fn collect_h3_response_headers_matches_h1_h2_folding() {
        let mut source = http::HeaderMap::new();
        source.append(
            "cache-control",
            http::HeaderValue::from_static("no-transform"),
        );
        source.append(
            "cache-control",
            http::HeaderValue::from_static("max-age=60"),
        );
        source.append("set-cookie", http::HeaderValue::from_static("session=a"));
        source.append("set-cookie", http::HeaderValue::from_static("theme=dark"));
        source.insert("connection", http::HeaderValue::from_static("x-hop"));
        source.insert("x-hop", http::HeaderValue::from_static("strip-me"));

        let headers = collect_h3_response_headers(&source);

        assert_eq!(
            headers.get("cache-control").map(String::as_str),
            Some("no-transform, max-age=60")
        );
        assert_eq!(
            headers.get("set-cookie").map(String::as_str),
            Some("session=a\ntheme=dark")
        );
        assert!(!headers.contains_key("connection"));
        assert!(!headers.contains_key("x-hop"));
    }

    #[test]
    fn pre_wire_marks_request_not_committed() {
        let e = H3PoolError::pre_wire(anyhow::anyhow!("connect refused"));
        assert!(
            !e.request_on_wire(),
            "pre_wire constructor must report request_on_wire=false"
        );
    }

    #[test]
    fn an_oversized_upload_is_a_typed_post_wire_client_fault() {
        // Issue #7187: consumers key the 413 on the typed fault, never the text.
        let e = h3_request_body_too_large_error();
        assert_eq!(
            e.client_request_fault(),
            Some(H3ClientRequestFault::BodyTooLarge)
        );
        assert!(e.request_on_wire());
        assert!(!e.connection_error());
        assert_eq!(e.proven_client_abort(), None);
        assert_eq!(e.to_string(), "Request body exceeds maximum size");
        let text_only =
            H3PoolError::post_wire(anyhow::anyhow!("Request body exceeds maximum size"));
        assert_eq!(text_only.client_request_fault(), None);
    }

    #[test]
    fn post_wire_marks_request_committed() {
        let e = H3PoolError::post_wire(anyhow::anyhow!("send_data failed"));
        assert!(
            e.request_on_wire(),
            "post_wire constructor must report request_on_wire=true"
        );
    }

    #[test]
    fn fast_path_pre_wire_failure_skips_selected_slow_cache_probe() {
        assert!(
            should_probe_selected_h3_cache_after_fast_path(false),
            "cache misses or absent fast-path entries should still probe the selected slow-path key"
        );
        assert!(
            !should_probe_selected_h3_cache_after_fast_path(true),
            "a pre-wire fast-path failure already tried the selected entry, so the slow path must skip it"
        );
    }

    #[test]
    fn streaming_body_reconnects_only_before_request_reaches_wire() {
        let pre_wire = H3PoolError::pre_wire(H3RequestStreamOpenFailed {
            kind: H3RequestStreamOpenFailure::ConnectionUnusable,
            message: "cached send_request failed".to_string(),
        });
        assert!(
            should_reconnect_streaming_body_after_cached_failure(&pre_wire),
            "pre-wire cached failure leaves the borrowed frontend body untouched"
        );

        let post_wire = H3PoolError::post_wire(anyhow::anyhow!("cached send_data failed"));
        assert!(
            !should_reconnect_streaming_body_after_cached_failure(&post_wire),
            "post-wire cached failure may have consumed body bytes and must not replay"
        );

        // A pre-wire failure the connection did not cause (a request the
        // gateway could not build, a header section over the backend's
        // limit) keeps the connection and is not reopened.
        let unbuildable = H3PoolError::pre_wire(anyhow::anyhow!("Invalid backend URL"));
        assert!(!should_reconnect_streaming_body_after_cached_failure(
            &unbuildable
        ));
        let too_large = H3PoolError::pre_wire(H3RequestStreamOpenFailed {
            kind: H3RequestStreamOpenFailure::HeaderSectionTooLarge,
            message: "send_request failed: header too big".to_string(),
        });
        assert!(too_large.is_request_header_section_too_large());
        assert!(!should_reconnect_streaming_body_after_cached_failure(
            &too_large
        ));
    }

    #[test]
    fn incoming_streaming_body_reconnects_only_pre_wire_with_recovered_body() {
        let pre_wire = H3PoolError::pre_wire(H3RequestStreamOpenFailed {
            kind: H3RequestStreamOpenFailure::ConnectionUnusable,
            message: "cached send_request failed".to_string(),
        });
        assert!(
            incoming_body_for_reconnect(&pre_wire, Some(())).is_some(),
            "pre-wire cached failure with the un-polled body recovered must replay on a fresh connection"
        );
        assert!(
            incoming_body_for_reconnect::<()>(&pre_wire, None).is_none(),
            "without the recovered body there is nothing safe to replay, even for a pre-wire error"
        );

        let post_wire = H3PoolError::post_wire(anyhow::anyhow!("cached send_data failed"));
        assert!(
            incoming_body_for_reconnect(&post_wire, Some(())).is_none(),
            "post-wire cached failure may have consumed body bytes and must not replay"
        );
    }

    #[test]
    fn display_forwards_to_inner_error() {
        let e = H3PoolError::pre_wire(anyhow::anyhow!("synthetic connect failure"));
        let rendered = format!("{}", e);
        assert!(
            rendered.contains("synthetic connect failure"),
            "Display must forward to inner anyhow::Error: got {:?}",
            rendered
        );
    }

    #[test]
    fn classify_http3_error_picks_protocol_for_application_close() {
        // Regression: h3 (0.0.8, 0.0.9) renders ConnectionError::ApplicationClose
        // as the bare token "ApplicationClose" (no trailing 'd'), so the
        // generic "closed" substring used to miss it. The shared
        // classifier explicitly handles `applicationclose`.
        let err: anyhow::Error = anyhow::anyhow!("connection ApplicationClose received");
        let class = classify_http3_error(err.as_ref());
        assert_eq!(
            class,
            crate::retry::ErrorClass::ConnectionClosed,
            "ApplicationClose must classify as ConnectionClosed (post-wire)"
        );
    }

    #[test]
    fn classify_http3_error_keeps_h3_protocol_codes_as_protocol() {
        // Regression: a stream-level RESET_STREAM contains "reset", and
        // the classifier used to short-circuit on bare "reset" before
        // checking the more specific protocol tokens. The fix puts
        // protocol tokens first.
        let err: anyhow::Error = anyhow::anyhow!("h3 stream RESET_STREAM code=H3_REQUEST_REJECTED");
        assert_eq!(
            classify_http3_error(err.as_ref()),
            crate::retry::ErrorClass::ProtocolError,
            "RESET_STREAM is application-layer (stream abort), not connection reset"
        );
    }

    #[test]
    fn classify_http3_error_treats_backend_connect_timeout_as_connection_timeout() {
        // Regression (Codex P3): the H3 backend-connect timeout helpers
        // emit a typed `io::Error::TimedOut` so the unified classifier's
        // typed walker maps them to `ConnectionTimeout`. A previous version
        // used `anyhow::anyhow!("...handshake...")` which fell through to
        // the substring fallback where "handshake" matched before "timeout"
        // and the error was misclassified as `TlsError` — diverging from
        // H2/gRPC/TCP which all classify the same `backend_connect_timeout_ms`
        // budget exhaustion as `ConnectionTimeout`.
        let io_err = std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "HTTP/3 backend connect timeout after 5000ms during HTTP/3 handshake to 127.0.0.1:443 for proxy test",
        );
        let err: anyhow::Error = anyhow::Error::from(io_err);
        assert_eq!(
            classify_http3_error(err.as_ref()),
            crate::retry::ErrorClass::ConnectionTimeout,
            "backend connect timeout must classify as ConnectionTimeout regardless of phase substring"
        );
    }

    #[test]
    fn h3_send_request_header_too_big_is_typed_non_connection_client_error() {
        let e = H3PoolError::request_header_section_too_large_for_test();
        assert!(e.is_request_header_section_too_large());
        assert!(
            !e.request_on_wire(),
            "refused header section never reached the backend"
        );
        assert!(
            !e.connection_error(),
            "refused header section is not a backend connect failure"
        );
        assert_eq!(
            classify_http3_error(&e),
            crate::retry::ErrorClass::RequestHeaderTooLarge
        );
        assert_eq!(
            classify_http3_error(e.as_ref()),
            crate::retry::ErrorClass::RequestHeaderTooLarge
        );
        assert_eq!(
            classify_http3_error(e.as_error().as_ref()),
            crate::retry::ErrorClass::RequestHeaderTooLarge
        );

        // Text alone (for example a backend response header exceeding our own
        // decode limit via recv_response_err) must NOT classify as the typed
        // client request-header refusal.
        let response_header_too_big = H3PoolError::post_wire(anyhow::anyhow!(
            "recv_response failed: Header too big: actual size 8192 exceeds max size 4096"
        ));
        assert!(!response_header_too_big.is_request_header_section_too_large());
        assert!(response_header_too_big.request_on_wire());
        assert_ne!(
            classify_http3_error(&response_header_too_big),
            crate::retry::ErrorClass::RequestHeaderTooLarge
        );
    }

    #[test]
    fn h3_send_request_trailers_header_too_big_is_typed_post_wire_client_error() {
        let e = H3PoolError::request_trailers_too_large_for_test();
        assert!(e.is_request_header_section_too_large());
        assert!(e.is_request_trailers_too_large());
        assert!(
            e.request_on_wire(),
            "refused request trailers follow an open backend stream and are post-wire"
        );
        assert!(
            !e.connection_error(),
            "refused request trailers are not a backend connect failure"
        );
        assert!(
            cached_h3_failure_is_request_scoped(&e),
            "refused request trailers must leave a healthy pooled H3 connection intact"
        );
        assert!(
            !should_reconnect_streaming_body_after_cached_failure(&e),
            "post-wire refused request trailers must never reconnect or replay"
        );
        assert!(
            incoming_body_for_reconnect(&e, Some(())).is_none(),
            "post-wire refused request trailers must never hand back a body for reconnect"
        );
        assert_eq!(
            classify_http3_error(&e),
            crate::retry::ErrorClass::RequestHeaderTooLarge
        );
        assert_eq!(
            classify_http3_error(e.as_ref()),
            crate::retry::ErrorClass::RequestHeaderTooLarge
        );
        assert_eq!(
            classify_http3_error(e.as_error().as_ref()),
            crate::retry::ErrorClass::RequestHeaderTooLarge
        );

        // Plain text mentioning `send request trailers` and `Header too big`
        // without the typed marker must NOT classify as `RequestHeaderTooLarge`.
        let untyped_text = H3PoolError::post_wire(anyhow::anyhow!(
            "send request trailers failed: Header too big: actual size 4096 exceeds max size 1024"
        ));
        assert!(!untyped_text.is_request_header_section_too_large());
        assert!(!untyped_text.is_request_trailers_too_large());
        assert_ne!(
            classify_http3_error(&untyped_text),
            crate::retry::ErrorClass::RequestHeaderTooLarge
        );
    }

    #[test]
    fn graceful_close_constructor_marks_post_wire_and_graceful() {
        // The graceful-close constructor is used at the four `recv_response`
        // sites when the backend tore down with `H3_NO_ERROR` /
        // `RemoteClosing`. By definition the request was already sent
        // (post-wire), so retries must respect `retry_on_methods` —
        // matches `post_wire` semantics for the body-on-wire signal.
        // The new flag is what suppresses `mark_h3_unsupported`.
        let e = H3PoolError::graceful_close(anyhow::anyhow!(
            "recv_response after graceful remote close: ApplicationClose"
        ));
        assert!(
            e.request_on_wire(),
            "graceful_close constructor must report request_on_wire=true — \
             the request was committed to the wire before the backend closed"
        );
        assert!(
            e.is_graceful_close(),
            "graceful_close constructor must report is_graceful_close=true \
             so gateway dispatch sites suppress mark_h3_unsupported"
        );
    }

    #[test]
    fn pre_wire_and_post_wire_constructors_do_not_set_graceful_close() {
        // Only the dedicated `graceful_close` constructor sets the flag.
        // Any other failure path (DNS / TLS / send_data / finish) remains
        // a transport failure and must continue to drive the H3 capability
        // downgrade path.
        let pre = H3PoolError::pre_wire(anyhow::anyhow!("connect refused"));
        assert!(!pre.is_graceful_close());

        let post = H3PoolError::post_wire(anyhow::anyhow!("send_data failed"));
        assert!(!post.is_graceful_close());
    }
}

#[cfg(test)]
mod h3_pool_health_tests {
    //! Inline tests for [`Http3PoolManager::is_healthy`] — the bug fix
    //! that motivates this module is described on the manager impl.
    //!
    //! These tests stand up a real local QUIC server + client using rcgen
    //! self-signed certs (no h3 layer needed; we exercise the QUIC layer
    //! exclusively). After establishing a connection, we wrap the
    //! `quinn::Connection` in [`H3PooledConnection`] alongside an h3
    //! `SendRequest`, then verify:
    //!
    //! 1. `is_healthy` returns `true` for a live connection.
    //! 2. After `connection.close(...)`, `is_healthy` flips to `false`
    //!    (because `close_reason()` becomes `Some(_)`).
    //!
    //! That is exactly the predicate the shared cleanup task in
    //! `pool::GenericPool::spawn_cleanup` uses to decide whether an entry
    //! should be evicted before its idle deadline. The previous
    //! implementation returned `true` unconditionally and dead handles
    //! survived until `idle_timeout_seconds`.
    //!
    //! Note on the SendRequest test plumbing: the bug only requires the
    //! `quinn::Connection` half of the pooled struct to be live; the
    //! `H3SendRequest` plays no role in `is_healthy()`. To avoid the full
    //! h3-handshake dance for an in-process unit test (and the matching
    //! peer that needs to drive the H3 control streams), we build the
    //! pool entry by completing only the QUIC handshake on both sides
    //! and constructing a `SendRequest` against the client-side QUIC
    //! connection via `h3::client::new`. The `is_healthy` predicate is
    //! purely a `close_reason()` check, so the SendRequest's own
    //! liveness is irrelevant to this test.

    use super::*;
    use quinn::{ClientConfig, Endpoint, ServerConfig};
    use rustls::pki_types::pem::PemObject;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Instant;

    fn test_pool_manager() -> Http3PoolManager {
        Http3PoolManager {
            backend_svid_generation: Arc::new(AtomicU64::new(0)),
            global_backend_client_cert_path: None,
            workload_svid_cert_path: None,
            draining_dropped_at_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    fn install_provider() {
        // rustls 0.23 requires a process-wide crypto provider before any
        // provider-less `ClientConfig` / `ServerConfig` builder call. The
        // "ring" provider is installed wholesale by the gateway main; in
        // unit tests several test mods may race to install — `_ = ...`
        // ignores the "already installed" return.
        let _ = crate::fips::base_crypto_provider().install_default();
    }

    fn issue_cert() -> (
        rustls::pki_types::CertificateDer<'static>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ) {
        let key_pair =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate key");
        let params =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("cert params");
        let cert = params.self_signed(&key_pair).expect("self-sign cert");

        let cert_pem = cert.pem();
        let mut chain: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .filter_map(Result::ok)
                .collect();
        let cert_der = chain.pop().expect("at least one cert");

        let key_pem = key_pair.serialize_pem();
        let key_der = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .expect("read private key");

        (cert_der, key_der)
    }

    fn make_server_endpoint(addr: SocketAddr) -> Endpoint {
        let (cert, key) = issue_cert();

        let mut server_crypto = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            crate::fips::base_crypto_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 is supported")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("server config");
        server_crypto.alpn_protocols = vec![b"h3".to_vec()];

        let quic_server = quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto)
            .expect("quic server config");
        let server_config = ServerConfig::with_crypto(Arc::new(quic_server));

        let socket = std::net::UdpSocket::bind(addr).expect("bind server UDP socket");
        socket
            .set_nonblocking(true)
            .expect("set server UDP socket nonblocking");
        let runtime = quinn::default_runtime().expect("Tokio runtime");
        Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_config),
            socket,
            runtime,
        )
        .expect("server endpoint")
    }

    fn make_client_endpoint() -> Endpoint {
        // Trust any cert — this is a localhost-only loopback test.
        #[derive(Debug)]
        struct AcceptAny;
        impl rustls::client::danger::ServerCertVerifier for AcceptAny {
            fn verify_server_cert(
                &self,
                _end_entity: &rustls::pki_types::CertificateDer<'_>,
                _intermediates: &[rustls::pki_types::CertificateDer<'_>],
                _server_name: &rustls::pki_types::ServerName<'_>,
                _ocsp_response: &[u8],
                _now: rustls::pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &rustls::pki_types::CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }

            fn verify_tls13_signature(
                &self,
                _: &[u8],
                _: &rustls::pki_types::CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }

            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                vec![
                    rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                    rustls::SignatureScheme::ED25519,
                    rustls::SignatureScheme::RSA_PSS_SHA256,
                ]
            }
        }

        let mut client_crypto = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            crate::fips::base_crypto_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 is supported")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
        client_crypto.alpn_protocols = vec![b"h3".to_vec()];

        let quic_client = quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto)
            .expect("quic client config");
        let client_config = ClientConfig::new(Arc::new(quic_client));

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind client UDP socket");
        socket
            .set_nonblocking(true)
            .expect("set client UDP socket nonblocking");
        let runtime = quinn::default_runtime().expect("Tokio runtime");
        let mut endpoint = Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime)
            .expect("client endpoint");
        endpoint.set_default_client_config(client_config);
        endpoint
    }

    /// Drive a real QUIC handshake on loopback and return both peer
    /// connections so the caller can manipulate either side.
    async fn handshake_pair() -> (quinn::Connection, quinn::Connection, Endpoint, Endpoint) {
        install_provider();

        let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let server = make_server_endpoint(server_addr);
        let bound = server.local_addr().expect("server bound");

        let client = make_client_endpoint();

        // Race the client connect against the server accept — both must
        // succeed. quinn doesn't expose a single-call `connect_pair`.
        let server_clone = server.clone();
        let server_task = tokio::spawn(async move {
            let incoming = server_clone.accept().await.expect("server accept");
            incoming.await.expect("server connection")
        });

        let client_conn = client
            .connect(bound, "localhost")
            .expect("client connect_with")
            .await
            .expect("client connection");
        let server_conn = server_task.await.expect("server task");

        (client_conn, server_conn, client, server)
    }

    #[tokio::test]
    async fn pool_manager_reports_live_connection_healthy() {
        let (client_conn, _server_conn, _client_ep, _server_ep) = handshake_pair().await;

        // Build an h3 client SendRequest off the live QUIC connection.
        // The `_driver` task processes h3 control frames; we don't need
        // to drive it because is_healthy() inspects only the QUIC
        // close_reason — h3 protocol state is irrelevant.
        let h3_conn = H3BackendQuicConnection::new(client_conn.clone());
        let (mut driver, send_request): (_, H3SendRequest) = h3::client::builder()
            .build(h3_conn)
            .await
            .expect("h3 client handshake");
        let driver_handle = tokio::spawn(async move {
            let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let pooled = H3PooledConnection::new(send_request, client_conn);
        let manager = test_pool_manager();

        assert!(
            manager.is_healthy(&pooled),
            "freshly-handshaken QUIC connection must report healthy"
        );

        driver_handle.abort();
    }

    #[tokio::test]
    async fn pool_manager_reports_closed_connection_unhealthy() {
        let (client_conn, _server_conn, _client_ep, _server_ep) = handshake_pair().await;

        let h3_conn = H3BackendQuicConnection::new(client_conn.clone());
        let (mut driver, send_request): (_, H3SendRequest) = h3::client::builder()
            .build(h3_conn)
            .await
            .expect("h3 client handshake");
        let driver_handle = tokio::spawn(async move {
            let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let pooled = H3PooledConnection::new(send_request, client_conn.clone());
        let manager = test_pool_manager();

        // Sanity: live before close.
        assert!(manager.is_healthy(&pooled));

        // Initiate local close and wait for `close_reason()` to surface.
        // `Connection::close` is fire-and-forget at the API level; the
        // close_reason is set synchronously inside the connection's
        // shared state so a single read suffices, but loop briefly to
        // tolerate any internal scheduling.
        client_conn.close(0u32.into(), b"test");

        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if !manager.is_healthy(&pooled) {
                break;
            }
            if Instant::now() >= deadline {
                panic!(
                    "expected is_healthy=false after close(), got true (close_reason={:?})",
                    client_conn.close_reason()
                );
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Final check — the predicate stayed false (no flapping).
        assert!(!manager.is_healthy(&pooled));

        driver_handle.abort();
    }

    /// Regression for the original bug: an entry whose underlying QUIC
    /// connection has been closed must be evicted from the shared pool
    /// shell (`pool::GenericPool`), BEFORE the idle-timeout would
    /// otherwise fire. Previously `Http3PoolManager::is_healthy`
    /// returned `true` unconditionally, so closed entries lingered until
    /// `idle_timeout_seconds` elapsed and the next request to that key
    /// fetched a dead handle.
    ///
    /// Two eviction paths share the same `is_healthy` predicate:
    ///   1. The background cleanup task in `spawn_cleanup` (interval-driven).
    ///   2. The synchronous `cached()` lookup (which invalidates and
    ///      returns `None` when `is_healthy` returns `false`).
    ///
    /// Both paths are valid eviction mechanisms; what matters for the
    /// regression is that NEITHER returned a dead handle once the
    /// connection had closed. The previous unconditional `true` broke
    /// both paths simultaneously. This test asserts the cumulative
    /// behaviour: after `client_conn.close()`, `pool.cached(&key)`
    /// stops returning the entry within a tight bound — a behaviour
    /// the bugged implementation could not satisfy because the cleanup
    /// task ignored closed entries AND `cached()` always saw
    /// `is_healthy=true` and returned the dead handle.
    #[tokio::test]
    async fn closed_connection_is_evicted_from_pool() {
        use crate::config::PoolConfig;
        use crate::pool::GenericPool;

        let (client_conn, _server_conn, _client_ep, _server_ep) = handshake_pair().await;

        let h3_conn = H3BackendQuicConnection::new(client_conn.clone());
        let (mut driver, send_request): (_, H3SendRequest) = h3::client::builder()
            .build(h3_conn)
            .await
            .expect("h3 client handshake");
        let driver_handle = tokio::spawn(async move {
            let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        // Long idle timeout so any eviction observed within the test
        // window can only come from `is_healthy=false`, never from the
        // timeout branch. Tight cleanup interval just keeps the test fast.
        let pool_cfg = PoolConfig {
            idle_timeout_seconds: 3600,
            max_idle_per_host: 1,
            ..PoolConfig::default()
        };
        let pool = GenericPool::new(
            Arc::new(test_pool_manager()),
            pool_cfg,
            Duration::from_millis(50),
            64,
        );

        let key = "evict-test-key".to_string();
        let pooled = H3PooledConnection::new(send_request, client_conn.clone());

        // Seed the pool with this entry. Use the explicit-create path
        // because Http3PoolManager::create() returns an error by design
        // (H3 needs per-call TLS / h3 config — see the manager docstring).
        pool.create_or_get_existing_owned::<_, _, anyhow::Error>(key.clone(), |_| {
            let pooled = pooled.clone();
            async move { Ok(pooled) }
        })
        .await
        .expect("seed pool");

        // While the connection is live, cached() returns the entry.
        // (Sanity check: this would also have passed under the old buggy
        // is_healthy=true, so it is NOT a regression guard on its own —
        // the next loop is what proves the fix.)
        assert!(pool.cached(&key).is_some(), "live entry present");

        // Close the underlying QUIC connection. `is_healthy` MUST flip
        // to false (via `connection.close_reason() == Some(...)`) and
        // the pool MUST stop handing out the dead entry. The previous
        // implementation returned `true` unconditionally and `cached()`
        // would keep returning the dead handle indefinitely.
        client_conn.close(0u32.into(), b"test-close");

        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if pool.cached(&key).is_none() {
                break;
            }
            if Instant::now() >= deadline {
                panic!(
                    "pool kept returning dead QUIC entry 2s after close — \
                     Http3PoolManager::is_healthy regression? \
                     close_reason={:?}",
                    client_conn.close_reason()
                );
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        driver_handle.abort();
    }
}
