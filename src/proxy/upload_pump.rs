//! Gateway-owned request-upload lifecycle for H1/H2 dispatch (issues #3815 /
//! #3816 / #4055).
//!
//! # Why a pump exists at all
//!
//! Every H1/H2 backend transport hands the client request body to a hyper
//! client and lets hyper's own connection task drive it. For HTTP/2 that task
//! is `PipeToSendStream`, which **reserves and awaits stream send capacity
//! before it polls the body**. Two consequences follow, and both defeat a
//! body-adapter-only bound:
//!
//! * A pipe parked in `poll_capacity` is not polling the body, so no signal
//!   delivered *through* the body — a cancellation channel, a `Sleep` armed
//!   inside the adapter — can be observed until flow-control credit, a reset,
//!   or a connection close arrives.
//! * Once the response head resolves, hyper's own cancellation sender is gone,
//!   so the detached pipe can keep owning the inbound `Incoming` (and, with it,
//!   the request/session accounting rooted in that body) indefinitely.
//!
//! The equivalent detachment exists on HTTP/1.1 pooled clients (mesh mTLS,
//! HBONE's inner client, the Unix-socket pool) and inside reqwest, whose
//! connection task owns the body the same way and parks on socket writability
//! or on H2 capacity when it negotiates HTTP/2.
//!
//! # What this module guarantees
//!
//! The pump moves the inbound `hyper::body::Incoming` into a **gateway-owned
//! future** and hands the transport a bounded channel receiver instead. The
//! pump selects, biased, over four things on every iteration:
//!
//! 1. an explicit cancellation signal from the dispatcher,
//! 2. the admitted stream's absolute authorization deadline (when present),
//! 3. `backend_write_timeout_ms` idle while waiting for the transport to
//!    consume the previous frame (`sender.reserve()`),
//! 4. the next unit of work (channel capacity, then one source frame).
//!
//! Because arms 1–3 are polled by the gateway — never by the backend
//! transport — they fire **even while that transport is parked on flow control
//! and is not polling the body at all**. When any of them fires the pump
//! publishes a terminal state, drops its channel sender, and drops the
//! `Incoming`. From that instant the gateway neither owns nor polls the client
//! body.
//!
//! # Who polls the pump (issue #5505)
//!
//! The pump is one boxed future, and the gateway drives it in one of two ways:
//!
//! * **Inline, from the dispatcher's own task.** A pump whose only owner-side
//!   bound is `backend_write_timeout_ms` is polled by
//!   [`UploadPumpJoin::backend_write_watermark_expired`], the arm every
//!   dispatcher already races against its response-header wait
//!   (`await_upload_write_watermark_first`). The write watermark cannot arm
//!   before a transport's first body poll, and every transport first polls the
//!   body inside that race, so nothing the pump enforces can become due while
//!   no one is polling it. An ordinary request/response upload finishes here:
//!   no task is spawned and no cross-task hop is paid per frame.
//! * **Detached, on its own task.** A pump that carries an authorization
//!   lifetime is detached at install: that deadline is absolute and armed
//!   immediately, and the dispatcher may still be inside a pre-dispatch wait
//!   (pool acquisition, admission) that polls nothing else. An inline pump is
//!   detached when the race that was polling it ends before the pump has
//!   resolved — the response head arrived first, a NACK replay is about to
//!   replace it, or the join is dropped — so from then on it behaves exactly
//!   as the always-spawned pump did, post-EOS drain watch included. A pump
//!   that has already resolved is never detached. A pump with nothing to
//!   enforce at all (no plan, `backend_write_timeout_ms = 0`) is also
//!   detached at install: no watermark race will ever poll it, so inline it
//!   would relay nothing. Production never installs one, but the contract of
//!   the join does not depend on that.
//!
//! Both modes run the same loop and publish the same terminals; the mode only
//! decides which task polls it.
//!
//! The write idle arm is reset at the start of each `reserve()` wait and is
//! not polled while waiting on the client body, so a slow-but-progressing
//! upload stays alive and a stalled client is not misread as a backend write
//! stall. `backend_write_timeout_ms == 0` leaves that arm unarmed.
//!
//! # Buffered uploads take the direct route (issue #5505)
//!
//! A fully buffered upload has nothing to relay: every byte is already in
//! memory, and the gateway owns no client body it must keep polling. Bridging
//! it through the channel anyway had a cost the profile made visible — the
//! first transport poll found an empty bridge, so hyper flushed the request
//! head alone and wrote the body in a second TLS record and a second
//! `writev`, and every frame paid a channel hop. Such an upload is therefore
//! handed to the transport as a **direct source** ([`UploadFrames::Direct`]):
//! the transport takes refcounted slices of the buffer synchronously, so the
//! head and body leave in one write, and records each take in a shared
//! [`DirectUploadProgress`]. A **watcher** ([`run_direct_upload_watch`]) —
//! the same boxed future the join point drives, in the same two modes —
//! enforces the same terminals from that record: `backend_write_timeout_ms`
//! of transport idleness ends the upload with `WriteTimeout`, the
//! dispatcher's cancellation with `Cancelled`, a released body with
//! `ConsumerGone`, and the last frame taken with `Completed`, followed by the
//! same post-EOS drain judgment. What the watermark measures is unchanged:
//! time since the transport last took a frame while frames remained.
//!
//! # When the write watermark starts (issue #4074)
//!
//! The pump is installed BEFORE the transport has a connection: reqwest has not
//! resolved DNS, opened a socket, or finished a TLS handshake, and the pooled
//! hyper dispatchers have not checked out a sender yet. Arming
//! `backend_write_timeout_ms` at spawn therefore charged connection
//! acquisition to a per-direction *write* policy: with a write timeout shorter
//! than `backend_connect_timeout_ms`, a slow dial ended as a post-wire
//! `ReadWriteTimeout` and suppressed the pre-wire connect retry the failure
//! actually warranted.
//!
//! The watermark is now armed by the FIRST transport poll of
//! [`UploadPumpSource`] — the first moment a transport is provably consuming
//! this request body, which on every H1/H2 client happens only after the
//! connection exists and the request head has been written. An authorization
//! lifetime is unaffected: it is absolute, receipt-anchored, and armed at spawn
//! as before. Native gRPC keeps its explicit dispatcher-owned arm
//! ([`UploadPumpJoin::arm_write_watermark`]), which it fires after
//! `get_sender()` and immediately before `send_request()`.
//!
//! Consequence, deliberately: while no transport has polled the body, no write
//! watermark can fire. That window is exactly the connect phase, which
//! `backend_connect_timeout_ms` already bounds.
//!
//! The dispatcher holds an [`UploadPumpJoin`], whose
//! [`cancel_and_join`](UploadPumpJoin::cancel_and_join) is an actual join: it
//! resolves only after the pump has published its outcome, which it does after
//! dropping the source. Dropping [`UploadPumpSource`] closes the bridge, which
//! the pump observes on its next poll whatever else it is waiting on, so no
//! pump can outlive the body the transport owns.
//!
//! # Enforceable boundary
//!
//! Frames the pump handed to the transport *before* expiry may still be sitting
//! in that transport's own buffers and may reach the wire afterwards — the
//! gateway does not own those bytes and makes no claim about them. What is
//! enforced is narrower and exact: after the deadline the gateway polls no
//! further client body, hands the transport no further client byte, discards
//! anything still queued inside the pump channel (a direct source has no
//! queue; its remaining slices are simply never handed over), and terminates
//! the transport body with an error rather than a clean end-of-stream, so a
//! backend can never mistake a truncated upload for a complete one.
//!
//! # Cost
//!
//! One boxed future, one capacity-1 channel, and two control `oneshot`s per
//! streaming upload that carries an authorization plan **or** a live
//! `backend_write_timeout_ms`; the timers live inside the future. A task is
//! spawned only for the detached mode above. Uploads with neither bound keep
//! `UploadSource::Direct` (no future, no channel, no timer). Frames move by
//! `Bytes` handle, so no per-chunk copy or allocation is introduced.
//!
//! A fully BUFFERED upload under a live `backend_write_timeout_ms` pays one
//! boxed watcher, one shared progress record, and the two control `oneshot`s
//! — no channel, no relay, no per-frame hop — and nothing at all when the
//! bound is `0`; see [`spawn_buffered_upload_pump`]. Its frames are refcounted
//! `Bytes::split_to` slices of the collected buffer, so it copies nothing
//! either.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body::Frame;
use hyper::body::Incoming;

use crate::proxy::backend_send_queue::diagnostics as drain_diagnostics;
use crate::proxy::backend_send_queue::{
    BackendSocketHandle, BackendSocketSlot, await_send_queue_stall,
};
use crate::proxy::body::BoxError;
use crate::proxy::{RequestAuthLifetimePlan, optional_sleep_elapsed};

/// In-flight frame budget of the bridge channel.
///
/// One queued frame plus the one the pump is holding a permit for. The pump
/// reserves capacity *before* it polls the source, so a transport that stops
/// draining stops the pump within one frame — the backpressure the transport
/// used to apply directly to `Incoming` is preserved rather than replaced by
/// buffering.
const UPLOAD_PUMP_CHANNEL_CAPACITY: usize = 1;

const PUMP_RUNNING: u8 = 0;
const PUMP_COMPLETED: u8 = 1;
const PUMP_SOURCE_ERROR: u8 = 2;
const PUMP_CANCELLED: u8 = 3;
const PUMP_AUTHORIZATION_EXPIRED: u8 = 4;
const PUMP_CONSUMER_GONE: u8 = 5;
const PUMP_WRITE_TIMEOUT: u8 = 6;
/// Transient marker, never an outcome: the transport released the body only
/// after taking every declared byte (issue #4411). Set by
/// [`UploadPumpSource`]'s `Drop` in place of `PUMP_CONSUMER_GONE`, read by the
/// pump when the bridge closes, and overwritten by the pump's own terminal.
/// `code_outcome` maps it to `None` like any unknown code.
const PUMP_CONSUMER_DONE: u8 = 7;
/// An inbound H2 reset, either explicit or masked as EOF without END_STREAM.
/// Still a source error for lifecycle accounting, but retain its wire meaning
/// so the backend receives CANCEL rather than a clean or internal-error end.
const PUMP_SOURCE_RESET: u8 = 8;
/// [`PUMP_SOURCE_ERROR`] with typed proof that the client went away (issue
/// #6776): a reset it sent or a failed connection, never a bare EOF. See
/// [`client_upload_error_fault`]. Same lifecycle accounting and wire meaning.
const PUMP_SOURCE_DISCONNECTED: u8 = 9;
/// [`PUMP_SOURCE_RESET`] with the same typed proof that the client went away
/// (issue #6776). The backend still receives CANCEL.
const PUMP_SOURCE_RESET_DISCONNECTED: u8 = 10;

/// Terminal state of one gateway-owned upload pump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UploadPumpOutcome {
    /// The client body reached a clean end of stream and every frame was
    /// handed to the transport.
    Completed,
    /// The client body yielded a transport or protocol error.
    SourceError,
    /// The dispatcher cancelled the upload (a dispatch-phase bound fired, or
    /// the handler is returning and is releasing the upload).
    Cancelled,
    /// The admitted stream's authorization lifetime elapsed. Already latched
    /// and counted exactly once for the request.
    AuthorizationExpired,
    /// The transport dropped the bridge receiver, so there is nobody left to
    /// forward to.
    ConsumerGone,
    /// The transport stopped consuming request-body frames for
    /// `backend_write_timeout_ms`. Surfaced as `io::ErrorKind::TimedOut` so
    /// `classify_body_error` / `classify_reqwest_error` map it to
    /// `ReadWriteTimeout`.
    WriteTimeout,
}

const fn outcome_code(outcome: UploadPumpOutcome) -> u8 {
    match outcome {
        UploadPumpOutcome::Completed => PUMP_COMPLETED,
        UploadPumpOutcome::SourceError => PUMP_SOURCE_ERROR,
        UploadPumpOutcome::Cancelled => PUMP_CANCELLED,
        UploadPumpOutcome::AuthorizationExpired => PUMP_AUTHORIZATION_EXPIRED,
        UploadPumpOutcome::ConsumerGone => PUMP_CONSUMER_GONE,
        UploadPumpOutcome::WriteTimeout => PUMP_WRITE_TIMEOUT,
    }
}

const fn code_outcome(code: u8) -> Option<UploadPumpOutcome> {
    match code {
        PUMP_COMPLETED => Some(UploadPumpOutcome::Completed),
        PUMP_SOURCE_ERROR
        | PUMP_SOURCE_RESET
        | PUMP_SOURCE_DISCONNECTED
        | PUMP_SOURCE_RESET_DISCONNECTED => Some(UploadPumpOutcome::SourceError),
        PUMP_CANCELLED => Some(UploadPumpOutcome::Cancelled),
        PUMP_AUTHORIZATION_EXPIRED => Some(UploadPumpOutcome::AuthorizationExpired),
        PUMP_CONSUMER_GONE => Some(UploadPumpOutcome::ConsumerGone),
        PUMP_WRITE_TIMEOUT => Some(UploadPumpOutcome::WriteTimeout),
        _ => None,
    }
}

/// The [`ClientUploadFault`] a pump terminal records: `Some` exactly for the
/// terminals [`code_outcome`] reports as [`UploadPumpOutcome::SourceError`].
const fn code_client_fault(code: u8) -> Option<ClientUploadFault> {
    match code {
        PUMP_SOURCE_DISCONNECTED | PUMP_SOURCE_RESET_DISCONNECTED => {
            Some(ClientUploadFault::Disconnected)
        }
        PUMP_SOURCE_ERROR | PUMP_SOURCE_RESET => Some(ClientUploadFault::Malformed),
        _ => None,
    }
}

/// Fixed, redacted termination message handed to the backend transport.
///
/// A compiled-in literal from a closed set: no expiry instant, claim, subject,
/// certificate field, route, or provider detail can reach it.
pub(crate) const fn upload_pump_error_message(outcome: UploadPumpOutcome) -> &'static str {
    match outcome {
        UploadPumpOutcome::AuthorizationExpired => {
            "request upload terminated: authenticated stream authorization lifetime elapsed"
        }
        UploadPumpOutcome::Cancelled => "request upload terminated: cancelled by the gateway",
        UploadPumpOutcome::SourceError => "request upload terminated: client body stream error",
        UploadPumpOutcome::ConsumerGone => "request upload terminated: backend upload was released",
        UploadPumpOutcome::WriteTimeout => {
            "request upload terminated: backend request body write timeout"
        }
        // Never surfaced as an error; present so the mapping is total.
        UploadPumpOutcome::Completed => "request upload completed",
    }
}

/// Error class of a fail-closed direct-H2 early-response refusal, by the
/// upload terminal that left the upload unfinished (issue #6314).
///
/// The refusal itself is unconditional: an unfinished upload proves neither
/// its size nor its authorization bound. Only the attribution varies. A
/// frontend client's own upload failing (reset, cancel, malformed stream)
/// carries the centrally neutral `ClientDisconnect` class and cannot train
/// circuit-breaker, passive-health, or adaptive concurrency accounting as a
/// backend fault. Which terminal proves that depends on who read the client
/// body:
///
/// * With a gateway-owned pump, only its `SourceError` terminal does. The
///   adapter then reads the pump's bridge, so its `Errored` outcome may be any
///   pump terminal surfaced as a transport error.
/// * Without a pump (an unauthenticated upload with
///   `backend_write_timeout_ms = 0`), the adapter reads the original client
///   body directly, so its `Errored` outcome is the client's own stream
///   failing.
///
/// Every other indeterminate terminal (gateway cancellation or authorization
/// expiry, a backend that released the upload, an abandoned upload, no
/// terminal at all) keeps `ProtocolError`, so a genuine backend reset or
/// protocol failure still counts against the backend.
pub(crate) const fn early_response_upload_refusal_error_class(
    body_outcome: Option<crate::proxy::body::RequestBodyOutcome>,
    upload_pumped: bool,
    pump_outcome: Option<UploadPumpOutcome>,
) -> crate::retry::ErrorClass {
    let client_source_failed = if upload_pumped {
        matches!(pump_outcome, Some(UploadPumpOutcome::SourceError))
    } else {
        matches!(
            body_outcome,
            Some(crate::proxy::body::RequestBodyOutcome::Errored)
        )
    };
    if client_source_failed {
        crate::retry::ErrorClass::ClientDisconnect
    } else {
        crate::retry::ErrorClass::ProtocolError
    }
}

/// Why the client's own upload failed (issue #6776), from the typed error the
/// frontend body yielded. Recorded where that error is read (the gateway-owned
/// pump, or an unpumped body's [`ClientUploadFaultLatch`]) and never retained
/// beyond this verdict: the error may carry client-controlled detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientUploadFault {
    /// Typed proof the client went away: a stream reset or `GOAWAY` it sent
    /// over HTTP/2, or a reset, aborted, or broken connection.
    Disconnected,
    /// The upload is malformed or incomplete, with no proof the client left:
    /// framing the HTTP/1.1 decoder rejected, a body that ended early (a
    /// client may half-close its write side and keep reading), an HTTP/2
    /// stream that ended without `END_STREAM` and without a reset it sent, or
    /// a stream h2 reset because the client broke the protocol. A response is
    /// still deliverable, so this is a bad request, never a client-closed
    /// request.
    Malformed,
}

/// The typed [`ClientUploadFault`] of a failed read of the client's upload.
///
/// Disconnected only on typed proof the client is gone: an h2 error received
/// from the client (`is_remote`: its `RST_STREAM` or `GOAWAY`), or an
/// `io::Error` of kind `ConnectionReset`, `ConnectionAborted`, `BrokenPipe`,
/// or `NotConnected` (including an h2 transport error carrying one). Anything
/// else is [`ClientUploadFault::Malformed`]: an `UnexpectedEof` from a client
/// that half-closed, a decoder rejection, a bare h2 reason, a library reset, a
/// timeout, or an error with no typed node at all.
/// Synchronous and allocation-free; the traversal is bounded like
/// [`is_h2_source_cancel`] and inspects an `io::Error`'s payload first.
pub(crate) fn client_upload_error_fault(
    error: &(dyn std::error::Error + 'static),
) -> ClientUploadFault {
    const fn io_proves_departure(kind: std::io::ErrorKind) -> bool {
        matches!(
            kind,
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::NotConnected
        )
    }
    let mut source = error;
    for _ in 0..16 {
        if let Some(io_err) = source.downcast_ref::<std::io::Error>()
            && io_proves_departure(io_err.kind())
        {
            return ClientUploadFault::Disconnected;
        }
        if let Some(h2_err) = source.downcast_ref::<h2::Error>() {
            let departed = h2_err.is_remote()
                || h2_err
                    .get_io()
                    .is_some_and(|io_err| io_proves_departure(io_err.kind()));
            return if departed {
                ClientUploadFault::Disconnected
            } else {
                ClientUploadFault::Malformed
            };
        }
        let next = if let Some(io_err) = source.downcast_ref::<std::io::Error>() {
            io_err
                .get_ref()
                .map(|inner| inner as &dyn std::error::Error)
        } else {
            source.source()
        };
        match next {
            Some(next) => source = next,
            None => return ClientUploadFault::Malformed,
        }
    }
    ClientUploadFault::Malformed
}

const CLIENT_FAULT_NONE: u8 = 0;
const CLIENT_FAULT_DISCONNECTED: u8 = 1;
const CLIENT_FAULT_MALFORMED: u8 = 2;

/// Client-upload stall evidence for a streaming upload that NO gateway-owned
/// pump carries: `true` while the backend transport's latest poll of the
/// client body adapter found no client frame.
///
/// The pumped counterpart is [`UploadPumpJoin::client_upload_stalled`]. Without
/// a pump the transport polls the adapter, and the adapter the client's
/// `Incoming`, on the transport's own task, so the poll result alone says who
/// holds the upload open: `Pending` means the transport has taken every byte
/// the client sent and is waiting for more (the client stalled); a transport
/// that cannot write (a backend that stopped reading) stops polling the body
/// with its last poll having returned a frame. A response-header bound that
/// expires while this reads `true` is the client's timeout, not the
/// backend's, and must never reach the circuit breaker or passive health.
///
/// Written only by the transport task that polls the adapter, read by the
/// dispatcher when a pre-response-header bound fires. A store happens only
/// when the value changes, so an upload whose frames are always ready pays a
/// relaxed load per poll and nothing else.
///
/// It is also the unpumped upload's release lever (issue #8062). Without a
/// pump nothing the gateway schedules polls the client body: the transport's
/// connection task does, and hyper's HTTP/1.1 client task can stay parked on
/// the client body (or on backend writability) after the dispatcher dropped
/// the response future, because it is not polled again to notice the drop.
/// The client's connection then stays open after the gateway already wrote its
/// terminal response, since hyper's server keeps reading a request body that a
/// live receiver still holds. [`Self::release_client_body`] marks the upload
/// released, drops the client body, and wakes the transport task, whose next
/// poll of the adapter fails the transport body and so ends the backend
/// request. Once the body is gone, hyper's server stops reading it and closes
/// the HTTP/1.1 connection after the response (RFC 9112 §9.6).
///
/// # Custody of the client body (issue #8096)
///
/// The release drops the client body itself instead of asking the transport
/// to, because a transport can own the adapter without ever polling it again:
///
/// * hyper's HTTP/1.1 dispatcher stops polling the request body once it is
///   closing, but owns it until the connection's `poll_shutdown` finishes. On
///   TLS that waits for `close_notify` to be written, so a backend that
///   stopped reading holds it for as long as it keeps the connection open.
/// * hyper's HTTP/2 client keeps a request the backend has no stream capacity
///   for, body included and never polled, until a stream frees up; requests
///   behind it wait in the connection's queue the same way.
///
/// So the body stays here, where the dispatcher can reach it, and the adapter
/// holds only an [`UnpumpedClientBody`] handle that polls it in place. The
/// lock is per request, held for one non-blocking call, and contended only by
/// the single release. Direct HTTP/2's passthrough arm, which must add no
/// lock per frame (issue #3942), takes the body out on its first poll
/// ([`Self::take_client_body`]): from then on hyper's pipe task owns it, and
/// that task ends as soon as the response future is dropped, whatever it is
/// parked on.
///
/// # The upload's typed failure
///
/// This is also where the upload's typed failure lands (issue #6776): the one
/// object every unpumped upload already shares with its dispatcher, so
/// recording why the client body failed costs no allocation of its own.
#[derive(Debug, Default)]
pub(crate) struct UnpumpedUploadWait {
    stalled: AtomicBool,
    ended: AtomicBool,
    released: AtomicBool,
    client_fault: ClientUploadFaultLatch,
    /// The task that last polled the adapter: the transport's connection task.
    transport: futures_util::task::AtomicWaker,
    /// The client body, until it is released, taken, or its adapter is dropped.
    client_body: Mutex<Option<Incoming>>,
}

impl UnpumpedUploadWait {
    /// Record the outcome of one transport poll of the client body.
    #[inline]
    pub(crate) fn record_poll(&self, pending: bool) {
        // Single writer (the polling transport task), so a relaxed load reads
        // that task's own last store.
        if self.stalled.load(Ordering::Relaxed) != pending {
            self.stalled.store(pending, Ordering::Release);
        }
    }

    /// Whether the transport's latest poll found no client frame. Read when
    /// a pre-response-header bound fires.
    #[inline]
    pub(crate) fn client_upload_stalled(&self) -> bool {
        self.stalled.load(Ordering::Acquire)
    }

    /// The adapter delivered the client body's clean end of stream.
    #[inline]
    pub(crate) fn record_end(&self) {
        self.ended.store(true, Ordering::Release);
    }

    /// Whether the client body was read to its clean end.
    #[inline]
    pub(crate) fn client_body_ended(&self) -> bool {
        self.ended.load(Ordering::Acquire)
    }

    /// The client's own body failed with `error`: record why (issue #6776).
    /// Called where the body that reads the client directly sees its error, and
    /// never for an upload the gateway released or bounded itself.
    pub(crate) fn record_client_failure(&self, error: &(dyn std::error::Error + 'static)) {
        self.client_fault.record_error(error);
    }

    /// The client's own body reported an end the client did not send
    /// ([`ClientUploadFaultLatch::record_truncation`]).
    pub(crate) fn record_client_truncation(&self) {
        self.client_fault.record_truncation();
    }

    /// Why the client's own body failed, or `None` while it has not.
    pub(crate) fn client_fault(&self) -> Option<ClientUploadFault> {
        self.client_fault.observed()
    }

    /// Remember the task polling the adapter so [`Self::release_client_body`]
    /// can wake it. Called on every poll, ready or not: a transport parked on
    /// backend writability last saw a ready frame, and a body moved to a new
    /// connection (an idle-race replay) is polled by a different task. The
    /// steady state is the same waker, which `AtomicWaker` keeps without a
    /// clone.
    #[inline]
    pub(crate) fn register_transport(&self, cx: &Context<'_>) {
        self.transport.register(cx.waker());
    }

    /// The dispatcher gave up on this backend attempt before response headers
    /// (issue #8062): stop forwarding the client body, drop it now if it is
    /// still held here (issue #8096), and wake the transport so it ends the
    /// backend request rather than waiting for the client or the backend to
    /// move. Idempotent. Returns whether this call dropped the client body.
    pub(crate) fn release_client_body(&self) -> bool {
        self.released.store(true, Ordering::Release);
        let dropped = self.take_client_body().is_some();
        self.transport.wake();
        dropped
    }

    /// Whether [`Self::release_client_body`] ran. Checked by the adapter
    /// before every poll of the client body.
    #[inline]
    pub(crate) fn client_body_released(&self) -> bool {
        self.released.load(Ordering::Acquire)
    }

    /// The custody slot. A poll of the client body that panicked leaves nothing
    /// half-updated here, so a poisoned lock is still usable.
    #[inline]
    fn custody(&self) -> MutexGuard<'_, Option<Incoming>> {
        self.client_body
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Keep the client body here, where [`Self::release_client_body`] can drop
    /// it whatever the transport is doing (issue #8096).
    pub(crate) fn hold_client_body(&self, body: Incoming) {
        *self.custody() = Some(body);
    }

    /// Take the client body out of custody: `None` once it was released or
    /// already taken. The body is returned, so it is never dropped under the
    /// lock.
    pub(crate) fn take_client_body(&self) -> Option<Incoming> {
        self.custody().take()
    }

    /// `is_end_stream()` of a body still in custody. A body that left it
    /// (released) never reads as ended: a transport asking must find an
    /// unfinished upload, not a complete empty one.
    pub(crate) fn held_client_body_is_end_stream(&self) -> bool {
        self.custody()
            .as_ref()
            .is_some_and(http_body::Body::is_end_stream)
    }

    /// `size_hint()` of a body still in custody, unknown once it left.
    pub(crate) fn held_client_body_size_hint(&self) -> http_body::SizeHint {
        self.custody()
            .as_ref()
            .map(http_body::Body::size_hint)
            .unwrap_or_default()
    }
}

/// The transport's handle on an unpumped client body that stays in its
/// `UnpumpedUploadWait`'s custody (issue #8096).
///
/// Every poll reaches the body in place; once the dispatcher released it, a
/// poll fails so the backend never sees the upload as complete. Dropping the
/// handle drops the body, exactly as an adapter that owned it did: the
/// dispatcher keeps the wait itself alive for longer.
pub struct UnpumpedClientBody {
    wait: Arc<UnpumpedUploadWait>,
}

impl UnpumpedClientBody {
    /// Move `body` into `wait`'s custody and return the transport's handle.
    pub(crate) fn new(body: Incoming, wait: Arc<UnpumpedUploadWait>) -> Self {
        wait.hold_client_body(body);
        Self { wait }
    }

    pub(crate) fn poll_frame(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let mut custody = self.wait.custody();
        let Some(body) = custody.as_mut() else {
            return Poll::Ready(Some(Err(UNPUMPED_UPLOAD_RELEASED.into())));
        };
        http_body::Body::poll_frame(Pin::new(body), cx).map_err(|e| Box::new(e) as BoxError)
    }

    pub(crate) fn is_end_stream(&self) -> bool {
        self.wait.held_client_body_is_end_stream()
    }

    pub(crate) fn size_hint(&self) -> http_body::SizeHint {
        self.wait.held_client_body_size_hint()
    }
}

impl Drop for UnpumpedClientBody {
    fn drop(&mut self) {
        drop(self.wait.take_client_body());
    }
}

/// The transport body error an unpumped adapter yields once the dispatcher
/// released its upload ([`UnpumpedUploadWait::release_client_body`]).
pub(crate) const UNPUMPED_UPLOAD_RELEASED: &str =
    "request body forwarding stopped: the gateway already answered the request";

/// Releases an UNPUMPED streaming upload when its dispatcher leaves the
/// backend attempt before the backend answered (issue #8062).
///
/// Armed once the upload is installed and defused only where the send
/// resolved with backend response headers. Every other exit — a
/// response-header bound, a client RPC deadline, a send error, a size-limit
/// terminal — drops it armed, which calls
/// [`UnpumpedUploadWait::release_client_body`]. Defusing on the response keeps
/// a full-duplex exchange intact: the backend answered, so the transport goes
/// on forwarding whatever upload it still wants. A pumped or buffered upload
/// has no wait and arms nothing.
#[must_use]
pub(crate) struct UnpumpedUploadRelease<'a> {
    wait: Option<ReleasedUpload>,
    /// The request whose HTTP/1.1 response must then close the connection
    /// ([`crate::plugins::RequestContext::note_client_upload_released`]).
    ctx: Option<&'a crate::plugins::RequestContext>,
}

/// Where an unpumped upload's stall, end, and release evidence lives.
enum ReleasedUpload {
    /// A `SizeLimitedIncoming` / `CountingIncoming` adapter's wait.
    Adapter(Arc<UnpumpedUploadWait>),
    /// The direct-HTTP/2 passthrough arm's per-request latch. Once hyper's pipe
    /// polled the upload, that arm resets it through its own cancel channel and
    /// the guard only records the release, so the HTTP/1.1 frontend closes the
    /// connection. Before that (no stream capacity on the backend) the body is
    /// still in the latch's custody and the guard drops it (issue #8096).
    DirectH2Passthrough(Arc<crate::proxy::body::DirectH2BytesLatch>),
}

impl ReleasedUpload {
    fn wait(&self) -> &UnpumpedUploadWait {
        match self {
            Self::Adapter(wait) => wait,
            Self::DirectH2Passthrough(latch) => latch.upload_wait(),
        }
    }
}

impl<'a> UnpumpedUploadRelease<'a> {
    pub(crate) fn arm(
        wait: Option<&Arc<UnpumpedUploadWait>>,
        ctx: Option<&'a crate::plugins::RequestContext>,
    ) -> Self {
        Self {
            wait: wait.map(|wait| ReleasedUpload::Adapter(Arc::clone(wait))),
            ctx,
        }
    }

    /// [`Self::arm`] for direct HTTP/2, whose unpumped upload is either a
    /// limited adapter (`wait`) or the passthrough arm (`passthrough`).
    pub(crate) fn arm_direct_h2(
        wait: Option<&Arc<UnpumpedUploadWait>>,
        passthrough: Option<&Arc<crate::proxy::body::DirectH2BytesLatch>>,
        ctx: Option<&'a crate::plugins::RequestContext>,
    ) -> Self {
        let wait = match (wait, passthrough) {
            (Some(wait), _) => Some(ReleasedUpload::Adapter(Arc::clone(wait))),
            (None, Some(latch)) => Some(ReleasedUpload::DirectH2Passthrough(Arc::clone(latch))),
            (None, None) => None,
        };
        Self { wait, ctx }
    }

    /// The backend answered with response headers: leave the upload to the
    /// transport.
    #[inline]
    pub(crate) fn defuse(&mut self) {
        self.wait = None;
    }
}

impl Drop for UnpumpedUploadRelease<'_> {
    fn drop(&mut self) {
        let Some(released) = self.wait.take() else {
            return;
        };
        let wait = released.wait();
        // A client body that already ended cleanly was read to its end: there
        // is nothing to release, and its connection stays reusable.
        if wait.client_body_ended() {
            return;
        }
        let dropped_unread = wait.release_client_body();
        if let ReleasedUpload::DirectH2Passthrough(latch) = &released
            && dropped_unread
        {
            // hyper never polled this upload, so nothing was forwarded and
            // nothing will be. Its transport handle can stay queued behind a
            // saturated backend for as long as that lasts: publish now rather
            // than hold the request's log entry until it is dropped.
            latch.finish();
        }
        if let Some(ctx) = self.ctx {
            ctx.note_client_upload_released();
        }
    }
}

/// Whether a pre-response-header bound that just fired fired on the CLIENT's
/// own unfinished streaming upload rather than on the backend: the
/// gateway-owned pump's evidence when a pump carries the upload, otherwise
/// the unpumped adapter's [`UnpumpedUploadWait`]. Read it BEFORE cancelling
/// the pump or the upload. `false` for a buffered or completed upload.
#[inline]
pub(crate) fn client_upload_stalled_at_header_bound(
    pump: Option<&UploadPumpJoin>,
    unpumped: Option<&UnpumpedUploadWait>,
) -> bool {
    match pump {
        Some(pump) => pump.client_upload_stalled(),
        None => unpumped.is_some_and(UnpumpedUploadWait::client_upload_stalled),
    }
}

/// Where an UNPUMPED body records the [`ClientUploadFault`] of the client body
/// it reads directly (issue #6776): part of [`UnpumpedUploadWait`], and of the
/// native gRPC upload's own evidence. A pumped upload records it in the pump's
/// own terminal instead. First record wins.
#[derive(Debug)]
pub(crate) struct ClientUploadFaultLatch {
    code: AtomicU8,
    /// See [`RequestUploadFault`].
    request: Option<RequestUploadFault>,
}

impl Default for ClientUploadFaultLatch {
    fn default() -> Self {
        Self {
            code: AtomicU8::new(CLIENT_FAULT_NONE),
            request: RequestUploadFault::current(),
        }
    }
}

impl ClientUploadFaultLatch {
    pub(crate) fn record(&self, fault: ClientUploadFault) {
        let code = match fault {
            ClientUploadFault::Disconnected => CLIENT_FAULT_DISCONNECTED,
            ClientUploadFault::Malformed => CLIENT_FAULT_MALFORMED,
        };
        let _ = self.code.compare_exchange(
            CLIENT_FAULT_NONE,
            code,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        if let Some(request) = &self.request {
            request.record();
        }
    }

    /// The client body failed with `error`: record its typed fault
    /// ([`client_upload_error_fault`]). Out of line: only a failed client
    /// upload reaches it.
    #[cold]
    #[inline(never)]
    pub(crate) fn record_error(&self, error: &(dyn std::error::Error + 'static)) {
        self.record(client_upload_error_fault(error));
    }

    /// The client body reported an end without the client's own END_STREAM.
    /// With no reset from the client, that is not proof that it left, so it is
    /// recorded as malformed.
    #[cold]
    #[inline(never)]
    pub(crate) fn record_truncation(&self) {
        self.record(ClientUploadFault::Malformed);
    }

    pub(crate) fn observed(&self) -> Option<ClientUploadFault> {
        match self.code.load(Ordering::Acquire) {
            CLIENT_FAULT_DISCONNECTED => Some(ClientUploadFault::Disconnected),
            CLIENT_FAULT_MALFORMED => Some(ClientUploadFault::Malformed),
            _ => None,
        }
    }
}

tokio::task_local! {
    static REQUEST_UPLOAD_FAULT: RequestUploadFault;
}

/// Whether the client failed the upload of ONE request, for the owner of the
/// request's connection (issue #8254).
///
/// The upload is often read by the backend transport's own task, which can
/// outlive the dispatch, so the owner cannot ask the dispatcher. It runs the
/// request inside [`Self::scope`] instead. Every object that records why a
/// client upload failed (a pump, or an unpumped upload's
/// [`ClientUploadFaultLatch`]) is created by the dispatch, so it finds the
/// record then and keeps it, whichever task reads the upload later. Outside a
/// scope nothing is recorded.
#[derive(Clone, Debug, Default)]
pub(crate) struct RequestUploadFault(Arc<AtomicBool>);

impl RequestUploadFault {
    /// Run `dispatch` so that a failure of its client upload is recorded here.
    pub(crate) fn scope<F: Future>(self, dispatch: F) -> impl Future<Output = F::Output> {
        REQUEST_UPLOAD_FAULT.scope(self, dispatch)
    }

    fn current() -> Option<Self> {
        REQUEST_UPLOAD_FAULT.try_with(Clone::clone).ok()
    }

    pub(crate) fn record(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Whether the client's upload failed, and not a bound of the gateway's.
    pub(crate) fn observed(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Request-scoped record that a dispatcher proved the client abandoned its
/// upload before the backend response head (issue #6776). The handler reads it
/// into the terminal transaction summary's `client_disconnected` flag (and so
/// the runtime client-disconnect counter) exactly once. It is deliberately not
/// derived from `ErrorClass::ClientDisconnect`, which also marks authorization
/// and client-deadline terminals while the client may still be connected.
/// Clones copy the current value.
#[derive(Debug, Default)]
pub(crate) struct ProvenClientUploadAbort(AtomicBool);

impl Clone for ProvenClientUploadAbort {
    fn clone(&self) -> Self {
        Self(AtomicBool::new(self.0.load(Ordering::Acquire)))
    }
}

impl ProvenClientUploadAbort {
    pub(crate) fn record(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub(crate) fn observed(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// What ended a dispatch whose `send_request` failed before the backend
/// response head (issue #6776).
///
/// Every HTTP/1.1 and HTTP/2 dispatcher (the direct HTTP/1.1 and HTTP/2 pools,
/// reqwest, sidecar mesh-mTLS, HBONE, and Unix sockets) hands the client body
/// to a hyper client. When the gateway ends that body with an error, hyper
/// ends the backend exchange itself: an HTTP/1.1 client fails it with the
/// body's error, and an HTTP/2 client resets the backend stream and fails the
/// response wait with that locally initiated reset. Without provenance, every
/// such failure reads as a backend fault, so a client that abandoned its
/// upload was charged to the selected target's circuit breaker and passive
/// health.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreHeaderSendTermination {
    /// Not proven to be the gateway ending the upload, or the gateway ended it
    /// for a cause the dispatcher cannot name. The transport's own
    /// classification stands, so a backend reset, `CANCEL`, `NO_ERROR`, or
    /// protocol failure is still a backend failure.
    Transport,
    /// The client went away mid-upload ([`ClientUploadFault::Disconnected`])
    /// and the gateway relayed that failure: a client-closed request.
    ClientAbort,
    /// The client's upload failed without proof that the client left: it was
    /// malformed or incomplete (an early EOF from a half-closed client, a
    /// missing `END_STREAM`), or no typed fault was recorded. A response is
    /// still deliverable: a bad request, never a client-closed request.
    MalformedUpload,
    /// The gateway-owned pump's backend write watermark ended the upload: the
    /// backend stopped taking it.
    BackendWriteTimeout,
    /// The admitted stream's authorization lifetime ended the upload.
    AuthorizationExpired,
}

/// Attribute a pre-response-head `send_request` failure (issue #6776) from the
/// same typed upload terminals the direct-H2 early-response refusal reads
/// (issue #6314, [`early_response_upload_refusal_error_class`]).
///
/// * `gateway_ended_upload`: the transport error is typed proof that the
///   gateway's request body ended the exchange
///   ([`hyper_send_error_ended_by_gateway_upload`]). Without it nothing below
///   is consulted: whatever the upload was doing, the backend failed first.
/// * `authorization_ended`: the admitted stream's authorization latch is
///   recorded (by the pump, the adapter, or the caller's recheck).
/// * `client_body_streamed`: the transport read a streaming client body, not
///   the collected replayable one, so a client failure could reach it.
/// * `upload_pumped` / `pump_outcome`: whether a gateway-owned pump fed the
///   adapter, and that pump's joined terminal.
/// * `client_fault`: the typed [`ClientUploadFault`] recorded where the
///   client body was read (the pump's terminal, or the unpumped upload's
///   [`UnpumpedUploadWait`]).
///
/// A pump's `SourceError` terminal is the only client proof on a pumped
/// upload. Without a pump, the transport's own body reads the client directly
/// and no authorization timer is armed (that installs a pump), so once the
/// caller has ruled out its size refusal and hyper's pipe write timeout the
/// only way that body can fail before the response head is the client's own
/// stream failing. Only a recorded [`ClientUploadFault::Disconnected`] makes
/// that a client-closed request.
pub(crate) const fn pre_header_send_termination(
    gateway_ended_upload: bool,
    authorization_ended: bool,
    client_body_streamed: bool,
    upload_pumped: bool,
    pump_outcome: Option<UploadPumpOutcome>,
    client_fault: Option<ClientUploadFault>,
) -> PreHeaderSendTermination {
    if !gateway_ended_upload {
        return PreHeaderSendTermination::Transport;
    }
    if authorization_ended || matches!(pump_outcome, Some(UploadPumpOutcome::AuthorizationExpired))
    {
        return PreHeaderSendTermination::AuthorizationExpired;
    }
    if matches!(pump_outcome, Some(UploadPumpOutcome::WriteTimeout)) {
        return PreHeaderSendTermination::BackendWriteTimeout;
    }
    let client_source_failed = if upload_pumped {
        matches!(pump_outcome, Some(UploadPumpOutcome::SourceError))
    } else {
        true
    };
    if !client_body_streamed || !client_source_failed {
        return PreHeaderSendTermination::Transport;
    }
    if matches!(client_fault, Some(ClientUploadFault::Disconnected)) {
        PreHeaderSendTermination::ClientAbort
    } else {
        PreHeaderSendTermination::MalformedUpload
    }
}

/// Whether a hyper `send_request` failure is the gateway's own request body
/// ending the exchange rather than the backend failing it (issue #6776).
///
/// Typed, and allocation-free:
///
/// * HTTP/1.1 (the direct pool, reqwest, HBONE's inner client, the Unix-socket
///   pool): hyper fails the exchange with a user body error that carries the
///   body's error as its source, and only when polling the request body
///   failed. No other user error on the client path carries a source. A body
///   that ended short of its declared length is excluded; it is not a failure
///   of the body stream.
/// * HTTP/2 (the direct pool, native gRPC, reqwest, sidecar mesh-mTLS, the
///   Unix h2c transport): hyper resets the backend stream when the body fails,
///   and h2 records that reset as user-initiated, so the response wait fails
///   with a reset that is neither received from the backend (`is_remote`) nor
///   raised by h2 because the backend broke the protocol (`is_library`).
///   Whichever side reset the stream first owns it: a backend reset that
///   arrived first stays remote.
///
/// A backend close, a reset or `GOAWAY` the backend sent, a hyper-cancelled
/// dispatch, and an I/O failure are all `false`.
pub(crate) fn hyper_send_error_ended_by_gateway_upload(err: &hyper::Error) -> bool {
    if err.is_user() {
        return !err.is_body_write_aborted() && std::error::Error::source(err).is_some();
    }
    let mut current = std::error::Error::source(err);
    while let Some(node) = current {
        if let Some(h2_err) = node.downcast_ref::<h2::Error>() {
            return h2_err.is_reset() && !h2_err.is_remote() && !h2_err.is_library();
        }
        current = node.source();
    }
    false
}

/// How far the error-chain walks below follow `source()`. A real chain is a
/// handful of nodes; the bound only keeps a cyclic one from looping.
const ERROR_CHAIN_WALK_LIMIT: usize = 16;

/// [`hyper_send_error_ended_by_gateway_upload`] for a transport that wraps
/// hyper's error (reqwest). The OUTERMOST hyper error in the chain is the
/// exchange's own; one further in may be the client body's, carried as the
/// source of the user body error.
pub(crate) fn wrapped_send_error_ended_by_gateway_upload(
    err: &(dyn std::error::Error + 'static),
) -> bool {
    let mut current = Some(err);
    for _ in 0..ERROR_CHAIN_WALK_LIMIT {
        let Some(node) = current else {
            return false;
        };
        if let Some(hyper_err) = node.downcast_ref::<hyper::Error>() {
            return hyper_send_error_ended_by_gateway_upload(hyper_err);
        }
        current = node.source();
    }
    false
}

/// Whether a failed read of the backend's RESPONSE body names the backend as
/// its cause, for an exchange whose client upload also failed.
///
/// A backend may answer before it has read the whole upload. When the client
/// then abandons that upload, hyper ends the exchange the same way it does
/// before the response head, and the response body still being read fails with
/// it: over HTTP/1.1 with a bare "connection error" that carries no cause,
/// over HTTP/2 with the gateway's own locally initiated reset. Anything typed
/// as the backend's (an I/O failure, a truncated or malformed message, a
/// timeout, a reset or `GOAWAY` it sent or provoked) stays the backend's. An
/// error chain longer than the walk is left with the backend too.
pub(crate) fn response_read_error_names_the_backend(
    err: &(dyn std::error::Error + 'static),
) -> bool {
    let mut current = Some(err);
    for _ in 0..ERROR_CHAIN_WALK_LIMIT {
        let Some(node) = current else {
            return false;
        };
        if node.downcast_ref::<std::io::Error>().is_some() {
            return true;
        }
        if let Some(h2_err) = node.downcast_ref::<h2::Error>() {
            return !h2_err.is_reset() || h2_err.is_remote() || h2_err.is_library();
        }
        if let Some(hyper_err) = node.downcast_ref::<hyper::Error>()
            && (hyper_err.is_incomplete_message() || hyper_err.is_timeout() || hyper_err.is_parse())
        {
            return true;
        }
        current = node.source();
    }
    true
}

/// Transport-side error for a non-clean pump terminal.
///
/// Write-timeout uses a typed `io::ErrorKind::TimedOut` so the existing
/// `classify_body_error` / `classify_reqwest_error` walks map it to
/// `ReadWriteTimeout` without a second string heuristic. An H2 cancellation
/// retains a typed CANCEL for hyper's backend writer. Other terminals keep
/// the redacted literal.
fn pump_terminal_error(terminal: u8) -> BoxError {
    if terminal == PUMP_SOURCE_RESET || terminal == PUMP_SOURCE_RESET_DISCONNECTED {
        return Box::new(h2::Error::from(h2::Reason::CANCEL));
    }
    let outcome = code_outcome(terminal).unwrap_or(UploadPumpOutcome::ConsumerGone);
    let message = upload_pump_error_message(outcome);
    if outcome == UploadPumpOutcome::WriteTimeout {
        Box::new(std::io::Error::new(std::io::ErrorKind::TimedOut, message))
    } else {
        message.into()
    }
}

/// Records that the transport released the body it was fed, so a pump can
/// never outlive that body.
///
/// Dropping [`UploadPumpSource`] drops the bridge receiver, and the pump
/// observes the closed bridge on its very next poll: `sender.reserve()` fails
/// while it waits for capacity, and a dedicated `sender.closed()` arm fires
/// while it waits on the client body (see `run_upload_pump`). The pump then
/// publishes its own terminal and drops the client body — whichever task is
/// driving it, and however the transport's own connection task is parked. A
/// direct source has no bridge; its `Drop` tells the watcher the same thing
/// through [`DirectUploadProgress::consumer_left`].
///
/// The terminal is ALSO recorded here, before the receiver drops, for the
/// pump to read when it sees the closed bridge: releasing the transport body
/// IS the "consumer went away" outcome. `RUNNING` is the only state it may
/// overwrite, so a pump that already settled keeps its own outcome — a pump
/// that has published a terminal has, by construction, already dropped the
/// client body and the bridge sender, and the only work it can still be doing
/// is the post-EOS send-queue drain watch (issue #4411), which is
/// self-bounding: it ends on a drained queue, an unanswerable socket, a
/// cancellation, or the write watermark.
///
/// The state check alone is not enough: hyper's HTTP/1 length-delimited
/// encoder ends the message on its OWN eof — the moment the last declared byte
/// is written — and drops the body without polling it for the trailing end of
/// stream. That drop can land before the pump has read the client's end of
/// stream and published `Completed`, so [`UploadPumpSource`]'s `Drop`
/// suppresses this marker when every byte the client declared has already
/// crossed the bridge: such a transport is done consuming, not gone.
/// Shared lock-free control state for one upload pump, consolidating the
/// terminal state, cancellation, write-watermark arming, and post-EOS drain
/// disarm signals into a single allocation (replacing separate `oneshot`
/// channels and `Arc<AtomicU8>`).
struct PumpShared {
    terminal: AtomicU8,
    cancelled: AtomicBool,
    cancel_wake: tokio::sync::Notify,
    write_armed: AtomicBool,
    write_armed_wake: tokio::sync::Notify,
    post_eos_drain_disarmed: AtomicBool,
    post_eos_drain_wake: tokio::sync::Notify,
    primed: AtomicBool,
    /// True while the pump holds bridge capacity (the transport has taken
    /// every frame relayed so far) and is waiting for the CLIENT's next body
    /// frame. A response-header bound that fires in this state fired on a
    /// client that has not finished its own upload, not on the backend.
    awaiting_client: AtomicBool,
    /// True when the transport's latest poll of [`UploadPumpSource`] found no
    /// frame: the transport is waiting on the upload rather than holding a
    /// chunk it cannot yet send (hyper's HTTP/2 pipe takes a frame before it
    /// reserves backend flow-control capacity). Kept after the source drops.
    transport_waiting: AtomicBool,
    /// Set once by [`UploadPumpSource`]'s `Drop` when the transport released
    /// a body after taking every declared byte but while it was still waiting
    /// on the client for the end of the stream (its latest poll found nothing
    /// and the pump was parked on the client). That release reads as
    /// completion for the pump's own lifecycle (issue #4411), so the client
    /// stall it interrupted is kept here for
    /// [`UploadPumpJoin::client_upload_stalled`]: an HTTP/2 client can send
    /// exactly its `Content-Length` and withhold `END_STREAM`.
    released_awaiting_client: AtomicBool,
    /// See [`RequestUploadFault`].
    request_fault: Option<RequestUploadFault>,
}

impl PumpShared {
    fn new() -> Self {
        Self {
            terminal: AtomicU8::new(PUMP_RUNNING),
            cancelled: AtomicBool::new(false),
            cancel_wake: tokio::sync::Notify::new(),
            write_armed: AtomicBool::new(false),
            write_armed_wake: tokio::sync::Notify::new(),
            post_eos_drain_disarmed: AtomicBool::new(false),
            post_eos_drain_wake: tokio::sync::Notify::new(),
            primed: AtomicBool::new(false),
            awaiting_client: AtomicBool::new(false),
            transport_waiting: AtomicBool::new(false),
            released_awaiting_client: AtomicBool::new(false),
            request_fault: RequestUploadFault::current(),
        }
    }

    #[inline]
    fn terminal_code(&self) -> u8 {
        self.terminal.load(Ordering::Acquire)
    }

    #[inline]
    fn set_flag(flag: &AtomicBool, wake: &tokio::sync::Notify) {
        if !flag.swap(true, Ordering::AcqRel) {
            wake.notify_waiters();
        }
    }

    async fn wait_flag(flag: &AtomicBool, wake: &tokio::sync::Notify) {
        if flag.load(Ordering::Acquire) {
            return;
        }
        loop {
            let notified = wake.notified();
            tokio::pin!(notified);
            // Register with `Notify` before re-checking the flag so a
            // concurrent `swap(true, AcqRel)` + `notify_waiters()` cannot be
            // missed.
            notified.as_mut().enable();
            if flag.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    #[inline]
    fn cancel(&self) {
        Self::set_flag(&self.cancelled, &self.cancel_wake);
    }

    #[inline]
    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    async fn wait_cancelled(&self) {
        Self::wait_flag(&self.cancelled, &self.cancel_wake).await;
    }

    #[inline]
    fn arm_write(&self) {
        Self::set_flag(&self.write_armed, &self.write_armed_wake);
    }

    #[inline]
    fn is_write_armed(&self) -> bool {
        self.write_armed.load(Ordering::Acquire)
    }

    async fn wait_write_armed(&self) {
        Self::wait_flag(&self.write_armed, &self.write_armed_wake).await;
    }

    #[inline]
    fn disarm_post_eos_drain(&self) {
        Self::set_flag(&self.post_eos_drain_disarmed, &self.post_eos_drain_wake);
    }

    #[inline]
    fn is_post_eos_drain_disarmed(&self) -> bool {
        self.post_eos_drain_disarmed.load(Ordering::Acquire)
    }

    async fn wait_post_eos_drain_disarmed(&self) {
        Self::wait_flag(&self.post_eos_drain_disarmed, &self.post_eos_drain_wake).await;
    }
}

struct ReleasePumpOnDrop {
    shared: Arc<PumpShared>,
    /// Set by [`UploadPumpSource`]'s `Drop` when the transport released the
    /// body only after taking every declared byte.
    suppressed: bool,
}

impl Drop for ReleasePumpOnDrop {
    fn drop(&mut self) {
        if self.suppressed {
            return;
        }
        let _ = self.shared.terminal.compare_exchange(
            PUMP_RUNNING,
            PUMP_CONSUMER_GONE,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
}

/// Where the transport-side body takes its frames from.
enum UploadFrames {
    /// Relayed by the pump over the bridge channel: a streaming client body
    /// the gateway must keep owning and polling.
    Bridged(tokio::sync::mpsc::Receiver<BridgedFrame>),
    /// A fully buffered upload, sliced on demand and handed over synchronously
    /// (issue #5505). Nothing is relayed: the transport takes refcounted
    /// slices of the collected buffer straight from this body, and reports
    /// each take to the watcher through `progress`.
    Direct {
        frames: BufferedUploadFrames,
        progress: Arc<DirectUploadProgress>,
    },
}

/// One client frame relayed over the bridge.
///
/// `last` is the client body's own `is_end_stream()` observed right after the
/// pump read `frame`, or that `frame` is the trailer section, which nothing can
/// follow. It lets the transport side report a clean end of stream as soon as
/// it takes that frame, so an HTTP/2 transport sets `END_STREAM` on the final
/// DATA frame instead of following it with an empty one (issue #5588).
struct BridgedFrame {
    frame: Frame<Bytes>,
    last: bool,
}

/// Transport-side half of the pump: an `http_body`-shaped view over the bridge
/// channel — or over the buffered upload itself — installed inside the
/// gateway's own request-body adapters.
pub struct UploadPumpSource {
    frames: UploadFrames,
    shared: Arc<PumpShared>,
    /// Held only for its `Drop`.
    _release: ReleasePumpOnDrop,
    /// Size hint snapshotted from the client body before it moved into the
    /// pump, so `Content-Length` framing survives the bridge unchanged.
    initial_hint: http_body::SizeHint,
    /// Arms `backend_write_timeout_ms` on the FIRST transport poll (issue
    /// #4074). True only for a pump whose write watermark is consumer-armed;
    /// the native-gRPC deferred pump arms through `UploadPumpJoin`, and a pump
    /// with no write bound leaves this false.
    arm_write_on_poll: bool,
    delivered: u64,
    ended: bool,
    reported_error: bool,
}

impl Drop for UploadPumpSource {
    fn drop(&mut self) {
        // A transport that releases the body only after taking every byte the
        // client declared has finished consuming it, not abandoned it: hyper's
        // HTTP/1 length-delimited encoder does exactly this without polling
        // for the trailing end of stream. The pump is then at most one
        // iteration from publishing `Completed` — and, for a live
        // `backend_write_timeout_ms`, it still owns the post-EOS send-queue
        // drain judgment (issue #4411). Marking the consumer gone here would
        // end that bound on precisely the uploads it exists for: the ones the
        // peer's kernel absorbed whole and never read. A body released early
        // — fewer bytes delivered than declared, or no declared length at all
        // — keeps the marker, exactly as before.
        let done = self.ended || self.initial_hint.exact() == Some(self.delivered);
        if done {
            self._release.suppressed = true;
            // Every declared byte was taken, but the transport had asked for
            // more (the end of the stream) and the pump was parked on the
            // client for it: keep that client stall visible to a
            // response-header bound whose timer released this body before the
            // dispatcher read the evidence. A transport
            // that stops at the declared length (hyper's HTTP/1 encoder) last
            // took a frame, so `transport_waiting` is false and nothing is
            // recorded.
            if !self.ended
                && self.shared.transport_waiting.load(Ordering::Acquire)
                && self.shared.awaiting_client.load(Ordering::Acquire)
            {
                self.shared
                    .released_awaiting_client
                    .store(true, Ordering::Release);
            }
            // Tell the pump WHY its bridge is about to close, so a closed
            // channel reads as completion rather than as a consumer that went
            // away. `RUNNING` only: a pump that already settled keeps its own
            // outcome, and the pump overwrites this marker with its terminal.
            let _ = self.shared.terminal.compare_exchange(
                PUMP_RUNNING,
                PUMP_CONSUMER_DONE,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
        // If the transport dropped this body without ever taking a single poll,
        // `arm_write` will never fire; disarm any primed post-EOS wait so the
        // pump settles immediately instead of parking on `wait_write_armed`.
        if self.arm_write_on_poll {
            self.shared.disarm_post_eos_drain();
        }
        // A direct source has no bridge whose close the watcher could observe,
        // so the release is reported to it explicitly, with the same verdict.
        if let UploadFrames::Direct { progress, .. } = &self.frames {
            progress.consumer_left(done);
        }
    }
}

impl UploadPumpSource {
    /// Poll one bridged frame.
    ///
    /// Terminal contract (issue #4074, finding L1). This body is **fused after
    /// a terminal**: a non-clean pump outcome is reported as `Some(Err(_))`
    /// exactly ONCE, and every subsequent poll returns `Ready(None)`. Repeating
    /// the error would spin a consumer that polls past an error, and every
    /// transport that matters stops at the first one (hyper's HTTP/1 dispatcher
    /// aborts the connection; `PipeToSendStream` sends `RST_STREAM`).
    ///
    /// The fuse is deliberately NOT a clean end of stream in the eyes of the
    /// framing layer: [`is_end_stream`](Self::is_end_stream) stays `false` and
    /// [`size_hint`](Self::size_hint) keeps advertising the residual bytes that
    /// never crossed the bridge, so a truncated upload can never present itself
    /// as a complete one to a consumer that inspects the body's end state.
    pub(crate) fn poll_frame(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        // Evidence for `UploadPumpJoin::client_upload_stalled`: a transport
        // whose last poll found nothing is waiting on the upload, not holding
        // unsent data of its own. Cleared BEFORE the poll: dequeuing a frame
        // frees bridge capacity, so the pump can be back on the client while
        // this poll is still returning that frame, and a stale `true` must not
        // be visible in that window.
        //
        // This source is the only writer, so a relaxed load reads its own last
        // store, and a store happens only when the value changes: a poll that
        // finds a frame ready after one that also did writes nothing to the
        // cache line the pump task reads every iteration.
        let waiting = &self.shared.transport_waiting;
        if waiting.load(Ordering::Relaxed) {
            waiting.store(false, Ordering::Release);
        }
        let polled = self.poll_bridged_frame(cx);
        if polled.is_pending() {
            self.shared.transport_waiting.store(true, Ordering::Release);
        }
        polled
    }

    fn poll_bridged_frame(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        // The first transport poll is the first proof that a transport is
        // consuming THIS body: the connection exists and the request head is
        // written. Arming here — rather than at spawn — is what keeps DNS /
        // TCP / TLS connection acquisition off a per-direction write policy
        // (issue #4074).
        if self.arm_write_on_poll {
            self.arm_write_on_poll = false;
            self.shared.arm_write();
        }
        // Every poll of a direct source — including one that finds nothing
        // left — is proof the transport is consuming it right now, which is
        // what the write watermark measures idleness from.
        if let UploadFrames::Direct { progress, .. } = &self.frames {
            progress.polled();
        }
        if self.ended || self.reported_error {
            return Poll::Ready(None);
        }
        // A non-clean terminal is checked BEFORE the queue: a frame the pump
        // read from the client before the deadline but has not yet handed to
        // the transport is discarded rather than forwarded afterwards.
        let terminal = self.shared.terminal_code();
        if let Some(outcome) = code_outcome(terminal)
            && outcome != UploadPumpOutcome::Completed
        {
            self.reported_error = true;
            return Poll::Ready(Some(Err(pump_terminal_error(terminal))));
        }
        match &mut self.frames {
            UploadFrames::Direct { frames, progress } => match frames.next_frame() {
                Some(frame) => {
                    if let Some(data) = frame.data_ref() {
                        self.delivered = self.delivered.saturating_add(data.len() as u64);
                    }
                    if frames.is_end_stream() {
                        progress.consumer_took_last_frame();
                    }
                    Poll::Ready(Some(Ok(frame)))
                }
                None => {
                    self.ended = true;
                    progress.consumer_took_last_frame();
                    Poll::Ready(None)
                }
            },
            UploadFrames::Bridged(receiver) => match receiver.poll_recv(cx) {
                Poll::Ready(Some(BridgedFrame { frame, last })) => {
                    if let Some(data) = frame.data_ref() {
                        self.delivered = self.delivered.saturating_add(data.len() as u64);
                    }
                    // The client body ended cleanly with this frame, so taking
                    // it is the clean end of the upload: nothing of the client
                    // body remains unrelayed. Report it now, exactly as a
                    // direct source does once its last frame is taken.
                    if last {
                        self.ended = true;
                    }
                    Poll::Ready(Some(Ok(frame)))
                }
                Poll::Ready(None) => {
                    // The pump publishes its terminal state before dropping the
                    // sender, so a closed channel always has an authoritative
                    // outcome to read. An absent one means the pump future was
                    // dropped mid-flight without reaching a terminal; fail
                    // closed with an error so the backend resets the stream
                    // instead of accepting a truncated upload as complete.
                    let terminal = self.shared.terminal_code();
                    match code_outcome(terminal) {
                        Some(UploadPumpOutcome::Completed) => {
                            self.ended = true;
                            Poll::Ready(None)
                        }
                        Some(_) => {
                            self.reported_error = true;
                            Poll::Ready(Some(Err(pump_terminal_error(terminal))))
                        }
                        None => {
                            self.reported_error = true;
                            Poll::Ready(Some(Err(pump_terminal_error(PUMP_CONSUMER_GONE))))
                        }
                    }
                }
                Poll::Pending => Poll::Pending,
            },
        }
    }

    /// `true` only after a CLEAN end of stream.
    ///
    /// A pump that ended on a non-clean terminal stays `false` forever, even
    /// once [`poll_frame`](Self::poll_frame) has fused: the upload did not
    /// complete, and saying otherwise would let a backend treat a truncated
    /// request as a whole one.
    ///
    /// A direct source is also at its end once the transport has taken its
    /// last frame — nothing of the upload remains unhanded — so an HTTP/2
    /// transport can flag `END_STREAM` on that DATA frame instead of sending
    /// an empty one, exactly as it did for the reusable `Bytes` body before
    /// the watermark was installed on buffered uploads. A bridged source gets
    /// there the same way once it takes the frame the client body ended on
    /// ([`BridgedFrame::last`], which sets `ended`).
    pub(crate) fn is_end_stream(&self) -> bool {
        self.ended
            || match &self.frames {
                UploadFrames::Direct { frames, .. } => frames.is_end_stream(),
                UploadFrames::Bridged(_) => false,
            }
    }

    /// The client body's own hint, less what has already crossed the bridge.
    ///
    /// Hyper derives request framing (and, on HTTP/1.1, `Content-Length` vs
    /// chunked) from this, so the bridge must not degrade a known length into
    /// an unknown one.
    ///
    /// After a non-clean terminal the residual is deliberately NOT collapsed to
    /// zero: the remaining bytes were never handed over, and reporting them as
    /// delivered would describe a truncated upload as a complete one.
    pub(crate) fn size_hint(&self) -> http_body::SizeHint {
        let mut hint = http_body::SizeHint::new();
        hint.set_lower(self.initial_hint.lower().saturating_sub(self.delivered));
        if let Some(upper) = self.initial_hint.upper() {
            hint.set_upper(upper.saturating_sub(self.delivered));
        }
        hint
    }
}

/// The pump future, boxed once at install and polled to completion by exactly
/// one task at a time.
type PumpFuture = Pin<Box<dyn Future<Output = UploadPumpOutcome> + Send + 'static>>;

/// Which task is polling one pump (issue #5505). See the module docs, "Who
/// polls the pump".
enum PumpDriver {
    /// Polled from the dispatcher's task by
    /// [`UploadPumpJoin::backend_write_watermark_expired`] and
    /// [`UploadPumpJoin::join`] / [`UploadPumpJoin::cancel_and_join`]. No task
    /// exists for it yet.
    Inline(PumpFuture),
    /// Running on its own task; its outcome arrives over this channel.
    Detached(tokio::sync::oneshot::Receiver<UploadPumpOutcome>),
    /// Reached a terminal; retained until the join point reads it.
    Finished(UploadPumpOutcome),
    /// The join point has already reported the outcome.
    Consumed,
}

/// Dispatcher-side half of the pump: the join point.
pub(crate) struct UploadPumpJoin {
    /// True when the DISPATCHER owns arming the write watermark (native gRPC),
    /// false for consumer-armed or write-unbounded pumps.
    dispatcher_arms_write: bool,
    driver: PumpDriver,
    /// [`backend_write_watermark_expired`](UploadPumpJoin::backend_write_watermark_expired)
    /// fires exactly once per pump; afterwards it is "never".
    write_timeout_reported: bool,
    /// Shared with the pump and with [`UploadPumpSource`]'s release guard.
    shared: Arc<PumpShared>,
    /// Where the dispatcher publishes the backend socket this upload is being
    /// written to, so the pump can bound the POST-EOS send-queue drain
    /// (issue #4411). Empty for a transport that cannot expose a socket, which
    /// leaves that bound disarmed.
    socket: BackendSocketSlot,
    cancel_on_drop: bool,
}

impl UploadPumpJoin {
    /// Start a deliberately deferred backend-write watermark.
    ///
    /// Native gRPC must install its pump before pool acquisition when an
    /// authorization lifetime owns the client upload, but connection
    /// acquisition is not backend-body writing. Its dispatcher calls this
    /// after `get_sender()` and immediately before `send_request()`, so a slow
    /// dial cannot be misreported as `ReadWriteTimeout`.
    pub(crate) fn arm_write_watermark(&mut self) {
        if self.dispatcher_arms_write {
            self.dispatcher_arms_write = false;
            self.shared.arm_write();
        }
    }

    /// Disarm the post-EOS send-queue drain watch once the dispatcher's
    /// response-header wait has finished (no observer remains for post-EOS
    /// `WriteTimeout`).
    ///
    /// Does NOT cancel an upload that is still streaming frames (full-duplex
    /// HTTP/1.1 or HTTP/2): it only stops `settle_after_terminal` from
    /// sleeping 100ms to probe `SIOCOUTQ` after the response head has already
    /// arrived, allowing an already-completed inline pump to settle in place
    /// instead of spawning a detached task.
    pub(crate) fn disarm_post_eos_drain(&self) {
        self.shared.disarm_post_eos_drain();
    }

    /// Whether the client, not the backend, is holding this upload open: the
    /// pump is still running (or its transport has just been dropped), the
    /// transport has taken every frame relayed so far and its latest poll
    /// found nothing more, and the pump is parked on the client's next body
    /// frame.
    ///
    /// Read it when a pre-response-header bound fires and BEFORE cancelling
    /// the pump. `true` means the client stopped (or is still slowly) sending
    /// a body it declared, so the expiry must not be charged to the backend:
    /// a backend that waits for the complete request before answering is
    /// healthy. `false` for a completed upload, one the transport has stopped
    /// consuming (that is the backend's write stall), and every terminal.
    pub(crate) fn client_upload_stalled(&self) -> bool {
        // `PUMP_CONSUMER_GONE` too: the bound's timer can drop the send future
        // (and the transport the body) before the dispatcher reads this, and
        // the pump was still parked on the client when that happened.
        let terminal = self.shared.terminal_code();
        (matches!(terminal, PUMP_RUNNING | PUMP_CONSUMER_GONE)
            && self.shared.awaiting_client.load(Ordering::Acquire)
            && self.shared.transport_waiting.load(Ordering::Acquire))
            // The transport took every declared byte and was released while
            // still waiting on the client for the end of the stream; the pump
            // then settles as `Completed` (see `released_awaiting_client`).
            || (matches!(
                terminal,
                PUMP_RUNNING | PUMP_CONSUMER_DONE | PUMP_COMPLETED
            ) && self
                .shared
                .released_awaiting_client
                .load(Ordering::Acquire))
    }

    /// Poll an inline pump once before handing the request to a backend
    /// transport so any already-buffered client body frame enters the bounded
    /// bridge channel before the transport serializes the request head.
    ///
    /// When the first frame (for example a complete 10 KiB POST body) is
    /// already buffered in `Incoming`, hyper's HTTP/1.1 `writev` or HTTP/2
    /// encoder can then coalesce request headers and body into a single TLS
    /// record and write syscall instead of flushing the headers alone and
    /// taking a cross-task wakeup for the body. Safe under issue #4074 because
    /// the write watermark is not armed until the transport polls the body.
    pub(crate) fn prime_inline(&mut self) {
        self.shared.primed.store(true, Ordering::Release);
        let _ = self.settle_inline();
    }

    /// Publish the backend socket this upload is being written to, so
    /// `backend_write_timeout_ms` also bounds the post-EOS drain of the local
    /// send queue (issue #4411).
    ///
    /// Call immediately before `send_request` — strictly before any body frame
    /// can cross the bridge — so the pump either observes the socket for the
    /// whole drain or observes none at all. Write-once: a replayed attempt
    /// installs a fresh pump, so a second binding on the same pump is ignored
    /// rather than silently re-pointing a live watch at another connection.
    ///
    /// `None` is the ordinary case for a transport whose socket the gateway
    /// does not own (HBONE's tunnelled inner client): the drain bound stays
    /// disarmed and `backend_read_timeout_ms` governs, as before. The bundled
    /// HTTP client reaches the same slot from the other side — see
    /// [`backend_socket_slot`](Self::backend_socket_slot).
    pub(crate) fn bind_backend_socket(&mut self, socket: Option<Arc<BackendSocketHandle>>) {
        if let Some(socket) = socket {
            let _ = self.socket.set(socket);
        }
    }

    /// The same write-once slot, for a dispatcher that cannot hand over a
    /// socket itself and must let the transport publish one (issue #4411).
    ///
    /// The bundled HTTP client never gives the gateway its `TcpStream`; its
    /// connector reports a newly dialed socket through the vendored
    /// connection-admission hook instead. `await_upload_write_watermark_first`
    /// arms this slot as a task-local around the dispatch future so that hook
    /// has somewhere to publish. Write-once semantics are unchanged: a
    /// dispatcher that also calls [`bind_backend_socket`](Self::bind_backend_socket)
    /// wins, and a second dial in the same scope is ignored.
    pub(crate) fn backend_socket_slot(&self) -> BackendSocketSlot {
        Arc::clone(&self.socket)
    }

    /// Ask the pump to stop if this handle is dropped without an explicit
    /// join.
    ///
    /// Used by dispatchers whose upload lifecycle is scoped to the handler
    /// (direct-H2): every residual early return then still releases the inbound
    /// client body promptly, even where an `.await` join is not reachable.
    /// Dispatchers whose upload legitimately outlives the handler — the
    /// streaming-response transports, where the transport owns the body and
    /// releasing the [`UploadPumpSource`] ends the pump — must NOT arm this.
    #[must_use]
    pub(crate) fn cancel_on_drop(mut self) -> Self {
        self.cancel_on_drop = true;
        self
    }

    /// Signal cancellation without waiting.
    pub(crate) fn cancel(&mut self) {
        self.shared.cancel();
    }

    /// Wait for the pump to finish on its own, without cancelling it.
    ///
    /// Same guarantee as [`cancel_and_join`](Self::cancel_and_join) once it
    /// resolves; used where the terminal is expected to come from the pump's
    /// own absolute authorization bound rather than from the dispatcher.
    #[allow(dead_code)]
    pub(crate) async fn join(mut self) -> Option<UploadPumpOutcome> {
        // Release cancel-on-drop so dropping this handle after joining does
        // not emit a late cancellation.
        self.cancel_on_drop = false;
        self.await_outcome().await
    }

    /// Cancel the pump and wait for it to finish.
    ///
    /// Resolves only after the pump has published its terminal state, which it
    /// does *after* dropping the client body — so once this returns, the
    /// gateway provably owns and polls no part of the inbound upload. Every
    /// wait inside the pump sits in a `select!` with the cancellation arm, so
    /// this join is bounded by the pump's own scheduling, not by the backend's
    /// flow-control window. An inline pump is finished right here, on the
    /// caller's task; a detached one is joined over its channel.
    pub(crate) async fn cancel_and_join(mut self) -> Option<UploadPumpOutcome> {
        self.cancel();
        self.await_outcome().await
    }

    /// [`cancel_and_join`](Self::cancel_and_join), also reporting the typed
    /// [`ClientUploadFault`] the pump recorded when its terminal is the
    /// client's own source failure (issue #6776). The pump publishes that
    /// terminal before it releases the bridge, and only a still-running
    /// terminal is ever overwritten, so the joined value is final.
    pub(crate) async fn cancel_and_join_with_client_fault(
        mut self,
    ) -> (Option<UploadPumpOutcome>, Option<ClientUploadFault>) {
        self.cancel();
        let outcome = self.await_outcome().await;
        (outcome, code_client_fault(self.shared.terminal_code()))
    }

    /// The terminal this pump has ALREADY published, and the
    /// [`ClientUploadFault`] it recorded, without waiting for one.
    ///
    /// Exact once the transport failed on the body this pump feeds: the pump
    /// publishes its terminal before it closes the bridge, the transport's
    /// error is read from that terminal, and only a still-running terminal is
    /// ever overwritten. `(None, None)` while the pump is still relaying.
    pub(crate) fn published_terminal(
        &self,
    ) -> (Option<UploadPumpOutcome>, Option<ClientUploadFault>) {
        let code = self.shared.terminal_code();
        (code_outcome(code), code_client_fault(code))
    }

    /// Resolve when — and only when — the pump ends on the backend write
    /// watermark (`backend_write_timeout_ms`, issue #4055).
    ///
    /// This exists because the pump's terminal reaches the backend transport
    /// only through the transport BODY, and every transport that matters is
    /// parked outside a body poll exactly when a backend stops reading: hyper's
    /// HTTP/2 pipe sits in `poll_capacity`, an HTTP/1.1 connection task sits on
    /// socket writability, and reqwest's connection task does either. A
    /// dispatcher that waits only on the response head would therefore run past
    /// the write watermark and end on whatever later bound happens to be
    /// configured. Racing this future against that wait is what makes the
    /// watermark client-visible at the watermark.
    ///
    /// For an inline pump this arm IS the pump's driver (issue #5505): every
    /// poll of it advances the relay, and the relay's own wakers — the client
    /// body, the bridge, the timers — wake the task that owns the `select!`.
    /// The watermark cannot arm before the transport's first body poll, and no
    /// transport takes that poll before its dispatcher enters this race, so
    /// nothing the pump enforces can fall due while no one is polling it.
    ///
    /// Cancel-safe, and non-consuming: the pump stays where it is, so a caller
    /// that loses this race can still [`cancel_and_join`] and read the typed
    /// terminal. Any other terminal — and a pump with no write bound at all —
    /// turns this into a future that stays pending forever, so a `select!` arm
    /// built on it cannot fire spuriously. It resolves only after the pump has
    /// published its terminal and dropped the client body.
    ///
    /// [`cancel_and_join`]: Self::cancel_and_join
    pub(crate) async fn backend_write_watermark_expired(&mut self) {
        if !self.write_timeout_reported
            && self.drive_to_terminal().await == Some(UploadPumpOutcome::WriteTimeout)
        {
            self.write_timeout_reported = true;
            return;
        }
        never().await
    }

    /// Hand an inline pump to its own task if the caller is about to stop
    /// polling it before it has resolved (issue #5505).
    ///
    /// Called by `await_upload_write_watermark_first` when its race ends, and
    /// by `Drop`. Whatever the pump is still doing — relaying frames because
    /// the backend answered before consuming the upload, parked on backend
    /// flow control, not yet having observed a bridge the transport just
    /// released, or watching the post-EOS send-queue drain (issue #4411) — it
    /// continues on its own task exactly as the always-spawned pump did, so a
    /// dispatcher that races the watermark again later (direct-H2's upload
    /// completion wait) or joins it still observes the same terminals. A pump
    /// that has already resolved is never spawned.
    ///
    /// "Already resolved" is judged by one more poll, not by the last one the
    /// race happened to make: the event that ends most pumps — the transport
    /// taking the last frame, or releasing the body — happens inside the
    /// dispatch future's own poll, and if that same poll also produced the
    /// response head the race ended before the pump could observe it. Polling
    /// it once here lets it publish `Completed` in place instead of paying a
    /// task to do so a moment later.
    pub(crate) fn detach_if_live(&mut self) {
        if self.settle_inline() {
            return;
        }
        self.detach(&drain_diagnostics::PUMP_DETACHED_LIVE);
    }

    /// Give an inline pump one poll, without a task, and record its terminal
    /// if that poll reaches it. `true` when it did.
    ///
    /// A pump that has just been told to cancel settles this way by
    /// construction: every wait in the relay is a `biased` `select!` whose
    /// first arm is the cancellation. A pump whose consumer has just finished
    /// with it or released it settles the same way; one still relaying, or
    /// parked on flow control, reports `Pending` and is detached instead.
    ///
    /// Polled through a no-op waker on purpose: if the pump does settle, no
    /// wake is owed to anyone; if it does not, the task it is handed to
    /// re-registers every waker on its own first poll. Requires a runtime, as
    /// the relay's timers do; outside one the caller detaches instead, which
    /// knows how to drop the pump.
    fn settle_inline(&mut self) -> bool {
        if tokio::runtime::Handle::try_current().is_err() {
            return false;
        }
        let PumpDriver::Inline(pump) = &mut self.driver else {
            return false;
        };
        let mut cx = Context::from_waker(std::task::Waker::noop());
        match pump.as_mut().poll(&mut cx) {
            Poll::Ready(outcome) => {
                self.driver = PumpDriver::Finished(outcome);
                true
            }
            Poll::Pending => false,
        }
    }

    /// Which task is driving this pump right now: `Some(false)` inline on the
    /// dispatcher's, `Some(true)` on one of its own, `None` once it has
    /// reached its terminal. Reached through `crate::_test_support`.
    pub(crate) fn runs_on_own_task(&self) -> Option<bool> {
        match self.driver {
            PumpDriver::Inline(_) => Some(false),
            PumpDriver::Detached(_) => Some(true),
            PumpDriver::Finished(_) | PumpDriver::Consumed => None,
        }
    }

    /// Move an inline pump onto its own task. No-op for every other driver.
    fn detach(&mut self, counter: &drain_diagnostics::Counter) {
        if !matches!(self.driver, PumpDriver::Inline(_)) {
            return;
        }
        let PumpDriver::Inline(pump) = std::mem::replace(&mut self.driver, PumpDriver::Consumed)
        else {
            return;
        };
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();
                handle.spawn(async move {
                    let _ = finished_tx.send(pump.await);
                });
                self.driver = PumpDriver::Detached(finished_rx);
                drain_diagnostics::bump(counter);
            }
            Err(_) => {
                // No runtime can poll it: dropping the future drops the client
                // body and the bridge sender at once. Publish the terminal the
                // transport side will read, so the release is reported as a
                // cancellation rather than as an absent outcome.
                let _ = self.shared.terminal.compare_exchange(
                    PUMP_RUNNING,
                    outcome_code(UploadPumpOutcome::Cancelled),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                drop(pump);
                self.driver = PumpDriver::Finished(
                    code_outcome(self.shared.terminal_code())
                        .unwrap_or(UploadPumpOutcome::Cancelled),
                );
            }
        }
    }

    /// Drive the pump to its terminal on the caller's task (inline) or wait
    /// for its task to publish one (detached), and remember it.
    ///
    /// Non-consuming and cancel-safe: an inline pump dropped mid-poll keeps its
    /// state in `self.driver`; a detached pump's channel keeps its value.
    ///
    /// A detached task that published nothing (its `finished` sender dropped
    /// with it, which only a runtime shutdown can cause) falls back to the
    /// shared terminal, so the join point reports the last state the pump or
    /// the transport recorded rather than collapsing it into "no outcome".
    async fn drive_to_terminal(&mut self) -> Option<UploadPumpOutcome> {
        let outcome = match &mut self.driver {
            PumpDriver::Inline(pump) => Some(pump.as_mut().await),
            PumpDriver::Detached(finished) => match finished.await {
                Ok(outcome) => Some(outcome),
                Err(_) => code_outcome(self.shared.terminal_code()),
            },
            PumpDriver::Finished(outcome) => Some(*outcome),
            PumpDriver::Consumed => None,
        };
        self.driver = match outcome {
            Some(outcome) => PumpDriver::Finished(outcome),
            None => PumpDriver::Consumed,
        };
        outcome
    }

    /// The pump's terminal state, reported once.
    async fn await_outcome(&mut self) -> Option<UploadPumpOutcome> {
        let outcome = self.drive_to_terminal().await;
        self.driver = PumpDriver::Consumed;
        outcome
    }
}

impl Drop for UploadPumpJoin {
    fn drop(&mut self) {
        if self.cancel_on_drop {
            self.cancel();
        }
        // Once the join point is dropped, nobody can observe a post-EOS
        // send-queue stall timeout any longer. Disarming the post-EOS drain
        // watch here lets an already-completed inline pump settle in place
        // (and wakes any detached post-EOS watcher to exit) without cancelling
        // an upload that is still streaming frames.
        self.disarm_post_eos_drain();
        // An inline pump loses its only poller with this handle. One poll
        // finishes a pump that was just told to stop, or whose consumer is
        // already done with it; any other still gets a task so it observes
        // cancellation, its deadlines, the closed bridge, and end of stream,
        // and still releases the client body.
        self.detach_if_live();
    }
}

/// Move a client request body into a gateway-owned pump.
///
/// The caller must have established that the body is not already at end of
/// stream; an empty upload needs no pump and keeps the direct path.
///
/// Despite the name, a task is spawned here only for a pump that carries an
/// authorization `plan`; a watermark-only pump is driven inline by the
/// dispatcher's race until it finishes or that race ends first (issue #5505,
/// module docs).
///
/// Generic over the source body so the pump can be proven end to end against a
/// deliberately non-draining consumer in a unit test — `hyper::body::Incoming`
/// cannot be constructed outside a live connection.
///
/// `require_end_stream` is set for an HTTP/2 frontend upload only: its EOF must
/// be backed by the client's own END_STREAM (issue #6022).
pub(crate) fn spawn_upload_pump<B>(
    body: B,
    plan: Option<&RequestAuthLifetimePlan>,
    write_timeout_ms: u64,
    require_end_stream: bool,
) -> (UploadPumpSource, UploadPumpJoin)
where
    B: http_body::Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError> + Send,
{
    spawn_upload_pump_with_write_start(
        body,
        plan,
        write_timeout_ms,
        WriteWatermarkArm::Consumer,
        require_end_stream,
        true,
    )
}

/// Move a client request body into a gateway-owned upload pump that stays
/// inline at install even when an authorization plan is armed.
///
/// Used ONLY by `proxy_to_backend_direct_h1`, whose pre-dispatch phases
/// (`direct_h1_bounded_checkout`, `direct_h1_handoff_gate`) are already
/// bounded by the same absolute authorization deadline, whose send phase
/// drives the inline pump concurrently through
/// `await_upload_write_watermark_first_disarming_post_eos`, and which calls
/// `prime_inline()` immediately before handoff so hyper's `writev` coalesces
/// request headers and body into one write / TLS record. If the upload is
/// still live when the response head arrives (or if the handle drops while
/// streaming), `UploadPumpJoin` detaches it onto its own task as usual.
pub(crate) fn spawn_upload_pump_inline_for_direct_h1<B>(
    body: B,
    plan: Option<&RequestAuthLifetimePlan>,
    write_timeout_ms: u64,
    require_end_stream: bool,
) -> (UploadPumpSource, UploadPumpJoin)
where
    B: http_body::Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError> + Send,
{
    spawn_upload_pump_with_write_start(
        body,
        plan,
        write_timeout_ms,
        WriteWatermarkArm::Consumer,
        require_end_stream,
        false,
    )
}

/// Move a client request body into a pump whose authorization lifetime starts
/// immediately but whose backend-write watermark starts only when the
/// dispatcher explicitly arms it — rather than on the transport's first body
/// poll, which is the default (issue #4074).
///
/// This split is required by native gRPC: authorization must continue to own
/// and bound the frontend upload during pool acquisition, while
/// `backend_write_timeout_ms` must not count that connect phase as backend
/// write inactivity.
pub(crate) fn spawn_upload_pump_with_deferred_write<B>(
    body: B,
    plan: Option<&RequestAuthLifetimePlan>,
    write_timeout_ms: u64,
    require_end_stream: bool,
) -> (UploadPumpSource, UploadPumpJoin)
where
    B: http_body::Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError> + Send,
{
    spawn_upload_pump_with_write_start(
        body,
        plan,
        write_timeout_ms,
        WriteWatermarkArm::Dispatcher,
        require_end_stream,
        true,
    )
}

/// Who starts `backend_write_timeout_ms` for one pump (issue #4074).
///
/// Never "at spawn": the pump is installed before the transport has a
/// connection, so charging DNS / TCP / TLS acquisition to a write policy would
/// misclassify a slow dial as a post-wire `ReadWriteTimeout`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteWatermarkArm {
    /// The transport's FIRST poll of [`UploadPumpSource`] arms it. Used by
    /// every reqwest and pooled-hyper upload, whose dispatchers hold no
    /// "sender acquired" seam of their own.
    Consumer,
    /// The dispatcher arms it explicitly through
    /// [`UploadPumpJoin::arm_write_watermark`], after `get_sender()` and
    /// immediately before `send_request()`. Used by native gRPC.
    Dispatcher,
}

fn spawn_upload_pump_with_write_start<B>(
    body: B,
    plan: Option<&RequestAuthLifetimePlan>,
    write_timeout_ms: u64,
    arm: WriteWatermarkArm,
    require_end_stream: bool,
    detach_auth_at_install: bool,
) -> (UploadPumpSource, UploadPumpJoin)
where
    B: http_body::Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError> + Send,
{
    let initial_hint = http_body::Body::size_hint(&body);
    let (sender, receiver) = tokio::sync::mpsc::channel(UPLOAD_PUMP_CHANNEL_CAPACITY);
    let (mut controls, side) = PumpControls::new(write_timeout_ms, arm);
    let auth_armed = plan.is_some();
    let pump: PumpFuture = Box::pin(run_upload_pump(UploadPumpTask {
        body,
        require_end_stream,
        sender,
        plan: plan.cloned(),
        write_timeout_ms,
        shared: side.shared,
        socket: side.socket,
    }));
    let mut join = controls.join(pump);
    // An authorization lifetime is absolute and armed right now, and dispatchers
    // that do not bound pre-dispatch waits by the same deadline need the pump on
    // its own task from the start. A watermark-only pump (or `direct_h1`, which
    // bounds checkout and handoff with the same deadline and drives the pump
    // inline) stays inline until handoff completes.
    //
    // A pump with nothing to enforce at all is a plain relay: no watermark race
    // will ever drive it, so inline it would relay nothing. Production never
    // installs one (`UploadSource::install_pump` returns early), but the join
    // contract must not depend on that.
    if (auth_armed && detach_auth_at_install) || (!auth_armed && write_timeout_ms == 0) {
        join.detach(&drain_diagnostics::PUMP_DETACHED_AT_INSTALL);
    }
    (
        controls.source(UploadFrames::Bridged(receiver), initial_hint),
        join,
    )
}

/// The dispatcher- and transport-side ends of one pump's controls, built the
/// same way for the bridged relay and for the direct buffered watcher.
struct PumpControls {
    dispatcher_arms_write: bool,
    consumer_arms_write: bool,
    shared: Arc<PumpShared>,
    socket: BackendSocketSlot,
}

/// The pump's own ends of those controls, moved into its future.
struct PumpSideControls {
    shared: Arc<PumpShared>,
    socket: BackendSocketSlot,
}

impl PumpControls {
    fn new(write_timeout_ms: u64, arm: WriteWatermarkArm) -> (Self, PumpSideControls) {
        let (dispatcher_arms_write, consumer_arms_write) = if write_timeout_ms == 0 {
            (false, false)
        } else {
            match arm {
                WriteWatermarkArm::Dispatcher => (true, false),
                WriteWatermarkArm::Consumer => (false, true),
            }
        };
        let shared = Arc::new(PumpShared::new());
        // Filled by the dispatcher before `send_request` when the gateway owns
        // the backend socket (issue #4411); left empty otherwise.
        let socket: BackendSocketSlot = Arc::new(std::sync::OnceLock::new());
        (
            Self {
                dispatcher_arms_write,
                consumer_arms_write,
                shared: Arc::clone(&shared),
                socket: Arc::clone(&socket),
            },
            PumpSideControls { shared, socket },
        )
    }

    /// The join point, holding `pump` inline.
    fn join(&mut self, pump: PumpFuture) -> UploadPumpJoin {
        let dispatcher_arms_write = self.dispatcher_arms_write;
        self.dispatcher_arms_write = false;
        UploadPumpJoin {
            dispatcher_arms_write,
            driver: PumpDriver::Inline(pump),
            write_timeout_reported: false,
            shared: Arc::clone(&self.shared),
            socket: Arc::clone(&self.socket),
            cancel_on_drop: false,
        }
    }

    /// The transport-side body over `frames`.
    fn source(self, frames: UploadFrames, initial_hint: http_body::SizeHint) -> UploadPumpSource {
        UploadPumpSource {
            frames,
            shared: Arc::clone(&self.shared),
            _release: ReleasePumpOnDrop {
                shared: self.shared,
                suppressed: false,
            },
            initial_hint,
            arm_write_on_poll: self.consumer_arms_write,
            delivered: 0,
            ended: false,
            reported_error: false,
        }
    }
}

/// A future that never resolves, expressed as a type rather than as a
/// proxy-path panic: `pending::<Infallible>()` has an uninhabited output, so
/// the empty match is the "this await never returns" proof.
async fn never() {
    match std::future::pending::<std::convert::Infallible>().await {}
}

/// State moved into the gateway-owned upload pump.
///
/// Keeping the controls together makes their shared lifecycle explicit: every
/// terminal path publishes through the shared state before releasing anything.
struct UploadPumpTask<B> {
    body: B,
    /// Native H2 EOF must be backed by the original receive END_STREAM state.
    /// Never set for H1: a valid chunked EOF need not update is_end_stream().
    require_end_stream: bool,
    sender: tokio::sync::mpsc::Sender<BridgedFrame>,
    plan: Option<RequestAuthLifetimePlan>,
    write_timeout_ms: u64,
    shared: Arc<PumpShared>,
    socket: BackendSocketSlot,
}

/// The outermost typed `h2::Error` in `error`'s source chain.
pub(crate) fn h2_error_in_chain<'a>(
    error: &'a (dyn std::error::Error + 'static),
) -> Option<&'a h2::Error> {
    let mut source = error;
    // Hyper's incoming-body chain is shallow. Bound traversal so a cyclic or
    // unexpectedly deep wrapper fails closed with the generic source error.
    for _ in 0..16 {
        if let Some(error) = source.downcast_ref::<h2::Error>() {
            return Some(error);
        }
        // io::Error::source() skips its immediate payload. Inspect that
        // payload first so a wrapped typed reason is not lost.
        let next = if let Some(error) = source.downcast_ref::<std::io::Error>() {
            error.get_ref().map(|inner| inner as &dyn std::error::Error)
        } else {
            source.source()
        };
        source = next?;
    }
    None
}

/// Inspect only the typed cancellation reason; never retain or forward the
/// original source error, which may contain client-controlled details. Keep
/// conversion and traversal synchronous so no boxed error crosses an await.
fn is_h2_source_cancel(error: BoxError) -> bool {
    h2_error_in_chain(error.as_ref())
        .is_some_and(|error| error.reason() == Some(h2::Reason::CANCEL))
}

/// Whether a failed read of an HTTP/2 client's upload is that client's own
/// `RST_STREAM(NO_ERROR)`.
///
/// Up to 1.13.0 hyper masked this reset as a clean end of body, and every
/// upload reader refuses that end because no END_STREAM backs it (issue #6022).
/// hyper 1.13.1 reports the reset as a body error (hyperium/hyper#4296). A
/// reader that requires END_STREAM asks this first and takes its
/// ended-without-END_STREAM path, so the backend sees the same reset and the
/// upload keeps the same recorded fault on either report. `NO_ERROR` says the
/// client is done with the stream, not that it went away, so it never counts as
/// a disconnect the way another client reset does.
///
/// Out of line: only a failed client upload reaches it.
#[cold]
#[inline(never)]
pub(crate) fn is_h2_client_no_error_reset(error: &(dyn std::error::Error + 'static)) -> bool {
    h2_error_in_chain(error)
        .is_some_and(|error| error.is_remote() && error.reason() == Some(h2::Reason::NO_ERROR))
}

/// The frontend HTTP/2 initial stream window, published once from the accepted
/// startup configuration (`FERRUM_FRONTEND_H2_INITIAL_STREAM_WINDOW_SIZE`)
/// through `EnvConfig::publish_process_wide_stream_settings`. It sizes the
/// cancelled pump's reset probe ([`source_already_reset`]). A process-wide
/// scalar rather than a parameter: the pump is installed from a dozen
/// dispatchers that do not otherwise carry the frontend listener settings, and
/// the value only bounds how far a teardown looks ahead. Seeded with the
/// documented default, so a pump that runs before publication is still bounded.
static FRONTEND_H2_STREAM_WINDOW_BYTES: AtomicU32 =
    AtomicU32::new(crate::proxy::FRONTEND_H2_INITIAL_STREAM_WINDOW_SIZE);

/// Publish the accepted frontend HTTP/2 initial stream window. Only the
/// accepted startup-configuration seam calls this.
pub(crate) fn publish_frontend_h2_stream_window(bytes: u32) {
    FRONTEND_H2_STREAM_WINDOW_BYTES.store(bytes, Ordering::Relaxed);
}

/// The DATA frame size the reset probe budgets polls for: a quarter of RFC
/// 9113's 16 KiB floor for `SETTINGS_MAX_FRAME_SIZE` (the frontend default), so
/// a client that fills its window with full-size frames, or with frames down
/// to 4 KiB, is covered.
const SOURCE_RESET_PROBE_FRAME_BYTES: u32 = 4_096;

/// Most frame polls the probe budgets for, whatever the window: one window of
/// full-size 16 KiB frames at the largest configurable window (128 MiB).
const SOURCE_RESET_PROBE_MAX_FRAMES: u32 = 8_192;

/// Polls the reset probe allows beyond its frame budget: the poll that
/// returns the reset itself, a short final DATA frame, and a few smaller
/// frames. Zero-length DATA frames are bounded by h2 itself.
const SOURCE_RESET_PROBE_SLACK_POLLS: usize = 16;

/// The poll budget of a cancelled pump's reset probe for a frontend stream
/// window of `window` bytes (issue #6038): one poll per 4 KiB of window, at
/// most [`SOURCE_RESET_PROBE_MAX_FRAMES`], plus
/// [`SOURCE_RESET_PROBE_SLACK_POLLS`]. 80 polls at the 256 KiB default, where
/// a fixed 16 used to stop one short of a reset behind a full window of 16 KiB
/// frames.
#[inline]
fn source_reset_probe_polls(window: u32) -> usize {
    let frames = window
        .div_ceil(SOURCE_RESET_PROBE_FRAME_BYTES)
        .min(SOURCE_RESET_PROBE_MAX_FRAMES);
    usize::try_from(frames)
        .unwrap_or(usize::MAX)
        .saturating_add(SOURCE_RESET_PROBE_SLACK_POLLS)
}

/// Whether the client already reset the HTTP/2 upload that the dispatcher is
/// cancelling (issue #6038).
///
/// Polls the source without registering a waker, so it finds only a reset
/// that has already been received; the pump drops the body right after.
/// DATA that is still buffered ahead of the reset is discarded, because the
/// upload is being torn down either way. A `NO_ERROR` reset
/// ([`is_h2_client_no_error_reset`]) and an EOF without END_STREAM count as a
/// reset, as they do in the relay itself.
///
/// The look-ahead is sized from the frontend stream window. Flow control means
/// a client can have at most `window` bytes of DATA buffered ahead of its
/// reset, so the probe reads up to `window` bytes in up to
/// [`source_reset_probe_polls`] polls. More DATA than one window means the
/// client is still streaming (each read releases window credit), so the probe
/// stops there instead of draining a live upload. Only frames already received
/// are read, so the work is bounded by what the client actually sent. The one
/// remaining miss is a client that filled its window with frames smaller than
/// the poll budget assumes (under 4 KiB at windows up to 32 MiB): past the
/// budget the backend gets hyper's `INTERNAL_ERROR` for the gateway's own
/// cancellation instead of the client's `CANCEL`. That is still a reset, never
/// a complete body.
fn source_already_reset<B>(body: &mut B, window: u32) -> bool
where
    B: http_body::Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut window_left = u64::from(window);
    for _ in 0..source_reset_probe_polls(window) {
        match http_body::Body::poll_frame(Pin::new(&mut *body), &mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                let len = frame.data_ref().map_or(0, |data| data.len() as u64);
                match window_left.checked_sub(len) {
                    Some(left) => window_left = left,
                    None => return false,
                }
            }
            Poll::Ready(Some(Err(error))) => {
                let error: BoxError = error.into();
                return is_h2_client_no_error_reset(error.as_ref()) || is_h2_source_cancel(error);
            }
            Poll::Ready(None) => return !http_body::Body::is_end_stream(&*body),
            Poll::Pending => return false,
        }
    }
    false
}

/// The relay itself. Its return value is the pump's terminal, published to the
/// shared state — and the client body and bridge sender released — BEFORE it
/// returns, so whichever task awaits this future (inline dispatcher or
/// detached task) observes a fully released upload the moment it resolves.
async fn run_upload_pump<B>(task: UploadPumpTask<B>) -> UploadPumpOutcome
where
    B: http_body::Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    let UploadPumpTask {
        mut body,
        require_end_stream,
        sender,
        plan,
        write_timeout_ms,
        shared,
        socket,
    } = task;
    // Absolute and armed once when a credential admitted the stream. Relayed
    // DATA, gRPC messages, and trailers never refresh it, and it is owned by
    // THIS pump, so it fires regardless of what the backend transport is doing.
    // Created lazily only when the pump actually awaits (`Pending`), while the
    // loop checks `Instant::now() >= deadline.at` synchronously up front so
    // already-buffered uploads avoid timer-wheel churn on the fast path.
    let expiry: Option<tokio::time::Sleep> = None;
    tokio::pin!(expiry);
    // Per-reserve idle bound. Lazily created and reset only when the bridge
    // channel is actually full while the watermark is armed, avoiding per-frame
    // `Instant::now()` + timer-wheel churn on healthy streaming uploads. Not
    // polled while waiting on the client body: that stall is not a backend
    // write stall.
    let write_configured = write_timeout_ms > 0;
    let mut write_armed = false;
    let write_idle_dur = Duration::from_millis(write_timeout_ms);
    let write_idle: Option<tokio::time::Sleep> = None;
    tokio::pin!(write_idle);
    // Register one pinned waiter per sticky flag for the entire pump lifetime
    // so multi-frame uploads avoid taking `Notify`'s waiter-list mutex on
    // every relayed frame. `enable()` runs strictly before the flag checks at
    // the top of the loop, so no concurrent `set_flag` wakeup can be missed.
    let cancel_notified = shared.cancel_wake.notified();
    tokio::pin!(cancel_notified);
    cancel_notified.as_mut().enable();
    let write_armed_notified = shared.write_armed_wake.notified();
    tokio::pin!(write_armed_notified);
    if write_configured {
        write_armed_notified.as_mut().enable();
    }
    let mut fast_reserved_prev = false;
    let mut source_reset = false;
    let mut source_disconnected = false;
    let outcome = 'pump: loop {
        // When the previous iteration succeeded synchronously via
        // `try_reserve()` (which does not charge Tokio's cooperative budget),
        // charge one coop unit before continuing so a fast multi-MB upload
        // yields back to the dispatcher's deadline and response-head arms.
        // Kept off the very first iteration so `prime_inline()` stays
        // synchronous; cancellation and authorization are checked right below
        // after any yield.
        if fast_reserved_prev {
            fast_reserved_prev = false;
            tokio::task::coop::consume_budget().await;
        }
        // Reserve capacity BEFORE reading the client, so a transport that
        // stops draining stops the read rather than filling a buffer.
        if shared.is_cancelled() {
            break 'pump UploadPumpOutcome::Cancelled;
        }
        if let Some((deadline, family, latch)) = plan.as_ref()
            && tokio::time::Instant::now() >= deadline.at
        {
            latch.record_once(deadline.termination, *family);
            break 'pump UploadPumpOutcome::AuthorizationExpired;
        }
        if write_configured && !write_armed && shared.is_write_armed() {
            write_armed = true;
        }
        let permit = match sender.try_reserve() {
            Ok(permit) => {
                fast_reserved_prev = true;
                permit
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(())) => {
                if shared.terminal_code() == PUMP_CONSUMER_DONE {
                    break 'pump UploadPumpOutcome::Completed;
                }
                break 'pump UploadPumpOutcome::ConsumerGone;
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(())) => {
                if expiry.is_none()
                    && let Some((deadline, _, _)) = plan.as_ref()
                {
                    expiry.set(Some(tokio::time::sleep_until(deadline.at)));
                }
                if write_armed
                    && let Some(at) = tokio::time::Instant::now().checked_add(write_idle_dur)
                {
                    if let Some(idle) = write_idle.as_mut().as_pin_mut() {
                        idle.reset(at);
                    } else {
                        write_idle.set(Some(tokio::time::sleep_until(at)));
                    }
                }
                tokio::select! {
                    biased;
                    () = &mut cancel_notified => break 'pump UploadPumpOutcome::Cancelled,
                    () = optional_sleep_elapsed(expiry.as_mut()) => {
                        if let Some((deadline, family, latch)) = plan.as_ref() {
                            latch.record_once(deadline.termination, *family);
                        }
                        break 'pump UploadPumpOutcome::AuthorizationExpired;
                    }
                    () = &mut write_armed_notified, if write_configured && !write_armed => {
                        write_armed = true;
                        continue 'pump;
                    }
                    () = optional_sleep_elapsed(write_idle.as_mut()), if write_armed => {
                        break 'pump UploadPumpOutcome::WriteTimeout;
                    }
                    reserved = sender.reserve() => match reserved {
                        Ok(permit) => permit,
                        // A closed bridge is the consumer going away — unless the
                        // consumer released the body only after taking every declared
                        // byte (issue #4411). hyper's HTTP/1 length-delimited encoder
                        // does exactly that, without polling for the trailing end of
                        // stream, so the client body's own `None` is never observed
                        // here; the delivered upload is complete all the same, and the
                        // post-EOS drain judgment below still runs for it.
                        Err(_) if shared.terminal_code() == PUMP_CONSUMER_DONE => {
                            break 'pump UploadPumpOutcome::Completed;
                        }
                        Err(_) => break 'pump UploadPumpOutcome::ConsumerGone,
                    },
                }
            }
        };
        // Fast path: cancellation and authorization deadline were just checked
        // above; poll the client body synchronously with a no-op waker first so
        // an already-buffered frame (e.g. a 10 KiB POST primed via
        // `prime_inline()`) crosses the bridge without entering `select!` or
        // arming timers.
        let mut ready_frame: Option<Option<Result<Frame<Bytes>, B::Error>>> = None;
        {
            let mut noop_cx = Context::from_waker(std::task::Waker::noop());
            loop {
                match Pin::new(&mut body).poll_frame(&mut noop_cx) {
                    Poll::Ready(Some(Ok(frame)))
                        if frame.data_ref().is_some_and(|data| data.is_empty()) => {}
                    Poll::Ready(next) => {
                        ready_frame = Some(next);
                        break;
                    }
                    Poll::Pending => break,
                }
            }
        }
        let frame = match ready_frame {
            Some(next) => next,
            None => 'frame: loop {
                if expiry.is_none()
                    && let Some((deadline, _, _)) = plan.as_ref()
                {
                    expiry.set(Some(tokio::time::sleep_until(deadline.at)));
                }
                // Parked on the client with transport capacity in hand: a
                // response-header bound that fires now fired on the client.
                shared.awaiting_client.store(true, Ordering::Release);
                let next = tokio::select! {
                    biased;
                    () = &mut cancel_notified => break 'pump UploadPumpOutcome::Cancelled,
                    () = optional_sleep_elapsed(expiry.as_mut()) => {
                        if let Some((deadline, family, latch)) = plan.as_ref() {
                            latch.record_once(deadline.termination, *family);
                        }
                        break 'pump UploadPumpOutcome::AuthorizationExpired;
                    }
                    () = &mut write_armed_notified, if write_configured && !write_armed => {
                        write_armed = true;
                        continue 'frame;
                    }
                    // The transport released the body while this pump was waiting
                    // on the client — parked on a slow client, not on the bridge.
                    // With a permit already in hand `reserve()` cannot report the
                    // close, so watch for it here; otherwise a pump could sit on a
                    // client that never sends another byte, owning that body, for
                    // a transport that is long gone. Same terminals as the
                    // `reserve()` error above.
                    () = sender.closed() => {
                        drop(permit);
                        if shared.terminal_code() == PUMP_CONSUMER_DONE {
                            // Every declared byte was taken: not a stall.
                            shared.awaiting_client.store(false, Ordering::Release);
                            break 'pump UploadPumpOutcome::Completed;
                        }
                        // Left set: a dispatcher whose response-header bound
                        // fired drops the transport (and with it this body)
                        // before it reads the evidence.
                        break 'pump UploadPumpOutcome::ConsumerGone;
                    }
                    frame = http_body_util::BodyExt::frame(&mut body) => frame,
                };
                shared.awaiting_client.store(false, Ordering::Release);
                // A zero-length DATA frame carries no HTTP message content: an H2
                // client's END_STREAM often arrives as one, after the last payload
                // frame. Relaying it would make the H2 transport send an empty DATA
                // frame without END_STREAM (the bridge cannot know yet that the
                // body ended), and peers bound those per connection — h2 >= 0.4.16
                // answers the 101st with GOAWAY(ENHANCE_YOUR_CALM), failing every
                // stream on that backend connection (issue #5588). Keep the permit
                // and read on; the end of stream is still relayed as `None`.
                if let Some(Ok(frame)) = &next
                    && frame.data_ref().is_some_and(|data| data.is_empty())
                {
                    continue 'frame;
                }
                break next;
            },
        };
        match frame {
            // Inspect the ORIGINAL source before EOF becomes Completed and
            // UploadPumpSource::ended hides the receive-side reset fact.
            None if require_end_stream && !http_body::Body::is_end_stream(&body) => {
                source_reset = true;
                break UploadPumpOutcome::SourceError;
            }
            None => break UploadPumpOutcome::Completed,
            Some(Ok(frame)) => {
                // Nothing can follow a trailer section. An HTTP/1.1 chunked
                // body does not report end of stream after yielding it, and
                // the transport drops the body once it has taken it, so the
                // end is relayed with the frame itself.
                let last = frame.is_trailers() || http_body::Body::is_end_stream(&body);
                permit.send(BridgedFrame { frame, last });
            }
            Some(Err(error)) => {
                let error: BoxError = error.into();
                // A `NO_ERROR` reset ends like the EOF arm above.
                if require_end_stream && is_h2_client_no_error_reset(error.as_ref()) {
                    source_reset = true;
                    break UploadPumpOutcome::SourceError;
                }
                // Whether typed proof shows the client left (issue #6776): a
                // verdict kept in the redacted terminal, never the error.
                source_disconnected =
                    client_upload_error_fault(error.as_ref()) == ClientUploadFault::Disconnected;
                // Preserve only the typed CANCEL through the redacted
                // terminal, just as the EOF arm above does.
                if require_end_stream {
                    source_reset = is_h2_source_cancel(error);
                }
                break UploadPumpOutcome::SourceError;
            }
        }
    };
    // A dispatcher cancellation can race the client's own reset (issue
    // #6038). Hyper's frontend stream task drops the direct-H2 handler, and
    // with it a `cancel_on_drop` join, as soon as it sees the client's
    // RST_STREAM, which can be before this pump polls the body carrying the
    // same reset. The biased cancel arm then wins, and the backend would get
    // hyper's INTERNAL_ERROR for the gateway's own cancellation instead of
    // the client's CANCEL.
    if outcome == UploadPumpOutcome::Cancelled && require_end_stream {
        let window = FRONTEND_H2_STREAM_WINDOW_BYTES.load(Ordering::Relaxed);
        source_reset = source_already_reset(&mut body, window);
    }
    // Consume a consumer-side write arm that landed before completion settled
    // (for example inside the same transport poll that finished the last
    // declared byte and closed the bridge).
    if write_configured && !write_armed && shared.is_write_armed() {
        write_armed = true;
    }
    // Publish BEFORE the sender drops: the transport side reads this exactly
    // when `poll_recv` observes the closed channel, and the channel close is
    // the synchronisation edge for this release store.
    let terminal_code = match (source_reset, source_disconnected) {
        (true, true) => PUMP_SOURCE_RESET_DISCONNECTED,
        (true, false) => PUMP_SOURCE_RESET,
        (false, true) => PUMP_SOURCE_DISCONNECTED,
        (false, false) => outcome_code(outcome),
    };
    if code_client_fault(terminal_code).is_some()
        && let Some(request) = &shared.request_fault
    {
        request.record();
    }
    shared.terminal.store(terminal_code, Ordering::Release);
    drop(sender);
    // Explicit, and the whole point of this module: the gateway stops owning
    // the inbound client body here, whatever the backend transport is doing.
    drop(body);
    // Resolving this future is what tells the join point about the terminal,
    // so a dispatcher woken by `backend_write_watermark_expired` already
    // observes the terminal state, the closed bridge, and a released body.
    //
    // If `prime_inline()` pulled an entire single-frame body into the bridge
    // BEFORE the transport took its first poll of `UploadPumpSource`, the
    // transport has not had a chance to arm `write_armed` yet. Wait for that
    // handoff (or cancellation / post-EOS disarm / body drop) so post-EOS
    // send-queue stall detection (issue #4411) is never bypassed on primed
    // single-frame uploads.
    if outcome == UploadPumpOutcome::Completed
        && write_configured
        && !write_armed
        && shared.primed.load(Ordering::Acquire)
        && socket.get().is_some()
        && !shared.is_cancelled()
        && !shared.is_post_eos_drain_disarmed()
    {
        tokio::select! {
            biased;
            () = shared.wait_cancelled() => {}
            () = shared.wait_post_eos_drain_disarmed() => {}
            () = shared.wait_write_armed() => {
                write_armed = true;
            }
        }
    }
    settle_after_terminal(PostTerminal {
        outcome,
        write_configured,
        write_armed,
        write_timeout_ms,
        socket: &socket,
        shared: &shared,
    })
    .await
}

/// What the post-terminal judgment below needs from a pump that has just
/// published its terminal and released everything it owned.
struct PostTerminal<'a> {
    outcome: UploadPumpOutcome,
    write_configured: bool,
    write_armed: bool,
    write_timeout_ms: u64,
    socket: &'a BackendSocketSlot,
    shared: &'a PumpShared,
}

/// The pump's return value once its terminal is published: the terminal
/// itself, or — for a completed upload under a live, armed write watermark —
/// the post-EOS send-queue drain verdict (issue #4411).
async fn settle_after_terminal(settle: PostTerminal<'_>) -> UploadPumpOutcome {
    let PostTerminal {
        outcome,
        write_configured,
        write_armed,
        write_timeout_ms,
        socket,
        shared,
    } = settle;
    if outcome == UploadPumpOutcome::WriteTimeout {
        return outcome;
    }
    if outcome != UploadPumpOutcome::Completed || !write_configured || !write_armed {
        if write_configured {
            if outcome == UploadPumpOutcome::Completed {
                drain_diagnostics::bump(&drain_diagnostics::POST_EOS_UNARMED);
            } else {
                drain_diagnostics::bump(&drain_diagnostics::POST_EOS_NOT_COMPLETED);
            }
        }
        return outcome;
    }
    // Post-EOS transport-drain bound (issue #4411).
    //
    // Every client byte has now crossed the bridge and the transport body is at
    // a clean end of stream, so the pre-EOS idle arm above can never fire
    // again — and HTTP gives the gateway no request-side acknowledgement to
    // wait on. The remaining evidence is the kernel's: bytes this gateway wrote
    // that the peer has not accepted. A backend that `accept()`s and never
    // reads leaves them parked for the life of the connection, so a send queue
    // that is non-empty and never shrinks for `backend_write_timeout_ms` is the
    // write stall the watermark promises to bound.
    //
    // `sender` and `body` were dropped above BEFORE this point on purpose: the
    // transport must see the clean EOS and flush its last frames to the socket
    // before the drain is judged.
    let Some(socket) = socket.get() else {
        // No socket was published for this dispatch: a tunnelled HBONE upload,
        // HTTP/3, or a bundled-HTTP-client request served on an ALREADY-POOLED
        // connection (nothing was dialed, so patch 004's hook never fired).
        // Disarmed exactly as before #4411; `backend_read_timeout_ms` governs.
        drain_diagnostics::bump(&drain_diagnostics::POST_EOS_NO_SOCKET);
        return outcome;
    };
    if shared.is_cancelled() || shared.is_post_eos_drain_disarmed() {
        drain_diagnostics::bump(&drain_diagnostics::POST_EOS_CANCELLED);
        return outcome;
    }
    drain_diagnostics::bump(&drain_diagnostics::POST_EOS_WATCHED);
    let stalled = tokio::select! {
        biased;
        // A dispatcher that got its response head (or gave up) cancels or
        // disarms the post-EOS watch; the drain is only interesting while the
        // header wait is still running.
        () = shared.wait_cancelled() => {
            drain_diagnostics::bump(&drain_diagnostics::POST_EOS_CANCELLED);
            false
        }
        () = shared.wait_post_eos_drain_disarmed() => {
            drain_diagnostics::bump(&drain_diagnostics::POST_EOS_CANCELLED);
            false
        }
        stalled = await_send_queue_stall(socket, write_timeout_ms) => stalled,
    };
    if !stalled {
        drain_diagnostics::bump(&drain_diagnostics::POST_EOS_NOT_STALLED);
        return outcome;
    }
    drain_diagnostics::bump(&drain_diagnostics::POST_EOS_STALLED);
    // Deliberately WITHOUT restating the shared terminal: the upload itself did
    // complete cleanly and the transport already observed that end of stream.
    // Rewriting it to a non-clean terminal would describe a whole upload as a
    // truncated one. What the dispatcher needs is only the signal that the
    // write watermark fired, which is what `backend_write_watermark_expired`
    // races against the response-header wait; this return value is it.
    UploadPumpOutcome::WriteTimeout
}

/// The bridge's in-flight frame budget, exposed so a test can prove it is
/// bounded rather than a buffer. Reached through `crate::_test_support`.
#[allow(dead_code)]
pub(crate) const fn upload_pump_channel_capacity() -> usize {
    UPLOAD_PUMP_CHANNEL_CAPACITY
}

// -- Buffered uploads ---------------------------------------------------------

/// Frame size a fully buffered upload is handed to the transport in.
///
/// The watermark measures idleness from the transport's most recent take, so
/// it stays coupled to transport consumption only while frames remain to hand
/// over. A single giant frame would let hyper "consume" the whole upload in
/// one pull — completing the watch — while not one byte had reached the wire,
/// which is the opposite of what `backend_write_timeout_ms` promises. Slicing
/// keeps the judgment tied to the transport until the last byte has actually
/// been taken.
///
/// 64 KiB matches hyper's own write granularity and costs no copy: `split_to`
/// hands out a refcounted view of the same allocation.
const BUFFERED_UPLOAD_FRAME_BYTES: usize = 64 * 1024;

/// Zero-copy chunked view over a fully collected request body, plus the
/// optional validated terminal trailers frame that follows it.
///
/// It turns one `Bytes` into a bounded sequence of refcounted slices, handed
/// over one per transport poll, so the write watermark has per-frame progress
/// to judge. The size hint stays exact, so `Content-Length` framing is
/// identical to handing the transport the reusable `Bytes` directly.
///
/// `trailers` is only ever populated from the gRPC-Web plugin's validated
/// staging representation (the same source `ReplayableRequestBody` accepts),
/// and is emitted strictly AFTER the last DATA slice, so the replayable
/// mesh/HBONE/Unix paths keep their existing frame ordering.
struct BufferedUploadFrames {
    remaining: Bytes,
    trailers: Option<http::HeaderMap>,
}

impl BufferedUploadFrames {
    /// The next frame, synchronously: every frame of a buffered upload is
    /// already in memory, so there is never anything to wait for.
    fn next_frame(&mut self) -> Option<Frame<Bytes>> {
        if !self.remaining.is_empty() {
            let take = self.remaining.len().min(BUFFERED_UPLOAD_FRAME_BYTES);
            return Some(Frame::data(self.remaining.split_to(take)));
        }
        self.trailers.take().map(Frame::trailers)
    }

    fn is_end_stream(&self) -> bool {
        self.remaining.is_empty() && self.trailers.is_none()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        // Trailers carry no DATA bytes, so the declared length is exactly the
        // DATA still to hand over.
        http_body::SizeHint::with_exact(self.remaining.len() as u64)
    }
}

/// The transport is still taking frames.
const DIRECT_CONSUMING: u8 = 0;
/// The transport took the last frame, or released the body only after taking
/// every declared byte: the upload is complete.
const DIRECT_DONE: u8 = 1;
/// The transport released the body with frames still unhanded.
const DIRECT_RELEASED: u8 = 2;

/// `last_progress_ms` before the transport's first poll.
const DIRECT_NOT_POLLED: u64 = u64::MAX;

/// What the transport side of a direct buffered source reports to its watcher
/// (issue #5505).
///
/// The bridged pump learns about transport consumption from its channel: a
/// `reserve()` that waits is a transport that stopped taking frames, and a
/// closed channel is a transport that released the body. A direct source has
/// no channel, so the transport records the same two facts here — one atomic
/// store per frame, and one notification per state change. Progress itself
/// never wakes the watcher: its idle timer re-arms from the recorded instant
/// whenever it fires, so a transport draining frame after frame costs the
/// dispatcher's task no poll.
struct DirectUploadProgress {
    /// Anchor for `last_progress_ms`, so the paused test clock is honoured.
    epoch: tokio::time::Instant,
    /// Milliseconds after `epoch` of the transport's most recent body poll,
    /// or [`DIRECT_NOT_POLLED`].
    last_progress_ms: AtomicU64,
    /// [`DIRECT_CONSUMING`], [`DIRECT_DONE`], or [`DIRECT_RELEASED`].
    consumer: AtomicU8,
    /// Woken on the first poll and on every `consumer` change.
    wake: tokio::sync::Notify,
}

impl DirectUploadProgress {
    fn new() -> Self {
        Self {
            epoch: tokio::time::Instant::now(),
            last_progress_ms: AtomicU64::new(DIRECT_NOT_POLLED),
            consumer: AtomicU8::new(DIRECT_CONSUMING),
            wake: tokio::sync::Notify::new(),
        }
    }

    /// The transport polled the body: it is consuming this upload right now.
    fn polled(&self) {
        let now_ms = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX - 1);
        let was = self.last_progress_ms.swap(now_ms, Ordering::AcqRel);
        if was == DIRECT_NOT_POLLED {
            // The first poll is what lets a dispatcher-armed watermark start
            // measuring from real consumption; later polls are judged by the
            // timer when it fires.
            self.wake.notify_one();
        }
    }

    /// The transport took the last frame: nothing of the upload remains
    /// unhanded.
    fn consumer_took_last_frame(&self) {
        self.publish(DIRECT_DONE);
    }

    /// The transport released the body: `done` when it had already taken
    /// every declared byte, in which case the upload is complete all the same
    /// (hyper's HTTP/1 length-delimited encoder does exactly this).
    fn consumer_left(&self, done: bool) {
        self.publish(if done { DIRECT_DONE } else { DIRECT_RELEASED });
    }

    fn publish(&self, state: u8) {
        if self
            .consumer
            .compare_exchange(DIRECT_CONSUMING, state, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.wake.notify_one();
        }
    }

    /// When the transport last showed progress, if it has polled at all.
    fn last_progress(&self) -> Option<tokio::time::Instant> {
        match self.last_progress_ms.load(Ordering::Acquire) {
            DIRECT_NOT_POLLED => None,
            ms => Some(self.epoch + Duration::from_millis(ms)),
        }
    }
}

/// State moved into the direct buffered watcher.
struct DirectUploadWatch {
    progress: Arc<DirectUploadProgress>,
    write_timeout_ms: u64,
    controls: PumpSideControls,
}

/// The watcher of a direct buffered source: the pump's terminals and bounds,
/// without the relay (issue #5505).
///
/// It relays nothing — the transport takes frames from the buffer itself — so
/// all it does is judge. It resolves `Completed` or `ConsumerGone` when the
/// transport reports either, `Cancelled` on the dispatcher's signal, and
/// `WriteTimeout` when an armed write watermark finds the transport idle:
/// `backend_write_timeout_ms` since the transport's latest poll, or since the
/// dispatcher armed it, whichever is later. On a non-clean terminal it
/// publishes that terminal, which the transport body reports as its next
/// frame in place of the upload's remaining bytes — the same fail-closed
/// truncation the bridged pump performs by closing its channel. A completed
/// upload under an armed watermark then owns the post-EOS drain judgment
/// exactly as the bridged pump does.
async fn run_direct_upload_watch(task: DirectUploadWatch) -> UploadPumpOutcome {
    let DirectUploadWatch {
        progress,
        write_timeout_ms,
        controls: PumpSideControls { shared, socket },
    } = task;
    let write_configured = write_timeout_ms > 0;
    let write_idle_dur = Duration::from_millis(write_timeout_ms);
    let write_idle: Option<tokio::time::Sleep> = None;
    tokio::pin!(write_idle);
    let cancel_notified = shared.cancel_wake.notified();
    tokio::pin!(cancel_notified);
    cancel_notified.as_mut().enable();
    let write_armed_notified = shared.write_armed_wake.notified();
    tokio::pin!(write_armed_notified);
    if write_configured {
        write_armed_notified.as_mut().enable();
    }
    // `Some` from the moment the watermark is armed: a transport that never
    // polls after that is idle from the arming instant.
    let mut write_armed_at: Option<tokio::time::Instant> = None;
    let outcome = loop {
        if shared.is_cancelled() {
            break UploadPumpOutcome::Cancelled;
        }
        // The direct transport can arm and take the final frame in one
        // synchronous body poll. Consume an already-queued arm before
        // observing that terminal so clean completion cannot skip the
        // post-EOS send-queue judgment.
        if write_configured && write_armed_at.is_none() && shared.is_write_armed() {
            write_armed_at = Some(tokio::time::Instant::now());
        }
        match progress.consumer.load(Ordering::Acquire) {
            DIRECT_DONE => break UploadPumpOutcome::Completed,
            DIRECT_RELEASED => break UploadPumpOutcome::ConsumerGone,
            _ => {}
        }
        if let Some(armed_at) = write_armed_at {
            // Idle since the transport's latest poll; since the arming instant
            // only for a dispatcher-armed watermark whose transport has not
            // polled at all yet (a consumer-armed one records its first poll
            // in the same instant it arms).
            let since = progress.last_progress().unwrap_or(armed_at);
            let due = since + write_idle_dur;
            if tokio::time::Instant::now() >= due {
                break UploadPumpOutcome::WriteTimeout;
            }
            if let Some(idle) = write_idle.as_mut().as_pin_mut() {
                idle.reset(due);
            } else {
                write_idle.set(Some(tokio::time::sleep_until(due)));
            }
        }
        tokio::select! {
            biased;
            () = &mut cancel_notified => break UploadPumpOutcome::Cancelled,
            () = &mut write_armed_notified, if write_configured && write_armed_at.is_none() => {
                write_armed_at = Some(tokio::time::Instant::now());
            }
            // Re-judged at the top of the loop against the progress recorded
            // since this timer was armed.
            () = optional_sleep_elapsed(write_idle.as_mut()), if write_armed_at.is_some() => {}
            () = progress.wake.notified() => {}
        }
    };
    // Publish BEFORE resolving: the transport body reads this on its next poll,
    // and the dispatcher woken by `backend_write_watermark_expired` must
    // already observe it.
    shared
        .terminal
        .store(outcome_code(outcome), Ordering::Release);
    // Re-read the arm flag after acquiring `DIRECT_DONE`: the transport can
    // arm and complete the final frame between the loop's arm check and its
    // `progress.consumer` load.
    let write_armed = write_armed_at.is_some() || (write_configured && shared.is_write_armed());
    settle_after_terminal(PostTerminal {
        outcome,
        write_configured,
        write_armed,
        write_timeout_ms,
        socket: &socket,
        shared: &shared,
    })
    .await
}

/// Install the write watermark on a fully buffered upload as a direct source
/// with a watcher, in place of a relaying pump.
fn spawn_direct_upload_watch(
    frames: BufferedUploadFrames,
    write_timeout_ms: u64,
    arm: WriteWatermarkArm,
) -> (UploadPumpSource, UploadPumpJoin) {
    let initial_hint = frames.size_hint();
    let (mut controls, side) = PumpControls::new(write_timeout_ms, arm);
    let progress = Arc::new(DirectUploadProgress::new());
    let watch: PumpFuture = Box::pin(run_direct_upload_watch(DirectUploadWatch {
        progress: Arc::clone(&progress),
        write_timeout_ms,
        controls: side,
    }));
    // No authorization plan is ever armed on a buffered upload, so nothing is
    // due before the dispatcher's race starts polling this watcher: it is
    // driven inline and detached only if that race ends first.
    let join = controls.join(watch);
    (
        controls.source(UploadFrames::Direct { frames, progress }, initial_hint),
        join,
    )
}

/// Transport-side body for a pumped BUFFERED upload.
///
/// The streaming dispatch paths reach [`UploadPumpSource`] through
/// `SizeLimitedIncoming` / `CountingIncoming`, which also own byte counting,
/// the request-size ceiling, and gRPC message counting. A buffered upload has
/// already been counted, limited, and message-counted before it got here, so
/// this wrapper adds nothing but the `http_body::Body` shape the transport
/// needs.
pub struct PumpedUploadBody {
    source: UploadPumpSource,
}

impl PumpedUploadBody {
    /// Hand this body to reqwest.
    ///
    /// `reqwest::Body::wrap` preserves `size_hint()`, so hyper still derives an
    /// exact `Content-Length` from the buffered length.
    pub(crate) fn into_reqwest_body(self) -> reqwest::Body {
        reqwest::Body::wrap(self)
    }
}

impl http_body::Body for PumpedUploadBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.get_mut().source.poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.source.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.source.size_hint()
    }
}

/// Install the gateway-owned backend write watermark on a fully buffered
/// upload (issue #4055).
///
/// `Err(bytes)` hands the caller its `Bytes` back untouched, which is the
/// allocation-, task-, and timer-free path the buffered dispatch used before:
/// taken when `backend_write_timeout_ms == 0` (the operator opt-out) or when
/// the upload is empty (nothing to write, and the request must stay
/// end-of-stream at headers).
pub(crate) fn spawn_buffered_upload_pump(
    body: Bytes,
    write_timeout_ms: u64,
) -> Result<(PumpedUploadBody, UploadPumpJoin), Bytes> {
    if write_timeout_ms == 0 || body.is_empty() {
        return Err(body);
    }
    // No authorization plan: a buffered upload was already collected under
    // `collect_request_body_under_authorization`, and the response-header
    // wait still composes the admitted stream's deadline through
    // `compose_dispatch_phase_auth_bound`. Arming a second, pump-owned expiry
    // here would reorder that precedence.
    let (source, join) = spawn_direct_upload_watch(
        BufferedUploadFrames {
            remaining: body,
            trailers: None,
        },
        write_timeout_ms,
        WriteWatermarkArm::Consumer,
    );
    Ok((PumpedUploadBody { source }, join))
}

/// The buffered bridge's frame size, exposed so a test can prove the source is
/// sliced rather than handed over whole. Reached through `crate::_test_support`.
#[allow(dead_code)]
pub(crate) const fn buffered_upload_frame_bytes() -> usize {
    BUFFERED_UPLOAD_FRAME_BYTES
}

/// Install the gateway-owned backend write watermark on a REPLAYABLE upload —
/// the buffered/body-policy/retry-replay bodies the specialized HBONE, mesh
/// mTLS, and Unix HTTP transports dispatch (issue #4055).
///
/// Same contract as [`spawn_buffered_upload_pump`], with two differences that
/// the replayable paths need:
///
/// * the validated terminal trailers frame rides the bridge after the last
///   DATA slice, so gRPC-Web terminal metadata is preserved in order, and
/// * an upload with NO data but non-empty trailers still gets a pump: a
///   trailers frame is transport work, so treating it as "nothing to write"
///   would silently reopen the same watermark bypass for it.
///
/// `Err((data, trailers))` hands the inputs back untouched, which is the
/// allocation-, task-, and timer-free path these dispatches used before: taken
/// when `backend_write_timeout_ms == 0` (the operator opt-out) or when there is
/// neither DATA nor trailers to write (the request must stay end-of-stream at
/// headers).
///
/// No authorization plan is armed here for the same reason as the buffered
/// pump: these bodies were already collected under
/// `collect_request_body_under_authorization`, and the response-header wait
/// still composes the admitted stream's deadline through
/// `compose_dispatch_phase_auth_bound`.
// Keeping the fallback tuple inline is deliberate: this is the allocation-free
// operator opt-out path, so boxing the HeaderMap merely to shrink Result would
// add an allocation to the exact path this API promises leaves untouched.
#[allow(clippy::type_complexity, clippy::result_large_err)]
pub(crate) fn spawn_replayable_upload_pump(
    data: Bytes,
    trailers: Option<http::HeaderMap>,
    write_timeout_ms: u64,
) -> Result<(UploadPumpSource, UploadPumpJoin), (Bytes, Option<http::HeaderMap>)> {
    if write_timeout_ms == 0 || (data.is_empty() && trailers.is_none()) {
        return Err((data, trailers));
    }
    Ok(spawn_direct_upload_watch(
        BufferedUploadFrames {
            remaining: data,
            trailers,
        },
        write_timeout_ms,
        WriteWatermarkArm::Consumer,
    ))
}

/// [`spawn_replayable_upload_pump`] with a write watermark that the native
/// gRPC dispatcher arms only after it has acquired a backend sender.
// See `spawn_replayable_upload_pump`: the large fallback stays inline so the
// disabled-watermark path remains allocation-free.
#[allow(clippy::type_complexity, clippy::result_large_err)]
pub(crate) fn spawn_replayable_upload_pump_with_deferred_write(
    data: Bytes,
    trailers: Option<http::HeaderMap>,
    write_timeout_ms: u64,
) -> Result<(UploadPumpSource, UploadPumpJoin), (Bytes, Option<http::HeaderMap>)> {
    if write_timeout_ms == 0 || (data.is_empty() && trailers.is_none()) {
        return Err((data, trailers));
    }
    Ok(spawn_direct_upload_watch(
        BufferedUploadFrames {
            remaining: data,
            trailers,
        },
        write_timeout_ms,
        WriteWatermarkArm::Dispatcher,
    ))
}

#[cfg(test)]
#[path = "../../tests/unit/gateway_core/upload_pump_source_error_tests.rs"]
mod source_error_tests;
