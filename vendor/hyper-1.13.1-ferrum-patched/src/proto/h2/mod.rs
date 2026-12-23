use std::error::Error as StdError;
use std::future::Future;
use std::io::IoSlice;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::{Buf, Bytes};
use h2::SendStream;
use http::header::{HeaderName, CONNECTION, TRANSFER_ENCODING, UPGRADE};
use http::HeaderMap;
use pin_project_lite::pin_project;

use crate::body::Body;
use crate::common::time::Time;

pub(crate) mod ping;
pub(crate) mod upgrade;

cfg_client! {
    pub(crate) mod client;
    pub(crate) use self::client::ClientTask;
}

cfg_server! {
    pub(crate) mod server;
    pub(crate) use self::server::Server;
}

/// Default initial stream window size defined in HTTP2 spec.
pub(crate) const SPEC_WINDOW_SIZE: u32 = 65_535;

// List of connection headers from RFC 9110 Section 7.6.1
//
// TE headers are allowed in HTTP/2 requests as long as the value is "trailers", so they're
// tested separately.
static CONNECTION_HEADERS: [HeaderName; 4] = [
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    TRANSFER_ENCODING,
    UPGRADE,
];

#[derive(Clone, Copy)]
enum MessageKind {
    #[cfg(feature = "client")]
    Request,
    #[cfg(feature = "server")]
    Response,
}

fn strip_connection_headers(headers: &mut HeaderMap, kind: MessageKind) {
    for header in &CONNECTION_HEADERS {
        if headers.remove(header).is_some() {
            warn!("Connection header illegal in HTTP/2: {}", header.as_str());
        }
    }

    #[cfg(not(feature = "client"))]
    let _ = kind;
    #[cfg(feature = "client")]
    if matches!(kind, MessageKind::Request) {
        if headers
            .get(http::header::TE)
            .map_or(false, |te_header| te_header != "trailers")
        {
            warn!("TE headers not set to \"trailers\" are illegal in HTTP/2 requests");
            headers.remove(http::header::TE);
        }
    } else if headers.remove(http::header::TE).is_some() {
        warn!("TE headers illegal in HTTP/2 responses");
    }

    if let http::header::Entry::Occupied(entry) = headers.entry(CONNECTION) {
        warn!(
            "Connection header illegal in HTTP/2: {}",
            CONNECTION.as_str()
        );
        // A `Connection` header may have a comma-separated list of names of other headers that
        // are meant for only this specific connection.
        //
        // Iterate these names and remove them as headers. Connection-specific headers are
        // forbidden in HTTP2, as that information has been moved into frame types of the h2
        // protocol.
        let (_, values) = entry.remove_entry_mult();
        let values: Vec<_> = values.collect();
        for header in values {
            if let Ok(header_contents) = header.to_str() {
                for name in header_contents.split(',') {
                    let name = name.trim();
                    headers.remove(name);
                }
            }
        }
    }
}

// body adapters used by both Client and Server

pin_project! {
    pub(crate) struct PipeToSendStream<S>
    where
        S: Body,
    {
        body_tx: SendStream<SendBuf<S::Data>>,
        data_done: bool,
        // FERRUM PATCH 002: a polled DATA chunk (and its end-of-stream flag)
        // waiting for any positive assigned capacity (empty DATA needs none).
        pending_data: Option<(S::Data, bool)>,
        // FERRUM PATCH 004: bound a ready chunk waiting for send capacity.
        write_timeout: Option<WriteTimeout>,
        // FERRUM PATCH 008: track DATA already handed to h2 on server response
        // streams so `response_write_timeout` still bounds flow-control stalls
        // while `poll_frame` is pending or after `END_STREAM` was queued.
        queued: Option<(Arc<QueuedSendProgress>, u64, usize)>,
        eos_sent: bool,
        // FERRUM PATCH 005: hold capacity too small for a useful DATA frame,
        // for a bounded time, while the peer opens more of its window.
        coalesce: Option<Coalesce>,
        #[pin]
        stream: S,
    }
}

/// FERRUM PATCH 008: per-stream tracker for response DATA chunks already
/// handed to `h2::SendStream`, updated as `h2` advances or drops them.
pub(crate) struct QueuedSendProgress {
    remaining: AtomicUsize,
    advanced: AtomicU64,
    waker: Mutex<Option<Waker>>,
}

impl QueuedSendProgress {
    fn new() -> Self {
        Self {
            remaining: AtomicUsize::new(0),
            advanced: AtomicU64::new(0),
            waker: Mutex::new(None),
        }
    }

    fn wake(&self) {
        if let Ok(mut guard) = self.waker.lock() {
            if let Some(waker) = guard.take() {
                waker.wake();
            }
        }
    }

    fn register(&self, waker: &Waker) {
        if let Ok(mut guard) = self.waker.lock() {
            *guard = Some(waker.clone());
        }
    }
}

pub(crate) struct QueuedBuf<B> {
    inner: B,
    remaining: usize,
    progress: Arc<QueuedSendProgress>,
}

impl<B: Buf> QueuedBuf<B> {
    fn new(inner: B, progress: Arc<QueuedSendProgress>) -> Self {
        let remaining = inner.remaining();
        if remaining > 0 {
            progress.remaining.fetch_add(remaining, Ordering::AcqRel);
        }
        Self {
            inner,
            remaining,
            progress,
        }
    }
}

impl<B: Buf> Buf for QueuedBuf<B> {
    #[inline]
    fn remaining(&self) -> usize {
        self.inner.remaining()
    }

    #[inline]
    fn chunk(&self) -> &[u8] {
        self.inner.chunk()
    }

    #[inline]
    fn advance(&mut self, cnt: usize) {
        self.inner.advance(cnt);
        if cnt > 0 {
            self.remaining = self.remaining.saturating_sub(cnt);
            self.progress
                .advanced
                .fetch_add(cnt as u64, Ordering::Release);
            let prev = self.progress.remaining.fetch_sub(cnt, Ordering::AcqRel);
            if prev == cnt {
                self.progress.wake();
            }
        }
    }

    fn copy_to_bytes(&mut self, len: usize) -> Bytes {
        let out = self.inner.copy_to_bytes(len);
        if len > 0 {
            self.remaining = self.remaining.saturating_sub(len);
            self.progress
                .advanced
                .fetch_add(len as u64, Ordering::Release);
            let prev = self.progress.remaining.fetch_sub(len, Ordering::AcqRel);
            if prev == len {
                self.progress.wake();
            }
        }
        out
    }

    fn chunks_vectored<'a>(&'a self, dst: &mut [IoSlice<'a>]) -> usize {
        self.inner.chunks_vectored(dst)
    }
}

impl<B> Drop for QueuedBuf<B> {
    fn drop(&mut self) {
        if self.remaining > 0 {
            let prev = self
                .progress
                .remaining
                .fetch_sub(self.remaining, Ordering::AcqRel);
            if prev == self.remaining {
                self.progress.wake();
            }
        }
    }
}

/// FERRUM PATCH 008: outcome of polling the per-stream queued-DATA write timeout.
#[derive(Clone, Copy, PartialEq, Eq)]
enum QueuedWritePoll {
    /// Zero bytes remain in `h2`'s flow-controlled `pending_send` queue.
    Drained,
    /// Bytes remain in `pending_send`, waiting on transport or window updates.
    Waiting,
    /// Zero progress with `buffered > 0 && assigned == 0` for the full bound.
    TimedOut,
}

/// FERRUM PATCH 008: check whether response DATA still queued inside `h2`'s
/// flow-controlled `pending_send` queue (`buffered > 0`) is stalled on a
/// closed inner flow-control window (`assigned == 0`) with zero advancement
/// for the full `write_timeout` bound. Bytes already moved into the codec
/// (`buffered == 0`) or covered by an open assigned window (`assigned > 0`)
/// are waiting on transport backpressure and never trigger this bound.
fn poll_queued_write_timeout<B: Buf>(
    body_tx: &mut SendStream<SendBuf<B>>,
    write_timeout: &mut WriteTimeout,
    progress: &QueuedSendProgress,
    last_advanced: &mut u64,
    last_buffered: &mut usize,
    cx: &mut Context<'_>,
) -> QueuedWritePoll {
    let cur_advanced = progress.advanced.load(Ordering::Acquire);
    let (buffered, assigned) = body_tx.queued_send_state();
    if cur_advanced != *last_advanced || buffered < *last_buffered {
        *last_advanced = cur_advanced;
        *last_buffered = buffered;
        write_timeout.progressed();
    } else if buffered > *last_buffered {
        *last_buffered = buffered;
    }
    if buffered == 0 {
        write_timeout.progressed();
        return QueuedWritePoll::Drained;
    }
    if assigned > 0 {
        write_timeout.progressed();
        write_timeout.keep_awake(cx);
        return QueuedWritePoll::Waiting;
    }
    if write_timeout.poll_stalled(cx) {
        let recheck_adv = progress.advanced.load(Ordering::Acquire);
        let (re_buffered, re_assigned) = body_tx.queued_send_state();
        if re_buffered == 0 {
            *last_advanced = recheck_adv;
            *last_buffered = 0;
            write_timeout.progressed();
            return QueuedWritePoll::Drained;
        }
        if re_assigned > 0 {
            *last_advanced = recheck_adv;
            *last_buffered = re_buffered;
            write_timeout.progressed();
            write_timeout.keep_awake(cx);
            return QueuedWritePoll::Waiting;
        }
        if recheck_adv != *last_advanced || re_buffered < *last_buffered {
            *last_advanced = recheck_adv;
            *last_buffered = re_buffered;
            write_timeout.progressed();
            if !write_timeout.poll_stalled(cx) {
                return QueuedWritePoll::Waiting;
            }
        }
        // Atomically recheck `buffered >= *last_buffered && buffered > 0 && assigned == 0`
        // and issue `RST_STREAM(CANCEL)` under the `h2` streams lock so a
        // concurrent `WINDOW_UPDATE`, partial drain, or peer reset can never
        // lose to the timeout.
        if body_tx.reset_if_queued_stalled(h2::Reason::CANCEL, *last_buffered) {
            return QueuedWritePoll::TimedOut;
        }
        let after_adv = progress.advanced.load(Ordering::Acquire);
        let (after_buffered, after_assigned) = body_tx.queued_send_state();
        *last_advanced = after_adv;
        *last_buffered = after_buffered;
        write_timeout.progressed();
        if after_buffered == 0 {
            return QueuedWritePoll::Drained;
        }
        if after_assigned > 0 {
            write_timeout.keep_awake(cx);
        } else if write_timeout.poll_stalled(cx) {
            // Immediate expiry (e.g., zero-duration bound) or peer reset:
            // schedule a repoll so the task never parks without a wakeup.
            cx.waker().wake_by_ref();
        }
        return QueuedWritePoll::Waiting;
    }
    QueuedWritePoll::Waiting
}

/// FERRUM PATCH 005: the shortest non-final DATA frame worth cutting while the
/// peer is still opening its window. It matches h2's
/// `DEFAULT_DATA_FRAME_OVERHEAD_THRESHOLD`: an h2 0.4.16+ receiver charges
/// every DATA frame below it against a connection-wide budget and answers an
/// exhausted budget with `GOAWAY(ENHANCE_YOUR_CALM, "too_many_data_frames")`.
const MIN_COALESCED_DATA_FRAME: usize = 256;

/// FERRUM PATCH 005: how long a ready chunk may hold positive capacity below
/// `MIN_COALESCED_DATA_FRAME` waiting for more. The bound is what keeps every
/// legal window live: a peer whose window can never reach the minimum (a
/// stream window under 256 bytes, or one that opens only after it receives
/// the bytes held here) gets the smaller frame once the wait ends.
const MAX_COALESCE_WAIT: Duration = Duration::from_millis(2);

/// FERRUM PATCH 005: the running state of small-window coalescing.
///
/// h2 cuts each DATA frame from whatever capacity is assigned when it writes.
/// Handing it a whole chunk while the peer opens its window a few bytes at a
/// time turns every increment into its own DATA frame, and the pattern feeds
/// itself: the peer releases each small frame as it reads it and grants
/// another small increment. So while assigned capacity is below a useful
/// frame, the pipe waits up to `MAX_COALESCE_WAIT` for more, then hands h2
/// exactly the capacity it has. A chunk that fits the assigned capacity is
/// sent at once; the pipe never waits for the next chunk; a tail smaller than
/// the coalescing threshold that does not fit is held for at most 2 ms.
///
/// Only a window-limited stream reaches this state. The one sleep is
/// allocated on its first hold and reset for later ones; a sleep that fires
/// before the deadline (a `Timer` whose `reset` did nothing) is replaced for
/// the rest of the hold, so the hold ends by the deadline with any `Timer`.
struct Coalesce {
    timer: Time,
    sleep: Option<Pin<Box<dyn crate::rt::Sleep>>>,
    deadline: Option<std::time::Instant>,
}

impl Coalesce {
    /// Reports whether a chunk with `remaining` bytes should keep waiting
    /// while `capacity` bytes are assigned. Registers the waker while it
    /// does.
    fn should_hold(&mut self, capacity: usize, remaining: usize, cx: &mut Context<'_>) -> bool {
        if capacity >= remaining.min(MIN_COALESCED_DATA_FRAME) {
            return false;
        }
        let now = self.timer.now();
        let deadline = match self.deadline {
            Some(deadline) => deadline,
            None => {
                let deadline = now + MAX_COALESCE_WAIT;
                self.deadline = Some(deadline);
                if let Some(sleep) = self.sleep.as_mut() {
                    self.timer.reset(sleep, deadline);
                } else {
                    self.sleep = Some(self.timer.sleep(MAX_COALESCE_WAIT));
                }
                deadline
            }
        };
        if now >= deadline {
            return false;
        }
        let Some(sleep) = self.sleep.as_mut() else {
            return false;
        };
        if sleep.as_mut().poll(cx).is_ready() {
            // Fired before the deadline: sleep for the rest of the hold. A
            // timer that reports even that sleep ready cannot wake a hold, so
            // stop holding rather than wait for the peer.
            *sleep = self.timer.sleep(deadline - now);
            return sleep.as_mut().poll(cx).is_pending();
        }
        true
    }

    /// The held chunk was handed to h2: the hold, if any, is over.
    ///
    /// A hold that ends before its deadline leaves the sleep armed, so the
    /// task can be woken once more at that deadline and find nothing to do.
    /// That is deliberate. The next hold moves the deadline later, which
    /// tokio does in place without the timer driver; disarming here would
    /// make every next hold move it earlier, a timer-wheel update per hold.
    /// Only a pause between holds longer than the rest of the wait costs the
    /// spurious wake.
    fn release(&mut self) {
        self.deadline = None;
    }
}

/// FERRUM PATCH 005: `SendStream::capacity` together with the flow-control
/// window the stream already holds, which the send-buffer limit does not cap.
///
/// Ferrum's vendored h2 adds an inherent `SendStream::capacity_and_assigned`
/// (h2 patch 003) that reads both under one lock, and method resolution prefers
/// an inherent method over this trait's. Against stock h2 this fallback reports
/// `capacity()` twice, so no chunk is ever treated as covered by window and the
/// pipe splits as it always has. Ferrum's gateway tests bind the vendored
/// method's exact signature, so dropping or changing it fails there rather
/// than silently selecting this fallback.
trait CapacityAndAssigned {
    // Unused when the inherent method exists, which is the point.
    #[allow(dead_code)]
    fn capacity_and_assigned(&self) -> (usize, usize);

    // Unused when the inherent method exists on vendored h2 (h2 patch 003).
    #[allow(dead_code)]
    fn queued_send_state(&self) -> (usize, usize);

    // Unused when the inherent method exists on vendored h2 (h2 patch 003).
    #[allow(dead_code)]
    fn reset_if_no_capacity(
        &mut self,
        reason: h2::Reason,
        require_zero_assigned: bool,
        expected_buffered: Option<usize>,
        before_reset: impl FnOnce(),
    ) -> bool;

    // Unused when the inherent method exists on vendored h2 (h2 patch 003).
    #[allow(dead_code)]
    fn reset_if_queued_stalled(&mut self, reason: h2::Reason, expected_buffered: usize) -> bool;
}

impl<B: Buf> CapacityAndAssigned for SendStream<B> {
    fn capacity_and_assigned(&self) -> (usize, usize) {
        let capacity = self.capacity();
        (capacity, capacity)
    }

    fn queued_send_state(&self) -> (usize, usize) {
        (usize::MAX, self.capacity())
    }

    fn reset_if_no_capacity(
        &mut self,
        reason: h2::Reason,
        _require_zero_assigned: bool,
        _expected_buffered: Option<usize>,
        before_reset: impl FnOnce(),
    ) -> bool {
        if self.capacity() > 0 {
            return false;
        }
        before_reset();
        self.send_reset(reason);
        true
    }

    fn reset_if_queued_stalled(&mut self, reason: h2::Reason, _expected_buffered: usize) -> bool {
        if self.capacity() > 0 {
            return false;
        }
        self.send_reset(reason);
        true
    }
}

/// FERRUM PATCH 004: the running state of an `Http2BodyWriteTimeout`.
///
/// A window-limited upload stalls many times per request (each wait for a
/// WINDOW_UPDATE), so a stall must not touch the timer driver. A stall only
/// records when it started. The one sleep, allocated on the first stall, is
/// left alone between stalls: its deadline was set from an earlier stall, so
/// it can only fire early, never late. When it fires, the real deadline is
/// checked and, if the current stall started later, a fresh sleep is created
/// for the remainder. That is at most one timer-driver update per timeout
/// period. A fresh sleep, rather than `Timer::reset`, keeps this correct with
/// any `Timer`: a `reset` that silently does nothing would leave an elapsed
/// sleep `Ready` forever.
pub(crate) struct WriteTimeout {
    // FERRUM PATCH 008: the bound itself, so a server response pipe can carry
    // one without a per-stream `Http2BodyWriteTimeout` (and its `Arc`).
    timeout: Duration,
    // The request extension that reports expiry, on a client request pipe.
    signal: Option<crate::ext::Http2BodyWriteTimeout>,
    timer: crate::common::time::Time,
    sleep: Option<Pin<Box<dyn crate::rt::Sleep>>>,
    stalled_since: Option<std::time::Instant>,
}

impl WriteTimeout {
    #[cfg(feature = "client")]
    pub(crate) fn new(
        signal: crate::ext::Http2BodyWriteTimeout,
        timer: crate::common::time::Time,
    ) -> Self {
        WriteTimeout {
            timeout: signal.timeout(),
            signal: Some(signal),
            timer,
            sleep: None,
            stalled_since: None,
        }
    }

    /// FERRUM PATCH 008: the server's per-connection response body bound.
    #[cfg(feature = "server")]
    pub(crate) fn for_response(timeout: Duration, timer: crate::common::time::Time) -> Self {
        WriteTimeout {
            timeout,
            signal: None,
            timer,
            sleep: None,
            stalled_since: None,
        }
    }

    /// FERRUM PATCH 008: whether the pipe must keep every unsent byte in its
    /// own hands, so the bound can time it. A client request pipe must: h2
    /// buffers a chunk handed over whole, and nothing else bounds a backend
    /// that stops reading its socket. A server response pipe need not: a
    /// chunk the client's window already covers waits in h2 only on the
    /// transport, which the gateway bounds below hyper, so patch 005's
    /// whole-chunk fast path stays on and only flow-control stalls are timed
    /// here.
    fn times_buffered_bytes(&self) -> bool {
        self.signal.is_some()
    }

    /// Called while a chunk is ready but cannot be written. Reports whether
    /// the current stall has lasted the full bound.
    fn poll_stalled(&mut self, cx: &mut Context<'_>) -> bool {
        let timeout = self.timeout;
        let since = *self.stalled_since.get_or_insert_with(|| self.timer.now());
        // A bound too large to represent never fires.
        let Some(deadline) = since.checked_add(timeout) else {
            return false;
        };
        let sleep = self
            .sleep
            .get_or_insert_with(|| self.timer.sleep(timeout));
        if sleep.as_mut().poll(cx).is_pending() {
            return false;
        }
        let now = self.timer.now();
        if now >= deadline {
            return true;
        }
        // Fired for an earlier stall: sleep for the rest of this one. A fresh
        // sleep of a positive duration is pending; polling it registers the
        // waker. (A timer that reports it ready anyway is not trusted to
        // expire the stall: only the deadline above does that.)
        #[cfg(all(test, feature = "client"))]
        ferrum_body_write_timeout_tests::REARMS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *sleep = self.timer.sleep(deadline - now);
        let _ = sleep.as_mut().poll(cx);
        false
    }

    /// FERRUM PATCH 008: keep a wakeup at most one bound away without
    /// timing anything. A pipe waiting on a full send buffer with window in
    /// hand is not stalled, but h2 may take that window back without waking
    /// it; the stall is counted only from the wake that finds it closed. The
    /// one sleep is re-armed only once it has fired.
    fn keep_awake(&mut self, cx: &mut Context<'_>) {
        // Clamp a zero-duration bound to a nonzero probe interval so the
        // replacement sleep stays armed and never drops a future
        // `SETTINGS_INITIAL_WINDOW_SIZE` decrease.
        let probe = self.timeout.max(Duration::from_millis(1));
        let sleep = self.sleep.get_or_insert_with(|| self.timer.sleep(probe));
        if sleep.as_mut().poll(cx).is_ready() {
            *sleep = self.timer.sleep(probe);
            if sleep.as_mut().poll(cx).is_ready() {
                cx.waker().wake_by_ref();
            }
        }
    }

    /// A chunk was handed to h2: the stall, if any, is over.
    fn progressed(&mut self) {
        self.stalled_since = None;
    }
}

impl<S> PipeToSendStream<S>
where
    S: Body,
{
    fn new(stream: S, tx: SendStream<SendBuf<S::Data>>) -> PipeToSendStream<S> {
        PipeToSendStream {
            body_tx: tx,
            data_done: false,
            pending_data: None,
            write_timeout: None,
            queued: None,
            eos_sent: false,
            coalesce: None,
            stream,
        }
    }

    /// FERRUM PATCH 005: coalesce DATA frames that small window increments
    /// would otherwise cut. The wait needs the connection's timer to stay
    /// bounded; without one the pipe sends at every positive capacity.
    pub(crate) fn with_coalescing(mut self, timer: Time) -> Self {
        if !matches!(timer, Time::Empty) {
            self.coalesce = Some(Coalesce {
                timer,
                sleep: None,
                deadline: None,
            });
        }
        self
    }

    /// FERRUM PATCH 004: bound how long a polled chunk may wait to be written.
    /// FERRUM PATCH 008: server response pipes use it too, and track DATA
    /// handed to `h2` so flow-control stalls remain bounded per stream while
    /// awaiting the next frame or draining the final `END_STREAM` tail.
    pub(crate) fn with_write_timeout(mut self, write_timeout: WriteTimeout) -> Self {
        if !write_timeout.times_buffered_bytes() {
            self.queued = Some((Arc::new(QueuedSendProgress::new()), 0, 0));
        }
        self.write_timeout = Some(write_timeout);
        self
    }

    #[cfg(feature = "client")]
    fn send_reset(self: Pin<&mut Self>, reason: h2::Reason) {
        self.project().body_tx.send_reset(reason);
    }
}

impl<S> Future for PipeToSendStream<S>
where
    S: Body,
    S::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    type Output = crate::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut me = self.project();
        loop {
            // Register for RST_STREAM notification while we wait for the next
            // body chunk or for send capacity, so the task wakes up if the
            // peer resets the stream.
            if let Poll::Ready(reason) = me
                .body_tx
                .poll_reset(cx)
                .map_err(crate::Error::new_body_write)?
            {
                debug!("stream received RST_STREAM: {:?}", reason);
                return Poll::Ready(Err(crate::Error::new_body_write(::h2::Error::from(reason))));
            }

            // FERRUM PATCH 008: after queuing the final `END_STREAM` frame on
            // a server response stream with `response_write_timeout`, keep the
            // pipe alive until `h2` drains the queued bytes (or resets this
            // stream on a closed-window stall) so an orphaned tail cannot slip
            // past the stream-local bound.
            if *me.eos_sent {
                if let (Some(write_timeout), Some((progress, last_advanced, last_buffered))) =
                    (me.write_timeout.as_mut(), me.queued.as_mut())
                {
                    if me.body_tx.queued_send_state().0 == 0
                        || progress.remaining.load(Ordering::Acquire) == 0
                    {
                        return Poll::Ready(Ok(()));
                    }
                    progress.register(cx.waker());
                    if me.body_tx.queued_send_state().0 == 0
                        || progress.remaining.load(Ordering::Acquire) == 0
                    {
                        return Poll::Ready(Ok(()));
                    }
                    match poll_queued_write_timeout(
                        &mut me.body_tx,
                        write_timeout,
                        progress,
                        last_advanced,
                        last_buffered,
                        cx,
                    ) {
                        QueuedWritePoll::Drained => return Poll::Ready(Ok(())),
                        QueuedWritePoll::Waiting => return Poll::Pending,
                        QueuedWritePoll::TimedOut => {
                            debug!("queued response body tail timed out, resetting stream");
                            return Poll::Ready(Err(crate::Error::new_body_write(
                                "HTTP/2 response body write timed out",
                            )));
                        }
                    }
                }
                return Poll::Ready(Ok(()));
            }

            // FERRUM PATCH 002: a ready chunk must make progress with every
            // legal peer window. Waiting for a fixed minimum can deadlock when
            // the peer advertises a smaller stream window or only one byte of
            // connection capacity remains.
            if let Some((mut chunk, is_eos)) = me.pending_data.take() {
                let (mut capacity, mut assigned) = me.body_tx.capacity_and_assigned();
                // FERRUM PATCH 005: whether the stream already holds window
                // for the whole chunk. Then only the send buffer limits
                // `capacity`, and h2 frames the whole chunk from window it
                // already has, so no later increment can cut a small frame;
                // holding or splitting would only stall the pipe. A pipe with
                // a write-stall bound (patch 004) keeps splitting: the bound
                // can only time a chunk the pipe still holds, so a chunk
                // handed over whole would sit in h2 untimed.
                let mut covered = false;
                while chunk.has_remaining() {
                    // FERRUM PATCH 005: positive capacity is enough unless it
                    // is too small for a useful frame and the bounded wait
                    // for more is still running.
                    if capacity > 0 {
                        // FERRUM PATCH 008: a server response bound times
                        // only flow-control stalls, so it keeps this path.
                        covered = me.coalesce.is_some()
                            && me
                                .write_timeout
                                .as_ref()
                                .map_or(true, |bound| !bound.times_buffered_bytes())
                            && capacity < chunk.remaining()
                            && assigned >= chunk.remaining();
                        if covered
                            || !me.coalesce.as_mut().map_or(false, |coalesce| {
                                coalesce.should_hold(capacity, chunk.remaining(), cx)
                            })
                        {
                            break;
                        }
                    }
                    match me.body_tx.poll_capacity(cx) {
                        Poll::Pending => {
                            // FERRUM PATCH 004: a ready chunk that cannot be
                            // written is a write stall; bound it.
                            if capacity == 0 {
                                if let Some(write_timeout) = me.write_timeout.as_mut() {
                                    // FERRUM PATCH 008: refresh capacity and
                                    // assigned window after `poll_capacity`
                                    // returns `Pending` so a concurrent
                                    // `WINDOW_UPDATE` never loses to a stale
                                    // pre-poll snapshot. A server response
                                    // bound counts only a closed window (no
                                    // window assigned). A full send buffer
                                    // with window in hand waits on the
                                    // transport, which is bounded below
                                    // hyper; it ends any window stall. A
                                    // sleep stays armed all the same: a
                                    // SETTINGS_INITIAL_WINDOW_SIZE decrease
                                    // takes the assigned window back without
                                    // waking this task, so the next wake (at
                                    // most one bound later) must find the
                                    // closed window and start timing it.
                                    (capacity, assigned) = me.body_tx.capacity_and_assigned();
                                    if capacity > 0 {
                                        write_timeout.progressed();
                                        continue;
                                    }
                                    let queued_state = if !write_timeout.times_buffered_bytes()
                                        || me.queued.is_some()
                                    {
                                        Some(me.body_tx.queued_send_state())
                                    } else {
                                        None
                                    };
                                    let queued_assigned = queued_state.map_or(0, |(_, qa)| qa);
                                    if !write_timeout.times_buffered_bytes()
                                        && (assigned > 0 || queued_assigned > 0)
                                    {
                                        write_timeout.progressed();
                                        write_timeout.keep_awake(cx);
                                    } else {
                                        if let Some((progress, last_advanced, last_buffered)) =
                                            me.queued.as_mut()
                                        {
                                            let cur = progress.advanced.load(Ordering::Acquire);
                                            let buffered = queued_state.map_or(0, |(b, _)| b);
                                            if cur != *last_advanced || buffered < *last_buffered {
                                                *last_advanced = cur;
                                                *last_buffered = buffered;
                                                write_timeout.progressed();
                                            } else if buffered > *last_buffered {
                                                *last_buffered = buffered;
                                            }
                                        }
                                        if write_timeout.poll_stalled(cx) {
                                            // Recheck capacity, assigned
                                            // window, and queued progress
                                            // before sending CANCEL so a
                                            // renewed window that raced with
                                            // the timer wins.
                                            let (re_cap, re_assigned) =
                                                me.body_tx.capacity_and_assigned();
                                            if re_cap > 0 {
                                                capacity = re_cap;
                                                assigned = re_assigned;
                                                write_timeout.progressed();
                                                continue;
                                            }
                                            if !write_timeout.times_buffered_bytes()
                                                && re_assigned > 0
                                            {
                                                write_timeout.progressed();
                                                write_timeout.keep_awake(cx);
                                                *me.pending_data = Some((chunk, is_eos));
                                                return Poll::Pending;
                                            }
                                            if let Some((progress, last_advanced, last_buffered)) =
                                                me.queued.as_mut()
                                            {
                                                let recheck_adv =
                                                    progress.advanced.load(Ordering::Acquire);
                                                let (re_buffered, re_q_assigned) =
                                                    me.body_tx.queued_send_state();
                                                if re_q_assigned > 0 {
                                                    write_timeout.progressed();
                                                    write_timeout.keep_awake(cx);
                                                    *me.pending_data = Some((chunk, is_eos));
                                                    return Poll::Pending;
                                                }
                                                if recheck_adv != *last_advanced
                                                    || re_buffered < *last_buffered
                                                {
                                                    *last_advanced = recheck_adv;
                                                    *last_buffered = re_buffered;
                                                    write_timeout.progressed();
                                                    if !write_timeout.poll_stalled(cx) {
                                                        *me.pending_data = Some((chunk, is_eos));
                                                        return Poll::Pending;
                                                    }
                                                }
                                            }
                                            // Atomically check send capacity,
                                            // total assigned window (for server
                                            // response pipes), and queued-byte
                                            // progress under the `h2` streams
                                            // lock; publish any client timeout
                                            // signal BEFORE `send_reset` wakes
                                            // the response task.
                                            let require_zero_assigned =
                                                !write_timeout.times_buffered_bytes();
                                            let expected_buffered =
                                                me.queued.as_ref().map(|(_, _, lb)| *lb);
                                            let signal_ref = write_timeout.signal.as_ref();
                                            if !me.body_tx.reset_if_no_capacity(
                                                h2::Reason::CANCEL,
                                                require_zero_assigned,
                                                expected_buffered,
                                                || {
                                                    if let Some(signal) = signal_ref {
                                                        signal.mark_expired();
                                                    }
                                                },
                                            ) {
                                                // If a peer reset landed before
                                                // the lock, surface its reason
                                                // immediately instead of parking.
                                                if let Poll::Ready(reason) = me
                                                    .body_tx
                                                    .poll_reset(cx)
                                                    .map_err(crate::Error::new_body_write)?
                                                {
                                                    debug!(
                                                        "stream received RST_STREAM: {:?}",
                                                        reason
                                                    );
                                                    return Poll::Ready(Err(
                                                        crate::Error::new_body_write(
                                                            ::h2::Error::from(reason),
                                                        ),
                                                    ));
                                                }
                                                (capacity, assigned) =
                                                    me.body_tx.capacity_and_assigned();
                                                let after_queued =
                                                    if require_zero_assigned || me.queued.is_some()
                                                    {
                                                        Some(me.body_tx.queued_send_state())
                                                    } else {
                                                        None
                                                    };
                                                if let Some((
                                                    progress,
                                                    last_advanced,
                                                    last_buffered,
                                                )) = me.queued.as_mut()
                                                {
                                                    *last_advanced =
                                                        progress.advanced.load(Ordering::Acquire);
                                                    *last_buffered =
                                                        after_queued.map_or(0, |(b, _)| b);
                                                }
                                                write_timeout.progressed();
                                                if capacity > 0 {
                                                    continue;
                                                }
                                                let after_total_assigned =
                                                    after_queued.map_or(0, |(_, qa)| qa);
                                                if require_zero_assigned
                                                    && (assigned > 0 || after_total_assigned > 0)
                                                {
                                                    write_timeout.keep_awake(cx);
                                                } else if write_timeout.poll_stalled(cx) {
                                                    cx.waker().wake_by_ref();
                                                }
                                                *me.pending_data = Some((chunk, is_eos));
                                                return Poll::Pending;
                                            }
                                            debug!("body write timed out, resetting stream");
                                            // FERRUM PATCH 008: only a client
                                            // request carries a signal.
                                            let message = match write_timeout.signal.as_ref() {
                                                Some(_) => "HTTP/2 request body write timed out",
                                                None => "HTTP/2 response body write timed out",
                                            };
                                            return Poll::Ready(Err(crate::Error::new_body_write(
                                                message,
                                            )));
                                        }
                                    }
                                }
                            }
                            *me.pending_data = Some((chunk, is_eos));
                            return Poll::Pending;
                        }
                        Poll::Ready(Some(Ok(_))) => {
                            (capacity, assigned) = me.body_tx.capacity_and_assigned()
                        }
                        Poll::Ready(Some(Err(e))) => {
                            return Poll::Ready(Err(crate::Error::new_body_write(e)))
                        }
                        Poll::Ready(None) => {
                            return Poll::Ready(Err(crate::Error::new_body_write(
                                "send stream capacity unexpectedly closed",
                            )));
                        }
                    }
                }
                // FERRUM PATCH 005: hand h2 only the capacity it can frame
                // now. Given the whole chunk, h2 would buffer the rest and cut
                // a DATA frame from each later window increment.
                if let Some(coalesce) = me.coalesce.as_mut() {
                    coalesce.release();
                    if !covered && capacity > 0 && chunk.remaining() > capacity {
                        let head = chunk.copy_to_bytes(capacity);
                        let buf = match me.queued.as_ref() {
                            Some((progress, _, _)) => {
                                SendBuf::TrackedBytes(QueuedBuf::new(head, Arc::clone(progress)))
                            }
                            None => SendBuf::Bytes(head),
                        };
                        me.body_tx
                            .send_data(buf, false)
                            .map_err(crate::Error::new_body_write)?;
                        if let Some(write_timeout) = me.write_timeout.as_mut() {
                            write_timeout.progressed();
                        }
                        *me.pending_data = Some((chunk, is_eos));
                        continue;
                    }
                }
                let buf = match me.queued.as_ref() {
                    Some((progress, _, _)) => {
                        SendBuf::TrackedBuf(QueuedBuf::new(chunk, Arc::clone(progress)))
                    }
                    None => SendBuf::Buf(chunk),
                };
                me.body_tx
                    .send_data(buf, is_eos)
                    .map_err(crate::Error::new_body_write)?;
                if let Some(write_timeout) = me.write_timeout.as_mut() {
                    write_timeout.progressed();
                }
                if is_eos {
                    if me
                        .queued
                        .as_ref()
                        .is_some_and(|(p, _, _)| {
                            p.remaining.load(Ordering::Acquire) > 0
                                && me.body_tx.queued_send_state().0 > 0
                        })
                    {
                        *me.eos_sent = true;
                        continue;
                    }
                    return Poll::Ready(Ok(()));
                }
                continue;
            }

            // Poll the body before reserving capacity. An idle body must not
            // pin connection window needed by another stream.
            match me.stream.as_mut().poll_frame(cx) {
                Poll::Pending => {
                    // FERRUM PATCH 008: even while the body awaits its next
                    // frame, DATA still queued inside `h2`'s flow-controlled
                    // send queue stays bounded per-stream if the peer shrinks
                    // its window.
                    if let (Some(write_timeout), Some((progress, last_advanced, last_buffered))) =
                        (me.write_timeout.as_mut(), me.queued.as_mut())
                    {
                        if progress.remaining.load(Ordering::Acquire) > 0 {
                            if poll_queued_write_timeout(
                                &mut me.body_tx,
                                write_timeout,
                                progress,
                                last_advanced,
                                last_buffered,
                                cx,
                            ) == QueuedWritePoll::TimedOut
                            {
                                debug!("queued response body write timed out while awaiting next frame, resetting stream");
                                return Poll::Ready(Err(crate::Error::new_body_write(
                                    "HTTP/2 response body write timed out",
                                )));
                            }
                        } else {
                            write_timeout.progressed();
                        }
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Some(Ok(frame))) => {
                    if frame.is_data() {
                        let chunk = frame.into_data().unwrap_or_else(|_| unreachable!());
                        let is_eos = me.stream.is_end_stream();
                        trace!(
                            "send body chunk: {} bytes, eos={}",
                            chunk.remaining(),
                            is_eos,
                        );

                        // Reserve only real DATA, so an idle body pins no
                        // window, and reserve all of it: h2 assigns no more
                        // than what is asked for, and patch 005 decides on
                        // the assigned amount. Stock hyper reserves one byte
                        // here, which would read as a one-byte window.
                        me.body_tx.reserve_capacity(chunk.remaining());
                        *me.pending_data = Some((chunk, is_eos));
                        continue;
                    } else if frame.is_trailers() {
                        // no more DATA, so give any capacity back
                        me.body_tx.reserve_capacity(0);
                        me.body_tx
                            .send_trailers(frame.into_trailers().unwrap_or_else(|_| unreachable!()))
                            .map_err(crate::Error::new_body_write)?;
                        if me
                            .queued
                            .as_ref()
                            .is_some_and(|(p, _, _)| {
                                p.remaining.load(Ordering::Acquire) > 0
                                    && me.body_tx.queued_send_state().0 > 0
                            })
                        {
                            *me.eos_sent = true;
                            continue;
                        }
                        return Poll::Ready(Ok(()));
                    } else {
                        trace!("discarding unknown frame");
                        // loop again
                    }
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(me.body_tx.on_user_err(e))),
                Poll::Ready(None) => {
                    // no more frames means we're done here
                    // but at this point, we haven't sent an EOS DATA, or
                    // any trailers, so send an empty EOS DATA.
                    me.body_tx.send_eos_frame()?;
                    if me
                        .queued
                        .as_ref()
                        .is_some_and(|(p, _, _)| {
                            p.remaining.load(Ordering::Acquire) > 0
                                && me.body_tx.queued_send_state().0 > 0
                        })
                    {
                        *me.eos_sent = true;
                        continue;
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

trait SendStreamExt {
    fn on_user_err<E>(&mut self, err: E) -> crate::Error
    where
        E: Into<Box<dyn std::error::Error + Send + Sync>>;
    fn send_eos_frame(&mut self) -> crate::Result<()>;
}

impl<B: Buf> SendStreamExt for SendStream<SendBuf<B>> {
    fn on_user_err<E>(&mut self, err: E) -> crate::Error
    where
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let err = crate::Error::new_user_body(err);
        debug!("send body user stream error: {}", err);
        self.send_reset(err.h2_reason());
        err
    }

    fn send_eos_frame(&mut self) -> crate::Result<()> {
        trace!("send body eos");
        self.send_data(SendBuf::None, true)
            .map_err(crate::Error::new_body_write)
    }
}

#[repr(usize)]
enum SendBuf<B> {
    Buf(B),
    Cursor(upgrade::TrackedCursor),
    None,
    // FERRUM PATCH 005: the leading part of a chunk split at the assigned
    // capacity.
    Bytes(Bytes),
    // FERRUM PATCH 008: response DATA tracked until h2 frames or drops it.
    TrackedBuf(QueuedBuf<B>),
    TrackedBytes(QueuedBuf<Bytes>),
}

impl<B: Buf> Buf for SendBuf<B> {
    #[inline]
    fn remaining(&self) -> usize {
        match self {
            Self::Buf(b) => b.remaining(),
            Self::Cursor(c) => Buf::remaining(c),
            Self::None => 0,
            Self::Bytes(b) => b.remaining(),
            Self::TrackedBuf(b) => b.remaining(),
            Self::TrackedBytes(b) => b.remaining(),
        }
    }

    #[inline]
    fn chunk(&self) -> &[u8] {
        match self {
            Self::Buf(b) => b.chunk(),
            Self::Cursor(c) => c.chunk(),
            Self::None => &[],
            Self::Bytes(b) => b.chunk(),
            Self::TrackedBuf(b) => b.chunk(),
            Self::TrackedBytes(b) => b.chunk(),
        }
    }

    #[inline]
    fn advance(&mut self, cnt: usize) {
        match self {
            Self::Buf(b) => b.advance(cnt),
            Self::Cursor(c) => c.advance(cnt),
            Self::None => {}
            Self::Bytes(b) => b.advance(cnt),
            Self::TrackedBuf(b) => b.advance(cnt),
            Self::TrackedBytes(b) => b.advance(cnt),
        }
    }

    fn copy_to_bytes(&mut self, len: usize) -> Bytes {
        match self {
            Self::Buf(b) => b.copy_to_bytes(len),
            Self::Cursor(c) => c.copy_to_bytes(len),
            Self::None => {
                assert_eq!(len, 0);
                Bytes::new()
            }
            Self::Bytes(b) => b.copy_to_bytes(len),
            Self::TrackedBuf(b) => b.copy_to_bytes(len),
            Self::TrackedBytes(b) => b.copy_to_bytes(len),
        }
    }

    fn chunks_vectored<'data>(&'data self, dst: &mut [IoSlice<'data>]) -> usize {
        match self {
            Self::Buf(b) => b.chunks_vectored(dst),
            Self::Cursor(c) => c.chunks_vectored(dst),
            Self::None => 0,
            Self::Bytes(b) => b.chunks_vectored(dst),
            Self::TrackedBuf(b) => b.chunks_vectored(dst),
            Self::TrackedBytes(b) => b.chunks_vectored(dst),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_connection_headers_multiple_values() {
        let mut headers = HeaderMap::new();
        headers.append(CONNECTION, "x-a".parse().unwrap());
        headers.append(CONNECTION, "x-b, x-c".parse().unwrap());
        headers.insert("x-a", "1".parse().unwrap());
        headers.insert("x-b", "2".parse().unwrap());
        headers.insert("x-c", "3".parse().unwrap());
        headers.insert("x-d", "4".parse().unwrap());

        strip_connection_headers(&mut headers, MessageKind::Request);

        assert_eq!(headers.len(), 1);
        assert!(headers.contains_key("x-d"));
    }
}

#[cfg(test)]
mod ferrum_h2_flow_control_progress_tests {
    //! FERRUM PATCH 002 regressions (hyperium/hyper#4212): every positive
    //! amount of assigned send capacity must allow a ready body to progress.
    use bytes::Bytes;
    use http_body_util::Full;

    use super::{PipeToSendStream, SendBuf};

    #[tokio::test]
    async fn body_progresses_with_a_peer_window_below_one_kibibyte() {
        const PEER_STREAM_WINDOW: u32 = 512;
        const BODY_LEN: usize = 2048;

        let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
        let (received_tx, received_rx) = tokio::sync::oneshot::channel::<usize>();

        tokio::spawn(async move {
            let mut builder = h2::server::Builder::new();
            builder.initial_window_size(PEER_STREAM_WINDOW);
            let mut conn = builder
                .handshake::<_, Bytes>(server_io)
                .await
                .expect("server handshake");
            let (request, response) = conn.accept().await.unwrap().unwrap();
            tokio::spawn(async move { while conn.accept().await.is_some() {} });

            let _response = response;
            let mut body = request.into_body();
            let mut received = 0;
            while let Some(frame) = body.data().await {
                let data = frame.expect("request DATA");
                received += data.len();
                body.flow_control()
                    .release_capacity(data.len())
                    .expect("release receive capacity");
            }
            let _ = received_tx.send(received);
        });

        let (mut client, conn) = h2::client::Builder::new()
            .handshake::<_, SendBuf<Bytes>>(client_io)
            .await
            .expect("client handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let (_response, send) = client
            .send_request(http::Request::post("http://t/body").body(()).unwrap(), false)
            .unwrap();
        let pipe = PipeToSendStream::new(Full::new(Bytes::from(vec![b'B'; BODY_LEN])), send);
        tokio::spawn(pipe);

        let received = tokio::time::timeout(std::time::Duration::from_secs(5), received_rx)
            .await
            .expect("body must make progress with a 512-byte peer stream window")
            .expect("received_rx");
        assert_eq!(received, BODY_LEN);
    }

    #[tokio::test]
    async fn body_uses_the_last_byte_of_connection_capacity() {
        // Leave exactly one byte of the 65535-byte initial connection window.
        const STREAM_A_LEN: usize = 65534;
        const STREAM_B_LEN: usize = 10_000;

        let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
        let (stream_a_full_tx, stream_a_full_rx) = tokio::sync::oneshot::channel::<()>();
        let (first_b_tx, first_b_rx) = tokio::sync::oneshot::channel::<usize>();

        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.expect("server handshake");
            let (req_a, respond_a) = conn.accept().await.unwrap().unwrap();
            tokio::spawn(async move {
                let _respond_a = respond_a;
                let mut body_a = req_a.into_body();
                let mut received = 0usize;
                while received < STREAM_A_LEN {
                    match body_a.data().await {
                        Some(Ok(f)) => received += f.len(),
                        _ => return,
                    }
                }
                let _ = stream_a_full_tx.send(());
                std::future::pending::<()>().await;
            });
            let (req_b, _respond_b) = conn.accept().await.unwrap().unwrap();
            // Keep the connection driven for the rest of the test.
            tokio::spawn(async move { while conn.accept().await.is_some() {} });
            let mut body_b = req_b.into_body();
            if let Some(Ok(first)) = body_b.data().await {
                let _ = first_b_tx.send(first.len());
            }
            std::future::pending::<()>().await;
        });

        let (mut client, conn) = h2::client::Builder::new()
            .handshake::<_, SendBuf<Bytes>>(client_io)
            .await
            .expect("client handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        // Stream A spends the connection window down to one byte.
        let (_resp_a, mut send_a) = client
            .send_request(http::Request::post("http://t/a").body(()).unwrap(), false)
            .unwrap();
        send_a.reserve_capacity(STREAM_A_LEN);
        let mut sent = 0;
        while sent < STREAM_A_LEN {
            let take = (STREAM_A_LEN - sent).min(16_384);
            send_a
                .send_data(SendBuf::Buf(Bytes::from(vec![b'A'; take])), false)
                .unwrap();
            sent += take;
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), stream_a_full_rx)
            .await
            .expect("stream A must consume all but one byte of connection capacity")
            .expect("stream_a_full_rx");

        // Stream B pipes a 10 KB body against that one byte.
        let mut client = client.ready().await.expect("client ready");
        let (_resp_b, send_b) = client
            .send_request(http::Request::post("http://t/b").body(()).unwrap(), false)
            .unwrap();
        let pipe = PipeToSendStream::new(Full::new(Bytes::from(vec![b'B'; STREAM_B_LEN])), send_b);
        tokio::spawn(pipe);

        let first_b = tokio::time::timeout(std::time::Duration::from_secs(5), first_b_rx)
            .await
            .expect("stream B must use the remaining connection capacity")
            .expect("first_b_rx");
        assert_eq!(first_b, 1);
    }
}

#[cfg(all(test, feature = "client"))]
mod ferrum_body_write_timeout_tests {
    //! FERRUM PATCH 004: `Http2BodyWriteTimeout` bounds how long a request
    //! body chunk may wait to be written, and nothing else.
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use http_body_util::{BodyExt, Full, StreamBody};

    use crate::common::io::Compat;
    use crate::ext::Http2BodyWriteTimeout;
    use crate::rt::{Sleep, Timer};

    #[derive(Clone)]
    struct TokioExecutor;

    impl<F> crate::rt::Executor<F> for TokioExecutor
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        fn execute(&self, fut: F) {
            tokio::spawn(fut);
        }
    }

    #[derive(Clone)]
    struct TokioTimer;

    struct TokioSleep(Pin<Box<tokio::time::Sleep>>);

    impl Future for TokioSleep {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            self.0.as_mut().poll(cx)
        }
    }

    impl Sleep for TokioSleep {}

    impl Timer for TokioTimer {
        fn sleep(&self, duration: Duration) -> Pin<Box<dyn Sleep>> {
            Box::pin(TokioSleep(Box::pin(tokio::time::sleep(duration))))
        }
        fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn Sleep>> {
            Box::pin(TokioSleep(Box::pin(tokio::time::sleep_until(deadline.into()))))
        }
    }

    const TIMEOUT: Duration = Duration::from_millis(150);

    async fn client(
        io: tokio::io::DuplexStream,
        timer: bool,
    ) -> crate::client::conn::http2::SendRequest<
        http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible>,
    > {
        let mut builder = crate::client::conn::http2::Builder::new(TokioExecutor);
        if timer {
            builder.timer(TokioTimer);
        }
        let (sender, conn) = builder.handshake(Compat::new(io)).await.expect("handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
    }

    fn request(
        body: http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible>,
        signal: &Http2BodyWriteTimeout,
    ) -> http::Request<http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible>> {
        let mut req = http::Request::post("http://t/").body(body).unwrap();
        req.extensions_mut().insert(signal.clone());
        req
    }

    /// A backend that never reads (so never opens the window) gets the stream
    /// reset with CANCEL once the timeout passes, and the signal reports it.
    #[tokio::test]
    async fn a_backend_that_stops_reading_trips_the_timeout() {
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let (reset_tx, reset_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (req, _respond) = conn.accept().await.unwrap().unwrap();
            tokio::spawn(async move { while conn.accept().await.is_some() {} });
            let mut body = req.into_body();
            // Take the first window's worth but never release capacity.
            let outcome = loop {
                match body.data().await {
                    Some(Ok(_)) => continue,
                    Some(Err(e)) => break e.reason(),
                    None => break None,
                }
            };
            let _ = reset_tx.send(outcome);
            std::future::pending::<()>().await;
        });
        let mut sender = client(client_io, true).await;
        let signal = Http2BodyWriteTimeout::new(TIMEOUT);
        let started = Instant::now();
        // An upload arrives as a run of chunks (one per inbound DATA frame).
        // h2 buffers the chunk it was handed; the stall shows on the next one.
        let chunks: Vec<Result<http_body::Frame<Bytes>, std::convert::Infallible>> = (0..16)
            .map(|_| Ok(http_body::Frame::data(Bytes::from(vec![b'x'; 16 * 1024]))))
            .collect();
        let body = StreamBody::new(futures_util::stream::iter(chunks)).boxed();
        let _response = sender.send_request(request(body, &signal));
        let reason = tokio::time::timeout(Duration::from_secs(5), reset_rx)
            .await
            .expect("the stalled stream is reset")
            .unwrap();
        assert_eq!(reason, Some(h2::Reason::CANCEL));
        assert!(signal.expired());
        assert!(started.elapsed() >= TIMEOUT);
    }

    /// The early fires that `poll_stalled` re-arms. Every pipe in this module
    /// shares it, so tests compare deltas.
    pub(super) static REARMS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn chunks(n: usize, len: usize, fill: u8) -> http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible> {
        let frames: Vec<Result<http_body::Frame<Bytes>, std::convert::Infallible>> = (0..n)
            .map(|_| Ok(http_body::Frame::data(Bytes::from(vec![fill; len]))))
            .collect();
        StreamBody::new(futures_util::stream::iter(frames)).boxed()
    }

    /// A server whose stream window holds one chunk: every further chunk
    /// stalls until the server releases capacity, `release_after` after it
    /// read the previous one. Reports the bytes received.
    async fn window_limited_server(
        server_io: tokio::io::DuplexStream,
        window: u32,
        release_after: Duration,
        done_tx: tokio::sync::oneshot::Sender<usize>,
    ) {
        let mut conn = h2::server::Builder::new()
            .initial_window_size(window)
            .handshake::<_, Bytes>(server_io)
            .await
            .unwrap();
        let (req, mut respond) = conn.accept().await.unwrap().unwrap();
        tokio::spawn(async move { while conn.accept().await.is_some() {} });
        let mut body = req.into_body();
        let mut received = 0;
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            received += chunk.len();
            tokio::time::sleep(release_after).await;
            body.flow_control().release_capacity(chunk.len()).unwrap();
        }
        respond.send_response(http::Response::new(()), true).unwrap();
        let _ = done_tx.send(received);
    }

    /// Time spent waiting on the request body (a slow client) is never a
    /// write stall, even while the stream window is exhausted: the client
    /// fills the window and then pauses for several bounds before the
    /// server, slower still, opens it again.
    #[tokio::test]
    async fn a_slow_client_body_never_trips_the_timeout() {
        const CHUNK: usize = 16 * 1024;
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        // The server holds the window closed for 2 bounds after each chunk.
        tokio::spawn(window_limited_server(server_io, CHUNK as u32, TIMEOUT * 2, done_tx));
        let mut sender = client(client_io, true).await;
        let signal = Http2BodyWriteTimeout::new(TIMEOUT);
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<http_body::Frame<Bytes>, std::convert::Infallible>>(1);
        let body = StreamBody::new(tokio_stream_from(rx)).boxed();
        let response = sender.send_request(request(body, &signal));
        tokio::spawn(async move {
            for _ in 0..3 {
                // One chunk fills the window; the client then waits 3 bounds,
                // longer than the server keeps the window closed, so no chunk
                // is ever ready while capacity is missing.
                tx.send(Ok(http_body::Frame::data(Bytes::from(vec![b'y'; CHUNK]))))
                    .await
                    .unwrap();
                tokio::time::sleep(TIMEOUT * 3).await;
            }
        });
        let response = tokio::time::timeout(Duration::from_secs(10), response)
            .await
            .expect("response")
            .expect("request succeeds");
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(done_rx.await.unwrap(), 3 * CHUNK);
        assert!(!signal.expired());
    }

    /// A backend that keeps opening the window, each time sooner than the
    /// bound, completes an upload that stalls on every chunk and takes many
    /// bounds overall. The sleep armed on the first stall fires during a later
    /// stall and must re-arm for that stall instead of expiring it.
    #[tokio::test]
    async fn steady_progress_rearms_the_timeout() {
        const CHUNK: usize = 16 * 1024;
        const CHUNKS: usize = 12;
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(window_limited_server(server_io, CHUNK as u32, TIMEOUT / 3, done_tx));
        let mut sender = client(client_io, true).await;
        let signal = Http2BodyWriteTimeout::new(TIMEOUT);
        let rearms_before = REARMS.load(std::sync::atomic::Ordering::Relaxed);
        let started = Instant::now();
        let response = tokio::time::timeout(
            Duration::from_secs(10),
            sender.send_request(request(chunks(CHUNKS, CHUNK, b'z'), &signal)),
        )
        .await
        .expect("response")
        .expect("request succeeds");
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(done_rx.await.unwrap(), CHUNKS * CHUNK);
        assert!(!signal.expired());
        assert!(
            started.elapsed() > TIMEOUT * 2,
            "the upload must outlast several bounds for this test to mean anything"
        );
        assert!(
            REARMS.load(std::sync::atomic::Ordering::Relaxed) > rearms_before,
            "an early fire must have been re-armed for a later stall"
        );
    }

    /// A bound too large to represent as an instant never fires and never
    /// panics.
    #[tokio::test]
    async fn an_unrepresentable_bound_never_fires() {
        const CHUNK: usize = 16 * 1024;
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(window_limited_server(server_io, CHUNK as u32, Duration::from_millis(20), done_tx));
        let mut sender = client(client_io, true).await;
        let signal = Http2BodyWriteTimeout::new(Duration::MAX);
        let response = tokio::time::timeout(
            Duration::from_secs(10),
            sender.send_request(request(chunks(4, CHUNK, b'm'), &signal)),
        )
        .await
        .expect("response")
        .expect("request succeeds");
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(done_rx.await.unwrap(), 4 * CHUNK);
        assert!(!signal.expired());
    }

    /// Without a timer the bound cannot be enforced, so the request fails
    /// instead of sending an unbounded body.
    #[tokio::test]
    async fn a_timeout_without_a_timer_fails_the_request() {
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            while conn.accept().await.is_some() {}
        });
        let mut sender = client(client_io, false).await;
        let signal = Http2BodyWriteTimeout::new(TIMEOUT);
        let body = Full::new(Bytes::from_static(b"data")).boxed();
        let result = sender.send_request(request(body, &signal)).await;
        assert!(result.is_err());
    }

    fn tokio_stream_from<T>(
        mut rx: tokio::sync::mpsc::Receiver<T>,
    ) -> impl futures_core::Stream<Item = T> {
        futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))
    }
}

#[cfg(all(test, feature = "client"))]
mod ferrum_h2_small_window_coalescing_tests {
    //! FERRUM PATCH 005: capacity that a peer opens a few bytes at a time is
    //! coalesced into useful DATA frames, the end of a body is never held,
    //! and a window that never reaches a useful frame still progresses once
    //! the bounded wait ends.
    //!
    //! The peer speaks raw frames so it controls every WINDOW_UPDATE, and the
    //! runtime's clock is paused: the bounded wait elapses only while every
    //! task is idle, so frame sizes do not depend on machine speed.
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use http_body_util::Full;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::{MAX_COALESCE_WAIT, MIN_COALESCED_DATA_FRAME};
    use crate::common::io::Compat;
    use crate::rt::{Sleep, Timer};

    #[derive(Clone)]
    struct TokioExecutor;

    impl<F> crate::rt::Executor<F> for TokioExecutor
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        fn execute(&self, fut: F) {
            tokio::spawn(fut);
        }
    }

    struct TokioTimer;

    struct TokioSleep(Pin<Box<tokio::time::Sleep>>);

    impl Future for TokioSleep {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            self.0.as_mut().poll(cx)
        }
    }

    impl Sleep for TokioSleep {}

    impl Timer for TokioTimer {
        fn sleep(&self, duration: Duration) -> Pin<Box<dyn Sleep>> {
            Box::pin(TokioSleep(Box::pin(tokio::time::sleep(duration))))
        }
        fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn Sleep>> {
            Box::pin(TokioSleep(Box::pin(tokio::time::sleep_until(deadline.into()))))
        }
        // The paused clock moves tokio's time, not the system's.
        fn now(&self) -> Instant {
            tokio::time::Instant::now().into_std()
        }
    }

    /// Every connection starts with this much connection window; SETTINGS
    /// cannot change it.
    const INITIAL_CONNECTION_WINDOW: usize = 65_535;
    /// How far the peer opens the connection window at a time.
    const INCREMENT: u32 = 32;

    const DATA: u8 = 0x0;
    const SETTINGS: u8 = 0x4;
    const PING: u8 = 0x6;
    const WINDOW_UPDATE: u8 = 0x8;
    const END_STREAM: u8 = 0x1;
    const ACK: u8 = 0x1;

    fn frame(kind: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + payload.len());
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
        out.push(kind);
        out.push(flags);
        out.extend_from_slice(&stream_id.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// A raw HTTP/2 server that records the length and END_STREAM flag of
    /// every request DATA frame.
    struct Peer {
        io: tokio::io::DuplexStream,
        frames: Vec<(usize, bool)>,
        received: usize,
    }

    impl Peer {
        async fn accept(mut io: tokio::io::DuplexStream) -> Peer {
            let mut preface = [0u8; 24];
            io.read_exact(&mut preface).await.expect("client preface");
            assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
            // SETTINGS_INITIAL_WINDOW_SIZE = 1 MiB: only the connection
            // window ever limits the client.
            io.write_all(&frame(SETTINGS, 0, 0, &[0, 4, 0, 0x10, 0, 0]))
                .await
                .expect("server SETTINGS");
            Peer {
                io,
                frames: Vec::new(),
                received: 0,
            }
        }

        /// Reads frames until `total` body bytes have arrived.
        async fn read_body_until(&mut self, total: usize) {
            while self.received < total {
                let mut head = [0u8; 9];
                self.io.read_exact(&mut head).await.expect("frame header");
                let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
                let mut payload = vec![0u8; len];
                self.io.read_exact(&mut payload).await.expect("frame payload");
                match (head[3], head[4]) {
                    (DATA, flags) => {
                        self.received += len;
                        self.frames.push((len, flags & END_STREAM != 0));
                    }
                    (SETTINGS, flags) if flags & ACK == 0 => {
                        self.io
                            .write_all(&frame(SETTINGS, ACK, 0, &[]))
                            .await
                            .expect("SETTINGS ACK");
                    }
                    (PING, flags) if flags & ACK == 0 => {
                        self.io
                            .write_all(&frame(PING, ACK, 0, &payload))
                            .await
                            .expect("PING ACK");
                    }
                    _ => {}
                }
            }
        }

        /// Opens the connection window by `INCREMENT` bytes, then yields so
        /// the client handles it before the next one arrives. Yielding never
        /// advances the paused clock.
        async fn grant(&mut self) {
            self.io
                .write_all(&frame(WINDOW_UPDATE, 0, 0, &INCREMENT.to_be_bytes()))
                .await
                .expect("WINDOW_UPDATE");
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
        }
    }

    async fn client(
        io: tokio::io::DuplexStream,
        timer: bool,
    ) -> crate::client::conn::http2::SendRequest<Full<Bytes>> {
        let mut builder = crate::client::conn::http2::Builder::new(TokioExecutor);
        if timer {
            builder.timer(TokioTimer);
        }
        let (sender, conn) = builder.handshake(Compat::new(io)).await.expect("handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
    }

    fn upload(len: usize) -> http::Request<Full<Bytes>> {
        http::Request::post("http://t/")
            .body(Full::new(Bytes::from(vec![b'x'; len])))
            .unwrap()
    }

    fn small_non_final_frames(frames: &[(usize, bool)]) -> usize {
        frames
            .iter()
            .filter(|(len, end_stream)| !end_stream && *len < MIN_COALESCED_DATA_FRAME)
            .count()
    }

    /// Uploads a body against a peer that, once the initial connection window
    /// is spent, opens it `INCREMENT` bytes at a time, `grants` times, without
    /// waiting for the bytes it allows. Returns the DATA frames sent after the
    /// initial window.
    async fn frames_after_initial_window(timer: bool, grants: usize) -> Vec<(usize, bool)> {
        let body_len = INITIAL_CONNECTION_WINDOW + grants * INCREMENT as usize;
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let peer = tokio::spawn(async move {
            let mut peer = Peer::accept(server_io).await;
            peer.read_body_until(INITIAL_CONNECTION_WINDOW).await;
            let initial = peer.frames.len();
            for _ in 0..grants {
                peer.grant().await;
            }
            peer.read_body_until(body_len).await;
            assert_eq!(peer.received, body_len);
            peer.frames.split_off(initial)
        });
        let mut sender = client(client_io, timer).await;
        let _response = sender.send_request(upload(body_len));
        tokio::time::timeout(Duration::from_secs(5), peer)
            .await
            .expect("the upload completes")
            .expect("peer")
    }

    /// A chunk the stream already holds window for is handed to h2 whole,
    /// even when the send buffer caps `capacity` below it: h2 frames it at
    /// its maximum frame size rather than in send-buffer-sized pieces, and
    /// the pipe never waits for that buffer to drain mid-chunk. Needs the
    /// vendored h2's `SendStream::assigned_capacity` (h2 patch 003); against
    /// stock h2 the chunk is split at the send-buffer capacity.
    #[tokio::test(start_paused = true)]
    async fn a_chunk_within_the_assigned_window_is_not_split_at_the_send_buffer() {
        const SEND_BUFFER: usize = 10_000;
        // Inside the 65,535-byte initial connection window and the peer's
        // 1 MiB stream window, so the whole chunk is assigned at once.
        const BODY: usize = 60_000;
        const MAX_FRAME: usize = 16_384;

        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let peer = tokio::spawn(async move {
            let mut peer = Peer::accept(server_io).await;
            peer.read_body_until(BODY).await;
            peer.frames
        });
        let mut builder = crate::client::conn::http2::Builder::new(TokioExecutor);
        builder.timer(TokioTimer).max_send_buf_size(SEND_BUFFER);
        let (mut sender, conn) = builder
            .handshake(Compat::new(client_io))
            .await
            .expect("handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let _response = sender.send_request(upload(BODY));
        let frames = tokio::time::timeout(Duration::from_secs(5), peer)
            .await
            .expect("the upload completes")
            .expect("peer");
        let total: usize = frames.iter().map(|(len, _)| len).sum();
        assert_eq!(total, BODY);
        let (last, rest) = frames.split_last().expect("DATA frames");
        assert!(last.1, "the last frame ends the stream: {frames:?}");
        assert!(
            rest.iter().all(|(len, _)| *len == MAX_FRAME),
            "every non-final frame is a full {MAX_FRAME}-byte frame: {frames:?}"
        );
    }

    /// The response direction: the server's body pipe hands a chunk the
    /// client's window already covers to h2 whole, even when the send buffer
    /// caps `capacity` below it. This is the frontend leg, where a backend's
    /// 1 MiB response chunk meets the 400 KiB default server send buffer.
    /// Needs the vendored h2 (h2 patch 003), like the request-direction test.
    #[tokio::test(start_paused = true)]
    async fn a_response_chunk_within_the_assigned_window_is_not_split_at_the_send_buffer() {
        const SEND_BUFFER: usize = 10_000;
        // Inside the 65,535-byte initial connection and stream windows.
        const BODY: usize = 60_000;
        const MAX_FRAME: usize = 16_384;
        const HEADERS: u8 = 0x1;
        const END_HEADERS: u8 = 0x4;

        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let mut builder = crate::server::conn::http2::Builder::new(TokioExecutor);
        builder.timer(TokioTimer).max_send_buf_size(SEND_BUFFER);
        let body = Bytes::from(vec![b'x'; BODY]);
        let service = crate::service::service_fn(move |_request| {
            let response = http::Response::new(Full::new(body.clone()));
            async move { Ok::<_, std::convert::Infallible>(response) }
        });
        let connection = builder.serve_connection(Compat::new(server_io), service);
        tokio::spawn(async move {
            let _ = connection.await;
        });

        let client = tokio::spawn(async move {
            let mut io = client_io;
            io.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                .await
                .expect("client preface");
            io.write_all(&frame(SETTINGS, 0, 0, &[]))
                .await
                .expect("SETTINGS");
            // GET http://t/ from the static table, with a literal authority.
            let block = [0x82, 0x86, 0x84, 0x01, 0x01, b't'];
            io.write_all(&frame(HEADERS, END_STREAM | END_HEADERS, 1, &block))
                .await
                .expect("HEADERS");
            let mut frames = Vec::new();
            loop {
                let mut head = [0u8; 9];
                io.read_exact(&mut head).await.expect("frame header");
                let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
                let mut payload = vec![0u8; len];
                io.read_exact(&mut payload).await.expect("frame payload");
                match (head[3], head[4]) {
                    (DATA, flags) => {
                        frames.push((len, flags & END_STREAM != 0));
                        if flags & END_STREAM != 0 {
                            return frames;
                        }
                    }
                    (SETTINGS, flags) if flags & ACK == 0 => {
                        io.write_all(&frame(SETTINGS, ACK, 0, &[]))
                            .await
                            .expect("SETTINGS ACK");
                    }
                    _ => {}
                }
            }
        });
        let frames = tokio::time::timeout(Duration::from_secs(5), client)
            .await
            .expect("the response completes")
            .expect("client");
        let total: usize = frames.iter().map(|(len, _)| len).sum();
        assert_eq!(total, BODY);
        let (last, rest) = frames.split_last().expect("DATA frames");
        assert!(last.1, "the last frame ends the stream: {frames:?}");
        assert!(
            rest.iter().all(|(len, _)| *len == MAX_FRAME),
            "every non-final frame is a full {MAX_FRAME}-byte frame: {frames:?}"
        );
    }

    /// Control: without a timer the pipe cannot bound a wait, so it sends at
    /// every positive capacity and each increment leaves as its own DATA
    /// frame. This is the run of small frames that an h2 0.4.16+ receiver
    /// charges against its budget.
    #[tokio::test(start_paused = true)]
    async fn without_a_timer_each_increment_is_its_own_frame() {
        const GRANTS: usize = 128;
        let frames = frames_after_initial_window(false, GRANTS).await;
        assert!(
            small_non_final_frames(&frames) >= GRANTS / 2,
            "expected a run of small DATA frames: {frames:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn small_window_increments_coalesce_into_useful_frames() {
        const GRANTS: usize = 128;
        let frames = frames_after_initial_window(true, GRANTS).await;
        let total: usize = frames.iter().map(|(len, _)| len).sum();
        assert_eq!(total, GRANTS * INCREMENT as usize);
        assert_eq!(
            small_non_final_frames(&frames),
            0,
            "window increments must coalesce into frames of at least \
             {MIN_COALESCED_DATA_FRAME} bytes: {frames:?}"
        );
    }

    /// A peer that opens its window only after it has received the bytes it
    /// allowed never lets capacity reach a useful frame. Each increment is
    /// held for the bounded wait and then sent anyway. The last piece of the
    /// body is useful at its own length, so it is not held at all.
    #[tokio::test(start_paused = true)]
    async fn a_window_below_a_useful_frame_progresses_after_the_bounded_wait() {
        const ROUNDS: usize = 8;
        let body_len = INITIAL_CONNECTION_WINDOW + ROUNDS * INCREMENT as usize;
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let peer = tokio::spawn(async move {
            let mut peer = Peer::accept(server_io).await;
            peer.read_body_until(INITIAL_CONNECTION_WINDOW).await;
            let initial = peer.frames.len();
            let mut waits = Vec::with_capacity(ROUNDS);
            for _ in 0..ROUNDS {
                let started = tokio::time::Instant::now();
                let target = peer.received + INCREMENT as usize;
                peer.grant().await;
                peer.read_body_until(target).await;
                waits.push(started.elapsed());
            }
            (peer.frames.split_off(initial), waits)
        });
        let mut sender = client(client_io, true).await;
        let _response = sender.send_request(upload(body_len));
        let (frames, waits) = tokio::time::timeout(Duration::from_secs(5), peer)
            .await
            .expect("the upload completes")
            .expect("peer");
        assert_eq!(frames.len(), ROUNDS, "{frames:?}");
        assert!(
            frames.iter().all(|(len, _)| *len == INCREMENT as usize),
            "{frames:?}"
        );
        assert!(frames[ROUNDS - 1].1, "the last frame ends the stream");
        for wait in &waits[..ROUNDS - 1] {
            assert!(*wait >= MAX_COALESCE_WAIT, "held for the bounded wait: {waits:?}");
            assert!(*wait < MAX_COALESCE_WAIT * 4, "and no longer: {waits:?}");
        }
        assert!(
            waits[ROUNDS - 1] < MAX_COALESCE_WAIT,
            "the end of the body is not held: {waits:?}"
        );
    }
}

#[cfg(all(test, feature = "server"))]
mod ferrum_response_write_timeout_pipe_tests {
    //! FERRUM PATCH 008: direct `PipeToSendStream` regression proving the
    //! held-chunk path never arms `stalled_since` while queued DATA still
    //! holds assigned flow-control credit (`queued_assigned > 0`).
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use std::task::{Context, Poll, Waker};
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use http_body::{Body, Frame};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    #[allow(unused_imports)]
    use super::CapacityAndAssigned;
    use super::{PipeToSendStream, SendBuf, WriteTimeout};
    use crate::common::time::Time;
    use crate::rt::{Sleep, Timer};

    struct TokioSleep(Pin<Box<tokio::time::Sleep>>);

    impl Future for TokioSleep {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            self.0.as_mut().poll(cx)
        }
    }

    impl Sleep for TokioSleep {}

    struct TokioTimer;

    impl Timer for TokioTimer {
        fn sleep(&self, duration: Duration) -> Pin<Box<dyn Sleep>> {
            Box::pin(TokioSleep(Box::pin(tokio::time::sleep(duration))))
        }
        fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn Sleep>> {
            Box::pin(TokioSleep(Box::pin(tokio::time::sleep_until(deadline.into()))))
        }
        fn now(&self) -> Instant {
            tokio::time::Instant::now().into_std()
        }
    }

    struct BudgetedRead<T> {
        inner: T,
        read_budget: Arc<AtomicUsize>,
        waker: Arc<Mutex<Option<Waker>>>,
    }

    impl<T: AsyncRead + Unpin> AsyncRead for BudgetedRead<T> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let budget = self.read_budget.load(Ordering::SeqCst);
            if budget == 0 {
                *self.waker.lock().unwrap() = Some(cx.waker().clone());
                return Poll::Pending;
            }
            if budget == usize::MAX {
                return Pin::new(&mut self.inner).poll_read(cx, buf);
            }
            let mut tmp = [0u8; 4096];
            let max = budget.min(buf.remaining()).min(tmp.len());
            let mut sub = ReadBuf::new(&mut tmp[..max]);
            match Pin::new(&mut self.inner).poll_read(cx, &mut sub) {
                Poll::Ready(Ok(())) => {
                    let filled = sub.filled();
                    buf.put_slice(filled);
                    self.read_budget.fetch_sub(filled.len(), Ordering::SeqCst);
                    Poll::Ready(Ok(()))
                }
                other => other,
            }
        }
    }

    impl<T: AsyncWrite + Unpin> AsyncWrite for BudgetedRead<T> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    struct EndlessChunks {
        chunk: Bytes,
    }

    impl Body for EndlessChunks {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(Some(Ok(Frame::data(self.chunk.clone()))))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn held_chunk_does_not_arm_stall_timer_while_queued_data_holds_credit() {
        const CHUNK: usize = 16 * 1024;
        const WINDOW: u32 = (20 * CHUNK) as u32;
        const TIMEOUT: Duration = Duration::from_secs(60);

        let (client_io, server_io) = tokio::io::duplex(CHUNK);
        let read_budget = Arc::new(AtomicUsize::new(usize::MAX));
        let waker = Arc::new(Mutex::new(None::<Waker>));
        let budgeted_client = BudgetedRead {
            inner: client_io,
            read_budget: Arc::clone(&read_budget),
            waker: Arc::clone(&waker),
        };

        let (send_tx, send_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .max_send_buffer_size(20 * CHUNK)
                .handshake::<_, SendBuf<Bytes>>(server_io)
                .await
                .expect("server handshake");
            if let Some(Ok((_req, mut respond))) = conn.accept().await {
                let send_stream = respond
                    .send_response(http::Response::new(()), false)
                    .expect("send response");
                let _ = send_tx.send(send_stream);
            }
            while conn.accept().await.is_some() {}
        });

        let (mut client, mut client_conn) = h2::client::Builder::new()
            .initial_window_size(WINDOW)
            .initial_connection_window_size(WINDOW)
            .handshake::<_, Bytes>(budgeted_client)
            .await
            .expect("client handshake");
        let (settings_tx, mut settings_rx) = tokio::sync::mpsc::unbounded_channel::<u32>();
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| {
                while let Poll::Ready(Some(size)) = settings_rx.poll_recv(cx) {
                    client_conn
                        .set_initial_window_size(size)
                        .expect("update initial window size");
                }
                Pin::new(&mut client_conn).poll(cx)
            })
            .await;
        });

        let (resp_fut, _req_send) = client
            .send_request(http::Request::get("http://t/").body(()).unwrap(), true)
            .expect("send request");
        let send_stream = send_rx.await.expect("server send stream");
        // Await response headers before pausing client reads so the client has
        // already received the server's initial SETTINGS ACK and is synced for
        // a later `set_initial_window_size(0)` update.
        let resp = resp_fut.await.expect("response head");
        let _resp_body = resp.into_body();

        if send_stream.queued_send_state().0 == usize::MAX {
            // Standalone hyper builds against stock h2 use the fallback trait
            // without queued-credit accounting; vendored h2 exercises the exact
            // assertions below.
            return;
        }

        // Pause client reads before piping so the server fills duplex + codec +
        // `pending_send` with the entire 320 KiB stream window (`unclaimed == 0`,
        // `queued_assigned > 0`) and parks on a held chunk in `pending_data`.
        read_budget.store(0, Ordering::SeqCst);

        let mut pipe = Box::pin(
            PipeToSendStream::new(
                EndlessChunks {
                    chunk: Bytes::from(vec![b'x'; CHUNK]),
                },
                send_stream,
            )
            .with_write_timeout(WriteTimeout::for_response(
                TIMEOUT,
                Time::Timer(Arc::new(TokioTimer)),
            )),
        );

        let noop_waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(noop_waker);
        for _ in 0..128 {
            assert!(
                pipe.as_mut().poll(&mut cx).is_pending(),
                "pipe must stay pending while queued DATA holds credit"
            );
            tokio::task::yield_now().await;
            if pipe.pending_data.is_some()
                && pipe.body_tx.capacity_and_assigned() == (0, 0)
                && pipe.body_tx.queued_send_state().1 > 0
            {
                break;
            }
        }
        assert!(
            pipe.pending_data.is_some(),
            "expected held chunk in pending_data"
        );
        assert_eq!(
            pipe.body_tx.capacity_and_assigned(),
            (0, 0),
            "expected zero unclaimed capacity and assigned window"
        );
        assert!(
            pipe.body_tx.queued_send_state().1 > 0,
            "expected positive assigned credit covering queued DATA"
        );
        assert!(
            pipe.write_timeout.as_ref().unwrap().stalled_since.is_none(),
            "stall timer must not arm while queued DATA holds assigned credit"
        );

        // Advance 90% of TIMEOUT with client reads still paused (zero codec drain).
        tokio::time::advance(TIMEOUT * 9 / 10).await;
        assert!(pipe.as_mut().poll(&mut cx).is_pending());
        assert!(
            pipe.write_timeout.as_ref().unwrap().stalled_since.is_none(),
            "stall timer must stay disarmed after 90% of TIMEOUT with queued credit"
        );

        // Shrink the peer window to zero and grant just enough bounded read
        // budget for the server's codec to accept the 9-byte SETTINGS ACK and
        // apply the shrink, while keeping queued DATA in `pending_send` and
        // never releasing client flow-control capacity.
        settings_tx.send(0).expect("driver alive");
        for _ in 0..64 {
            if pipe.body_tx.queued_send_state().1 == 0 {
                break;
            }
            if read_budget.load(Ordering::SeqCst) == 0 {
                read_budget.store(CHUNK, Ordering::SeqCst);
                if let Some(w) = waker.lock().unwrap().take() {
                    w.wake();
                }
            }
            tokio::task::yield_now().await;
        }
        let (buffered_after_shrink, queued_assigned_after_shrink) =
            pipe.body_tx.queued_send_state();
        assert!(
            buffered_after_shrink > 0,
            "DATA must remain queued in pending_send after bounded codec flush"
        );
        assert_eq!(
            queued_assigned_after_shrink, 0,
            "SETTINGS shrink must revoke queued credit"
        );

        // First poll after shrink arms `stalled_since` now rather than earlier.
        assert!(pipe.as_mut().poll(&mut cx).is_pending());
        assert!(
            pipe.write_timeout.as_ref().unwrap().stalled_since.is_some(),
            "stall timer must arm once queued credit reaches zero"
        );

        // Half a timeout after shrink: still pending (never cut short).
        tokio::time::advance(TIMEOUT / 2).await;
        assert!(
            pipe.as_mut().poll(&mut cx).is_pending(),
            "stream must not reset before a full timeout with zero credit"
        );

        // Past a full timeout from the shrink: pipe resets the stream.
        tokio::time::advance(TIMEOUT / 2 + Duration::from_secs(1)).await;
        let res = pipe.as_mut().poll(&mut cx);
        assert!(
            matches!(res, Poll::Ready(Err(_))),
            "stream must reset after a full timeout with zero credit: {res:?}"
        );
    }
}
