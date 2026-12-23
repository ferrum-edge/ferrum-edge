//! Direct upload-pump regressions for the inbound H2 errors hyper reports.
//!
//! Loaded by upload_pump.rs in the library test target so these exercise the
//! private production relay without widening its API or adding a test shim.
//! The strict backend wire and early-response lease controls live in
//! functional::scripted_backend_h2_tests.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body::Frame;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::proxy::body::{
    CountingIncoming, DirectH2BytesLatch, DirectH2RequestBody, RequestBodyOutcome,
    SizeLimitedIncoming,
};

use super::{BoxError, PUMP_CANCELLED, PUMP_SOURCE_ERROR, PUMP_SOURCE_RESET};
use super::{ClientUploadFault, UnpumpedUploadWait};
use super::{UploadPumpJoin, UploadPumpOutcome, UploadPumpSource};
use super::{
    h2_error_in_chain, is_h2_client_no_error_reset, is_h2_source_cancel, source_already_reset,
    source_reset_probe_polls, spawn_upload_pump, spawn_upload_pump_with_deferred_write,
    upload_pump_error_message,
};

const PRIVATE_DETAIL: &str = "private client detail: CANCEL credential=must-not-escape";

#[derive(Default)]
struct BodyState {
    polls: AtomicUsize,
    releases: AtomicUsize,
}

struct ProbeBody<E> {
    frames: VecDeque<Result<Frame<Bytes>, E>>,
    state: Arc<BodyState>,
    clean_end: bool,
}

impl<E> Drop for ProbeBody<E> {
    fn drop(&mut self) {
        self.state.releases.fetch_add(1, Ordering::Release);
    }
}

impl<E: Unpin> http_body::Body for ProbeBody<E> {
    type Data = Bytes;
    type Error = E;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, E>>> {
        let body = self.get_mut();
        body.state.polls.fetch_add(1, Ordering::Relaxed);
        Poll::Ready(body.frames.pop_front())
    }

    fn is_end_stream(&self) -> bool {
        self.clean_end && self.frames.is_empty()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        // A terminal must preserve the advertised byte that was never sent.
        http_body::SizeHint::with_exact(7)
    }
}

fn error_body<E>(error: E) -> (ProbeBody<E>, Arc<BodyState>) {
    let state = Arc::new(BodyState::default());
    let body = ProbeBody {
        frames: VecDeque::from([Err(error)]),
        state: Arc::clone(&state),
        clean_end: false,
    };
    (body, state)
}

#[derive(Debug)]
struct WrappedError(BoxError);

impl std::fmt::Display for WrappedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(PRIVATE_DETAIL)
    }
}

impl std::error::Error for WrappedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

// Accept the server's SETTINGS write, then fault while it reads the preface.
#[derive(Debug)]
struct CancelReadIo {
    releases: Arc<AtomicUsize>,
}

impl Drop for CancelReadIo {
    fn drop(&mut self) {
        self.releases.fetch_add(1, Ordering::Release);
    }
}

impl AsyncRead for CancelReadIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::other(h2::Error::from(h2::Reason::CANCEL))))
    }
}

impl AsyncWrite for CancelReadIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

async fn assert_terminal(
    mut source: UploadPumpSource,
    join: UploadPumpJoin,
    state: &BodyState,
    expected_cancel: bool,
) {
    let error = std::future::poll_fn(|cx| source.poll_frame(cx))
        .await
        .expect("one non-clean terminal")
        .expect_err("a source error cannot become clean EOF");
    assert_eq!(
        source.shared.terminal.load(Ordering::Acquire),
        if expected_cancel {
            PUMP_SOURCE_RESET
        } else {
            PUMP_SOURCE_ERROR
        },
        "publish the source-error terminal before closing the bridge"
    );
    assert_eq!(join.join().await, Some(UploadPumpOutcome::SourceError));
    assert_eq!(state.releases.load(Ordering::Acquire), 1);

    if expected_cancel {
        assert_eq!(
            error.downcast_ref::<h2::Error>().unwrap().reason(),
            Some(h2::Reason::CANCEL)
        );
    } else {
        assert!(error.downcast_ref::<h2::Error>().is_none());
        assert_eq!(
            error.to_string(),
            upload_pump_error_message(UploadPumpOutcome::SourceError)
        );
    }
    assert!(error.source().is_none(), "never retain the source error");
    assert!(!error.to_string().contains(PRIVATE_DETAIL));
    assert!(
        !source.is_end_stream(),
        "no END_STREAM on a truncated upload"
    );
    assert_eq!(source.size_hint().exact(), Some(7 - source.delivered));
    let fused = std::future::poll_fn(|cx| source.poll_frame(cx)).await;
    assert!(fused.is_none());
    assert!(!source.is_end_stream(), "fusing the error is not clean EOF");
}

async fn assert_source_error<E>(error: E, require_end_stream: bool, expected_cancel: bool)
where
    E: Into<BoxError> + Send + Unpin + 'static,
{
    let (body, state) = error_body(error);
    let (source, join) = spawn_upload_pump_with_deferred_write(body, None, 0, require_end_stream);
    assert_terminal(source, join, &state, expected_cancel).await;
    assert_eq!(state.polls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn explicit_cancel_requires_the_incoming_h2_end_stream_gate() {
    assert_source_error(h2::Error::from(h2::Reason::CANCEL), true, true).await;
    assert_source_error(h2::Error::from(h2::Reason::CANCEL), false, false).await;

    let (body, state) = error_body(h2::Error::from(h2::Reason::CANCEL));
    let (source, join) = spawn_upload_pump(body, None, 0, false);
    assert_terminal(source, join, &state, false).await;
}

#[tokio::test]
async fn consumer_armed_pump_carries_the_h2_end_stream_gate() {
    // Issue #6022: the direct-H2 pool installs the consumer-armed pump on a
    // size-limited or authenticated non-gRPC upload. An HTTP/2 frontend's
    // masked reset and explicit CANCEL must end non-clean there too.
    let (mut body, state) = error_body(h2::Error::from(h2::Reason::CANCEL));
    body.frames.clear();
    let (source, join) = spawn_upload_pump(body, None, 0, true);
    assert_terminal(source, join, &state, true).await;

    let (body, state) = error_body(h2::Error::from(h2::Reason::CANCEL));
    let (source, join) = spawn_upload_pump(body, None, 0, true);
    assert_terminal(source, join, &state, true).await;
}

#[tokio::test]
async fn wrapped_cancel_preserves_the_reason_and_discards_private_details() {
    let cause = h2::Error::from(h2::Reason::CANCEL);
    let wrapped = WrappedError(Box::new(WrappedError(Box::new(cause))));
    assert_source_error(wrapped, true, true).await;
    let wrapped = std::io::Error::other(h2::Error::from(h2::Reason::CANCEL));
    assert_source_error(wrapped, true, true).await;
}

#[tokio::test]
async fn noncancel_reasons_and_cancel_text_remain_generic_redacted_source_errors() {
    for reason in [
        h2::Reason::NO_ERROR,
        h2::Reason::INTERNAL_ERROR,
        h2::Reason::PROTOCOL_ERROR,
    ] {
        assert_source_error(h2::Error::from(reason), true, false).await;
        let wrapped = WrappedError(Box::new(h2::Error::from(reason)));
        assert_source_error(wrapped, true, false).await;
    }
    // A typed outer H2 I/O error has no reset reason. A deeper CANCEL must
    // not override that authoritative non-reset error.
    tokio::time::timeout(Duration::from_secs(5), async {
        let releases = Arc::new(AtomicUsize::new(0));
        let io = CancelReadIo {
            releases: Arc::clone(&releases),
        };
        let error = h2::server::handshake(io)
            .await
            .expect_err("read failure must fail the public H2 handshake");
        assert!(error.is_io());
        assert_eq!(error.reason(), None);
        assert!(!error.is_reset());
        let nested = error
            .get_io()
            .expect("H2 transport error")
            .get_ref()
            .expect("typed inner error")
            .downcast_ref::<h2::Error>()
            .expect("nested H2 CANCEL");
        assert_eq!(nested.reason(), Some(h2::Reason::CANCEL));
        assert_eq!(releases.load(Ordering::Acquire), 1);
        assert_source_error(error, true, false).await;
    })
    .await
    .expect("H2 I/O source error proof must finish");
    assert_source_error(PRIVATE_DETAIL.to_string(), true, false).await;
    assert_source_error(std::io::Error::other(PRIVATE_DETAIL), true, false).await;
    let boxed: BoxError = PRIVATE_DETAIL.into();
    assert_source_error(boxed, true, false).await;
}

#[tokio::test]
async fn cancel_after_initial_data_releases_the_source_and_never_polls_later_data() {
    let (mut body, state) = error_body(h2::Error::from(h2::Reason::CANCEL));
    let initial = Bytes::from_static(&[0, 0, 0, 0, 1, b'x']);
    body.frames.push_front(Ok(Frame::data(initial)));
    let later = Bytes::from_static(b"must not forward");
    body.frames.push_back(Ok(Frame::data(later)));
    let (mut source, join) = spawn_upload_pump_with_deferred_write(body, None, 0, true);
    let initial = std::future::poll_fn(|cx| source.poll_frame(cx))
        .await
        .expect("initial DATA")
        .expect("initial DATA result");
    assert_eq!(initial.data_ref().unwrap().as_ref(), [0, 0, 0, 0, 1, b'x']);
    assert!(!source.is_end_stream());
    assert_eq!(source.size_hint().exact(), Some(1));
    assert_terminal(source, join, &state, true).await;
    assert_eq!(state.polls.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn masked_reset_is_still_nonclean_but_terminal_trailers_complete_normally() {
    let (mut body, state) = error_body(h2::Error::from(h2::Reason::CANCEL));
    body.frames.clear();
    let (source, join) = spawn_upload_pump_with_deferred_write(body, None, 0, true);
    assert_terminal(source, join, &state, true).await;

    let state = Arc::new(BodyState::default());
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-upload-complete", http::HeaderValue::from_static("yes"));
    let body = ProbeBody::<std::convert::Infallible> {
        frames: VecDeque::from([
            Ok(Frame::data(Bytes::from_static(b"payload"))),
            Ok(Frame::trailers(trailers.clone())),
        ]),
        state: Arc::clone(&state),
        clean_end: true,
    };
    let (mut source, join) = spawn_upload_pump_with_deferred_write(body, None, 0, true);
    let data = std::future::poll_fn(|cx| source.poll_frame(cx))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(data.data_ref().unwrap().as_ref(), b"payload");
    assert!(!source.is_end_stream());
    let last = std::future::poll_fn(|cx| source.poll_frame(cx))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(last.trailers_ref(), Some(&trailers));
    assert!(source.is_end_stream());
    let ended = std::future::poll_fn(|cx| source.poll_frame(cx)).await;
    assert!(ended.is_none());
    assert_eq!(join.join().await, Some(UploadPumpOutcome::Completed));
    assert_eq!(state.releases.load(Ordering::Acquire), 1);
}

/// An HTTP/1.1 chunked body does not report end of stream after it yields its
/// trailer section, and hyper drops a request body as soon as it has taken the
/// trailers. The relayed trailers therefore end the upload themselves: the
/// transport side must read as complete the moment it holds them, or its size
/// adapter would report a complete upload as an abandoned one.
#[tokio::test]
async fn a_trailer_section_ends_an_upload_whose_body_does_not_say_so() {
    let state = Arc::new(BodyState::default());
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-upload-complete", http::HeaderValue::from_static("yes"));
    let body = ProbeBody::<std::convert::Infallible> {
        frames: VecDeque::from([
            Ok(Frame::data(Bytes::from_static(b"payload"))),
            Ok(Frame::trailers(trailers.clone())),
        ]),
        state: Arc::clone(&state),
        clean_end: false,
    };
    let (mut source, join) = spawn_upload_pump(body, None, 0, false);
    assert!(
        std::future::poll_fn(|cx| source.poll_frame(cx))
            .await
            .expect("DATA")
            .is_ok()
    );
    assert!(!source.is_end_stream());
    let last = std::future::poll_fn(|cx| source.poll_frame(cx))
        .await
        .expect("trailers")
        .expect("trailers result");
    assert_eq!(last.trailers_ref(), Some(&trailers));
    assert!(
        source.is_end_stream(),
        "nothing can follow a trailer section"
    );
    assert_eq!(join.join().await, Some(UploadPumpOutcome::Completed));
}

/// The dispatcher reads the pump's terminal without waiting for it once the
/// transport has failed: it is published before the bridge closes.
#[tokio::test]
async fn the_published_terminal_names_the_client_fault_without_waiting() {
    let gone = std::io::Error::new(std::io::ErrorKind::ConnectionReset, PRIVATE_DETAIL);
    let broken = std::io::Error::new(std::io::ErrorKind::InvalidData, PRIVATE_DETAIL);
    for (error, fault) in [
        (gone, ClientUploadFault::Disconnected),
        (broken, ClientUploadFault::Malformed),
    ] {
        let (body, _state) = error_body(error);
        let (mut source, join) = spawn_upload_pump_with_deferred_write(body, None, 0, false);
        assert_eq!(join.published_terminal(), (None, None), "still relaying");
        let failed = std::future::poll_fn(|cx| source.poll_frame(cx))
            .await
            .expect("one non-clean terminal");
        assert!(failed.is_err());
        assert_eq!(
            join.published_terminal(),
            (Some(UploadPumpOutcome::SourceError), Some(fault))
        );
    }
}

#[test]
fn an_unpumped_upload_records_only_its_own_first_client_fault() {
    let wait = UnpumpedUploadWait::default();
    assert_eq!(wait.client_fault(), None);
    wait.record_poll(true);
    wait.record_end();
    assert_eq!(wait.client_fault(), None, "waiting and ending are no fault");

    let gone = std::io::Error::new(std::io::ErrorKind::ConnectionReset, PRIVATE_DETAIL);
    wait.record_client_failure(&gone);
    wait.record_client_truncation();
    assert_eq!(wait.client_fault(), Some(ClientUploadFault::Disconnected));

    let truncated = UnpumpedUploadWait::default();
    truncated.record_client_truncation();
    assert_eq!(
        truncated.client_fault(),
        Some(ClientUploadFault::Malformed),
        "an end the client did not send is not proof that it left"
    );
}

/// A client body whose reset has arrived but has not been polled yet: it is
/// `Pending` until `reset` is set, then yields the reset.
struct LateResetBody {
    reset: Arc<AtomicBool>,
    state: Arc<BodyState>,
}

impl Drop for LateResetBody {
    fn drop(&mut self) {
        self.state.releases.fetch_add(1, Ordering::Release);
    }
}

impl http_body::Body for LateResetBody {
    type Data = Bytes;
    type Error = h2::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, h2::Error>>> {
        self.state.polls.fetch_add(1, Ordering::Relaxed);
        if self.reset.load(Ordering::Acquire) {
            Poll::Ready(Some(Err(h2::Error::from(h2::Reason::CANCEL))))
        } else {
            Poll::Pending
        }
    }
}

/// Issue #6038: hyper's frontend stream task drops the direct-H2 handler, and
/// with it a `cancel_on_drop` join, as soon as it sees the client's
/// RST_STREAM. That cancellation can reach the pump before the pump polls the
/// body carrying the same reset. The reset must still reach the backend as
/// CANCEL, not as the gateway's own cancellation, which hyper's writer sends
/// as INTERNAL_ERROR. Without a reset, or without the HTTP/2 end-of-stream
/// gate, the cancellation stays the gateway's own.
#[tokio::test]
async fn dispatcher_cancel_racing_a_client_reset_keeps_the_reset() {
    for (client_reset, require_end_stream, expected) in [
        (true, true, PUMP_SOURCE_RESET),
        (false, true, PUMP_CANCELLED),
        (true, false, PUMP_CANCELLED),
    ] {
        let reset = Arc::new(AtomicBool::new(false));
        let state = Arc::new(BodyState::default());
        let body = LateResetBody {
            reset: Arc::clone(&reset),
            state: Arc::clone(&state),
        };
        // No plan and no write bound: the pump runs on its own task, as a
        // direct-H2 pump does once the response head has arrived.
        let (mut source, join) = spawn_upload_pump(body, None, 0, require_end_stream);
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            state.polls.load(Ordering::Relaxed) >= 1,
            "the pump is parked on the client body"
        );
        // The reset arrives, then the handler drop cancels the pump before
        // its task runs again.
        reset.store(client_reset, Ordering::Release);
        assert_eq!(
            join.cancel_and_join().await,
            Some(UploadPumpOutcome::Cancelled)
        );
        assert_eq!(state.releases.load(Ordering::Acquire), 1);
        assert_eq!(source.shared.terminal.load(Ordering::Acquire), expected);

        let error = std::future::poll_fn(|cx| source.poll_frame(cx))
            .await
            .expect("one non-clean terminal")
            .expect_err("a cancelled upload cannot end cleanly");
        if expected == PUMP_SOURCE_RESET {
            let typed = error.downcast_ref::<h2::Error>().expect("a typed reset");
            assert_eq!(typed.reason(), Some(h2::Reason::CANCEL));
        } else {
            assert!(error.downcast_ref::<h2::Error>().is_none());
            assert_eq!(
                error.to_string(),
                upload_pump_error_message(UploadPumpOutcome::Cancelled)
            );
        }
    }
}

#[test]
fn cyclic_source_chains_fail_closed() {
    #[derive(Debug)]
    struct CyclicError;

    impl std::fmt::Display for CyclicError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(PRIVATE_DETAIL)
        }
    }

    impl std::error::Error for CyclicError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(self)
        }
    }

    assert!(!is_h2_source_cancel(Box::new(CyclicError)));
    assert!(!is_h2_client_no_error_reset(&CyclicError));
}

#[test]
fn production_incoming_and_infallible_bodies_satisfy_both_spawn_bounds() {
    fn accepts<B>()
    where
        B: http_body::Body<Data = Bytes> + Send + Unpin + 'static,
        B::Error: Into<BoxError> + Send,
    {
        let _ = spawn_upload_pump::<B>;
        let _ = spawn_upload_pump_with_deferred_write::<B>;
    }

    accepts::<hyper::body::Incoming>();
    accepts::<http_body_util::Full<Bytes>>();
    accepts::<http_body_util::Empty<Bytes>>();
    accepts::<ProbeBody<BoxError>>();
    accepts::<ProbeBody<std::io::Error>>();
}

/// How a probed client body ends after its buffered DATA.
#[derive(Clone, Copy, Debug)]
enum ProbeEnd {
    /// An explicit `RST_STREAM(CANCEL)`.
    Cancel,
    /// EOF without END_STREAM.
    MaskedReset,
    /// The client's own END_STREAM.
    EndStream,
}

/// `frames` DATA frames of `frame_len` bytes, already received, then `end`.
fn buffered_upload(
    frames: usize,
    frame_len: usize,
    end: ProbeEnd,
) -> (ProbeBody<h2::Error>, Arc<BodyState>) {
    let state = Arc::new(BodyState::default());
    let chunk = Bytes::from(vec![0u8; frame_len]);
    let mut queued = VecDeque::with_capacity(frames + 1);
    for _ in 0..frames {
        queued.push_back(Ok(Frame::data(chunk.clone())));
    }
    if matches!(end, ProbeEnd::Cancel) {
        queued.push_back(Err(h2::Error::from(h2::Reason::CANCEL)));
    }
    let body = ProbeBody {
        frames: queued,
        state: Arc::clone(&state),
        clean_end: matches!(end, ProbeEnd::EndStream),
    };
    (body, state)
}

#[test]
fn reset_probe_budget_is_sized_from_the_stream_window() {
    // One poll per 4 KiB of window plus 16 slack polls; the old fixed bound
    // was 16 polls at every window.
    assert_eq!(source_reset_probe_polls(65_535), 16 + 16);
    assert_eq!(source_reset_probe_polls(256 * 1024), 64 + 16);
    assert_eq!(source_reset_probe_polls(8 * 1024 * 1024), 2_048 + 16);
    // Capped at one window of 16 KiB frames at the 128 MiB maximum.
    assert_eq!(source_reset_probe_polls(128 * 1024 * 1024), 8_192 + 16);
    assert_eq!(source_reset_probe_polls(u32::MAX), 8_192 + 16);
}

/// Issue #6038 (from the #6043 review): a client that filled its window while
/// the backend stalled has a full window of DATA buffered ahead of its
/// RST_STREAM. With the default 256 KiB window and 16 KiB frames that is 16
/// frames, and the old 16-poll probe stopped one short of the reset, so the
/// backend got INTERNAL_ERROR instead of the client's CANCEL. The probe must
/// reach the reset behind a full window at every window size and frame size it
/// budgets for.
#[test]
fn reset_probe_reaches_a_reset_behind_a_full_window() {
    for window in [65_535u32, 256 * 1024, 1024 * 1024, 8 * 1024 * 1024] {
        for frame_len in [16_384usize, 8_192, 4_096] {
            let window_len = usize::try_from(window).unwrap();
            let frames = window_len / frame_len;
            for end in [ProbeEnd::Cancel, ProbeEnd::MaskedReset] {
                let (mut body, state) = buffered_upload(frames, frame_len, end);
                assert!(
                    source_already_reset(&mut body, window),
                    "window {window}, {frames} x {frame_len} B, {end:?}"
                );
                assert_eq!(state.polls.load(Ordering::Relaxed), frames + 1);
            }
            let (mut body, _) = buffered_upload(frames, frame_len, ProbeEnd::EndStream);
            assert!(
                !source_already_reset(&mut body, window),
                "a clean END_STREAM is not a reset (window {window}, {frame_len} B)"
            );
        }
    }
}

#[test]
fn reset_probe_stops_after_one_window_of_a_live_upload() {
    // More DATA than one window cannot all be buffered ahead of a reset: the
    // client is still streaming on released credit. The probe stops on the
    // frame that overruns the window instead of draining the live upload.
    let window = 256 * 1024;
    let (mut body, state) = buffered_upload(17, 16_384, ProbeEnd::Cancel);
    assert!(!source_already_reset(&mut body, window));
    assert_eq!(state.polls.load(Ordering::Relaxed), 17);
    assert_eq!(
        body.frames.len(),
        1,
        "the reset after the overrun is not read"
    );
}

#[test]
fn reset_probe_poll_budget_bounds_tiny_frames() {
    // Documented gap: a full window of frames smaller than the budget assumes
    // reaches the backend as the gateway's own cancellation. Still a reset.
    let window = 256 * 1024;
    let budget = source_reset_probe_polls(window);
    let (mut body, state) = buffered_upload(budget, 1_024, ProbeEnd::Cancel);
    assert!(!source_already_reset(&mut body, window));
    assert_eq!(state.polls.load(Ordering::Relaxed), budget);
}

#[test]
fn reset_probe_never_waits_for_data_not_yet_received() {
    let reset = Arc::new(AtomicBool::new(false));
    let state = Arc::new(BodyState::default());
    let mut body = LateResetBody {
        reset: Arc::clone(&reset),
        state: Arc::clone(&state),
    };
    assert!(!source_already_reset(&mut body, 256 * 1024));
    assert_eq!(state.polls.load(Ordering::Relaxed), 1);
    reset.store(true, Ordering::Release);
    assert!(source_already_reset(&mut body, 256 * 1024));
}

/// End to end through a pump parked on a stalled backend: the bridge holds one
/// frame, so the rest of a full window of 8 KiB frames plus the client's
/// CANCEL are still buffered when the dispatcher cancels. The pump must report
/// the client's reset; the old 16-poll probe stopped 15 frames short of it.
#[tokio::test]
async fn cancelled_pump_behind_a_stalled_backend_keeps_the_clients_reset() {
    // The published window is the 256 KiB default in this process: 32 frames
    // of 8 KiB fill it.
    let (body, state) = buffered_upload(32, 8_192, ProbeEnd::Cancel);
    let (source, join) = spawn_upload_pump(body, None, 0, true);
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    let polled = state.polls.load(Ordering::Relaxed);
    assert!(
        (1..32).contains(&polled),
        "the pump is parked on the full bridge ({polled} polls)"
    );
    assert_eq!(
        join.cancel_and_join().await,
        Some(UploadPumpOutcome::Cancelled)
    );
    assert_eq!(state.releases.load(Ordering::Acquire), 1);
    assert_eq!(
        source.shared.terminal.load(Ordering::Acquire),
        PUMP_SOURCE_RESET
    );
}

#[cfg(unix)]
async fn bound_loopback_socket_handle() -> Option<(
    tokio::net::TcpListener,
    tokio::net::TcpStream,
    Arc<crate::proxy::backend_send_queue::BackendSocketHandle>,
)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener for upload_pump test");
    let addr = listener.local_addr().expect("loopback listener addr");
    let stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect loopback stream for upload_pump test");
    let handle = crate::proxy::backend_send_queue::BackendSocketHandle::duplicate_from(&stream);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let handle = Some(handle.expect("send_queue_probe must be supported on Linux/macOS"));
    Some((listener, stream, handle?))
}

#[cfg(unix)]
#[tokio::test]
async fn disarm_post_eos_drain_lets_completed_socket_bound_inline_pump_settle_in_place() {
    let Some((_listener, _stream, socket)) = bound_loopback_socket_handle().await else {
        return;
    };
    let state = Arc::new(BodyState::default());
    let body = ProbeBody::<std::convert::Infallible> {
        frames: VecDeque::from([Ok(Frame::data(Bytes::from_static(b"hello world")))]),
        state: Arc::clone(&state),
        clean_end: true,
    };
    let (mut source, mut join) = spawn_upload_pump(body, None, 5_000, false);
    join.bind_backend_socket(Some(socket));
    assert_eq!(join.runs_on_own_task(), Some(false));

    // Advance the pump inline and consume the sole frame so the upload reaches
    // EOS with `write_armed = true` (entering post-EOS drain watch).
    let mut cx = Context::from_waker(std::task::Waker::noop());
    join.prime_inline();
    let frame = match source.poll_frame(&mut cx) {
        Poll::Ready(Some(Ok(frame))) => frame,
        other => panic!("expected primed frame synchronously, got {other:?}"),
    };
    assert_eq!(frame.data_ref().unwrap().as_ref(), b"hello world");
    assert!(source.is_end_stream());
    drop(source);

    // Without disarming, the socket-bound pump stays live to watch post-EOS
    // send-queue drain; disarming lets `detach_if_live` settle in place with
    // zero spawned tasks.
    assert_eq!(join.runs_on_own_task(), Some(false));
    join.disarm_post_eos_drain();
    join.detach_if_live();
    assert_eq!(
        join.runs_on_own_task(),
        None,
        "disarmed post-EOS inline pump must settle in place without detaching"
    );
    assert_eq!(join.join().await, Some(UploadPumpOutcome::Completed));
}

#[cfg(unix)]
#[tokio::test]
async fn prime_inline_preserves_post_eos_write_armed_handoff_for_single_frame_upload() {
    let Some((_listener, _stream, socket)) = bound_loopback_socket_handle().await else {
        return;
    };
    let body = http_body_util::Full::new(Bytes::from_static(b"single-frame"));
    let (mut source, mut join) = spawn_upload_pump(body, None, 5_000, false);
    join.bind_backend_socket(Some(socket));

    // Priming before the transport polls `source` must deliver the frame into
    // the bridge WITHOUT bypassing the post-EOS `write_armed` handoff — even
    // when the single frame immediately reports `is_end_stream() == true`.
    join.prime_inline();
    assert_eq!(
        join.runs_on_own_task(),
        Some(false),
        "primed single-frame pump must wait for transport write_armed handoff"
    );

    let mut cx = Context::from_waker(std::task::Waker::noop());
    let frame = match source.poll_frame(&mut cx) {
        Poll::Ready(Some(Ok(frame))) => frame,
        other => panic!("expected primed frame synchronously, got {other:?}"),
    };
    assert_eq!(frame.data_ref().unwrap().as_ref(), b"single-frame");
    assert!(source.is_end_stream());
    assert!(source.shared.is_write_armed());
    drop(source);

    // Still waiting on post-EOS drain until disarmed (proving post-EOS watch
    // was NOT bypassed).
    assert!(
        !join.settle_inline(),
        "post-EOS drain watch must remain active until disarmed or drained"
    );
    join.disarm_post_eos_drain();
    join.detach_if_live();
    assert_eq!(join.runs_on_own_task(), None);
    assert_eq!(join.join().await, Some(UploadPumpOutcome::Completed));
}

#[cfg(unix)]
#[tokio::test]
async fn prime_inline_unpolled_source_drop_does_not_hang() {
    let Some((_listener, _stream, socket)) = bound_loopback_socket_handle().await else {
        return;
    };
    // Non-empty single-frame body: priming places the frame in the 1-slot
    // bridge and parks on capacity; dropping `source` unpolled reports
    // `ConsumerGone` immediately.
    let body = http_body_util::Full::new(Bytes::from_static(b"unpolled"));
    let (source, mut join) = spawn_upload_pump(body, None, 5_000, false);
    join.bind_backend_socket(Some(socket.clone()));
    join.prime_inline();
    drop(source);
    let outcome = tokio::time::timeout(Duration::from_secs(1), join.join())
        .await
        .expect("join must not hang when unpolled non-empty source is dropped");
    assert_eq!(outcome, Some(UploadPumpOutcome::ConsumerGone));

    // Empty body: priming immediately observes EOF (`Completed`) and parks on
    // the primed `write_armed` handoff; dropping `source` unpolled disarms it
    // and resolves immediately.
    let empty_body = http_body_util::Full::new(Bytes::new());
    let (empty_source, mut empty_join) = spawn_upload_pump(empty_body, None, 5_000, false);
    empty_join.bind_backend_socket(Some(socket));
    empty_join.prime_inline();
    drop(empty_source);
    let empty_outcome = tokio::time::timeout(Duration::from_secs(1), empty_join.join())
        .await
        .expect("join must not hang when unpolled empty source is dropped");
    assert_eq!(empty_outcome, Some(UploadPumpOutcome::Completed));
}

#[cfg(unix)]
#[tokio::test]
async fn prime_inline_empty_body_parks_on_write_armed_with_real_waker_and_wakes_on_arm_or_drop() {
    let Some((_listener, _stream, socket)) = bound_loopback_socket_handle().await else {
        return;
    };

    // Case A: real-waker waiter parks on `wait_write_armed()` until `source`
    // is dropped unpolled, then wakes and completes immediately.
    let (source_a, mut join_a) =
        spawn_upload_pump(http_body_util::Full::new(Bytes::new()), None, 5_000, false);
    join_a.bind_backend_socket(Some(socket.clone()));
    join_a.prime_inline();
    let waiter_a = tokio::spawn(async move { join_a.join().await });
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    assert!(
        !waiter_a.is_finished(),
        "primed empty pump must remain parked on wait_write_armed with a real waker"
    );
    drop(source_a);
    let outcome_a = tokio::time::timeout(Duration::from_secs(1), waiter_a)
        .await
        .expect("unpolled source drop must wake real-waker waiter")
        .expect("join task");
    assert_eq!(outcome_a, Some(UploadPumpOutcome::Completed));

    // Case B: real-waker waiter parks on `wait_write_armed()`, polling
    // `source` arms `write_armed` and hands off to post-EOS drain watch,
    // and disarming settles it cleanly.
    let (mut source_b, mut join_b) =
        spawn_upload_pump(http_body_util::Full::new(Bytes::new()), None, 5_000, false);
    join_b.bind_backend_socket(Some(socket));
    join_b.prime_inline();
    let shared_b = Arc::clone(&source_b.shared);
    let waiter_b = tokio::spawn(async move { join_b.join().await });
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    assert!(!waiter_b.is_finished());

    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(matches!(source_b.poll_frame(&mut cx), Poll::Ready(None)));
    assert!(shared_b.is_write_armed());
    drop(source_b);
    tokio::task::yield_now().await;
    // Still parked in post-EOS drain watch until disarmed.
    assert!(!waiter_b.is_finished());
    shared_b.disarm_post_eos_drain();
    let outcome_b = tokio::time::timeout(Duration::from_secs(1), waiter_b)
        .await
        .expect("disarming post-EOS drain must wake waiter")
        .expect("join task");
    assert_eq!(outcome_b, Some(UploadPumpOutcome::Completed));
}

#[cfg(unix)]
#[tokio::test]
async fn buffered_watcher_preserves_write_armed_when_direct_done_races_before_first_poll() {
    let Some((_listener, _stream, socket)) = bound_loopback_socket_handle().await else {
        return;
    };
    let (mut body, mut join) =
        super::spawn_buffered_upload_pump(Bytes::from_static(b"buffered-payload"), 5_000)
            .expect("buffered pump installed");
    join.bind_backend_socket(Some(socket));

    // Transport synchronously arms `write_armed`, consumes the sole slice,
    // and marks `DIRECT_DONE` before the watcher ever polls once.
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let frame = match http_body::Body::poll_frame(Pin::new(&mut body), &mut cx) {
        Poll::Ready(Some(Ok(frame))) => frame,
        other => panic!("expected buffered slice synchronously, got {other:?}"),
    };
    assert_eq!(frame.data_ref().unwrap().as_ref(), b"buffered-payload");
    assert!(http_body::Body::is_end_stream(&body));
    drop(body);

    // Watcher must observe `write_armed == true` and stay in post-EOS drain
    // watch rather than skipping `#4411`, then settle inline once disarmed.
    assert!(
        !join.settle_inline(),
        "buffered watcher must enter post-EOS drain watch after concurrent arm + DIRECT_DONE"
    );
    join.disarm_post_eos_drain();
    join.detach_if_live();
    assert_eq!(join.runs_on_own_task(), None);
    assert_eq!(join.join().await, Some(UploadPumpOutcome::Completed));
}

#[tokio::test]
async fn fast_reserve_path_yields_on_coop_budget_for_ready_multi_frame_upload() {
    // Drain the 1-slot bridge from a dedicated OS thread so `sender.try_reserve()`
    // succeeds repeatedly on the fast path. Even when the consumer keeps pace,
    // `tokio::task::coop::consume_budget().await` must force the inline pump to
    // return `Pending` before relaying all 512 frames in a single poll.
    struct PacedReadyBody {
        remaining: usize,
        relayed: Arc<AtomicUsize>,
        consumed: Arc<AtomicUsize>,
    }
    impl http_body::Body for PacedReadyBody {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            if self.remaining == 0 {
                return Poll::Ready(None);
            }
            // Wait briefly for the consumer thread to pop the previous frame so
            // the NEXT loop iteration hits `sender.try_reserve() == Ok`.
            let sent = self.relayed.load(Ordering::Acquire);
            while self.consumed.load(Ordering::Acquire) < sent {
                std::hint::spin_loop();
            }
            self.remaining -= 1;
            self.relayed.fetch_add(1, Ordering::AcqRel);
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"x")))))
        }
    }

    let relayed = Arc::new(AtomicUsize::new(0));
    let consumed = Arc::new(AtomicUsize::new(0));
    let body = PacedReadyBody {
        remaining: 512,
        relayed: Arc::clone(&relayed),
        consumed: Arc::clone(&consumed),
    };
    let (mut source, join) = spawn_upload_pump(body, None, 5_000, false);

    let consumed_bg = Arc::clone(&consumed);
    let drainer = std::thread::spawn(move || {
        let mut noop_cx = Context::from_waker(std::task::Waker::noop());
        loop {
            match source.poll_frame(&mut noop_cx) {
                Poll::Ready(Some(Ok(_))) => {
                    consumed_bg.fetch_add(1, Ordering::AcqRel);
                }
                Poll::Ready(None) => break,
                Poll::Ready(Some(Err(err))) => panic!("unexpected pump error: {err}"),
                Poll::Pending => std::thread::yield_now(),
            }
        }
    });

    // A single poll of the inline pump inside a task with default coop budget
    // (128) must yield before relaying all 512 frames.
    let mut yielded_early = false;
    let outcome = tokio::spawn(async move {
        let mut fut = Box::pin(join.join());
        std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
            Poll::Pending => {
                if relayed.load(Ordering::Acquire) < 512 {
                    yielded_early = true;
                }
                Poll::Pending
            }
            Poll::Ready(res) => Poll::Ready((res, yielded_early)),
        })
        .await
    })
    .await
    .expect("pump task");

    drainer.join().expect("drainer thread");
    assert_eq!(outcome.0, Some(UploadPumpOutcome::Completed));
    assert!(
        outcome.1,
        "fast try_reserve path must yield via Tokio coop budget before all 512 frames finish"
    );
}

/// Wait (bounded) for the detached pump to reach `expected`.
async fn await_client_upload_stalled(join: &UploadPumpJoin, expected: bool) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while join.client_upload_stalled() != expected {
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    true
}

/// Wait (bounded) until the detached pump is parked on the client.
async fn await_pump_on_client(join: &UploadPumpJoin) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !join.shared.awaiting_client.load(Ordering::Acquire) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "pump never parked on the client"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// One transport poll of the source, as hyper makes it.
fn poll_source_once(source: &mut UploadPumpSource) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    let mut cx = Context::from_waker(std::task::Waker::noop());
    source.poll_frame(&mut cx)
}

fn stalled_client() -> (
    tokio::sync::mpsc::UnboundedSender<Result<Frame<Bytes>, io::Error>>,
    UploadPumpSource,
    UploadPumpJoin,
) {
    let (client_tx, mut client_rx) =
        tokio::sync::mpsc::unbounded_channel::<Result<Frame<Bytes>, io::Error>>();
    let body = http_body_util::StreamBody::new(futures_util::stream::poll_fn(move |cx| {
        client_rx.poll_recv(cx)
    }));
    let (source, join) = spawn_upload_pump(body, None, 0, false);
    (client_tx, source, join)
}

/// `client_upload_stalled` is the evidence a
/// response-header bound uses to tell a client that stopped sending its own
/// declared body from a backend that stopped taking it. It is `true` only
/// while the transport waits on the upload (its latest poll found nothing)
/// and the pump is parked on the client. A transport that is not draining
/// the bridge, one that holds a frame it has not sent (hyper's HTTP/2 pipe
/// takes a frame before it reserves flow-control capacity), and a completed
/// upload all read `false`.
#[tokio::test]
async fn client_upload_stalled_tracks_who_is_holding_the_upload() {
    let (client_tx, mut source, join) = stalled_client();

    // Nothing sent yet: the transport waits, the pump waits on the client.
    assert!(poll_source_once(&mut source).is_pending());
    assert!(await_client_upload_stalled(&join, true).await);

    // The client sends frames the transport does not take: the pump is now
    // parked on bridge capacity, which is the backend side's stall.
    client_tx
        .send(Ok(Frame::data(Bytes::from_static(b"x"))))
        .expect("client frame");
    client_tx
        .send(Ok(Frame::data(Bytes::from_static(b"y"))))
        .expect("client frame");
    assert!(await_client_upload_stalled(&join, false).await);

    // The transport takes both frames but polls no further: it is holding
    // the last one, so even with the pump back on the client this is not a
    // client stall.
    for _ in 0..2 {
        let frame = std::future::poll_fn(|cx| source.poll_frame(cx))
            .await
            .expect("relayed frame")
            .expect("data frame");
        assert!(frame.is_data());
    }
    await_pump_on_client(&join).await;
    assert!(!join.client_upload_stalled());

    // The transport asks for more and finds nothing: the client is stalled.
    assert!(poll_source_once(&mut source).is_pending());
    assert!(await_client_upload_stalled(&join, true).await);

    // The client finishes: a completed upload is never a client stall.
    drop(client_tx);
    assert!(
        std::future::poll_fn(|cx| source.poll_frame(cx))
            .await
            .is_none()
    );
    assert!(await_client_upload_stalled(&join, false).await);
    assert_eq!(join.join().await, Some(UploadPumpOutcome::Completed));
}

/// The response-header timer drops the send future, and with it the transport
/// that owns the body, before the dispatcher reads the evidence. A pump that
/// was parked on the client when its consumer went away still reports the
/// client stall.
#[tokio::test]
async fn client_upload_stall_survives_the_transport_dropping_the_body() {
    let (client_tx, mut source, join) = stalled_client();
    client_tx
        .send(Ok(Frame::data(Bytes::from_static(b"x"))))
        .expect("client frame");
    let frame = std::future::poll_fn(|cx| source.poll_frame(cx))
        .await
        .expect("relayed frame")
        .expect("data frame");
    assert!(frame.is_data());
    assert!(poll_source_once(&mut source).is_pending());
    assert!(await_client_upload_stalled(&join, true).await);

    drop(source);
    // Give the pump time to observe the closed bridge.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(join.client_upload_stalled());
    drop(client_tx);
}

/// A client body with a declared length whose end of stream arrives only when
/// the client sends it (an HTTP/2 client can send exactly its
/// `Content-Length` and withhold `END_STREAM`).
struct ExactLengthClient {
    frames: tokio::sync::mpsc::UnboundedReceiver<Result<Frame<Bytes>, io::Error>>,
    declared: u64,
}

impl http_body::Body for ExactLengthClient {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        self.frames.poll_recv(cx)
    }

    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(self.declared)
    }
}

/// Wait (bounded) until the pump has settled as `Completed`.
async fn await_pump_completed(join: &UploadPumpJoin) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while join.shared.terminal_code() != super::PUMP_COMPLETED {
        assert!(
            tokio::time::Instant::now() < deadline,
            "pump never settled as completed"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn exact_length_client(
    declared: u64,
) -> (
    tokio::sync::mpsc::UnboundedSender<Result<Frame<Bytes>, io::Error>>,
    UploadPumpSource,
    UploadPumpJoin,
) {
    let (client_tx, frames) =
        tokio::sync::mpsc::unbounded_channel::<Result<Frame<Bytes>, io::Error>>();
    let (source, join) = spawn_upload_pump(ExactLengthClient { frames, declared }, None, 0, false);
    (client_tx, source, join)
}

/// Every declared byte was taken, but the transport
/// asked for the end of the stream and the client withheld it. A transport
/// released in that state (the response-header timer dropping the send
/// future) settles the pump as `Completed` (issue #4411), and the client
/// stall must still be reported. A transport that stops at the declared
/// length, as hyper's HTTP/1 encoder does, last took a frame: the backend
/// has the complete request, so that is never a client stall.
#[tokio::test]
async fn client_upload_stall_survives_release_after_every_declared_byte() {
    // Waiting for END_STREAM when released: still the client's stall.
    let (client_tx, mut source, join) = exact_length_client(1);
    client_tx
        .send(Ok(Frame::data(Bytes::from_static(b"x"))))
        .expect("client frame");
    let frame = std::future::poll_fn(|cx| source.poll_frame(cx))
        .await
        .expect("relayed frame")
        .expect("data frame");
    assert!(frame.is_data());
    assert!(poll_source_once(&mut source).is_pending());
    assert!(await_client_upload_stalled(&join, true).await);
    drop(source);
    await_pump_completed(&join).await;
    assert!(
        join.client_upload_stalled(),
        "a release while waiting on the client's END_STREAM is still the client's stall"
    );
    drop(client_tx);

    // Stopped at the declared length: the backend has the whole request.
    let (client_tx, mut source, join) = exact_length_client(1);
    client_tx
        .send(Ok(Frame::data(Bytes::from_static(b"x"))))
        .expect("client frame");
    let frame = std::future::poll_fn(|cx| source.poll_frame(cx))
        .await
        .expect("relayed frame")
        .expect("data frame");
    assert!(frame.is_data());
    await_pump_on_client(&join).await;
    drop(source);
    await_pump_completed(&join).await;
    assert!(
        !join.client_upload_stalled(),
        "a transport that took the last declared byte and stopped is not waiting on the client"
    );
    drop(client_tx);
}

// ---------------------------------------------------------------------------
// Issue #8062: with no pump, nothing the gateway schedules owns the client
// body, and hyper's HTTP/1.1 client task can stay parked on it after the
// dispatcher dropped the response future. The dispatcher's release guard is
// the lever: it marks the upload released, wakes the transport task that last
// polled the adapter, and notes the request so its HTTP/1.1 response closes
// the connection.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl std::task::Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn upload_request_context() -> crate::plugins::RequestContext {
    crate::plugins::RequestContext::new(
        "203.0.113.10".to_string(),
        "POST".to_string(),
        "/upload".into(),
    )
}

/// An unpumped wait whose transport task last polled it with `waker`.
fn polled_unpumped_wait(wakes: &Arc<WakeCount>) -> Arc<super::UnpumpedUploadWait> {
    let wait = Arc::new(super::UnpumpedUploadWait::default());
    let waker = std::task::Waker::from(Arc::clone(wakes));
    wait.record_poll(true);
    wait.register_transport(&Context::from_waker(&waker));
    wait
}

#[test]
fn leaving_the_attempt_releases_the_unpumped_upload_and_wakes_its_transport() {
    let wakes = Arc::new(WakeCount::default());
    let wait = polled_unpumped_wait(&wakes);
    let ctx = upload_request_context();

    // Any exit before the backend answered drops the guard armed.
    drop(super::UnpumpedUploadRelease::arm(Some(&wait), Some(&ctx)));

    assert!(
        wait.client_body_released(),
        "the adapter's next poll must drop the client body"
    );
    assert_eq!(
        wakes.0.load(Ordering::SeqCst),
        1,
        "the transport task parked on the client body must be woken to drop it"
    );
    assert!(
        ctx.client_upload_released(),
        "the request must be noted so its HTTP/1.1 response carries Connection: close"
    );
    // The stall evidence the dispatcher read first is untouched.
    assert!(wait.client_upload_stalled());
}

#[test]
fn a_backend_response_leaves_the_upload_to_the_transport() {
    let wakes = Arc::new(WakeCount::default());
    let wait = polled_unpumped_wait(&wakes);
    let ctx = upload_request_context();

    // Full duplex: the backend answered while the upload is still running.
    let mut release = super::UnpumpedUploadRelease::arm(Some(&wait), Some(&ctx));
    release.defuse();
    drop(release);

    assert!(!wait.client_body_released());
    assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
    assert!(!ctx.client_upload_released());
}

#[test]
fn an_upload_read_to_its_end_is_not_released() {
    let wakes = Arc::new(WakeCount::default());
    let wait = polled_unpumped_wait(&wakes);
    wait.record_end();
    let ctx = upload_request_context();

    // The backend timed out after the client finished: nothing is left to
    // release and the connection stays reusable.
    drop(super::UnpumpedUploadRelease::arm(Some(&wait), Some(&ctx)));

    assert!(!wait.client_body_released());
    assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
    assert!(!ctx.client_upload_released());
}

#[test]
fn a_pumped_or_buffered_upload_arms_nothing() {
    let ctx = upload_request_context();
    drop(super::UnpumpedUploadRelease::arm(None, Some(&ctx)));
    assert!(!ctx.client_upload_released());
}

#[test]
fn releasing_twice_is_harmless() {
    let wakes = Arc::new(WakeCount::default());
    let wait = polled_unpumped_wait(&wakes);
    wait.release_client_body();
    wait.release_client_body();
    assert!(wait.client_body_released());
    // `AtomicWaker::wake` takes the waker: the second release has none left.
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
}

#[test]
fn direct_h2_passthrough_records_an_unfinished_upload_as_released() {
    // The passthrough arm resets its upload through its own cancel channel;
    // the guard only has to tell the HTTP/1.1 frontend to close.
    let latch = Arc::new(crate::proxy::body::DirectH2BytesLatch::new());
    let ctx = upload_request_context();

    drop(super::UnpumpedUploadRelease::arm_direct_h2(
        None,
        Some(&latch),
        Some(&ctx),
    ));

    assert!(ctx.client_upload_released());
    assert!(latch.upload_wait().client_body_released());
}

#[test]
fn direct_h2_passthrough_leaves_an_ended_or_answered_upload_alone() {
    let ended = Arc::new(crate::proxy::body::DirectH2BytesLatch::new());
    ended.upload_wait().record_end();
    let ctx = upload_request_context();
    drop(super::UnpumpedUploadRelease::arm_direct_h2(
        None,
        Some(&ended),
        Some(&ctx),
    ));
    assert!(
        !ctx.client_upload_released(),
        "a bodiless or fully forwarded request keeps its connection"
    );

    let answered = Arc::new(crate::proxy::body::DirectH2BytesLatch::new());
    let mut release =
        super::UnpumpedUploadRelease::arm_direct_h2(None, Some(&answered), Some(&ctx));
    release.defuse();
    drop(release);
    assert!(!ctx.client_upload_released());
    assert!(!answered.upload_wait().client_body_released());
}

#[test]
fn direct_h2_limited_arm_releases_through_its_adapter_wait() {
    let wakes = Arc::new(WakeCount::default());
    let wait = polled_unpumped_wait(&wakes);
    let latch = Arc::new(crate::proxy::body::DirectH2BytesLatch::new());
    let ctx = upload_request_context();

    drop(super::UnpumpedUploadRelease::arm_direct_h2(
        Some(&wait),
        Some(&latch),
        Some(&ctx),
    ));

    assert!(wait.client_body_released());
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    assert!(
        !latch.upload_wait().client_body_released(),
        "the adapter's wait is the one the limited arm polls"
    );
    assert!(ctx.client_upload_released());
}

#[test]
fn a_release_after_the_first_registration_still_wakes_the_transport() {
    // The adapter registers before it reads the release, so a release that
    // lands between the read and the inner poll returning `Pending` is never
    // lost, even on the adapter's first poll.
    let wakes = Arc::new(WakeCount::default());
    let wait = Arc::new(super::UnpumpedUploadWait::default());
    let waker = std::task::Waker::from(Arc::clone(&wakes));
    wait.register_transport(&Context::from_waker(&waker));
    assert!(!wait.client_body_released());
    wait.release_client_body();
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
}

// ---------------------------------------------------------------------------
// Issue #8096: the release must free the client body even when the transport
// never polls it again. The client side here is a real hyper HTTP/1.1 server
// (its connection only closes once nothing holds the request's `Incoming`), and
// the backend side is a real hyper client whose peer is stuck.
// ---------------------------------------------------------------------------

const RELEASE_WAIT: Duration = Duration::from_secs(5);
const DECLARED_UPLOAD_LEN: u64 = 1_000;
const PARTIAL_UPLOAD: &[u8] = b"0123456789";

/// An HTTP/1.1 client in the middle of an upload.
struct UploadingClient {
    io: tokio::io::DuplexStream,
    /// Makes the frontend answer `504` with `Connection: close`.
    answer: tokio::sync::oneshot::Sender<()>,
}

impl UploadingClient {
    /// Start an upload that declares more body than it sends, and return the
    /// frontend's view of that body.
    async fn start() -> (Self, Incoming) {
        let (mut io, server_io) = tokio::io::duplex(64 * 1024);
        let (body_tx, mut body_rx) =
            tokio::sync::mpsc::unbounded_channel::<(Incoming, tokio::sync::oneshot::Sender<()>)>();
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
                let (answer, answered) = tokio::sync::oneshot::channel();
                let _ = body_tx.send((request.into_body(), answer));
                async move {
                    answered.await.map(|()| {
                        hyper::Response::builder()
                            .status(504)
                            .header("connection", "close")
                            .body(http_body_util::Empty::<Bytes>::new())
                            .expect("gateway response")
                    })
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server_io), service)
                .await;
        });

        let head = format!(
            "POST /upload HTTP/1.1\r\nhost: upload.test\r\ncontent-length: {DECLARED_UPLOAD_LEN}\r\n\r\n"
        );
        io.write_all(head.as_bytes()).await.expect("request head");
        io.write_all(PARTIAL_UPLOAD)
            .await
            .expect("first body bytes");
        let (body, answer) = tokio::time::timeout(RELEASE_WAIT, body_rx.recv())
            .await
            .expect("the frontend dispatches the request")
            .expect("frontend service");
        (Self { io, answer }, body)
    }

    /// Answer the request and read until the frontend closes the connection.
    /// Panics if it is still open after [`RELEASE_WAIT`].
    async fn answer_and_read_to_close(self, case: &str) -> String {
        let Self { mut io, answer } = self;
        answer.send(()).expect("the frontend awaits its answer");
        let mut response = Vec::new();
        let closed = tokio::time::timeout(RELEASE_WAIT, io.read_to_end(&mut response)).await;
        assert!(
            closed.is_ok(),
            "{case}: the client connection stayed open after its response: something still holds \
             the released client body"
        );
        String::from_utf8_lossy(&response).into_owned()
    }
}

/// A backend connection that can be written to but never finishes its shutdown:
/// a TLS stream cannot flush `close_notify` to a peer that stopped reading.
#[derive(Clone, Default)]
struct UnfinishedShutdownIo {
    shutdown_polled: Arc<AtomicBool>,
}

impl AsyncRead for UnfinishedShutdownIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for UnfinishedShutdownIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shutdown_polled.store(true, Ordering::Release);
        Poll::Pending
    }
}

fn size_limited_upload(body: Incoming) -> SizeLimitedIncoming {
    SizeLimitedIncoming::new_with_counter(
        body,
        usize::MAX,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU64::new(0)),
    )
}

/// The direct-HTTP/2 passthrough arm over `latch`. `inner: None` is how the
/// dispatcher builds it for a live upload: the body waits in the latch.
fn passthrough_upload(
    inner: Option<Incoming>,
    latch: Arc<DirectH2BytesLatch>,
) -> DirectH2RequestBody {
    DirectH2RequestBody::Passthrough {
        inner,
        cancel: None,
        seen: 0,
        observed: Arc::new(AtomicU64::new(0)),
        published: false,
        latch,
        require_end_stream: false,
        trailer_credential_header_names: None,
    }
}

async fn next_frame<B>(body: &mut B) -> Option<Result<Frame<Bytes>, BoxError>>
where
    B: http_body::Body<Data = Bytes, Error = BoxError> + Unpin,
{
    std::future::poll_fn(|cx| http_body::Body::poll_frame(Pin::new(&mut *body), cx)).await
}

/// The dispatcher gives up on an HTTP/1.1 backend connection that can then
/// never finish closing: the client connection must not wait for it.
async fn closing_h1_transport_does_not_hold_the_client_body<B>(
    case: &str,
    adapt: impl FnOnce(Incoming, Arc<super::UnpumpedUploadWait>) -> B,
) where
    B: http_body::Body<Data = Bytes, Error = BoxError> + Send + 'static,
{
    let (client, body) = UploadingClient::start().await;
    let wait = Arc::new(super::UnpumpedUploadWait::default());
    let ctx = upload_request_context();
    let backend_io = UnfinishedShutdownIo::default();
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake::<_, B>(TokioIo::new(backend_io.clone()))
            .await
            .expect("backend handshake");
    let backend = tokio::spawn(connection);
    let request = hyper::Request::post("/upload")
        .header("host", "backend.test")
        .body(adapt(body, Arc::clone(&wait)))
        .expect("backend request");
    let response = sender.send_request(request);
    // The connection task forwarded what the client sent and waits for more.
    tokio::time::timeout(RELEASE_WAIT, async {
        while !wait.client_upload_stalled() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the backend connection polls the upload");

    // The response-header bound fires: the dispatcher drops the response future
    // and its guard, then the gateway answers the client itself.
    let release = super::UnpumpedUploadRelease::arm(Some(&wait), Some(&ctx));
    drop(response);
    drop(release);
    let answered = client.answer_and_read_to_close(case).await;
    assert!(answered.starts_with("HTTP/1.1 504 "), "{case}: {answered}");
    assert!(ctx.client_upload_released(), "{case}");

    // The backend connection really is stuck in the state that used to hold the
    // body: closing, and unable to finish.
    tokio::time::timeout(RELEASE_WAIT, async {
        while !backend_io.shutdown_polled.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the canceled backend connection starts its shutdown");
    assert!(
        !backend.is_finished(),
        "{case}: the fixture must keep the backend connection's shutdown pending"
    );
    backend.abort();
    drop(sender);
}

#[tokio::test]
async fn a_closing_h1_transport_does_not_hold_a_size_limited_upload() {
    closing_h1_transport_does_not_hold_the_client_body("size-limited", |body, wait| {
        size_limited_upload(body).with_unpumped_upload_wait(wait)
    })
    .await;
}

#[tokio::test]
async fn a_closing_h1_transport_does_not_hold_a_counted_upload() {
    closing_h1_transport_does_not_hold_the_client_body("counted", |body, wait| {
        CountingIncoming::new_with_counter(body, Arc::new(AtomicU64::new(0)))
            .with_unpumped_upload_wait(wait)
    })
    .await;
}

/// The dispatcher gives up on a request that hyper's HTTP/2 client still holds
/// for a stream the backend has no capacity for.
async fn upload_queued_for_a_stream_is_released(case: &str, size_limited: bool) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (opened_tx, mut opened_rx) = tokio::sync::mpsc::unbounded_channel();
    // One stream at a time; the first one is answered with headers and held.
    let backend = tokio::spawn(async move {
        let mut connection = h2::server::Builder::new()
            .max_concurrent_streams(1)
            .handshake::<_, Bytes>(server_io)
            .await
            .expect("backend handshake");
        let mut held = Vec::new();
        while let Some(Ok((request, mut respond))) = connection.accept().await {
            let stream = respond
                .send_response(hyper::Response::new(()), false)
                .expect("backend response head");
            let _ = opened_tx.send(());
            held.push((request, respond, stream));
        }
    });
    let (mut sender, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .handshake::<_, DirectH2RequestBody>(TokioIo::new(client_io))
        .await
        .expect("gateway handshake");
    let driver = tokio::spawn(connection);
    let upload_request = |body: DirectH2RequestBody| {
        hyper::Request::post("http://backend.test/upload")
            .body(body)
            .expect("backend request")
    };

    // The first upload takes the only stream. Its response head arrives after
    // the backend's SETTINGS, so the stream limit is in force from here on.
    let (first_client, first_body) = UploadingClient::start().await;
    let first = tokio::time::timeout(
        RELEASE_WAIT,
        sender.send_request(upload_request(passthrough_upload(
            Some(first_body),
            Arc::new(DirectH2BytesLatch::new()),
        ))),
    )
    .await
    .expect("the first request gets a stream")
    .expect("the first response head");
    assert!(opened_rx.try_recv().is_ok(), "{case}: first stream");

    let (client, body) = UploadingClient::start().await;
    let latch = Arc::new(DirectH2BytesLatch::new());
    let (queued, wait) = if size_limited {
        let wait = Arc::new(super::UnpumpedUploadWait::default());
        let limited = size_limited_upload(body).with_unpumped_upload_wait(Arc::clone(&wait));
        (DirectH2RequestBody::Limited(Box::new(limited)), Some(wait))
    } else {
        latch.upload_wait().hold_client_body(body);
        (passthrough_upload(None, Arc::clone(&latch)), None)
    };
    let passthrough = (!size_limited).then_some(&latch);
    let mut response = Box::pin(sender.send_request(upload_request(queued)));
    assert!(
        tokio::time::timeout(Duration::from_millis(200), response.as_mut())
            .await
            .is_err(),
        "{case}: a request without a stream has no response"
    );

    let ctx = upload_request_context();
    let release =
        super::UnpumpedUploadRelease::arm_direct_h2(wait.as_ref(), passthrough, Some(&ctx));
    drop(response);
    drop(release);
    let answered = client.answer_and_read_to_close(case).await;
    assert!(answered.starts_with("HTTP/1.1 504 "), "{case}: {answered}");
    assert!(ctx.client_upload_released(), "{case}");
    if !size_limited {
        assert!(
            latch.is_done(),
            "{case}: the request's log entry must not wait for a backend stream"
        );
    }

    // Freed while the backend still had no capacity, not because it got some.
    assert!(
        opened_rx.try_recv().is_err(),
        "{case}: the second request must still be waiting for a stream"
    );
    assert!(!driver.is_finished() && !backend.is_finished(), "{case}");
    drop(first);
    drop(first_client);
    driver.abort();
    backend.abort();
}

#[tokio::test]
async fn a_passthrough_upload_queued_for_a_stream_is_released() {
    upload_queued_for_a_stream_is_released("passthrough", false).await;
}

#[tokio::test]
async fn a_size_limited_upload_queued_for_a_stream_is_released() {
    upload_queued_for_a_stream_is_released("size-limited", true).await;
}

/// The first poll moves a passthrough upload to the transport: no later frame
/// takes the lock (issue #3942), and a release then leaves the reset to the
/// arm's own cancel channel and hyper's pipe.
#[tokio::test]
async fn a_polled_passthrough_upload_belongs_to_the_transport() {
    let (client, body) = UploadingClient::start().await;
    let latch = Arc::new(DirectH2BytesLatch::new());
    latch.upload_wait().hold_client_body(body);
    let mut transport = passthrough_upload(None, Arc::clone(&latch));
    // hyper reads both before the first poll to frame the request.
    assert!(!http_body::Body::is_end_stream(&transport));
    assert_eq!(
        http_body::Body::size_hint(&transport).exact(),
        Some(DECLARED_UPLOAD_LEN)
    );

    let frame = next_frame(&mut transport)
        .await
        .expect("a client frame")
        .expect("client DATA");
    assert_eq!(
        frame.into_data().ok(),
        Some(Bytes::from_static(PARTIAL_UPLOAD))
    );
    assert!(latch.upload_wait().take_client_body().is_none());
    assert!(
        !latch.upload_wait().release_client_body(),
        "the release has nothing to drop once the transport owns the body"
    );
    assert!(
        !latch.is_done(),
        "forwarded bytes are published by the transport, not by the release"
    );
    drop(transport);
    assert!(latch.is_done());
    drop(client);
}

/// A transport that does poll a released upload gets an error, never a clean
/// end, so the backend cannot take the truncated upload for a complete one.
#[tokio::test]
async fn a_released_upload_never_reads_as_complete() {
    let (_client, body) = UploadingClient::start().await;
    let (completion_tx, completion_rx) = tokio::sync::oneshot::channel();
    let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
    let wait = Arc::new(super::UnpumpedUploadWait::default());
    let mut limited = SizeLimitedIncoming::new_with_counter_and_completion(
        body,
        usize::MAX,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU64::new(0)),
        completion_tx,
        cancel_rx,
    )
    .with_unpumped_upload_wait(Arc::clone(&wait));
    assert_eq!(
        http_body::Body::size_hint(&limited).exact(),
        Some(DECLARED_UPLOAD_LEN)
    );
    assert!(
        wait.release_client_body(),
        "the release drops the held body"
    );
    assert!(!http_body::Body::is_end_stream(&limited));
    let error = next_frame(&mut limited)
        .await
        .expect("not a clean end")
        .expect_err("not a frame");
    assert_eq!(error.to_string(), super::UNPUMPED_UPLOAD_RELEASED);
    assert_eq!(
        completion_rx.await.ok(),
        Some(RequestBodyOutcome::Abandoned)
    );
    assert!(
        wait.client_fault().is_none(),
        "the gateway's own release is not a client fault"
    );

    // The same for a release that lands between the adapter's own check and its
    // poll of the client body.
    let (_client, body) = UploadingClient::start().await;
    let wait = Arc::new(super::UnpumpedUploadWait::default());
    let mut handle = super::UnpumpedClientBody::new(body, Arc::clone(&wait));
    assert!(wait.release_client_body());
    assert!(!handle.is_end_stream());
    let polled = std::future::poll_fn(|cx| handle.poll_frame(cx)).await;
    assert!(matches!(polled, Some(Err(_))));

    // And for the passthrough arm, released before its first poll.
    let (_client, body) = UploadingClient::start().await;
    let latch = Arc::new(DirectH2BytesLatch::new());
    latch.upload_wait().hold_client_body(body);
    let mut passthrough = passthrough_upload(None, Arc::clone(&latch));
    assert!(latch.upload_wait().release_client_body());
    assert!(!http_body::Body::is_end_stream(&passthrough));
    assert!(matches!(next_frame(&mut passthrough).await, Some(Err(_))));
}

/// The dispatcher and the request log keep the wait (or latch) for longer than
/// the transport keeps its body: the client body must go with the latter.
#[tokio::test]
async fn dropping_the_transport_body_drops_the_client_body() {
    let (_client, body) = UploadingClient::start().await;
    let wait = Arc::new(super::UnpumpedUploadWait::default());
    drop(size_limited_upload(body).with_unpumped_upload_wait(Arc::clone(&wait)));
    assert!(wait.take_client_body().is_none());

    let (_client, body) = UploadingClient::start().await;
    let latch = Arc::new(DirectH2BytesLatch::new());
    latch.upload_wait().hold_client_body(body);
    drop(passthrough_upload(None, Arc::clone(&latch)));
    assert!(latch.upload_wait().take_client_body().is_none());
    assert!(latch.is_done());
}

/// Full duplex: once the backend answered, the guard leaves the upload alone
/// and the rest of it still flows.
#[tokio::test]
async fn a_backend_response_keeps_a_held_upload_flowing() {
    let (mut client, body) = UploadingClient::start().await;
    let wait = Arc::new(super::UnpumpedUploadWait::default());
    let mut upload = size_limited_upload(body).with_unpumped_upload_wait(Arc::clone(&wait));
    let mut release = super::UnpumpedUploadRelease::arm(Some(&wait), None);
    let first = next_frame(&mut upload)
        .await
        .expect("a client frame")
        .expect("client DATA");
    assert_eq!(
        first.into_data().ok(),
        Some(Bytes::from_static(PARTIAL_UPLOAD))
    );
    release.defuse();
    drop(release);

    client.io.write_all(b"more").await.expect("more body bytes");
    let second = tokio::time::timeout(RELEASE_WAIT, next_frame(&mut upload))
        .await
        .expect("the upload keeps flowing")
        .expect("a client frame")
        .expect("client DATA");
    assert_eq!(second.into_data().ok(), Some(Bytes::from_static(b"more")));
}

// ---------------------------------------------------------------------------
// Issue #6022: an HTTP/2 client's RST_STREAM(NO_ERROR) before its END_STREAM.
// hyper reports it as a body error since 1.13.1 and masked it as a clean end of
// body before. Every reader of the client body must refuse it exactly as it
// refuses an end without END_STREAM: the backend sees CANCEL, and the recorded
// fault is an incomplete upload, not a client that left.
// ---------------------------------------------------------------------------

/// A real HTTP/2 upload whose client sent [`PARTIAL_UPLOAD`] and then reset the
/// stream. `body` is the frontend's view of it after that DATA was read.
struct ResetH2Upload {
    body: Incoming,
    _client: h2::client::SendRequest<Bytes>,
    _response: h2::client::ResponseFuture,
    _stream: h2::SendStream<Bytes>,
}

impl ResetH2Upload {
    async fn with_reason(reason: h2::Reason) -> Self {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (body_tx, mut body_rx) = tokio::sync::mpsc::unbounded_channel::<Incoming>();
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
                let _ = body_tx.send(request.into_body());
                // Never answers: the reset ends the exchange.
                std::future::pending::<
                    Result<hyper::Response<http_body_util::Empty<Bytes>>, std::convert::Infallible>,
                >()
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server_io), service)
                .await;
        });

        let (client, connection) = h2::client::handshake(client_io)
            .await
            .expect("h2 client handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut client = client.ready().await.expect("h2 client ready");
        let request = http::Request::builder()
            .method("POST")
            .uri("http://upload.test/upload")
            .body(())
            .expect("request");
        let (response, mut stream) = client
            .send_request(request, false)
            .expect("request HEADERS");
        stream
            .send_data(Bytes::from_static(PARTIAL_UPLOAD), false)
            .expect("partial DATA");
        let mut body = tokio::time::timeout(RELEASE_WAIT, body_rx.recv())
            .await
            .expect("the frontend dispatches the request")
            .expect("frontend service");
        let first = tokio::time::timeout(RELEASE_WAIT, http_body_util::BodyExt::frame(&mut body))
            .await
            .expect("the first DATA frame arrives")
            .expect("a client frame")
            .expect("client DATA");
        assert_eq!(
            first.into_data().ok(),
            Some(Bytes::from_static(PARTIAL_UPLOAD))
        );
        stream.send_reset(reason);
        Self {
            body,
            _client: client,
            _response: response,
            _stream: stream,
        }
    }
}

/// The next read of `body` fails with the reset the backend transport relays
/// as `RST_STREAM(CANCEL)`.
async fn assert_relays_cancel<B>(body: &mut B, case: &str)
where
    B: http_body::Body<Data = Bytes, Error = BoxError> + Unpin,
{
    let error = tokio::time::timeout(RELEASE_WAIT, next_frame(body))
        .await
        .unwrap_or_else(|_| panic!("{case}: the client reset never arrived"))
        .unwrap_or_else(|| panic!("{case}: a reset upload ended cleanly"))
        .expect_err("a reset upload has no more frames");
    let reason = h2_error_in_chain(error.as_ref()).and_then(h2::Error::reason);
    assert_eq!(reason, Some(h2::Reason::CANCEL), "{case}: {error:?}");
}

#[tokio::test]
async fn every_upload_reader_refuses_a_client_no_error_reset_as_incomplete() {
    // CANCEL is the control: it proves the client gave up on the request.
    for (reason, fault) in [
        (h2::Reason::NO_ERROR, ClientUploadFault::Malformed),
        (h2::Reason::CANCEL, ClientUploadFault::Disconnected),
    ] {
        // Every buffered collect reads through this gate.
        let upload = ResetH2Upload::with_reason(reason).await;
        let mut gated = crate::proxy::body::H2EndStreamGated::new(upload.body, true);
        assert_relays_cancel(&mut gated, &format!("{reason:?}, buffered")).await;

        let upload = ResetH2Upload::with_reason(reason).await;
        let (completion_tx, completion_rx) = tokio::sync::oneshot::channel();
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let wait = Arc::new(UnpumpedUploadWait::default());
        let mut limited = SizeLimitedIncoming::new_with_counter_and_completion(
            upload.body,
            usize::MAX,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
            completion_tx,
            cancel_rx,
        )
        .with_h2_end_stream_required(true)
        .with_unpumped_upload_wait(Arc::clone(&wait));
        assert_relays_cancel(&mut limited, &format!("{reason:?}, size limited")).await;
        assert_eq!(wait.client_fault(), Some(fault), "{reason:?}, size limited");
        assert_eq!(completion_rx.await.ok(), Some(RequestBodyOutcome::Errored));

        let upload = ResetH2Upload::with_reason(reason).await;
        let wait = Arc::new(UnpumpedUploadWait::default());
        let mut counted =
            CountingIncoming::new_with_counter(upload.body, Arc::new(AtomicU64::new(0)))
                .with_h2_end_stream_required(true)
                .with_unpumped_upload_wait(Arc::clone(&wait));
        assert_relays_cancel(&mut counted, &format!("{reason:?}, counted")).await;
        assert_eq!(wait.client_fault(), Some(fault), "{reason:?}, counted");

        let upload = ResetH2Upload::with_reason(reason).await;
        let latch = Arc::new(DirectH2BytesLatch::new());
        latch.upload_wait().hold_client_body(upload.body);
        let mut passthrough = passthrough_upload(None, Arc::clone(&latch));
        if let DirectH2RequestBody::Passthrough {
            require_end_stream, ..
        } = &mut passthrough
        {
            *require_end_stream = true;
        }
        assert_relays_cancel(&mut passthrough, &format!("{reason:?}, passthrough")).await;
        assert_eq!(
            latch.upload_wait().client_fault(),
            Some(fault),
            "{reason:?}, passthrough"
        );

        let upload = ResetH2Upload::with_reason(reason).await;
        let (mut source, join) = spawn_upload_pump(upload.body, None, 0, true);
        let error = tokio::time::timeout(
            RELEASE_WAIT,
            std::future::poll_fn(|cx| source.poll_frame(cx)),
        )
        .await
        .expect("the pump relays the reset")
        .expect("one non-clean terminal")
        .expect_err("a reset upload has no more frames");
        assert_eq!(
            h2_error_in_chain(error.as_ref()).and_then(h2::Error::reason),
            Some(h2::Reason::CANCEL),
            "{reason:?}, pumped"
        );
        assert_eq!(
            join.published_terminal(),
            (Some(UploadPumpOutcome::SourceError), Some(fault)),
            "{reason:?}, pumped"
        );

        // A cancelled pump finds the reset without waiting for it.
        let mut upload = ResetH2Upload::with_reason(reason).await;
        let found = tokio::time::timeout(RELEASE_WAIT, async {
            while !source_already_reset(&mut upload.body, 256 * 1024) {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(found.is_ok(), "{reason:?}: the probe missed the reset");
    }
}
