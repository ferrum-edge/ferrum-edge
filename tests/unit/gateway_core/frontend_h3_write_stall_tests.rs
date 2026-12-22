//! `ClientWriteStall`: the downstream write-stall bound of an HTTP/3 response
//! stream (`FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS`).
//!
//! A scripted QUIC send stream stands in for the client: it accepts only as
//! many bytes as it was granted credit for and returns `Pending` otherwise.
//! Time is paused, so the 60 s windows run instantly and exactly.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::{Buf, Bytes};
use ferrum_edge::http3::frontend_stream::{ClientWriteStall, ClientWriteStallBound};
use ferrum_edge::proxy::client_write_stall::ClientWriteStalled;
use h3::quic::{SendStream, SendStreamUnframed, StreamErrorIncoming, StreamId, WriteBuf};
use tokio::time::Instant;

const TIMEOUT_SECS: u64 = 60;
const WINDOW: Duration = Duration::from_secs(TIMEOUT_SECS);

#[derive(Default)]
struct ClientState {
    credit: usize,
    accepted: usize,
    resets: Vec<u64>,
    waker: Option<Waker>,
}

/// The client side of the scripted stream.
#[derive(Clone, Default)]
struct Client(Arc<Mutex<ClientState>>);

impl Client {
    fn grant(&self, bytes: usize) {
        let mut state = self.0.lock().expect("client state");
        state.credit += bytes;
        if let Some(waker) = state.waker.take() {
            waker.wake();
        }
    }

    fn accepted(&self) -> usize {
        self.0.lock().expect("client state").accepted
    }

    fn resets(&self) -> Vec<u64> {
        self.0.lock().expect("client state").resets.clone()
    }
}

/// The gateway side: a send stream limited by the client's credit.
struct ScriptedStream(Client);

impl SendStreamUnframed<Bytes> for ScriptedStream {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        let mut state = self.0.0.lock().expect("client state");
        let written = state.credit.min(buf.chunk().len());
        if written == 0 {
            state.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        state.credit -= written;
        state.accepted += written;
        buf.advance(written);
        Poll::Ready(Ok(written))
    }
}

impl SendStream<Bytes> for ScriptedStream {
    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, _data: T) -> Result<(), StreamErrorIncoming> {
        panic!("the bound must see every byte, so it writes through poll_send");
    }

    fn poll_finish(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        Poll::Ready(Ok(()))
    }

    fn reset(&mut self, reset_code: u64) {
        self.0
            .0
            .lock()
            .expect("client state")
            .resets
            .push(reset_code);
    }

    fn send_id(&self) -> StreamId {
        StreamId::try_from(0u64).expect("stream id")
    }
}

fn stall(timeout_seconds: u64) -> ClientWriteStall {
    ClientWriteStall::new(ClientWriteStallBound::new(
        timeout_seconds,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    ))
}

async fn write(
    stall: &mut ClientWriteStall,
    stream: &mut ScriptedStream,
    data: &mut Bytes,
) -> Result<(), StreamErrorIncoming> {
    std::future::poll_fn(|cx| stall.poll_write_all(cx, stream, data)).await
}

#[track_caller]
fn assert_stalled(result: Result<(), StreamErrorIncoming>) {
    match result {
        Err(StreamErrorIncoming::Unknown(error)) => assert!(
            error.is::<ClientWriteStalled>(),
            "the failure must carry the typed stall marker, got {error}"
        ),
        other => panic!("expected a stalled write, got {other:?}"),
    }
}

#[track_caller]
fn assert_one_window(elapsed: Duration) {
    assert!(
        elapsed >= WINDOW && elapsed < WINDOW + Duration::from_secs(1),
        "the bound must fire after exactly one window, fired after {elapsed:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn client_granting_no_credit_has_its_stream_reset_after_one_window() {
    let client = Client::default();
    client.grant(4);
    let mut stream = ScriptedStream(client.clone());
    let mut stall = stall(TIMEOUT_SECS);
    let mut data = Bytes::from_static(b"0123456789");

    let started = Instant::now();
    let result = write(&mut stall, &mut stream, &mut data).await;
    assert_one_window(started.elapsed());
    assert_stalled(result);
    assert!(stall.is_expired());
    assert_eq!(client.accepted(), 4);
    assert_eq!(
        client.resets(),
        [h3::error::Code::H3_REQUEST_CANCELLED.value()],
        "the truncated response must be reset, never finished"
    );

    // Sticky: credit that arrives later revives nothing, and nothing waits for
    // another window or resets the stream again.
    client.grant(1024);
    let started = Instant::now();
    assert_stalled(write(&mut stall, &mut stream, &mut data).await);
    assert_eq!(started.elapsed(), Duration::ZERO);
    assert_eq!(client.accepted(), 4);
    assert_eq!(client.resets().len(), 1);
}

/// One frame far larger than the credit granted at a time: the write call stays
/// pending for ten windows, and every accepted byte is progress.
#[tokio::test(start_paused = true)]
async fn slow_client_that_keeps_accepting_bytes_is_never_cut() {
    let client = Client::default();
    let mut stream = ScriptedStream(client.clone());
    let mut stall = stall(TIMEOUT_SECS);
    let mut data = Bytes::from_static(b"0123456789");

    let reader = client.clone();
    let granting = tokio::spawn(async move {
        for _ in 0..10 {
            tokio::time::sleep(WINDOW - Duration::from_secs(1)).await;
            reader.grant(1);
        }
    });
    let started = Instant::now();
    write(&mut stall, &mut stream, &mut data)
        .await
        .expect("a client that keeps accepting bytes must get the whole frame");
    assert!(started.elapsed() > WINDOW * 9);
    granting.await.expect("granting task");
    assert_eq!(client.accepted(), 10);
    assert!(client.resets().is_empty());
}

/// Time without bytes to write (a slow backend) never counts, and each stall
/// gets a whole window of its own.
#[tokio::test(start_paused = true)]
async fn only_time_with_bytes_to_write_counts() {
    let client = Client::default();
    let mut stream = ScriptedStream(client.clone());
    let mut stall = stall(TIMEOUT_SECS);

    for _ in 0..3 {
        tokio::time::sleep(WINDOW * 10).await;
        let reader = client.clone();
        let granting = tokio::spawn(async move {
            tokio::time::sleep(WINDOW - Duration::from_secs(1)).await;
            reader.grant(4);
        });
        write(&mut stall, &mut stream, &mut Bytes::from_static(b"data"))
            .await
            .expect("a stall shorter than the window must not cut the client");
        granting.await.expect("granting task");
    }
    assert!(client.resets().is_empty());

    let started = Instant::now();
    assert_stalled(write(&mut stall, &mut stream, &mut Bytes::from_static(b"data")).await);
    assert_one_window(started.elapsed());
}

/// A relay may drop a write future and offer the rest of the frame again. The
/// client's stall is the same one, so its window does not start over.
#[tokio::test(start_paused = true)]
async fn abandoned_write_does_not_restart_the_window() {
    let client = Client::default();
    let mut stream = ScriptedStream(client.clone());
    let mut stall = stall(TIMEOUT_SECS);
    let mut data = Bytes::from_static(b"data");

    let started = Instant::now();
    tokio::time::timeout(
        Duration::from_secs(40),
        write(&mut stall, &mut stream, &mut data),
    )
    .await
    .expect_err("the bound must not fire before a whole window");
    assert_stalled(write(&mut stall, &mut stream, &mut data).await);
    assert_one_window(started.elapsed());
}

#[tokio::test(start_paused = true)]
async fn zero_disables_the_bound() {
    let client = Client::default();
    let mut stream = ScriptedStream(client.clone());
    let mut stall = stall(0);
    let mut data = Bytes::from_static(b"data");

    tokio::time::timeout(
        Duration::from_secs(86_400),
        write(&mut stall, &mut stream, &mut data),
    )
    .await
    .expect_err("a disabled bound must leave the write waiting on the client");
    assert!(client.resets().is_empty());

    client.grant(4);
    write(&mut stall, &mut stream, &mut data)
        .await
        .expect("the client may still take the rest");
}
