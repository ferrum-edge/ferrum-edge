//! Deterministic regressions for issue #7614 (hyperium/hyper#4143, formerly
//! Hyper patch 011): `proto::h1::dispatch::Dispatcher::poll_loop` must
//! flush bytes buffered during its `wants_write_again` write re-check before
//! yielding.
//!
//! Before Hyper 1.11.1, `poll_loop` ran `poll_read`, `poll_write`, and
//! `poll_flush`, then entered a write re-check (`!wants_read_again &&
//! wants_write_again && !write_ready`) that called `poll_write` a second time
//! and returned `Poll::Ready(Ok(()))` straight out of the loop whenever that
//! second `poll_write` returned `Poll::Pending` — without calling `poll_flush`.
//!
//! When a streaming request body such as Ferrum's `UploadPumpSource` (backed
//! by `tokio::sync::mpsc::Receiver`) delivers its final chunk between the two
//! `poll_write` calls:
//! 1. `poll_write` #1 sees an empty channel, registers the connection task's
//!    waker in `rx_waker`, and returns `Poll::Pending`.
//! 2. `poll_flush` #1 writes the headers (and any earlier chunks) to the
//!    backend socket (`flush_ready = true`, `wants_write_again = true`).
//! 3. Concurrently on another core, the pump pushes the final frame into the
//!    channel (`tx.push`) before executing `rx_waker.wake()`.
//! 4. `poll_write` #2 pops the final frame (`is_end_stream() == true`),
//!    buffers it into `write_buf` via `write_body_and_end`, drops `body_rx`
//!    (whose `tokio::sync::mpsc::Receiver::drop` calls `rx_waker.take_waker()`
//!    without waking it), and returns `Poll::Pending`.
//! 5. Without the flush before yield, the pump's subsequent `rx_waker.wake()`
//!    is a no-op and the final bytes remain stranded in `write_buf` until
//!    `backend_read_timeout_ms` fires and Edge returns 504.
//!
//! The race sits between two instructions inside `tokio::sync::mpsc`'s
//! `Chan::send`, so these tests reproduce the resulting state deterministically
//! with a scripted `Body` whose `Poll::Pending` arranges no wake-up and whose
//! immediate next poll (the write re-check) yields the final frame or EOF.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(2);
const HTTP_200_OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

enum BodyStep {
    /// Emit a data frame while keeping `is_end_stream() == false`.
    Chunk(&'static [u8]),
    /// Emit the last data frame and mark `is_end_stream() == true` (matching
    /// `UploadPumpSource` setting `ended = true` on `bridged.last`).
    FinalChunk(&'static [u8]),
    /// Return `Poll::Pending` without scheduling any wake-up, standing in for
    /// a channel whose receiver waker is stolen on `Drop` before the producer
    /// runs `rx_waker.wake()`.
    PendingOnce,
    /// Emit `Poll::Ready(None)` to trigger `Conn::end_body()`.
    End,
}

struct ScriptedBody {
    steps: VecDeque<BodyStep>,
    exact_len: Option<u64>,
    ended: bool,
}

impl ScriptedBody {
    fn exact(len: usize, steps: impl IntoIterator<Item = BodyStep>) -> Self {
        Self {
            steps: steps.into_iter().collect(),
            exact_len: Some(u64::try_from(len).expect("body length fits in u64")),
            ended: false,
        }
    }

    fn chunked(steps: impl IntoIterator<Item = BodyStep>) -> Self {
        Self {
            steps: steps.into_iter().collect(),
            exact_len: None,
            ended: false,
        }
    }
}

impl Body for ScriptedBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let body = self.get_mut();
        match body.steps.pop_front() {
            Some(BodyStep::Chunk(bytes)) => {
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(bytes)))))
            }
            Some(BodyStep::FinalChunk(bytes)) => {
                body.ended = true;
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(bytes)))))
            }
            Some(BodyStep::PendingOnce) => Poll::Pending,
            Some(BodyStep::End) | None => {
                body.ended = true;
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.ended
    }

    fn size_hint(&self) -> SizeHint {
        match self.exact_len {
            Some(len) => SizeHint::with_exact(len),
            None => SizeHint::default(),
        }
    }
}

fn post_request(uri: &str, body: ScriptedBody) -> Request<ScriptedBody> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("host", "localhost")
        .body(body)
        .expect("valid HTTP/1.1 POST request")
}

/// Reads one HTTP/1.1 request framed by `Content-Length` from `io`, keeping
/// any subsequent bytes in `buf`, and returns the exact body bytes.
async fn read_h1_request_body(io: &mut DuplexStream, buf: &mut Vec<u8>) -> Vec<u8> {
    let mut scratch = [0u8; 512];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = io.read(&mut scratch).await.expect("peer read headers");
        assert!(n > 0, "peer saw EOF before request headers completed");
        buf.extend_from_slice(&scratch[..n]);
    };

    let headers_str = std::str::from_utf8(&buf[..header_end - 4]).expect("valid UTF-8 headers");
    let content_length = headers_str
        .split("\r\n")
        .skip(1)
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().expect("valid content-length"))
        })
        .expect("request must include Content-Length");

    while buf.len() < header_end + content_length {
        let n = io.read(&mut scratch).await.expect("peer read body");
        assert!(
            n > 0,
            "peer saw EOF with {}/{} body bytes",
            buf.len() - header_end,
            content_length
        );
        buf.extend_from_slice(&scratch[..n]);
    }

    let body = buf[header_end..header_end + content_length].to_vec();
    buf.drain(..header_end + content_length);
    body
}

struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// Reproduces the baseline #7614 multi-chunk POST stall on a reused keep-alive
/// HTTP/1.1 client connection: headers + first chunk flush in `poll_flush` #1,
/// then the final chunk (`is_end_stream() == true`) is buffered during the
/// write re-check (`poll_write` #2) with no follow-up wake-up.
#[tokio::test]
async fn h1_client_post_flushes_final_content_length_chunk_buffered_by_write_recheck() {
    const WARMUP: &[u8] = b"warmup";
    const FIRST: &[u8] = b"first-body-chunk-";
    const FINAL: &[u8] = b"final-body-chunk";

    let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake::<_, ScriptedBody>(TokioIo::new(client_io))
            .await
            .expect("client handshake");
    let driver = tokio::spawn(conn);

    let peer = tokio::spawn(async move {
        let mut buf = Vec::new();
        let body1 = read_h1_request_body(&mut server_io, &mut buf).await;
        assert_eq!(body1, WARMUP);
        server_io
            .write_all(HTTP_200_OK)
            .await
            .expect("write response 1");
        server_io.flush().await.expect("flush response 1");

        let body2 = read_h1_request_body(&mut server_io, &mut buf).await;
        let mut expected = Vec::with_capacity(FIRST.len() + FINAL.len());
        expected.extend_from_slice(FIRST);
        expected.extend_from_slice(FINAL);
        assert_eq!(body2, expected);
        server_io
            .write_all(HTTP_200_OK)
            .await
            .expect("write response 2");
        server_io.flush().await.expect("flush response 2");
    });

    // Warm the keep-alive connection so the failing POST runs on a reused
    // connection, matching the #7614 failure profile.
    let resp1 = timeout(
        WAIT,
        sender.send_request(post_request(
            "/warmup",
            ScriptedBody::exact(WARMUP.len(), [BodyStep::FinalChunk(WARMUP)]),
        )),
    )
    .await
    .expect("warmup request must not time out")
    .expect("warmup request succeeds");
    assert_eq!(resp1.status(), StatusCode::OK);
    let _ = resp1
        .into_body()
        .collect()
        .await
        .expect("collect warmup body");

    timeout(WAIT, sender.ready())
        .await
        .expect("reused connection readiness must not time out")
        .expect("reused connection stays open");

    // Without hyperium/hyper#4143, FINAL is stranded in write_buf after the write
    // re-check and the peer waits forever until WAIT expires.
    let resp2 = timeout(
        WAIT,
        sender.send_request(post_request(
            "/upload",
            ScriptedBody::exact(
                FIRST.len() + FINAL.len(),
                [
                    BodyStep::Chunk(FIRST),
                    BodyStep::PendingOnce,
                    BodyStep::FinalChunk(FINAL),
                ],
            ),
        )),
    )
    .await
    .expect("reused POST must not stall after write re-check buffered final chunk")
    .expect("reused POST succeeds");
    assert_eq!(resp2.status(), StatusCode::OK);
    let body = resp2
        .into_body()
        .collect()
        .await
        .expect("collect response 2 body");
    assert_eq!(body.to_bytes().as_ref(), b"ok");

    drop(sender);
    timeout(WAIT, peer)
        .await
        .expect("peer task finishes")
        .expect("peer task has no panic");
    timeout(WAIT, driver)
        .await
        .expect("connection task finishes")
        .expect("connection task joins")
        .expect("connection closes cleanly");
}

/// Reproduces the single-chunk `actual = 0` stall (seen when the upload pump
/// runs detached on its own task): `poll_flush` #1 flushes headers only, then
/// the sole 124-byte body chunk arrives during the write re-check and must be
/// flushed before yielding.
#[tokio::test]
async fn h1_client_single_chunk_post_flushes_body_buffered_by_write_recheck() {
    const PAYLOAD: &[u8] = &[b'x'; 124];

    let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake::<_, ScriptedBody>(TokioIo::new(client_io))
            .await
            .expect("client handshake");
    let driver = tokio::spawn(conn);

    let peer = tokio::spawn(async move {
        let mut buf = Vec::new();
        let body = read_h1_request_body(&mut server_io, &mut buf).await;
        assert_eq!(body, PAYLOAD);
        server_io
            .write_all(HTTP_200_OK)
            .await
            .expect("write response");
        server_io.flush().await.expect("flush response");
    });

    let resp = timeout(
        WAIT,
        sender.send_request(post_request(
            "/small",
            ScriptedBody::exact(
                PAYLOAD.len(),
                [BodyStep::PendingOnce, BodyStep::FinalChunk(PAYLOAD)],
            ),
        )),
    )
    .await
    .expect("single-chunk POST must not stall with 0 body bytes flushed")
    .expect("single-chunk POST succeeds");
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp
        .into_body()
        .collect()
        .await
        .expect("collect response body");

    drop(sender);
    timeout(WAIT, peer)
        .await
        .expect("peer task finishes")
        .expect("peer task has no panic");
    timeout(WAIT, driver)
        .await
        .expect("connection task finishes")
        .expect("connection task joins")
        .expect("connection closes cleanly");
}

/// Chunked client POST whose `0\r\n\r\n` terminator is buffered by `end_body()`
/// during the write re-check must flush that terminator before yielding.
#[tokio::test]
async fn h1_client_post_flushes_chunked_eof_buffered_by_write_recheck() {
    const CHUNK: &[u8] = b"chunk-one";

    let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake::<_, ScriptedBody>(TokioIo::new(client_io))
            .await
            .expect("client handshake");
    let driver = tokio::spawn(conn);

    let peer = tokio::spawn(async move {
        let mut received = Vec::new();
        let mut scratch = [0u8; 256];
        loop {
            let n = server_io
                .read(&mut scratch)
                .await
                .expect("peer read chunked request");
            assert!(n > 0, "peer saw EOF before terminating chunk arrived");
            received.extend_from_slice(&scratch[..n]);
            if received.ends_with(b"\r\n0\r\n\r\n") {
                break;
            }
        }
        let wire = String::from_utf8_lossy(&received);
        assert!(
            wire.contains("chunk-one"),
            "missing chunk payload: {wire:?}"
        );
        server_io
            .write_all(HTTP_200_OK)
            .await
            .expect("write response");
        server_io.flush().await.expect("flush response");
    });

    let resp = timeout(
        WAIT,
        sender.send_request(post_request(
            "/chunked",
            ScriptedBody::chunked([BodyStep::Chunk(CHUNK), BodyStep::PendingOnce, BodyStep::End]),
        )),
    )
    .await
    .expect("chunked POST must not stall waiting for terminating 0\\r\\n\\r\\n")
    .expect("chunked POST succeeds");
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp
        .into_body()
        .collect()
        .await
        .expect("collect response body");

    drop(sender);
    timeout(WAIT, peer)
        .await
        .expect("peer task finishes")
        .expect("peer task has no panic");
    timeout(WAIT, driver)
        .await
        .expect("connection task finishes")
        .expect("connection task joins")
        .expect("connection closes cleanly");
}

/// Server-side counterpart (upstream hyperium/hyper#4143): a chunked HTTP/1.1
/// response whose `0\r\n\r\n` terminator is buffered during the write re-check
/// must reach the client without stranding.
#[tokio::test]
async fn h1_server_flushes_chunked_eof_buffered_by_write_recheck() {
    let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);

    let server = tokio::spawn(async move {
        let service = service_fn(|_req: Request<Incoming>| async {
            Ok::<_, Infallible>(Response::new(ScriptedBody::chunked([
                BodyStep::Chunk(b"hello"),
                BodyStep::PendingOnce,
                BodyStep::End,
            ])))
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(server_io), service)
            .await;
    });

    client_io
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("write GET request");

    let mut received = Vec::new();
    let read = timeout(WAIT, async {
        let mut scratch = [0u8; 256];
        loop {
            let n = client_io
                .read(&mut scratch)
                .await
                .expect("client read response");
            if n == 0 {
                break;
            }
            received.extend_from_slice(&scratch[..n]);
            if received.ends_with(b"\r\n0\r\n\r\n") {
                break;
            }
        }
    })
    .await;

    assert!(
        read.is_ok(),
        "server response stalled before terminating chunk; got {:?}",
        String::from_utf8_lossy(&received)
    );
    let wire = String::from_utf8_lossy(&received);
    assert!(
        wire.ends_with("\r\n0\r\n\r\n"),
        "missing terminating chunk; got {wire:?}"
    );
    assert!(
        wire.contains("hello"),
        "missing response body content; got {wire:?}"
    );

    drop(client_io);
    timeout(WAIT, server)
        .await
        .expect("server task finishes")
        .expect("server task has no panic");
}

/// Zero-timer single-poll proof: polling `hyper::client::conn::http1::Connection`
/// exactly once with a counting waker must flush the write-recheck-buffered
/// final chunk into the transport *before* returning `Poll::Pending`, without
/// relying on any follow-up wake-up or re-poll. Covers both `WriteStrategy::Flatten`
/// (`writev = false`) and `WriteStrategy::Queue` (`writev = true`, used by TCP).
#[tokio::test]
async fn h1_client_manual_single_poll_flushes_write_recheck_without_extra_wake() {
    const FIRST: &[u8] = b"chunk-before-recheck|";
    const FINAL: &[u8] = b"chunk-buffered-in-recheck";

    let mut expected_body = Vec::with_capacity(FIRST.len() + FINAL.len());
    expected_body.extend_from_slice(FIRST);
    expected_body.extend_from_slice(FINAL);

    for writev in [false, true] {
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let mut builder = hyper::client::conn::http1::Builder::new();
        builder.writev(writev);
        let (mut sender, conn) = builder
            .handshake::<_, ScriptedBody>(TokioIo::new(client_io))
            .await
            .expect("client handshake");
        tokio::pin!(conn);

        // `send_request` queues the request synchronously into hyper's dispatch
        // channel; keep `resp_fut` alive so hyper's callback is not canceled.
        let resp_fut = sender.send_request(post_request(
            "/single-poll",
            ScriptedBody::exact(
                FIRST.len() + FINAL.len(),
                [
                    BodyStep::Chunk(FIRST),
                    BodyStep::PendingOnce,
                    BodyStep::FinalChunk(FINAL),
                ],
            ),
        ));

        let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);

        let poll = conn.as_mut().poll(&mut cx);
        assert!(
            poll.is_pending(),
            "connection (writev={writev}) must still wait for server response, got {poll:?}"
        );
        assert_eq!(
            wakes.0.load(Ordering::SeqCst),
            0,
            "test body (writev={writev}) must not schedule a wake-up"
        );

        // Drain everything already flushed into the duplex buffer without any
        // second poll of `conn`.
        let mut flushed = Vec::new();
        let mut scratch = [0u8; 256];
        loop {
            let mut read_buf = ReadBuf::new(&mut scratch);
            match Pin::new(&mut server_io).poll_read(&mut cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    if read_buf.filled().is_empty() {
                        break;
                    }
                    flushed.extend_from_slice(read_buf.filled());
                }
                Poll::Pending => break,
                Poll::Ready(Err(err)) => panic!("duplex poll_read failed: {err}"),
            }
        }

        assert!(
            flushed.ends_with(&expected_body),
            "final chunk was stranded in write_buf on first poll (writev={writev}); flushed {:?}",
            String::from_utf8_lossy(&flushed)
        );
        drop(resp_fut);
    }
}
