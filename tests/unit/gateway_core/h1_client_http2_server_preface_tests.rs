//! Hyper patch 013: an HTTP/1.1 client connection whose server answers in
//! HTTP/2 must say so.
//!
//! An HTTP/2 server sends its SETTINGS frame as soon as it accepts a
//! connection, so the frame can arrive before the client's request is queued,
//! while it is being written, or after. Stock Hyper reports a different error
//! for each, and none of them names HTTP/2; the first is the same "connection
//! closed" a failing server causes. The gateway must tell the two apart,
//! because only the second counts against the backend.

use std::convert::Infallible;
use std::error::Error;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use bytes::Bytes;
use ferrum_edge::proxy::protocol_mismatch::is_http2_only_backend;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, StreamBody};
use hyper::Request;
use hyper::body::Frame;
use hyper::client::conn::http1::{Connection, SendRequest};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);
/// An empty SETTINGS frame: the shortest HTTP/2 server preface.
const EMPTY_SETTINGS: [u8; 9] = [0, 0, 0, 4, 0, 0, 0, 0, 0];
/// One HTTP/2 setting (MAX_CONCURRENT_STREAMS = 100), as most servers send.
const SETTINGS: [u8; 15] = [0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 100];

type Body = BoxBody<Bytes, Infallible>;
type Conn = Connection<TokioIo<DuplexStream>, Body>;

async fn connect() -> (SendRequest<Body>, Conn, DuplexStream) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
        .await
        .expect("client handshake");
    (sender, conn, server_io)
}

fn get() -> Request<Body> {
    Request::builder()
        .uri("/")
        .header("host", "localhost")
        .body(Empty::new().boxed())
        .expect("valid request")
}

struct CountingWaker(AtomicUsize);

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn poll_once(conn: &mut Conn, waker: &Waker) -> Poll<Result<(), hyper::Error>> {
    Pin::new(conn).poll(&mut Context::from_waker(waker))
}

async fn read_request_head(server: &mut DuplexStream) {
    let mut head = Vec::new();
    let mut scratch = [0u8; 512];
    timeout(WAIT, async {
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            let len = server.read(&mut scratch).await.expect("server read");
            assert!(len > 0, "the client closed before its request head");
            head.extend_from_slice(&scratch[..len]);
        }
    })
    .await
    .expect("the request head reaches the server");
}

#[tokio::test]
async fn settings_before_the_request_fail_it_as_http2() {
    for preface in [&EMPTY_SETTINGS[..], &SETTINGS[..]] {
        let (mut sender, conn, mut server) = connect().await;
        server.write_all(preface).await.expect("server preface");
        let driver = tokio::spawn(conn);
        // Let the idle connection read the frame first.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let error = timeout(WAIT, sender.send_request(get()))
            .await
            .expect("the request must fail promptly")
            .expect_err("an HTTP/2 answer is not a response");
        assert!(is_http2_only_backend(&error), "{error:?}");
        let _ = timeout(WAIT, driver).await.expect("the connection ends");
    }
}

#[tokio::test]
async fn settings_after_the_request_fail_it_as_http2() {
    let (mut sender, conn, mut server) = connect().await;
    let _driver = tokio::spawn(conn);
    let response = tokio::spawn(sender.send_request(get()));
    read_request_head(&mut server).await;
    server.write_all(&SETTINGS).await.expect("server preface");
    // The server refuses the request bytes and closes, as HTTP/2 servers do.
    drop(server);

    let error = timeout(WAIT, response)
        .await
        .expect("the request must fail promptly")
        .expect("request task")
        .expect_err("an HTTP/2 answer is not a response");
    assert!(is_http2_only_backend(&error), "{error:?}");
}

#[tokio::test]
async fn settings_fail_a_request_whose_body_is_still_pending_as_http2() {
    let (mut sender, conn, mut server) = connect().await;
    server.write_all(&SETTINGS).await.expect("server preface");
    let _driver = tokio::spawn(conn);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let stalled = tokio_stream::pending::<Result<Frame<Bytes>, Infallible>>();
    let upload = Request::post("/")
        .header("host", "localhost")
        .body(StreamBody::new(stalled).boxed())
        .expect("valid request");
    let error = timeout(WAIT, sender.send_request(upload))
        .await
        .expect("a stalled upload must not hide the server's answer")
        .expect_err("an HTTP/2 answer is not a response");
    assert!(is_http2_only_backend(&error), "{error:?}");
}

#[tokio::test]
async fn a_connection_holding_the_preface_parks_and_ends_when_the_server_closes() {
    let (_sender, mut conn, mut server) = connect().await;
    server.write_all(&SETTINGS).await.expect("server preface");

    let wakes = Arc::new(CountingWaker(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    assert!(poll_once(&mut conn, &waker).is_pending());
    assert_eq!(
        wakes.0.load(Ordering::SeqCst),
        0,
        "a parked connection must not wake itself"
    );

    // More frames are read once each, and leave it parked.
    server.write_all(&EMPTY_SETTINGS).await.expect("frame");
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1, "the read must be armed");
    assert!(poll_once(&mut conn, &waker).is_pending());
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);

    drop(server);
    assert_eq!(
        wakes.0.load(Ordering::SeqCst),
        2,
        "the server's close must wake the connection"
    );
    let Poll::Ready(outcome) = poll_once(&mut conn, &waker) else {
        panic!("a closed connection must end");
    };
    let error = outcome.expect_err("the server spoke HTTP/2");
    assert!(is_http2_only_backend(&error), "{error:?}");
}

#[tokio::test]
async fn a_server_that_keeps_sending_frames_cannot_grow_the_buffer() {
    let (_sender, conn, mut server) = connect().await;
    let driver = tokio::spawn(conn);
    // Far more than the client may keep. The write fails once it hangs up.
    let flood = tokio::spawn(async move {
        let mut sent = 0usize;
        while server.write_all(&SETTINGS).await.is_ok() {
            sent += SETTINGS.len();
            assert!(sent < 4 * 1024 * 1024, "the client kept reading");
        }
    });
    let outcome = timeout(WAIT, driver)
        .await
        .expect("the connection must end")
        .expect("connection task");
    let error = outcome.expect_err("the server spoke HTTP/2");
    assert!(is_http2_only_backend(&error), "{error:?}");
    timeout(WAIT, flood)
        .await
        .expect("the server sees the close")
        .expect("flood task");
}

/// Controls: nothing but an HTTP/2 server preface is reported as one.
#[tokio::test]
async fn other_failures_are_not_reported_as_http2() {
    let acknowledged = [0, 0, 0, 4, 1, 0, 0, 0, 0];
    let on_a_stream = [0, 0, 0, 4, 0, 0, 0, 0, 1];
    let bad_length = [0, 0, 5, 4, 0, 0, 0, 0, 0];
    let answers: [&[u8]; 6] = [
        b"",
        b"HTTP/1.1 garbage\r\n\r\n",
        b"\0\0\0\0\0\0\0\0\0\0\0\0",
        &acknowledged,
        &on_a_stream,
        &bad_length,
    ];
    for answer in answers {
        // The answer, or the bare close, follows the request.
        let (mut sender, conn, mut server) = connect().await;
        let _driver = tokio::spawn(conn);
        let response = tokio::spawn(sender.send_request(get()));
        read_request_head(&mut server).await;
        server.write_all(answer).await.expect("server answer");
        drop(server);
        let error = timeout(WAIT, response)
            .await
            .expect("the request must fail promptly")
            .expect("request task")
            .expect_err("not a valid response");
        assert!(!is_http2_only_backend(&error), "{answer:?}: {error:?}");

        // The same bytes on an idle connection still end it at once.
        let (_sender, conn, mut server) = connect().await;
        server.write_all(answer).await.expect("server answer");
        if answer.is_empty() {
            drop(server);
        }
        let outcome = timeout(WAIT, conn).await.expect("the connection ends");
        if let Err(error) = outcome {
            assert!(!is_http2_only_backend(&error), "{answer:?}: {error:?}");
        }
    }

    let source: &(dyn Error + 'static) = &std::io::Error::other("connection reset");
    assert!(!is_http2_only_backend(source));
}

/// Control: ordinary keep-alive reuse is unchanged, and an idle connection
/// costs no extra wakeup.
#[tokio::test]
async fn ordinary_keep_alive_reuse_is_unchanged() {
    let (mut sender, conn, mut server) = connect().await;
    let driver = tokio::spawn(conn);
    for _ in 0..3 {
        timeout(WAIT, sender.ready())
            .await
            .expect("the connection becomes reusable")
            .expect("the connection stays open");
        let response = tokio::spawn(sender.send_request(get()));
        read_request_head(&mut server).await;
        server
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
            .await
            .expect("server response");
        let response = timeout(WAIT, response)
            .await
            .expect("response in time")
            .expect("request task")
            .expect("valid response");
        let body = response.into_body().collect().await.expect("body");
        assert_eq!(body.to_bytes(), Bytes::from_static(b"ok"));
    }
    drop(server);
    timeout(WAIT, driver)
        .await
        .expect("the idle connection ends with the server")
        .expect("connection task")
        .expect("a clean close is not an error");
}
