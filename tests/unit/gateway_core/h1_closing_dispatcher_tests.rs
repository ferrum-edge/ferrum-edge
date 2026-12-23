//! Regression for issue #8062 (hyperium/hyper#4086, formerly Hyper patch 012): an
//! HTTP/1.1 client connection whose response future is dropped while its
//! request body is still pending must finish and drop that body.
//!
//! Hyper registers no waker for the canceled callback in the poll that wrote
//! the request head (`poll_read` runs before the head is written), so Ferrum's
//! release guard wakes the task through the waker that last polled the body
//! (`UnpumpedUploadWait::release_client_body`). On that poll `poll_read_head`
//! sees the canceled callback and closes the dispatcher. Before Hyper 1.10.1
//! `Dispatcher::can_write_again` stayed `true` while `body_rx` held the body,
//! so `poll_loop` kept continuing and yielding and never reached `is_done()`:
//! the connection task never finished and spun, and the body (in Ferrum, the
//! client's `Incoming`) stayed alive, so the client connection and the backend
//! connection both stayed open after the gateway's response.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);
const DECLARED_LEN: u64 = 1_000;

#[derive(Default)]
struct BodyState {
    polls: AtomicUsize,
    dropped: AtomicBool,
    /// The task that last polled the body, as `UnpumpedUploadWait` keeps it.
    waker: Mutex<Option<Waker>>,
}

impl BodyState {
    fn wake_transport(&self) {
        let waker = self.waker.lock().expect("waker slot").take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// A request body whose sender has stopped: always pending, never ended.
struct StalledBody(Arc<BodyState>);

impl Drop for StalledBody {
    fn drop(&mut self) {
        self.0.dropped.store(true, Ordering::Release);
    }
}

impl Body for StalledBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        *self.0.waker.lock().expect("waker slot") = Some(cx.waker().clone());
        self.0.polls.fetch_add(1, Ordering::AcqRel);
        Poll::Pending
    }

    fn is_end_stream(&self) -> bool {
        false
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(DECLARED_LEN)
    }
}

#[tokio::test]
async fn h1_client_drops_a_pending_request_body_once_its_response_future_is_dropped() {
    let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
    // The sender stays alive for the whole test: the connection must finish
    // because its only request was canceled, not because the sender went away.
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake::<_, StalledBody>(TokioIo::new(client_io))
            .await
            .expect("client handshake");
    let driver = tokio::spawn(conn);

    let state = Arc::new(BodyState::default());
    let request = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header("host", "localhost")
        .header("content-length", DECLARED_LEN.to_string())
        .body(StalledBody(Arc::clone(&state)))
        .expect("valid HTTP/1.1 POST request");
    let response = sender.send_request(request);

    // The peer reads the request head; the connection is now writing a body
    // that will never produce another byte.
    let mut head = Vec::new();
    let mut scratch = [0u8; 512];
    timeout(WAIT, async {
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            let n = server_io.read(&mut scratch).await.expect("peer read");
            assert!(n > 0, "the client closed before sending its request head");
            head.extend_from_slice(&scratch[..n]);
        }
    })
    .await
    .expect("the request head reaches the peer");
    timeout(WAIT, async {
        while state.polls.load(Ordering::Acquire) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the connection polls the request body");
    assert!(!state.dropped.load(Ordering::Acquire));

    // The caller gives up on the response (Ferrum: the response-header bound)
    // and wakes the transport task, as the release guard does.
    drop(response);
    state.wake_transport();

    let finished = timeout(WAIT, driver).await;
    assert!(
        finished.is_ok(),
        "a woken connection whose only request was canceled mid-body must finish, not \
         keep re-polling a write side it closed"
    );
    assert!(
        state.dropped.load(Ordering::Acquire),
        "the finished connection must have dropped the pending request body"
    );

    // The peer sees the connection end.
    let eof = timeout(WAIT, async {
        loop {
            match server_io.read(&mut scratch).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert!(
        eof.is_ok(),
        "the peer must see the canceled connection close"
    );
    drop(sender);
}
