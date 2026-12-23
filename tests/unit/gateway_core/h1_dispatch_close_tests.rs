//! Regression for issue #5714 (hyperium/hyper#4222; formerly hyper-util patch
//! 001): a request handed to an HTTP/1.1 client connection while that
//! connection ends must fail at once as unsent, not wait for as long as someone
//! holds the connection's sender.
//!
//! Hyper queues the request on a tokio unbounded channel, and tokio's send
//! checks that the channel is open and publishes the message as two steps.
//! Before Hyper 1.13.0 the dispatcher finished as soon as the connection ended,
//! so a request published after its receiver was dropped stayed in a channel
//! nobody read. hyper-util's legacy client (Ferrum's reqwest dispatch) holds the
//! only sender while it waits, so the request waited for
//! `backend_read_timeout_ms`.
//!
//! As in `h2_dispatch_close_tests`, the window between the two steps cannot be
//! hit on purpose from outside tokio. What closes it can be checked: the
//! connection must not finish before its request channel has reported its end.
//! The test makes the channel report pending by spending the task's cooperative
//! budget, on a transport that does not take part in that budget.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Empty;
use hyper::Request;
use hyper::rt::{Read, ReadBufCursor, Write};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);

/// A transport whose peer closed it while it was idle.
struct ClosedPeer;

impl Read for ClosedPeer {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Write for ClosedPeer {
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

#[tokio::test]
async fn h1_client_cancels_a_request_sent_while_its_connection_ends() {
    let (mut client, mut conn) =
        hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(ClosedPeer)
            .await
            .expect("client handshake");
    let response = client.try_send_request(Request::new(Empty::<Bytes>::new()));

    let first_poll = std::future::poll_fn(|cx| {
        loop {
            let budget = std::pin::pin!(tokio::task::coop::consume_budget());
            if budget.poll(cx).is_pending() {
                break;
            }
        }
        Poll::Ready(Pin::new(&mut conn).poll(cx))
    })
    .await;
    assert!(
        first_poll.is_pending(),
        "the connection must not finish before its request channel has drained"
    );

    // The connection reports its own end either way; only that it ends matters.
    let _ = timeout(WAIT, &mut conn)
        .await
        .expect("the connection finishes once the channel has drained");

    let error = timeout(WAIT, response)
        .await
        .expect("the request fails while a sender is still held")
        .expect_err("a closed connection cannot answer");
    assert!(
        error.message().is_some(),
        "a request that never left the channel is handed back"
    );
    let error = error.into_error();
    assert!(error.is_canceled(), "{error:?}");

    drop(client);
}
