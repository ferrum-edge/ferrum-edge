//! Regressions for requests Hyper's HTTP/2 client holds when its connection
//! ends.
//!
//! `h2_client_cancels_a_request_sent_while_its_connection_ends`
//! (hyperium/hyper#4242, formerly Hyper patch 013): a request handed to the
//! connection while it ends must fail at once, not wait for as long as someone
//! holds the connection's sender.
//!
//! Hyper queues the request on a tokio unbounded channel, and tokio's send
//! checks that the channel is open and publishes the message as two steps.
//! Before Hyper 1.13.0 the dispatcher returned as soon as the connection ended,
//! so a request published after its receiver was dropped stayed in a channel
//! nobody read. tonic's channel worker and Ferrum's HTTP/2, gRPC and mesh pools
//! hold a sender while they wait, so nothing released it: a data plane waited
//! for its `ConfigSync.Subscribe` answer until that wait's bound, and a proxied
//! request until `backend_read_timeout_ms`.
//!
//! The window between the two steps cannot be hit on purpose from outside
//! tokio. What closes it can be checked: the dispatcher must not finish before
//! the channel has reported its end, which tokio does only once every send that
//! passed the open check is published. The test makes the channel report
//! pending by spending the task's cooperative budget.
//!
//! `h2_request_waiting_for_a_stream_slot_is_not_reported_as_unsent` (Hyper
//! patch 014): a request that waits for a free stream has left that channel. h2
//! holds it and may write it at any moment, so its failure must not read as
//! proof that the backend never saw it.

use std::future::Future;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Empty;
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::time::timeout;

use ferrum_edge::_test_support::failed_mesh_send_names_the_peer_for_test;
use ferrum_edge::proxy::http2_pool::classify_pooled_h2_send_request_error;
use ferrum_edge::retry::{ErrorClass, request_reached_wire};

const WAIT: Duration = Duration::from_secs(5);

type CapturedTask = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Hands Hyper's background tasks to the test instead of running them.
#[derive(Clone)]
struct CaptureExecutor(std::sync::mpsc::Sender<CapturedTask>);

impl<F> hyper::rt::Executor<F> for CaptureExecutor
where
    F: Future<Output = ()> + Send + 'static,
{
    fn execute(&self, future: F) {
        self.0
            .send(Box::pin(future))
            .expect("the test still collects connection tasks");
    }
}

#[tokio::test]
async fn h2_client_cancels_a_request_sent_while_its_connection_ends() {
    let (client_io, peer) = tokio::io::duplex(4096);
    let (tasks_tx, tasks_rx) = std::sync::mpsc::channel();
    let (mut client, mut conn) =
        hyper::client::conn::http2::Builder::new(CaptureExecutor(tasks_tx))
            .handshake::<_, Empty<Bytes>>(TokioIo::new(client_io))
            .await
            .expect("client handshake");

    // The peer closes, and the transport task sees it. The dispatcher has not
    // been polled since, so the request below is still accepted.
    drop(peer);
    let transport = tasks_rx
        .try_recv()
        .expect("the handshake spawns the transport task");
    timeout(WAIT, transport)
        .await
        .expect("the transport task ends with its peer");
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

    // The proxy sees a request that never reached the backend, so it may be
    // sent again on another connection.
    let error = error.into_error();
    assert!(error.is_canceled(), "{error:?}");
    let class = classify_pooled_h2_send_request_error(&error);
    assert_eq!(class, ErrorClass::ConnectionPoolError);
    assert!(!request_reached_wire(class));
    assert!(
        !failed_mesh_send_names_the_peer_for_test(&error),
        "a mesh peer that never got the request is not its destination"
    );

    drop(client);
}

#[tokio::test]
async fn h2_request_waiting_for_a_stream_slot_is_not_reported_as_unsent() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let (close_tx, close_rx) = tokio::sync::oneshot::channel::<()>();
    let backend = tokio::spawn(async move {
        let mut connection = h2::server::Builder::new()
            .max_concurrent_streams(1)
            .handshake::<_, Bytes>(server_io)
            .await
            .expect("backend handshake");
        let first = connection
            .accept()
            .await
            .expect("the first request arrives")
            .expect("the first stream is accepted");
        accepted_tx.send(()).expect("the test waits for this");
        tokio::select! {
            _ = close_rx => {}
            _ = std::future::poll_fn(|cx| connection.poll_closed(cx)) => {}
        }
        // The backend goes away without a GOAWAY, with one stream in use.
        drop(first);
    });

    let (mut client, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        // Honour the backend's limit from the first request on.
        .initial_max_send_streams(1)
        .handshake::<_, Empty<Bytes>>(TokioIo::new(client_io))
        .await
        .expect("client handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = || {
        Request::builder()
            .uri("http://backend.test/")
            .body(Empty::<Bytes>::new())
            .expect("request")
    };
    let _first = tokio::spawn(client.send_request(request()));
    timeout(WAIT, accepted_rx)
        .await
        .expect("the backend accepts the first request")
        .expect("the backend task runs");

    let mut second = std::pin::pin!(client.send_request(request()));
    assert!(
        timeout(Duration::from_millis(200), second.as_mut())
            .await
            .is_err(),
        "the second request waits for the only stream slot"
    );
    close_tx.send(()).expect("the backend task runs");
    timeout(WAIT, backend)
        .await
        .expect("the backend ends")
        .expect("the backend task succeeds");

    let error = timeout(WAIT, second)
        .await
        .expect("the waiting request fails with its connection")
        .expect_err("a closed connection cannot answer");
    assert!(!error.is_canceled(), "{error:?}");
    let class = classify_pooled_h2_send_request_error(&error);
    assert!(request_reached_wire(class), "{class:?}: {error:?}");
    assert!(failed_mesh_send_names_the_peer_for_test(&error));
}
