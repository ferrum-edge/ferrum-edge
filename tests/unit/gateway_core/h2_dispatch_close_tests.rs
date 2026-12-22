//! Regression for Hyper patch 013 (hyperium/hyper#4242): a request handed to an
//! HTTP/2 client connection while that connection ends must fail at once, not
//! wait for as long as someone holds the connection's sender.
//!
//! Hyper queues the request on a tokio unbounded channel, and tokio's send
//! checks that the channel is open and publishes the message as two steps. In
//! stock Hyper 1.10.0 the dispatcher returned as soon as the connection ended,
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

use std::future::Future;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Empty;
use hyper::Request;
use hyper_util::rt::TokioIo;
use tokio::time::timeout;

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

    drop(client);
}
