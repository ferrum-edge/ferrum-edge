//! How an L7-terminated ServiceWaypoint tunnel ends when its peer closes it.
//!
//! hyper's HTTP/1 server leaves a message only when the transport's flush
//! completes, and an upgraded HTTP/2 stream completes a flush some task hops
//! after h2 framed the bytes. A peer can therefore have the whole response, and
//! its close can be back at the gateway, while the inner server still waits for
//! that flush. Which one the server sees first depends on task scheduling, so
//! these tests own every task: a real outer HTTP/2 connection over an in-memory
//! pipe, with hyper's spawned tasks kept in [`HeldTasks`], and the inner server
//! polled only when a test says so. No runtime runs, and nothing waits for time.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};

use bytes::Bytes;
use ferrum_edge::_test_support::proxy_body_streaming_for_test;
use ferrum_edge::proxy::ProxyBody;
use ferrum_edge::proxy::service_waypoint_l7_proxy::{
    TunnelAccountingForTests, tunnel_transport_for_tests,
};
use http_body_util::Empty;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::service::service_fn;
use hyper::upgrade::{OnUpgrade, Upgraded};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;

/// The inner server's write buffer limit. hyper flushes, and keeps the
/// response body, when one chunk reaches it.
const INNER_BUFFER: usize = 32 * 1024;
/// The initial flow-control window of the peer's stream and connection.
const PEER_WINDOW: usize = 65_535;
const GET: &[u8] = b"GET / HTTP/1.1\r\nhost: reviews\r\n\r\n";
const GET_AND_CLOSE: &[u8] = b"GET / HTTP/1.1\r\nhost: reviews\r\nconnection: close\r\n\r\n";

type HeldTask = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The tasks hyper spawned for the outer connection: the CONNECT exchange, and
/// then the task that moves the tunnel's bytes into h2 and acknowledges its
/// flushes.
#[derive(Clone, Default)]
struct HeldTasks(Arc<Mutex<Vec<HeldTask>>>);

impl<F> hyper::rt::Executor<F> for HeldTasks
where
    F: Future<Output = ()> + Send + 'static,
{
    fn execute(&self, task: F) {
        self.0.lock().expect("held tasks").push(Box::pin(task));
    }
}

impl HeldTasks {
    fn poll_once(&self) {
        // Taken out first: a task can spawn another one while it is polled.
        let held = std::mem::take(&mut *self.0.lock().expect("held tasks"));
        for mut task in held {
            if poll_now(task.as_mut()).is_pending() {
                self.0.lock().expect("held tasks").push(task);
            }
        }
    }
}

fn poll_now<F: Future + ?Sized>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

/// The outer HTTP/2 connection with one open CONNECT stream.
struct OuterTunnel {
    gateway: Pin<Box<dyn Future<Output = hyper::Result<()>>>>,
    tasks: HeldTasks,
    peer: Pin<Box<dyn Future<Output = Result<(), h2::Error>>>>,
    to_gateway: Option<h2::SendStream<Bytes>>,
    from_gateway: Option<h2::RecvStream>,
    /// Keeps the peer's connection open once its only stream is gone.
    _sender: h2::client::SendRequest<Bytes>,
}

impl OuterTunnel {
    /// Open the tunnel and return its gateway side.
    fn open() -> (Self, Upgraded) {
        let (peer_io, gateway_io) = tokio::io::duplex(1024 * 1024);
        let tasks = HeldTasks::default();
        let upgrade_slot: Arc<Mutex<Option<OnUpgrade>>> = Arc::new(Mutex::new(None));
        let service_slot = Arc::clone(&upgrade_slot);
        let gateway = hyper::server::conn::http2::Builder::new(tasks.clone()).serve_connection(
            TokioIo::new(gateway_io),
            service_fn(move |request: Request<Incoming>| {
                *service_slot.lock().expect("upgrade slot") = Some(hyper::upgrade::on(request));
                async { Ok::<_, Infallible>(Response::new(Empty::<Bytes>::new())) }
            }),
        );

        let mut handshake = std::pin::pin!(h2::client::handshake(peer_io));
        let Poll::Ready(Ok((mut sender, peer))) = poll_now(handshake.as_mut()) else {
            panic!("the peer's handshake writes into an empty pipe and returns");
        };
        let connect = Request::builder()
            .method(Method::CONNECT)
            .uri("reviews.default.svc.cluster.local:8080")
            .body(())
            .expect("CONNECT request");
        let (response, to_gateway) = sender.send_request(connect, false).expect("send CONNECT");
        let mut outer = Self {
            gateway: Box::pin(gateway),
            tasks,
            peer: Box::pin(peer),
            to_gateway: Some(to_gateway),
            from_gateway: None,
            _sender: sender,
        };
        outer.run_connections();
        outer.deliver();

        let mut response = std::pin::pin!(response);
        let Poll::Ready(Ok(response)) = poll_now(response.as_mut()) else {
            panic!("the CONNECT is answered");
        };
        assert_eq!(response.status(), StatusCode::OK);
        outer.from_gateway = Some(response.into_body());
        let on_upgrade = upgrade_slot
            .lock()
            .expect("upgrade slot")
            .take()
            .expect("the CONNECT carries its upgrade");
        let mut on_upgrade = std::pin::pin!(on_upgrade);
        let Poll::Ready(Ok(upgraded)) = poll_now(on_upgrade.as_mut()) else {
            panic!("the CONNECT is upgraded");
        };
        (outer, upgraded)
    }

    /// Run the connection task of both ends, and no other task.
    fn run_connections(&mut self) {
        for _ in 0..4 {
            assert!(poll_now(self.peer.as_mut()).is_pending(), "peer is open");
            assert!(
                poll_now(self.gateway.as_mut()).is_pending(),
                "gateway is open"
            );
        }
    }

    /// Take the tunnel's bytes to the peer. The spawned tasks run once, before
    /// h2 frames the bytes, so a flush that follows them is not acknowledged.
    fn deliver(&mut self) {
        self.tasks.poll_once();
        self.run_connections();
    }

    fn send(&mut self, bytes: &'static [u8]) {
        self.to_gateway
            .as_mut()
            .expect("the peer's send half")
            .send_data(Bytes::from_static(bytes), false)
            .expect("the outer stream is open");
        self.run_connections();
    }

    /// What the peer can read now, with or without granting more window.
    fn receive(&mut self, grant_window: bool) -> Vec<u8> {
        let from_gateway = self.from_gateway.as_mut().expect("the peer's receive half");
        let mut received = Vec::new();
        while let Poll::Ready(Some(chunk)) =
            from_gateway.poll_data(&mut Context::from_waker(Waker::noop()))
        {
            let chunk = chunk.expect("the outer stream is not reset");
            if grant_window {
                from_gateway
                    .flow_control()
                    .release_capacity(chunk.len())
                    .expect("release the window");
            }
            received.extend_from_slice(&chunk);
        }
        received
    }

    /// End the tunnel the way `close` does.
    fn close(&mut self, close: PeerClose) {
        self.to_gateway
            .as_mut()
            .expect("the peer's send half")
            .send_data(Bytes::new(), true)
            .expect("send END_STREAM");
        self.run_connections();
        if close == PeerClose::EndStreamThenReset {
            // Dropping the last handles of a stream the gateway has not ended
            // makes h2 follow the END_STREAM with RST_STREAM(CANCEL).
            self.to_gateway = None;
            self.from_gateway = None;
            self.run_connections();
            // The task that would acknowledge the flush ends on the reset.
            self.tasks.poll_once();
        }
    }

    /// Whether the gateway ended the stream with `END_STREAM`.
    fn ended_cleanly(&mut self) -> bool {
        let from_gateway = self.from_gateway.as_mut().expect("the peer's receive half");
        loop {
            match from_gateway.poll_data(&mut Context::from_waker(Waker::noop())) {
                Poll::Ready(None) => return true,
                Poll::Ready(Some(Ok(chunk))) => assert!(chunk.is_empty(), "no byte is left over"),
                Poll::Ready(Some(Err(_))) | Poll::Pending => return false,
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerClose {
    /// `END_STREAM`, with the receive half still open.
    EndStream,
    /// `END_STREAM`, then the peer drops the stream.
    EndStreamThenReset,
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// The inner HTTP/1 server of one tunnel.
struct InnerServer {
    connection: Pin<Box<dyn Future<Output = hyper::Result<()>>>>,
    accounting: TunnelAccountingForTests,
    wakes: Arc<WakeCount>,
}

impl InnerServer {
    /// Serve `upgraded` as the gateway does, answering every request with
    /// `respond`. No header-read timer is set: hyper then has no reason of its
    /// own to read again after a flush, so only the transport can wake it.
    fn serve(upgraded: Upgraded, respond: fn() -> Response<ProxyBody>) -> Self {
        let (transport, accounting) = tunnel_transport_for_tests(upgraded);
        let service_accounting = accounting.clone();
        let connection = hyper::server::conn::http1::Builder::new()
            .writev(true)
            .max_buf_size(INNER_BUFFER)
            .serve_connection(
                TokioIo::new(transport),
                service_fn(move |_request: Request<Incoming>| {
                    let response = service_accounting.clone().http1_response(respond());
                    async move { Ok::<_, Infallible>(response) }
                }),
            );
        Self {
            connection: Box::pin(connection),
            accounting,
            wakes: Arc::default(),
        }
    }

    fn poll(&mut self) -> Poll<hyper::Result<()>> {
        let waker = Waker::from(Arc::clone(&self.wakes));
        self.connection
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
    }

    /// Poll the server to its end, as its executor would: again only when the
    /// last poll woke it.
    fn run_to_end(&mut self, case: &str) -> hyper::Result<()> {
        for _ in 0..8 {
            let wakes = self.wakes.0.load(Ordering::SeqCst);
            if let Poll::Ready(result) = self.poll() {
                return result;
            }
            assert!(
                self.wakes.0.load(Ordering::SeqCst) > wakes,
                "{case}: the server is parked with the peer's close undelivered"
            );
        }
        panic!("{case}: the server keeps waking itself without ending");
    }
}

/// Send `request` and hand the peer the response until `complete` accepts what
/// follows its head. The server is not polled again after that, so it has not
/// seen its last flush complete.
fn exchange(
    outer: &mut OuterTunnel,
    inner: &mut InnerServer,
    request: &'static [u8],
    case: &str,
    complete: impl Fn(&[u8]) -> bool,
) {
    outer.send(request);
    let mut received = Vec::new();
    for _ in 0..32 {
        assert!(inner.poll().is_pending(), "{case}: the tunnel stays open");
        outer.deliver();
        received.extend(outer.receive(true));
        let head_end = received.windows(4).position(|bytes| bytes == b"\r\n\r\n");
        if head_end.is_some_and(|at| complete(&received[at + 4..])) {
            return;
        }
    }
    panic!("{case}: the peer never got the response");
}

/// A response body that never says ahead of time that it has ended, as a body
/// relayed from a backend may not.
struct RelayedBody {
    chunk: Option<Bytes>,
    length: Option<u64>,
    ends: bool,
}

impl Body for RelayedBody {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        match self.chunk.take() {
            Some(chunk) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            None if self.ends => Poll::Ready(None),
            None => Poll::Pending,
        }
    }

    fn size_hint(&self) -> SizeHint {
        self.length.map(SizeHint::with_exact).unwrap_or_default()
    }
}

fn relayed(chunk: impl Into<Bytes>, length: Option<u64>, ends: bool) -> Response<ProxyBody> {
    Response::new(proxy_body_streaming_for_test(Box::pin(RelayedBody {
        chunk: Some(chunk.into()),
        length,
        ends,
    })))
}

/// A response body whose backend read has failed.
struct FailedBody(Option<Box<dyn std::error::Error + Send + Sync>>);

impl Body for FailedBody {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        Poll::Ready(self.0.take().map(Err))
    }
}

/// Who failed a response is read from the error the body yields and from the
/// upload of the same request, whichever of the two failed first.
#[test]
fn a_failed_response_is_the_peers_only_when_its_broken_upload_explains_it() {
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Case = (&'static str, fn() -> Error, bool, Option<&'static str>);
    let truncated: fn() -> Error =
        || Box::new(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
    // What hyper's HTTP/1 client leaves of a response whose upload failed.
    let unnamed: fn() -> Error = || "connection error".into();
    let too_large: fn() -> Error = || "response body exceeds maximum size".into();
    let kind = ferrum_edge::retry::error_class_log_kind;
    let closed = Some(kind(ferrum_edge::retry::ErrorClass::ConnectionClosed));
    let no_cause = Some(kind(ferrum_edge::retry::ErrorClass::RequestError));
    let limit = Some(kind(ferrum_edge::retry::ErrorClass::ResponseBodyTooLarge));
    let cases: [Case; 6] = [
        ("truncated by the backend", truncated, false, closed),
        ("truncated, upload broken too", truncated, true, closed),
        ("no cause, upload intact", unnamed, false, no_cause),
        (
            "no cause, upload broken",
            unnamed,
            true,
            Some("broken_upload"),
        ),
        ("size limit", too_large, false, limit),
        ("size limit, upload broken too", too_large, true, limit),
    ];
    for (case, error, upload_broken, expected) in cases {
        let (_outer, upgraded) = OuterTunnel::open();
        let (_transport, accounting) = tunnel_transport_for_tests(upgraded);
        if upload_broken {
            accounting.break_upload();
        }
        let response = Response::new(proxy_body_streaming_for_test(Box::pin(FailedBody(Some(
            error(),
        )))));
        let mut body = std::pin::pin!(accounting.clone().http1_response(response).into_body());
        let polled = body
            .as_mut()
            .poll_frame(&mut Context::from_waker(Waker::noop()));
        assert!(matches!(polled, Poll::Ready(Some(Err(_)))), "{case}");
        assert_eq!(accounting.response_failure(), expected, "{case}");
    }
}

fn large_body() -> Vec<u8> {
    vec![b'x'; INNER_BUFFER + INNER_BUFFER / 2]
}

/// A peer that closes its tunnel once it has the whole response ends it
/// cleanly, although the inner server has not seen its flush complete.
#[test]
fn a_close_after_the_last_complete_response_is_clean() {
    type Case = (
        &'static str,
        &'static [u8],
        fn() -> Response<ProxyBody>,
        Vec<u8>,
    );
    let cases: [Case; 6] = [
        (
            "buffered body",
            GET,
            || Response::new(ProxyBody::full("reviews")),
            b"reviews".to_vec(),
        ),
        (
            "relayed body of known length",
            GET,
            || relayed("reviews", Some(7), true),
            b"reviews".to_vec(),
        ),
        (
            "relayed body whose last chunk fills the write buffer",
            GET,
            || relayed(large_body(), Some(large_body().len() as u64), true),
            large_body(),
        ),
        (
            "chunked body",
            GET,
            || relayed("reviews", None, true),
            b"7\r\nreviews\r\n0\r\n\r\n".to_vec(),
        ),
        (
            "no body",
            GET,
            || {
                let mut response = Response::new(ProxyBody::empty());
                *response.status_mut() = StatusCode::NO_CONTENT;
                response
            },
            Vec::new(),
        ),
        (
            "connection: close",
            GET_AND_CLOSE,
            || Response::new(ProxyBody::full("reviews")),
            b"reviews".to_vec(),
        ),
    ];
    for (name, request, respond, body) in cases {
        for close in [PeerClose::EndStream, PeerClose::EndStreamThenReset] {
            let case = format!("{name}, {close:?}");
            let (mut outer, upgraded) = OuterTunnel::open();
            let mut inner = InnerServer::serve(upgraded, respond);
            exchange(&mut outer, &mut inner, request, &case, |got| got == body);

            outer.close(close);
            let result = inner.run_to_end(&case);
            assert!(result.is_ok(), "{case}: {result:?}");
            assert!(
                !inner.accounting.output_undelivered(),
                "{case}: a clean end has nothing to reset the stream for"
            );

            drop(inner);
            if close == PeerClose::EndStream {
                outer.deliver();
                assert!(outer.ended_cleanly(), "{case}: END_STREAM reaches the peer");
            }
        }
    }
}

/// A close while the response is still owed bytes stays an error, reported at
/// once, although every byte produced so far has left the gateway.
#[test]
fn a_close_in_the_middle_of_a_response_is_an_error() {
    type Case = (&'static str, fn() -> Response<ProxyBody>, &'static [u8]);
    let cases: [Case; 2] = [
        (
            "body of known length",
            || relayed("reviews", Some(14), false),
            b"reviews",
        ),
        (
            "chunked body",
            || relayed("reviews", None, false),
            b"7\r\nreviews\r\n",
        ),
    ];
    for (case, respond, partial) in cases {
        let (mut outer, upgraded) = OuterTunnel::open();
        let mut inner = InnerServer::serve(upgraded, respond);
        exchange(&mut outer, &mut inner, GET, case, |got| got == partial);

        outer.close(PeerClose::EndStream);
        let Poll::Ready(Err(error)) = inner.poll() else {
            panic!("{case}: the close is delivered on the first poll and is an error");
        };
        assert!(error.is_incomplete_message(), "{case}: {error}");
    }
}

/// A peer that closes while it withholds the window for the rest of a response
/// is not waited for: the server ends at once, and the stream is reset. The
/// write-stall bound would otherwise be the only end of such a tunnel, and it
/// can be switched off.
#[test]
fn a_close_that_leaves_the_response_tail_unsent_is_an_error() {
    let (mut outer, upgraded) = OuterTunnel::open();
    let mut inner = InnerServer::serve(upgraded, || {
        Response::new(ProxyBody::full(vec![b't'; 80 * 1024]))
    });
    outer.send(GET);
    let mut received = 0;
    for _ in 0..8 {
        assert!(inner.poll().is_pending(), "the tunnel stays open");
        outer.deliver();
        received += outer.receive(false).len();
    }
    assert_eq!(received, PEER_WINDOW, "the peer's window is used up");

    outer.close(PeerClose::EndStream);
    let Poll::Ready(Err(error)) = inner.poll() else {
        panic!("the close is delivered on the first poll and is an error");
    };
    assert!(error.is_incomplete_message(), "{error}");
    assert!(
        inner.accounting.output_undelivered(),
        "the unsent tail makes the tunnel reset the stream"
    );
}

/// A close in the middle of the next request stays an error, although the peer
/// has the whole previous response and the server has not seen its flush
/// complete.
#[test]
fn a_close_in_the_middle_of_the_next_request_is_an_error() {
    let case = "partial next request";
    let (mut outer, upgraded) = OuterTunnel::open();
    let mut inner = InnerServer::serve(upgraded, || Response::new(ProxyBody::full("reviews")));
    exchange(&mut outer, &mut inner, GET, case, |got| got == b"reviews");

    outer.send(b"GET /next HTTP/1.1\r\nhost: rev");
    outer.close(PeerClose::EndStream);
    let error = inner
        .run_to_end(case)
        .expect_err("half a request is not a clean end");
    assert!(error.is_incomplete_message(), "{error}");
}
