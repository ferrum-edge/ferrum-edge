use std::error::Error as StdError;
use std::future::Future;
use std::io::IoSlice;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Buf;
use futures_core::ready;
use h2::SendStream;
use http::header::{HeaderName, CONNECTION, TRANSFER_ENCODING, UPGRADE};
use http::HeaderMap;
use pin_project_lite::pin_project;

use crate::body::Body;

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
        #[pin]
        stream: S,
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
    signal: crate::ext::Http2BodyWriteTimeout,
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
            signal,
            timer,
            sleep: None,
            stalled_since: None,
        }
    }

    /// Called while a chunk is ready but cannot be written. Reports whether
    /// the current stall has lasted the full bound.
    fn poll_stalled(&mut self, cx: &mut Context<'_>) -> bool {
        let timeout = self.signal.timeout();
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
            stream,
        }
    }

    /// FERRUM PATCH 004: bound how long a polled chunk may wait to be written.
    #[cfg(feature = "client")]
    pub(crate) fn with_write_timeout(mut self, write_timeout: WriteTimeout) -> Self {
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

            // FERRUM PATCH 002: a ready chunk must make progress with every
            // legal peer window. Waiting for a fixed minimum can deadlock when
            // the peer advertises a smaller stream window or only one byte of
            // connection capacity remains.
            if let Some((chunk, is_eos)) = me.pending_data.take() {
                while chunk.has_remaining() && me.body_tx.capacity() == 0 {
                    match me.body_tx.poll_capacity(cx) {
                        Poll::Pending => {
                            // FERRUM PATCH 004: a ready chunk that cannot be
                            // written is a write stall; bound it.
                            if let Some(write_timeout) = me.write_timeout.as_mut() {
                                if write_timeout.poll_stalled(cx) {
                                    debug!("request body write timed out, resetting stream");
                                    write_timeout.signal.mark_expired();
                                    me.body_tx.send_reset(h2::Reason::CANCEL);
                                    return Poll::Ready(Err(crate::Error::new_body_write(
                                        "HTTP/2 request body write timed out",
                                    )));
                                }
                            }
                            *me.pending_data = Some((chunk, is_eos));
                            return Poll::Pending;
                        }
                        Poll::Ready(Some(Ok(_))) => {}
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
                me.body_tx
                    .send_data(SendBuf::Buf(chunk), is_eos)
                    .map_err(crate::Error::new_body_write)?;
                if let Some(write_timeout) = me.write_timeout.as_mut() {
                    write_timeout.progressed();
                }
                if is_eos {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }

            // Poll the body before reserving capacity. An idle body must not
            // pin connection window needed by another stream.
            match ready!(me.stream.as_mut().poll_frame(cx)) {
                Some(Ok(frame)) => {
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
                        return Poll::Ready(Ok(()));
                    } else {
                        trace!("discarding unknown frame");
                        // loop again
                    }
                }
                Some(Err(e)) => return Poll::Ready(Err(me.body_tx.on_user_err(e))),
                None => {
                    // no more frames means we're done here
                    // but at this point, we haven't sent an EOS DATA, or
                    // any trailers, so send an empty EOS DATA.
                    return Poll::Ready(me.body_tx.send_eos_frame());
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
}

impl<B: Buf> Buf for SendBuf<B> {
    #[inline]
    fn remaining(&self) -> usize {
        match self {
            Self::Buf(b) => b.remaining(),
            Self::Cursor(c) => Buf::remaining(c),
            Self::None => 0,
        }
    }

    #[inline]
    fn chunk(&self) -> &[u8] {
        match self {
            Self::Buf(b) => b.chunk(),
            Self::Cursor(c) => c.chunk(),
            Self::None => &[],
        }
    }

    #[inline]
    fn advance(&mut self, cnt: usize) {
        match self {
            Self::Buf(b) => b.advance(cnt),
            Self::Cursor(c) => c.advance(cnt),
            Self::None => {}
        }
    }

    fn chunks_vectored<'data>(&'data self, dst: &mut [IoSlice<'data>]) -> usize {
        match self {
            Self::Buf(b) => b.chunks_vectored(dst),
            Self::Cursor(c) => c.chunks_vectored(dst),
            Self::None => 0,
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
