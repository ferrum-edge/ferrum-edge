//! The client-facing HTTP/3 transport, with the downstream write-stall bound
//! (`FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS`) on every request stream.
//!
//! # The gap this closes
//!
//! A client that stops reading a response parks the gateway's write in QUIC
//! flow control. Nothing else ends that wait: the backend-facing bounds ignore
//! time spent on the client by design, and QUIC's idle timeout never expires
//! while the client keeps the connection alive with acknowledgements or PINGs.
//! The stream then holds the response, the backend stream behind it, and every
//! permit the request owns. HTTP/1.1, HTTP/2, and upgraded WebSocket clients
//! are bounded by [`crate::proxy::client_write_stall`]; this is the same bound
//! and the same setting for HTTP/3.
//!
//! # The bound
//!
//! [`WriteStallStream`] sits between h3 and the QUIC stream, so one place
//! covers every response head, DATA frame, trailer section, and FIN the
//! gateway writes to a client, whichever relay writes it. The timer runs only
//! while the gateway has bytes to write and QUIC accepts none of them. Any
//! accepted byte ends the stall, including one in the middle of a frame, so:
//!
//! * a backend that is slow to produce bytes never arms it;
//! * a client that reads slowly but keeps granting flow-control credit is
//!   never cut;
//! * a client that grants no credit for the whole window gets the response
//!   stream reset with `H3_REQUEST_CANCELLED`. The connection and its other
//!   streams continue. The writer sees a failed client write, which every
//!   relay already settles as the client going away: health-neutral, and the
//!   backend is released.
//!
//! The reset is issued here rather than left to the writer, because dropping an
//! unfinished QUIC send stream finishes it, and a client could then take the
//! truncated response for a complete one.
//!
//! The connection's own unidirectional streams (control and QPACK) are not
//! bounded: losing one of them is a connection error in HTTP/3.
//!
//! # Cost
//!
//! A write QUIC accepts costs one branch. The [`Sleep`](tokio::time::Sleep) is
//! allocated by the first stall of a stream and re-armed with `reset` by later
//! ones; a stream that never stalls never allocates or registers a timer.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, Bytes};
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use tracing::info;

use crate::proxy::client_write_stall::ClientWriteStalled;

/// The client-facing request stream every HTTP/3 handler works on.
pub type H3FrontendStream = WriteStallStream<h3_quinn::BidiStream<Bytes>>;

/// The configured bound, copied into each request stream of a connection.
#[derive(Debug, Clone, Copy)]
pub struct ClientWriteStallBound {
    /// `None` disables the bound (`FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS=0`).
    timeout: Option<Duration>,
    /// The client's address when the connection was accepted, for the log line.
    client_ip: IpAddr,
}

impl ClientWriteStallBound {
    /// `timeout_seconds == 0` disables the bound.
    pub fn new(timeout_seconds: u64, client_ip: IpAddr) -> Self {
        Self {
            timeout: (timeout_seconds > 0).then(|| Duration::from_secs(timeout_seconds)),
            client_ip,
        }
    }
}

/// One stream's write-stall state: the timer that runs while QUIC accepts none
/// of the bytes the gateway has to write.
pub struct ClientWriteStall {
    bound: ClientWriteStallBound,
    /// Allocated by the stream's first stall, then re-armed with `reset`.
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
    /// A stall is in progress and `timer` holds its deadline.
    armed: bool,
    /// The bound fired. Sticky: every later write fails at once.
    expired: bool,
}

impl ClientWriteStall {
    pub fn new(bound: ClientWriteStallBound) -> Self {
        Self {
            bound,
            timer: None,
            armed: false,
            expired: false,
        }
    }

    /// `true` once the bound has fired on this stream.
    pub fn is_expired(&self) -> bool {
        self.expired
    }

    /// Hand `data` to `stream` until it is all accepted, the stream fails, or
    /// the client has accepted none of it for the whole window.
    pub fn poll_write_all<S, D>(
        &mut self,
        cx: &mut Context<'_>,
        stream: &mut S,
        data: &mut D,
    ) -> Poll<Result<(), StreamErrorIncoming>>
    where
        S: quic::SendStreamUnframed<Bytes>,
        D: Buf,
    {
        if self.expired {
            return Poll::Ready(Err(stalled_error()));
        }
        while data.has_remaining() {
            match stream.poll_send(cx, data) {
                Poll::Ready(Ok(_)) => self.armed = false,
                Poll::Ready(Err(error)) => {
                    self.armed = false;
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => {
                    ready!(self.poll_window(cx));
                    return Poll::Ready(Err(self.expire(stream)));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Start (or continue) the stall and resolve when its window has passed.
    fn poll_window(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Some(timeout) = self.bound.timeout else {
            return Poll::Pending;
        };
        if !self.armed {
            self.armed = true;
            // `checked_add` keeps an unrepresentable timeout from panicking;
            // `EnvConfig::validate` already refuses anything near one.
            let Some(deadline) = tokio::time::Instant::now().checked_add(timeout) else {
                self.timer = None;
                return Poll::Pending;
            };
            match self.timer.as_mut() {
                Some(timer) => timer.as_mut().reset(deadline),
                None => self.timer = Some(Box::pin(tokio::time::sleep_until(deadline))),
            }
        }
        match self.timer.as_mut() {
            Some(timer) => timer.as_mut().poll(cx),
            None => Poll::Pending,
        }
    }

    /// The window passed: reset the response stream and report the stall.
    #[cold]
    #[inline(never)]
    fn expire<S>(&mut self, stream: &mut S) -> StreamErrorIncoming
    where
        S: quic::SendStream<Bytes>,
    {
        self.expired = true;
        self.timer = None;
        stream.reset(h3::error::Code::H3_REQUEST_CANCELLED.value());
        info!(
            remote_addr = %self.bound.client_ip,
            stream_id = %stream.send_id(),
            error_kind = "client_write_stall",
            timeout_seconds = self.bound.timeout.map_or(0, |timeout| timeout.as_secs()),
            "Resetting HTTP/3 response stream: the client accepted no response bytes within \
             FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS"
        );
        stalled_error()
    }
}

fn stalled_error() -> StreamErrorIncoming {
    StreamErrorIncoming::Unknown(Box::new(ClientWriteStalled))
}

/// A client-facing QUIC stream whose writes are bounded by
/// [`ClientWriteStall`]. See the module docs.
///
/// The wrapper keeps the frame being written itself and feeds the QUIC stream
/// through [`quic::SendStreamUnframed`]. The transport's own `poll_ready`
/// reports a frame that is only partly accepted as plain `Pending`, which would
/// hide the progress of a client that takes one large frame slowly.
pub struct WriteStallStream<S> {
    inner: S,
    /// The frame handed over by `send_data` and not yet accepted in full.
    writing: Option<WriteBuf<Bytes>>,
    stall: ClientWriteStall,
}

impl<S> WriteStallStream<S> {
    pub fn new(inner: S, bound: ClientWriteStallBound) -> Self {
        Self {
            inner,
            writing: None,
            stall: ClientWriteStall::new(bound),
        }
    }
}

impl<S> quic::SendStream<Bytes> for WriteStallStream<S>
where
    S: quic::SendStreamUnframed<Bytes>,
{
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(data) = self.writing.as_mut() {
            // A frame that failed stays here, so every later write and the FIN
            // report the same failure instead of following a truncated frame.
            ready!(self.stall.poll_write_all(cx, &mut self.inner, data))?;
            self.writing = None;
        }
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        if self.stall.is_expired() {
            return Err(stalled_error());
        }
        if self.writing.is_some() {
            // Same contract as the wrapped transport: h3 always drives
            // `poll_ready` first, so this is a misuse that must not silently
            // drop the frame in flight.
            return Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "send_data called while the client stream is not ready".to_string(),
                ),
            });
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        // Flush the frame in flight first, or the FIN would cut its tail.
        ready!(quic::SendStream::<Bytes>::poll_ready(self, cx))?;
        self.inner.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.inner.reset(reset_code);
    }

    fn send_id(&self) -> StreamId {
        self.inner.send_id()
    }
}

impl<S> quic::SendStreamStopped for WriteStallStream<S>
where
    S: quic::SendStreamStopped,
{
    fn stopped(
        &self,
    ) -> impl Future<Output = Result<Option<u64>, StreamErrorIncoming>> + Send + 'static {
        self.inner.stopped()
    }
}

impl<S> quic::RecvStream for WriteStallStream<S>
where
    S: quic::RecvStream,
{
    type Buf = S::Buf;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        self.inner.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.inner.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.inner.recv_id()
    }
}

impl<S> quic::BidiStream<Bytes> for WriteStallStream<S>
where
    S: quic::BidiStream<Bytes> + quic::SendStreamUnframed<Bytes>,
    <S as quic::BidiStream<Bytes>>::SendStream: quic::SendStreamUnframed<Bytes>,
{
    type SendStream = WriteStallStream<<S as quic::BidiStream<Bytes>>::SendStream>;
    type RecvStream = <S as quic::BidiStream<Bytes>>::RecvStream;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        let (send, recv) = self.inner.split();
        (
            WriteStallStream {
                inner: send,
                // A frame in flight and its stall window move with the send half.
                writing: self.writing,
                stall: self.stall,
            },
            recv,
        )
    }
}

/// The `h3_quinn` connection for client-facing HTTP/3 sessions: identical,
/// except that its request streams carry the write-stall bound.
pub struct H3FrontendConnection {
    inner: h3_quinn::Connection,
    bound: ClientWriteStallBound,
}

impl H3FrontendConnection {
    /// Wrap an accepted QUIC connection. `write_timeout_seconds` is
    /// `FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS`; `0` disables the bound.
    pub fn new(connection: quinn::Connection, write_timeout_seconds: u64) -> Self {
        let client_ip =
            crate::util::client_identity::canonical_socket_addr(connection.remote_address()).ip();
        Self {
            inner: h3_quinn::Connection::new(connection),
            bound: ClientWriteStallBound::new(write_timeout_seconds, client_ip),
        }
    }
}

impl quic::OpenStreams<Bytes> for H3FrontendConnection {
    type BidiStream = H3FrontendStream;
    type SendStream = h3_quinn::SendStream<Bytes>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let stream = ready!(quic::OpenStreams::<Bytes>::poll_open_bidi(
            &mut self.inner,
            cx
        ))?;
        Poll::Ready(Ok(WriteStallStream::new(stream, self.bound)))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        quic::OpenStreams::<Bytes>::poll_open_send(&mut self.inner, cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        quic::OpenStreams::<Bytes>::close(&mut self.inner, code, reason);
    }
}

impl quic::Connection<Bytes> for H3FrontendConnection {
    type RecvStream = h3_quinn::RecvStream;
    type OpenStreams = H3FrontendOpenStreams;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        quic::Connection::<Bytes>::poll_accept_recv(&mut self.inner, cx)
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        let stream = ready!(quic::Connection::<Bytes>::poll_accept_bidi(
            &mut self.inner,
            cx
        ))?;
        Poll::Ready(Ok(WriteStallStream::new(stream, self.bound)))
    }

    fn opener(&self) -> H3FrontendOpenStreams {
        H3FrontendOpenStreams {
            inner: quic::Connection::<Bytes>::opener(&self.inner),
            bound: self.bound,
        }
    }
}

/// The stream opener of an [`H3FrontendConnection`]. HTTP/3 servers open no
/// request streams; h3 requires the type, and it carries the same bound.
pub struct H3FrontendOpenStreams {
    inner: h3_quinn::OpenStreams,
    bound: ClientWriteStallBound,
}

impl quic::OpenStreams<Bytes> for H3FrontendOpenStreams {
    type BidiStream = H3FrontendStream;
    type SendStream = h3_quinn::SendStream<Bytes>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let stream = ready!(quic::OpenStreams::<Bytes>::poll_open_bidi(
            &mut self.inner,
            cx
        ))?;
        Poll::Ready(Ok(WriteStallStream::new(stream, self.bound)))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        quic::OpenStreams::<Bytes>::poll_open_send(&mut self.inner, cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        quic::OpenStreams::<Bytes>::close(&mut self.inner, code, reason);
    }
}
