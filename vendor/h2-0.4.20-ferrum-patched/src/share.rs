use crate::codec::UserError;
use crate::frame::Reason;
use crate::proto::{self, WindowSize};

use bytes::{Buf, Bytes};
use http::HeaderMap;

use std::fmt;
#[cfg(feature = "stream")]
use std::pin::Pin;
use std::task::{Context, Poll};

/// Sends the body stream and trailers to the remote peer.
///
/// # Overview
///
/// A `SendStream` is provided by [`SendRequest`] and [`SendResponse`] once the
/// HTTP/2 message header has been sent sent. It is used to stream the message
/// body and send the message trailers. See method level documentation for more
/// details.
///
/// The `SendStream` instance is also used to manage outbound flow control.
///
/// If a `SendStream` is dropped without explicitly closing the send stream, a
/// `RST_STREAM` frame will be sent. This essentially cancels the request /
/// response exchange.
///
/// The ways to explicitly close the send stream are:
///
/// * Set `end_of_stream` to true when calling [`send_request`],
///   [`send_response`], or [`send_data`].
/// * Send trailers with [`send_trailers`].
/// * Explicitly reset the stream with [`send_reset`].
///
/// # Flow control
///
/// In HTTP/2, data cannot be sent to the remote peer unless there is
/// available window capacity on both the stream and the connection. When a data
/// frame is sent, both the stream window and the connection window are
/// decremented. When the stream level window reaches zero, no further data can
/// be sent on that stream. When the connection level window reaches zero, no
/// further data can be sent on any stream for that connection.
///
/// When the remote peer is ready to receive more data, it sends `WINDOW_UPDATE`
/// frames. These frames increment the windows. See the [specification] for more
/// details on the principles of HTTP/2 flow control.
///
/// The implications for sending data are that the caller **should** ensure that
/// both the stream and the connection has available window capacity before
/// loading the data to send into memory. The `SendStream` instance provides the
/// necessary APIs to perform this logic. This, however, is not an obligation.
/// If the caller attempts to send data on a stream when there is no available
/// window capacity, the library will buffer the data until capacity becomes
/// available, at which point the buffer will be flushed to the connection.
///
/// **NOTE**: There is no bound on the amount of data that the library will
/// buffer. If you are sending large amounts of data, you really should hook
/// into the flow control lifecycle. Otherwise, you risk using up significant
/// amounts of memory.
///
/// To hook into the flow control lifecycle, the caller signals to the library
/// that it intends to send data by calling [`reserve_capacity`], specifying the
/// amount of data, in octets, that the caller intends to send. After this,
/// `poll_capacity` is used to be notified when the requested capacity is
/// assigned to the stream. Once [`poll_capacity`] returns `Ready` with the number
/// of octets available to the stream, the caller is able to actually send the
/// data using [`send_data`].
///
/// Because there is also a connection level window that applies to **all**
/// streams on a connection, when capacity is assigned to a stream (indicated by
/// `poll_capacity` returning `Ready`), this capacity is reserved on the
/// connection and will **not** be assigned to any other stream. If data is
/// never written to the stream, that capacity is effectively lost to other
/// streams and this introduces the risk of deadlocking a connection.
///
/// To avoid throttling data on a connection, the caller should not reserve
/// capacity until ready to send data and once any capacity is assigned to the
/// stream, the caller should immediately send data consuming this capacity.
/// There is no guarantee as to when the full capacity requested will become
/// available. For example, if the caller requests 64 KB of data and 512 bytes
/// become available, the caller should immediately send 512 bytes of data.
///
/// See [`reserve_capacity`] documentation for more details.
///
/// [`SendRequest`]: client/struct.SendRequest.html
/// [`SendResponse`]: server/struct.SendResponse.html
/// [specification]: http://httpwg.org/specs/rfc7540.html#FlowControl
/// [`reserve_capacity`]: #method.reserve_capacity
/// [`poll_capacity`]: #method.poll_capacity
/// [`send_data`]: #method.send_data
/// [`send_request`]: client/struct.SendRequest.html#method.send_request
/// [`send_response`]: server/struct.SendResponse.html#method.send_response
/// [`send_data`]: #method.send_data
/// [`send_trailers`]: #method.send_trailers
/// [`send_reset`]: #method.send_reset
#[derive(Debug)]
pub struct SendStream<B> {
    inner: proto::StreamRef<B>,
}

/// A stream identifier, as described in [Section 5.1.1] of RFC 7540.
///
/// Streams are identified with an unsigned 31-bit integer. Streams
/// initiated by a client MUST use odd-numbered stream identifiers; those
/// initiated by the server MUST use even-numbered stream identifiers.  A
/// stream identifier of zero (0x0) is used for connection control
/// messages; the stream identifier of zero cannot be used to establish a
/// new stream.
///
/// [Section 5.1.1]: https://tools.ietf.org/html/rfc7540#section-5.1.1
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub struct StreamId(u32);

impl From<StreamId> for u32 {
    fn from(src: StreamId) -> Self {
        src.0
    }
}

/// Receives the body stream and trailers from the remote peer.
///
/// A `RecvStream` is provided by [`client::ResponseFuture`] and
/// [`server::Connection`] with the received HTTP/2 message head (the response
/// and request head respectively).
///
/// A `RecvStream` instance is used to receive the streaming message body and
/// any trailers from the remote peer. It is also used to manage inbound flow
/// control.
///
/// See method level documentation for more details on receiving data. See
/// [`FlowControl`] for more details on inbound flow control.
///
/// [`client::ResponseFuture`]: client/struct.ResponseFuture.html
/// [`server::Connection`]: server/struct.Connection.html
/// [`FlowControl`]: struct.FlowControl.html
/// [`Stream`]: https://docs.rs/futures/0.1/futures/stream/trait.Stream.html
#[must_use = "streams do nothing unless polled"]
pub struct RecvStream {
    inner: FlowControl,
}

/// A handle to release window capacity to a remote stream.
///
/// This type allows the caller to manage inbound data [flow control]. The
/// caller is expected to call [`release_capacity`] after dropping data frames.
///
/// # Overview
///
/// Each stream has a window size. This window size is the maximum amount of
/// inbound data that can be in-flight. In-flight data is defined as data that
/// has been received, but not yet released.
///
/// When a stream is created, the window size is set to the connection's initial
/// window size value. When a data frame is received, the window size is then
/// decremented by size of the data frame before the data is provided to the
/// caller. As the caller finishes using the data, [`release_capacity`] must be
/// called. This will then increment the window size again, allowing the peer to
/// send more data.
///
/// There is also a connection level window as well as the stream level window.
/// Received data counts against the connection level window as well and calls
/// to [`release_capacity`] will also increment the connection level window.
///
/// # Sending `WINDOW_UPDATE` frames
///
/// `WINDOW_UPDATE` frames will not be sent out for **every** call to
/// `release_capacity`, as this would end up slowing down the protocol. Instead,
/// `h2` waits until the window size is increased to a certain threshold and
/// then sends out a single `WINDOW_UPDATE` frame representing all the calls to
/// `release_capacity` since the last `WINDOW_UPDATE` frame.
///
/// This essentially batches window updating.
///
/// # Scenarios
///
/// Following is a basic scenario with an HTTP/2 connection containing a
/// single active stream.
///
/// * A new stream is activated. The receive window is initialized to 1024 (the
///   value of the initial window size for this connection).
/// * A `DATA` frame is received containing a payload of 600 bytes.
/// * The receive window size is reduced to 424 bytes.
/// * [`release_capacity`] is called with 200.
/// * The receive window size is now 624 bytes. The peer may send no more than
///   this.
/// * A `DATA` frame is received with a payload of 624 bytes.
/// * The window size is now 0 bytes. The peer may not send any more data.
/// * [`release_capacity`] is called with 1024.
/// * The receive window size is now 1024 bytes. The peer may now send more
///   data.
///
/// [flow control]: ../index.html#flow-control
/// [`release_capacity`]: struct.FlowControl.html#method.release_capacity
#[derive(Clone, Debug)]
pub struct FlowControl {
    inner: proto::OpaqueStreamRef,
}

/// A handle to send and receive PING frames with the peer.
// NOT Clone on purpose
pub struct PingPong {
    inner: proto::UserPings,
}

/// Sent via [`PingPong`][] to send a PING frame to a peer.
///
/// [`PingPong`]: struct.PingPong.html
pub struct Ping {
    _p: (),
}

/// Received via [`PingPong`][] when a peer acknowledges a [`Ping`][].
///
/// [`PingPong`]: struct.PingPong.html
/// [`Ping`]: struct.Ping.html
pub struct Pong {
    _p: (),
}

// ===== impl SendStream =====

impl<B: Buf> SendStream<B> {
    pub(crate) fn new(inner: proto::StreamRef<B>) -> Self {
        SendStream { inner }
    }

    /// Requests capacity to send data.
    ///
    /// This function is used to express intent to send data. This requests
    /// connection level capacity. Once the capacity is available, it is
    /// assigned to the stream and not reused by other streams.
    ///
    /// This function may be called repeatedly. The `capacity` argument is the
    /// **total** amount of requested capacity. Sequential calls to
    /// `reserve_capacity` are *not* additive. Given the following:
    ///
    /// ```rust
    /// # use h2::*;
    /// # fn doc(mut send_stream: SendStream<&'static [u8]>) {
    /// send_stream.reserve_capacity(100);
    /// send_stream.reserve_capacity(200);
    /// # }
    /// ```
    ///
    /// After the second call to `reserve_capacity`, the *total* requested
    /// capacity will be 200.
    ///
    /// `reserve_capacity` is also used to cancel previous capacity requests.
    /// Given the following:
    ///
    /// ```rust
    /// # use h2::*;
    /// # fn doc(mut send_stream: SendStream<&'static [u8]>) {
    /// send_stream.reserve_capacity(100);
    /// send_stream.reserve_capacity(0);
    /// # }
    /// ```
    ///
    /// After the second call to `reserve_capacity`, the *total* requested
    /// capacity will be 0, i.e. there is no requested capacity for the stream.
    ///
    /// If `reserve_capacity` is called with a lower value than the amount of
    /// capacity **currently** assigned to the stream, this capacity will be
    /// returned to the connection to be re-assigned to other streams.
    ///
    /// Also, the amount of capacity that is reserved gets decremented as data
    /// is sent. For example:
    ///
    /// ```rust
    /// # use h2::*;
    /// # async fn doc(mut send_stream: SendStream<&'static [u8]>) {
    /// send_stream.reserve_capacity(100);
    ///
    /// send_stream.send_data(b"hello", false).unwrap();
    /// // At this point, the total amount of requested capacity is 95 bytes.
    ///
    /// // Calling `reserve_capacity` with `100` again essentially requests an
    /// // additional 5 bytes.
    /// send_stream.reserve_capacity(100);
    /// # }
    /// ```
    ///
    /// See [Flow control](struct.SendStream.html#flow-control) for an overview
    /// of how send flow control works.
    pub fn reserve_capacity(&mut self, capacity: usize) {
        // TODO: Check for overflow
        self.inner.reserve_capacity(capacity as WindowSize)
    }

    /// Returns the stream's current send capacity.
    ///
    /// This allows the caller to check the current amount of available capacity
    /// before sending data.
    pub fn capacity(&self) -> usize {
        self.inner.capacity() as usize
    }

    /// FERRUM PATCH 003: [`capacity`](Self::capacity) together with the
    /// flow-control window already assigned to this stream and not yet claimed
    /// by buffered data, read under one lock.
    ///
    /// The second value ignores the connection's send-buffer limit. Data up to
    /// that amount can be framed from window the stream already holds, so it
    /// never waits on a later WINDOW_UPDATE.
    pub fn capacity_and_assigned(&self) -> (usize, usize) {
        let (capacity, assigned) = self.inner.capacity_and_assigned();
        (capacity as usize, assigned as usize)
    }

    /// FERRUM PATCH 003: atomic snapshot of
    /// `(buffered_send_data, assigned_send_window, in_flight)` under one
    /// acquisition of the streams lock. `buffered_send_data` counts bytes still
    /// waiting in this stream's flow-controlled `pending_send` queue (excluding
    /// bytes already moved into the codec after flow-control debit), and
    /// `in_flight` says whether the codec is still writing such bytes. Queued
    /// DATA is blocked on flow control only when
    /// `buffered_send_data > 0 && assigned_send_window == 0`.
    pub fn queued_send_state(&self) -> (usize, usize, bool) {
        let (buffered, assigned, in_flight) = self.inner.queued_send_state();
        (buffered, assigned as usize, in_flight)
    }

    /// FERRUM PATCH 003: atomically reset this stream under the streams lock
    /// only if it still has zero send capacity — and, when
    /// `require_zero_assigned` is true, zero assigned flow-control window (both
    /// unclaimed and total covering queued DATA), no DATA frame of it still in
    /// the codec, plus `buffered_send_data` not
    /// reduced below `expected_buffered`. Invokes `before_reset` under the lock
    /// right before sending `RST_STREAM` so timeout signals are visible before
    /// the reset wakes any response task.
    pub fn reset_if_no_capacity(
        &mut self,
        reason: Reason,
        require_zero_assigned: bool,
        expected_buffered: Option<usize>,
        before_reset: impl FnOnce(),
    ) -> bool {
        self.inner.reset_if_no_capacity(
            reason,
            require_zero_assigned,
            expected_buffered,
            before_reset,
        )
    }

    /// FERRUM PATCH 003: leave this stream out of
    /// [`Connection::reset_stalled_sends`](crate::server::Connection::reset_stalled_sends).
    /// For a stream that carries a tunnel rather than a response body.
    pub fn exempt_from_stall_resets(&mut self) {
        self.inner.exempt_from_stall_resets()
    }

    /// Requests to be notified when the stream's capacity increases.
    ///
    /// Before calling this, capacity should be requested with
    /// `reserve_capacity`. Once capacity is requested, the connection will
    /// assign capacity to the stream **as it becomes available**. There is no
    /// guarantee as to when and in what increments capacity gets assigned to
    /// the stream.
    ///
    /// To get notified when the available capacity increases, the caller calls
    /// `poll_capacity`, which returns `Ready(Some(n))` when `n` has been
    /// increased by the connection. Note that `n` here represents the **total**
    /// amount of assigned capacity at that point in time. It is also possible
    /// that `n` is lower than the previous call if, since then, the caller has
    /// sent data. `n` will always be greater than zero.
    pub fn poll_capacity(&mut self, cx: &mut Context) -> Poll<Option<Result<usize, crate::Error>>> {
        self.inner
            .poll_capacity(cx)
            .map_ok(|w| w as usize)
            .map_err(Into::into)
    }

    /// Sends a single data frame to the remote peer.
    ///
    /// This function may be called repeatedly as long as `end_of_stream` is set
    /// to `false`. Setting `end_of_stream` to `true` sets the end stream flag
    /// on the data frame. Any further calls to `send_data` or `send_trailers`
    /// will return an [`Error`].
    ///
    /// `send_data` can be called without reserving capacity. In this case, the
    /// data is buffered and the capacity is implicitly requested. Once the
    /// capacity becomes available, the data is flushed to the connection.
    /// However, this buffering is unbounded. As such, sending large amounts of
    /// data without reserving capacity before hand could result in large
    /// amounts of data being buffered in memory.
    ///
    /// [`Error`]: struct.Error.html
    pub fn send_data(&mut self, data: B, end_of_stream: bool) -> Result<(), crate::Error> {
        self.inner
            .send_data(data, end_of_stream)
            .map_err(Into::into)
    }

    /// Sends trailers to the remote peer.
    ///
    /// Sending trailers implicitly closes the send stream. Once the send stream
    /// is closed, no more data can be sent.
    pub fn send_trailers(&mut self, trailers: HeaderMap) -> Result<(), crate::Error> {
        self.inner.send_trailers(trailers).map_err(Into::into)
    }

    /// Resets the stream.
    ///
    /// This cancels the request / response exchange. If the response has not
    /// yet been received, the associated `ResponseFuture` will return an
    /// [`Error`] to reflect the canceled exchange.
    ///
    /// [`Error`]: struct.Error.html
    pub fn send_reset(&mut self, reason: Reason) {
        self.inner.send_reset(reason)
    }

    /// Polls to be notified when the client resets this stream.
    ///
    /// If stream is still open, this returns `Poll::Pending`, and
    /// registers the task to be notified if a `RST_STREAM` is received.
    ///
    /// If a `RST_STREAM` frame is received for this stream, calling this
    /// method will yield the `Reason` for the reset.
    ///
    /// # Error
    ///
    /// If connection sees an error, this returns that error instead of a
    /// `Reason`.
    pub fn poll_reset(&mut self, cx: &mut Context) -> Poll<Result<Reason, crate::Error>> {
        self.inner.poll_reset(cx, proto::PollReset::Streaming)
    }

    /// Returns the stream ID of this `SendStream`.
    ///
    /// # Panics
    ///
    /// If the lock on the stream store has been poisoned.
    pub fn stream_id(&self) -> StreamId {
        StreamId::from_internal(self.inner.stream_id())
    }
}

// ===== impl StreamId =====

impl StreamId {
    pub(crate) fn from_internal(id: crate::frame::StreamId) -> Self {
        StreamId(id.into())
    }

    /// Returns the `u32` corresponding to this `StreamId`
    ///
    /// # Note
    ///
    /// This is the same as the `From<StreamId>` implementation, but
    /// included as an inherent method because that implementation doesn't
    /// appear in rustdocs, as well as a way to force the type instead of
    /// relying on inference.
    pub fn as_u32(&self) -> u32 {
        (*self).into()
    }
}
// ===== impl RecvStream =====

impl RecvStream {
    pub(crate) fn new(inner: FlowControl) -> Self {
        RecvStream { inner }
    }

    /// Get the next data frame.
    pub async fn data(&mut self) -> Option<Result<Bytes, crate::Error>> {
        crate::poll_fn(move |cx| self.poll_data(cx)).await
    }

    /// Get optional trailers for this stream.
    pub async fn trailers(&mut self) -> Result<Option<HeaderMap>, crate::Error> {
        crate::poll_fn(move |cx| self.poll_trailers(cx)).await
    }

    /// Poll for the next data frame.
    pub fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, crate::Error>>> {
        self.inner.inner.poll_data(cx).map_err(Into::into)
    }

    #[doc(hidden)]
    pub fn poll_trailers(
        &mut self,
        cx: &mut Context,
    ) -> Poll<Result<Option<HeaderMap>, crate::Error>> {
        match ready!(self.inner.inner.poll_trailers(cx)) {
            Some(Ok(map)) => Poll::Ready(Ok(Some(map))),
            Some(Err(e)) => Poll::Ready(Err(e.into())),
            None => Poll::Ready(Ok(None)),
        }
    }

    /// Returns true if the receive half has reached the end of stream.
    ///
    /// A return value of `true` means that calls to `poll` and `poll_trailers`
    /// will both return `None`.
    pub fn is_end_stream(&self) -> bool {
        self.inner.inner.is_end_stream()
    }

    /// Get a mutable reference to this stream's `FlowControl`.
    ///
    /// It can be used immediately, or cloned to be used later.
    pub fn flow_control(&mut self) -> &mut FlowControl {
        &mut self.inner
    }

    /// Returns the stream ID of this stream.
    ///
    /// # Panics
    ///
    /// If the lock on the stream store has been poisoned.
    pub fn stream_id(&self) -> StreamId {
        self.inner.stream_id()
    }
}

#[cfg(feature = "stream")]
impl futures_core::Stream for RecvStream {
    type Item = Result<Bytes, crate::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.poll_data(cx)
    }
}

impl fmt::Debug for RecvStream {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        fmt.debug_struct("RecvStream")
            .field("inner", &self.inner)
            .finish()
    }
}

impl Drop for RecvStream {
    fn drop(&mut self) {
        // Eagerly clear any received DATA frames now, since its no longer
        // possible to retrieve them. However, this will be called
        // again once *all* stream refs have been dropped, since
        // this won't send a RST_STREAM frame, in case the user wishes to
        // still *send* DATA.
        self.inner.inner.clear_recv_buffer();
    }
}

// ===== impl FlowControl =====

impl FlowControl {
    pub(crate) fn new(inner: proto::OpaqueStreamRef) -> Self {
        FlowControl { inner }
    }

    /// Returns the stream ID of the stream whose capacity will
    /// be released by this `FlowControl`.
    pub fn stream_id(&self) -> StreamId {
        StreamId::from_internal(self.inner.stream_id())
    }

    /// Get the current available capacity of data this stream *could* receive.
    pub fn available_capacity(&self) -> isize {
        self.inner.available_recv_capacity()
    }

    /// Get the currently *used* capacity for this stream.
    ///
    /// This is the amount of bytes that can be released back to the remote.
    pub fn used_capacity(&self) -> usize {
        self.inner.used_recv_capacity() as usize
    }

    /// Release window capacity back to remote stream.
    ///
    /// This releases capacity back to the stream level and the connection level
    /// windows. Both window sizes will be increased by `sz`.
    ///
    /// See [struct level] documentation for more details.
    ///
    /// # Errors
    ///
    /// This function errors if increasing the receive window size by `sz` would
    /// result in a window size greater than the target window size. In other
    /// words, the caller cannot release more capacity than data has been
    /// received. If 1024 bytes of data have been received, at most 1024 bytes
    /// can be released.
    ///
    /// [struct level]: #
    pub fn release_capacity(&mut self, sz: usize) -> Result<(), crate::Error> {
        if sz > proto::MAX_WINDOW_SIZE as usize {
            return Err(UserError::ReleaseCapacityTooBig.into());
        }
        self.inner
            .release_capacity(sz as proto::WindowSize)
            .map_err(Into::into)
    }
}

// ===== impl PingPong =====

impl PingPong {
    pub(crate) fn new(inner: proto::UserPings) -> Self {
        PingPong { inner }
    }

    /// Send a PING frame and wait for the peer to send the pong.
    pub async fn ping(&mut self, ping: Ping) -> Result<Pong, crate::Error> {
        self.send_ping(ping)?;
        crate::poll_fn(|cx| self.poll_pong(cx)).await
    }

    #[doc(hidden)]
    pub fn send_ping(&mut self, ping: Ping) -> Result<(), crate::Error> {
        // Passing a `Ping` here is just to be forwards-compatible with
        // eventually allowing choosing a ping payload. For now, we can
        // just ignore it.
        let _ = ping;

        self.inner.send_ping().map_err(|err| match err {
            Some(err) => err.into(),
            None => UserError::SendPingWhilePending.into(),
        })
    }

    #[doc(hidden)]
    pub fn poll_pong(&mut self, cx: &mut Context) -> Poll<Result<Pong, crate::Error>> {
        ready!(self.inner.poll_pong(cx))?;
        Poll::Ready(Ok(Pong { _p: () }))
    }
}

impl fmt::Debug for PingPong {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        fmt.debug_struct("PingPong").finish()
    }
}

// ===== impl Ping =====

impl Ping {
    /// Creates a new opaque `Ping` to be sent via a [`PingPong`][].
    ///
    /// The payload is "opaque", such that it shouldn't be depended on.
    ///
    /// [`PingPong`]: struct.PingPong.html
    pub fn opaque() -> Ping {
        Ping { _p: () }
    }
}

impl fmt::Debug for Ping {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        fmt.debug_struct("Ping").finish()
    }
}

// ===== impl Pong =====

impl fmt::Debug for Pong {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        fmt.debug_struct("Pong").finish()
    }
}

#[cfg(test)]
mod ferrum_assigned_capacity_tests {
    //! FERRUM PATCH (h2-003-assigned-send-capacity).
    use super::*;
    use std::future::{poll_fn, Future};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    /// Polls the client connection until `done` holds, letting other tasks
    /// run in between. Bounded by time, never by a fixed poll count.
    async fn drive_until<T, B>(
        conn: &mut crate::client::Connection<T, B>,
        mut done: impl FnMut() -> bool,
    ) where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        B: Buf,
    {
        // h2's dev tokio has no timer, so the bound is a wall-clock deadline.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !done() {
            assert!(
                std::time::Instant::now() < deadline,
                "condition not reached while driving the connection"
            );
            poll_fn(|cx| {
                let _ = Pin::new(&mut *conn).poll(cx);
                Poll::Ready(())
            })
            .await;
            tokio::task::yield_now().await;
        }
    }

    /// The capped value stops at the send-buffer limit; the assigned value
    /// reports the window the stream actually holds. Both shrink by buffered
    /// data.
    #[tokio::test]
    async fn assigned_capacity_ignores_the_send_buffer_limit() {
        const RESERVED: usize = 100_000;
        const SEND_BUFFER: usize = 1024;
        const BUFFERED: usize = 40_000;

        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let accepted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_accepted = Arc::clone(&accepted);
        let server = tokio::spawn(async move {
            let mut conn = crate::server::Builder::new()
                .initial_window_size(1 << 20)
                .initial_connection_window_size(1 << 20)
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            // Hold every request: dropping one resets its stream.
            let mut held = Vec::new();
            while let Some(request) = conn.accept().await {
                held.push(request);
                server_accepted.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });

        let (client, mut conn) = crate::client::Builder::new()
            .max_send_buffer_size(SEND_BUFFER)
            .handshake::<_, Bytes>(client_io)
            .await
            .unwrap();
        let mut client = client;
        drive_until(&mut conn, || {
            matches!(poll_ready_now(&mut client), Poll::Ready(Ok(())))
        })
        .await;
        let request = http::Request::post("https://example.com/")
            .body(())
            .unwrap();
        let mut stream = client.send_request(request, false).unwrap().1;

        // Once the server holds the request, HEADERS are out (a pending-open
        // stream is never assigned capacity) and the server's SETTINGS and
        // WINDOW_UPDATE, sent before it accepted, open both windows past the
        // reservation.
        drive_until(&mut conn, || {
            accepted.load(std::sync::atomic::Ordering::SeqCst)
        })
        .await;
        stream.reserve_capacity(RESERVED);
        drive_until(&mut conn, || stream.capacity_and_assigned().1 == RESERVED).await;
        assert_eq!(stream.capacity_and_assigned(), (SEND_BUFFER, RESERVED));
        assert_eq!(stream.capacity(), SEND_BUFFER);

        // Buffered, not yet written: the connection is not polled here.
        stream
            .send_data(Bytes::from(vec![b'x'; BUFFERED]), false)
            .unwrap();
        assert_eq!(stream.capacity_and_assigned(), (0, RESERVED - BUFFERED));
        assert_eq!(stream.queued_send_state(), (BUFFERED, RESERVED, false));

        // While queued DATA is covered by assigned window (total_assigned > 0),
        // `reset_if_no_capacity` does not reset.
        let mut hook_ran = false;
        assert!(
            !stream.reset_if_no_capacity(Reason::CANCEL, true, Some(BUFFERED), || {
                hook_ran = true;
            })
        );
        assert!(!hook_ran);

        drop(stream);
        drop(client);
        drop(conn);
        let _ = server.await;
    }

    /// `reset_if_no_capacity` checks total assigned window (including window
    /// covering queued DATA) and `expected_buffered`, and runs `before_reset`
    /// before issuing `RST_STREAM`.
    #[tokio::test]
    async fn atomic_conditional_resets_honor_progress_and_total_assigned_window() {
        const WINDOW: usize = 4096;

        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let accepted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_accepted = Arc::clone(&accepted);
        let server = tokio::spawn(async move {
            let mut conn = crate::server::Builder::new()
                .initial_window_size(WINDOW as u32)
                .initial_connection_window_size(WINDOW as u32)
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let mut held = Vec::new();
            while let Some(request) = conn.accept().await {
                held.push(request);
                server_accepted.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });

        let (mut client, mut conn) = crate::client::Builder::new()
            .max_send_buffer_size(WINDOW)
            .handshake::<_, Bytes>(client_io)
            .await
            .unwrap();
        drive_until(&mut conn, || {
            matches!(poll_ready_now(&mut client), Poll::Ready(Ok(())))
        })
        .await;
        let request = http::Request::post("https://example.com/")
            .body(())
            .unwrap();
        let mut stream = client.send_request(request, false).unwrap().1;
        drive_until(&mut conn, || {
            accepted.load(std::sync::atomic::Ordering::SeqCst)
        })
        .await;
        stream.reserve_capacity(WINDOW);
        drive_until(&mut conn, || stream.capacity_and_assigned().1 == WINDOW).await;

        // Queue exactly WINDOW bytes without polling the connection yet:
        // `capacity == 0` and `unclaimed_assigned == 0`, while total assigned
        // window is still `WINDOW > 0` covering the queued DATA.
        stream
            .send_data(Bytes::from(vec![b'a'; WINDOW]), false)
            .unwrap();
        assert_eq!(stream.capacity_and_assigned(), (0, 0));
        assert_eq!(stream.queued_send_state(), (WINDOW, WINDOW, false));
        let mut hook_ran = false;
        assert!(
            !stream.reset_if_no_capacity(Reason::CANCEL, true, Some(WINDOW), || {
                hook_ran = true;
            }),
            "total assigned window covering queued DATA must prevent response timeout reset"
        );
        assert!(!hook_ran);

        // Drain the first WINDOW bytes and queue more DATA with zero window left.
        drive_until(&mut conn, || stream.queued_send_state() == (0, 0, false)).await;
        stream
            .send_data(Bytes::from(vec![b'b'; 512]), false)
            .unwrap();
        assert_eq!(stream.queued_send_state(), (512, 0, false));

        // If the caller observed a larger queue (e.g. 1024 bytes) before a
        // partial drain brought it to 512, progress occurred: skip reset.
        assert!(
            !stream.reset_if_no_capacity(Reason::CANCEL, true, Some(1024), || {
                hook_ran = true;
            }),
            "shrunk queued_send_data must skip held-chunk reset too"
        );
        assert!(!hook_ran);

        // With no progress (buffered == 512, assigned == 0), reset fires and
        // invokes `before_reset` before sending `RST_STREAM`.
        assert!(
            stream.reset_if_no_capacity(Reason::CANCEL, true, Some(512), || {
                hook_ran = true;
            })
        );
        assert!(hook_ran);

        drop(stream);
        drop(client);
        drop(conn);
        let _ = server.await;
    }

    /// A peer reset that lands before the timeout acquires the streams lock
    /// must not run `before_reset` or overwrite the peer's reset reason.
    #[tokio::test]
    async fn peer_reset_leaves_before_reset_hook_clear_and_preserves_reason() {
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move {
            let mut conn = crate::server::Builder::new()
                .initial_window_size(0)
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            if let Some(Ok((_req, mut respond))) = conn.accept().await {
                respond.send_reset(Reason::REFUSED_STREAM);
            }
            // Drive the connection so the RST_STREAM frame flushes to client.
            while conn.accept().await.is_some() {}
        });

        let (mut client, mut conn) = crate::client::Builder::new()
            .handshake::<_, Bytes>(client_io)
            .await
            .unwrap();
        drive_until(&mut conn, || {
            matches!(poll_ready_now(&mut client), Poll::Ready(Ok(())))
        })
        .await;
        let request = http::Request::post("https://example.com/")
            .body(())
            .unwrap();
        let mut stream = client.send_request(request, false).unwrap().1;
        stream.reserve_capacity(1024);

        let mut peer_reason = None;
        drive_until(&mut conn, || {
            match stream.poll_reset(&mut Context::from_waker(std::task::Waker::noop())) {
                Poll::Ready(Ok(reason)) => {
                    peer_reason = Some(reason);
                    true
                }
                _ => false,
            }
        })
        .await;
        assert_eq!(peer_reason, Some(Reason::REFUSED_STREAM));

        let mut hook_ran = false;
        assert!(
            !stream.reset_if_no_capacity(Reason::CANCEL, false, None, || {
                hook_ran = true;
            })
        );
        assert!(!hook_ran);
        assert_eq!(
            match stream.poll_reset(&mut Context::from_waker(std::task::Waker::noop())) {
                Poll::Ready(Ok(r)) => Some(r),
                _ => None,
            },
            Some(Reason::REFUSED_STREAM)
        );

        drop(stream);
        drop(client);
        drop(conn);
        let _ = server.await;
    }

    /// A cleanly closed, fully drained stream must not run `before_reset` or
    /// claim that a `RST_STREAM` was sent.
    #[tokio::test]
    async fn cleanly_closed_drained_stream_leaves_before_reset_hook_clear() {
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move {
            let mut conn = crate::server::Builder::new()
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            if let Some(Ok((_req, mut respond))) = conn.accept().await {
                let _ = respond.send_response(http::Response::new(()), true);
            }
            while conn.accept().await.is_some() {}
        });

        let (mut client, mut conn) = crate::client::Builder::new()
            .handshake::<_, Bytes>(client_io)
            .await
            .unwrap();
        drive_until(&mut conn, || {
            matches!(poll_ready_now(&mut client), Poll::Ready(Ok(())))
        })
        .await;
        let request = http::Request::get("https://example.com/").body(()).unwrap();
        let (mut resp_fut, mut stream) = client.send_request(request, true).unwrap();

        let mut got_response = false;
        drive_until(&mut conn, || {
            if !got_response
                && matches!(
                    Pin::new(&mut resp_fut)
                        .poll(&mut Context::from_waker(std::task::Waker::noop())),
                    Poll::Ready(Ok(_))
                )
            {
                got_response = true;
            }
            got_response
        })
        .await;

        let mut hook_ran = false;
        assert!(
            !stream.reset_if_no_capacity(Reason::CANCEL, false, None, || {
                hook_ran = true;
            })
        );
        assert!(!hook_ran);

        drop(stream);
        drop(client);
        drop(conn);
        let _ = server.await;
    }

    /// The body every `stranded_tail` response queues, and its first window.
    const TAIL: usize = 4096;
    const BOUND: Duration = Duration::from_secs(60);

    type ServerConn = crate::server::Connection<tokio::io::DuplexStream, Bytes>;
    type ClientConn = crate::client::Connection<tokio::io::DuplexStream, Bytes>;

    fn poll_server(server: &mut ServerConn) -> Option<crate::server::SendResponse<Bytes>> {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        match server.poll_accept(&mut cx) {
            Poll::Ready(Some(accepted)) => Some(accepted.unwrap().1),
            Poll::Ready(None) => panic!("the connection closed"),
            Poll::Pending => None,
        }
    }

    fn poll_client(client: &mut ClientConn) {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(Pin::new(client).poll(&mut cx).is_pending());
    }

    #[derive(Default)]
    struct Woken(std::sync::atomic::AtomicBool);

    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// The parts of a connection holding one finished response whose DATA is
    /// still queued, with its `SendStream` gone.
    struct Stranded {
        server: ServerConn,
        client: ClientConn,
        body: crate::RecvStream,
        // The client's half of the request, unfinished in an early response.
        upload: SendStream<Bytes>,
        // Also keeps the client connection open.
        requests: crate::client::SendRequest<Bytes>,
    }

    struct Setup {
        exempt: bool,
        /// Whether the client ends its request, or is still uploading when
        /// the response ends.
        request_ended: bool,
        io_size: usize,
        /// The client's first stream window, and its largest frame.
        window: usize,
        server: crate::server::Builder,
    }

    impl Default for Setup {
        fn default() -> Self {
            Setup {
                exempt: false,
                request_ended: true,
                io_size: 1 << 20,
                window: TAIL,
                server: crate::server::Builder::new(),
            }
        }
    }

    impl Setup {
        fn early_response() -> Self {
            Setup {
                request_ended: false,
                ..Setup::default()
            }
        }
    }

    impl Stranded {
        /// The client lowers its stream window from `TAIL` to zero before the
        /// server writes any of the queued DATA.
        async fn new(setup: Setup) -> Self {
            let (mut stranded, mut stream) = Self::open(setup).await;
            // Queued while window covers it; the connection then reads the
            // SETTINGS before it writes the DATA.
            stream.reserve_capacity(TAIL);
            assert_eq!(stream.capacity_and_assigned(), (TAIL, TAIL));
            stream
                .send_data(Bytes::from(vec![b't'; TAIL]), true)
                .unwrap();
            drop(stream);
            assert!(!stranded.server.take_stalled_send_check());
            stranded.set_window(0);
            stranded
        }

        /// A response whose head the client has, with no DATA queued yet.
        async fn open(setup: Setup) -> (Self, SendStream<Bytes>) {
            let (client_io, server_io) = tokio::io::duplex(setup.io_size);
            let (client, server) = tokio::join!(
                crate::client::Builder::new()
                    .initial_window_size(setup.window as u32)
                    .max_frame_size(setup.window.max(1 << 14) as u32)
                    .handshake::<_, Bytes>(client_io),
                setup.server.handshake::<_, Bytes>(server_io),
            );
            let (mut requests, mut client) = client.unwrap();
            let mut server: ServerConn = server.unwrap();

            let request = http::Request::get("https://example.com/").body(()).unwrap();
            let (response, upload) = requests.send_request(request, setup.request_ended).unwrap();
            let mut respond = None;
            for _ in 0..16 {
                poll_client(&mut client);
                respond = respond.or(poll_server(&mut server));
            }
            let mut stream = respond
                .expect("the request arrives")
                .send_response(http::Response::new(()), false)
                .unwrap();
            if setup.exempt {
                stream.exempt_from_stall_resets();
            }
            assert!(poll_server(&mut server).is_none());
            poll_client(&mut client);
            let body = response.await.unwrap().into_body();

            let stranded = Stranded {
                server,
                client,
                body,
                upload,
                requests,
            };
            (stranded, stream)
        }

        fn set_window(&mut self, window: usize) {
            self.client.set_initial_window_size(window as u32).unwrap();
            poll_client(&mut self.client);
            assert!(poll_server(&mut self.server).is_none());
            // Read what the window let through, and the SETTINGS ACK.
            poll_client(&mut self.client);
        }

        fn check(&mut self, now: Instant) -> Option<Instant> {
            let next = self.server.reset_stalled_sends(now, BOUND, Reason::CANCEL);
            assert!(poll_server(&mut self.server).is_none());
            poll_client(&mut self.client);
            next
        }

        /// The bytes that arrived since the last call and the reset, if any.
        fn received(&mut self) -> (usize, Option<Reason>) {
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let mut bytes = 0;
            loop {
                match self.body.poll_data(&mut cx) {
                    Poll::Ready(Some(Ok(data))) => bytes += data.len(),
                    Poll::Ready(Some(Err(err))) => return (bytes, err.reason()),
                    Poll::Ready(None) | Poll::Pending => return (bytes, None),
                }
            }
        }
    }

    /// A finished response has no task left to notice that a SETTINGS took
    /// its window back. The connection reports it once, and resets the stream
    /// after a whole bound without window, never sooner.
    #[tokio::test]
    async fn a_tail_whose_window_was_taken_back_is_reset_after_the_bound() {
        let mut tail = Stranded::new(Setup::default()).await;
        assert!(tail.server.take_stalled_send_check());
        assert!(!tail.server.take_stalled_send_check(), "reported once");

        let start = Instant::now();
        let due = start + BOUND;
        assert_eq!(tail.check(start), Some(due));
        assert_eq!(tail.check(due - Duration::from_millis(1)), Some(due));
        assert_eq!(tail.received(), (0, None));

        assert_eq!(tail.check(due), None);
        assert_eq!(tail.received(), (0, Some(Reason::CANCEL)));
    }

    /// Window that comes back ends the stall, and a later stall is timed from
    /// its own start.
    #[tokio::test]
    async fn window_given_back_ends_the_stall_of_a_tail() {
        let mut tail = Stranded::new(Setup::default()).await;
        let start = Instant::now();
        assert_eq!(tail.check(start), Some(start + BOUND));

        // Window for half the tail, used up at once.
        tail.set_window(TAIL / 2);
        let late = start + BOUND * 2;
        assert_eq!(
            tail.check(late),
            Some(late + BOUND),
            "a new stall, not the end of the first"
        );
        assert_eq!(tail.received(), (TAIL / 2, None));

        tail.set_window(TAIL);
        assert_eq!(tail.check(late + BOUND * 2), None, "nothing is queued");
        assert_eq!(tail.received(), (TAIL / 2, None));
    }

    /// Window can be taken back between a producer reading its capacity and
    /// queueing DATA for it. The SETTINGS then finds nothing to report, so
    /// queueing the DATA must, and must wake the connection to look.
    #[tokio::test]
    async fn data_queued_just_after_its_window_was_taken_back_is_reported() {
        let (mut tail, mut stream) = Stranded::open(Setup::default()).await;
        stream.reserve_capacity(TAIL);
        assert_eq!(stream.capacity_and_assigned(), (TAIL, TAIL));
        tail.set_window(0);
        assert!(!tail.server.take_stalled_send_check(), "nothing is queued");

        let woken = Arc::new(Woken::default());
        let waker = std::task::Waker::from(Arc::clone(&woken));
        let mut cx = Context::from_waker(&waker);
        assert!(tail.server.poll_accept(&mut cx).is_pending());
        stream
            .send_data(Bytes::from(vec![b't'; TAIL]), true)
            .unwrap();
        drop(stream);
        assert!(woken.0.load(std::sync::atomic::Ordering::SeqCst));
        assert!(tail.server.poll_accept(&mut cx).is_pending());
        assert!(tail.server.take_stalled_send_check());

        let start = Instant::now();
        assert_eq!(tail.check(start), Some(start + BOUND));
        assert_eq!(tail.check(start + BOUND), None);
        assert_eq!(tail.received(), (0, Some(Reason::CANCEL)));
    }

    /// A stream that opted out (a tunnel) is neither reported nor reset.
    #[tokio::test]
    async fn an_exempt_stream_is_never_reset_for_a_stall() {
        let mut tail = Stranded::new(Setup {
            exempt: true,
            ..Setup::default()
        })
        .await;
        assert!(!tail.server.take_stalled_send_check());
        let start = Instant::now();
        for bounds in 0..3 {
            assert_eq!(tail.check(start + BOUND * bounds), None);
        }
        assert_eq!(tail.received(), (0, None));
    }

    /// A server may end its response while the client still uploads. h2 then
    /// owes the client a `NO_ERROR` reset after the queued DATA, and the bound
    /// must still reach that DATA.
    #[tokio::test]
    async fn an_early_response_whose_window_was_taken_back_is_reset_after_the_bound() {
        let mut tail = Stranded::new(Setup::early_response()).await;
        assert!(tail.server.take_stalled_send_check());
        assert_eq!(tail.server.stream_counts_for_test().0, 1);

        let start = Instant::now();
        assert_eq!(tail.check(start), Some(start + BOUND));
        assert_eq!(tail.received(), (0, None));
        assert_eq!(tail.check(start + BOUND), None);
        assert_eq!(tail.received(), (0, Some(Reason::CANCEL)));
        assert_eq!(tail.server.stream_counts_for_test().0, 0);
    }

    /// An early response whose window comes back is delivered whole, and only
    /// then does a reset tell the client to stop uploading.
    #[tokio::test]
    async fn an_early_response_whose_window_returns_ends_with_no_error() {
        let mut tail = Stranded::new(Setup::early_response()).await;
        let start = Instant::now();
        assert_eq!(tail.check(start), Some(start + BOUND));
        tail.set_window(TAIL);
        assert_eq!(tail.check(start + BOUND), None);
        assert_eq!(tail.received().0, TAIL);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            tail.upload.poll_reset(&mut cx),
            Poll::Ready(Ok(Reason::NO_ERROR))
        ));
        assert_eq!(tail.server.stream_counts_for_test().0, 0);
    }

    /// The client gives up on an early response whose DATA has no window. The
    /// stream is in no send queue then, and must still give up its slot.
    #[tokio::test]
    async fn a_client_reset_of_a_stranded_early_response_frees_its_slot() {
        let mut tail = Stranded::new(Setup::early_response()).await;
        assert_eq!(tail.server.stream_counts_for_test().0, 1);
        tail.upload.send_reset(Reason::CANCEL);
        poll_client(&mut tail.client);
        assert!(poll_server(&mut tail.server).is_none());
        assert_eq!(tail.server.stream_counts_for_test().0, 0);
    }

    /// The client finishes its upload before the early response is sent. That
    /// is a clean end of the stream, with nothing left to reset or remember.
    #[tokio::test]
    async fn an_upload_that_ends_before_the_early_response_is_sent_needs_no_reset() {
        for trailers in [false, true] {
            let mut tail = Stranded::new(Setup::early_response()).await;
            if trailers {
                tail.upload.send_trailers(http::HeaderMap::new()).unwrap();
            } else {
                tail.upload.send_data(Bytes::new(), true).unwrap();
            }
            tail.set_window(TAIL);
            assert_eq!(tail.received(), (TAIL, None));
            assert_eq!(tail.server.stream_counts_for_test(), (0, 0));
            assert_eq!(tail.server.held_for_test(), (0, 0));
        }
    }

    /// The same when the client's connection ends instead of the stream.
    #[tokio::test]
    async fn a_closed_connection_leaves_no_stranded_early_response_counted() {
        let tail = Stranded::new(Setup::early_response()).await;
        let Stranded {
            mut server,
            client,
            body,
            upload,
            requests,
        } = tail;
        drop((client, body, upload, requests));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        while let Poll::Ready(Some(_)) = server.poll_accept(&mut cx) {}
        assert_eq!(server.stream_counts_for_test(), (0, 0));
    }

    /// h2 remembers a stream it reset for a while, in a limited number of
    /// places. An early response takes one only once its reset is sent, however
    /// long it waited for window, and then gives it back.
    #[tokio::test]
    async fn an_early_response_is_remembered_from_when_its_reset_is_sent() {
        const MEMORY: Duration = Duration::from_millis(400);
        let mut server = crate::server::Builder::new();
        server.reset_stream_duration(MEMORY);
        let mut tail = Stranded::new(Setup {
            server,
            ..Setup::early_response()
        })
        .await;
        std::thread::sleep(MEMORY * 5 / 4);
        assert!(poll_server(&mut tail.server).is_none());
        assert_eq!(tail.server.stream_counts_for_test(), (1, 0));

        tail.set_window(TAIL);
        assert_eq!(tail.server.stream_counts_for_test(), (0, 1));
        std::thread::sleep(MEMORY * 5 / 4);
        assert!(poll_server(&mut tail.server).is_none());
        assert_eq!(tail.server.stream_counts_for_test(), (0, 0));
    }

    /// The client's request trailers can cross the reset of an early response.
    /// h2 must still know the stream then, however long the response waited
    /// for window: trailers for a forgotten stream are a connection error,
    /// which would take every other stream down too.
    #[tokio::test]
    async fn trailers_that_cross_a_late_reset_do_not_break_the_connection() {
        const MEMORY: Duration = Duration::from_millis(400);
        let mut server = crate::server::Builder::new();
        server.reset_stream_duration(MEMORY);
        let mut tail = Stranded::new(Setup {
            server,
            io_size: 4096,
            ..Setup::early_response()
        })
        .await;
        std::thread::sleep(MEMORY * 5 / 4);
        assert!(poll_server(&mut tail.server).is_none());

        // The client gives window back and then sends trailers that do not fit
        // the transport. The server reads the SETTINGS and part of the
        // trailers, so it sends the DATA and the reset before it has them all.
        tail.client.set_initial_window_size(TAIL as u32).unwrap();
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-fill", "~".repeat(3000).parse().unwrap());
        tail.upload.send_trailers(trailers).unwrap();
        poll_client(&mut tail.client);
        assert!(poll_server(&mut tail.server).is_none());
        assert_eq!(
            tail.server.stream_counts_for_test().0,
            0,
            "the reset is sent"
        );
        std::thread::sleep(MEMORY / 2);
        assert!(poll_server(&mut tail.server).is_none());
        for _ in 0..8 {
            poll_client(&mut tail.client);
            assert!(poll_server(&mut tail.server).is_none());
        }

        let next = http::Request::get("https://example.com/").body(()).unwrap();
        let _next = tail.requests.send_request(next, true).unwrap();
        poll_client(&mut tail.client);
        assert!(
            poll_server(&mut tail.server).is_some(),
            "the connection still serves requests"
        );
    }

    /// The same while the transport takes the last DATA: h2 has no DATA left to
    /// send then, only the reset, and must still know the stream.
    #[tokio::test]
    async fn trailers_that_arrive_before_a_blocked_reset_do_not_break_the_connection() {
        const MEMORY: Duration = Duration::from_millis(20);
        // Too large for the codec to copy, so nothing follows it until the
        // transport has taken it.
        const LARGE: usize = 65_535;
        for (places, late_drop) in [(0, false), (50, false), (0, true)] {
            let mut server = crate::server::Builder::new();
            server.reset_stream_duration(MEMORY);
            server.max_concurrent_reset_streams(places);
            let (mut tail, mut stream) = Stranded::open(Setup {
                server,
                io_size: 4096,
                window: LARGE,
                ..Setup::early_response()
            })
            .await;
            stream.reserve_capacity(LARGE);
            assert_eq!(stream.capacity_and_assigned().1, LARGE);
            stream
                .send_data(Bytes::from(vec![b'l'; LARGE]), true)
                .unwrap();
            // The handle can go before h2 takes the DATA, or while the codec
            // still writes it.
            if late_drop {
                assert!(poll_server(&mut tail.server).is_none());
            }
            drop(stream);
            assert!(poll_server(&mut tail.server).is_none());
            std::thread::sleep(MEMORY * 2);
            assert!(poll_server(&mut tail.server).is_none());
            assert_eq!(tail.server.stream_counts_for_test(), (1, 0));

            tail.upload.send_trailers(http::HeaderMap::new()).unwrap();
            for _ in 0..64 {
                poll_client(&mut tail.client);
                assert!(poll_server(&mut tail.server).is_none());
                // The transport stops once a task's turn is used up.
                tokio::task::yield_now().await;
            }
            assert_eq!(tail.received(), (LARGE, None));
            assert_eq!(tail.server.stream_counts_for_test(), (0, 0));
            assert_eq!(tail.server.held_for_test(), (0, 0));
        }
    }

    /// A finished response can wait for connection window that another stream
    /// holds. If the client resets it then, h2 must still free it once that
    /// window comes back: its handle is gone and nothing else will.
    #[tokio::test]
    async fn a_reset_response_that_waited_for_connection_window_is_freed() {
        let (mut tail, mut stream) = Stranded::open(Setup {
            window: 65_535,
            ..Setup::early_response()
        })
        .await;
        let other = http::Request::get("https://example.com/").body(()).unwrap();
        let _other = tail.requests.send_request(other, true).unwrap();
        poll_client(&mut tail.client);
        let mut holder = poll_server(&mut tail.server)
            .expect("the second request arrives")
            .send_response(http::Response::new(()), false)
            .unwrap();
        holder.reserve_capacity(65_535);
        assert_eq!(holder.capacity_and_assigned().1, 65_535);

        stream
            .send_data(Bytes::from(vec![b't'; TAIL]), true)
            .unwrap();
        drop(stream);
        assert!(poll_server(&mut tail.server).is_none());
        tail.upload.send_reset(Reason::CANCEL);
        poll_client(&mut tail.client);
        assert!(poll_server(&mut tail.server).is_none());
        assert_eq!(tail.server.stream_counts_for_test().0, 1);

        holder.reserve_capacity(0);
        assert!(poll_server(&mut tail.server).is_none());
        assert_eq!(tail.server.held_for_test().0, 1, "only the other stream");
    }

    /// The client still learns of an early response's end when h2 has no place
    /// to remember the reset.
    #[tokio::test]
    async fn an_early_response_is_reset_without_a_place_to_remember_it() {
        let mut server = crate::server::Builder::new();
        server.max_concurrent_reset_streams(0);
        let mut tail = Stranded::new(Setup {
            server,
            ..Setup::early_response()
        })
        .await;
        tail.set_window(TAIL);
        assert_eq!(tail.received().0, TAIL);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            tail.upload.poll_reset(&mut cx),
            Poll::Ready(Ok(Reason::NO_ERROR))
        ));
        assert_eq!(tail.server.stream_counts_for_test(), (0, 0));
        assert_eq!(tail.server.held_for_test(), (0, 0));
    }

    /// The report does not wait for the transport: another stream's frames can
    /// keep the codec busy while DATA is queued without window.
    #[tokio::test]
    async fn a_stall_is_reported_while_the_transport_is_blocked() {
        let (mut tail, mut stream) = Stranded::open(Setup {
            io_size: 4096,
            ..Setup::default()
        })
        .await;
        let other = http::Request::get("https://example.com/").body(()).unwrap();
        let _other = tail.requests.send_request(other, true).unwrap();
        poll_client(&mut tail.client);
        let mut other = poll_server(&mut tail.server).expect("the second request arrives");
        stream.reserve_capacity(TAIL);
        assert_eq!(stream.capacity_and_assigned(), (TAIL, TAIL));
        tail.set_window(0);

        // The client stops reading, and the other response's head fills the
        // codec and the transport.
        let head = http::Response::builder()
            .header("x-fill", "~".repeat(16_000))
            .body(())
            .unwrap();
        let _other_stream = other.send_response(head, false).unwrap();
        let woken = Arc::new(Woken::default());
        let waker = std::task::Waker::from(Arc::clone(&woken));
        assert!(tail
            .server
            .poll_accept(&mut Context::from_waker(&waker))
            .is_pending());
        assert!(!tail.server.take_stalled_send_check());

        assert!(!woken.0.load(std::sync::atomic::Ordering::SeqCst));
        stream
            .send_data(Bytes::from(vec![b't'; TAIL]), true)
            .unwrap();
        assert!(
            woken.0.load(std::sync::atomic::Ordering::SeqCst),
            "the connection is woken although the transport is blocked"
        );
        assert!(tail.server.take_stalled_send_check());
    }

    fn poll_ready_now<B: Buf>(
        client: &mut crate::client::SendRequest<B>,
    ) -> Poll<Result<(), crate::Error>> {
        client.poll_ready(&mut Context::from_waker(std::task::Waker::noop()))
    }
}
