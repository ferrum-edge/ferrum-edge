use std::future::Future;
use std::io::Cursor;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use bytes::{Buf, Bytes};
use futures_channel::{mpsc, oneshot};
use futures_core::{ready, Stream};
use h2::{Reason, RecvStream, SendStream};
use pin_project_lite::pin_project;

use super::ping::Recorder;
use super::SendBuf;
use crate::rt::{Read, ReadBufCursor, Write};

#[derive(Debug)]
pub(super) struct SendProgress {
    created_at: std::time::Instant,
    advanced: AtomicU64,
    last_advanced_nanos: AtomicU64,
    discarded: AtomicU64,
    buffered: AtomicUsize,
    flush_waker: Mutex<Option<Waker>>,
}

/// Monotonic outbound byte-progress tracker for an upgraded HTTP/2 `CONNECT`
/// stream.
#[derive(Clone, Debug)]
pub struct H2SendProgress {
    inner: Arc<SendProgress>,
}

impl H2SendProgress {
    /// Returns `(bytes_advanced, last_advanced_at)`, where `bytes_advanced`
    /// counts bytes framed past `h2` flow control and `last_advanced_at` is
    /// the monotonic instant of the most recent advancement.
    pub fn snapshot(&self) -> (u64, Option<std::time::Instant>) {
        let bytes = self.inner.advanced.load(Ordering::Acquire);
        if bytes == 0 {
            (0, None)
        } else {
            let nanos = self.inner.last_advanced_nanos.load(Ordering::Acquire);
            (
                bytes,
                Some(self.inner.created_at + std::time::Duration::from_nanos(nanos)),
            )
        }
    }
}

impl SendProgress {
    fn new() -> Self {
        Self {
            created_at: std::time::Instant::now(),
            advanced: AtomicU64::new(0),
            last_advanced_nanos: AtomicU64::new(0),
            discarded: AtomicU64::new(0),
            buffered: AtomicUsize::new(0),
            flush_waker: Mutex::new(None),
        }
    }

    fn wake_flush(&self) {
        if let Ok(mut guard) = self.flush_waker.lock() {
            if let Some(waker) = guard.take() {
                waker.wake();
            }
        }
    }

    fn register_flush_waker(&self, waker: &Waker) {
        if let Ok(mut guard) = self.flush_waker.lock() {
            *guard = Some(waker.clone());
        }
    }
}

pub(super) struct TrackedCursor {
    cursor: Cursor<Box<[u8]>>,
    progress: Arc<SendProgress>,
}

impl TrackedCursor {
    fn new(cursor: Cursor<Box<[u8]>>, progress: Arc<SendProgress>) -> Self {
        let len = cursor.remaining();
        progress.buffered.fetch_add(len, Ordering::AcqRel);
        Self { cursor, progress }
    }
}

impl Buf for TrackedCursor {
    #[inline]
    fn remaining(&self) -> usize {
        self.cursor.remaining()
    }

    #[inline]
    fn chunk(&self) -> &[u8] {
        self.cursor.chunk()
    }

    #[inline]
    fn advance(&mut self, cnt: usize) {
        self.cursor.advance(cnt);
        if cnt > 0 {
            let elapsed_nanos =
                u64::try_from(self.progress.created_at.elapsed().as_nanos()).unwrap_or(u64::MAX);
            self.progress
                .last_advanced_nanos
                .store(elapsed_nanos, Ordering::Release);
            self.progress
                .advanced
                .fetch_add(cnt as u64, Ordering::Release);
            let prev = self.progress.buffered.fetch_sub(cnt, Ordering::AcqRel);
            if prev == cnt {
                self.progress.wake_flush();
            }
        }
    }

    fn chunks_vectored<'a>(&'a self, dst: &mut [std::io::IoSlice<'a>]) -> usize {
        self.cursor.chunks_vectored(dst)
    }
}

impl Drop for TrackedCursor {
    fn drop(&mut self) {
        let rem = self.cursor.remaining();
        if rem > 0 {
            self.progress
                .discarded
                .fetch_add(rem as u64, Ordering::Release);
            let prev = self.progress.buffered.fetch_sub(rem, Ordering::AcqRel);
            if prev == rem {
                self.progress.wake_flush();
            }
        }
    }
}

pub(super) fn pair<B>(
    send_stream: SendStream<SendBuf<B>>,
    recv_stream: RecvStream,
    ping: Recorder,
) -> (H2Upgraded, UpgradedSendStreamTask<B>) {
    let (tx, rx) = mpsc::channel(1);
    let (error_tx, error_rx) = oneshot::channel();
    let (reset_tx, reset_rx) = oneshot::channel();
    let progress = Arc::new(SendProgress::new());

    (
        H2Upgraded {
            send_stream: UpgradedSendStreamBridge {
                tx,
                error_rx,
                reset_tx: Some(reset_tx),
                flush_rx: None,
                flushed: true,
                progress: Arc::clone(&progress),
            },
            recv_stream,
            ping,
            buf: Bytes::new(),
        },
        UpgradedSendStreamTask {
            h2_tx: send_stream,
            rx,
            pending_chunk: None,
            pending_flush: None,
            progress,
            error_tx: Some(error_tx),
            reset_rx: Some(reset_rx),
        },
    )
}

enum SendItem {
    Data(Cursor<Box<[u8]>>),
    Flush(oneshot::Sender<()>),
}

pub(crate) struct H2Upgraded {
    ping: Recorder,
    send_stream: UpgradedSendStreamBridge,
    recv_stream: RecvStream,
    buf: Bytes,
}

struct UpgradedSendStreamBridge {
    tx: mpsc::Sender<SendItem>,
    error_rx: oneshot::Receiver<crate::Error>,
    reset_tx: Option<oneshot::Sender<Reason>>,
    flush_rx: Option<oneshot::Receiver<()>>,
    flushed: bool,
    progress: Arc<SendProgress>,
}

pin_project! {
    #[must_use = "futures do nothing unless polled"]
    pub struct UpgradedSendStreamTask<B> {
        #[pin]
        h2_tx: SendStream<SendBuf<B>>,
        #[pin]
        rx: mpsc::Receiver<SendItem>,
        pending_chunk: Option<Cursor<Box<[u8]>>>,
        pending_flush: Option<oneshot::Sender<()>>,
        progress: Arc<SendProgress>,
        error_tx: Option<oneshot::Sender<crate::Error>>,
        reset_rx: Option<oneshot::Receiver<Reason>>,
    }
}

fn poll_local_reset(
    reset_rx: &mut Option<oneshot::Receiver<Reason>>,
    cx: &mut Context<'_>,
) -> Option<Reason> {
    let reset = match reset_rx.as_mut() {
        Some(rx) => Pin::new(rx).poll(cx),
        None => Poll::Pending,
    };
    match reset {
        Poll::Ready(Ok(reason)) => Some(reason),
        // The upgraded half was dropped without asking for one.
        Poll::Ready(Err(_canceled)) => {
            *reset_rx = None;
            None
        }
        Poll::Pending => None,
    }
}

// ===== impl UpgradedSendStreamTask =====

impl<B> UpgradedSendStreamTask<B>
where
    B: Buf,
{
    fn tick(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), crate::Error>> {
        let mut me = self.project();

        // this is a manual `select()` over 3 "futures", so we always need
        // to be sure they are ready and/or we are waiting notification of
        // one of the sides hanging up, so the task doesn't live around
        // longer than it's meant to.
        loop {
            // Observe peer RST_STREAM immediately, even while stalled on outer
            // flow-control capacity or waiting for h2 to frame buffered data.
            match me.h2_tx.poll_reset(cx) {
                Poll::Ready(Ok(reason)) => {
                    trace!("stream received RST_STREAM: {:?}", reason);
                    return Poll::Ready(Err(crate::Error::new_body_write(::h2::Error::from(
                        reason,
                    ))));
                }
                Poll::Ready(Err(err)) => {
                    return Poll::Ready(Err(crate::Error::new_body_write(err)))
                }
                Poll::Pending => (),
            }

            // A requested reset wins over any stalled chunk or pending flush.
            if me.pending_chunk.is_some() || me.pending_flush.is_some() {
                if let Some(reason) = poll_local_reset(me.reset_rx, cx) {
                    me.h2_tx.send_reset(reason);
                    return Poll::Ready(Ok(()));
                }
            }

            // Acknowledge a flush barrier only after every previously handed-off
            // chunk has been advanced past h2 flow control (so a peer shrinking
            // SETTINGS_INITIAL_WINDOW_SIZE mid-flush keeps flush pending). If
            // h2 discarded any buffered bytes (e.g. concurrent peer RST_STREAM
            // or connection error), fail the barrier rather than acknowledging
            // discarded output.
            if me.pending_flush.is_some() {
                if me.progress.buffered.load(Ordering::Acquire) > 0 {
                    me.progress.register_flush_waker(cx.waker());
                    if me.progress.buffered.load(Ordering::Acquire) > 0 {
                        return Poll::Pending;
                    }
                }
                if me.progress.discarded.load(Ordering::Acquire) > 0 {
                    let _ = me.pending_flush.take();
                    return match me.h2_tx.poll_reset(cx) {
                        Poll::Ready(Ok(reason)) => {
                            trace!("stream received RST_STREAM: {:?}", reason);
                            Poll::Ready(Err(crate::Error::new_body_write(::h2::Error::from(
                                reason,
                            ))))
                        }
                        Poll::Ready(Err(err)) => {
                            Poll::Ready(Err(crate::Error::new_body_write(err)))
                        }
                        Poll::Pending => Poll::Ready(Err(crate::Error::new_body_write(
                            ::h2::Error::from(Reason::CANCEL),
                        ))),
                    };
                }
                if let Some(flush_tx) = me.pending_flush.take() {
                    let _ = flush_tx.send(());
                }
                continue;
            }

            // Pull at most one item when nothing is pending. Recheck `reset_rx`
            // AFTER polling `rx` so a local reset queued right before drop
            // always wins over queued data, flush, or clean `END_STREAM`.
            if me.pending_chunk.is_none() {
                match me.rx.as_mut().poll_next(cx) {
                    Poll::Ready(Some(SendItem::Data(cursor))) => {
                        if let Some(reason) = poll_local_reset(me.reset_rx, cx) {
                            me.h2_tx.send_reset(reason);
                            return Poll::Ready(Ok(()));
                        }
                        *me.pending_chunk = Some(cursor);
                    }
                    Poll::Ready(Some(SendItem::Flush(flush_tx))) => {
                        if let Some(reason) = poll_local_reset(me.reset_rx, cx) {
                            me.h2_tx.send_reset(reason);
                            return Poll::Ready(Ok(()));
                        }
                        *me.pending_flush = Some(flush_tx);
                        continue;
                    }
                    Poll::Ready(None) => {
                        if let Some(reason) = poll_local_reset(me.reset_rx, cx) {
                            me.h2_tx.send_reset(reason);
                            return Poll::Ready(Ok(()));
                        }
                        me.h2_tx
                            .send_data(SendBuf::None, true)
                            .map_err(crate::Error::new_body_write)?;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Pending => {
                        if let Some(reason) = poll_local_reset(me.reset_rx, cx) {
                            me.h2_tx.send_reset(reason);
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Pending;
                    }
                }
            }

            // Wait for actual flow-control capacity before handing bytes to
            // `h2`, and never send more than `capacity()`. When the peer stops
            // granting window, `pending_chunk` holds the single chunk and `rx`
            // stays unpolled so backpressure reaches `H2Upgraded::poll_write`
            // (and any write-stall timeout wrapper above it).
            let chunk = me
                .pending_chunk
                .as_mut()
                .expect("pending_chunk populated above");
            let remaining = chunk.remaining();
            if remaining == 0 {
                *me.pending_chunk = None;
                continue;
            }
            me.h2_tx.reserve_capacity(remaining);
            if me.h2_tx.capacity() == 0 {
                loop {
                    match me.h2_tx.poll_capacity(cx) {
                        Poll::Ready(Some(Ok(0))) => {}
                        Poll::Ready(Some(Ok(_))) => break,
                        Poll::Ready(Some(Err(e))) => {
                            return Poll::Ready(Err(crate::Error::new_body_write(e)))
                        }
                        Poll::Ready(None) => {
                            // None means the stream is no longer in a
                            // streaming state, we either finished it
                            // somehow, or the remote reset us.
                            return Poll::Ready(Err(crate::Error::new_body_write(
                                "send stream capacity unexpectedly closed",
                            )));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
            let cap = me.h2_tx.capacity();
            if cap == 0 {
                // A concurrent `SETTINGS_INITIAL_WINDOW_SIZE` decrease can
                // revoke capacity between `poll_capacity` and this snapshot;
                // loop back to reserve/poll instead of queuing an empty DATA
                // frame without advancing `pending_chunk`.
                continue;
            }
            if cap >= remaining {
                let cursor = me.pending_chunk.take().expect("pending_chunk present");
                let tracked = TrackedCursor::new(cursor, Arc::clone(me.progress));
                me.h2_tx
                    .send_data(SendBuf::Cursor(tracked), false)
                    .map_err(crate::Error::new_body_write)?;
            } else {
                let pos = chunk.position() as usize;
                let slice: Box<[u8]> = chunk.get_ref()[pos..pos + cap].into();
                chunk.advance(cap);
                let tracked = TrackedCursor::new(Cursor::new(slice), Arc::clone(me.progress));
                me.h2_tx
                    .send_data(SendBuf::Cursor(tracked), false)
                    .map_err(crate::Error::new_body_write)?;
            }
        }
    }
}

impl<B> Future for UpgradedSendStreamTask<B>
where
    B: Buf,
{
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.as_mut().tick(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(()),
            Poll::Ready(Err(err)) => {
                if let Some(tx) = self.error_tx.take() {
                    let _oh_well = tx.send(err);
                }
                Poll::Ready(())
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

// ===== impl H2Upgraded =====

impl H2Upgraded {
    /// Queues `RST_STREAM(reason)` in place of the `END_STREAM` that
    /// dropping or shutting down this stream sends.
    ///
    /// Returns `false` if a reset was already queued or the send task has
    /// already finished.
    pub(crate) fn reset(&mut self, reason: Reason) -> bool {
        match self.send_stream.reset_tx.take() {
            Some(reset_tx) => reset_tx.send(reason).is_ok(),
            None => false,
        }
    }

    /// Monotonic tracker of outbound bytes actually advanced past `h2` flow
    /// control and the instant of the latest advancement.
    pub(crate) fn send_progress(&self) -> H2SendProgress {
        H2SendProgress {
            inner: Arc::clone(&self.send_stream.progress),
        }
    }
}

impl Read for H2Upgraded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut read_buf: ReadBufCursor<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        if self.buf.is_empty() {
            self.buf = loop {
                match ready!(self.recv_stream.poll_data(cx)) {
                    None => return Poll::Ready(Ok(())),
                    Some(Ok(buf)) if buf.is_empty() && !self.recv_stream.is_end_stream() => {
                        continue
                    }
                    Some(Ok(buf)) => {
                        self.ping.record_data(buf.len());
                        break buf;
                    }
                    Some(Err(e)) => {
                        return Poll::Ready(match e.reason() {
                            Some(Reason::NO_ERROR) | Some(Reason::CANCEL) => Ok(()),
                            Some(Reason::STREAM_CLOSED) => {
                                Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, e))
                            }
                            _ => Err(h2_to_io_error(e)),
                        })
                    }
                }
            };
        }
        let cnt = std::cmp::min(self.buf.len(), read_buf.remaining());
        read_buf.put_slice(&self.buf[..cnt]);
        self.buf.advance(cnt);
        let _ = self.recv_stream.flow_control().release_capacity(cnt);
        Poll::Ready(Ok(()))
    }
}

impl Write for H2Upgraded {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        match self.send_stream.tx.poll_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(_task_dropped)) => {
                // if the task dropped, check if there was an error
                // otherwise i guess its a broken pipe
                return match Pin::new(&mut self.send_stream.error_rx).poll(cx) {
                    Poll::Ready(Ok(reason)) => Poll::Ready(Err(io_error(reason))),
                    Poll::Ready(Err(_task_dropped)) => {
                        Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
                    }
                    Poll::Pending => Poll::Pending,
                };
            }
            Poll::Pending => return Poll::Pending,
        }

        let n = buf.len();
        match self.send_stream.tx.start_send(SendItem::Data(Cursor::new(buf.into()))) {
            Ok(()) => {
                self.send_stream.flushed = false;
                self.send_stream.flush_rx = None;
                Poll::Ready(Ok(n))
            }
            Err(_task_dropped) => {
                // if the task dropped, check if there was an error
                // otherwise i guess its a broken pipe
                match Pin::new(&mut self.send_stream.error_rx).poll(cx) {
                    Poll::Ready(Ok(reason)) => Poll::Ready(Err(io_error(reason))),
                    Poll::Ready(Err(_task_dropped)) => {
                        Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
                    }
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        if self.send_stream.flushed {
            return Poll::Ready(Ok(()));
        }
        if self.send_stream.flush_rx.is_none() {
            match self.send_stream.tx.poll_ready(cx) {
                Poll::Ready(Ok(())) => {
                    let (flush_tx, flush_rx) = oneshot::channel();
                    match self.send_stream.tx.start_send(SendItem::Flush(flush_tx)) {
                        Ok(()) => {
                            self.send_stream.flush_rx = Some(flush_rx);
                        }
                        Err(_task_dropped) => {
                            return match Pin::new(&mut self.send_stream.error_rx).poll(cx) {
                                Poll::Ready(Ok(reason)) => Poll::Ready(Err(io_error(reason))),
                                Poll::Ready(Err(_task_dropped)) => {
                                    Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
                                }
                                Poll::Pending => Poll::Pending,
                            };
                        }
                    }
                }
                Poll::Ready(Err(_task_dropped)) => {
                    // An unacknowledged flush never succeeds once the send
                    // task exits without acknowledging it (e.g. local reset
                    // dropping queued data before h2 framing).
                    return match Pin::new(&mut self.send_stream.error_rx).poll(cx) {
                        Poll::Ready(Ok(reason)) => Poll::Ready(Err(io_error(reason))),
                        Poll::Ready(Err(_task_dropped)) => {
                            Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
                        }
                        Poll::Pending => Poll::Pending,
                    };
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        let flush_rx = self
            .send_stream
            .flush_rx
            .as_mut()
            .expect("flush_rx populated above");
        match Pin::new(flush_rx).poll(cx) {
            Poll::Ready(Ok(())) => {
                self.send_stream.flush_rx = None;
                self.send_stream.flushed = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_canceled)) => {
                self.send_stream.flush_rx = None;
                match Pin::new(&mut self.send_stream.error_rx).poll(cx) {
                    Poll::Ready(Ok(reason)) => Poll::Ready(Err(io_error(reason))),
                    Poll::Ready(Err(_task_dropped)) => {
                        Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
                    }
                    Poll::Pending => Poll::Pending,
                }
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        self.send_stream.tx.close_channel();
        match Pin::new(&mut self.send_stream.error_rx).poll(cx) {
            Poll::Ready(Ok(reason)) => Poll::Ready(Err(io_error(reason))),
            Poll::Ready(Err(_task_dropped)) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn io_error(e: crate::Error) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::Other, e)
}

fn h2_to_io_error(e: h2::Error) -> std::io::Error {
    if e.is_io() {
        e.into_io()
            .expect("h2 error reported io cause without an underlying io error")
    } else {
        std::io::Error::new(std::io::ErrorKind::Other, e)
    }
}

#[cfg(test)]
mod ferrum_connect_error_reset_tests {
    use std::future::poll_fn;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Poll};

    use bytes::Bytes;
    use h2::Reason;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use super::super::{ping, SendBuf};
    use crate::common::io::Compat;
    use crate::rt::Write;
    use crate::upgrade::Upgraded;

    /// Transport wrapper that notifies `written` the first time a non-empty
    /// write succeeds after `armed` becomes `true`, letting tests synchronize
    /// deterministically on a client writing `RST_STREAM` without sleeps.
    struct SignalOnArmedWrite<T> {
        inner: T,
        armed: Arc<AtomicBool>,
        written: Arc<tokio::sync::Notify>,
    }

    impl<T: AsyncRead + Unpin> AsyncRead for SignalOnArmedWrite<T> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<T: AsyncWrite + Unpin> AsyncWrite for SignalOnArmedWrite<T> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let res = Pin::new(&mut self.inner).poll_write(cx, buf);
            if matches!(res, Poll::Ready(Ok(n)) if n > 0) && self.armed.load(Ordering::Acquire) {
                self.written.notify_one();
            }
            res
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// Opens an HTTP/2 `CONNECT` stream over an in-memory pipe. Returns the
    /// server side as hyper's `Upgraded`, with its send task running, and the
    /// client side's response body and request stream.
    async fn connect_stream() -> (Upgraded, h2::RecvStream, h2::SendStream<Bytes>) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server = tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .handshake::<_, SendBuf<Bytes>>(server_io)
                .await
                .expect("server handshake");
            let (req, mut respond) = conn
                .accept()
                .await
                .expect("a CONNECT request")
                .expect("accept the CONNECT request");
            let send_stream = respond
                .send_response(http::Response::new(()), false)
                .expect("send the 200 response");
            tokio::spawn(async move { while conn.accept().await.is_some() {} });
            (req.into_body(), send_stream)
        });

        let (client, client_conn) = h2::client::handshake(client_io)
            .await
            .expect("client handshake");
        tokio::spawn(async move {
            let _ = client_conn.await;
        });
        let mut client = client.ready().await.expect("client ready");
        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("example.com:443")
            .body(())
            .expect("CONNECT request");
        let (response, client_send) = client
            .send_request(req, false)
            .expect("send the CONNECT request");

        let (recv_stream, send_stream) = server.await.expect("server task");
        let response = response.await.expect("CONNECT response");
        assert_eq!(response.status(), http::StatusCode::OK);

        let (h2_upgraded, send_task) = super::pair(send_stream, recv_stream, ping::disabled());
        tokio::spawn(send_task);
        (
            Upgraded::new(h2_upgraded, Bytes::new()),
            response.into_body(),
            client_send,
        )
    }

    async fn write_all(upgraded: &mut Upgraded, mut buf: &[u8]) {
        while !buf.is_empty() {
            let n = poll_fn(|cx| Pin::new(&mut *upgraded).poll_write(cx, buf))
                .await
                .expect("write to the upgraded stream");
            buf = &buf[n..];
        }
        poll_fn(|cx| Pin::new(&mut *upgraded).poll_flush(cx))
            .await
            .expect("flush the upgraded stream");
    }

    /// Reads the next non-empty DATA chunk. h2 surfaces the empty DATA frame
    /// that carries `END_STREAM` as an empty chunk before `None`; an error
    /// (`RST_STREAM`) or real data is returned as is.
    async fn next_data(body: &mut h2::RecvStream) -> Option<Result<Bytes, h2::Error>> {
        loop {
            match body.data().await {
                Some(Ok(data)) if data.is_empty() => continue,
                other => return other,
            }
        }
    }

    #[test]
    fn reset_ignores_non_h2_upgrades() {
        let (io, _peer) = tokio::io::duplex(64);
        let mut upgraded = Upgraded::new(Compat::new(io), Bytes::new());

        assert!(!upgraded.reset_with_connect_error());
        upgraded
            .downcast::<Compat<tokio::io::DuplexStream>>()
            .expect("the IO is left in place");
    }

    #[tokio::test]
    async fn reset_sends_rst_stream_connect_error() {
        let (mut upgraded, mut client_body, _client_send) = connect_stream().await;

        assert!(upgraded.reset_with_connect_error());
        assert!(!upgraded.reset_with_connect_error(), "a reset is queued once");
        // Dropping right after the reset must not turn it into END_STREAM.
        drop(upgraded);

        let err = client_body
            .data()
            .await
            .expect("the stream ends with an error, not END_STREAM")
            .expect_err("RST_STREAM, not DATA");
        assert_eq!(err.reason(), Some(Reason::CONNECT_ERROR));
    }

    #[tokio::test]
    async fn reset_after_data_sends_rst_stream_connect_error() {
        let (mut upgraded, mut client_body, _client_send) = connect_stream().await;

        write_all(&mut upgraded, b"tunnel bytes").await;
        let data = client_body
            .data()
            .await
            .expect("DATA")
            .expect("DATA, not an error");
        assert_eq!(&data[..], b"tunnel bytes");

        assert!(upgraded.reset_with_connect_error());

        let err = client_body
            .data()
            .await
            .expect("the stream ends with an error, not END_STREAM")
            .expect_err("RST_STREAM, not DATA");
        assert_eq!(err.reason(), Some(Reason::CONNECT_ERROR));
        drop(upgraded);
    }

    #[tokio::test]
    async fn drop_without_reset_ends_the_stream_cleanly() {
        let (upgraded, mut client_body, _client_send) = connect_stream().await;

        drop(upgraded);

        assert!(
            next_data(&mut client_body).await.is_none(),
            "a plain drop still sends END_STREAM"
        );
        assert!(client_body.is_end_stream());
    }

    #[tokio::test]
    async fn reset_after_completed_shutdown_does_nothing() {
        let (mut upgraded, mut client_body, _client_send) = connect_stream().await;

        poll_fn(|cx| Pin::new(&mut upgraded).poll_shutdown(cx))
            .await
            .expect("shutdown");

        assert!(!upgraded.reset_with_connect_error());
        assert!(
            next_data(&mut client_body).await.is_none(),
            "the completed shutdown already sent END_STREAM"
        );
    }

    #[tokio::test]
    async fn poll_flush_waits_for_h2_flow_control_capacity() {
        let (mut upgraded, mut client_body, _client_send) = connect_stream().await;
        // Larger than the default 65,535-byte H2 initial stream window, so the
        // tail stays pending in `UpgradedSendStreamTask` until credit arrives.
        let payload = vec![b'a'; 80 * 1024];
        let n = poll_fn(|cx| Pin::new(&mut upgraded).poll_write(cx, &payload))
            .await
            .expect("initial write queues chunk");
        assert_eq!(n, payload.len());

        let flush_res = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            poll_fn(|cx| Pin::new(&mut upgraded).poll_flush(cx)),
        )
        .await;
        assert!(
            flush_res.is_err(),
            "poll_flush must stay pending while pending_chunk waits for H2 window"
        );

        let mut received = 0usize;
        let flush_task = tokio::spawn(async move {
            poll_fn(|cx| Pin::new(&mut upgraded).poll_flush(cx))
                .await
                .expect("flush finishes once client grants flow-control credit");
            drop(upgraded);
        });
        while let Some(chunk) = next_data(&mut client_body).await {
            let chunk = chunk.expect("DATA chunk");
            received += chunk.len();
            client_body
                .flow_control()
                .release_capacity(chunk.len())
                .expect("release capacity");
        }
        flush_task.await.expect("flush task completed");
        assert_eq!(received, payload.len());
    }

    #[tokio::test]
    async fn reset_wins_over_eof_when_stalled_at_zero_window() {
        let (mut upgraded, mut client_body, _client_send) = connect_stream().await;
        let payload = vec![b'b'; 80 * 1024];
        let n = poll_fn(|cx| Pin::new(&mut upgraded).poll_write(cx, &payload))
            .await
            .expect("initial write queues chunk");
        assert_eq!(n, payload.len());

        // Queue a local reset and immediately drop the writer without granting
        // any additional flow-control credit.
        assert!(upgraded.reset_with_connect_error());
        drop(upgraded);

        let err = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match client_body.data().await {
                    None => panic!("stream ended with END_STREAM instead of CONNECT_ERROR"),
                    Some(Ok(_chunk)) => {
                        // Deliberately do NOT release flow-control capacity.
                    }
                    Some(Err(err)) => return err,
                }
            }
        })
        .await
        .expect("CONNECT_ERROR arrives without granting flow-control credit");
        assert_eq!(err.reason(), Some(Reason::CONNECT_ERROR));
    }

    #[tokio::test]
    async fn flush_waits_until_h2_advances_buffered_bytes_and_updates_progress() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .handshake::<_, SendBuf<Bytes>>(server_io)
                .await
                .expect("server handshake");
            let (req, mut respond) = conn
                .accept()
                .await
                .expect("CONNECT request")
                .expect("accept CONNECT");
            let send_stream = respond
                .send_response(http::Response::new(()), false)
                .expect("send 200 response");
            (conn, req.into_body(), send_stream)
        });

        let (client, client_conn) = h2::client::handshake(client_io)
            .await
            .expect("client handshake");
        tokio::spawn(async move {
            let _ = client_conn.await;
        });
        let mut client = client.ready().await.expect("client ready");
        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("example.com:443")
            .body(())
            .expect("CONNECT request");
        let (response, _client_send) = client
            .send_request(req, false)
            .expect("send CONNECT request");

        // Hold `server_conn` unpolled so `h2` buffers the sent bytes behind
        // flow control / framing until we drive the connection below.
        let (mut server_conn, recv_stream, send_stream) = server.await.expect("server task");
        let (h2_upgraded, send_task) = super::pair(send_stream, recv_stream, ping::disabled());
        tokio::spawn(send_task);
        let mut upgraded = Upgraded::new(h2_upgraded, Bytes::new());
        let progress = upgraded
            .send_progress()
            .expect("HTTP/2 upgrade exposes progress tracker");

        let payload = vec![b'z'; 16 * 1024];
        let n = poll_fn(|cx| Pin::new(&mut upgraded).poll_write(cx, &payload))
            .await
            .expect("queue chunk");
        assert_eq!(n, payload.len());

        // Flush must stay pending while h2 has not yet advanced/framed the
        // buffered TrackedCursor past flow control.
        let stalled = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            poll_fn(|cx| Pin::new(&mut upgraded).poll_flush(cx)),
        )
        .await;
        assert!(
            stalled.is_err(),
            "poll_flush must wait until h2 advances buffered bytes past flow control"
        );
        assert_eq!(progress.snapshot(), (0, None));

        // Now drive the server H2 connection so h2 frames the buffered bytes.
        tokio::spawn(async move { while server_conn.accept().await.is_some() {} });
        let response = response.await.expect("CONNECT response");
        assert_eq!(response.status(), http::StatusCode::OK);
        let mut client_body = response.into_body();

        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            poll_fn(|cx| Pin::new(&mut upgraded).poll_flush(cx)),
        )
        .await
        .expect("poll_flush completes once h2 frames buffered bytes")
        .expect("flush ok");
        let (advanced, last_at) = progress.snapshot();
        assert_eq!(advanced, payload.len() as u64);
        assert!(last_at.is_some());

        drop(upgraded);
        let mut received = 0usize;
        while let Some(chunk) = next_data(&mut client_body).await {
            let chunk = chunk.expect("DATA");
            received += chunk.len();
            let _ = client_body.flow_control().release_capacity(chunk.len());
        }
        assert_eq!(received, payload.len());
    }

    #[tokio::test]
    async fn flush_fails_when_peer_reset_discards_buffered_bytes() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let reset_armed = Arc::new(AtomicBool::new(false));
        let reset_written = Arc::new(tokio::sync::Notify::new());
        let signaled_client_io = SignalOnArmedWrite {
            inner: client_io,
            armed: Arc::clone(&reset_armed),
            written: Arc::clone(&reset_written),
        };
        let server = tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .handshake::<_, SendBuf<Bytes>>(server_io)
                .await
                .expect("server handshake");
            let (req, mut respond) = conn
                .accept()
                .await
                .expect("CONNECT request")
                .expect("accept CONNECT");
            let send_stream = respond
                .send_response(http::Response::new(()), false)
                .expect("send 200 response");
            (conn, req.into_body(), send_stream)
        });

        let (client, client_conn) = h2::client::handshake(signaled_client_io)
            .await
            .expect("client handshake");
        tokio::spawn(async move {
            let _ = client_conn.await;
        });
        let mut client = client.ready().await.expect("client ready");
        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("example.com:443")
            .body(())
            .expect("CONNECT request");
        let (response, mut client_send) = client
            .send_request(req, false)
            .expect("send CONNECT request");

        let (mut server_conn, recv_stream, send_stream) = server.await.expect("server task");
        let (h2_upgraded, send_task) = super::pair(send_stream, recv_stream, ping::disabled());
        let progress = Arc::clone(&send_task.progress);
        tokio::spawn(send_task);
        let mut upgraded = Upgraded::new(h2_upgraded, Bytes::new());

        let payload = vec![b'r'; 16 * 1024];
        let n = poll_fn(|cx| Pin::new(&mut upgraded).poll_write(cx, &payload))
            .await
            .expect("queue chunk");
        assert_eq!(n, payload.len());

        // Wait until the background send task has handed the TrackedCursor to
        // h2's send buffer (server_conn is not polled yet, so the bytes stay
        // buffered inside h2 with zero advancement and zero discards).
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while progress.buffered.load(Ordering::Acquire) < payload.len() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("send task hands TrackedCursor to h2");
        assert_eq!(progress.buffered.load(Ordering::Acquire), payload.len());
        assert_eq!(progress.discarded.load(Ordering::Acquire), 0);

        // Arm the transport signal, send RST_STREAM, and wait until the client
        // transport has written the RST_STREAM frame into the duplex before
        // resuming server_conn so h2 deterministically processes the reset
        // before framing DATA and discards the buffered TrackedCursor.
        let reset_flushed = reset_written.notified();
        tokio::pin!(reset_flushed);
        reset_flushed.as_mut().enable();
        reset_armed.store(true, Ordering::Release);
        client_send.send_reset(Reason::CANCEL);
        drop(response);
        tokio::time::timeout(std::time::Duration::from_secs(5), reset_flushed)
            .await
            .expect("client transport writes RST_STREAM");
        tokio::spawn(async move { while server_conn.accept().await.is_some() {} });

        let flush_res = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            poll_fn(|cx| Pin::new(&mut upgraded).poll_flush(cx)),
        )
        .await
        .expect("poll_flush settles after peer reset");
        assert!(
            flush_res.is_err(),
            "poll_flush must fail when peer reset discards buffered bytes, got {flush_res:?}"
        );
        assert!(
            progress.discarded.load(Ordering::Acquire) > 0,
            "h2 must have discarded buffered TrackedCursor bytes on peer reset"
        );
    }

    #[tokio::test]
    async fn flush_fails_after_local_reset_drops_queued_bytes() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .handshake::<_, SendBuf<Bytes>>(server_io)
                .await
                .expect("server handshake");
            let (req, mut respond) = conn
                .accept()
                .await
                .expect("CONNECT request")
                .expect("accept CONNECT");
            let send_stream = respond
                .send_response(http::Response::new(()), false)
                .expect("send 200 response");
            (conn, req.into_body(), send_stream)
        });

        let (client, client_conn) = h2::client::handshake(client_io)
            .await
            .expect("client handshake");
        tokio::spawn(async move {
            let _ = client_conn.await;
        });
        let mut client = client.ready().await.expect("client ready");
        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("example.com:443")
            .body(())
            .expect("CONNECT request");
        let (_response, _client_send) = client
            .send_request(req, false)
            .expect("send CONNECT request");

        let (mut server_conn, recv_stream, send_stream) = server.await.expect("server task");
        let (h2_upgraded, send_task) = super::pair(send_stream, recv_stream, ping::disabled());
        tokio::spawn(send_task);
        let mut upgraded = Upgraded::new(h2_upgraded, Bytes::new());

        let payload = vec![b'q'; 4 * 1024];
        let n = poll_fn(|cx| Pin::new(&mut upgraded).poll_write(cx, &payload))
            .await
            .expect("queue chunk");
        assert_eq!(n, payload.len());

        // Trigger local reset before the queued write is acknowledged; even if
        // `discarded` stayed 0 because the bytes were still in the bridge,
        // `poll_flush` must report an error rather than `Ok(())`.
        assert!(upgraded.reset_with_connect_error());
        tokio::spawn(async move { while server_conn.accept().await.is_some() {} });

        let flush_res = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            poll_fn(|cx| Pin::new(&mut upgraded).poll_flush(cx)),
        )
        .await
        .expect("poll_flush settles after local reset");
        assert!(
            flush_res.is_err(),
            "poll_flush must fail when local reset cancels an unacknowledged flush, got {flush_res:?}"
        );
    }
}
