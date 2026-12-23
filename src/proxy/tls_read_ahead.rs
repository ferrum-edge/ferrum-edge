//! Reads a whole TLS record from the socket at once.
//!
//! rustls offers the transport 4 KiB whenever its receive buffer is empty and
//! grows the offer by 4 KiB per call, so a 10 KiB record costs three `recv`
//! calls. [`TlsReadAheadIo`] sits between rustls and the socket: for such a
//! small offer it issues one contiguous read large enough for a full record,
//! hands over what fits, and serves the rest from memory.
//!
//! * One contiguous read, not `readv`: tokio takes a short plain read as proof
//!   that the socket is drained and skips the `EAGAIN` probe.
//! * An offer above 4 KiB (rustls already holds part of a record) goes
//!   straight to the socket.
//! * The scratch buffer is per thread. A connection owns memory only while it
//!   holds bytes rustls has not taken, so an idle connection owns none.
//! * EOF and errors come from a later socket read, which happens only once the
//!   held bytes are gone, so they never overtake data.
//!
//! HTTP/1.1 only. A multiplexed HTTP/2 connection usually leaves part of the
//! next record in rustls, which then offers more than 4 KiB by itself: about 1.3
//! reads per 10 KiB record, and no measurable CPU to save. The frontend, which
//! must wrap the socket before ALPN, calls [`TlsReadAheadIo::disable`] once a
//! client negotiates `h2`.
//!
//! The held bytes exist nowhere else once read. Code that takes the socket back
//! out must first check that there are none ([`TlsReadAheadIo::can_detach`]).

use std::cell::Cell;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::client_write_stall::ClientWriteStallIo;

/// rustls's read step (`READ_SIZE` in its `msgs/deframer/buffers.rs`).
pub const RUSTLS_READ_STEP: usize = 4096;

/// Bytes asked of the socket in one read: a full TLS record (at most 16 KiB of
/// plaintext plus framing) and the start of the next.
pub const READ_AHEAD_BYTES: usize = 18 * 1024;

thread_local! {
    static SCRATCH: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

/// A TLS transport whose small reads fetch a whole record. See the module docs.
pub struct TlsReadAheadIo<T> {
    inner: T,
    /// Ciphertext read from `inner` and not yet taken by rustls.
    held: Bytes,
    enabled: bool,
}

impl<T> TlsReadAheadIo<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            held: Bytes::new(),
            enabled: true,
        }
    }

    /// Read no further ahead. Bytes already held are still delivered first.
    pub fn disable(&mut self) {
        self.enabled = false;
    }

    /// Ciphertext bytes read from the transport and not yet taken by rustls.
    pub fn held_bytes(&self) -> usize {
        self.held.len()
    }
}

impl<T> TlsReadAheadIo<ClientWriteStallIo<T>> {
    /// `true` when nothing read ahead is held and the write-stall wrapper is
    /// idle, so the socket can move to another runtime without losing bytes.
    pub fn can_detach(&self) -> bool {
        self.held.is_empty() && self.inner.can_detach()
    }

    /// Unwrap `(socket, write timeout)` when [`Self::can_detach`] holds, or
    /// return `Err(self)` with everything intact.
    pub fn try_into_parts(self) -> Result<(T, Option<Duration>), Self> {
        if !self.held.is_empty() {
            return Err(self);
        }
        let Self {
            inner,
            held,
            enabled,
        } = self;
        inner.try_into_parts().map_err(|inner| Self {
            inner,
            held,
            enabled,
        })
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for TlsReadAheadIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let room = buf.remaining();
        if !this.held.is_empty() {
            let len = this.held.len().min(room);
            buf.put_slice(&this.held[..len]);
            this.held.advance(len);
            if this.held.is_empty() {
                // An empty `Bytes` still owns its allocation.
                this.held = Bytes::new();
            }
            return Poll::Ready(Ok(()));
        }
        if !this.enabled || room == 0 || room > RUSTLS_READ_STEP {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        // Taken out of the cell for the call, so a nested use allocates its own
        // buffer instead of failing.
        let mut scratch = SCRATCH.try_with(Cell::take).unwrap_or_default();
        scratch.reserve_exact(READ_AHEAD_BYTES);
        let mut ahead = ReadBuf::uninit(scratch.spare_capacity_mut());
        let polled = Pin::new(&mut this.inner).poll_read(cx, &mut ahead);
        if matches!(polled, Poll::Ready(Ok(()))) {
            let read = ahead.filled();
            let (now, later) = read.split_at(read.len().min(room));
            buf.put_slice(now);
            if !later.is_empty() {
                this.held = Bytes::copy_from_slice(later);
            }
        }
        let _ = SCRATCH.try_with(|cell| cell.set(scratch));
        polled
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for TlsReadAheadIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
