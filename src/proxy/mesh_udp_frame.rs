//! Datagram-over-HBONE framing codec (F3 §3.3 Stage 4).
//!
//! HBONE (`src/proxy/hbone_pool.rs`'s `H2ConnectTunnel`) is a bidirectional
//! BYTE stream — it carries no message boundaries (h2 DATA frames split and
//! coalesce freely under flow control). UDP is message-oriented. To tunnel a
//! captured datagram over HBONE and recover it intact on the far side, each
//! datagram is length-delimited on the wire:
//!
//! ```text
//! [u16 length, big-endian][payload bytes ...]
//! ```
//!
//! - **Length** is a 2-byte big-endian (network-order) prefix. UDP payloads are
//!   bounded by [`MAX_FRAME_PAYLOAD`] (65535 = the largest possible UDP datagram
//!   = `udp_batch::MAX_DGRAM_SIZE`), so a `u16` always suffices and a frame can
//!   never claim more than a single datagram's worth of bytes.
//! - **Zero-length** datagrams are legal in UDP (a bare `sendto(fd, "", 0, ...)`
//!   delivers a 0-byte datagram) and ARE preserved: a `[0x00, 0x00]` frame with
//!   no payload decodes to an empty `Bytes` and is forwarded as an empty
//!   datagram. The codec round-trips it; the relay re-emits it.
//!
//! The decoder is STATEFUL over the tunnel byte stream: a single h2 read may
//! return a partial length prefix, a partial payload, several whole frames, or
//! any split in between. [`read_datagram`] accumulates into a caller-owned
//! buffer across calls, parses exactly one complete frame per call when the
//! buffer holds one, and leaves any trailing partial bytes for the next call.
//! A clean EOF (tunnel half-close) returns `Ok(None)`; an EOF in the MIDDLE of a
//! frame is treated as end-of-session and ALSO returns `Ok(None)` — a partial
//! datagram is NEVER emitted (a truncated datagram would be wrong on the wire).
//!
//! Frames are concatenable, so a relay that finds several datagrams ALREADY
//! ready (queued or readable) coalesces them with [`FrameBatch`] and hands the
//! tunnel one write — one h2 DATA frame — instead of one per datagram. Batching
//! never waits: an isolated datagram is written immediately. Besides the
//! per-frame savings this is what keeps small-datagram bursts under hyper/h2's
//! per-connection small-DATA-frame budget (see [`MAX_BATCH_WIRE_BYTES`]).
//!
//! A relay between two tunnels that both speak this framing (a ServiceWaypoint
//! handing a datagram tunnel to the destination pod's NodeWaypoint, issue
//! #8087) never needs the datagrams themselves: [`FrameForwarder`] moves the
//! framed bytes through one fixed buffer and only counts the payload it moved.
//!
//! This module is transport-agnostic (`AsyncRead`/`Write`, not HBONE-specific)
//! and fully unit-testable without a live tunnel.

use std::io::ErrorKind;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Largest UDP payload a single frame can carry: the maximum UDP datagram size
/// (`udp_batch::MAX_DGRAM_SIZE` = 65535). A `u16` length prefix exactly covers
/// it, so a peer can never frame more than one datagram's worth of bytes — a
/// hostile/garbled length is intrinsically bounded.
pub const MAX_FRAME_PAYLOAD: usize = 65535;

/// Bytes of the length prefix (`u16`, big-endian).
const LEN_PREFIX: usize = 2;

/// Wire-byte bound for one [`FrameBatch`]: already-ready datagrams are
/// concatenated up to this many framed bytes and handed to the tunnel as ONE
/// write. It matches the 16 KiB HTTP/2 DATA chunk both mesh tunnels emit
/// (`hbone_pool::MAX_HBONE_WRITE_CHUNK`, h2's default `max_frame_size`), so a
/// full batch is one DATA frame instead of one DATA frame per datagram. A
/// datagram larger than the bound still travels alone (the first datagram
/// always joins); only FOLLOWING datagrams are held for the next batch.
///
/// Coalescing is also what keeps a small-datagram burst below hyper/h2's
/// small-DATA-frame budget (h2 0.4.16, `too_many_data_frames` →
/// `ENHANCE_YOUR_CALM` GOAWAY): frames under 256 payload bytes consume the
/// peer's per-connection budget until the relay task drains them, and a burst
/// of ~130 unread 64-byte frames kills the whole (pooled) HBONE connection.
/// A coalesced frame ≥ 256 bytes replenishes it instead.
pub const MAX_BATCH_WIRE_BYTES: usize = 16 * 1024;

/// Datagram-count bound for one [`FrameBatch`]. Bounds the cooperative work of
/// one drain/write iteration independently of datagram size (a zero-length
/// datagram is 2 wire bytes, so the byte bound alone would admit 8,192).
pub const MAX_BATCH_DATAGRAMS: usize = 1024;

/// Largest framed wire size one [`FrameBatch`] can reach, and therefore its
/// up-front buffer reservation. A batch either holds following datagrams up to
/// [`MAX_BATCH_WIRE_BYTES`], or one first datagram of up to
/// [`MAX_FRAME_PAYLOAD`] bytes that already exceeds that bound (nothing joins
/// it afterwards), so the larger of the two is the ceiling — never their sum.
pub const MAX_BATCH_BUFFER_BYTES: usize = if MAX_BATCH_WIRE_BYTES > MAX_FRAME_WIRE_BYTES {
    MAX_BATCH_WIRE_BYTES
} else {
    MAX_FRAME_WIRE_BYTES
};

/// Framed wire size of one maximal datagram.
const MAX_FRAME_WIRE_BYTES: usize = LEN_PREFIX + MAX_FRAME_PAYLOAD;

/// Bounded batch of framed datagrams destined for ONE tunnel write.
///
/// Callers drain only already-ready datagrams into it (`try_recv` on a queue or
/// socket): the first datagram always joins, further ones join while
/// [`FrameBatch::accepts`] holds, and nothing ever waits for a batch to fill —
/// an isolated datagram is written immediately, exactly as before batching.
/// Datagram boundaries are recorded so a partial tunnel write reports exactly
/// which leading datagrams were committed to the tunnel.
pub struct FrameBatch {
    buf: BytesMut,
    /// Wire offset just past each datagram, in FIFO order.
    ends: Vec<usize>,
    payload_bytes: usize,
}

/// Why a [`FrameBatch::write_to`] did not commit the whole batch, plus the exact
/// leading prefix that WAS handed to the tunnel before it failed.
#[derive(Debug)]
pub struct BatchWriteFailure {
    /// Leading datagrams whose every wire byte was accepted by the tunnel.
    pub committed_datagrams: usize,
    /// Payload bytes (excluding length prefixes) of `committed_datagrams`.
    pub committed_payload_bytes: usize,
    pub kind: BatchWriteFailureKind,
}

#[derive(Debug)]
pub enum BatchWriteFailureKind {
    /// The tunnel write returned an error (or wrote zero bytes).
    Io(std::io::Error),
    /// The write stalled past the caller's deadline.
    Stalled,
}

impl FrameBatch {
    /// A batch pre-sized for the largest wire size it can hold
    /// ([`MAX_BATCH_BUFFER_BYTES`]), so steady-state batching never reallocates.
    pub fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(MAX_BATCH_BUFFER_BYTES),
            ends: Vec::with_capacity(64),
            payload_bytes: 0,
        }
    }

    /// Forget the batched datagrams; capacity is retained.
    pub fn clear(&mut self) {
        self.buf.clear();
        self.ends.clear();
        self.payload_bytes = 0;
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// Number of datagrams in the batch.
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    /// Framed wire bytes in the batch.
    pub fn wire_bytes(&self) -> usize {
        self.buf.len()
    }

    /// Sum of the batched datagram payload lengths (excluding prefixes).
    pub fn payload_bytes(&self) -> usize {
        self.payload_bytes
    }

    /// Whether a datagram of `payload_len` may join without breaching the batch
    /// bounds. The first datagram always fits, whatever its size.
    pub fn accepts(&self, payload_len: usize) -> bool {
        self.ends.is_empty()
            || (self.ends.len() < MAX_BATCH_DATAGRAMS
                && self.buf.len() + LEN_PREFIX + payload_len <= MAX_BATCH_WIRE_BYTES)
    }

    /// Append one datagram. Fails only for an oversize payload (see
    /// [`encode_datagram`]); the batch is left unchanged in that case.
    pub fn push(&mut self, payload: &[u8]) -> std::io::Result<()> {
        encode_datagram(&mut self.buf, payload)?;
        self.ends.push(self.buf.len());
        self.payload_bytes += payload.len();
        Ok(())
    }

    /// Write the whole batch to `writer` as one contiguous run of framed bytes,
    /// bounded by `deadline` for the batch as a whole. On failure the returned
    /// [`BatchWriteFailure`] reports the exact leading prefix of datagrams the
    /// tunnel accepted (a datagram is committed only once ALL its wire bytes
    /// were written; a datagram split by the failure is not counted — the peer's
    /// decoder never emits a partial frame either).
    pub async fn write_to<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        deadline: Duration,
    ) -> Result<(), BatchWriteFailure> {
        let total = self.buf.len();
        let mut written = 0usize;
        let sleep = tokio::time::sleep(deadline);
        tokio::pin!(sleep);
        while written < total {
            let outcome = tokio::select! {
                biased;
                res = writer.write(&self.buf[written..]) => Some(res),
                _ = &mut sleep => None,
            };
            match outcome {
                Some(Ok(0)) => {
                    return Err(self.failure(
                        written,
                        BatchWriteFailureKind::Io(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "tunnel accepted zero bytes",
                        )),
                    ));
                }
                Some(Ok(n)) => written += n,
                Some(Err(e)) => return Err(self.failure(written, BatchWriteFailureKind::Io(e))),
                None => return Err(self.failure(written, BatchWriteFailureKind::Stalled)),
            }
        }
        Ok(())
    }

    fn failure(&self, written: usize, kind: BatchWriteFailureKind) -> BatchWriteFailure {
        let mut committed_datagrams = 0usize;
        let mut committed_payload_bytes = 0usize;
        let mut start = 0usize;
        for &end in &self.ends {
            if end > written {
                break;
            }
            committed_datagrams += 1;
            committed_payload_bytes += end - start - LEN_PREFIX;
            start = end;
        }
        BatchWriteFailure {
            committed_datagrams,
            committed_payload_bytes,
            kind,
        }
    }
}

impl Default for FrameBatch {
    fn default() -> Self {
        Self::new()
    }
}

/// Encode one datagram into `out` as `[u16 len big-endian][payload]`, appending
/// to whatever is already buffered (so multiple datagrams can be batched into
/// one tunnel write). The payload length is bounded by [`MAX_FRAME_PAYLOAD`];
/// the caller is responsible for not handing an oversize datagram (a captured
/// UDP datagram is intrinsically `<= 65535`). Zero-length payloads encode to a
/// bare `[0x00, 0x00]` prefix, which decodes back to an empty datagram.
///
/// Returns `Err` if `payload` exceeds [`MAX_FRAME_PAYLOAD`] — a defensive
/// boundary check; a real UDP datagram can never be larger, so this only fires
/// on a programming error.
pub fn encode_datagram(out: &mut BytesMut, payload: &[u8]) -> std::io::Result<()> {
    if payload.len() > MAX_FRAME_PAYLOAD {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "datagram payload {} exceeds max framed size {}",
                payload.len(),
                MAX_FRAME_PAYLOAD
            ),
        ));
    }
    out.reserve(LEN_PREFIX + payload.len());
    // `len <= MAX_FRAME_PAYLOAD == u16::MAX`, so the cast is lossless.
    out.put_u16(payload.len() as u16);
    out.put_slice(payload);
    Ok(())
}

/// Try to decode one complete length-prefixed datagram from `buf` without I/O.
///
/// Returns `Some(payload)` when a full frame is present (payload may be empty),
/// or `None` when fewer than `LEN_PREFIX + payload_len` bytes are buffered.
pub(crate) fn pop_framed_datagram(buf: &mut BytesMut) -> Option<Bytes> {
    if buf.len() < LEN_PREFIX {
        return None;
    }
    let payload_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if buf.len() < LEN_PREFIX + payload_len {
        return None;
    }
    buf.advance(LEN_PREFIX);
    Some(buf.split_to(payload_len).freeze())
}

/// Read exactly one complete framed datagram off `reader`, using `buf` as the
/// stateful accumulator that persists across calls (the tunnel byte stream has
/// no message boundaries). Returns:
///
/// - `Ok(Some(payload))` — one whole datagram (possibly empty) was decoded; any
///   trailing bytes that began the next frame stay in `buf` for the next call.
/// - `Ok(None)` — the tunnel reached EOF. This covers BOTH a clean half-close
///   between frames AND an EOF in the middle of a frame: a partial datagram is
///   never emitted (returning truncated bytes would corrupt the datagram).
/// - `Err(_)` — a transport read error.
///
/// The buffer is drained by exactly one frame per successful `Some` return, so a
/// caller that received whole back-to-back frames in one underlying read drains
/// them one call at a time without another syscall (the inner reads short-circuit
/// on the buffered bytes).
pub async fn read_datagram<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
) -> std::io::Result<Option<Bytes>> {
    loop {
        // 1. Do we already have a full frame buffered? Parse and return it
        //    WITHOUT touching the transport — back-to-back frames from one read
        //    drain one call at a time.
        if let Some(payload) = pop_framed_datagram(buf) {
            return Ok(Some(payload));
        }

        // 2. Need more bytes. Read another chunk from the transport.
        //    `read_buf` appends to `buf` and grows it as needed.
        let n = reader.read_buf(buf).await?;
        if n == 0 {
            // EOF. If `buf` still holds bytes they are an incomplete frame at
            // session end — never emit a partial datagram.
            return Ok(None);
        }
    }
}

/// Fill/write rounds one [`FrameForwarder::poll_forward`] call runs before it
/// yields to the runtime. The mesh tunnels consume no tokio cooperative budget,
/// so without a bound a stream that is always ready would starve the opposite
/// direction and the relay's timers.
const FORWARD_MAX_ROUNDS: usize = 8;

/// How one [`FrameForwarder`] direction ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardEnd {
    /// The reader reached EOF and everything read before it was written. An EOF
    /// inside a frame counts too, as in [`read_datagram`]: the far decoder drops
    /// the partial datagram.
    ReaderClosed,
    /// Reading failed. Everything read before the error was written first.
    ReadFailed(ErrorKind),
    /// Writing failed.
    WriteFailed(ErrorKind),
}

/// Payload bytes of the COMPLETE datagrams in a framed byte stream that is fed
/// to it in arbitrary slices. A frame cut short is not counted, matching
/// [`read_datagram`], which never emits a partial datagram.
#[derive(Debug, Default)]
struct FramePayloadCounter {
    /// First byte of a length prefix split across two slices.
    prefix_high: Option<u8>,
    /// Payload length of the frame being consumed.
    frame_len: usize,
    /// Payload bytes of that frame still to come.
    remaining: usize,
    payload_bytes: u64,
}

impl FramePayloadCounter {
    fn observe(&mut self, mut wire: &[u8]) {
        while let Some((&first, rest)) = wire.split_first() {
            if self.remaining > 0 {
                let take = self.remaining.min(wire.len());
                self.remaining -= take;
                if self.remaining == 0 {
                    self.payload_bytes += self.frame_len as u64;
                }
                wire = &wire[take..];
            } else if let Some(high) = self.prefix_high.take() {
                self.frame_len = usize::from(u16::from_be_bytes([high, first]));
                self.remaining = self.frame_len;
                wire = rest;
            } else {
                self.prefix_high = Some(first);
                wire = rest;
            }
        }
    }
}

/// One direction of a relay between two tunnels that both carry framed
/// datagrams (issue #8087).
///
/// The framed bytes pass through unchanged, so a datagram is never decoded,
/// copied out, or allocated: the direction owns ONE fixed buffer of
/// [`MAX_BATCH_WIRE_BYTES`] for its whole life and takes no lock. A frame larger
/// than the buffer simply crosses it in pieces, because the tunnel is a byte
/// stream and only the far decoder needs whole frames.
///
/// Everything ALREADY readable is gathered before the write, so a burst of small
/// datagrams leaves as one HTTP/2 DATA frame instead of one per datagram and
/// stays under the peer's small-DATA-frame budget (see
/// [`MAX_BATCH_WIRE_BYTES`]). Nothing waits for more: an isolated datagram is
/// written at once.
///
/// The writer is never flushed. Both mesh tunnels hand accepted bytes to a
/// connection driver that sends them on its own, exactly as [`FrameBatch`]
/// relies on.
pub struct FrameForwarder {
    buf: Box<[u8]>,
    /// `buf[start..end]` was read and is not written yet.
    start: usize,
    end: usize,
    /// How the reader ended, held back until the bytes before it are written.
    reader_end: Option<ForwardEnd>,
    /// Since when the pending write has made no progress.
    write_blocked_since_ms: Option<u64>,
    counter: FramePayloadCounter,
}

impl FrameForwarder {
    pub fn new() -> Self {
        Self {
            buf: vec![0; MAX_BATCH_WIRE_BYTES].into_boxed_slice(),
            start: 0,
            end: 0,
            reader_end: None,
            write_blocked_since_ms: None,
            counter: FramePayloadCounter::default(),
        }
    }

    /// Payload bytes (excluding length prefixes) of the datagrams the writer
    /// accepted in full.
    pub fn payload_bytes(&self) -> u64 {
        self.counter.payload_bytes
    }

    /// How long the pending write has made no progress at `now_ms`
    /// (`socket_opts::monotonic_now_ms`), or `None` when no write is blocked.
    pub fn write_blocked_ms(&self, now_ms: u64) -> Option<u64> {
        self.write_blocked_since_ms
            .map(|since| now_ms.saturating_sub(since))
    }

    /// Move framed bytes from `reader` to `writer` until the direction ends or
    /// has to wait. `last_activity_ms` is stamped when bytes arrive, so two
    /// directions can share one idle clock.
    pub fn poll_forward<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
        last_activity_ms: &mut u64,
    ) -> Poll<ForwardEnd>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        for _ in 0..FORWARD_MAX_ROUNDS {
            let mut reader_pending = false;
            let filled = self.end;
            while self.reader_end.is_none() && self.end < self.buf.len() {
                let mut dst = ReadBuf::new(&mut self.buf[self.end..]);
                match Pin::new(&mut *reader).poll_read(cx, &mut dst) {
                    Poll::Ready(Ok(())) => {
                        let read = dst.filled().len();
                        if read == 0 {
                            self.reader_end = Some(ForwardEnd::ReaderClosed);
                        }
                        self.end += read;
                    }
                    Poll::Ready(Err(e)) => {
                        self.reader_end = Some(ForwardEnd::ReadFailed(e.kind()));
                    }
                    Poll::Pending => {
                        reader_pending = true;
                        break;
                    }
                }
            }
            if self.end > filled {
                *last_activity_ms = crate::socket_opts::monotonic_now_ms();
            }

            while self.start < self.end {
                let pending = &self.buf[self.start..self.end];
                match Pin::new(&mut *writer).poll_write(cx, pending) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(ForwardEnd::WriteFailed(ErrorKind::WriteZero));
                    }
                    Poll::Ready(Ok(written)) => {
                        let written = written.min(pending.len());
                        self.counter.observe(&pending[..written]);
                        self.start += written;
                        self.write_blocked_since_ms = None;
                    }
                    Poll::Ready(Err(e)) => {
                        return Poll::Ready(ForwardEnd::WriteFailed(e.kind()));
                    }
                    Poll::Pending => {
                        if self.write_blocked_since_ms.is_none() {
                            self.write_blocked_since_ms =
                                Some(crate::socket_opts::monotonic_now_ms());
                        }
                        return Poll::Pending;
                    }
                }
            }
            self.start = 0;
            self.end = 0;

            if let Some(end) = self.reader_end {
                return Poll::Ready(end);
            }
            if reader_pending {
                // `poll_read` registered this task's waker.
                return Poll::Pending;
            }
        }
        // Still ready on both sides: yield, and come straight back.
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl Default for FrameForwarder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    /// Encode a sequence of datagrams into one contiguous buffer (the wire form
    /// a batched writer would produce).
    fn encode_all(datagrams: &[&[u8]]) -> BytesMut {
        let mut out = BytesMut::new();
        for d in datagrams {
            encode_datagram(&mut out, d).expect("encode");
        }
        out
    }

    /// Drain every frame from `wire` through `read_datagram`, feeding the bytes
    /// in `chunk_size`-byte slices through an in-memory async pipe to exercise
    /// arbitrary read fragmentation (1 byte at a time, split header, etc.).
    async fn decode_all_chunked(wire: &[u8], chunk_size: usize) -> Vec<Bytes> {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let wire = wire.to_vec();
        let writer = tokio::spawn(async move {
            for chunk in wire.chunks(chunk_size.max(1)) {
                client.write_all(chunk).await.expect("write chunk");
                // Flush each chunk so the reader observes the fragmentation.
                client.flush().await.expect("flush");
            }
            // Drop `client` → EOF on `server`.
        });

        let mut out = Vec::new();
        let mut buf = BytesMut::new();
        while let Some(dg) = read_datagram(&mut server, &mut buf)
            .await
            .expect("read_datagram")
        {
            out.push(dg);
        }
        writer.await.expect("writer task");
        out
    }

    #[tokio::test]
    async fn round_trip_single_datagram() {
        let wire = encode_all(&[b"hello world"]);
        let out = decode_all_chunked(&wire, usize::MAX).await;
        assert_eq!(out.len(), 1);
        assert_eq!(&out[0][..], b"hello world");
    }

    #[tokio::test]
    async fn round_trip_back_to_back_datagrams_one_read() {
        // Three frames delivered in a SINGLE underlying read must decode as
        // three distinct datagrams, one per `read_datagram` call.
        let wire = encode_all(&[b"one", b"two", b"three"]);
        let out = decode_all_chunked(&wire, usize::MAX).await;
        let got: Vec<&[u8]> = out.iter().map(|b| &b[..]).collect();
        assert_eq!(got, vec![&b"one"[..], &b"two"[..], &b"three"[..]]);
    }

    #[tokio::test]
    async fn round_trip_one_byte_at_a_time() {
        // Feeding the wire one byte per read exercises partial-prefix and
        // partial-payload accumulation across many calls.
        let wire = encode_all(&[b"abc", b"defgh", b"i"]);
        let out = decode_all_chunked(&wire, 1).await;
        let got: Vec<&[u8]> = out.iter().map(|b| &b[..]).collect();
        assert_eq!(got, vec![&b"abc"[..], &b"defgh"[..], &b"i"[..]]);
    }

    #[tokio::test]
    async fn split_header_across_reads() {
        // A 2-byte chunk size splits exactly on/around frame boundaries; in
        // particular the length prefix of the second frame straddles a read.
        let wire = encode_all(&[b"xy", b"zzzz"]);
        let out = decode_all_chunked(&wire, 2).await;
        let got: Vec<&[u8]> = out.iter().map(|b| &b[..]).collect();
        assert_eq!(got, vec![&b"xy"[..], &b"zzzz"[..]]);
    }

    #[tokio::test]
    async fn max_size_datagram_round_trips() {
        let big = vec![0xABu8; MAX_FRAME_PAYLOAD];
        let wire = encode_all(&[&big]);
        // Chunk it so the 65535-byte payload spans many reads.
        let out = decode_all_chunked(&wire, 4096).await;
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].len(), MAX_FRAME_PAYLOAD);
        assert_eq!(&out[0][..], &big[..]);
    }

    #[tokio::test]
    async fn dtls_handshake_datagram_round_trips_opaque() {
        // F3 §3.3 Stage 5 — DTLS passthrough: the mesh relays DTLS over the UDP
        // datagram tunnel OPAQUELY. It never terminates or inspects DTLS — no
        // ClientHello/SNI parse (unlike the standalone `passthrough` DTLS proxy);
        // the inner DTLS rides the secured outer mesh hop (HBONE/mesh-mTLS)
        // untouched. A DTLS 1.2 ClientHello record (content_type=22 handshake,
        // version 0xFEFD, epoch/seq, length, handshake bytes) must therefore
        // round-trip through the framing codec BYTE-FOR-BYTE — proving the relay is
        // content-agnostic and needs no DTLS-specific handling.
        let dtls_client_hello: &[u8] = &[
            0x16, // content type: handshake (22)
            0xFE, 0xFD, // DTLS 1.2 (0xFEFD)
            0x00, 0x00, // epoch 0
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // record sequence number
            0x00, 0x0C, // record length
            0x01, // handshake type: client_hello (1)
            0xFE, 0xFD, 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, 0xFF,
        ];
        // Interleave a second opaque datagram to confirm no cross-frame bleed.
        let wire = encode_all(&[dtls_client_hello, b"app-data"]);
        let out = decode_all_chunked(&wire, 3).await;
        assert_eq!(out.len(), 2);
        assert_eq!(
            &out[0][..],
            dtls_client_hello,
            "a DTLS handshake datagram must relay byte-for-byte (opaque passthrough)"
        );
        assert_eq!(&out[1][..], b"app-data");
    }

    #[tokio::test]
    async fn zero_length_datagram_is_preserved() {
        // A 0-length datagram is UDP-legal and must round-trip as an empty
        // datagram, not be dropped or merged with a neighbor.
        let wire = encode_all(&[b"", b"after-empty", b""]);
        let out = decode_all_chunked(&wire, 1).await;
        assert_eq!(out.len(), 3);
        assert!(out[0].is_empty());
        assert_eq!(&out[1][..], b"after-empty");
        assert!(out[2].is_empty());
    }

    #[tokio::test]
    async fn eof_mid_frame_returns_none_without_partial() {
        // Claim a 10-byte payload but only deliver 4 bytes, then EOF. The
        // decoder must return None (session end) — never a truncated datagram.
        let mut wire = BytesMut::new();
        wire.put_u16(10);
        wire.put_slice(b"four"); // only 4 of the claimed 10 payload bytes
        let out = decode_all_chunked(&wire, 1).await;
        assert!(out.is_empty(), "partial frame must not be emitted");
    }

    #[tokio::test]
    async fn eof_mid_length_prefix_returns_none() {
        // Only the first byte of a 2-byte length prefix arrives, then EOF.
        let wire = [0x00u8]; // half a length prefix
        let out = decode_all_chunked(&wire, 1).await;
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn clean_eof_between_frames_returns_none() {
        // A whole frame followed by a clean half-close: the frame decodes, then
        // the next call returns None.
        let wire = encode_all(&[b"only"]);
        let (mut client, mut server) = tokio::io::duplex(1024);
        client.write_all(&wire).await.unwrap();
        client.flush().await.unwrap();
        drop(client);
        let mut buf = BytesMut::new();
        let first = read_datagram(&mut server, &mut buf).await.unwrap();
        assert_eq!(first.as_deref(), Some(&b"only"[..]));
        let second = read_datagram(&mut server, &mut buf).await.unwrap();
        assert!(second.is_none());
    }

    #[test]
    fn encode_rejects_oversize_payload() {
        let mut out = BytesMut::new();
        let too_big = vec![0u8; MAX_FRAME_PAYLOAD + 1];
        let err = encode_datagram(&mut out, &too_big).expect_err("must reject");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(out.is_empty(), "nothing should be written on error");
    }

    #[test]
    fn encode_zero_length_writes_bare_prefix() {
        let mut out = BytesMut::new();
        encode_datagram(&mut out, b"").expect("encode empty");
        assert_eq!(&out[..], &[0x00, 0x00]);
    }
}
