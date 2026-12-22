//! Batched framed-datagram tunnel writes on the mesh UDP path (issue #5048):
//! `FrameBatch` bounds, FIFO drain of already-queued datagrams, byte-reservation
//! release, exact partial-write accounting, and the write deadline. Also the
//! `FrameForwarder` that moves the same framing between two tunnels (issue
//! #8087).

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use ferrum_edge::proxy::mesh_udp_capture::{QueueDrain, drain_queued_datagrams};
use ferrum_edge::proxy::mesh_udp_frame::{
    BatchWriteFailureKind, ForwardEnd, FrameBatch, FrameForwarder, MAX_BATCH_BUFFER_BYTES,
    MAX_BATCH_DATAGRAMS, MAX_BATCH_WIRE_BYTES, MAX_FRAME_PAYLOAD, encode_datagram, read_datagram,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Decode every whole frame in `wire` (no I/O) and return the payloads.
fn decode_all(wire: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = wire;
    while rest.len() >= 2 {
        let len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        assert!(rest.len() >= 2 + len, "truncated frame in batch");
        out.push(rest[2..2 + len].to_vec());
        rest = &rest[2 + len..];
    }
    assert!(rest.is_empty(), "trailing partial bytes in batch");
    out
}

/// Sink that accepts writes in `chunk` byte slices, fails after `fail_after`
/// accepted bytes (`None` = never), and can be told to stall (return Pending
/// forever) once `stall_after` bytes were accepted.
struct ScriptedSink {
    written: Vec<u8>,
    /// Accepted `poll_write` calls.
    writes: usize,
    chunk: usize,
    fail_after: Option<usize>,
    stall_after: Option<usize>,
}

impl ScriptedSink {
    fn new(chunk: usize) -> Self {
        Self {
            written: Vec::new(),
            writes: 0,
            chunk,
            fail_after: None,
            stall_after: None,
        }
    }
}

impl AsyncWrite for ScriptedSink {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let done = self.written.len();
        if let Some(limit) = self.stall_after
            && done >= limit
        {
            return Poll::Pending;
        }
        if let Some(limit) = self.fail_after
            && done >= limit
        {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "scripted failure",
            )));
        }
        let mut n = buf.len().min(self.chunk);
        if let Some(limit) = self.fail_after {
            n = n.min(limit - done);
        }
        if let Some(limit) = self.stall_after {
            n = n.min(limit - done);
        }
        self.written.extend_from_slice(&buf[..n]);
        self.writes += 1;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn frame_batch_first_datagram_always_joins_even_when_oversize_for_the_bound() {
    let mut batch = FrameBatch::new();
    assert!(batch.is_empty());
    let big = vec![0xAB; MAX_FRAME_PAYLOAD];
    assert!(batch.accepts(big.len()));
    batch.push(&big).expect("max datagram");
    assert_eq!(batch.len(), 1);
    assert_eq!(batch.wire_bytes(), 2 + MAX_FRAME_PAYLOAD);
    assert_eq!(batch.payload_bytes(), MAX_FRAME_PAYLOAD);
    // Now over the wire bound: nothing further joins, not even an empty one.
    assert!(!batch.accepts(0));
}

#[test]
fn frame_batch_respects_wire_byte_bound_exactly() {
    let mut batch = FrameBatch::new();
    let payload = vec![1u8; 1022]; // 1024 wire bytes per datagram
    let per_batch = MAX_BATCH_WIRE_BYTES / 1024;
    for _ in 0..per_batch {
        assert!(batch.accepts(payload.len()));
        batch.push(&payload).expect("push");
    }
    assert_eq!(batch.wire_bytes(), MAX_BATCH_WIRE_BYTES);
    assert!(!batch.accepts(0), "a full batch admits nothing more");
    // One byte less than full admits a zero-length datagram (2 wire bytes)
    // only if it fits exactly.
    let mut batch = FrameBatch::new();
    batch
        .push(&vec![0u8; MAX_BATCH_WIRE_BYTES - 4])
        .expect("push");
    assert!(batch.accepts(0));
    assert!(!batch.accepts(1));
}

/// Issue #7191: the batch buffer is reserved for the largest wire size a batch
/// can actually reach — one maximal first datagram, or following datagrams up
/// to the wire bound — not their sum (~16 KiB of never-used capacity per
/// captured UDP session).
#[test]
fn frame_batch_buffer_reservation_is_the_largest_reachable_wire_size() {
    // Shape 1: one maximal datagram; nothing joins it afterwards.
    let mut single = FrameBatch::new();
    single
        .push(&vec![0u8; MAX_FRAME_PAYLOAD])
        .expect("max datagram");
    assert!(!single.accepts(0));
    // Shape 2: a batch filled to the wire bound with small datagrams.
    let mut full = FrameBatch::new();
    let payload = vec![1u8; 1022];
    while full.accepts(payload.len()) {
        full.push(&payload).expect("push");
    }
    let reachable = single.wire_bytes().max(full.wire_bytes());
    assert_eq!(MAX_BATCH_BUFFER_BYTES, reachable);
}

#[test]
fn frame_batch_respects_datagram_count_bound() {
    let mut batch = FrameBatch::new();
    for _ in 0..MAX_BATCH_DATAGRAMS {
        assert!(batch.accepts(0));
        batch.push(b"").expect("push");
    }
    assert_eq!(batch.len(), MAX_BATCH_DATAGRAMS);
    assert!(!batch.accepts(0));
    assert_eq!(batch.wire_bytes(), 2 * MAX_BATCH_DATAGRAMS);
}

#[test]
fn frame_batch_rejects_oversize_push_and_stays_unchanged() {
    let mut batch = FrameBatch::new();
    batch.push(b"ok").expect("push");
    let err = batch
        .push(&vec![0u8; MAX_FRAME_PAYLOAD + 1])
        .expect_err("oversize");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(batch.len(), 1);
    assert_eq!(batch.wire_bytes(), 4);
    assert_eq!(batch.payload_bytes(), 2);
}

#[tokio::test]
async fn frame_batch_write_is_decodable_across_arbitrary_fragmentation() {
    let mut batch = FrameBatch::new();
    let datagrams: Vec<Vec<u8>> = vec![
        b"one".to_vec(),
        Vec::new(),
        vec![7u8; 300],
        b"four".to_vec(),
        Vec::new(),
    ];
    for d in &datagrams {
        batch.push(d).expect("push");
    }
    for chunk in [1usize, 2, 3, 7, 64, usize::MAX] {
        let mut sink = ScriptedSink::new(chunk);
        batch
            .write_to(&mut sink, Duration::from_secs(5))
            .await
            .expect("write");
        assert_eq!(decode_all(&sink.written), datagrams);
        // And the production decoder recovers the same boundaries.
        let mut reader = &sink.written[..];
        let mut buf = BytesMut::new();
        let mut decoded = Vec::new();
        while let Some(p) = read_datagram(&mut reader, &mut buf).await.expect("decode") {
            decoded.push(p.to_vec());
        }
        assert_eq!(decoded, datagrams);
    }
}

#[tokio::test]
async fn frame_batch_partial_write_reports_exact_committed_prefix() {
    let mut batch = FrameBatch::new();
    batch.push(&[1u8; 10]).expect("push"); // wire 0..12
    batch.push(&[2u8; 20]).expect("push"); // wire 12..34
    batch.push(&[3u8; 30]).expect("push"); // wire 34..66
    // Fail after 40 accepted bytes: datagrams 1 and 2 are whole, datagram 3
    // was split (6 of its 32 wire bytes) and must NOT count as committed.
    let mut sink = ScriptedSink::new(7);
    sink.fail_after = Some(40);
    let failure = batch
        .write_to(&mut sink, Duration::from_secs(5))
        .await
        .expect_err("scripted failure");
    assert_eq!(failure.committed_datagrams, 2);
    assert_eq!(failure.committed_payload_bytes, 30);
    assert!(matches!(failure.kind, BatchWriteFailureKind::Io(_)));
    assert_eq!(sink.written.len(), 40);

    // Failing before the first datagram completes commits nothing.
    let mut sink = ScriptedSink::new(5);
    sink.fail_after = Some(11);
    let failure = batch
        .write_to(&mut sink, Duration::from_secs(5))
        .await
        .expect_err("scripted failure");
    assert_eq!(failure.committed_datagrams, 0);
    assert_eq!(failure.committed_payload_bytes, 0);

    // Failing exactly on a boundary commits everything up to it.
    let mut sink = ScriptedSink::new(usize::MAX);
    sink.fail_after = Some(34);
    let failure = batch
        .write_to(&mut sink, Duration::from_secs(5))
        .await
        .expect_err("scripted failure");
    assert_eq!(failure.committed_datagrams, 2);
    assert_eq!(failure.committed_payload_bytes, 30);
}

#[tokio::test]
async fn frame_batch_zero_length_write_is_a_failure_not_a_spin() {
    let mut batch = FrameBatch::new();
    batch.push(b"x").expect("push");
    let mut sink = ScriptedSink::new(0);
    let failure = batch
        .write_to(&mut sink, Duration::from_secs(5))
        .await
        .expect_err("zero write");
    assert_eq!(failure.committed_datagrams, 0);
    match failure.kind {
        BatchWriteFailureKind::Io(e) => assert_eq!(e.kind(), std::io::ErrorKind::WriteZero),
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn frame_batch_stalled_write_hits_deadline_with_committed_prefix() {
    let mut batch = FrameBatch::new();
    batch.push(&[1u8; 10]).expect("push"); // wire 0..12
    batch.push(&[2u8; 10]).expect("push"); // wire 12..24
    let mut sink = ScriptedSink::new(usize::MAX);
    sink.stall_after = Some(12);
    let failure = batch
        .write_to(&mut sink, Duration::from_secs(30))
        .await
        .expect_err("stall");
    assert!(matches!(failure.kind, BatchWriteFailureKind::Stalled));
    assert_eq!(failure.committed_datagrams, 1);
    assert_eq!(failure.committed_payload_bytes, 10);
}

#[tokio::test]
async fn frame_batch_clear_retains_nothing_but_capacity() {
    let mut batch = FrameBatch::new();
    batch.push(b"abc").expect("push");
    batch.clear();
    assert!(batch.is_empty());
    assert_eq!(batch.len(), 0);
    assert_eq!(batch.wire_bytes(), 0);
    assert_eq!(batch.payload_bytes(), 0);
    batch.push(b"z").expect("push");
    let mut sink = ScriptedSink::new(usize::MAX);
    batch
        .write_to(&mut sink, Duration::from_secs(1))
        .await
        .expect("write");
    assert_eq!(decode_all(&sink.written), vec![b"z".to_vec()]);
}

#[tokio::test]
async fn drain_takes_only_already_queued_datagrams_in_fifo_order() {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(64);
    let queued = Arc::new(AtomicUsize::new(0));
    let payloads: Vec<Bytes> = (0u8..5)
        .map(|i| Bytes::from(vec![i; 10 + i as usize]))
        .collect();
    for p in &payloads {
        queued.fetch_add(p.len(), Ordering::Relaxed);
        tx.send(p.clone()).await.expect("send");
    }
    let first = rx.recv().await.expect("first");
    queued.fetch_sub(first.len(), Ordering::Relaxed);

    let mut batch = FrameBatch::new();
    let mut held = None;
    let outcome = drain_queued_datagrams(&mut rx, first, &mut batch, &mut held, &queued);
    assert_eq!(outcome, QueueDrain::Idle);
    assert!(held.is_none());
    assert_eq!(batch.len(), 5);
    assert_eq!(
        queued.load(Ordering::Relaxed),
        0,
        "every dequeued reservation released"
    );

    let mut sink = ScriptedSink::new(usize::MAX);
    batch
        .write_to(&mut sink, Duration::from_secs(1))
        .await
        .expect("write");
    let expected: Vec<Vec<u8>> = payloads.iter().map(|p| p.to_vec()).collect();
    assert_eq!(decode_all(&sink.written), expected);
    // The producer is alive and the queue is empty: the drain did not block.
    assert!(rx.try_recv().is_err());
    drop(tx);
}

#[tokio::test]
async fn drain_holds_the_datagram_that_does_not_fit_and_keeps_fifo() {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(64);
    let queued = Arc::new(AtomicUsize::new(0));
    let big = Bytes::from(vec![9u8; MAX_BATCH_WIRE_BYTES - 100]);
    let overflow = Bytes::from(vec![8u8; 200]);
    let after = Bytes::from_static(b"after");
    for p in [&big, &overflow, &after] {
        queued.fetch_add(p.len(), Ordering::Relaxed);
        tx.send(p.clone()).await.expect("send");
    }
    let first = rx.recv().await.expect("first");
    queued.fetch_sub(first.len(), Ordering::Relaxed);

    let mut batch = FrameBatch::new();
    let mut held = None;
    let outcome = drain_queued_datagrams(&mut rx, first, &mut batch, &mut held, &queued);
    assert_eq!(outcome, QueueDrain::Idle);
    assert_eq!(batch.len(), 1, "the overflow datagram did not join");
    assert_eq!(held.as_deref(), Some(&overflow[..]));
    // The held datagram's reservation was released when it was dequeued.
    assert_eq!(queued.load(Ordering::Relaxed), after.len());

    // Next pass opens with the held datagram, then drains `after`: FIFO intact.
    let first = held.take().expect("held");
    let outcome = drain_queued_datagrams(&mut rx, first, &mut batch, &mut held, &queued);
    assert_eq!(outcome, QueueDrain::Idle);
    assert!(held.is_none());
    assert_eq!(batch.len(), 2);
    assert_eq!(queued.load(Ordering::Relaxed), 0);
    let mut sink = ScriptedSink::new(usize::MAX);
    batch
        .write_to(&mut sink, Duration::from_secs(1))
        .await
        .expect("write");
    assert_eq!(
        decode_all(&sink.written),
        vec![overflow.to_vec(), after.to_vec()]
    );
    drop(tx);
}

#[tokio::test]
async fn drain_reports_disconnect_after_taking_the_remaining_datagrams() {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(64);
    let queued = Arc::new(AtomicUsize::new(0));
    for p in [b"a".as_slice(), b"b", b"c"] {
        queued.fetch_add(p.len(), Ordering::Relaxed);
        tx.send(Bytes::copy_from_slice(p)).await.expect("send");
    }
    drop(tx);
    let first = rx.recv().await.expect("first");
    queued.fetch_sub(first.len(), Ordering::Relaxed);

    let mut batch = FrameBatch::new();
    let mut held = None;
    let outcome = drain_queued_datagrams(&mut rx, first, &mut batch, &mut held, &queued);
    assert_eq!(outcome, QueueDrain::Disconnected);
    assert_eq!(
        batch.len(),
        3,
        "queued datagrams are still flushed on shutdown"
    );
    assert_eq!(queued.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn drain_keeps_zero_length_datagrams_distinct() {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(64);
    let queued = Arc::new(AtomicUsize::new(0));
    for p in [Bytes::new(), Bytes::from_static(b"x"), Bytes::new()] {
        tx.send(p).await.expect("send");
    }
    let first = rx.recv().await.expect("first");
    let mut batch = FrameBatch::new();
    let mut held = None;
    drain_queued_datagrams(&mut rx, first, &mut batch, &mut held, &queued);
    assert_eq!(batch.len(), 3);
    let mut sink = ScriptedSink::new(usize::MAX);
    batch
        .write_to(&mut sink, Duration::from_secs(1))
        .await
        .expect("write");
    assert_eq!(
        decode_all(&sink.written),
        vec![Vec::new(), b"x".to_vec(), Vec::new()]
    );
    drop(tx);
}

// ── FrameForwarder (issue #8087) ───────────────────────────────────────────

/// How a [`ScriptedSource`] behaves once its bytes are used up.
#[derive(Clone, Copy)]
enum SourceEnd {
    Eof,
    Error(std::io::ErrorKind),
    /// Nothing more is readable yet.
    Pending,
}

/// Source that yields `wire` in `chunk` byte reads, then ends as told.
struct ScriptedSource {
    wire: Vec<u8>,
    read: usize,
    chunk: usize,
    end: SourceEnd,
}

impl AsyncRead for ScriptedSource {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let left = self.wire.len() - self.read;
        if left == 0 {
            return match self.end {
                SourceEnd::Eof => Poll::Ready(Ok(())),
                SourceEnd::Error(kind) => Poll::Ready(Err(kind.into())),
                SourceEnd::Pending => Poll::Pending,
            };
        }
        let n = left.min(self.chunk).min(buf.remaining());
        let start = self.read;
        buf.put_slice(&self.wire[start..start + n]);
        self.read += n;
        Poll::Ready(Ok(()))
    }
}

fn framed(datagrams: &[Vec<u8>]) -> Vec<u8> {
    let mut wire = BytesMut::new();
    for datagram in datagrams {
        encode_datagram(&mut wire, datagram).expect("encode");
    }
    wire.to_vec()
}

fn source(wire: Vec<u8>, chunk: usize, end: SourceEnd) -> ScriptedSource {
    ScriptedSource {
        wire,
        read: 0,
        chunk,
        end,
    }
}

/// One `poll_forward` call with an inert waker.
fn poll_forward_once(
    forwarder: &mut FrameForwarder,
    source: &mut ScriptedSource,
    sink: &mut ScriptedSink,
    last_activity_ms: &mut u64,
) -> Poll<ForwardEnd> {
    let mut cx = Context::from_waker(std::task::Waker::noop());
    forwarder.poll_forward(&mut cx, source, sink, last_activity_ms)
}

/// Poll until the direction ends. Bounded: every script here ends.
fn forward_to_end(
    forwarder: &mut FrameForwarder,
    source: &mut ScriptedSource,
    sink: &mut ScriptedSink,
) -> ForwardEnd {
    let mut last_activity_ms = 0;
    for _ in 0..100_000 {
        if let Poll::Ready(end) = poll_forward_once(forwarder, source, sink, &mut last_activity_ms)
        {
            return end;
        }
    }
    panic!("the forwarder never ended");
}

#[test]
fn frame_forwarder_passes_frames_through_and_counts_only_payload() {
    // The maximal datagram is larger than the forwarder's buffer, so it crosses
    // in pieces.
    let datagrams = vec![
        b"one".to_vec(),
        Vec::new(),
        vec![7u8; 300],
        vec![9u8; MAX_FRAME_PAYLOAD],
        b"last".to_vec(),
    ];
    let wire = framed(&datagrams);
    let payload: usize = datagrams.iter().map(Vec::len).sum();
    for read_chunk in [1usize, 2, 3, 7, 1024, usize::MAX] {
        for write_chunk in [1usize, 5, 1024, usize::MAX] {
            let mut forwarder = FrameForwarder::new();
            let mut source = source(wire.clone(), read_chunk, SourceEnd::Eof);
            let mut sink = ScriptedSink::new(write_chunk);
            let end = forward_to_end(&mut forwarder, &mut source, &mut sink);
            assert_eq!(end, ForwardEnd::ReaderClosed);
            assert_eq!(decode_all(&sink.written), datagrams);
            assert_eq!(forwarder.payload_bytes(), payload as u64);
        }
    }
}

/// Everything already readable leaves in one write, and an isolated datagram
/// does not wait for more.
#[test]
fn frame_forwarder_gathers_ready_datagrams_and_never_waits_for_more() {
    let datagrams: Vec<Vec<u8>> = (0..100u8).map(|n| vec![n; 20]).collect();
    let mut forwarder = FrameForwarder::new();
    let mut source = source(framed(&datagrams), 22, SourceEnd::Pending);
    let mut sink = ScriptedSink::new(usize::MAX);
    let mut last_activity_ms = 0;
    assert!(
        poll_forward_once(
            &mut forwarder,
            &mut source,
            &mut sink,
            &mut last_activity_ms
        )
        .is_pending()
    );
    assert_eq!(sink.writes, 1, "one write for the whole burst");
    assert_eq!(decode_all(&sink.written), datagrams);
    assert_eq!(forwarder.payload_bytes(), 2_000);
    assert_eq!(
        forwarder.write_blocked_ms(u64::MAX),
        None,
        "the forwarder waits for the reader, not for a write"
    );
}

#[test]
fn frame_forwarder_writes_what_it_read_before_reporting_a_read_error() {
    let datagrams = vec![b"kept".to_vec()];
    let mut forwarder = FrameForwarder::new();
    let mut source = source(
        framed(&datagrams),
        usize::MAX,
        SourceEnd::Error(std::io::ErrorKind::ConnectionReset),
    );
    let mut sink = ScriptedSink::new(3);
    let end = forward_to_end(&mut forwarder, &mut source, &mut sink);
    assert_eq!(
        end,
        ForwardEnd::ReadFailed(std::io::ErrorKind::ConnectionReset)
    );
    assert_eq!(decode_all(&sink.written), datagrams);
    assert_eq!(forwarder.payload_bytes(), 4);
}

/// A datagram the writer did not take in full is not counted, however the
/// direction ends.
#[test]
fn frame_forwarder_counts_only_datagrams_delivered_in_full() {
    let wire = framed(&[b"first".to_vec(), b"second".to_vec()]);

    let mut forwarder = FrameForwarder::new();
    let mut failing = ScriptedSink::new(usize::MAX);
    failing.fail_after = Some(9);
    let end = forward_to_end(
        &mut forwarder,
        &mut source(wire.clone(), usize::MAX, SourceEnd::Eof),
        &mut failing,
    );
    assert_eq!(end, ForwardEnd::WriteFailed(std::io::ErrorKind::BrokenPipe));
    assert_eq!(forwarder.payload_bytes(), 5);

    // The peer closes inside a frame: the partial frame is passed on, where the
    // far decoder drops it, and is not counted.
    let mut forwarder = FrameForwarder::new();
    let cut = wire[..wire.len() - 1].to_vec();
    let mut sink = ScriptedSink::new(usize::MAX);
    let end = forward_to_end(
        &mut forwarder,
        &mut source(cut.clone(), usize::MAX, SourceEnd::Eof),
        &mut sink,
    );
    assert_eq!(end, ForwardEnd::ReaderClosed);
    assert_eq!(sink.written, cut);
    assert_eq!(forwarder.payload_bytes(), 5);
}

/// The stall clock runs only while a write makes no progress, and a source that
/// keeps sending into the stall never grows the forwarder's one buffer.
#[test]
fn frame_forwarder_times_a_blocked_write_and_stays_bounded() {
    let wire = framed(&[vec![1u8; MAX_FRAME_PAYLOAD]]);
    let mut forwarder = FrameForwarder::new();
    let mut source = source(wire, 1024, SourceEnd::Eof);
    let mut sink = ScriptedSink::new(usize::MAX);
    sink.stall_after = Some(100);
    // The monotonic clock starts at its first reading, so zero is a valid stamp.
    let mut last_activity_ms = u64::MAX;
    assert_eq!(forwarder.write_blocked_ms(0), None);
    for _ in 0..50 {
        assert!(
            poll_forward_once(
                &mut forwarder,
                &mut source,
                &mut sink,
                &mut last_activity_ms
            )
            .is_pending()
        );
    }
    assert_ne!(
        last_activity_ms,
        u64::MAX,
        "arriving bytes refresh the idle clock"
    );
    let now = ferrum_edge::socket_opts::monotonic_now_ms();
    let blocked = forwarder
        .write_blocked_ms(now + 5_000)
        .expect("the write is blocked");
    assert!(blocked >= 5_000, "blocked for {blocked}ms");
    assert_eq!(
        source.read, MAX_BATCH_WIRE_BYTES,
        "backpressure: nothing past the one buffer is read"
    );

    // Progress stops the clock.
    sink.stall_after = None;
    assert_eq!(
        forward_to_end(&mut forwarder, &mut source, &mut sink),
        ForwardEnd::ReaderClosed
    );
    assert_eq!(forwarder.write_blocked_ms(now + 5_000), None);
    assert_eq!(forwarder.payload_bytes(), MAX_FRAME_PAYLOAD as u64);
}
