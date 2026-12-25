//! The HTTP/3 frontend's response relays hold a lone chunk as delivered and
//! allocate an aggregation region only for a real merge (issue #8286).
//!
//! Allocation counts come from the thread-local counting allocator that
//! `response_coalescing_allocation_tests` installs for this binary.

use bytes::Bytes;
use ferrum_edge::http3::response_buffer::H3ResponseBuffer;

use super::response_coalescing_allocation_tests::measure;

const CAPACITY: usize = 32_768;

#[test]
fn an_empty_response_allocates_nothing() {
    for capacity in [CAPACITY, 1_048_576] {
        let ((count, bytes), buffer) = measure(|| {
            let mut buffer = H3ResponseBuffer::new(capacity);
            buffer.push(Bytes::new());
            buffer
        });

        assert_eq!((count, bytes), (0, 0), "capacity {capacity}");
        assert!(buffer.is_empty());
        assert_eq!(buffer.len(), 0);
    }
}

#[test]
fn chunks_flushed_one_at_a_time_reuse_the_backend_storage() {
    let chunks: Vec<Bytes> = (0..16u8).map(|i| Bytes::from(vec![i; 64])).collect();
    let expected = chunks.clone();
    let mut sent = Vec::with_capacity(chunks.len());

    let ((count, bytes), ()) = measure(|| {
        let mut buffer = H3ResponseBuffer::new(CAPACITY);
        for chunk in chunks {
            buffer.push(chunk);
            assert_eq!(buffer.len(), 64);
            sent.push(buffer.take());
            assert!(buffer.is_empty());
        }
    });

    assert_eq!((count, bytes), (0, 0));
    assert_eq!(sent, expected);
    for (sent, chunk) in sent.iter().zip(&expected) {
        assert_eq!(sent.as_ptr(), chunk.as_ptr(), "the payload was copied");
    }
}

#[test]
fn a_merge_allocates_one_region_and_keeps_byte_order() {
    let mut buffer = H3ResponseBuffer::new(CAPACITY);
    let ((count, bytes), frame) = measure(|| {
        buffer.push(Bytes::from_static(b"one "));
        buffer.push(Bytes::new());
        buffer.push(Bytes::from_static(b"two "));
        buffer.push(Bytes::from_static(b"three"));
        assert_eq!(buffer.len(), 13);
        buffer.take()
    });

    assert_eq!(frame, Bytes::from_static(b"one two three"));
    assert!(buffer.is_empty());
    // The region, and at most the shared header `split` promotes it to.
    assert!((1..=2).contains(&count), "{count} allocations");
    assert!((CAPACITY..CAPACITY + 256).contains(&bytes), "{bytes} bytes");
}

#[test]
fn a_merge_larger_than_the_capacity_is_reserved_once() {
    let mut buffer = H3ResponseBuffer::new(1_024);
    let (first, second) = (Bytes::from(vec![1; 1_000]), Bytes::from(vec![2; 9_000]));
    let ((count, _), ()) = measure(|| {
        buffer.push(first);
        buffer.push(second);
    });

    assert_eq!(count, 1);
    let frame = buffer.take();
    assert_eq!(frame.len(), 10_000);
    assert!(frame[..1_000].iter().all(|byte| *byte == 1));
    assert!(frame[1_000..].iter().all(|byte| *byte == 2));
}

#[test]
fn later_merges_reuse_the_region() {
    let mut buffer = H3ResponseBuffer::new(4_096);
    let half = Bytes::from(vec![7; 2_048]);
    let mut merge = |chunk: &Bytes| {
        buffer.push(chunk.clone());
        buffer.push(chunk.clone());
        buffer.take()
    };

    // Fills the region, so the next merge fits only by reclaiming it.
    drop(merge(&half));
    for round in 0..4 {
        let ((count, _), frame) = measure(|| merge(&half));
        assert_eq!(frame.len(), 4_096);
        assert_eq!(count, 0, "round {round}");
    }

    // A frame the transport still holds is never overwritten.
    let held = merge(&half);
    let next = merge(&Bytes::from(vec![9; 2_048]));
    assert!(held.iter().all(|byte| *byte == 7));
    assert!(next.iter().all(|byte| *byte == 9));
}

#[test]
fn clear_drops_single_and_merged_bytes() {
    let mut buffer = H3ResponseBuffer::new(CAPACITY);
    buffer.push(Bytes::from_static(b"unauthorized"));
    buffer.clear();
    assert!(buffer.is_empty());
    assert!(buffer.take().is_empty());

    buffer.push(Bytes::from_static(b"cut "));
    buffer.push(Bytes::from_static(b"tail"));
    buffer.clear();
    assert!(buffer.is_empty());
    assert!(buffer.take().is_empty());

    buffer.push(Bytes::from_static(b"fresh"));
    assert_eq!(buffer.take(), Bytes::from_static(b"fresh"));
}

/// Every H3 frontend response relay, native and bridged, uses the lazy buffer.
#[test]
fn every_h3_frontend_relay_uses_the_lazy_buffer() {
    for (name, src, relays) in [
        ("server.rs", include_str!("../../../src/http3/server.rs"), 3),
        (
            "cross_protocol.rs",
            include_str!("../../../src/http3/cross_protocol.rs"),
            2,
        ),
    ] {
        let declared = src.matches("let mut coalesce_buf = ").count();
        let lazy = src
            .matches("let mut coalesce_buf = H3ResponseBuffer::new(")
            .count();
        assert_eq!((declared, lazy), (relays, relays), "{name}");
    }
}
