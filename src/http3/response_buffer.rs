//! Storage behind the HTTP/3 frontend's response coalescing window.
//!
//! The relay loops own the window itself: when a chunk bypasses it, the flush
//! threshold, and the flush timer. [`H3ResponseBuffer`] only holds the bytes
//! between flushes. Like the `ProxyBody` coalescer, it reserves nothing up front
//! and keeps a lone chunk as the backend delivered it, so a one-chunk response
//! is neither copied nor given an aggregation region (issue #8286).

use bytes::{Bytes, BytesMut};

/// Response DATA waiting for the coalescing window to flush.
///
/// At most one of `single` and `merged` holds bytes. After a flush, `merged`
/// keeps its region, which the next merge continues in, or reclaims once the
/// transport has released the earlier frames.
#[derive(Debug)]
pub struct H3ResponseBuffer {
    single: Bytes,
    merged: BytesMut,
    /// Capacity of the first region, or `0` once that region exists.
    first_capacity: usize,
}

impl H3ResponseBuffer {
    /// `capacity` is what the first merge reserves (or what that merge needs,
    /// when that is more).
    pub fn new(capacity: usize) -> Self {
        Self {
            single: Bytes::new(),
            merged: BytesMut::new(),
            first_capacity: capacity,
        }
    }

    pub fn len(&self) -> usize {
        self.single.len() + self.merged.len()
    }

    pub fn is_empty(&self) -> bool {
        self.single.is_empty() && self.merged.is_empty()
    }

    /// Append a chunk. An empty one changes nothing.
    pub fn push(&mut self, chunk: Bytes) {
        if chunk.is_empty() {
            return;
        }
        if self.is_empty() {
            self.single = chunk;
            return;
        }
        if !self.single.is_empty() {
            let first = std::mem::take(&mut self.single);
            let needed = first.len().saturating_add(chunk.len());
            let first_capacity = std::mem::take(&mut self.first_capacity);
            if first_capacity > 0 {
                self.merged = BytesMut::with_capacity(first_capacity.max(needed));
            } else {
                self.merged.reserve(needed);
            }
            self.merged.extend_from_slice(&first);
        }
        self.merged.extend_from_slice(&chunk);
    }

    /// Take everything held, as one frame.
    pub fn take(&mut self) -> Bytes {
        if self.single.is_empty() {
            self.merged.split().freeze()
        } else {
            std::mem::take(&mut self.single)
        }
    }

    /// Drop everything held.
    pub fn clear(&mut self) {
        self.single = Bytes::new();
        self.merged.clear();
    }
}
