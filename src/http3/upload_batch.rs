//! Coalesced request DATA for uploads streamed to a native HTTP/3 backend.
//!
//! QUIC hands the gateway a request body one packet at a time (about 1.4 KB).
//! Relaying each chunk on its own costs a DATA frame, two transport writes, and
//! a bounded wait per packet. [`H3UploadBatch`] joins the chunks the client has
//! **already** delivered into one write. It never waits for more, so a lone
//! chunk (one message of an interactive gRPC stream, for example) is sent at
//! once and uncopied.
//!
//! In every other respect a batch behaves like the separate sends it replaces:
//! [`H3SendingBatch`] counts, and restarts the write timeout for, each original
//! chunk as the backend accepts it.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use bytes::{Buf, Bytes, BytesMut};
use h3::error::StreamError;

use super::stream_util::H3RequestBodyLength;
use crate::plugins::mesh::prometheus_helpers::GrpcMessageTap;

/// Chunks are merged only up to this size. A chunk that is larger on its own
/// (an HTTP/1.1 or HTTP/2 client can produce one) is sent as it arrived. About
/// eleven full packets: by then the cost of a write is spread thin, and a larger
/// limit measured no faster.
pub const H3_UPLOAD_BATCH_MAX_BYTES: usize = 16 * 1024;

/// The most chunks merged into one batch. Only chunks smaller than 1 KiB on
/// average reach it, and it bounds how many reads one top-up makes for them.
pub const H3_UPLOAD_BATCH_MAX_CHUNKS: usize = 16;

/// Where each chunk of a batch ends within it. The first `len` ends are set.
#[derive(Clone, Copy, Debug)]
struct ChunkEnds {
    ends: [usize; H3_UPLOAD_BATCH_MAX_CHUNKS],
    len: usize,
}

impl ChunkEnds {
    fn new(first: usize) -> Self {
        let mut ends = [0; H3_UPLOAD_BATCH_MAX_CHUNKS];
        ends[0] = first;
        Self { ends, len: 1 }
    }

    fn is_full(&self) -> bool {
        self.len == H3_UPLOAD_BATCH_MAX_CHUNKS
    }

    fn push(&mut self, end: usize) {
        self.ends[self.len] = end;
        self.len += 1;
    }

    /// The end of the last chunk that lies within the first `accepted` bytes, or
    /// `0` when none does.
    fn completed(&self, accepted: usize) -> usize {
        let ends = &self.ends[..self.len];
        match ends.partition_point(|&end| end <= accepted) {
            0 => 0,
            completed => ends[completed - 1],
        }
    }
}

/// Request-body chunks that go to the backend in one DATA frame.
#[derive(Debug)]
pub struct H3UploadBatch {
    payload: Payload,
    ends: ChunkEnds,
}

#[derive(Debug)]
enum Payload {
    /// The one chunk read so far, as it arrived.
    Single(Bytes),
    /// Two or more chunks, copied together. The backend stream copies what it
    /// accepts either way, and writing one contiguous buffer takes the QUIC
    /// connection lock once instead of once per chunk.
    Merged(BytesMut),
}

impl H3UploadBatch {
    pub fn new(first: Bytes) -> Self {
        Self {
            ends: ChunkEnds::new(first.len()),
            payload: Payload::Single(first),
        }
    }

    fn len(&self) -> usize {
        match &self.payload {
            Payload::Single(chunk) => chunk.len(),
            Payload::Merged(merged) => merged.len(),
        }
    }

    /// Add the chunks that are already waiting, up to
    /// [`H3_UPLOAD_BATCH_MAX_BYTES`] and [`H3_UPLOAD_BATCH_MAX_CHUNKS`].
    ///
    /// `read_ready` polls the client once and returns `None` when nothing is
    /// waiting. `admit` gets that read and the room left, and returns the data
    /// of a chunk that [`may_join_batch`]. It hands everything else back: an
    /// end, an error, or a chunk that may not join.
    ///
    /// Returns the read handed back. The caller sends the batch FIRST and
    /// handles that read next, exactly as if it had only just arrived: the
    /// bytes received before an end, a stream reset or a limit violation still
    /// reach the backend, and a failed write still takes precedence over a fault
    /// behind it. (h3 closes the client connection itself as it reads a
    /// connection error, which can cancel the request before the write.)
    #[must_use = "the read that ended the batch must be handled after the batch is sent"]
    pub fn top_up<R>(
        &mut self,
        mut read_ready: impl FnMut() -> Option<R>,
        mut admit: impl FnMut(R, usize) -> Result<Bytes, R>,
    ) -> Option<R> {
        loop {
            let room = H3_UPLOAD_BATCH_MAX_BYTES.saturating_sub(self.len());
            if room == 0 || self.ends.is_full() {
                return None;
            }
            match admit(read_ready()?, room) {
                Ok(chunk) => self.push(&chunk),
                Err(read) => return Some(read),
            }
        }
    }

    fn push(&mut self, chunk: &[u8]) {
        match &mut self.payload {
            Payload::Single(first) => {
                let mut merged = BytesMut::with_capacity(H3_UPLOAD_BATCH_MAX_BYTES);
                merged.extend_from_slice(first);
                merged.extend_from_slice(chunk);
                self.payload = Payload::Merged(merged);
            }
            Payload::Merged(merged) => merged.extend_from_slice(chunk),
        }
        self.ends.push(self.len());
    }
}

/// Whether a chunk of `len` bytes may join a batch with `room` bytes left,
/// accounting it against the upload's limits only if it may.
///
/// The same per-chunk checks the relay loops run on the first chunk of a batch:
/// the client's declared `content-length` and the request-body ceiling
/// (`max_body_bytes`, `0` = none). A refused chunk leaves the totals alone, so
/// the loop reports the violation itself once the batch before it is sent. An
/// empty chunk never joins: it is no progress, and the loop checks the upload
/// bound for it.
pub fn may_join_batch(
    len: usize,
    room: usize,
    declared_length: &mut H3RequestBodyLength,
    total_received: &mut usize,
    max_body_bytes: usize,
) -> bool {
    let mut length = *declared_length;
    let total = total_received.saturating_add(len);
    if !(1..=room).contains(&len)
        || length.on_data(len).is_err()
        || (max_body_bytes > 0 && total > max_body_bytes)
    {
        return false;
    }
    *declared_length = length;
    *total_received = total;
    true
}

/// One read of an HTTP/3 client's request DATA, detached from the stream so it
/// can outlive the next read. h3 yields `Bytes`, so this copies nothing.
pub(crate) fn owned_request_data(
    read: Result<Option<impl Buf>, StreamError>,
) -> Result<Option<Bytes>, StreamError> {
    read.map(|chunk| chunk.map(|mut chunk| chunk.copy_to_bytes(chunk.remaining())))
}

/// What the backend has taken of one upload: the request bytes and, when they
/// are observed, the gRPC messages.
pub struct H3UploadAccount<'a> {
    bytes: &'a AtomicU64,
    grpc_messages: Option<GrpcMessageTap>,
    /// How much of the batch being sent the backend's stream has accepted.
    accepted: Arc<AtomicUsize>,
}

impl<'a> H3UploadAccount<'a> {
    pub fn new(bytes: &'a AtomicU64, grpc_messages: Option<GrpcMessageTap>) -> Self {
        Self {
            bytes,
            grpc_messages,
            accepted: Arc::default(),
        }
    }

    /// The DATA to write for `batch`, and the account of its chunks to settle
    /// while it is written.
    pub fn begin(&mut self, batch: H3UploadBatch) -> (H3BackendData, H3SendingBatch<'_>) {
        let data = match batch.payload {
            Payload::Single(chunk) => chunk,
            Payload::Merged(merged) => merged.freeze(),
        };
        // The batch before was accepted in full: a failed write ends the upload.
        self.accepted.store(0, Ordering::Relaxed);
        let sending = H3SendingBatch {
            bytes: self.bytes,
            // A refcount bump, and only when the messages are observed.
            grpc_messages: self
                .grpc_messages
                .as_mut()
                .map(|messages| (messages, data.clone())),
            accepted: &self.accepted,
            ends: batch.ends,
            settled: 0,
        };
        let data = H3BackendData {
            data,
            accepted: Some(self.accepted.clone()),
        };
        (data, sending)
    }
}

/// The chunks of a batch that is being written to the backend.
///
/// The backend can stop in the middle of a batch. Each chunk is then accounted
/// as if it had been sent on its own: it counts once the backend's stream has
/// accepted all of it, and a chunk accepted in part does not count.
pub struct H3SendingBatch<'a> {
    bytes: &'a AtomicU64,
    grpc_messages: Option<(&'a mut GrpcMessageTap, Bytes)>,
    accepted: &'a AtomicUsize,
    ends: ChunkEnds,
    /// The end of the last chunk accounted.
    settled: usize,
}

impl H3SendingBatch<'_> {
    /// Account the chunks completed since the last call. Returns whether there
    /// were any.
    ///
    /// Call it in the same poll that polled the write, whatever that returned:
    /// a write that is then cancelled leaves nothing unaccounted.
    pub fn settle(&mut self) -> bool {
        let completed = self.ends.completed(self.accepted.load(Ordering::Relaxed));
        if completed <= self.settled {
            return false;
        }
        if let Some((messages, data)) = &mut self.grpc_messages {
            messages.push(&data[self.settled..completed]);
        }
        self.bytes
            .fetch_add((completed - self.settled) as u64, Ordering::Release);
        self.settled = completed;
        true
    }

    /// Settle the chunks while `write` sends them.
    pub async fn settle_during<F: Future>(mut self, write: F) -> F::Output {
        tokio::pin!(write);
        std::future::poll_fn(|cx| {
            let written = write.as_mut().poll(cx);
            self.settle();
            written
        })
        .await
    }
}

/// Request DATA written to a native HTTP/3 backend stream.
///
/// `h3-quinn` reports a frame it wrote only in part as plain `Pending`, or as an
/// error. The transport advances this buffer by what it accepts, and `accepted`
/// records that.
#[derive(Debug)]
pub struct H3BackendData {
    data: Bytes,
    accepted: Option<Arc<AtomicUsize>>,
}

impl From<Bytes> for H3BackendData {
    fn from(data: Bytes) -> Self {
        Self {
            data,
            accepted: None,
        }
    }
}

impl Buf for H3BackendData {
    fn remaining(&self) -> usize {
        self.data.len()
    }

    fn chunk(&self) -> &[u8] {
        &self.data
    }

    fn advance(&mut self, cnt: usize) {
        self.data.advance(cnt);
        if let Some(accepted) = &self.accepted {
            accepted.fetch_add(cnt, Ordering::Relaxed);
        }
    }
}
