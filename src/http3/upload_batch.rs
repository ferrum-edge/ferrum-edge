//! Coalesced request DATA for uploads streamed to a native HTTP/3 backend.
//!
//! QUIC hands the gateway a request body one packet at a time (about 1.4 KB).
//! Relaying each chunk on its own costs a DATA frame, two transport writes, and
//! a bounded wait per packet. [`H3UploadBatch`] joins the chunks the client has
//! **already** delivered into one write. It never waits for more, so a lone
//! chunk (one message of an interactive gRPC stream, for example) is sent at
//! once and uncopied.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::{Buf, Bytes, BytesMut};
use h3::error::StreamError;

use super::stream_util::H3RequestBodyLength;

/// The most one batch holds, and so the most one uploading stream buffers
/// beyond the chunk it read last. About eleven full packets: by then the cost of
/// a write is spread thin, and a larger cap measured no faster.
pub const H3_UPLOAD_BATCH_MAX_BYTES: usize = 16 * 1024;

/// Request-body chunks that go to the backend in one DATA frame.
#[derive(Debug)]
pub enum H3UploadBatch {
    /// The one chunk read so far, as it arrived.
    Single(Bytes),
    /// Two or more chunks, copied together. The backend stream copies what it
    /// accepts either way, and writing one contiguous buffer takes the QUIC
    /// connection lock once instead of once per chunk.
    Merged(BytesMut),
}

impl H3UploadBatch {
    pub fn new(first: Bytes) -> Self {
        Self::Single(first)
    }

    fn len(&self) -> usize {
        match self {
            Self::Single(chunk) => chunk.len(),
            Self::Merged(merged) => merged.len(),
        }
    }

    /// Add the chunks that are already waiting, up to
    /// [`H3_UPLOAD_BATCH_MAX_BYTES`].
    ///
    /// `read_ready` polls the client once and returns `None` when nothing is
    /// waiting. `admit` gets that read and the room left, and returns the data
    /// of a chunk that [`may_join_batch`]. It hands everything else back: an
    /// end, an error, or a chunk that may not join.
    ///
    /// Returns the read handed back. The caller sends the batch FIRST and
    /// handles that read next, exactly as if it had only just arrived: the
    /// bytes received before a fault still reach the backend, and a failed
    /// write still takes precedence over a fault behind it.
    #[must_use = "the read that ended the batch must be handled after the batch is sent"]
    pub fn top_up<R>(
        &mut self,
        mut read_ready: impl FnMut() -> Option<R>,
        mut admit: impl FnMut(R, usize) -> Result<Bytes, R>,
    ) -> Option<R> {
        loop {
            let room = H3_UPLOAD_BATCH_MAX_BYTES.saturating_sub(self.len());
            if room == 0 {
                return None;
            }
            match admit(read_ready()?, room) {
                Ok(chunk) => self.push(&chunk),
                Err(read) => return Some(read),
            }
        }
    }

    fn push(&mut self, chunk: &[u8]) {
        match self {
            Self::Single(first) => {
                let mut merged = BytesMut::with_capacity(H3_UPLOAD_BATCH_MAX_BYTES);
                merged.extend_from_slice(first);
                merged.extend_from_slice(chunk);
                *self = Self::Merged(merged);
            }
            Self::Merged(merged) => merged.extend_from_slice(chunk),
        }
    }

    pub fn into_bytes(self) -> Bytes {
        match self {
            Self::Single(chunk) => chunk,
            Self::Merged(merged) => merged.freeze(),
        }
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

/// How many bytes of one upload the backend's QUIC stream has accepted.
#[derive(Clone, Debug, Default)]
pub struct H3UploadProgress(Arc<AtomicU64>);

impl H3UploadProgress {
    pub fn accepted(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Request DATA written to a native HTTP/3 backend stream.
///
/// `h3-quinn` reports a frame it wrote only in part as plain `Pending`. That
/// would turn `backend_write_timeout_ms` into a limit on a whole batch, and a
/// backend that takes the upload slowly but steadily would time out. The
/// transport advances this buffer as it accepts bytes, which is what `progress`
/// records.
#[derive(Debug)]
pub struct H3BackendData {
    data: Bytes,
    progress: Option<H3UploadProgress>,
}

impl H3BackendData {
    pub fn tracked(data: Bytes, progress: &H3UploadProgress) -> Self {
        Self {
            data,
            progress: Some(progress.clone()),
        }
    }
}

impl From<Bytes> for H3BackendData {
    fn from(data: Bytes) -> Self {
        Self {
            data,
            progress: None,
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
        if let Some(progress) = &self.progress {
            progress.0.fetch_add(cnt as u64, Ordering::Relaxed);
        }
    }
}
