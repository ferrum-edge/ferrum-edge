use crate::frame::{self, Frame, Kind, Reason};
use crate::frame::{
    DEFAULT_MAX_FRAME_SIZE, DEFAULT_SETTINGS_HEADER_TABLE_SIZE, MAX_MAX_FRAME_SIZE,
};
use crate::proto::Error;

use crate::hpack;

use futures_core::Stream;

use bytes::{Buf, BytesMut};

use std::io;

use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::AsyncRead;
use tokio_util::codec::FramedRead as InnerFramedRead;
use tokio_util::codec::{LengthDelimitedCodec, LengthDelimitedCodecError};

// 16 MB "sane default" taken from golang http2
const DEFAULT_SETTINGS_MAX_HEADER_LIST_SIZE: usize = 16 << 20;

// FERRUM PATCH 005: read buffers sized for medium DATA frames.
//
// `tokio_util` reads into an 8 KiB buffer and allocates each replacement with
// the capacity of the first one, or of the frame that did not fit. While DATA
// is still referenced, every frame between 8 and 16 KiB therefore costs a read,
// an allocation and a copy of the part that was already read. Such a frame
// makes the connection read into 32 KiB buffers. DATA frames of about 16 KiB
// and more gain nothing from that, so they switch it back.

/// The capacity `tokio_util` starts with.
const READ_BUFFER: usize = 8 * 1024;
/// The capacity for connections that receive medium DATA frames.
const LARGE_READ_BUFFER: usize = 32 * 1024;

#[derive(Debug)]
pub struct FramedRead<T> {
    inner: InnerFramedRead<T, LengthDelimitedCodec>,

    decoder: FrameDecoder,

    /// The last DATA frame that did not fit `READ_BUFFER` was a medium one, so
    /// the next read buffer is a large one.
    want_large_buffer: bool,

    /// The read buffer was allocated as a large one. `BytesMut` remembers that
    /// capacity for its own reallocations, so going back takes a new buffer.
    has_large_buffer: bool,
}

#[derive(Debug)]
struct FrameDecoder {
    // hpack decoder state
    hpack: hpack::Decoder,

    max_header_list_size: usize,

    max_continuation_frames: usize,

    partial: Option<Partial>,
}

/// Partially loaded headers frame
#[derive(Debug)]
struct Partial {
    /// Empty frame
    frame: Continuable,

    /// Partial header payload
    buf: BytesMut,

    continuation_frames_count: usize,
}

#[derive(Debug)]
enum Continuable {
    Headers(frame::Headers),
    PushPromise(frame::PushPromise),
}

impl<T> FramedRead<T> {
    pub fn new(inner: InnerFramedRead<T, LengthDelimitedCodec>) -> FramedRead<T> {
        let decoder = FrameDecoder::new(inner.decoder().max_frame_length());
        FramedRead {
            inner,
            decoder,
            want_large_buffer: false,
            has_large_buffer: false,
        }
    }

    /// Replaces a read buffer that is, or is to become, a large one, once the
    /// frame it starts with does not fit in what is left of it. `tokio_util`
    /// would allocate at this point too.
    fn prepare_read_buffer(&mut self) {
        if !self.want_large_buffer && !self.has_large_buffer {
            return;
        }
        let capacity = if self.want_large_buffer {
            LARGE_READ_BUFFER
        } else {
            READ_BUFFER
        };
        let buf = self.inner.read_buffer_mut();
        let frame_len = match **buf {
            [a, b, c, ..] => frame::HEADER_LEN + u32::from_be_bytes([0, a, b, c]) as usize,
            _ => frame::HEADER_LEN,
        };
        if buf.capacity() >= frame_len {
            return;
        }
        if self.want_large_buffer && frame_len > LARGE_READ_BUFFER {
            // `tokio_util` allocates for this frame, or refuses it.
            return;
        }
        let mut next = BytesMut::with_capacity(capacity);
        next.extend_from_slice(buf);
        *buf = next;
        self.has_large_buffer = self.want_large_buffer;
    }

    /// Whether the read buffer is a large one that holds no bytes.
    pub(super) fn has_empty_large_buffer(&self) -> bool {
        self.has_large_buffer
            && self.inner.read_buffer().is_empty()
            && self.inner.read_buffer().capacity() != 0
    }

    #[cfg(test)]
    pub(super) fn holds_large_buffer(&self) -> bool {
        self.has_large_buffer && self.inner.read_buffer().capacity() != 0
    }

    /// Frees a large read buffer that holds no bytes. The next read allocates
    /// one again.
    pub(super) fn release_empty_large_buffer(&mut self) {
        if self.has_empty_large_buffer() {
            *self.inner.read_buffer_mut() = BytesMut::new();
        }
    }

    /// Picks the size of the next read buffer from a received frame.
    fn note_frame(&mut self, bytes: &[u8]) {
        if bytes.len() > READ_BUFFER && Kind::new(bytes[3]) == Kind::Data {
            self.want_large_buffer = bytes.len() < DEFAULT_MAX_FRAME_SIZE as usize;
        }
    }

    pub fn get_ref(&self) -> &T {
        self.inner.get_ref()
    }

    pub fn get_mut(&mut self) -> &mut T {
        self.inner.get_mut()
    }

    /// Returns the current max frame size setting
    #[inline]
    pub fn max_frame_size(&self) -> usize {
        self.inner.decoder().max_frame_length()
    }

    /// Updates the max frame size setting.
    ///
    /// Must be within 16,384 and 16,777,215.
    #[inline]
    pub fn set_max_frame_size(&mut self, val: usize) {
        assert!(DEFAULT_MAX_FRAME_SIZE as usize <= val && val <= MAX_MAX_FRAME_SIZE as usize);
        self.inner.decoder_mut().set_max_frame_length(val);
        // Update max CONTINUATION frames too, since its based on this
        self.decoder.set_max_frame_size(val);
    }

    /// Update the max header list size setting.
    #[inline]
    pub fn set_max_header_list_size(&mut self, val: usize) {
        self.decoder
            .set_max_header_list_size(val, self.max_frame_size());
    }

    /// Update the header table size setting.
    #[inline]
    pub fn set_header_table_size(&mut self, val: usize) {
        self.decoder.set_header_table_size(val);
    }
}

fn calc_max_continuation_frames(header_max: usize, frame_max: usize) -> usize {
    // At least this many frames needed to use max header list size
    let min_frames_for_list = (header_max / frame_max).max(1);
    // Some padding for imperfectly packed frames
    // 25% without floats
    let padding = min_frames_for_list >> 2;
    min_frames_for_list.saturating_add(padding).max(5)
}

impl FrameDecoder {
    fn new(max_frame_size: usize) -> Self {
        let max_header_list_size = DEFAULT_SETTINGS_MAX_HEADER_LIST_SIZE;
        FrameDecoder {
            hpack: hpack::Decoder::new(DEFAULT_SETTINGS_HEADER_TABLE_SIZE),
            max_header_list_size,
            max_continuation_frames: calc_max_continuation_frames(
                max_header_list_size,
                max_frame_size,
            ),
            partial: None,
        }
    }

    fn set_max_frame_size(&mut self, val: usize) {
        self.max_continuation_frames = calc_max_continuation_frames(self.max_header_list_size, val);
    }

    fn set_max_header_list_size(&mut self, val: usize, max_frame_size: usize) {
        self.max_header_list_size = val;
        // Update max CONTINUATION frames too, since its based on this
        self.max_continuation_frames = calc_max_continuation_frames(val, max_frame_size);
    }

    fn set_header_table_size(&mut self, val: usize) {
        self.hpack.queue_size_update(val);
    }

    fn decode(&mut self, bytes: BytesMut) -> Result<Option<Frame>, Error> {
        decode_frame(self, bytes)
    }
}

/// Decodes a frame.
///
/// This function is intentionally de-generified and outlined because it is very large.
fn decode_frame(decoder: &mut FrameDecoder, mut bytes: BytesMut) -> Result<Option<Frame>, Error> {
    let span = tracing::trace_span!("FramedRead::decode_frame", offset = bytes.len());
    let _e = span.enter();

    tracing::trace!("decoding frame from {}B", bytes.len());

    // Parse the head
    let head = frame::Head::parse(&bytes);

    if decoder.partial.is_some() && head.kind() != Kind::Continuation {
        proto_err!(conn: "expected CONTINUATION, got {:?}", head.kind());
        return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
    }

    let kind = head.kind();

    tracing::trace!(frame.kind = ?kind);

    macro_rules! header_block {
        ($frame:ident, $head:ident, $bytes:ident) => ({
            // Drop the frame header
            $bytes.advance(frame::HEADER_LEN);

            // Parse the header frame w/o parsing the payload
            let (mut frame, mut payload) = match frame::$frame::load($head, $bytes) {
                Ok(res) => res,
                Err(frame::Error::InvalidDependencyId) => {
                    proto_err!(stream: "invalid HEADERS dependency ID");
                    // A stream cannot depend on itself. An endpoint MUST
                    // treat this as a stream error (Section 5.4.2) of type
                    // `PROTOCOL_ERROR`.
                    return Err(Error::library_reset($head.stream_id(), Reason::PROTOCOL_ERROR));
                },
                Err(e) => {
                    proto_err!(conn: "failed to load frame; err={:?}", e);
                    return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
                }
            };

            let is_end_headers = frame.is_end_headers();

            // Load the HPACK encoded headers
            match frame.load_hpack(&mut payload, decoder.max_header_list_size, &mut decoder.hpack) {
                Ok(_) => {},
                Err(frame::Error::Hpack(hpack::DecoderError::NeedMore(_))) if !is_end_headers => {},
                Err(frame::Error::MalformedMessage) => {
                    let id = $head.stream_id();
                    proto_err!(stream: "malformed header block; stream={:?}", id);
                    return Err(Error::library_reset(id, Reason::PROTOCOL_ERROR));
                },
                Err(frame::Error::HeaderListWayTooLarge) => {
                    proto_err!(conn: "decoded header list size over abuse limit");
                    return Err(Error::library_go_away_data(
                        Reason::ENHANCE_YOUR_CALM,
                        "header_list_way_too_large",
                    ));
                },
                Err(e) => {
                    proto_err!(conn: "failed HPACK decoding; err={:?}", e);
                    return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
                }
            }

            if is_end_headers {
                frame.into()
            } else {
                tracing::trace!("loaded partial header block");
                // Defer returning the frame
                decoder.partial = Some(Partial {
                    frame: Continuable::$frame(frame),
                    buf: payload,
                    continuation_frames_count: 0,
                });

                return Ok(None);
            }
        });
    }

    let frame = match kind {
        Kind::Settings => {
            let res = frame::Settings::load(head, &bytes[frame::HEADER_LEN..]);

            res.map_err(|e| {
                proto_err!(conn: "failed to load SETTINGS frame; err={:?}", e);
                Error::library_go_away(Reason::PROTOCOL_ERROR)
            })?
            .into()
        }
        Kind::Ping => {
            let res = frame::Ping::load(head, &bytes[frame::HEADER_LEN..]);

            res.map_err(|e| {
                proto_err!(conn: "failed to load PING frame; err={:?}", e);
                Error::library_go_away(Reason::PROTOCOL_ERROR)
            })?
            .into()
        }
        Kind::WindowUpdate => {
            let res = frame::WindowUpdate::load(head, &bytes[frame::HEADER_LEN..]);

            res.map_err(|e| {
                proto_err!(conn: "failed to load WINDOW_UPDATE frame; err={:?}", e);
                Error::library_go_away(Reason::PROTOCOL_ERROR)
            })?
            .into()
        }
        Kind::Data => {
            bytes.advance(frame::HEADER_LEN);
            let res = frame::Data::load(head, bytes.freeze());

            // TODO: Should this always be connection level? Probably not...
            res.map_err(|e| {
                proto_err!(conn: "failed to load DATA frame; err={:?}", e);
                Error::library_go_away(Reason::PROTOCOL_ERROR)
            })?
            .into()
        }
        Kind::Headers => header_block!(Headers, head, bytes),
        Kind::Reset => {
            let res = frame::Reset::load(head, &bytes[frame::HEADER_LEN..]);
            res.map_err(|e| {
                proto_err!(conn: "failed to load RESET frame; err={:?}", e);
                Error::library_go_away(Reason::PROTOCOL_ERROR)
            })?
            .into()
        }
        Kind::GoAway => {
            let res = frame::GoAway::load(head, &bytes[frame::HEADER_LEN..]);
            res.map_err(|e| {
                proto_err!(conn: "failed to load GO_AWAY frame; err={:?}", e);
                Error::library_go_away(Reason::PROTOCOL_ERROR)
            })?
            .into()
        }
        Kind::PushPromise => header_block!(PushPromise, head, bytes),
        Kind::Priority => {
            if head.stream_id() == 0 {
                // Invalid stream identifier
                proto_err!(conn: "invalid stream ID 0");
                return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
            }

            match frame::Priority::load(head, &bytes[frame::HEADER_LEN..]) {
                Ok(frame) => frame.into(),
                Err(frame::Error::InvalidDependencyId) => {
                    // A stream cannot depend on itself. An endpoint MUST
                    // treat this as a stream error (Section 5.4.2) of type
                    // `PROTOCOL_ERROR`.
                    let id = head.stream_id();
                    proto_err!(stream: "PRIORITY invalid dependency ID; stream={:?}", id);
                    return Err(Error::library_reset(id, Reason::PROTOCOL_ERROR));
                }
                Err(e) => {
                    proto_err!(conn: "failed to load PRIORITY frame; err={:?};", e);
                    return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
                }
            }
        }
        Kind::Continuation => {
            let is_end_headers = (head.flag() & 0x4) == 0x4;

            let mut partial = match decoder.partial.take() {
                Some(partial) => partial,
                None => {
                    proto_err!(conn: "received unexpected CONTINUATION frame");
                    return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
                }
            };

            // The stream identifiers must match
            if partial.frame.stream_id() != head.stream_id() {
                proto_err!(conn: "CONTINUATION frame stream ID does not match previous frame stream ID");
                return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
            }

            // Check for CONTINUATION flood
            if is_end_headers {
                partial.continuation_frames_count = 0;
            } else {
                let cnt = partial.continuation_frames_count + 1;
                if cnt > decoder.max_continuation_frames {
                    tracing::debug!(
                        "too_many_continuations, max = {}",
                        decoder.max_continuation_frames
                    );
                    return Err(Error::library_go_away_data(
                        Reason::ENHANCE_YOUR_CALM,
                        "too_many_continuations",
                    ));
                } else {
                    partial.continuation_frames_count = cnt;
                }
            }

            // Extend the buf
            if partial.buf.is_empty() {
                partial.buf = bytes.split_off(frame::HEADER_LEN);
            } else {
                if partial.frame.is_over_size() {
                    // If there was left over bytes previously, they may be
                    // needed to continue decoding, even though we will
                    // be ignoring this frame. This is done to keep the HPACK
                    // decoder state up-to-date.
                    //
                    // Still, we need to be careful, because if a malicious
                    // attacker were to try to send a gigantic string, such
                    // that it fits over multiple header blocks, we could
                    // grow memory uncontrollably again, and that'd be a shame.
                    //
                    // Instead, we use a simple heuristic to determine if
                    // we should continue to ignore decoding, or to tell
                    // the attacker to go away.
                    if partial.buf.len() + bytes.len() > decoder.max_header_list_size {
                        proto_err!(conn: "CONTINUATION frame header block size over ignorable limit");
                        return Err(Error::library_go_away(Reason::COMPRESSION_ERROR));
                    }
                }
                partial.buf.extend_from_slice(&bytes[frame::HEADER_LEN..]);
            }

            match partial.frame.load_hpack(
                &mut partial.buf,
                decoder.max_header_list_size,
                &mut decoder.hpack,
            ) {
                Ok(_) => {}
                Err(frame::Error::Hpack(hpack::DecoderError::NeedMore(_))) if !is_end_headers => {}
                Err(frame::Error::MalformedMessage) => {
                    let id = head.stream_id();
                    proto_err!(stream: "malformed CONTINUATION frame; stream={:?}", id);
                    return Err(Error::library_reset(id, Reason::PROTOCOL_ERROR));
                }
                Err(frame::Error::HeaderListWayTooLarge) => {
                    proto_err!(conn: "decoded CONTINUATION header list size over abuse limit");
                    return Err(Error::library_go_away_data(
                        Reason::ENHANCE_YOUR_CALM,
                        "header_list_way_too_large",
                    ));
                }
                Err(e) => {
                    proto_err!(conn: "failed HPACK decoding; err={:?}", e);
                    return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
                }
            }

            if is_end_headers {
                partial.frame.into()
            } else {
                decoder.partial = Some(partial);
                return Ok(None);
            }
        }
        Kind::Unknown => {
            // Unknown frames are ignored
            return Ok(None);
        }
    };

    Ok(Some(frame))
}

impl<T> Stream for FramedRead<T>
where
    T: AsyncRead + Unpin,
{
    type Item = Result<Frame, Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let span = tracing::trace_span!("FramedRead::poll_next");
        let _e = span.enter();
        loop {
            tracing::trace!("poll");
            self.prepare_read_buffer();
            let bytes = match ready!(Pin::new(&mut self.inner).poll_next(cx)) {
                Some(Ok(bytes)) => bytes,
                Some(Err(e)) => return Poll::Ready(Some(Err(map_err(e)))),
                None => return Poll::Ready(None),
            };

            tracing::trace!(read.bytes = bytes.len());
            self.note_frame(&bytes);
            if let Some(frame) = self.decoder.decode(bytes)? {
                tracing::debug!(?frame, "received");
                return Poll::Ready(Some(Ok(frame)));
            }
        }
    }
}

fn map_err(err: io::Error) -> Error {
    if let io::ErrorKind::InvalidData = err.kind() {
        if let Some(custom) = err.get_ref() {
            if custom.is::<LengthDelimitedCodecError>() {
                return Error::library_go_away(Reason::FRAME_SIZE_ERROR);
            }
        }
    }
    err.into()
}

// ===== impl Continuable =====

impl Continuable {
    fn stream_id(&self) -> frame::StreamId {
        match *self {
            Continuable::Headers(ref h) => h.stream_id(),
            Continuable::PushPromise(ref p) => p.stream_id(),
        }
    }

    fn is_over_size(&self) -> bool {
        match *self {
            Continuable::Headers(ref h) => h.is_over_size(),
            Continuable::PushPromise(ref p) => p.is_over_size(),
        }
    }

    fn load_hpack(
        &mut self,
        src: &mut BytesMut,
        max_header_list_size: usize,
        decoder: &mut hpack::Decoder,
    ) -> Result<(), frame::Error> {
        match *self {
            Continuable::Headers(ref mut h) => h.load_hpack(src, max_header_list_size, decoder),
            Continuable::PushPromise(ref mut p) => p.load_hpack(src, max_header_list_size, decoder),
        }
    }
}

impl<T> From<Continuable> for Frame<T> {
    fn from(cont: Continuable) -> Self {
        match cont {
            Continuable::Headers(mut headers) => {
                headers.set_end_headers();
                headers.into()
            }
            Continuable::PushPromise(mut push) => {
                push.set_end_headers();
                push.into()
            }
        }
    }
}

#[cfg(test)]
mod ferrum_sized_read_buffer_tests {
    //! FERRUM PATCH (h2-005-sized-read-buffer).
    use super::*;
    use crate::codec::Codec;
    use bytes::Bytes;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncWrite, ReadBuf};

    /// Room offered by each read, and the bytes it returned.
    type Reads = Arc<Mutex<Vec<(usize, usize)>>>;

    /// Serves `chunks` one after another, with a `Pending` read after each one,
    /// and records every read. A read never crosses a chunk's end.
    struct ScriptedIo {
        chunks: Vec<Vec<u8>>,
        pending: bool,
        limit: usize,
        reads: Reads,
    }

    impl AsyncRead for ScriptedIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if std::mem::take(&mut self.pending) {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let room = buf.remaining();
            let limit = self.limit;
            let chunk = match self.chunks.first_mut() {
                Some(chunk) => chunk,
                None => return Poll::Ready(Ok(())),
            };
            let n = room.min(limit).min(chunk.len());
            buf.put_slice(&chunk[..n]);
            chunk.drain(..n);
            if chunk.is_empty() {
                self.chunks.remove(0);
                self.pending = true;
            }
            self.reads.lock().unwrap().push((room, n));
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ScriptedIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    type TestCodec = Codec<ScriptedIo, Bytes>;

    fn codec(chunks: Vec<Vec<u8>>, limit: usize) -> (TestCodec, Reads) {
        let reads = Reads::default();
        let io = ScriptedIo {
            chunks,
            pending: false,
            limit,
            reads: Arc::clone(&reads),
        };
        (Codec::new(io), reads)
    }

    /// Wire bytes of one frame on stream 1.
    fn wire(kind: u8, len: usize, fill: u8) -> Vec<u8> {
        let mut out = (len as u32).to_be_bytes()[1..].to_vec();
        out.extend_from_slice(&[kind, 0, 0, 0, 0, 1]);
        out.resize(frame::HEADER_LEN + len, fill);
        out
    }

    /// Back-to-back DATA frames, each filled with its own byte.
    fn data_frames(lens: &[usize]) -> Vec<u8> {
        lens.iter()
            .enumerate()
            .flat_map(|(i, &len)| wire(0, len, i as u8))
            .collect()
    }

    /// Reads up to `count` frames and returns the DATA payloads, all of which
    /// stay referenced meanwhile, as they do behind a slow reader.
    async fn payloads(codec: &mut TestCodec, count: usize) -> Vec<Bytes> {
        let mut out = Vec::new();
        for _ in 0..count {
            match std::future::poll_fn(|cx| Pin::new(&mut *codec).poll_next(cx)).await {
                Some(Ok(Frame::Data(data))) => out.push(data.into_payload()),
                Some(Ok(frame)) => panic!("unexpected frame {:?}", frame),
                Some(Err(e)) => panic!("unexpected error {:?}", e),
                None => break,
            }
        }
        out
    }

    fn assert_payloads(payloads: &[Bytes], lens: &[usize]) {
        let got: Vec<usize> = payloads.iter().map(|p| p.len()).collect();
        assert_eq!(got, lens, "payload sizes");
        for (i, payload) in payloads.iter().enumerate() {
            assert!(payload.iter().all(|&b| b == i as u8), "payload {i} differs");
        }
    }

    fn rooms(reads: &Reads) -> Vec<usize> {
        reads.lock().unwrap().iter().map(|r| r.0).collect()
    }

    const MEDIUM: usize = 10 * 1024;
    const FULL: usize = DEFAULT_MAX_FRAME_SIZE as usize;

    #[tokio::test]
    async fn medium_data_frames_share_reads() {
        let lens = [MEDIUM; 42];
        let (mut codec, reads) = codec(vec![data_frames(&lens)], usize::MAX);
        assert_payloads(&payloads(&mut codec, 42).await, &lens);
        // Three frames fit in a large buffer. One read per frame without it.
        let rooms = rooms(&reads);
        assert!(rooms.len() <= 20, "{} reads: {rooms:?}", rooms.len());
        assert!(rooms.iter().all(|&room| room <= LARGE_READ_BUFFER));
    }

    #[tokio::test]
    async fn full_size_data_frames_keep_the_stock_buffer() {
        // Small frames in between, so that a read ends inside a full-size one.
        let lens = [FULL, 3000].repeat(10);
        let (mut codec, reads) = codec(vec![data_frames(&lens)], usize::MAX);
        assert_payloads(&payloads(&mut codec, 20).await, &lens);
        let rooms = rooms(&reads);
        assert!(
            rooms.iter().all(|&room| room <= frame::HEADER_LEN + FULL),
            "{rooms:?}"
        );
    }

    #[tokio::test]
    async fn full_size_data_frames_switch_back_to_the_stock_buffer() {
        let mut lens = vec![MEDIUM; 9];
        lens.extend([FULL; 12]);
        lens.extend([1000; 60]);
        let (mut codec, reads) = codec(vec![data_frames(&lens)], usize::MAX);
        let mut got = payloads(&mut codec, 9).await;
        assert!(codec.inner.has_large_buffer);
        got.extend(payloads(&mut codec, 6).await);
        assert!(!codec.inner.want_large_buffer);
        assert!(!codec.inner.has_large_buffer);
        reads.lock().unwrap().clear();
        got.extend(payloads(&mut codec, 66).await);
        assert_payloads(&got, &lens);
        // `BytesMut` would go on allocating large buffers if the first small
        // one were not a new buffer.
        let rooms = rooms(&reads);
        assert!(
            rooms.iter().all(|&room| room <= frame::HEADER_LEN + FULL),
            "{rooms:?}"
        );
        assert!(*rooms.last().unwrap() <= READ_BUFFER, "{rooms:?}");
    }

    #[tokio::test]
    async fn reading_goes_on_after_a_release() {
        let lens = [MEDIUM; 12];
        let wire = data_frames(&lens);
        let half = wire.len() / 2;
        let chunks = vec![wire[..half].to_vec(), wire[half..].to_vec()];
        let (mut codec, reads) = codec(chunks, usize::MAX);

        // Bytes that were already read are never dropped.
        let mut got = payloads(&mut codec, 4).await;
        let held = codec.inner.inner.read_buffer().len();
        assert!(held > 0);
        codec.release_empty_large_read_buf();
        assert_eq!(codec.inner.inner.read_buffer().len(), held);

        got.extend(payloads(&mut codec, 2).await);
        // The connection releases the buffer after a poll that found nothing.
        let idle =
            std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut codec).poll_next(cx).is_pending()));
        assert!(idle.await);
        assert!(codec.has_empty_large_read_buf());
        codec.release_empty_large_read_buf();
        assert_eq!(codec.inner.inner.read_buffer().capacity(), 0);
        assert!(!codec.has_empty_large_read_buf());

        // The next read gets a large buffer, not a tiny one.
        reads.lock().unwrap().clear();
        got.extend(payloads(&mut codec, 6).await);
        assert_eq!(rooms(&reads)[0], LARGE_READ_BUFFER);
        assert_payloads(&got, &lens);
    }

    type Client = crate::client::Connection<tokio::io::DuplexStream, Bytes>;
    type Server = crate::server::Connection<tokio::io::DuplexStream, Bytes>;
    type Accepted = (
        http::Request<crate::RecvStream>,
        crate::server::SendResponse<Bytes>,
    );

    /// Polls both connections until they have nothing left to do.
    async fn drive(client: &mut Client, server: &mut Server) -> Option<Accepted> {
        use std::future::Future;
        let mut accepted = None;
        for _ in 0..32 {
            std::future::poll_fn(|cx| {
                assert!(Pin::new(&mut *client).poll(cx).is_pending());
                if let Poll::Ready(request) = server.poll_accept(cx) {
                    accepted = Some(request.unwrap().unwrap());
                }
                Poll::Ready(())
            })
            .await;
            tokio::task::yield_now().await;
        }
        accepted
    }

    #[tokio::test]
    async fn a_blocked_write_does_not_keep_the_large_buffer() {
        let (client_io, server_io) = tokio::io::duplex(MEDIUM);
        let (client, server) = tokio::join!(
            crate::client::handshake(client_io),
            crate::server::handshake(server_io)
        );
        let (mut send_request, mut client) = client.unwrap();
        let mut server: Server = server.unwrap();
        let chunk = Bytes::from(vec![7; MEDIUM]);

        let request = http::Request::post("https://example.com/")
            .body(())
            .unwrap();
        let (response, mut upload) = send_request.send_request(request, false).unwrap();
        for i in 0..5 {
            upload.send_data(chunk.clone(), i == 4).unwrap();
        }
        let (_request, mut respond) = drive(&mut client, &mut server).await.unwrap();
        assert!(server.holds_large_read_buf());

        // The whole response fits in the codec's write buffer, which ends the
        // stream, but the client reads none of it.
        let mut download = respond
            .send_response(http::Response::new(()), false)
            .unwrap();
        for i in 0..5 {
            download.send_data(chunk.clone(), i == 4).unwrap();
        }
        for _ in 0..8 {
            std::future::poll_fn(|cx| {
                assert!(server.poll_accept(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            tokio::task::yield_now().await;
        }
        assert!(!server.has_streams());
        assert!(!server.holds_large_read_buf());

        let response = tokio::spawn(async move {
            let response = response.await.unwrap();
            read_body(response.into_body()).await
        });
        drive(&mut client, &mut server).await;
        assert_eq!(response.await.unwrap(), 5 * MEDIUM);
    }

    async fn read_body(mut body: crate::RecvStream) -> usize {
        let mut len = 0;
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            body.flow_control().release_capacity(chunk.len()).unwrap();
            len += chunk.len();
        }
        len
    }

    #[tokio::test]
    async fn a_connection_without_streams_keeps_no_large_buffer() {
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let (client, server) = tokio::join!(
            crate::client::handshake(client_io),
            crate::server::handshake(server_io)
        );
        let (send_request, mut client) = client.unwrap();
        let mut server: Server = server.unwrap();
        let chunk = Bytes::from(vec![7; MEDIUM]);

        for _ in 0..3 {
            let request = http::Request::post("https://example.com/")
                .body(())
                .unwrap();
            let (response, mut upload) = send_request.clone().send_request(request, false).unwrap();
            for _ in 0..5 {
                upload.send_data(chunk.clone(), false).unwrap();
            }
            let (request, mut respond) = drive(&mut client, &mut server).await.unwrap();
            assert!(server.holds_large_read_buf(), "kept while a stream is open");

            let mut download = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            for _ in 0..5 {
                download.send_data(chunk.clone(), false).unwrap();
            }
            drive(&mut client, &mut server).await;
            assert!(client.holds_large_read_buf(), "kept while a stream is open");

            upload.send_data(chunk.clone(), true).unwrap();
            download.send_data(chunk.clone(), true).unwrap();
            drive(&mut client, &mut server).await;
            assert!(!server.holds_large_read_buf(), "kept by an idle server");
            assert!(!client.holds_large_read_buf(), "kept by an idle client");

            assert_eq!(read_body(request.into_body()).await, 6 * MEDIUM);
            let response = response.await.unwrap();
            assert_eq!(read_body(response.into_body()).await, 6 * MEDIUM);
            // Return the flow-control window for the next round.
            drive(&mut client, &mut server).await;
        }
    }

    #[tokio::test]
    async fn a_connection_that_waits_inside_a_frame_keeps_what_it_read() {
        let lens = [MEDIUM; 12];
        let wire = data_frames(&lens);
        // Wait at every offset around a frame's start, and in its payload.
        let start = 6 * (frame::HEADER_LEN + MEDIUM);
        for cut in [1, 2, 3, 4, 8, 9, 10, 5000, 9000] {
            let cut = start + cut;
            let chunks = vec![wire[..cut].to_vec(), wire[cut..].to_vec()];
            let (mut codec, _) = codec(chunks, usize::MAX);
            assert_payloads(&payloads(&mut codec, 12).await, &lens);
        }
    }

    #[tokio::test]
    async fn payloads_survive_every_change_of_buffer() {
        let lens = [
            MEDIUM, 100, 9000, FULL, MEDIUM, 0, 8183, 8184, 100_000, MEDIUM, 40_000, 16_374,
            16_375, 1, MEDIUM, FULL, 100_000, 20, MEDIUM, 32_759, 32_760, MEDIUM, 5,
        ];
        for limit in [1, 7, 1000, 8191, 8192, usize::MAX] {
            let (mut codec, _) = codec(vec![data_frames(&lens)], limit);
            codec.set_max_recv_frame_size(1 << 20);
            assert_payloads(&payloads(&mut codec, lens.len()).await, &lens);
        }
    }

    #[tokio::test]
    async fn only_data_frames_choose_the_buffer() {
        // An unknown frame type is skipped.
        let mut bytes = wire(0x42, MEDIUM, 0);
        bytes.extend(wire(0, 10, 0));
        let (mut codec, _) = codec(vec![bytes], usize::MAX);
        assert_payloads(&payloads(&mut codec, 1).await, &[10]);
        assert!(!codec.inner.want_large_buffer);
    }

    #[tokio::test]
    async fn a_frame_over_the_limit_is_still_refused() {
        let mut bytes = data_frames(&[MEDIUM; 4]);
        bytes.extend(wire(0, FULL + 1, 4));
        let (mut codec, _) = codec(vec![bytes], usize::MAX);
        assert_payloads(&payloads(&mut codec, 4).await, &[MEDIUM; 4]);
        let next = std::future::poll_fn(|cx| Pin::new(&mut codec).poll_next(cx)).await;
        match next {
            Some(Err(Error::GoAway(_, reason, _))) => {
                assert_eq!(reason, Reason::FRAME_SIZE_ERROR)
            }
            other => panic!("unexpected {:?}", other),
        }
    }
}
