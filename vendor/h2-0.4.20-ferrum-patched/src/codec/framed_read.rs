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

#[derive(Debug)]
pub struct FramedRead<T> {
    inner: InnerFramedRead<T, LengthDelimitedCodec>,

    decoder: FrameDecoder,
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

    /// FERRUM PATCH 005: payload bytes of this header block's frames so far,
    /// already decoded ones included.
    block_len: usize,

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
        FramedRead { inner, decoder }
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
    // FERRUM PATCH 005: a peer may keep to 16 KiB frames whatever larger size
    // this endpoint advertises, so a larger size must not lower the count.
    let frame_max = frame_max.min(DEFAULT_MAX_FRAME_SIZE as usize);
    // At least this many frames needed to use max header list size
    let min_frames_for_list = (header_max / frame_max).max(1);
    // Some padding for imperfectly packed frames
    // 25% without floats
    let padding = min_frames_for_list >> 2;
    min_frames_for_list.saturating_add(padding).max(5)
}

// FERRUM PATCH 005: the most payload bytes the frames of one header block may
// carry, whatever the frame size. This is what the count above admits in 16 KiB
// frames: the HEADERS or PUSH_PROMISE frame, every counted CONTINUATION and the
// terminal one, which is not counted.
fn calc_max_header_block_len(max_continuation_frames: usize) -> usize {
    max_continuation_frames
        .saturating_add(2)
        .saturating_mul(DEFAULT_MAX_FRAME_SIZE as usize)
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

    /// FERRUM PATCH 005: refuses a frame for what its head says about the header
    /// block it would start or continue.
    fn check_header_block(&self, kind: Kind, payload_len: usize) -> Result<(), Error> {
        if self.partial.is_some() && kind != Kind::Continuation {
            proto_err!(conn: "expected CONTINUATION, got {:?}", kind);
            return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
        }

        if let Kind::Headers | Kind::PushPromise | Kind::Continuation = kind {
            let received = self.partial.as_ref().map_or(0, |partial| partial.block_len);
            let max = calc_max_header_block_len(self.max_continuation_frames);
            if received.saturating_add(payload_len) > max {
                tracing::debug!("header_block_too_large, max = {}", max);
                return Err(Error::library_go_away_data(
                    Reason::ENHANCE_YOUR_CALM,
                    "header_block_too_large",
                ));
            }
        }

        Ok(())
    }

    /// FERRUM PATCH 005: the same check for a frame that is still arriving, so
    /// that a peer cannot park the payload of a frame that would be refused.
    fn check_incomplete_frame(&self, buf: &[u8]) -> Result<(), Error> {
        if buf.len() < frame::HEADER_LEN {
            return Ok(());
        }
        let payload_len = u32::from_be_bytes([0, buf[0], buf[1], buf[2]]) as usize;
        self.check_header_block(frame::Head::parse(buf).kind(), payload_len)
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
    let payload_len = bytes.len() - frame::HEADER_LEN;

    decoder.check_header_block(head.kind(), payload_len)?;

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
                    block_len: payload_len,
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

            partial.block_len += payload_len;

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
            let bytes = match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Ready(Some(Ok(bytes))) => bytes,
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(map_err(e)))),
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Pending => {
                    self.decoder
                        .check_incomplete_frame(self.inner.read_buffer())?;
                    return Poll::Pending;
                }
            };

            tracing::trace!(read.bytes = bytes.len());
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
mod ferrum_header_block_budget_tests {
    //! FERRUM PATCH 005 (h2-005-header-block-budget).
    use super::*;
    use crate::codec::Codec;
    use bytes::Bytes;
    use tokio::io::{AsyncWrite, ReadBuf};

    const FRAME_SIZES: [usize; 4] = [16_384, 65_536, 131_072, 1_048_576];

    const DATA: u8 = 0x0;
    const HEADERS: u8 = 0x1;
    const PUSH_PROMISE: u8 = 0x5;
    const CONTINUATION: u8 = 0x9;
    const END_HEADERS: u8 = 0x4;

    /// Ferrum's default header limit. It admits five counted CONTINUATION
    /// frames, so seven frames of 16 KiB in all.
    const HEADER_LIMIT: usize = 32_768;
    const BLOCK_LIMIT: usize = 7 * 16_384;

    /// Sends its bytes and then nothing, without closing.
    struct StallingPeer(Bytes);

    impl AsyncRead for StallingPeer {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.0.is_empty() {
                return Poll::Pending;
            }
            let len = self.0.len().min(buf.remaining());
            buf.put_slice(&self.0.split_to(len));
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for StallingPeer {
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

    #[derive(Debug, PartialEq)]
    enum Outcome {
        HeaderBlock { over_size: bool },
        Waiting,
        GoAway(Reason, Bytes),
    }

    fn too_large() -> Outcome {
        Outcome::GoAway(Reason::ENHANCE_YOUR_CALM, "header_block_too_large".into())
    }

    /// What the codec makes of `wire` when the peer then stalls.
    async fn receive(frame_size: usize, header_limit: usize, wire: &[u8]) -> Outcome {
        let peer = StallingPeer(Bytes::copy_from_slice(wire));
        let mut codec: Codec<_, Bytes> = Codec::with_max_recv_frame_size(peer, frame_size);
        codec.set_max_recv_header_list_size(header_limit);
        let next = std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut codec).poll_next(cx)));
        match next.await {
            Poll::Pending => Outcome::Waiting,
            Poll::Ready(Some(Ok(Frame::Headers(headers)))) => Outcome::HeaderBlock {
                over_size: headers.is_over_size(),
            },
            Poll::Ready(Some(Err(Error::GoAway(data, reason, _)))) => Outcome::GoAway(reason, data),
            other => panic!("unexpected result: {:?}", other),
        }
    }

    fn head(kind: u8, flags: u8, len: usize) -> Vec<u8> {
        let mut head = (len as u32).to_be_bytes()[1..].to_vec();
        head.extend_from_slice(&[kind, flags, 0, 0, 0, 1]);
        head
    }

    fn frame(kind: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = head(kind, flags, payload.len());
        frame.extend_from_slice(payload);
        frame
    }

    /// `block` in HEADERS and CONTINUATION frames of up to `fragment` bytes.
    fn fragmented(block: &[u8], fragment: usize) -> Vec<u8> {
        let count = block.chunks(fragment).count();
        let mut wire = Vec::new();
        for (index, piece) in block.chunks(fragment).enumerate() {
            let kind = if index == 0 { HEADERS } else { CONTINUATION };
            let flags = if index + 1 == count { END_HEADERS } else { 0 };
            wire.extend(frame(kind, flags, piece));
        }
        wire
    }

    /// A valid HPACK block of exactly `len` bytes, in fields of 4,000 bytes and
    /// a longer last one. Each field counts 27 bytes more once it is decoded.
    fn header_block(len: usize) -> Vec<u8> {
        const FIELD: usize = 4_000;
        let mut block = Vec::with_capacity(len);
        while block.len() < len {
            let left = len - block.len();
            let field = if left < 2 * FIELD { left } else { FIELD };
            // A literal that is not indexed: its name, then a value whose
            // length takes three bytes.
            let value = field - 11;
            block.extend_from_slice(b"\x00\x06x-fill\x7f");
            block.push(0x80 | ((value - 127) & 0x7f) as u8);
            block.push(((value - 127) >> 7) as u8);
            block.resize(block.len() + value, b'v');
        }
        block
    }

    /// The first `len` bytes of a field that announces a 16 MiB value: nothing
    /// that the decoder could count against the header limit.
    fn unfinished_field(len: usize) -> Vec<u8> {
        let mut block = b"\x00\x01a\x7f\x80\x80\x80\x08".to_vec();
        block.resize(len, b'v');
        block
    }

    /// Without the patch, a 128 KiB frame size admits five counted CONTINUATION
    /// frames at this limit, and this block needs fourteen.
    #[tokio::test]
    async fn a_block_within_the_limit_may_come_in_16_kib_frames_at_any_frame_size() {
        for frame_size in FRAME_SIZES {
            let wire = fragmented(&header_block(256_000), 16_384);
            assert_eq!(
                receive(frame_size, 262_144, &wire).await,
                Outcome::HeaderBlock { over_size: false },
                "frame size {frame_size}"
            );
        }
    }

    /// What 16 KiB frames admit today sets the bound, so none of it is refused.
    /// The block is over the header limit, which is the stream's concern.
    #[tokio::test]
    async fn a_block_that_fills_every_16_kib_frame_is_still_admitted() {
        for frame_size in FRAME_SIZES {
            let wire = fragmented(&header_block(BLOCK_LIMIT), 16_384);
            assert_eq!(wire.len(), 7 * (9 + 16_384));
            assert_eq!(
                receive(frame_size, HEADER_LIMIT, &wire).await,
                Outcome::HeaderBlock { over_size: true },
                "frame size {frame_size}"
            );
        }
    }

    /// The terminal CONTINUATION, which the frame count exempts, is counted.
    #[tokio::test]
    async fn one_byte_over_the_bound_is_refused_in_the_terminal_frame() {
        for frame_size in [65_536, 131_072, 1_048_576] {
            let wire = fragmented(&header_block(BLOCK_LIMIT + 1), BLOCK_LIMIT / 2 + 1);
            assert_eq!(
                receive(frame_size, HEADER_LIMIT, &wire).await,
                too_large(),
                "frame size {frame_size}"
            );
        }
    }

    #[tokio::test]
    async fn an_unfinished_block_holds_no_more_at_a_larger_frame_size() {
        for frame_size in FRAME_SIZES {
            // Six frames are held. The seventh reaches the bound exactly.
            let mut wire = fragmented(&unfinished_field(6 * 16_384), 16_384);
            let last = wire.len() - 16_384 - 9;
            wire[last + 4] = 0; // no END_HEADERS
            wire.extend(head(CONTINUATION, 0, 16_384));
            assert_eq!(
                receive(frame_size, HEADER_LIMIT, &wire).await,
                Outcome::Waiting,
                "frame size {frame_size}"
            );
            if frame_size == 16_384 {
                continue;
            }
            // One byte more is refused from the frame's head, before any of its
            // payload is held.
            wire.truncate(wire.len() - 9);
            wire.extend(head(CONTINUATION, 0, 16_385));
            assert_eq!(
                receive(frame_size, HEADER_LIMIT, &wire).await,
                too_large(),
                "frame size {frame_size}"
            );
        }
    }

    #[tokio::test]
    async fn a_first_frame_over_the_bound_is_refused_from_its_head() {
        for frame_size in [131_072, 1_048_576] {
            for kind in [HEADERS, PUSH_PROMISE] {
                for flags in [0, END_HEADERS] {
                    assert_eq!(
                        receive(frame_size, HEADER_LIMIT, &head(kind, flags, 131_072)).await,
                        too_large(),
                        "frame size {frame_size}, kind {kind}, flags {flags}"
                    );
                }
            }
            // Flow control bounds DATA, so the header limit leaves it alone.
            assert_eq!(
                receive(frame_size, HEADER_LIMIT, &head(DATA, 0, 131_072)).await,
                Outcome::Waiting,
                "frame size {frame_size}"
            );
        }
    }

    #[tokio::test]
    async fn a_frame_that_interrupts_a_block_is_refused_from_its_head() {
        for frame_size in FRAME_SIZES {
            let mut wire = frame(HEADERS, 0, &unfinished_field(100));
            wire.extend(head(DATA, 0, frame_size));
            assert_eq!(
                receive(frame_size, HEADER_LIMIT, &wire).await,
                Outcome::GoAway(Reason::PROTOCOL_ERROR, Bytes::new()),
                "frame size {frame_size}"
            );
        }
    }

    #[tokio::test]
    async fn the_continuation_count_does_not_depend_on_the_frame_size() {
        for frame_size in FRAME_SIZES {
            // 262,144 / 16,384, and a quarter more.
            let mut wire = frame(HEADERS, 0, &unfinished_field(100));
            for _ in 0..20 {
                wire.extend(frame(CONTINUATION, 0, b"v"));
            }
            assert_eq!(
                receive(frame_size, 262_144, &wire).await,
                Outcome::Waiting,
                "frame size {frame_size}"
            );
            wire.extend(frame(CONTINUATION, 0, b"v"));
            assert_eq!(
                receive(frame_size, 262_144, &wire).await,
                Outcome::GoAway(Reason::ENHANCE_YOUR_CALM, "too_many_continuations".into()),
                "frame size {frame_size}"
            );
        }
    }
}
