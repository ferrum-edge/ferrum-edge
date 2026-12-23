use std::{
    future::Future,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::Buf;

#[cfg(feature = "tracing")]
use tracing::trace;

use crate::error::Code;
use crate::proto::frame::{FrameType, SettingsError};
use crate::proto::push::InvalidPushId;
use crate::quic::{InvalidStreamId, StreamErrorIncoming};
use crate::shared_state::SharedState;
use crate::stream::{BufRecvStream, WriteBuf};
use crate::{
    buf::BufList,
    proto::{
        frame::{self, Frame, PayloadLen},
        stream::StreamId,
    },
    quic::{BidiStream, RecvStream, SendStream},
};

/// Decodes Frames from the underlying QUIC stream
pub struct FrameStream<S, B> {
    pub stream: BufRecvStream<S, B>,
    // Already read data from the stream
    decoder: FrameDecoder,
    // None denotes a payload that runs until the stream ends.
    remaining_data: Option<u64>,
    shared: Arc<SharedState>,
}

impl<S, B> FrameStream<S, B> {
    pub fn new(stream: BufRecvStream<S, B>) -> Self {
        Self::with_shared(stream, Arc::default())
    }

    pub(crate) fn with_shared(stream: BufRecvStream<S, B>, shared: Arc<SharedState>) -> Self {
        Self {
            stream,
            decoder: FrameDecoder::default(),
            remaining_data: Some(0),
            shared,
        }
    }

    /// Build a [`FrameStream`] whose decoder refuses a HEADERS, PUSH_PROMISE,
    /// or SETTINGS frame that declares more than `max_buffered_frame_len`
    /// payload bytes (FERRUM PATCH 005).
    ///
    /// [`FrameDecoder::UNBOUNDED_FRAME_LEN`] reproduces [`FrameStream::new`].
    pub fn with_max_buffered_frame_len(
        stream: BufRecvStream<S, B>,
        max_buffered_frame_len: u64,
    ) -> Self {
        let mut frame_stream = Self::new(stream);
        frame_stream.set_max_buffered_frame_len(max_buffered_frame_len);
        frame_stream
    }

    /// Install the receive-side buffered-frame ceiling (FERRUM PATCH 005).
    pub(crate) fn set_max_buffered_frame_len(&mut self, max_buffered_frame_len: u64) {
        self.decoder.max_buffered_frame_len = max_buffered_frame_len;
    }

    pub(crate) fn set_shared(&mut self, shared: Arc<SharedState>) {
        self.shared = shared;
    }

    /// Unwraps the Framed streamer and returns the underlying stream **without** data loss for
    /// partially received/read frames.
    pub fn into_inner(self) -> BufRecvStream<S, B> {
        self.stream
    }
}

impl<S, B> crate::quic::SendStreamStopped for FrameStream<S, B>
where
    S: crate::quic::SendStreamStopped,
{
    // FERRUM PATCH 004: forward the `&self` + `'static` STOP_SENDING watch.
    fn stopped(
        &self,
    ) -> impl Future<Output = Result<Option<u64>, StreamErrorIncoming>> + Send + 'static {
        self.stream.stopped()
    }
}

impl<S, B> FrameStream<S, B>
where
    S: crate::quic::Is0rtt,
{
    /// Checks if the stream was opened in 0-RTT mode
    pub(crate) fn is_0rtt(&self) -> bool {
        self.stream.is_0rtt()
    }
}

impl<S, B> FrameStream<S, B>
where
    S: RecvStream,
{
    /// Polls the stream for the next frame header
    ///
    /// When a frame header is received use `poll_data` to retrieve the frame's data.
    pub fn poll_next(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Frame<PayloadLen>>, FrameStreamError>> {
        self.poll_next_frame(cx, false)
    }

    pub(crate) fn poll_next_frame(
        &mut self,
        cx: &mut Context<'_>,
        require_settings: bool,
    ) -> Poll<Result<Option<Frame<PayloadLen>>, FrameStreamError>> {
        if matches!(self.remaining_data, Some(1..)) && self.is_eos() {
            return Poll::Ready(Err(FrameStreamError::UnexpectedEnd));
        }
        // FERRUM PATCH 003: a frame header requested while a DATA payload is
        // unfinished (for example a trailer read after a connection close
        // interrupted the body) reports the frame as incomplete instead of
        // asserting the caller drained it.
        if self.has_data() {
            return Poll::Ready(Err(FrameStreamError::UnexpectedEnd));
        }

        // Yield even when the transport has more buffered data ready to read.
        let mut steps = 64;
        let mut skip_bytes = 256 * 1024;
        while steps > 0 && skip_bytes > 0 {
            match self.decoder.decode(
                self.stream.buf_mut(),
                &self.shared,
                require_settings,
                &mut steps,
                &mut skip_bytes,
            )? {
                Some(Frame::Data(PayloadLen(len))) => {
                    self.remaining_data = Some(len);
                    return Poll::Ready(Ok(Some(Frame::Data(PayloadLen(len)))));
                }
                frame @ Some(Frame::WebTransportStream(_)) => {
                    self.remaining_data = None;
                    return Poll::Ready(Ok(frame));
                }
                Some(frame) => return Poll::Ready(Ok(Some(frame))),
                None if steps == 0 || skip_bytes == 0 => break,
                None => {}
            }

            steps -= 1;
            match self.try_recv(cx)? {
                // Received a chunk but the frame is incomplete, poll until we get `Pending`.
                Poll::Ready(false) => continue,
                Poll::Pending => return Poll::Pending,
                Poll::Ready(true) => {
                    if self.decoder.skip_remaining != 0 || self.stream.buf().has_remaining() {
                        // FIN arrived before the frame header or payload completed.
                        return Poll::Ready(Err(FrameStreamError::UnexpectedEnd));
                    } else {
                        return Poll::Ready(Ok(None));
                    }
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// Retrieves the next chunk of the current payload.
    ///
    /// Returns `UnexpectedEnd` if the stream ends before the declared length is received.
    pub fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<impl Buf>, FrameStreamError>> {
        if !self.has_data() {
            return Poll::Ready(Ok(None));
        };

        let end = if self.stream.buf().has_remaining() {
            self.stream.is_eos()
        } else {
            match self.try_recv(cx) {
                Poll::Ready(Ok(end)) => end,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        };
        let data = self.stream.buf_mut().take_chunk(
            self.remaining_data
                .and_then(|len| usize::try_from(len).ok())
                .unwrap_or(usize::MAX),
        );

        match (data, end, self.remaining_data) {
            (None, true, None) => Poll::Ready(Ok(None)),
            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.1
            //# When a stream terminates cleanly, if the last frame on the
            //# stream was truncated, this MUST be treated as a connection
            //# error of type H3_FRAME_ERROR.
            (None, true, Some(_)) => Poll::Ready(Err(FrameStreamError::UnexpectedEnd)),
            (None, false, _) => Poll::Pending,
            (Some(d), true, Some(remaining))
                if (d.remaining() as u64) < remaining && !self.stream.buf_mut().has_remaining() =>
            {
                Poll::Ready(Err(FrameStreamError::UnexpectedEnd))
            }
            (Some(d), _, remaining) => {
                self.remaining_data = remaining.map(|remaining| remaining - d.remaining() as u64);
                Poll::Ready(Ok(Some(d)))
            }
        }
    }

    /// Stops the underlying stream with the provided error code
    pub(crate) fn stop_sending(&mut self, error_code: Code) {
        self.stream.stop_sending(error_code.into());
    }

    pub(crate) fn has_data(&self) -> bool {
        self.remaining_data != Some(0)
    }

    pub(crate) fn is_eos(&self) -> bool {
        self.stream.is_eos()
            && self.decoder.skip_remaining == 0
            && !self.stream.buf().has_remaining()
    }

    fn try_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<bool, FrameStreamError>> {
        if self.stream.is_eos() {
            return Poll::Ready(Ok(true));
        }
        match self.stream.poll_read(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(FrameStreamError::Quic(e))),
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(eos)) => Poll::Ready(Ok(eos)),
        }
    }

    pub fn id(&self) -> StreamId {
        self.stream.recv_id()
    }
}

impl<T, B> SendStream<B> for FrameStream<T, B>
where
    T: SendStream<B>,
    B: Buf,
{
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.stream.poll_ready(cx)
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        self.stream.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.stream.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.stream.reset(reset_code)
    }

    fn send_id(&self) -> StreamId {
        self.stream.send_id()
    }
}

impl<S, B> FrameStream<S, B>
where
    S: BidiStream<B>,
    B: Buf,
{
    pub(crate) fn split(self) -> (FrameStream<S::SendStream, B>, FrameStream<S::RecvStream, B>) {
        let (send, recv) = self.stream.split();
        let max_buffered_frame_len = self.decoder.max_buffered_frame_len;
        (
            FrameStream {
                stream: send,
                decoder: FrameDecoder::with_max_buffered_frame_len(max_buffered_frame_len),
                remaining_data: Some(0),
                shared: self.shared.clone(),
            },
            FrameStream {
                stream: recv,
                decoder: self.decoder,
                remaining_data: self.remaining_data,
                shared: self.shared,
            },
        )
    }
}

pub struct FrameDecoder {
    expected: Option<usize>,
    skip_remaining: u64,
    /// FERRUM PATCH 005: receive-side ceiling on the DECLARED payload length
    /// of a HEADERS, PUSH_PROMISE, or SETTINGS frame, which this decoder has
    /// to accumulate whole before it can be interpreted. It narrows upstream's
    /// fixed per-type limits to the application's header policy.
    ///
    /// Defaults to [`FrameDecoder::UNBOUNDED_FRAME_LEN`], which leaves only the
    /// upstream limits in force.
    max_buffered_frame_len: u64,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::with_max_buffered_frame_len(Self::UNBOUNDED_FRAME_LEN)
    }
}

impl FrameDecoder {
    /// The ceiling value that applies no receive-side bound beyond upstream's
    /// fixed per-type limits.
    pub const UNBOUNDED_FRAME_LEN: u64 = u64::MAX;

    /// Build a decoder that refuses a HEADERS, PUSH_PROMISE, or SETTINGS frame
    /// declaring more than `max_buffered_frame_len` payload bytes.
    pub fn with_max_buffered_frame_len(max_buffered_frame_len: u64) -> Self {
        Self {
            expected: None,
            skip_remaining: 0,
            max_buffered_frame_len,
        }
    }

    fn decode<B: Buf>(
        &mut self,
        src: &mut BufList<B>,
        shared: &SharedState,
        require_settings: bool,
        steps: &mut usize,
        skip_bytes: &mut usize,
    ) -> Result<Option<Frame<PayloadLen>>, FrameStreamError> {
        // Decode in a loop since we ignore unknown frames, and there may be
        // other frames already in our BufList.
        while *steps > 0 && *skip_bytes > 0 && src.has_remaining() {
            *steps -= 1;
            if self.skip_remaining != 0 {
                let len = self
                    .skip_remaining
                    .min(*skip_bytes as u64)
                    .min(src.chunk().len() as u64);
                src.advance(len as usize);
                self.skip_remaining -= len;
                *skip_bytes -= len as usize;
                continue;
            }

            if let Some(min) = self.expected {
                if src.remaining() < min {
                    return Ok(None);
                }
            }

            let (pos, decoded) = {
                //= https://www.rfc-editor.org/rfc/rfc9114#section-6.2.1
                //# If the first frame of the control stream is any other frame type, this
                //# MUST be treated as a connection error of type H3_MISSING_SETTINGS.
                if require_settings {
                    match FrameType::decode(&mut src.cursor()) {
                        Ok(FrameType::SETTINGS) => {}
                        Ok(_) => {
                            return Err(FrameStreamError::Proto(
                                FrameProtocolError::MissingSettings,
                            ))
                        }
                        Err(_) => return Ok(None),
                    }
                }
                let mut cur = src.cursor();
                let decoded = Frame::decode_bounded(&mut cur, self.max_buffered_frame_len);
                (cur.position(), decoded)
            };

            match decoded {
                Err(frame::FrameError::UnknownFrame { ty: _ty, len }) => {
                    //= https://www.rfc-editor.org/rfc/rfc9114#section-4.1
                    //# Frames of unknown types (Section 9), including reserved frames
                    //# (Section 7.2.8) MAY be sent on a request or push stream before,
                    //# after, or interleaved with other frames described in this section.
                    //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.8
                    //# Endpoints MUST
                    //# NOT consider these frames to have any meaning upon receipt.
                    //= https://www.rfc-editor.org/rfc/rfc9114#section-10.5
                    //# An endpoint MAY treat activity that is suspicious as a connection
                    //# error of type H3_EXCESSIVE_LOAD, but false positives will result in
                    //# disrupting valid connections and requests.
                    if !shared.allow_ignored_frame(len) {
                        return Err(FrameStreamError::Proto(FrameProtocolError::ExcessiveLoad));
                    }

                    #[cfg(feature = "tracing")]
                    trace!("ignore unknown frame type {:#x}", _ty);

                    src.advance(pos);
                    self.expected = None;
                    self.skip_remaining = len;
                }
                Err(frame::FrameError::ExcessiveLoad) => {
                    return Err(FrameStreamError::Proto(FrameProtocolError::ExcessiveLoad));
                }
                Err(frame::FrameError::Incomplete(min)) => {
                    self.expected = Some(min);
                    return Ok(None);
                }
                Ok(frame) => {
                    src.advance(pos);
                    self.expected = None;
                    return Ok(Some(frame));
                }
                // -------------- Map the error Values --------------
                Err(frame::FrameError::InvalidStreamId(e)) => {
                    return Err(FrameStreamError::Proto(
                        FrameProtocolError::InvalidStreamId(e),
                    ));
                }
                Err(frame::FrameError::InvalidPushId(e)) => {
                    return Err(FrameStreamError::Proto(FrameProtocolError::InvalidPushId(
                        e,
                    )));
                }
                Err(frame::FrameError::Settings(e)) => {
                    return Err(FrameStreamError::Proto(FrameProtocolError::Settings(e)));
                }
                Err(frame::FrameError::UnsupportedFrame(ty)) => {
                    return Err(FrameStreamError::Proto(FrameProtocolError::ForbiddenFrame(
                        ty,
                    )));
                }
                Err(frame::FrameError::InvalidFrameValue) => {
                    return Err(FrameStreamError::Proto(
                        FrameProtocolError::InvalidFrameValue,
                    ));
                }
                Err(frame::FrameError::Malformed) => {
                    return Err(FrameStreamError::Proto(FrameProtocolError::Malformed));
                }
            }
        }
        Ok(None)
    }
}

#[derive(Debug)]
/// Errors that can occur while decoding frames
pub enum FrameStreamError {
    Proto(FrameProtocolError),
    Quic(StreamErrorIncoming),
    UnexpectedEnd,
}

#[derive(Debug, PartialEq)]
/// Protocol specific errors that can occur while decoding frames in a stream
pub enum FrameProtocolError {
    Malformed,
    ExcessiveLoad,
    MissingSettings,
    ForbiddenFrame(u64), // Known (http2) frames that should generate an error
    InvalidFrameValue,
    Settings(SettingsError),
    InvalidStreamId(InvalidStreamId),
    InvalidPushId(InvalidPushId),
}

#[cfg(test)]
mod tests {
    use super::*;

    use assert_matches::assert_matches;
    use bytes::{BufMut, Bytes, BytesMut};
    use futures_util::future::poll_fn;
    use std::{
        cell::Cell,
        collections::VecDeque,
        rc::Rc,
        sync::atomic::{AtomicUsize, Ordering},
        task::{Wake, Waker},
    };

    use crate::{
        connection::RequestStream,
        error::{ConnectionError, LocalError, StreamError},
        proto::{coding::Encode, frame::FrameType, varint::VarInt},
    };

    // Decoder

    fn decode<B: Buf>(
        decoder: &mut FrameDecoder,
        buf: &mut BufList<B>,
    ) -> Result<Option<Frame<PayloadLen>>, FrameStreamError> {
        decoder.decode(
            buf,
            &SharedState::default(),
            false,
            &mut 64,
            &mut (256 * 1024),
        )
    }

    #[test]
    fn one_frame() {
        let mut buf = BytesMut::with_capacity(16);
        Frame::headers(&b"salut"[..]).encode_with_payload(&mut buf);
        let mut buf = BufList::from(buf);

        let mut decoder = FrameDecoder::default();
        assert_matches!(decode(&mut decoder, &mut buf), Ok(Some(Frame::Headers(_))));
    }

    #[test]
    fn incomplete_frame() {
        let frame = Frame::headers(&b"salut"[..]);

        let mut buf = BytesMut::with_capacity(16);
        frame.encode(&mut buf);
        buf.truncate(buf.len() - 1);
        let mut buf = BufList::from(buf);

        let mut decoder = FrameDecoder::default();
        assert_matches!(decode(&mut decoder, &mut buf), Ok(None));
    }

    #[test]
    fn header_spread_multiple_buf() {
        let mut buf = BytesMut::with_capacity(16);
        Frame::headers(&b"salut"[..]).encode_with_payload(&mut buf);
        let mut buf_list = BufList::new();
        // Cut buffer between type and length
        buf_list.push(&buf[..1]);
        buf_list.push(&buf[1..]);

        let mut decoder = FrameDecoder::default();
        assert_matches!(
            decode(&mut decoder, &mut buf_list),
            Ok(Some(Frame::Headers(_)))
        );
    }

    #[test]
    fn varint_spread_multiple_buf() {
        let mut buf = BytesMut::with_capacity(16);
        Frame::headers("salut".repeat(1024)).encode_with_payload(&mut buf);

        let mut buf_list = BufList::new();
        // Cut buffer in the middle of length's varint
        buf_list.push(&buf[..2]);
        buf_list.push(&buf[2..]);

        let mut decoder = FrameDecoder::default();
        assert_matches!(
            decode(&mut decoder, &mut buf_list),
            Ok(Some(Frame::Headers(_)))
        );
    }

    #[test]
    fn two_frames_then_incomplete() {
        let mut buf = BytesMut::with_capacity(64);
        Frame::headers(&b"header"[..]).encode_with_payload(&mut buf);
        Frame::Data(&b"body"[..]).encode_with_payload(&mut buf);
        Frame::headers(&b"trailer"[..]).encode_with_payload(&mut buf);

        buf.truncate(buf.len() - 1);
        let mut buf = BufList::from(buf);

        let mut decoder = FrameDecoder::default();
        assert_matches!(decode(&mut decoder, &mut buf), Ok(Some(Frame::Headers(_))));
        assert_matches!(
            decode(&mut decoder, &mut buf),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );
        assert_matches!(decode(&mut decoder, &mut buf), Ok(None));
    }

    // ---------------------------------------------------------------
    // Receive-side buffered-frame ceiling (Ferrum patch 005)
    // ---------------------------------------------------------------

    const FRAME_TYPE_DATA: u64 = 0x00;
    const FRAME_TYPE_HEADERS: u64 = 0x01;
    const FRAME_TYPE_SETTINGS: u64 = 0x04;
    /// A reserved "grease" type: unknown to h3, so the decoder's skip arm.
    const FRAME_TYPE_UNKNOWN: u64 = 0x21;

    /// Encode only a frame header: the type varint followed by a DECLARED
    /// payload length. No payload byte follows, which is the attacker shape:
    /// declare a large frame, then stream bytes into it.
    fn ferrum_declared_frame_header(ty: u64, len: u64) -> BytesMut {
        use crate::proto::varint::BufMutExt as _;

        let mut buf = BytesMut::with_capacity(32);
        buf.write_var(ty);
        buf.write_var(len);
        buf
    }

    /// A HEADERS frame whose declared length is above the configured ceiling,
    /// but well inside upstream's fixed 1 MiB limit, is refused the moment its
    /// length varint is decoded: nothing is consumed and no accumulation
    /// target is armed.
    #[test]
    fn ferrum_max_buffered_frame_len_refuses_declared_headers_before_buffering() {
        let header = ferrum_declared_frame_header(FRAME_TYPE_HEADERS, 32 * 1024);
        let header_len = header.len();
        let mut buf = BufList::from(header);

        let mut decoder = FrameDecoder::with_max_buffered_frame_len(16 * 1024);

        assert_matches!(
            decode(&mut decoder, &mut buf),
            Err(FrameStreamError::Proto(FrameProtocolError::ExcessiveLoad))
        );
        assert_eq!(buf.remaining(), header_len);
        assert_eq!(decoder.expected, None);
    }

    /// The same declared length parks on the payload under the stock decoder,
    /// so the refusal above is the configured ceiling and not upstream's limit.
    #[test]
    fn ferrum_default_frame_decoder_keeps_upstream_limits_only() {
        let mut buf = BufList::from(ferrum_declared_frame_header(FRAME_TYPE_HEADERS, 32 * 1024));

        let mut decoder = FrameDecoder::default();

        assert_matches!(decode(&mut decoder, &mut buf), Ok(None));
        assert!(decoder.expected.is_some());
    }

    /// SETTINGS on the peer control stream is decoded under the same ceiling.
    #[test]
    fn ferrum_max_buffered_frame_len_refuses_declared_settings_before_buffering() {
        let mut buf = BufList::from(ferrum_declared_frame_header(FRAME_TYPE_SETTINGS, 8 * 1024));

        let mut decoder = FrameDecoder::with_max_buffered_frame_len(4096);

        assert_matches!(
            decode(&mut decoder, &mut buf),
            Err(FrameStreamError::Proto(FrameProtocolError::ExcessiveLoad))
        );
        assert_eq!(decoder.expected, None);
    }

    /// The ceiling only narrows upstream's limit: a configured value above
    /// 1 MiB still refuses a HEADERS frame upstream refuses.
    #[test]
    fn ferrum_max_buffered_frame_len_never_widens_the_upstream_limit() {
        let mut buf = BufList::from(ferrum_declared_frame_header(
            FRAME_TYPE_HEADERS,
            1024 * 1024 + 1,
        ));

        let mut decoder = FrameDecoder::with_max_buffered_frame_len(u64::MAX);

        assert_matches!(
            decode(&mut decoder, &mut buf),
            Err(FrameStreamError::Proto(FrameProtocolError::ExcessiveLoad))
        );
    }

    /// A declared length exactly AT the ceiling is legal and still decodes.
    #[test]
    fn ferrum_headers_frame_at_the_max_buffered_frame_len_is_accepted() {
        const CAP: usize = 1024;

        let mut buf = BytesMut::with_capacity(CAP + 16);
        Frame::headers(vec![0x2a_u8; CAP]).encode_with_payload(&mut buf);
        let mut buf = BufList::from(buf);

        let mut decoder = FrameDecoder::with_max_buffered_frame_len(CAP as u64);

        assert_matches!(
            decode(&mut decoder, &mut buf),
            Ok(Some(Frame::Headers(payload))) if payload.len() == CAP
        );
    }

    /// One byte over the ceiling is refused, so the bound is exact.
    #[test]
    fn ferrum_headers_frame_one_byte_over_the_max_buffered_frame_len_is_refused() {
        const CAP: usize = 1024;

        let mut buf = BytesMut::with_capacity(CAP + 16);
        Frame::headers(vec![0x2a_u8; CAP + 1]).encode_with_payload(&mut buf);
        let mut buf = BufList::from(buf);

        let mut decoder = FrameDecoder::with_max_buffered_frame_len(CAP as u64);

        assert_matches!(
            decode(&mut decoder, &mut buf),
            Err(FrameStreamError::Proto(FrameProtocolError::ExcessiveLoad))
        );
    }

    /// DATA payloads are streamed to the caller, never accumulated by the
    /// decoder, so a body far larger than the header ceiling keeps flowing.
    #[test]
    fn ferrum_data_frame_length_is_not_bounded_by_max_buffered_frame_len() {
        let declared: u64 = 64 * 1024 * 1024;
        let mut buf = BufList::from(ferrum_declared_frame_header(FRAME_TYPE_DATA, declared));

        let mut decoder = FrameDecoder::with_max_buffered_frame_len(16 * 1024);

        assert_matches!(
            decode(&mut decoder, &mut buf),
            Ok(Some(Frame::Data(PayloadLen(len)))) if len == declared
        );
    }

    /// Unknown frames are skipped without buffering (upstream's streaming
    /// skip), so the ceiling does not apply to them.
    #[test]
    fn ferrum_unknown_frame_is_skipped_not_bounded_by_max_buffered_frame_len() {
        let mut buf = BufList::from(ferrum_declared_frame_header(FRAME_TYPE_UNKNOWN, 64 * 1024));

        let mut decoder = FrameDecoder::with_max_buffered_frame_len(16 * 1024);

        assert_matches!(decode(&mut decoder, &mut buf), Ok(None));
        assert_eq!(decoder.expected, None);
        assert_eq!(decoder.skip_remaining, 64 * 1024);
    }

    // FrameStream

    macro_rules! assert_poll_matches {
        ($poll_fn:expr, $match:pat) => {
            assert_matches!(
                poll_fn($poll_fn).await,
                $match
            );
        };
        ($poll_fn:expr, $match:pat if $cond:expr ) => {
            assert_matches!(
                poll_fn($poll_fn).await,
                $match if $cond
            );
        }
    }

    /// End-to-end through `FrameStream` (Ferrum patch 005): the refusal
    /// surfaces on `poll_next`, and the split receive half keeps the ceiling.
    #[tokio::test]
    async fn ferrum_frame_stream_refuses_declared_frame_above_the_ceiling() {
        let mut recv = FakeRecv::default();
        recv.chunk(ferrum_declared_frame_header(FRAME_TYPE_HEADERS, 32 * 1024).freeze());
        // The peer keeps writing payload for the frame it declared.
        recv.chunk(Bytes::from(vec![0x5a_u8; 4096]));

        let mut stream: FrameStream<_, ()> =
            FrameStream::with_max_buffered_frame_len(BufRecvStream::new(recv), 16 * 1024);

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Err(FrameStreamError::Proto(FrameProtocolError::ExcessiveLoad))
        );
    }

    #[tokio::test]
    async fn poll_full_request() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        Frame::headers(&b"header"[..]).encode_with_payload(&mut buf);
        Frame::Data(&b"body"[..]).encode_with_payload(&mut buf);
        Frame::headers(&b"trailer"[..]).encode_with_payload(&mut buf);
        recv.chunk(buf.freeze());

        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(|cx| stream.poll_next(cx), Ok(Some(Frame::Headers(_))));
        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if b.remaining() == 4
        );
        assert_poll_matches!(|cx| stream.poll_next(cx), Ok(Some(Frame::Headers(_))));
    }

    #[tokio::test]
    async fn poll_next_applies_backpressure_before_reading_more_chunks() {
        const CHUNK_COUNT: usize = 64;
        const FRAMES_PER_CHUNK: usize = 16;
        const FRAME_PAYLOAD_SIZE: usize = 1024;

        let mut encoded_chunk = BytesMut::new();
        let payload = Bytes::from(vec![0_u8; FRAME_PAYLOAD_SIZE]);
        for _ in 0..FRAMES_PER_CHUNK {
            Frame::headers(payload.clone()).encode_with_payload(&mut encoded_chunk);
        }
        let encoded_chunk = encoded_chunk.freeze();
        let max_buffered = encoded_chunk.len();

        let mut recv = FakeRecv::default();
        for _ in 0..CHUNK_COUNT {
            recv.chunk(encoded_chunk.clone());
        }
        let transport_polls = recv.poll_count.clone();

        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        // Model a consumer that processes one frame per wake while the
        // transport can provide chunks containing many complete frames.
        for _ in 0..CHUNK_COUNT {
            assert_poll_matches!(|cx| stream.poll_next(cx), Ok(Some(Frame::Headers(_))));
        }

        let buffered = stream.stream.buf().remaining();
        assert!(
            buffered <= max_buffered,
            "frame buffering grew past one transport chunk: {buffered} > {max_buffered}"
        );
        assert_eq!(
            transport_polls.get(),
            CHUNK_COUNT.div_ceil(FRAMES_PER_CHUNK),
            "transport was polled while complete frames were still buffered"
        );
    }

    #[tokio::test]
    async fn poll_next_incomplete_frame() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        Frame::headers(&b"header"[..]).encode_with_payload(&mut buf);
        let mut buf = buf.freeze();
        recv.chunk(buf.split_to(buf.len() - 1));
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Err(FrameStreamError::UnexpectedEnd)
        );
    }

    // FERRUM PATCH 003: upstream asserted here; an unfinished DATA payload is
    // now reported as an incomplete frame.
    #[tokio::test]
    async fn poll_next_reamining_data() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        FrameType::DATA.encode(&mut buf);
        VarInt::from(4u32).encode(&mut buf);
        recv.chunk(buf.freeze());
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );

        // There is still data to consume, so poll_next reports an incomplete frame.
        assert!(matches!(
            poll_fn(|cx| stream.poll_next(cx)).await,
            Err(FrameStreamError::UnexpectedEnd)
        ));
    }

    #[tokio::test]
    async fn poll_data_split() {
        let mut recv = FakeRecv::default();
        let poll_count = recv.poll_count.clone();
        let mut buf = BytesMut::with_capacity(64);

        // Body is split into two bufs
        Frame::Data(Bytes::from("body")).encode_with_payload(&mut buf);

        let mut buf = buf.freeze();
        recv.chunk(buf.split_to(buf.len() - 2));
        recv.chunk(buf);
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        // We get the total size of data about to be received
        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );

        // Then we get parts of body, chunked as they arrived
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if b.remaining() == 2
        );
        assert_eq!(poll_count.get(), 1);
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if b.remaining() == 2
        );
        assert_eq!(poll_count.get(), 2);
    }

    #[tokio::test]
    async fn poll_data_unexpected_end() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        // Truncated body
        FrameType::DATA.encode(&mut buf);
        VarInt::from(4u32).encode(&mut buf);
        buf.put_slice(&b"b"[..]);
        recv.chunk(buf.freeze());
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if &*b == b"b"
        );
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Err(FrameStreamError::UnexpectedEnd)
        );
    }

    #[tokio::test]
    async fn poll_data_truncated_when_end_arrives_after_the_data() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::new();

        FrameType::DATA.encode(&mut buf);
        VarInt::from(4u32).encode(&mut buf);
        recv.chunk(buf.freeze());
        recv.chunk(Bytes::from_static(b"b"));
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if b.remaining() == 1
        );
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Err(FrameStreamError::UnexpectedEnd)
        );
        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Err(FrameStreamError::UnexpectedEnd)
        );
    }

    #[tokio::test]
    async fn poll_webtransport_data_until_end() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::new();

        FrameType::WEBTRANSPORT_BI_STREAM.encode(&mut buf);
        VarInt::from(0u32).encode(&mut buf);
        buf.put_slice(b"b");
        recv.chunk(buf.freeze());
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::WebTransportStream(_)))
        );
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if b.remaining() == 1
        );
        assert_poll_matches!(|cx| to_bytes(stream.poll_data(cx)), Ok(None));
    }

    fn frame_header(ty: FrameType, len: u64) -> Bytes {
        use crate::proto::varint::BufMutExt as _;

        let mut header = BytesMut::new();
        ty.encode(&mut header);
        header.write_var(len);
        header.freeze()
    }

    #[test]
    fn oversized_frames_are_rejected_before_reading_payload() {
        for ty in [
            FrameType::HEADERS,
            FrameType::PUSH_PROMISE,
            FrameType::SETTINGS,
            FrameType::RESERVED,
        ] {
            let mut recv = FakeRecv::default();
            recv.chunk(frame_header(ty, (1 << 62) - 1));
            recv.chunk(Bytes::from_static(b"unread"));
            let reads = recv.poll_count.clone();
            let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));
            let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());

            assert_matches!(
                stream.poll_next(&mut cx),
                Poll::Ready(Err(FrameStreamError::Proto(
                    FrameProtocolError::ExcessiveLoad
                )))
            );
            assert_eq!(reads.get(), 1);
        }
    }

    #[tokio::test]
    async fn incomplete_unknown_frame_is_drained_across_polls() {
        //= https://www.rfc-editor.org/rfc/rfc9114#section-7.1
        //= type=test
        //# When a stream terminates cleanly, if the last frame on the
        //# stream was truncated, this MUST be treated as a connection
        //# error of type H3_FRAME_ERROR.
        let mut recv = FakeRecv::default();
        recv.chunk(frame_header(FrameType::RESERVED, 8 << 20));
        let block = Bytes::from(vec![0; 1 << 20]);
        for _ in 0..4 {
            recv.chunk(block.clone());
        }
        let reads = recv.poll_count.clone();
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());
        assert_matches!(stream.poll_next(&mut cx), Poll::Pending);
        assert_eq!(reads.get(), 2);
        assert!(stream.stream.buf().remaining() < block.len());
        assert_matches!(
            poll_fn(|cx| stream.poll_next(cx)).await,
            Err(FrameStreamError::UnexpectedEnd)
        );
        assert!(!stream.stream.buf().has_remaining());
    }

    #[tokio::test]
    async fn empty_unknown_frames_yield_and_resume_at_the_next_frame() {
        let mut chunk = BytesMut::new();
        let empty_frame = frame_header(FrameType::RESERVED, 0);
        for _ in 0..128 {
            chunk.extend_from_slice(&empty_frame);
        }
        Frame::headers("headers").encode_with_payload(&mut chunk);
        let mut recv = FakeRecv::default();
        recv.chunk(chunk.freeze());
        let reads = recv.poll_count.clone();
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());
        assert_matches!(stream.poll_next(&mut cx), Poll::Pending);
        assert_matches!(
            poll_fn(|cx| stream.poll_next(cx)).await,
            Ok(Some(Frame::Headers(_)))
        );
        assert_eq!(reads.get(), 1);
    }

    #[test]
    fn unknown_frame_cannot_precede_settings() {
        //= https://www.rfc-editor.org/rfc/rfc9114#section-6.2.1
        //= type=test
        //# If the first frame of the control stream is any other frame type, this
        //# MUST be treated as a connection error of type H3_MISSING_SETTINGS.
        let mut recv = FakeRecv::default();
        recv.chunk(frame_header(FrameType::RESERVED, 6));
        recv.chunk(Bytes::from_static(b"unread"));
        let reads = recv.poll_count.clone();
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));
        let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());

        assert_matches!(
            stream.poll_next_frame(&mut cx, true),
            Poll::Ready(Err(FrameStreamError::Proto(
                FrameProtocolError::MissingSettings
            )))
        );
        assert_eq!(reads.get(), 1);
    }

    #[test]
    fn unknown_frame_budget_is_shared_across_streams() {
        let shared = Arc::new(SharedState::default());
        let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());
        let mut first = FakeRecv::default();
        first.chunk(frame_header(FrameType::RESERVED, 9 << 20));
        first.chunk(Bytes::from(vec![0; 1 << 20]));
        let mut first: FrameStream<_, ()> =
            FrameStream::with_shared(BufRecvStream::new(first), shared.clone());
        assert_matches!(first.poll_next(&mut cx), Poll::Pending);

        let mut second = FakeRecv::default();
        second.chunk(frame_header(FrameType::RESERVED, 9 << 20));
        let mut second: FrameStream<_, ()> =
            FrameStream::with_shared(BufRecvStream::new(second), shared);
        assert_matches!(
            second.poll_next(&mut cx),
            Poll::Ready(Err(FrameStreamError::Proto(
                FrameProtocolError::ExcessiveLoad
            )))
        );
    }

    #[tokio::test]
    async fn poll_data_ignores_unknown_frames() {
        use crate::proto::varint::BufMutExt as _;

        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        // grease a lil
        crate::proto::frame::FrameType::grease().encode(&mut buf);
        buf.write_var(0);

        // grease with some data
        crate::proto::frame::FrameType::grease().encode(&mut buf);
        buf.write_var(6);
        buf.put_slice(b"grease");

        // Body
        Frame::Data(Bytes::from("body")).encode_with_payload(&mut buf);

        recv.chunk(buf.freeze());
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if &*b == b"body"
        );
    }

    // ---------------------------------------------------------------
    // Empty DATA frames in a body (Ferrum patch 007)
    // ---------------------------------------------------------------

    /// An empty DATA frame as it is on the wire: type 0, length 0.
    const EMPTY_DATA_FRAME: &[u8] = &[0x00, 0x00];

    /// A request stream whose transport delivers `chunks`, then `error`, or FIN
    /// without one. Also returns the count of transport reads.
    fn ferrum_body_stream(
        chunks: impl IntoIterator<Item = &'static [u8]>,
        error: Option<StreamErrorIncoming>,
    ) -> (RequestStream<FakeRecv, ()>, Rc<Cell<usize>>) {
        let mut recv = FakeRecv {
            error,
            ..FakeRecv::default()
        };
        for chunk in chunks {
            recv.chunk(Bytes::from_static(chunk));
        }
        let reads = recv.poll_count.clone();
        let stream = FrameStream::new(BufRecvStream::new(recv));
        let stream = RequestStream::new(stream, u64::MAX, Arc::default(), false);
        (stream, reads)
    }

    fn ferrum_poll_body(
        stream: &mut RequestStream<FakeRecv, ()>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamError>> {
        stream
            .poll_recv_data(cx)
            .map_ok(|data| data.map(|mut data| data.copy_to_bytes(data.remaining())))
    }

    /// Read a body to its end the way every caller does: until `None`.
    async fn ferrum_read_body(
        stream: &mut RequestStream<FakeRecv, ()>,
    ) -> Result<Vec<u8>, StreamError> {
        let mut body = Vec::new();
        while let Some(data) = poll_fn(|cx| ferrum_poll_body(stream, cx)).await? {
            assert!(!data.is_empty(), "an empty DATA frame must not surface");
            body.extend_from_slice(&data);
        }
        Ok(body)
    }

    #[tokio::test]
    async fn ferrum_empty_data_frames_do_not_end_the_body() {
        let bodies: [(&str, &'static [u8]); 5] = [
            ("in the middle", b"\x00\x01a\x00\x00\x00\x01b"),
            ("first", b"\x00\x00\x00\x02ab"),
            (
                "several in a row",
                b"\x00\x01a\x00\x00\x00\x00\x00\x00\x00\x01b",
            ),
            ("before FIN", b"\x00\x02ab\x00\x00"),
            (
                "around an ignored frame",
                b"\x00\x01a\x00\x00\x21\x01x\x00\x00\x00\x01b",
            ),
        ];
        for (case, wire) in bodies {
            // As one transport chunk, then byte by byte.
            for chunk_len in [wire.len(), 1] {
                let (mut stream, _) = ferrum_body_stream(wire.chunks(chunk_len), None);
                let body = ferrum_read_body(&mut stream).await.expect(case);
                assert_eq!(body, b"ab", "{case}, {chunk_len}-byte chunks");
            }
        }

        // A body of empty DATA frames only is an empty body.
        let (mut stream, _) = ferrum_body_stream([EMPTY_DATA_FRAME; 2], None);
        assert_eq!(ferrum_read_body(&mut stream).await.unwrap(), b"");
    }

    #[tokio::test]
    async fn ferrum_empty_data_frame_before_trailers_keeps_the_trailers() {
        // HEADERS: a QPACK prefix and one literal field line, `x: y`.
        let wire = b"\x00\x02ab\x00\x00\x01\x06\x00\x00\x21x\x01y";
        let (mut stream, _) = ferrum_body_stream([&wire[..]], None);

        assert_eq!(ferrum_read_body(&mut stream).await.unwrap(), b"ab");
        let trailers = poll_fn(|cx| stream.poll_recv_trailers(cx)).await;
        let trailers = trailers.unwrap().expect("trailers");
        assert_eq!(trailers.len(), 1);
        assert_eq!(trailers["x"], "y");
    }

    /// The 64-frame budget is per poll: a long run yields, wakes its task, and
    /// still reaches the body behind it.
    #[test]
    fn ferrum_a_run_of_empty_data_frames_yields_and_completes() {
        #[derive(Default)]
        struct CountWakes(AtomicUsize);

        impl Wake for CountWakes {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        // One transport chunk per frame, so reads count the frames taken.
        let run = std::iter::repeat(EMPTY_DATA_FRAME).take(130);
        let (mut stream, reads) = ferrum_body_stream(run.chain([&b"\x00\x02ab"[..]]), None);
        let wakes = Arc::new(CountWakes::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);

        for yielded in 1..=2 {
            assert_matches!(ferrum_poll_body(&mut stream, &mut cx), Poll::Pending);
            assert_eq!(reads.get(), yielded * 64);
            assert_eq!(wakes.0.load(Ordering::Relaxed), yielded);
        }
        assert_matches!(
            ferrum_poll_body(&mut stream, &mut cx),
            Poll::Ready(Ok(Some(data))) if &*data == b"ab"
        );
        assert_matches!(
            ferrum_poll_body(&mut stream, &mut cx),
            Poll::Ready(Ok(None))
        );
        assert_eq!(wakes.0.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn ferrum_errors_after_an_empty_data_frame_still_surface() {
        let malformed: [(&str, &'static [u8], Code); 4] = [
            (
                "truncated payload",
                b"\x00\x00\x00\x04b",
                Code::H3_FRAME_ERROR,
            ),
            ("missing payload", b"\x00\x00\x00\x04", Code::H3_FRAME_ERROR),
            (
                "truncated frame header",
                b"\x00\x00\x00",
                Code::H3_FRAME_ERROR,
            ),
            (
                "SETTINGS on a request stream",
                b"\x00\x00\x04\x00",
                Code::H3_FRAME_UNEXPECTED,
            ),
        ];
        for (case, wire, expected) in malformed {
            let (mut stream, _) = ferrum_body_stream([wire], None);
            match ferrum_read_body(&mut stream).await {
                Err(StreamError::ConnectionError(ConnectionError::Local {
                    error: LocalError::Application { code, .. },
                })) => assert_eq!(code, expected, "{case}"),
                other => panic!("{case}: {other:?}"),
            }
        }

        // A reset is not the end of the body either.
        let reset = StreamErrorIncoming::StreamTerminated {
            error_code: Code::H3_REQUEST_CANCELLED.value(),
        };
        let (mut stream, _) = ferrum_body_stream([EMPTY_DATA_FRAME], Some(reset));
        assert_matches!(
            ferrum_read_body(&mut stream).await,
            Err(StreamError::RemoteTerminate { code }) if code == Code::H3_REQUEST_CANCELLED
        );
    }

    #[tokio::test]
    async fn poll_data_eos_but_buffered_data() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        FrameType::DATA.encode(&mut buf);
        VarInt::from(4u32).encode(&mut buf);
        buf.put_slice(&b"bo"[..]);
        recv.chunk(buf.clone().freeze());

        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );

        buf.truncate(0);
        buf.put_slice(&b"dy"[..]);
        stream.stream.buf_mut().push_bytes(&mut buf.freeze());
        assert_poll_matches!(|cx| stream.try_recv(cx), Ok(true));

        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if &*b == b"bo"
        );

        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if &*b == b"dy"
        );
    }

    // Helpers

    #[derive(Default)]
    struct FakeRecv {
        chunks: VecDeque<Bytes>,
        // FERRUM PATCH 007: reported once after the chunks, instead of the end.
        error: Option<StreamErrorIncoming>,
        poll_count: Rc<Cell<usize>>,
    }

    impl FakeRecv {
        fn chunk(&mut self, buf: Bytes) -> &mut Self {
            self.chunks.push_back(buf);
            self
        }
    }

    impl RecvStream for FakeRecv {
        type Buf = Bytes;

        fn poll_data(
            &mut self,
            _: &mut Context<'_>,
        ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
            self.poll_count.set(self.poll_count.get() + 1);
            if self.chunks.is_empty() {
                if let Some(error) = self.error.take() {
                    return Poll::Ready(Err(error));
                }
            }
            Poll::Ready(Ok(self.chunks.pop_front()))
        }

        fn stop_sending(&mut self, _: u64) {
            unimplemented!()
        }

        fn recv_id(&self) -> StreamId {
            unimplemented!()
        }
    }

    fn to_bytes(
        x: Poll<Result<Option<impl Buf>, FrameStreamError>>,
    ) -> Poll<Result<Option<Bytes>, FrameStreamError>> {
        x.map(|b| b.map(|b| b.map(|mut b| b.copy_to_bytes(b.remaining()))))
    }
}
