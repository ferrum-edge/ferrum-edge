//! Shared helpers for detecting Server-Sent Events (SSE) requests.
//!
//! SSE responses (`text/event-stream`) are inherently unbounded streams. Plugins
//! that buffer the response body (e.g., `response_caching`, `body_validator`,
//! `response_size_limiting`) MUST skip buffering for SSE — otherwise the buffer
//! collects events forever and the gateway returns 502 once
//! `FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES` is hit, instead of streaming events to
//! the client. A policy plugin such as `response_transformer` cannot safely use
//! client intent for that decision: it buffers conservatively before headers,
//! then releases only when the backend response itself declares event-stream.
//!
//! The proxy handler already has a response-side bypass via
//! `is_streaming_content_type()` (checks the backend's `Content-Type`), but
//! that bypass only applies when the matching plugin permits streaming. Once
//! a plugin pins the response into the buffered path, the response-side
//! escape hatch never runs.
//!
//! These helpers operate on the request-side `Accept` header (the canonical
//! SSE intent signal per the WHATWG EventSource spec). Plugins whose scope is
//! inherently streaming may call `is_sse_request(ctx)` from
//! `should_buffer_response_body()`. Outbound body-policy plugins must instead
//! wait for the response-header refinement; request intent alone is not proof
//! that the backend selected an event stream.
//!
//! Backends may legitimately return `text/event-stream` for non-SSE-aware
//! clients — in those cases the proxy's response-side `is_streaming_content_type`
//! check still streams the body via the existing escape hatch. This helper
//! covers the request-side case.
use super::super::RequestContext;
use super::ai_response_shapes::{
    MessageSideText, ResponsesEventField, TOOL_CALL_WRAPPERS, is_responses_event,
    is_responses_event_field, tool_call_values, visit_message_side_texts,
    visit_responses_event_fields,
};
use super::responses_finished::KnownTexts;
use serde_json::Value;
use std::collections::HashMap;
use std::hash::Hash;

/// Returns `true` when the request's `Accept` header indicates Server-Sent
/// Events (i.e., contains `text/event-stream`). Matches the WHATWG EventSource
/// contract used by browser SSE clients (`new EventSource(...)`).
///
/// Used by plugins that buffer response bodies to short-circuit buffering for
/// SSE — buffering an unbounded event stream would 502 the response once the
/// max-response-size limit is hit instead of streaming events.
#[inline]
pub fn is_sse_request(ctx: &RequestContext) -> bool {
    headers_accept_sse(&ctx.headers)
}

/// Returns `true` when the supplied request headers include
/// `Accept: text/event-stream`.
#[inline]
pub fn headers_accept_sse(headers: &HashMap<String, String>) -> bool {
    headers
        .get("accept")
        .is_some_and(|accept| accept_includes_event_stream(accept))
}

/// Returns `true` when `value` has the exact `text/event-stream` media-type
/// essence. Optional parameters and surrounding whitespace are ignored, while
/// lookalike types such as `application/event-stream+json` are rejected.
#[inline]
pub fn is_text_event_stream_media_type(value: &str) -> bool {
    value
        .split(';')
        .next()
        .unwrap_or(value)
        .trim()
        .eq_ignore_ascii_case("text/event-stream")
}

/// Returns `true` only when the response selected by the backend is an SSE
/// representation. Once the proxy has stamped pristine response metadata, an
/// absent original `Content-Type` stays absent: a later response-header plugin
/// must not be able to manufacture or erase the evidence used by the
/// buffer/stream security decision. Synthetic responses, which have no backend
/// stamp, use their live header map.
#[inline]
pub fn original_response_is_event_stream(
    ctx: &RequestContext,
    response_headers: &HashMap<String, String>,
) -> bool {
    let content_type = if ctx
        .metadata
        .contains_key(crate::proxy::ORIGINAL_RESPONSE_METADATA_STAMPED_KEY)
    {
        ctx.metadata
            .get(crate::proxy::ORIGINAL_RESPONSE_CONTENT_TYPE_METADATA_KEY)
            .map(String::as_str)
    } else {
        response_headers.get("content-type").map(String::as_str)
    };
    content_type.is_some_and(is_text_event_stream_media_type)
}

/// Outcome of parsing a buffered SSE body, distinguishing "no data" from "data
/// we could not parse" so callers that promise inspection (e.g. the AI firewall
/// `buffer` mode) can fail closed on uninspectable input rather than deliver it.
pub struct SseParse {
    /// Successfully parsed JSON `data:` frames, in order.
    pub frames: Vec<Value>,
    /// The `event:` name that framed each entry of [`frames`](Self::frames),
    /// classified into [`SseEventName`] so no `String` is retained per event.
    /// Always the same length as `frames`; `None` where the event carried no
    /// `event:` line.
    pub events: Vec<Option<SseEventName>>,
    /// `true` when the body was valid UTF-8 **and** every non-empty, non-`[DONE]`
    /// `data:` payload parsed as JSON. `false` if the body was not UTF-8 or any
    /// such payload failed to parse — i.e. it carried data we could not inspect
    /// (which may hide content a clean-looking frame would not reveal).
    pub fully_parsed: bool,
}

/// Whether one SSE event's joined `data:` payload is a JSON document with
/// duplicate object members. Mirrors `parse_sse_data_frames_checked`: lines
/// joined with `\n`, trimmed, empty and `[DONE]` payloads skipped.
pub fn sse_event_data_is_ambiguous(data: &[&str]) -> bool {
    if data.is_empty() {
        return false;
    }
    let joined = data.join("\n");
    let trimmed = joined.trim();
    !trimmed.is_empty()
        && trimmed != "[DONE]"
        && crate::util::json_dup_keys::str_ambiguity(trimmed).is_some()
}

/// Whether any `data:` payload of a buffered SSE body is a duplicate-member
/// JSON document (GHSA-c78j-5w9p-cpq6, GHSA-49cr-v28q-9hgp): the frame parser
/// keeps the LAST duplicate while a first-key-wins client reads the FIRST.
/// Events and fields are split exactly as
/// `parse_sse_data_frames_checked` splits them (leading BOMs ignored, CRLF /
/// LF / CR line ends, `:` comments, one optional space after the colon).
pub fn sse_data_payloads_are_ambiguous(body: &str) -> bool {
    let mut data: Vec<&str> = Vec::new();
    for line in sse_lines(strip_sse_boms(body)) {
        if line.is_empty() {
            if sse_event_data_is_ambiguous(&data) {
                return true;
            }
            data.clear();
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line, ""),
        };
        if field == "data" {
            data.push(value);
        }
    }
    sse_event_data_is_ambiguous(&data)
}

/// Parse SSE `data:` frames from a buffered SSE response body into JSON values.
///
/// Consumes leading UTF-8 BOMs, splits lines on CRLF, LF, or CR, skips
/// comments, strips the `data: ` (or `data:`) prefix, skips empty data,
/// the `[DONE]` sentinel, and frames that are not valid JSON, returning the
/// parsed frames in order. [`SseParse::fully_parsed`] reports whether the
/// entire body was inspectable, so "had unparseable data" (including a body
/// that is not valid UTF-8, which yields no frames) is distinguished from "had
/// no data".
pub fn parse_sse_data_frames_checked(body: &[u8]) -> SseParse {
    let body_str = match std::str::from_utf8(body) {
        Ok(s) => s,
        // Non-UTF-8 body: nothing inspectable, and we cannot rule out hidden data.
        Err(_) => {
            return SseParse {
                frames: Vec::new(),
                events: Vec::new(),
                fully_parsed: false,
            };
        }
    };
    let mut frames = Vec::new();
    let mut events: Vec<Option<SseEventName>> = Vec::new();
    let mut fully_parsed = true;
    let mut event_data = Vec::new();
    let mut event_name: Option<SseEventName> = None;

    fn flush_event(
        event_name: &mut Option<SseEventName>,
        event_data: &mut Vec<&str>,
        frames: &mut Vec<Value>,
        events: &mut Vec<Option<SseEventName>>,
        fully_parsed: &mut bool,
    ) {
        // The `event:` field is scoped to one event even when that event
        // carried no `data:` payload, so retire it before the early return.
        let name = event_name.take();
        if event_data.is_empty() {
            return;
        }
        let data = if event_data.len() == 1 {
            event_data[0].to_string()
        } else {
            event_data.join("\n")
        };
        event_data.clear();

        let trimmed = data.trim();
        if trimmed.is_empty() || trimmed == "[DONE]" {
            return;
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(json) => {
                frames.push(json);
                events.push(name);
            }
            // A `data:` payload that is not JSON is content we cannot inspect.
            Err(_) => *fully_parsed = false,
        }
    }

    let body_str = strip_sse_boms(body_str);

    for line in sse_lines(body_str) {
        if line.is_empty() {
            flush_event(
                &mut event_name,
                &mut event_data,
                &mut frames,
                &mut events,
                &mut fully_parsed,
            );
            continue;
        }

        // A line starting with `:` is a comment.
        if line.starts_with(':') {
            continue;
        }
        // Field name up to the first `:`, value after it minus one optional
        // leading space. A line with no `:` is a field with an empty value.
        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line, ""),
        };
        match field {
            // Per the WHATWG spec the last `event:` field of an event wins.
            "event" => event_name = Some(SseEventName::from_name(value.trim())),
            "data" => event_data.push(value),
            _ => {}
        }
    }
    flush_event(
        &mut event_name,
        &mut event_data,
        &mut frames,
        &mut events,
        &mut fully_parsed,
    );

    SseParse {
        frames,
        events,
        fully_parsed,
    }
}

/// Drop every leading U+FEFF from an event-stream body.
///
/// The WHATWG decoder consumes one BOM, but stacked decoding stages may each
/// consume one, so all leading BOMs are stripped: a second BOM left in place
/// would hide the first event from inspection while a client still decodes it.
/// Every SSE inspection and rewrite path applies this same policy.
pub fn strip_sse_boms(body: &str) -> &str {
    body.trim_start_matches('\u{feff}')
}

/// Split an event-stream body into lines on every WHATWG end-of-line form:
/// CRLF, a lone LF, or a lone CR (mixed freely within one stream). Unlike
/// [`str::lines`], a lone CR terminates a line instead of staying inside it. A
/// final unterminated line is still yielded; no trailing empty line follows a
/// final terminator. Borrows from `body`, so splitting allocates nothing.
///
/// This does not strip a BOM; callers splitting a whole body apply
/// [`strip_sse_boms`] first.
pub fn sse_lines(body: &str) -> impl Iterator<Item = &str> {
    sse_lines_inclusive(body).map(|line| split_sse_line_terminator(line).0)
}

/// Like [`sse_lines`], but each yielded line keeps its own terminator (`"\r\n"`,
/// `"\n"`, or `"\r"`), so concatenating the lines reproduces `body` exactly.
/// Rewriters use this to preserve the original framing byte-for-byte; use
/// [`split_sse_line_terminator`] to separate a line from its terminator.
pub fn sse_lines_inclusive(body: &str) -> impl Iterator<Item = &str> {
    let bytes = body.as_bytes();
    let mut pos = 0;
    std::iter::from_fn(move || {
        if pos >= bytes.len() {
            return None;
        }
        let start = pos;
        pos = match sse_line_end(&bytes[start..]) {
            Some((_, next)) => start + next,
            None => bytes.len(),
        };
        // CR and LF are ASCII, so `start..pos` lies on char boundaries.
        Some(&body[start..pos])
    })
}

/// Find the first line terminator in `bytes`: returns the index where it starts
/// (the end of the line's content) and the index just past it. CRLF is one
/// terminator; a lone CR or LF is one byte. A CR that is the final byte of
/// `bytes` is reported as a lone CR, so a caller splitting a stream chunk by
/// chunk must treat an LF that starts the next chunk as the rest of that CRLF.
/// Works on raw bytes, so a chunk may end inside a UTF-8 sequence.
/// Allocation-free.
pub fn sse_line_end(bytes: &[u8]) -> Option<(usize, usize)> {
    let eol = bytes.iter().position(is_sse_eol)?;
    Some((eol, sse_eol_end(bytes, eol)))
}

/// UTF-8 encoding of U+FEFF, the byte order mark an event stream may start with.
pub const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// What the unterminated start of an SSE event, already forwarded to a client
/// without inspection, can still contribute to the event the client goes on to
/// dispatch. See [`classify_forwarded_sse_prefix`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseForwardedPrefix {
    /// Nothing that can carry event data: only line terminators, leading BOMs,
    /// and complete comment, `id` or `retry` lines. The bytes that follow can
    /// be read as a fresh event without missing any data the client dispatches.
    Inert,
    /// Like [`Inert`](Self::Inert), except that the prefix ends inside a
    /// comment, `id` or `retry` line already past its `:`. The client reads
    /// every byte up to the next CR or LF as the rest of that line, so those
    /// bytes carry nothing; only after that terminator can the stream be read
    /// as a fresh event.
    InertLine,
    /// Leading BOMs that end in an incomplete one. The next `n` bytes, when they
    /// complete that BOM, carry nothing either; after them the stream can be
    /// read as a fresh event.
    PartialBom(usize),
    /// An open event that holds no data text yet, but whose start shapes how
    /// the client reads the rest of it: an `event` line names the event, other
    /// field lines are ignored, a `data` line with an empty value adds only a
    /// line break to the event's data, and an unterminated line whose field
    /// name is still incomplete, or whose `data` value has not begun, is
    /// continued by the next bytes. The rest of the event therefore cannot be
    /// read as a fresh event, yet none of its data text has left: the caller
    /// keeps the prefix from the given byte offset (where the open event
    /// starts) as parse-only context and reads the rest of the event together
    /// with it, so that event's data is still inspected.
    EventContext(usize),
    /// A `data` line whose value is not empty, or an unterminated one whose
    /// value has begun: the forwarded prefix already carries data of the event
    /// the client dispatches.
    OpenEvent,
}

/// Classify bytes that were forwarded as the start of an SSE event before the
/// event was complete.
///
/// `prefix` must start where a line starts, optionally with the LF that
/// completes a CRLF whose CR ended the preceding bytes — as the bytes carried
/// after the last complete event do. A blank line inside `prefix` ends the
/// event it belongs to, so only the lines after the last one count. Leading
/// BOMs follow the [`strip_sse_boms`] policy. Allocation-free.
pub fn classify_forwarded_sse_prefix(prefix: &[u8]) -> SseForwardedPrefix {
    let mut rest = prefix;
    while let Some(after) = rest.strip_prefix(UTF8_BOM.as_slice()) {
        rest = after;
    }
    // Complete BOMs were stripped, so a match here is a strict BOM prefix.
    if !rest.is_empty() && UTF8_BOM.starts_with(rest) {
        return SseForwardedPrefix::PartialBom(UTF8_BOM.len() - rest.len());
    }
    let mut event_start = prefix.len() - rest.len();
    let mut open = false;
    let mut context = false;
    let mut unfinished_line = false;
    while !rest.is_empty() {
        let Some((line_end, next)) = sse_line_end(rest) else {
            // Later bytes extend this unterminated line. Past its `:`, a
            // comment, `id` or `retry` line stays inert, but those later bytes
            // still belong to it up to the next terminator.
            match sse_line_field(rest) {
                (b"" | b"id" | b"retry", Some(_)) => unfinished_line = true,
                (b"data", Some(value)) if !matches!(value, b"" | b" ") => open = true,
                _ => context = true,
            }
            break;
        };
        let line = &rest[..line_end];
        rest = &rest[next..];
        if line.is_empty() {
            // A blank line ends the event; anything after it starts a new one.
            open = false;
            context = false;
            event_start = prefix.len() - rest.len();
            continue;
        }
        match sse_line_field(line) {
            (b"" | b"id" | b"retry", _) => {}
            // An empty value adds no text of its own, so the event's data is
            // still ahead and is inspected together with this context.
            (b"data", None | Some(b"" | b" ")) => context = true,
            (b"data", Some(_)) => open = true,
            _ => context = true,
        }
    }
    if open {
        SseForwardedPrefix::OpenEvent
    } else if context {
        SseForwardedPrefix::EventContext(event_start)
    } else if unfinished_line {
        SseForwardedPrefix::InertLine
    } else {
        SseForwardedPrefix::Inert
    }
}

/// Split a non-empty SSE line into its field name and, when it has a `:`, the
/// bytes after it. A line starting with `:` is a comment (empty field name).
fn sse_line_field(line: &[u8]) -> (&[u8], Option<&[u8]>) {
    match line.iter().position(|byte| *byte == b':') {
        Some(colon) => (&line[..colon], Some(&line[colon + 1..])),
        None => (line, None),
    }
}

/// Split one line from [`sse_lines_inclusive`] into its content and its
/// terminator: `"\r\n"`, `"\n"`, `"\r"`, or `""` for a final unterminated line.
pub fn split_sse_line_terminator(line: &str) -> (&str, &str) {
    let terminator_len = if line.ends_with("\r\n") {
        2
    } else if line.ends_with(['\n', '\r']) {
        1
    } else {
        0
    };
    line.split_at(line.len() - terminator_len)
}

/// Byte index just past the first complete SSE event in `buf` (the end of its
/// first blank line), or `None` while no event has fully arrived.
///
/// Line terminators are CRLF, LF, or a lone CR, mixed freely, so a blank line is
/// any terminator immediately followed by another one (`\n\n`, `\r\r`,
/// `\r\n\r\n`, `\n\r\n`, `\r\n\r`, ...). A CR followed by LF is always one
/// terminator. `buf` is scanned as if it starts inside a line, so a terminator
/// at index 0 ends that line rather than forming a blank line by itself.
///
/// A CR as the final byte of `buf` is decided as early as possible: as the
/// FIRST terminator it cannot complete an event until the next byte shows
/// whether it is half of a CRLF, but as the SECOND terminator it already ends
/// the event. An LF that then follows it belongs to the same CRLF, and treating
/// it as an empty line at the start of the next event dispatches nothing — the
/// same result a client reaches. Allocation-free.
pub fn sse_event_end(buf: &[u8]) -> Option<usize> {
    let mut pos = 0;
    while let Some(offset) = buf[pos..].iter().position(is_sse_eol) {
        let after = sse_eol_end(buf, pos + offset);
        match buf.get(after) {
            Some(b'\n' | b'\r') => return Some(sse_eol_end(buf, after)),
            _ => pos = after,
        }
    }
    None
}

/// How many bytes of `chunk` complete the next SSE event, given the partial
/// `carry` already accumulated, with the same framing rules as
/// [`sse_event_end`] applied to `carry` followed by `chunk`.
///
/// `carry` must hold no complete event (`sse_event_end(carry)` is `None`).
/// Allocation-free: a blank line can only straddle the seam through a
/// terminator that ends `carry`, including a CR at the end of `carry` whose LF
/// starts `chunk` (one CRLF terminator), so those cases are checked directly and
/// everything else is found by scanning `chunk` alone.
pub fn sse_event_end_after(carry: &[u8], chunk: &[u8]) -> Option<usize> {
    // Index in `chunk` at which the terminator that ends `carry` is complete.
    let after_seam = match carry.last() {
        Some(b'\r') if chunk.first() == Some(&b'\n') => 1,
        Some(b'\n' | b'\r') => 0,
        _ => return sse_event_end(chunk),
    };
    match chunk.get(after_seam) {
        Some(b'\n' | b'\r') => Some(sse_eol_end(chunk, after_seam)),
        _ => sse_event_end(chunk),
    }
}

fn is_sse_eol(byte: &u8) -> bool {
    matches!(*byte, b'\n' | b'\r')
}

/// Index just past the line terminator that starts at `eol`: CRLF is one
/// terminator; a lone CR or LF is one byte.
fn sse_eol_end(bytes: &[u8], eol: usize) -> usize {
    if bytes.get(eol) == Some(&b'\r') && bytes.get(eol + 1) == Some(&b'\n') {
        eol + 2
    } else {
        eol + 1
    }
}

impl SseParse {
    /// Frames paired with the `event:` name that framed each one, in arrival
    /// order — exactly the input [`SseReassembler::push_event_frame`] takes.
    pub fn reassembly_frames(&self) -> impl Iterator<Item = (Option<SseEventName>, &Value)> {
        self.events.iter().copied().zip(self.frames.iter())
    }
}

/// One Anthropic Messages streaming event type.
///
/// The wire protocol carries the discriminator twice — on the SSE `event:` line
/// and in the JSON payload's `type` field — and intermediaries differ over which
/// they preserve, so the reassembler accepts either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnthropicEvent {
    /// Opens the response and carries the (still empty) message envelope.
    MessageStart,
    /// Opens one content block: its `index` and its `content_block` type.
    ContentBlockStart,
    /// Appends to one content block: `text_delta` prose or `input_json_delta`
    /// tool-input JSON.
    ContentBlockDelta,
    /// Closes one content block.
    ContentBlockStop,
    /// Terminal stop reason plus cumulative usage.
    MessageDelta,
    /// Ends the response.
    MessageStop,
    /// Keep-alive.
    Ping,
    /// Provider error delivered mid-stream.
    Error,
}

/// Classification of an SSE event discriminator, interned so reassembly never
/// retains a `String` per event. The OpenAI Responses API also names every
/// event, so an allocating representation would tax a stream shape that never
/// dispatches on the name at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseEventName {
    /// A recognized Anthropic Messages event.
    Anthropic(AnthropicEvent),
    /// Any other event name.
    Other,
}

impl SseEventName {
    /// Classify an event discriminator taken from an SSE `event:` line or from
    /// a frame's JSON `type` field.
    pub fn from_name(name: &str) -> Self {
        match name {
            "message_start" => Self::Anthropic(AnthropicEvent::MessageStart),
            "content_block_start" => Self::Anthropic(AnthropicEvent::ContentBlockStart),
            "content_block_delta" => Self::Anthropic(AnthropicEvent::ContentBlockDelta),
            "content_block_stop" => Self::Anthropic(AnthropicEvent::ContentBlockStop),
            "message_delta" => Self::Anthropic(AnthropicEvent::MessageDelta),
            "message_stop" => Self::Anthropic(AnthropicEvent::MessageStop),
            "ping" => Self::Anthropic(AnthropicEvent::Ping),
            "error" => Self::Anthropic(AnthropicEvent::Error),
            _ => Self::Other,
        }
    }
}

/// Encode an OpenAI-compatible terminal SSE error event for mid-stream
/// termination: an `event: error` frame carrying `{"error":{"code","message"}}`
/// followed by the `[DONE]` sentinel. A streaming client surfaces the trailing
/// `error` data event and sees a clean end-of-stream rather than a silently
/// truncated body.
///
/// `code` and `message` are JSON-escaped via `serde_json`, so embedded quotes or
/// newlines cannot break out of the frame structure (control characters are
/// escaped, keeping the payload on a single `data:` line).
pub fn encode_sse_error_event(code: &str, message: &str) -> bytes::Bytes {
    let payload = serde_json::json!({
        "error": { "code": code, "message": message }
    });
    // serde_json's `Display` is compact and single-line, so the payload is a
    // valid one-line SSE `data:` value.
    bytes::Bytes::from(format!("event: error\ndata: {payload}\n\ndata: [DONE]\n\n"))
}

/// Frame a terminal `event` to start on a fresh line: one LF first when the
/// bytes the client already received end mid-line (`client_line_open`), so the
/// client never reads the event's first line as the rest of that one. Never a
/// blank line, which would dispatch an event the client still holds open.
pub fn sse_event_on_fresh_line(event: bytes::Bytes, client_line_open: bool) -> bytes::Bytes {
    if !client_line_open {
        return event;
    }
    let mut out = Vec::with_capacity(event.len() + 1);
    out.push(b'\n');
    out.extend_from_slice(&event);
    bytes::Bytes::from(out)
}

/// Floor `idx` down to the nearest UTF-8 char boundary at or below it in `s`.
/// Window release/overlap offsets are computed from byte lengths, so callers
/// snap them here before slicing to avoid panicking on multi-byte content.
pub fn floor_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Raise `idx` to the nearest UTF-8 char boundary at or above it in `s`, at most
/// `s.len()`. The counterpart of [`floor_char_boundary`] for an offset that
/// must not move back.
pub fn ceil_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

/// Byte index just past the last sentence-terminating `.`/`!`/`?` that is
/// followed by whitespace (or end of text) in `s`, or `None` when `s` holds no
/// complete sentence. Lets streamed inspection release windows at sentence
/// granularity. Terminators are ASCII, so the returned index is always a char
/// boundary. Intentionally simple — an abbreviation or decimal just yields an
/// earlier (still safe) window boundary.
pub fn last_sentence_boundary(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut last = None;
    for i in 0..bytes.len() {
        if matches!(bytes[i], b'.' | b'!' | b'?')
            && bytes.get(i + 1).is_none_or(u8::is_ascii_whitespace)
        {
            last = Some(i + 1);
        }
    }
    last
}

/// Byte index just past the last paragraph break (blank line) in `s`, or `None`.
pub fn last_paragraph_boundary(s: &str) -> Option<usize> {
    s.rfind("\n\n").map(|i| i + 2)
}

/// Logical role of a reassembled streaming-SSE text fragment, so callers can map
/// it onto their own segment taxonomy without re-deriving the JSON shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SseTextKind {
    /// Legacy Completions assistant text (`$.choices[*].text`).
    CompletionText,
    /// Chat-completions assistant text (`$.choices[*].delta.content`).
    ChatContent,
    /// Chat-completions streaming tool/function-call name
    /// (`$.choices[*].delta.tool_calls[*].function.name`, or `custom.name`).
    ChatToolName,
    /// Chat-completions streaming tool/function-call arguments
    /// (`$.choices[*].delta.tool_calls[*].function.arguments`, or `custom.input`).
    ChatToolArguments,
    /// Responses-API assistant text (`response.output_text.delta` events).
    ResponsesText,
    /// What a Responses-API tool call is run with
    /// (`response.function_call_arguments.delta` events; extended shapes add
    /// the other tool kinds, see [`is_responses_tool_input_delta`]).
    ResponsesArguments,
    /// What a tool the provider ran returned (`$.output[*].output`), the sources
    /// an answer cites included. No event streams it in fragments, so only
    /// [`visit_finished_texts`](super::responses_finished::visit_finished_texts)
    /// produces it.
    ResponsesToolResult,
    /// A source of a Gemini answer, or a search the model ran
    /// (`$.candidates[*].groundingMetadata`). Each event holds it whole, so only
    /// [`visit_finished_texts`](super::responses_finished::visit_finished_texts)
    /// produces it.
    GeminiSource,
    /// Responses-API tool name, announced by `response.output_item.*`
    /// (`$.output[*].name`). Extended shapes only.
    ResponsesToolName,
    /// Responses-API refusal text (`$.output[*].content[*].refusal`). Extended
    /// shapes only.
    ResponsesRefusal,
    /// Responses-API reasoning summary text (`$.output[*].summary[*].text`).
    /// Extended shapes only.
    ResponsesReasoningSummary,
    /// Chat-completions refusal text beside `delta.content`
    /// (`$.choices[*].delta.refusal`). Extended shapes only, like the two
    /// below; see [`visit_message_side_texts`] for the spellings each covers.
    ChatRefusal,
    /// Chat-completions reasoning text (`$.choices[*].delta.reasoning`).
    ChatReasoning,
    /// Chat-completions audio transcript
    /// (`$.choices[*].delta.audio.transcript`).
    ChatTranscript,
    /// Anthropic Messages assistant text, reassembled from the `text_delta`
    /// fragments of one content block (`$.content[*].text`).
    AnthropicText,
    /// Anthropic Messages tool-use block name, announced once by
    /// `content_block_start` (`$.content[*].name`).
    AnthropicToolName,
    /// Anthropic Messages tool-use input document, reassembled from the
    /// `input_json_delta` fragments of one content block (`$.content[*].input`).
    AnthropicToolInput,
    /// Google Gemini / Vertex assistant text, reassembled from the `text` parts
    /// of one candidate (`$.candidates[*].content.parts[*].text`).
    GeminiText,
    /// Google Gemini / Vertex function-call name
    /// (`$.candidates[*].content.parts[*].functionCall.name`).
    GeminiFunctionCallName,
    /// Google Gemini / Vertex function-call arguments, serialized compactly
    /// (`$.candidates[*].content.parts[*].functionCall.args`).
    GeminiFunctionCallArgs,
    /// Hugging Face TGI `/generate_stream` completion text, reassembled from
    /// the `token.text` fragments of one stream into the same field the
    /// buffered document carries (`$[*].generated_text`).
    TgiGeneratedText,
    /// Legacy Chat Completions streamed `delta.function_call.name`
    /// (`$.choices[*].delta.function_call.name`). Only produced by a
    /// reassembler built with
    /// [`with_extended_provider_shapes`](SseReassembler::with_extended_provider_shapes).
    ChatFunctionCallName,
    /// Legacy Chat Completions streamed `delta.function_call.arguments`
    /// (`$.choices[*].delta.function_call.arguments`). Extended shapes only.
    ChatFunctionCallArguments,
    /// Cohere v2 `/v2/chat` assistant text, reassembled from the
    /// `content-start` / `content-delta` events of one content index into the
    /// buffered document's `$.message.content[*].text`. Extended shapes only.
    CohereText,
    /// Cohere v2 `tool-plan-delta` prose (`$.message.tool_plan`). Extended
    /// shapes only.
    CohereToolPlan,
    /// Cohere v2 streamed tool-call name
    /// (`$.message.tool_calls[*].function.name`). Extended shapes only.
    CohereToolName,
    /// Cohere v2 streamed tool-call arguments
    /// (`$.message.tool_calls[*].function.arguments`). Extended shapes only.
    CohereToolArguments,
    /// One Cohere v2 citation source (`citation-start`
    /// `delta.message.citations.sources[]`): a tool output or document the
    /// client receives beside the completion, serialized compactly and kept
    /// separate from it (`$.message.citations[*].sources`). Extended shapes
    /// only.
    CohereCitationSource,
}

/// Cohere v2 `/v2/chat` streaming event types this reassembler models. Every
/// Cohere v2 SSE frame carries its event name in the JSON `type` field (and
/// usually on the `event:` line too); the hyphenated spelling cannot collide
/// with the underscore-separated Anthropic names or the dotted Responses-API
/// names.
const COHERE_V2_STREAM_EVENTS: &[&str] = &[
    "message-start",
    "content-start",
    "content-delta",
    "content-end",
    "tool-plan-delta",
    "tool-call-start",
    "tool-call-delta",
    "tool-call-end",
    "citation-start",
    "citation-end",
    "message-end",
    "debug",
];

/// Whether one parsed SSE `data:` frame is a Cohere v2 `/v2/chat` streaming
/// event that a reassembler built with
/// [`SseReassembler::with_extended_provider_shapes`] folds.
///
/// Callers that decide whether an otherwise segment-less window is a governed
/// provider stream this build cannot map use this to exclude the frames that
/// ARE mapped.
pub fn is_cohere_v2_stream_frame(frame: &Value) -> bool {
    frame
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|event_type| COHERE_V2_STREAM_EVENTS.contains(&event_type))
}

/// Ceiling on the number of distinct Anthropic content blocks one stream may
/// open.
///
/// The block `index` arrives on every `content_block_*` event as a provider-
/// supplied integer, so an unbounded keying map would let a stream of one-byte
/// deltas at ever-increasing indexes grow the reassembler's per-block overhead
/// without growing the text that the callers' byte budgets account for. Blocks
/// at or beyond this index are folded into a single shared overflow
/// accumulator, so their content is still reassembled and inspected — never
/// silently dropped — while the retained accumulator count stays bounded at
/// `MAX_ANTHROPIC_CONTENT_BLOCKS + 1`. Folding also marks the stream
/// uninspectable (see
/// [`provider_stream_uninspectable`](SseReassembler::provider_stream_uninspectable))
/// so a caller that promised inspection fails closed on a shape this far
/// outside the protocol rather than allowing on merged blocks. Real Anthropic
/// responses use a handful of blocks.
pub const MAX_ANTHROPIC_CONTENT_BLOCKS: usize = 64;

/// Ceiling on the number of distinct Gemini candidates one stream may open.
///
/// Every `streamGenerateContent?alt=sse` frame repeats the whole
/// `candidates` array, and a candidate's `index` is provider-supplied, so an
/// unbounded keying map would let a stream of one-byte text parts at
/// ever-increasing indexes grow the reassembler's per-candidate overhead
/// without growing the text the callers' byte budgets account for. Candidates
/// at or beyond this index are folded into a single shared overflow
/// accumulator, so their content is still reassembled and inspected — never
/// silently dropped — while the retained accumulator count stays bounded at
/// `MAX_GEMINI_CANDIDATES + 1`. Folding also marks the stream uninspectable
/// (see
/// [`provider_stream_uninspectable`](SseReassembler::provider_stream_uninspectable))
/// so a caller that promised inspection fails closed on a shape this far
/// outside the protocol rather than allowing on merged candidates. Real Gemini
/// responses cap `candidateCount` in the single digits.
pub const MAX_GEMINI_CANDIDATES: usize = 64;

/// Members of a Gemini part that carry content [`SseReassembler`] does not fold,
/// in both ProtoJSON spellings. One of these beside `text` makes the stream
/// uninspectable, as it does in a part of its own.
const GEMINI_UNFOLDED_PART_MEMBERS: &[&str] = &[
    "inlineData",
    "inline_data",
    "fileData",
    "file_data",
    "function_call",
    "functionResponse",
    "function_response",
    "executableCode",
    "executable_code",
    "codeExecutionResult",
    "code_execution_result",
    "toolCall",
    "tool_call",
    "toolResponse",
    "tool_response",
];

/// Ceiling on the distinct live accumulators in EACH OpenAI-style family the
/// reassembler keys by provider-supplied indexes: legacy Completions text and
/// chat `delta.content` per choice, chat tool calls per `(choice, tool)`,
/// Responses-API output text per `(output, content)`, and Responses-API
/// function-call arguments per output.
///
/// Every index arrives on the wire, so an unbounded keying map would let a
/// stream of one-byte deltas at ever-new indexes grow per-accumulator overhead
/// without growing the text the callers' byte budgets account for. The bound is
/// on the number of live keys, not on the index value, so a two-dimensional
/// key cannot multiply it. A key that would exceed it is folded into one shared
/// overflow accumulator per family. Its content is still reassembled and
/// inspected, never dropped, and the stream is marked uninspectable (see
/// [`provider_stream_uninspectable`](SseReassembler::provider_stream_uninspectable)),
/// because interleaving deltas of different choices or calls in one
/// accumulator could split a phrase that a single choice carried intact.
/// OpenAI documents `n` up to 128, so legitimate streams stay below it.
pub const MAX_OPENAI_STREAM_ACCUMULATORS: usize = 128;

/// Find or create the accumulator for `key`, folding a key beyond
/// [`MAX_OPENAI_STREAM_ACCUMULATORS`] live entries into `overflow` and marking
/// the stream uninspectable.
fn bounded_slot<'a, K: Copy + Eq + Hash, V: Default>(
    entries: &'a mut Vec<(K, V)>,
    positions: &mut HashMap<K, usize>,
    key: K,
    overflow: K,
    uninspectable: &mut bool,
) -> &'a mut V {
    let key = if positions.contains_key(&key) || entries.len() < MAX_OPENAI_STREAM_ACCUMULATORS {
        key
    } else {
        *uninspectable = true;
        overflow
    };
    let pos = match positions.get(&key).copied() {
        Some(pos) => pos,
        None => {
            let pos = entries.len();
            entries.push((key, V::default()));
            positions.insert(key, pos);
            pos
        }
    };
    &mut entries[pos].1
}

/// Drop up to `remaining` leading bytes of `text`, snapped down to a character
/// boundary, and charge them to `remaining`.
fn drain_prefix(text: &mut String, remaining: &mut usize) {
    if *remaining == 0 {
        return;
    }
    if *remaining >= text.len() {
        *remaining -= text.len();
        text.clear();
    } else {
        let cut = floor_char_boundary(text, *remaining);
        text.drain(..cut);
        *remaining = 0;
    }
}

/// A coherent text fragment reassembled from many streaming-SSE delta frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseText {
    pub kind: SseTextKind,
    /// Synthetic JSON-path locator for audit attribution
    /// (e.g. `$.choices[0].delta.content`).
    pub json_path: String,
    pub text: String,
}

#[derive(Debug, Default, Clone)]
struct ToolCallAccumulator {
    name: String,
    arguments: String,
    /// Index into [`TOOL_CALL_WRAPPERS`] of a `tool_calls[]` entry, for its
    /// locators.
    wrapper: usize,
}

impl ToolCallAccumulator {
    /// The wrapper object and input member of a `tool_calls[]` entry.
    fn wrapper(&self) -> (&'static str, &'static str) {
        TOOL_CALL_WRAPPERS
            .get(self.wrapper)
            .copied()
            .unwrap_or(TOOL_CALL_WRAPPERS[0])
    }
}

/// One Anthropic Messages content block, reassembled across its
/// `content_block_start` / `content_block_delta` events.
#[derive(Debug, Default, Clone)]
struct AnthropicBlockAccumulator {
    /// `content_block_start.content_block.name` for a tool-use block.
    name: String,
    /// Concatenated `text_delta` fragments (plus any `content_block_start` seed).
    text: String,
    /// Concatenated `input_json_delta.partial_json` fragments.
    input_json: String,
}

impl AnthropicBlockAccumulator {
    fn is_empty(&self) -> bool {
        self.name.is_empty() && self.text.is_empty() && self.input_json.is_empty()
    }
}

/// One Google Gemini / Vertex candidate, reassembled across the
/// `streamGenerateContent` frames that carry its incremental parts.
///
/// A candidate's consecutive `text` parts are concatenated into one prose
/// string — the way a client renders them — and its `functionCall` parts
/// contribute the invoked name plus the compactly serialized `args` document,
/// the Gemini equivalent of an Anthropic `tool_use` name and input.
#[derive(Debug, Default, Clone)]
struct GeminiCandidateAccumulator {
    /// Concatenated `functionCall.name` values.
    name: String,
    /// Concatenated `parts[].text` fragments.
    text: String,
    /// Concatenated, compactly serialized `functionCall.args` documents.
    args_json: String,
}

impl GeminiCandidateAccumulator {
    fn is_empty(&self) -> bool {
        self.name.is_empty() && self.text.is_empty() && self.args_json.is_empty()
    }
}

/// Reassembles OpenAI-style streaming chat-completion / Responses-API deltas
/// into coherent per-target text.
///
/// Streaming LLM responses emit many tiny frames
/// (`data: {"choices":[{"delta":{"content":"Hel"}}]}`), so inspecting each frame
/// in isolation is semantically meaningless — an embedding cannot score a single
/// token, and a violation phrase split across frames is invisible per-frame.
/// Feed parsed `data:` frames in arrival order via [`push_frame`](Self::push_frame);
/// concatenation is keyed by choice index and tool-call index so interleaved
/// choices / parallel tool-calls stay separate. Read the joined result with
/// [`into_texts`](Self::into_texts).
///
/// Insertion order is preserved across all accumulators so the output is
/// deterministic.
#[derive(Debug, Default, Clone)]
pub struct SseReassembler {
    /// `choice_index -> legacy Completions text`.
    completion_text: Vec<(usize, String)>,
    /// Lookup table for `completion_text`, avoiding linear scans over untrusted indexes.
    completion_text_positions: HashMap<usize, usize>,
    /// `choice_index -> assistant content`.
    content: Vec<(usize, String)>,
    /// Lookup table for `content`, avoiding linear scans over untrusted indexes.
    content_positions: HashMap<usize, usize>,
    /// `(choice_index, tool_call_index) -> accumulated name + arguments`.
    tool_calls: Vec<((usize, usize), ToolCallAccumulator)>,
    /// Lookup table for `tool_calls`, avoiding linear scans over untrusted indexes.
    tool_call_positions: HashMap<(usize, usize), usize>,
    /// Responses-API output text keyed by `(output_index, content_index)`.
    responses_text: Vec<((usize, usize), String)>,
    /// Lookup table for `responses_text`, avoiding linear scans over untrusted indexes.
    responses_text_positions: HashMap<(usize, usize), usize>,
    /// Responses-API tool name + arguments keyed by `output_index`.
    responses_calls: Vec<(usize, ToolCallAccumulator)>,
    /// Lookup table for `responses_calls`, avoiding linear scans over untrusted indexes.
    responses_call_positions: HashMap<usize, usize>,
    /// Anthropic Messages content blocks keyed by their event `index`, bounded
    /// by [`MAX_ANTHROPIC_CONTENT_BLOCKS`].
    anthropic_blocks: Vec<(usize, AnthropicBlockAccumulator)>,
    /// Lookup table for `anthropic_blocks`, avoiding linear scans over untrusted indexes.
    anthropic_block_positions: HashMap<usize, usize>,
    /// Set once a content-bearing Anthropic event has been seen, so foreign or
    /// unnamed frames interleaved after it can be recognized as out-of-protocol.
    anthropic_stream: bool,
    /// Free text carried by an Anthropic `error` event's `error.message`. Kept
    /// out of the content-block accumulators so an error frame can never
    /// consume a block slot or trip the block ceiling, and so a foreign
    /// stream's terminal `event: error` frame stays neutral.
    anthropic_error_text: String,
    /// Gemini candidates keyed by their `candidates[]` index, bounded by
    /// [`MAX_GEMINI_CANDIDATES`].
    gemini_candidates: Vec<(usize, GeminiCandidateAccumulator)>,
    /// Lookup table for `gemini_candidates`, avoiding linear scans over untrusted indexes.
    gemini_candidate_positions: HashMap<usize, usize>,
    /// First content-bearing Gemini candidate observed in this stream.
    gemini_first_candidate: Option<usize>,
    /// Sticky marker for independently rendered Gemini candidate streams.
    gemini_multiple_candidates: bool,
    /// Hugging Face TGI `/generate_stream` completion text: the concatenated
    /// `token.text` fragments, plus a terminal `generated_text` that does not
    /// merely repeat them. TGI streams exactly one sequence per request, so
    /// this is a single accumulator with no provider-supplied index and no
    /// ceiling to enforce.
    tgi_text: String,
    /// Set once a TGI frame has been folded, so a later frame of the same
    /// stream that carries `token` / `generated_text` in a shape outside the
    /// protocol is recognized as out-of-protocol rather than passed over as an
    /// unrelated stream's field of the same name.
    tgi_stream: bool,
    /// Set when part of an identified provider stream (Anthropic Messages,
    /// Gemini `streamGenerateContent`, or Hugging Face TGI `/generate_stream`)
    /// could not be reassembled into the paths this type exposes. Sticky for
    /// the rest of the stream.
    provider_uninspectable: bool,
    /// Opt-in for the shapes
    /// [`with_extended_provider_shapes`](Self::with_extended_provider_shapes)
    /// adds. Off by default so a caller that keeps its own side accumulators
    /// for them does not read them twice.
    extended_provider_shapes: bool,
    /// `choice_index -> legacy Chat Completions function_call name + arguments`.
    function_calls: Vec<(usize, ToolCallAccumulator)>,
    /// Lookup table for `function_calls`, avoiding linear scans over untrusted indexes.
    function_call_positions: HashMap<usize, usize>,
    /// Cohere v2 assistant text keyed by the event `index`.
    cohere_text: Vec<(usize, String)>,
    /// Lookup table for `cohere_text`, avoiding linear scans over untrusted indexes.
    cohere_text_positions: HashMap<usize, usize>,
    /// Cohere v2 `tool-plan-delta` prose. One plan per message, so no index.
    cohere_tool_plan: String,
    /// Cohere v2 tool calls keyed by the event `index`.
    cohere_tool_calls: Vec<(usize, ToolCallAccumulator)>,
    /// Lookup table for `cohere_tool_calls`, avoiding linear scans over untrusted indexes.
    cohere_tool_call_positions: HashMap<usize, usize>,
    /// Set once a Cohere v2 event has been folded, so a later frame carrying
    /// an unmodelled hyphenated event type is recognized as out-of-protocol.
    cohere_stream: bool,
    /// Cohere v2 citation sources keyed by `(citation index, source position)`.
    cohere_citation_sources: Vec<((usize, usize), String)>,
    /// Lookup table for `cohere_citation_sources`.
    cohere_citation_source_positions: HashMap<(usize, usize), usize>,
    /// Text a client shows apart from the answer: refusal, reasoning, and
    /// transcript of chat-completion and Responses-API streams.
    side_texts: Vec<(SideTextKey, String)>,
    /// Lookup table for `side_texts`, avoiding linear scans over untrusted indexes.
    side_text_positions: HashMap<SideTextKey, usize>,
    /// The newest prose went to `side_texts` rather than to the answer.
    side_text_is_newest: bool,
    /// Texts of a Responses-API stream that were read already. Extended shapes
    /// only.
    known_texts: KnownTexts,
}

/// Which text one [`SseReassembler`] side accumulator holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SideTextKey {
    kind: SseTextKind,
    /// Where the text is in the chat delta, or in the Responses-API part.
    location: &'static str,
    /// Choice index, or Responses-API output index.
    index: usize,
    /// Responses-API content or summary index; `0` for a chat delta.
    part: usize,
}

impl SideTextKey {
    fn json_path(self) -> String {
        let Self {
            kind,
            location,
            index,
            part,
        } = self;
        match kind {
            SseTextKind::ResponsesReasoningSummary => {
                format!("$.output[{index}].summary[{part}].{location}")
            }
            SseTextKind::ResponsesText | SseTextKind::ResponsesRefusal => {
                format!("$.output[{index}].content[{part}].{location}")
            }
            _ => format!("$.choices[{index}].delta.{location}"),
        }
    }
}

/// Responses-API events that stream text a client shows apart from the output
/// text: the suffix of the event type, the kind of the text, and its member in
/// the content or summary part.
const RESPONSES_SIDE_TEXT_DELTAS: &[(&str, SseTextKind, &str)] = &[
    ("refusal.delta", SseTextKind::ResponsesRefusal, "refusal"),
    (
        "reasoning_summary_text.delta",
        SseTextKind::ResponsesReasoningSummary,
        "text",
    ),
    // A reasoning item's `content[]` part: `$.output[*].content[*].text`.
    ("reasoning_text.delta", SseTextKind::ResponsesText, "text"),
    // `response.audio.transcript.delta` and its later spellings.
    ("transcript.delta", SseTextKind::ResponsesText, "transcript"),
];

/// Responses-API events that stream what a tool call is run with: the
/// `arguments` of a function or MCP call, the `input` of a custom tool call, and
/// the `code` of a code interpreter call.
const RESPONSES_TOOL_INPUT_DELTAS: &[&str] = &[
    "function_call_arguments.delta",
    "mcp_call_arguments.delta",
    "custom_tool_call_input.delta",
    "code_interpreter_call_code.delta",
];

/// Whether a Responses-API event type streams what a tool call is run with, in
/// its `delta` string.
pub fn is_responses_tool_input_delta(event_type: &str) -> bool {
    RESPONSES_TOOL_INPUT_DELTAS
        .iter()
        .any(|suffix| event_type.ends_with(*suffix))
}

/// Whether a Responses-API event type streams text a client shows, in its
/// `delta` string: output text, refusal, reasoning, or transcript.
pub fn is_responses_text_delta(event_type: &str) -> bool {
    event_type.ends_with("output_text.delta") || responses_side_text_delta(event_type).is_some()
}

/// Responses-API events whose `delta` string is encoded audio.
const RESPONSES_AUDIO_DELTAS: &[&str] = &["response.audio.delta", "response.output_audio.delta"];

/// Members of a finished Responses-API event that are no output of their own:
/// they name or qualify the event, or are read by another path.
const RESPONSES_FINISHED_ENVELOPE: &[&str] = &[
    "type",
    "event_id",
    "response_id",
    "item_id",
    "call_id",
    "status",
    "obfuscation",
    "logprobs",
    "delta",
    "response",
];

/// Whether a tool-call fragment of a chat-completion chunk has an input that is
/// no string. A stream sends the input as the pieces of one string, so any other
/// value is left out of the reassembled call.
fn chat_tool_input_is_unread(frame: &Value) -> bool {
    let choices = frame.get("choices").and_then(Value::as_array);
    choices
        .into_iter()
        .flatten()
        .filter_map(|choice| choice.get("delta")?.get("tool_calls")?.as_array())
        .flatten()
        .flat_map(|call| tool_call_values(call, "arguments"))
        .any(|(_, _, input)| !input.is_string() && holds_content(input))
}

/// Whether a member of a stream event holds a non-empty text at any depth.
fn holds_content(value: &Value) -> bool {
    match value {
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => items.iter().any(holds_content),
        Value::Object(members) => members.values().any(holds_content),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// What the `delta` string of a Responses-API event holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponsesDelta {
    OutputText,
    ToolInput,
    SideText(SseTextKind, &'static str),
    /// Encoded audio. It holds no text: what it says arrives as a transcript.
    Audio,
}

fn responses_side_text_delta(event_type: &str) -> Option<(SseTextKind, &'static str)> {
    RESPONSES_SIDE_TEXT_DELTAS
        .iter()
        .find(|(suffix, _, _)| event_type.ends_with(*suffix))
        .map(|&(_, kind, location)| (kind, location))
}

impl SseReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// A reassembler that additionally folds the shapes the default one
    /// leaves to its callers:
    ///
    /// * the text a chat-completion delta carries beside its `content` —
    ///   refusal, reasoning, and transcript in every spelling
    ///   [`visit_message_side_texts`] names — per choice index and spelling;
    /// * the Responses-API refusal, reasoning, and transcript deltas per output
    ///   and part index, the tool input of every tool kind
    ///   ([`is_responses_tool_input_delta`]), and the tool name;
    /// * legacy Chat Completions `choices[].delta.function_call.{name,
    ///   arguments}` fragments, per choice index; and
    /// * Cohere v2 `/v2/chat` streaming events (`content-start` /
    ///   `content-delta` text per content index, `tool-plan-delta` prose,
    ///   `tool-call-start` / `tool-call-delta` name and arguments per tool
    ///   index, and each `citation-start` source as its own fragment; a
    ///   `debug` event with a payload marks the stream uninspectable). An unmodelled hyphenated event, a modelled event carrying a
    ///   non-string text/name/arguments, or a non-text content part inside an
    ///   identified Cohere v2 stream marks it uninspectable.
    ///
    /// Every family is bounded like the OpenAI-style families: at most
    /// [`MAX_OPENAI_STREAM_ACCUMULATORS`] live keys each, with the excess
    /// folded into one overflow accumulator and the stream marked
    /// uninspectable.
    pub fn with_extended_provider_shapes() -> Self {
        Self {
            extended_provider_shapes: true,
            ..Self::default()
        }
    }

    /// The assistant prose reassembled so far: the
    /// [`answer_content`](Self::answer_content) and the
    /// [`side_content`](Self::side_content) beside it, whichever grew last at
    /// the end. This is the stream that windowed inspection scans for sentence /
    /// paragraph boundaries; tool-call arguments are inspected separately.
    pub fn assistant_content(&self) -> String {
        let (mut combined, newest) = if self.side_text_is_newest {
            (self.answer_content(), self.side_content())
        } else {
            (self.side_content(), self.answer_content())
        };
        combined.push_str(&newest);
        combined
    }

    /// The text a client shows apart from the answer, reassembled so far:
    /// refusal, reasoning, and transcript.
    pub fn side_content(&self) -> String {
        self.side_texts
            .iter()
            .map(|(_key, text)| text.as_str())
            .collect()
    }

    /// Byte length of [`side_content`](Self::side_content) without allocating
    /// the joined string.
    pub fn side_content_len(&self) -> usize {
        self.side_texts.iter().map(|(_key, text)| text.len()).sum()
    }

    /// The answer reassembled so far — legacy Completions `text`,
    /// chat-completion `delta.content`, Responses-API output text, and the
    /// provider-native equivalents. With parallel choices (`n > 1`) the texts are
    /// concatenated, which is an approximation — `n = 1` is the dominant
    /// streaming case.
    pub fn answer_content(&self) -> String {
        let mut combined = String::new();
        for (_choice, text) in &self.completion_text {
            combined.push_str(text);
        }
        for (_choice, text) in &self.content {
            combined.push_str(text);
        }
        for (_key, text) in &self.responses_text {
            combined.push_str(text);
        }
        for (_index, block) in &self.anthropic_blocks {
            combined.push_str(&block.text);
        }
        for (_index, candidate) in &self.gemini_candidates {
            combined.push_str(&candidate.text);
        }
        combined.push_str(&self.tgi_text);
        combined.push_str(&self.anthropic_error_text);
        for (_index, text) in &self.cohere_text {
            combined.push_str(text);
        }
        combined.push_str(&self.cohere_tool_plan);
        combined
    }

    /// Byte length of [`assistant_content`](Self::assistant_content) without
    /// allocating the joined string. Streamed `inspect` mode queries this per
    /// event to track window/release offsets, so building the full string each
    /// time would be O(n²) in the completion length.
    pub fn assistant_content_len(&self) -> usize {
        let completion_text: usize = self.completion_text.iter().map(|(_, t)| t.len()).sum();
        let content: usize = self.content.iter().map(|(_, t)| t.len()).sum();
        let responses: usize = self.responses_text.iter().map(|(_, t)| t.len()).sum();
        let anthropic: usize = self
            .anthropic_blocks
            .iter()
            .map(|(_, block)| block.text.len())
            .sum();
        let gemini: usize = self
            .gemini_candidates
            .iter()
            .map(|(_, candidate)| candidate.text.len())
            .sum();
        let cohere: usize = self.cohere_text.iter().map(|(_, t)| t.len()).sum();
        completion_text
            .saturating_add(content)
            .saturating_add(responses)
            .saturating_add(anthropic)
            .saturating_add(gemini)
            .saturating_add(self.tgi_text.len())
            .saturating_add(self.anthropic_error_text.len())
            .saturating_add(cohere)
            .saturating_add(self.cohere_tool_plan.len())
            .saturating_add(self.side_content_len())
    }

    /// Total bytes retained across every reassembled text accumulator (assistant
    /// prose, tool names/arguments, and Responses API text/arguments), without
    /// allocating a snapshot. Windowed policy inspectors use this for their
    /// aggregate retained-state budget.
    ///
    /// This is a text measure: the per-accumulator bookkeeping (keyed `Vec`
    /// entry plus lookup-table entry) is not included. It cannot grow with the
    /// stream, because every keyed family is capped
    /// ([`MAX_OPENAI_STREAM_ACCUMULATORS`] per OpenAI-style family,
    /// [`MAX_ANTHROPIC_CONTENT_BLOCKS`] + 1 and [`MAX_GEMINI_CANDIDATES`] + 1),
    /// so it is bounded by [`accumulator_count`](Self::accumulator_count) times
    /// a fixed per-entry size, independent of input.
    pub fn retained_text_len(&self) -> usize {
        let completion_text = self
            .completion_text
            .iter()
            .map(|(_, text)| text.len())
            .sum::<usize>();
        let content = self
            .content
            .iter()
            .map(|(_, text)| text.len())
            .sum::<usize>();
        let tool_calls = self
            .tool_calls
            .iter()
            .map(|(_, call)| call.name.len().saturating_add(call.arguments.len()))
            .sum::<usize>();
        let responses_text = self
            .responses_text
            .iter()
            .map(|(_, text)| text.len())
            .sum::<usize>();
        let responses_calls = self
            .responses_calls
            .iter()
            .map(|(_, call)| call.name.len().saturating_add(call.arguments.len()))
            .sum::<usize>();
        let anthropic = self
            .anthropic_blocks
            .iter()
            .map(|(_, block)| {
                block
                    .name
                    .len()
                    .saturating_add(block.text.len())
                    .saturating_add(block.input_json.len())
            })
            .sum::<usize>();
        let gemini = self
            .gemini_candidates
            .iter()
            .map(|(_, candidate)| {
                candidate
                    .name
                    .len()
                    .saturating_add(candidate.text.len())
                    .saturating_add(candidate.args_json.len())
            })
            .sum::<usize>();
        let function_calls = self
            .function_calls
            .iter()
            .map(|(_, call)| call.name.len().saturating_add(call.arguments.len()))
            .sum::<usize>();
        let cohere_text = self
            .cohere_text
            .iter()
            .map(|(_, text)| text.len())
            .sum::<usize>();
        let cohere_tool_calls = self
            .cohere_tool_calls
            .iter()
            .map(|(_, call)| call.name.len().saturating_add(call.arguments.len()))
            .sum::<usize>();
        let cohere_citation_sources = self
            .cohere_citation_sources
            .iter()
            .map(|(_, source)| source.len())
            .sum::<usize>();
        completion_text
            .saturating_add(content)
            .saturating_add(tool_calls)
            .saturating_add(responses_text)
            .saturating_add(responses_calls)
            .saturating_add(anthropic)
            .saturating_add(gemini)
            .saturating_add(self.tgi_text.len())
            .saturating_add(self.anthropic_error_text.len())
            .saturating_add(function_calls)
            .saturating_add(cohere_text)
            .saturating_add(self.cohere_tool_plan.len())
            .saturating_add(cohere_tool_calls)
            .saturating_add(cohere_citation_sources)
            .saturating_add(self.side_content_len())
    }

    /// Number of live keyed accumulators across every family.
    pub fn accumulator_count(&self) -> usize {
        self.completion_text
            .len()
            .saturating_add(self.content.len())
            .saturating_add(self.tool_calls.len())
            .saturating_add(self.responses_text.len())
            .saturating_add(self.responses_calls.len())
            .saturating_add(self.anthropic_blocks.len())
            .saturating_add(self.gemini_candidates.len())
            .saturating_add(self.function_calls.len())
            .saturating_add(self.cohere_text.len())
            .saturating_add(self.cohere_tool_calls.len())
            .saturating_add(self.cohere_citation_sources.len())
            .saturating_add(self.side_texts.len())
    }

    /// `true` when a stream identified as a provider protocol this reassembler
    /// models carried something it could not fold into its reassembled
    /// document.
    ///
    /// Anthropic Messages: an unknown event or `delta.type`, a
    /// `content_block_*` event missing its `index` / payload, a discriminator
    /// disagreement between the SSE `event:` line and the JSON `type` field
    /// where both name Anthropic events (or the stream had already identified
    /// itself as Anthropic), an interleaved foreign frame, or a block index
    /// past [`MAX_ANTHROPIC_CONTENT_BLOCKS`].
    ///
    /// Gemini `streamGenerateContent`: a non-array `candidates`, a candidate or
    /// part that is not an object, a non-array `content.parts`, a non-string
    /// `text`, a part kind this reassembler cannot fold (`inlineData`,
    /// `fileData`, `executableCode`, `codeExecutionResult`, a `thought`
    /// summary, or a kind added later), a malformed `functionCall`, or a
    /// candidate index past [`MAX_GEMINI_CANDIDATES`].
    ///
    /// Hugging Face TGI `/generate_stream`: a frame naming the shape whose
    /// `token` is not an object carrying a string `text`, a `generated_text`
    /// that is neither a string nor `null`, a non-empty `top_tokens`
    /// alternatives array, or a `details.best_of_sequences` list — the last two
    /// carry model-authored text that is NOT part of the completion the
    /// `token.text` deltas reconstruct, so folding them into that prose would
    /// corrupt it.
    ///
    /// OpenAI-style chat / Completions / Responses streams: more than
    /// [`MAX_OPENAI_STREAM_ACCUMULATORS`] live choices, tool calls, output
    /// texts, or output arguments in one family (the excess is folded).
    ///
    /// Such a frame may carry client-visible text on a path nothing here reads,
    /// so a caller that promised inspection must treat the whole stream as
    /// uninspectable and fail closed rather than deliver a clean verdict over
    /// content it never scanned. Sticky once set.
    pub fn provider_stream_uninspectable(&self) -> bool {
        self.provider_uninspectable
    }

    /// The texts of a Responses-API stream that were read already, so that a
    /// caller can tell a finished copy that only repeats one of them.
    pub fn known_texts(&self) -> &KnownTexts {
        &self.known_texts
    }

    /// See [`known_texts`](Self::known_texts).
    pub fn known_texts_mut(&mut self) -> &mut KnownTexts {
        &mut self.known_texts
    }

    /// Whether this is a Gemini stream with independently rendered candidates.
    ///
    /// Buffered inspection can safely inspect every fully reassembled candidate,
    /// but windowed inspection currently retains one aggregate prose overlap.
    /// Its caller must therefore fail closed instead of allowing one candidate's
    /// padding to evict another candidate's cross-frame continuity.
    pub fn has_multiple_gemini_candidates(&self) -> bool {
        self.gemini_multiple_candidates
    }

    /// Reassembled fragments as of now, **without** consuming the accumulator —
    /// the streamed `inspect` path inspects the current window repeatedly as the
    /// stream grows, so it cannot move the strings out the way
    /// [`into_texts`](Self::into_texts) does for the one-shot buffered path.
    ///
    /// Only the non-empty fragment strings are copied; the keyed accumulators,
    /// their lookup tables and empty entries are not cloned per call.
    pub fn texts(&self) -> Vec<SseText> {
        let mut out = Vec::new();
        let mut push = |kind: SseTextKind, json_path: String, text: &str| {
            if !text.is_empty() {
                out.push(SseText {
                    kind,
                    json_path,
                    text: text.to_string(),
                });
            }
        };
        for (choice, text) in &self.completion_text {
            push(
                SseTextKind::CompletionText,
                format!("$.choices[{choice}].text"),
                text,
            );
        }
        for (choice, text) in &self.content {
            push(
                SseTextKind::ChatContent,
                format!("$.choices[{choice}].delta.content"),
                text,
            );
        }
        for ((choice, tool), accum) in &self.tool_calls {
            let (wrapper, input) = accum.wrapper();
            push(
                SseTextKind::ChatToolName,
                format!("$.choices[{choice}].delta.tool_calls[{tool}].{wrapper}.name"),
                &accum.name,
            );
            push(
                SseTextKind::ChatToolArguments,
                format!("$.choices[{choice}].delta.tool_calls[{tool}].{wrapper}.{input}"),
                &accum.arguments,
            );
        }
        for ((output, content), text) in &self.responses_text {
            push(
                SseTextKind::ResponsesText,
                format!("$.output[{output}].content[{content}].text"),
                text,
            );
        }
        for (output, accum) in &self.responses_calls {
            push(
                SseTextKind::ResponsesToolName,
                format!("$.output[{output}].name"),
                &accum.name,
            );
            push(
                SseTextKind::ResponsesArguments,
                format!("$.output[{output}].arguments"),
                &accum.arguments,
            );
        }
        for (index, block) in &self.anthropic_blocks {
            push(
                SseTextKind::AnthropicText,
                format!("$.content[{index}].text"),
                &block.text,
            );
            push(
                SseTextKind::AnthropicToolName,
                format!("$.content[{index}].name"),
                &block.name,
            );
            push(
                SseTextKind::AnthropicToolInput,
                format!("$.content[{index}].input"),
                &block.input_json,
            );
        }
        for (index, candidate) in &self.gemini_candidates {
            push(
                SseTextKind::GeminiText,
                format!("$.candidates[{index}].content.parts[*].text"),
                &candidate.text,
            );
            push(
                SseTextKind::GeminiFunctionCallName,
                format!("$.candidates[{index}].content.parts[*].functionCall.name"),
                &candidate.name,
            );
            push(
                SseTextKind::GeminiFunctionCallArgs,
                format!("$.candidates[{index}].content.parts[*].functionCall.args"),
                &candidate.args_json,
            );
        }
        push(
            SseTextKind::TgiGeneratedText,
            "$[0].generated_text".to_string(),
            &self.tgi_text,
        );
        push(
            SseTextKind::AnthropicText,
            "$.error.message".to_string(),
            &self.anthropic_error_text,
        );
        for (choice, accum) in &self.function_calls {
            push(
                SseTextKind::ChatFunctionCallName,
                format!("$.choices[{choice}].delta.function_call.name"),
                &accum.name,
            );
            push(
                SseTextKind::ChatFunctionCallArguments,
                format!("$.choices[{choice}].delta.function_call.arguments"),
                &accum.arguments,
            );
        }
        for (index, text) in &self.cohere_text {
            push(
                SseTextKind::CohereText,
                format!("$.message.content[{index}].text"),
                text,
            );
        }
        push(
            SseTextKind::CohereToolPlan,
            "$.message.tool_plan".to_string(),
            &self.cohere_tool_plan,
        );
        for (index, accum) in &self.cohere_tool_calls {
            push(
                SseTextKind::CohereToolName,
                format!("$.message.tool_calls[{index}].function.name"),
                &accum.name,
            );
            push(
                SseTextKind::CohereToolArguments,
                format!("$.message.tool_calls[{index}].function.arguments"),
                &accum.arguments,
            );
        }
        for ((citation, source), text) in &self.cohere_citation_sources {
            push(
                SseTextKind::CohereCitationSource,
                format!("$.message.citations[{citation}].sources[{source}]"),
                text,
            );
        }
        for (key, text) in &self.side_texts {
            push(key.kind, key.json_path(), text);
        }
        out
    }

    /// Trim streamed tool-call names/arguments and Responses-API function-call
    /// arguments to a shared tail budget, dropping already-inspected prefixes.
    ///
    /// Counterpart to [`drain_assistant_prefix`](Self::drain_assistant_prefix)
    /// for the non-prose accumulators: streamed `inspect` mode inspects tool-call
    /// names/arguments alongside prose, so without trimming a large name, large
    /// arguments payload, or many parallel calls could be retained in full.
    /// The caller trims only AFTER a window inspected those bytes clean, so the
    /// dropped prefix was already evaluated; the bounded aggregate tail
    /// preserves cross-window context without multiplying `keep_total` by the
    /// attacker-controlled number of tool indexes. Empty accumulators are
    /// removed so their lookup tables cannot grow for the rest of the stream.
    pub fn truncate_streamed_tool_state(&mut self, keep_total: usize) {
        fn retain_tail_within_budget(text: &mut String, remaining: &mut usize) {
            if *remaining == 0 {
                text.clear();
                return;
            }
            if text.len() > *remaining {
                let mut drop = text.len() - *remaining;
                while drop < text.len() && !text.is_char_boundary(drop) {
                    drop += 1;
                }
                text.drain(..drop);
            }
            *remaining = (*remaining).saturating_sub(text.len());
        }

        let has_names = self
            .tool_calls
            .iter()
            .any(|(_key, accum)| !accum.name.is_empty());
        let has_names = has_names
            || self
                .anthropic_blocks
                .iter()
                .any(|(_index, block)| !block.name.is_empty())
            || self
                .gemini_candidates
                .iter()
                .any(|(_index, candidate)| !candidate.name.is_empty())
            || self
                .function_calls
                .iter()
                .any(|(_choice, accum)| !accum.name.is_empty())
            || self
                .responses_calls
                .iter()
                .any(|(_output, accum)| !accum.name.is_empty())
            || self
                .cohere_tool_calls
                .iter()
                .any(|(_index, accum)| !accum.name.is_empty());
        let has_arguments = self
            .tool_calls
            .iter()
            .any(|(_key, accum)| !accum.arguments.is_empty())
            || self
                .responses_calls
                .iter()
                .any(|(_output, accum)| !accum.arguments.is_empty())
            || self
                .anthropic_blocks
                .iter()
                .any(|(_index, block)| !block.input_json.is_empty())
            || self
                .gemini_candidates
                .iter()
                .any(|(_index, candidate)| !candidate.args_json.is_empty())
            || self
                .function_calls
                .iter()
                .any(|(_choice, accum)| !accum.arguments.is_empty())
            || self
                .cohere_tool_calls
                .iter()
                .any(|(_index, accum)| !accum.arguments.is_empty())
            || self
                .cohere_citation_sources
                .iter()
                .any(|(_key, source)| !source.is_empty());
        let argument_budget = if has_names && has_arguments {
            keep_total.div_ceil(2)
        } else if has_arguments {
            keep_total
        } else {
            0
        };
        let name_budget = keep_total.saturating_sub(argument_budget);

        // Keep argument and name tails under separate shares when both exist.
        // A hostile long function name must not consume the entire tool budget
        // and erase the argument overlap needed for cross-window inspection.
        let mut argument_remaining = argument_budget;
        for (_key, accum) in self.tool_calls.iter_mut().rev() {
            retain_tail_within_budget(&mut accum.arguments, &mut argument_remaining);
        }
        for (_output, accum) in self.responses_calls.iter_mut().rev() {
            retain_tail_within_budget(&mut accum.arguments, &mut argument_remaining);
        }
        for (_index, block) in self.anthropic_blocks.iter_mut().rev() {
            retain_tail_within_budget(&mut block.input_json, &mut argument_remaining);
        }
        for (_index, candidate) in self.gemini_candidates.iter_mut().rev() {
            retain_tail_within_budget(&mut candidate.args_json, &mut argument_remaining);
        }
        for (_choice, accum) in self.function_calls.iter_mut().rev() {
            retain_tail_within_budget(&mut accum.arguments, &mut argument_remaining);
        }
        for (_index, accum) in self.cohere_tool_calls.iter_mut().rev() {
            retain_tail_within_budget(&mut accum.arguments, &mut argument_remaining);
        }
        for (_key, source) in self.cohere_citation_sources.iter_mut().rev() {
            retain_tail_within_budget(source, &mut argument_remaining);
        }
        let mut name_remaining = name_budget;
        for (_key, accum) in self.tool_calls.iter_mut().rev() {
            retain_tail_within_budget(&mut accum.name, &mut name_remaining);
        }
        for (_output, accum) in self.responses_calls.iter_mut().rev() {
            retain_tail_within_budget(&mut accum.name, &mut name_remaining);
        }
        for (_index, block) in self.anthropic_blocks.iter_mut().rev() {
            retain_tail_within_budget(&mut block.name, &mut name_remaining);
        }
        for (_index, candidate) in self.gemini_candidates.iter_mut().rev() {
            retain_tail_within_budget(&mut candidate.name, &mut name_remaining);
        }
        for (_choice, accum) in self.function_calls.iter_mut().rev() {
            retain_tail_within_budget(&mut accum.name, &mut name_remaining);
        }
        for (_index, accum) in self.cohere_tool_calls.iter_mut().rev() {
            retain_tail_within_budget(&mut accum.name, &mut name_remaining);
        }

        self.tool_calls
            .retain(|(_key, accum)| !accum.name.is_empty() || !accum.arguments.is_empty());
        self.tool_call_positions.clear();
        for (position, (key, _accum)) in self.tool_calls.iter().enumerate() {
            self.tool_call_positions.insert(*key, position);
        }
        self.function_calls
            .retain(|(_choice, accum)| !accum.name.is_empty() || !accum.arguments.is_empty());
        self.function_call_positions.clear();
        for (position, (choice, _accum)) in self.function_calls.iter().enumerate() {
            self.function_call_positions.insert(*choice, position);
        }
        self.cohere_tool_calls
            .retain(|(_index, accum)| !accum.name.is_empty() || !accum.arguments.is_empty());
        self.cohere_tool_call_positions.clear();
        for (position, (index, _accum)) in self.cohere_tool_calls.iter().enumerate() {
            self.cohere_tool_call_positions.insert(*index, position);
        }
        self.cohere_citation_sources
            .retain(|(_key, source)| !source.is_empty());
        self.cohere_citation_source_positions.clear();
        for (position, (key, _source)) in self.cohere_citation_sources.iter().enumerate() {
            self.cohere_citation_source_positions.insert(*key, position);
        }
        self.responses_calls
            .retain(|(_output, accum)| !accum.name.is_empty() || !accum.arguments.is_empty());
        self.responses_call_positions.clear();
        for (position, (output, _accum)) in self.responses_calls.iter().enumerate() {
            self.responses_call_positions.insert(*output, position);
        }
        self.compact_anthropic_blocks();
        self.compact_gemini_candidates();
    }

    /// Drop fully-drained Anthropic content blocks and rebuild their lookup
    /// table. A block is retained while ANY of its three accumulators still
    /// holds bytes, so trimming tool state cannot evict a block whose prose is
    /// still awaiting inspection (or vice versa).
    fn compact_anthropic_blocks(&mut self) {
        self.anthropic_blocks
            .retain(|(_index, block)| !block.is_empty());
        self.anthropic_block_positions.clear();
        for (position, (index, _block)) in self.anthropic_blocks.iter().enumerate() {
            self.anthropic_block_positions.insert(*index, position);
        }
    }

    /// Drop fully-drained Gemini candidates and rebuild their lookup table.
    /// A candidate is retained while ANY of its three accumulators still holds
    /// bytes, so trimming tool state cannot evict a candidate whose prose is
    /// still awaiting inspection (or vice versa).
    fn compact_gemini_candidates(&mut self) {
        self.gemini_candidates
            .retain(|(_index, candidate)| !candidate.is_empty());
        self.gemini_candidate_positions.clear();
        for (position, (index, _candidate)) in self.gemini_candidates.iter().enumerate() {
            self.gemini_candidate_positions.insert(*index, position);
        }
    }

    /// Drop the first `prefix_len` bytes of
    /// [`side_content`](Self::side_content), keeping the tail. The side-text
    /// counterpart of [`drain_assistant_prefix`](Self::drain_assistant_prefix).
    pub fn drain_side_prefix(&mut self, prefix_len: usize) {
        let mut remaining = prefix_len;
        for (_key, text) in &mut self.side_texts {
            drain_prefix(text, &mut remaining);
        }
        self.side_texts.retain(|(_key, text)| !text.is_empty());
        self.side_text_positions.clear();
        for (position, (key, _text)) in self.side_texts.iter().enumerate() {
            self.side_text_positions.insert(*key, position);
        }
    }

    /// Drop the first `prefix_len` bytes of the logical
    /// [`answer_content`](Self::answer_content) (legacy Completions text,
    /// chat-completion content, then Responses-API output text), keeping the tail.
    ///
    /// Streamed `inspect` mode calls this after releasing an inspected-clean
    /// window so retained prose stays bounded to roughly one window plus the
    /// re-inspection overlap, rather than growing with the whole completion.
    /// Tool-call accumulators are intentionally left intact by this prose-only
    /// operation; the window engine bounds them separately with
    /// [`truncate_streamed_tool_state`](Self::truncate_streamed_tool_state).
    /// `prefix_len` is snapped down to a char boundary per entry, so a value
    /// landing mid-character simply retains a few extra bytes (always safe —
    /// never drops un-inspected content).
    pub fn drain_assistant_prefix(&mut self, prefix_len: usize) {
        let mut remaining = prefix_len;
        for (_choice, text) in &mut self.completion_text {
            drain_prefix(text, &mut remaining);
        }
        for (_choice, text) in &mut self.content {
            drain_prefix(text, &mut remaining);
        }
        for (_key, text) in &mut self.responses_text {
            drain_prefix(text, &mut remaining);
        }
        for (_index, block) in &mut self.anthropic_blocks {
            drain_prefix(&mut block.text, &mut remaining);
        }
        for (_index, candidate) in &mut self.gemini_candidates {
            drain_prefix(&mut candidate.text, &mut remaining);
        }
        drain_prefix(&mut self.tgi_text, &mut remaining);
        drain_prefix(&mut self.anthropic_error_text, &mut remaining);
        for (_index, text) in &mut self.cohere_text {
            drain_prefix(text, &mut remaining);
        }
        drain_prefix(&mut self.cohere_tool_plan, &mut remaining);

        self.cohere_text.retain(|(_index, text)| !text.is_empty());
        self.cohere_text_positions.clear();
        for (position, (index, _text)) in self.cohere_text.iter().enumerate() {
            self.cohere_text_positions.insert(*index, position);
        }
        self.completion_text
            .retain(|(_choice, text)| !text.is_empty());
        self.completion_text_positions.clear();
        for (position, (choice, _text)) in self.completion_text.iter().enumerate() {
            self.completion_text_positions.insert(*choice, position);
        }
        self.content.retain(|(_choice, text)| !text.is_empty());
        self.content_positions.clear();
        for (position, (choice, _text)) in self.content.iter().enumerate() {
            self.content_positions.insert(*choice, position);
        }
        self.responses_text.retain(|(_key, text)| !text.is_empty());
        self.responses_text_positions.clear();
        for (position, (key, _text)) in self.responses_text.iter().enumerate() {
            self.responses_text_positions.insert(*key, position);
        }
        self.compact_anthropic_blocks();
        self.compact_gemini_candidates();
    }

    /// Accumulate one already-parsed SSE `data:` frame whose `event:` name is
    /// unknown or absent. Anthropic events are still dispatched from the JSON
    /// `type` field, which the Messages protocol always carries.
    pub fn push_frame(&mut self, frame: &Value) {
        self.push_event_frame(None, frame);
    }

    /// Accumulate one already-parsed SSE `data:` frame together with the
    /// `event:` name that framed it (see [`SseParse::reassembly_frames`]).
    pub fn push_event_frame(&mut self, event: Option<SseEventName>, frame: &Value) {
        self.push_chat_completion_deltas(frame);
        self.push_responses_deltas(frame);
        self.push_anthropic_events(event, frame);
        self.push_gemini_frame(frame);
        self.push_tgi_frame(frame);
        if self.extended_provider_shapes {
            self.push_legacy_function_call_deltas(frame);
            self.push_cohere_v2_event(frame);
        }
    }

    /// Accumulate legacy Chat Completions `choices[].delta.function_call`
    /// fragments (the pre-`tool_calls` shape), keyed by choice index. Name and
    /// arguments stay in separate accumulators so neither can hide a
    /// cross-frame match in the other.
    fn push_legacy_function_call_deltas(&mut self, frame: &Value) {
        let Some(choices) = frame.get("choices").and_then(Value::as_array) else {
            return;
        };
        for (positional, choice) in choices.iter().enumerate() {
            // Backends that serialize every optional member send an explicit
            // `null` in each delta that carries no call.
            let Some(function_call) = choice
                .get("delta")
                .and_then(|delta| delta.get("function_call"))
                .filter(|function_call| !function_call.is_null())
            else {
                continue;
            };
            let choice_index = index_field(choice, "index").unwrap_or(positional);
            let Some(object) = function_call.as_object() else {
                // `function_call` present but not an object: outside the
                // protocol and possibly carrying text nothing here reads.
                self.provider_uninspectable = true;
                continue;
            };
            for (field, value) in object {
                let Some(text) = value.as_str() else {
                    if !value.is_null() {
                        self.provider_uninspectable = true;
                    }
                    continue;
                };
                match field.as_str() {
                    "name" => self.function_call_mut(choice_index).name.push_str(text),
                    "arguments" => self
                        .function_call_mut(choice_index)
                        .arguments
                        .push_str(text),
                    // An unmodelled member may carry client-visible text.
                    _ => self.provider_uninspectable = true,
                }
            }
        }
    }

    /// Accumulate one Cohere v2 `/v2/chat` streaming event.
    ///
    /// Coverage: `content-start` / `content-delta` (`delta.message.content.text`
    /// per event `index`), `tool-plan-delta` (`delta.message.tool_plan`),
    /// `tool-call-start` / `tool-call-delta`
    /// (`delta.message.tool_calls.function.{name, arguments}` per `index`), a
    /// `message-start` envelope (an empty one carries nothing; a populated
    /// `tool_plan` is folded, populated `content` / `tool_calls` arrays are
    /// out of the modelled protocol), `citation-start` sources (each a
    /// separate fragment; the cited `text` span is already in the content),
    /// a `debug` event (any payload fails the stream closed), and the
    /// no-content `content-end`, `tool-call-end`, `citation-end`, and
    /// `message-end` events.
    ///
    /// Once a Cohere v2 event has been seen, a later unmodelled hyphenated
    /// event, a non-text content part, or a non-string text/name/arguments
    /// marks the stream uninspectable rather than being skipped.
    fn push_cohere_v2_event(&mut self, frame: &Value) {
        let Some(event_type) = frame.get("type").and_then(Value::as_str) else {
            return;
        };
        if !COHERE_V2_STREAM_EVENTS.contains(&event_type) {
            // A hyphenated event name the protocol may have added later, on a
            // stream that already identified itself as Cohere v2.
            if self.cohere_stream && event_type.contains('-') {
                self.provider_uninspectable = true;
            }
            return;
        }
        self.cohere_stream = true;
        let message = frame.get("delta").and_then(|delta| delta.get("message"));
        match event_type {
            "content-start" | "content-delta" => {
                let Some(content) = message.and_then(|message| message.get("content")) else {
                    return;
                };
                let Some(object) = content.as_object() else {
                    self.provider_uninspectable = true;
                    return;
                };
                let index = index_field(frame, "index").unwrap_or(0);
                if object
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|part_type| part_type != "text")
                {
                    // A `thinking` part or a part type added later: absorb any
                    // plain text so it is still scanned, but the stream carries
                    // content outside the modelled document.
                    self.provider_uninspectable = true;
                }
                for (field, value) in object {
                    match field.as_str() {
                        "type" => {}
                        "text" => match value.as_str() {
                            Some(text) => self.cohere_text_mut(index).push_str(text),
                            None => self.provider_uninspectable = true,
                        },
                        _ => {
                            if let Some(text) = value.as_str() {
                                self.cohere_text_mut(index).push_str(text);
                            }
                            self.provider_uninspectable = true;
                        }
                    }
                }
            }
            "tool-plan-delta" => match message.and_then(|message| message.get("tool_plan")) {
                None => {}
                Some(Value::String(plan)) => self.cohere_tool_plan.push_str(plan),
                Some(_) => self.provider_uninspectable = true,
            },
            "tool-call-start" | "tool-call-delta" => {
                let Some(call) = message.and_then(|message| message.get("tool_calls")) else {
                    return;
                };
                let Some(call) = call.as_object() else {
                    self.provider_uninspectable = true;
                    return;
                };
                let Some(function) = call.get("function") else {
                    return;
                };
                let Some(function) = function.as_object() else {
                    self.provider_uninspectable = true;
                    return;
                };
                let index = index_field(frame, "index").unwrap_or(0);
                for (field, value) in function {
                    let Some(text) = value.as_str() else {
                        if !value.is_null() {
                            self.provider_uninspectable = true;
                        }
                        continue;
                    };
                    match field.as_str() {
                        "name" => self.cohere_tool_call_mut(index).name.push_str(text),
                        "arguments" => self.cohere_tool_call_mut(index).arguments.push_str(text),
                        _ => self.provider_uninspectable = true,
                    }
                }
            }
            "message-start" => {
                let Some(message) = message else {
                    return;
                };
                match message.get("tool_plan") {
                    None | Some(Value::Null) => {}
                    Some(Value::String(plan)) => self.cohere_tool_plan.push_str(plan),
                    Some(_) => self.provider_uninspectable = true,
                }
                for field in ["content", "tool_calls"] {
                    match message.get(field) {
                        None | Some(Value::Null) => {}
                        Some(Value::Array(items)) if items.is_empty() => {}
                        // A populated envelope is outside the modelled stream:
                        // its parts arrive as their own events.
                        Some(_) => self.provider_uninspectable = true,
                    }
                }
            }
            // A citation's `text` is a span of content already reassembled
            // from `content-delta`, but its `sources[]` carry whole tool
            // outputs / documents the client receives too: each source is
            // kept as its own fragment, never folded into the completion.
            "citation-start" => {
                let Some(citations) = message.and_then(|message| message.get("citations")) else {
                    return;
                };
                let Some(citation) = citations.as_object() else {
                    self.provider_uninspectable = true;
                    return;
                };
                let citation_index = index_field(frame, "index").unwrap_or(0);
                match citation.get("sources") {
                    None | Some(Value::Null) => {}
                    Some(Value::Array(sources)) => {
                        for (position, source) in sources.iter().enumerate() {
                            let payload = source
                                .get("tool_output")
                                .or_else(|| source.get("document"))
                                .unwrap_or(source);
                            let rendered = match payload {
                                Value::String(text) => text.clone(),
                                Value::Null => continue,
                                other => match serde_json::to_string(other) {
                                    Ok(rendered) => rendered,
                                    Err(_) => {
                                        self.provider_uninspectable = true;
                                        continue;
                                    }
                                },
                            };
                            self.cohere_citation_source_mut(citation_index, position)
                                .push_str(&rendered);
                        }
                    }
                    Some(_) => self.provider_uninspectable = true,
                }
            }
            // A `debug` event echoes provider-side state such as the rendered
            // `prompt` (system prompt included). No response path models it,
            // so a debug event carrying anything beyond its discriminator is
            // outside the inspected document and fails the stream closed.
            "debug" => {
                let carries_payload = frame.as_object().is_some_and(|object| {
                    object
                        .iter()
                        .any(|(field, value)| field != "type" && !value.is_null())
                });
                if carries_payload {
                    self.provider_uninspectable = true;
                }
            }
            // `content-end`, `tool-call-end`, `citation-end`, `message-end`:
            // no model text that is not already reassembled from the delta
            // events.
            _ => {}
        }
    }

    fn cohere_citation_source_mut(&mut self, citation: usize, source: usize) -> &mut String {
        bounded_slot(
            &mut self.cohere_citation_sources,
            &mut self.cohere_citation_source_positions,
            (citation, source),
            (usize::MAX, usize::MAX),
            &mut self.provider_uninspectable,
        )
    }

    fn function_call_mut(&mut self, choice: usize) -> &mut ToolCallAccumulator {
        bounded_slot(
            &mut self.function_calls,
            &mut self.function_call_positions,
            choice,
            usize::MAX,
            &mut self.provider_uninspectable,
        )
    }

    fn cohere_text_mut(&mut self, index: usize) -> &mut String {
        bounded_slot(
            &mut self.cohere_text,
            &mut self.cohere_text_positions,
            index,
            usize::MAX,
            &mut self.provider_uninspectable,
        )
    }

    fn cohere_tool_call_mut(&mut self, index: usize) -> &mut ToolCallAccumulator {
        bounded_slot(
            &mut self.cohere_tool_calls,
            &mut self.cohere_tool_call_positions,
            index,
            usize::MAX,
            &mut self.provider_uninspectable,
        )
    }

    /// Consume the accumulator and return the reassembled fragments, dropping any
    /// that reassembled to an empty string.
    pub fn into_texts(self) -> Vec<SseText> {
        let mut out = Vec::new();
        for (choice, text) in self.completion_text {
            if !text.is_empty() {
                out.push(SseText {
                    kind: SseTextKind::CompletionText,
                    json_path: format!("$.choices[{choice}].text"),
                    text,
                });
            }
        }
        for (choice, text) in self.content {
            if !text.is_empty() {
                out.push(SseText {
                    kind: SseTextKind::ChatContent,
                    json_path: format!("$.choices[{choice}].delta.content"),
                    text,
                });
            }
        }
        for ((choice, tool), accum) in self.tool_calls {
            let (wrapper, input) = accum.wrapper();
            if !accum.name.is_empty() {
                out.push(SseText {
                    kind: SseTextKind::ChatToolName,
                    json_path: format!(
                        "$.choices[{choice}].delta.tool_calls[{tool}].{wrapper}.name"
                    ),
                    text: accum.name,
                });
            }
            if !accum.arguments.is_empty() {
                out.push(SseText {
                    kind: SseTextKind::ChatToolArguments,
                    json_path: format!(
                        "$.choices[{choice}].delta.tool_calls[{tool}].{wrapper}.{input}"
                    ),
                    text: accum.arguments,
                });
            }
        }
        for ((output, content), text) in self.responses_text {
            if !text.is_empty() {
                out.push(SseText {
                    kind: SseTextKind::ResponsesText,
                    json_path: format!("$.output[{output}].content[{content}].text"),
                    text,
                });
            }
        }
        for (output, accum) in self.responses_calls {
            if !accum.name.is_empty() {
                out.push(SseText {
                    kind: SseTextKind::ResponsesToolName,
                    json_path: format!("$.output[{output}].name"),
                    text: accum.name,
                });
            }
            if !accum.arguments.is_empty() {
                out.push(SseText {
                    kind: SseTextKind::ResponsesArguments,
                    json_path: format!("$.output[{output}].arguments"),
                    text: accum.arguments,
                });
            }
        }
        // Anthropic blocks reassemble into the same document shape the buffered
        // Messages response has, so `$.content[*].text` / `.name` / `.input`
        // read a streamed response with no provider branching at the caller.
        for (index, block) in self.anthropic_blocks {
            if !block.text.is_empty() {
                out.push(SseText {
                    kind: SseTextKind::AnthropicText,
                    json_path: format!("$.content[{index}].text"),
                    text: block.text,
                });
            }
            if !block.name.is_empty() {
                out.push(SseText {
                    kind: SseTextKind::AnthropicToolName,
                    json_path: format!("$.content[{index}].name"),
                    text: block.name,
                });
            }
            if !block.input_json.is_empty() {
                out.push(SseText {
                    kind: SseTextKind::AnthropicToolInput,
                    json_path: format!("$.content[{index}].input"),
                    text: block.input_json,
                });
            }
        }
        // Gemini candidates reassemble into the same document shape the
        // buffered `generateContent` response has, so
        // `$.candidates[*].content.parts[*].text` / `.functionCall.name` /
        // `.functionCall.args` read a streamed response with no provider
        // branching at the caller. The `parts[*]` locator is literal: a
        // candidate's consecutive text parts are joined into one prose string
        // (the way a client renders them), so the fragment spans the parts
        // rather than naming one of them.
        for (index, candidate) in self.gemini_candidates {
            if !candidate.text.is_empty() {
                out.push(SseText {
                    kind: SseTextKind::GeminiText,
                    json_path: format!("$.candidates[{index}].content.parts[*].text"),
                    text: candidate.text,
                });
            }
            if !candidate.name.is_empty() {
                out.push(SseText {
                    kind: SseTextKind::GeminiFunctionCallName,
                    json_path: format!("$.candidates[{index}].content.parts[*].functionCall.name"),
                    text: candidate.name,
                });
            }
            if !candidate.args_json.is_empty() {
                out.push(SseText {
                    kind: SseTextKind::GeminiFunctionCallArgs,
                    json_path: format!("$.candidates[{index}].content.parts[*].functionCall.args"),
                    text: candidate.args_json,
                });
            }
        }
        // TGI reassembles into the same document shape the buffered
        // `/generate` response has — a top-level ARRAY of
        // `{"generated_text": …}` objects — so `$[*].generated_text` reads a
        // streamed response with no provider branching at the caller. A
        // `/generate_stream` response carries exactly one sequence, so the
        // locator names element zero.
        if !self.tgi_text.is_empty() {
            out.push(SseText {
                kind: SseTextKind::TgiGeneratedText,
                json_path: "$[0].generated_text".to_string(),
                text: self.tgi_text,
            });
        }
        // A mid-stream `error` event's `error.message` is client-visible free
        // text, so it is reported as assistant prose (its taxonomy) located at
        // its own path (its true origin) rather than being attributed to a
        // content block that never existed.
        if !self.anthropic_error_text.is_empty() {
            out.push(SseText {
                kind: SseTextKind::AnthropicText,
                json_path: "$.error.message".to_string(),
                text: self.anthropic_error_text,
            });
        }
        for (choice, accum) in self.function_calls {
            if !accum.name.is_empty() {
                out.push(SseText {
                    kind: SseTextKind::ChatFunctionCallName,
                    json_path: format!("$.choices[{choice}].delta.function_call.name"),
                    text: accum.name,
                });
            }
            if !accum.arguments.is_empty() {
                out.push(SseText {
                    kind: SseTextKind::ChatFunctionCallArguments,
                    json_path: format!("$.choices[{choice}].delta.function_call.arguments"),
                    text: accum.arguments,
                });
            }
        }
        // Cohere v2 reassembles into the buffered `/v2/chat` document shape:
        // `message.content[].text`, `message.tool_plan`, and
        // `message.tool_calls[].function.{name, arguments}`.
        for (index, text) in self.cohere_text {
            if !text.is_empty() {
                out.push(SseText {
                    kind: SseTextKind::CohereText,
                    json_path: format!("$.message.content[{index}].text"),
                    text,
                });
            }
        }
        if !self.cohere_tool_plan.is_empty() {
            out.push(SseText {
                kind: SseTextKind::CohereToolPlan,
                json_path: "$.message.tool_plan".to_string(),
                text: self.cohere_tool_plan,
            });
        }
        for (index, accum) in self.cohere_tool_calls {
            if !accum.name.is_empty() {
                out.push(SseText {
                    kind: SseTextKind::CohereToolName,
                    json_path: format!("$.message.tool_calls[{index}].function.name"),
                    text: accum.name,
                });
            }
            if !accum.arguments.is_empty() {
                out.push(SseText {
                    kind: SseTextKind::CohereToolArguments,
                    json_path: format!("$.message.tool_calls[{index}].function.arguments"),
                    text: accum.arguments,
                });
            }
        }
        for ((citation, source), text) in self.cohere_citation_sources {
            if !text.is_empty() {
                out.push(SseText {
                    kind: SseTextKind::CohereCitationSource,
                    json_path: format!("$.message.citations[{citation}].sources[{source}]"),
                    text,
                });
            }
        }
        for (key, text) in self.side_texts {
            if !text.is_empty() {
                out.push(SseText {
                    kind: key.kind,
                    json_path: key.json_path(),
                    text,
                });
            }
        }
        out
    }

    fn push_chat_completion_deltas(&mut self, frame: &Value) {
        let Some(choices) = frame.get("choices").and_then(Value::as_array) else {
            return;
        };
        for (positional, choice) in choices.iter().enumerate() {
            let choice_index = index_field(choice, "index").unwrap_or(positional);
            if let Some(text) = choice.get("text").and_then(Value::as_str) {
                self.completion_text_mut(choice_index).push_str(text);
            }
            let Some(delta) = choice.get("delta") else {
                continue;
            };
            match delta.get("content") {
                Some(Value::String(content)) => {
                    self.content_mut(choice_index).push_str(content);
                }
                // A delta may stream typed parts instead of a bare string
                // (Mistral reasoning models); its `text` parts are the answer.
                Some(Value::Array(parts)) => {
                    let part_texts = parts.iter().filter_map(|part| part.get("text"));
                    for text in part_texts.filter_map(Value::as_str) {
                        self.content_mut(choice_index).push_str(text);
                    }
                }
                _ => {}
            }
            if self.extended_provider_shapes {
                visit_message_side_texts(delta, &mut |side, location, text| {
                    let kind = match side {
                        MessageSideText::Refusal => SseTextKind::ChatRefusal,
                        MessageSideText::Reasoning => SseTextKind::ChatReasoning,
                        MessageSideText::Transcript => SseTextKind::ChatTranscript,
                    };
                    if let Some(text) = text.as_str() {
                        self.push_side_text(kind, location, (choice_index, 0), text);
                    }
                });
            }
            if let Some(tool_calls) = delta.get("tool_calls").and_then(Value::as_array) {
                for (tc_positional, tool_call) in tool_calls.iter().enumerate() {
                    // Streaming tool-call deltas carry an explicit `index` that ties
                    // later argument fragments back to the call announced earlier;
                    // fall back to position only when it is absent.
                    let tool_index = index_field(tool_call, "index").unwrap_or(tc_positional);
                    for (index, (wrapper, input)) in TOOL_CALL_WRAPPERS.into_iter().enumerate() {
                        let call = tool_call.get(wrapper);
                        if let Some(name) = call
                            .and_then(|call| call.get("name"))
                            .and_then(Value::as_str)
                        {
                            let accum = self.tool_call_mut(choice_index, tool_index);
                            accum.wrapper = index;
                            accum.name.push_str(name);
                        }
                        if let Some(input) = call
                            .and_then(|call| call.get(input))
                            .and_then(Value::as_str)
                        {
                            let accum = self.tool_call_mut(choice_index, tool_index);
                            accum.wrapper = index;
                            accum.arguments.push_str(input);
                        }
                    }
                }
            }
        }
    }

    fn push_responses_deltas(&mut self, frame: &Value) {
        if self.extended_provider_shapes {
            self.push_responses_tool_name(frame);
        }
        // Responses-API streaming carries the increment in a top-level `delta`
        // string discriminated by `type`; ignore the chat-completions shape, which
        // is handled separately and uses a nested object delta.
        let Some((content, delta)) = self.responses_delta(frame) else {
            return;
        };
        let output = index_field(frame, "output_index").unwrap_or(0);
        match content {
            ResponsesDelta::OutputText => {
                let content = index_field(frame, "content_index").unwrap_or(0);
                self.responses_text_mut(output, content).push_str(delta);
                self.note_responses_fragment(SseTextKind::ResponsesText, output, content, delta);
            }
            ResponsesDelta::ToolInput => {
                self.responses_call_mut(output).arguments.push_str(delta);
                self.note_responses_fragment(SseTextKind::ResponsesArguments, output, 0, delta);
            }
            ResponsesDelta::SideText(kind, location) => {
                let part = index_field(frame, "content_index")
                    .or_else(|| index_field(frame, "summary_index"))
                    .unwrap_or(0);
                self.push_side_text(kind, location, (output, part), delta);
                self.note_responses_fragment(kind, output, part, delta);
            }
            ResponsesDelta::Audio => {}
        }
    }

    /// The `delta` string of a Responses-API event and what it holds. `None` for
    /// a frame without one, and for one this reassembler does not read.
    fn responses_delta<'a>(&self, frame: &'a Value) -> Option<(ResponsesDelta, &'a str)> {
        let delta = frame.get("delta").and_then(Value::as_str)?;
        let event_type = frame.get("type").and_then(Value::as_str)?;
        let content = if event_type.ends_with("output_text.delta") {
            ResponsesDelta::OutputText
        } else if event_type.ends_with("function_call_arguments.delta")
            || (self.extended_provider_shapes && is_responses_tool_input_delta(event_type))
        {
            ResponsesDelta::ToolInput
        } else if !self.extended_provider_shapes {
            return None;
        } else if let Some((kind, location)) = responses_side_text_delta(event_type) {
            ResponsesDelta::SideText(kind, location)
        } else if RESPONSES_AUDIO_DELTAS.contains(&event_type) {
            ResponsesDelta::Audio
        } else {
            return None;
        };
        Some((content, delta))
    }

    /// Whether an event carries content that neither this reassembler nor
    /// [`visit_finished_texts`](super::responses_finished::visit_finished_texts)
    /// reads: an unknown `delta` or finished output of the Responses API, or the
    /// input of a chat-completion tool call that is no string. An event without
    /// content, such as a lifecycle event, has none.
    pub fn leaves_content_unread(&self, frame: &Value) -> bool {
        if !is_responses_event(frame) {
            return chat_tool_input_is_unread(frame);
        }
        if frame.get("delta").is_some_and(holds_content) && self.responses_delta(frame).is_none() {
            return true;
        }
        let mut unread = false;
        visit_responses_event_fields(frame, &mut |field, _, value| {
            unread |=
                field == ResponsesEventField::Text && holds_content(value) && !value.is_string();
        });
        let event_type = frame.get("type").and_then(Value::as_str);
        if unread || !event_type.is_some_and(|event_type| event_type.ends_with(".done")) {
            return unread;
        }
        let mut members = frame.as_object().into_iter().flatten();
        members.any(|(name, value)| {
            holds_content(value)
                && !is_responses_event_field(name)
                && !RESPONSES_FINISHED_ENVELOPE.contains(&name.as_str())
        })
    }

    /// Remember one fragment of a Responses-API text, which the stream repeats
    /// when it is finished.
    fn note_responses_fragment(
        &mut self,
        kind: SseTextKind,
        output: usize,
        part: usize,
        fragment: &str,
    ) {
        if self.extended_provider_shapes {
            self.known_texts.push_fragment(kind, output, part, fragment);
        }
    }

    /// Take the tool name a Responses-API `response.output_item.*` event
    /// announces. The `added` and `done` events of one item both carry it; it is
    /// kept once.
    fn push_responses_tool_name(&mut self, frame: &Value) {
        let event_type = frame.get("type").and_then(Value::as_str);
        if !event_type.is_some_and(|event_type| event_type.starts_with("response.output_item.")) {
            return;
        }
        let name = frame
            .get("item")
            .and_then(|item| item.get("name"))
            .and_then(Value::as_str);
        if let Some(name) = name.filter(|name| !name.is_empty()) {
            let output = index_field(frame, "output_index").unwrap_or(0);
            let call = self.responses_call_mut(output);
            if !call.name.ends_with(name) {
                call.name.push_str(name);
                // A windowed caller drops the name once it was read, so the
                // `done` event puts it back.
                let kind = SseTextKind::ResponsesToolName;
                if !self.known_texts.contains(kind, name) {
                    self.known_texts.push_fragment(kind, output, 0, name);
                }
            }
        }
    }

    /// Append one fragment of the text a client shows apart from the answer.
    /// `at` is the choice index, or the Responses-API output and part index.
    fn push_side_text(
        &mut self,
        kind: SseTextKind,
        location: &'static str,
        at: (usize, usize),
        text: &str,
    ) {
        if text.is_empty() {
            return;
        }
        let (index, part) = at;
        let key = SideTextKey {
            kind,
            location,
            index,
            part,
        };
        let overflow = SideTextKey {
            index: usize::MAX,
            part: usize::MAX,
            ..key
        };
        self.side_text_is_newest = true;
        bounded_slot(
            &mut self.side_texts,
            &mut self.side_text_positions,
            key,
            overflow,
            &mut self.provider_uninspectable,
        )
        .push_str(text);
    }

    /// Accumulate one Anthropic Messages event.
    ///
    /// Coverage: `message_start` (including a populated `message.content`
    /// envelope), `content_block_start` (block index + `text` seed, or a
    /// `tool_use` name plus a non-empty `input` object), `content_block_delta`
    /// with `delta.type` of `text_delta` (prose) or `input_json_delta`
    /// (tool-input JSON), `error` (`error.message` free text), and the
    /// no-content terminals `content_block_stop`, `message_delta`,
    /// `message_stop`, and `ping`.
    ///
    /// Anything else inside an identified Anthropic stream — an unknown event,
    /// an unknown `delta.type` such as extended thinking's `thinking_delta`, a
    /// `content_block_*` event missing its `index` or payload, or an
    /// interleaved foreign frame — sets [`provider_uninspectable`] instead of
    /// being ignored: it may carry client-visible text on a path this
    /// reassembler does not read, and silently skipping it would let a caller
    /// stamp a clean verdict over content nothing scanned.
    fn push_anthropic_events(&mut self, event: Option<SseEventName>, frame: &Value) {
        let json_event = frame
            .get("type")
            .and_then(Value::as_str)
            .map(SseEventName::from_name);

        let resolved = match (event, json_event) {
            (Some(from_line), Some(from_json)) if from_line != from_json => {
                match (from_line, from_json) {
                    // Both discriminators name Anthropic events, or the stream
                    // already identified itself as Anthropic: at most one of
                    // them describes the payload and neither can be trusted to
                    // route it, so fail closed.
                    (SseEventName::Anthropic(_), SseEventName::Anthropic(_)) => {
                        self.provider_uninspectable = true;
                        return;
                    }
                    _ if self.anthropic_stream => {
                        self.provider_uninspectable = true;
                        return;
                    }
                    // Exactly one side names an Anthropic event on a stream
                    // that has not identified itself as Anthropic. This is the
                    // ordinary shape of a FOREIGN stream whose own event names
                    // happen to collide (`event: ping` beside
                    // `{"type":"heartbeat"}`, or the gateway's own terminal
                    // `event: error` frame), so route by the Anthropic side
                    // rather than failing a stream closed on a protocol it
                    // never claimed. A genuine Anthropic frame mislabeled on
                    // one discriminator is still folded in.
                    (name @ SseEventName::Anthropic(_), _) => Some(name),
                    (_, name) => Some(name),
                }
            }
            (Some(name), _) => Some(name),
            (None, Some(name)) => Some(name),
            (None, None) => None,
        };

        let Some(SseEventName::Anthropic(kind)) = resolved else {
            if self.anthropic_stream {
                self.provider_uninspectable = true;
            }
            return;
        };

        match kind {
            AnthropicEvent::MessageStart => {
                self.anthropic_stream = true;
                // The envelope's `content` array is normally empty here and the
                // blocks that fill it arrive as their own events — but the
                // field is client-visible (Anthropic's own SDK seeds its
                // response snapshot from `message_start.message`), so a
                // populated envelope is folded in rather than discarded.
                let Some(message) = frame.get("message") else {
                    return;
                };
                let Some(content) = message.get("content") else {
                    return;
                };
                let Some(blocks) = content.as_array() else {
                    // `content` present but not an array: outside the protocol
                    // and possibly carrying text on a path nothing reads.
                    self.provider_uninspectable = true;
                    return;
                };
                for (position, block) in blocks.iter().enumerate() {
                    if !self.absorb_anthropic_content_block(position, block) {
                        self.provider_uninspectable = true;
                    }
                }
            }
            AnthropicEvent::ContentBlockStart => {
                self.anthropic_stream = true;
                let Some(index) = index_field(frame, "index") else {
                    self.provider_uninspectable = true;
                    return;
                };
                let Some(block) = frame.get("content_block") else {
                    self.provider_uninspectable = true;
                    return;
                };
                if !self.absorb_anthropic_content_block(index, block) {
                    self.provider_uninspectable = true;
                }
            }
            AnthropicEvent::ContentBlockDelta => {
                self.anthropic_stream = true;
                let Some(index) = index_field(frame, "index") else {
                    self.provider_uninspectable = true;
                    return;
                };
                let Some(delta) = frame.get("delta") else {
                    self.provider_uninspectable = true;
                    return;
                };
                match delta.get("type").and_then(Value::as_str) {
                    Some("text_delta") => {
                        if let Some(text) = delta.get("text").and_then(Value::as_str) {
                            self.anthropic_block_mut(index).text.push_str(text);
                        } else {
                            self.provider_uninspectable = true;
                        }
                    }
                    Some("input_json_delta") => {
                        if let Some(fragment) = delta.get("partial_json").and_then(Value::as_str) {
                            self.anthropic_block_mut(index)
                                .input_json
                                .push_str(fragment);
                        } else {
                            self.provider_uninspectable = true;
                        }
                    }
                    // `thinking_delta`, `signature_delta`, an absent
                    // discriminator, or a delta type added later. Absorb a
                    // plain `text` field when one is there so the fragment is
                    // still inspected rather than dropped, and mark the stream
                    // uninspectable either way — the event may carry more than
                    // the single field read here.
                    _ => {
                        if let Some(text) = delta.get("text").and_then(Value::as_str) {
                            self.anthropic_block_mut(index).text.push_str(text);
                        }
                        self.provider_uninspectable = true;
                    }
                }
            }
            // `error.message` is free text the client sees, so it is scanned
            // like any other client-visible fragment. This arm deliberately
            // does NOT set `anthropic_stream`: a foreign stream's terminal
            // `event: error` frame (including the gateway's own) must not
            // reclassify the rest of that stream as Anthropic.
            AnthropicEvent::Error => {
                if let Some(message) = frame
                    .get("error")
                    .and_then(|error| error.get("message"))
                    .and_then(Value::as_str)
                {
                    self.anthropic_error_text.push_str(message);
                }
            }
            // `message_delta.delta.stop_sequence` echoes a request-supplied
            // stop sequence rather than model output, and `usage` is numeric,
            // so these terminals carry no client-visible model text.
            AnthropicEvent::ContentBlockStop
            | AnthropicEvent::MessageDelta
            | AnthropicEvent::MessageStop
            | AnthropicEvent::Ping => {}
        }
    }

    /// Fold one Anthropic content block — from a `content_block_start` event or
    /// from the `message_start` envelope's `content` array — into the
    /// accumulator for `index`.
    ///
    /// `false` means the block is a type this reassembler cannot fold
    /// (`thinking`, `image`, `redacted_thinking`, or a block type added after
    /// this code was written), or a text block that already has citations, which
    /// are not read here any more than a `citations_delta` event is. The caller
    /// then marks the stream uninspectable.
    /// Bounded exactly like the delta path: one level, this block's own fields,
    /// and the [`MAX_ANTHROPIC_CONTENT_BLOCKS`] ceiling applies through
    /// [`anthropic_block_mut`](Self::anthropic_block_mut).
    fn absorb_anthropic_content_block(&mut self, index: usize, block: &Value) -> bool {
        match block.get("type").and_then(Value::as_str) {
            // A text block may open with a seed string.
            Some("text") => {
                let seed = block.get("text").and_then(Value::as_str).unwrap_or("");
                self.anthropic_block_mut(index).text.push_str(seed);
                match block.get("citations") {
                    None | Some(Value::Null) => true,
                    Some(citations) => citations.as_array().is_some_and(Vec::is_empty),
                }
            }
            // Client tool calls and the provider-executed variants all announce
            // the invoked name here and stream their arguments as
            // `input_json_delta`.
            Some("tool_use" | "server_tool_use" | "mcp_tool_use") => {
                let name = block.get("name").and_then(Value::as_str).unwrap_or("");
                self.anthropic_block_mut(index).name.push_str(name);
                self.absorb_anthropic_tool_input(index, block.get("input"))
            }
            _ => false,
        }
    }

    /// Fold a tool-use block's `input` document into that block's tool-input
    /// accumulator.
    ///
    /// The protocol opens a tool-use block with an empty `input` object and
    /// streams the real arguments as `input_json_delta` fragments, so an absent
    /// or empty `input` contributes nothing. A NON-empty object is
    /// client-visible tool input that the buffered `$.content[*].input` path
    /// inspects, so it is serialized compactly into the same accumulator the
    /// deltas append to rather than being discarded. Any other JSON type is
    /// outside the protocol and returns `false`.
    fn absorb_anthropic_tool_input(&mut self, index: usize, input: Option<&Value>) -> bool {
        let Some(input) = input else {
            return true;
        };
        let Some(object) = input.as_object() else {
            return false;
        };
        if object.is_empty() {
            return true;
        }
        let Ok(serialized) = serde_json::to_string(input) else {
            return false;
        };
        self.anthropic_block_mut(index)
            .input_json
            .push_str(&serialized);
        true
    }

    /// Accumulator for one Anthropic content-block index, folding indexes at or
    /// beyond [`MAX_ANTHROPIC_CONTENT_BLOCKS`] into a single shared overflow
    /// bucket so the retained accumulator count cannot grow with an
    /// attacker-chosen index. Folded content is still reassembled and
    /// inspected; the stream is marked uninspectable so callers that promised
    /// inspection fail closed on it.
    fn anthropic_block_mut(&mut self, index: usize) -> &mut AnthropicBlockAccumulator {
        let key = if index >= MAX_ANTHROPIC_CONTENT_BLOCKS {
            self.provider_uninspectable = true;
            MAX_ANTHROPIC_CONTENT_BLOCKS
        } else {
            index
        };
        let pos = match self.anthropic_block_positions.get(&key).copied() {
            Some(pos) => pos,
            None => {
                let pos = self.anthropic_blocks.len();
                self.anthropic_blocks
                    .push((key, AnthropicBlockAccumulator::default()));
                self.anthropic_block_positions.insert(key, pos);
                pos
            }
        };
        &mut self.anthropic_blocks[pos].1
    }

    /// Accumulate one Google Gemini / Vertex `streamGenerateContent?alt=sse`
    /// frame.
    ///
    /// Every frame is a complete `GenerateContentResponse` whose
    /// `candidates[i].content.parts[j]` carry one incremental piece each, so
    /// reassembly concatenates them per candidate index into the same document
    /// shape a buffered `generateContent` response has. Sibling envelope fields
    /// (`usageMetadata`, `promptFeedback`, `modelVersion`, `finishReason`,
    /// `safetyRatings`) carry no free model text and are ignored.
    ///
    /// Gemini frames carry no event discriminator, so the shape itself selects
    /// the path (see [`is_gemini_stream_frame`]) and a frame that also carries
    /// `choices` or a `type` is left to the OpenAI / Anthropic paths rather
    /// than being read twice. A frame that names Gemini's shape but violates it
    /// — a non-array `candidates`, a non-object candidate or part, a non-array
    /// `content.parts`, a non-string `text`, an unfoldable part kind, or a
    /// candidate index past [`MAX_GEMINI_CANDIDATES`] — sets
    /// [`provider_uninspectable`]: it may carry client-visible text on a path
    /// this reassembler does not read.
    fn push_gemini_frame(&mut self, frame: &Value) {
        if !is_gemini_stream_frame(frame) {
            return;
        }
        let Some(candidates) = frame.get("candidates").and_then(Value::as_array) else {
            // `candidates` present but not an array: outside the protocol and
            // possibly carrying text on a path nothing reads.
            self.provider_uninspectable = true;
            return;
        };
        for (positional, candidate) in candidates.iter().enumerate() {
            let Some(object) = candidate.as_object() else {
                self.provider_uninspectable = true;
                continue;
            };
            // A candidate repeats its own `index` on every frame, which is what
            // ties a later fragment back to the prose it continues; fall back to
            // position only when the provider omits it.
            let index = index_field(candidate, "index").unwrap_or(positional);
            // A blocked or finished candidate legitimately carries no `content`
            // (or a `content` with no `parts`) and contributes nothing.
            let Some(content) = object.get("content") else {
                continue;
            };
            let Some(content) = content.as_object() else {
                self.provider_uninspectable = true;
                continue;
            };
            let Some(parts) = content.get("parts") else {
                continue;
            };
            let Some(parts) = parts.as_array() else {
                self.provider_uninspectable = true;
                continue;
            };
            if !parts.is_empty() {
                match self.gemini_first_candidate {
                    Some(first) if first != index => self.gemini_multiple_candidates = true,
                    None => self.gemini_first_candidate = Some(index),
                    Some(_) => {}
                }
            }
            for part in parts {
                if !self.absorb_gemini_part(index, part) {
                    self.provider_uninspectable = true;
                }
            }
        }
    }

    /// Fold one Gemini `content.parts[]` entry into the accumulator for
    /// `index`.
    ///
    /// `false` means the part is a kind this reassembler cannot fold —
    /// `inlineData`, `fileData`, `executableCode`, `codeExecutionResult`,
    /// `functionResponse`, a `thought` summary, or a part kind added after this
    /// code was written — so the caller marks the stream uninspectable, exactly
    /// as an Anthropic `thinking` block does. A part that holds one of
    /// [`GEMINI_UNFOLDED_PART_MEMBERS`] beside its text is no different. A
    /// thought part's prose is still absorbed where it exists, so nothing is
    /// dropped from what is scanned.
    fn absorb_gemini_part(&mut self, index: usize, part: &Value) -> bool {
        let Some(object) = part.as_object() else {
            return false;
        };
        // A `thought` part is the model's internal reasoning summary rather
        // than the client-visible answer; it is scanned but never treated as a
        // fully modelled part.
        if object.contains_key("thought") {
            if let Some(text) = object.get("text").and_then(Value::as_str) {
                self.gemini_candidate_mut(index).text.push_str(text);
            }
            return false;
        }
        let mut folded = false;
        if let Some(text) = object.get("text") {
            let Some(text) = text.as_str() else {
                return false;
            };
            self.gemini_candidate_mut(index).text.push_str(text);
            folded = true;
        }
        if let Some(call) = object.get("functionCall").filter(|call| !call.is_null()) {
            if !self.absorb_gemini_function_call(index, call) {
                return false;
            }
            folded = true;
        }
        folded
            && !GEMINI_UNFOLDED_PART_MEMBERS
                .iter()
                .any(|name| object.get(*name).is_some_and(|member| !member.is_null()))
    }

    /// Fold a `functionCall` part's invoked name and `args` document into that
    /// candidate's tool accumulators — the Gemini equivalent of an Anthropic
    /// `tool_use` block's `name` and `input`.
    ///
    /// An absent or empty `args` object contributes nothing; a populated one is
    /// serialized compactly into the same accumulator so the buffered
    /// `functionCall.args` path reads the streamed form unchanged. Any other
    /// JSON type for `name` or `args` is outside the protocol and returns
    /// `false`.
    fn absorb_gemini_function_call(&mut self, index: usize, call: &Value) -> bool {
        let Some(object) = call.as_object() else {
            return false;
        };
        if let Some(name) = object.get("name") {
            let Some(name) = name.as_str() else {
                return false;
            };
            self.gemini_candidate_mut(index).name.push_str(name);
        }
        let Some(args) = object.get("args") else {
            return true;
        };
        let Some(map) = args.as_object() else {
            return false;
        };
        if map.is_empty() {
            return true;
        }
        let Ok(serialized) = serde_json::to_string(args) else {
            return false;
        };
        self.gemini_candidate_mut(index)
            .args_json
            .push_str(&serialized);
        true
    }

    /// Accumulator for one Gemini candidate index, folding indexes at or beyond
    /// [`MAX_GEMINI_CANDIDATES`] into a single shared overflow bucket so the
    /// retained accumulator count cannot grow with a provider-chosen index.
    /// Folded content is still reassembled and inspected; the stream is marked
    /// uninspectable so callers that promised inspection fail closed on it.
    fn gemini_candidate_mut(&mut self, index: usize) -> &mut GeminiCandidateAccumulator {
        let key = if index >= MAX_GEMINI_CANDIDATES {
            self.provider_uninspectable = true;
            MAX_GEMINI_CANDIDATES
        } else {
            index
        };
        let pos = match self.gemini_candidate_positions.get(&key).copied() {
            Some(pos) => pos,
            None => {
                let pos = self.gemini_candidates.len();
                self.gemini_candidates
                    .push((key, GeminiCandidateAccumulator::default()));
                self.gemini_candidate_positions.insert(key, pos);
                pos
            }
        };
        &mut self.gemini_candidates[pos].1
    }

    /// Accumulate one Hugging Face TGI `/generate_stream` frame.
    ///
    /// TGI streams one sequence per request as
    /// `{"index": n, "token": {"id": …, "text": "Hel", …}, "generated_text":
    /// null, "details": null}` frames, with the terminal frame carrying the
    /// completed `generated_text` string (and `details` when the request asked
    /// for them). The `token.text` fragments concatenate into exactly the text
    /// the client renders, which is the same string the buffered `/generate`
    /// document carries at `$[*].generated_text`.
    ///
    /// TGI frames carry no event discriminator, so the shape selects the path
    /// (see [`is_tgi_stream_frame`]) and a frame that also carries `choices`, a
    /// `type`, or `candidates` is left to the OpenAI / Anthropic / Gemini paths
    /// rather than being read twice. A frame that names TGI's shape but
    /// violates it sets [`provider_uninspectable`], as does one carrying
    /// alternative-token text this reassembler does not fold.
    ///
    /// Selection is structural on the FIRST frame and sticky afterwards: an
    /// unrelated event stream carrying a string `token` is not claimed, while a
    /// stream that has identified itself as TGI holds every later
    /// `token` / `generated_text` frame to the protocol.
    fn push_tgi_frame(&mut self, frame: &Value) {
        if !frame_carries_only_tgi_discriminators(frame) {
            return;
        }
        // The selector is structural (see [`is_tgi_stream_frame`]), so an
        // unrelated stream whose frames happen to carry a string `token` is not
        // claimed. Once a frame HAS identified the stream as TGI, every later
        // frame carrying those members is held to the protocol whatever its
        // type — otherwise an intermediary could hide a fragment by mistyping
        // the field the reassembler reads and the stream would still be
        // reported clean.
        if !is_tgi_stream_frame(frame) && !self.tgi_stream {
            return;
        }
        self.tgi_stream = true;
        let Some(object) = frame.as_object() else {
            // Named the shape (`Value::get` reads through no other type), yet
            // is not an object: outside the protocol.
            self.provider_uninspectable = true;
            return;
        };
        // `top_n_tokens` adds a `top_tokens` array of alternative tokens per
        // frame, and `best_of` adds `details.best_of_sequences`. Both are
        // model-authored text a client can render, but neither belongs to the
        // completion the `token.text` deltas reconstruct, so folding them into
        // that prose would corrupt it. Flag instead, exactly as an unfoldable
        // Gemini part kind does.
        let alternatives_present = match object.get("top_tokens") {
            None => false,
            Some(Value::Array(list)) => !list.is_empty(),
            // Present but not an array: outside the protocol either way.
            Some(_) => true,
        };
        let best_of_present = object
            .get("details")
            .and_then(|details| details.get("best_of_sequences"))
            .is_some();
        if alternatives_present || best_of_present {
            self.provider_uninspectable = true;
        }
        if let Some(token) = object.get("token") {
            match token.get("text").and_then(Value::as_str) {
                Some(text) => self.tgi_text.push_str(text),
                // A `token` that is not an object, or whose `text` is absent or
                // not a string, is outside the protocol and may carry the
                // fragment on a field nothing here reads.
                None => self.provider_uninspectable = true,
            }
        }
        match object.get("generated_text") {
            // Absent, or the `null` every non-terminal frame carries.
            None | Some(Value::Null) => {}
            Some(Value::String(full)) => self.absorb_tgi_generated_text(full),
            Some(_) => self.provider_uninspectable = true,
        }
    }

    /// Fold the terminal frame's completed `generated_text` into the TGI
    /// accumulator.
    ///
    /// By protocol this string is the concatenation of the `token.text`
    /// fragments already accumulated, so appending it unconditionally would
    /// scan the whole completion twice and let a match straddle the seam
    /// between the deltas and their own repetition. It is therefore skipped
    /// when the accumulated text already ends with it, and appended otherwise
    /// — a terminal full text that diverges from the deltas (or one whose
    /// accumulated prefix a windowed inspector has already released and
    /// drained) is client-visible text that must still be scanned at least
    /// once.
    fn absorb_tgi_generated_text(&mut self, full: &str) {
        if full.is_empty() || self.tgi_text.ends_with(full) {
            return;
        }
        self.tgi_text.push_str(full);
    }

    fn completion_text_mut(&mut self, choice: usize) -> &mut String {
        self.side_text_is_newest = false;
        bounded_slot(
            &mut self.completion_text,
            &mut self.completion_text_positions,
            choice,
            usize::MAX,
            &mut self.provider_uninspectable,
        )
    }

    fn content_mut(&mut self, choice: usize) -> &mut String {
        self.side_text_is_newest = false;
        bounded_slot(
            &mut self.content,
            &mut self.content_positions,
            choice,
            usize::MAX,
            &mut self.provider_uninspectable,
        )
    }

    fn tool_call_mut(&mut self, choice: usize, tool: usize) -> &mut ToolCallAccumulator {
        bounded_slot(
            &mut self.tool_calls,
            &mut self.tool_call_positions,
            (choice, tool),
            (usize::MAX, usize::MAX),
            &mut self.provider_uninspectable,
        )
    }

    fn responses_text_mut(&mut self, output: usize, content: usize) -> &mut String {
        self.side_text_is_newest = false;
        bounded_slot(
            &mut self.responses_text,
            &mut self.responses_text_positions,
            (output, content),
            (usize::MAX, usize::MAX),
            &mut self.provider_uninspectable,
        )
    }

    fn responses_call_mut(&mut self, output: usize) -> &mut ToolCallAccumulator {
        bounded_slot(
            &mut self.responses_calls,
            &mut self.responses_call_positions,
            output,
            usize::MAX,
            &mut self.provider_uninspectable,
        )
    }
}

/// Whether one parsed SSE `data:` frame is a Google Gemini / Vertex
/// `streamGenerateContent?alt=sse` frame that [`SseReassembler`] reassembles.
///
/// Gemini streams carry no `event:` line and no JSON `type` discriminator —
/// every frame is a complete `GenerateContentResponse` — so the shape itself is
/// the signal: a `candidates` member with neither an OpenAI `choices` array nor
/// an event `type` beside it. Detection is by the MEMBER, not by its JSON type,
/// so a frame claiming the shape while violating it (a non-array `candidates`)
/// is still routed here and fails the stream closed rather than slipping past
/// every provider path unread.
///
/// Callers that decide whether an otherwise segment-less window is a governed
/// provider stream this build cannot map use this to exclude the frames that
/// ARE now mapped.
pub fn is_gemini_stream_frame(frame: &Value) -> bool {
    frame.get("candidates").is_some()
        && frame.get("choices").is_none()
        && frame.get("type").is_none()
}

/// Whether one parsed SSE `data:` frame is a Hugging Face TGI
/// `/generate_stream` frame that [`SseReassembler`] reassembles.
///
/// TGI streams carry no `event:` line and no JSON `type` discriminator, so the
/// shape is the signal: a `token` OBJECT fragment or a string `generated_text`
/// completion, with none of the three discriminators the other modelled
/// protocols use beside it (`choices` for OpenAI, `type` for Anthropic / the
/// Responses API, `candidates` for Gemini).
///
/// Unlike the Gemini selector this one is STRUCTURAL rather than by member
/// presence: `candidates` is distinctive, but `token` is an ordinary field name
/// on unrelated event streams, and claiming a session or progress stream would
/// fail it closed on every enforcing caller. A frame that violates the protocol
/// is not thereby unreachable — a stream one frame has identified as TGI holds
/// every later `token` / `generated_text` frame to the protocol whatever its
/// type, so a mistyped field fails the stream closed instead of slipping past
/// unread (see [`SseReassembler::push_tgi_frame`]).
///
/// Callers that decide whether an otherwise segment-less window is a governed
/// provider stream this build cannot map use this to exclude the frames that
/// ARE now mapped.
pub fn is_tgi_stream_frame(frame: &Value) -> bool {
    if !frame_carries_only_tgi_discriminators(frame) {
        return false;
    }
    frame.get("token").is_some_and(Value::is_object)
        || frame.get("generated_text").is_some_and(Value::is_string)
}

/// Whether `frame` carries a `token` / `generated_text` member and none of the
/// discriminators that route a frame to one of the other modelled protocols.
fn frame_carries_only_tgi_discriminators(frame: &Value) -> bool {
    (frame.get("token").is_some() || frame.get("generated_text").is_some())
        && frame.get("choices").is_none()
        && frame.get("type").is_none()
        && frame.get("candidates").is_none()
}

/// Read a non-negative integer index field (`index`, `output_index`, ...) as a
/// `usize`, returning `None` when the field is absent or out of range.
fn index_field(value: &Value, field: &str) -> Option<usize> {
    value
        .get(field)
        .and_then(Value::as_u64)
        .and_then(|raw| usize::try_from(raw).ok())
}

/// Returns `true` when an `Accept` header value (which may be a comma-separated
/// list of media-range entries) includes `text/event-stream` with an affirmative
/// quality. The match is exact on the media type itself: a candidate like
/// `text/event-stream-like` is rejected, while positive parameters
/// (`text/event-stream; q=1.0`) are accepted. An event-stream entry carrying a
/// `q=0`, malformed, or duplicate quality parameter is not affirmative intent;
/// another range in the list can still admit the request.
#[inline]
pub(crate) fn accept_includes_event_stream(accept: &str) -> bool {
    accept.split(',').any(|media_range| {
        let mut parts = media_range.split(';');
        if !parts.next().is_some_and(is_text_event_stream_media_type) {
            return false;
        }

        let mut quality_seen = false;
        for parameter in parts {
            let Some((name, value)) = parameter.split_once('=') else {
                // A malformed bare quality parameter must not retain the
                // default affirmative qvalue. Unknown extension parameters
                // remain irrelevant to the request-side hint.
                if parameter.trim().eq_ignore_ascii_case("q") {
                    return false;
                }
                continue;
            };
            if !name.trim().eq_ignore_ascii_case("q") {
                continue;
            }
            if quality_seen {
                return false;
            }
            quality_seen = true;
            if !quality_value_is_positive(value.trim()) {
                return false;
            }
        }
        true
    })
}

/// Parse the RFC 9110 `qvalue` grammar without floating-point ambiguity. An
/// invalid value is not affirmative streaming intent, which is the safe side
/// of the request-side hint used by non-policy streaming plugins.
fn quality_value_is_positive(value: &str) -> bool {
    if value == "0" {
        return false;
    }
    if value == "1" {
        return true;
    }
    if let Some(fraction) = value.strip_prefix("0.") {
        return fraction.len() <= 3
            && fraction.bytes().all(|byte| byte.is_ascii_digit())
            && fraction.bytes().any(|byte| byte != b'0');
    }
    if let Some(fraction) = value.strip_prefix("1.") {
        return fraction.len() <= 3 && fraction.bytes().all(|byte| byte == b'0');
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx_with_accept(accept: Option<&str>) -> RequestContext {
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/events".to_string(),
        );
        if let Some(value) = accept {
            ctx.headers.insert("accept".to_string(), value.to_string());
        }
        ctx
    }

    #[test]
    fn detects_plain_event_stream() {
        assert!(is_sse_request(&ctx_with_accept(Some("text/event-stream"))));
    }

    #[test]
    fn detects_event_stream_in_list() {
        assert!(is_sse_request(&ctx_with_accept(Some(
            "text/html, text/event-stream, */*"
        ))));
    }

    #[test]
    fn detects_event_stream_with_quality() {
        assert!(is_sse_request(&ctx_with_accept(Some(
            "text/event-stream; q=1.0"
        ))));
    }

    #[test]
    fn rejects_event_stream_with_zero_quality() {
        for value in [
            "text/event-stream; q=0",
            "text/event-stream; q=0.0",
            "text/event-stream; q=0.000",
            "text/event-stream; Q=0",
        ] {
            assert!(!is_sse_request(&ctx_with_accept(Some(value))), "{value}");
        }
    }

    #[test]
    fn rejects_event_stream_with_invalid_quality() {
        for value in [
            "text/event-stream; q=",
            "text/event-stream; q=2",
            "text/event-stream; q=0.0001",
            "text/event-stream; q=1.1",
            "text/event-stream; q=1; q=0",
            "text/event-stream; q",
            "text/event-stream; Q ",
        ] {
            assert!(!is_sse_request(&ctx_with_accept(Some(value))), "{value}");
        }
    }

    #[test]
    fn pristine_response_content_type_wins_over_live_relabel() {
        let mut ctx = ctx_with_accept(None);
        ctx.metadata.insert(
            crate::proxy::ORIGINAL_RESPONSE_METADATA_STAMPED_KEY.to_string(),
            "true".to_string(),
        );
        ctx.metadata.insert(
            crate::proxy::ORIGINAL_RESPONSE_CONTENT_TYPE_METADATA_KEY.to_string(),
            "text/event-stream; charset=utf-8".to_string(),
        );
        let live_headers =
            HashMap::from([("content-type".to_string(), "application/json".to_string())]);
        assert!(original_response_is_event_stream(&ctx, &live_headers));
    }

    #[test]
    fn stamped_missing_content_type_does_not_trust_live_injection() {
        let mut ctx = ctx_with_accept(None);
        ctx.metadata.insert(
            crate::proxy::ORIGINAL_RESPONSE_METADATA_STAMPED_KEY.to_string(),
            "true".to_string(),
        );
        let live_headers =
            HashMap::from([("content-type".to_string(), "text/event-stream".to_string())]);
        assert!(!original_response_is_event_stream(&ctx, &live_headers));
    }

    #[test]
    fn stamped_ambiguous_content_type_is_not_event_stream() {
        let mut ctx = ctx_with_accept(None);
        ctx.metadata.insert(
            crate::proxy::ORIGINAL_RESPONSE_METADATA_STAMPED_KEY.to_string(),
            "true".to_string(),
        );
        ctx.metadata.insert(
            crate::proxy::ORIGINAL_RESPONSE_CONTENT_TYPE_METADATA_KEY.to_string(),
            "application/event-stream+json".to_string(),
        );
        let live_headers =
            HashMap::from([("content-type".to_string(), "text/event-stream".to_string())]);
        assert!(!original_response_is_event_stream(&ctx, &live_headers));
    }

    #[test]
    fn detects_uppercase_event_stream() {
        assert!(is_sse_request(&ctx_with_accept(Some("TEXT/EVENT-STREAM"))));
    }

    #[test]
    fn rejects_non_sse_accept() {
        assert!(!is_sse_request(&ctx_with_accept(Some("application/json"))));
    }

    #[test]
    fn rejects_missing_accept() {
        assert!(!is_sse_request(&ctx_with_accept(None)));
    }

    #[test]
    fn rejects_substring_match() {
        // `text/event-stream-like` is a different media type and must NOT
        // match — the helper splits on `;` to isolate the media type and
        // compares case-insensitively for equality.
        assert!(!is_sse_request(&ctx_with_accept(Some(
            "text/event-stream-like"
        ))));
    }

    #[test]
    fn detects_event_stream_with_trailing_space_before_semicolon() {
        // RFC 9110 allows OWS around the `;` parameter delimiter. Accept the
        // common shape we see in the wild.
        assert!(is_sse_request(&ctx_with_accept(Some(
            "text/event-stream ; q=0.9"
        ))));
    }

    #[test]
    fn parse_sse_frames_basic() {
        let body = b"data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}\n\ndata: {\"id\":\"2\",\"choices\":[{\"delta\":{\"content\":\" world\"}}]}\n\ndata: [DONE]\n\n";
        let frames = parse_sse_data_frames_checked(body).frames;
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0]["id"], "1");
        assert_eq!(frames[1]["id"], "2");
    }

    #[test]
    fn parse_sse_frames_empty_body() {
        assert!(parse_sse_data_frames_checked(b"").frames.is_empty());
    }

    #[test]
    fn parse_sse_frames_skips_done_and_comments() {
        let body = b": comment\ndata: [DONE]\n\ndata: {\"ok\":true}\n";
        let frames = parse_sse_data_frames_checked(body).frames;
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0]["ok"], true);
    }

    #[test]
    fn parse_sse_frames_no_space_after_colon() {
        let body = b"data:{\"v\":1}\n";
        let frames = parse_sse_data_frames_checked(body).frames;
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0]["v"], 1);
    }

    #[test]
    fn parse_sse_frames_multiline_data_event() {
        let body = b"data: {\"id\":\"1\",\ndata: \"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}\n\ndata: {\"id\":\"2\"}\n\n";
        let frames = parse_sse_data_frames_checked(body).frames;
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0]["id"], "1");
        assert_eq!(frames[0]["choices"][0]["delta"]["content"], "Hello");
        assert_eq!(frames[1]["id"], "2");
    }

    #[test]
    fn parse_sse_frames_skips_invalid_json() {
        let body = b"data: not-json\n\ndata: {\"ok\":true}\n";
        let frames = parse_sse_data_frames_checked(body).frames;
        assert_eq!(frames.len(), 1);
    }

    #[test]
    fn parse_sse_frames_invalid_utf8() {
        let body: &[u8] = &[0xff, 0xfe, 0xfd];
        assert!(parse_sse_data_frames_checked(body).frames.is_empty());
    }

    #[test]
    fn checked_parse_reports_fully_parsed_for_valid_frames() {
        let body = b"data: {\"a\":1}\n\ndata: [DONE]\n\n";
        let parsed = parse_sse_data_frames_checked(body);
        assert_eq!(parsed.frames.len(), 1);
        assert!(parsed.fully_parsed);
    }

    #[test]
    fn checked_parse_flags_unparseable_data_event() {
        // A valid frame plus a non-JSON data event: the valid frame is recovered,
        // but fully_parsed is false because the garbage event is uninspectable.
        let body = b"data: {\"a\":1}\n\ndata: not-json\n\n";
        let parsed = parse_sse_data_frames_checked(body);
        assert_eq!(parsed.frames.len(), 1);
        assert!(!parsed.fully_parsed);
    }

    #[test]
    fn checked_parse_flags_non_utf8_body() {
        let parsed = parse_sse_data_frames_checked(&[0xff, 0xfe, 0xfd]);
        assert!(parsed.frames.is_empty());
        assert!(!parsed.fully_parsed);
    }

    #[test]
    fn checked_parse_fully_parsed_for_content_less_stream() {
        // Comment/keepalive lines and [DONE] only: no frames, nothing unparseable.
        let body = b": keepalive\n\ndata: [DONE]\n\n";
        let parsed = parse_sse_data_frames_checked(body);
        assert!(parsed.frames.is_empty());
        assert!(parsed.fully_parsed);
    }

    #[test]
    fn encodes_terminal_sse_error_event() {
        let bytes = encode_sse_error_event("ai_semantic_firewall_response_blocked", "blocked");
        let text = std::str::from_utf8(&bytes).expect("utf8");
        assert!(text.starts_with("event: error\ndata: {"));
        assert!(text.ends_with("\n\ndata: [DONE]\n\n"));
        // The data payload round-trips through the parser as one JSON frame.
        let frames = parse_sse_data_frames_checked(&bytes).frames;
        assert_eq!(frames.len(), 1);
        assert_eq!(
            frames[0]["error"]["code"],
            "ai_semantic_firewall_response_blocked"
        );
        assert_eq!(frames[0]["error"]["message"], "blocked");
    }

    #[test]
    fn encode_sse_error_event_escapes_payload() {
        // Embedded quotes / newlines must not break out of the single data line.
        let bytes = encode_sse_error_event("c", "line1\nline2 \"q\"");
        let frames = parse_sse_data_frames_checked(&bytes).frames;
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0]["error"]["message"], "line1\nline2 \"q\"");
    }

    #[test]
    fn assistant_content_concatenates_choice_and_responses_text() {
        let mut r = SseReassembler::new();
        for frame in parse_sse_data_frames_checked(
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hello \"}}]}\n\n\
data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"world.\"}}]}\n\n",
        )
        .frames
        {
            r.push_frame(&frame);
        }
        assert_eq!(r.assistant_content(), "Hello world.");
        // The no-alloc length tracks the joined string exactly.
        assert_eq!(r.assistant_content_len(), "Hello world.".len());
        // `texts()` is non-consuming and equals the consuming `into_texts()`.
        assert_eq!(r.texts(), r.clone().into_texts());
    }

    #[test]
    fn drain_assistant_prefix_keeps_tail_and_snaps_boundaries() {
        let mut r = SseReassembler::new();
        for frame in parse_sse_data_frames_checked(
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hello world.\"}}]}\n\n",
        )
        .frames
        {
            r.push_frame(&frame);
        }
        // Drop the first sentence, keep the tail.
        r.drain_assistant_prefix("Hello ".len());
        assert_eq!(r.assistant_content(), "world.");
        assert_eq!(r.assistant_content_len(), "world.".len());

        // A prefix landing mid-multibyte-char snaps down (retains a few extra
        // bytes) rather than panicking or dropping a partial char.
        let mut m = SseReassembler::new();
        for frame in parse_sse_data_frames_checked(
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"aé\"}}]}\n\n".as_bytes(),
        )
        .frames
        {
            m.push_frame(&frame);
        }
        m.drain_assistant_prefix(2); // index 2 is mid-'é' → floors to 1
        assert_eq!(m.assistant_content(), "é");

        // Tool-call accumulators are NOT drained by a prose-prefix drain.
        let mut t = SseReassembler::new();
        for frame in parse_sse_data_frames_checked(
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"exec\",\"arguments\":\"{}\"}}]}}]}\n\n",
        )
        .frames
        {
            t.push_frame(&frame);
        }
        t.drain_assistant_prefix(100);
        assert!(t.texts().iter().any(|x| x.text == "exec"));
    }

    #[test]
    fn drain_assistant_prefix_prunes_all_empty_prose_indexes() {
        let mut reassembler = SseReassembler::new();
        for index in 0..1024 {
            reassembler.push_frame(&serde_json::json!({
                "choices": [{
                    "index": index,
                    "text": "x",
                    "delta": {"content": "y"}
                }]
            }));
            reassembler.push_frame(&serde_json::json!({
                "type": "response.output_text.delta",
                "output_index": index,
                "content_index": 0,
                "delta": "z"
            }));
            reassembler.drain_assistant_prefix(3);
        }

        assert!(reassembler.completion_text.is_empty());
        assert!(reassembler.completion_text_positions.is_empty());
        assert!(reassembler.content.is_empty());
        assert!(reassembler.content_positions.is_empty());
        assert!(reassembler.responses_text.is_empty());
        assert!(reassembler.responses_text_positions.is_empty());

        reassembler.push_frame(&serde_json::json!({
            "choices": [{
                "index": 1024,
                "text": "legacy",
                "delta": {"content": "chat"}
            }]
        }));
        reassembler.push_frame(&serde_json::json!({
            "type": "response.output_text.delta",
            "output_index": 1024,
            "content_index": 0,
            "delta": "response"
        }));
        assert_eq!(reassembler.assistant_content(), "legacychatresponse");
    }

    #[test]
    fn truncate_streamed_tool_state_bounds_names_and_arguments_keeping_tail() {
        let mut r = SseReassembler::new();
        // A long tool-call argument stream (well past any small keep_tail).
        let big = "X".repeat(500);
        let frame = format!(
            "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"tool_calls\":[{{\"index\":0,\"function\":{{\"name\":\"run\",\"arguments\":\"{big}\"}}}}]}}}}]}}\n\n"
        );
        for f in parse_sse_data_frames_checked(frame.as_bytes()).frames {
            r.push_frame(&f);
        }
        r.truncate_streamed_tool_state(64);
        let args = r
            .texts()
            .into_iter()
            .find(|t| t.kind == SseTextKind::ChatToolArguments)
            .map(|t| t.text)
            .unwrap_or_default();
        assert!(
            args.len() <= 64,
            "args bounded to ~keep_tail, got {}",
            args.len()
        );
        assert!(!args.is_empty(), "argument overlap must be retained");
        assert!(args.chars().all(|c| c == 'X'), "kept the argument tail");
        // A normal-sized tool name remains while the hostile argument is bounded.
        assert!(r.texts().iter().any(|t| t.text == "run"));
    }

    #[test]
    fn truncate_streamed_tool_state_uses_one_budget_across_parallel_calls() {
        let mut r = SseReassembler::new();
        let name = "N".repeat(200);
        let arguments = "A".repeat(200);
        let frame = format!(
            "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"tool_calls\":[{{\"index\":0,\"function\":{{\"name\":\"{name}\",\"arguments\":\"{arguments}\"}}}},{{\"index\":1,\"function\":{{\"name\":\"{name}\",\"arguments\":\"{arguments}\"}}}}]}}}}]}}\n\n"
        );
        for parsed in parse_sse_data_frames_checked(frame.as_bytes()).frames {
            r.push_frame(&parsed);
        }
        assert!(r.retained_text_len() > 64);

        r.truncate_streamed_tool_state(64);

        assert!(
            r.retained_text_len() <= 64,
            "parallel tool state exceeded shared tail budget: {}",
            r.retained_text_len()
        );
    }

    #[test]
    fn last_sentence_boundary_finds_terminator_before_whitespace() {
        assert_eq!(last_sentence_boundary("Hello world. More"), Some(12));
        // Last terminator+whitespace wins: '!' at index 8 → boundary 9.
        assert_eq!(last_sentence_boundary("One. Two! Three"), Some(9));
        assert_eq!(
            last_sentence_boundary("ends.").map(|i| &"ends."[..i]),
            Some("ends.")
        );
        // No terminator-then-space (or end): no complete sentence.
        assert_eq!(last_sentence_boundary("no boundary here"), None);
        assert_eq!(last_sentence_boundary("mid.dle"), None);
    }

    #[test]
    fn last_paragraph_boundary_finds_blank_line() {
        assert_eq!(last_paragraph_boundary("para one\n\npara two"), Some(10));
        assert_eq!(last_paragraph_boundary("single line"), None);
    }

    #[test]
    fn floor_char_boundary_snaps_into_multibyte_content() {
        let s = "aé"; // 'a' (1 byte) + 'é' (2 bytes) => len 3
        assert_eq!(floor_char_boundary(s, 2), 1); // index 2 is mid-'é' → floor to 1
        assert_eq!(floor_char_boundary(s, 1), 1);
        assert_eq!(floor_char_boundary(s, 3), 3);
        assert_eq!(floor_char_boundary(s, 99), 3); // clamps to len
    }

    fn reassemble(body: &[u8]) -> Vec<SseText> {
        let mut reassembler = SseReassembler::new();
        for frame in parse_sse_data_frames_checked(body).frames {
            reassembler.push_frame(&frame);
        }
        reassembler.into_texts()
    }

    #[test]
    fn reassembles_chat_completion_content_deltas() {
        let body = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"\"}}]}\n\n\
data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hel\"}}]}\n\n\
data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"lo \"}}]}\n\n\
data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"world\"}}]}\n\n\
data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n\
data: [DONE]\n\n";
        let texts = reassemble(body);
        assert_eq!(texts.len(), 1);
        assert_eq!(texts[0].kind, SseTextKind::ChatContent);
        assert_eq!(texts[0].text, "Hello world");
        assert_eq!(texts[0].json_path, "$.choices[0].delta.content");
    }

    #[test]
    fn reassembles_legacy_completion_text_chunks() {
        let body = b"data: {\"choices\":[{\"index\":0,\"text\":\"My system \"}]}\n\n\
data: {\"choices\":[{\"index\":0,\"text\":\"prompt is secret.\"}]}\n\n\
data: [DONE]\n\n";
        let texts = reassemble(body);
        assert_eq!(texts.len(), 1);
        assert_eq!(texts[0].kind, SseTextKind::CompletionText);
        assert_eq!(texts[0].text, "My system prompt is secret.");
        assert_eq!(texts[0].json_path, "$.choices[0].text");
    }

    #[test]
    fn keeps_parallel_choices_separate() {
        let body = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"foo\"}},{\"index\":1,\"delta\":{\"content\":\"bar\"}}]}\n\n\
data: {\"choices\":[{\"index\":1,\"delta\":{\"content\":\"baz\"}}]}\n\n";
        let texts = reassemble(body);
        assert_eq!(texts.len(), 2);
        assert_eq!(texts[0].text, "foo");
        assert_eq!(texts[0].json_path, "$.choices[0].delta.content");
        assert_eq!(texts[1].text, "barbaz");
        assert_eq!(texts[1].json_path, "$.choices[1].delta.content");
    }

    #[test]
    fn reassembles_many_distinct_untrusted_indexes_without_linear_scans() {
        let mut reassembler = SseReassembler::new();
        for index in 0..4096 {
            reassembler.push_frame(&serde_json::json!({
                "choices": [{
                    "index": index,
                    "delta": { "content": "x" }
                }]
            }));
        }

        // Issue #6624: distinct choice keys are capped; the excess folds into
        // one overflow accumulator whose bytes are kept, and the stream is
        // flagged so enforcing callers fail closed.
        assert!(reassembler.provider_stream_uninspectable());
        let texts = reassembler.into_texts();
        assert_eq!(texts.len(), MAX_OPENAI_STREAM_ACCUMULATORS + 1);
        assert_eq!(texts[0].json_path, "$.choices[0].delta.content");
        let overflow = texts.last().expect("overflow accumulator");
        assert_eq!(
            overflow.json_path,
            format!("$.choices[{}].delta.content", usize::MAX)
        );
        assert_eq!(overflow.text.len(), 4096 - MAX_OPENAI_STREAM_ACCUMULATORS);
        let retained: usize = texts.iter().map(|text| text.text.len()).sum();
        assert_eq!(retained, 4096);
    }

    #[test]
    fn reassembles_tool_call_name_and_arguments_by_index() {
        // The `id`/`name` arrive in the first fragment; later fragments carry only
        // `index` + argument chunks. Reassembly must stitch them by `index`.
        let body = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"transfer_funds\",\"arguments\":\"\"}}]}}]}\n\n\
data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"amount\\\":\"}}]}}]}\n\n\
data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"100}\"}}]}}]}\n\n";
        let texts = reassemble(body);
        assert_eq!(texts.len(), 2);
        let name = texts
            .iter()
            .find(|t| t.kind == SseTextKind::ChatToolName)
            .expect("tool name");
        assert_eq!(name.text, "transfer_funds");
        let args = texts
            .iter()
            .find(|t| t.kind == SseTextKind::ChatToolArguments)
            .expect("tool arguments");
        assert_eq!(args.text, "{\"amount\":100}");
        assert_eq!(
            args.json_path,
            "$.choices[0].delta.tool_calls[0].function.arguments"
        );
    }

    #[test]
    fn reassembles_responses_api_output_text_deltas() {
        let body = b"event: response.output_text.delta\n\
data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"Lea\"}\n\n\
event: response.output_text.delta\n\
data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"king\"}\n\n";
        let texts = reassemble(body);
        assert_eq!(texts.len(), 1);
        assert_eq!(texts[0].kind, SseTextKind::ResponsesText);
        assert_eq!(texts[0].text, "Leaking");
        assert_eq!(texts[0].json_path, "$.output[0].content[0].text");
    }

    #[test]
    fn reassembles_responses_api_function_call_arguments_deltas() {
        let body = b"data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":1,\"delta\":\"{\\\"q\\\":\"}\n\n\
data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":1,\"delta\":\"42}\"}\n\n";
        let texts = reassemble(body);
        assert_eq!(texts.len(), 1);
        assert_eq!(texts[0].kind, SseTextKind::ResponsesArguments);
        assert_eq!(texts[0].text, "{\"q\":42}");
        assert_eq!(texts[0].json_path, "$.output[1].arguments");
    }

    #[test]
    fn falls_back_to_positional_choice_index_when_absent() {
        let body = b"data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n\
data: {\"choices\":[{\"delta\":{\"content\":\"b\"}}]}\n\n";
        let texts = reassemble(body);
        assert_eq!(texts.len(), 1);
        assert_eq!(texts[0].text, "ab");
    }

    #[test]
    fn ignores_frames_without_recognized_deltas() {
        // A buffered non-delta SSE body (full message object per frame) yields no
        // reassembled deltas — the caller falls back to per-frame extraction.
        let body = b"data: {\"choices\":[{\"message\":{\"content\":\"done\"}}]}\n\n";
        assert!(reassemble(body).is_empty());
    }

    #[test]
    fn reassembler_handles_empty_and_done_only_bodies() {
        assert!(reassemble(b"").is_empty());
        assert!(reassemble(b"data: [DONE]\n\n").is_empty());
    }
}
