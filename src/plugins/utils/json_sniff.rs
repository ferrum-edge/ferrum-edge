//! Shared "may this body be a JSON document?" sniff for request bodies that
//! arrive without a JSON `Content-Type`.
//!
//! A client chooses the request `Content-Type`, and many upstream decoders
//! parse a body as JSON whatever the label says (FastAPI with no label,
//! `json.loads(bytes)`, Go `json.NewDecoder(r.Body)`, ASP.NET Core under any
//! `application/*+json`). A body-inspecting AI policy therefore cannot let the
//! label decide WHETHER it looks at a body. It sniffs instead: a body that may
//! be a JSON document to some decoder is held to the declared-JSON rules
//! (strict parse, or a fail-closed refusal when the strict parse fails), and
//! anything else (prose, a form, a binary upload) is left alone.
//!
//! One predicate serves every plugin that does this, so a body cannot be
//! "JSON" to one policy and "not JSON" to another on the same route:
//!
//! - `ai_prompt_shield` (every scan mode, `mcp_arguments` included),
//! - `ai_rate_limiter`,
//! - `ai_request_guard`,
//! - `ai_semantic_firewall`,
//! - `ai_tool_governor`,
//! - `ai_transcript_audit` (under a fail-closed policy, and for redaction
//!   withholding of unparseable JSON),
//! - `rate_limiting` (`mcp_tool_calls`),
//! - [`super::mcp_jsonrpc::may_carry_tool_call`] (for bodies with NUL bytes),
//!   which `rate_limiting`, `ai_prompt_shield` (`mcp_arguments`) and
//!   `ai_transcript_audit` use.
//!
//! [`may_be_json_document`] is the predicate. [`sniffed_body_may_be_json`]
//! adds what the label still decides: the exemption under an untranslated
//! gRPC-Web label ([`is_opaque_grpc_web_framing`]), and a declared `charset`
//! under which the bytes do not show whether the text opens a document. The
//! sniff helpers are linear in the body and allocation-free;
//! [`strict_framed_prefix_is_json_document`] performs a strict, bounded decode
//! for native gRPC first-frame verification.
//!
//! # Which character encoding is read
//!
//! Every one of these policies reads JSON as UTF-8, and
//! [`declares_unreadable_charset`] is the one answer to "may it?" for declared
//! and sniffed JSON alike, on the arrival body and on the final one. Under any
//! other declared `charset` the backend may decode the same bytes into another
//! document (UTF-7 is plain ASCII and still parses as JSON), so what was read
//! here proves nothing: an enforcing policy treats the body as uninspectable,
//! and a cache does not key on it.

use super::mcp_jsonrpc;
use crate::plugins::grpc_web;

/// Whether a body sent under a missing or non-JSON `Content-Type` must be
/// judged as a JSON document: it may be one ([`may_be_json_document`]) and it
/// is not genuine gRPC-Web framing under an untranslated gRPC-Web label
/// ([`is_opaque_grpc_web_framing`]).
///
/// A declared `charset` can change what the bytes say. Under one that does not
/// keep the opening of a document visible
/// ([`mcp_jsonrpc::content_type_charset_keeps_openings_visible`]), only a body
/// that opens with an ASCII letter or digit is told apart from a document: no
/// such charset (UTF-7, the ISO-2022 family, EBCDIC) spells `{` or `[` that
/// way. Under any other charset but UTF-8, characters outside ASCII ahead of an
/// object or array may be whitespace to the decoder, so the body may be one.
///
/// A plugin that sniffs calls this and, when it holds, applies exactly the
/// rules it applies to a declared JSON body: the charset rule
/// ([`declares_unreadable_charset`]) and its fail-closed disposition for a body
/// the strict parser refuses.
pub fn sniffed_body_may_be_json(content_type: Option<&str>, body: &[u8]) -> bool {
    if content_type
        .is_some_and(|value| !mcp_jsonrpc::content_type_charset_keeps_openings_visible(value))
    {
        return trim_leading_ascii_whitespace(body)
            .first()
            .is_some_and(|byte| !byte.is_ascii_alphanumeric());
    }
    (may_be_json_document(body) && !is_opaque_grpc_web_framing(content_type, body))
        || (declares_unreadable_charset(content_type) && opens_container_after_other_text(body))
}

/// `body` without its leading JSON5 ASCII whitespace (`\v` and `\f` included).
fn trim_leading_ascii_whitespace(mut body: &[u8]) -> &[u8] {
    while let [b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C, rest @ ..] = body {
        body = rest;
    }
    body
}

/// Whether `body`, read in some other superset of ASCII than UTF-8, opens a
/// JSON object or array behind characters outside ASCII. Those may all be
/// whitespace a lenient decoder strips (U+00A0 is one byte in ISO-8859-1 and
/// four in GB18030, U+3000 two in Shift_JIS), and [`may_be_json_document`]
/// recognizes such whitespace only as UTF-8 or UTF-16 / UTF-32 text spells it.
/// Linear in the leading run and allocation-free.
fn opens_container_after_other_text(mut body: &[u8]) -> bool {
    loop {
        body = match trim_leading_ascii_whitespace(body) {
            // The trail bytes of those multi-byte spaces that are ASCII bytes.
            [0x80..=0xFF, b'0'..=b'9' | b'@', rest @ ..] => rest,
            [0x80..=0xFF, rest @ ..] => rest,
            [b'{' | b'[', ..] => return true,
            _ => return false,
        };
    }
}

/// Whether a request label declares a character encoding the inspecting
/// plugins do not read: any `charset` other than UTF-8
/// ([`mcp_jsonrpc::content_type_charset_is_utf8`]). A label without a
/// `charset`, and a request without a label, are read as UTF-8.
pub fn declares_unreadable_charset(content_type: Option<&str>) -> bool {
    content_type.is_some_and(|value| !mcp_jsonrpc::content_type_charset_is_utf8(value))
}

/// Whether a request label carries the native gRPC media type. A body under
/// one is length-prefixed frames the gRPC machinery owns, so the HTTP-only
/// policies neither buffer nor sniff it.
pub fn is_native_grpc_label(content_type: Option<&str>) -> bool {
    content_type.is_some_and(|value| {
        crate::proxy::backend_dispatch::is_native_grpc_content_type(value.as_bytes())
    })
}

/// Whether `body` is left alone as gRPC-Web framing under an untranslated
/// gRPC-Web label even though [`may_be_json_document`] holds for it.
///
/// That sniff deliberately reads NUL bytes ahead of a JSON-shaped character
/// as a wide-encoded document, and a genuine binary frame (flag `0x00`, then a
/// big-endian length whose bytes are often `0x00` or whitespace) can look like
/// one. Exactly one class of body is exempted: under an `application/grpc-web*`
/// label, a body that
///
/// 1. parses as a complete sequence of gRPC-Web frames under the label's
///    representation (a total structural parse, base64 or binary in text
///    mode),
/// 2. is not a plausible UTF-16 / UTF-32 document by
///    [`may_be_wide_encoded_json_document`],
/// 3. is not a JSON object or array to a UTF-8 decoder that skips NUL
///    characters between tokens, by [`may_be_nul_tolerant_json_container`],
///    and
/// 4. arrives under a label that declares no `charset` other than UTF-8 (a
///    genuine gRPC-Web client sends none; any other `charset` holds the body
///    to the declared-charset rule exactly as under `text/plain`).
///
/// Everything else under the label (a bare JSON prompt, a wide-encoded body
/// that opens a JSON object or array whatever follows, a wide-encoded JSON
/// document, with or without a byte-order mark, that also happens to frame, a
/// NUL-led UTF-8 object or array that also happens to frame) is judged exactly
/// as the same bytes would be under `text/plain`. A strict UTF-8 JSON text
/// never parses as frames: none starts with a frame flag byte (`0x00`,
/// `0x01`, `0x80`, `0x81`), and in text mode only a body starting with base64
/// `A` or `g` decodes to one.
pub fn is_opaque_grpc_web_framing(content_type: Option<&str>, body: &[u8]) -> bool {
    let Some(content_type) = content_type else {
        return false;
    };
    if !grpc_web::is_grpc_web_content_type(content_type)
        || !mcp_jsonrpc::content_type_charset_is_utf8(content_type)
    {
        return false;
    }
    let representation = if grpc_web::is_grpc_web_text(content_type) {
        grpc_web::GrpcFramingRepresentation::WebText
    } else {
        grpc_web::GrpcFramingRepresentation::WebBinary
    };
    grpc_web::bytes_are_complete_grpc_frames(body, representation)
        && !may_be_wide_encoded_json_document(body)
        && !may_be_nul_tolerant_json_container(body)
}

/// Whether `body`, read as UTF-8 by a decoder that skips NUL characters
/// wherever it skips whitespace (Newtonsoft.Json's reader does), opens a JSON
/// object or array and reads past its first entry
/// ([`reads_first_container_entry`]). Only that prefix is read: leading NUL
/// bytes, whitespace and comments, the opener, any leading `,` in an array,
/// one member name or array element (a nested array or object is followed to
/// where it closes), and the separator after it. The scan is linear, with one
/// forward pass per nesting level followed (a bounded number), no allocation
/// and no fixed byte cap, because NULs, whitespace, comments and a long first
/// member name or element are all the sender's to choose.
///
/// An empty root object or array, a root string and a root scalar are not
/// refused here: none of them carries a prompt object.
///
/// A genuine binary frame reaches the entry check only through its header:
/// flag `0x00`, then four big-endian length bytes that must read as NULs,
/// whitespace or comments up to a `{` or `[`, or all the way into the
/// message. Below 16 MiB that holds for 135,672 lengths (about 0.8%). Below
/// 64 KiB it holds for 578: 9-13, 32, 91, 123, the 256-length bands that
/// start at 0x5B00 and 0x7B00, 0x2F2A and 0x2F2F (where a comment opens), and
/// other lengths built from those bytes. Above 64 KiB, the 65,536-length
/// bands that start at 0x5B0000 and 0x7B0000 make up most of the rest. At
/// those lengths the message's first bytes must then spell a member name and
/// `:`, or an array element and `,` or `]`. The smallest length refused by
/// its header alone is 0x5B242C (5,973,036 bytes, about 5.7 MiB), whose
/// length bytes spell `[$,`. A gRPC-Web `+json` message is itself a JSON
/// object, so a frame carrying one is refused when its length bytes are all
/// NULs or whitespace (9-13, 32, 2304, ...), or end in `[` followed by
/// nothing or by NULs, whitespace, `[` or `,` (91, 0x5B00, 0x5B2C, 0x5B5B,
/// ...): its bytes are then a NUL-led JSON document, the same bytes a request
/// without that framing would carry.
pub fn may_be_nul_tolerant_json_container(body: &[u8]) -> bool {
    match skip_nul_tolerant_insignificant(body).split_first() {
        Some((&opener, rest)) if matches!(opener, b'{' | b'[') => {
            reads_first_container_entry(opener, rest, 0)
        }
        _ => false,
    }
}

/// Nesting depth [`reads_first_container_entry`] follows into leading nested
/// arrays and objects, and that [`nested_container_end`] skips within one
/// nested value; a body nested deeper than this is treated as JSON.
const MAX_NUL_TOLERANT_NESTING: usize = 16;

/// Whether a NUL-skipping decoder reads past the first entry of the container
/// that `opener` (`{` or `[`) opened, `bytes` being what follows the opener:
///
/// - an object: a member name (double-quoted, single-quoted, or unquoted
///   letters, digits, `_` and `$`) followed by `:`;
/// - an array, after any leading `,` (each one an undefined element to such a
///   decoder): a string, number or literal ([`is_array_scalar_token`])
///   followed by `,` or `]`, a constructor
///   (`new`), a nested array or object whose own first entry is read, or any
///   other nested array or object that closes and is followed by `,`.
///
/// An empty root container is not an entry: it carries nothing. Nesting
/// deeper than [`MAX_NUL_TOLERANT_NESTING`] counts as an entry.
fn reads_first_container_entry(opener: u8, bytes: &[u8], depth: usize) -> bool {
    let entry = skip_nul_tolerant_insignificant(bytes);
    if opener == b'{' {
        let Some((&first, after_first)) = entry.split_first() else {
            return false;
        };
        let after_name = match first {
            b'"' | b'\'' => after_quoted_string(after_first, first),
            _ => after_unquoted_name(entry),
        };
        return after_name.is_some_and(|after| next_significant_is_one_of(after, b":"));
    }
    let mut element = entry;
    while let [b',', after_comma @ ..] = element {
        element = skip_nul_tolerant_insignificant(after_comma);
    }
    let Some((&first, after_first)) = element.split_first() else {
        return false;
    };
    match first {
        b'{' | b'[' => {
            depth >= MAX_NUL_TOLERANT_NESTING
                || reads_first_container_entry(first, after_first, depth + 1)
                || match nested_container_end(element) {
                    NestedContainerEnd::Closed(after) => next_significant_is_one_of(after, b","),
                    NestedContainerEnd::TooDeep => true,
                    NestedContainerEnd::Unreadable => false,
                }
        }
        b'"' | b'\'' => after_quoted_string(after_first, first)
            .is_some_and(|after| next_significant_is_one_of(after, b",]")),
        _ => after_scalar_token(element).is_some_and(|after| {
            let token = element
                .get(..element.len() - after.len())
                .unwrap_or_default();
            token == b"new"
                || (is_array_scalar_token(token) && next_significant_is_one_of(after, b",]"))
        }),
    }
}

/// Whether an unquoted array element is a value a lenient decoder reads: a
/// number (decimal, or `0x` hexadecimal) or a literal (`true`, `false`,
/// `null`, `undefined`, `NaN`, `Infinity`). Any other bare word (`YHello`
/// in a protobuf string a frame header happens to open as `[`) is a syntax
/// error to every such decoder, so it does not make the body a document.
fn is_array_scalar_token(token: &[u8]) -> bool {
    if token == b"undefined" || is_json_like_scalar(token) {
        return true;
    }
    let unsigned = token
        .strip_prefix(b"-")
        .or_else(|| token.strip_prefix(b"+"))
        .unwrap_or(token);
    unsigned
        .strip_prefix(b"0x")
        .or_else(|| unsigned.strip_prefix(b"0X"))
        .is_some_and(|digits| !digits.is_empty() && digits.iter().all(u8::is_ascii_hexdigit))
}

/// Where a NUL-skipping decoder ends a nested array or object.
enum NestedContainerEnd<'a> {
    /// It closes with its own bracket; the bytes after that bracket.
    Closed(&'a [u8]),
    /// It nests more than [`MAX_NUL_TOLERANT_NESTING`] levels deep.
    TooDeep,
    /// It never closes, or a bracket closes the wrong container: the decoder
    /// fails.
    Unreadable,
}

/// Where the array or object that opens `bytes` (with `{` or `[`) ends, read
/// by a NUL-skipping decoder: strings are skipped whole, NULs, whitespace and
/// comments are passed over, and brackets must pair. One forward pass, with
/// a fixed-size stack and no allocation.
fn nested_container_end(bytes: &[u8]) -> NestedContainerEnd<'_> {
    let mut closers = [0u8; MAX_NUL_TOLERANT_NESTING];
    let mut open = 0usize;
    let mut rest = bytes;
    loop {
        let Some((&byte, after)) = skip_nul_tolerant_insignificant(rest).split_first() else {
            return NestedContainerEnd::Unreadable;
        };
        rest = after;
        match byte {
            b'{' | b'[' => {
                let Some(slot) = closers.get_mut(open) else {
                    return NestedContainerEnd::TooDeep;
                };
                *slot = if byte == b'{' { b'}' } else { b']' };
                open += 1;
            }
            b'}' | b']' => {
                let Some(innermost) = open.checked_sub(1) else {
                    return NestedContainerEnd::Unreadable;
                };
                if closers.get(innermost) != Some(&byte) {
                    return NestedContainerEnd::Unreadable;
                }
                if innermost == 0 {
                    return NestedContainerEnd::Closed(rest);
                }
                open = innermost;
            }
            b'"' | b'\'' => match after_quoted_string(rest, byte) {
                Some(after_string) => rest = after_string,
                None => return NestedContainerEnd::Unreadable,
            },
            _ => {}
        }
    }
}

/// `bytes` without leading NUL bytes and lenient whitespace
/// ([`skip_leading_lenient_whitespace`]) in any order: what a decoder that
/// skips NUL characters wherever it skips whitespace passes over.
fn skip_nul_and_lenient_whitespace(mut bytes: &[u8]) -> &[u8] {
    loop {
        match skip_leading_lenient_whitespace(bytes) {
            [0, after @ ..] => bytes = after,
            rest => return rest,
        }
    }
}

/// `bytes` without what a NUL-skipping decoder passes over between tokens:
/// NUL bytes, lenient whitespace ([`skip_nul_and_lenient_whitespace`]), and
/// complete `/* ... */` and `// ...` comments. An unterminated block comment
/// runs to the end of `bytes`.
fn skip_nul_tolerant_insignificant(mut bytes: &[u8]) -> &[u8] {
    loop {
        let rest = skip_nul_and_lenient_whitespace(bytes);
        bytes = match rest {
            [b'/', b'*', comment @ ..] => comment
                .windows(2)
                .position(|pair| pair == b"*/")
                .and_then(|end| comment.get(end + 2..))
                .unwrap_or_default(),
            [b'/', b'/', comment @ ..] => comment
                .iter()
                .position(|byte| matches!(byte, b'\n' | b'\r'))
                .and_then(|end| comment.get(end..))
                .unwrap_or_default(),
            _ => return rest,
        };
    }
}

/// Whether the first byte of `bytes` after NULs, whitespace and comments is
/// one of `expected`.
fn next_significant_is_one_of(bytes: &[u8], expected: &[u8]) -> bool {
    skip_nul_tolerant_insignificant(bytes)
        .first()
        .is_some_and(|byte| expected.contains(byte))
}

/// The bytes after the string that an unescaped `quote` closes, `bytes`
/// being what follows the opening quote; `None` when the string never closes.
fn after_quoted_string(bytes: &[u8], quote: u8) -> Option<&[u8]> {
    let mut escaped = false;
    let end = bytes.iter().position(|&byte| {
        let closes = !escaped && byte == quote;
        escaped = !escaped && byte == b'\\';
        closes
    })?;
    bytes.get(end + 1..)
}

/// The bytes after the unquoted member name (Unicode letters and digits, `_`,
/// `$`) that opens `bytes`; `None` when `bytes` does not open with one.
fn after_unquoted_name(bytes: &[u8]) -> Option<&[u8]> {
    let mut rest = bytes;
    while let Some(ch) =
        leading_char(rest).filter(|&ch| ch.is_alphanumeric() || matches!(ch, '_' | '$'))
    {
        rest = rest.get(ch.len_utf8()..).unwrap_or_default();
    }
    (rest.len() < bytes.len()).then_some(rest)
}

/// The bytes after the scalar token (a number or literal: ASCII letters,
/// digits, `+`, `-`, `.`, `_`, `$`) that opens `bytes`; `None` when `bytes`
/// does not open with one.
fn after_scalar_token(bytes: &[u8]) -> Option<&[u8]> {
    let end = bytes
        .iter()
        .position(|byte| {
            !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.' | b'_' | b'$'))
        })
        .unwrap_or(bytes.len());
    bytes.get(end..).filter(|_| end > 0)
}

/// Byte-order marks a lenient decoder honours ahead of a JSON document
/// (UTF-8, UTF-16 BE / LE, UTF-32 BE; UTF-32 LE starts with the UTF-16 LE
/// mark).
const BYTE_ORDER_MARKS: [&[u8]; 4] = [
    b"\xEF\xBB\xBF",
    b"\xFE\xFF",
    b"\xFF\xFE",
    b"\x00\x00\xFE\xFF",
];

fn starts_with_byte_order_mark(body: &[u8]) -> bool {
    BYTE_ORDER_MARKS.iter().any(|bom| body.starts_with(bom))
}

/// The characters [`may_be_json_document`] accepts as the first
/// non-whitespace character of a wide-encoded document: an object or array
/// opener, a string, or a lenient comment.
fn opens_json_document(ch: char) -> bool {
    matches!(ch, '{' | '[' | '"' | '/' | '#')
}

/// Leading whitespace a lenient decoder may skip ahead of a document: Unicode
/// whitespace (ASCII whitespace including `\v` and `\f` among it) and U+FEFF.
fn is_lenient_leading_whitespace(ch: char) -> bool {
    ch.is_whitespace() || ch == '\u{FEFF}'
}

/// The highest Unicode code point. A UTF-32 code unit above it is not text in
/// any decoder; a surrogate code unit below it may be passed through.
const MAX_UNICODE_CODE_POINT: u32 = 0x10_FFFF;

/// The BOM-less UTF-16 / UTF-32 code-unit layouts: (unit width in bytes,
/// big-endian).
const WIDE_CODE_UNIT_LAYOUTS: [(usize, bool); 4] = [(2, true), (2, false), (4, true), (4, false)];

/// `body` read as code units of `width` bytes in the given byte order. A
/// trailing partial unit is ignored.
fn wide_code_units(
    body: &[u8],
    width: usize,
    big_endian: bool,
) -> impl Iterator<Item = u32> + Clone + '_ {
    body.chunks_exact(width).map(move |unit| {
        let accumulate = |value: u32, byte: &u8| (value << 8) | u32::from(*byte);
        if big_endian {
            unit.iter().fold(0, accumulate)
        } else {
            unit.iter().rev().fold(0, accumulate)
        }
    })
}

/// Whether `units`, after leading whitespace, open a JSON object or array
/// (`{` or `[`) whose next significant code unit continues it as some decoder
/// reads it ([`continues_json_container`]). Only that prefix is read: the
/// length of the body and anything after the second significant unit do not
/// matter. A trailing partial code unit has already been dropped.
fn opens_json_container(units: impl Iterator<Item = u32>) -> bool {
    let mut significant = units
        .map(char::from_u32)
        .filter(|ch| !matches!(ch, Some(ch) if is_lenient_leading_whitespace(*ch)));
    let closer = match significant.next() {
        Some(Some('{')) => '}',
        Some(Some('[')) => ']',
        _ => return false,
    };
    significant
        .next()
        .flatten()
        .is_some_and(|next| continues_json_container(next, closer))
}

/// Whether `next`, the first character after an object or array opener and
/// any whitespace, continues a JSON document in a strict or lenient decoder:
/// the matching `closer`, a string or member name (quoted, single-quoted, or
/// unquoted), a nested container, a number, a literal, or a lenient comment.
/// Only Basic Multilingual Plane characters count; every such character is
/// one in UTF-32 whose two high bytes are `0x00`.
fn continues_json_container(next: char, closer: char) -> bool {
    u32::from(next) <= 0xFFFF
        && (next == closer
            || matches!(
                next,
                '"' | '\'' | '{' | '[' | '-' | '+' | '.' | '/' | '#' | '_' | '$'
            )
            || next.is_alphanumeric())
}

/// Whether `body` may be a UTF-16 / UTF-32 JSON document. In each wide layout
/// (UTF-16 BE / LE, UTF-32 BE / LE) it holds when either
///
/// - the leading code units open a JSON object or array and continue it
///   ([`opens_json_container`]), whatever the body's length and whatever
///   follows: a decoder that decodes lazily and stops at the end of the root
///   value never reaches a truncated or out-of-range tail, so only the prefix
///   decides; or
/// - the whole body is a whole number of the layout's code units (and, for
///   UTF-32, no unit lies above U+10FFFF), and either the first code unit
///   after leading whitespace opens a JSON document
///   ([`opens_json_document`]: a root string or a lenient comment as well as
///   an object or array), or the code units spell one root number or literal
///   surrounded only by whitespace ([`is_scalar_document`], the rule
///   [`is_wide_encoded_scalar`] applies with NUL bytes dropped).
///
/// A byte-order mark is the code unit U+FEFF, which both readings treat as
/// leading whitespace, so a document that starts with one is covered without
/// matching the mark's bytes out of alignment. A surrogate code unit
/// (U+D800..U+DFFF) never switches a reading off: some decoders pass one
/// through.
///
/// Unlike the byte-level sniff, these readings never skip or drop a U+0000
/// code unit: the decoders that read a BOM-less body as UTF-16 / UTF-32 stop
/// at one. Some UTF-8 decoders do skip NUL characters between tokens; that
/// reading is decided separately by [`may_be_nul_tolerant_json_container`].
/// (The byte-level sniff ignores NUL bytes because, unaligned, they are the
/// zero halves of ASCII code units.) That, and the rule that a container
/// opener counts only when a Basic Multilingual Plane character continues it,
/// keep a genuine gRPC frame (`0x00` flag, length bytes often `0x00` or
/// whitespace, then a protobuf tag byte, which is never `0x00`) from reading
/// as text: a single DATA frame (the shape of a gRPC-Web request) reads as
/// UTF-16BE text only when its declared length is at least 144 MiB, as
/// UTF-16LE or UTF-32LE text only when it is at least 512 MiB, and never as
/// UTF-32BE text.
///
/// So every body that a UTF-16 / UTF-32 reading, with or without a byte-order
/// mark, opens as a JSON object or array satisfies this predicate whatever
/// follows the opening, and so does every UTF-16 / UTF-32 JSON document that
/// spans the whole body.
/// Linear in the body (a bounded number of passes) and allocation-free.
pub fn may_be_wide_encoded_json_document(body: &[u8]) -> bool {
    WIDE_CODE_UNIT_LAYOUTS.iter().any(|&(width, big_endian)| {
        let units = wide_code_units(body, width, big_endian);
        if opens_json_container(units.clone()) {
            return true;
        }
        if !body.len().is_multiple_of(width) {
            return false;
        }
        if width == 4 && !units.clone().all(|unit| unit <= MAX_UNICODE_CODE_POINT) {
            return false;
        }
        let opens_document = units
            .clone()
            .map(char::from_u32)
            .find(|ch| !matches!(ch, Some(ch) if is_lenient_leading_whitespace(*ch)))
            .flatten()
            .is_some_and(opens_json_document);
        // A byte-order mark or a Unicode whitespace code unit reads as
        // whitespace around the scalar, as it does ahead of a container. Any
        // other code unit outside ASCII is never part of a root scalar: map it
        // to NUL, which `is_scalar_document` refuses like U+0000 itself.
        opens_document
            || is_scalar_document(units.map(|unit| {
                if let Some(byte) = u8::try_from(unit).ok().filter(u8::is_ascii) {
                    byte
                } else if char::from_u32(unit).is_some_and(is_lenient_leading_whitespace) {
                    b' '
                } else {
                    0
                }
            }))
    })
}

/// Whether `body` may be a JSON document some upstream decoder would read,
/// even when a strict UTF-8 JSON parser refuses it. A sniffed request (no or a
/// non-JSON `Content-Type`) is inspected exactly like declared JSON when this
/// holds, and left alone otherwise, so relabelling the header cannot switch
/// off a fail-closed disposition the body itself still triggers.
///
/// Every strict JSON text satisfies it. Beyond that it is deliberately
/// conservative toward what lenient decoders accept: a byte-order mark,
/// NUL bytes, mixed in any order with ASCII or Unicode whitespace, ahead of a
/// JSON-shaped first character (UTF-16 / UTF-32, or UTF-8 read by a decoder
/// that skips NULs), every body a UTF-16 / UTF-32 reading opens as a JSON
/// document after Unicode whitespace code units
/// ([`may_be_wide_encoded_json_document`]; for example UTF-16LE text that
/// starts with U+3000 or U+2028, whose first bytes are not themselves
/// whitespace), a leading comment (`/`, `#`), leading Unicode whitespace, an
/// object or array opener, a root string (a body that opens and closes with
/// `"`), a root number, and the `true` / `false` / `null` / `NaN` /
/// `Infinity` literals.
/// Ordinary text and binary uploads do not satisfy it. Linear in the body (a
/// bounded number of passes) and allocation-free.
pub fn may_be_json_document(body: &[u8]) -> bool {
    if starts_with_byte_order_mark(body) {
        return true;
    }
    if body.contains(&0) {
        // NUL bytes and lenient whitespace, ASCII or Unicode, in any order:
        // a UTF-8 decoder that skips NUL characters wherever it skips
        // whitespace reads the document from the first byte after them.
        let lead = skip_nul_and_lenient_whitespace(body).first().copied();
        if lead.is_some_and(|byte| opens_json_document(char::from(byte))) {
            return true;
        }
        // A BOM-less wide-encoded root number or literal (`4\0 1\0 …`).
        if is_wide_encoded_scalar(body) {
            return true;
        }
        // A UTF-16 / UTF-32 document whose leading whitespace code units are
        // neither NUL nor whitespace bytes (U+3000 in UTF-16LE is `00 30`).
        // Every wide-encoded JSON opener carries a NUL byte (`{` is U+007B),
        // so this reading is only needed here.
        if may_be_wide_encoded_json_document(body) {
            return true;
        }
    }
    let rest = trim_trailing_lenient_whitespace(skip_leading_lenient_whitespace(body));
    match rest.first().copied() {
        None => false,
        Some(b'{' | b'[' | b'/' | b'#') => true,
        Some(b'"') => rest.len() > 1 && rest.ends_with(b"\""),
        Some(_) => is_json_like_scalar(rest),
    }
}

/// Whether `body`, read with every NUL byte dropped, is one root JSON number or
/// literal surrounded only by whitespace — the shape of a BOM-less UTF-16 /
/// UTF-32 scalar document.
fn is_wide_encoded_scalar(body: &[u8]) -> bool {
    is_scalar_document(body.iter().copied().filter(|byte| *byte != 0))
}

/// Whether `text` is one root JSON number or literal surrounded only by ASCII
/// whitespace (including `\v` and `\f`). Any other byte, NUL included, makes
/// it false. Single pass, no allocation: the token is retained in a fixed
/// buffer only as long as a literal can be, and a number is checked for a
/// number's shape as it streams ([`NumberShape`]).
fn is_scalar_document(text: impl Iterator<Item = u8>) -> bool {
    const LONGEST_LITERAL: usize = 9;
    let mut token = [0u8; LONGEST_LITERAL];
    let mut token_len = 0usize;
    let mut number = NumberShape::Start;
    // 0: leading whitespace, 1: inside the token, 2: trailing whitespace.
    let mut state = 0u8;
    for byte in text {
        let whitespace = matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C);
        match (state, whitespace) {
            (0 | 2, true) => {}
            (0 | 1, false) => {
                state = 1;
                number = number.advance(byte);
                if let Some(slot) = token.get_mut(token_len) {
                    *slot = byte;
                }
                token_len = token_len.saturating_add(1);
                if number == NumberShape::Invalid && token_len > LONGEST_LITERAL {
                    return false;
                }
            }
            (1, true) => state = 2,
            _ => return false,
        }
    }
    if token_len == 0 {
        return false;
    }
    number.is_complete() || token.get(..token_len).is_some_and(is_json_like_scalar)
}

/// A root JSON scalar other than a string, under strict or lenient spelling.
fn is_json_like_scalar(text: &[u8]) -> bool {
    matches!(
        text,
        b"true" | b"false" | b"null" | b"NaN" | b"Infinity" | b"-Infinity" | b"+Infinity"
    ) || text
        .iter()
        .fold(NumberShape::Start, |shape, byte| shape.advance(*byte))
        .is_complete()
}

/// Incremental recognizer for a decimal number as strict or lenient (JSON5)
/// decoders spell it: an optional sign, digits with an optional fraction (a
/// leading or trailing `.` allowed, never a bare `.`), and an optional
/// exponent. Text that merely consists of number characters (`2026-12-15`,
/// `192.168.1.1`) is not a number and must not make a prose body look like
/// a JSON document.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NumberShape {
    Start,
    Sign,
    Integer,
    LeadingDot,
    Fraction,
    Exponent,
    ExponentSign,
    ExponentDigits,
    Invalid,
}

impl NumberShape {
    fn advance(self, byte: u8) -> Self {
        match (self, byte) {
            (Self::Start, b'+' | b'-') => Self::Sign,
            (Self::Start | Self::Sign | Self::Integer, b'0'..=b'9') => Self::Integer,
            (Self::Start | Self::Sign, b'.') => Self::LeadingDot,
            (Self::Integer, b'.') => Self::Fraction,
            (Self::LeadingDot | Self::Fraction, b'0'..=b'9') => Self::Fraction,
            (Self::Integer | Self::Fraction, b'e' | b'E') => Self::Exponent,
            (Self::Exponent, b'+' | b'-') => Self::ExponentSign,
            (Self::Exponent | Self::ExponentSign | Self::ExponentDigits, b'0'..=b'9') => {
                Self::ExponentDigits
            }
            _ => Self::Invalid,
        }
    }

    fn is_complete(self) -> bool {
        matches!(self, Self::Integer | Self::Fraction | Self::ExponentDigits)
    }
}

/// `body` without its leading ASCII whitespace (including JSON5's `\v` and
/// `\f`) and leading Unicode whitespace / byte-order-mark characters, which a
/// lenient decoder may skip.
fn skip_leading_lenient_whitespace(mut body: &[u8]) -> &[u8] {
    loop {
        match body.first().copied() {
            Some(b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) => body = &body[1..],
            Some(0x80..=0xFF) => match leading_char(body) {
                Some(ch) if is_lenient_leading_whitespace(ch) => {
                    body = body.get(ch.len_utf8()..).unwrap_or_default();
                }
                _ => return body,
            },
            _ => return body,
        }
    }
}

/// `body` without its trailing ASCII whitespace.
fn trim_trailing_lenient_whitespace(mut body: &[u8]) -> &[u8] {
    while let Some((last, rest)) = body.split_last() {
        if !matches!(last, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) {
            break;
        }
        body = rest;
    }
    body
}

/// The first UTF-8 character of `bytes`, when it opens with a valid one.
fn leading_char(bytes: &[u8]) -> Option<char> {
    let prefix = bytes.get(..4).unwrap_or(bytes);
    let valid = match std::str::from_utf8(prefix) {
        Ok(text) => text,
        Err(error) => std::str::from_utf8(prefix.get(..error.valid_up_to())?).ok()?,
    };
    valid.chars().next()
}

/// Native gRPC length-prefixed DATA frame header size: 1 compression flag byte
/// followed by a 4-byte big-endian message length.
pub const NATIVE_GRPC_FRAME_HEADER_LEN: usize = 5;

/// Upper bound on the bounded first-frame prefix inspected by the strict
/// JSON-document check for frame-valid native gRPC bodies (64 KiB payload +
/// 5-byte frame header). Covers every unary RPC up to 64 KiB and every
/// two-leading-NUL length encoding (`00 00 00 xx yy`) without buffering large
/// streaming frames.
pub const NATIVE_GRPC_FIRST_FRAME_INSPECT_CAP: usize = 64 * 1024 + NATIVE_GRPC_FRAME_HEADER_LEN;

/// Fixed maximum duration the pre-dispatch native-gRPC prefix peek waits for
/// the client's first request-body byte before dispatching on the streaming
/// path with incremental framing validation active from byte 0. Allows
/// server-first bidirectional RPCs (where the client sends no bytes until the
/// server responds) to proceed without stalling on the peek.
pub const NATIVE_GRPC_PREFIX_PEEK_FIRST_BYTE_GRACE: std::time::Duration =
    std::time::Duration::from_millis(200);

/// Validate a 5-byte native gRPC DATA frame header.
///
/// Returns `Some((compressed, declared_len))` when the flag byte is `0x00`
/// (uncompressed) or `0x01` (compressed) and, whenever `max_frame_bytes > 0`,
/// the total wire length (`5 + declared_len`) fits within `max_frame_bytes`.
pub fn parse_native_grpc_frame_header(
    header: [u8; NATIVE_GRPC_FRAME_HEADER_LEN],
    max_frame_bytes: usize,
) -> Option<(bool, u32)> {
    let compressed = match header[0] {
        0x00 => false,
        0x01 => true,
        _ => return None,
    };
    let declared_len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    if max_frame_bytes > 0
        && NATIVE_GRPC_FRAME_HEADER_LEN.saturating_add(declared_len as usize) > max_frame_bytes
    {
        return None;
    }
    Some((compressed, declared_len))
}

/// Strict JSON-document check for a frame-valid native gRPC prefix (at most the
/// first frame).
///
/// Unlike [`may_be_json_document`] and [`may_be_nul_tolerant_json_container`],
/// this uses no unquoted-name or first-entry heuristics and therefore does not
/// false-positive on genuine protobuf payloads whose length or field bytes
/// happen to spell `{` or `[`. It returns `Some(is_utf8)` ONLY when `bytes`
/// decode strictly into a complete JSON value accepted by `serde_json`:
///
/// 1. UTF-8 after skipping leading NUL (`0x00`) bytes, or
/// 2. Strict UTF-16 / UTF-32 chosen by the RFC 4627 §3 leading-byte pattern
///    (or an explicit wide byte-order mark).
///
/// `is_utf8` reports whether the raw bytes are valid UTF-8 (`true` ->
/// `malformed_json`, `false` -> `non_utf8_body`).
pub fn strict_framed_prefix_is_json_document(bytes: &[u8]) -> Option<bool> {
    if bytes.is_empty() {
        return None;
    }
    let after_nuls = match bytes.iter().position(|&byte| byte != 0) {
        Some(pos) => &bytes[pos..],
        None => &[],
    };
    if !after_nuls.is_empty() && serde_json::from_slice::<serde_json::Value>(after_nuls).is_ok() {
        return Some(true);
    }
    if let Some(decoded) = decode_rfc4627_wide_json_strict(bytes)
        && serde_json::from_str::<serde_json::Value>(&decoded).is_ok()
    {
        return Some(std::str::from_utf8(bytes).is_ok());
    }
    None
}

/// Strictly decode `bytes` as UTF-16 or UTF-32 according to an explicit wide
/// BOM or the RFC 4627 §3 leading-4-byte NUL pattern. Returns `None` when the
/// bytes do not match a wide pattern, are not a whole number of code units, or
/// contain any invalid scalar / unpaired surrogate.
fn decode_rfc4627_wide_json_strict(bytes: &[u8]) -> Option<String> {
    #[derive(Clone, Copy)]
    enum WideEncoding {
        Utf32Be,
        Utf32Le,
        Utf16Be,
        Utf16Le,
    }

    let (encoding, payload) = if let Some(rest) = bytes.strip_prefix(b"\x00\x00\xFE\xFF") {
        (WideEncoding::Utf32Be, rest)
    } else if let Some(rest) = bytes.strip_prefix(b"\xFF\xFE\x00\x00") {
        (WideEncoding::Utf32Le, rest)
    } else if let Some(rest) = bytes.strip_prefix(b"\xFE\xFF") {
        (WideEncoding::Utf16Be, rest)
    } else if let Some(rest) = bytes.strip_prefix(b"\xFF\xFE") {
        (WideEncoding::Utf16Le, rest)
    } else {
        let [b0, b1, b2, b3, ..] = *bytes else {
            return None;
        };
        let encoding = match (b0 == 0, b1 == 0, b2 == 0, b3 == 0) {
            (true, true, true, false) => WideEncoding::Utf32Be,
            (true, false, true, false) => WideEncoding::Utf16Be,
            (false, true, true, true) => WideEncoding::Utf32Le,
            (false, true, false, true) => WideEncoding::Utf16Le,
            _ => return None,
        };
        (encoding, bytes)
    };

    match encoding {
        WideEncoding::Utf32Be | WideEncoding::Utf32Le => {
            if payload.is_empty() || !payload.len().is_multiple_of(4) {
                return None;
            }
            let big_endian = matches!(encoding, WideEncoding::Utf32Be);
            let mut out = String::with_capacity(payload.len() / 4);
            for chunk in payload.as_chunks::<4>().0 {
                let unit = if big_endian {
                    u32::from_be_bytes(*chunk)
                } else {
                    u32::from_le_bytes(*chunk)
                };
                out.push(char::from_u32(unit)?);
            }
            Some(out)
        }
        WideEncoding::Utf16Be | WideEncoding::Utf16Le => {
            if payload.is_empty() || !payload.len().is_multiple_of(2) {
                return None;
            }
            let big_endian = matches!(encoding, WideEncoding::Utf16Be);
            let units = payload.as_chunks::<2>().0.iter().map(|chunk| {
                if big_endian {
                    u16::from_be_bytes(*chunk)
                } else {
                    u16::from_le_bytes(*chunk)
                }
            });
            char::decode_utf16(units)
                .collect::<Result<String, _>>()
                .ok()
        }
    }
}

/// Incremental native gRPC DATA frame validator for streaming uploads.
///
/// Validates every 5-byte frame header as chunks pass (`flag` in `{0x00, 0x01}`
/// and `5 + declared_len <= max_frame_bytes` when `max_frame_bytes > 0`) and
/// requires clean frame alignment at EOF. Allocation-free.
#[derive(Debug, Clone)]
pub struct NativeGrpcStreamFrameValidator {
    max_frame_bytes: usize,
    header: [u8; NATIVE_GRPC_FRAME_HEADER_LEN],
    header_len: u8,
    payload_remaining: u32,
    invalid: bool,
}

impl NativeGrpcStreamFrameValidator {
    pub fn new(max_frame_bytes: usize) -> Self {
        Self {
            max_frame_bytes,
            header: [0; NATIVE_GRPC_FRAME_HEADER_LEN],
            header_len: 0,
            payload_remaining: 0,
            invalid: false,
        }
    }

    /// Feed the next request DATA chunk. Returns `Err` as soon as a frame
    /// header carries an invalid flag or declares a frame larger than
    /// `max_frame_bytes`.
    pub fn push(&mut self, mut chunk: &[u8]) -> Result<(), &'static str> {
        if self.invalid {
            return Err("gRPC request framing is invalid");
        }
        while !chunk.is_empty() {
            if self.payload_remaining > 0 {
                let take = (self.payload_remaining as usize).min(chunk.len());
                self.payload_remaining -= take as u32;
                chunk = &chunk[take..];
                continue;
            }
            let filled = usize::from(self.header_len);
            let take = (NATIVE_GRPC_FRAME_HEADER_LEN - filled).min(chunk.len());
            self.header[filled..filled + take].copy_from_slice(&chunk[..take]);
            self.header_len += take as u8;
            chunk = &chunk[take..];
            // Reject an invalid gRPC DATA compression flag immediately on byte
            // 0 of any frame header so non-framed bytes are never forwarded
            // while waiting for the remaining header bytes.
            if self.header_len >= 1 && !matches!(self.header[0], 0x00 | 0x01) {
                self.invalid = true;
                return Err("gRPC request frame header is invalid");
            }
            if usize::from(self.header_len) == NATIVE_GRPC_FRAME_HEADER_LEN {
                match parse_native_grpc_frame_header(self.header, self.max_frame_bytes) {
                    Some((_compressed, declared_len)) => {
                        self.header_len = 0;
                        self.payload_remaining = declared_len;
                    }
                    None => {
                        self.invalid = true;
                        return Err("gRPC request frame header is invalid");
                    }
                }
            }
        }
        Ok(())
    }

    /// Verify that EOF occurred on a clean frame boundary (no partial header
    /// and no remaining payload bytes).
    pub fn finish(&mut self) -> Result<(), &'static str> {
        if self.invalid || self.header_len != 0 || self.payload_remaining != 0 {
            self.invalid = true;
            return Err("gRPC request body ended mid-frame");
        }
        Ok(())
    }

    /// True when the validator has not faulted and currently sits on a clean
    /// frame boundary (no partial header and no remaining payload bytes).
    pub fn is_clean_boundary(&self) -> bool {
        !self.invalid && self.header_len == 0 && self.payload_remaining == 0
    }
}
