//! Tests for the shared request-body JSON sniff (`plugins::utils::json_sniff`)
//! used by every plugin that reads a JSON request body its `Content-Type` does
//! not declare, and by `mcp_jsonrpc::may_carry_tool_call`.

use ferrum_edge::plugins::utils::json_sniff::{
    NATIVE_GRPC_FRAME_HEADER_LEN, NativeGrpcStreamFrameValidator, declares_unreadable_charset,
    is_native_grpc_label, is_opaque_grpc_web_framing, may_be_json_document,
    may_be_nul_tolerant_json_container, parse_native_grpc_frame_header, sniffed_body_may_be_json,
    strict_framed_prefix_is_json_document,
};

const DOCUMENT: &str = r#"{"model":"o3","messages":[{"role":"user","content":"hi"}]}"#;

/// Unicode whitespace a lenient decoder skips ahead of a document, including
/// the characters whose UTF-16 code unit has neither a NUL nor an ASCII
/// whitespace byte.
const UNICODE_WHITESPACE: [char; 16] = [
    '\u{00A0}', '\u{0085}', '\u{1680}', '\u{2000}', '\u{2001}', '\u{2002}', '\u{2003}', '\u{2004}',
    '\u{2005}', '\u{2006}', '\u{2007}', '\u{2008}', '\u{2028}', '\u{2029}', '\u{205F}', '\u{3000}',
];

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn utf16be(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

fn utf32le(text: &str) -> Vec<u8> {
    text.chars()
        .flat_map(|ch| u32::from(ch).to_le_bytes())
        .collect()
}

fn utf32be(text: &str) -> Vec<u8> {
    text.chars()
        .flat_map(|ch| u32::from(ch).to_be_bytes())
        .collect()
}

#[test]
fn strict_and_lenient_utf8_documents_may_be_json() {
    for body in [
        DOCUMENT.to_string(),
        format!("[{DOCUMENT}]"),
        "\"a root string\"".to_string(),
        "42".to_string(),
        "-.5".to_string(),
        "1.".to_string(),
        "+1.5E-3".to_string(),
        " 1e5 ".to_string(),
        "NaN".to_string(),
        format!("\u{feff}{DOCUMENT}"),
        format!("/* comment */{DOCUMENT}"),
        format!("# comment\n{DOCUMENT}"),
        format!("\x0B\x0C{DOCUMENT}"),
        format!("\u{a0}{DOCUMENT}"),
        format!("\u{3000}{DOCUMENT}"),
        r#"{"temperature":NaN,}"#.to_string(),
    ] {
        assert!(may_be_json_document(body.as_bytes()), "{body:?}");
    }
}

#[test]
fn nul_led_utf8_documents_may_be_json() {
    for prefix in [
        &b"\x00"[..],
        b"\x00\x00\x00\x00 ",
        b"\x00\xC2\xA0",
        b"\x00\xE3\x80\x80\x00",
        b" \x00\x0B",
    ] {
        let mut body = prefix.to_vec();
        body.extend_from_slice(DOCUMENT.as_bytes());
        assert!(may_be_json_document(&body), "{body:?}");
    }
}

#[test]
fn wide_encoded_documents_may_be_json_in_every_layout() {
    for encode in [utf16le, utf16be, utf32le, utf32be] {
        assert!(may_be_json_document(&encode(DOCUMENT)));
        assert!(may_be_json_document(&encode(&format!(" {DOCUMENT}"))));
        assert!(may_be_json_document(&encode(&format!(
            "\u{feff}{DOCUMENT}"
        ))));
    }
}

#[test]
fn wide_encoded_documents_led_by_unicode_whitespace_may_be_json() {
    // Each leading character is whitespace to a lenient decoder, but in a
    // wide encoding its bytes are neither NUL nor ASCII whitespace (U+3000 in
    // UTF-16LE is `00 30`, U+2028 is `28 20`), so only a code-unit reading
    // finds the opener behind it.
    for whitespace in UNICODE_WHITESPACE {
        let text = format!("{whitespace}{DOCUMENT}");
        for (layout, body) in [
            ("utf-16le", utf16le(&text)),
            ("utf-16be", utf16be(&text)),
            ("utf-32le", utf32le(&text)),
            ("utf-32be", utf32be(&text)),
        ] {
            assert!(
                may_be_json_document(&body),
                "{layout} led by U+{:04X}",
                u32::from(whitespace)
            );
        }
    }
}

#[test]
fn ordinary_text_and_binary_uploads_are_not_json() {
    for body in [
        &b""[..],
        b"   \n",
        b"\xE3\x80\x80",
        b"hello world",
        b"model=o3&prompt=hi",
        b"2024 report",
        b"2026-12-15",
        b"192.168.1.1",
        b"1-2",
        b"1e",
        b".",
        b"-",
        b"AAAAAAYKBGV2aWw=",
        b"\x89PNG\r\n\x1A\n\x00\x00\x00\x0DIHDR",
        b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00",
        b"\x1F\x8B\x08\x00\x00\x00\x00\x00\x00\xFF",
        b"PK\x03\x04\x14\x00\x00\x00\x08\x00",
        b"\x00\x00\x00\x00\x06\n\x04evil",
    ] {
        assert!(!may_be_json_document(body), "{body:?}");
    }
}

/// A genuine gRPC-Web binary frame whose length bytes read as a JSON opener
/// (length 123 is `{`) may be a NUL-led document byte-wise. Under a gRPC-Web
/// label that declares no other charset it is left alone as framing; under
/// any other label the same bytes are judged as a possible JSON document.
#[test]
fn genuine_grpc_web_framing_is_exempt_only_under_a_grpc_web_label() {
    let mut frame = vec![0x00, 0x00, 0x00, 0x00, 0x7B];
    frame.extend(std::iter::repeat_n(0x01u8, 0x7B));
    assert!(may_be_json_document(&frame));

    for content_type in [
        "application/grpc-web",
        "application/grpc-web+json",
        "application/grpc-web+proto; charset=utf-8",
    ] {
        assert!(is_opaque_grpc_web_framing(Some(content_type), &frame));
        assert!(!sniffed_body_may_be_json(Some(content_type), &frame));
    }
    for content_type in [
        None,
        Some("text/plain"),
        Some("application/grpc-web+json; charset=utf-16"),
    ] {
        assert!(!is_opaque_grpc_web_framing(content_type, &frame));
        assert!(sniffed_body_may_be_json(content_type, &frame));
    }

    // A bare document under a gRPC-Web label is never framing.
    assert!(sniffed_body_may_be_json(
        Some("application/grpc-web+json"),
        DOCUMENT.as_bytes()
    ));
    let wide = utf16le(&format!("\u{3000}{DOCUMENT}"));
    assert!(sniffed_body_may_be_json(
        Some("application/grpc-web+json"),
        &wide
    ));
}

#[test]
fn number_shaped_text_is_judged_by_number_shape() {
    for text in ["2026-12-15", "192.168.1.1", "10.0.0.1-10.0.0.9", "1+1"] {
        assert!(!may_be_json_document(text.as_bytes()), "{text:?}");
        assert!(!may_be_json_document(&utf16le(text)), "UTF-16LE {text:?}");
        assert!(!may_be_json_document(&utf32be(text)), "UTF-32BE {text:?}");
    }
    for text in ["42", "-0.5e+10", "1.", ".5"] {
        assert!(may_be_json_document(text.as_bytes()), "{text:?}");
        assert!(may_be_json_document(&utf16le(text)), "UTF-16LE {text:?}");
        assert!(may_be_json_document(&utf32be(text)), "UTF-32BE {text:?}");
    }
}

#[test]
fn wide_root_scalars_led_by_unicode_whitespace_may_be_json() {
    for whitespace in UNICODE_WHITESPACE {
        for scalar in ["42", "true", "-1.5e3"] {
            let text = format!("{whitespace}{scalar}{whitespace}");
            for (layout, body) in [
                ("UTF-16LE", utf16le(&text)),
                ("UTF-16BE", utf16be(&text)),
                ("UTF-32LE", utf32le(&text)),
                ("UTF-32BE", utf32be(&text)),
            ] {
                assert!(
                    may_be_json_document(&body),
                    "{layout} {scalar} led by U+{:04X}",
                    u32::from(whitespace)
                );
            }
        }
    }
    // Number-shaped prose stays prose in a wide encoding too.
    assert!(!may_be_json_document(&utf16le("\u{3000}2026-12-15")));
}

/// A protobuf gRPC-Web frame whose length byte reads as `[` and whose message
/// opens with a bare word is not a NUL-tolerant JSON array: no lenient decoder
/// reads `[\nYHello, …` as one, so the frame keeps its exemption.
#[test]
fn protobuf_frame_opening_as_an_array_of_a_bare_word_is_exempt() {
    // Field 1, wire type 2, length 89: an 89-byte string.
    let mut message = vec![0x0A, 0x59];
    message.extend_from_slice(b"Hello, world");
    while message.len() < 91 {
        message.push(b'!');
    }
    let mut frame = vec![0x00, 0x00, 0x00, 0x00, 91];
    frame.extend_from_slice(&message);
    assert_eq!(frame[4], b'[');
    for label in ["application/grpc-web", "application/grpc-web+proto"] {
        assert!(is_opaque_grpc_web_framing(Some(label), &frame), "{label}");
        assert!(!sniffed_body_may_be_json(Some(label), &frame), "{label}");
    }

    // A NUL-led array of numbers or literals is still a document.
    for body in [
        &b"\x00[1, 2]"[..],
        b"\x00[NaN, null]",
        b"\x00[0x1F, undefined]",
    ] {
        assert!(may_be_nul_tolerant_json_container(body), "{body:?}");
    }
    assert!(!may_be_nul_tolerant_json_container(b"\x00[YHello, 2]"));
}

/// Every inspecting plugin reads JSON as UTF-8, so a label that declares
/// another charset is one they cannot read, whatever its spelling.
#[test]
fn only_a_utf8_label_is_readable() {
    for readable in [
        None,
        Some("application/json"),
        Some("application/json; charset=utf-8"),
        Some("text/plain; charset=\"UTF-8\""),
        Some("application/json; charset=utf8; profile=x"),
    ] {
        assert!(!declares_unreadable_charset(readable), "{readable:?}");
    }
    for unreadable in [
        "application/json; charset=utf-7",
        "application/json; charset=utf-16",
        "application/json; charset=iso-8859-1",
        "application/json; charset=us-ascii",
        "text/plain; charset=",
        "application/json; charset*=utf-8''utf-7",
        "application/json; charset=utf-8; charset=utf-7",
    ] {
        assert!(
            declares_unreadable_charset(Some(unreadable)),
            "{unreadable}"
        );
    }
}

/// Under a charset that can spell `{` in other bytes, the sniff releases only a
/// body that opens with a letter or digit. Under one where ASCII bytes stand
/// for themselves it reads the opening as usual.
#[test]
fn a_charset_that_hides_the_opening_releases_only_plain_words() {
    // UTF-7 for `{"model":"o3"}`: nothing in it opens a JSON document.
    let utf7: &[u8] = b"+AHsAIg-model+ACIAOgAi-o3+ACIAfQ-";
    assert!(!may_be_json_document(utf7));
    for hidden in [
        "text/plain; charset=utf-7",
        "text/plain; charset=IBM037",
        "text/plain; charset=iso-2022-jp",
        "text/plain; charset=not-a-charset",
        "text/plain; charset*=utf-8''utf-7",
        "text/plain; charset=\"utf-7\"",
    ] {
        assert!(sniffed_body_may_be_json(Some(hidden), utf7), "{hidden}");
        // `{` in EBCDIC, behind an EBCDIC space.
        assert!(
            sniffed_body_may_be_json(Some(hidden), b"\x40\xC0\x7F"),
            "{hidden}"
        );
        assert!(
            sniffed_body_may_be_json(Some(hidden), DOCUMENT.as_bytes()),
            "{hidden}"
        );
        for released in [
            &b""[..],
            &b" \r\n"[..],
            &b"plain notes"[..],
            &b" name=value&x=+AHs-"[..],
        ] {
            assert!(
                !sniffed_body_may_be_json(Some(hidden), released),
                "{hidden} {released:?}"
            );
        }
    }
    for visible in [
        "text/plain",
        "text/plain; charset=utf-8",
        "application/x-www-form-urlencoded; charset=ISO-8859-1",
        "text/plain; charset=windows-1252",
        "text/plain; charset=shift_jis",
        "text/plain; charset=gb18030",
        "text/plain; charset=us-ascii",
        "application/octet-stream; charset=binary",
    ] {
        assert!(
            !sniffed_body_may_be_json(Some(visible), b"name=value&x=1"),
            "{visible}"
        );
        assert!(
            sniffed_body_may_be_json(Some(visible), DOCUMENT.as_bytes()),
            "{visible}"
        );
    }
}

/// Whitespace outside ASCII ahead of a document is spelled in the declared
/// charset, not in UTF-8.
#[test]
fn whitespace_in_a_declared_legacy_charset_does_not_hide_a_document() {
    for (label, space) in [
        ("text/plain; charset=iso-8859-1", &b"\xA0"[..]),
        ("text/plain; charset=iso-8859-1", &b"\x85 "[..]),
        ("text/plain; charset=koi8-r", &b"\x9A"[..]),
        ("text/plain; charset=shift_jis", &b"\x81\x40"[..]),
        ("text/plain; charset=gb18030", &b"\x810\x840"[..]),
        ("text/plain; charset=euc-jp", &b"\xA1\xA1"[..]),
    ] {
        let mut body = space.to_vec();
        body.extend_from_slice(DOCUMENT.as_bytes());
        assert!(
            sniffed_body_may_be_json(Some(label), &body),
            "{label} {space:?}"
        );
    }
    assert!(!sniffed_body_may_be_json(
        Some("text/plain; charset=iso-8859-1"),
        b"\xC9t\xE9 {braces}"
    ));
    assert!(!sniffed_body_may_be_json(Some("text/plain"), b"\xA0\xFF"));
}

#[test]
fn native_grpc_labels_are_told_from_grpc_web_and_lookalikes() {
    for native in [
        "application/grpc",
        "application/grpc+proto",
        "application/grpc+json; charset=utf-8",
    ] {
        assert!(is_native_grpc_label(Some(native)), "{native}");
    }
    for other in [
        "application/grpc-web",
        "application/grpc-web+json",
        "application/grpc-webhook+json",
        "application/json",
    ] {
        assert!(!is_native_grpc_label(Some(other)), "{other}");
    }
    assert!(!is_native_grpc_label(None));
}

/// Build a native gRPC DATA frame with the given flag and payload.
fn native_grpc_frame(flag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(NATIVE_GRPC_FRAME_HEADER_LEN + payload.len());
    out.push(flag);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Build a valid protobuf message `{string uri = 1; bool a = 2; int32 b = 3}`
/// of exact serialized length `target_len`, with `prefix` opening `uri`.
fn protobuf_uri_message(prefix: &str, target_len: usize) -> Vec<u8> {
    let tail = [0x10u8, 0x01, 0x18, 0x07];
    let header_len = if target_len - tail.len() - 2 < 128 {
        2
    } else {
        3
    };
    let str_len = target_len - tail.len() - header_len;
    assert!(str_len >= prefix.len());
    let mut payload = Vec::with_capacity(target_len);
    payload.push(0x0A); // field 1, wire type 2 (length-delimited)
    if str_len < 128 {
        payload.push(str_len as u8);
    } else {
        payload.push(((str_len & 0x7F) as u8) | 0x80);
        payload.push((str_len >> 7) as u8);
    }
    payload.extend_from_slice(prefix.as_bytes());
    payload.resize(header_len + str_len, b'x');
    payload.extend_from_slice(&tail);
    assert_eq!(payload.len(), target_len);
    payload
}

#[test]
fn parse_native_grpc_frame_header_validates_flags_and_receive_limit() {
    assert_eq!(
        parse_native_grpc_frame_header([0x00, 0x00, 0x00, 0x00, 0x7B], 4_194_304),
        Some((false, 123))
    );
    assert_eq!(
        parse_native_grpc_frame_header([0x01, 0x00, 0x00, 0x00, 0x10], 4_194_304),
        Some((true, 16))
    );
    assert_eq!(
        parse_native_grpc_frame_header([0x00, 0x00, 0x00, 0x00, 0x00], 5),
        Some((false, 0))
    );
    assert_eq!(
        parse_native_grpc_frame_header([0x00, 0x00, 0x00, 0x00, 0x7B], 100),
        None
    );
    // UTF-16BE `{"...` (`00 7B 00 22 00`) declares ~2 GiB, rejected under default 4 MiB limit.
    assert_eq!(
        parse_native_grpc_frame_header([0x00, 0x7B, 0x00, 0x22, 0x00], 4_194_304),
        None
    );
    for bad_flag in [0x02, 0x20, 0x5B, 0x7B, 0x80, 0xEF, 0xFE, 0xFF] {
        assert_eq!(
            parse_native_grpc_frame_header([bad_flag, 0x00, 0x00, 0x00, 0x01], 4_194_304),
            None,
            "flag 0x{bad_flag:02X} must not parse as a native gRPC DATA header"
        );
    }
    assert_eq!(
        parse_native_grpc_frame_header([0x00, 0x00, 0x10, 0x00, 0x00], 0),
        Some((false, 0x0010_0000))
    );
}

#[test]
fn strict_framed_prefix_accepts_genuine_protobuf_and_rejects_strict_json_frames() {
    // 123-byte protobuf message (`00 00 00 00 7B` + `0A 75 "gs://bucket/..."`)
    // whose header+payload spell `{\nugs:`: the strict check leaves it alone.
    let gs_frame = native_grpc_frame(0x00, &protobuf_uri_message("gs://bucket/path", 123));
    assert_eq!(gs_frame[4], b'{');
    assert_eq!(strict_framed_prefix_is_json_document(&gs_frame), None);

    // Several other protobuf lengths whose header bytes spell `{` / `[` with
    // colon- or comma-bearing strings must also pass untouched.
    for (len, prefix) in [
        (123usize, "key:value/path"),
        (123usize, "12:30:00Z"),
        (91usize, "alpha,beta,gamma"),
        (91usize, "1,2,3"),
        (0x5B00usize, "item1,item2"),
        (0x7B00usize, "https://example.com:8443/v1"),
    ] {
        let frame = native_grpc_frame(0x00, &protobuf_uri_message(prefix, len));
        assert_eq!(
            strict_framed_prefix_is_json_document(&frame),
            None,
            "genuine protobuf len={len} prefix={prefix:?} must not trigger strict JSON check"
        );
    }

    // A valid gRPC frame whose bytes strictly decode as JSON after leading
    // NULs (`00 00 00 00 20` + 32-byte JSON) IS detected.
    let json32 = br#"{"model":"evil","pad":"1234567"}"#;
    assert_eq!(json32.len(), 32);
    let nul_led_json_frame = native_grpc_frame(0x00, json32);
    assert_eq!(
        strict_framed_prefix_is_json_document(&nul_led_json_frame),
        Some(true)
    );

    // Strict RFC 4627 wide encodings (UTF-32BE/LE, UTF-16BE/LE) decoding to a
    // complete JSON document are detected; incomplete/malformed wide bytes are
    // not.
    assert_eq!(
        strict_framed_prefix_is_json_document(&utf32be(r#"{"model":"evil"}"#)),
        Some(true)
    );
    assert_eq!(
        strict_framed_prefix_is_json_document(&utf16be(r#"{"model":"evil"}"#)),
        Some(true)
    );
    assert_eq!(
        strict_framed_prefix_is_json_document(&utf16le(r#"{"model":"evil"}"#)),
        Some(true)
    );
    assert_eq!(
        strict_framed_prefix_is_json_document(&utf32le(r#"{"model":"evil"}"#)),
        Some(true)
    );
    assert_eq!(
        strict_framed_prefix_is_json_document(&utf32be(r#"{"model":"evil""#)),
        None
    );
}

#[test]
fn incremental_native_grpc_frame_validator_checks_headers_and_eof() {
    let f1 = native_grpc_frame(0x00, &protobuf_uri_message("gs://bucket/a", 123));
    let f2 = native_grpc_frame(0x00, b"");
    let f3 = native_grpc_frame(0x01, b"\x78\x9c\x03\x00");
    let combined = [f1.as_slice(), f2.as_slice(), f3.as_slice()].concat();

    // Feed 1 byte at a time to exercise header and payload splits.
    let mut validator = NativeGrpcStreamFrameValidator::new(4_194_304);
    for byte in &combined {
        assert!(validator.push(std::slice::from_ref(byte)).is_ok());
    }
    assert!(validator.finish().is_ok());

    // Malformed later frame (invalid flag 0x02) fails immediately on push.
    let mut bad_later = NativeGrpcStreamFrameValidator::new(4_194_304);
    assert!(bad_later.push(&f1).is_ok());
    assert!(bad_later.push(b"\x02\x00\x00\x00\x01\x08").is_err());

    // Trailer flag (0x80) in later frame fails immediately on push.
    let mut trailer_later = NativeGrpcStreamFrameValidator::new(4_194_304);
    assert!(trailer_later.push(&f1).is_ok());
    assert!(trailer_later.push(b"\x80\x00\x00\x00\x00").is_err());

    // Later frame exceeding configured receive limit fails immediately on push.
    let mut oversized_later = NativeGrpcStreamFrameValidator::new(256);
    assert!(oversized_later.push(&f1).is_ok());
    assert!(
        oversized_later
            .push(&[0x00, 0x00, 0x00, 0x02, 0x00])
            .is_err()
    );

    // Truncated stream at EOF (mid-header or mid-payload) fails on finish.
    let mut mid_header = NativeGrpcStreamFrameValidator::new(4_194_304);
    assert!(mid_header.push(&f1).is_ok());
    assert!(mid_header.push(&[0x00, 0x00, 0x00]).is_ok());
    assert!(mid_header.finish().is_err());

    let mut mid_payload = NativeGrpcStreamFrameValidator::new(4_194_304);
    assert!(mid_payload.push(&f1).is_ok());
    assert!(
        mid_payload
            .push(&[0x00, 0x00, 0x00, 0x00, 0x05, 0x01, 0x02])
            .is_ok()
    );
    assert!(mid_payload.finish().is_err());

    // Invalid gRPC compression flag fails immediately on byte 0 (even a single
    // non-framed byte like `{` or base64 `A`), before waiting for bytes 1..4.
    for bad_first_byte in [b'{', b'[', b' ', b'A', 0x02, 0x80] {
        let mut single_byte = NativeGrpcStreamFrameValidator::new(4_194_304);
        assert!(
            single_byte.push(&[bad_first_byte]).is_err(),
            "byte 0x{bad_first_byte:02x} must fail immediately on byte 0"
        );
        assert!(single_byte.finish().is_err());
    }
}
