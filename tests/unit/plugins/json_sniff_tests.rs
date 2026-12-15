//! Tests for the shared request-body JSON sniff (`plugins::utils::json_sniff`)
//! used by `ai_prompt_shield`, `ai_request_guard`, `ai_semantic_firewall` and
//! `mcp_jsonrpc::may_carry_tool_call`.

use ferrum_edge::plugins::utils::json_sniff::{
    is_opaque_grpc_web_framing, may_be_json_document, may_be_nul_tolerant_json_container,
    sniffed_body_may_be_json,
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
