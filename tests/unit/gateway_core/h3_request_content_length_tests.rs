//! Issue #7679: an HTTP/3 request whose DATA frames do not add up to its
//! declared `content-length` is malformed (RFC 9114 §4.1.2), and an
//! intermediary must not forward it.
//!
//! The first group drives the shared accounting (`H3RequestBodyLength`) every
//! native-H3 request-body reader uses. The second is the sibling-parity table
//! (`.claude/rules/testing.md`): each reader of a client's request DATA must
//! check the declared length both per DATA frame (overrun) and at the end of
//! DATA (short body), and must refuse with `H3_MESSAGE_ERROR`. A new reader
//! that skips the check fails here. The live behaviour is covered by
//! `tests/functional/functional_h3_malformed_request_test.rs`.

use ferrum_edge::_test_support::{H3ContentLengthMismatch, H3RequestBodyLength};

const SERVER: &str = include_str!("../../../src/http3/server.rs");
const CLIENT: &str = include_str!("../../../src/http3/client.rs");
const CROSS_PROTOCOL: &str = include_str!("../../../src/http3/cross_protocol.rs");
const STREAM_UTIL: &str = include_str!("../../../src/http3/stream_util.rs");

#[test]
fn an_undeclared_length_never_refuses() {
    let mut length = H3RequestBodyLength::new(None);
    for _ in 0..4 {
        assert_eq!(length.on_data(usize::MAX), Ok(()));
    }
    assert_eq!(length.on_end(), Ok(()));
}

#[test]
fn a_body_that_matches_its_declared_length_is_accepted() {
    let mut length = H3RequestBodyLength::new(Some(10));
    assert_eq!(length.on_data(4), Ok(()));
    assert_eq!(length.on_data(0), Ok(()));
    assert_eq!(length.on_data(6), Ok(()));
    assert_eq!(length.on_end(), Ok(()));
}

#[test]
fn an_empty_body_matches_a_zero_length() {
    let length = H3RequestBodyLength::new(Some(0));
    assert_eq!(length.on_end(), Ok(()));
}

#[test]
fn an_overrun_is_refused_on_the_frame_that_crosses_the_declared_length() {
    let mut length = H3RequestBodyLength::new(Some(3));
    assert_eq!(length.on_data(3), Ok(()));
    let mismatch = length
        .on_data(1)
        .expect_err("one byte past the declared length");
    assert_eq!(
        mismatch,
        H3ContentLengthMismatch {
            declared: 3,
            received: 4
        }
    );
    assert!(
        mismatch
            .to_string()
            .contains("exceeds the declared content-length 3"),
        "{mismatch}"
    );
}

#[test]
fn a_short_body_is_refused_at_the_end_of_data() {
    let mut length = H3RequestBodyLength::new(Some(100));
    assert_eq!(length.on_data(5), Ok(()));
    let mismatch = length
        .on_end()
        .expect_err("five of a hundred declared bytes");
    assert_eq!(
        mismatch,
        H3ContentLengthMismatch {
            declared: 100,
            received: 5
        }
    );
    assert!(mismatch.to_string().contains("100"), "{mismatch}");
}

#[test]
fn a_huge_frame_count_cannot_wrap_the_received_total() {
    let mut length = H3RequestBodyLength::new(Some(u64::MAX));
    assert_eq!(length.on_data(usize::MAX), Ok(()));
    assert_eq!(length.on_data(usize::MAX), Ok(()));
    // The total saturates at `u64::MAX` instead of wrapping back below the
    // declared length.
    assert_eq!(length.on_end(), Ok(()));
}

/// The text of the top-level item starting at `signature`, up to its closing
/// brace at column zero.
fn top_level_body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("missing `{signature}`"));
    let end = source[start..]
        .find("\n}\n")
        .unwrap_or_else(|| panic!("unterminated `{signature}`"));
    &source[start..start + end]
}

/// The text of the `impl` method starting at `signature`, up to its closing
/// brace at the method's indentation.
fn method_body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("missing `{signature}`"));
    let end = source[start..]
        .find("\n    }\n")
        .unwrap_or_else(|| panic!("unterminated `{signature}`"));
    &source[start..start + end]
}

/// Every reader of a client's request DATA, with the text that proves it
/// checks the declared length per frame and at the end of DATA.
#[test]
fn every_h3_request_body_reader_checks_the_declared_length() {
    let readers: [(&str, &str, &str, &str); 6] = [
        (
            "buffered drains (`drain_h3_request_body`)",
            top_level_body(SERVER, "pub(crate) async fn drain_h3_request_body<S>("),
            "upload.length.on_data(",
            "upload.length.on_end()",
        ),
        (
            "native-H3 gRPC upload pump",
            top_level_body(SERVER, "async fn run_h3_grpc_upload_pump("),
            "declared_length.on_data(len)",
            "declared_length.on_end()",
        ),
        (
            "native-H3 streaming upload",
            method_body(CLIENT, "    async fn do_request_streaming_body("),
            "declared_length.on_data(len)",
            "declared_length.on_end()",
        ),
        (
            "streamed H3-to-HTTP bridge reader",
            top_level_body(CROSS_PROTOCOL, "async fn dispatch_plain<S>("),
            "reader_declared_length.on_data(len)",
            "reader_declared_length.on_end()",
        ),
        (
            "H3-to-gRPC bridge pump",
            top_level_body(
                CROSS_PROTOCOL,
                "pub(crate) async fn dispatch_grpc_streaming(",
            ),
            "pump_declared_length.on_data(len)",
            "pump_declared_length.on_end()",
        ),
        (
            "every one of them refuses with H3_MESSAGE_ERROR",
            top_level_body(
                STREAM_UTIL,
                "pub(crate) fn refuse_malformed_request_body<S>(",
            ),
            "stream.stop_sending(Code::H3_MESSAGE_ERROR)",
            "stream.stop_sending(Code::H3_MESSAGE_ERROR)",
        ),
    ];
    for (reader, body, per_frame, at_end) in readers {
        assert!(
            body.contains(per_frame),
            "{reader}: must check each DATA frame against the declared content-length \
             (`{per_frame}`)"
        );
        assert!(
            body.contains(at_end),
            "{reader}: must check the end of DATA against the declared content-length \
             (`{at_end}`)"
        );
    }
}

/// The buffered drains take the declared length from the request's admission
/// snapshot at every collector; a new collector must pass it too.
#[test]
fn every_retained_upload_admission_carries_the_declared_length() {
    for (file, source) in [("server.rs", SERVER), ("cross_protocol.rs", CROSS_PROTOCOL)] {
        let admissions: Vec<&str> = source
            .match_indices("H3RetainedUpload::admit(")
            .map(|(at, _)| {
                let call = &source[at..];
                &call[..call.find(");").expect("admit call ends")]
            })
            .collect();
        assert!(
            !admissions.is_empty(),
            "{file}: no H3RetainedUpload::admit call"
        );
        for call in admissions {
            assert!(
                call.contains("ctx.h3_wire_request_content_length()"),
                "{file}: `{call}` must pass the request's declared content-length"
            );
        }
    }
    assert!(
        SERVER.contains(
            "ctx.set_h3_wire_request_content_length(crate::proxy::canonical_header_content_length("
        ),
        "the declared length must be captured from the wire request before any plugin runs"
    );
}

/// A buffered drain that refuses a mismatch writes no response head: the
/// read-failure arm only logs the terminal. The stream itself is still healthy
/// then, so dropping it would FIN the response with no HEADERS, which the
/// client must treat as a connection error that takes its other requests
/// down. Every such arm must reset the response with `H3_MESSAGE_ERROR`
/// instead, and the plain bridge's head-less malformed reset must use the same
/// code rather than `H3_INTERNAL_ERROR`.
#[test]
fn a_refused_mismatch_never_leaves_a_head_less_response_stream() {
    let read_arms: Vec<&str> = SERVER
        .match_indices("Err(H3RequestBodyReadError::Read(error)) => {")
        .map(|(at, arm)| {
            let rest = &SERVER[at + arm.len()..];
            &rest[..rest.find(';').expect("read-failure arm has a statement")]
        })
        .collect();
    assert!(
        read_arms.len() >= 7,
        "expected every buffered drain's read-failure arm, found {}",
        read_arms.len()
    );
    for arm in read_arms {
        assert!(
            arm.trim() == "halt_failed_h3_upload(&mut stream, &error)",
            "a buffered drain's read-failure arm must start with \
             `halt_failed_h3_upload(&mut stream, &error)`, found `{}`",
            arm.trim()
        );
    }
    let halt = top_level_body(SERVER, "fn halt_failed_h3_upload<S>(");
    assert!(
        halt.contains("H3RequestReadFailure::Malformed")
            && halt.contains("reset_malformed_request_stream(stream)"),
        "halt_failed_h3_upload must reset the response of any malformed upload, a \
         content-length mismatch and a refused trailer section included"
    );
    let reset = top_level_body(
        STREAM_UTIL,
        "pub(crate) fn reset_malformed_request_stream<S>(",
    );
    assert!(
        reset.contains("stream.stop_stream(Code::H3_MESSAGE_ERROR)"),
        "a malformed request's response reset must carry H3_MESSAGE_ERROR"
    );
    let plain_reset = method_body(CROSS_PROTOCOL, "fn reset_response<S>(");
    assert!(
        plain_reset.contains(
            "Self::Malformed => crate::http3::stream_util::reset_malformed_request_stream(stream)"
        ),
        "the plain bridge must reset a malformed upload's response with H3_MESSAGE_ERROR"
    );
}
