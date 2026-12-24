//! Issue #7679: the HTTP/3 frontend refuses malformed requests instead of
//! forwarding them (RFC 9114 §4.1.2: an intermediary MUST NOT forward a
//! malformed request).
//!
//! Two kinds of malformed request are covered, each against the real binary:
//!
//! * A malformed header section (RFC 9114 §4.3): a repeated pseudo-header, a
//!   pseudo-header after a regular field, or more than one `host` field. The
//!   vendored h3 crate (patch 006) refuses these with `H3_MESSAGE_ERROR`
//!   before Ferrum sees a request, so the backend never gets a connection.
//!   They are sent with a raw HTTP/3 client, because a well-behaved client
//!   library cannot produce them.
//! * DATA that does not add up to the declared `content-length`, larger or
//!   smaller. Ferrum's own request-body readers refuse these: the buffered
//!   drain and the streamed H3 to HTTP/1.1 bridge, the native-H3 backend
//!   path, and the H3 to gRPC bridge. The backend never receives a complete
//!   request, and the client gets a `400` (gRPC `INVALID_ARGUMENT`) or a
//!   stream reset.
//!
//! Every gateway also answers a well-formed request with a matching
//! `content-length`, so the checks cannot pass by refusing everything.
//!
//! An empty DATA frame is well-formed anywhere in a body. A body that contains
//! some arrives whole, with and without a `content-length`, in both directions
//! (vendored h3 patch 007).
//!
//! Run with:
//!
//! ```bash
//! cargo build --bin ferrum-edge && \
//!   cargo test --test functional_tests functional_h3_malformed_request -- --ignored --nocapture
//! ```

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::StatusCode;
use serde_json::json;

use super::functional_h3_authority_validation_test::{
    RawH3Outcome, encode_h3_varint, encode_qpack_literal, h3_data_payload, insecure_h3_endpoint,
};
use super::functional_h3_drain_refusal_hooks_test::{
    GRPC_PATH, StreamedUploadEnds, UPLOAD_PATH, base_proxy, count, gateway_yaml, grpc_frame,
    open_upload_stream_with_headers, proxy_url, spawn_grpc_backend, spawn_h3_gateway,
    spawn_native_h3_backend, spawn_streamed_upload_backend, wait_for_h3_supported, with_retry,
};
use super::functional_h3_local_policy_test::spawn_echo_backend;
use crate::scaffolding::backends::H3Step;
use crate::scaffolding::harness::GatewayHarness;

/// `H3_MESSAGE_ERROR` (RFC 9114 §8.1).
const H3_MESSAGE_ERROR: u64 = 0x10e;

/// How long a check waits for the backend to settle.
const OBSERVATION_WINDOW: Duration = Duration::from_secs(10);

// ────────────────────────────────────────────────────────────────────────────
// Raw HTTP/3 requests
// ────────────────────────────────────────────────────────────────────────────

/// Send one request whose header section is exactly `fields`, in order, with
/// no validation, followed by `data` as one DATA frame (if non-empty), a
/// trailer section of exactly `trailers` (if non-empty), and FIN.
/// Write errors after the HEADERS frame are ignored: a refused request may
/// stop the upload first.
async fn send_raw_h3_request(
    port: u16,
    fields: &[(&str, &str)],
    data: &[u8],
    trailers: &[(&str, &str)],
) -> Result<RawH3Outcome, Box<dyn std::error::Error + Send + Sync>> {
    let endpoint = insecure_h3_endpoint()?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let conn = tokio::time::timeout(Duration::from_secs(3), endpoint.connect(addr, "localhost")?)
        .await
        .map_err(|_| "QUIC handshake timed out")??;

    // Control stream with an empty SETTINGS frame, plus empty QPACK encoder
    // and decoder streams: the header block below is stateless.
    let mut control = conn.open_uni().await?;
    control.write_all(&[0x00, 0x04, 0x00]).await?;
    let mut encoder = conn.open_uni().await?;
    encoder.write_all(&[0x02]).await?;
    let mut decoder = conn.open_uni().await?;
    decoder.write_all(&[0x03]).await?;

    let (mut send, mut recv) = conn.open_bi().await?;
    let mut block = vec![0x00, 0x00]; // Required Insert Count = 0, Delta Base = 0.
    for (name, value) in fields {
        encode_qpack_literal(&mut block, name.as_bytes(), value.as_bytes());
    }
    let mut request = Vec::with_capacity(block.len() + data.len() + 16);
    encode_h3_varint(0x01, &mut request);
    encode_h3_varint(block.len() as u64, &mut request);
    request.extend_from_slice(&block);
    if !data.is_empty() {
        encode_h3_varint(0x00, &mut request);
        encode_h3_varint(data.len() as u64, &mut request);
        request.extend_from_slice(data);
    }
    if !trailers.is_empty() {
        let mut block = vec![0x00, 0x00];
        for (name, value) in trailers {
            encode_qpack_literal(&mut block, name.as_bytes(), value.as_bytes());
        }
        encode_h3_varint(0x01, &mut request);
        encode_h3_varint(block.len() as u64, &mut request);
        request.extend_from_slice(&block);
    }
    let _ = send.write_all(&request).await;
    let _ = send.finish();

    let outcome =
        match tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(64 * 1024)).await {
            Ok(Ok(bytes)) => RawH3Outcome::Response(bytes),
            Ok(Err(err)) => RawH3Outcome::StreamError(err.to_string()),
            Err(_) => return Err("timed out waiting for an H3 response or reset".into()),
        };

    drop((control, encoder, decoder));
    conn.close(0u32.into(), b"test complete");
    endpoint.close(0u32.into(), b"test complete");
    Ok(outcome)
}

/// [`send_raw_h3_request`], retried briefly while the QUIC listener comes up.
async fn raw_h3_request(
    port: u16,
    fields: &[(&str, &str)],
    data: &[u8],
    trailers: &[(&str, &str)],
) -> RawH3Outcome {
    let deadline = Instant::now() + OBSERVATION_WINDOW;
    loop {
        match send_raw_h3_request(port, fields, data, trailers).await {
            Ok(outcome) => return outcome,
            Err(error) => {
                assert!(
                    Instant::now() < deadline,
                    "the raw H3 request never completed: {error}"
                );
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }
    }
}

/// The header section of a well-formed POST to `path`, ahead of `extra`.
fn post_fields<'a>(authority: &'a str, path: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", authority),
        (":path", path),
    ]
}

// ────────────────────────────────────────────────────────────────────────────
// Declared-length uploads through a real HTTP/3 client
// ────────────────────────────────────────────────────────────────────────────

/// How the gateway answered one upload.
#[derive(Debug)]
enum UploadAnswer {
    /// A response head, with the `grpc-status` it carried, if any.
    Status(StatusCode, Option<String>),
    /// The response direction was reset before any head.
    Reset(String),
}

/// POST `body` in one DATA frame with `content-length: declared` and FIN.
async fn upload_with_declared_length(
    url: &str,
    content_type: &str,
    declared: usize,
    body: &[u8],
) -> UploadAnswer {
    let declared = declared.to_string();
    let mut stream =
        open_upload_stream_with_headers(url, content_type, &[("content-length", &declared)]).await;
    if !body.is_empty() {
        let _ = stream.send_raw_data(Bytes::copy_from_slice(body)).await;
    }
    let _ = stream.finish().await;
    match stream.recv_response().await {
        Ok((status, headers)) => {
            // gRPC answers early errors as trailers-only: the status may ride
            // on the head or on the trailers.
            let mut grpc_status = headers
                .get("grpc-status")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            if grpc_status.is_none()
                && let Ok((_, trailers)) = stream.recv_body_and_trailers().await
            {
                grpc_status = trailers
                    .get("grpc-status")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned);
            }
            UploadAnswer::Status(status, grpc_status)
        }
        Err(error) => UploadAnswer::Reset(error.to_string()),
    }
}

/// A refused upload: a `400`, or a reset of the response stream with
/// `H3_MESSAGE_ERROR` (RFC 9114 §4.1.2) where the path writes no head. Any
/// other failure is not a refusal: a connection error (for example
/// `H3_FRAME_UNEXPECTED` from a response stream finished without HEADERS), a
/// gateway-internal reset or a timeout fails the case.
fn assert_refused(answer: &UploadAnswer, case: &str, logs: &str) {
    match answer {
        UploadAnswer::Status(status, _) if *status == StatusCode::BAD_REQUEST => {}
        UploadAnswer::Reset(reason) if reason.contains("H3_MESSAGE_ERROR") => {
            eprintln!("{case}: response reset: {reason}")
        }
        other => panic!(
            "{case}: a body that does not match its content-length must be refused with 400 or a \
             reset, got {other:?}; logs:\n{logs}"
        ),
    }
}

/// The backend side of a refused HTTP/1.1 upload. A buffered one must never be
/// dispatched (`heads_before` unchanged). A streamed one may reach the backend
/// before the mismatch is known, but every upload it opened must end in an
/// abort within the window, never complete and never stay open.
async fn assert_no_upload_completed(
    harness: &GatewayHarness,
    ends: &StreamedUploadEnds,
    case: &str,
    buffered: bool,
    heads_before: usize,
) {
    let deadline = Instant::now() + OBSERVATION_WINDOW;
    while ends.open_uploads() > 0 {
        assert!(
            Instant::now() < deadline,
            "{case}: the backend upload was left open instead of being aborted; {}; logs:\n{}",
            ends.summary(),
            harness.captured_combined().unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        count(&ends.completed),
        0,
        "{case}: the backend must never receive a complete request; {}; logs:\n{}",
        ends.summary(),
        harness.captured_combined().unwrap_or_default()
    );
    if buffered {
        assert_eq!(
            count(&ends.upload_heads),
            heads_before,
            "{case}: a buffered mismatched upload must never be dispatched; {}",
            ends.summary()
        );
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Malformed header sections
// ────────────────────────────────────────────────────────────────────────────

/// Each malformed header section is refused with `H3_MESSAGE_ERROR` and never
/// reaches the backend; the well-formed control does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_malformed_header_sections_are_refused_before_the_backend() {
    let (backend_port, ends, backend) = spawn_streamed_upload_backend(UPLOAD_PATH).await;
    let yaml = gateway_yaml(base_proxy("http", backend_port), Vec::new());
    let (harness, https_port) = spawn_h3_gateway(yaml, &[]).await;
    let authority = format!("localhost:{https_port}");
    let authority = authority.as_str();

    // Control: the same request, well formed, reaches the backend.
    let control = raw_h3_request(
        https_port,
        &post_fields(authority, UPLOAD_PATH),
        b"hello",
        &[],
    )
    .await;
    let RawH3Outcome::Response(raw) = &control else {
        panic!(
            "the well-formed control request must be answered, got {control:?}; logs:\n{}",
            harness.captured_combined().unwrap_or_default()
        );
    };
    assert_eq!(h3_data_payload(raw), b"ok", "control answer");
    assert_eq!(count(&ends.completed), 1, "control: {}", ends.summary());
    let heads_before = count(&ends.upload_heads);

    let cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
        ("duplicate :path", {
            let mut fields = post_fields(authority, UPLOAD_PATH);
            fields.push((":path", "/other"));
            fields
        }),
        ("duplicate :method", {
            let mut fields = post_fields(authority, UPLOAD_PATH);
            fields.push((":method", "GET"));
            fields
        }),
        ("duplicate :scheme", {
            let mut fields = post_fields(authority, UPLOAD_PATH);
            fields.push((":scheme", "http"));
            fields
        }),
        ("duplicate :authority", {
            let mut fields = post_fields(authority, UPLOAD_PATH);
            fields.push((":authority", authority));
            fields
        }),
        (
            "pseudo-header after a regular field",
            vec![
                (":method", "POST"),
                (":scheme", "https"),
                (":path", UPLOAD_PATH),
                ("x-test", "1"),
                (":authority", authority),
            ],
        ),
        ("two host fields", {
            let mut fields = post_fields(authority, UPLOAD_PATH);
            fields.push(("host", authority));
            fields.push(("host", authority));
            fields
        }),
    ];

    for (case, fields) in cases {
        let outcome = raw_h3_request(https_port, &fields, b"hello", &[]).await;
        match &outcome {
            RawH3Outcome::StreamError(error) => assert!(
                error.contains(&H3_MESSAGE_ERROR.to_string()),
                "{case}: the request must be reset with H3_MESSAGE_ERROR, got {error}"
            ),
            RawH3Outcome::Response(raw) => panic!(
                "{case}: a malformed request must be refused, not answered; body {:?}; logs:\n{}",
                String::from_utf8_lossy(&h3_data_payload(raw)),
                harness.captured_combined().unwrap_or_default()
            ),
        }
    }

    assert_eq!(
        count(&ends.upload_heads),
        heads_before,
        "no malformed request may reach the backend; {}",
        ends.summary()
    );
    drop(backend);
}

/// A malformed trailer section (a repeated or misplaced pseudo-header, which
/// h3 patch 006 now refuses there too) is a malformed request: the streamed
/// bridge and the buffered drain both reset the response with
/// `H3_MESSAGE_ERROR` rather than finishing it with no HEADERS, which a client
/// must treat as a connection error. The upload never completes at the
/// backend.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_malformed_trailer_sections_are_refused_with_message_error() {
    for (mode, buffered) in [("streamed", false), ("buffered", true)] {
        let (backend_port, ends, backend) = spawn_streamed_upload_backend(UPLOAD_PATH).await;
        let proxy = base_proxy("http", backend_port);
        let proxy = if buffered { with_retry(proxy) } else { proxy };
        let (harness, https_port) = spawn_h3_gateway(gateway_yaml(proxy, Vec::new()), &[]).await;
        let authority = format!("localhost:{https_port}");
        let fields = post_fields(&authority, UPLOAD_PATH);

        for (case, trailers) in [
            ("duplicate :path", vec![(":path", "/a"), (":path", "/b")]),
            (
                "pseudo-header after a field",
                vec![("x-a", "1"), (":path", "/a")],
            ),
        ] {
            let case = format!("{mode} trailers {case}");
            let heads_before = count(&ends.upload_heads);
            let outcome = raw_h3_request(https_port, &fields, b"hello", &trailers).await;
            match &outcome {
                RawH3Outcome::StreamError(error) => assert!(
                    error.contains(&H3_MESSAGE_ERROR.to_string()),
                    "{case}: the response must be reset with H3_MESSAGE_ERROR, got {error}"
                ),
                RawH3Outcome::Response(raw) => panic!(
                    "{case}: a malformed request must be reset, not answered or finished \
                     without a response ({} response bytes); logs:\n{}",
                    raw.len(),
                    harness.captured_combined().unwrap_or_default()
                ),
            }
            assert_no_upload_completed(&harness, &ends, &case, buffered, heads_before).await;
        }
        drop(backend);
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Content-Length against DATA
// ────────────────────────────────────────────────────────────────────────────

/// The H3 to HTTP/1.1 paths: the streamed bridge (no retry) and the buffered
/// drain (a retry policy makes the request replayable, so it is drained
/// first). A body larger or smaller than its `content-length` never completes
/// at the backend; a matching one does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_content_length_mismatch_is_refused_on_the_http1_paths() {
    for (mode, buffered) in [("streamed", false), ("buffered", true)] {
        let (backend_port, ends, backend) = spawn_streamed_upload_backend(UPLOAD_PATH).await;
        let proxy = base_proxy("http", backend_port);
        let proxy = if buffered { with_retry(proxy) } else { proxy };
        let (harness, https_port) = spawn_h3_gateway(gateway_yaml(proxy, Vec::new()), &[]).await;
        let url = proxy_url(https_port, UPLOAD_PATH);

        for (case, declared, body) in [
            ("overrun", 3usize, &b"0123456789"[..]),
            ("short", 100, &b"01234"[..]),
            ("empty body", 5, &b""[..]),
        ] {
            let case = format!("{mode} {case}");
            let heads_before = count(&ends.upload_heads);
            let answer =
                upload_with_declared_length(&url, "application/octet-stream", declared, body).await;
            assert_refused(
                &answer,
                &case,
                &harness.captured_combined().unwrap_or_default(),
            );
            assert_no_upload_completed(&harness, &ends, &case, buffered, heads_before).await;
        }

        // Control: a body that matches its declared length completes.
        let answer =
            upload_with_declared_length(&url, "application/octet-stream", 5, b"hello").await;
        assert!(
            matches!(answer, UploadAnswer::Status(StatusCode::OK, _)),
            "{mode} control: a matching content-length must be forwarded, got {answer:?}; \
             logs:\n{}",
            harness.captured_combined().unwrap_or_default()
        );
        assert_eq!(
            count(&ends.completed),
            1,
            "{mode} control: {}",
            ends.summary()
        );
        drop(backend);
    }
}

/// The native-H3 backend path, streamed and buffered: the backend stream of a
/// mismatched upload is reset, never finished, and the client gets a `400`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn h3_content_length_mismatch_is_refused_on_the_native_h3_path() {
    for (mode, buffered) in [("streamed", false), ("buffered", true)] {
        for (case, declared, body) in [
            ("overrun", 3usize, &b"0123456789"[..]),
            ("short", 100, &b"01234"[..]),
        ] {
            let case = format!("{mode} {case}");
            // A streamed upload reaches the backend before the mismatch is
            // known, so it must end in a reset there; a buffered one never
            // reaches the backend at all.
            let steps = if buffered {
                vec![
                    H3Step::AcceptStream,
                    H3Step::RespondHeaders(vec![(":status", "200".to_string())]),
                    H3Step::RespondData(Bytes::from_static(b"ok")),
                ]
            } else {
                vec![H3Step::AcceptStream, H3Step::ExpectRequestReset]
            };
            let (backend_port, h3_backend) =
                spawn_native_h3_backend("h3-malformed-native", steps).await;
            let proxy = base_proxy("https", backend_port);
            let proxy = if buffered { with_retry(proxy) } else { proxy };
            let (harness, https_port) =
                spawn_h3_gateway(gateway_yaml(proxy, Vec::new()), &[]).await;
            wait_for_h3_supported(&harness).await;
            let requests_before = h3_backend.received_requests().await.len();

            let answer = upload_with_declared_length(
                &proxy_url(https_port, UPLOAD_PATH),
                "application/octet-stream",
                declared,
                body,
            )
            .await;
            let logs = harness.captured_combined().unwrap_or_default();
            assert_refused(&answer, &case, &logs);
            if buffered {
                assert_eq!(
                    h3_backend.received_requests().await.len(),
                    requests_before,
                    "{case}: a buffered mismatched upload must never reach the H3 backend"
                );
            } else {
                // Positive evidence only: wait until the script either saw the
                // reset (`request_resets`) or stopped on an error. Its only
                // acceptable error is the reset itself arriving before it read
                // the request head: h3 surfaces a reset ahead of frames it
                // still has buffered. A clean FIN, or nothing at all within
                // the window, fails the case.
                let deadline = Instant::now() + Duration::from_secs(20);
                let errors = loop {
                    let errors = h3_backend.step_errors().await;
                    if h3_backend.request_resets() > 0 || !errors.is_empty() {
                        break errors;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "{case}: the backend stream was neither reset nor finished; logs:\n{logs}"
                    );
                    tokio::time::sleep(Duration::from_millis(50)).await;
                };
                assert!(
                    h3_backend.request_resets() > 0
                        || errors
                            .iter()
                            .all(|error| error.contains("H3_REQUEST_CANCELLED")),
                    "{case}: the backend stream must be reset with H3_REQUEST_CANCELLED, never \
                     finished: {errors:?}; logs:\n{logs}"
                );
            }
        }
    }
}

/// The H3 to gRPC bridge: a mismatched upload is `INVALID_ARGUMENT`, never the
/// backend's answer; a matching one reaches the backend.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_content_length_mismatch_is_refused_on_the_grpc_bridge() {
    for (case, declared_delta) in [("overrun", -3i64), ("short", 3)] {
        let (backend_port, backend) = spawn_grpc_backend().await;
        let (harness, https_port) = spawn_h3_gateway(
            gateway_yaml(base_proxy("https", backend_port), Vec::new()),
            &[],
        )
        .await;
        let message = grpc_frame(b"payload");
        let declared = (message.len() as i64 + declared_delta) as usize;

        let answer = upload_with_declared_length(
            &proxy_url(https_port, GRPC_PATH),
            "application/grpc",
            declared,
            &message,
        )
        .await;
        let logs = harness.captured_combined().unwrap_or_default();
        match &answer {
            UploadAnswer::Status(_, Some(grpc_status)) if grpc_status == "3" => {}
            other => assert_refused(other, &format!("gRPC {case}"), &logs),
        }
        // The backend side: the streaming bridge opens the backend stream
        // before the mismatch is known, so an RPC it accepted must end with a
        // reset its body drain observes, never a complete request (which the
        // script would answer with `grpc-status: 0`).
        tokio::time::sleep(Duration::from_millis(300)).await;
        let deadline = Instant::now() + OBSERVATION_WINDOW;
        let errors = loop {
            let errors = backend.step_errors().await;
            if backend.received_stream_count() == 0 || !errors.is_empty() {
                break errors;
            }
            assert!(
                Instant::now() < deadline,
                "gRPC {case}: the backend RPC was neither reset nor refused; logs:\n{logs}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert!(
            errors
                .iter()
                .all(|error| error.contains("DrainRequestBody: recv error")),
            "gRPC {case}: the backend RPC must be reset, never completed: {errors:?}; \
             logs:\n{logs}"
        );
        drop(backend);
    }

    // Control: a matching content-length reaches the backend and is answered.
    let (backend_port, backend) = spawn_grpc_backend().await;
    let (harness, https_port) = spawn_h3_gateway(
        gateway_yaml(base_proxy("https", backend_port), Vec::new()),
        &[],
    )
    .await;
    let message = grpc_frame(b"payload");
    let answer = upload_with_declared_length(
        &proxy_url(https_port, GRPC_PATH),
        "application/grpc",
        message.len(),
        &message,
    )
    .await;
    assert!(
        matches!(&answer, UploadAnswer::Status(StatusCode::OK, Some(status)) if status == "0"),
        "gRPC control: a matching content-length must be forwarded, got {answer:?}; logs:\n{}",
        harness.captured_combined().unwrap_or_default()
    );
    assert_eq!(backend.received_stream_count(), 1, "gRPC control");
}

// ────────────────────────────────────────────────────────────────────────────
// Empty DATA frames
// ────────────────────────────────────────────────────────────────────────────

/// POST `hello` with empty DATA frames in the middle of it and right before
/// FIN, and return the response body and trailers.
async fn upload_with_empty_data_frames(
    url: &str,
    headers: &[(&str, &str)],
) -> Result<(StatusCode, Bytes, http::HeaderMap), Box<dyn std::error::Error + Send + Sync>> {
    let mut stream =
        open_upload_stream_with_headers(url, "application/octet-stream", headers).await;
    for data in ["he", "", "", "llo", ""] {
        stream.send_raw_data(data).await?;
    }
    stream.finish().await?;
    let (status, _) = stream.recv_response().await?;
    let (body, trailers) = stream.recv_body_and_trailers().await?;
    Ok((status, body, trailers))
}

/// The H3 to HTTP/1.1 paths, streamed and buffered: the backend echoes the
/// body it received, so the answer proves that the whole upload reached it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_empty_data_frames_do_not_end_an_upload() {
    let declared: &[(&str, &str)] = &[("content-length", "5")];
    for (mode, buffered) in [("streamed", false), ("buffered", true)] {
        let (backend_port, _hits, backend) = spawn_echo_backend(0).await;
        let proxy = base_proxy("http", backend_port);
        let proxy = if buffered { with_retry(proxy) } else { proxy };
        let (harness, https_port) = spawn_h3_gateway(gateway_yaml(proxy, Vec::new()), &[]).await;
        let url = proxy_url(https_port, UPLOAD_PATH);

        for headers in [declared, &[]] {
            let answer = upload_with_empty_data_frames(&url, headers).await;
            assert!(
                matches!(&answer, Ok((StatusCode::OK, body, _)) if &body[..] == b"hello"),
                "{mode} {headers:?}: the backend must receive the whole upload, got {answer:?}; \
                 logs:\n{}",
                harness.captured_combined().unwrap_or_default()
            );
        }
        backend.abort();
    }
}

/// The native-H3 backend path, in both directions: the backend receives the
/// whole upload, and its own body with empty DATA frames reaches the client
/// whole, followed by its trailers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn h3_empty_data_frames_do_not_end_a_native_h3_body() {
    for response_length in [Some("5"), None] {
        let mut response_headers = vec![(":status", "200".to_string())];
        response_headers.extend(response_length.map(|len| ("content-length", len.to_string())));
        let (backend_port, h3_backend) = spawn_native_h3_backend(
            "h3-empty-data-native",
            vec![
                H3Step::AcceptStream,
                // The gateway may join the two chunks into one DATA frame.
                H3Step::DrainRequestBody,
                H3Step::RespondHeaders(response_headers),
                H3Step::RespondData(Bytes::from_static(b"wo")),
                H3Step::RespondData(Bytes::new()),
                H3Step::RespondData(Bytes::from_static(b"rld")),
                H3Step::RespondData(Bytes::new()),
                H3Step::RespondTrailers(vec![("x-finished", "true".to_string())]),
                // Keep the connection open until the gateway has read the end.
                H3Step::StallFor(Duration::from_secs(5)),
            ],
        )
        .await;
        // No plugins: the `response_transformer` in `gateway_yaml` drops every
        // backend trailer, because its rules may govern any field.
        let config = json!({
            "version": "1",
            "proxies": [base_proxy("https", backend_port)],
            "consumers": [],
            "upstreams": [],
            "plugin_configs": [],
        });
        let config = serde_yaml::to_string(&config).expect("yaml serialize");
        let (harness, https_port) = spawn_h3_gateway(config, &[]).await;
        wait_for_h3_supported(&harness).await;

        let answer = upload_with_empty_data_frames(&proxy_url(https_port, UPLOAD_PATH), &[]).await;
        let requests = h3_backend.received_requests().await;
        let logs = harness.captured_combined().unwrap_or_default();
        assert!(
            matches!(&answer, Ok((StatusCode::OK, body, _)) if &body[..] == b"world"),
            "content-length {response_length:?}: the client must receive the whole response, \
             got {answer:?}; backend requests: {requests:?}; logs:\n{logs}"
        );
        let trailers = answer.map(|(_, _, trailers)| trailers).unwrap_or_default();
        assert_eq!(
            trailers.get("x-finished").map(|value| value.as_bytes()),
            Some(&b"true"[..]),
            "content-length {response_length:?}: trailers; logs:\n{logs}"
        );
        assert!(
            requests
                .iter()
                .any(|request| request.path == UPLOAD_PATH && request.body == b"hello"),
            "content-length {response_length:?}: the backend must receive the whole upload, got \
             {requests:?}; logs:\n{logs}"
        );
    }
}

/// A native HTTP/3 backend that ends its response cleanly after more or fewer
/// bytes than it declared. The client gets no `content-length`, so only a reset
/// tells it that the response is not the one the backend announced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn h3_native_response_that_contradicts_its_content_length_is_reset() {
    for (case, declared, frames) in [
        ("overlong", "2", vec!["ab", "", "c"]),
        ("short", "5", vec!["wo"]),
    ] {
        let mut script = vec![
            H3Step::AcceptStream,
            H3Step::DrainRequestBody,
            H3Step::RespondHeaders(vec![
                (":status", "200".to_string()),
                ("content-length", declared.to_string()),
            ]),
        ];
        script.extend(
            frames
                .into_iter()
                .map(|data| H3Step::RespondData(Bytes::from_static(data.as_bytes()))),
        );
        script.push(H3Step::RespondTrailers(vec![(
            "x-finished",
            "true".to_string(),
        )]));
        // Keep the connection open, so that only the stream can fail.
        script.push(H3Step::StallFor(Duration::from_secs(5)));
        let (backend_port, _backend) = spawn_native_h3_backend("h3-length-native", script).await;
        let config = json!({
            "version": "1",
            "proxies": [base_proxy("https", backend_port)],
            "consumers": [],
            "upstreams": [],
            "plugin_configs": [],
        });
        let config = serde_yaml::to_string(&config).expect("yaml serialize");
        let (harness, https_port) = spawn_h3_gateway(config, &[]).await;
        wait_for_h3_supported(&harness).await;

        let answer = upload_with_empty_data_frames(&proxy_url(https_port, UPLOAD_PATH), &[]).await;
        // The client can see the reset before the gateway has written its log.
        let reason = "does not match its Content-Length";
        let logs = harness
            .wait_for_log_contains(|logs| logs.contains(reason), Duration::from_secs(10))
            .await;
        assert!(
            answer.is_err(),
            "{case}: the client must not see a complete response, got {answer:?}; logs:\n{logs}"
        );
        assert!(
            logs.contains(reason),
            "{case}: the length check must end the response, got {answer:?}; logs:\n{logs}"
        );
    }
}
