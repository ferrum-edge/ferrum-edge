//! The frontend HTTP/2 listener's maximum frame size, on the wire.
//!
//! The production accept loop must advertise the configured size in its
//! SETTINGS, accept a DATA frame larger than RFC 9113's 16 KiB minimum by
//! default, and refuse the same frame when the size is set to that minimum.

use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::frontend_h2_admission_tests::{H2_PREFACE, ProxyHarness, h2_frame};

const DATA: u8 = 0x0;
const HEADERS: u8 = 0x1;
const RST_STREAM: u8 = 0x3;
const SETTINGS: u8 = 0x4;
const GOAWAY: u8 = 0x7;
const ACK: u8 = 0x1;
const END_STREAM: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const SETTINGS_MAX_FRAME_SIZE: u16 = 0x5;
const FRAME_SIZE_ERROR: u32 = 0x6;

/// Larger than 16 KiB frames allow, smaller than the default size.
const UPLOAD_BYTES: usize = 100_000;

/// Answers every request with the number of body bytes it received.
async fn start_counting_backend() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind counting backend");
    let port = listener.local_addr().expect("backend addr").port();
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(|req: Request<Incoming>| async move {
                    let body = req.into_body().collect().await?.to_bytes();
                    let count = Bytes::from(body.len().to_string());
                    Ok::<_, hyper::Error>(Response::new(Full::new(count)))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (port, handle)
}

struct Frame {
    kind: u8,
    flags: u8,
    stream_id: u32,
    payload: Vec<u8>,
}

async fn read_frame(stream: &mut TcpStream) -> Frame {
    let read = async {
        let mut head = [0u8; 9];
        stream.read_exact(&mut head).await.expect("frame header");
        let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let mut payload = vec![0u8; length];
        stream
            .read_exact(&mut payload)
            .await
            .expect("frame payload");
        Frame {
            kind: head[3],
            flags: head[4],
            stream_id: u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff,
            payload,
        }
    };
    tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .expect("a frame from the gateway")
}

/// Opens an h2c connection and returns it with the advertised frame size.
async fn connect(harness: &ProxyHarness) -> (TcpStream, Option<u32>) {
    let mut stream = harness.connect().await;
    let mut opening = H2_PREFACE.to_vec();
    opening.extend(h2_frame(SETTINGS, 0, 0, &[]));
    stream.write_all(&opening).await.expect("write preface");
    let settings = loop {
        let frame = read_frame(&mut stream).await;
        if frame.kind == SETTINGS && frame.flags & ACK == 0 {
            break frame.payload;
        }
    };
    let ack = h2_frame(SETTINGS, ACK, 0, &[]);
    stream.write_all(&ack).await.expect("acknowledge settings");
    let advertised = settings
        .chunks_exact(6)
        .find(|entry| u16::from_be_bytes([entry[0], entry[1]]) == SETTINGS_MAX_FRAME_SIZE)
        .map(|entry| u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]));
    (stream, advertised)
}

/// Uploads [`UPLOAD_BYTES`] in one DATA frame on stream 1. The write may fail
/// when the gateway refuses the frame from its header alone.
async fn upload_in_one_frame(stream: &mut TcpStream) {
    // HPACK: static `:method: POST` and `:scheme: http`, then literal `:path`
    // and `:authority` that name their static table entry.
    let mut headers = vec![0x83, 0x86, 0x04, 5];
    headers.extend_from_slice(b"/slow");
    headers.extend_from_slice(&[0x01, 9]);
    headers.extend_from_slice(b"localhost");
    let mut request = h2_frame(HEADERS, END_HEADERS, 1, &headers);
    request.extend(h2_frame(DATA, END_STREAM, 1, &vec![b'x'; UPLOAD_BYTES]));
    let _ = stream.write_all(&request).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_data_frame_above_16_kib_is_accepted_by_default() {
    let (backend_port, backend) = start_counting_backend().await;
    let harness = ProxyHarness::start(30, None, backend_port).await;
    let (mut stream, advertised) = connect(&harness).await;
    assert_eq!(advertised, Some(131_072));

    upload_in_one_frame(&mut stream).await;
    let mut status = None;
    let mut body = Vec::new();
    loop {
        let frame = read_frame(&mut stream).await;
        assert!(
            frame.kind != GOAWAY && frame.kind != RST_STREAM,
            "the gateway refused the frame: {:?}",
            frame.payload
        );
        if frame.stream_id != 1 {
            continue;
        }
        match frame.kind {
            HEADERS => status = frame.payload.first().copied(),
            DATA => body.extend_from_slice(&frame.payload),
            _ => {}
        }
        if frame.flags & END_STREAM != 0 && matches!(frame.kind, HEADERS | DATA) {
            break;
        }
    }
    // 0x88 is the static table's `:status: 200`.
    assert_eq!(status, Some(0x88));
    assert_eq!(body, UPLOAD_BYTES.to_string().as_bytes());

    drop(stream);
    harness.shutdown().await;
    backend.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_configured_16_kib_limit_refuses_a_larger_data_frame() {
    let (backend_port, backend) = start_counting_backend().await;
    let harness = ProxyHarness::start_with_env(30, None, backend_port, |env| {
        env.frontend_h2_max_frame_size = 16_384;
    })
    .await;
    let (mut stream, advertised) = connect(&harness).await;
    // A peer may leave out a setting that has its initial value.
    assert_eq!(advertised.unwrap_or(16_384), 16_384);

    // Only the frame header: the gateway decides from the length, and unread
    // payload could turn its GOAWAY into a connection reset.
    let mut frame = h2_frame(DATA, 0, 1, &vec![b'x'; UPLOAD_BYTES]);
    frame.truncate(9);
    stream.write_all(&frame).await.expect("write frame header");
    let error = loop {
        let frame = read_frame(&mut stream).await;
        if frame.kind == GOAWAY {
            let code = &frame.payload[4..8];
            break u32::from_be_bytes([code[0], code[1], code[2], code[3]]);
        }
    };
    assert_eq!(error, FRAME_SIZE_ERROR);

    drop(stream);
    harness.shutdown().await;
    backend.abort();
}
