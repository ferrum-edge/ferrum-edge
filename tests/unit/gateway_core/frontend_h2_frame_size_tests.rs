//! The frontend HTTP/2 listener's maximum frame size, on the wire.
//!
//! The production accept loop must advertise the configured size in its
//! SETTINGS on plaintext and TLS listeners, accept a DATA frame larger than RFC
//! 9113's 16 KiB minimum by default, and refuse the same frame when the size is
//! set to that minimum. The size must not change what a client may send as one
//! header block (h2 patch 005): neither refuse 16 KiB fragments within the
//! header limit, nor let larger ones pile up.

use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

use super::frontend_h2_admission_tests::{
    H2_PREFACE, ProxyHarness, frontend_tls_pair, h2_frame, tls_connect,
};

const DATA: u8 = 0x0;
pub(super) const HEADERS: u8 = 0x1;
const RST_STREAM: u8 = 0x3;
pub(super) const SETTINGS: u8 = 0x4;
pub(super) const GOAWAY: u8 = 0x7;
const WINDOW_UPDATE: u8 = 0x8;
const CONTINUATION: u8 = 0x9;
const ACK: u8 = 0x1;
const END_STREAM: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const SETTINGS_MAX_FRAME_SIZE: u16 = 0x5;
const FRAME_SIZE_ERROR: u32 = 0x6;
pub(super) const ENHANCE_YOUR_CALM: u32 = 0xb;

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

pub(super) struct Frame {
    pub(super) kind: u8,
    flags: u8,
    stream_id: u32,
    pub(super) payload: Vec<u8>,
}

pub(super) async fn read_frame<S: AsyncRead + Unpin>(stream: &mut S) -> Frame {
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
        .expect("a frame from the peer")
}

fn u32_at(payload: &[u8], offset: usize) -> u32 {
    let bytes = &payload[offset..offset + 4];
    u32::from_be_bytes(bytes.try_into().expect("four bytes"))
}

/// The error code of the next GOAWAY.
pub(super) async fn read_go_away<S: AsyncRead + Unpin>(stream: &mut S) -> u32 {
    loop {
        let frame = read_frame(stream).await;
        if frame.kind == GOAWAY {
            return u32_at(&frame.payload, 4);
        }
    }
}

/// Only the header of a frame. A gateway that decides from the length must
/// answer it, and unread payload could turn its GOAWAY into a connection reset.
pub(super) fn frame_head(kind: u8, flags: u8, length: usize) -> Vec<u8> {
    let mut frame = h2_frame(kind, flags, 1, &vec![0; length]);
    frame.truncate(9);
    frame
}

/// Opens an HTTP/2 connection on `stream` and returns the advertised frame size
/// once the connection has the window for [`UPLOAD_BYTES`]. SETTINGS enlarges
/// stream windows only; the connection window grows with a later WINDOW_UPDATE.
async fn open_h2<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> Option<u32> {
    let mut opening = H2_PREFACE.to_vec();
    opening.extend(h2_frame(SETTINGS, 0, 0, &[]));
    stream.write_all(&opening).await.expect("write preface");
    let mut settings = None;
    let mut window = 65_535;
    while settings.is_none() || window < UPLOAD_BYTES {
        let frame = read_frame(stream).await;
        match frame.kind {
            SETTINGS if frame.flags & ACK == 0 => settings = Some(frame.payload),
            WINDOW_UPDATE if frame.stream_id == 0 => window += u32_at(&frame.payload, 0) as usize,
            _ => {}
        }
    }
    let ack = h2_frame(SETTINGS, ACK, 0, &[]);
    stream.write_all(&ack).await.expect("acknowledge settings");
    settings
        .expect("the gateway's SETTINGS")
        .as_chunks::<6>()
        .0
        .iter()
        .find(|entry| u16::from_be_bytes([entry[0], entry[1]]) == SETTINGS_MAX_FRAME_SIZE)
        .map(|entry| u32_at(entry, 2))
}

/// The HPACK block of a request to the test route. `method` is the static table
/// entry for `:method: GET` (`0x82`) or `:method: POST` (`0x83`); `:path` and
/// `:authority` are literals that name their static table entry.
fn request_block(method: u8) -> Vec<u8> {
    let mut block = vec![method, 0x86, 0x04, 5];
    block.extend_from_slice(b"/slow");
    block.extend_from_slice(&[0x01, 9]);
    block.extend_from_slice(b"localhost");
    block
}

/// The first `length` bytes of a header field that announces a 16 MiB value.
fn unfinished_field(length: usize) -> Vec<u8> {
    let mut block = b"\x00\x01a\x7f\x80\x80\x80\x08".to_vec();
    block.resize(length, b'v');
    block
}

/// The body of the `200` response on stream 1.
async fn read_ok_response<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut status = None;
    let mut body = Vec::new();
    loop {
        let frame = read_frame(stream).await;
        assert!(
            frame.kind != GOAWAY && frame.kind != RST_STREAM,
            "the gateway refused the request: {:?}",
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
    body
}

async fn assert_accepts_a_large_data_frame<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) {
    assert_eq!(open_h2(stream).await, Some(131_072));

    let mut request = h2_frame(HEADERS, END_HEADERS, 1, &request_block(0x83));
    request.extend(h2_frame(DATA, END_STREAM, 1, &vec![b'x'; UPLOAD_BYTES]));
    stream.write_all(&request).await.expect("write the upload");
    stream.flush().await.expect("flush the upload");
    let body = read_ok_response(stream).await;
    assert_eq!(body, UPLOAD_BYTES.to_string().as_bytes());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_data_frame_above_16_kib_is_accepted_by_default() {
    let (backend_port, backend) = start_counting_backend().await;
    let harness = ProxyHarness::start(30, None, backend_port).await;

    let mut stream = harness.connect().await;
    assert_accepts_a_large_data_frame(&mut stream).await;

    drop(stream);
    harness.shutdown().await;
    backend.abort();
}

/// The TLS listener has its own HTTP/2 builder, which mesh inbound shares.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_data_frame_above_16_kib_is_accepted_over_tls_by_default() {
    let (backend_port, backend) = start_counting_backend().await;
    let (tls, ca_pem) = frontend_tls_pair();
    let harness = ProxyHarness::start(30, Some(tls), backend_port).await;

    let mut stream = tls_connect(harness.addr, &ca_pem, b"h2").await;
    assert_accepts_a_large_data_frame(&mut stream).await;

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
    let mut stream = harness.connect().await;
    let advertised = open_h2(&mut stream).await;
    // A peer may leave out a setting that has its initial value.
    assert_eq!(advertised.unwrap_or(16_384), 16_384);

    let mut request = h2_frame(HEADERS, END_HEADERS, 1, &request_block(0x83));
    request.extend(frame_head(DATA, 0, UPLOAD_BYTES));
    stream.write_all(&request).await.expect("write the request");
    assert_eq!(read_go_away(&mut stream).await, FRAME_SIZE_ERROR);

    drop(stream);
    harness.shutdown().await;
    backend.abort();
}

/// Clients may keep to 16 KiB frames whatever the gateway advertises. h2 used
/// to divide the header limit by the advertised size, so a 128 KiB size left
/// five CONTINUATION frames for a block that needs fifteen here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_header_block_near_a_raised_limit_is_accepted_in_16_kib_fragments() {
    let (backend_port, backend) = start_counting_backend().await;
    let harness = ProxyHarness::start_with_env(30, None, backend_port, |env| {
        env.max_header_size_bytes = 262_144;
    })
    .await;
    let mut stream = harness.connect().await;
    assert_eq!(open_h2(&mut stream).await, Some(131_072));

    let mut block = request_block(0x82);
    for field in 0..70 {
        // A literal field with a new name and a 3,600-byte value, whose length
        // is 127 plus 0x11 plus 27 times 128.
        block.extend_from_slice(format!("\0\x04x-{field:02}\x7f").as_bytes());
        block.extend_from_slice(&[0x80 | 0x11, 27]);
        block.resize(block.len() + 3_600, b'v');
    }
    let fragments: Vec<&[u8]> = block.chunks(16_384).collect();
    assert_eq!(fragments.len(), 16);
    let mut request = Vec::new();
    for (index, fragment) in fragments.iter().enumerate() {
        let (kind, mut flags) = match index {
            0 => (HEADERS, END_STREAM),
            _ => (CONTINUATION, 0),
        };
        if index + 1 == fragments.len() {
            flags |= END_HEADERS;
        }
        request.extend(h2_frame(kind, flags, 1, fragment));
    }
    stream.write_all(&request).await.expect("write the request");
    assert_eq!(read_ok_response(&mut stream).await, b"0");

    drop(stream);
    harness.shutdown().await;
    backend.abort();
}

/// At the default 32 KiB header limit one block may take 112 KiB, seven frames
/// of 16 KiB. The gateway must refuse a frame that would exceed that from its
/// head, and not hold its payload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unfinished_header_block_is_refused_at_the_bound() {
    let (backend_port, backend) = start_counting_backend().await;
    let harness = ProxyHarness::start(30, None, backend_port).await;

    let mut first_frame_exceeds_it = harness.connect().await;
    open_h2(&mut first_frame_exceeds_it).await;
    let headers = frame_head(HEADERS, 0, 131_072);
    let written = first_frame_exceeds_it.write_all(&headers).await;
    written.expect("write the HEADERS head");
    let code = read_go_away(&mut first_frame_exceeds_it).await;
    assert_eq!(code, ENHANCE_YOUR_CALM);

    let mut second_frame_exceeds_it = harness.connect().await;
    open_h2(&mut second_frame_exceeds_it).await;
    let mut headers = h2_frame(HEADERS, 0, 1, &unfinished_field(65_536));
    headers.extend(frame_head(CONTINUATION, 0, 65_536));
    let written = second_frame_exceeds_it.write_all(&headers).await;
    written.expect("write the unfinished block");
    let code = read_go_away(&mut second_frame_exceeds_it).await;
    assert_eq!(code, ENHANCE_YOUR_CALM);

    drop((first_frame_exceeds_it, second_frame_exceeds_it));
    harness.shutdown().await;
    backend.abort();
}
