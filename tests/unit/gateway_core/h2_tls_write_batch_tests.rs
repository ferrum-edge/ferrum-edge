//! `tls::raise_http_write_buffer_limit`: one h2 flush leaves in whole TLS
//! writes, and a peer that stops reading still pins a bounded amount.
//!
//! h2 stages up to 64 KiB of frames and chains one more DATA frame behind
//! them. rustls takes 64 KiB per write by default, so the last few bytes of
//! such a flush used to leave as a tiny record in a `writev` of their own.

use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use ferrum_edge::tls::{HTTP_TLS_WRITE_BUFFER_LIMIT, raise_http_write_buffer_limit};
use rustls::pki_types::pem::PemObject;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio_rustls::{client, server};

use super::frontend_h2_admission_tests::frontend_tls_pair;
use super::shared_invariant_parity_tests::production_sources;

/// Worst record overhead rustls adds: header, explicit nonce, and tag on
/// TLS 1.2 AES-GCM.
const MAX_RECORD_OVERHEAD: usize = 5 + 8 + 16;
const RECORD_PAYLOAD: usize = 16 * 1024;

/// Transport that records the size of every accepted write and can refuse
/// writes like a socket whose send buffer is full.
struct CountingIo {
    inner: DuplexStream,
    writes: Arc<Mutex<Vec<usize>>>,
    blocked: Arc<AtomicBool>,
}

impl AsyncRead for CountingIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for CountingIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[IoSlice::new(buf)])
    }

    /// Takes every slice in one call, as `writev` on a socket with room does.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.blocked.load(Ordering::Relaxed) {
            return Poll::Pending;
        }
        let joined: Vec<u8> = bufs.iter().flat_map(|buf| buf.iter().copied()).collect();
        let accepted = std::task::ready!(Pin::new(&mut self.inner).poll_write(cx, &joined))?;
        assert_eq!(accepted, joined.len(), "the duplex must hold every write");
        self.writes.lock().unwrap().push(accepted);
        Poll::Ready(Ok(accepted))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct Pair {
    server: server::TlsStream<CountingIo>,
    client: client::TlsStream<DuplexStream>,
    writes: Arc<Mutex<Vec<usize>>>,
    blocked: Arc<AtomicBool>,
}

/// An established session whose server side goes through [`CountingIo`], with
/// the production write limit applied.
async fn tls_pair() -> Pair {
    let (server_config, ca_pem) = frontend_tls_pair();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from_pem_slice(ca_pem.as_bytes()).expect("CA PEM"))
        .expect("CA root");
    let mut client_config =
        rustls::ClientConfig::builder_with_provider(Arc::new(crate::ring_provider::provider()))
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
    client_config.alpn_protocols = vec![b"h2".to_vec()];

    let (server_io, client_io) = tokio::io::duplex(4 * 1024 * 1024);
    let writes = Arc::new(Mutex::new(Vec::new()));
    let blocked = Arc::new(AtomicBool::new(false));
    let counting = CountingIo {
        inner: server_io,
        writes: Arc::clone(&writes),
        blocked: Arc::clone(&blocked),
    };
    let (server, client) = tokio::join!(
        tokio_rustls::TlsAcceptor::from(server_config).accept(counting),
        tokio_rustls::TlsConnector::from(Arc::new(client_config))
            .connect("localhost".try_into().expect("server name"), client_io),
    );
    let mut server = server.expect("server handshake");
    raise_http_write_buffer_limit(server.get_mut().1);
    Pair {
        server,
        client: client.expect("client handshake"),
        writes,
        blocked,
    }
}

/// Serve one response made of `chunks` and return the size of every transport
/// write from the first that carries a whole record to the last that does.
async fn response_writes(peer_max_frame_size: u32, chunks: Vec<Bytes>) -> Vec<usize> {
    let expected: usize = chunks.iter().map(Bytes::len).sum();
    let Pair {
        server,
        client,
        writes,
        ..
    } = tls_pair().await;

    let recorded = Arc::clone(&writes);
    let serve = async move {
        let mut connection = h2::server::handshake(server).await.expect("h2 server");
        let (_request, mut respond) = connection
            .accept()
            .await
            .expect("one request")
            .expect("valid request");
        // The SETTINGS exchange is over for the writes that matter: only the
        // response is queued after this point.
        poll_fn(|cx| {
            let _ = connection.poll_accept(cx);
            Poll::Ready(())
        })
        .await;
        recorded.lock().unwrap().clear();
        let mut body = respond
            .send_response(http::Response::new(()), false)
            .expect("response head");
        let last = chunks.len() - 1;
        for (index, chunk) in chunks.into_iter().enumerate() {
            body.send_data(chunk, index == last).expect("queue body");
        }
        while let Some(Ok(_)) = connection.accept().await {}
    };
    let fetch = async move {
        let (mut send_request, connection) = h2::client::Builder::new()
            .initial_window_size(8 * 1024 * 1024)
            .initial_connection_window_size(8 * 1024 * 1024)
            .max_frame_size(peer_max_frame_size)
            .handshake::<_, Bytes>(client)
            .await
            .expect("h2 client");
        let driver = tokio::spawn(connection);
        let request = http::Request::get("https://localhost/").body(());
        let request = request.expect("request");
        let (response, _) = send_request.send_request(request, true).expect("request");
        let mut body = response.await.expect("response").into_body();
        let mut received = 0;
        while let Some(chunk) = body.data().await {
            let chunk = chunk.expect("body");
            received += chunk.len();
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        drop((send_request, body));
        let _ = driver.await;
        received
    };
    let ((), received) = tokio::join!(serve, fetch);
    assert_eq!(received, expected, "the whole body must arrive");
    let writes = writes.lock().unwrap().clone();
    let first = writes.iter().position(|n| *n > RECORD_PAYLOAD);
    let last = writes.iter().rposition(|n| *n > RECORD_PAYLOAD);
    writes[first.expect("body writes")..=last.expect("body writes")].to_vec()
}

/// Peer with the default 16 KiB frame size: every flush is four DATA frames,
/// 65,572 bytes. At rustls's default limit each one took two writes, the
/// second carrying 36 bytes.
#[tokio::test]
async fn four_coalesced_h2_frames_leave_in_one_tls_write() {
    let frames = 16;
    let body = Bytes::from(vec![7u8; frames * RECORD_PAYLOAD]);
    let writes = response_writes(16_384, vec![body]).await;
    assert_eq!(
        writes.len(),
        frames / 4,
        "one write per four DATA frames: {writes:?}"
    );
    assert!(
        writes.iter().all(|n| *n > 4 * RECORD_PAYLOAD),
        "every flush leaves whole: {writes:?}"
    );
}

/// Peer that accepts large frames: a 128 KiB chunk is one 131,081-byte frame,
/// which used to take three writes, the third carrying 9 bytes. 128 KiB would
/// be a wrong limit here for the same reason.
#[tokio::test]
async fn a_large_h2_frame_leaves_no_tiny_tls_write() {
    let chunk = Bytes::from(vec![7u8; 128 * 1024]);
    let writes = response_writes(1024 * 1024, vec![chunk.clone(), chunk.clone(), chunk]).await;
    assert_eq!(
        writes.len(),
        2 * 3,
        "two writes per 128 KiB frame: {writes:?}"
    );
    assert!(
        writes.iter().all(|n| *n > 2 * RECORD_PAYLOAD),
        "no frame leaves a tiny tail: {writes:?}"
    );
}

/// A peer that stops reading pins at most the limit plus record overhead,
/// however much the connection still has to send and however it is cut.
#[tokio::test]
async fn a_blocked_peer_pins_at_most_the_write_limit() {
    for write_size in [100, RECORD_PAYLOAD + 9, 1024 * 1024] {
        let Pair {
            mut server,
            client: _client,
            blocked,
            ..
        } = tls_pair().await;
        blocked.store(true, Ordering::Relaxed);

        let payload = vec![7u8; write_size];
        let mut accepted = 0;
        loop {
            let polled = poll_fn(|cx| {
                Poll::Ready(
                    Pin::new(&mut server).poll_write_vectored(cx, &[IoSlice::new(&payload)]),
                )
            })
            .await;
            match polled {
                Poll::Ready(result) => accepted += result.expect("buffered write"),
                Poll::Pending => break,
            }
            assert!(
                accepted <= HTTP_TLS_WRITE_BUFFER_LIMIT,
                "{write_size}: accepted {accepted} bytes from a blocked connection"
            );
        }

        let held = server
            .get_mut()
            .1
            .process_new_packets()
            .expect("healthy session")
            .tls_bytes_to_write();
        let records = HTTP_TLS_WRITE_BUFFER_LIMIT.div_ceil(RECORD_PAYLOAD) + 1;
        assert!(
            held <= HTTP_TLS_WRITE_BUFFER_LIMIT + records * MAX_RECORD_OVERHEAD,
            "{write_size}: a blocked connection holds {held} ciphertext bytes"
        );
        assert!(
            held >= HTTP_TLS_WRITE_BUFFER_LIMIT,
            "{write_size}: the raised limit must be in effect, held {held}"
        );
    }
}

/// Every session hyper or h2 writes HTTP into on the request path carries the
/// raised limit; `tcp_proxy.rs` relays raw bytes and keeps the default.
#[test]
fn every_http_tls_session_in_the_proxy_raises_the_write_limit() {
    let mut sites = Vec::new();
    for (path, text) in production_sources() {
        if !path.starts_with("src/proxy/") || path.ends_with("_tests.rs") {
            continue;
        }
        let flat: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let sessions = flat.matches("connector.connect(server_name,").count()
            + flat.matches("tls::accept_with_optional_").count();
        if sessions == 0 {
            continue;
        }
        let raised = flat.matches("tls::raise_http_write_buffer_limit(").count();
        let expected = if path == "src/proxy/tcp_proxy.rs" {
            0
        } else {
            sessions
        };
        assert_eq!(
            raised, expected,
            "{path}: {sessions} TLS sessions, {raised} raise the write limit"
        );
        sites.push((path, raised));
    }
    assert_eq!(
        sites
            .iter()
            .map(|(path, raised)| (path.as_str(), *raised))
            .collect::<Vec<_>>(),
        [
            ("src/proxy/grpc_proxy.rs", 1),
            ("src/proxy/hbone_pool.rs", 1),
            ("src/proxy/http2_pool.rs", 2),
            ("src/proxy/mesh_mtls_pool.rs", 1),
            ("src/proxy/mod.rs", 1),
            ("src/proxy/tcp_proxy.rs", 0),
        ],
    );
}
