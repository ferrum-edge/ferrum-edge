//! The copy buffer of the raw WebSocket tunnel, seen from the size of the
//! writes a client receives.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use ferrum_edge::_test_support::{
    make_ws_session_meta, run_websocket_tunnel_for_test,
    websocket_tunnel_is_tls_on_both_sides_for_test,
};
use ferrum_edge::adaptive_buffer::AdaptiveBufferTracker;
use ferrum_edge::config::types::BackendScheme;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::Role;

/// A client that has nothing more to send and takes everything at once.
#[derive(Default)]
struct RecordingClient {
    largest_write: Arc<AtomicUsize>,
}

impl AsyncRead for RecordingClient {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for RecordingClient {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.largest_write.fetch_max(buf.len(), Ordering::SeqCst);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

async fn largest_write_of_a_bulk_tunnel(tls_on_both_sides: bool) -> usize {
    const SENT: usize = 1024 * 1024;
    let adaptive_buffer =
        AdaptiveBufferTracker::new(true, false, 300, 8 * 1024, 256 * 1024, 64 * 1024, 6000);
    adaptive_buffer.record_connection("ferrum", "bulk", 10 * SENT as u64);

    let (backend, mut backend_peer) = tokio::io::duplex(SENT);
    backend_peer.write_all(&vec![0; SENT]).await.unwrap();
    backend_peer.shutdown().await.unwrap();
    let backend = WebSocketStream::from_raw_socket(backend, Role::Client, None).await;

    let mut session_meta = make_ws_session_meta(
        "ferrum".to_string(),
        None,
        "10.0.0.7".to_string(),
        "backend:9000".to_string(),
        8443,
        None,
        ferrum_edge::plugins::MetadataMap::default(),
        ferrum_edge::time_compat::UtcTimestamp::now(),
    );
    session_meta.tls_on_both_sides = tls_on_both_sides;
    let client = RecordingClient::default();
    let largest_write = Arc::clone(&client.largest_write);
    tokio::time::timeout(
        Duration::from_secs(30),
        run_websocket_tunnel_for_test(client, backend, "bulk", session_meta, &adaptive_buffer),
    )
    .await
    .expect("the tunnel ends with its backend")
    .unwrap();
    largest_write.load(Ordering::SeqCst)
}

#[tokio::test]
async fn a_bulk_tunnel_uses_large_buffers_unless_both_sides_are_tls() {
    assert_eq!(largest_write_of_a_bulk_tunnel(false).await, 256 * 1024);
    assert_eq!(largest_write_of_a_bulk_tunnel(true).await, 64 * 1024);
}

#[test]
fn only_an_http1_client_and_backend_that_both_use_tls_count_as_tls_on_both_sides() {
    let both = websocket_tunnel_is_tls_on_both_sides_for_test;
    assert!(both(true, false, Some(BackendScheme::Https)));
    // A plaintext side.
    assert!(!both(true, false, Some(BackendScheme::Http)));
    assert!(!both(false, false, Some(BackendScheme::Https)));
    assert!(!both(false, false, Some(BackendScheme::Http)));
    assert!(!both(true, false, None));
    // An HTTP/2 client's tunnel does not write into the TLS stream.
    assert!(!both(true, true, Some(BackendScheme::Https)));
}
