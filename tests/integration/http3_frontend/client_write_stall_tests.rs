//! The downstream write-stall bound (`FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS`)
//! on client-facing HTTP/3 request streams, over a real QUIC connection.
//!
//! The client advertises a tiny per-stream receive window, so a response parks
//! in QUIC flow control as soon as the client stops reading while its
//! connection stays alive.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use ferrum_edge::http3::frontend_stream::H3FrontendConnection;
use ferrum_edge::proxy::client_write_stall::is_client_write_stall;
use h3::error::StreamError;
use h3::quic::SendStream;
use h3::server::RequestStream;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::scaffolding::backends::H3TlsConfig;
use crate::scaffolding::certs::TestCa;
use crate::scaffolding::clients::{bind_quinn_client_endpoint, bind_quinn_server_endpoint};

const STREAM_WINDOW: usize = 4 * 1024;
/// One response frame, several stream windows long.
const LARGE_BODY: usize = 12 * STREAM_WINDOW;
const SMALL_BODY: usize = 16;

/// How the gateway side of one response ended.
struct WriteOutcome {
    path: String,
    error: Option<StreamError>,
    elapsed: Duration,
}

struct Frontend {
    addr: SocketAddr,
    outcomes: mpsc::UnboundedReceiver<WriteOutcome>,
    client_tls: rustls::ClientConfig,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Frontend {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Frontend {
    /// Accepts connections through the production frontend transport.
    fn start(write_timeout_seconds: u64) -> Self {
        let _ = crate::ring_provider::provider().install_default();
        let ca = TestCa::new("h3-frontend-write-stall").expect("test CA");
        let (cert, key) = ca.valid().expect("leaf cert");
        let tls = H3TlsConfig::new(&cert, &key)
            .build_server_config()
            .expect("server TLS config");
        let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("QUIC TLS");
        let endpoint = bind_quinn_server_endpoint(
            quinn::ServerConfig::with_crypto(Arc::new(quic_tls)),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        )
        .expect("server endpoint");
        let addr = endpoint.local_addr().expect("server address");

        let (outcomes_tx, outcomes) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let Ok(connection) = incoming.await else {
                    continue;
                };
                tokio::spawn(serve_connection(
                    connection,
                    write_timeout_seconds,
                    outcomes_tx.clone(),
                ));
            }
        });

        let mut roots = rustls::RootCertStore::empty();
        for cert_der in
            CertificateDer::pem_slice_iter(ca.cert_pem.as_bytes()).filter_map(|c| c.ok())
        {
            roots.add(cert_der).expect("add CA cert");
        }
        let mut client_tls =
            rustls::ClientConfig::builder_with_provider(Arc::new(crate::ring_provider::provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_root_certificates(roots)
                .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];

        Self {
            addr,
            outcomes,
            client_tls,
            task,
        }
    }

    async fn outcome(&mut self) -> WriteOutcome {
        tokio::time::timeout(Duration::from_secs(15), self.outcomes.recv())
            .await
            .expect("the response writer never finished")
            .expect("the frontend task ended")
    }
}

async fn serve_connection(
    connection: quinn::Connection,
    write_timeout_seconds: u64,
    outcomes: mpsc::UnboundedSender<WriteOutcome>,
) {
    let Ok(mut h3) = h3::server::Connection::<_, Bytes>::new(H3FrontendConnection::new(
        connection,
        write_timeout_seconds,
    ))
    .await
    else {
        return;
    };
    while let Ok(Some(resolver)) = h3.accept().await {
        let outcomes = outcomes.clone();
        tokio::spawn(async move {
            let Ok((request, mut stream)) = resolver.resolve_request().await else {
                return;
            };
            let path = request.uri().path().to_string();
            let started = Instant::now();
            let result = match path.as_str() {
                "/small" => write_response(&mut stream, SMALL_BODY).await,
                // The full-duplex relays write through the split send half.
                "/split" => {
                    let (mut send, _recv) = stream.split();
                    write_response(&mut send, LARGE_BODY).await
                }
                _ => write_response(&mut stream, LARGE_BODY).await,
            };
            let _ = outcomes.send(WriteOutcome {
                path,
                error: result.err(),
                elapsed: started.elapsed(),
            });
        });
    }
}

async fn write_response<S>(
    stream: &mut RequestStream<S, Bytes>,
    body_len: usize,
) -> Result<(), StreamError>
where
    S: SendStream<Bytes>,
{
    let head = http::Response::builder()
        .status(200)
        .body(())
        .expect("response head");
    stream.send_response(head).await?;
    stream.send_data(Bytes::from(vec![b'x'; body_len])).await?;
    stream.finish().await
}

type ClientStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

/// One client connection whose request streams have a tiny receive window.
struct Client {
    send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    driver: tokio::task::JoinHandle<()>,
    _endpoint: quinn::Endpoint,
}

impl Drop for Client {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl Client {
    async fn connect(frontend: &Frontend) -> Self {
        let quic_tls =
            quinn::crypto::rustls::QuicClientConfig::try_from(frontend.client_tls.clone())
                .expect("QUIC TLS");
        let mut config = quinn::ClientConfig::new(Arc::new(quic_tls));
        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window((STREAM_WINDOW as u32).into());
        config.transport_config(Arc::new(transport));
        let mut endpoint = bind_quinn_client_endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .expect("client endpoint");
        endpoint.set_default_client_config(config);
        let connection = endpoint
            .connect(frontend.addr, "localhost")
            .expect("connect")
            .await
            .expect("handshake");
        let (mut driver, send_request) = h3::client::new(h3_quinn::Connection::new(connection))
            .await
            .expect("h3 client");
        let driver = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        Self {
            send_request,
            driver,
            _endpoint: endpoint,
        }
    }

    /// Sends one GET and reads the response head, but none of the body.
    async fn get(&mut self, path: &str) -> ClientStream {
        let request = http::Request::get(format!("https://localhost{path}"))
            .body(())
            .expect("request");
        let mut stream = self
            .send_request
            .send_request(request)
            .await
            .expect("send request");
        stream.finish().await.expect("finish request");
        let response = stream.recv_response().await.expect("response head");
        assert_eq!(response.status(), 200);
        stream
    }
}

/// Reads the body to its end, pausing for `pause` after every stream window.
async fn read_body(stream: &mut ClientStream, pause: Duration) -> Result<usize, StreamError> {
    let mut total = 0;
    let mut unpaused = 0;
    while let Some(chunk) = stream.recv_data().await? {
        total += chunk.remaining();
        unpaused += chunk.remaining();
        while unpaused >= STREAM_WINDOW {
            unpaused -= STREAM_WINDOW;
            tokio::time::sleep(pause).await;
        }
    }
    Ok(total)
}

async fn assert_stalled_response_is_reset(path: &str) {
    let mut frontend = Frontend::start(1);
    let mut client = Client::connect(&frontend).await;

    let mut stalled = client.get(path).await;
    let outcome = frontend.outcome().await;
    assert_eq!(outcome.path, path);
    let error = outcome
        .error
        .expect("a client that never reads must fail the response write");
    assert!(
        is_client_write_stall(&error),
        "the writer must see the typed stall, got {error}"
    );
    assert!(
        outcome.elapsed >= Duration::from_secs(1),
        "the bound fired before a whole window: {:?}",
        outcome.elapsed
    );

    // Truncated, so reset: a clean end would pass for a complete response.
    let error = read_body(&mut stalled, Duration::ZERO)
        .await
        .expect_err("the truncated response must not end cleanly");
    assert!(
        error.to_string().contains("H3_REQUEST_CANCELLED"),
        "unexpected reset: {error}"
    );

    // Only that stream ended. The connection still serves the client.
    let mut sibling = client.get("/small").await;
    assert_eq!(
        read_body(&mut sibling, Duration::ZERO)
            .await
            .expect("a sibling stream must be unaffected"),
        SMALL_BODY
    );
    let outcome = frontend.outcome().await;
    assert_eq!(outcome.path, "/small");
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
}

#[tokio::test]
async fn h3_response_the_client_stops_reading_is_reset() {
    assert_stalled_response_is_reset("/large").await;
}

#[tokio::test]
async fn h3_response_written_through_the_split_send_half_is_reset() {
    assert_stalled_response_is_reset("/split").await;
}

/// The whole body is one DATA frame that QUIC accepts a window at a time. It
/// takes longer than the bound in total, and never a whole bound without
/// progress.
#[tokio::test]
async fn h3_client_that_reads_slowly_gets_the_whole_response() {
    let mut frontend = Frontend::start(2);
    let mut client = Client::connect(&frontend).await;

    let mut stream = client.get("/large").await;
    let received = read_body(&mut stream, Duration::from_millis(300))
        .await
        .expect("a slow client that keeps reading must not be cut");
    assert_eq!(received, LARGE_BODY);

    let outcome = frontend.outcome().await;
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert!(
        outcome.elapsed > Duration::from_secs(2),
        "the write must outlast the bound for this test to mean anything: {:?}",
        outcome.elapsed
    );
}

#[tokio::test]
async fn h3_zero_leaves_a_stalled_response_waiting() {
    let mut frontend = Frontend::start(0);
    let mut client = Client::connect(&frontend).await;

    let mut stream = client.get("/large").await;
    tokio::time::timeout(Duration::from_secs(2), frontend.outcomes.recv())
        .await
        .map(|outcome| outcome.map(|outcome| outcome.error))
        .expect_err("a disabled bound must leave the write waiting on the client");

    assert_eq!(
        read_body(&mut stream, Duration::ZERO)
            .await
            .expect("the client may still read the response"),
        LARGE_BODY
    );
    let outcome = frontend.outcome().await;
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
}
