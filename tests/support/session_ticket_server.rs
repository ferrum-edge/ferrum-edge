//! A loopback TLS server that issues session tickets and reports, for every
//! connection it accepts, whether the client resumed a session.
//!
//! It checks clients that a library builds, whose TLS configuration the test
//! cannot reach. Each connection carries one exchange and is then closed, so a
//! client needs a new handshake for every request.

use std::sync::{Arc, Mutex};

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::HandshakeKind;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

/// What the server says on each connection.
#[derive(Clone)]
pub(crate) enum Exchange {
    /// Answer one HTTP/1.1 request with `200` and this body.
    Http {
        content_type: &'static str,
        body: String,
    },
    /// Accept PostgreSQL's TLS request, then refuse the login.
    PostgresRefusedLogin,
}

pub(crate) struct SessionTicketServer {
    port: u16,
    root: CertificateDer<'static>,
    root_pem: String,
    seen: Arc<Mutex<Seen>>,
    accept_loop: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct Seen {
    resumed: Vec<bool>,
    request_heads: Vec<String>,
}

impl SessionTicketServer {
    /// Listen on `127.0.0.1` with a certificate for that address, issued by a
    /// new root.
    pub(crate) async fn start(exchange: Exchange) -> Self {
        let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("root key");
        let mut root_params = CertificateParams::new(Vec::<String>::new()).expect("root params");
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        root_params
            .distinguished_name
            .push(DnType::CommonName, "session ticket server root");
        let root = root_params.self_signed(&root_key).expect("root cert");
        let issuer = Issuer::new(root_params, root_key);

        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("server key");
        let leaf = CertificateParams::new(vec!["127.0.0.1".to_string()])
            .expect("server params")
            .signed_by(&key, &issuer)
            .expect("server cert");
        let provider = Arc::new(crate::ring_provider::provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("server protocol versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .expect("server identity");
        let acceptor = TlsAcceptor::from(Arc::new(config));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("local address").port();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let accept_loop = tokio::spawn({
            let seen = Arc::clone(&seen);
            async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let (acceptor, exchange, seen) =
                        (acceptor.clone(), exchange.clone(), Arc::clone(&seen));
                    tokio::spawn(async move {
                        // A failed exchange shows up in the client's result.
                        let _ = serve(stream, acceptor, exchange, &seen).await;
                    });
                }
            }
        });
        Self {
            port,
            root: root.der().clone(),
            root_pem: root.pem(),
            seen,
            accept_loop,
        }
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn root(&self) -> CertificateDer<'static> {
        self.root.clone()
    }

    pub(crate) fn root_pem(&self) -> &str {
        &self.root_pem
    }

    /// For each connection so far, in order, whether its handshake resumed a
    /// session.
    pub(crate) fn resumed(&self) -> Vec<bool> {
        self.seen.lock().expect("server record").resumed.clone()
    }

    /// The request line and headers of every HTTP request so far.
    pub(crate) fn request_heads(&self) -> Vec<String> {
        self.seen
            .lock()
            .expect("server record")
            .request_heads
            .clone()
    }
}

impl Drop for SessionTicketServer {
    fn drop(&mut self) {
        self.accept_loop.abort();
    }
}

async fn serve(
    mut stream: TcpStream,
    acceptor: TlsAcceptor,
    exchange: Exchange,
    seen: &Mutex<Seen>,
) -> std::io::Result<()> {
    if matches!(exchange, Exchange::PostgresRefusedLogin) {
        // SSLRequest: a length and a request code.
        let mut ssl_request = [0_u8; 8];
        stream.read_exact(&mut ssl_request).await?;
        stream.write_all(b"S").await?;
    }
    let mut tls = acceptor.accept(stream).await?;
    let resumed = tls.get_ref().1.handshake_kind() == Some(HandshakeKind::Resumed);
    // Recorded before the answer, so the client's result implies the record.
    seen.lock().expect("server record").resumed.push(resumed);

    let answer = match exchange {
        Exchange::Http { content_type, body } => {
            let head = read_http_request(&mut tls).await?;
            seen.lock().expect("server record").request_heads.push(head);
            format!(
                "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n\
                 connection: close\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
        }
        Exchange::PostgresRefusedLogin => {
            let startup_length = tls.read_u32().await?;
            let mut startup = vec![0_u8; startup_length.saturating_sub(4) as usize];
            tls.read_exact(&mut startup).await?;
            let fields = b"SFATAL\0VFATAL\0C28P01\0Mlogin refused\0\0";
            let mut error = vec![b'E'];
            error.extend_from_slice(&(fields.len() as u32 + 4).to_be_bytes());
            error.extend_from_slice(fields);
            error
        }
    };
    tls.write_all(&answer).await?;
    tls.shutdown().await
}

/// Read one request with its body, and return its request line and headers.
async fn read_http_request(stream: &mut (impl AsyncReadExt + Unpin)) -> std::io::Result<String> {
    let mut received = Vec::new();
    let head_length = loop {
        if let Some(end) = received.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            break end + 4;
        }
        if stream.read_buf(&mut received).await? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
    };
    let head = String::from_utf8_lossy(&received[..head_length]).to_ascii_lowercase();
    let body_length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while received.len() < head_length + body_length {
        if stream.read_buf(&mut received).await? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
    }
    Ok(String::from_utf8_lossy(&received[..head_length]).into_owned())
}
