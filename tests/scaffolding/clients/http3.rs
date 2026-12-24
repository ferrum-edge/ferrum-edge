//! HTTP/3 client tailored for scripted-backend tests.
//!
//! Wraps `quinn` + `h3` with a TLS-verify-off knob and buffered response
//! capture. Mirrors [`super::http1::Http1Client`] for the H3 frontend path
//! so tests can fire requests at the gateway's QUIC listener without
//! hand-rolling the QUIC + H3 handshake each time.

use crate::scaffolding::port_registry::TestSocket;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use http::{HeaderMap, Method, Request, StatusCode};
use quinn::{ClientConfig, Endpoint};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::task::JoinHandle;

/// Bind a provider-neutral Quinn client endpoint.
///
/// Quinn's `Endpoint::client` convenience constructor is not exposed by its
/// `rustls-aws-lc-rs-fips` feature, even though `EndpointConfig::default()` is.
/// Use the same explicit constructor as the production HTTP/3 path so this
/// scaffolding compiles under both Ferrum crypto profiles.
pub fn bind_quinn_client_endpoint(addr: SocketAddr) -> std::io::Result<Endpoint> {
    let socket = std::net::UdpSocket::bind_test(addr)?;
    socket.set_nonblocking(true)?;
    let runtime = quinn::default_runtime()
        .ok_or_else(|| std::io::Error::other("quinn requires a Tokio runtime"))?;
    Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime)
}

/// Bind a provider-neutral Quinn server endpoint for integration fixtures.
pub fn bind_quinn_server_endpoint(
    config: quinn::ServerConfig,
    addr: SocketAddr,
) -> std::io::Result<Endpoint> {
    let socket = std::net::UdpSocket::bind_test(addr)?;
    socket.set_nonblocking(true)?;
    let runtime = quinn::default_runtime()
        .ok_or_else(|| std::io::Error::other("quinn requires a Tokio runtime"))?;
    Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(config),
        socket,
        runtime,
    )
}

/// An H3 client that skips TLS verification. Symmetric with Phase 1's
/// [`Http1Client::insecure`].
pub struct Http3Client {
    endpoint: Endpoint,
    max_field_section_size: Option<u64>,
}

impl Http3Client {
    /// Build a client that accepts any TLS certificate.
    pub fn insecure() -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let provider = crate::ring_provider::provider();
        let verifier = Arc::new(DangerousAcceptAnyServer);
        let client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        Self::from_rustls(client_tls, None)
    }

    /// Build an insecure client with an explicit per-stream receive window.
    ///
    /// Slow-client tests use this to create deterministic QUIC backpressure
    /// without relying on Quinn's substantially larger default window.
    pub fn insecure_with_stream_receive_window(
        stream_receive_window: u32,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let provider = crate::ring_provider::provider();
        let verifier = Arc::new(DangerousAcceptAnyServer);
        let client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        Self::from_rustls(client_tls, Some(stream_receive_window))
    }

    /// Build a client that accepts any TLS certificate **and** presents the
    /// given client certificate chain, for frontend H3 mTLS coverage.
    ///
    /// `cert_chain_pem` / `key_pem` are PEM blobs; the leaf must come first.
    pub fn insecure_with_client_auth(
        cert_chain_pem: &str,
        key_pem: &str,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(cert_chain_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()?;
        if certs.is_empty() {
            return Err("client certificate chain is empty".into());
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())?;
        let provider = crate::ring_provider::provider();
        let verifier = Arc::new(DangerousAcceptAnyServer);
        let client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(certs, key)?;
        Self::from_rustls(client_tls, None)
    }

    fn from_rustls(
        mut client_tls: rustls::ClientConfig,
        stream_receive_window: Option<u32>,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_config = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls)
            .map_err(|e| format!("QuicClientConfig build failed: {e}"))?;
        let mut client_config = ClientConfig::new(Arc::new(quic_config));
        if let Some(window) = stream_receive_window {
            let mut transport = quinn::TransportConfig::default();
            transport.stream_receive_window(quinn::VarInt::from_u32(window));
            // Leave enough connection-level credit for the response stream
            // plus H3 control/QPACK streams while the response itself stalls.
            transport.receive_window(quinn::VarInt::from_u32(
                window.saturating_mul(64).max(1_048_576),
            ));
            client_config.transport_config(Arc::new(transport));
        }

        // Bind ephemeral local UDP. quinn picks an IPv4 endpoint by default
        // which matches the gateway's IPv4 bind in test mode.
        let mut endpoint = bind_quinn_client_endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        endpoint.set_default_client_config(client_config);
        Ok(Self {
            endpoint,
            max_field_section_size: None,
        })
    }

    /// Advertise `limit` as this client's `SETTINGS_MAX_FIELD_SECTION_SIZE` on
    /// the streams [`Self::open_grpc_stream`] and its siblings open, so a peer
    /// must refuse to send a larger response header or trailer section.
    pub fn with_max_field_section_size(mut self, limit: u64) -> Self {
        self.max_field_section_size = Some(limit);
        self
    }

    /// Close every QUIC connection owned by this client.
    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"test-client-cancel");
    }

    /// Open a multiplexed HTTP/3 session that can issue several request streams
    /// on one QUIC connection. Destination-admission tests use this to cancel a
    /// single stream and then send a follow-up on the same connection.
    pub async fn connect(
        &self,
        url: &str,
    ) -> Result<Http3Connection, Box<dyn std::error::Error + Send + Sync>> {
        let parsed: http::Uri = url.parse()?;
        let host = parsed.host().ok_or("missing host in url")?.to_string();
        let port = parsed.port_u16().unwrap_or(443);
        let addr = resolve_loopback(&host, port)?;
        let server_name = parsed.host().unwrap_or("localhost").to_string();
        let conn = tokio::time::timeout(
            Duration::from_secs(15),
            self.endpoint.connect(addr, &server_name)?,
        )
        .await
        .map_err(|_| "QUIC handshake timed out")??;
        let h3_conn = h3_quinn::Connection::new(conn);
        let (mut driver, send_request) = h3::client::new(h3_conn)
            .await
            .map_err(|e| format!("h3 new: {e}"))?;
        let driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        Ok(Http3Connection {
            send_request,
            driver_task,
        })
    }

    /// Fire a single `GET <url>` via QUIC. `url` must be `https://host:port/path`.
    /// Returns the buffered response.
    pub async fn get(
        &self,
        url: &str,
    ) -> Result<Http3Response, Box<dyn std::error::Error + Send + Sync>> {
        self.get_with_options(url, GetOptions::default()).await
    }

    /// Fire a single request with caller-controlled method/header overrides.
    /// Used by protocol validation tests that need to force non-default
    /// request shapes without hand-rolling the QUIC/H3 handshake.
    /// Fire a single request with caller-controlled header overrides. Used by
    /// host-header tests that need to force "only `:authority`" or
    /// "explicit Host that contradicts `:authority`" wire shapes.
    pub async fn get_with_options(
        &self,
        url: &str,
        options: GetOptions,
    ) -> Result<Http3Response, Box<dyn std::error::Error + Send + Sync>> {
        self.request_with_body(url, options, Bytes::new()).await
    }

    /// Fire a single `POST <url>` via QUIC with DATA bytes and no explicit
    /// `Content-Length`. This exercises H3 streaming request-body paths.
    pub async fn post_bytes(
        &self,
        url: &str,
        body: impl Into<Bytes>,
    ) -> Result<Http3Response, Box<dyn std::error::Error + Send + Sync>> {
        let options = GetOptions::default().method(http::Method::POST);
        self.request_with_body(url, options, body.into()).await
    }

    async fn request_with_body(
        &self,
        url: &str,
        options: GetOptions,
        body: Bytes,
    ) -> Result<Http3Response, Box<dyn std::error::Error + Send + Sync>> {
        let parsed: http::Uri = url.parse()?;
        let host = parsed.host().ok_or("missing host in url")?.to_string();
        let port = parsed.port_u16().unwrap_or(443);
        let addr = resolve_loopback(&host, port)?;

        let server_name = match parsed.host() {
            Some(h) => h.to_string(),
            None => "localhost".to_string(),
        };
        // Timeout the whole request so a hung backend doesn't wedge the test.
        let conn = tokio::time::timeout(
            Duration::from_secs(15),
            self.endpoint.connect(addr, &server_name)?,
        )
        .await
        .map_err(|_| "QUIC handshake timed out")??;
        let h3_conn = h3_quinn::Connection::new(conn);
        let (mut driver, mut send_request) = h3::client::new(h3_conn)
            .await
            .map_err(|e| format!("h3 new: {e}"))?;
        let driver_task = tokio::spawn(async move {
            // The driver must be polled to make progress; ignore its final
            // result since we don't need the connection-level error for
            // client-side assertions.
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let mut req_builder = Request::builder().method(options.method.clone()).uri(url);
        match &options.host_header {
            HostHeader::Auto => {
                // Mirror what production H3 clients (curl, Chromium, Firefox)
                // typically send — only `:authority`, no explicit Host. The
                // gateway must synthesize Host from `:authority` for the
                // forwarded request.
            }
            HostHeader::Explicit(value) => {
                req_builder = req_builder.header(http::header::HOST, value.as_bytes());
            }
            HostHeader::SameAsAuthority => {
                let host_header = format!("{host}:{port}");
                req_builder = req_builder.header(http::header::HOST, host_header);
            }
        }
        for (name, value) in &options.headers {
            req_builder = req_builder.header(name.as_str(), value.as_bytes());
        }
        let req = req_builder
            .body(())
            .map_err(|e| format!("build request: {e}"))?;
        let mut stream =
            tokio::time::timeout(Duration::from_secs(15), send_request.send_request(req))
                .await
                .map_err(|_| "send_request timed out")?
                .map_err(|e| format!("send_request: {e}"))?;
        if !body.is_empty() {
            tokio::time::timeout(Duration::from_secs(15), stream.send_data(body))
                .await
                .map_err(|_| "send request body timed out")?
                .map_err(|e| format!("send request body: {e}"))?;
        }
        if !options.body.is_empty() {
            stream
                .send_data(options.body.clone())
                .await
                .map_err(|e| format!("send request body: {e}"))?;
        }
        stream
            .finish()
            .await
            .map_err(|e| format!("finish request body: {e}"))?;

        let resp = tokio::time::timeout(Duration::from_secs(15), stream.recv_response())
            .await
            .map_err(|_| "recv_response timed out")?
            .map_err(|e| format!("recv_response: {e}"))?;
        let status = resp.status();
        let headers = resp.headers().clone();

        let mut body_bytes = Vec::new();
        let mut body_error = None;
        loop {
            match tokio::time::timeout(Duration::from_secs(15), stream.recv_data()).await {
                Ok(Ok(Some(mut chunk))) => {
                    while chunk.has_remaining() {
                        let take = chunk.chunk().to_vec();
                        body_bytes.extend_from_slice(&take);
                        chunk.advance(take.len());
                    }
                }
                Ok(Ok(None)) => break,
                Ok(Err(error)) => {
                    body_error = Some(error.to_string());
                    break;
                }
                Err(_) => {
                    body_error = Some("response body read timed out".to_string());
                    break;
                }
            }
        }

        // Capture any terminal trailers (e.g. gRPC `grpc-status` / `grpc-message`)
        // so trailer-preservation tests can assert on them; draining also
        // advances the stream to a clean shutdown.
        let trailers = tokio::time::timeout(Duration::from_secs(15), stream.recv_trailers())
            .await
            .ok()
            .and_then(|r| r.ok())
            .flatten();
        drop(send_request);
        driver_task.abort();

        Ok(Http3Response {
            status,
            headers,
            body_bytes: Bytes::from(body_bytes),
            trailers,
            body_error,
        })
    }

    /// Send an HTTP/3 Extended CONNECT request with a caller-selected
    /// `:protocol` value and buffer the regular response body. This is for
    /// negative protocol tests such as unsupported CONNECT-UDP rejection; use
    /// [`Self::websocket`] for successful RFC 9220 WebSocket sessions.
    pub async fn extended_connect(
        &self,
        url: &str,
        protocol: h3::ext::Protocol,
    ) -> Result<Http3Response, Box<dyn std::error::Error + Send + Sync>> {
        let parsed: http::Uri = url.parse()?;
        let host = parsed.host().ok_or("missing host in url")?.to_string();
        let port = parsed.port_u16().unwrap_or(443);
        let addr = resolve_loopback(&host, port)?;

        let server_name = parsed.host().unwrap_or("localhost").to_string();
        let conn = tokio::time::timeout(
            Duration::from_secs(15),
            self.endpoint.connect(addr, &server_name)?,
        )
        .await
        .map_err(|_| "QUIC handshake timed out")??;
        let h3_conn = h3_quinn::Connection::new(conn);
        let (mut driver, mut send_request) = h3::client::new(h3_conn)
            .await
            .map_err(|e| format!("h3 new: {e}"))?;
        let driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let mut req = Request::builder()
            .method(http::Method::CONNECT)
            .version(http::Version::HTTP_3)
            .uri(url)
            .body(())
            .map_err(|e| format!("build request: {e}"))?;
        req.extensions_mut().insert(protocol);

        let mut stream =
            tokio::time::timeout(Duration::from_secs(15), send_request.send_request(req))
                .await
                .map_err(|_| "send_request timed out")?
                .map_err(|e| format!("send_request: {e}"))?;

        let resp = tokio::time::timeout(Duration::from_secs(15), stream.recv_response())
            .await
            .map_err(|_| "recv_response timed out")?
            .map_err(|e| format!("recv_response: {e}"))?;
        let status = resp.status();
        let headers = resp.headers().clone();

        let mut body_bytes = Vec::new();
        let mut body_error = None;
        loop {
            match tokio::time::timeout(Duration::from_secs(15), stream.recv_data()).await {
                Ok(Ok(Some(mut chunk))) => {
                    while chunk.has_remaining() {
                        let take = chunk.chunk().to_vec();
                        body_bytes.extend_from_slice(&take);
                        chunk.advance(take.len());
                    }
                }
                Ok(Ok(None)) => break,
                Ok(Err(error)) => {
                    body_error = Some(error.to_string());
                    break;
                }
                Err(_) => {
                    body_error = Some("response body read timed out".to_string());
                    break;
                }
            }
        }

        drop(send_request);
        driver_task.abort();

        Ok(Http3Response {
            status,
            headers,
            body_bytes: Bytes::from(body_bytes),
            trailers: None,
            body_error,
        })
    }

    /// Open an H3 gRPC request stream (POST, `content-type: application/grpc`)
    /// WITHOUT sending the request body or END_STREAM. The caller drives
    /// [`Http3GrpcStream::send_message`] / `finish` / `recv_response` /
    /// `recv_body_and_trailers` to exercise client-streaming and bidirectional
    /// gRPC over the HTTP/3 frontend — in particular, to send a request message
    /// and receive the server's response BEFORE half-closing the request.
    pub async fn open_grpc_stream(
        &self,
        url: &str,
    ) -> Result<Http3GrpcStream, Box<dyn std::error::Error + Send + Sync>> {
        self.open_grpc_stream_with_content_type(url, "application/grpc", &[])
            .await
    }

    /// [`Self::open_grpc_stream`] with extra request metadata. Needed to drive
    /// client-supplied gRPC call metadata over the H3 frontend — in particular
    /// `grpc-timeout`, whose propagation onto the selected backend transport is
    /// otherwise unobservable from a client.
    pub async fn open_grpc_stream_with_headers(
        &self,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<Http3GrpcStream, Box<dyn std::error::Error + Send + Sync>> {
        self.open_grpc_stream_with_content_type(url, "application/grpc", headers)
            .await
    }

    /// Open an H3 gRPC-Web request stream whose response can be consumed one
    /// DATA chunk at a time. Functional cadence/cancellation tests use this
    /// instead of the ordinary buffered [`Self::get_with_options`] helper.
    pub async fn open_grpc_web_stream(
        &self,
        url: &str,
        content_type: &str,
    ) -> Result<Http3GrpcStream, Box<dyn std::error::Error + Send + Sync>> {
        self.open_grpc_stream_with_content_type(url, content_type, &[])
            .await
    }

    /// Open a client-driven HTTP/3 POST stream with an arbitrary content type
    /// and request metadata, leaving both directions open.
    ///
    /// Needed by the authorization-lifetime suite: a gRPC-Web stream and a plain
    /// streaming upload must both carry the credential that admitted them, and
    /// the plain upload must keep sending DATA past the credential deadline
    /// without ever half-closing.
    pub async fn open_request_stream_with_content_type(
        &self,
        url: &str,
        content_type: &str,
        headers: &[(&str, &str)],
    ) -> Result<Http3GrpcStream, Box<dyn std::error::Error + Send + Sync>> {
        self.open_grpc_stream_with_content_type(url, content_type, headers)
            .await
    }

    async fn open_grpc_stream_with_content_type(
        &self,
        url: &str,
        content_type: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<Http3GrpcStream, Box<dyn std::error::Error + Send + Sync>> {
        let parsed: http::Uri = url.parse()?;
        let host = parsed.host().ok_or("missing host in url")?.to_string();
        let port = parsed.port_u16().unwrap_or(443);
        let addr = resolve_loopback(&host, port)?;
        let server_name = parsed.host().unwrap_or("localhost").to_string();
        let conn = tokio::time::timeout(
            Duration::from_secs(15),
            self.endpoint.connect(addr, &server_name)?,
        )
        .await
        .map_err(|_| "QUIC handshake timed out")??;
        let connection = conn.clone();
        let h3_conn = h3_quinn::Connection::new(conn);
        let mut h3_builder = h3::client::builder();
        if let Some(limit) = self.max_field_section_size {
            h3_builder.max_field_section_size(limit);
        }
        let (mut driver, mut send_request) = h3_builder
            .build::<_, _, Bytes>(h3_conn)
            .await
            .map_err(|e| format!("h3 new: {e}"))?;
        let driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        // The gateway synthesizes `te: trailers` toward the backend itself, so
        // the client only needs the selected native/gRPC-Web content type.
        let mut builder = Request::builder()
            .method(http::Method::POST)
            .uri(url)
            .header(http::header::CONTENT_TYPE, content_type);
        for (name, value) in extra_headers {
            builder = builder.header(*name, value.as_bytes());
        }
        let req = builder
            .body(())
            .map_err(|e| format!("build request: {e}"))?;
        let stream = tokio::time::timeout(Duration::from_secs(15), send_request.send_request(req))
            .await
            .map_err(|_| "send_request timed out")?
            .map_err(|e| format!("send_request: {e}"))?;
        Ok(Http3GrpcStream {
            stream,
            _send_request: send_request,
            connection,
            driver_task,
        })
    }

    /// Open a plain HTTP/3 request stream and return it before response body
    /// drain. Used by slow-client / disconnect latency tests that must hold
    /// QUIC flow-control credit instead of buffering the full body eagerly.
    pub async fn open_response_stream(
        &self,
        url: &str,
        options: GetOptions,
    ) -> Result<Http3ResponseStream, Box<dyn std::error::Error + Send + Sync>> {
        let parsed: http::Uri = url.parse()?;
        let host = parsed.host().ok_or("missing host in url")?.to_string();
        let port = parsed.port_u16().unwrap_or(443);
        let addr = resolve_loopback(&host, port)?;
        let server_name = parsed.host().unwrap_or("localhost").to_string();
        let conn = tokio::time::timeout(
            Duration::from_secs(15),
            self.endpoint.connect(addr, &server_name)?,
        )
        .await
        .map_err(|_| "QUIC handshake timed out")??;
        let h3_conn = h3_quinn::Connection::new(conn);
        let (mut driver, mut send_request) = h3::client::new(h3_conn)
            .await
            .map_err(|e| format!("h3 new: {e}"))?;
        let driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let mut req_builder = Request::builder().method(options.method.clone()).uri(url);
        match &options.host_header {
            HostHeader::Auto => {}
            HostHeader::Explicit(value) => {
                req_builder = req_builder.header(http::header::HOST, value.as_bytes());
            }
            HostHeader::SameAsAuthority => {
                let host_header = format!("{host}:{port}");
                req_builder = req_builder.header(http::header::HOST, host_header);
            }
        }
        for (name, value) in &options.headers {
            req_builder = req_builder.header(name.as_str(), value.as_bytes());
        }
        let req = req_builder
            .body(())
            .map_err(|e| format!("build request: {e}"))?;
        let mut stream =
            tokio::time::timeout(Duration::from_secs(15), send_request.send_request(req))
                .await
                .map_err(|_| "send_request timed out")?
                .map_err(|e| format!("send_request: {e}"))?;
        if !options.body.is_empty() {
            stream
                .send_data(options.body.clone())
                .await
                .map_err(|e| format!("send request body: {e}"))?;
        }
        stream
            .finish()
            .await
            .map_err(|e| format!("finish request body: {e}"))?;
        Ok(Http3ResponseStream {
            stream,
            _send_request: send_request,
            driver_task,
        })
    }

    /// Open an RFC 9220 WebSocket-over-HTTP/3 Extended CONNECT stream.
    ///
    /// The returned stream works with raw WebSocket frames in HTTP/3 DATA
    /// frames. Test helpers below mask client frames per RFC 6455 §5.1, which
    /// RFC 9220 / RFC 8441 Extended CONNECT leave in force; `send_unmasked_*`
    /// builds the non-compliant shape the refusal tests need.
    pub async fn websocket(
        &self,
        url: &str,
        options: WebSocketOptions,
    ) -> Result<Http3WebSocket, Box<dyn std::error::Error + Send + Sync>> {
        let parsed: http::Uri = url.parse()?;
        let host = parsed.host().ok_or("missing host in url")?.to_string();
        let port = parsed.port_u16().unwrap_or(443);
        let addr = resolve_loopback(&host, port)?;

        let server_name = parsed.host().unwrap_or("localhost").to_string();
        let conn = tokio::time::timeout(
            Duration::from_secs(15),
            self.endpoint.connect(addr, &server_name)?,
        )
        .await
        .map_err(|_| "QUIC handshake timed out")??;
        let h3_conn = h3_quinn::Connection::new(conn);
        let (mut driver, mut send_request) = h3::client::new(h3_conn)
            .await
            .map_err(|e| format!("h3 new: {e}"))?;
        let driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let mut req_builder = Request::builder()
            .method(http::Method::CONNECT)
            .version(http::Version::HTTP_3)
            .uri(url)
            .header("sec-websocket-version", "13")
            .header("user-agent", "ferrum-test-h3-ws/1.0");
        if !options.subprotocols.is_empty() {
            req_builder =
                req_builder.header("sec-websocket-protocol", options.subprotocols.join(", "));
        }
        for (name, value) in &options.headers {
            req_builder = req_builder.header(name.as_str(), value.as_bytes());
        }

        let mut req = req_builder
            .body(())
            .map_err(|e| format!("build request: {e}"))?;
        req.extensions_mut().insert(h3::ext::Protocol::WEBSOCKET);

        let mut stream =
            tokio::time::timeout(Duration::from_secs(15), send_request.send_request(req))
                .await
                .map_err(|_| "send_request timed out")?
                .map_err(|e| format!("send_request: {e}"))?;

        let resp = tokio::time::timeout(Duration::from_secs(15), stream.recv_response())
            .await
            .map_err(|_| "recv_response timed out")?
            .map_err(|e| format!("recv_response: {e}"))?;
        let status = resp.status();
        let headers = resp.headers().clone();

        Ok(Http3WebSocket {
            stream,
            _send_request: send_request,
            driver_task: Some(driver_task),
            read_buf: Vec::new(),
            mask_counter: 0,
            status,
            headers,
        })
    }

    /// Open an RFC 9298 CONNECT-UDP tunnel. `url` must already be the URI
    /// Template expansion (`…/udp/{target_host}/{target_port}/`); the caller
    /// owns that so malformed-template cases stay expressible.
    ///
    /// Returns the handle for any status, so a refusal body can be drained.
    pub async fn connect_udp(
        &self,
        url: &str,
    ) -> Result<Http3ConnectUdp, Box<dyn std::error::Error + Send + Sync>> {
        self.connect_udp_with_protocol(url, h3::ext::Protocol::CONNECT_UDP)
            .await
    }

    /// [`Self::connect_udp`] with extra request header fields.
    ///
    /// Used to prove the gateway refuses the RFC 9297 §3.2 fields
    /// (`Content-Length`, `Content-Type`, `Transfer-Encoding`) that a Capsule
    /// Protocol message may not carry.
    pub async fn connect_udp_with_headers(
        &self,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<Http3ConnectUdp, Box<dyn std::error::Error + Send + Sync>> {
        self.connect_udp_inner(url, h3::ext::Protocol::CONNECT_UDP, headers)
            .await
    }

    /// [`Self::connect_udp`] with a caller-selected `:protocol`, for
    /// unsupported-profile assertions.
    pub async fn connect_udp_with_protocol(
        &self,
        url: &str,
        protocol: h3::ext::Protocol,
    ) -> Result<Http3ConnectUdp, Box<dyn std::error::Error + Send + Sync>> {
        self.connect_udp_inner(url, protocol, &[]).await
    }

    async fn connect_udp_inner(
        &self,
        url: &str,
        protocol: h3::ext::Protocol,
        extra_headers: &[(&str, &str)],
    ) -> Result<Http3ConnectUdp, Box<dyn std::error::Error + Send + Sync>> {
        let parsed: http::Uri = url.parse()?;
        let host = parsed.host().ok_or("missing host in url")?.to_string();
        let port = parsed.port_u16().unwrap_or(443);
        let addr = resolve_loopback(&host, port)?;

        let conn =
            tokio::time::timeout(Duration::from_secs(15), self.endpoint.connect(addr, &host)?)
                .await
                .map_err(|_| "QUIC handshake timed out")??;
        let h3_conn = h3_quinn::Connection::new(conn);
        let (mut driver, mut send_request) = h3::client::new(h3_conn)
            .await
            .map_err(|e| format!("h3 new: {e}"))?;
        let driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let mut builder = Request::builder()
            .method(http::Method::CONNECT)
            .version(http::Version::HTTP_3)
            .uri(url)
            .header("capsule-protocol", "?1")
            .header("user-agent", "ferrum-test-h3-connect-udp/1.0");
        for (name, value) in extra_headers {
            builder = builder.header(*name, value.as_bytes());
        }
        let mut req = builder
            .body(())
            .map_err(|e| format!("build request: {e}"))?;
        req.extensions_mut().insert(protocol);

        let mut stream =
            tokio::time::timeout(Duration::from_secs(15), send_request.send_request(req))
                .await
                .map_err(|_| "send_request timed out")?
                .map_err(|e| format!("send_request: {e}"))?;

        let resp = tokio::time::timeout(Duration::from_secs(15), stream.recv_response())
            .await
            .map_err(|_| "recv_response timed out")?
            .map_err(|e| format!("recv_response: {e}"))?;
        let status = resp.status();
        let headers = resp.headers().clone();

        Ok(Http3ConnectUdp {
            stream,
            _send_request: send_request,
            driver_task,
            read_buf: Vec::new(),
            status,
            headers,
        })
    }
}

/// Resolve a host into a `SocketAddr`, pinning it to loopback for test use.
/// We deliberately side-step `tokio::net::lookup_host` because the gateway's
/// listener binds `127.0.0.1` and we want deterministic routing regardless
/// of the host's actual resolver state.
fn resolve_loopback(
    host: &str,
    port: u16,
) -> Result<SocketAddr, Box<dyn std::error::Error + Send + Sync>> {
    if host == "localhost" || host == "127.0.0.1" {
        return Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    }
    // Fall back to parsing the host as an IP literal. Arbitrary DNS is not
    // supported by the test client; tests should target loopback.
    let ip: std::net::IpAddr = host.parse()?;
    Ok(SocketAddr::new(ip, port))
}

/// Buffered H3 response captured after body drain.
#[derive(Debug)]
pub struct Http3Response {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body_bytes: Bytes,
    /// Terminal H3 trailers (e.g. gRPC `grpc-status` / `grpc-message`), if the
    /// backend/gateway sent a TRAILERS frame. `None` for a trailers-only or
    /// no-trailer response.
    pub trailers: Option<HeaderMap>,
    /// Terminal response-body error, kept separate from the response head so
    /// tests can distinguish a clean short response from RESET_STREAM or a
    /// bounded body-read timeout.
    pub body_error: Option<String>,
}

impl Http3Response {
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body_bytes).to_string()
    }

    /// Read a terminal trailer value (TRAILERS frame) by name.
    pub fn trailer(&self, name: &str) -> Option<&str> {
        self.trailers
            .as_ref()
            .and_then(|t| t.get(name))
            .and_then(|v| v.to_str().ok())
    }

    /// gRPC terminal status, read from the TRAILERS frame first (normal gRPC
    /// responses) then the initial headers (Trailers-Only responses). `None`
    /// when neither carries `grpc-status`.
    pub fn grpc_status(&self) -> Option<i32> {
        self.trailer("grpc-status")
            .or_else(|| {
                self.headers
                    .get("grpc-status")
                    .and_then(|v| v.to_str().ok())
            })
            .and_then(|s| s.trim().parse::<i32>().ok())
    }

    /// gRPC status message (`grpc-message`), from trailers then initial headers.
    pub fn grpc_message(&self) -> Option<String> {
        self.trailer("grpc-message")
            .or_else(|| {
                self.headers
                    .get("grpc-message")
                    .and_then(|v| v.to_str().ok())
            })
            .map(|s| s.to_string())
    }
}

/// A client-driven H3 gRPC request stream for exercising client-streaming and
/// bidirectional RPCs: send request messages, receive the response, and control
/// exactly when the request half-closes. Returned by
/// [`Http3Client::open_grpc_stream`].
pub struct Http3GrpcStream {
    stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    _send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    connection: quinn::Connection,
    driver_task: JoinHandle<()>,
}

impl Http3GrpcStream {
    /// Send caller-supplied request DATA without closing the request stream.
    pub async fn send_raw_data(
        &mut self,
        data: impl Into<Bytes>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        tokio::time::timeout(Duration::from_secs(15), self.stream.send_data(data.into()))
            .await
            .map_err(|_| "send_data timed out")?
            .map_err(|e| format!("send_data: {e}"))?;
        Ok(())
    }

    /// Send one length-prefixed gRPC message as a DATA frame WITHOUT closing the
    /// request stream (no END_STREAM), so a backend can be observed reacting to
    /// it before the client half-closes.
    pub async fn send_message(
        &mut self,
        message: &[u8],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut framed = Vec::with_capacity(message.len() + 5);
        framed.push(0); // uncompressed flag
        framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
        framed.extend_from_slice(message);
        tokio::time::timeout(
            Duration::from_secs(15),
            self.stream.send_data(Bytes::from(framed)),
        )
        .await
        .map_err(|_| "send_data timed out")?
        .map_err(|e| format!("send_data: {e}"))?;
        Ok(())
    }

    /// Send request trailing metadata without closing the request stream.
    /// Call [`Self::finish`] afterwards to emit the terminal FIN.
    pub async fn send_request_trailers(
        &mut self,
        trailers: HeaderMap,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        tokio::time::timeout(Duration::from_secs(15), self.stream.send_trailers(trailers))
            .await
            .map_err(|_| "send_trailers timed out")?
            .map_err(|e| format!("send_trailers: {e}"))?;
        Ok(())
    }

    /// Reset the request-upload direction while leaving response ownership with
    /// the caller, modeling an H3 client cancellation during a streaming RPC.
    pub fn cancel_request_upload(&mut self) {
        self.stream
            .stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
    }

    /// Reset the request-upload direction with `code` instead of finishing it.
    /// `H3_NO_ERROR` models a client that abandons its upload with the reset
    /// code that most resembles a clean end.
    pub fn reset_request_upload(&mut self, code: h3::error::Code) {
        self.stream.stop_stream(code);
    }

    /// Close the whole QUIC connection while the request stream is still open,
    /// neither finished nor reset: a client that goes away mid-request.
    /// Dropping the stream instead would let quinn FIN its send half first.
    pub fn close_connection(&self) {
        self.connection.close(0u32.into(), b"test-client-gone");
    }

    /// Wait until the QUIC connection has ended and return why. An
    /// `ApplicationClosed` reason proves the gateway processed its own close.
    pub async fn connection_closed(
        &self,
    ) -> Result<quinn::ConnectionError, Box<dyn std::error::Error + Send + Sync>> {
        Ok(
            tokio::time::timeout(Duration::from_secs(15), self.connection.closed())
                .await
                .map_err(|_| "connection close timed out")?,
        )
    }

    /// Cancel only the response-download direction while leaving the request
    /// upload open. This models a client that stops consuming a streaming RPC
    /// after response headers have arrived.
    pub fn cancel_response_download(&mut self) {
        self.stream
            .stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
    }

    /// Half-close the request stream (send END_STREAM).
    pub async fn finish(&mut self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        tokio::time::timeout(Duration::from_secs(15), self.stream.finish())
            .await
            .map_err(|_| "finish timed out")?
            .map_err(|e| format!("finish: {e}"))?;
        Ok(())
    }

    /// Await the response headers (status + header map). Used to prove the
    /// backend responded BEFORE the client half-closed.
    pub async fn recv_response(
        &mut self,
    ) -> Result<(StatusCode, HeaderMap), Box<dyn std::error::Error + Send + Sync>> {
        let resp = tokio::time::timeout(Duration::from_secs(15), self.stream.recv_response())
            .await
            .map_err(|_| "recv_response timed out")?
            .map_err(|e| format!("recv_response: {e}"))?;
        Ok((resp.status(), resp.headers().clone()))
    }

    /// Receive the next response DATA chunk without draining to EOF.
    pub async fn recv_data(
        &mut self,
    ) -> Result<Option<Bytes>, Box<dyn std::error::Error + Send + Sync>> {
        let Some(mut chunk) =
            tokio::time::timeout(Duration::from_secs(15), self.stream.recv_data())
                .await
                .map_err(|_| "recv_data timed out")?
                .map_err(|e| format!("recv_data: {e}"))?
        else {
            return Ok(None);
        };
        let mut data = Vec::new();
        while chunk.has_remaining() {
            let take = chunk.chunk().to_vec();
            data.extend_from_slice(&take);
            chunk.advance(take.len());
        }
        Ok(Some(Bytes::from(data)))
    }

    /// Receive terminal HTTP/3 trailers after response DATA reaches EOF.
    pub async fn recv_trailers(
        &mut self,
    ) -> Result<Option<HeaderMap>, Box<dyn std::error::Error + Send + Sync>> {
        let trailers = tokio::time::timeout(Duration::from_secs(15), self.stream.recv_trailers())
            .await
            .map_err(|_| "recv_trailers timed out")?
            .map_err(|e| format!("recv_trailers: {e}"))?;
        Ok(trailers)
    }

    /// Drain the response body (concatenated DATA) and the gRPC trailers.
    pub async fn recv_body_and_trailers(
        &mut self,
    ) -> Result<(Bytes, HeaderMap), Box<dyn std::error::Error + Send + Sync>> {
        let mut body = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(15), self.stream.recv_data()).await {
                Ok(Ok(Some(mut chunk))) => {
                    while chunk.has_remaining() {
                        let take = chunk.chunk().to_vec();
                        body.extend_from_slice(&take);
                        chunk.advance(take.len());
                    }
                }
                Ok(Ok(None)) => break,
                Ok(Err(e)) => return Err(format!("recv_data: {e}").into()),
                Err(_) => return Err("recv_data timed out".into()),
            }
        }
        let trailers = tokio::time::timeout(Duration::from_secs(15), self.stream.recv_trailers())
            .await
            .map_err(|_| "recv_trailers timed out")?
            .map_err(|e| format!("recv_trailers: {e}"))?
            .unwrap_or_default();
        Ok((Bytes::from(body), trailers))
    }
}

impl Drop for Http3GrpcStream {
    fn drop(&mut self) {
        self.driver_task.abort();
    }
}

/// A multiplexed HTTP/3 client session on one QUIC connection.
///
/// Unlike [`Http3Client::get`] / [`Http3Client::open_response_stream`], this
/// keeps the H3 driver alive so a follow-up request can reuse the same
/// connection after an individual stream is cancelled.
pub struct Http3Connection {
    send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    driver_task: JoinHandle<()>,
}

impl Http3Connection {
    /// Open a request stream. When `finish_body` is true the request direction
    /// is FINned (GET / prebuffered). When false the caller may still send DATA
    /// (streaming upload).
    pub async fn open_stream(
        &mut self,
        url: &str,
        options: GetOptions,
        finish_body: bool,
    ) -> Result<Http3ConnectionStream, Box<dyn std::error::Error + Send + Sync>> {
        let parsed: http::Uri = url.parse()?;
        let host = parsed.host().ok_or("missing host in url")?.to_string();
        let port = parsed.port_u16().unwrap_or(443);
        let mut req_builder = Request::builder().method(options.method.clone()).uri(url);
        match &options.host_header {
            HostHeader::Auto => {}
            HostHeader::Explicit(value) => {
                req_builder = req_builder.header(http::header::HOST, value.as_bytes());
            }
            HostHeader::SameAsAuthority => {
                let host_header = format!("{host}:{port}");
                req_builder = req_builder.header(http::header::HOST, host_header);
            }
        }
        for (name, value) in &options.headers {
            req_builder = req_builder.header(name.as_str(), value.as_bytes());
        }
        let req = req_builder
            .body(())
            .map_err(|e| format!("build request: {e}"))?;
        let mut stream =
            tokio::time::timeout(Duration::from_secs(15), self.send_request.send_request(req))
                .await
                .map_err(|_| "send_request timed out")?
                .map_err(|e| format!("send_request: {e}"))?;
        if !options.body.is_empty() {
            stream
                .send_data(options.body.clone())
                .await
                .map_err(|e| format!("send request body: {e}"))?;
        }
        if finish_body {
            stream
                .finish()
                .await
                .map_err(|e| format!("finish request body: {e}"))?;
        }
        Ok(Http3ConnectionStream { stream })
    }

    /// Open an RFC 9220 WebSocket CONNECT stream on this multiplexed connection.
    ///
    /// The parent [`Http3Connection`] owns the H3 driver, so dropping the
    /// returned stream does not abort sibling streams on the same QUIC
    /// connection.
    pub async fn websocket(
        &mut self,
        url: &str,
        options: WebSocketOptions,
    ) -> Result<Http3WebSocket, Box<dyn std::error::Error + Send + Sync>> {
        let mut req_builder = Request::builder()
            .method(http::Method::CONNECT)
            .version(http::Version::HTTP_3)
            .uri(url)
            .header("sec-websocket-version", "13")
            .header("user-agent", "ferrum-test-h3-ws/1.0");
        if !options.subprotocols.is_empty() {
            req_builder =
                req_builder.header("sec-websocket-protocol", options.subprotocols.join(", "));
        }
        for (name, value) in &options.headers {
            req_builder = req_builder.header(name.as_str(), value.as_bytes());
        }

        let mut req = req_builder
            .body(())
            .map_err(|e| format!("build request: {e}"))?;
        req.extensions_mut().insert(h3::ext::Protocol::WEBSOCKET);

        let mut stream =
            tokio::time::timeout(Duration::from_secs(15), self.send_request.send_request(req))
                .await
                .map_err(|_| "send_request timed out")?
                .map_err(|e| format!("send_request: {e}"))?;

        let resp = tokio::time::timeout(Duration::from_secs(15), stream.recv_response())
            .await
            .map_err(|_| "recv_response timed out")?
            .map_err(|e| format!("recv_response: {e}"))?;
        let status = resp.status();
        let headers = resp.headers().clone();

        Ok(Http3WebSocket {
            stream,
            _send_request: self.send_request.clone(),
            driver_task: None,
            read_buf: Vec::new(),
            mask_counter: 0,
            status,
            headers,
        })
    }

    /// Buffered GET on this connection. Used as the follow-up request after a
    /// sibling stream is cancelled.
    pub async fn get(
        &mut self,
        url: &str,
    ) -> Result<Http3Response, Box<dyn std::error::Error + Send + Sync>> {
        let mut stream = self.open_stream(url, GetOptions::default(), true).await?;
        let resp = tokio::time::timeout(Duration::from_secs(15), stream.stream.recv_response())
            .await
            .map_err(|_| "recv_response timed out")?
            .map_err(|e| format!("recv_response: {e}"))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let mut body_bytes = Vec::new();
        let mut body_error = None;
        loop {
            match tokio::time::timeout(Duration::from_secs(15), stream.stream.recv_data()).await {
                Ok(Ok(Some(mut chunk))) => {
                    while chunk.has_remaining() {
                        let take = chunk.chunk().to_vec();
                        body_bytes.extend_from_slice(&take);
                        chunk.advance(take.len());
                    }
                }
                Ok(Ok(None)) => break,
                Ok(Err(error)) => {
                    body_error = Some(error.to_string());
                    break;
                }
                Err(_) => {
                    body_error = Some("response body read timed out".to_string());
                    break;
                }
            }
        }
        Ok(Http3Response {
            status,
            headers,
            body_bytes: Bytes::from(body_bytes),
            trailers: None,
            body_error,
        })
    }
}

impl Drop for Http3Connection {
    fn drop(&mut self) {
        self.driver_task.abort();
    }
}

/// One request stream on an [`Http3Connection`]. Dropping it does not close the
/// parent QUIC connection or abort the H3 driver.
pub struct Http3ConnectionStream {
    stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
}

impl Http3ConnectionStream {
    /// Read response trailers after DATA EOF on this multiplexed stream.
    pub async fn recv_trailers(
        &mut self,
    ) -> Result<Option<HeaderMap>, Box<dyn std::error::Error + Send + Sync>> {
        tokio::time::timeout(Duration::from_secs(15), self.stream.recv_trailers())
            .await
            .map_err(|_| "recv_trailers timed out")?
            .map_err(|e| format!("recv_trailers: {e}").into())
    }

    /// Peer `STOP_SENDING` on the gateway response direction.
    pub fn cancel_response_download(&mut self) {
        self.stream
            .stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
    }

    /// Reset the request-upload direction.
    pub fn cancel_request_upload(&mut self) {
        self.stream
            .stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
    }

    /// Send request DATA without FINning (streaming upload).
    pub async fn send_data(
        &mut self,
        data: impl Into<Bytes>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        tokio::time::timeout(Duration::from_secs(15), self.stream.send_data(data.into()))
            .await
            .map_err(|_| "send_data timed out")?
            .map_err(|e| format!("send_data: {e}"))?;
        Ok(())
    }

    /// Send request trailers without FINning.
    pub async fn send_request_trailers(
        &mut self,
        trailers: HeaderMap,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        tokio::time::timeout(Duration::from_secs(15), self.stream.send_trailers(trailers))
            .await
            .map_err(|_| "send_trailers timed out")?
            .map_err(|e| format!("send_trailers: {e}"))?;
        Ok(())
    }

    /// FIN the request direction of a stream opened with `finish_body: false`.
    pub async fn finish(&mut self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        tokio::time::timeout(Duration::from_secs(15), self.stream.finish())
            .await
            .map_err(|_| "finish timed out")?
            .map_err(|e| format!("finish: {e}"))?;
        Ok(())
    }

    /// Await response headers on this multiplexed stream.
    pub async fn recv_response(
        &mut self,
    ) -> Result<(StatusCode, HeaderMap), Box<dyn std::error::Error + Send + Sync>> {
        let resp = tokio::time::timeout(Duration::from_secs(30), self.stream.recv_response())
            .await
            .map_err(|_| "recv_response timed out")?
            .map_err(|e| format!("recv_response: {e}"))?;
        Ok((resp.status(), resp.headers().clone()))
    }

    /// Receive the next response DATA chunk without draining to EOF.
    pub async fn recv_data(
        &mut self,
    ) -> Result<Option<Bytes>, Box<dyn std::error::Error + Send + Sync>> {
        let Some(mut chunk) =
            tokio::time::timeout(Duration::from_secs(30), self.stream.recv_data())
                .await
                .map_err(|_| "recv_data timed out")?
                .map_err(|e| format!("recv_data: {e}"))?
        else {
            return Ok(None);
        };
        let mut data = Vec::new();
        while chunk.has_remaining() {
            let take = chunk.chunk().to_vec();
            data.extend_from_slice(&take);
            chunk.advance(take.len());
        }
        Ok(Some(Bytes::from(data)))
    }

    /// Drain remaining DATA frames into one buffer.
    pub async fn recv_body(&mut self) -> Result<Bytes, Box<dyn std::error::Error + Send + Sync>> {
        let mut body = Vec::new();
        while let Some(chunk) = self.recv_data().await? {
            body.extend_from_slice(&chunk);
        }
        Ok(Bytes::from(body))
    }
}

/// A client-driven plain HTTP/3 response stream for slow-client and disconnect
/// tests. Returned by [`Http3Client::open_response_stream`].
pub struct Http3ResponseStream {
    stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    _send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    driver_task: JoinHandle<()>,
}

impl Http3ResponseStream {
    /// Cancel the response-download direction so the gateway observes a real
    /// client abort (`H3_REQUEST_CANCELLED`) rather than a leaked QUIC driver
    /// keeping the request alive after the caller task is cancelled.
    pub fn cancel_response_download(&mut self) {
        self.stream
            .stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
    }

    /// Reset the request-upload direction. Combined with
    /// [`Self::cancel_response_download`] this is a full stream abort.
    pub fn cancel_request_upload(&mut self) {
        self.stream
            .stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
    }

    /// Await response headers.
    pub async fn recv_response(
        &mut self,
    ) -> Result<(StatusCode, HeaderMap), Box<dyn std::error::Error + Send + Sync>> {
        let resp = tokio::time::timeout(Duration::from_secs(15), self.stream.recv_response())
            .await
            .map_err(|_| "recv_response timed out")?
            .map_err(|e| format!("recv_response: {e}"))?;
        Ok((resp.status(), resp.headers().clone()))
    }

    /// Receive the next response DATA chunk without draining to EOF.
    pub async fn recv_data(
        &mut self,
    ) -> Result<Option<Bytes>, Box<dyn std::error::Error + Send + Sync>> {
        let Some(mut chunk) =
            tokio::time::timeout(Duration::from_secs(15), self.stream.recv_data())
                .await
                .map_err(|_| "recv_data timed out")?
                .map_err(|e| format!("recv_data: {e}"))?
        else {
            return Ok(None);
        };
        let mut data = Vec::new();
        while chunk.has_remaining() {
            let take = chunk.chunk().to_vec();
            data.extend_from_slice(&take);
            chunk.advance(take.len());
        }
        Ok(Some(Bytes::from(data)))
    }

    /// Drain remaining DATA frames to EOF.
    pub async fn drain_body(&mut self) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
        let mut total = 0usize;
        while let Some(chunk) = self.recv_data().await? {
            total = total.saturating_add(chunk.len());
        }
        Ok(total)
    }
}

impl Drop for Http3ResponseStream {
    fn drop(&mut self) {
        self.driver_task.abort();
    }
}

/// Options for [`Http3Client::websocket`].
#[derive(Debug, Default, Clone)]
pub struct WebSocketOptions {
    pub subprotocols: Vec<String>,
    pub headers: Vec<(String, String)>,
}

impl WebSocketOptions {
    pub fn subprotocols<I, S>(mut self, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.subprotocols = values.into_iter().map(Into::into).collect();
        self
    }
}

/// Minimal RFC 9220 WebSocket stream over HTTP/3 DATA frames.
/// A live RFC 9298 CONNECT-UDP tunnel over HTTP/3, carrying UDP payloads as
/// RFC 9297 DATAGRAM capsules on the CONNECT stream. Returned by
/// [`Http3Client::connect_udp`].
///
/// The capsule encoder/decoder here is written independently of the gateway's
/// so the functional suite proves wire interoperability rather than agreement
/// between two copies of one implementation.
pub struct Http3ConnectUdp {
    stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    _send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    driver_task: JoinHandle<()>,
    read_buf: Vec<u8>,
    pub status: StatusCode,
    pub headers: HeaderMap,
}

/// How a CONNECT-UDP capsule stream ended, as the client observed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectUdpStreamEnd {
    /// Orderly end of the capsule stream (HTTP/3 FIN).
    CleanFin,
    /// The gateway reset the stream; the payload is the client-side error text
    /// so an assertion can report which code arrived.
    Reset(String),
}

/// Encode a QUIC varint (RFC 9000 §16).
fn put_varint(out: &mut Vec<u8>, value: u64) {
    if value < 1 << 6 {
        out.push(value as u8);
    } else if value < 1 << 14 {
        out.extend_from_slice(&(0x4000u16 | value as u16).to_be_bytes());
    } else if value < 1 << 30 {
        out.extend_from_slice(&(0x8000_0000u32 | value as u32).to_be_bytes());
    } else {
        out.extend_from_slice(&(0xc000_0000_0000_0000u64 | value).to_be_bytes());
    }
}

/// Decode a QUIC varint; `None` when the buffer holds only a prefix.
fn take_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let len = 1usize << (first >> 6);
    if buf.len() - *pos < len {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for offset in 1..len {
        value = (value << 8) | u64::from(buf[*pos + offset]);
    }
    *pos += len;
    Some(value)
}

impl Http3ConnectUdp {
    /// Send a UDP payload as a Context ID 0 DATAGRAM capsule (RFC 9298 §5).
    pub async fn send_datagram(
        &mut self,
        payload: &[u8],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut value = Vec::with_capacity(payload.len() + 1);
        put_varint(&mut value, 0); // Context ID 0
        value.extend_from_slice(payload);
        self.send_capsule(0x00, &value).await
    }

    /// Send a UDP payload under a caller-chosen Context ID. Used to prove the
    /// gateway drops unregistered contexts instead of proxying them.
    pub async fn send_datagram_with_context(
        &mut self,
        context_id: u64,
        payload: &[u8],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut value = Vec::with_capacity(payload.len() + 8);
        put_varint(&mut value, context_id);
        value.extend_from_slice(payload);
        self.send_capsule(0x00, &value).await
    }

    /// Send an arbitrary capsule so tests can exercise unknown types and
    /// oversized declarations.
    pub async fn send_capsule(
        &mut self,
        capsule_type: u64,
        value: &[u8],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut wire = Vec::with_capacity(value.len() + 16);
        put_varint(&mut wire, capsule_type);
        put_varint(&mut wire, value.len() as u64);
        wire.extend_from_slice(value);
        self.send_raw(&wire).await
    }

    /// Write raw bytes onto the CONNECT stream without capsule framing.
    pub async fn send_raw(
        &mut self,
        bytes: &[u8],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        tokio::time::timeout(
            Duration::from_secs(15),
            self.stream.send_data(Bytes::copy_from_slice(bytes)),
        )
        .await
        .map_err(|_| "connect-udp send_data timed out")?
        .map_err(|e| format!("connect-udp send_data: {e}"))?;
        Ok(())
    }

    /// Read the next Context ID 0 UDP payload, skipping any other capsule.
    pub async fn recv_datagram(
        &mut self,
        timeout: Duration,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(payload) = self.take_buffered_datagram()? {
                return Ok(payload);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err("timed out waiting for a CONNECT-UDP datagram".into());
            }
            match tokio::time::timeout(remaining, self.stream.recv_data()).await {
                Ok(Ok(Some(mut chunk))) => {
                    while chunk.has_remaining() {
                        let piece = chunk.chunk().to_vec();
                        self.read_buf.extend_from_slice(&piece);
                        chunk.advance(piece.len());
                    }
                }
                Ok(Ok(None)) => return Err("CONNECT-UDP stream ended".into()),
                Ok(Err(error)) => return Err(format!("CONNECT-UDP recv_data: {error}").into()),
                Err(_) => return Err("timed out waiting for a CONNECT-UDP datagram".into()),
            }
        }
    }

    /// Half-close the client's send direction without tearing down the QUIC
    /// connection, so a gateway-side reaction to the FIN stays observable.
    pub async fn half_close(&mut self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        tokio::time::timeout(Duration::from_secs(15), self.stream.finish())
            .await
            .map_err(|_| "connect-udp finish timed out")?
            .map_err(|e| format!("connect-udp finish: {e}"))?;
        Ok(())
    }

    /// How the gateway ended the capsule stream.
    ///
    /// The distinction is the whole point of the RFC 9297 §3.3/§3.5 assertions:
    /// a malformed capsule stream must NOT be indistinguishable from a
    /// successful end of response, so tests assert one arm or the other and
    /// never "either is fine".
    pub async fn await_stream_end(
        &mut self,
        timeout: Duration,
    ) -> Result<ConnectUdpStreamEnd, Box<dyn std::error::Error + Send + Sync>> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err("CONNECT-UDP stream stayed open".into());
            }
            match tokio::time::timeout(remaining, self.stream.recv_data()).await {
                Ok(Ok(None)) => return Ok(ConnectUdpStreamEnd::CleanFin),
                Ok(Err(error)) => return Ok(ConnectUdpStreamEnd::Reset(error.to_string())),
                Ok(Ok(Some(_))) => continue,
                Err(_) => return Err("CONNECT-UDP stream stayed open".into()),
            }
        }
    }

    /// The gateway must FIN the capsule stream (ordinary end of tunnel).
    pub async fn expect_clean_stream_end(
        &mut self,
        timeout: Duration,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        match self.await_stream_end(timeout).await? {
            ConnectUdpStreamEnd::CleanFin => Ok(()),
            ConnectUdpStreamEnd::Reset(error) => {
                Err(format!("expected a clean FIN, got a stream reset: {error}").into())
            }
        }
    }

    /// The gateway must RESET the capsule stream — a clean FIN here would make
    /// a malformed capsule stream look like a successful end of response.
    pub async fn expect_stream_reset(
        &mut self,
        timeout: Duration,
    ) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        match self.await_stream_end(timeout).await? {
            ConnectUdpStreamEnd::Reset(error) => Ok(error),
            ConnectUdpStreamEnd::CleanFin => {
                Err("expected a stream reset (RFC 9297 malformed message), got a clean FIN".into())
            }
        }
    }

    /// Drain a non-2xx CONNECT-UDP response body.
    pub async fn recv_body_text(
        &mut self,
        timeout: Duration,
    ) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, self.stream.recv_data()).await {
                Ok(Ok(Some(mut chunk))) => {
                    while chunk.has_remaining() {
                        let piece = chunk.chunk().to_vec();
                        self.read_buf.extend_from_slice(&piece);
                        chunk.advance(piece.len());
                    }
                }
                _ => break,
            }
        }
        Ok(String::from_utf8_lossy(&self.read_buf).to_string())
    }

    fn take_buffered_datagram(
        &mut self,
    ) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        loop {
            let mut cursor = 0usize;
            let Some(capsule_type) = take_varint(&self.read_buf, &mut cursor) else {
                return Ok(None);
            };
            let Some(length) = take_varint(&self.read_buf, &mut cursor) else {
                return Ok(None);
            };
            let length = length as usize;
            if self.read_buf.len() - cursor < length {
                return Ok(None);
            }
            let value: Vec<u8> = self.read_buf[cursor..cursor + length].to_vec();
            self.read_buf.drain(..cursor + length);
            if capsule_type != 0x00 {
                continue;
            }
            let mut value_cursor = 0usize;
            let Some(context_id) = take_varint(&value, &mut value_cursor) else {
                return Err("gateway sent a DATAGRAM capsule with no Context ID".into());
            };
            if context_id != 0 {
                continue;
            }
            return Ok(Some(value[value_cursor..].to_vec()));
        }
    }

    pub async fn close(mut self) {
        let _ = self.stream.finish().await;
        self.driver_task.abort();
    }
}

pub struct Http3WebSocket {
    stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    _send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    driver_task: Option<JoinHandle<()>>,
    read_buf: Vec<u8>,
    /// Rotates the RFC 6455 §5.3 masking key per client frame so a gateway
    /// that only unmasks against one hard-coded key cannot pass these tests.
    mask_counter: u32,
    pub status: StatusCode,
    pub headers: HeaderMap,
}

impl Http3WebSocket {
    pub async fn send_text(
        &mut self,
        text: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.send_frame(0x1, text.as_bytes()).await
    }

    /// Send one RFC 6455 §5.1-violating UNMASKED client frame, which every
    /// frontend must refuse with close code 1002 (issue #5011).
    pub async fn send_unmasked_text(
        &mut self,
        text: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.send_raw_frame(encode_ws_frame(0x1, text.as_bytes(), None, true))
            .await
    }

    pub async fn send_binary(
        &mut self,
        bytes: &[u8],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.send_frame(0x2, bytes).await
    }

    /// Send one masked data/control frame with an explicit FIN bit. Test
    /// callers use opcode `0x1`/`0x2` for the first fragment, `0x0` for a
    /// continuation, and `0x9`/`0xA` for interleaved Ping/Pong frames.
    pub async fn send_fragment(
        &mut self,
        opcode: u8,
        payload: &[u8],
        is_final: bool,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.send_frame_with_fin(opcode, payload, is_final).await
    }

    pub async fn send_close(&mut self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.send_frame(0x8, &[]).await?;
        let _ = self.stream.finish().await;
        Ok(())
    }

    pub async fn recv_text(&mut self) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        match self.recv_frame().await? {
            H3WebSocketFrame::Text(text) => Ok(text),
            other => Err(format!("expected text frame, got {other:?}").into()),
        }
    }

    /// Drain a non-101/non-200 response body from a WebSocket CONNECT attempt.
    /// Failed H3 upgrades return regular DATA bytes, not WebSocket frames.
    pub async fn recv_body_bytes(
        &mut self,
    ) -> Result<Bytes, Box<dyn std::error::Error + Send + Sync>> {
        let mut body = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(15), self.stream.recv_data()).await {
                Ok(Ok(Some(mut chunk))) => {
                    while chunk.has_remaining() {
                        let take = chunk.chunk().to_vec();
                        body.extend_from_slice(&take);
                        chunk.advance(take.len());
                    }
                }
                Ok(Ok(None)) => break,
                Ok(Err(e)) => return Err(format!("websocket response body recv_data: {e}").into()),
                Err(_) => return Err("websocket response body recv_data timed out".into()),
            }
        }
        Ok(Bytes::from(body))
    }

    pub async fn recv_body_text(
        &mut self,
    ) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        let body = self.recv_body_bytes().await?;
        Ok(String::from_utf8_lossy(&body).to_string())
    }

    pub async fn recv_frame(
        &mut self,
    ) -> Result<H3WebSocketFrame, Box<dyn std::error::Error + Send + Sync>> {
        loop {
            if let Some(frame) = try_parse_ws_frame(&mut self.read_buf)? {
                return Ok(frame);
            }
            let mut chunk = tokio::time::timeout(Duration::from_secs(15), self.stream.recv_data())
                .await
                .map_err(|_| "websocket recv_data timed out")?
                .map_err(|e| format!("websocket recv_data: {e}"))?
                .ok_or("websocket stream ended before next frame")?;
            while chunk.has_remaining() {
                let bytes = chunk.copy_to_bytes(chunk.remaining());
                self.read_buf.extend_from_slice(&bytes);
            }
        }
    }

    /// Send pre-encoded client frame bytes verbatim, for frames the typed
    /// helpers cannot express (e.g. an RSV1-flagged `permessage-deflate`
    /// message). The caller owns RFC 6455 masking.
    pub async fn send_raw_bytes(
        &mut self,
        bytes: Vec<u8>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.send_raw_frame(bytes).await
    }

    /// Read exactly `len` stream bytes without parsing frame headers, so the
    /// caller can assert on reserved bits the frame parser does not surface.
    pub async fn recv_raw_exact(
        &mut self,
        len: usize,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        while self.read_buf.len() < len {
            let mut chunk = tokio::time::timeout(Duration::from_secs(15), self.stream.recv_data())
                .await
                .map_err(|_| "websocket recv_data timed out")?
                .map_err(|e| format!("websocket recv_data: {e}"))?
                .ok_or("websocket stream ended before the expected raw bytes")?;
            while chunk.has_remaining() {
                let bytes = chunk.copy_to_bytes(chunk.remaining());
                self.read_buf.extend_from_slice(&bytes);
            }
        }
        Ok(self.read_buf.drain(..len).collect())
    }

    async fn send_frame(
        &mut self,
        opcode: u8,
        payload: &[u8],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.send_frame_with_fin(opcode, payload, true).await
    }

    async fn send_frame_with_fin(
        &mut self,
        opcode: u8,
        payload: &[u8],
        is_final: bool,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mask = self.next_mask();
        self.send_raw_frame(encode_ws_frame(opcode, payload, Some(mask), is_final))
            .await
    }

    async fn send_raw_frame(
        &mut self,
        frame: Vec<u8>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        tokio::time::timeout(
            Duration::from_secs(15),
            self.stream.send_data(Bytes::from(frame)),
        )
        .await
        .map_err(|_| "websocket send_data timed out")?
        .map_err(|e| format!("websocket send_data: {e}"))?;
        Ok(())
    }

    fn next_mask(&mut self) -> [u8; 4] {
        self.mask_counter = self.mask_counter.wrapping_add(1);
        let key = 0x1234_5678u32 ^ self.mask_counter.wrapping_mul(0x9E37_79B9);
        key.to_be_bytes()
    }
}

impl Drop for Http3WebSocket {
    fn drop(&mut self) {
        if let Some(task) = &self.driver_task {
            task.abort();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum H3WebSocketFrame {
    Text(String),
    Binary(Vec<u8>),
    Close(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Other { opcode: u8, payload: Vec<u8> },
}

/// Encode one client frame. `mask` is `Some(key)` for the RFC 6455 §5.1
/// client-to-server shape every compliant client sends, and `None` only to
/// build the non-compliant unmasked frame the 1002 refusal tests need.
fn encode_ws_frame(opcode: u8, payload: &[u8], mask: Option<[u8; 4]>, is_final: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push((if is_final { 0x80 } else { 0 }) | (opcode & 0x0f));
    let mask_bit = if mask.is_some() { 0x80 } else { 0 };
    match payload.len() {
        len @ 0..=125 => out.push(mask_bit | len as u8),
        len @ 126..=65_535 => {
            out.push(mask_bit | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        len => {
            out.push(mask_bit | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    if let Some(mask) = mask {
        out.extend_from_slice(&mask);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    } else {
        out.extend_from_slice(payload);
    }
    out
}

fn try_parse_ws_frame(
    buf: &mut Vec<u8>,
) -> Result<Option<H3WebSocketFrame>, Box<dyn std::error::Error + Send + Sync>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let opcode = buf[0] & 0x0f;
    let masked = (buf[1] & 0x80) != 0;
    let len7 = buf[1] & 0x7f;
    let mut offset = 2usize;
    let payload_len = match len7 {
        0..=125 => len7 as usize,
        126 => {
            if buf.len() < offset + 2 {
                return Ok(None);
            }
            let len = u16::from_be_bytes([buf[offset], buf[offset + 1]]) as usize;
            offset += 2;
            len
        }
        127 => {
            if buf.len() < offset + 8 {
                return Ok(None);
            }
            let len = u64::from_be_bytes([
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
                buf[offset + 4],
                buf[offset + 5],
                buf[offset + 6],
                buf[offset + 7],
            ]);
            offset += 8;
            usize::try_from(len).map_err(|_| "websocket frame too large for test client")?
        }
        _ => unreachable!(),
    };

    let mask = if masked {
        if buf.len() < offset + 4 {
            return Ok(None);
        }
        let mask = [
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ];
        offset += 4;
        Some(mask)
    } else {
        None
    };

    if buf.len() < offset + payload_len {
        return Ok(None);
    }
    let mut payload = buf[offset..offset + payload_len].to_vec();
    if let Some(mask) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    buf.drain(..offset + payload_len);

    let frame = match opcode {
        0x1 => H3WebSocketFrame::Text(String::from_utf8(payload)?),
        0x2 => H3WebSocketFrame::Binary(payload),
        0x8 => H3WebSocketFrame::Close(payload),
        0x9 => H3WebSocketFrame::Ping(payload),
        0xA => H3WebSocketFrame::Pong(payload),
        _ => H3WebSocketFrame::Other { opcode, payload },
    };
    Ok(Some(frame))
}

/// Per-request overrides for `Http3Client::get_with_options`.
#[derive(Debug, Clone)]
pub struct GetOptions {
    pub method: Method,
    pub host_header: HostHeader,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

impl Default for GetOptions {
    fn default() -> Self {
        Self {
            method: Method::GET,
            host_header: HostHeader::Auto,
            headers: Vec::new(),
            body: Bytes::new(),
        }
    }
}

impl GetOptions {
    pub fn method(mut self, method: Method) -> Self {
        self.method = method;
        self
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn body(mut self, body: Bytes) -> Self {
        self.body = body;
        self
    }
}

/// Controls how the H3 client emits the inbound `Host` header alongside
/// the URI's `:authority` pseudo-header.
#[derive(Debug, Default, Clone)]
pub enum HostHeader {
    /// No explicit Host header — only `:authority`. This is what curl,
    /// Chromium, and Firefox typically emit on H3 requests.
    #[default]
    Auto,
    /// Send an explicit Host header equal to the URI's authority.
    SameAsAuthority,
    /// Send an explicit Host header with a caller-supplied value.
    Explicit(String),
}

#[derive(Debug)]
struct DangerousAcceptAnyServer;

impl rustls::client::danger::ServerCertVerifier for DangerousAcceptAnyServer {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn insecure_client_builds() {
        Http3Client::insecure().expect("client");
    }

    #[test]
    fn websocket_frame_encoder_emits_the_rfc6455_masked_client_shape() {
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let frame = encode_ws_frame(0x1, b"hi", Some(mask), true);
        assert_eq!(
            frame,
            vec![0x81, 0x82, 0x12, 0x34, 0x56, 0x78, b'h' ^ 0x12, b'i' ^ 0x34]
        );
    }

    #[test]
    fn websocket_frame_encoder_emits_the_unmasked_shape_only_on_request() {
        let frame = encode_ws_frame(0x1, b"hi", None, true);
        assert_eq!(frame, vec![0x81, 0x02, b'h', b'i']);
    }

    #[test]
    fn websocket_frame_parser_unmasks_client_frames_for_gap_test() {
        let mut frame = encode_ws_frame(0x1, b"masked", Some([1, 2, 3, 4]), true);
        let parsed = try_parse_ws_frame(&mut frame)
            .expect("parse")
            .expect("frame");
        assert_eq!(parsed, H3WebSocketFrame::Text("masked".to_string()));
        assert!(frame.is_empty());
    }
}
