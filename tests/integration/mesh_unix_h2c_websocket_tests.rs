//! Live end-to-end integration tests for WebSocket upgrades to `http2`/`grpc`
//! (h2c) Unix-domain socket backends via RFC 8441 Extended CONNECT.

#![cfg(unix)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use ferrum_edge::config::EnvConfig;
use ferrum_edge::config::types::{GatewayConfig, Proxy, Upstream};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::proxy::unix_backend::{MESH_UNIX_SOCKET_H2C_TAG, MESH_UNIX_SOCKET_TAG};
use ferrum_edge::proxy::{ProxyState, start_global_proxy_listener_with_tls_and_signal};
use futures_util::{SinkExt, StreamExt};
use http::{Method, Request, Response, StatusCode, Version};
use serde_json::json;
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::{WebSocketStream, connect_async};

use crate::scaffolding::port_registry::TestSocket;
use crate::scaffolding::ports::reserve_future_tcp_port;

/// Minimal bidirectional `AsyncRead + AsyncWrite` adapter over an `h2` stream,
/// used by the test's RFC 8441 server and H2 client.
struct H2StreamIo {
    recv: h2::RecvStream,
    send: h2::SendStream<Bytes>,
    read_buf: Bytes,
}

impl H2StreamIo {
    fn new(recv: h2::RecvStream, send: h2::SendStream<Bytes>) -> Self {
        Self {
            recv,
            send,
            read_buf: Bytes::new(),
        }
    }
}

impl AsyncRead for H2StreamIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.read_buf.is_empty() {
            match Pin::new(&mut self.recv).poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::other(e.to_string())));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    self.read_buf = chunk;
                }
            }
        }
        let n = self.read_buf.len().min(buf.remaining());
        buf.put_slice(&self.read_buf[..n]);
        self.read_buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H2StreamIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.send.reserve_capacity(buf.len());
        match self.send.poll_capacity(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "h2 stream closed",
            ))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(std::io::Error::other(e.to_string()))),
            Poll::Ready(Some(Ok(cap))) => {
                let n = cap.min(buf.len());
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

#[derive(Clone, Debug)]
struct ObservedConnectRequest {
    method: Method,
    scheme: Option<String>,
    authority: Option<String>,
    path_and_query: Option<String>,
    protocol: Option<String>,
    headers: HashMap<String, String>,
}

enum H2cServerBehavior {
    EchoWebSocket {
        status: StatusCode,
        response_headers: Vec<(String, String)>,
    },
    Refuse {
        status: StatusCode,
        headers: Vec<(String, String)>,
        body: Bytes,
    },
    StallResponseHead,
}

fn prepare_admitted_socket_dir() -> (TempDir, PathBuf, u32) {
    let dir = TempDir::new().expect("temp dir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700 temp dir");
    let canonical = dir.path().canonicalize().expect("canonicalize temp dir");
    let uid = std::fs::metadata(&canonical).expect("stat temp dir").uid();
    (dir, canonical, uid)
}

fn bind_admitted_unix_socket(root: &Path, filename: &str) -> (PathBuf, UnixListener) {
    let sock_path = root.join(filename);
    let listener = UnixListener::bind(&sock_path).expect("bind unix socket");
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod 0600 unix socket");
    (sock_path, listener)
}

fn spawn_h2c_uds_server(
    listener: UnixListener,
    enable_connect_protocol: bool,
    behavior: Arc<H2cServerBehavior>,
) -> (
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<ObservedConnectRequest>>>,
    tokio::task::JoinHandle<()>,
) {
    let requests = Arc::new(AtomicUsize::new(0));
    let observed = Arc::new(Mutex::new(Vec::new()));
    let requests_bg = Arc::clone(&requests);
    let observed_bg = Arc::clone(&observed);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let behavior = Arc::clone(&behavior);
            let requests_conn = Arc::clone(&requests_bg);
            let observed_conn = Arc::clone(&observed_bg);
            tokio::spawn(async move {
                let mut builder = h2::server::Builder::new();
                if enable_connect_protocol {
                    builder.enable_connect_protocol();
                }
                let Ok(mut conn) = builder.handshake(stream).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    requests_conn.fetch_add(1, Ordering::SeqCst);
                    let protocol = req
                        .extensions()
                        .get::<h2::ext::Protocol>()
                        .map(|p| p.as_str().to_string());
                    let mut hdrs = HashMap::new();
                    for (k, v) in req.headers() {
                        if let Ok(s) = v.to_str() {
                            hdrs.insert(k.as_str().to_ascii_lowercase(), s.to_string());
                        }
                    }
                    observed_conn.lock().await.push(ObservedConnectRequest {
                        method: req.method().clone(),
                        scheme: req.uri().scheme_str().map(str::to_string),
                        authority: req.uri().authority().map(|a| a.as_str().to_string()),
                        path_and_query: req
                            .uri()
                            .path_and_query()
                            .map(|pq| pq.as_str().to_string()),
                        protocol,
                        headers: hdrs,
                    });

                    let behavior = Arc::clone(&behavior);
                    tokio::spawn(async move {
                        match behavior.as_ref() {
                            H2cServerBehavior::EchoWebSocket {
                                status,
                                response_headers,
                            } => {
                                let mut resp = Response::builder().status(*status);
                                for (k, v) in response_headers {
                                    resp = resp.header(k.as_str(), v.as_str());
                                }
                                let resp = resp.body(()).expect("valid response");
                                let Ok(send) = respond.send_response(resp, false) else {
                                    return;
                                };
                                let recv = req.into_body();
                                let io = H2StreamIo::new(recv, send);
                                let mut ws =
                                    WebSocketStream::from_raw_socket(io, Role::Server, None).await;
                                while let Some(Ok(msg)) = ws.next().await {
                                    match msg {
                                        Message::Text(text) => {
                                            if ws
                                                .send(Message::Text(
                                                    format!("H2C-ECHO:{text}").into(),
                                                ))
                                                .await
                                                .is_err()
                                            {
                                                break;
                                            }
                                        }
                                        Message::Binary(bin) => {
                                            let mut out = b"BIN:".to_vec();
                                            out.extend_from_slice(&bin);
                                            if ws.send(Message::Binary(out.into())).await.is_err() {
                                                break;
                                            }
                                        }
                                        Message::Close(frame) => {
                                            let _ = ws.send(Message::Close(frame)).await;
                                            break;
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            H2cServerBehavior::Refuse {
                                status,
                                headers,
                                body,
                            } => {
                                let mut resp = Response::builder().status(*status);
                                for (k, v) in headers {
                                    resp = resp.header(k.as_str(), v.as_str());
                                }
                                let resp = resp.body(()).expect("valid refusal response");
                                if let Ok(mut send) = respond.send_response(resp, body.is_empty())
                                    && !body.is_empty()
                                {
                                    let _ = send.send_data(body.clone(), true);
                                }
                            }
                            H2cServerBehavior::StallResponseHead => {
                                // Keep `respond` alive without answering so the client hits its
                                // post-wire WebSocketHandshakeTimeout.
                                let _keep_req = req;
                                let _keep_respond = respond;
                                tokio::time::sleep(Duration::from_secs(30)).await;
                            }
                        }
                    });
                }
            });
        }
    });

    (requests, observed, handle)
}

struct TestProxyHarness {
    addr: SocketAddr,
    state: ProxyState,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    server_handle: tokio::task::JoinHandle<()>,
}

impl TestProxyHarness {
    async fn start(
        socket_path: &Path,
        root: &Path,
        uid: u32,
        placeholder_port: u16,
        preserve_host_header: bool,
        connect_timeout_ms: u64,
        retry_on_connect_failure: bool,
    ) -> Self {
        Self::start_with_options(
            socket_path,
            root,
            uid,
            placeholder_port,
            preserve_host_header,
            connect_timeout_ms,
            retry_on_connect_failure,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_with_options(
        socket_path: &Path,
        root: &Path,
        uid: u32,
        placeholder_port: u16,
        preserve_host_header: bool,
        connect_timeout_ms: u64,
        retry_on_connect_failure: bool,
        max_unix_connections: Option<u32>,
    ) -> Self {
        Self::start_with_deflate(
            socket_path,
            root,
            uid,
            placeholder_port,
            preserve_host_header,
            connect_timeout_ms,
            retry_on_connect_failure,
            max_unix_connections,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_with_deflate(
        socket_path: &Path,
        root: &Path,
        uid: u32,
        placeholder_port: u16,
        preserve_host_header: bool,
        connect_timeout_ms: u64,
        retry_on_connect_failure: bool,
        max_unix_connections: Option<u32>,
        websocket_permessage_deflate: Option<&str>,
    ) -> Self {
        let listen_port = reserve_future_tcp_port()
            .expect("reserve proxy listen port")
            .drop_and_take_port();
        let addr: SocketAddr = format!("127.0.0.1:{listen_port}").parse().unwrap();

        let retry_val = if retry_on_connect_failure {
            json!({
                "max_retries": 2,
                "retry_on_connect_failure": true
            })
        } else {
            serde_json::Value::Null
        };

        let upstream: Upstream = serde_json::from_value(json!({
            "id": "uds-h2c-upstream",
            "namespace": "ferrum",
            "targets": [{
                "host": "127.0.0.1",
                "port": placeholder_port,
                "weight": 100,
                "tags": {
                    MESH_UNIX_SOCKET_TAG: socket_path.to_str().unwrap(),
                    MESH_UNIX_SOCKET_H2C_TAG: "true"
                }
            }]
        }))
        .expect("valid upstream");

        let mut proxy_json = json!({
            "id": "uds-h2c-ws-proxy",
            "namespace": "ferrum",
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": placeholder_port,
            "upstream_id": "uds-h2c-upstream",
            "preserve_host_header": preserve_host_header,
            "backend_connect_timeout_ms": connect_timeout_ms,
            "retry": retry_val,
        });
        if let Some(mode) = websocket_permessage_deflate {
            proxy_json["websocket_permessage_deflate"] = json!(mode);
        }
        let proxy: Proxy = serde_json::from_value(proxy_json).expect("valid proxy");

        let mut cfg = GatewayConfig {
            proxies: vec![proxy],
            upstreams: vec![upstream],
            ..Default::default()
        };
        cfg.resolve_dispatch_kind();

        let mut env_config = EnvConfig {
            proxy_bind_address: "127.0.0.1".to_string(),
            proxy_http_port: listen_port,
            proxy_https_port: 0,
            enable_http3: false,
            mesh_unix_socket_allowed_roots: vec![root.to_str().unwrap().to_string()],
            mesh_unix_socket_allowed_uids: vec![uid],
            ..Default::default()
        };
        if let Some(limit) = max_unix_connections {
            env_config.mesh_unix_ingress_max_connections = limit;
            env_config.websocket_idle_timeout_seconds = 1;
        }
        let dns_cache = DnsCache::new(DnsConfig::default());
        let (state, _hc) =
            ProxyState::new(cfg, dns_cache, env_config, None, None).expect("create proxy state");
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let state_bg = state.clone();
        let server_handle = tokio::spawn(async move {
            let _ = start_global_proxy_listener_with_tls_and_signal(
                addr,
                state_bg,
                shutdown_rx,
                None,
                None,
                Some(started_tx),
            )
            .await;
        });
        tokio::time::timeout(Duration::from_secs(5), started_rx)
            .await
            .expect("proxy listener started timeout")
            .expect("proxy listener started");

        Self {
            addr,
            state,
            shutdown_tx,
            server_handle,
        }
    }

    async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.state.unix_backend_pool.shutdown_drain().await;
        let _ = tokio::time::timeout(Duration::from_secs(5), self.server_handle).await;
    }
}

async fn send_raw_h1_ws_upgrade(
    addr: SocketAddr,
    path: &str,
) -> (u16, HashMap<String, String>, String) {
    send_raw_h1_ws_upgrade_with_headers(addr, path, &[]).await
}

async fn send_raw_h1_ws_upgrade_with_headers(
    addr: SocketAddr,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, HashMap<String, String>, String) {
    let mut tcp = TcpStream::connect(addr).await.expect("connect proxy");
    let mut extra = String::new();
    for (k, v) in extra_headers {
        extra.push_str(&format!("{k}: {v}\r\n"));
    }
    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         {extra}\
         \r\n",
        port = addr.port()
    );
    tcp.write_all(req.as_bytes()).await.expect("write upgrade");
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let read_res = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let n = tcp.read(&mut buf).await.expect("read upgrade response");
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = std::str::from_utf8(&raw[..pos]).unwrap_or("");
                let content_len = head
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                if raw.len() >= pos + 4 + content_len {
                    break;
                }
            }
        }
    })
    .await;
    assert!(read_res.is_ok(), "read upgrade error response timed out");
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_ref(), ""));
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    (status, headers, body.to_string())
}

#[tokio::test]
async fn h1_client_to_unix_h2c_extended_connect_websocket_roundtrip_and_slot_release() {
    let (_dir, root, uid) = prepare_admitted_socket_dir();
    let (sock_path, listener) = bind_admitted_unix_socket(&root, "app-h2c.sock");
    let (requests, observed, server_handle) = spawn_h2c_uds_server(
        listener,
        true,
        Arc::new(H2cServerBehavior::EchoWebSocket {
            status: StatusCode::OK,
            response_headers: vec![
                ("sec-websocket-protocol".to_string(), "chat.v1".to_string()),
                ("x-backend-trace".to_string(), "ok-h2c".to_string()),
            ],
        }),
    );

    let harness = TestProxyHarness::start(&sock_path, &root, uid, 15006, false, 2_000, false).await;

    let mut req = format!("ws://{}/ws/chat?room=42", harness.addr)
        .into_client_request()
        .expect("ws client request");
    req.headers_mut()
        .insert("sec-websocket-protocol", "chat.v1, other".parse().unwrap());
    req.headers_mut()
        .insert("x-custom-req", "hello-uds".parse().unwrap());

    let (mut ws, resp) = connect_async(req)
        .await
        .expect("H1 -> h2c UDS RFC 8441 Extended CONNECT WebSocket must succeed");
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        resp.headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok()),
        Some("chat.v1")
    );
    assert_eq!(
        resp.headers()
            .get("x-backend-trace")
            .and_then(|v| v.to_str().ok()),
        Some("ok-h2c")
    );

    // While session is open, dedicated h2c driver holds 1 physical connection slot.
    assert_eq!(
        harness
            .state
            .unix_backend_pool
            .stats()
            .open_physical_connections,
        1
    );
    assert_eq!(harness.state.unix_backend_pool.tracked_drivers(), 1);

    // Bidirectional text + binary frame echo.
    ws.send(Message::Text("ping-text".into()))
        .await
        .expect("send text");
    let reply = ws.next().await.expect("text reply").expect("text frame");
    assert_eq!(reply, Message::Text("H2C-ECHO:ping-text".into()));

    ws.send(Message::Binary(vec![1, 2, 3, 4].into()))
        .await
        .expect("send binary");
    let bin_reply = ws.next().await.expect("bin reply").expect("bin frame");
    assert_eq!(
        bin_reply,
        Message::Binary(b"BIN:\x01\x02\x03\x04".to_vec().into())
    );

    ws.close(None).await.expect("close ws");
    let _ = tokio::time::timeout(Duration::from_secs(2), ws.next()).await;
    drop(ws);

    // Verify RFC 8441 wire invariants observed by the h2c UDS backend.
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    let obs = observed.lock().await;
    assert_eq!(obs.len(), 1);
    assert_eq!(obs[0].method, Method::CONNECT);
    assert_eq!(obs[0].protocol.as_deref(), Some("websocket"));
    assert_eq!(obs[0].scheme.as_deref(), Some("http"));
    assert_eq!(obs[0].authority.as_deref(), Some("127.0.0.1:15006"));
    assert_eq!(obs[0].path_and_query.as_deref(), Some("/ws/chat?room=42"));
    assert_eq!(
        obs[0]
            .headers
            .get("sec-websocket-version")
            .map(String::as_str),
        Some("13")
    );
    assert_eq!(
        obs[0].headers.get("x-custom-req").map(String::as_str),
        Some("hello-uds")
    );
    assert!(
        !obs[0].headers.contains_key("connection")
            && !obs[0].headers.contains_key("upgrade")
            && !obs[0].headers.contains_key("host"),
        "forbidden H1 headers must not appear on H2 Extended CONNECT: {:?}",
        obs[0].headers
    );
    drop(obs);

    // Once session closes, the 1:1 h2 driver exits and releases its physical slot.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if harness
            .state
            .unix_backend_pool
            .stats()
            .open_physical_connections
            == 0
            && harness.state.unix_backend_pool.tracked_drivers() == 0
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "h2c WebSocket driver did not release its Unix pool slot after session close"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    harness.shutdown().await;
    server_handle.abort();
}

#[tokio::test]
async fn h2_extended_connect_client_to_unix_h2c_backend_with_preserve_host() {
    let (_dir, root, uid) = prepare_admitted_socket_dir();
    let (sock_path, listener) = bind_admitted_unix_socket(&root, "app-h2-e2e.sock");
    let (_requests, observed, server_handle) = spawn_h2c_uds_server(
        listener,
        true,
        Arc::new(H2cServerBehavior::EchoWebSocket {
            status: StatusCode::OK,
            response_headers: vec![("sec-websocket-protocol".to_string(), "v2".to_string())],
        }),
    );

    let harness = TestProxyHarness::start(&sock_path, &root, uid, 15006, true, 2_000, false).await;

    // Speak HTTP/2 RFC 8441 Extended CONNECT from the client side too.
    let tcp = TcpStream::connect(harness.addr)
        .await
        .expect("connect proxy h2c");
    let (mut sender, conn) = h2::client::handshake(tcp)
        .await
        .expect("client h2c handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    sender = sender.ready().await.expect("sender ready");
    // Wait briefly for proxy's SETTINGS_ENABLE_CONNECT_PROTOCOL.
    for _ in 0..20 {
        if sender.is_extended_connect_protocol_enabled() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        sender.is_extended_connect_protocol_enabled(),
        "Ferrum frontend h2c listener must advertise SETTINGS_ENABLE_CONNECT_PROTOCOL"
    );

    let mut req = Request::builder()
        .method(Method::CONNECT)
        .version(Version::HTTP_2)
        .uri("http://app.internal.example/stream?id=7")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-protocol", "v2")
        .body(())
        .expect("build h2 connect request");
    req.extensions_mut()
        .insert(h2::ext::Protocol::from_static("websocket"));

    let (resp_fut, send_stream) = sender.send_request(req, false).expect("send CONNECT");
    let resp = resp_fut.await.expect("receive 200 OK");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok()),
        Some("v2")
    );

    let io = H2StreamIo::new(resp.into_body(), send_stream);
    let mut ws = WebSocketStream::from_raw_socket(io, Role::Client, None).await;
    ws.send(Message::Text("from-h2-client".into()))
        .await
        .expect("send h2 ws text");
    let msg = ws.next().await.expect("echo msg").expect("ws frame");
    assert_eq!(msg, Message::Text("H2C-ECHO:from-h2-client".into()));
    ws.close(None).await.expect("close");
    drop(ws);
    drop(sender);
    conn_task.abort();

    let obs = observed.lock().await;
    assert_eq!(obs.len(), 1);
    assert_eq!(obs[0].authority.as_deref(), Some("app.internal.example"));
    assert_eq!(obs[0].scheme.as_deref(), Some("http"));
    assert_eq!(obs[0].path_and_query.as_deref(), Some("/stream?id=7"));
    drop(obs);

    harness.shutdown().await;
    server_handle.abort();
}

#[tokio::test]
async fn unix_h2c_backend_without_extended_connect_setting_fails_closed_502() {
    let (_dir, root, uid) = prepare_admitted_socket_dir();
    let (sock_path, listener) = bind_admitted_unix_socket(&root, "app-no-rfc8441.sock");
    let (requests, _observed, server_handle) = spawn_h2c_uds_server(
        listener,
        false, // Peer does NOT advertise SETTINGS_ENABLE_CONNECT_PROTOCOL!
        Arc::new(H2cServerBehavior::EchoWebSocket {
            status: StatusCode::OK,
            response_headers: Vec::new(),
        }),
    );

    // Bind a decoy TCP listener on the placeholder port to prove Ferrum NEVER falls back to TCP.
    let decoy_tcp = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind decoy tcp");
    let decoy_port = decoy_tcp.local_addr().unwrap().port();
    let decoy_accepts = Arc::new(AtomicUsize::new(0));
    let decoy_accepts_bg = Arc::clone(&decoy_accepts);
    let decoy_handle = tokio::spawn(async move {
        while decoy_tcp.accept().await.is_ok() {
            decoy_accepts_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    let harness =
        TestProxyHarness::start(&sock_path, &root, uid, decoy_port, false, 2_000, true).await;

    let (status, _headers, _body) = send_raw_h1_ws_upgrade(harness.addr, "/ws").await;
    assert_eq!(
        status, 502,
        "h2c UDS peer without SETTINGS_ENABLE_CONNECT_PROTOCOL must fail closed with 502"
    );
    assert_eq!(
        requests.load(Ordering::SeqCst),
        0,
        "Extended CONNECT frame must not be sent when peer did not advertise RFC 8441"
    );
    assert_eq!(
        decoy_accepts.load(Ordering::SeqCst),
        0,
        "must never fall back to the placeholder TCP loopback port"
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if harness
            .state
            .unix_backend_pool
            .stats()
            .open_physical_connections
            == 0
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "failed RFC 8441 capability check must release Unix pool slot"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    harness.shutdown().await;
    server_handle.abort();
    decoy_handle.abort();
}

#[tokio::test]
async fn unix_h2c_backend_refusal_relays_status_headers_and_body() {
    let (_dir, root, uid) = prepare_admitted_socket_dir();
    let (sock_path, listener) = bind_admitted_unix_socket(&root, "app-refuse.sock");
    let (requests, _observed, server_handle) = spawn_h2c_uds_server(
        listener,
        true,
        Arc::new(H2cServerBehavior::Refuse {
            status: StatusCode::FORBIDDEN,
            headers: vec![
                ("content-type".to_string(), "application/json".to_string()),
                ("x-deny-reason".to_string(), "room-closed".to_string()),
            ],
            body: Bytes::from_static(br#"{"denied":"room"}"#),
        }),
    );

    let harness = TestProxyHarness::start(&sock_path, &root, uid, 15006, false, 2_000, true).await;

    let (status, headers, body) = send_raw_h1_ws_upgrade(harness.addr, "/ws/private").await;
    assert_eq!(status, 403);
    assert_eq!(
        headers.get("x-deny-reason").map(String::as_str),
        Some("room-closed")
    );
    assert_eq!(body, r#"{"denied":"room"}"#);
    assert_eq!(
        requests.load(Ordering::SeqCst),
        1,
        "post-wire backend 403 refusal must not be connect-retried"
    );

    harness.shutdown().await;
    server_handle.abort();
}

#[tokio::test]
async fn unix_h2c_websocket_silent_peer_and_stalled_upgrade_bound_deadline_and_never_replay_post_wire()
 {
    // Case A: Silent Unix socket (never sends HTTP/2 SETTINGS) -> 504 within single budget.
    let (_dir_a, root_a, uid_a) = prepare_admitted_socket_dir();
    let (sock_a, listener_a) = bind_admitted_unix_socket(&root_a, "silent.sock");
    let silent_handle = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = listener_a.accept().await {
            held.push(s);
        }
    });
    let harness_a =
        TestProxyHarness::start(&sock_a, &root_a, uid_a, 15006, false, 200, false).await;
    let start_a = tokio::time::Instant::now();
    let (status_a, _, _) = send_raw_h1_ws_upgrade(harness_a.addr, "/ws").await;
    assert_eq!(status_a, 504, "silent h2c peer must return 504");
    assert!(
        start_a.elapsed() < Duration::from_secs(2),
        "silent peer timeout must stay bounded by backend_connect_timeout_ms"
    );
    harness_a.shutdown().await;
    silent_handle.abort();

    // Case B: Peer completes SETTINGS + Extended CONNECT, then stalls response head ->
    // post-wire WebSocketHandshakeTimeout (504) and NEVER connect-retried even with retry=true.
    let (_dir_b, root_b, uid_b) = prepare_admitted_socket_dir();
    let (sock_b, listener_b) = bind_admitted_unix_socket(&root_b, "stall.sock");
    let (requests_b, _obs_b, server_b) = spawn_h2c_uds_server(
        listener_b,
        true,
        Arc::new(H2cServerBehavior::StallResponseHead),
    );
    let harness_b = TestProxyHarness::start(&sock_b, &root_b, uid_b, 15006, false, 250, true).await;
    let (status_b, _, _) = send_raw_h1_ws_upgrade(harness_b.addr, "/ws").await;
    assert_eq!(
        status_b, 504,
        "stalled Extended CONNECT response head must return 504"
    );
    assert_eq!(
        requests_b.load(Ordering::SeqCst),
        1,
        "post-wire Extended CONNECT timeout must NEVER be retried under retry_on_connect_failure"
    );
    harness_b.shutdown().await;
    server_b.abort();
}

#[tokio::test]
async fn unix_h2c_websocket_driver_is_drained_by_pool_shutdown() {
    let (_dir, root, uid) = prepare_admitted_socket_dir();
    let (sock_path, listener) = bind_admitted_unix_socket(&root, "drain.sock");
    let (_requests, _observed, server_handle) = spawn_h2c_uds_server(
        listener,
        true,
        Arc::new(H2cServerBehavior::EchoWebSocket {
            status: StatusCode::OK,
            response_headers: Vec::new(),
        }),
    );

    let harness = TestProxyHarness::start(&sock_path, &root, uid, 15006, false, 2_000, false).await;
    let req = format!("ws://{}/ws/drain", harness.addr)
        .into_client_request()
        .expect("ws client request");
    let (mut ws, _resp) = connect_async(req).await.expect("connect ws");
    ws.send(Message::Text("alive".into())).await.expect("send");
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Text("H2C-ECHO:alive".into())
    );
    assert_eq!(harness.state.unix_backend_pool.tracked_drivers(), 1);
    assert_eq!(
        harness
            .state
            .unix_backend_pool
            .stats()
            .open_physical_connections,
        1
    );

    // Trigger gateway shutdown and pool drain while the WebSocket session is open.
    let _ = harness.shutdown_tx.send(true);
    let drain_res = tokio::time::timeout(
        Duration::from_secs(5),
        harness.state.unix_backend_pool.shutdown_drain(),
    )
    .await;
    assert!(
        drain_res.is_ok(),
        "pool shutdown_drain must complete cleanly for active h2c WebSocket drivers"
    );
    assert_eq!(harness.state.unix_backend_pool.tracked_drivers(), 0);
    assert_eq!(
        harness
            .state
            .unix_backend_pool
            .stats()
            .open_physical_connections,
        0
    );

    drop(ws);
    let _ = tokio::time::timeout(Duration::from_secs(5), harness.server_handle).await;
    server_handle.abort();
}

#[tokio::test]
async fn unix_h2c_websocket_stalled_reader_releases_driver_and_single_slot_without_shutdown() {
    let (_dir, root, uid) = prepare_admitted_socket_dir();
    let (sock_path, listener) = bind_admitted_unix_socket(&root, "stalled-reader.sock");

    let conn_seq = Arc::new(AtomicUsize::new(0));
    let conn_seq_bg = Arc::clone(&conn_seq);
    let server_handle = tokio::spawn(async move {
        let mut parked_streams = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            let seq = conn_seq_bg.fetch_add(1, Ordering::SeqCst);
            if seq == 0 {
                // Connection 0: advertise a large H2 flow-control window so
                // outbound WebSocket writes reach and fill the kernel UDS send
                // buffer, accept Extended CONNECT with 200 OK, then stop
                // polling the `h2` connection completely so the client's driver
                // is stuck on pending writes / codec flush without its bounded
                // cancellation guard.
                let mut builder = h2::server::Builder::new();
                builder
                    .initial_window_size(4 * 1024 * 1024)
                    .initial_connection_window_size(4 * 1024 * 1024)
                    .enable_connect_protocol();
                let Ok(mut conn) = builder.handshake::<_, Bytes>(stream).await else {
                    continue;
                };
                if let Some(Ok((req, mut respond))) = conn.accept().await {
                    let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                    let send = respond.send_response(resp, false).expect("send 200");
                    // Pump briefly so the 200 HEADERS frame reaches the proxy,
                    // then stop polling `conn` while keeping it alive.
                    let _ = tokio::time::timeout(Duration::from_millis(50), conn.accept()).await;
                    parked_streams.push((conn, req, send));
                }
            } else {
                // Connection 1+: normal WebSocket echo server proving the single
                // physical-connection slot was released and is reusable.
                tokio::spawn(async move {
                    let mut builder = h2::server::Builder::new();
                    builder.enable_connect_protocol();
                    let Ok(mut conn) = builder.handshake::<_, Bytes>(stream).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        tokio::spawn(async move {
                            let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                            let Ok(send) = respond.send_response(resp, false) else {
                                return;
                            };
                            let io = H2StreamIo::new(req.into_body(), send);
                            let mut ws =
                                WebSocketStream::from_raw_socket(io, Role::Server, None).await;
                            while let Some(Ok(Message::Text(text))) = ws.next().await {
                                let _ = ws
                                    .send(Message::Text(format!("RECOVERED:{text}").into()))
                                    .await;
                            }
                        });
                    }
                });
            }
        }
        // Keep stalled connections alive until the test aborts this task.
        let _keep = parked_streams;
        tokio::time::sleep(Duration::from_secs(30)).await;
    });

    // Enforce a strict per-target cap of 1 physical Unix connection.
    let harness = TestProxyHarness::start_with_options(
        &sock_path,
        &root,
        uid,
        15006,
        false,
        2_000,
        false,
        Some(1),
    )
    .await;

    let req1 = format!("ws://{}/ws/stall", harness.addr)
        .into_client_request()
        .expect("ws req 1");
    let (mut ws1, _resp1) = connect_async(req1).await.expect("connect ws 1");
    // Pump outbound WebSocket frames while the backend is not reading so the
    // dedicated h2c driver fills the kernel UDS socket buffer and accumulates
    // pending outbound writes.
    let big_payload = vec![b'x'; 64 * 1024];
    for _ in 0..32 {
        if tokio::time::timeout(
            Duration::from_millis(50),
            ws1.send(Message::Binary(big_payload.clone().into())),
        )
        .await
        .is_err()
        {
            break;
        }
    }
    assert_eq!(harness.state.unix_backend_pool.tracked_drivers(), 1);
    // Abruptly terminate the client session without calling `shutdown_drain()`.
    drop(ws1);

    // Wait for the relay idle timeout (1s) + dedicated driver teardown grace
    // (250ms) to release both the driver task and the single physical-connection
    // slot without invoking `shutdown_drain()`.
    let release_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let stats = harness.state.unix_backend_pool.stats();
        if harness.state.unix_backend_pool.tracked_drivers() == 0
            && stats.open_physical_connections == 0
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < release_deadline,
            "stalled backend must not pin dedicated h2c driver or slot; drivers={}, open={}",
            harness.state.unix_backend_pool.tracked_drivers(),
            stats.open_physical_connections
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // With cap=1, a second session MUST now succeed cleanly.
    let req2 = format!("ws://{}/ws/recovered", harness.addr)
        .into_client_request()
        .expect("ws req 2");
    let (mut ws2, _resp2) = connect_async(req2).await.expect("connect ws 2");
    ws2.send(Message::Text("ok".into()))
        .await
        .expect("send ws 2");
    assert_eq!(
        ws2.next().await.unwrap().unwrap(),
        Message::Text("RECOVERED:ok".into())
    );
    drop(ws2);

    harness.shutdown().await;
    server_handle.abort();
}

#[tokio::test]
async fn unix_h2c_delayed_extended_connect_settings_past_deadline_returns_504_and_sends_zero_connect()
 {
    let (_dir, root, uid) = prepare_admitted_socket_dir();
    let (sock_path, listener) = bind_admitted_unix_socket(&root, "delayed-settings.sock");
    let connect_frames_seen = Arc::new(AtomicUsize::new(0));
    let connect_frames_bg = Arc::clone(&connect_frames_seen);

    // Raw h2c server: reads the client preface, sends an initial empty SETTINGS
    // frame (without SETTINGS_ENABLE_CONNECT_PROTOCOL) so `await_peer_settings`
    // completes, then sits silent past the proxy's tight 25ms establishment
    // deadline and verifies no HEADERS/CONNECT frame is ever sent.
    let server_handle = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let connect_frames_conn = Arc::clone(&connect_frames_bg);
            tokio::spawn(async move {
                // Read 24-byte HTTP/2 client connection preface.
                let mut preface = [0u8; 24];
                if stream.read_exact(&mut preface).await.is_err() {
                    return;
                }
                // Send an empty server SETTINGS frame (9-byte header: len=0, type=0x04, flags=0, stream=0).
                let empty_settings: [u8; 9] = [0, 0, 0, 0x04, 0x00, 0, 0, 0, 0];
                if stream.write_all(&empty_settings).await.is_err() {
                    return;
                }
                // Drain subsequent client frames (SETTINGS, SETTINGS ACK, WINDOW_UPDATE)
                // and count any HEADERS frame (type 0x01) — there must be ZERO.
                let mut header = [0u8; 9];
                while tokio::time::timeout(
                    Duration::from_millis(200),
                    stream.read_exact(&mut header),
                )
                .await
                .is_ok_and(|r| r.is_ok())
                {
                    let len = ((header[0] as usize) << 16)
                        | ((header[1] as usize) << 8)
                        | (header[2] as usize);
                    let frame_type = header[3];
                    if frame_type == 0x01 {
                        connect_frames_conn.fetch_add(1, Ordering::SeqCst);
                    }
                    let mut payload = vec![0u8; len];
                    if len > 0 && stream.read_exact(&mut payload).await.is_err() {
                        break;
                    }
                }
            });
            held.push(());
        }
    });

    // 25ms connect timeout is shorter than the ~50ms capability polling window,
    // so the establishment deadline expires during capability negotiation.
    let harness = TestProxyHarness::start(&sock_path, &root, uid, 15006, false, 25, false).await;

    let (status, _, _) = send_raw_h1_ws_upgrade(harness.addr, "/ws/delayed").await;
    assert_eq!(
        status, 504,
        "establishment deadline expiring during SETTINGS capability wait must return 504, not 502"
    );
    assert_eq!(
        connect_frames_seen.load(Ordering::SeqCst),
        0,
        "expired establishment deadline must never dispatch an Extended CONNECT HEADERS frame"
    );

    harness.shutdown().await;
    server_handle.abort();
}

#[tokio::test]
async fn unix_h2c_pre_wire_close_after_settings_is_classified_pre_wire_and_retried() {
    let (_dir, root, uid) = prepare_admitted_socket_dir();
    let (sock_path, listener) = bind_admitted_unix_socket(&root, "prewire-close.sock");
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_bg = Arc::clone(&accepted);

    let server_handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let seq = accepted_bg.fetch_add(1, Ordering::SeqCst);
            if seq == 0 {
                // Connection 0: send valid initial SETTINGS (with
                // SETTINGS_ENABLE_CONNECT_PROTOCOL=1) and immediately follow
                // with GOAWAY(NO_ERROR) + EOF before any CONNECT stream can be
                // dispatched.
                tokio::spawn(async move {
                    let mut preface = [0u8; 24];
                    if stream.read_exact(&mut preface).await.is_err() {
                        return;
                    }
                    // SETTINGS frame with ID=0x0008 (ENABLE_CONNECT_PROTOCOL), value=1 (6 bytes payload).
                    let settings: [u8; 15] =
                        [0, 0, 6, 0x04, 0x00, 0, 0, 0, 0, 0x00, 0x08, 0, 0, 0, 1];
                    // GOAWAY frame: len=8, type=0x07, flags=0, stream=0, last_stream_id=0, error=NO_ERROR.
                    let goaway: [u8; 17] =
                        [0, 0, 8, 0x07, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                    let _ = stream.write_all(&settings).await;
                    let _ = stream.write_all(&goaway).await;
                    let _ = stream.shutdown().await;
                });
            } else {
                // Connection 1: healthy RFC 8441 echo server.
                tokio::spawn(async move {
                    let mut builder = h2::server::Builder::new();
                    builder.enable_connect_protocol();
                    let Ok(mut conn) = builder.handshake::<_, Bytes>(stream).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        tokio::spawn(async move {
                            let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                            let Ok(send) = respond.send_response(resp, false) else {
                                return;
                            };
                            let io = H2StreamIo::new(req.into_body(), send);
                            let mut ws =
                                WebSocketStream::from_raw_socket(io, Role::Server, None).await;
                            while let Some(Ok(Message::Text(text))) = ws.next().await {
                                let _ = ws
                                    .send(Message::Text(format!("RETRIED:{text}").into()))
                                    .await;
                            }
                        });
                    }
                });
            }
        }
    });

    let harness = TestProxyHarness::start(&sock_path, &root, uid, 15006, false, 2_000, true).await;
    let req = format!("ws://{}/ws/retry", harness.addr)
        .into_client_request()
        .expect("ws req");
    let (mut ws, resp) = connect_async(req)
        .await
        .expect("pre-wire GOAWAY after SETTINGS must be retried to healthy connection");
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    ws.send(Message::Text("ping".into())).await.expect("send");
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Text("RETRIED:ping".into())
    );
    assert!(
        accepted.load(Ordering::SeqCst) >= 2,
        "expected retry onto second UDS connection after pre-wire GOAWAY"
    );

    drop(ws);
    harness.shutdown().await;
    server_handle.abort();
}

#[tokio::test]
async fn unix_h2c_rejects_unoffered_or_multiple_subprotocols_and_unoffered_extensions() {
    // Case A: Backend selects an unoffered Sec-WebSocket-Protocol -> 502, never retried.
    let (_dir_a, root_a, uid_a) = prepare_admitted_socket_dir();
    let (sock_a, listener_a) = bind_admitted_unix_socket(&root_a, "bad-proto.sock");
    let (req_a, _obs_a, server_a) = spawn_h2c_uds_server(
        listener_a,
        true,
        Arc::new(H2cServerBehavior::EchoWebSocket {
            status: StatusCode::OK,
            response_headers: vec![("sec-websocket-protocol".to_string(), "evil".to_string())],
        }),
    );
    let harness_a =
        TestProxyHarness::start(&sock_a, &root_a, uid_a, 15006, false, 2_000, true).await;
    let (status_a, _, _) = send_raw_h1_ws_upgrade_with_headers(
        harness_a.addr,
        "/ws",
        &[("Sec-WebSocket-Protocol", "chat.v1")],
    )
    .await;
    assert_eq!(status_a, 502, "unoffered subprotocol must fail closed 502");
    assert_eq!(
        req_a.load(Ordering::SeqCst),
        1,
        "post-wire subprotocol mismatch must not be retried"
    );
    harness_a.shutdown().await;
    server_a.abort();

    // Case B: Backend returns multiple comma-separated subprotocols -> 502, never retried.
    let (_dir_b, root_b, uid_b) = prepare_admitted_socket_dir();
    let (sock_b, listener_b) = bind_admitted_unix_socket(&root_b, "multi-proto.sock");
    let (req_b, _obs_b, server_b) = spawn_h2c_uds_server(
        listener_b,
        true,
        Arc::new(H2cServerBehavior::EchoWebSocket {
            status: StatusCode::OK,
            response_headers: vec![(
                "sec-websocket-protocol".to_string(),
                "chat.v1, other".to_string(),
            )],
        }),
    );
    let harness_b =
        TestProxyHarness::start(&sock_b, &root_b, uid_b, 15006, false, 2_000, true).await;
    let (status_b, _, _) = send_raw_h1_ws_upgrade_with_headers(
        harness_b.addr,
        "/ws",
        &[("Sec-WebSocket-Protocol", "chat.v1, other")],
    )
    .await;
    assert_eq!(
        status_b, 502,
        "multiple selected subprotocols must fail closed 502"
    );
    assert_eq!(req_b.load(Ordering::SeqCst), 1);
    harness_b.shutdown().await;
    server_b.abort();

    // Case C: Backend returns unsolicited Sec-WebSocket-Extensions (default strip mode) -> 502.
    let (_dir_c, root_c, uid_c) = prepare_admitted_socket_dir();
    let (sock_c, listener_c) = bind_admitted_unix_socket(&root_c, "bad-ext.sock");
    let (req_c, _obs_c, server_c) = spawn_h2c_uds_server(
        listener_c,
        true,
        Arc::new(H2cServerBehavior::EchoWebSocket {
            status: StatusCode::OK,
            response_headers: vec![(
                "sec-websocket-extensions".to_string(),
                "permessage-deflate".to_string(),
            )],
        }),
    );
    let harness_c =
        TestProxyHarness::start(&sock_c, &root_c, uid_c, 15006, false, 2_000, true).await;
    let (status_c, _, _) = send_raw_h1_ws_upgrade_with_headers(
        harness_c.addr,
        "/ws",
        &[("Sec-WebSocket-Extensions", "permessage-deflate")],
    )
    .await;
    assert_eq!(
        status_c, 502,
        "unsolicited backend Sec-WebSocket-Extensions must fail closed 502"
    );
    assert_eq!(req_c.load(Ordering::SeqCst), 1);
    harness_c.shutdown().await;
    server_c.abort();
}

#[tokio::test]
async fn unix_h2c_accepts_non_200_2xx_extended_connect_response() {
    let (_dir, root, uid) = prepare_admitted_socket_dir();
    let (sock_path, listener) = bind_admitted_unix_socket(&root, "app-201.sock");
    let (_requests, _observed, server_handle) = spawn_h2c_uds_server(
        listener,
        true,
        Arc::new(H2cServerBehavior::EchoWebSocket {
            status: StatusCode::CREATED,
            response_headers: vec![("sec-websocket-protocol".to_string(), "chat.v1".to_string())],
        }),
    );

    let harness = TestProxyHarness::start(&sock_path, &root, uid, 15006, false, 2_000, false).await;
    let mut req = format!("ws://{}/ws/created", harness.addr)
        .into_client_request()
        .expect("ws req");
    req.headers_mut()
        .insert("sec-websocket-protocol", "chat.v1".parse().unwrap());
    let (mut ws, resp) = connect_async(req)
        .await
        .expect("RFC 9113 §8.5 / RFC 8441 §4 201 Created CONNECT must succeed");
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        resp.headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok()),
        Some("chat.v1")
    );
    ws.send(Message::Text("two-oh-one".into()))
        .await
        .expect("send");
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Text("H2C-ECHO:two-oh-one".into())
    );
    drop(ws);

    harness.shutdown().await;
    server_handle.abort();
}

#[tokio::test]
async fn unix_h2c_passthrough_rejects_malformed_and_duplicate_permessage_deflate_answers() {
    for (label, bad_answer) in [
        (
            "window-bits-99",
            "permessage-deflate; server_max_window_bits=99",
        ),
        ("malformed-eq", "permessage-deflate; =invalid"),
        ("duplicate-ext", "permessage-deflate, permessage-deflate"),
    ] {
        let (_dir, root, uid) = prepare_admitted_socket_dir();
        let (sock_path, listener) =
            bind_admitted_unix_socket(&root, &format!("bad-deflate-{label}.sock"));
        let (requests, _observed, server_handle) = spawn_h2c_uds_server(
            listener,
            true,
            Arc::new(H2cServerBehavior::EchoWebSocket {
                status: StatusCode::OK,
                response_headers: vec![(
                    "sec-websocket-extensions".to_string(),
                    bad_answer.to_string(),
                )],
            }),
        );
        let harness = TestProxyHarness::start_with_deflate(
            &sock_path,
            &root,
            uid,
            15006,
            false,
            2_000,
            true,
            None,
            Some("passthrough"),
        )
        .await;
        let (status, _, _) = send_raw_h1_ws_upgrade_with_headers(
            harness.addr,
            "/ws/deflate",
            &[("Sec-WebSocket-Extensions", "permessage-deflate")],
        )
        .await;
        assert_eq!(
            status, 502,
            "passthrough mode must reject malformed/duplicate extension answer {bad_answer:?}"
        );
        assert_eq!(
            requests.load(Ordering::SeqCst),
            1,
            "post-wire malformed extension answer {bad_answer:?} must not be retried"
        );
        harness.shutdown().await;
        server_handle.abort();
    }

    // RFC 7692 §7.2.1 positive case: client_max_window_bits in the offer is a
    // hint, so a backend answering with a larger valid 8..=15 value (10 -> 12)
    // must succeed in passthrough mode.
    let (_dir, root, uid) = prepare_admitted_socket_dir();
    let (sock_path, listener) = bind_admitted_unix_socket(&root, "valid-deflate-hint.sock");
    let (_requests, _observed, server_handle) = spawn_h2c_uds_server(
        listener,
        true,
        Arc::new(H2cServerBehavior::EchoWebSocket {
            status: StatusCode::OK,
            response_headers: vec![(
                "sec-websocket-extensions".to_string(),
                "permessage-deflate; client_max_window_bits=12".to_string(),
            )],
        }),
    );
    let harness = TestProxyHarness::start_with_deflate(
        &sock_path,
        &root,
        uid,
        15006,
        false,
        2_000,
        false,
        None,
        Some("passthrough"),
    )
    .await;
    let mut req = format!("ws://{}/ws/deflate-ok", harness.addr)
        .into_client_request()
        .expect("ws req");
    req.headers_mut().insert(
        "sec-websocket-extensions",
        "permessage-deflate; client_max_window_bits=10"
            .parse()
            .unwrap(),
    );
    let (mut ws, resp) = connect_async(req)
        .await
        .expect("RFC 7692 §7.2.1 larger client_max_window_bits answer must succeed");
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        resp.headers()
            .get("sec-websocket-extensions")
            .and_then(|v| v.to_str().ok()),
        Some("permessage-deflate; client_max_window_bits=12")
    );
    ws.send(Message::Text("hint-ok".into()))
        .await
        .expect("send");
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Text("H2C-ECHO:hint-ok".into())
    );
    drop(ws);
    harness.shutdown().await;
    server_handle.abort();
}

#[tokio::test]
async fn unix_h2c_close_during_settings_polling_is_classified_pre_wire_and_retried() {
    let (_dir, root, uid) = prepare_admitted_socket_dir();
    let (sock_path, listener) = bind_admitted_unix_socket(&root, "poll-drop.sock");
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_bg = Arc::clone(&accepted);

    let server_handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let seq = accepted_bg.fetch_add(1, Ordering::SeqCst);
            if seq == 0 {
                // Connection 0: send empty SETTINGS (NO ENABLE_CONNECT_PROTOCOL)
                // so the proxy enters the capability polling loop, wait briefly,
                // then send GOAWAY + EOF. The proxy must classify this as a
                // pre-wire transport failure (`H2cRawHandshake`) and retry, not
                // misreport `ExtendedConnectUnsupported`.
                tokio::spawn(async move {
                    let mut preface = [0u8; 24];
                    if stream.read_exact(&mut preface).await.is_err() {
                        return;
                    }
                    let empty_settings: [u8; 9] = [0, 0, 0, 0x04, 0x00, 0, 0, 0, 0];
                    if stream.write_all(&empty_settings).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(8)).await;
                    let goaway: [u8; 17] =
                        [0, 0, 8, 0x07, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                    let _ = stream.write_all(&goaway).await;
                    let _ = stream.shutdown().await;
                });
            } else {
                tokio::spawn(async move {
                    let mut builder = h2::server::Builder::new();
                    builder.enable_connect_protocol();
                    let Ok(mut conn) = builder.handshake::<_, Bytes>(stream).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        tokio::spawn(async move {
                            let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                            let Ok(send) = respond.send_response(resp, false) else {
                                return;
                            };
                            let io = H2StreamIo::new(req.into_body(), send);
                            let mut ws =
                                WebSocketStream::from_raw_socket(io, Role::Server, None).await;
                            while let Some(Ok(Message::Text(text))) = ws.next().await {
                                let _ = ws
                                    .send(Message::Text(format!("POLL-RETRIED:{text}").into()))
                                    .await;
                            }
                        });
                    }
                });
            }
        }
    });

    let harness = TestProxyHarness::start(&sock_path, &root, uid, 15006, false, 2_000, true).await;
    let req = format!("ws://{}/ws/poll-retry", harness.addr)
        .into_client_request()
        .expect("ws req");
    let (mut ws, resp) = connect_async(req)
        .await
        .expect("connection loss during SETTINGS polling must be retried pre-wire");
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    ws.send(Message::Text("hi".into())).await.expect("send");
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Text("POLL-RETRIED:hi".into())
    );
    assert!(accepted.load(Ordering::SeqCst) >= 2);

    drop(ws);
    harness.shutdown().await;
    server_handle.abort();
}

#[tokio::test]
async fn unix_h2c_zero_max_concurrent_streams_times_out_pre_wire_and_retries() {
    let (_dir, root, uid) = prepare_admitted_socket_dir();
    let (sock_path, listener) = bind_admitted_unix_socket(&root, "zero-streams.sock");
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_bg = Arc::clone(&accepted);
    let headers_on_zero_cap = Arc::new(AtomicUsize::new(0));
    let headers_on_zero_cap_bg = Arc::clone(&headers_on_zero_cap);

    let server_handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let seq = accepted_bg.fetch_add(1, Ordering::SeqCst);
            if seq == 0 {
                // Connection 0: advertise ENABLE_CONNECT_PROTOCOL=1 AND
                // MAX_CONCURRENT_STREAMS=0, then keep the socket open past the
                // connect timeout without ever granting stream capacity.
                let headers_counter = Arc::clone(&headers_on_zero_cap_bg);
                tokio::spawn(async move {
                    let mut preface = [0u8; 24];
                    if stream.read_exact(&mut preface).await.is_err() {
                        return;
                    }
                    // SETTINGS frame with 2 parameters (12 bytes payload):
                    //   ID=0x0003 (MAX_CONCURRENT_STREAMS) = 0
                    //   ID=0x0008 (ENABLE_CONNECT_PROTOCOL) = 1
                    let settings: [u8; 21] = [
                        0, 0, 12, 0x04, 0x00, 0, 0, 0, 0, // frame header
                        0x00, 0x03, 0, 0, 0, 0, // MAX_CONCURRENT_STREAMS = 0
                        0x00, 0x08, 0, 0, 0, 1, // ENABLE_CONNECT_PROTOCOL = 1
                    ];
                    if stream.write_all(&settings).await.is_err() {
                        return;
                    }
                    let mut frame_hdr = [0u8; 9];
                    while tokio::time::timeout(
                        Duration::from_millis(400),
                        stream.read_exact(&mut frame_hdr),
                    )
                    .await
                    .is_ok_and(|r| r.is_ok())
                    {
                        let len = ((frame_hdr[0] as usize) << 16)
                            | ((frame_hdr[1] as usize) << 8)
                            | (frame_hdr[2] as usize);
                        if frame_hdr[3] == 0x01 {
                            headers_counter.fetch_add(1, Ordering::SeqCst);
                        }
                        let mut payload = vec![0u8; len];
                        if len > 0 && stream.read_exact(&mut payload).await.is_err() {
                            break;
                        }
                    }
                });
            } else {
                // Connection 1: healthy RFC 8441 echo server.
                tokio::spawn(async move {
                    let mut builder = h2::server::Builder::new();
                    builder.enable_connect_protocol();
                    let Ok(mut conn) = builder.handshake::<_, Bytes>(stream).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        tokio::spawn(async move {
                            let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                            let Ok(send) = respond.send_response(resp, false) else {
                                return;
                            };
                            let io = H2StreamIo::new(req.into_body(), send);
                            let mut ws =
                                WebSocketStream::from_raw_socket(io, Role::Server, None).await;
                            while let Some(Ok(Message::Text(text))) = ws.next().await {
                                let _ = ws
                                    .send(Message::Text(format!("CAP-RETRIED:{text}").into()))
                                    .await;
                            }
                        });
                    }
                });
            }
        }
    });

    // Tight 120ms establishment budget + retry enabled: Connection 0 hits pre-wire
    // H2HandshakeTimeout waiting for positive MAX_CONCURRENT_STREAMS, dispatches
    // zero HEADERS frames, and retries cleanly onto Connection 1.
    let harness = TestProxyHarness::start(&sock_path, &root, uid, 15006, false, 120, true).await;
    let req = format!("ws://{}/ws/zero-cap", harness.addr)
        .into_client_request()
        .expect("ws req");
    let (mut ws, resp) = connect_async(req)
        .await
        .expect("zero MAX_CONCURRENT_STREAMS timeout must stay pre-wire and retry");
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    ws.send(Message::Text("ok".into())).await.expect("send");
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Text("CAP-RETRIED:ok".into())
    );
    assert_eq!(
        headers_on_zero_cap.load(Ordering::SeqCst),
        0,
        "zero MAX_CONCURRENT_STREAMS peer must never receive a CONNECT HEADERS frame"
    );
    assert!(accepted.load(Ordering::SeqCst) >= 2);

    drop(ws);
    harness.shutdown().await;
    server_handle.abort();
}
