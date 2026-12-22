//! Functional tests for `Early-Data` admission.
//!
//! `FERRUM_TLS_EARLY_DATA_METHODS` is parsed in config tests, but the live
//! gateway path also needs coverage because H1/H2 requests are rejected before
//! routing when a replay-unsafe method arrives with `Early-Data`. The presence
//! of the field decides, not its value or spelling (RFC 8470 section 5.1), and
//! an admitted request carries exactly one `Early-Data: 1` to the backend. An
//! RFC 8441 Extended CONNECT WebSocket is gated on its wire method `CONNECT`,
//! not on the `GET` that route and plugin method policy see (issue #6107).

use crate::scaffolding::port_registry::TestSocket;

use crate::common::TestGateway;

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::sleep;

async fn start_counting_http_backend(
    listener: TcpListener,
    hits: Arc<AtomicUsize>,
    heads: Arc<Mutex<Vec<String>>>,
) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            continue;
        };
        let hits = Arc::clone(&hits);
        let heads = Arc::clone(&heads);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let n = match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await
            {
                Ok(Ok(n)) if n > 0 => n,
                _ => return,
            };
            let request = String::from_utf8_lossy(&buf[..n]);
            if !request.contains(" /early ") {
                let _ = stream.shutdown().await;
                return;
            }

            heads.lock().expect("heads lock").push(request.into_owned());
            hits.fetch_add(1, Ordering::SeqCst);
            let response = "HTTP/1.1 200 OK\r\n\
                            Content-Length: 2\r\n\
                            Content-Type: text/plain\r\n\
                            Connection: close\r\n\
                            \r\n\
                            ok";
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        });
    }
}

fn build_config(backend_port: u16) -> String {
    format!(
        r#"version: "1"
proxies:
  - id: "early-data"
    listen_path: "/early"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {backend_port}
    strip_listen_path: false
    pool_enable_http2: false

consumers: []
plugin_configs: []
"#
    )
}

struct EarlyDataHarness {
    gateway: TestGateway,
    hits: Arc<AtomicUsize>,
    heads: Arc<Mutex<Vec<String>>>,
    backend_task: tokio::task::JoinHandle<()>,
}

impl EarlyDataHarness {
    async fn new(allowed_methods: Option<&str>) -> Self {
        let backend_listener = TcpListener::bind_test("127.0.0.1:0")
            .await
            .expect("bind backend");
        let backend_port = backend_listener.local_addr().expect("backend addr").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let heads = Arc::new(Mutex::new(Vec::new()));
        let backend_task = tokio::spawn(start_counting_http_backend(
            backend_listener,
            Arc::clone(&hits),
            Arc::clone(&heads),
        ));
        sleep(Duration::from_millis(100)).await;

        let mut builder = TestGateway::builder()
            .mode_file(build_config(backend_port))
            .log_level("warn");
        if let Some(methods) = allowed_methods {
            builder = builder.env("FERRUM_TLS_EARLY_DATA_METHODS", methods);
        }
        let gateway = builder.spawn().await.expect("start gateway");
        gateway
            .wait_for_proxy_port(Duration::from_secs(10))
            .await
            .expect("proxy port ready");

        Self {
            gateway,
            hits,
            heads,
            backend_task,
        }
    }

    fn url(&self) -> String {
        self.gateway.proxy_url("/early")
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    /// Every `Early-Data` field line, in any spelling, of the last request the
    /// backend received.
    fn last_backend_early_data(&self) -> Vec<(String, String)> {
        let heads = self.heads.lock().expect("heads lock");
        let head = heads.last().expect("the backend received a request");
        head.lines()
            .skip(1)
            .take_while(|line| !line.is_empty())
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_string()))
            .filter(|(name, _)| name.replace('_', "-") == "early-data")
            .collect()
    }
}

impl Drop for EarlyDataHarness {
    fn drop(&mut self) {
        self.backend_task.abort();
    }
}

#[ignore]
#[tokio::test]
async fn functional_early_data_h1_enforces_configured_methods() {
    let h = EarlyDataHarness::new(Some("GET")).await;
    let client = reqwest::Client::builder()
        .http1_only()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("h1 client");

    let allowed = client
        .get(h.url())
        .header("Early-Data", "1")
        .send()
        .await
        .expect("early-data GET");
    assert_eq!(allowed.status(), reqwest::StatusCode::OK);
    assert_eq!(allowed.text().await.expect("allowed body"), "ok");
    assert_eq!(h.hits(), 1, "allowed early-data GET should reach backend");

    let rejected = client
        .post(h.url())
        .header("Early-Data", "1")
        .send()
        .await
        .expect("early-data POST");
    assert_eq!(rejected.status(), reqwest::StatusCode::TOO_EARLY);
    let body = rejected.text().await.expect("rejected body");
    assert!(
        body.contains("Method not allowed in 0-RTT early data"),
        "unexpected 425 body: {body}"
    );
    assert_eq!(
        h.hits(),
        1,
        "rejected early-data POST must not reach backend"
    );
}

#[ignore]
#[tokio::test]
async fn functional_early_data_h2_enforces_configured_methods() {
    let h = EarlyDataHarness::new(Some("GET")).await;
    let client = reqwest::Client::builder()
        .http2_prior_knowledge()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("h2c client");

    let rejected = client
        .post(h.url())
        .header("Early-Data", "1")
        .send()
        .await
        .expect("early-data H2 POST");
    assert_eq!(rejected.version(), reqwest::Version::HTTP_2);
    assert_eq!(rejected.status(), reqwest::StatusCode::TOO_EARLY);
    let body = rejected.text().await.expect("rejected body");
    assert!(
        body.contains("Method not allowed in 0-RTT early data"),
        "unexpected H2 425 body: {body}"
    );
    assert_eq!(
        h.hits(),
        0,
        "rejected H2 early-data POST must not reach backend"
    );
}

type Field = (&'static str, &'static str);

/// Shapes of a relayed `Early-Data` field beside the plain `Early-Data: 1`. RFC
/// 8470 section 5.1 has a server read each of them as that value.
const OTHER_EARLY_DATA_SHAPES: &[(&str, &[Field])] = &[
    ("a lone zero", &[("Early-Data", "0")]),
    (
        "repeated lines, zero first",
        &[("Early-Data", "0"), ("Early-Data", "1")],
    ),
    (
        "repeated lines, zero last",
        &[("Early-Data", "1"), ("Early-Data", "0")],
    ),
    ("a joined list", &[("Early-Data", "0, 1")]),
    ("an underscore spelling", &[("Early_Data", "1")]),
    (
        "both spellings",
        &[("Early-Data", "0"), ("early_data", "1")],
    ),
];

async fn send_with_fields(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: String,
    fields: &[Field],
) -> reqwest::Response {
    let mut request = client.request(method, url);
    for (name, value) in fields {
        request = request.header(*name, *value);
    }
    request.send().await.expect("early-data request")
}

/// The method gate and the backend must agree on whether the request is early
/// data, whatever shape the relayed field has.
#[ignore]
#[tokio::test]
async fn functional_early_data_every_field_shape_is_gated_on_h1_and_h2() {
    let h = EarlyDataHarness::new(Some("GET")).await;
    let h1 = reqwest::Client::builder()
        .http1_only()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("h1 client");
    let h2 = reqwest::Client::builder()
        .http2_prior_knowledge()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("h2c client");

    let mut admitted = 0;
    for (protocol, client) in [("HTTP/1.1", &h1), ("HTTP/2", &h2)] {
        for (shape, fields) in OTHER_EARLY_DATA_SHAPES {
            let refused = send_with_fields(client, reqwest::Method::POST, h.url(), fields).await;
            assert_eq!(
                refused.status(),
                reqwest::StatusCode::TOO_EARLY,
                "{protocol}, {shape}: a method outside the list must be refused"
            );
            assert_eq!(
                h.hits(),
                admitted,
                "{protocol}, {shape}: a refused request must not reach the backend"
            );

            let allowed = send_with_fields(client, reqwest::Method::GET, h.url(), fields).await;
            assert_eq!(
                allowed.status(),
                reqwest::StatusCode::OK,
                "{protocol}, {shape}: a listed method must be admitted"
            );
            admitted += 1;
            assert_eq!(h.hits(), admitted, "{protocol}, {shape}");
            assert_eq!(
                h.last_backend_early_data(),
                vec![("early-data".to_string(), "1".to_string())],
                "{protocol}, {shape}: the backend must see one normalized field"
            );
        }
    }

    // A `Connection` header that lists the field does not take it away.
    let nominated = send_with_fields(
        &h1,
        reqwest::Method::POST,
        h.url(),
        &[("Connection", "Early-Data"), ("Early-Data", "1")],
    )
    .await;
    assert_eq!(nominated.status(), reqwest::StatusCode::TOO_EARLY);
    assert_eq!(h.hits(), admitted);

    // Without the field the same method is ordinary traffic.
    let ordinary = send_with_fields(&h1, reqwest::Method::POST, h.url(), &[]).await;
    assert_eq!(ordinary.status(), reqwest::StatusCode::OK);
    assert!(h.last_backend_early_data().is_empty());
}

/// Send one RFC 8441 Extended CONNECT WebSocket carrying `Early-Data: 1` over
/// h2c and return its response status.
async fn send_h2_websocket_early_data(h: &EarlyDataHarness) -> http::StatusCode {
    use bytes::Bytes;
    use http::{Method, Version};
    use http_body_util::Empty;
    use hyper::client::conn::http2;
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let port = h.gateway.proxy_port;
    let stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}"))
        .await
        .expect("connect to gateway proxy port");
    let (mut sender, connection) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
        .await
        .expect("H2 handshake");
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method(Method::CONNECT)
        .uri(format!("http://127.0.0.1:{port}/early"))
        .version(Version::HTTP_2)
        .header(http::header::SEC_WEBSOCKET_VERSION, "13")
        .header("Early-Data", "1")
        .extension(hyper::ext::Protocol::from_static("websocket"))
        .body(Empty::<Bytes>::new())
        .expect("build H2 Extended CONNECT request");
    let response = tokio::time::timeout(Duration::from_secs(10), sender.send_request(request))
        .await
        .expect("H2 Extended CONNECT response in time")
        .expect("H2 Extended CONNECT response");
    connection_task.abort();
    response.status()
}

/// Route method policy sees an H2 WebSocket as `GET`, but its replayable
/// early data is a `CONNECT` stream. A `GET`-only allowlist must refuse it
/// before any backend dial, matching HTTP/3.
#[ignore]
#[tokio::test]
async fn functional_early_data_h2_websocket_is_gated_on_the_wire_method() {
    let h = EarlyDataHarness::new(Some("GET")).await;
    assert_eq!(
        send_h2_websocket_early_data(&h).await,
        http::StatusCode::TOO_EARLY,
        "a GET-only allowlist must not admit an H2 Extended CONNECT WebSocket"
    );
    assert_eq!(
        h.hits(),
        0,
        "a refused early-data WebSocket must not reach the backend"
    );
}

/// Listing `CONNECT` is the operator opt-in for WebSocket upgrades in early
/// data: the request passes the 0-RTT gate and reaches the backend.
#[ignore]
#[tokio::test]
async fn functional_early_data_h2_websocket_is_admitted_when_connect_is_listed() {
    let h = EarlyDataHarness::new(Some("GET,CONNECT")).await;
    let status = send_h2_websocket_early_data(&h).await;
    assert_ne!(
        status,
        http::StatusCode::TOO_EARLY,
        "listing CONNECT must admit an H2 Extended CONNECT WebSocket in early data"
    );
    assert!(
        h.hits() >= 1,
        "an admitted early-data WebSocket must reach the backend handshake (status {status})"
    );
}

#[ignore]
#[tokio::test]
async fn functional_early_data_header_is_ignored_when_env_not_configured() {
    let h = EarlyDataHarness::new(None).await;
    let client = reqwest::Client::builder()
        .http1_only()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("h1 client");

    let response = client
        .post(h.url())
        .header("Early-Data", "1")
        .send()
        .await
        .expect("POST with Early-Data and no env gate");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.expect("body"), "ok");
    assert_eq!(
        h.hits(),
        1,
        "without FERRUM_TLS_EARLY_DATA_METHODS, Early-Data alone must not reject"
    );

    // With the gate off the field is passed through, so the backend can still
    // apply its own replay policy.
    let response = client
        .post(h.url())
        .header("Early-Data", "0")
        .send()
        .await
        .expect("POST with a zero Early-Data and no env gate");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(
        h.last_backend_early_data(),
        vec![("early-data".to_string(), "0".to_string())],
        "without FERRUM_TLS_EARLY_DATA_METHODS, the field is forwarded unchanged"
    );
}
