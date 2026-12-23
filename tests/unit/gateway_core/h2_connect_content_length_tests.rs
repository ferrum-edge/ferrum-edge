//! Regression for Hyper's HTTP/2 server (hyperium/hyper#4235; formerly Hyper
//! patch 010): a `CONNECT` with a nonzero `Content-Length` is refused by
//! resetting its own stream. Before Hyper 1.13.0 the server closed the whole
//! connection instead, which ended every other stream on it, including the
//! tunnels multiplexed on one HBONE connection.

use std::convert::Infallible;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn h2_connect_with_nonzero_content_length_resets_only_its_stream() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let service = service_fn(|_req: Request<Incoming>| async move {
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
        });
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(server_io), service)
            .await;
    });

    let (mut sender, connection) = h2::client::handshake(client_io)
        .await
        .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let connect = Request::builder()
        .method(Method::CONNECT)
        .uri("example.test:443")
        .header(http::header::CONTENT_LENGTH, "5")
        .body(())
        .expect("CONNECT request");
    let (refused, _upload) = sender.send_request(connect, false).expect("send CONNECT");
    let error = timeout(WAIT, refused)
        .await
        .expect("the CONNECT stream ends")
        .expect_err("the CONNECT stream is refused");
    assert!(error.is_reset(), "{error:?}");
    assert_eq!(error.reason(), Some(h2::Reason::INTERNAL_ERROR));

    let mut sender = timeout(WAIT, sender.ready())
        .await
        .expect("the connection stays open")
        .expect("the connection accepts another stream");
    let sibling = Request::builder()
        .uri("http://example.test/")
        .body(())
        .expect("GET request");
    let (response, _) = sender.send_request(sibling, true).expect("send GET");
    let response = timeout(WAIT, response)
        .await
        .expect("the sibling stream is answered")
        .expect("the sibling stream survives");
    assert_eq!(response.status(), StatusCode::OK);
}
