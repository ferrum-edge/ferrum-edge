//! A native-HTTP/3 backend that ends a request or a connection without a fault.
//!
//! - It may answer before it has read the whole request and stop the upload
//!   (`STOP_SENDING(H3_NO_ERROR)`, RFC 9114 §4.1): the response is delivered.
//! - It may refuse a request without processing it (`H3_REQUEST_REJECTED`, RFC
//!   9114 §4.1.1): the failure says so, and a request whose body the gateway
//!   still holds may be sent again.
//! - It may drain a connection (`GOAWAY`, RFC 9114 §5.2): the pool takes another
//!   connection, or opens one within `maxConnections`.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use ferrum_edge::_test_support::{
    h3_pool_buffered_request_for_test, h3_pool_streaming_request_with_target_for_test,
};
use ferrum_edge::config::types::Proxy;
use ferrum_edge::http3::client::{H3PoolError, Http3ConnectionPool, classify_http3_error};
use ferrum_edge::retry::ErrorClass;

use super::backend_request_fault_pool_retention::{
    CountingOrigin, DRAIN_BUSY_PATH, DRAIN_PATH, EARLY_RESPONSE_BODY, FAIL_PATH, REJECT_PATH,
    STOP_UPLOAD_PATH, Upload, counting_origin, host_header, incoming_upload, new_pool,
    plain_request, proxy, upload_head,
};

/// Many times the origin's stream receive window, so the upload is still
/// running when the origin stops it.
const LARGE_UPLOAD_BYTES: usize = 1024 * 1024;

fn large_body() -> Bytes {
    Bytes::from(vec![b'u'; LARGE_UPLOAD_BYTES])
}

fn complete_upload(path: &'static str, body: &[u8]) -> Upload {
    let mut raw_request = upload_head(&format!("content-length: {}\r\n", body.len()));
    raw_request.extend_from_slice(body);
    Upload {
        path,
        raw_request,
        close_client: false,
        max_request_body_size: 0,
    }
}

/// A `POST` whose whole body the gateway holds, on the buffered entry point.
async fn buffered_post(
    pool: &Http3ConnectionPool,
    proxy: &Proxy,
    origin: &CountingOrigin,
    explicit_target: bool,
    path: &str,
    body: Bytes,
) -> Result<(u16, Bytes), H3PoolError> {
    let port = origin.port;
    tokio::time::timeout(
        Duration::from_secs(10),
        h3_pool_buffered_request_for_test(
            pool,
            proxy,
            explicit_target.then_some(("127.0.0.1", port, port)),
            "POST",
            &format!("https://127.0.0.1:{port}{path}"),
            &host_header(port),
            body,
            std::future::ready(Ok(origin.client_tls.clone())),
        ),
    )
    .await
    .expect("buffered request finished")
    .map(|response| (response.status, response.body))
}

/// The backend's early response reaches the caller on every upload path, and
/// the shared connection stays pooled.
#[tokio::test]
async fn an_early_response_is_delivered_when_the_backend_stops_the_upload() {
    for explicit_target in [false, true] {
        let origin = counting_origin().await;
        let proxy = Arc::new(proxy(origin.port));
        let pool = new_pool();
        let port = origin.port;

        plain_request(&pool, &proxy, &origin, explicit_target).await;

        let (status, body) = buffered_post(
            &pool,
            &proxy,
            &origin,
            explicit_target,
            STOP_UPLOAD_PATH,
            large_body(),
        )
        .await
        .unwrap_or_else(|error| panic!("the early response must be delivered: {error}"));
        assert_eq!(status, 413);
        assert_eq!(&body[..], EARLY_RESPONSE_BODY);

        let streamed_response = tokio::time::timeout(
            Duration::from_secs(10),
            h3_pool_streaming_request_with_target_for_test(
                &pool,
                &proxy,
                ("127.0.0.1", port, port),
                "POST",
                &format!("https://127.0.0.1:{port}{STOP_UPLOAD_PATH}"),
                &host_header(port),
                large_body(),
                std::future::ready(Ok(origin.client_tls.clone())),
            ),
        )
        .await
        .expect("streaming-response request finished")
        .unwrap_or_else(|error| panic!("the early response must be delivered: {error}"));
        assert_eq!(streamed_response.status, 413);
        drop(streamed_response);

        let outcome = incoming_upload(
            pool.clone(),
            proxy.clone(),
            &origin,
            explicit_target,
            complete_upload(STOP_UPLOAD_PATH, &large_body()),
        )
        .await;
        assert_eq!(
            outcome,
            Ok(413),
            "a client upload streamed to the backend must end with the early response"
        );

        plain_request(&pool, &proxy, &origin, explicit_target).await;
        assert_eq!(
            origin.connections.load(Ordering::SeqCst),
            1,
            "an upload the backend stopped is one request's affair: the connection stays pooled"
        );
    }
}

/// `H3_REQUEST_REJECTED` proves the request was not processed. A request whose
/// body the gateway holds is reported as never having reached the backend, so
/// the retry policy may send it again; a streamed upload is gone and is not.
#[tokio::test]
async fn a_rejected_request_is_unprocessed_and_keeps_the_connection() {
    for explicit_target in [false, true] {
        let origin = counting_origin().await;
        let proxy = Arc::new(proxy(origin.port));
        let pool = new_pool();

        plain_request(&pool, &proxy, &origin, explicit_target).await;

        for body in [Bytes::from_static(b"small"), large_body()] {
            let length = body.len();
            let error = buffered_post(&pool, &proxy, &origin, explicit_target, REJECT_PATH, body)
                .await
                .expect_err("a rejected request has no response");
            assert!(
                !error.request_on_wire(),
                "a rejected {length}-byte request must be replayable: {error}"
            );
            assert_eq!(
                classify_http3_error(&error),
                ErrorClass::ConnectionPoolError,
                "a rejected request says nothing about the backend's HTTP/3 support: {error}"
            );
        }

        let failure = incoming_upload(
            pool.clone(),
            proxy.clone(),
            &origin,
            explicit_target,
            complete_upload(REJECT_PATH, b"streamed"),
        )
        .await
        .expect_err("a rejected upload has no response");
        assert!(
            failure.on_wire,
            "a streamed upload cannot be replayed: {failure:?}"
        );
        assert_eq!(failure.class, ErrorClass::ConnectionPoolError);

        plain_request(&pool, &proxy, &origin, explicit_target).await;
        assert_eq!(
            origin.connections.load(Ordering::SeqCst),
            1,
            "a rejected request must leave the pooled connection in place"
        );
    }
}

/// A code that reports a fault stays a post-wire protocol error, whichever side
/// of the stream it arrives on first.
#[tokio::test]
async fn a_failed_request_stays_a_post_wire_protocol_error() {
    let origin = counting_origin().await;
    let proxy = Arc::new(proxy(origin.port));
    let pool = new_pool();

    for body in [Bytes::from_static(b"small"), large_body()] {
        let error = buffered_post(&pool, &proxy, &origin, false, FAIL_PATH, body)
            .await
            .expect_err("a failed request has no response");
        assert!(
            error.request_on_wire(),
            "the backend may have processed the request: {error}"
        );
        assert_eq!(classify_http3_error(&error), ErrorClass::ProtocolError);
    }
}

/// Let the client's connection driver apply the backend's `GOAWAY`.
async fn goaway_received() {
    tokio::time::sleep(Duration::from_millis(200)).await;
}

/// With one connection allowed and the pooled one draining, the next request
/// gets a new connection: the drained one is idle, so its slot is free as soon
/// as it has closed.
#[tokio::test]
async fn an_idle_draining_connection_is_replaced_at_the_connection_limit() {
    let origin = counting_origin().await;
    let (pool, limiter, mut proxy) = super::capped_h3_pool(1, origin.port);
    proxy.pool_http3_connections_per_backend = Some(1);

    for drained in 1..=3 {
        let (status, _) = buffered_post(&pool, &proxy, &origin, false, DRAIN_PATH, Bytes::new())
            .await
            .unwrap_or_else(|error| {
                panic!("request {drained} must get a connection of its own: {error}")
            });
        assert_eq!(status, 200);
        assert_eq!(origin.connections.load(Ordering::SeqCst), drained);
        assert_eq!(
            limiter.current("127.0.0.1", origin.port),
            1,
            "the limit holds while a draining connection is replaced"
        );
        goaway_received().await;
    }
}

/// With every connection slot taken, a request whose own shard cannot be
/// created is served on a live shard, never on the draining one, and the
/// draining connection's slot is used again once its last request has ended.
#[tokio::test]
async fn a_live_shard_is_preferred_to_a_draining_one_at_the_connection_limit() {
    let origin = counting_origin().await;
    let port = origin.port;
    let (pool, limiter, mut proxy) = super::capped_h3_pool(2, port);
    proxy.pool_http3_connections_per_backend = Some(3);

    // Shard 0: draining, and kept open by an unfinished response.
    let busy = tokio::time::timeout(
        Duration::from_secs(10),
        h3_pool_streaming_request_with_target_for_test(
            &pool,
            &proxy,
            ("127.0.0.1", port, port),
            "GET",
            &format!("https://127.0.0.1:{port}{DRAIN_BUSY_PATH}"),
            &host_header(port),
            Bytes::new(),
            std::future::ready(Ok(origin.client_tls.clone())),
        ),
    )
    .await
    .expect("busy request finished")
    .unwrap_or_else(|error| panic!("the first connection is admitted: {error}"));
    assert_eq!(busy.status, 200);
    // Shard 1: live.
    plain_request(&pool, &proxy, &origin, true).await;
    assert_eq!(origin.connections.load(Ordering::SeqCst), 2);
    goaway_received().await;

    // Shard 2 cannot be created, and then shard 0 cannot be replaced.
    for _ in 0..4 {
        plain_request(&pool, &proxy, &origin, true).await;
    }
    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        2,
        "no connection may be opened past the limit"
    );
    assert_eq!(limiter.current("127.0.0.1", port), 2);

    drop(busy);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while limiter.current("127.0.0.1", port) != 1 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the draining connection must close once its last request has ended"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for _ in 0..3 {
        plain_request(&pool, &proxy, &origin, true).await;
    }
    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        3,
        "the free slot must be used for a replacement"
    );
}
