use ferrum_edge::plugins::{
    GRPC_ONLY_PROTOCOLS, Plugin, PluginResult, RequestContext, create_plugin,
    normalize_response_body_for_inspection, priority,
};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;

use super::plugin_utils::{assert_continue, assert_reject, create_test_context};

struct GrpcWebPollDropProbeBody {
    frames: std::collections::VecDeque<http_body::Frame<bytes::Bytes>>,
    polls: Arc<std::sync::atomic::AtomicUsize>,
    dropped: Arc<std::sync::atomic::AtomicBool>,
}

impl http_body::Body for GrpcWebPollDropProbeBody {
    type Data = bytes::Bytes;
    type Error = ferrum_edge::proxy::body::ProxyBodyError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        self.polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::task::Poll::Ready(self.frames.pop_front().map(Ok))
    }
}

impl Drop for GrpcWebPollDropProbeBody {
    fn drop(&mut self) {
        self.dropped
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[test]
fn h3_grpc_web_requests_keep_the_http_protocol_key() {
    use ferrum_edge::_test_support::h3_plugin_protocol_for_request_for_test;
    use ferrum_edge::config::types::HttpFlavor;
    use ferrum_edge::plugins::ProxyProtocol;

    // Recognized gRPC-Web arrives on the Plain wire flavor, which keeps the
    // HTTP protocol key; only native gRPC selects the gRPC key.
    assert_eq!(
        h3_plugin_protocol_for_request_for_test(HttpFlavor::Plain),
        ProxyProtocol::Http
    );
    assert_eq!(
        h3_plugin_protocol_for_request_for_test(HttpFlavor::Grpc),
        ProxyProtocol::Grpc
    );
}

#[tokio::test]
async fn streaming_grpc_web_deadline_emits_encoded_status_before_backend_data() {
    use bytes::Bytes;
    use ferrum_edge::_test_support::{
        GRPC_FRAME_TRAILER, parse_grpc_frames, proxy_body_into_grpc_web_streaming_for_test,
        proxy_body_streaming_for_test, proxy_body_with_client_grpc_deadline_for_test,
    };
    use ferrum_edge::proxy::body::ProxyBodyError;
    use futures_util::stream;
    use http_body::{Body, Frame};
    use http_body_util::{BodyExt, StreamBody};

    let inner = StreamBody::new(stream::pending::<Result<Frame<Bytes>, ProxyBodyError>>());
    let body = proxy_body_streaming_for_test(Box::pin(inner));
    let deadline = tokio::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(1))
        .expect("one second before now is representable");
    let body = proxy_body_with_client_grpc_deadline_for_test(
        body,
        deadline,
        Some("application/grpc-web+proto"),
    );
    let mut body =
        proxy_body_into_grpc_web_streaming_for_test(body, "application/grpc-web+proto", 200, None);

    let frame = body
        .frame()
        .await
        .expect("deadline must emit a terminal frame")
        .expect("terminal deadline frame must be readable");
    let data = frame
        .data_ref()
        .expect("gRPC-Web terminal status is encoded as DATA");
    let frames = parse_grpc_frames(data);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].0, GRPC_FRAME_TRAILER);
    assert!(
        frames[0]
            .1
            .windows(b"grpc-status: 4".len())
            .any(|window| window == b"grpc-status: 4")
    );
    assert!(Body::is_end_stream(&body));
}

#[tokio::test]
async fn grpc_web_binary_streams_data_and_converts_exactly_one_terminal_trailer() {
    use bytes::Bytes;
    use ferrum_edge::_test_support::{
        GRPC_FRAME_TRAILER, parse_grpc_frames, proxy_body_into_grpc_web_streaming_for_test,
        proxy_body_streaming_for_test,
    };
    use ferrum_edge::proxy::body::ProxyBodyError;
    use futures_util::stream;
    use http::{HeaderMap, HeaderValue};
    use http_body::Frame;
    use http_body_util::{BodyExt, StreamBody};

    let first = Bytes::from_static(b"\x00\x00\x00");
    let second = Bytes::from_static(b"\x00\x01x");
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("0"));
    trailers.insert("grpc-message", HeaderValue::from_static("ok"));
    trailers.insert("grpc-status-details-bin", HeaderValue::from_static("AQID"));
    trailers.append("x-result-meta", HeaderValue::from_static("one"));
    trailers.append("x-result-meta", HeaderValue::from_static("two"));
    let source = StreamBody::new(stream::iter(vec![
        Ok::<_, ProxyBodyError>(Frame::data(first.clone())),
        Ok(Frame::data(second.clone())),
        Ok(Frame::trailers(trailers)),
    ]));
    let body = proxy_body_streaming_for_test(Box::pin(source));
    let mut body =
        proxy_body_into_grpc_web_streaming_for_test(body, "application/grpc-web+proto", 200, None);

    assert_eq!(
        body.frame()
            .await
            .expect("first frame")
            .expect("first frame ok")
            .into_data()
            .expect("first DATA"),
        first
    );
    assert_eq!(
        body.frame()
            .await
            .expect("second frame")
            .expect("second frame ok")
            .into_data()
            .expect("second DATA"),
        second
    );
    let terminal = body
        .frame()
        .await
        .expect("terminal frame")
        .expect("terminal frame ok")
        .into_data()
        .expect("gRPC-Web terminal DATA");
    let frames = parse_grpc_frames(&terminal);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].0, GRPC_FRAME_TRAILER);
    let payload = String::from_utf8(frames[0].1.clone()).expect("ASCII trailer payload");
    assert!(payload.contains("grpc-status: 0\r\n"));
    assert!(payload.contains("grpc-message: ok\r\n"));
    assert!(payload.contains("grpc-status-details-bin: AQID\r\n"));
    assert!(payload.contains("x-result-meta: one\r\n"));
    assert!(payload.contains("x-result-meta: two\r\n"));
    assert!(
        body.frame().await.is_none(),
        "terminal frame must be unique"
    );
}

#[tokio::test]
async fn grpc_web_text_flushes_independently_padded_segments_across_chunk_boundaries() {
    use base64::Engine as _;
    use bytes::Bytes;
    use ferrum_edge::_test_support::{
        GRPC_FRAME_TRAILER, parse_grpc_frames, proxy_body_into_grpc_web_streaming_for_test,
        proxy_body_streaming_for_test,
    };
    use ferrum_edge::proxy::body::ProxyBodyError;
    use futures_util::stream;
    use http::{HeaderMap, HeaderValue};
    use http_body::Frame;
    use http_body_util::{BodyExt, StreamBody};

    let chunks = [Bytes::from_static(b"a"), Bytes::from_static(b"bc")];
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("7"));
    trailers.insert("grpc-message", HeaderValue::from_static("denied"));
    let source = StreamBody::new(stream::iter(vec![
        Ok::<_, ProxyBodyError>(Frame::data(chunks[0].clone())),
        Ok(Frame::data(chunks[1].clone())),
        Ok(Frame::trailers(trailers)),
    ]));
    let body = proxy_body_streaming_for_test(Box::pin(source));
    let mut body = proxy_body_into_grpc_web_streaming_for_test(
        body,
        "application/grpc-web-text+proto",
        200,
        None,
    );

    for expected in &chunks {
        let encoded = body
            .frame()
            .await
            .expect("text DATA frame")
            .expect("text DATA frame ok")
            .into_data()
            .expect("text DATA");
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .expect("independently padded segment"),
            expected.as_ref()
        );
    }
    let encoded_terminal = body
        .frame()
        .await
        .expect("text terminal")
        .expect("text terminal ok")
        .into_data()
        .expect("text terminal DATA");
    let terminal = base64::engine::general_purpose::STANDARD
        .decode(encoded_terminal)
        .expect("terminal segment base64");
    let frames = parse_grpc_frames(&terminal);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].0, GRPC_FRAME_TRAILER);
    let payload = String::from_utf8(frames[0].1.clone()).expect("ASCII trailer payload");
    assert!(payload.contains("grpc-status: 7\r\n"));
    assert!(payload.contains("grpc-message: denied\r\n"));
    assert!(body.frame().await.is_none());
}

#[tokio::test]
async fn grpc_web_streaming_propagates_backend_error_without_false_terminal_status() {
    use bytes::Bytes;
    use ferrum_edge::_test_support::{
        proxy_body_into_grpc_web_streaming_for_test, proxy_body_streaming_for_test,
    };
    use ferrum_edge::proxy::body::ProxyBodyError;
    use futures_util::stream;
    use http_body::Frame;
    use http_body_util::{BodyExt, StreamBody};

    let source = StreamBody::new(stream::iter(vec![
        Ok::<_, ProxyBodyError>(Frame::data(Bytes::from_static(b"partial"))),
        Err(Box::new(std::io::Error::other("backend reset")) as ProxyBodyError),
    ]));
    let body = proxy_body_streaming_for_test(Box::pin(source));
    let mut body =
        proxy_body_into_grpc_web_streaming_for_test(body, "application/grpc-web+proto", 200, None);

    assert!(body.frame().await.expect("partial frame").is_ok());
    assert!(body.frame().await.expect("backend error frame").is_err());
    assert!(
        body.frame().await.is_none(),
        "an errored stream must not synthesize a clean trailer frame"
    );
}

#[tokio::test]
async fn grpc_web_streaming_preserves_backpressure_and_cancellation_drop() {
    use bytes::Bytes;
    use ferrum_edge::_test_support::{
        proxy_body_into_grpc_web_streaming_for_test, proxy_body_streaming_for_test,
    };
    use http_body::Frame;
    use http_body_util::BodyExt;

    let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let source = GrpcWebPollDropProbeBody {
        frames: std::collections::VecDeque::from([
            Frame::data(Bytes::from_static(b"first")),
            Frame::data(Bytes::from_static(b"second")),
        ]),
        polls: Arc::clone(&polls),
        dropped: Arc::clone(&dropped),
    };
    let body = proxy_body_streaming_for_test(Box::pin(source));
    let mut body =
        proxy_body_into_grpc_web_streaming_for_test(body, "application/grpc-web+proto", 200, None);

    assert_eq!(
        body.frame()
            .await
            .expect("first frame")
            .expect("first frame ok")
            .into_data()
            .expect("first DATA"),
        Bytes::from_static(b"first")
    );
    assert_eq!(
        polls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "one downstream demand must poll exactly one upstream frame"
    );
    drop(body);
    assert!(
        dropped.load(std::sync::atomic::Ordering::SeqCst),
        "dropping the downstream adapter must promptly release the upstream body"
    );
}

#[tokio::test]
async fn grpc_web_trailers_only_moves_terminal_metadata_into_body() {
    use ferrum_edge::_test_support::{
        GRPC_FRAME_TRAILER, parse_grpc_frames, proxy_body_into_grpc_web_streaming_for_test,
        proxy_body_streaming_for_test,
    };
    use ferrum_edge::proxy::body::ProxyBodyError;
    use futures_util::stream;
    use http_body::Frame;
    use http_body_util::{BodyExt, StreamBody};

    let source = StreamBody::new(stream::empty::<Result<Frame<bytes::Bytes>, ProxyBodyError>>());
    let body = proxy_body_streaming_for_test(Box::pin(source));
    let initial = HashMap::from([
        ("grpc-status".to_string(), "14".to_string()),
        ("grpc-message".to_string(), "unavailable".to_string()),
        ("x-terminal-meta".to_string(), "preserved".to_string()),
    ]);
    let mut body = proxy_body_into_grpc_web_streaming_for_test(
        body,
        "application/grpc-web+proto",
        200,
        Some(initial),
    );

    let terminal = body
        .frame()
        .await
        .expect("trailers-only frame")
        .expect("trailers-only frame ok")
        .into_data()
        .expect("trailers-only DATA");
    let frames = parse_grpc_frames(&terminal);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].0, GRPC_FRAME_TRAILER);
    let payload = String::from_utf8(frames[0].1.clone()).expect("ASCII trailer payload");
    assert!(payload.contains("grpc-status: 14\r\n"));
    assert!(payload.contains("grpc-message: unavailable\r\n"));
    assert!(payload.contains("x-terminal-meta: preserved\r\n"));
    assert!(body.frame().await.is_none());
}

#[test]
fn buffered_h3_committed_deadline_preserves_binary_text_and_native_framing() {
    use base64::Engine as _;
    use ferrum_edge::_test_support::{
        GRPC_FRAME_TRAILER, h3_buffered_grpc_deadline_replacement_for_test, parse_grpc_frames,
    };

    for content_type in [
        "application/grpc-web+proto",
        "application/grpc-web-text+proto",
    ] {
        let response = h3_buffered_grpc_deadline_replacement_for_test(Some(content_type));
        assert_eq!(response.http_status, http::StatusCode::OK);
        assert_eq!(
            response.headers.get("content-type").map(String::as_str),
            Some(content_type)
        );
        assert_eq!(
            response.headers.get("x-grpc-web").map(String::as_str),
            Some("1")
        );
        assert!(
            response
                .headers
                .contains_key("access-control-expose-headers")
        );
        assert_eq!(
            response.headers.get("x-correlation-id").map(String::as_str),
            Some("request-123")
        );
        assert_eq!(
            response.headers.get("vary").map(String::as_str),
            Some("Origin")
        );
        for backend_only in ["tracestate", "x-backend-secret", "set-cookie"] {
            assert!(!response.headers.contains_key(backend_only));
        }
        assert!(!response.headers.contains_key("grpc-status"));
        assert!(!response.headers.contains_key("grpc-message"));

        let decoded = if content_type.contains("-text") {
            base64::engine::general_purpose::STANDARD
                .decode(&response.body)
                .expect("text gRPC-Web deadline body must be valid base64")
        } else {
            response.body.to_vec()
        };
        let frames = parse_grpc_frames(&decoded);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].0, GRPC_FRAME_TRAILER);
        assert!(
            frames[0]
                .1
                .windows(b"grpc-status: 4".len())
                .any(|window| window == b"grpc-status: 4")
        );
        assert!(
            frames[0]
                .1
                .windows(b"grpc-message: Deadline exceeded at gateway".len())
                .any(|window| window == b"grpc-message: Deadline exceeded at gateway")
        );
        assert_eq!(response.grpc_status, Some(4));
        assert_eq!(
            response.grpc_message.as_deref(),
            Some("Deadline exceeded at gateway")
        );
    }

    let native = h3_buffered_grpc_deadline_replacement_for_test(None);
    assert_eq!(native.http_status, http::StatusCode::OK);
    assert_eq!(
        native.headers.get("content-type").map(String::as_str),
        Some("application/grpc")
    );
    assert_eq!(
        native.headers.get("grpc-status").map(String::as_str),
        Some("4")
    );
    assert_eq!(
        native.headers.get("grpc-message").map(String::as_str),
        Some("Deadline exceeded at gateway")
    );
    assert_eq!(
        native.headers.get("x-correlation-id").map(String::as_str),
        Some("request-123")
    );
    assert_eq!(
        native.headers.get("vary").map(String::as_str),
        Some("Origin")
    );
    for backend_only in ["tracestate", "x-backend-secret", "set-cookie"] {
        assert!(!native.headers.contains_key(backend_only));
    }
    assert!(native.body.is_empty());
}

#[test]
fn retry_backoff_deadline_response_is_request_aware_for_grpc_web() {
    use base64::Engine as _;
    use ferrum_edge::_test_support::{
        GRPC_FRAME_TRAILER, client_grpc_deadline_response_for_request_for_test, parse_grpc_frames,
    };
    use ferrum_edge::retry::ErrorClass;

    for content_type in [
        "application/grpc-web+proto",
        "application/grpc-web-text+proto",
    ] {
        let response = client_grpc_deadline_response_for_request_for_test(content_type);
        assert_eq!(response.status_code, 200);
        assert!(!response.connection_error);
        assert_eq!(response.error_class, Some(ErrorClass::ClientDisconnect));
        assert_eq!(
            response.headers.get("content-type").map(String::as_str),
            Some(content_type)
        );
        assert!(!response.headers.contains_key("grpc-status"));

        let decoded = if content_type.contains("-text") {
            base64::engine::general_purpose::STANDARD
                .decode(&response.body)
                .expect("text gRPC-Web retry deadline body must be valid base64")
        } else {
            response.body
        };
        let frames = parse_grpc_frames(&decoded);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].0, GRPC_FRAME_TRAILER);
        assert!(
            frames[0]
                .1
                .windows(b"grpc-status: 4".len())
                .any(|window| window == b"grpc-status: 4")
        );
    }

    let native = client_grpc_deadline_response_for_request_for_test("application/grpc");
    assert_eq!(
        native.headers.get("content-type").map(String::as_str),
        Some("application/grpc")
    );
    assert_eq!(
        native.headers.get("grpc-status").map(String::as_str),
        Some("4")
    );
    assert!(native.body.is_empty());
    assert_eq!(native.error_class, Some(ErrorClass::ClientDisconnect));
}

#[test]
fn remaining_duration_rounds_up_to_the_next_wire_millisecond() {
    use ferrum_edge::_test_support::grpc_deadline_duration_millis_ceil_saturating_for_test;
    use std::time::Duration;

    assert_eq!(
        grpc_deadline_duration_millis_ceil_saturating_for_test(Duration::ZERO),
        None
    );
    assert_eq!(
        grpc_deadline_duration_millis_ceil_saturating_for_test(Duration::from_nanos(1)),
        Some(1)
    );
    assert_eq!(
        grpc_deadline_duration_millis_ceil_saturating_for_test(Duration::from_nanos(999_999)),
        Some(1)
    );
    assert_eq!(
        grpc_deadline_duration_millis_ceil_saturating_for_test(Duration::from_nanos(1_000_001)),
        Some(2)
    );
}

/// Run `plugin`'s `before_proxy` the way the gateway does: the receipt-time
/// [`prepare_request_deadline`](ferrum_edge::plugins::grpc_deadline::prepare_request_deadline)
/// pass over the request headers first, then the hook.
async fn prepared_before_proxy(
    plugin: &Arc<dyn Plugin>,
    ctx: &mut RequestContext,
    headers: &mut HashMap<String, String>,
) -> PluginResult {
    for (name, value) in headers.iter() {
        ctx.headers.insert(name.clone(), value.clone());
    }
    match ferrum_edge::plugins::grpc_deadline::prepare_request_deadline(
        std::slice::from_ref(plugin),
        ctx,
    ) {
        PluginResult::Continue => plugin.before_proxy(ctx, headers).await,
        reject => reject,
    }
}

fn create_grpc_context_with_timeout(timeout: Option<&str>) -> ferrum_edge::plugins::RequestContext {
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.path = "/my.Service/MyMethod".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/grpc".to_string());
    if let Some(t) = timeout {
        ctx.headers
            .insert("grpc-timeout".to_string(), t.to_string());
    }
    ctx
}

#[test]
fn grpc_timeout_metadata_is_not_populated_without_deadline_policy() {
    let mut ctx = create_grpc_context_with_timeout(Some("250m"));

    assert_continue(ferrum_edge::plugins::grpc_deadline::prepare_request_deadline(&[], &mut ctx));

    assert!(
        ctx.grpc_deadline_at().is_some(),
        "the client RPC ceiling remains active without a policy plugin"
    );
    assert!(!ctx.metadata.contains_key("grpc_original_deadline_ms"));
    assert!(!ctx.metadata.contains_key("grpc_adjusted_deadline_ms"));
}

struct StalledResponseNormalizer;

#[async_trait::async_trait]
impl Plugin for StalledResponseNormalizer {
    /// Test producer: declares the bounded-construction contract so the
    /// buffered phases reserve a window for it (GHSA-pwcm-6rh8-f2gh).
    fn response_body_production(&self) -> ferrum_edge::plugins::ResponseBodyProduction {
        ferrum_edge::plugins::ResponseBodyProduction::BoundedByRetainedCeiling
    }
    fn name(&self) -> &str {
        "stalled_response_normalizer"
    }

    async fn normalize_response_body_with_context(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _body: &[u8],
        _content_type: Option<&str>,
        _response_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        std::future::pending().await
    }
}

struct StalledResponseTransformer;

#[async_trait::async_trait]
impl Plugin for StalledResponseTransformer {
    /// Test producer: declares the bounded-construction contract so the
    /// buffered phases reserve a window for it (GHSA-pwcm-6rh8-f2gh).
    fn response_body_production(&self) -> ferrum_edge::plugins::ResponseBodyProduction {
        ferrum_edge::plugins::ResponseBodyProduction::BoundedByRetainedCeiling
    }
    fn name(&self) -> &str {
        "stalled_response_transformer"
    }

    async fn transform_response_body_with_context(
        &self,
        _ctx: &mut RequestContext,
        _body: &[u8],
        _content_type: Option<&str>,
        _response_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        std::future::pending().await
    }
}

struct TrustedResponseHeaderDecorator {
    headers: HashMap<String, String>,
}

#[async_trait::async_trait]
impl Plugin for TrustedResponseHeaderDecorator {
    fn name(&self) -> &str {
        "trusted_response_header_decorator"
    }

    async fn after_proxy(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        response_headers.extend(self.headers.clone());
        PluginResult::Continue
    }
}

struct SlowRejectDecorator {
    name: &'static str,
    delay: std::time::Duration,
    calls: Arc<std::sync::atomic::AtomicUsize>,
    completed: Arc<std::sync::atomic::AtomicUsize>,
    completion: Arc<tokio::sync::Notify>,
}

struct ImmediateRejectHeaderDecorator;

#[async_trait::async_trait]
impl Plugin for ImmediateRejectHeaderDecorator {
    fn name(&self) -> &str {
        "immediate_reject_header_decorator"
    }

    fn applies_after_proxy_on_reject(&self) -> bool {
        true
    }

    async fn after_proxy(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        response_headers.insert("x-before-deadline".to_string(), "trusted".to_string());
        PluginResult::Continue
    }
}

#[async_trait::async_trait]
impl Plugin for SlowRejectDecorator {
    fn name(&self) -> &str {
        self.name
    }

    fn applies_after_proxy_on_reject(&self) -> bool {
        true
    }

    async fn after_proxy(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(self.delay).await;
        response_headers.insert(format!("x-{}-complete", self.name), "true".to_string());
        self.completed
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.completion.notify_one();
        PluginResult::Continue
    }
}

struct StalledAfterProxyDecorator;

#[async_trait::async_trait]
impl Plugin for StalledAfterProxyDecorator {
    fn name(&self) -> &str {
        "stalled_after_proxy_decorator"
    }

    async fn after_proxy(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        std::future::pending().await
    }
}

struct StalledContextFreeBodyTransformer;

#[async_trait::async_trait]
impl Plugin for StalledContextFreeBodyTransformer {
    fn name(&self) -> &str {
        "stalled_context_free_body_transformer"
    }

    fn modifies_request_body(&self) -> bool {
        true
    }

    async fn transform_request_body(
        &self,
        _body: &[u8],
        _content_type: Option<&str>,
        _headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        std::future::pending().await
    }
}

#[tokio::test]
async fn rejection_hook_deadline_selects_terminal_status_and_finishes_cleanup_once() {
    use ferrum_edge::_test_support::{
        finalize_plugin_rejection_parts_for_test, gateway_deadline_response_selected_for_test,
        set_grpc_deadline_budget_for_test,
    };

    let calls = (0..2)
        .map(|_| Arc::new(std::sync::atomic::AtomicUsize::new(0)))
        .collect::<Vec<_>>();
    let completed = (0..2)
        .map(|_| Arc::new(std::sync::atomic::AtomicUsize::new(0)))
        .collect::<Vec<_>>();
    let completion = (0..2)
        .map(|_| Arc::new(tokio::sync::Notify::new()))
        .collect::<Vec<_>>();
    let plugins: Vec<Arc<dyn Plugin>> = vec![
        Arc::new(SlowRejectDecorator {
            name: "slow-cleanup",
            delay: std::time::Duration::from_millis(20),
            calls: Arc::clone(&calls[0]),
            completed: Arc::clone(&completed[0]),
            completion: Arc::clone(&completion[0]),
        }),
        Arc::new(SlowRejectDecorator {
            name: "later-decorator",
            delay: std::time::Duration::ZERO,
            calls: Arc::clone(&calls[1]),
            completed: Arc::clone(&completed[1]),
            completion: Arc::clone(&completion[1]),
        }),
    ];
    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1));

    let (status, body, headers) = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        finalize_plugin_rejection_parts_for_test(
            &plugins,
            &mut ctx,
            429,
            b"rate limited".to_vec(),
            HashMap::from([(
                "access-control-allow-origin".to_string(),
                "https://browser.example".to_string(),
            )]),
        ),
    )
    .await
    .expect("cleanup must finish without reusing the expired deadline");

    assert_eq!(status, 200);
    assert!(body.is_empty());
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("grpc-message").map(String::as_str),
        Some("Deadline exceeded at gateway")
    );
    assert_eq!(
        headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("https://browser.example")
    );
    assert!(!headers.contains_key("x-slow-cleanup-complete"));
    assert!(!headers.contains_key("x-later-decorator-complete"));
    assert!(gateway_deadline_response_selected_for_test(&ctx));

    tokio::time::timeout(std::time::Duration::from_secs(2), completion[1].notified())
        .await
        .expect("detached rejection cleanup must continue in plugin order");
    for count in calls.iter().chain(completed.iter()) {
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn gateway_deadline_replacement_records_its_own_grpc_status() {
    use ferrum_edge::_test_support::{
        finalize_plugin_rejection_parts_for_test, gateway_deadline_response_selected_for_test,
        set_grpc_deadline_budget_for_test,
    };

    // A buffered reframe already recorded the backend's success status
    // (#8060) when the RPC deadline expires and the gateway replaces the
    // response with DEADLINE_EXCEEDED: logs and metrics must follow the
    // terminal the client receives, not the replaced backend status.
    let mut ctx = create_grpc_context_with_timeout(None);
    ctx.metadata
        .insert("grpc_status".to_string(), "0".to_string());
    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));

    let (status, body, headers) = finalize_plugin_rejection_parts_for_test(
        &[],
        &mut ctx,
        429,
        b"rate limited".to_vec(),
        HashMap::new(),
    )
    .await;

    assert!(gateway_deadline_response_selected_for_test(&ctx));
    assert_eq!(status, 200);
    assert!(body.is_empty());
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        ctx.metadata.get("grpc_status").map(String::as_str),
        Some("4")
    );
    assert_eq!(
        ctx.metadata.get("grpc_message").map(String::as_str),
        Some("Deadline exceeded at gateway")
    );
}

#[tokio::test]
async fn rejection_mid_hook_deadline_preserves_completed_decorator() {
    use ferrum_edge::_test_support::{
        finalize_plugin_rejection_for_test, set_grpc_deadline_budget_for_test,
    };

    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let completed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let completion = Arc::new(tokio::sync::Notify::new());
    let plugins: Vec<Arc<dyn Plugin>> = vec![
        Arc::new(ImmediateRejectHeaderDecorator),
        Arc::new(SlowRejectDecorator {
            name: "pending-after-decorator",
            delay: std::time::Duration::from_millis(20),
            calls: Arc::clone(&calls),
            completed: Arc::clone(&completed),
            completion: Arc::clone(&completion),
        }),
    ];
    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(10));

    let rejection = PluginResult::RejectBinary {
        status_code: 503,
        body: bytes::Bytes::from_static(b"discarded rejection"),
        headers: HashMap::new(),
    };
    let (status, body, headers) =
        match finalize_plugin_rejection_for_test(&plugins, &mut ctx, rejection).await {
            PluginResult::RejectBinary {
                status_code,
                body,
                headers,
            } => (status_code, body, headers),
            other => panic!("expected finalized rejection, got {other:?}"),
        };

    assert_eq!(status, 200);
    assert!(body.is_empty());
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("x-before-deadline").map(String::as_str),
        Some("trusted"),
        "a completed non-replacing decorator must survive later hook expiry"
    );
    assert!(!headers.contains_key("x-pending-after-decorator-complete"));
    tokio::time::timeout(std::time::Duration::from_secs(2), completion.notified())
        .await
        .expect("pending decorator must finish on detached cleanup state");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(completed.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// A reject-path hook allowed to replace the uncommitted rejection.
struct ReplacingRejectHook;

#[async_trait::async_trait]
impl Plugin for ReplacingRejectHook {
    fn name(&self) -> &str {
        "replacing_reject_hook"
    }

    fn applies_after_proxy_on_reject(&self) -> bool {
        true
    }

    fn may_replace_rejection_response(&self) -> bool {
        true
    }

    async fn after_proxy(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        PluginResult::Reject {
            status_code: 403,
            body: "replaced".to_string(),
            headers: HashMap::new(),
        }
    }
}

/// The trailers-only terminal of a deadline charged to the backend.
fn charged_backend_deadline_headers() -> HashMap<String, String> {
    HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("grpc-status".to_string(), "4".to_string()),
        (
            "grpc-message".to_string(),
            "Backend deadline exceeded".to_string(),
        ),
    ])
}

/// A charged backend deadline terminal (#5744) bounds its reject-path hooks as
/// the gateway deadline terminal does even when no RPC deadline remains in
/// force: a replacer is skipped, a ready decorator still decorates, and a
/// pending one gets a single poll and continues detached instead of holding
/// the response. The terminal keeps its `Backend deadline exceeded` wording.
#[tokio::test]
async fn charged_deadline_rejection_hooks_are_bounded_without_an_rpc_deadline() {
    use ferrum_edge::_test_support::{
        apply_after_proxy_hooks_to_charged_deadline_rejection_for_test,
        gateway_deadline_response_selected_for_test,
    };

    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let completed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let plugins: Vec<Arc<dyn Plugin>> = vec![
        Arc::new(ImmediateRejectHeaderDecorator),
        Arc::new(ReplacingRejectHook),
        Arc::new(SlowRejectDecorator {
            name: "stalled-decorator",
            delay: std::time::Duration::from_secs(3600),
            calls: Arc::clone(&calls),
            completed: Arc::clone(&completed),
            completion: Arc::new(tokio::sync::Notify::new()),
        }),
    ];
    let mut ctx = create_grpc_context_with_timeout(None);
    assert!(ctx.grpc_deadline_at().is_none());
    let mut status = 200;
    let mut body = bytes::Bytes::new();
    let mut headers = charged_backend_deadline_headers();

    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        apply_after_proxy_hooks_to_charged_deadline_rejection_for_test(
            &plugins,
            &mut ctx,
            &mut status,
            &mut body,
            &mut headers,
        ),
    )
    .await
    .expect("a pending hook must not hold the charged terminal");

    assert_eq!(status, 200);
    assert!(
        body.is_empty(),
        "the replacer must not rewrite the charged terminal"
    );
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("grpc-message").map(String::as_str),
        Some("Backend deadline exceeded")
    );
    assert_eq!(
        headers.get("x-before-deadline").map(String::as_str),
        Some("trusted"),
        "a ready decorator still decorates the charged terminal"
    );
    assert!(!headers.contains_key("x-stalled-decorator-complete"));
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the pending decorator gets exactly one poll"
    );
    assert_eq!(completed.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(!gateway_deadline_response_selected_for_test(&ctx));
}

/// The charged terminal is the backend's deadline, not the gateway's: an RPC
/// deadline that has also elapsed by the time it is written does not turn it
/// into `Deadline exceeded at gateway` (#5744).
#[tokio::test]
async fn charged_deadline_rejection_keeps_its_wording_past_an_elapsed_rpc_deadline() {
    use ferrum_edge::_test_support::{
        apply_after_proxy_hooks_to_charged_deadline_rejection_for_test,
        gateway_deadline_response_selected_for_test, set_grpc_deadline_budget_for_test,
    };

    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(ImmediateRejectHeaderDecorator)];
    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1));
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let mut status = 200;
    let mut body = bytes::Bytes::new();
    let mut headers = charged_backend_deadline_headers();

    apply_after_proxy_hooks_to_charged_deadline_rejection_for_test(
        &plugins,
        &mut ctx,
        &mut status,
        &mut body,
        &mut headers,
    )
    .await;

    assert_eq!(
        headers.get("grpc-message").map(String::as_str),
        Some("Backend deadline exceeded")
    );
    assert_eq!(
        headers.get("x-before-deadline").map(String::as_str),
        Some("trusted")
    );
    assert!(!gateway_deadline_response_selected_for_test(&ctx));
}

/// A charged gRPC-Web budget expiry must end the spent attempt budget before
/// `after_proxy` runs (#5744). While that budget is still the RPC deadline in
/// force, the first hook is refused as the gateway's own deadline and the
/// charged `Backend deadline exceeded` terminal becomes `Deadline exceeded at
/// gateway`. Proxy core and the HTTP/3 bridge's mesh-egress arm both end it
/// after charging; once ended, the hooks decorate the charged terminal.
#[tokio::test(start_paused = true)]
async fn an_unended_charged_attempt_budget_rewords_the_backend_terminal() {
    use ferrum_edge::_test_support::run_after_proxy_hooks_reject_for_test;

    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(ImmediateRejectHeaderDecorator)];
    let with_attempt_budget = || {
        let mut ctx = create_grpc_context_with_timeout(None);
        ctx.route_override_attempt_timeout_ms = Some(300);
        ctx.arm_route_request_deadline(true);
        ctx
    };
    let mut still_in_force = with_attempt_budget();
    let mut ended = with_attempt_budget();
    tokio::time::advance(std::time::Duration::from_millis(301)).await;
    assert!(still_in_force.grpc_deadline_is_route_attempt_budget());

    let mut headers = charged_backend_deadline_headers();
    let (status, _body, reworded) =
        run_after_proxy_hooks_reject_for_test(&plugins, &mut still_in_force, 200, &mut headers)
            .await
            .expect("an elapsed attempt budget refuses the first after_proxy hook");
    assert_eq!(status, 200);
    assert_eq!(
        reworded.get("grpc-message").map(String::as_str),
        Some("Deadline exceeded at gateway")
    );

    ended.end_grpc_route_attempt();
    assert_eq!(ended.grpc_deadline_at(), None);
    let mut headers = charged_backend_deadline_headers();
    let rejected =
        run_after_proxy_hooks_reject_for_test(&plugins, &mut ended, 200, &mut headers).await;
    assert!(
        rejected.is_none(),
        "an ended attempt budget no longer bounds after_proxy"
    );
    assert_eq!(
        headers.get("grpc-message").map(String::as_str),
        Some("Backend deadline exceeded")
    );
    assert_eq!(
        headers.get("x-before-deadline").map(String::as_str),
        Some("trusted")
    );
}

/// A charged budget expiry after `after_proxy` decorated the response head
/// (#5744) carries that run's gateway decorations into the terminal, instead of
/// running `after_proxy` a second time, and sheds every backend field.
#[test]
fn charged_terminal_after_a_decorated_head_keeps_only_gateway_decorations() {
    use ferrum_edge::_test_support::h3_charged_grpc_web_terminal_after_head_for_test;

    let (status, headers) = h3_charged_grpc_web_terminal_after_head_for_test(
        HashMap::from([
            (
                "content-type".to_string(),
                "application/grpc-web+proto".to_string(),
            ),
            ("x-backend".to_string(), "present".to_string()),
            ("grpc-message".to_string(), "backend view".to_string()),
        ]),
        HashMap::from([
            (
                "access-control-allow-origin".to_string(),
                "https://browser.example".to_string(),
            ),
            ("x-correlation-id".to_string(), "request-123".to_string()),
        ]),
    )
    .expect("the charged terminal is a trailers-only reject");

    assert_eq!(status, 200);
    assert_eq!(
        headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("https://browser.example")
    );
    assert_eq!(
        headers.get("x-correlation-id").map(String::as_str),
        Some("request-123")
    );
    assert!(!headers.contains_key("x-backend"));
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("application/grpc")
    );
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("grpc-message").map(String::as_str),
        Some("Backend deadline exceeded")
    );
}

/// The HTTP/3 bridge's committed observers over a charged terminal (#5744)
/// get one poll each with no RPC deadline in force and then continue
/// detached, and the charged wording is never replaced with the gateway
/// deadline terminal.
#[tokio::test]
async fn charged_deadline_committed_observers_are_bounded_and_keep_the_wording() {
    use ferrum_edge::_test_support::h3_run_reject_committed_hooks_for_test;

    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let release = Arc::new(tokio::sync::Notify::new());
    let completion = Arc::new(tokio::sync::Notify::new());
    let probe = CommittedHookProbe {
        calls: Arc::clone(&calls),
        observed_grpc_statuses: Arc::new(std::sync::Mutex::new(Vec::new())),
        release: Some(Arc::clone(&release)),
        completion: Arc::clone(&completion),
    };
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(probe)];
    let mut ctx = create_grpc_context_with_timeout(None);
    assert!(ctx.grpc_deadline_at().is_none());
    let headers = charged_backend_deadline_headers();

    let (replaced, message) = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        h3_run_reject_committed_hooks_for_test(&plugins, &mut ctx, &headers, true),
    )
    .await
    .expect("a pending observer must not hold the charged terminal");

    assert!(!replaced, "the charged terminal must not be reworded");
    assert_eq!(message.as_deref(), Some("Backend deadline exceeded"));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    release.notify_waiters();
    tokio::time::timeout(std::time::Duration::from_secs(2), completion.notified())
        .await
        .expect("the detached observer must continue");
}

/// A non-replacing `after_proxy` hook that rejects the response in hand.
struct RejectingAfterProxyHook;

#[async_trait::async_trait]
impl Plugin for RejectingAfterProxyHook {
    fn name(&self) -> &str {
        "rejecting_after_proxy_hook"
    }

    async fn after_proxy(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        PluginResult::Reject {
            status_code: 502,
            body: "rejected".to_string(),
            headers: HashMap::new(),
        }
    }
}

/// Proxy core's charged backend deadline terminal on HTTP/1.1 and HTTP/2
/// (#5744) bounds its ordinary `after_proxy` chain as the HTTP/3 bridge bounds
/// its charged terminal. With only an attempt budget configured, no RPC
/// deadline is in force once that budget ends, yet a replacer is skipped, a
/// rejecting hook cannot replace the terminal, a ready decorator still
/// decorates, and a pending hook gets one poll and continues detached. The
/// terminal keeps its `Backend deadline exceeded` wording.
#[tokio::test]
async fn proxy_core_charged_terminal_after_proxy_hooks_are_bounded() {
    use ferrum_edge::_test_support::{
        end_charged_grpc_route_attempt_for_test, gateway_deadline_response_selected_for_test,
        run_after_proxy_hooks_reject_for_test,
    };

    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let completed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let plugins: Vec<Arc<dyn Plugin>> = vec![
        Arc::new(ImmediateRejectHeaderDecorator),
        Arc::new(ReplacingRejectHook),
        Arc::new(RejectingAfterProxyHook),
        Arc::new(SlowRejectDecorator {
            name: "stalled-decorator",
            delay: std::time::Duration::from_secs(3600),
            calls: Arc::clone(&calls),
            completed: Arc::clone(&completed),
            completion: Arc::new(tokio::sync::Notify::new()),
        }),
    ];

    // Unmarked, the same hooks replace the terminal: the first rejection wins.
    let mut unmarked = create_grpc_context_with_timeout(None);
    let mut headers = charged_backend_deadline_headers();
    let replaced =
        run_after_proxy_hooks_reject_for_test(&plugins[..3], &mut unmarked, 200, &mut headers)
            .await;
    assert!(
        replaced.is_some(),
        "an unmarked response is replaced by a rejecting hook"
    );

    let mut ctx = create_grpc_context_with_timeout(None);
    end_charged_grpc_route_attempt_for_test(&mut ctx);
    assert!(ctx.grpc_deadline_at().is_none());
    let mut headers = charged_backend_deadline_headers();

    let rejected = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        run_after_proxy_hooks_reject_for_test(&plugins, &mut ctx, 200, &mut headers),
    )
    .await
    .expect("a pending hook must not hold the charged terminal");

    assert!(
        rejected.is_none(),
        "no hook may replace the charged terminal"
    );
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("grpc-message").map(String::as_str),
        Some("Backend deadline exceeded")
    );
    assert_eq!(
        headers.get("x-before-deadline").map(String::as_str),
        Some("trusted"),
        "a ready decorator still decorates the charged terminal"
    );
    assert!(!headers.contains_key("x-stalled-decorator-complete"));
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the pending decorator gets exactly one poll"
    );
    assert_eq!(completed.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(!gateway_deadline_response_selected_for_test(&ctx));
}

/// Over a charged backend deadline terminal (#5744) a hook still pending after
/// its one poll detaches alone: a later decorator that completes within its
/// own poll (CORS on a gRPC-Web terminal) still decorates the terminal. This
/// holds on the reject-path runner the HTTP/3 bridge and the native gRPC
/// branch use, and on proxy core's `after_proxy` runner.
#[tokio::test]
async fn a_pending_hook_does_not_drop_a_later_decorator_over_the_charged_terminal() {
    use ferrum_edge::_test_support::{
        apply_after_proxy_hooks_to_charged_deadline_rejection_for_test,
        end_charged_grpc_route_attempt_for_test, run_after_proxy_hooks_reject_for_test,
    };

    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let plugins: Vec<Arc<dyn Plugin>> = vec![
        Arc::new(SlowRejectDecorator {
            name: "stalled-decorator",
            delay: std::time::Duration::from_secs(3600),
            calls: Arc::clone(&calls),
            completed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            completion: Arc::new(tokio::sync::Notify::new()),
        }),
        Arc::new(ImmediateRejectHeaderDecorator),
    ];

    let mut ctx = create_grpc_context_with_timeout(None);
    let mut status = 200;
    let mut body = bytes::Bytes::new();
    let mut headers = charged_backend_deadline_headers();
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        apply_after_proxy_hooks_to_charged_deadline_rejection_for_test(
            &plugins,
            &mut ctx,
            &mut status,
            &mut body,
            &mut headers,
        ),
    )
    .await
    .expect("a pending hook must not hold the charged terminal");
    assert_eq!(
        headers.get("x-before-deadline").map(String::as_str),
        Some("trusted"),
        "reject path: a later ready decorator still decorates the charged terminal"
    );
    assert_eq!(
        headers.get("grpc-message").map(String::as_str),
        Some("Backend deadline exceeded")
    );

    let mut ctx = create_grpc_context_with_timeout(None);
    end_charged_grpc_route_attempt_for_test(&mut ctx);
    let mut headers = charged_backend_deadline_headers();
    let rejected = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        run_after_proxy_hooks_reject_for_test(&plugins, &mut ctx, 200, &mut headers),
    )
    .await
    .expect("a pending hook must not hold the charged terminal");
    assert!(rejected.is_none());
    assert_eq!(
        headers.get("x-before-deadline").map(String::as_str),
        Some("trusted"),
        "proxy core: a later ready decorator still decorates the charged terminal"
    );
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "each runner polls the pending hook exactly once"
    );
}

/// A hook detached over a charged terminal (#5744) never outlives the admitted
/// credential: its work ends at the authorization lifetime even though the
/// post-response cleanup bound is later, on both charged runners.
#[tokio::test(start_paused = true)]
async fn a_detached_charged_terminal_hook_ends_at_the_authorization_lifetime() {
    use ferrum_edge::_test_support::{
        apply_after_proxy_hooks_to_charged_deadline_rejection_for_test,
        end_charged_grpc_route_attempt_for_test, request_received_at_for_test,
        run_after_proxy_hooks_reject_for_test, set_request_credential_deadline_for_test,
    };

    // Pin the authenticated-stream maximum, so the one-second credential below
    // is the plan's bound whatever another test published.
    let lifetime = crate::unit::env_lock::StreamAuthMaxLifetimeGuard::new();
    lifetime.publish(3_600);
    let authorized_ctx = || {
        let mut ctx = create_grpc_context_with_timeout(None);
        ctx.authenticated_identity = Some("spiffe://example/sa/api".to_string());
        let received_at = request_received_at_for_test(&ctx);
        set_request_credential_deadline_for_test(
            &mut ctx,
            Some(received_at + std::time::Duration::from_secs(1)),
        );
        ctx
    };
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let completed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(SlowRejectDecorator {
        name: "slow-decorator",
        delay: std::time::Duration::from_secs(2),
        calls: Arc::clone(&calls),
        completed: Arc::clone(&completed),
        completion: Arc::new(tokio::sync::Notify::new()),
    })];

    let mut ctx = authorized_ctx();
    let mut status = 200;
    let mut body = bytes::Bytes::new();
    let mut headers = charged_backend_deadline_headers();
    apply_after_proxy_hooks_to_charged_deadline_rejection_for_test(
        &plugins,
        &mut ctx,
        &mut status,
        &mut body,
        &mut headers,
    )
    .await;
    let mut ctx = authorized_ctx();
    end_charged_grpc_route_attempt_for_test(&mut ctx);
    let mut headers = charged_backend_deadline_headers();
    let rejected =
        run_after_proxy_hooks_reject_for_test(&plugins, &mut ctx, 200, &mut headers).await;
    assert!(rejected.is_none());
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "each runner polls the hook once before detaching it"
    );

    // Past the hook's own delay, but inside the fixed cleanup bound: only the
    // credential's lifetime can have ended the detached work.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert_eq!(
        completed.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a detached hook must not run past the credential's lifetime"
    );
}

/// Reject-path cleanup detached once the gateway's own deadline terminal is
/// selected never outlives the admitted credential (#5747): the pending hook
/// and every later hook end at the authorization lifetime even though the
/// fixed cleanup bound is later. This holds whether the RPC deadline elapsed
/// before the hooks ran (each gets one poll) or while a hook was pending.
#[tokio::test(start_paused = true)]
async fn detached_gateway_deadline_cleanup_ends_at_the_authorization_lifetime() {
    use ferrum_edge::_test_support::{
        finalize_plugin_rejection_parts_for_test, request_received_at_for_test,
        set_grpc_deadline_budget_for_test, set_request_credential_deadline_for_test,
    };

    // Pin the authenticated-stream maximum, so the one-second credential below
    // is the plan's bound whatever another test published.
    let lifetime = crate::unit::env_lock::StreamAuthMaxLifetimeGuard::new();
    lifetime.publish(3_600);
    for elapsed_before_hooks in [false, true] {
        let calls = (0..2)
            .map(|_| Arc::new(std::sync::atomic::AtomicUsize::new(0)))
            .collect::<Vec<_>>();
        let completed = (0..2)
            .map(|_| Arc::new(std::sync::atomic::AtomicUsize::new(0)))
            .collect::<Vec<_>>();
        let plugins: Vec<Arc<dyn Plugin>> = vec![
            Arc::new(SlowRejectDecorator {
                name: "slow-cleanup",
                delay: std::time::Duration::from_secs(2),
                calls: Arc::clone(&calls[0]),
                completed: Arc::clone(&completed[0]),
                completion: Arc::new(tokio::sync::Notify::new()),
            }),
            Arc::new(SlowRejectDecorator {
                name: "later-cleanup",
                delay: std::time::Duration::ZERO,
                calls: Arc::clone(&calls[1]),
                completed: Arc::clone(&completed[1]),
                completion: Arc::new(tokio::sync::Notify::new()),
            }),
        ];
        let mut ctx = create_grpc_context_with_timeout(None);
        ctx.authenticated_identity = Some("spiffe://example/sa/api".to_string());
        let received_at = request_received_at_for_test(&ctx);
        set_request_credential_deadline_for_test(
            &mut ctx,
            Some(received_at + std::time::Duration::from_secs(1)),
        );
        set_grpc_deadline_budget_for_test(&mut ctx, Some(1));
        if elapsed_before_hooks {
            tokio::time::advance(std::time::Duration::from_millis(5)).await;
        }

        let (status, _body, headers) = finalize_plugin_rejection_parts_for_test(
            &plugins,
            &mut ctx,
            429,
            b"rate limited".to_vec(),
            HashMap::new(),
        )
        .await;

        assert_eq!(status, 200);
        assert_eq!(
            headers.get("grpc-message").map(String::as_str),
            Some("Deadline exceeded at gateway"),
            "elapsed before hooks: {elapsed_before_hooks}"
        );
        assert_eq!(
            calls[0].load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the pending hook is polled before it detaches: {elapsed_before_hooks}"
        );

        // Past the pending hook's own delay, but inside the fixed cleanup
        // bound: only the credential's lifetime can have ended the detached
        // cleanup.
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        assert_eq!(
            completed[0].load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a detached hook must not run past the credential's lifetime: {elapsed_before_hooks}"
        );
        assert_eq!(
            calls[1].load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a later hook must not start past the credential's lifetime: {elapsed_before_hooks}"
        );
    }
}

/// A gateway-generated gRPC-Web error terminal (#5747), here backend
/// unavailable, is decorated in the bounded charged-terminal mode with no RPC
/// deadline in force: a replacer never rewrites it, a hook still pending after
/// its one poll detaches alone, a later ready decorator (CORS) still decorates
/// it, and it keeps its wording. An RPC deadline that has also elapsed by the
/// time it is written does not turn it into the gateway deadline terminal.
#[tokio::test]
async fn gateway_error_terminal_hooks_are_bounded_and_keep_the_wording() {
    use ferrum_edge::_test_support::{
        apply_after_proxy_hooks_to_gateway_error_terminal_for_test,
        gateway_deadline_response_selected_for_test, set_grpc_deadline_budget_for_test,
    };

    let backend_unavailable = || {
        HashMap::from([
            ("content-type".to_string(), "application/grpc".to_string()),
            ("grpc-status".to_string(), "14".to_string()),
            (
                "grpc-message".to_string(),
                "Backend unavailable".to_string(),
            ),
        ])
    };
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let plugins: Vec<Arc<dyn Plugin>> = vec![
        Arc::new(SlowRejectDecorator {
            name: "stalled-decorator",
            delay: std::time::Duration::from_secs(3600),
            calls: Arc::clone(&calls),
            completed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            completion: Arc::new(tokio::sync::Notify::new()),
        }),
        Arc::new(ReplacingRejectHook),
        Arc::new(ImmediateRejectHeaderDecorator),
    ];

    for rpc_deadline_elapsed in [false, true] {
        let mut ctx = create_grpc_context_with_timeout(None);
        if rpc_deadline_elapsed {
            set_grpc_deadline_budget_for_test(&mut ctx, Some(1));
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        } else {
            assert!(ctx.grpc_deadline_at().is_none());
        }
        let mut status = 200;
        let mut body = bytes::Bytes::new();
        let mut headers = backend_unavailable();

        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            apply_after_proxy_hooks_to_gateway_error_terminal_for_test(
                &plugins,
                &mut ctx,
                &mut status,
                &mut body,
                &mut headers,
            ),
        )
        .await
        .expect("a pending hook must not hold the gateway terminal");

        assert_eq!(status, 200);
        assert!(
            body.is_empty(),
            "the replacer must not rewrite the gateway terminal"
        );
        assert_eq!(headers.get("grpc-status").map(String::as_str), Some("14"));
        assert_eq!(
            headers.get("grpc-message").map(String::as_str),
            Some("Backend unavailable"),
            "the terminal keeps its wording: rpc deadline elapsed {rpc_deadline_elapsed}"
        );
        assert_eq!(
            headers.get("x-before-deadline").map(String::as_str),
            Some("trusted"),
            "a later ready decorator still decorates the gateway terminal"
        );
        assert!(!headers.contains_key("x-stalled-decorator-complete"));
        assert!(!gateway_deadline_response_selected_for_test(&ctx));
    }
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "the pending hook gets exactly one poll per terminal"
    );
}

/// An elapsed credential gets no reject-path hook poll over a gateway error
/// terminal, even when an earlier RPC deadline won the composed bound (#5747).
/// Attribution of that bound goes to the client's deadline, but the credential
/// has elapsed all the same, so the authorization terminal replaces the
/// gateway's own before any hook runs.
#[tokio::test(start_paused = true)]
async fn an_elapsed_credential_gets_no_gateway_error_terminal_hook_poll() {
    use ferrum_edge::_test_support::{
        apply_after_proxy_hooks_to_gateway_error_terminal_for_test, request_received_at_for_test,
        set_grpc_deadline_budget_for_test, set_request_credential_deadline_for_test,
    };

    // Pin the authenticated-stream maximum, so the credential below is the
    // plan's bound whatever another test published.
    let lifetime = crate::unit::env_lock::StreamAuthMaxLifetimeGuard::new();
    lifetime.publish(3_600);
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(SlowRejectDecorator {
        name: "ready-decorator",
        delay: std::time::Duration::ZERO,
        calls: Arc::clone(&calls),
        completed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        completion: Arc::new(tokio::sync::Notify::new()),
    })];
    let mut ctx = create_grpc_context_with_timeout(None);
    ctx.authenticated_identity = Some("spiffe://example/sa/api".to_string());
    let received_at = request_received_at_for_test(&ctx);
    // The RPC deadline (5 ms) is the earlier bound and wins the composition.
    // The credential (10 ms) elapses after it.
    set_grpc_deadline_budget_for_test(&mut ctx, Some(5));
    set_request_credential_deadline_for_test(
        &mut ctx,
        Some(received_at + std::time::Duration::from_millis(10)),
    );
    tokio::time::advance(std::time::Duration::from_millis(20)).await;

    let mut status = 200;
    let mut body = bytes::Bytes::new();
    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("grpc-status".to_string(), "14".to_string()),
        (
            "grpc-message".to_string(),
            "Backend unavailable".to_string(),
        ),
    ]);
    apply_after_proxy_hooks_to_gateway_error_terminal_for_test(
        &plugins,
        &mut ctx,
        &mut status,
        &mut body,
        &mut headers,
    )
    .await;

    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "an expired credential must not get a hook poll"
    );
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("16"));
    assert_eq!(
        headers.get("grpc-message").map(String::as_str),
        Some("credential expired")
    );
}

/// A charged backend deadline terminal's request (#5744) whose RPC deadline
/// (5 ms) won the composed bound and whose credential (10 ms) elapsed after it:
/// both have passed by the time the terminal's hooks run.
async fn charged_ctx_with_late_elapsed_credential() -> RequestContext {
    use ferrum_edge::_test_support::{
        end_charged_grpc_route_attempt_for_test, request_received_at_for_test,
        set_grpc_deadline_budget_for_test, set_request_credential_deadline_for_test,
    };

    let mut ctx = create_grpc_context_with_timeout(None);
    ctx.authenticated_identity = Some("spiffe://example/sa/api".to_string());
    let received_at = request_received_at_for_test(&ctx);
    let credential_at = received_at + std::time::Duration::from_millis(10);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(5));
    set_request_credential_deadline_for_test(&mut ctx, Some(credential_at));
    end_charged_grpc_route_attempt_for_test(&mut ctx);
    assert!(
        ctx.grpc_deadline_at().is_some_and(|at| at < credential_at),
        "the RPC deadline must stay in force and win the composed bound"
    );
    tokio::time::advance(std::time::Duration::from_millis(20)).await;
    ctx
}

/// Proxy core's charged-terminal `after_proxy` runner (#5746) gates on the
/// credential's own deadline, as the reject path does (#5748): when an earlier
/// RPC deadline won the composed bound and the credential has elapsed since,
/// no hook is polled and the authorization terminal replaces the charged one.
#[tokio::test(start_paused = true)]
async fn an_elapsed_credential_gets_no_charged_terminal_after_proxy_hook_poll() {
    use ferrum_edge::_test_support::run_after_proxy_hooks_reject_for_test;

    // Pin the authenticated-stream maximum, so the credential below is the
    // plan's bound whatever another test published.
    let lifetime = crate::unit::env_lock::StreamAuthMaxLifetimeGuard::new();
    lifetime.publish(3_600);
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(SlowRejectDecorator {
        name: "ready-decorator",
        delay: std::time::Duration::ZERO,
        calls: Arc::clone(&calls),
        completed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        completion: Arc::new(tokio::sync::Notify::new()),
    })];
    let mut ctx = charged_ctx_with_late_elapsed_credential().await;
    let mut headers = charged_backend_deadline_headers();

    let rejected =
        run_after_proxy_hooks_reject_for_test(&plugins, &mut ctx, 200, &mut headers).await;

    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "an expired credential must not get a hook poll"
    );
    let (status, _body, headers) =
        rejected.expect("the authorization terminal replaces the charged terminal");
    assert_eq!(status, 200);
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("16"));
    assert_eq!(
        headers.get("grpc-message").map(String::as_str),
        Some("credential expired")
    );
}

/// Committed observers over a charged terminal gate on the credential's own
/// deadline too: when an earlier RPC deadline won the composed bound and the
/// credential has elapsed since, no observer is polled, on proxy core's
/// buffered runner (whose authorization terminal replaces the charged one) and
/// on the HTTP/3 bridge's reject-path runner (which latches the expiry).
#[tokio::test(start_paused = true)]
async fn an_elapsed_credential_gets_no_charged_terminal_committed_observer_poll() {
    use ferrum_edge::_test_support::{
        h3_run_reject_committed_hooks_for_test,
        run_deadline_bounded_response_committed_hooks_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::STREAM_AUTH_TERMINATION_METADATA_KEY;

    // Pin the authenticated-stream maximum, so the credential below is the
    // plan's bound whatever another test published.
    let lifetime = crate::unit::env_lock::StreamAuthMaxLifetimeGuard::new();
    lifetime.publish(3_600);
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(CommittedHookProbe {
        calls: Arc::clone(&calls),
        observed_grpc_statuses: Arc::new(std::sync::Mutex::new(Vec::new())),
        release: None,
        completion: Arc::new(tokio::sync::Notify::new()),
    })];

    let mut ctx = charged_ctx_with_late_elapsed_credential().await;
    let mut status = 200;
    let mut headers = charged_backend_deadline_headers();
    let mut body = bytes::Bytes::new();
    let replaced = run_deadline_bounded_response_committed_hooks_for_test(
        &plugins,
        &mut ctx,
        &mut status,
        &mut headers,
        &mut body,
    )
    .await;
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "proxy core: an expired credential must not get an observer poll"
    );
    assert!(
        replaced,
        "the authorization terminal replaces the charged terminal"
    );
    assert_eq!(status, 200);
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("16"));
    assert_eq!(
        headers.get("grpc-message").map(String::as_str),
        Some("credential expired")
    );

    let mut ctx = charged_ctx_with_late_elapsed_credential().await;
    let headers = charged_backend_deadline_headers();
    let (replaced, _message) =
        h3_run_reject_committed_hooks_for_test(&plugins, &mut ctx, &headers, true).await;
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "HTTP/3 bridge: an expired credential must not get an observer poll"
    );
    assert!(!replaced, "the gateway deadline terminal is not selected");
    assert!(
        ctx.metadata
            .contains_key(STREAM_AUTH_TERMINATION_METADATA_KEY),
        "the authorization expiry is latched"
    );
}

/// The head of a gRPC-Web terminal and its whole body, as text.
async fn grpc_web_terminal_parts(
    response: http::Response<ferrum_edge::proxy::ProxyBody>,
) -> (http::response::Parts, String) {
    use http_body_util::BodyExt;

    let (parts, body) = response.into_parts();
    let body = body
        .collect()
        .await
        .expect("gRPC-Web terminal body")
        .to_bytes();
    (parts, String::from_utf8_lossy(&body).into_owned())
}

/// Proxy core's native gRPC branch builds every gateway-generated gRPC-Web
/// terminal through one out-of-line builder (#5747). Through it, a reject-path
/// decorator (CORS) decorates the terminal, which keeps its gRPC status in its
/// trailer frame. When an elapsed credential selects the authorization
/// terminal instead, no hook runs, and that terminal still carries the
/// security-header policy the builder used to apply unconditionally.
#[tokio::test(start_paused = true)]
async fn grpc_web_gateway_error_builder_decorates_and_keeps_the_header_policy() {
    use ferrum_edge::_test_support::{
        grpc_web_gateway_error_response_for_test, request_received_at_for_test,
        retain_grpc_web_client_content_type_for_test, set_request_credential_deadline_for_test,
    };
    use ferrum_edge::plugins::security_headers::SecurityHeaders;

    const CONTENT_TYPE: &str = "application/grpc-web+proto";
    let lifetime = crate::unit::env_lock::StreamAuthMaxLifetimeGuard::new();
    lifetime.publish(3_600);
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(ImmediateRejectHeaderDecorator)];
    let security_headers = SecurityHeaders::new(&json!({})).expect("policy");
    let policy: Vec<Arc<dyn Plugin>> = vec![Arc::new(security_headers)];

    let mut ctx = create_grpc_context_with_timeout(None);
    retain_grpc_web_client_content_type_for_test(&mut ctx, CONTENT_TYPE);
    let response = grpc_web_gateway_error_response_for_test(
        &plugins,
        &mut ctx,
        CONTENT_TYPE,
        14,
        "Backend unavailable",
        &policy,
    )
    .await;
    let (parts, body) = grpc_web_terminal_parts(response).await;
    assert_eq!(parts.status, http::StatusCode::OK);
    assert_eq!(
        parts
            .headers
            .get("x-before-deadline")
            .and_then(|value| value.to_str().ok()),
        Some("trusted"),
        "a reject-path decorator must decorate the gateway error terminal"
    );
    assert_eq!(
        parts
            .headers
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some(CONTENT_TYPE)
    );
    assert!(
        body.contains("grpc-status: 14"),
        "the terminal keeps its status: {body:?}"
    );

    let mut expired = create_grpc_context_with_timeout(None);
    retain_grpc_web_client_content_type_for_test(&mut expired, CONTENT_TYPE);
    expired.authenticated_identity = Some("spiffe://example/sa/api".to_string());
    let received_at = request_received_at_for_test(&expired);
    set_request_credential_deadline_for_test(
        &mut expired,
        Some(received_at + std::time::Duration::from_millis(1)),
    );
    tokio::time::advance(std::time::Duration::from_millis(5)).await;
    let response = grpc_web_gateway_error_response_for_test(
        &plugins,
        &mut expired,
        CONTENT_TYPE,
        14,
        "Backend unavailable",
        &policy,
    )
    .await;
    let (parts, body) = grpc_web_terminal_parts(response).await;
    assert_eq!(parts.status, http::StatusCode::OK);
    assert!(
        body.contains("grpc-status: 16"),
        "an elapsed credential selects the authorization terminal: {body:?}"
    );
    assert!(
        !parts.headers.contains_key("x-before-deadline"),
        "no hook may run over an elapsed credential"
    );
    assert_eq!(
        parts
            .headers
            .get("x-content-type-options")
            .and_then(|value| value.to_str().ok()),
        Some("nosniff"),
        "the authorization terminal keeps the security-header policy"
    );
}

/// A gRPC-Web response head decorated by `after_proxy` keeps those gateway
/// decorations for a gateway error terminal selected after it (#5747), here
/// the HTTP/3 bridge's response found too large while its body is collected,
/// with no RPC deadline and no body-policy plugin in force. Every backend field
/// is shed.
#[tokio::test]
async fn a_grpc_web_terminal_after_a_decorated_head_keeps_its_cors_decorations() {
    use ferrum_edge::_test_support::{
        h3_grpc_web_gateway_error_after_head_headers_for_test,
        retain_grpc_web_client_content_type_for_test, run_after_proxy_hooks_for_test,
    };

    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(TrustedResponseHeaderDecorator {
        headers: HashMap::from([(
            "access-control-allow-origin".to_string(),
            "https://browser.example".to_string(),
        )]),
    })];
    let mut ctx = create_grpc_context_with_timeout(None);
    retain_grpc_web_client_content_type_for_test(&mut ctx, "application/grpc-web+proto");
    assert!(ctx.grpc_deadline_at().is_none());
    let mut head = HashMap::from([
        (
            "content-type".to_string(),
            "application/grpc-web+proto".to_string(),
        ),
        ("x-backend".to_string(), "present".to_string()),
    ]);

    let rejected = run_after_proxy_hooks_for_test(&plugins, &mut ctx, 200, &mut head).await;
    assert!(!rejected);

    let headers = h3_grpc_web_gateway_error_after_head_headers_for_test(
        &mut ctx,
        &head,
        HashMap::from([("x-terminal".to_string(), "gateway".to_string())]),
    );
    assert_eq!(
        headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("https://browser.example"),
        "the head's CORS decoration must reach the terminal"
    );
    assert_eq!(
        headers.get("x-terminal").map(String::as_str),
        Some("gateway")
    );
    assert!(!headers.contains_key("x-backend"));
    assert!(!headers.contains_key("content-type"));
}

/// A body plugin that counts the body phases it is offered and rejects the
/// response in each.
struct RejectingBodyPhaseProbe {
    inspected: Arc<std::sync::atomic::AtomicUsize>,
    validated: Arc<std::sync::atomic::AtomicUsize>,
}

#[async_trait::async_trait]
impl Plugin for RejectingBodyPhaseProbe {
    fn name(&self) -> &str {
        "rejecting_body_phase_probe"
    }

    /// A validator, never a producer. An out-of-tree plugin is `Undeclared` by
    /// default, and the normalizer phase refuses that with a capacity
    /// terminal before any body hook runs.
    fn response_body_production(&self) -> ferrum_edge::plugins::ResponseBodyProduction {
        ferrum_edge::plugins::ResponseBodyProduction::Never
    }

    async fn on_response_body(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _response_headers: &mut HashMap<String, String>,
        _body: &[u8],
    ) -> PluginResult {
        self.inspected
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        PluginResult::Reject {
            status_code: 502,
            body: "inspected".to_string(),
            headers: HashMap::new(),
        }
    }

    async fn on_final_response_body(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _response_headers: &HashMap<String, String>,
        _body: &[u8],
    ) -> PluginResult {
        self.validated
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        PluginResult::Reject {
            status_code: 502,
            body: "validated".to_string(),
            headers: HashMap::new(),
        }
    }
}

/// The HTTP/3 bridge's mesh-egress arm hands a charged gRPC-Web budget expiry
/// (#5744) to the shared buffered plain pipeline, which used to run the body
/// inspectors and final-body validators over it. Proxy core skips both for a
/// charged terminal, and so does the bridge now (#5747): neither may hold or
/// replace it, and it keeps its `Backend deadline exceeded` wording.
#[tokio::test]
async fn h3_plain_pipeline_skips_body_validators_over_a_charged_terminal() {
    use ferrum_edge::_test_support::{
        end_charged_grpc_route_attempt_for_test,
        h3_run_plain_buffered_response_plugin_pipeline_for_test,
    };

    let inspected = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let validated = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(RejectingBodyPhaseProbe {
        inspected: Arc::clone(&inspected),
        validated: Arc::clone(&validated),
    })];

    // Unmarked, the same response is inspected.
    let mut unmarked = create_grpc_context_with_timeout(None);
    let mut status = 200;
    let mut headers = charged_backend_deadline_headers();
    let mut body = bytes::Bytes::new();
    h3_run_plain_buffered_response_plugin_pipeline_for_test(
        &plugins,
        &mut unmarked,
        &mut status,
        &mut headers,
        &mut body,
    )
    .await;
    assert_eq!(
        inspected.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "an unmarked response is inspected"
    );

    let mut ctx = create_grpc_context_with_timeout(None);
    end_charged_grpc_route_attempt_for_test(&mut ctx);
    let mut status = 200;
    let mut headers = charged_backend_deadline_headers();
    let mut body = bytes::Bytes::new();
    h3_run_plain_buffered_response_plugin_pipeline_for_test(
        &plugins,
        &mut ctx,
        &mut status,
        &mut headers,
        &mut body,
    )
    .await;

    assert_eq!(
        inspected.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "no body inspector runs over the charged terminal"
    );
    assert_eq!(
        validated.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no final-body validator runs over the charged terminal"
    );
    assert_eq!(status, 200);
    assert!(body.is_empty());
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("grpc-message").map(String::as_str),
        Some("Backend deadline exceeded")
    );
}

/// Proxy core's committed observers over its charged terminal (#5744) get one
/// poll each with no RPC deadline in force and then continue detached. The
/// buffered terminal keeps its charged wording.
#[tokio::test]
async fn proxy_core_charged_terminal_committed_observers_are_bounded() {
    use ferrum_edge::_test_support::{
        end_charged_grpc_route_attempt_for_test,
        run_deadline_bounded_response_committed_hooks_for_test,
    };

    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let release = Arc::new(tokio::sync::Notify::new());
    let completion = Arc::new(tokio::sync::Notify::new());
    let probe = CommittedHookProbe {
        calls: Arc::clone(&calls),
        observed_grpc_statuses: Arc::new(std::sync::Mutex::new(Vec::new())),
        release: Some(Arc::clone(&release)),
        completion: Arc::clone(&completion),
    };
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(probe)];
    let mut ctx = create_grpc_context_with_timeout(None);
    end_charged_grpc_route_attempt_for_test(&mut ctx);
    assert!(ctx.grpc_deadline_at().is_none());
    let mut status = 200;
    let mut headers = charged_backend_deadline_headers();
    let mut body = bytes::Bytes::new();

    let replaced = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        run_deadline_bounded_response_committed_hooks_for_test(
            &plugins,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        ),
    )
    .await
    .expect("a pending observer must not hold the charged terminal");

    assert!(!replaced, "the charged terminal must not be reworded");
    assert_eq!(status, 200);
    assert_eq!(
        headers.get("grpc-message").map(String::as_str),
        Some("Backend deadline exceeded")
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    release.notify_waiters();
    tokio::time::timeout(std::time::Duration::from_secs(2), completion.notified())
        .await
        .expect("the detached observer must continue");
}

/// The charged-terminal marker (#5744) describes only the response of the
/// attempt that was charged: ending that attempt for retry backoff, or starting
/// the next attempt, clears it.
#[test]
fn a_retry_clears_the_charged_terminal_marker() {
    use ferrum_edge::_test_support::{
        charged_backend_deadline_terminal_for_test, end_charged_grpc_route_attempt_for_test,
    };

    let mut ctx = create_grpc_context_with_timeout(None);
    assert!(!charged_backend_deadline_terminal_for_test(&ctx));
    end_charged_grpc_route_attempt_for_test(&mut ctx);
    assert!(charged_backend_deadline_terminal_for_test(&ctx));
    ctx.end_grpc_route_attempt();
    assert!(!charged_backend_deadline_terminal_for_test(&ctx));

    end_charged_grpc_route_attempt_for_test(&mut ctx);
    ctx.begin_grpc_route_attempt();
    assert!(!charged_backend_deadline_terminal_for_test(&ctx));
}

#[tokio::test]
async fn context_free_final_body_timeout_marks_authoritative_deadline_provenance() {
    use ferrum_edge::_test_support::{
        gateway_deadline_response_selected_for_test,
        run_context_free_final_request_body_hooks_for_test, set_grpc_deadline_budget_for_test,
    };

    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledContextFreeBodyTransformer)];
    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(5));
    let result = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        run_context_free_final_request_body_hooks_for_test(
            &plugins,
            &mut ctx,
            &HashMap::new(),
            b"transformed body",
        ),
    )
    .await
    .expect("context-free body hook must stop at the absolute RPC deadline");

    match result {
        PluginResult::Reject {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 200);
            assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
        }
        other => panic!("expected terminal deadline rejection, got {other:?}"),
    }
    assert!(gateway_deadline_response_selected_for_test(&ctx));
}

#[test]
fn deadline_replacement_preserves_safe_decorators_and_strips_conflicting_fields() {
    use base64::Engine as _;
    use ferrum_edge::_test_support::{
        GRPC_FRAME_TRAILER, buffered_grpc_deadline_replacement_for_test, parse_grpc_frames,
    };

    for content_type in [None, Some("application/grpc-web-text+proto")] {
        let response = buffered_grpc_deadline_replacement_for_test(
            content_type,
            HashMap::from([
                (
                    "traceparent".to_string(),
                    "00-backendbackendbackendbackendbacken-backendbackendba-01".to_string(),
                ),
                ("set-cookie".to_string(), "session=renewed".to_string()),
                (
                    "authorization".to_string(),
                    "Bearer backend-secret".to_string(),
                ),
                ("x-internal-token".to_string(), "backend-secret".to_string()),
                ("Vary".to_string(), "Accept-Encoding, Origin".to_string()),
                ("content-length".to_string(), "999".to_string()),
                ("content-encoding".to_string(), "gzip".to_string()),
                ("transfer-encoding".to_string(), "chunked".to_string()),
                ("grpc-status".to_string(), "13".to_string()),
                ("grpc-message".to_string(), "backend failure".to_string()),
                ("grpc-status-details-bin".to_string(), "stale".to_string()),
            ]),
            HashMap::from([
                (
                    "access-control-allow-origin".to_string(),
                    "https://browser.example".to_string(),
                ),
                ("x-correlation-id".to_string(), "request-123".to_string()),
                (
                    "traceparent".to_string(),
                    "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01".to_string(),
                ),
                (
                    "strict-transport-security".to_string(),
                    "max-age=31536000".to_string(),
                ),
            ]),
            b"discarded backend body".to_vec(),
        );

        assert_eq!(response.http_status, http::StatusCode::OK);
        for (name, value) in [
            ("access-control-allow-origin", "https://browser.example"),
            ("x-correlation-id", "request-123"),
            (
                "traceparent",
                "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01",
            ),
            ("strict-transport-security", "max-age=31536000"),
        ] {
            assert_eq!(response.headers.get(name).map(String::as_str), Some(value));
        }
        assert_eq!(
            response.headers.get("vary").map(String::as_str),
            Some("Origin")
        );
        assert!(!response.headers.contains_key("content-encoding"));
        assert!(!response.headers.contains_key("transfer-encoding"));
        assert!(!response.headers.contains_key("grpc-status-details-bin"));
        assert!(!response.headers.contains_key("set-cookie"));
        assert!(!response.headers.contains_key("authorization"));
        assert!(!response.headers.contains_key("x-internal-token"));

        if let Some(content_type) = content_type {
            assert_eq!(
                response.headers.get("content-type").map(String::as_str),
                Some(content_type)
            );
            assert!(!response.headers.contains_key("grpc-status"));
            assert_eq!(
                response
                    .headers
                    .get("content-length")
                    .and_then(|value| value.parse::<usize>().ok()),
                Some(response.body.len())
            );
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(&response.body)
                .expect("text gRPC-Web deadline body must be base64");
            let frames = parse_grpc_frames(&decoded);
            assert_eq!(frames.len(), 1);
            assert_eq!(frames[0].0, GRPC_FRAME_TRAILER);
            assert!(
                frames[0]
                    .1
                    .windows(14)
                    .any(|window| window == b"grpc-status: 4")
            );
        } else {
            assert_eq!(
                response.headers.get("grpc-status").map(String::as_str),
                Some("4")
            );
            assert!(!response.headers.contains_key("content-length"));
            assert!(response.body.is_empty());
        }
    }
}

struct CommittedHookProbe {
    calls: Arc<std::sync::atomic::AtomicUsize>,
    observed_grpc_statuses: Arc<std::sync::Mutex<Vec<Option<String>>>>,
    release: Option<Arc<tokio::sync::Notify>>,
    completion: Arc<tokio::sync::Notify>,
}

#[async_trait::async_trait]
impl Plugin for CommittedHookProbe {
    fn name(&self) -> &str {
        "committed_hook_probe"
    }

    fn requires_response_committed_hook(&self) -> bool {
        true
    }

    async fn on_response_committed(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        response_headers: &HashMap<String, String>,
        _body: &[u8],
    ) {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.observed_grpc_statuses
            .lock()
            .expect("probe observations lock")
            .push(response_headers.get("grpc-status").cloned());
        if let Some(release) = &self.release {
            release.notified().await;
        }
        self.completion.notify_one();
    }
}

#[tokio::test]
async fn committed_deadline_replacement_runs_remaining_hooks_exactly_once() {
    use ferrum_edge::_test_support::{
        run_deadline_bounded_response_committed_hooks_for_test, set_grpc_deadline_budget_for_test,
    };

    let calls = (0..3)
        .map(|_| Arc::new(std::sync::atomic::AtomicUsize::new(0)))
        .collect::<Vec<_>>();
    let observed = (0..3)
        .map(|_| Arc::new(std::sync::Mutex::new(Vec::new())))
        .collect::<Vec<_>>();
    let stalled_release = Arc::new(tokio::sync::Notify::new());
    let completion = (0..3)
        .map(|_| Arc::new(tokio::sync::Notify::new()))
        .collect::<Vec<_>>();
    let plugins: Vec<Arc<dyn Plugin>> = (0..3)
        .map(|index| {
            Arc::new(CommittedHookProbe {
                calls: Arc::clone(&calls[index]),
                observed_grpc_statuses: Arc::clone(&observed[index]),
                release: (index == 1).then(|| Arc::clone(&stalled_release)),
                completion: Arc::clone(&completion[index]),
            }) as Arc<dyn Plugin>
        })
        .collect();
    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(50));
    let mut status = 200;
    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("x-backend".to_string(), "present".to_string()),
    ]);
    let mut body = bytes::Bytes::from_static(b"backend response");

    assert!(
        run_deadline_bounded_response_committed_hooks_for_test(
            &plugins,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await
    );

    assert_eq!(status, 200);
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert!(body.is_empty());
    assert_eq!(calls[0].load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(calls[1].load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(calls[2].load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(
        observed[0].lock().expect("first probe lock").as_slice(),
        &[None]
    );
    assert_eq!(
        observed[1].lock().expect("second probe lock").as_slice(),
        &[None]
    );
    assert!(observed[2].lock().expect("third probe lock").is_empty());

    stalled_release.notify_waiters();
    tokio::time::timeout(std::time::Duration::from_secs(2), completion[2].notified())
        .await
        .expect("detached committed observers must continue in plugin order");
    for call_count in &calls {
        assert_eq!(call_count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
    assert_eq!(
        observed[2].lock().expect("third probe lock").as_slice(),
        &[Some("4".to_string())]
    );
}

#[tokio::test]
async fn response_transform_deadline_replaces_native_and_grpc_web_responses() {
    use base64::Engine as _;
    use ferrum_edge::_test_support::{
        GRPC_FRAME_TRAILER, parse_grpc_frames, set_grpc_deadline_budget_for_test,
        transform_buffered_response_body_with_deadline_for_test,
    };

    for content_type in [
        None,
        Some("application/grpc-web+proto"),
        Some("application/grpc-web-text+proto"),
    ] {
        let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledResponseTransformer)];
        let mut ctx = create_grpc_context_with_timeout(None);
        set_grpc_deadline_budget_for_test(&mut ctx, Some(10));
        let mut status = 200;
        let mut headers = HashMap::from([
            ("content-type".to_string(), "application/grpc".to_string()),
            ("content-length".to_string(), "16".to_string()),
        ]);
        let mut body = bytes::Bytes::from_static(b"backend response");

        assert!(
            transform_buffered_response_body_with_deadline_for_test(
                &plugins,
                &mut ctx,
                &mut status,
                &mut headers,
                &mut body,
                content_type,
            )
            .await
        );
        assert_eq!(status, 200);

        if let Some(content_type) = content_type {
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some(content_type)
            );
            assert!(!headers.contains_key("grpc-status"));
            let decoded = if content_type.contains("-text") {
                base64::engine::general_purpose::STANDARD
                    .decode(&body)
                    .expect("text gRPC-Web deadline body must be base64")
            } else {
                body.to_vec()
            };
            let frames = parse_grpc_frames(&decoded);
            assert_eq!(frames.len(), 1);
            assert_eq!(frames[0].0, GRPC_FRAME_TRAILER);
            assert!(
                frames[0]
                    .1
                    .windows(b"grpc-status: 4".len())
                    .any(|window| window == b"grpc-status: 4")
            );
        } else {
            assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
            assert!(body.is_empty());
        }
    }
}

#[tokio::test]
async fn buffered_deadline_keeps_only_provenance_owned_gateway_headers() {
    use base64::Engine as _;
    use ferrum_edge::_test_support::{
        GRPC_FRAME_TRAILER, parse_grpc_frames, run_after_proxy_hooks_for_test,
        set_grpc_deadline_budget_for_test,
        transform_buffered_response_body_with_deadline_and_policy_for_test,
    };

    for (correlation_config, correlation_name) in [
        (json!({}), "x-request-id"),
        (
            json!({ "header_name": "x-custom-request-id" }),
            "x-custom-request-id",
        ),
    ] {
        for grpc_web_content_type in [
            None,
            Some("application/grpc-web+proto"),
            Some("application/grpc-web-text+proto"),
        ] {
            let correlation = create_plugin("correlation_id", &correlation_config)
                .unwrap()
                .unwrap();
            let security = create_plugin(
                "security_headers",
                &json!({ "set": { "x-policy-exact": "gateway-policy" } }),
            )
            .unwrap()
            .unwrap();
            let decorator: Arc<dyn Plugin> = Arc::new(TrustedResponseHeaderDecorator {
                headers: HashMap::from([(
                    "x-trusted-decorator".to_string(),
                    "gateway-output".to_string(),
                )]),
            });
            let after_proxy_plugins =
                vec![Arc::clone(&correlation), Arc::clone(&security), decorator];
            let initial_policy_plugins = vec![Arc::clone(&security)];
            let transform_plugins: Vec<Arc<dyn Plugin>> =
                vec![Arc::new(StalledResponseTransformer)];
            let mut ctx = create_grpc_context_with_timeout(None);
            ctx.headers.insert(
                correlation_name.to_string(),
                "client-request-id".to_string(),
            );
            assert_continue(correlation.on_request_received(&mut ctx).await);
            set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

            let mut headers = HashMap::from([
                ("content-type".to_string(), "application/grpc".to_string()),
                (
                    correlation_name.to_string(),
                    "client-request-id".to_string(),
                ),
                ("tracestate".to_string(), "backend=spoof".to_string()),
                (
                    "traceparent".to_string(),
                    "00-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-cccccccccccccccc-01".to_string(),
                ),
                (
                    "access-control-allow-origin".to_string(),
                    "https://backend.example".to_string(),
                ),
                (
                    "strict-transport-security".to_string(),
                    "max-age=backend".to_string(),
                ),
                (
                    "x-internal-secret".to_string(),
                    "backend-secret".to_string(),
                ),
                ("authorization".to_string(), "Bearer backend".to_string()),
                ("cookie".to_string(), "request=secret".to_string()),
                ("set-cookie".to_string(), "session=secret".to_string()),
                (
                    "proxy-authenticate".to_string(),
                    "Basic realm=backend".to_string(),
                ),
                (
                    "www-authenticate".to_string(),
                    "Bearer realm=backend".to_string(),
                ),
                ("x-policy-exact".to_string(), "gateway-policy".to_string()),
                (
                    "x-trusted-decorator".to_string(),
                    "backend-spoof".to_string(),
                ),
                ("vary".to_string(), "Accept-Encoding, Origin".to_string()),
            ]);
            assert!(
                !run_after_proxy_hooks_for_test(&after_proxy_plugins, &mut ctx, 200, &mut headers,)
                    .await,
                "trusted decorators must not reject the buffered response"
            );
            set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
            let mut status = 200;
            let mut body = bytes::Bytes::from_static(b"discarded backend response");

            assert!(
                transform_buffered_response_body_with_deadline_and_policy_for_test(
                    &transform_plugins,
                    &mut ctx,
                    &mut status,
                    &mut headers,
                    &mut body,
                    grpc_web_content_type,
                    &initial_policy_plugins,
                )
                .await
            );
            assert_eq!(status, 200);
            assert_eq!(
                headers.get(correlation_name).map(String::as_str),
                Some("client-request-id"),
                "configured correlation ownership must survive an exact backend spoof"
            );
            assert_eq!(
                headers.get("x-trusted-decorator").map(String::as_str),
                Some("gateway-output")
            );
            assert_eq!(
                headers.get("x-policy-exact").map(String::as_str),
                Some("gateway-policy"),
                "deterministic initial policy must be replayed after sanitization"
            );
            assert_eq!(headers.get("vary").map(String::as_str), Some("Origin"));
            for backend_only in [
                "tracestate",
                "traceparent",
                "access-control-allow-origin",
                "strict-transport-security",
                "x-internal-secret",
                "authorization",
                "cookie",
                "set-cookie",
                "proxy-authenticate",
                "www-authenticate",
            ] {
                assert!(
                    !headers.contains_key(backend_only),
                    "backend-only field {backend_only} must not cross deadline replacement"
                );
            }

            if let Some(content_type) = grpc_web_content_type {
                assert_eq!(
                    headers.get("content-type").map(String::as_str),
                    Some(content_type)
                );
                assert!(!headers.contains_key("grpc-status"));
                let decoded = if content_type.contains("-text") {
                    base64::engine::general_purpose::STANDARD
                        .decode(&body)
                        .expect("text gRPC-Web deadline body must be base64")
                } else {
                    body.to_vec()
                };
                let frames = parse_grpc_frames(&decoded);
                assert_eq!(frames.len(), 1);
                assert_eq!(frames[0].0, GRPC_FRAME_TRAILER);
                assert!(
                    frames[0]
                        .1
                        .windows(b"grpc-status: 4".len())
                        .any(|window| window == b"grpc-status: 4")
                );
            } else {
                assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
                assert!(body.is_empty());
            }
        }
    }
}

#[test]
fn deadline_replacement_preserves_gateway_authored_set_cookie() {
    use ferrum_edge::_test_support::buffered_grpc_deadline_replacement_for_test;

    for content_type in [None, Some("application/grpc-web+proto")] {
        let response = buffered_grpc_deadline_replacement_for_test(
            content_type,
            HashMap::from([
                ("content-type".to_string(), "application/grpc".to_string()),
                // A backend-supplied cookie the gateway never re-authors must
                // still be dropped: it never enters gateway provenance.
                ("set-cookie".to_string(), "backend=stale".to_string()),
                ("x-backend-secret".to_string(), "leak".to_string()),
            ]),
            HashMap::from([
                // Gateway-authored session refresh (e.g. `oidc_relying_party`
                // rotating the session cookie on its reject path). The client
                // must receive this even on a terminal DEADLINE_EXCEEDED.
                (
                    "set-cookie".to_string(),
                    "session=refreshed; HttpOnly; Path=/".to_string(),
                ),
                ("x-correlation-id".to_string(), "request-123".to_string()),
            ]),
            b"discarded backend body".to_vec(),
        );

        assert_eq!(response.http_status, http::StatusCode::OK);
        assert_eq!(
            response.headers.get("set-cookie").map(String::as_str),
            Some("session=refreshed; HttpOnly; Path=/"),
            "a gateway-authored session cookie must survive the deadline rebuild"
        );
        assert_eq!(
            response.headers.get("x-correlation-id").map(String::as_str),
            Some("request-123")
        );
        assert!(
            !response.headers.contains_key("x-backend-secret"),
            "backend-only fields must never cross deadline replacement"
        );
    }
}

/// A trusted response decorator that APPENDS its gateway cookie onto any
/// existing `Set-Cookie`, exactly as `oidc_relying_party::after_proxy` does when
/// it rotates a session on a response that already carries a backend cookie.
struct SessionCookieAppendingDecorator {
    cookie: &'static str,
}

#[async_trait::async_trait]
impl Plugin for SessionCookieAppendingDecorator {
    fn name(&self) -> &str {
        "session_cookie_appending_decorator"
    }

    async fn after_proxy(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        response_headers
            .entry("set-cookie".to_string())
            .and_modify(|existing| {
                existing.push('\n');
                existing.push_str(self.cookie);
            })
            .or_insert_with(|| self.cookie.to_string());
        PluginResult::Continue
    }
}

/// A committed-response observer that never completes, used to drive the RPC
/// deadline to expiry inside the response-committed phase.
struct StalledCommittedHook;

#[async_trait::async_trait]
impl Plugin for StalledCommittedHook {
    fn name(&self) -> &str {
        "stalled_committed_hook"
    }

    fn requires_response_committed_hook(&self) -> bool {
        true
    }

    async fn on_response_committed(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _response_headers: &HashMap<String, String>,
        _body: &[u8],
    ) {
        std::future::pending().await
    }
}

/// A non-replacing reject-path decorator that completes synchronously, writing
/// one gateway header. Used to exercise a CHAIN of owned-hook clone/adopt cycles
/// before a later hook exhausts the deadline.
struct CompletingRejectDecorator {
    name: &'static str,
    header: &'static str,
    value: &'static str,
}

#[async_trait::async_trait]
impl Plugin for CompletingRejectDecorator {
    fn name(&self) -> &str {
        self.name
    }

    fn applies_after_proxy_on_reject(&self) -> bool {
        true
    }

    async fn after_proxy(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        response_headers.insert(self.header.to_string(), self.value.to_string());
        PluginResult::Continue
    }
}

/// Finding 4: when a trusted hook (`oidc_relying_party`) appends its gateway
/// session cookie onto the backend's existing `Set-Cookie`, only the
/// gateway-authored cookie line may cross a terminal deadline rebuild; the
/// backend cookie must be stripped.
#[tokio::test(start_paused = true)]
async fn deadline_replacement_strips_backend_cookie_when_gateway_appends_session() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_reject_for_test, set_grpc_deadline_budget_for_test,
    };

    let plugins: Vec<Arc<dyn Plugin>> = vec![
        Arc::new(SessionCookieAppendingDecorator {
            cookie: "ferrum_session=refreshed; HttpOnly; Path=/",
        }),
        Arc::new(StalledAfterProxyDecorator),
    ];

    let mut ctx = create_grpc_context_with_timeout(None);
    // The window must still be OPEN when the chain starts: each `after_proxy`
    // hook is awaited expiry-first, so an already-elapsed budget refuses the
    // very first hook without polling it and no decoration exists to preserve.
    // The appending decorator completes synchronously; the stalled hook after it
    // is what exhausts the deadline, which is the transition under test. Paused
    // time auto-advances to the timer once the stalled hook parks, so this is
    // deterministic rather than a wall-clock wait.
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        (
            "set-cookie".to_string(),
            "backend_sid=leak; Path=/".to_string(),
        ),
    ]);

    let (status, body, headers) =
        run_after_proxy_hooks_reject_for_test(&plugins, &mut ctx, 200, &mut headers)
            .await
            .expect("a stalled after_proxy hook must terminate as a deadline rejection");

    assert_eq!(status, 200);
    assert!(body.is_empty());
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("set-cookie").map(String::as_str),
        Some("ferrum_session=refreshed; HttpOnly; Path=/"),
        "only the gateway-authored session cookie may cross a deadline rebuild"
    );
    assert!(
        !headers
            .get("set-cookie")
            .is_some_and(|value| value.contains("backend_sid")),
        "a backend-supplied cookie must never ride the DEADLINE_EXCEEDED response"
    );
}

/// Finding 1: the sticky-session affinity cookie injected by proxy core (not by
/// a plugin mutation) must survive a later response-committed hook exhausting
/// the RPC deadline so the client stays pinned; a co-present backend cookie is
/// still stripped.
#[tokio::test]
async fn deadline_replacement_preserves_injected_sticky_cookie_and_strips_backend() {
    use ferrum_edge::_test_support::{
        record_deadline_response_header_mutations_for_test, run_after_proxy_hooks_for_test,
        run_deadline_bounded_response_committed_hooks_for_test, set_grpc_deadline_budget_for_test,
    };

    let no_plugins: Vec<Arc<dyn Plugin>> = vec![];
    let committed: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledCommittedHook)];

    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

    // Backend response carries its own cookie; provenance captures it as the
    // backend baseline before any gateway output.
    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        (
            "set-cookie".to_string(),
            "backend_sid=leak; Path=/".to_string(),
        ),
    ]);
    assert!(
        !run_after_proxy_hooks_for_test(&no_plugins, &mut ctx, 200, &mut headers).await,
        "seeding backend provenance must not reject the response"
    );

    // Proxy core injects the sticky-affinity cookie (an APPEND) and records the
    // mutation without claiming ownership, exactly as the gRPC / committed-hook
    // path does. Ownership would mean whole-value replacement and retire the
    // backend baseline, crossing `backend_sid` onto the deadline response.
    headers
        .entry("set-cookie".to_string())
        .and_modify(|existing| {
            existing.push('\n');
            existing.push_str("ferrum_affinity=target-a; Path=/");
        })
        .or_insert_with(|| "ferrum_affinity=target-a; Path=/".to_string());
    record_deadline_response_header_mutations_for_test(&mut ctx, &headers);

    // A committed-response hook then exhausts the RPC deadline.
    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut status = 200;
    let mut body = bytes::Bytes::from_static(b"discarded backend response");
    assert!(
        run_deadline_bounded_response_committed_hooks_for_test(
            &committed,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await
    );

    assert_eq!(status, 200);
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("set-cookie").map(String::as_str),
        Some("ferrum_affinity=target-a; Path=/"),
        "the injected sticky-affinity cookie must survive a committed-hook deadline"
    );
    assert!(
        !headers
            .get("set-cookie")
            .is_some_and(|value| value.contains("backend_sid")),
        "the backend cookie present at injection must not cross the deadline rebuild"
    );
}

/// Finding 2: `workload_metrics` echoing the gateway `traceparent` from metadata
/// owns that header, so an exact backend echo (invisible to mutation tracking)
/// still preserves the mesh trace context across a gRPC deadline rebuild.
#[tokio::test]
async fn deadline_replacement_preserves_workload_metrics_traceparent_on_exact_backend_echo() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, set_grpc_deadline_budget_for_test,
        transform_buffered_response_body_with_deadline_for_test,
    };

    let workload_metrics = create_plugin("workload_metrics", &json!({}))
        .unwrap()
        .unwrap();
    let after_proxy_plugins = vec![Arc::clone(&workload_metrics)];
    let transform_plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledResponseTransformer)];

    let gateway_trace = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01";

    let mut ctx = create_grpc_context_with_timeout(None);
    // The gateway trace context lives in metadata; workload_metrics echoes it in
    // after_proxy exactly like otel_tracing.
    ctx.metadata
        .insert("traceparent".to_string(), gateway_trace.to_string());
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

    // The backend already echoed the identical traceparent, so mutation tracking
    // alone cannot see the gateway write.
    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("traceparent".to_string(), gateway_trace.to_string()),
    ]);
    assert!(
        !run_after_proxy_hooks_for_test(&after_proxy_plugins, &mut ctx, 200, &mut headers).await,
        "workload_metrics after_proxy must not reject the response"
    );

    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut status = 200;
    let mut body = bytes::Bytes::from_static(b"discarded backend response");
    assert!(
        transform_buffered_response_body_with_deadline_for_test(
            &transform_plugins,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
            None,
        )
        .await
    );

    assert_eq!(status, 200);
    assert_eq!(
        headers.get("traceparent").map(String::as_str),
        Some(gateway_trace),
        "workload_metrics must own its echoed traceparent so the mesh deadline response keeps trace context"
    );
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert!(body.is_empty());
}

/// An owned `set-cookie` REPLACEMENT that writes the same bytes the backend
/// sent, followed by an append before the same provenance record, must keep
/// BOTH the operator-configured replacement cookie and the appended one. The
/// replacement overwrote the whole field, so no backend line survives under it
/// and the surplus partition must not be consulted; inferring "replacement" from
/// an empty surplus dropped the configured cookie whenever an append followed.
#[tokio::test]
async fn deadline_replacement_keeps_owned_set_cookie_write_followed_by_append() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, set_grpc_deadline_budget_for_test,
        transform_buffered_response_body_with_deadline_for_test,
    };
    use ferrum_edge::plugins::utils::route_header_transform::{
        RawRouteHeaderTransformRule, parse_route_header_transforms,
    };

    // The backend sends exactly the bytes the trusted `update` rule writes, so
    // the replacement is invisible to net-diff mutation tracking.
    let shared_cookie = "sid=shared; Path=/";

    let response_transformer = create_plugin(
        "response_transformer",
        &json!({
            "rules": [{
                "operation": "update",
                "target": "header",
                "key": "set-cookie",
                "value": shared_cookie
            }]
        }),
    )
    .unwrap()
    .unwrap();
    let after_proxy_plugins = vec![response_transformer];
    let transform_plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledResponseTransformer)];

    // A route-level `add` appends a second cookie line onto the just-replaced
    // value, inside the same `after_proxy` and therefore before the single
    // provenance record response_transformer emits.
    let route_rules = parse_route_header_transforms(
        &[RawRouteHeaderTransformRule {
            operation: "add".to_string(),
            target: "header".to_string(),
            key: "set-cookie".to_string(),
            value: Some("route=1; Path=/".to_string()),
        }],
        "route_override",
    )
    .unwrap();

    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));
    ctx.route_override_response_transform = Some(Arc::new(route_rules));

    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("set-cookie".to_string(), shared_cookie.to_string()),
    ]);
    assert!(
        !run_after_proxy_hooks_for_test(&after_proxy_plugins, &mut ctx, 200, &mut headers).await,
        "response transformer must not reject the buffered response"
    );

    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut status = 200;
    let mut body = bytes::Bytes::from_static(b"discarded backend response");
    assert!(
        transform_buffered_response_body_with_deadline_for_test(
            &transform_plugins,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
            None,
        )
        .await
    );

    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    let set_cookie = headers
        .get("set-cookie")
        .map(String::as_str)
        .expect("owned set-cookie replacement plus append must survive the deadline rebuild");
    let lines = set_cookie.split('\n').collect::<Vec<_>>();
    assert!(
        lines.contains(&shared_cookie),
        "the owned replacement cookie must not be filtered as a backend line: {set_cookie:?}"
    );
    assert!(
        lines.contains(&"route=1; Path=/"),
        "the appended route cookie must survive: {set_cookie:?}"
    );
    assert_eq!(
        lines.len(),
        2,
        "exactly the two gateway-authored lines, no duplicates: {set_cookie:?}"
    );
}

/// The companion half of the same finding: once an owned `set-cookie`
/// replacement has retired the backend baseline, a LATER gateway append that
/// happens to match the overwritten backend value must not be filtered out as
/// though the backend had supplied it.
#[tokio::test]
async fn deadline_replacement_keeps_later_append_matching_overwritten_backend_cookie() {
    use ferrum_edge::_test_support::{
        record_deadline_owned_response_headers_for_test,
        record_deadline_response_header_mutations_for_test, run_after_proxy_hooks_for_test,
        run_deadline_bounded_response_committed_hooks_for_test, set_grpc_deadline_budget_for_test,
    };

    let no_plugins: Vec<Arc<dyn Plugin>> = vec![];
    let committed: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledCommittedHook)];
    let backend_cookie = "sid=backend; Path=/";

    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("set-cookie".to_string(), backend_cookie.to_string()),
    ]);
    assert!(
        !run_after_proxy_hooks_for_test(&no_plugins, &mut ctx, 200, &mut headers).await,
        "seeding backend provenance must not reject the response"
    );

    // A trusted hook REPLACES the whole field with an operator-configured value,
    // retiring the backend baseline.
    headers.insert("set-cookie".to_string(), "sid=gateway; Path=/".to_string());
    record_deadline_owned_response_headers_for_test(&mut ctx, &["set-cookie"], &headers);

    // A later gateway append re-adds a line byte-identical to the OVERWRITTEN
    // backend cookie. The backend value is long gone from the response, so this
    // line is gateway-authored and must not be filtered against a stale baseline.
    headers.entry("set-cookie".to_string()).and_modify(|value| {
        value.push('\n');
        value.push_str(backend_cookie);
    });
    record_deadline_response_header_mutations_for_test(&mut ctx, &headers);

    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut status = 200;
    let mut body = bytes::Bytes::from_static(b"discarded backend response");
    assert!(
        run_deadline_bounded_response_committed_hooks_for_test(
            &committed,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await
    );

    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    let set_cookie = headers
        .get("set-cookie")
        .map(String::as_str)
        .expect("gateway-authored cookies must survive the deadline rebuild");
    let lines = set_cookie.split('\n').collect::<Vec<_>>();
    assert!(
        lines.contains(&"sid=gateway; Path=/"),
        "the owned replacement cookie must survive: {set_cookie:?}"
    );
    assert!(
        lines.contains(&backend_cookie),
        "a gateway append matching the overwritten backend value must not be filtered: {set_cookie:?}"
    );
}

/// The regular `rate_limiting` plugin owns the telemetry it exposes, so a
/// backend that pre-populates the identical values cannot hide the write from
/// mutation tracking and strip gateway rate-limit telemetry off a synthesized
/// DEADLINE_EXCEEDED response.
#[tokio::test]
async fn deadline_replacement_preserves_rate_limiting_telemetry_on_exact_backend_spoof() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, set_grpc_deadline_budget_for_test,
        transform_buffered_response_body_with_deadline_for_test,
    };

    let rate_limiting = create_plugin(
        "rate_limiting",
        &json!({
            "expose_headers": true,
            "limits": [{ "scope": "default", "requests_per_minute": 60 }]
        }),
    )
    .unwrap()
    .unwrap();
    let after_proxy_plugins = vec![rate_limiting];
    let transform_plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledResponseTransformer)];

    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));
    // The limiter records its decision in metadata during authorize; after_proxy
    // publishes it when `expose_headers` is on.
    ctx.metadata
        .insert("ratelimit_limit".to_string(), "60".to_string());
    ctx.metadata
        .insert("ratelimit_remaining".to_string(), "59".to_string());
    ctx.metadata
        .insert("ratelimit_window".to_string(), "60".to_string());

    // The backend spoofs the identical values, so net-diff mutation tracking
    // sees no change at all.
    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("x-ratelimit-limit".to_string(), "60".to_string()),
        ("x-ratelimit-remaining".to_string(), "59".to_string()),
        ("x-ratelimit-window".to_string(), "60".to_string()),
    ]);
    assert!(
        !run_after_proxy_hooks_for_test(&after_proxy_plugins, &mut ctx, 200, &mut headers).await,
        "rate_limiting after_proxy must not reject the response"
    );

    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut status = 200;
    let mut body = bytes::Bytes::from_static(b"discarded backend response");
    assert!(
        transform_buffered_response_body_with_deadline_for_test(
            &transform_plugins,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
            None,
        )
        .await
    );

    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("x-ratelimit-limit").map(String::as_str),
        Some("60"),
        "gateway rate-limit telemetry must survive the deadline rebuild"
    );
    assert_eq!(
        headers.get("x-ratelimit-remaining").map(String::as_str),
        Some("59")
    );
    assert_eq!(
        headers.get("x-ratelimit-window").map(String::as_str),
        Some("60")
    );
}

/// `grpc_web` must keep its operator-configured expose list on a deadline
/// rebuild even when the backend pre-populated the identical combined value —
/// while never promoting a backend-only token onto the synthesized response.
#[tokio::test]
async fn deadline_replacement_keeps_configured_grpc_web_expose_headers_on_exact_backend_spoof() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, set_grpc_deadline_budget_for_test,
        transform_buffered_response_body_with_deadline_for_test,
    };

    // Both gRPC-Web framings run this one `after_proxy`, so both are covered.
    for content_type in [
        "application/grpc-web+proto",
        "application/grpc-web-text+proto",
    ] {
        let grpc_web = create_plugin(
            "grpc_web",
            &json!({ "expose_headers": ["x-custom-trailer-bin"] }),
        )
        .unwrap()
        .unwrap();
        let after_proxy_plugins = vec![Arc::clone(&grpc_web)];
        let transform_plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledResponseTransformer)];

        let mut ctx = create_grpc_context_with_timeout(None);
        ctx.headers
            .insert("content-type".to_string(), content_type.to_string());
        assert_continue(grpc_web.on_request_received(&mut ctx).await);
        set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

        // The backend already carries every configured token, so the plugin
        // appends nothing and its write is completely invisible to net-diff
        // mutation tracking. It also carries one token only the backend supplied,
        // which must NOT be promoted to gateway output.
        let mut headers = HashMap::from([
            ("content-type".to_string(), "application/grpc".to_string()),
            (
                "access-control-expose-headers".to_string(),
                "grpc-status, grpc-message, grpc-status-details-bin, \
                 x-custom-trailer-bin, x-backend-only"
                    .to_string(),
            ),
        ]);
        assert!(
            !run_after_proxy_hooks_for_test(&after_proxy_plugins, &mut ctx, 200, &mut headers)
                .await,
            "grpc_web after_proxy must not reject the response"
        );

        // The rebuild takes the gRPC-Web branch off the response content-type
        // `after_proxy` just relabelled, which is what selects the expose-header
        // merge in `finalize_grpc_web_error_response_headers`.
        let grpc_web_ct = headers
            .get("content-type")
            .cloned()
            .expect("grpc_web after_proxy must relabel the response content-type");

        set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
        let mut status = 200;
        let mut body = bytes::Bytes::from_static(b"discarded backend response");
        assert!(
            transform_buffered_response_body_with_deadline_for_test(
                &transform_plugins,
                &mut ctx,
                &mut status,
                &mut headers,
                &mut body,
                Some(grpc_web_ct.as_str()),
            )
            .await
        );

        let exposed = headers
            .get("access-control-expose-headers")
            .map(String::as_str)
            .unwrap_or_default();
        let tokens = exposed
            .split(',')
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .collect::<Vec<_>>();
        assert!(
            tokens
                .iter()
                .any(|token| token.eq_ignore_ascii_case("x-custom-trailer-bin")),
            "the operator-configured trailer header must stay readable on the \
             deadline response for {content_type}: {exposed:?}"
        );
        assert!(
            !tokens
                .iter()
                .any(|token| token.eq_ignore_ascii_case("x-backend-only")),
            "a backend-only expose token must not cross onto the deadline \
             response for {content_type}: {exposed:?}"
        );
    }
}

/// The base gRPC-Web expose list is an authoritative generated-representation
/// field. A gateway hook that retains its own `access-control-expose-headers`
/// (a CORS policy's configured list, or a provenance-partitioned suffix) is
/// merged ON TOP of the base list, never in place of it — otherwise the
/// browser-facing DEADLINE_EXCEEDED response omits `grpc-status`/`grpc-message`
/// and JavaScript cannot read the terminal metadata out of the trailer frame.
#[tokio::test]
async fn deadline_replacement_keeps_base_grpc_web_expose_list_under_partial_gateway_value() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, set_grpc_deadline_budget_for_test,
        transform_buffered_response_body_with_deadline_for_test,
    };

    for content_type in [
        "application/grpc-web+proto",
        "application/grpc-web-text+proto",
    ] {
        // A trusted decorator writes a PARTIAL expose list and the deadline
        // fires before any grpc_web `after_proxy` can restore the full one.
        let decorator: Vec<Arc<dyn Plugin>> = vec![Arc::new(TrustedResponseHeaderDecorator {
            headers: HashMap::from([(
                "access-control-expose-headers".to_string(),
                "x-only-custom".to_string(),
            )]),
        })];
        let transform_plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledResponseTransformer)];

        let mut ctx = create_grpc_context_with_timeout(None);
        set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));
        let mut headers =
            HashMap::from([("content-type".to_string(), "application/grpc".to_string())]);
        assert!(
            !run_after_proxy_hooks_for_test(&decorator, &mut ctx, 200, &mut headers).await,
            "the decorator must not reject the response"
        );

        set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
        let mut status = 200;
        let mut body = bytes::Bytes::from_static(b"discarded backend response");
        assert!(
            transform_buffered_response_body_with_deadline_for_test(
                &transform_plugins,
                &mut ctx,
                &mut status,
                &mut headers,
                &mut body,
                Some(content_type),
            )
            .await
        );

        let exposed = headers
            .get("access-control-expose-headers")
            .map(String::as_str)
            .unwrap_or_default();
        let tokens = exposed
            .split(',')
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .collect::<Vec<_>>();
        for required in ["grpc-status", "grpc-message", "grpc-status-details-bin"] {
            assert!(
                tokens
                    .iter()
                    .any(|token| token.eq_ignore_ascii_case(required)),
                "the base gRPC-Web expose list must survive a partial gateway \
                 value for {content_type}: {exposed:?}"
            );
        }
        assert!(
            tokens.contains(&"x-only-custom"),
            "the gateway's own expose value must still merge in: {exposed:?}"
        );
    }
}

/// Finding 3 (regression lock): a chain of completing decorators run through the
/// owned-hook clone/adopt path under an active deadline; every adopted context
/// must retain the previously recorded gateway output before a later hook
/// exhausts the deadline.
#[tokio::test]
async fn owned_hook_clone_adopt_chain_preserves_all_recorded_decorators() {
    use ferrum_edge::_test_support::{
        finalize_plugin_rejection_for_test, set_grpc_deadline_budget_for_test,
    };

    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let completed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let completion = Arc::new(tokio::sync::Notify::new());
    let plugins: Vec<Arc<dyn Plugin>> = vec![
        Arc::new(CompletingRejectDecorator {
            name: "first-reject-decorator",
            header: "x-first-decorator",
            value: "first",
        }),
        Arc::new(CompletingRejectDecorator {
            name: "second-reject-decorator",
            header: "x-second-decorator",
            value: "second",
        }),
        Arc::new(SlowRejectDecorator {
            name: "pending-after-decorator",
            delay: std::time::Duration::from_millis(20),
            calls: Arc::clone(&calls),
            completed: Arc::clone(&completed),
            completion: Arc::clone(&completion),
        }),
    ];
    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(10));

    let rejection = PluginResult::RejectBinary {
        status_code: 503,
        body: bytes::Bytes::from_static(b"discarded rejection"),
        headers: HashMap::new(),
    };
    let (status, body, headers) =
        match finalize_plugin_rejection_for_test(&plugins, &mut ctx, rejection).await {
            PluginResult::RejectBinary {
                status_code,
                body,
                headers,
            } => (status_code, body, headers),
            other => panic!("expected finalized rejection, got {other:?}"),
        };

    assert_eq!(status, 200);
    assert!(body.is_empty());
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("x-first-decorator").map(String::as_str),
        Some("first"),
        "the first adopted owned-hook decoration must survive the chain"
    );
    assert_eq!(
        headers.get("x-second-decorator").map(String::as_str),
        Some("second"),
        "a later adopted owned-hook context must keep the earlier recorded output"
    );
    tokio::time::timeout(std::time::Duration::from_secs(2), completion.notified())
        .await
        .expect("pending decorator must finish on detached cleanup state");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(completed.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn deadline_replacement_regenerates_canonical_grpc_web_framing_header() {
    use ferrum_edge::_test_support::buffered_grpc_deadline_replacement_for_test;

    for content_type in [
        "application/grpc-web+proto",
        "application/grpc-web-text+proto",
    ] {
        let response = buffered_grpc_deadline_replacement_for_test(
            Some(content_type),
            HashMap::from([("content-type".to_string(), "application/grpc".to_string())]),
            HashMap::from([
                // A completed gateway hook must not be able to override the
                // canonical gRPC-Web framing marker on the terminal response.
                ("x-grpc-web".to_string(), "0".to_string()),
                ("x-correlation-id".to_string(), "request-123".to_string()),
            ]),
            b"discarded backend body".to_vec(),
        );

        assert_eq!(response.http_status, http::StatusCode::OK);
        assert_eq!(
            response.headers.get("x-grpc-web").map(String::as_str),
            Some("1"),
            "canonical gRPC-Web framing must survive a gateway hook writing x-grpc-web"
        );
        assert_eq!(
            response.headers.get("x-correlation-id").map(String::as_str),
            Some("request-123"),
            "non-framing gateway decorations still survive alongside regenerated framing"
        );
    }
}

#[tokio::test]
async fn deadline_replacement_keeps_exact_value_response_transformer_writes() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, set_grpc_deadline_budget_for_test,
        transform_buffered_response_body_with_deadline_for_test,
    };
    use ferrum_edge::plugins::utils::route_header_transform::{
        RawRouteHeaderTransformRule, parse_route_header_transforms,
    };

    for grpc_web_content_type in [None, Some("application/grpc-web+proto")] {
        let response_transformer = create_plugin(
            "response_transformer",
            &json!({
                "rules": [{
                    "operation": "update",
                    "target": "header",
                    "key": "x-rt-exact",
                    "value": "gateway-value"
                }]
            }),
        )
        .unwrap()
        .unwrap();
        let after_proxy_plugins = vec![response_transformer];
        let transform_plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledResponseTransformer)];

        let route_rules = parse_route_header_transforms(
            &[RawRouteHeaderTransformRule {
                operation: "update".to_string(),
                target: "header".to_string(),
                key: "x-route-exact".to_string(),
                value: Some("route-value".to_string()),
            }],
            "route_override",
        )
        .unwrap();

        let mut ctx = create_grpc_context_with_timeout(None);
        set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));
        ctx.route_override_response_transform = Some(Arc::new(route_rules));

        // The backend pre-populates BOTH decorations with the exact value the
        // trusted `update` writes, so mutation tracking alone cannot see the
        // gateway write and would drop it without ownership recording.
        let mut headers = HashMap::from([
            ("content-type".to_string(), "application/grpc".to_string()),
            ("x-rt-exact".to_string(), "gateway-value".to_string()),
            ("x-route-exact".to_string(), "route-value".to_string()),
        ]);
        assert!(
            !run_after_proxy_hooks_for_test(&after_proxy_plugins, &mut ctx, 200, &mut headers)
                .await,
            "response transformer must not reject the buffered response"
        );

        set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
        let mut status = 200;
        let mut body = bytes::Bytes::from_static(b"discarded backend response");
        assert!(
            transform_buffered_response_body_with_deadline_for_test(
                &transform_plugins,
                &mut ctx,
                &mut status,
                &mut headers,
                &mut body,
                grpc_web_content_type,
            )
            .await
        );
        assert_eq!(status, 200);
        assert_eq!(
            headers.get("x-rt-exact").map(String::as_str),
            Some("gateway-value"),
            "an exact-value static `update` write must survive the deadline rebuild"
        );
        assert_eq!(
            headers.get("x-route-exact").map(String::as_str),
            Some("route-value"),
            "an exact-value route-override `update` write must survive the deadline rebuild"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn buffered_after_proxy_deadline_preserves_completed_decorators_on_rejection() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_reject_for_test, set_grpc_deadline_budget_for_test,
    };

    let correlation = create_plugin("correlation_id", &json!({}))
        .unwrap()
        .unwrap();
    let decorator: Arc<dyn Plugin> = Arc::new(TrustedResponseHeaderDecorator {
        headers: HashMap::from([(
            "x-completed-decorator".to_string(),
            "gateway-output".to_string(),
        )]),
    });
    // correlation (owns its echoed id) and a non-replacing decorator both
    // complete, then a later after_proxy hook exhausts the RPC deadline.
    let plugins = vec![
        Arc::clone(&correlation),
        decorator,
        Arc::new(StalledAfterProxyDecorator) as Arc<dyn Plugin>,
    ];

    let mut ctx = create_grpc_context_with_timeout(None);
    ctx.headers
        .insert("x-request-id".to_string(), "client-request-id".to_string());
    assert_continue(correlation.on_request_received(&mut ctx).await);
    // The window must still be OPEN when the chain starts: each `after_proxy`
    // hook is awaited expiry-first, so an already-elapsed budget refuses the
    // very first hook without polling it and there is no completed decorator
    // left to preserve. The two decorators complete synchronously; the stalled
    // hook after them is what exhausts the deadline. Paused time auto-advances
    // to the timer once that hook parks, so this stays deterministic.
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("x-backend-secret".to_string(), "leak".to_string()),
    ]);

    let (status, body, headers) =
        run_after_proxy_hooks_reject_for_test(&plugins, &mut ctx, 200, &mut headers)
            .await
            .expect("a stalled after_proxy hook must terminate as a deadline rejection");

    assert_eq!(status, 200);
    assert!(body.is_empty());
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("grpc-message").map(String::as_str),
        Some("Deadline exceeded at gateway")
    );
    // A completed non-replacing decorator does not re-run on the reject path,
    // so its output can survive the terminal deadline rejection only through
    // the provenance recorded on the buffered path.
    assert_eq!(
        headers.get("x-completed-decorator").map(String::as_str),
        Some("gateway-output"),
        "a completed decorator must survive a later after_proxy hook's deadline expiry"
    );
    assert_eq!(
        headers.get("x-request-id").map(String::as_str),
        Some("client-request-id"),
        "a completed owning decorator must survive the terminal deadline rejection"
    );
    assert!(
        !headers.contains_key("x-backend-secret"),
        "backend-only fields must never cross deadline replacement"
    );
}

#[tokio::test]
async fn buffered_deadline_strips_gateway_authored_cache_and_representation_headers() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, set_grpc_deadline_budget_for_test,
        transform_buffered_response_body_with_deadline_for_test,
    };

    let stale_headers = [
        ("accept-ranges", "bytes"),
        ("age", "120"),
        ("cache-control", "public, max-age=3600"),
        ("cdn-cache-control", "max-age=3600"),
        ("content-language", "en-US"),
        ("content-location", "/discarded-representation"),
        ("digest", "sha-256=stale"),
        ("expires", "Wed, 01 Jan 2030 00:00:00 GMT"),
        ("grpc-accept-encoding", "gzip"),
        ("grpc-encoding", "gzip"),
        ("pragma", "cache"),
        ("retry-after", "120"),
        ("surrogate-control", "max-age=3600"),
        ("warning", "110 stale"),
    ];
    let mut rules = stale_headers
        .iter()
        .map(|(key, value)| {
            json!({
                "operation": "add",
                "target": "header",
                "key": key,
                "value": value
            })
        })
        .collect::<Vec<_>>();
    rules.push(json!({
        "operation": "add",
        "target": "header",
        "key": "x-transformer-decoration",
        "value": "retained"
    }));
    let response_transformer = create_plugin("response_transformer", &json!({ "rules": rules }))
        .unwrap()
        .unwrap();
    let after_proxy_plugins = vec![response_transformer];
    let transform_plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledResponseTransformer)];

    for grpc_web_content_type in [
        None,
        Some("application/grpc-web+proto"),
        Some("application/grpc-web-text+proto"),
    ] {
        let mut ctx = create_grpc_context_with_timeout(None);
        set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));
        let mut headers = HashMap::from([
            ("content-type".to_string(), "application/grpc".to_string()),
            ("vary".to_string(), "Accept-Encoding, Origin".to_string()),
        ]);
        assert!(
            !run_after_proxy_hooks_for_test(&after_proxy_plugins, &mut ctx, 200, &mut headers,)
                .await,
            "response transformer must not reject the backend response"
        );
        for (name, value) in stale_headers {
            assert_eq!(
                headers.get(name).map(String::as_str),
                Some(value),
                "response transformer did not author {name} before replacement"
            );
        }

        set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
        let mut status = 200;
        let mut body = bytes::Bytes::from_static(b"discarded backend response");
        assert!(
            transform_buffered_response_body_with_deadline_for_test(
                &transform_plugins,
                &mut ctx,
                &mut status,
                &mut headers,
                &mut body,
                grpc_web_content_type,
            )
            .await
        );
        assert_eq!(status, 200);
        assert_eq!(
            headers.get("x-transformer-decoration").map(String::as_str),
            Some("retained"),
            "ordinary provenance-owned decoration must survive"
        );
        assert_eq!(headers.get("vary").map(String::as_str), Some("Origin"));
        for (name, _) in stale_headers {
            assert!(
                !headers.contains_key(name),
                "terminal deadline response retained gateway-authored {name}"
            );
        }
        if let Some(content_type) = grpc_web_content_type {
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some(content_type)
            );
            assert_eq!(headers.get("x-grpc-web").map(String::as_str), Some("1"));
            assert!(!headers.contains_key("grpc-status"));
        } else {
            assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
            assert!(body.is_empty());
        }
    }
}

#[tokio::test]
async fn buffered_deadline_uses_private_state_for_multiple_correlation_instances() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, set_grpc_deadline_budget_for_test,
        transform_buffered_response_body_with_deadline_for_test,
    };

    let default = create_plugin("correlation_id", &json!({}))
        .unwrap()
        .unwrap();
    let custom = create_plugin(
        "correlation_id",
        &json!({ "header_name": "x-custom-request-id" }),
    )
    .unwrap()
    .unwrap();
    let echo_disabled = create_plugin(
        "correlation_id",
        &json!({
            "header_name": "x-disabled-request-id",
            "echo_downstream": false
        }),
    )
    .unwrap()
    .unwrap();
    let unexecuted = create_plugin(
        "correlation_id",
        &json!({ "header_name": "x-unexecuted-request-id" }),
    )
    .unwrap()
    .unwrap();
    let after_proxy_plugins = vec![
        Arc::clone(&default),
        Arc::clone(&custom),
        Arc::clone(&echo_disabled),
        unexecuted,
    ];

    for grpc_web_content_type in [
        None,
        Some("application/grpc-web+proto"),
        Some("application/grpc-web-text+proto"),
    ] {
        let mut ctx = create_grpc_context_with_timeout(None);
        for (name, value) in [
            ("x-request-id", "default-request-id"),
            ("x-custom-request-id", "custom-request-id"),
            ("x-disabled-request-id", "disabled-request-id"),
        ] {
            ctx.headers.insert(name.to_string(), value.to_string());
        }
        for correlation in [&default, &custom, &echo_disabled] {
            assert_continue(correlation.on_request_received(&mut ctx).await);
        }

        // Public metadata is a mutable compatibility projection. Ownership of
        // the exact-value echoes must remain tied to each instance's private
        // request lifecycle state even if another plugin removes that view.
        ctx.metadata.retain(|name, _| {
            name != "request_id" && !name.starts_with("correlation_id.instance.")
        });
        set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

        let mut headers = HashMap::from([
            ("content-type".to_string(), "application/grpc".to_string()),
            ("x-request-id".to_string(), "default-request-id".to_string()),
            (
                "x-custom-request-id".to_string(),
                "custom-request-id".to_string(),
            ),
            (
                "x-disabled-request-id".to_string(),
                "disabled-request-id".to_string(),
            ),
            (
                "x-unexecuted-request-id".to_string(),
                "unexecuted-request-id".to_string(),
            ),
        ]);
        assert!(
            !run_after_proxy_hooks_for_test(&after_proxy_plugins, &mut ctx, 200, &mut headers)
                .await
        );
        set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
        let mut status = 200;
        let mut body = bytes::Bytes::from_static(b"discarded backend response");
        let transform_plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledResponseTransformer)];

        assert!(
            transform_buffered_response_body_with_deadline_for_test(
                &transform_plugins,
                &mut ctx,
                &mut status,
                &mut headers,
                &mut body,
                grpc_web_content_type,
            )
            .await
        );
        assert_eq!(status, 200);
        assert_eq!(
            headers.get("x-request-id").map(String::as_str),
            Some("default-request-id")
        );
        assert_eq!(
            headers.get("x-custom-request-id").map(String::as_str),
            Some("custom-request-id")
        );
        assert!(!headers.contains_key("x-disabled-request-id"));
        assert!(!headers.contains_key("x-unexecuted-request-id"));
        if let Some(content_type) = grpc_web_content_type {
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some(content_type)
            );
            assert_eq!(headers.get("x-grpc-web").map(String::as_str), Some("1"));
            assert!(!headers.contains_key("grpc-status"));
        } else {
            assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
            assert!(body.is_empty());
        }
    }
}

#[tokio::test]
async fn response_normalizer_deadline_replaces_buffered_grpc_response() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, set_grpc_deadline_budget_for_test,
    };

    let deadline_plugin = create_plugin("grpc_deadline", &json!({ "default_deadline_ms": 1_000 }))
        .unwrap()
        .unwrap();
    let correlation_plugin = create_plugin(
        "correlation_id",
        &json!({ "header_name": "x-correlation-id" }),
    )
    .unwrap()
    .unwrap();
    let plugins: Vec<Arc<dyn Plugin>> = vec![
        Arc::clone(&deadline_plugin),
        Arc::clone(&correlation_plugin),
        Arc::new(StalledResponseNormalizer),
    ];
    let mut ctx = create_grpc_context_with_timeout(None);
    ctx.headers
        .insert("x-correlation-id".to_string(), "request-123".to_string());
    assert_continue(correlation_plugin.on_request_received(&mut ctx).await);
    assert_continue(
        ferrum_edge::plugins::grpc_deadline::prepare_request_deadline(&plugins, &mut ctx),
    );
    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/json".to_string()),
        ("x-correlation-id".to_string(), "backend-spoof".to_string()),
    ]);
    assert!(
        !run_after_proxy_hooks_for_test(&plugins, &mut ctx, 200, &mut headers).await,
        "correlation decoration must not reject the backend response"
    );
    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut body = bytes::Bytes::from_static(b"backend response");

    let mut normalize_status = 200u16;
    let normalized = normalize_response_body_for_inspection(
        &plugins,
        &mut ctx,
        &mut normalize_status,
        &mut headers,
        &mut body,
        &[],
    )
    .await;

    assert!(normalized);
    assert_eq!(
        headers.get("x-correlation-id").map(String::as_str),
        Some("request-123")
    );
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("grpc-message").map(String::as_str),
        Some("Deadline exceeded at gateway")
    );
    assert!(body.is_empty());
    assert_eq!(
        ctx.metadata.get("grpc_status").map(String::as_str),
        Some("4")
    );
}

#[tokio::test]
async fn response_normalizer_deadline_preserves_grpc_web_framing() {
    use base64::Engine as _;
    use ferrum_edge::_test_support::{
        GRPC_FRAME_TRAILER, parse_grpc_frames, run_after_proxy_hooks_for_test,
        set_grpc_deadline_budget_for_test,
    };

    for content_type in [
        "application/grpc-web+proto",
        "application/grpc-web-text+proto",
    ] {
        let deadline_plugin =
            create_plugin("grpc_deadline", &json!({ "default_deadline_ms": 1_000 }))
                .unwrap()
                .unwrap();
        let grpc_web_plugin = create_plugin("grpc_web", &json!({})).unwrap().unwrap();
        let plugins: Vec<Arc<dyn Plugin>> = vec![
            Arc::clone(&deadline_plugin),
            Arc::new(TrustedResponseHeaderDecorator {
                headers: HashMap::from([(
                    "access-control-allow-origin".to_string(),
                    "https://browser.example".to_string(),
                )]),
            }),
            Arc::new(StalledResponseNormalizer),
        ];
        let mut ctx = create_grpc_context_with_timeout(None);
        ctx.headers
            .insert("content-type".to_string(), content_type.to_string());
        assert_continue(grpc_web_plugin.on_request_received(&mut ctx).await);
        assert_continue(
            ferrum_edge::plugins::grpc_deadline::prepare_request_deadline(
                &[deadline_plugin],
                &mut ctx,
            ),
        );
        let mut headers = HashMap::from([
            ("content-type".to_string(), "application/grpc".to_string()),
            (
                "access-control-allow-origin".to_string(),
                "https://backend-spoof.example".to_string(),
            ),
        ]);
        assert!(
            !run_after_proxy_hooks_for_test(&plugins, &mut ctx, 200, &mut headers).await,
            "trusted response decoration must not reject"
        );
        set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
        let mut body = bytes::Bytes::from_static(b"backend response");

        let mut normalize_status = 200u16;
        assert!(
            normalize_response_body_for_inspection(
                &plugins,
                &mut ctx,
                &mut normalize_status,
                &mut headers,
                &mut body,
                &[],
            )
            .await
        );
        assert_eq!(
            headers.get("content-type").map(String::as_str),
            Some(content_type)
        );
        assert_eq!(headers.get("x-grpc-web").map(String::as_str), Some("1"));
        assert_eq!(
            headers
                .get("access-control-allow-origin")
                .map(String::as_str),
            Some("https://browser.example")
        );
        assert!(headers.contains_key("access-control-expose-headers"));
        assert!(!headers.contains_key("grpc-status"));
        assert!(!headers.contains_key("grpc-message"));
        let expected_length = body.len().to_string();
        assert_eq!(headers.get("content-length"), Some(&expected_length));

        let decoded = if content_type.contains("-text") {
            base64::engine::general_purpose::STANDARD
                .decode(&body)
                .expect("text gRPC-Web deadline body must be base64")
        } else {
            body.to_vec()
        };
        let frames = parse_grpc_frames(&decoded);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].0, GRPC_FRAME_TRAILER);
        assert!(
            frames[0]
                .1
                .windows(b"grpc-status: 4".len())
                .any(|window| window == b"grpc-status: 4")
        );
    }
}

// ── Plugin creation ──

#[test]
fn test_plugin_creation() {
    let config = json!({
        "max_deadline_ms": 30000
    });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();
    assert_eq!(plugin.name(), "grpc_deadline");
    assert_eq!(plugin.priority(), priority::GRPC_DEADLINE);
    assert!(plugin.defer_before_proxy_until_backend_path_resolved());
}

#[test]
fn test_in_available_plugins() {
    let plugins = ferrum_edge::plugins::available_plugins();
    assert!(plugins.contains(&"grpc_deadline"));
}

#[test]
fn test_supported_protocols() {
    let config = json!({ "max_deadline_ms": 30000 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();
    assert_eq!(plugin.supported_protocols(), GRPC_ONLY_PROTOCOLS);
}

#[test]
fn test_modifies_request_headers() {
    let config = json!({ "max_deadline_ms": 30000 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();
    assert!(plugin.modifies_request_headers());
}

// ── Constructor validation ─────────────────────────────────────────

#[test]
fn test_non_object_config_rejected() {
    let err = create_plugin("grpc_deadline", &json!("bad"))
        .err()
        .expect("non-object config should be rejected");
    assert!(err.contains("config must be an object"), "got: {err}");
}

#[test]
fn test_empty_config_rejected() {
    // Plugin with no rules would be a no-op — must be rejected per CLAUDE.md
    let err = create_plugin("grpc_deadline", &json!({}))
        .err()
        .expect("empty config should be rejected");
    assert!(err.contains("no rules configured"), "got: {err}");
}

#[test]
fn test_invalid_field_types_rejected() {
    for (config, expected) in [
        (
            json!({ "max_deadline_ms": "30000" }),
            "`max_deadline_ms` must be an unsigned integer",
        ),
        (
            json!({ "default_deadline_ms": -1 }),
            "`default_deadline_ms` must be an unsigned integer",
        ),
        (
            json!({ "subtract_gateway_processing": "true" }),
            "`subtract_gateway_processing` must be a boolean",
        ),
        (
            json!({ "reject_no_deadline": 1 }),
            "`reject_no_deadline` must be a boolean",
        ),
    ] {
        let err = create_plugin("grpc_deadline", &config)
            .err()
            .expect("invalid field shape should be rejected");
        assert!(err.contains(expected), "expected {expected}, got: {err}");
    }
}

#[test]
fn test_unknown_and_null_fields_are_rejected() {
    for (config, expected) in [
        (
            json!({"max_deadline_ms": 30000, "reject_no_deadine": true}),
            "`config`: unknown configuration key(s): \"config.reject_no_deadine\"",
        ),
        (
            json!({"MAX_DEADLINE_MS": 30000}),
            "`config`: unknown configuration key(s): \"config.MAX_DEADLINE_MS\"",
        ),
        (
            json!({"max_deadline_ms": null}),
            "must be an unsigned integer",
        ),
        (json!({"reject_no_deadline": null}), "must be a boolean"),
        (
            json!({"max_deadline_ms": 30000, "unexpected": {"nested": true}}),
            "`config`: unknown configuration key(s): \"config.unexpected\"",
        ),
    ] {
        let error = create_plugin("grpc_deadline", &config)
            .err()
            .expect("strict grpc_deadline config should reject the fixture");
        assert!(error.contains(expected), "expected {expected}, got {error}");
    }
}

#[test]
fn test_zero_max_deadline_rejected() {
    let err = create_plugin("grpc_deadline", &json!({ "max_deadline_ms": 0 }))
        .err()
        .expect("max_deadline_ms=0 should be rejected");
    assert!(err.contains("greater than zero"), "got: {err}");
}

#[test]
fn test_zero_default_deadline_rejected() {
    let err = create_plugin("grpc_deadline", &json!({ "default_deadline_ms": 0 }))
        .err()
        .expect("default_deadline_ms=0 should be rejected");
    assert!(err.contains("greater than zero"), "got: {err}");
}

#[test]
fn test_default_exceeds_max_rejected() {
    let err = create_plugin(
        "grpc_deadline",
        &json!({ "default_deadline_ms": 60000, "max_deadline_ms": 5000 }),
    )
    .err()
    .expect("default exceeding max should be rejected");
    assert!(err.contains("cannot exceed"), "got: {err}");
}

// Each of the four rule fields is a legitimate standalone config:
//   - `max_deadline_ms`: caps incoming deadlines
//   - `default_deadline_ms`: injects a deadline when missing
//   - `reject_no_deadline`: rejects missing-deadline requests
//   - `subtract_gateway_processing`: adjusts existing deadlines by gateway
//     processing time (useful for clients that already send `grpc-timeout`)
#[test]
fn test_subtract_gateway_processing_alone_accepted() {
    // Subtracting gateway processing from client-supplied deadlines is a
    // meaningful rule on its own for deployments where clients reliably send
    // grpc-timeout. Rejecting this config would disable a useful standalone
    // rule.
    let result = create_plugin(
        "grpc_deadline",
        &json!({ "subtract_gateway_processing": true }),
    );
    assert!(result.is_ok(), "subtract_gateway_processing alone is valid");
}

#[test]
fn test_subtract_gateway_processing_with_max_accepted() {
    let result = create_plugin(
        "grpc_deadline",
        &json!({
            "subtract_gateway_processing": true,
            "max_deadline_ms": 30000
        }),
    );
    assert!(result.is_ok());
}

#[test]
fn test_reject_no_deadline_alone_accepted() {
    let result = create_plugin("grpc_deadline", &json!({ "reject_no_deadline": true }));
    assert!(result.is_ok());
}

#[test]
fn test_false_only_rules_are_rejected_as_noop() {
    let error = create_plugin(
        "grpc_deadline",
        &json!({
            "subtract_gateway_processing": false,
            "reject_no_deadline": false
        }),
    )
    .err()
    .expect("false-only rules are a no-op");
    assert!(error.contains("no rules configured"), "got: {error}");
}

// ── grpc-timeout parsing ──

#[tokio::test]
async fn test_parse_hours() {
    let config = json!({ "max_deadline_ms": 999999999 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(Some("2H"));
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "2H".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    // 2 hours = 7,200,000 ms
    assert_eq!(
        ctx.metadata.get("grpc_original_deadline_ms").unwrap(),
        "7200000"
    );
    assert_eq!(headers.get("grpc-timeout").unwrap(), "7200000m");
}

#[tokio::test]
async fn test_parse_minutes() {
    let config = json!({ "max_deadline_ms": 999999999 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(Some("5M"));
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "5M".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    assert_eq!(
        ctx.metadata.get("grpc_original_deadline_ms").unwrap(),
        "300000"
    );
}

#[tokio::test]
async fn test_parse_seconds() {
    let config = json!({ "max_deadline_ms": 999999999 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(Some("30S"));
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "30S".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    assert_eq!(
        ctx.metadata.get("grpc_original_deadline_ms").unwrap(),
        "30000"
    );
}

#[tokio::test]
async fn test_parse_milliseconds() {
    let config = json!({ "max_deadline_ms": 999999999 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(Some("5000m"));
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "5000m".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    assert_eq!(
        ctx.metadata.get("grpc_original_deadline_ms").unwrap(),
        "5000"
    );
    assert_eq!(headers.get("grpc-timeout").unwrap(), "5000m");
}

#[tokio::test]
async fn test_parse_microseconds() {
    let config = json!({ "max_deadline_ms": 999999999 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(Some("5000000u"));
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "5000000u".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    // 5,000,000 us = 5,000 ms
    assert_eq!(
        ctx.metadata.get("grpc_original_deadline_ms").unwrap(),
        "5000"
    );
}

#[tokio::test]
async fn test_parse_nanoseconds() {
    let config = json!({ "max_deadline_ms": 999999999 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(Some("10000000n"));
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "10000000n".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    // 10,000,000 ns = 10 ms
    assert_eq!(ctx.metadata.get("grpc_original_deadline_ms").unwrap(), "10");
}

#[tokio::test]
async fn test_zero_timeouts_are_missing_and_positive_submillisecond_rounds_up() {
    let plugin = create_plugin("grpc_deadline", &json!({"reject_no_deadline": true}))
        .unwrap()
        .unwrap();

    for timeout in ["0H", "0M", "0S", "0m", "0u", "0n"] {
        let mut ctx = create_grpc_context_with_timeout(Some(timeout));
        let mut headers = HashMap::from([("grpc-timeout".to_string(), timeout.to_string())]);
        assert_reject(
            prepared_before_proxy(&plugin, &mut ctx, &mut headers).await,
            Some(400),
        );
    }

    for timeout in ["1u", "1n"] {
        let mut ctx = create_grpc_context_with_timeout(Some(timeout));
        let mut headers = HashMap::from([("grpc-timeout".to_string(), timeout.to_string())]);
        assert_continue(prepared_before_proxy(&plugin, &mut ctx, &mut headers).await);
        assert_eq!(headers.get("grpc-timeout").unwrap(), "1m");
        assert_eq!(ctx.metadata.get("grpc_original_deadline_ms").unwrap(), "1");
    }
}

#[tokio::test]
async fn test_timeout_header_matching_is_case_insensitive_and_rewrites_canonically() {
    let plugin = create_plugin("grpc_deadline", &json!({"max_deadline_ms": 5000}))
        .unwrap()
        .unwrap();
    let mut ctx = create_test_context();
    let mut headers = HashMap::from([("Grpc-Timeout".to_string(), "10S".to_string())]);

    assert_continue(prepared_before_proxy(&plugin, &mut ctx, &mut headers).await);
    assert_eq!(
        headers.get("grpc-timeout").map(String::as_str),
        Some("5000m")
    );
    assert_eq!(
        headers
            .keys()
            .filter(|name| name.eq_ignore_ascii_case("grpc-timeout"))
            .count(),
        1
    );
}

#[tokio::test]
async fn test_multiple_instances_share_one_absolute_deadline() {
    let first = create_plugin(
        "grpc_deadline",
        &json!({"subtract_gateway_processing": true}),
    )
    .unwrap()
    .unwrap();
    let second = create_plugin("grpc_deadline", &json!({"max_deadline_ms": 10000}))
        .unwrap()
        .unwrap();
    let plugins = vec![first, second];
    let mut ctx = create_grpc_context_with_timeout(Some("10S"));
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    assert_continue(
        ferrum_edge::plugins::grpc_deadline::prepare_request_deadline(&plugins, &mut ctx),
    );
    let absolute = ctx
        .grpc_deadline_at()
        .expect("valid timeout establishes an absolute deadline");
    let mut headers = HashMap::from([("grpc-timeout".to_string(), "10S".to_string())]);
    assert_continue(plugins[0].before_proxy(&mut ctx, &mut headers).await);
    let first_forwarded: u64 = headers["grpc-timeout"]
        .strip_suffix('m')
        .expect("millisecond timeout")
        .parse()
        .expect("numeric timeout");
    assert_continue(plugins[1].before_proxy(&mut ctx, &mut headers).await);
    let second_forwarded: u64 = headers["grpc-timeout"]
        .strip_suffix('m')
        .expect("millisecond timeout")
        .parse()
        .expect("numeric timeout");

    assert_eq!(ctx.grpc_deadline_at(), Some(absolute));
    assert!((5_000..=10_000).contains(&first_forwarded));
    assert!(
        second_forwarded <= first_forwarded && first_forwarded - second_forwarded <= 50,
        "a later instance may observe clock progress but must not deduct the original pre-plugin delay again: first={first_forwarded}, second={second_forwarded}"
    );
}

#[test]
fn test_composed_reject_no_deadline_checks_original_header_before_default() {
    let default = create_plugin("grpc_deadline", &json!({"default_deadline_ms": 5000}))
        .unwrap()
        .unwrap();
    let required = create_plugin("grpc_deadline", &json!({"reject_no_deadline": true}))
        .unwrap()
        .unwrap();
    let plugins = vec![default, required];

    for timeout in [None, Some("0m"), Some("invalid")] {
        let mut ctx = create_grpc_context_with_timeout(timeout);
        assert_reject(
            ferrum_edge::plugins::grpc_deadline::prepare_request_deadline(&plugins, &mut ctx),
            Some(400),
        );
    }

    let mut ctx = create_grpc_context_with_timeout(Some("2S"));
    assert_continue(
        ferrum_edge::plugins::grpc_deadline::prepare_request_deadline(&plugins, &mut ctx),
    );
}

#[tokio::test]
async fn test_preflight_deadline_cancels_request_plugin_work_with_status_four() {
    let plugin = create_plugin("grpc_deadline", &json!({"default_deadline_ms": 1}))
        .unwrap()
        .unwrap();
    let plugins = vec![plugin];
    let mut ctx = create_grpc_context_with_timeout(None);
    assert_continue(
        ferrum_edge::plugins::grpc_deadline::prepare_request_deadline(&plugins, &mut ctx),
    );
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let result = ferrum_edge::_test_support::await_request_plugin_deadline_for_test(
        ctx.grpc_deadline_at(),
        std::future::pending(),
    )
    .await;
    match result {
        PluginResult::Reject {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 200);
            assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
        }
        other => panic!("expired preflight must cancel plugin work: {other:?}"),
    }
}

// ── Default deadline injection ──

#[tokio::test]
async fn test_default_deadline_injected_when_missing() {
    let config = json!({ "default_deadline_ms": 5000 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(None);
    let mut headers = HashMap::new();
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    assert_eq!(headers.get("grpc-timeout").unwrap(), "5000m");
    assert_eq!(
        ctx.metadata.get("grpc_adjusted_deadline_ms").unwrap(),
        "5000"
    );
}

#[tokio::test]
async fn test_default_deadline_not_used_when_present() {
    let config = json!({
        "default_deadline_ms": 5000,
        "max_deadline_ms": 999999999
    });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(Some("10000m"));
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "10000m".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    // Should use the client's timeout, not the default
    assert_eq!(
        ctx.metadata.get("grpc_adjusted_deadline_ms").unwrap(),
        "10000"
    );
}

// ── Max deadline capping ──

#[tokio::test]
async fn test_max_deadline_caps_high_timeout() {
    let config = json!({ "max_deadline_ms": 30000 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(Some("60S")); // 60,000 ms
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "60S".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    // Should be capped to 30,000 ms
    assert_eq!(
        ctx.metadata.get("grpc_adjusted_deadline_ms").unwrap(),
        "30000"
    );
    assert_eq!(headers.get("grpc-timeout").unwrap(), "30000m");
}

#[tokio::test]
async fn test_max_deadline_does_not_increase_low_timeout() {
    let config = json!({ "max_deadline_ms": 30000 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(Some("5000m")); // 5,000 ms
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "5000m".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    // Should stay at 5,000 ms (under the cap)
    assert_eq!(
        ctx.metadata.get("grpc_adjusted_deadline_ms").unwrap(),
        "5000"
    );
}

// ── reject_no_deadline ──

#[tokio::test]
async fn test_reject_no_deadline_rejects_missing() {
    let config = json!({ "reject_no_deadline": true });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(None);
    let mut headers = HashMap::new();
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_reject(result, Some(400));
}

#[tokio::test]
async fn test_reject_no_deadline_allows_present() {
    let config = json!({
        "reject_no_deadline": true,
        "max_deadline_ms": 999999999
    });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(Some("5000m"));
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "5000m".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);
}

// ── subtract_gateway_processing ──

#[tokio::test]
async fn test_subtract_gateway_processing() {
    let config = json!({
        "default_deadline_ms": 60000,
        "subtract_gateway_processing": true
    });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(None);
    let mut headers = HashMap::new();
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    // The adjusted deadline should be <= default_deadline_ms (some processing time subtracted)
    let adjusted: u64 = ctx
        .metadata
        .get("grpc_adjusted_deadline_ms")
        .unwrap()
        .parse()
        .unwrap();
    assert!(adjusted <= 60000);
    assert!(adjusted > 0);
}

#[tokio::test]
async fn test_subtract_gateway_processing_deadline_exceeded() {
    let config = json!({
        "default_deadline_ms": 1,
        "subtract_gateway_processing": true
    });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(None);
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    let mut headers = HashMap::new();
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;

    // The 1ms receipt-anchored deadline elapsed before the hook ran.
    match result {
        PluginResult::Reject {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 200); // gRPC trailers-only response
            assert_eq!(headers.get("grpc-status").unwrap(), "4"); // DEADLINE_EXCEEDED
            assert!(headers.contains_key("grpc-message"));
        }
        _ => panic!("Expected Reject with DEADLINE_EXCEEDED"),
    }
}

// ── Combined config ──

#[tokio::test]
async fn test_combined_default_and_max() {
    // default == max: default applies, no cap needed
    let config = json!({
        "default_deadline_ms": 30000,
        "max_deadline_ms": 30000
    });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    // No timeout provided: default (30000) gets used; cap is identical so no change
    let mut ctx = create_grpc_context_with_timeout(None);
    let mut headers = HashMap::new();
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    assert_eq!(
        ctx.metadata.get("grpc_adjusted_deadline_ms").unwrap(),
        "30000"
    );

    // A larger client-supplied timeout still gets capped
    let mut ctx2 = create_grpc_context_with_timeout(Some("60S"));
    let mut headers2 = HashMap::new();
    headers2.insert("grpc-timeout".to_string(), "60S".to_string());
    prepared_before_proxy(&plugin, &mut ctx2, &mut headers2).await;
    assert_eq!(
        ctx2.metadata.get("grpc_adjusted_deadline_ms").unwrap(),
        "30000"
    );
}

// ── Empty config passes through ──

#[tokio::test]
async fn test_minimal_config_passes_through() {
    // With max_deadline_ms set, but client timeout below cap, the value passes through.
    let config = json!({ "max_deadline_ms": 999_999_999 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(Some("5000m"));
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "5000m".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    // Should still set the header (pass through the parsed value)
    assert_eq!(headers.get("grpc-timeout").unwrap(), "5000m");
}

#[tokio::test]
async fn test_modified_timeout_header_takes_precedence_over_original_request() {
    let config = json!({ "max_deadline_ms": 999999999 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(Some("60S"));
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "60S".to_string());
    headers.insert("grpc-timeout".to_string(), "5000m".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    assert_eq!(
        ctx.metadata.get("grpc_original_deadline_ms").unwrap(),
        "5000"
    );
    assert_eq!(headers.get("grpc-timeout").unwrap(), "5000m");
}

#[tokio::test]
async fn test_minimal_config_no_timeout_passes() {
    // With only max_deadline_ms, a request with no timeout passes through unchanged
    // (no default to inject, no rejection rule).
    let config = json!({ "max_deadline_ms": 30_000 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(None);
    let mut headers = HashMap::new();
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    // No timeout to set
    assert!(!headers.contains_key("grpc-timeout"));
}

// ── Invalid timeout header ──

#[tokio::test]
async fn test_invalid_timeout_treated_as_missing() {
    let config = json!({ "default_deadline_ms": 5000 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(Some("invalid"));
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "invalid".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    // Should fall back to default
    assert_eq!(headers.get("grpc-timeout").unwrap(), "5000m");
    assert_eq!(
        ctx.metadata.get("grpc_adjusted_deadline_ms").unwrap(),
        "5000"
    );
    assert_eq!(ctx.metadata.get("grpc_timeout_invalid").unwrap(), "true");
}

#[tokio::test]
async fn test_malformed_timeout_rewritten_to_enforced_fallback() {
    let config = json!({ "default_deadline_ms": 1500 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    for timeout in [
        "0S",
        "999999999S",
        "-5S",
        "5 S",
        "12345678901234567890H",
        "invalid",
    ] {
        let mut ctx = create_grpc_context_with_timeout(Some(timeout));
        let mut headers = HashMap::from([("grpc-timeout".to_string(), timeout.to_string())]);
        let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
        assert_continue(result);
        assert_eq!(
            headers.get("grpc-timeout").map(String::as_str),
            Some("1500m"),
            "malformed timeout {timeout:?} must be rewritten to the enforced fallback"
        );
        assert_eq!(
            ctx.metadata.get("grpc_adjusted_deadline_ms").unwrap(),
            "1500"
        );
        assert_eq!(ctx.metadata.get("grpc_timeout_invalid").unwrap(), "true");
        assert!(!ctx.metadata.contains_key("grpc_original_deadline_ms"));
    }
}

#[tokio::test]
async fn test_valid_timeout_header_unchanged_by_invalid_rewrite() {
    let config = json!({
        "default_deadline_ms": 5000,
        "max_deadline_ms": 999999999
    });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(Some("5000m"));
    let mut headers = HashMap::from([("grpc-timeout".to_string(), "5000m".to_string())]);
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    assert_eq!(headers.get("grpc-timeout").unwrap(), "5000m");
    assert_eq!(
        ctx.metadata.get("grpc_adjusted_deadline_ms").unwrap(),
        "5000"
    );
    assert_eq!(
        ctx.metadata.get("grpc_original_deadline_ms").unwrap(),
        "5000"
    );
    assert!(!ctx.metadata.contains_key("grpc_timeout_invalid"));
}

#[tokio::test]
async fn test_missing_timeout_header_without_default_stays_absent() {
    let config = json!({ "max_deadline_ms": 30_000 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(None);
    let mut headers = HashMap::new();
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    assert!(!headers.contains_key("grpc-timeout"));
    assert!(!ctx.metadata.contains_key("grpc_timeout_invalid"));
}

// ── Rejection body format ──

#[tokio::test]
async fn test_reject_no_deadline_body_format() {
    let config = json!({ "reject_no_deadline": true });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(None);
    let mut headers = HashMap::new();
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;

    match result {
        PluginResult::Reject {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 400);
            let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert!(parsed.get("error").is_some());
            assert_eq!(headers.get("content-type").unwrap(), "application/grpc");
        }
        _ => panic!("Expected Reject"),
    }
}

// ── reject_no_deadline takes precedence over default_deadline_ms ──

#[tokio::test]
async fn test_reject_no_deadline_wins_over_default() {
    let config = json!({
        "reject_no_deadline": true,
        "default_deadline_ms": 5000
    });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(None);
    let mut headers = HashMap::new();
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;

    // Should reject despite default being configured — reject_no_deadline takes precedence
    assert_reject(result, Some(400));
}

// ── Empty string timeout ──

#[tokio::test]
async fn test_empty_string_timeout_treated_as_missing() {
    let config = json!({ "default_deadline_ms": 3000 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(Some(""));
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    // Empty string can't be parsed, falls back to default
    assert_eq!(headers.get("grpc-timeout").unwrap(), "3000m");
    assert_eq!(
        ctx.metadata.get("grpc_adjusted_deadline_ms").unwrap(),
        "3000"
    );
    assert_eq!(ctx.metadata.get("grpc_timeout_invalid").unwrap(), "true");
}

// ── Very large timeout values (overflow protection) ──

#[tokio::test]
async fn test_more_than_eight_timeout_digits_is_ignored_without_default() {
    let config = json!({ "max_deadline_ms": 999999999 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(Some("999999999H"));
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "999999999H".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    assert!(!ctx.metadata.contains_key("grpc_original_deadline_ms"));
    assert!(!ctx.metadata.contains_key("grpc_adjusted_deadline_ms"));
    assert_eq!(ctx.metadata.get("grpc_timeout_invalid").unwrap(), "true");
    assert!(!headers.contains_key("grpc-timeout"));
}

// ── subtract_gateway_processing + max_deadline_ms combined ──

#[tokio::test]
async fn test_subtract_after_max_cap() {
    let config = json!({
        "max_deadline_ms": 5000,
        "subtract_gateway_processing": true
    });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    // Client sends 60s, capped to 5s, then processing time subtracted
    let mut ctx = create_grpc_context_with_timeout(Some("60S"));
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "60S".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    let adjusted: u64 = ctx
        .metadata
        .get("grpc_adjusted_deadline_ms")
        .unwrap()
        .parse()
        .unwrap();
    // Should be capped to 5000 then subtracted — must be <= 5000
    assert!(adjusted <= 5000);
    assert!(adjusted > 0);
}

// ── Single-character unit only (no multi-char units) ──

#[tokio::test]
async fn test_multi_char_unit_rejected() {
    let config = json!({ "default_deadline_ms": 1000 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    // "ms" is not a valid gRPC timeout unit — only single-char units
    let mut ctx = create_grpc_context_with_timeout(Some("5000ms"));
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "5000ms".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    // "5000ms" fails to parse (last char 's', digits "5000m" fails u64 parse)
    // Falls back to default
    assert_eq!(headers.get("grpc-timeout").unwrap(), "1000m");
    assert_eq!(
        ctx.metadata.get("grpc_adjusted_deadline_ms").unwrap(),
        "1000"
    );
    assert_eq!(ctx.metadata.get("grpc_timeout_invalid").unwrap(), "true");
}

// ── Robustness against malformed inputs ──

#[tokio::test]
async fn test_non_ascii_timeout_does_not_panic() {
    // Previously the parser used str::split_at(len-1) which panics on a
    // non-char-boundary. Multi-byte UTF-8 in the timeout must be rejected
    // (treated as missing) rather than crashing the worker.
    let config = json!({ "default_deadline_ms": 1000 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(Some("5η"));
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "5η".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    // Malformed value falls back to default
    assert_eq!(headers.get("grpc-timeout").unwrap(), "1000m");
    assert_eq!(
        ctx.metadata.get("grpc_adjusted_deadline_ms").unwrap(),
        "1000"
    );
    assert_eq!(ctx.metadata.get("grpc_timeout_invalid").unwrap(), "true");
}

#[tokio::test]
async fn test_non_digit_value_treated_as_missing() {
    let config = json!({ "default_deadline_ms": 2000 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(Some("abcS"));
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "abcS".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    assert_eq!(headers.get("grpc-timeout").unwrap(), "2000m");
    assert_eq!(
        ctx.metadata.get("grpc_adjusted_deadline_ms").unwrap(),
        "2000"
    );
    assert_eq!(ctx.metadata.get("grpc_timeout_invalid").unwrap(), "true");
}

// ── Metadata tracking ──

#[tokio::test]
async fn test_original_and_adjusted_metadata() {
    let config = json!({ "max_deadline_ms": 10000 });
    let plugin = create_plugin("grpc_deadline", &config).unwrap().unwrap();

    let mut ctx = create_grpc_context_with_timeout(Some("30S")); // 30,000 ms
    let mut headers = HashMap::new();
    headers.insert("grpc-timeout".to_string(), "30S".to_string());
    let result = prepared_before_proxy(&plugin, &mut ctx, &mut headers).await;
    assert_continue(result);

    assert_eq!(
        ctx.metadata.get("grpc_original_deadline_ms").unwrap(),
        "30000"
    );
    assert_eq!(
        ctx.metadata.get("grpc_adjusted_deadline_ms").unwrap(),
        "10000"
    );
}

/// A committed-response observer that captures the exact header map it is
/// invoked with. Used to inspect the response the deadline rebuild handed to the
/// remaining (detached) committed hooks.
struct HeaderCapturingCommittedHook {
    captured: Arc<std::sync::Mutex<Option<HashMap<String, String>>>>,
    completion: Arc<tokio::sync::Notify>,
}

#[async_trait::async_trait]
impl Plugin for HeaderCapturingCommittedHook {
    fn name(&self) -> &str {
        "header_capturing_committed_hook"
    }

    fn requires_response_committed_hook(&self) -> bool {
        true
    }

    async fn on_response_committed(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        response_headers: &HashMap<String, String>,
        _body: &[u8],
    ) {
        *self.captured.lock().expect("captured headers lock") = Some(response_headers.clone());
        self.completion.notify_one();
    }
}

/// A committed-response observer that stays pending until the test releases it.
/// Unlike [`StalledCommittedHook`] it can eventually complete, so the detached
/// remainder of the hook chain actually runs once released. `Notify` stores a
/// permit for `notify_one`, so the release is observed whether or not the hook
/// has been polled yet — the deadline-bounded runner skips the inline poll when
/// the budget is already exhausted.
struct ReleasableCommittedHook {
    release: Arc<tokio::sync::Notify>,
}

#[async_trait::async_trait]
impl Plugin for ReleasableCommittedHook {
    fn name(&self) -> &str {
        "releasable_committed_hook"
    }

    fn requires_response_committed_hook(&self) -> bool {
        true
    }

    async fn on_response_committed(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _response_headers: &HashMap<String, String>,
        _body: &[u8],
    ) {
        self.release.notified().await;
    }
}

/// Codex finding: `Set-Cookie` provenance is matched by OCCURRENCE, not by value
/// membership. A trusted hook that authors a cookie line byte-identical to one
/// the backend already sent (a deterministic affinity cookie, or a session
/// refresh reproducing the upstream value) must still deliver exactly one copy
/// across a gRPC deadline rebuild — the previous value-only filter dropped every
/// matching occurrence including the gateway's, leaving the client with none.
#[tokio::test]
async fn deadline_replacement_keeps_gateway_set_cookie_identical_to_a_backend_line() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, run_deadline_bounded_response_committed_hooks_for_test,
        set_grpc_deadline_budget_for_test,
    };

    const SHARED: &str = "sid=deterministic; Path=/";

    // The gateway hook appends a line that is byte-for-byte the backend's.
    let decorators: Vec<Arc<dyn Plugin>> =
        vec![Arc::new(SessionCookieAppendingDecorator { cookie: SHARED })];
    let committed: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledCommittedHook)];

    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("set-cookie".to_string(), SHARED.to_string()),
    ]);
    assert!(
        !run_after_proxy_hooks_for_test(&decorators, &mut ctx, 200, &mut headers).await,
        "the cookie-appending decorator must not reject the response"
    );
    let both_lines = format!("{SHARED}\n{SHARED}");
    assert_eq!(
        headers.get("set-cookie").map(String::as_str),
        Some(both_lines.as_str()),
        "precondition: both the backend and the gateway line are present"
    );

    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut status = 200;
    let mut body = bytes::Bytes::from_static(b"discarded backend response");
    assert!(
        run_deadline_bounded_response_committed_hooks_for_test(
            &committed,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await
    );

    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("set-cookie").map(String::as_str),
        Some(SHARED),
        "exactly one occurrence survives: the gateway-authored copy is kept and \
         only the backend's own occurrence is dropped"
    );
}

/// The companion invariant: occurrence accounting must not become a
/// backend-cookie smuggling channel. When the backend sends the SAME line twice,
/// both occurrences are still dropped — the gateway's own distinct line is the
/// only thing that crosses the deadline rebuild.
#[tokio::test]
async fn deadline_replacement_strips_every_duplicate_backend_set_cookie_line() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, run_deadline_bounded_response_committed_hooks_for_test,
        set_grpc_deadline_budget_for_test,
    };

    const BACKEND: &str = "backend_sid=leak; Path=/";
    const GATEWAY: &str = "gw_session=fresh; Path=/";

    // A real gateway hook must mutate `set-cookie`, otherwise no provenance is
    // recorded and the filter under test is never invoked at all.
    let decorators: Vec<Arc<dyn Plugin>> = vec![Arc::new(SessionCookieAppendingDecorator {
        cookie: GATEWAY,
    })];
    let committed: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledCommittedHook)];

    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

    // The backend itself sent the same cookie line twice.
    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("set-cookie".to_string(), format!("{BACKEND}\n{BACKEND}")),
    ]);
    assert!(!run_after_proxy_hooks_for_test(&decorators, &mut ctx, 200, &mut headers).await);

    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut status = 200;
    let mut body = bytes::Bytes::from_static(b"discarded backend response");
    assert!(
        run_deadline_bounded_response_committed_hooks_for_test(
            &committed,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await
    );

    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("set-cookie").map(String::as_str),
        Some(GATEWAY),
        "both identical backend occurrences must be dropped while the distinct \
         gateway-authored line survives"
    );
}

/// Codex finding: production `run_h3_reject_response_committed_hooks` must seed
/// gateway-rejection provenance itself. Direct H3 gateway-error callers (the
/// mesh dispatch-required error after `finalize_h3_gateway_error_headers`) never
/// run `apply_reject_after_proxy_and_synthetic_body_hooks`, so without the
/// production seed their gateway-authored headers are stripped by the deadline
/// rebuild while the test shim preserved them.
#[tokio::test]
async fn h3_reject_committed_deadline_preserves_direct_gateway_error_headers() {
    use ferrum_edge::_test_support::{
        run_h3_reject_response_committed_hooks, set_grpc_deadline_budget_for_test,
    };
    use ferrum_edge::config::types::HttpFlavor;
    use hyper::StatusCode;

    let captured = Arc::new(std::sync::Mutex::new(None));
    let completion = Arc::new(tokio::sync::Notify::new());
    // The first hook must stall past the deadline but still be releasable: a
    // never-completing hook would leave the detached cleanup awaiting it until
    // its own bound expires, so the capturing hook behind it could never run.
    let release = Arc::new(tokio::sync::Notify::new());
    let plugins: Vec<Arc<dyn Plugin>> = vec![
        Arc::new(ReleasableCommittedHook {
            release: Arc::clone(&release),
        }),
        Arc::new(HeaderCapturingCommittedHook {
            captured: Arc::clone(&captured),
            completion: Arc::clone(&completion),
        }),
    ];

    let mut ctx = create_grpc_context_with_timeout(None);
    // Deadline already exhausted: the first hook cannot finish before it.
    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));

    // The header shape a direct mesh dispatch-required 502 hands over: entirely
    // gateway-authored, with no backend response behind it.
    let headers = HashMap::from([
        (
            "gateway-error-reason".to_string(),
            "dispatch_required".to_string(),
        ),
        ("content-type".to_string(), "application/grpc".to_string()),
    ]);

    assert!(
        run_h3_reject_response_committed_hooks(
            &plugins,
            &mut ctx,
            HttpFlavor::Grpc,
            None,
            StatusCode::BAD_GATEWAY,
            bytes::Bytes::from_static(b"dispatch required"),
            &headers,
        )
        .await,
        "the stalled committed hook must exhaust the RPC deadline and replace the response"
    );

    // Deadline replacement has happened and the pending hook plus the remaining
    // observers are now owned by detached cleanup. Releasing the first hook lets
    // that cleanup continue into the capturing hook with the rebuilt response.
    release.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(5), completion.notified())
        .await
        .expect("the detached committed hook must observe the rebuilt response");

    let observed = captured
        .lock()
        .expect("captured headers lock")
        .clone()
        .expect("the detached committed hook must capture headers");
    assert_eq!(
        observed.get("grpc-status").map(String::as_str),
        Some("4"),
        "the rebuild is a DEADLINE_EXCEEDED response"
    );
    assert_eq!(
        observed.get("gateway-error-reason").map(String::as_str),
        Some("dispatch_required"),
        "gateway-authored rejection headers must survive a deadline rebuild on the \
         direct H3 reject path, not only through the test shim"
    );
}

/// Codex finding: a `response_transformer` `rename` whose destination value is
/// indistinguishable from a backend-supplied header must still be recorded as
/// gateway-owned. Mutation tracking sees only the source removal, so without
/// recording the destination the deadline rebuild drops a header the completed
/// transformer authored.
#[tokio::test]
async fn deadline_replacement_preserves_response_transformer_rename_destination() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, run_deadline_bounded_response_committed_hooks_for_test,
        set_grpc_deadline_budget_for_test,
    };

    let rename_rule = json!({
        "operation": "rename",
        "target": "header",
        "key": "x-source",
        "new_key": "x-public",
    });
    let transformer = create_plugin("response_transformer", &json!({"rules": [rename_rule]}))
        .unwrap()
        .unwrap();
    let after_proxy_plugins = vec![transformer];
    let committed: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledCommittedHook)];

    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

    // The backend supplies BOTH the rename source and the destination, with the
    // same value the rename will produce — so the post-rename map is
    // byte-identical to what a backend spoof would look like.
    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("x-source".to_string(), "v".to_string()),
        ("x-public".to_string(), "v".to_string()),
    ]);
    assert!(
        !run_after_proxy_hooks_for_test(&after_proxy_plugins, &mut ctx, 200, &mut headers).await,
        "the response_transformer must not reject the response"
    );
    assert!(
        !headers.contains_key("x-source"),
        "precondition: the rename consumed the source header"
    );
    assert_eq!(headers.get("x-public").map(String::as_str), Some("v"));

    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut status = 200;
    let mut body = bytes::Bytes::from_static(b"discarded backend response");
    assert!(
        run_deadline_bounded_response_committed_hooks_for_test(
            &committed,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await
    );

    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("x-public").map(String::as_str),
        Some("v"),
        "the fired rename destination is gateway-authored and must survive the rebuild"
    );
    assert!(
        !headers.contains_key("x-source"),
        "the renamed-away backend source header must not reappear"
    );
}

/// An `after_proxy` hook that rejects the buffered backend response and authors
/// its own `Set-Cookie` on the REPLACEMENT rejection map. The rejection headers
/// it returns are a fresh map — the backend response map is not their base.
struct CookieAuthoringRejector {
    cookie: &'static str,
}

#[async_trait::async_trait]
impl Plugin for CookieAuthoringRejector {
    fn name(&self) -> &str {
        "cookie_authoring_rejector"
    }

    async fn after_proxy(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        PluginResult::Reject {
            status_code: 403,
            body: r#"{"error":"forbidden"}"#.to_string(),
            headers: HashMap::from([
                ("set-cookie".to_string(), self.cookie.to_string()),
                ("x-gateway-reject".to_string(), "true".to_string()),
            ]),
        }
    }
}

/// An `after_proxy` hook that rejects WITHOUT authoring any cookie, so the
/// rejection map carries no `Set-Cookie` at all.
struct CookielessRejector;

#[async_trait::async_trait]
impl Plugin for CookielessRejector {
    fn name(&self) -> &str {
        "cookieless_rejector"
    }

    async fn after_proxy(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        PluginResult::Reject {
            status_code: 403,
            body: r#"{"error":"forbidden"}"#.to_string(),
            headers: HashMap::from([("x-gateway-reject".to_string(), "true".to_string())]),
        }
    }
}

/// Codex finding (#2707 discussion r3607827612): `adopt_gateway_rejection`
/// receives a gateway-authored REPLACEMENT map, not the mutated backend response
/// map, so filtering it against the backend `Set-Cookie` baseline was a false
/// positive. A rejection that intentionally authors `Set-Cookie: X` while the
/// (now discarded) backend response happened to send a byte-identical
/// `Set-Cookie: X` scored zero surplus occurrences and was dropped, so the
/// gRPC-deadline rebuild silently destroyed an authored rejection/session cookie.
///
/// This exercises the real rejection/adoption path — `run_after_proxy_hooks`
/// converting a `PluginResult::Reject` and driving it through
/// `apply_replaceable_after_proxy_hooks_to_rejection` — not a helper that
/// bypasses the ownership transition.
#[tokio::test]
async fn deadline_rebuild_keeps_a_rejection_cookie_matching_a_backend_cookie() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_reject_for_test,
        run_deadline_bounded_response_committed_hooks_for_test, set_grpc_deadline_budget_for_test,
    };

    const SHARED: &str = "sid=deterministic; Path=/";

    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(CookieAuthoringRejector { cookie: SHARED })];
    let committed: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledCommittedHook)];

    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

    // The backend response carries a byte-identical cookie line.
    let mut backend_headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("set-cookie".to_string(), SHARED.to_string()),
    ]);

    let (mut status, _body, mut headers) =
        run_after_proxy_hooks_reject_for_test(&plugins, &mut ctx, 200, &mut backend_headers)
            .await
            .expect("the after_proxy hook must reject the backend response");
    assert_eq!(status, 403);
    assert_eq!(
        headers.get("set-cookie").map(String::as_str),
        Some(SHARED),
        "precondition: the rejection map carries the gateway-authored cookie"
    );

    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut body = bytes::Bytes::from_static(b"rejection body");
    assert!(
        run_deadline_bounded_response_committed_hooks_for_test(
            &committed,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await
    );

    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("set-cookie").map(String::as_str),
        Some(SHARED),
        "the rejection-authored cookie must survive the deadline rebuild even \
         though the discarded backend response sent the same bytes"
    );
    assert_eq!(
        headers.get("x-gateway-reject").map(String::as_str),
        Some("true"),
        "other rejection-authored headers survive alongside it"
    );
}

/// The leak boundary that must NOT regress: when only the backend supplied a
/// cookie and the rejection authors none, no `Set-Cookie` may cross the
/// synthesized DEADLINE_EXCEEDED response. Retiring the backend baseline at the
/// adoption transition is safe precisely because the backend map is replaced —
/// a backend-only cookie is never in the rejection map to begin with.
#[tokio::test]
async fn deadline_rebuild_never_crosses_a_backend_only_cookie_through_a_rejection() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_reject_for_test,
        run_deadline_bounded_response_committed_hooks_for_test, set_grpc_deadline_budget_for_test,
    };

    const BACKEND: &str = "backend_sid=leak; Path=/";

    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(CookielessRejector)];
    let committed: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledCommittedHook)];

    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

    let mut backend_headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("set-cookie".to_string(), BACKEND.to_string()),
        ("x-backend-secret".to_string(), "hunter2".to_string()),
    ]);

    let (mut status, _body, mut headers) =
        run_after_proxy_hooks_reject_for_test(&plugins, &mut ctx, 200, &mut backend_headers)
            .await
            .expect("the after_proxy hook must reject the backend response");

    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut body = bytes::Bytes::from_static(b"rejection body");
    assert!(
        run_deadline_bounded_response_committed_hooks_for_test(
            &committed,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await
    );

    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert!(
        !headers.contains_key("set-cookie"),
        "a backend-only cookie must never cross a synthesized DEADLINE_EXCEEDED \
         response, rejection path included"
    );
    assert!(
        !headers.contains_key("x-backend-secret"),
        "backend headers generally must not cross the rebuild"
    );
}

/// Occurrence accounting on the BUFFERED path must remain intact across the
/// adoption transition: a gateway hook that appends its own cookie onto the
/// backend's value is credited only with its surplus line, and that prior
/// decoration is preserved when a later hook rejects with a cookieless map.
/// Neither the backend line nor its duplicate may reappear.
#[tokio::test]
async fn rejection_adoption_preserves_prior_cookie_decoration_without_backend_lines() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_reject_for_test,
        run_deadline_bounded_response_committed_hooks_for_test, set_grpc_deadline_budget_for_test,
    };

    const BACKEND: &str = "backend_sid=leak; Path=/";
    const GATEWAY: &str = "gw_session=fresh; Path=/";

    // Decorator appends its cookie first; the later plugin then rejects.
    let plugins: Vec<Arc<dyn Plugin>> = vec![
        Arc::new(SessionCookieAppendingDecorator { cookie: GATEWAY }),
        Arc::new(CookielessRejector),
    ];
    let committed: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledCommittedHook)];

    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

    // The backend sent the same line twice, to keep the duplicate-occurrence
    // protection under test.
    let mut backend_headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("set-cookie".to_string(), format!("{BACKEND}\n{BACKEND}")),
    ]);

    let (mut status, _body, mut headers) =
        run_after_proxy_hooks_reject_for_test(&plugins, &mut ctx, 200, &mut backend_headers)
            .await
            .expect("the later after_proxy hook must reject the backend response");

    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut body = bytes::Bytes::from_static(b"rejection body");
    assert!(
        run_deadline_bounded_response_committed_hooks_for_test(
            &committed,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await
    );

    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("set-cookie").map(String::as_str),
        Some(GATEWAY),
        "the decorator's surplus line is preserved across adoption while both \
         backend occurrences stay dropped"
    );
}

/// Codex finding (#2707 discussion r3607966247): an OWNED `Set-Cookie` write is
/// not always an append. `response_transformer`'s `update` rule replaces the
/// whole field with an operator-configured value, and
/// `record_deadline_owned_response_headers` declares that key owned. When the
/// backend happened to send a byte-identical cookie, the surplus-occurrence
/// partition scored zero surplus, returned `None`, and REMOVED the
/// gateway-authored cookie — so a later gRPC deadline rebuild dropped the
/// operator-owned `Set-Cookie` entirely.
///
/// Appending can only grow the cookie-line multiset, so a zero-surplus owned
/// write is unambiguously a replacement and must be credited.
#[tokio::test]
async fn deadline_rebuild_keeps_an_owned_set_cookie_update_matching_a_backend_line() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, run_deadline_bounded_response_committed_hooks_for_test,
        set_grpc_deadline_budget_for_test,
    };

    const SHARED: &str = "sid=deterministic; Path=/; HttpOnly";

    let transformer = create_plugin(
        "response_transformer",
        &json!({
            "rules": [{
                "operation": "update",
                "target": "header",
                "key": "set-cookie",
                "value": SHARED,
            }]
        }),
    )
    .unwrap()
    .unwrap();
    let after_proxy_plugins = vec![transformer];
    let committed: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledCommittedHook)];

    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

    // The backend sent exactly the cookie the trusted `update` writes, so the
    // post-hook value carries no surplus occurrence over the backend baseline.
    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("set-cookie".to_string(), SHARED.to_string()),
    ]);
    assert!(
        !run_after_proxy_hooks_for_test(&after_proxy_plugins, &mut ctx, 200, &mut headers).await,
        "the response_transformer must not reject the buffered response"
    );

    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut status = 200;
    let mut body = bytes::Bytes::from_static(b"discarded backend response");
    assert!(
        run_deadline_bounded_response_committed_hooks_for_test(
            &committed,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await
    );

    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("set-cookie").map(String::as_str),
        Some(SHARED),
        "an operator-owned `update` to `set-cookie` must survive the deadline \
         rebuild even when the backend sent the identical cookie line"
    );
}

/// Same owned-replacement boundary as
/// [`deadline_rebuild_keeps_an_owned_set_cookie_update_matching_a_backend_line`],
/// reached through an operator-configured update plus source removal. Renaming
/// into `set-cookie` is forbidden because the source is backend-controlled.
/// Mutation tracking observes only the source removal, so ownership is the sole
/// signal that the destination is gateway-authored.
#[tokio::test]
async fn deadline_rebuild_keeps_an_owned_set_cookie_update_with_source_removal() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, run_deadline_bounded_response_committed_hooks_for_test,
        set_grpc_deadline_budget_for_test,
    };

    const SHARED: &str = "sid=operator-owned; Path=/";

    let transformer = create_plugin(
        "response_transformer",
        &json!({
            "rules": [{
                "operation": "update",
                "target": "header",
                "key": "set-cookie",
                "value": SHARED,
            }, {
                "operation": "remove",
                "target": "header",
                "key": "x-session-source",
            }]
        }),
    )
    .unwrap()
    .unwrap();
    let after_proxy_plugins = vec![transformer];
    let committed: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledCommittedHook)];

    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

    // The backend spoofs BOTH the removed source and the operator's cookie.
    // The trusted update has zero surplus over this backend baseline, so only
    // explicit ownership can preserve it through the later deadline rebuild.
    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("x-session-source".to_string(), SHARED.to_string()),
        ("set-cookie".to_string(), SHARED.to_string()),
    ]);
    assert!(
        !run_after_proxy_hooks_for_test(&after_proxy_plugins, &mut ctx, 200, &mut headers).await,
        "the response_transformer must not reject the buffered response"
    );
    assert!(
        !headers.contains_key("x-session-source"),
        "precondition: the remove rule consumed the backend source header"
    );

    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut status = 200;
    let mut body = bytes::Bytes::from_static(b"discarded backend response");
    assert!(
        run_deadline_bounded_response_committed_hooks_for_test(
            &committed,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await
    );

    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("set-cookie").map(String::as_str),
        Some(SHARED),
        "the operator-written cookie is gateway-authored and must survive"
    );
    assert!(
        !headers.contains_key("x-session-source"),
        "the removed backend source header must not reappear"
    );
}

/// The owned-replacement credit must not become a blanket "owned means keep
/// everything currently in the field" rule: a replacing `update` discards the
/// backend's own cookies, and none of them may cross onto the rebuild.
#[tokio::test]
async fn deadline_rebuild_drops_backend_cookies_replaced_by_an_owned_set_cookie_update() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, run_deadline_bounded_response_committed_hooks_for_test,
        set_grpc_deadline_budget_for_test,
    };

    const GATEWAY: &str = "gw_session=fresh; Path=/";

    let transformer = create_plugin(
        "response_transformer",
        &json!({
            "rules": [{
                "operation": "update",
                "target": "header",
                "key": "set-cookie",
                "value": GATEWAY,
            }]
        }),
    )
    .unwrap()
    .unwrap();
    let after_proxy_plugins = vec![transformer];
    let committed: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledCommittedHook)];

    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        (
            "set-cookie".to_string(),
            "backend_sid=leak; Path=/\nbackend_csrf=leak".to_string(),
        ),
    ]);
    assert!(
        !run_after_proxy_hooks_for_test(&after_proxy_plugins, &mut ctx, 200, &mut headers).await,
        "the response_transformer must not reject the buffered response"
    );

    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut status = 200;
    let mut body = bytes::Bytes::from_static(b"discarded backend response");
    assert!(
        run_deadline_bounded_response_committed_hooks_for_test(
            &committed,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await
    );

    let rebuilt = headers.get("set-cookie").map(String::as_str);
    assert_eq!(
        rebuilt,
        Some(GATEWAY),
        "only the operator-configured replacement may cross the rebuild"
    );
    let rebuilt = rebuilt.unwrap_or_default();
    assert!(
        !rebuilt.contains("backend_sid") && !rebuilt.contains("backend_csrf"),
        "no backend cookie may cross a synthesized DEADLINE_EXCEEDED response"
    );
}

/// Codex finding (#2707 discussion r3607966248): a route-level response `add`
/// rule APPENDS to an existing backend value with a comma, so the post-hook
/// value is `backend,gateway`. Mutation tracking saw only "the field changed"
/// and recorded the whole value as gateway-authored, so a gRPC deadline rebuild
/// emitted the backend's portion even though the backend response was
/// discarded. Only the appended element is gateway output.
#[tokio::test]
async fn deadline_rebuild_credits_only_the_appended_portion_of_a_route_added_header() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, run_deadline_bounded_response_committed_hooks_for_test,
        set_grpc_deadline_budget_for_test,
    };
    use ferrum_edge::plugins::utils::route_header_transform::{
        RawRouteHeaderTransformRule, parse_route_header_transforms,
    };

    // Zero static rules; this instance exists only to consume the route
    // override Arc, which is exactly what the K8s VirtualService translator
    // emits (`apply_route_overrides` is the config-time flag for that shape).
    let transformer = create_plugin(
        "response_transformer",
        &json!({"rules": [], "apply_route_overrides": true}),
    )
    .unwrap()
    .unwrap();
    let after_proxy_plugins = vec![transformer];
    let committed: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledCommittedHook)];

    let route_rules = parse_route_header_transforms(
        &[RawRouteHeaderTransformRule {
            operation: "add".to_string(),
            target: "header".to_string(),
            key: "x-meta".to_string(),
            value: Some("public".to_string()),
        }],
        "route_override",
    )
    .unwrap();

    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));
    ctx.route_override_response_transform = Some(Arc::new(route_rules));

    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("x-meta".to_string(), "secret".to_string()),
    ]);
    assert!(
        !run_after_proxy_hooks_for_test(&after_proxy_plugins, &mut ctx, 200, &mut headers).await,
        "the response_transformer must not reject the buffered response"
    );
    assert_eq!(
        headers.get("x-meta").map(String::as_str),
        Some("secret,public"),
        "precondition: the route `add` appended onto the backend value"
    );

    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut status = 200;
    let mut body = bytes::Bytes::from_static(b"discarded backend response");
    assert!(
        run_deadline_bounded_response_committed_hooks_for_test(
            &committed,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await
    );

    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("x-meta").map(String::as_str),
        Some("public"),
        "only the route-appended element is gateway-authored; the backend \
         portion must not cross the deadline rebuild"
    );
}

/// The append partition must not shrink a replacing `update` that legitimately
/// configures a comma list sharing an element with the backend value: `update`
/// is declared owned, so the whole operator-configured value is gateway output.
#[tokio::test]
async fn deadline_rebuild_keeps_a_whole_owned_update_list_sharing_a_backend_element() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, run_deadline_bounded_response_committed_hooks_for_test,
        set_grpc_deadline_budget_for_test,
    };
    use ferrum_edge::plugins::utils::route_header_transform::{
        RawRouteHeaderTransformRule, parse_route_header_transforms,
    };

    let transformer = create_plugin(
        "response_transformer",
        &json!({
            "rules": [{
                "operation": "update",
                "target": "header",
                "key": "x-static-list",
                "value": "shared,gateway",
            }]
        }),
    )
    .unwrap()
    .unwrap();
    let after_proxy_plugins = vec![transformer];
    let committed: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledCommittedHook)];

    let route_rules = parse_route_header_transforms(
        &[RawRouteHeaderTransformRule {
            operation: "update".to_string(),
            target: "header".to_string(),
            key: "x-route-list".to_string(),
            value: Some("shared,route".to_string()),
        }],
        "route_override",
    )
    .unwrap();

    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));
    ctx.route_override_response_transform = Some(Arc::new(route_rules));

    // Both backend values already carry the `shared` element the trusted
    // `update` re-states, so an element-wise surplus filter alone would strip it.
    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("x-static-list".to_string(), "shared".to_string()),
        ("x-route-list".to_string(), "shared".to_string()),
    ]);
    assert!(
        !run_after_proxy_hooks_for_test(&after_proxy_plugins, &mut ctx, 200, &mut headers).await,
        "the response_transformer must not reject the buffered response"
    );

    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut status = 200;
    let mut body = bytes::Bytes::from_static(b"discarded backend response");
    assert!(
        run_deadline_bounded_response_committed_hooks_for_test(
            &committed,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await
    );

    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("x-static-list").map(String::as_str),
        Some("shared,gateway"),
        "a static `update` is an owned replacement: the whole configured value \
         is gateway output"
    );
    assert_eq!(
        headers.get("x-route-list").map(String::as_str),
        Some("shared,route"),
        "a route-override `update` is an owned replacement too"
    );
}

/// Codex finding (#2707 discussion r3608060899): a `remove`-then-`add` rule
/// sequence on the same key leaves the final header map BYTE-IDENTICAL to what
/// the backend sent. `record_gateway_mutations` compares the post-hook map
/// against the observed baseline, so the net diff is empty and the reintroduced
/// header was never credited as gateway-authored — a later committed hook that
/// exhausts the RPC deadline then rebuilt the DEADLINE_EXCEEDED response
/// without it.
///
/// A static `add` only ever fires into an ABSENT slot, so the value it inserts
/// is wholly gateway-authored and must be declared owned.
#[tokio::test]
async fn deadline_rebuild_keeps_a_static_add_that_reinstated_a_removed_header() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, run_deadline_bounded_response_committed_hooks_for_test,
        set_grpc_deadline_budget_for_test,
    };

    const SHARED: &str = "gateway-authored";

    let transformer = create_plugin(
        "response_transformer",
        &json!({
            "rules": [
                {
                    "operation": "remove",
                    "target": "header",
                    "key": "x-policy-note",
                },
                {
                    "operation": "add",
                    "target": "header",
                    "key": "x-policy-note",
                    "value": SHARED,
                },
            ]
        }),
    )
    .unwrap()
    .unwrap();
    let after_proxy_plugins = vec![transformer];
    let committed: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledCommittedHook)];

    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

    // The backend pre-populated exactly the value the `add` reinstates, so the
    // post-hook map is indistinguishable from the backend's by value diff alone.
    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("x-policy-note".to_string(), SHARED.to_string()),
    ]);
    assert!(
        !run_after_proxy_hooks_for_test(&after_proxy_plugins, &mut ctx, 200, &mut headers).await,
        "the response_transformer must not reject the buffered response"
    );

    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut status = 200;
    let mut body = bytes::Bytes::from_static(b"discarded backend response");
    assert!(
        run_deadline_bounded_response_committed_hooks_for_test(
            &committed,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await
    );

    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("x-policy-note").map(String::as_str),
        Some(SHARED),
        "an `add` that inserted after a `remove` is a whole-value gateway write \
         and must survive the deadline rebuild even though the final map \
         matches what the backend sent"
    );
}

/// Route-override parity for
/// [`deadline_rebuild_keeps_a_static_add_that_reinstated_a_removed_header`].
/// `apply_route_header_transforms` documents that "an `add` after a `remove`
/// reinstates the header", so the same empty-net-diff hole existed on the
/// route-override rule set reached through `route_override_response_transform`.
#[tokio::test]
async fn deadline_rebuild_keeps_a_route_override_add_that_reinstated_a_removed_header() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, run_deadline_bounded_response_committed_hooks_for_test,
        set_grpc_deadline_budget_for_test,
    };
    use ferrum_edge::plugins::utils::route_header_transform::{
        RawRouteHeaderTransformRule, parse_route_header_transforms,
    };

    const SHARED: &str = "route-authored";

    let transformer = create_plugin(
        "response_transformer",
        &json!({"rules": [], "apply_route_overrides": true}),
    )
    .unwrap()
    .unwrap();
    let after_proxy_plugins = vec![transformer];
    let committed: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledCommittedHook)];

    let route_rules = parse_route_header_transforms(
        &[
            RawRouteHeaderTransformRule {
                operation: "remove".to_string(),
                target: "header".to_string(),
                key: "x-route-note".to_string(),
                value: None,
            },
            RawRouteHeaderTransformRule {
                operation: "add".to_string(),
                target: "header".to_string(),
                key: "x-route-note".to_string(),
                value: Some(SHARED.to_string()),
            },
        ],
        "route_override",
    )
    .unwrap();

    let mut ctx = create_grpc_context_with_timeout(None);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));
    ctx.route_override_response_transform = Some(Arc::new(route_rules));

    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("x-route-note".to_string(), SHARED.to_string()),
    ]);
    assert!(
        !run_after_proxy_hooks_for_test(&after_proxy_plugins, &mut ctx, 200, &mut headers).await,
        "the response_transformer must not reject the buffered response"
    );

    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut status = 200;
    let mut body = bytes::Bytes::from_static(b"discarded backend response");
    assert!(
        run_deadline_bounded_response_committed_hooks_for_test(
            &committed,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await
    );

    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("x-route-note").map(String::as_str),
        Some(SHARED),
        "a route-override `add` that inserted after a `remove` must be credited \
         as gateway-authored on the deadline rebuild"
    );
}

/// Codex finding (#2707 discussion r3608060902): `after_proxy` telemetry
/// decorators that unconditionally `insert` a gateway-computed value are
/// invisible to net-diff mutation tracking when the backend echoes the same
/// bytes. `response_caching` writes `x-cache-status`, whose `MISS` value is
/// trivially guessable, so a backend could suppress the gateway's cache
/// telemetry on a deadline rebuild.
///
/// `response_caching` is `HTTP_ONLY_PROTOCOLS`, so in production it reaches a
/// deadline-bound response through the gRPC-Web dispatch path (gRPC-Web keys
/// `ProxyProtocol::Http`, per
/// [`h3_grpc_web_requests_keep_the_http_protocol_key`]). The harness invokes
/// the hook chain directly, so the native-gRPC context is used here; what is
/// under test is the provenance bookkeeping, which is protocol-independent.
/// Ownership is instance-local and gated on this instance's staged status, so
/// `before_proxy` must run first on a cacheable method (gRPC-Web is POST; the
/// default cacheable set is only GET/HEAD) with request headers, not the
/// backend response map that later echoes `MISS`.
#[tokio::test]
async fn deadline_rebuild_keeps_an_exact_value_cache_status_telemetry_header() {
    use ferrum_edge::_test_support::{
        run_after_proxy_hooks_for_test, run_deadline_bounded_response_committed_hooks_for_test,
        set_grpc_deadline_budget_for_test,
    };

    let caching = create_plugin(
        "response_caching",
        &json!({"add_cache_status_header": true}),
    )
    .unwrap()
    .unwrap();
    let after_proxy_plugins = vec![caching];
    let committed: Vec<Arc<dyn Plugin>> = vec![Arc::new(StalledCommittedHook)];

    let mut ctx = create_grpc_context_with_timeout(None);
    // A shared cache admits only the bodyless retrieval methods and only an
    // upload the transport has proven empty, so drive this instance's MISS
    // staging through a cacheable request shape. The provenance bookkeeping
    // under test is protocol- and method-independent.
    ctx.method = "GET".to_string();
    ferrum_edge::_test_support::set_replay_request_body_empty_proven_for_test(&mut ctx, true);
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

    let mut request_headers =
        HashMap::from([("content-type".to_string(), "application/grpc".to_string())]);
    assert!(matches!(
        after_proxy_plugins[0]
            .before_proxy(&mut ctx, &mut request_headers)
            .await,
        PluginResult::Continue
    ));

    // The backend pre-populated the exact value the plugin is about to write.
    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("x-cache-status".to_string(), "MISS".to_string()),
    ]);
    assert!(
        !run_after_proxy_hooks_for_test(&after_proxy_plugins, &mut ctx, 200, &mut headers).await,
        "response_caching must not reject the buffered response"
    );
    assert_eq!(
        headers.get("x-cache-status").map(String::as_str),
        Some("MISS"),
        "before_proxy must stage an instance-local MISS so after_proxy writes \
         the telemetry value under ownership test"
    );

    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut status = 200;
    let mut body = bytes::Bytes::from_static(b"discarded backend response");
    assert!(
        run_deadline_bounded_response_committed_hooks_for_test(
            &committed,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await
    );

    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert_eq!(
        headers.get("x-cache-status").map(String::as_str),
        Some("MISS"),
        "the gateway's cache-status telemetry is declared owned, so a backend \
         echoing the identical value cannot suppress it on the deadline rebuild"
    );
}

/// Ownership declarations for the exact-value telemetry decorators are gated on
/// the same conditions as their writes, so nothing is claimed that was not
/// actually written. Direct trait-level coverage keeps the two in step for the
/// plugins whose end-to-end deadline path is exercised above only for
/// `response_caching`.
#[tokio::test]
async fn exact_value_telemetry_decorators_declare_only_what_they_write() {
    let mut ctx = create_test_context();

    let caching = create_plugin(
        "response_caching",
        &json!({"add_cache_status_header": true}),
    )
    .unwrap()
    .unwrap();
    assert!(!caching.owns_deadline_response_header(&ctx, "x-cache-status"));
    let mut request_headers = HashMap::new();
    assert!(matches!(
        caching.before_proxy(&mut ctx, &mut request_headers).await,
        PluginResult::Continue
    ));
    assert!(caching.owns_deadline_response_header(&ctx, "x-cache-status"));
    assert!(caching.owns_deadline_response_header(&ctx, "X-Cache-Status"));
    assert!(!caching.owns_deadline_response_header(&ctx, "x-other"));

    let caching_off = create_plugin(
        "response_caching",
        &json!({"add_cache_status_header": false}),
    )
    .unwrap()
    .unwrap();
    assert!(
        !caching_off.owns_deadline_response_header(&ctx, "x-cache-status"),
        "ownership must not be claimed when the header is not configured to be written"
    );

    // Ownership keys are instance-scoped (`ai_ratelimit_limit#<id>`) so two
    // composed budgets cannot collide (GHSA-wh4p-pmxm-3784). Seed THIS
    // limiter's key rather than the unscoped legacy name.
    let limiter = ferrum_edge::plugins::ai_rate_limiter::AiRateLimiter::new(
        &json!({"token_limit": 1000, "window_seconds": 60, "expose_headers": true}),
        ferrum_edge::plugins::PluginHttpClient::default(),
    )
    .unwrap();
    assert!(
        !limiter.owns_deadline_response_header(&ctx, "x-ai-ratelimit-limit"),
        "without the metadata this request produced no header to own"
    );
    let mut ctx_with_metadata = create_test_context();
    ctx_with_metadata.metadata.insert(
        limiter.metadata_key_for_test("ai_ratelimit_limit"),
        "1000".to_string(),
    );
    assert!(limiter.owns_deadline_response_header(&ctx_with_metadata, "x-ai-ratelimit-limit"));
    assert!(
        !limiter.owns_deadline_response_header(&ctx_with_metadata, "x-ai-ratelimit-remaining"),
        "only the metadata keys actually populated are owned"
    );

    let limiter_hidden = ferrum_edge::plugins::ai_rate_limiter::AiRateLimiter::new(
        &json!({"token_limit": 1000, "window_seconds": 60, "expose_headers": false}),
        ferrum_edge::plugins::PluginHttpClient::default(),
    )
    .unwrap();
    assert!(
        !limiter_hidden.owns_deadline_response_header(&ctx_with_metadata, "x-ai-ratelimit-limit"),
        "expose_headers=false writes nothing, so it owns nothing"
    );
}

#[test]
fn configuration_diagnostics_keep_schema_and_withhold_supplied_values() {
    let token = "'\"`UNREGISTERED_TRAFFIC_TOKEN\\tail";
    for (config, field, reason) in [
        (
            json!({token: true}),
            "`config`",
            "unknown configuration key(s)",
        ),
        (
            json!({"default_deadline_ms": 918273641, "max_deadline_ms": 1}),
            "`default_deadline_ms`",
            "cannot exceed `max_deadline_ms`",
        ),
        (
            json!({"max_deadline_ms": false}),
            "`max_deadline_ms`",
            "must be an unsigned integer",
        ),
        (
            json!({"headroom_ms": 918273641, "max_deadline_ms": 1}),
            "`headroom_ms`",
            "must be less than `max_deadline_ms`",
        ),
    ] {
        let error = ferrum_edge::plugins::validate_plugin_config("grpc_deadline", &config)
            .expect_err("invalid configuration must still be rejected");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::anyhow!(error), &[]);
        assert!(rendered.contains(field), "{rendered}");
        assert!(rendered.contains(reason), "{rendered}");
        for withheld in ["UNREGISTERED_TRAFFIC_TOKEN", "918273641", "true", "false"] {
            assert!(!rendered.contains(withheld), "{withheld}: {rendered}");
        }
    }
}

// ── Review fixes: order-independent ceilings, floored coarsening, receipt-time
// metadata, headroom, and timer-driven streaming RPC deadline enforcement ──

fn deadline_plugin(config: serde_json::Value) -> Arc<dyn Plugin> {
    create_plugin("grpc_deadline", &config)
        .expect("valid grpc_deadline config")
        .expect("grpc_deadline is a built-in plugin")
}

fn remaining_budget_ms(ctx: &RequestContext) -> u64 {
    ctx.grpc_deadline_remaining_ms()
        .expect("an RPC deadline is established")
}

#[test]
fn a_later_default_is_clamped_by_an_earlier_instance_ceiling_in_either_order() {
    let ceiling = deadline_plugin(json!({"max_deadline_ms": 5000}));
    let default = deadline_plugin(json!({"default_deadline_ms": 60000}));
    for plugins in [
        [Arc::clone(&ceiling), Arc::clone(&default)],
        [Arc::clone(&default), Arc::clone(&ceiling)],
    ] {
        for timeout in [None, Some("invalid"), Some("0m")] {
            let mut ctx = create_grpc_context_with_timeout(timeout);
            assert_continue(
                ferrum_edge::plugins::grpc_deadline::prepare_request_deadline(&plugins, &mut ctx),
            );
            let remaining = remaining_budget_ms(&ctx);
            assert!(
                (4_000..=5_000).contains(&remaining),
                "{timeout:?}: an injected default must never escape another instance's \
                 max_deadline_ms, whatever the instance order (remaining {remaining} ms)"
            );
            assert_eq!(
                ctx.metadata
                    .get("grpc_adjusted_deadline_ms")
                    .map(String::as_str),
                Some("5000"),
                "{timeout:?}"
            );
        }
    }
}

#[tokio::test]
async fn coarsened_forwarded_timeout_never_exceeds_the_capped_budget() {
    // Above 99,999,999 ms the 8-digit wire limit forces a coarser unit; the
    // encoded value must round DOWN so the backend is never told it has more
    // time than the operator's cap.
    for (max_ms, expected) in [
        (100_000_001_u64, "100000S"),
        (6_000_000_001_u64, "6000000S"),
        (99_999_999_u64, "99999999m"),
    ] {
        let plugin = deadline_plugin(json!({"max_deadline_ms": max_ms}));
        let mut ctx = create_grpc_context_with_timeout(Some("99999999H"));
        let mut headers = HashMap::from([("grpc-timeout".to_string(), "99999999H".to_string())]);
        assert_continue(prepared_before_proxy(&plugin, &mut ctx, &mut headers).await);
        assert_eq!(
            headers.get("grpc-timeout").map(String::as_str),
            Some(expected),
            "max_deadline_ms={max_ms}"
        );
        assert_eq!(
            ctx.metadata
                .get("grpc_adjusted_deadline_ms")
                .map(String::as_str),
            Some(max_ms.to_string().as_str())
        );
    }
}

#[test]
fn preflight_rejection_still_records_invalid_timeout_metadata() {
    let required = deadline_plugin(json!({"reject_no_deadline": true}));
    let mut ctx = create_grpc_context_with_timeout(Some("banana"));
    assert_reject(
        ferrum_edge::plugins::grpc_deadline::prepare_request_deadline(&[required], &mut ctx),
        Some(400),
    );
    assert_eq!(
        ctx.metadata.get("grpc_timeout_invalid").map(String::as_str),
        Some("true"),
        "a receipt-time rejection must still tell operators the client sent an invalid \
         grpc-timeout rather than none at all"
    );
    assert!(!ctx.metadata.contains_key("grpc_adjusted_deadline_ms"));
}

#[test]
fn preflight_records_the_adjusted_budget_before_before_proxy_runs() {
    let ceiling = deadline_plugin(json!({"max_deadline_ms": 5000}));
    let mut ctx = create_grpc_context_with_timeout(Some("60S"));
    assert_continue(
        ferrum_edge::plugins::grpc_deadline::prepare_request_deadline(&[ceiling], &mut ctx),
    );
    assert_eq!(
        ctx.metadata
            .get("grpc_original_deadline_ms")
            .map(String::as_str),
        Some("60000")
    );
    assert_eq!(
        ctx.metadata
            .get("grpc_adjusted_deadline_ms")
            .map(String::as_str),
        Some("5000"),
        "a request rejected between the preflight and before_proxy must still log the \
         capped budget"
    );
    assert!(!ctx.metadata.contains_key("grpc_timeout_invalid"));
}

#[test]
fn headroom_config_is_validated() {
    assert!(create_plugin("grpc_deadline", &json!({"headroom_ms": 250})).is_ok());
    for config in [
        json!({"headroom_ms": 0}),
        json!({"headroom_ms": null}),
        json!({"headroom_ms": -1}),
        json!({"headroom_ms": 5000, "max_deadline_ms": 5000}),
        json!({"headroom_ms": 6000, "max_deadline_ms": 5000}),
    ] {
        assert!(
            create_plugin("grpc_deadline", &config).is_err(),
            "{config} must be rejected"
        );
    }
}

#[tokio::test]
async fn headroom_is_reserved_from_a_client_deadline() {
    let plugin = deadline_plugin(json!({"headroom_ms": 500}));
    let mut ctx = create_grpc_context_with_timeout(Some("5S"));
    assert_continue(
        ferrum_edge::plugins::grpc_deadline::prepare_request_deadline(
            std::slice::from_ref(&plugin),
            &mut ctx,
        ),
    );
    let remaining = remaining_budget_ms(&ctx);
    assert!(
        (4_000..=4_500).contains(&remaining),
        "the gateway's own deadline ends headroom_ms before the client's (remaining {remaining} ms)"
    );
    let mut headers = HashMap::from([("grpc-timeout".to_string(), "5S".to_string())]);
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        headers.get("grpc-timeout").map(String::as_str),
        Some("4500m")
    );
    assert_eq!(
        ctx.metadata
            .get("grpc_adjusted_deadline_ms")
            .map(String::as_str),
        Some("4500")
    );
}

#[tokio::test]
async fn headroom_floors_at_one_millisecond_and_leaves_injected_defaults_alone() {
    let plugin = deadline_plugin(json!({"headroom_ms": 500}));
    let mut ctx = create_grpc_context_with_timeout(Some("200m"));
    let mut headers = HashMap::from([("grpc-timeout".to_string(), "200m".to_string())]);
    assert_continue(prepared_before_proxy(&plugin, &mut ctx, &mut headers).await);
    assert_eq!(
        headers.get("grpc-timeout").map(String::as_str),
        Some("1m"),
        "a reservation larger than the client deadline leaves the minimum legal budget"
    );

    let plugin = deadline_plugin(json!({"default_deadline_ms": 3000, "headroom_ms": 500}));
    let mut ctx = create_grpc_context_with_timeout(None);
    let mut headers = HashMap::new();
    assert_continue(prepared_before_proxy(&plugin, &mut ctx, &mut headers).await);
    assert_eq!(
        headers.get("grpc-timeout").map(String::as_str),
        Some("3000m"),
        "an operator-injected default is the gateway's own budget, not a client deadline"
    );
}

#[test]
fn headroom_is_reserved_once_after_caps_in_either_instance_order() {
    let ceiling = deadline_plugin(json!({"max_deadline_ms": 5000}));
    let headroom = deadline_plugin(json!({"headroom_ms": 500}));
    let wider = deadline_plugin(json!({"headroom_ms": 200}));
    for plugins in [
        [
            Arc::clone(&ceiling),
            Arc::clone(&headroom),
            Arc::clone(&wider),
        ],
        [
            Arc::clone(&headroom),
            Arc::clone(&wider),
            Arc::clone(&ceiling),
        ],
        [
            Arc::clone(&wider),
            Arc::clone(&ceiling),
            Arc::clone(&headroom),
        ],
    ] {
        let mut ctx = create_grpc_context_with_timeout(Some("60S"));
        assert_continue(
            ferrum_edge::plugins::grpc_deadline::prepare_request_deadline(&plugins, &mut ctx),
        );
        assert_eq!(
            ctx.metadata
                .get("grpc_adjusted_deadline_ms")
                .map(String::as_str),
            Some("4500"),
            "the largest headroom is reserved exactly once, after the tightest cap"
        );
        let remaining = remaining_budget_ms(&ctx);
        assert!(
            (4_000..=4_500).contains(&remaining),
            "remaining {remaining} ms"
        );
    }
}

/// A backend response that yields its queued frames and then stalls forever,
/// recording whether the gateway released it. Stands in for a backend that
/// ignores the forwarded `grpc-timeout`.
struct StalledRpcBackendBody {
    frames: std::collections::VecDeque<http_body::Frame<bytes::Bytes>>,
    dropped: Arc<std::sync::atomic::AtomicBool>,
}

impl http_body::Body for StalledRpcBackendBody {
    type Data = bytes::Bytes;
    type Error = ferrum_edge::proxy::body::ProxyBodyError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        match self.frames.pop_front() {
            Some(frame) => std::task::Poll::Ready(Some(Ok(frame))),
            None => std::task::Poll::Pending,
        }
    }
}

impl Drop for StalledRpcBackendBody {
    fn drop(&mut self) {
        self.dropped
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A backend that produces DATA as fast as it is read, so the pump's bounded
/// channel fills while the client reads nothing.
struct FloodingRpcBackendBody {
    dropped: Arc<std::sync::atomic::AtomicBool>,
}

impl http_body::Body for FloodingRpcBackendBody {
    type Data = bytes::Bytes;
    type Error = ferrum_edge::proxy::body::ProxyBodyError;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Ready(Some(Ok(http_body::Frame::data(bytes::Bytes::from_static(
            b"\x00\x00\x00\x00\x01x",
        )))))
    }
}

impl Drop for FloodingRpcBackendBody {
    fn drop(&mut self) {
        self.dropped
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

fn grpc_status_of(frame: &http_body::Frame<bytes::Bytes>) -> Option<String> {
    frame
        .trailers_ref()?
        .get("grpc-status")?
        .to_str()
        .ok()
        .map(str::to_string)
}

#[tokio::test(start_paused = true)]
async fn rpc_deadline_releases_the_backend_while_the_client_polls_nothing() {
    use ferrum_edge::_test_support::{
        authorization_transport_close_grace, proxy_body_streaming_for_test,
        proxy_body_with_client_grpc_deadline_and_closer_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::AuthorizationConnectionCloser;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let dropped = Arc::new(AtomicBool::new(false));
    let closer = AuthorizationConnectionCloser::new();
    let backend = proxy_body_streaming_for_test(Box::pin(StalledRpcBackendBody {
        frames: std::collections::VecDeque::new(),
        dropped: Arc::clone(&dropped),
    }));
    // The client withholds HTTP/2 response credit, so hyper never polls the
    // client-visible body: nothing below polls it until the very end.
    let mut body = proxy_body_with_client_grpc_deadline_and_closer_for_test(
        backend,
        tokio::time::Instant::now() + Duration::from_secs(1),
        None,
        closer.clone(),
    );

    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(
        dropped.load(Ordering::SeqCst),
        "the backend stream must be released AT the RPC deadline by a gateway timer, not \
         whenever the client lets hyper poll the body again"
    );
    assert!(
        !closer.close_requested(),
        "the client still has its bounded grace to drain the DEADLINE_EXCEEDED terminal"
    );

    tokio::time::sleep(authorization_transport_close_grace() + Duration::from_secs(1)).await;
    assert!(
        closer.close_requested(),
        "a client that never drains the terminal must have its connection closed, or the \
         request, per-IP, admission, and load-balancer accounting held by the response body \
         outlive the RPC deadline at the client's discretion"
    );

    // A late drain still observes the protocol-correct terminal: no response
    // DATA was written, so it is DEADLINE_EXCEEDED trailers.
    let frame = body
        .frame()
        .await
        .expect("the elapsed deadline produces a terminal")
        .expect("the pre-DATA terminal is trailers, not an error");
    assert_eq!(grpc_status_of(&frame).as_deref(), Some("4"));
    assert!(body.frame().await.is_none(), "exactly one completion");
}

#[tokio::test(start_paused = true)]
async fn rpc_deadline_never_delivers_a_backend_frame_queued_behind_a_stalled_client() {
    use ferrum_edge::_test_support::{
        proxy_body_streaming_for_test, proxy_body_with_client_grpc_deadline_and_closer_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::AuthorizationConnectionCloser;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let dropped = Arc::new(AtomicBool::new(false));
    let backend = proxy_body_streaming_for_test(Box::pin(FloodingRpcBackendBody {
        dropped: Arc::clone(&dropped),
    }));
    let mut body = proxy_body_with_client_grpc_deadline_and_closer_for_test(
        backend,
        tokio::time::Instant::now() + Duration::from_secs(1),
        None,
        AuthorizationConnectionCloser::new(),
    );

    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        dropped.load(Ordering::SeqCst),
        "a full pump channel must not postpone releasing a backend that keeps producing"
    );
    let frame = body
        .frame()
        .await
        .expect("the elapsed deadline produces a terminal")
        .expect("nothing reached the client, so the terminal is trailers");
    assert_eq!(
        grpc_status_of(&frame).as_deref(),
        Some("4"),
        "the frame the pump queued before the deadline must not be delivered after it"
    );
    assert!(body.frame().await.is_none());
}

fn grpc_ok_trailers() -> http::HeaderMap {
    let mut trailers = http::HeaderMap::new();
    trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
    trailers
}

const GRPC_MESSAGE: &[u8] = b"\x00\x00\x00\x00\x01x";

/// A response whose backend trailers the pump read BEFORE the deadline keeps
/// them, and its connection, however late the parked client drains them.
async fn assert_trailers_read_before_the_deadline_survive_a_late_drain(
    install: impl FnOnce(
        ferrum_edge::proxy::ProxyBody,
        ferrum_edge::proxy::auth_lifetime::AuthorizationConnectionCloser,
    ) -> ferrum_edge::proxy::ProxyBody,
) {
    use ferrum_edge::_test_support::{
        authorization_transport_close_grace, proxy_body_streaming_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::AuthorizationConnectionCloser;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let dropped = Arc::new(AtomicBool::new(false));
    let closer = AuthorizationConnectionCloser::new();
    let backend = proxy_body_streaming_for_test(Box::pin(StalledRpcBackendBody {
        frames: std::collections::VecDeque::from([
            http_body::Frame::data(bytes::Bytes::from_static(GRPC_MESSAGE)),
            http_body::Frame::trailers(grpc_ok_trailers()),
        ]),
        dropped: Arc::clone(&dropped),
    }));
    let mut body = install(backend, closer.clone());

    let data = body.frame().await.expect("data frame").expect("data ok");
    assert_eq!(data.data_ref().map(|bytes| &bytes[..]), Some(GRPC_MESSAGE));
    // Barrier: the pump reads the backend trailers and, claiming them as the
    // upstream's own terminal, releases the finished backend — all before the
    // deadline, while the client reads nothing more.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        dropped.load(Ordering::SeqCst),
        "the pump must settle the backend's trailers as completion before the deadline"
    );

    // The client stays parked well past the deadline and the close grace.
    tokio::time::sleep(Duration::from_secs(5) + authorization_transport_close_grace() * 2).await;
    let terminal = body.frame().await.expect("trailers").expect("trailers ok");
    assert_eq!(
        grpc_status_of(&terminal).as_deref(),
        Some("0"),
        "a response that completed before its deadline must keep its own grpc-status"
    );
    assert!(body.frame().await.is_none());
    assert!(
        !closer.close_requested(),
        "a response that finished before its deadline must never cost the client its \
         connection"
    );
}

// The backend's frames are ready at construction, so since issue #6904 this
// takes the read-ahead path; `a_pumped_rpc_that_completes_before_its_deadline_
// keeps_its_trailers_and_connection` covers the same outcome inside the pump.
#[tokio::test(start_paused = true)]
async fn an_rpc_that_completes_before_its_deadline_keeps_its_trailers_and_its_connection() {
    assert_trailers_read_before_the_deadline_survive_a_late_drain(|backend, closer| {
        ferrum_edge::_test_support::proxy_body_with_client_grpc_deadline_and_closer_for_test(
            backend,
            tokio::time::Instant::now() + std::time::Duration::from_secs(2),
            None,
            closer,
        )
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn an_authorized_stream_that_completes_before_expiry_keeps_its_trailers() {
    use ferrum_edge::proxy::auth_lifetime::{
        StreamAuthDeadline, StreamAuthProtocolFamily, StreamAuthTermination,
        StreamAuthTerminationLatch,
    };
    assert_trailers_read_before_the_deadline_survive_a_late_drain(|backend, closer| {
        ferrum_edge::_test_support::proxy_body_with_authorization_deadline_and_closer_for_test(
            backend,
            StreamAuthDeadline {
                at: tokio::time::Instant::now() + std::time::Duration::from_secs(2),
                termination: StreamAuthTermination::CredentialExpired,
            },
            StreamAuthProtocolFamily::Grpc,
            Some(StreamAuthTerminationLatch::default()),
            closer,
        )
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn an_outer_authorization_pump_cannot_cancel_the_rpc_deadline_transport_close() {
    use ferrum_edge::_test_support::{
        authorization_transport_close_grace, proxy_body_streaming_for_test,
        proxy_body_with_authorization_deadline_and_closer_for_test,
        proxy_body_with_client_grpc_deadline_and_closer_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::{
        AuthorizationConnectionCloser, StreamAuthDeadline, StreamAuthProtocolFamily,
        StreamAuthTermination, StreamAuthTerminationLatch,
    };
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let dropped = Arc::new(AtomicBool::new(false));
    let closer = AuthorizationConnectionCloser::new();
    let backend = proxy_body_streaming_for_test(Box::pin(StalledRpcBackendBody {
        frames: std::collections::VecDeque::from([http_body::Frame::data(
            bytes::Bytes::from_static(GRPC_MESSAGE),
        )]),
        dropped: Arc::clone(&dropped),
    }));
    // Production stacking: the RPC deadline inside, the (much later)
    // authorization lifetime outside, one connection closer.
    let body = proxy_body_with_client_grpc_deadline_and_closer_for_test(
        backend,
        tokio::time::Instant::now() + Duration::from_secs(1),
        None,
        closer.clone(),
    );
    let mut body = proxy_body_with_authorization_deadline_and_closer_for_test(
        body,
        StreamAuthDeadline {
            at: tokio::time::Instant::now() + Duration::from_secs(3_600),
            termination: StreamAuthTermination::CredentialExpired,
        },
        StreamAuthProtocolFamily::Grpc,
        Some(StreamAuthTerminationLatch::default()),
        closer.clone(),
    );

    // hyper takes one DATA frame and then parks on a client that grants no
    // credit: nothing below polls the client-facing body again.
    let data = body.frame().await.expect("data frame").expect("data ok");
    assert_eq!(data.data_ref().map(|bytes| &bytes[..]), Some(GRPC_MESSAGE));

    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(
        dropped.load(Ordering::SeqCst),
        "the backend must be released at the RPC deadline"
    );
    assert!(!closer.close_requested());

    // The outer authorization pump has meanwhile consumed the RPC terminal as
    // its upstream's own completion. That must not cancel the RPC deadline's
    // close grace: the client still has not received the terminal.
    tokio::time::sleep(authorization_transport_close_grace() + Duration::from_secs(1)).await;
    assert!(
        closer.close_requested(),
        "the stalled client must have its connection closed after the RPC grace even when \
         an outer authorization pump consumed the terminal, or the response body's request, \
         per-IP, admission, and load-balancer accounting is held indefinitely"
    );
    drop(body);
}

/// A backend whose frames are all ready at once and which then fails, recording
/// whether the gateway released it.
struct FailingRpcBackendBody {
    frames: std::collections::VecDeque<http_body::Frame<bytes::Bytes>>,
    dropped: Arc<std::sync::atomic::AtomicBool>,
}

impl http_body::Body for FailingRpcBackendBody {
    type Data = bytes::Bytes;
    type Error = ferrum_edge::proxy::body::ProxyBodyError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        match self.frames.pop_front() {
            Some(frame) => std::task::Poll::Ready(Some(Ok(frame))),
            None => std::task::Poll::Ready(Some(Err("backend reset".into()))),
        }
    }
}

impl Drop for FailingRpcBackendBody {
    fn drop(&mut self) {
        self.dropped
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Counts the frames a flooding backend hands out.
struct CountingFloodRpcBackendBody {
    reads: Arc<std::sync::atomic::AtomicUsize>,
}

impl http_body::Body for CountingFloodRpcBackendBody {
    type Data = bytes::Bytes;
    type Error = ferrum_edge::proxy::body::ProxyBodyError;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::task::Poll::Ready(Some(Ok(http_body::Frame::data(bytes::Bytes::from_static(
            GRPC_MESSAGE,
        )))))
    }
}

#[tokio::test(start_paused = true)]
async fn a_settled_response_releases_the_backend_at_once_and_still_reaps_a_stalled_client() {
    use ferrum_edge::_test_support::{
        authorization_transport_close_grace, proxy_body_holds_client_grpc_deadline_guard_for_test,
        proxy_body_holds_client_grpc_deadline_pump_for_test, proxy_body_streaming_for_test,
        proxy_body_with_client_grpc_deadline_and_closer_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::AuthorizationConnectionCloser;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let dropped = Arc::new(AtomicBool::new(false));
    let closer = AuthorizationConnectionCloser::new();
    let backend = proxy_body_streaming_for_test(Box::pin(StalledRpcBackendBody {
        frames: std::collections::VecDeque::from([
            http_body::Frame::data(bytes::Bytes::from_static(GRPC_MESSAGE)),
            http_body::Frame::trailers(grpc_ok_trailers()),
        ]),
        dropped: Arc::clone(&dropped),
    }));
    let mut body = proxy_body_with_client_grpc_deadline_and_closer_for_test(
        backend,
        tokio::time::Instant::now() + Duration::from_secs(1),
        None,
        closer.clone(),
    );

    // Issue #6904: the DATA and trailers were ready with the response head, so
    // the backend is released at construction and no frame-relaying pump is
    // installed — only the close-only watchdog.
    assert!(
        dropped.load(Ordering::SeqCst),
        "a backend whose terminal is already read must be released at once"
    );
    assert!(!proxy_body_holds_client_grpc_deadline_pump_for_test(&body));
    assert!(proxy_body_holds_client_grpc_deadline_guard_for_test(&body));

    // The client withholds credit from the start, so hyper polls nothing. The
    // pump's outcome must hold: no close within the grace...
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(!closer.close_requested());
    // ...then the connection is closed, releasing the request, per-IP,
    // admission, and load-balancer accounting the response body holds.
    tokio::time::sleep(authorization_transport_close_grace() + Duration::from_secs(1)).await;
    assert!(
        closer.close_requested(),
        "a client that never drains a response settled from memory must be reaped exactly as \
         the pump reaps it"
    );
    // A late drain sees the deadline, not the response: none of it was taken
    // before the deadline.
    let frame = body
        .frame()
        .await
        .expect("the elapsed deadline produces a terminal")
        .expect("no DATA reached the client, so the terminal is trailers");
    assert_eq!(grpc_status_of(&frame).as_deref(), Some("4"));
    assert!(body.frame().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn a_settled_response_with_only_its_terminal_left_needs_no_watchdog() {
    use ferrum_edge::_test_support::{
        authorization_transport_close_grace, proxy_body_holds_client_grpc_deadline_guard_for_test,
        proxy_body_streaming_for_test, proxy_body_with_client_grpc_deadline_and_closer_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::AuthorizationConnectionCloser;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let dropped = Arc::new(AtomicBool::new(false));
    let closer = AuthorizationConnectionCloser::new();
    let backend = proxy_body_streaming_for_test(Box::pin(StalledRpcBackendBody {
        frames: std::collections::VecDeque::from([http_body::Frame::trailers(grpc_ok_trailers())]),
        dropped: Arc::clone(&dropped),
    }));
    let mut body = proxy_body_with_client_grpc_deadline_and_closer_for_test(
        backend,
        tokio::time::Instant::now() + Duration::from_secs(1),
        None,
        closer.clone(),
    );

    // Only the terminal remains, so the response claims its completion at
    // once, as the pump would on its first read, and needs no watchdog.
    assert!(dropped.load(Ordering::SeqCst));
    assert!(!proxy_body_holds_client_grpc_deadline_guard_for_test(&body));
    tokio::time::sleep(Duration::from_secs(2) + authorization_transport_close_grace() * 2).await;
    let terminal = body.frame().await.expect("trailers").expect("trailers ok");
    assert_eq!(grpc_status_of(&terminal).as_deref(), Some("0"));
    assert!(body.frame().await.is_none());
    assert!(!closer.close_requested());
}

/// A backend whose body ends at once with no frame and no trailers, but does
/// not advertise end of stream up front.
struct EmptyRpcBackendBody {
    dropped: Arc<std::sync::atomic::AtomicBool>,
}

impl http_body::Body for EmptyRpcBackendBody {
    type Data = bytes::Bytes;
    type Error = ferrum_edge::proxy::body::ProxyBodyError;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Ready(None)
    }
}

impl Drop for EmptyRpcBackendBody {
    fn drop(&mut self) {
        self.dropped
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[tokio::test(start_paused = true)]
async fn a_read_ahead_response_ends_its_stream_only_once_polled_to_the_end() {
    use ferrum_edge::_test_support::{
        proxy_body_holds_client_grpc_deadline_guard_for_test, proxy_body_streaming_for_test,
        proxy_body_with_client_grpc_deadline_and_closer_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::AuthorizationConnectionCloser;
    use http_body::Body;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let dropped = Arc::new(AtomicBool::new(false));
    let backend = proxy_body_streaming_for_test(Box::pin(EmptyRpcBackendBody {
        dropped: Arc::clone(&dropped),
    }));
    let mut body = proxy_body_with_client_grpc_deadline_and_closer_for_test(
        backend,
        tokio::time::Instant::now() + Duration::from_secs(1),
        None,
        AuthorizationConnectionCloser::new(),
    );

    assert!(dropped.load(Ordering::SeqCst));
    assert!(!proxy_body_holds_client_grpc_deadline_guard_for_test(&body));
    // Framing parity with the pump: a terminal that is only queued is not an
    // end of stream, or hyper would finish the response on its HEADERS frame
    // without polling, skipping any terminal an outer adapter adds at the end.
    assert!(
        !body.is_end_stream(),
        "a read-ahead terminal must be delivered before the stream reports its end"
    );
    assert!(body.frame().await.is_none());
    assert!(body.is_end_stream());
}

/// How [`SlowTerminalRpcBackendBody`] ends once its queued frames are read.
#[derive(Clone, Copy, Debug)]
enum SlowTerminal {
    Trailers,
    EndOfStream,
    Error,
}

/// A backend whose queued frames are ready at once but whose terminal is
/// produced only after `delay` of synchronous work inside the poll, so a
/// construction-time read-ahead crosses the RPC deadline before seeing it.
struct SlowTerminalRpcBackendBody {
    frames: std::collections::VecDeque<http_body::Frame<bytes::Bytes>>,
    terminal: Option<SlowTerminal>,
    delay: std::time::Duration,
    /// Set by the first poll: proves the construction-time read-ahead ran,
    /// which it does only when it starts before the deadline.
    entered: Arc<std::sync::atomic::AtomicBool>,
    dropped: Arc<std::sync::atomic::AtomicBool>,
}

impl http_body::Body for SlowTerminalRpcBackendBody {
    type Data = bytes::Bytes;
    type Error = ferrum_edge::proxy::body::ProxyBodyError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        self.entered
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(frame) = self.frames.pop_front() {
            return std::task::Poll::Ready(Some(Ok(frame)));
        }
        let Some(terminal) = self.terminal.take() else {
            return std::task::Poll::Ready(None);
        };
        std::thread::sleep(self.delay);
        std::task::Poll::Ready(match terminal {
            SlowTerminal::Trailers => Some(Ok(http_body::Frame::trailers(grpc_ok_trailers()))),
            SlowTerminal::EndOfStream => None,
            SlowTerminal::Error => Some(Err("backend reset".into())),
        })
    }
}

impl Drop for SlowTerminalRpcBackendBody {
    fn drop(&mut self) {
        self.dropped
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

// Real time on purpose: the deadline must pass DURING the synchronous
// read-ahead, which a paused clock cannot express.
#[tokio::test]
async fn a_terminal_read_ahead_after_the_deadline_is_settled_as_the_deadline() {
    use ferrum_edge::_test_support::{
        proxy_body_holds_client_grpc_deadline_guard_for_test, proxy_body_streaming_for_test,
        proxy_body_with_client_grpc_deadline_and_closer_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::AuthorizationConnectionCloser;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    for (terminal, with_data) in [
        (SlowTerminal::Trailers, true),
        (SlowTerminal::EndOfStream, true),
        (SlowTerminal::Error, true),
        (SlowTerminal::Trailers, false),
        (SlowTerminal::EndOfStream, false),
        (SlowTerminal::Error, false),
    ] {
        // The read-ahead must START before the deadline for this to test the
        // crossing. A loaded runner can deschedule the setup past a short
        // window, so verify entry and retry with a wider one.
        let mut margin = Duration::from_millis(100);
        loop {
            let entered = Arc::new(AtomicBool::new(false));
            let dropped = Arc::new(AtomicBool::new(false));
            let frames = if with_data {
                std::collections::VecDeque::from([http_body::Frame::data(
                    bytes::Bytes::from_static(GRPC_MESSAGE),
                )])
            } else {
                // Terminal only: the construction-time completion claim itself
                // is refused and settles the deadline.
                std::collections::VecDeque::new()
            };
            let backend = proxy_body_streaming_for_test(Box::pin(SlowTerminalRpcBackendBody {
                frames,
                terminal: Some(terminal),
                delay: margin * 3,
                entered: Arc::clone(&entered),
                dropped: Arc::clone(&dropped),
            }));
            let deadline = tokio::time::Instant::now() + margin;
            let mut body = proxy_body_with_client_grpc_deadline_and_closer_for_test(
                backend,
                deadline,
                None,
                AuthorizationConnectionCloser::new(),
            );
            if !entered.load(Ordering::SeqCst) {
                assert!(
                    margin < Duration::from_secs(5),
                    "{terminal:?}: the read-ahead never started before the deadline"
                );
                margin *= 2;
                continue;
            }
            assert!(
                tokio::time::Instant::now() >= deadline,
                "{terminal:?} (data: {with_data}): the terminal must be observed after the deadline"
            );
            assert!(
                dropped.load(Ordering::SeqCst),
                "{terminal:?}: the finished backend is released either way"
            );
            assert!(
                proxy_body_holds_client_grpc_deadline_guard_for_test(&body),
                "{terminal:?}: a terminal observed after the deadline is not a completion, so \
                 its expiry watchdog stays armed"
            );
            let frame = body
                .frame()
                .await
                .expect("the elapsed deadline produces a terminal")
                .expect("no DATA reached the client, so the terminal is trailers");
            assert_eq!(
                grpc_status_of(&frame).as_deref(),
                Some("4"),
                "{terminal:?}: a late terminal must be settled as DEADLINE_EXCEEDED"
            );
            assert!(body.frame().await.is_none());
            break;
        }
    }
}

/// A backend whose terminal is ready at once, with no frame before it, but
/// whose teardown is slow: its `Drop` crosses the RPC deadline.
struct SlowDropRpcBackendBody {
    terminal: Option<SlowTerminal>,
    drop_delay: std::time::Duration,
    entered: Arc<std::sync::atomic::AtomicBool>,
    /// When teardown BEGAN: the completion claim precedes it, so a start
    /// before the deadline proves the claim was on time.
    teardown_started: Arc<std::sync::Mutex<Option<tokio::time::Instant>>>,
    dropped: Arc<std::sync::atomic::AtomicBool>,
}

impl http_body::Body for SlowDropRpcBackendBody {
    type Data = bytes::Bytes;
    type Error = ferrum_edge::proxy::body::ProxyBodyError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        self.entered
            .store(true, std::sync::atomic::Ordering::SeqCst);
        std::task::Poll::Ready(match self.terminal.take() {
            Some(SlowTerminal::Trailers) => {
                Some(Ok(http_body::Frame::trailers(grpc_ok_trailers())))
            }
            Some(SlowTerminal::Error) => Some(Err("backend reset".into())),
            Some(SlowTerminal::EndOfStream) | None => None,
        })
    }
}

impl Drop for SlowDropRpcBackendBody {
    fn drop(&mut self) {
        *self.teardown_started.lock().expect("teardown lock") = Some(tokio::time::Instant::now());
        std::thread::sleep(self.drop_delay);
        self.dropped
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

// Real time on purpose: the deadline must pass DURING backend teardown.
#[tokio::test]
async fn slow_backend_teardown_cannot_turn_an_on_time_terminal_into_an_expiry() {
    use ferrum_edge::_test_support::{
        proxy_body_holds_client_grpc_deadline_guard_for_test, proxy_body_streaming_for_test,
        proxy_body_with_client_grpc_deadline_and_closer_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::AuthorizationConnectionCloser;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    for terminal in [
        SlowTerminal::Trailers,
        SlowTerminal::EndOfStream,
        SlowTerminal::Error,
    ] {
        let mut margin = Duration::from_millis(100);
        loop {
            let entered = Arc::new(AtomicBool::new(false));
            let teardown_started = Arc::new(std::sync::Mutex::new(None));
            let dropped = Arc::new(AtomicBool::new(false));
            let backend = proxy_body_streaming_for_test(Box::pin(SlowDropRpcBackendBody {
                terminal: Some(terminal),
                drop_delay: margin * 3,
                entered: Arc::clone(&entered),
                teardown_started: Arc::clone(&teardown_started),
                dropped: Arc::clone(&dropped),
            }));
            let deadline = tokio::time::Instant::now() + margin;
            let mut body = proxy_body_with_client_grpc_deadline_and_closer_for_test(
                backend,
                deadline,
                None,
                AuthorizationConnectionCloser::new(),
            );
            // The case needs the terminal read AND teardown begun before the
            // deadline (so the claim, which precedes teardown, was on time),
            // with teardown then crossing it. Retry a missed setup window; never
            // retry because a guard exists, which would hide the regression.
            let teardown_on_time = teardown_started
                .lock()
                .expect("teardown lock")
                .is_some_and(|started| started < deadline);
            if !entered.load(Ordering::SeqCst) || !teardown_on_time {
                assert!(
                    margin < Duration::from_secs(5),
                    "{terminal:?}: never reached backend teardown before the deadline"
                );
                margin *= 2;
                continue;
            }
            assert!(dropped.load(Ordering::SeqCst));
            assert!(
                tokio::time::Instant::now() >= deadline,
                "{terminal:?}: backend teardown must have crossed the deadline"
            );
            assert!(
                !proxy_body_holds_client_grpc_deadline_guard_for_test(&body),
                "{terminal:?}: the terminal was read on time, so completion is claimed before \
                 the backend is released and no watchdog is armed"
            );
            match terminal {
                SlowTerminal::Trailers => {
                    let frame = body.frame().await.expect("trailers").expect("trailers ok");
                    assert_eq!(grpc_status_of(&frame).as_deref(), Some("0"));
                    assert!(body.frame().await.is_none());
                }
                SlowTerminal::EndOfStream => assert!(body.frame().await.is_none()),
                SlowTerminal::Error => {
                    assert!(body.frame().await.expect("error terminal").is_err());
                }
            }
            break;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_settled_response_partly_drained_before_its_deadline_is_reset_and_reaped() {
    use ferrum_edge::_test_support::{
        authorization_transport_close_grace, proxy_body_streaming_for_test,
        proxy_body_with_client_grpc_deadline_and_closer_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::AuthorizationConnectionCloser;
    use http_body_util::BodyExt;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    let closer = AuthorizationConnectionCloser::new();
    let backend = proxy_body_streaming_for_test(Box::pin(StalledRpcBackendBody {
        frames: std::collections::VecDeque::from([
            http_body::Frame::data(bytes::Bytes::from_static(GRPC_MESSAGE)),
            http_body::Frame::data(bytes::Bytes::from_static(GRPC_MESSAGE)),
            http_body::Frame::trailers(grpc_ok_trailers()),
        ]),
        dropped: Arc::new(AtomicBool::new(false)),
    }));
    let mut body = proxy_body_with_client_grpc_deadline_and_closer_for_test(
        backend,
        tokio::time::Instant::now() + Duration::from_secs(1),
        None,
        closer.clone(),
    );

    // One DATA frame reaches the client; a frame before the terminal remains,
    // so completion is not yet due.
    body.frame().await.expect("data frame").expect("data ok");
    tokio::time::sleep(Duration::from_millis(1_500) + authorization_transport_close_grace()).await;
    assert!(
        closer.close_requested(),
        "a partly drained settled response is reaped like a partly drained pumped one"
    );
    assert!(
        body.frame().await.expect("terminal").is_err(),
        "after client-visible DATA the deadline terminal is a reset, never trailers"
    );
}

#[tokio::test(start_paused = true)]
async fn a_settled_eof_or_error_claimed_before_its_deadline_survives_a_late_drain() {
    use ferrum_edge::_test_support::{
        authorization_transport_close_grace, proxy_body_streaming_for_test,
        proxy_body_with_client_grpc_deadline_and_closer_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::AuthorizationConnectionCloser;
    use http_body_util::BodyExt;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    for terminal in [SlowTerminal::EndOfStream, SlowTerminal::Error] {
        let closer = AuthorizationConnectionCloser::new();
        let backend = proxy_body_streaming_for_test(Box::pin(SlowTerminalRpcBackendBody {
            frames: std::collections::VecDeque::from([http_body::Frame::data(
                bytes::Bytes::from_static(GRPC_MESSAGE),
            )]),
            terminal: Some(terminal),
            delay: Duration::ZERO,
            entered: Arc::new(AtomicBool::new(false)),
            dropped: Arc::new(AtomicBool::new(false)),
        }));
        let mut body = proxy_body_with_client_grpc_deadline_and_closer_for_test(
            backend,
            tokio::time::Instant::now() + Duration::from_secs(1),
            None,
            closer.clone(),
        );

        // Taking the last DATA frame before the deadline claims completion.
        body.frame().await.expect("data frame").expect("data ok");
        tokio::time::sleep(Duration::from_secs(2) + authorization_transport_close_grace() * 2)
            .await;
        match terminal {
            SlowTerminal::EndOfStream => assert!(body.frame().await.is_none()),
            _ => {
                let error = body
                    .frame()
                    .await
                    .expect("error terminal")
                    .expect_err("the backend's own error survives a late drain");
                assert_eq!(
                    error.to_string(),
                    "backend reset",
                    "the original error, not a deadline terminal"
                );
            }
        }
        assert!(
            !closer.close_requested(),
            "{terminal:?}: a completion claimed before the deadline keeps its connection"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_earlier_authorization_bound_still_cuts_a_settled_rpc_response() {
    use ferrum_edge::_test_support::{
        proxy_body_streaming_for_test, proxy_body_with_authorization_deadline_and_closer_for_test,
        proxy_body_with_client_grpc_deadline_and_closer_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::{
        AuthorizationConnectionCloser, StreamAuthDeadline, StreamAuthProtocolFamily,
        StreamAuthTermination, StreamAuthTerminationLatch,
    };
    use http_body_util::BodyExt;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    let closer = AuthorizationConnectionCloser::new();
    let backend = proxy_body_streaming_for_test(Box::pin(StalledRpcBackendBody {
        frames: std::collections::VecDeque::from([
            http_body::Frame::data(bytes::Bytes::from_static(GRPC_MESSAGE)),
            http_body::Frame::trailers(grpc_ok_trailers()),
        ]),
        dropped: Arc::new(AtomicBool::new(false)),
    }));
    // Production stacking: the RPC deadline inside (settled from memory), a
    // much earlier authorization lifetime outside.
    let body = proxy_body_with_client_grpc_deadline_and_closer_for_test(
        backend,
        tokio::time::Instant::now() + Duration::from_secs(60),
        None,
        closer.clone(),
    );
    let mut body = proxy_body_with_authorization_deadline_and_closer_for_test(
        body,
        StreamAuthDeadline {
            at: tokio::time::Instant::now() + Duration::from_secs(1),
            termination: StreamAuthTermination::CredentialExpired,
        },
        StreamAuthProtocolFamily::Grpc,
        Some(StreamAuthTerminationLatch::default()),
        closer.clone(),
    );

    // The client reads nothing before the authorization lifetime ends.
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let frame = body
        .frame()
        .await
        .expect("the elapsed authorization lifetime produces a terminal")
        .expect("no DATA reached the client, so the terminal is trailers");
    assert_eq!(
        grpc_status_of(&frame).as_deref(),
        Some("16"),
        "frames settled from memory must not outlive an earlier authorization bound"
    );
}

/// A backend that stays `Pending` until the test releases its frames and wakes
/// whoever polled it last — the pump, never the construction-time read-ahead.
struct GatedRpcBackendBody {
    gate: Arc<std::sync::Mutex<RpcGate>>,
    dropped: Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Default)]
struct RpcGate {
    frames: std::collections::VecDeque<http_body::Frame<bytes::Bytes>>,
    waker: Option<std::task::Waker>,
}

impl http_body::Body for GatedRpcBackendBody {
    type Data = bytes::Bytes;
    type Error = ferrum_edge::proxy::body::ProxyBodyError;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let mut gate = self.gate.lock().expect("gate lock");
        match gate.frames.pop_front() {
            Some(frame) => std::task::Poll::Ready(Some(Ok(frame))),
            None => {
                gate.waker = Some(cx.waker().clone());
                std::task::Poll::Pending
            }
        }
    }
}

impl Drop for GatedRpcBackendBody {
    fn drop(&mut self) {
        self.dropped
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[tokio::test(start_paused = true)]
async fn a_pumped_rpc_that_completes_before_its_deadline_keeps_its_trailers_and_connection() {
    use ferrum_edge::_test_support::{
        authorization_transport_close_grace, proxy_body_holds_client_grpc_deadline_pump_for_test,
        proxy_body_streaming_for_test, proxy_body_with_client_grpc_deadline_and_closer_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::AuthorizationConnectionCloser;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let dropped = Arc::new(AtomicBool::new(false));
    let gate = Arc::new(std::sync::Mutex::new(RpcGate::default()));
    let closer = AuthorizationConnectionCloser::new();
    let backend = proxy_body_streaming_for_test(Box::pin(GatedRpcBackendBody {
        gate: Arc::clone(&gate),
        dropped: Arc::clone(&dropped),
    }));
    let mut body = proxy_body_with_client_grpc_deadline_and_closer_for_test(
        backend,
        tokio::time::Instant::now() + Duration::from_secs(2),
        None,
        closer.clone(),
    );
    assert!(
        proxy_body_holds_client_grpc_deadline_pump_for_test(&body),
        "nothing was ready at construction, so the pump owns the response"
    );

    // Let the pump poll (and register its waker), then release the response.
    tokio::time::sleep(Duration::from_millis(10)).await;
    {
        let mut gate = gate.lock().expect("gate lock");
        gate.frames.extend([
            http_body::Frame::data(bytes::Bytes::from_static(GRPC_MESSAGE)),
            http_body::Frame::trailers(grpc_ok_trailers()),
        ]);
        gate.waker
            .take()
            .expect("the pump polled the backend")
            .wake();
    }

    let data = body.frame().await.expect("data frame").expect("data ok");
    assert_eq!(data.data_ref().map(|bytes| &bytes[..]), Some(GRPC_MESSAGE));
    // The pump reads the trailers before the deadline and releases the
    // backend, while the client reads nothing more.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(dropped.load(Ordering::SeqCst));

    tokio::time::sleep(Duration::from_secs(5) + authorization_transport_close_grace() * 2).await;
    let terminal = body.frame().await.expect("trailers").expect("trailers ok");
    assert_eq!(grpc_status_of(&terminal).as_deref(), Some("0"));
    assert!(body.frame().await.is_none());
    assert!(!closer.close_requested());
}

#[tokio::test(start_paused = true)]
async fn a_backend_error_read_ahead_is_delivered_after_the_frames_before_it() {
    use ferrum_edge::_test_support::{
        proxy_body_holds_client_grpc_deadline_pump_for_test, proxy_body_streaming_for_test,
        proxy_body_with_client_grpc_deadline_and_closer_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::AuthorizationConnectionCloser;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let dropped = Arc::new(AtomicBool::new(false));
    let backend = proxy_body_streaming_for_test(Box::pin(FailingRpcBackendBody {
        frames: std::collections::VecDeque::from([http_body::Frame::data(
            bytes::Bytes::from_static(GRPC_MESSAGE),
        )]),
        dropped: Arc::clone(&dropped),
    }));
    let mut body = proxy_body_with_client_grpc_deadline_and_closer_for_test(
        backend,
        tokio::time::Instant::now() + Duration::from_secs(1),
        None,
        AuthorizationConnectionCloser::new(),
    );

    assert!(dropped.load(Ordering::SeqCst));
    assert!(!proxy_body_holds_client_grpc_deadline_pump_for_test(&body));
    let data = body.frame().await.expect("data frame").expect("data ok");
    assert_eq!(data.data_ref().map(|bytes| &bytes[..]), Some(GRPC_MESSAGE));
    assert!(
        body.frame().await.expect("terminal").is_err(),
        "an upstream error stays an error: it must never become a clean end of stream"
    );
}

#[tokio::test(start_paused = true)]
async fn a_response_still_open_after_read_ahead_keeps_its_frames_and_its_pump() {
    use ferrum_edge::_test_support::{
        proxy_body_holds_client_grpc_deadline_pump_for_test, proxy_body_streaming_for_test,
        proxy_body_with_client_grpc_deadline_and_closer_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::AuthorizationConnectionCloser;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    const SECOND_MESSAGE: &[u8] = b"\x00\x00\x00\x00\x01y";
    let dropped = Arc::new(AtomicBool::new(false));
    let backend = proxy_body_streaming_for_test(Box::pin(StalledRpcBackendBody {
        frames: std::collections::VecDeque::from([
            http_body::Frame::data(bytes::Bytes::from_static(GRPC_MESSAGE)),
            http_body::Frame::data(bytes::Bytes::from_static(SECOND_MESSAGE)),
        ]),
        dropped: Arc::clone(&dropped),
    }));
    let mut body = proxy_body_with_client_grpc_deadline_and_closer_for_test(
        backend,
        tokio::time::Instant::now() + Duration::from_secs(1),
        None,
        AuthorizationConnectionCloser::new(),
    );

    assert!(
        proxy_body_holds_client_grpc_deadline_pump_for_test(&body),
        "a response still open after the read-ahead must keep the pump's guarantee"
    );
    assert!(!dropped.load(Ordering::SeqCst));
    for expected in [GRPC_MESSAGE, SECOND_MESSAGE] {
        let frame = body.frame().await.expect("data frame").expect("data ok");
        assert_eq!(
            frame.data_ref().map(|bytes| &bytes[..]),
            Some(expected),
            "frames read ahead are delivered first, in order"
        );
    }
    // The client now stops reading: the pump still releases the backend at
    // the deadline, and response DATA already went out, so the terminal is a
    // reset rather than status-4 trailers.
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(dropped.load(Ordering::SeqCst));
    assert!(body.frame().await.expect("terminal").is_err());
}

#[tokio::test(start_paused = true)]
async fn an_elapsed_deadline_is_never_bypassed_by_the_read_ahead() {
    use ferrum_edge::_test_support::{
        proxy_body_holds_client_grpc_deadline_pump_for_test, proxy_body_streaming_for_test,
        proxy_body_with_client_grpc_deadline_and_closer_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::AuthorizationConnectionCloser;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    let dropped = Arc::new(AtomicBool::new(false));
    let backend = proxy_body_streaming_for_test(Box::pin(StalledRpcBackendBody {
        frames: std::collections::VecDeque::from([
            http_body::Frame::data(bytes::Bytes::from_static(GRPC_MESSAGE)),
            http_body::Frame::trailers(grpc_ok_trailers()),
        ]),
        dropped: Arc::clone(&dropped),
    }));
    let mut body = proxy_body_with_client_grpc_deadline_and_closer_for_test(
        backend,
        tokio::time::Instant::now(),
        None,
        AuthorizationConnectionCloser::new(),
    );

    assert!(
        proxy_body_holds_client_grpc_deadline_pump_for_test(&body),
        "a deadline already elapsed at construction is settled by the pump, not read past"
    );
    let frame = body
        .frame()
        .await
        .expect("the elapsed deadline produces a terminal")
        .expect("no DATA reached the client, so the terminal is trailers");
    assert_eq!(
        grpc_status_of(&frame).as_deref(),
        Some("4"),
        "ready backend frames must not outrun an elapsed RPC deadline"
    );
    assert!(body.frame().await.is_none());
    // Let the pump task run its (already expired) deadline arm.
    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    assert!(dropped.load(Ordering::SeqCst));
}

#[tokio::test(start_paused = true)]
async fn the_read_ahead_is_bounded_for_a_backend_that_keeps_producing() {
    use ferrum_edge::_test_support::{
        proxy_body_holds_client_grpc_deadline_pump_for_test, proxy_body_streaming_for_test,
        proxy_body_with_client_grpc_deadline_and_closer_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::AuthorizationConnectionCloser;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let reads = Arc::new(AtomicUsize::new(0));
    let backend = proxy_body_streaming_for_test(Box::pin(CountingFloodRpcBackendBody {
        reads: Arc::clone(&reads),
    }));
    let body = proxy_body_with_client_grpc_deadline_and_closer_for_test(
        backend,
        tokio::time::Instant::now() + Duration::from_secs(1),
        None,
        AuthorizationConnectionCloser::new(),
    );

    // Read synchronously at construction, before the pump task can run.
    let read_ahead = reads.load(Ordering::SeqCst);
    assert!(
        (1..=16).contains(&read_ahead),
        "the construction-time read-ahead must stay bounded (read {read_ahead} frames)"
    );
    assert!(proxy_body_holds_client_grpc_deadline_pump_for_test(&body));
    drop(body);
}

#[tokio::test(start_paused = true)]
async fn an_upload_polled_after_its_rpc_deadline_ends_without_waiting() {
    let started = tokio::time::Instant::now();
    let first =
        ferrum_edge::_test_support::grpc_streaming_upload_first_item_under_rpc_deadline_for_test(
            Some(started),
        )
        .await;
    match first {
        Some(Err(message)) => assert!(
            message.contains("RPC deadline exceeded"),
            "unexpected upload terminal: {message}"
        ),
        other => panic!("an upload polled at its elapsed RPC deadline must end, got {other:?}"),
    }
    assert_eq!(
        started.elapsed(),
        std::time::Duration::ZERO,
        "the lazily armed upload deadline is still checked on every poll"
    );
}

#[tokio::test(start_paused = true)]
async fn rpc_deadline_resets_a_still_open_streaming_upload() {
    use std::time::Duration;

    let started = tokio::time::Instant::now();
    let first =
        ferrum_edge::_test_support::grpc_streaming_upload_first_item_under_rpc_deadline_for_test(
            Some(started + Duration::from_secs(1)),
        )
        .await;
    match first {
        Some(Err(message)) => assert!(
            message.contains("RPC deadline exceeded"),
            "unexpected upload terminal: {message}"
        ),
        other => panic!(
            "an upload still open at the RPC deadline must end in an error (hyper resets the \
             backend stream, ending both halves), got {other:?}"
        ),
    }
    assert!(started.elapsed() >= Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn a_streaming_upload_without_an_rpc_deadline_is_not_cut() {
    let outcome = tokio::time::timeout(
        std::time::Duration::from_secs(3_600),
        ferrum_edge::_test_support::grpc_streaming_upload_first_item_under_rpc_deadline_for_test(
            None,
        ),
    )
    .await;
    assert!(outcome.is_err(), "no deadline, no cut: {outcome:?}");
}

#[test]
fn a_composed_preflight_rejection_keeps_the_established_budget() {
    let default = deadline_plugin(json!({"default_deadline_ms": 5000}));
    let required = deadline_plugin(json!({"reject_no_deadline": true}));
    let mut ctx = create_grpc_context_with_timeout(Some("banana"));
    assert_reject(
        ferrum_edge::plugins::grpc_deadline::prepare_request_deadline(
            &[default, required],
            &mut ctx,
        ),
        Some(400),
    );
    assert_eq!(
        ctx.metadata.get("grpc_timeout_invalid").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ctx.metadata
            .get("grpc_adjusted_deadline_ms")
            .map(String::as_str),
        Some("5000"),
        "the rejection log must still carry the budget the earlier instance established"
    );
}

/// Drive the RPC pump's intermediate reader the way an outer authorization
/// pump does in production: it acknowledges the expiry on its own poll, while
/// the client-facing guard stays alive because the client never drained.
async fn rpc_close_after_an_intermediate_expiry_acknowledgement(drop_guard: bool) -> bool {
    use ferrum_edge::_test_support::{
        authorization_transport_close_grace, proxy_body_streaming_for_test,
        rpc_deadline_cancellable_body_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::AuthorizationConnectionCloser;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let dropped = Arc::new(AtomicBool::new(false));
    let closer = AuthorizationConnectionCloser::new();
    let backend = proxy_body_streaming_for_test(Box::pin(StalledRpcBackendBody {
        frames: std::collections::VecDeque::new(),
        dropped: Arc::clone(&dropped),
    }));
    let (mut reader, guard) = rpc_deadline_cancellable_body_for_test(
        backend,
        tokio::time::Instant::now() + Duration::from_secs(1),
        Arc::new(AtomicBool::new(false)),
        closer.clone(),
    );

    // The pump expires at 1 s, releases the backend, and starts its grace.
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(dropped.load(Ordering::SeqCst));

    // The intermediate reader polls now and settles the expiry itself.
    let terminal = reader
        .frame()
        .await
        .expect("the claimed expiry produces a terminal");
    assert!(terminal.is_err(), "an unwrapped reader ends in an error");
    drop(reader);
    if drop_guard {
        // hyper finished with the client-facing body: the client drained.
        drop(guard);
        tokio::time::sleep(authorization_transport_close_grace() + Duration::from_secs(1)).await;
        return closer.close_requested();
    }

    tokio::time::sleep(authorization_transport_close_grace() + Duration::from_secs(1)).await;
    let requested = closer.close_requested();
    drop(guard);
    requested
}

#[tokio::test(start_paused = true)]
async fn an_intermediate_expiry_acknowledgement_cannot_suppress_the_rpc_close() {
    assert!(
        rpc_close_after_an_intermediate_expiry_acknowledgement(false).await,
        "an intermediate reader settling the expiry (an outer authorization pump in \
         production) is not the client draining it: while the client-facing body is still \
         held, the RPC grace must close the stalled connection"
    );
}

#[tokio::test(start_paused = true)]
async fn dropping_the_client_facing_body_still_cancels_the_rpc_close() {
    assert!(
        !rpc_close_after_an_intermediate_expiry_acknowledgement(true).await,
        "hyper dropping the client-facing body proves settlement and must cancel the close"
    );
}

/// A backend body that fails on its first poll, as a backend `RST_STREAM`
/// surfaces through hyper.
fn backend_reset_response_body() -> ferrum_edge::proxy::ProxyBody {
    use bytes::Bytes;
    use ferrum_edge::_test_support::proxy_body_streaming_for_test;
    use ferrum_edge::proxy::body::ProxyBodyError;
    use futures_util::stream;
    use http_body::Frame;
    use http_body_util::StreamBody;

    let reset: ProxyBodyError = Box::new(std::io::Error::other("backend RST_STREAM(CANCEL)"));
    let inner = StreamBody::new(stream::iter(vec![Err::<Frame<Bytes>, _>(reset)]));
    proxy_body_streaming_for_test(Box::pin(inner))
}

/// Issue #6022: a backend failure that arrives after the client RPC deadline,
/// before the timer wheel has fired the deadline's sleep, is that deadline.
/// The gateway forwards only the remaining `grpc-timeout`, so a backend that
/// enforces it (grpc-java resets with `CANCEL`) can only win this race under
/// scheduler lag; it must not be reported, or charged, as a backend failure.
#[tokio::test]
async fn a_backend_failure_after_an_unfired_client_deadline_is_the_deadline() {
    use ferrum_edge::_test_support::proxy_body_with_client_grpc_deadline_for_test;
    use http_body_util::BodyExt;
    use std::time::Duration;

    let deadline = tokio::time::Instant::now() + Duration::from_millis(5);
    let mut body = proxy_body_with_client_grpc_deadline_for_test(
        backend_reset_response_body(),
        deadline,
        None,
    );
    // Block the runtime's only thread past the deadline without yielding, so
    // the time driver cannot turn: the sleep is registered on the first poll
    // below and is still unfired, which is the scheduler-lag window.
    std::thread::sleep(Duration::from_millis(30));

    let frame = body
        .frame()
        .await
        .expect("the deadline must produce a terminal")
        .expect("before response DATA the deadline terminal is native trailers");
    let trailers = frame
        .into_trailers()
        .expect("the client deadline ends the RPC with gRPC trailers");
    assert_eq!(
        trailers.get("grpc-status").map(|value| value.as_bytes()),
        Some(&b"4"[..]),
        "a backend failure at/after the client deadline must end as DEADLINE_EXCEEDED"
    );
}

/// The other half of the #6022 policy: a backend failure BEFORE the client
/// deadline is unexplained and must still surface as the backend's failure.
#[tokio::test]
async fn a_backend_failure_before_the_client_deadline_stays_a_backend_failure() {
    use ferrum_edge::_test_support::proxy_body_with_client_grpc_deadline_for_test;
    use http_body_util::BodyExt;
    use std::time::Duration;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let mut body = proxy_body_with_client_grpc_deadline_for_test(
        backend_reset_response_body(),
        deadline,
        None,
    );

    let error = body
        .frame()
        .await
        .expect("the backend failure must surface")
        .expect_err("a failure before the deadline is not the deadline terminal");
    assert!(
        error.to_string().contains("backend RST_STREAM(CANCEL)"),
        "the backend's own failure must reach accounting unchanged, got: {error}"
    );
}

#[test]
fn the_client_deadline_owns_only_failures_at_or_after_it() {
    use ferrum_edge::_test_support::client_deadline_owns_failure_for_test as owns;
    use std::time::Duration;

    let deadline = tokio::time::Instant::now();
    let before = deadline
        .checked_sub(Duration::from_millis(1))
        .expect("one millisecond before now is representable");
    let after = deadline + Duration::from_millis(1);

    assert!(
        !owns(None, after),
        "no client deadline never claims a failure"
    );
    assert!(
        !owns(Some(deadline), before),
        "a failure before the deadline is the backend's"
    );
    assert!(
        owns(Some(deadline), deadline),
        "a failure at the deadline is the deadline"
    );
    assert!(
        owns(Some(deadline), after),
        "a failure after the deadline is the deadline"
    );
}

/// Slice the body of the function whose signature starts at `signature`.
fn source_fn_body<'a>(src: &'a str, signature: &str) -> &'a str {
    let start = src
        .find(signature)
        .unwrap_or_else(|| panic!("{signature} not found"));
    let tail = &src[start..];
    &tail[..tail.find("\n}\n").expect("end of function body")]
}

/// The text between `from` and the next `until` after it, so a check cannot be
/// satisfied by an unrelated later occurrence in the same function.
fn bounded<'a>(body: &'a str, from: &str, until: &str) -> &'a str {
    let start = body
        .find(from)
        .unwrap_or_else(|| panic!("{from:?} not found"));
    let tail = &body[start..];
    let end = tail[from.len()..]
        .find(until)
        .map_or(tail.len(), |offset| from.len() + offset);
    &tail[..end]
}

/// Every gRPC dispatch path applies the #6022 cutoff: a backend failure
/// observed at/after the client deadline is that deadline. Structural: the unit
/// harness cannot stall the timer wheel inside a live dispatch.
#[test]
fn every_grpc_response_phase_lets_the_client_deadline_own_late_failures() {
    let grpc = include_str!("../../../src/proxy/grpc_proxy.rs");
    let proxy = include_str!("../../../src/proxy/mod.rs");
    let h3 = include_str!("../../../src/http3/server.rs");

    // Native buffered gRPC settles a late failure exactly as its shared
    // `timeout_at` arm: the client's DEADLINE_EXCEEDED, or an earlier operator
    // read bound's BackendTimeout (#6976).
    let buffered = source_fn_body(grpc, "pub(crate) async fn proxy_grpc_request_core(");
    let header = bounded(
        buffered,
        "if client_deadline_owns_failure(response_deadline_at, tokio::time::Instant::now()) {",
        "error!(",
    );
    assert!(
        header.contains("GrpcDeadlinePhase::ResponseHeaders")
            && header.contains("if response_deadline_is_client")
            && header.contains("\"Read timeout after {}ms (end-to-end)\""),
        "a late header-wait failure must settle as its shared response deadline"
    );
    let body = bounded(
        buffered,
        "client_deadline_owns_failure(\n                        response_deadline_at,",
        "warn_sampled!(",
    );
    assert!(
        body.contains("GrpcDeadlinePhase::ResponseBody")
            && body.contains("if response_deadline_is_client")
            && body.contains("\"Body read timeout after {}ms (end-to-end)\""),
        "a late body-collection failure must settle as its shared response deadline"
    );
    let body_check = buffered
        .find("client_deadline_owns_failure(\n                        response_deadline_at,")
        .expect("body-collection deadline check");
    let body_error_log = buffered
        .find("gRPC: error reading backend response frame")
        .expect("body collection error arm");
    assert!(
        body_check < body_error_log,
        "the deadline check must precede the backend failure in the body error arm"
    );

    let streaming = source_fn_body(grpc, "async fn proxy_grpc_streaming_dispatch(");
    assert!(
        streaming.contains(
            "client_deadline_owns_failure(grpc_deadline_at, tokio::time::Instant::now())"
        ),
        "the streaming header wait must keep the same rule"
    );

    // Every buffered collect (reqwest, direct H1/H2, sidecar mTLS, HBONE, Unix,
    // H3 drain) is bounded through one wrapper, which settles a late FAILED
    // collect as its composed bound and keeps a completed one.
    let wrapper = source_fn_body(
        proxy,
        "pub(crate) async fn collect_response_under_authorization<F>(",
    );
    let late = bounded(
        wrapper,
        "if output.is_failure()",
        "Ok(output) => Ok(output),",
    );
    assert!(
        late.contains("tokio::time::Instant::now() >= at") && late.contains("Err(settle())"),
        "a collect failure at/after the composed bound must settle as that bound"
    );
    assert!(
        proxy.contains("impl<T, E> CollectOutcome for Result<T, E> {")
            && proxy.contains("impl CollectOutcome for retry::BackendResponse {"),
        "both collect outcome shapes must report failure to the cutoff"
    );

    let h1_claim = bounded(
        proxy,
        "// #6976).\n                if handoff_bound\n                    .at",
        "let never_sent = try_err.take_message().is_some();",
    );
    assert!(
        h1_claim.contains("direct_h1_handoff_bound_expired("),
        "a late direct-H1 send failure must settle as its handoff bound, whatever its source"
    );

    // Direct H2, sidecar mTLS / Unix H2, HBONE H1 and Unix H1 route a late
    // send failure into their own timer arm, whichever source owns the bound
    // (#6976).
    let direct = source_fn_body(proxy, "async fn proxy_to_backend_http2(");
    let direct_late = bounded(direct, "let bounded = match bounded {", "match bounded {");
    assert!(
        direct_late.contains("Ok(Ok(Err(ref err)))")
            && direct_late.contains("tokio::time::Instant::now() >= deadline")
            && direct_late.contains("body_size_exceeded")
            && direct_late.contains("Http2BodyWriteTimeout::expired")
            && direct_late.contains("hyper_send_error_ended_by_gateway_upload(")
            && direct_late.contains("Ok(Err(()))"),
        "a late direct-H2 send failure must take the timer arm after the gateway terminals"
    );
    let sidecar = source_fn_body(proxy, "async fn proxy_to_backend_mesh_mtls_after_ready(");
    let sidecar_late = bounded(sidecar, "let bounded = match bounded {", "match bounded {");
    assert!(
        sidecar_late.contains("tokio::time::Instant::now() >= deadline")
            && sidecar_late.contains("Http2BodyWriteTimeout::expired")
            && sidecar_late.contains("hyper_send_error_ended_by_gateway_upload(")
            && sidecar_late.contains("Ok(Err(()))"),
        "a late sidecar-mTLS transport failure must take the timer arm, gateway terminals excluded"
    );
    for signature in [
        "async fn proxy_to_backend_hbone_after_ready(",
        "#[cfg(unix)]\nasync fn proxy_to_backend_unix(",
    ] {
        let h1 = source_fn_body(proxy, signature);
        let late = bounded(h1, "let bounded = match bounded {", "match bounded {");
        assert!(
            late.contains("Ok(Ok((Err(try_err), _)))")
                && late.contains("tokio::time::Instant::now() >= send_deadline")
                && late.contains("hyper_send_error_ended_by_gateway_upload(")
                && late.contains("Ok(Err(()))"),
            "{signature}: a late transport failure must take the timer arm, gateway uploads excluded"
        );
    }

    // Both reqwest header waits settle every timeout-shaped outcome and late
    // failure through one owner rule (#6976), checked in the #6976 test below.

    let relay = source_fn_body(h3, "async fn dispatch_grpc_native_h3(");
    assert_eq!(
        relay.matches("settle_client_grpc_deadline!();").count(),
        3,
        "the native H3 relay's deadline arm and late body and trailer errors must share one \
         terminal"
    );
    let late_body = bounded(
        relay,
        "} else if grpc_deadline_active\n",
        "mark_h3_unsupported",
    );
    assert!(
        late_body.contains("expired_authorization().is_none()")
            && late_body.contains("settle_client_grpc_deadline!();"),
        "a late H3 body failure must settle as the client deadline before any capability \
         downgrade, and only when the authorization lifetime did not win"
    );
    let late_trailers = bounded(
        relay,
        "Err(_)\n                    if grpc_deadline_active",
        "mark_h3_unsupported",
    );
    assert!(
        late_trailers.contains("settle_client_grpc_deadline!();"),
        "a late H3 trailer failure must settle as the client deadline before any capability \
         downgrade"
    );
}

/// Issue #6022, buffered collects: a collect that FAILS after the client
/// deadline, while the bound's sleep is still unfired, is settled as that
/// deadline. The collect blocks the runtime's only thread past the deadline, so
/// the time driver cannot turn before the failure is observed.
#[tokio::test]
async fn a_buffered_collect_failing_after_an_unfired_client_deadline_is_the_deadline() {
    use ferrum_edge::_test_support::{
        ResponseCollectBoundForTest, fallible_collect_response_under_authorization_for_test,
    };
    use std::time::Duration;

    let deadline = tokio::time::Instant::now() + Duration::from_millis(5);
    let outcome = fallible_collect_response_under_authorization_for_test(
        async {
            std::thread::sleep(Duration::from_millis(30));
            Err(())
        },
        Some(deadline),
        None,
    )
    .await;
    assert_eq!(outcome, ResponseCollectBoundForTest::RpcDeadline);
}

/// The cutoff keeps a collect that COMPLETED, however late it is observed, and
/// keeps a failure observed before the deadline as the backend's.
#[tokio::test]
async fn a_buffered_collect_keeps_late_success_and_early_failure() {
    use ferrum_edge::_test_support::{
        ResponseCollectBoundForTest, fallible_collect_response_under_authorization_for_test,
    };
    use std::time::Duration;

    let deadline = tokio::time::Instant::now() + Duration::from_millis(5);
    let late_success = fallible_collect_response_under_authorization_for_test(
        async {
            std::thread::sleep(Duration::from_millis(30));
            Ok(())
        },
        Some(deadline),
        None,
    )
    .await;
    assert_eq!(late_success, ResponseCollectBoundForTest::Completed);

    let early_failure = fallible_collect_response_under_authorization_for_test(
        async { Err(()) },
        Some(tokio::time::Instant::now() + Duration::from_secs(60)),
        None,
    )
    .await;
    assert_eq!(
        early_failure,
        ResponseCollectBoundForTest::Completed,
        "a failure before the deadline reaches the caller as the collect's own error"
    );
}

/// Issue #6976: when a dispatch bound (client RPC deadline / authorization)
/// and a response-header bound race one wait, the earlier one owns the outcome
/// once it has elapsed, the response-header bound winning an exact tie as the
/// direct HTTP/1.1 composer attributes it.
#[test]
fn the_earlier_elapsed_bound_owns_a_racing_outcome() {
    use ferrum_edge::_test_support::elapsed_owning_bound_for_test as owner;
    use std::time::Duration;

    let now = tokio::time::Instant::now();
    let earlier = now
        .checked_sub(Duration::from_millis(20))
        .expect("representable");
    let later = now
        .checked_sub(Duration::from_millis(10))
        .expect("representable");
    let future = now + Duration::from_secs(1);
    const DISPATCH: Option<bool> = Some(true);
    const HEADER: Option<bool> = Some(false);

    assert_eq!(owner(Some(earlier), Some(later), now), DISPATCH);
    assert_eq!(owner(Some(later), Some(earlier), now), HEADER);
    assert_eq!(
        owner(Some(earlier), Some(earlier), now),
        HEADER,
        "an exact tie goes to the response-header bound"
    );
    assert_eq!(owner(Some(earlier), None, now), DISPATCH);
    assert_eq!(owner(None, Some(earlier), now), HEADER);
    assert_eq!(owner(Some(future), Some(future), now), None);
    assert_eq!(
        owner(Some(future), Some(earlier), now),
        HEADER,
        "an elapsed header bound earlier than a live dispatch bound owns it"
    );
    assert_eq!(
        owner(Some(earlier), Some(future), now),
        DISPATCH,
        "an elapsed dispatch bound earlier than a live header bound owns it"
    );
    assert_eq!(owner(None, None, now), None);
}

/// Issue #6976 structural coverage: the native-H3 header wait, both H3 plain
/// bridge branches and both reqwest header waits settle late outcomes by the
/// captured owner. The unit harness cannot stall the timer wheel inside a live
/// dispatch.
#[test]
fn the_remaining_dispatch_paths_settle_late_outcomes_by_the_captured_owner() {
    let server = include_str!("../../../src/http3/server.rs");
    let bridge = include_str!("../../../src/http3/cross_protocol.rs");
    let proxy = include_str!("../../../src/proxy/mod.rs");

    let relay = source_fn_body(server, "async fn dispatch_grpc_native_h3(");
    let head = bounded(
        relay,
        "head = crate::http3::client::recv_h3_backend_response_head(&mut backend_recv) => {",
        "peer_stop_sending = response_stopped",
    );
    assert!(
        head.contains("head.is_err()") && head.contains("tokio::time::Instant::now() >= at"),
        "a late native-H3 head failure must be detected against the composed bound"
    );
    let settle = bounded(
        relay,
        "Ok(None) | Err(()) => match dispatch_bound.expired_authorization() {",
        "let h3_resp = match head_result",
    );
    assert!(
        settle.contains("classify_h3_grpc_header_wait_expiry(&upload)"),
        "a late native-H3 head failure must settle exactly as the timer arm"
    );

    let streamed_send = bounded(
        bridge,
        "if result.is_err() && write_timed_out.load(Ordering::Acquire) {",
        "break Some(result);",
    );
    assert!(
        streamed_send.contains("crate::proxy::elapsed_owning_bound(")
            && streamed_send.contains("Some(crate::proxy::OwningBound::Dispatch) =>")
            && streamed_send.contains("Some(crate::proxy::OwningBound::ResponseHeader) =>")
            && streamed_send.contains("!oversized.load(Ordering::Relaxed)"),
        "a late streamed-bridge send failure must settle as its owning bound"
    );
    assert!(
        !streamed_send.contains("halt_reader_after_loop = true;"),
        "the send arm already halted the reader; a second halt would poll it after completion"
    );
    let send_arm = bounded(
        bridge,
        "result = &mut send_future => {\n",
        "if reader_peer_reset.load(Ordering::Acquire) {",
    );
    assert!(
        send_arm.contains("let observed_at = tokio::time::Instant::now();")
            && send_arm.contains(".is_ok()\n                                        {\n                                            reader_done = true;"),
        "the send arm must capture its observation instant and record a halted reader"
    );
    assert!(
        streamed_send.contains("observed_at,"),
        "the late-failure owner must use the instant send() was observed"
    );
    assert!(
        bridge.contains("route.attempt_budget_owns("),
        "the prebuffered attempt budget must be attributed from captured instants"
    );
    let streamed_timer = bounded(
        bridge,
        "_ = &mut upload_deadline, if upload_deadline_active => {",
        "upload_auth_expired = plain_write_bound.expired_authorization();",
    );
    assert!(
        streamed_timer.contains("== Some(crate::proxy::OwningBound::ResponseHeader)")
            && streamed_timer.contains("header_wait_expired = true;"),
        "a strictly earlier header bound must keep its terminal on a late wake"
    );
    let prebuffered = bounded(
        bridge,
        "let late_owner = match &header_bound {",
        "match header_bound {",
    );
    assert!(
        prebuffered.contains("Ok(Ok(H3BackendOrPeer::Ready(Err(_))))")
            && prebuffered.contains("Ok(Ok(H3BackendOrPeer::Deadline))")
            && prebuffered.contains("crate::proxy::elapsed_owning_bound("),
        "the prebuffered bridge must attribute the outer timer and late failures by owner"
    );

    for signature in [
        "async fn proxy_to_backend(",
        "pub(crate) async fn proxy_to_backend_retry(",
    ] {
        let reqwest = source_fn_body(proxy, signature);
        let wait = bounded(reqwest, "let header_wait = match bounded {", "Err(()) => {");
        assert!(
            wait.contains("settle_reqwest_header_wait("),
            "{signature}: every timeout-shaped outcome and late failure must settle by owner"
        );
        assert!(
            !reqwest.contains("reqwest_send_failure_is_client_deadline("),
            "{signature}: the owner rule replaces the client-only late-failure check"
        );
    }
    let settle = source_fn_body(proxy, "fn settle_reqwest_header_wait(");
    assert!(
        settle.contains("Ok(Ok(Err(error))) => !gateway_owned(error),")
            && settle.contains("Ok(Err(())) | Err(()) => true,"),
        "inner and outer expiries and non-gateway late failures must all settle by owner"
    );

    let pool = include_str!("../../../src/http3/client.rs");
    let write = source_fn_body(
        pool,
        "async fn await_h3_write_under_authorization<F, T, E>(",
    );
    assert!(
        write.contains("Ok(Err(error)) if bound.elapsed().is_none() => Err(error),")
            && write.contains("Ok(Err(_)) | Err(_)"),
        "an H3 write failure completing after its bound must settle as that bound"
    );
    let dispatch = source_fn_body(pool, "pub(crate) async fn await_h3_dispatch<F, T>(");
    assert!(
        dispatch
            .contains("Ok(Err(error)) if error.lifetime_expired() || bound.elapsed().is_none()")
            && dispatch.contains("Ok(Err(_)) | Err(_)"),
        "an H3 dispatch failure completing after its bound must settle as that bound"
    );
}
