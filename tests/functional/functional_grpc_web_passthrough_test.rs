//! gRPC-Web over the HTTP/1.1 and HTTP/2 frontends (issue #5758).
//!
//! A route WITHOUT the `grpc_web` plugin passes gRPC-Web through to a backend
//! that already answers in gRPC-Web. The client must receive the backend's body
//! byte for byte — its own trailer frame and no second, synthesized one — and
//! the transaction log must carry the status from that frame. A route WITH the
//! plugin translates a native gRPC backend and still emits exactly one trailer
//! frame whose status the log also reports.
//!
//! Run with: `cargo build --bin ferrum-edge && cargo test --test
//! functional_tests functional_grpc_web_passthrough -- --ignored --nocapture`.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use serde_json::{Value, json};

use crate::scaffolding::backends::{H2Step, MatchHeaders, ScriptedH2Backend};
use crate::scaffolding::harness::GatewayHarness;
use crate::scaffolding::ports::reserve_port;
use crate::scaffolding::to_file_mode_yaml;

fn frame(flag: u8, payload: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(payload.len() + 5);
    framed.push(flag);
    framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    framed.extend_from_slice(payload);
    framed
}

/// The complete gRPC-Web body a pass-through backend writes itself.
fn passthrough_binary_body() -> Vec<u8> {
    let mut body = frame(0x00, b"pong");
    body.extend_from_slice(&frame(0x80, b"grpc-status: 7\r\ngrpc-message: denied\r\n"));
    body
}

/// gRPC-Web text as a backend flushes it: each segment independently padded.
fn passthrough_text_body() -> Vec<u8> {
    let mut body = BASE64.encode(frame(0x00, b"pong")).into_bytes();
    let trailer = BASE64.encode(frame(0x80, b"grpc-status: 12\r\n"));
    body.extend_from_slice(trailer.as_bytes());
    body
}

fn trailer_frames(body: &[u8]) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    let mut rest = body;
    while rest.len() >= 5 {
        let len = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]) as usize;
        assert!(
            rest.len() >= 5 + len,
            "truncated gRPC-Web frame in {body:?}"
        );
        if rest[0] == 0x80 {
            frames.push(rest[5..5 + len].to_vec());
        }
        rest = &rest[5 + len..];
    }
    assert!(rest.is_empty(), "trailing partial frame in {body:?}");
    frames
}

async fn spawn_h2c_backend(content_type: &'static str, body: Vec<u8>) -> (ScriptedH2Backend, u16) {
    let reservation = reserve_port().await.expect("reserve backend port");
    let port = reservation.port;
    let backend = ScriptedH2Backend::builder_plain(reservation.into_listener())
        .repeat_script(true)
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::DrainRequestBody)
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", content_type.into()),
        ]))
        .step(H2Step::RespondData {
            data: Bytes::from(body),
            end_stream: true,
        })
        .spawn()
        .expect("spawn h2c backend");
    (backend, port)
}

/// A pass-through backend that writes `body` as several DATA frames split at
/// `cuts`, pausing between them so the gateway reads each one separately.
async fn spawn_split_h2c_backend(
    content_type: &'static str,
    body: &[u8],
    cuts: &[usize],
) -> (ScriptedH2Backend, u16) {
    let mut data_steps = Vec::new();
    let mut start = 0;
    for &cut in cuts {
        data_steps.push(H2Step::RespondData {
            data: Bytes::copy_from_slice(&body[start..cut]),
            end_stream: false,
        });
        data_steps.push(H2Step::Sleep(Duration::from_millis(20)));
        start = cut;
    }
    data_steps.push(H2Step::RespondData {
        data: Bytes::copy_from_slice(&body[start..]),
        end_stream: true,
    });
    let reservation = reserve_port().await.expect("reserve backend port");
    let port = reservation.port;
    let backend = ScriptedH2Backend::builder_plain(reservation.into_listener())
        .repeat_script(true)
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::DrainRequestBody)
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", content_type.into()),
        ]))
        .steps(data_steps)
        .spawn()
        .expect("spawn split h2c backend");
    (backend, port)
}

async fn spawn_native_grpc_backend() -> (ScriptedH2Backend, u16) {
    let reservation = reserve_port().await.expect("reserve backend port");
    let port = reservation.port;
    let backend = ScriptedH2Backend::builder_plain(reservation.into_listener())
        .repeat_script(true)
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::DrainRequestBody)
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "application/grpc".into()),
        ]))
        .step(H2Step::RespondData {
            data: Bytes::from(frame(0x00, b"pong")),
            end_stream: false,
        })
        .step(H2Step::RespondTrailers(vec![
            ("grpc-status", "5".into()),
            ("grpc-message", "missing".into()),
        ]))
        .spawn()
        .expect("spawn native gRPC backend");
    (backend, port)
}

fn route(id: &str, backend_port: u16, plugins: Value) -> Value {
    json!({
        "id": id,
        "listen_path": format!("/{id}"),
        "backend_scheme": "http",
        "backend_host": "127.0.0.1",
        "backend_port": backend_port,
        "strip_listen_path": true,
        "backend_connect_timeout_ms": 2000,
        "backend_read_timeout_ms": 5000,
        "backend_write_timeout_ms": 5000,
        "plugins": plugins,
    })
}

/// The same route with `response_body_mode: buffer`, which sends pass-through
/// gRPC-Web through the native gRPC BUFFERED branch.
fn buffered_route(id: &str, backend_port: u16) -> Value {
    let mut buffered = route(id, backend_port, json!([]));
    buffered["response_body_mode"] = json!("buffer");
    buffered
}

fn logged_metadata(logs: &str, proxy_id: &str, key: &str) -> Vec<Value> {
    logs.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|entry| entry["proxy_id"] == proxy_id)
        .map(|entry| entry["metadata"][key].clone())
        .collect()
}

fn logged_grpc_status(logs: &str, proxy_id: &str) -> Vec<Value> {
    logs.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|entry| entry["proxy_id"] == proxy_id)
        .map(|entry| entry["grpc_status"].clone())
        .collect()
}

async fn post_grpc_web(
    client: &reqwest::Client,
    url: &str,
    content_type: &str,
    body: Vec<u8>,
) -> (reqwest::Version, reqwest::header::HeaderMap, Vec<u8>) {
    post_grpc_web_with_headers(client, url, content_type, body, &[]).await
}

async fn post_grpc_web_with_headers(
    client: &reqwest::Client,
    url: &str,
    content_type: &str,
    body: Vec<u8>,
    extra_headers: &[(&str, &str)],
) -> (reqwest::Version, reqwest::header::HeaderMap, Vec<u8>) {
    let mut request = client
        .post(url)
        .header("content-type", content_type)
        .header("x-grpc-web", "1");
    for (name, value) in extra_headers {
        request = request.header(*name, *value);
    }
    let response = request.body(body).send().await.expect("gRPC-Web request");
    assert_eq!(response.status(), reqwest::StatusCode::OK, "url={url}");
    let version = response.version();
    let headers = response.headers().clone();
    let body = response.bytes().await.expect("gRPC-Web body").to_vec();
    (version, headers, body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_web_passthrough_and_translation_on_h1_and_h2_frontends() {
    let (_binary_backend, binary_port) =
        spawn_h2c_backend("application/grpc-web+proto", passthrough_binary_body()).await;
    let (_text_backend, text_port) =
        spawn_h2c_backend("application/grpc-web-text+proto", passthrough_text_body()).await;
    let (_native_backend, native_port) = spawn_native_grpc_backend().await;

    let translated = |id: &str| json!([{"plugin_config_id": format!("{id}-grpc-web")}]);
    let translator = |proxy_id: &str| {
        json!({
            "id": format!("{proxy_id}-grpc-web"),
            "plugin_name": "grpc_web",
            "config": {},
            "scope": "proxy",
            "proxy_id": proxy_id,
            "enabled": true,
        })
    };
    let config = json!({
        "version": "1",
        "proxies": [
            route("bin-h1", binary_port, json!([])),
            route("bin-h2", binary_port, json!([])),
            route("text-h1", text_port, json!([])),
            route("text-h2", text_port, json!([])),
            route("translated-h1", native_port, translated("translated-h1")),
            route("translated-h2", native_port, translated("translated-h2")),
        ],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [
            {
                "id": "access-log",
                "plugin_name": "stdout_logging",
                "config": {},
                "scope": "global",
                "enabled": true,
            },
            translator("translated-h1"),
            translator("translated-h2"),
        ],
    });
    let harness = GatewayHarness::builder()
        .file_config(to_file_mode_yaml(&config))
        .log_level("info")
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");
    let base = harness.proxy_base_url().to_string();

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
    let request = frame(0x00, b"ping");

    for (client, version, suffix) in [
        (&h1, reqwest::Version::HTTP_11, "h1"),
        (&h2, reqwest::Version::HTTP_2, "h2"),
    ] {
        // Binary pass-through: the backend's bytes, its trailer frame included,
        // reach the client unchanged and nothing is appended.
        let (got_version, headers, body) = post_grpc_web(
            client,
            &format!("{base}/bin-{suffix}/echo.Echo/Unary"),
            "application/grpc-web+proto",
            request.clone(),
        )
        .await;
        assert_eq!(got_version, version);
        assert_eq!(
            body,
            passthrough_binary_body(),
            "{suffix}: pass-through gRPC-Web must be byte-identical"
        );
        assert_eq!(trailer_frames(&body).len(), 1, "{suffix}: one trailer");
        assert_eq!(
            headers
                .get("content-type")
                .and_then(|value| value.to_str().ok()),
            Some("application/grpc-web+proto")
        );

        // Text pass-through: the base64 body is not encoded a second time.
        let (_, _, body) = post_grpc_web(
            client,
            &format!("{base}/text-{suffix}/echo.Echo/Unary"),
            "application/grpc-web-text+proto",
            BASE64.encode(&request).into_bytes(),
        )
        .await;
        assert_eq!(
            body,
            passthrough_text_body(),
            "{suffix}: pass-through gRPC-Web text must be byte-identical"
        );

        // Translated: the native backend's trailers become exactly one frame.
        let (_, headers, body) = post_grpc_web(
            client,
            &format!("{base}/translated-{suffix}/echo.Echo/Unary"),
            "application/grpc-web+proto",
            request.clone(),
        )
        .await;
        assert!(
            headers
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.starts_with("application/grpc-web")),
            "{suffix}: translated response must be gRPC-Web: {headers:?}"
        );
        assert!(
            body.starts_with(&frame(0x00, b"pong")),
            "{suffix}: body={body:?}"
        );
        let trailers = trailer_frames(&body);
        assert_eq!(trailers.len(), 1, "{suffix}: exactly one trailer frame");
        assert!(
            String::from_utf8_lossy(&trailers[0]).contains("grpc-status: 5\r\n"),
            "{suffix}: {:?}",
            String::from_utf8_lossy(&trailers[0])
        );
    }

    let expected = [
        ("bin-h1", 7),
        ("bin-h2", 7),
        ("text-h1", 12),
        ("text-h2", 12),
        ("translated-h1", 5),
        ("translated-h2", 5),
    ];
    let logs = harness
        .wait_for_log_contains(
            |logs| {
                expected
                    .iter()
                    .all(|(proxy_id, _)| !logged_grpc_status(logs, proxy_id).is_empty())
            },
            Duration::from_secs(10),
        )
        .await;
    for (proxy_id, status) in expected {
        assert_eq!(
            logged_grpc_status(&logs, proxy_id),
            vec![json!(status)],
            "{proxy_id}: the logged grpc_status must come from the delivered trailer frame; \
             logs:\n{logs}"
        );
    }
}

/// Issue #7155: a gateway-authored refusal in the native-gRPC branch answers a
/// gRPC-Web client in gRPC-Web framing on the H1 and H2 frontends: HTTP `200`,
/// a gRPC-Web content type, and the status in a body trailer frame, never a
/// native `application/grpc` Trailers-Only head whose `grpc-status` header a
/// browser cannot read. A declared `Content-Length` over
/// `FERRUM_MAX_GRPC_RECV_SIZE_BYTES` is refused before any dial.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_web_oversized_upload_refusal_uses_grpc_web_framing() {
    let (_backend, port) =
        spawn_h2c_backend("application/grpc-web+proto", passthrough_binary_body()).await;
    let config = json!({
        "version": "1",
        "proxies": [
            route("oversize-h1", port, json!([])),
            route("oversize-h2", port, json!([])),
        ],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [],
    });
    let harness = GatewayHarness::builder()
        .file_config(to_file_mode_yaml(&config))
        .log_level("info")
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .env("FERRUM_MAX_GRPC_RECV_SIZE_BYTES", "64")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");
    let base = harness.proxy_base_url().to_string();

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
    let oversized = frame(0x00, &[0x5a; 256]);

    for (client, suffix) in [(&h1, "h1"), (&h2, "h2")] {
        let (_, headers, body) = post_grpc_web(
            client,
            &format!("{base}/oversize-{suffix}/echo.Echo/Unary"),
            "application/grpc-web+proto",
            oversized.clone(),
        )
        .await;
        assert!(
            headers
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.starts_with("application/grpc-web")),
            "{suffix}: the refusal must be gRPC-Web: {headers:?}"
        );
        assert!(
            !headers.contains_key("grpc-status"),
            "{suffix}: gRPC-Web carries the status in the body, not a header: {headers:?}"
        );
        let trailers = trailer_frames(&body);
        assert_eq!(trailers.len(), 1, "{suffix}: exactly one trailer frame");
        let trailer = String::from_utf8_lossy(&trailers[0]).into_owned();
        let status = trailer.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("grpc-status")
                .then(|| value.trim().to_string())
        });
        assert_eq!(
            status.as_deref(),
            Some("8"),
            "{suffix}: RESOURCE_EXHAUSTED in the trailer frame: {trailer:?}"
        );
    }
}

/// A backend whose final frame is a COMPRESSED trailer frame (flag `0x81`):
/// its status is on the wire, but the gateway cannot read it.
fn compressed_trailer_body() -> Vec<u8> {
    let mut body = frame(0x00, b"pong");
    body.extend_from_slice(&frame(0x81, b"deflated-trailer"));
    body
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_web_passthrough_buffered_deadline_split_and_unreadable_status() {
    let binary = passthrough_binary_body();
    let (_binary_backend, binary_port) =
        spawn_h2c_backend("application/grpc-web+proto", binary.clone()).await;
    let (_text_backend, text_port) =
        spawn_h2c_backend("application/grpc-web-text+proto", passthrough_text_body()).await;
    // Cuts inside the message frame header, the trailer frame header, and the
    // trailer's `grpc-status` line.
    let (_split_backend, split_port) =
        spawn_split_h2c_backend("application/grpc-web+proto", &binary, &[3, 11, 20]).await;
    let (_compressed_backend, compressed_port) =
        spawn_h2c_backend("application/grpc-web+proto", compressed_trailer_body()).await;

    let mut proxies = Vec::new();
    for suffix in ["h1", "h2"] {
        let id = |route_id: &str| format!("{route_id}-{suffix}");
        proxies.push(buffered_route(&id("buf-bin"), binary_port));
        proxies.push(buffered_route(&id("buf-text"), text_port));
        proxies.push(route(&id("deadline"), binary_port, json!([])));
        proxies.push(route(&id("split"), split_port, json!([])));
        proxies.push(buffered_route(&id("split-buf"), split_port));
        proxies.push(route(&id("zip"), compressed_port, json!([])));
        proxies.push(buffered_route(&id("zip-buf"), compressed_port));
    }
    let config = json!({
        "version": "1",
        "proxies": proxies,
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "access-log",
            "plugin_name": "stdout_logging",
            "config": {},
            "scope": "global",
            "enabled": true,
        }],
    });
    let harness = GatewayHarness::builder()
        .file_config(to_file_mode_yaml(&config))
        .log_level("info")
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");
    let base = harness.proxy_base_url().to_string();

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
    let request = frame(0x00, b"ping");
    let binary_type = "application/grpc-web+proto";

    for (client, suffix) in [(&h1, "h1"), (&h2, "h2")] {
        // Native BUFFERED branch: the collected body is still the backend's own.
        let (_, _, body) = post_grpc_web(
            client,
            &format!("{base}/buf-bin-{suffix}/echo.Echo/Unary"),
            binary_type,
            request.clone(),
        )
        .await;
        assert_eq!(body, binary, "{suffix}: buffered is byte-identical");
        assert_eq!(trailer_frames(&body).len(), 1, "{suffix}: one trailer");

        let (_, _, body) = post_grpc_web(
            client,
            &format!("{base}/buf-text-{suffix}/echo.Echo/Unary"),
            "application/grpc-web-text+proto",
            BASE64.encode(&request).into_bytes(),
        )
        .await;
        assert_eq!(
            body,
            passthrough_text_body(),
            "{suffix}: buffered text pass-through is not encoded again"
        );

        // A client deadline stacks its wrapper under the relay; a deadline that
        // does not fire leaves the backend's bytes untouched.
        let (_, _, body) = post_grpc_web_with_headers(
            client,
            &format!("{base}/deadline-{suffix}/echo.Echo/Unary"),
            binary_type,
            request.clone(),
            &[("grpc-timeout", "30S")],
        )
        .await;
        assert_eq!(body, binary, "{suffix}: deadline is byte-identical");

        // The backend's body arrives in several DATA frames, split inside both
        // frame headers and the status line; streamed and buffered alike.
        for route_id in ["split", "split-buf"] {
            let (_, _, body) = post_grpc_web(
                client,
                &format!("{base}/{route_id}-{suffix}/echo.Echo/Unary"),
                binary_type,
                request.clone(),
            )
            .await;
            assert_eq!(body, binary, "{route_id}-{suffix}: split body");
        }

        // A compressed final trailer frame is relayed unchanged, too.
        for route_id in ["zip", "zip-buf"] {
            let (_, _, body) = post_grpc_web(
                client,
                &format!("{base}/{route_id}-{suffix}/echo.Echo/Unary"),
                binary_type,
                request.clone(),
            )
            .await;
            assert_eq!(body, compressed_trailer_body(), "{route_id}-{suffix}");
        }
    }

    let readable = [
        ("buf-bin", 7),
        ("buf-text", 12),
        ("deadline", 7),
        ("split", 7),
        ("split-buf", 7),
    ];
    let unreadable = ["zip", "zip-buf"];
    let mut proxy_ids = Vec::new();
    for suffix in ["h1", "h2"] {
        for (route_id, _) in readable {
            proxy_ids.push(format!("{route_id}-{suffix}"));
        }
        for route_id in unreadable {
            proxy_ids.push(format!("{route_id}-{suffix}"));
        }
    }
    let logs = harness
        .wait_for_log_contains(
            |logs| {
                proxy_ids
                    .iter()
                    .all(|proxy_id| !logged_grpc_status(logs, proxy_id).is_empty())
            },
            Duration::from_secs(10),
        )
        .await;
    for suffix in ["h1", "h2"] {
        for (route_id, status) in readable {
            let proxy_id = format!("{route_id}-{suffix}");
            assert_eq!(
                logged_grpc_status(&logs, &proxy_id),
                vec![json!(status)],
                "{proxy_id}: the logged grpc_status must come from the delivered trailer \
                 frame; logs:\n{logs}"
            );
        }
        // Present but unreadable: no status at all rather than a synthesized
        // UNKNOWN (2), and the log names why.
        for route_id in unreadable {
            let proxy_id = format!("{route_id}-{suffix}");
            assert_eq!(
                logged_grpc_status(&logs, &proxy_id),
                vec![Value::Null],
                "{proxy_id}: an unreadable status stays unset; logs:\n{logs}"
            );
            assert_eq!(
                logged_metadata(&logs, &proxy_id, "grpc_status_unreadable"),
                vec![json!("compressed_trailer_frame")],
                "{proxy_id}: logs:\n{logs}"
            );
        }
    }
}

/// A backend that ignores the request's media type answers a gRPC-declared
/// request with an ordinary JSON document. The response is then what decides:
/// `api_chargeback` bills the delivered `200`, and an `ai_response_guard` that
/// can refuse a response never lets the document through unread.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_declared_request_answered_in_json_is_billed_and_guarded_as_http() {
    const DOCUMENT: &str = r#"{"contact":"someone@example.com"}"#;
    const KEY: &str = "json-answer-key-11223344";
    let (_json_backend, json_port) =
        spawn_h2c_backend("application/json", DOCUMENT.as_bytes().to_vec()).await;
    let descriptor = format!(
        "{}/tests/fixtures/test_validator.bin",
        env!("CARGO_MANIFEST_DIR")
    );
    let scoped = |id: &str, proxy_id: &str, plugin: &str, config: Value| {
        json!({
            "id": id,
            "plugin_name": plugin,
            "config": config,
            "scope": "proxy",
            "proxy_id": proxy_id,
            "enabled": true,
        })
    };
    let mut billed = route(
        "billed",
        json_port,
        json!([{"plugin_config_id": "billed-key"}, {"plugin_config_id": "billed-price"}]),
    );
    billed["auth_mode"] = json!("single");
    let config = json!({
        "version": "1",
        "proxies": [
            billed,
            route("guarded", json_port, json!([{"plugin_config_id": "guard"}])),
            route("enrolled", json_port, json!([{"plugin_config_id": "guard-grpc"}])),
        ],
        "consumers": [{
            "id": "json-answer-consumer",
            "username": "json-answer-user",
            "credentials": {"keyauth": [{"key": KEY}]},
        }],
        "upstreams": [],
        "plugin_configs": [
            {
                "id": "access-log",
                "plugin_name": "stdout_logging",
                "config": {},
                "scope": "global",
                "enabled": true,
            },
            scoped("billed-key", "billed", "key_auth", json!({"key_location": "header:x-api-key"})),
            scoped("billed-price", "billed", "api_chargeback", json!({
                "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.001}],
                "render_cache_ttl_seconds": 0,
                "cache_invalidation_min_age_ms": 0,
                "cleanup_interval_seconds": 0,
            })),
            // The document is not a completion, so only a whole-body scan reads it.
            scoped("guard", "guarded", "ai_response_guard", json!({
                "pii_patterns": ["email"],
                "scan_fields": "all",
                "action": "reject",
            })),
            scoped("guard-grpc", "enrolled", "ai_response_guard", json!({
                "pii_patterns": ["email"],
                "action": "reject",
                "grpc": {
                    "descriptor_path": descriptor,
                    "methods": {"/test.Greeter/SayHello": {"response_type": "test.HelloResponse"}},
                },
            })),
        ],
    });
    let harness = GatewayHarness::builder()
        .file_config(to_file_mode_yaml(&config))
        .log_level("info")
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");
    let base = harness.proxy_base_url().to_string();
    let client = reqwest::Client::builder()
        .http2_prior_knowledge()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("h2c client");

    // Whatever the request called itself, the client got the document and the
    // consumer is charged for it.
    let labels = ["application/grpc", "application/grpc-web"];
    let billed_url = format!("{base}/billed/v1/orders");
    for label in labels {
        let (_, body) = post_json_document(&client, &billed_url, label, KEY).await;
        assert!(body.contains(DOCUMENT), "{label}: {body}");
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let charges = harness
            .get_admin_json("/charges?format=json")
            .await
            .expect("fetch chargeback JSON");
        let calls = charges["consumers"]["json-answer-user"]["proxies"]["billed"]["by_status"]
            ["200"]["calls"]
            .as_u64();
        if calls == Some(labels.len() as u64) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "every delivered 200 must be charged: {charges:#?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let logs = harness
        .wait_for_log_contains(
            |logs| logged_metadata(logs, "billed", "non_grpc_response").len() == labels.len(),
            Duration::from_secs(10),
        )
        .await;
    assert_eq!(
        logged_metadata(&logs, "billed", "non_grpc_response"),
        vec![json!("true"); labels.len()],
        "{logs}"
    );

    // Without a `grpc` block the guard cannot run on native gRPC at all, so the
    // request is refused; on the composed gRPC-Web chain it reads the document.
    let guarded_url = format!("{base}/guarded/v1/orders");
    let (headers, body) = post_json_document(&client, &guarded_url, "application/grpc", KEY).await;
    assert_eq!(headers["grpc-status"], "7");
    assert!(!body.contains(DOCUMENT), "{body}");
    let (_, body) = post_json_document(&client, &guarded_url, "application/grpc-web", KEY).await;
    assert!(!body.contains(DOCUMENT), "{body}");

    // With one, a method it does not enroll is left alone only while the
    // backend answers in gRPC.
    let unenrolled_url = format!("{base}/enrolled/test.Greeter/Other");
    let (headers, body) =
        post_json_document(&client, &unenrolled_url, "application/grpc", KEY).await;
    assert_ne!(headers["grpc-status"], "0");
    assert!(!body.contains(DOCUMENT), "{body}");
}

/// POST a JSON document under `content_type` and return the response head and
/// body. Every answer to a gRPC-declared request is an HTTP `200`.
async fn post_json_document(
    client: &reqwest::Client,
    url: &str,
    content_type: &str,
    api_key: &str,
) -> (reqwest::header::HeaderMap, String) {
    let response = client
        .post(url)
        .header("content-type", content_type)
        .header("te", "trailers")
        .header("x-api-key", api_key)
        .body(r#"{"id":1}"#)
        .send()
        .await
        .expect("gateway response");
    assert_eq!(response.status(), reqwest::StatusCode::OK, "url={url}");
    let headers = response.headers().clone();
    let body = response.bytes().await.expect("response body");
    (headers, String::from_utf8_lossy(&body).into_owned())
}

/// Three request messages and a trailer frame, as a gRPC-Web client may
/// upload them.
fn passthrough_upload_frames() -> [Vec<u8>; 4] {
    [
        frame(0x00, b"one"),
        frame(0x00, b"two"),
        frame(0x00, b"three"),
        frame(0x80, b"x-app-id: 42\r\n"),
    ]
}

fn passthrough_upload() -> Vec<u8> {
    passthrough_upload_frames().concat()
}

fn logged_summary_field(logs: &str, proxy_id: &str, key: &str) -> Vec<Value> {
    logs.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|entry| entry["proxy_id"] == proxy_id)
        .map(|entry| entry[key].clone())
        .collect()
}

/// Issue #5798: a Direct (non-mesh) pass-through gRPC-Web upload takes the
/// native gRPC dispatch, and its BUFFERED arms count request messages on the
/// decoded frame stream: a `grpc-web-text` upload is not read as native
/// length prefixes, and a binary upload's trailer frame is not a message.
/// `response_body_mode: buffer` reaches the arm that collects without request
/// body hooks. A `request_transformer` body rule reaches the arm that runs
/// them: it buffers every `+json` upload (framed gRPC-Web included) and then
/// declines the transform when the frames fail the JSON document parse, so
/// the backend still receives the client's bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_web_passthrough_buffered_uploads_count_decoded_request_messages() {
    let (_binary_backend, binary_port) =
        spawn_h2c_backend("application/grpc-web+proto", passthrough_binary_body()).await;
    let (_text_backend, text_port) =
        spawn_h2c_backend("application/grpc-web-text+proto", passthrough_text_body()).await;
    let (_binary_json_backend, binary_json_port) =
        spawn_h2c_backend("application/grpc-web+json", passthrough_binary_body()).await;
    let (_text_json_backend, text_json_port) =
        spawn_h2c_backend("application/grpc-web-text+json", passthrough_text_body()).await;

    let mut proxies = Vec::new();
    let mut plugin_configs = vec![
        json!({
            "id": "access-log",
            "plugin_name": "stdout_logging",
            "config": {},
            "scope": "global",
            "enabled": true,
        }),
        // Marks the transaction as observing gRPC messages.
        json!({
            "id": "prometheus",
            "plugin_name": "prometheus_metrics",
            "config": { "render_cache_ttl_seconds": 0 },
            "scope": "global",
            "enabled": true,
        }),
    ];
    for suffix in ["h1", "h2"] {
        for (mode, backend_port) in [("bin", binary_port), ("text", text_port)] {
            let buffered_id = format!("count-buf-{mode}-{suffix}");
            proxies.push(buffered_route(&buffered_id, backend_port));
        }
        for (mode, backend_port) in [("bin", binary_json_port), ("text", text_json_port)] {
            let hooks_id = format!("count-hooks-{mode}-{suffix}");
            let transformer_id = format!("{hooks_id}-transformer");
            let hooks_plugins = json!([{ "plugin_config_id": transformer_id }]);
            proxies.push(route(&hooks_id, backend_port, hooks_plugins));
            plugin_configs.push(json!({
                "id": transformer_id,
                "plugin_name": "request_transformer",
                "config": {
                    "rules": [{
                        "operation": "add",
                        "target": "body",
                        "key": "never_applied",
                        "value": "frames are not a JSON document",
                    }],
                },
                "scope": "proxy",
                "proxy_id": hooks_id,
                "enabled": true,
            }));
        }
    }
    let config = json!({
        "version": "1",
        "proxies": proxies,
        "consumers": [],
        "upstreams": [],
        "plugin_configs": plugin_configs,
    });
    let harness = GatewayHarness::builder()
        .file_config(to_file_mode_yaml(&config))
        .log_level("info")
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");
    let base = harness.proxy_base_url().to_string();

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
    let binary = passthrough_upload();
    let text = BASE64.encode(&binary).into_bytes();

    // The hooks arm uploads `+json` gRPC-Web so the body rule buffers it.
    let arms = [
        (
            "buf",
            "application/grpc-web+proto",
            "application/grpc-web-text+proto",
        ),
        (
            "hooks",
            "application/grpc-web+json",
            "application/grpc-web-text+json",
        ),
    ];
    let mut proxy_ids = Vec::new();
    for (client, suffix) in [(&h1, "h1"), (&h2, "h2")] {
        for (arm, binary_type, text_type) in arms {
            for (mode, content_type, upload) in
                [("bin", binary_type, &binary), ("text", text_type, &text)]
            {
                let proxy_id = format!("count-{arm}-{mode}-{suffix}");
                post_grpc_web(
                    client,
                    &format!("{base}/{proxy_id}/echo.Echo/Unary"),
                    content_type,
                    upload.clone(),
                )
                .await;
                proxy_ids.push(proxy_id);
            }
        }
    }

    let logs = harness
        .wait_for_log_contains(
            |logs| {
                proxy_ids
                    .iter()
                    .all(|proxy_id| !logged_grpc_status(logs, proxy_id).is_empty())
            },
            Duration::from_secs(10),
        )
        .await;
    for proxy_id in &proxy_ids {
        assert_eq!(
            logged_summary_field(&logs, proxy_id, "grpc_request_messages"),
            vec![json!(3)],
            "{proxy_id}: three decoded messages, never the base64 armour or the trailer \
             frame; logs:\n{logs}"
        );
    }
}

/// `upload` as a request body of unknown length, written in chunks cut at
/// `cuts` with a pause before each, so the gateway reads the chunks
/// separately and cannot pre-buffer the upload.
fn chunked_upload(upload: &[u8], cuts: &[usize]) -> reqwest::Body {
    use futures_util::StreamExt;

    let mut chunks = Vec::new();
    let mut start = 0;
    for cut in cuts.iter().copied().chain([upload.len()]) {
        let chunk = Bytes::copy_from_slice(&upload[start..cut]);
        chunks.push(Ok::<_, std::io::Error>(chunk));
        start = cut;
    }
    let paced = futures_util::stream::iter(chunks).then(|chunk| async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        chunk
    });
    reqwest::Body::wrap_stream(paced)
}

/// Issue #5807: a Direct pass-through gRPC-Web upload on the native gRPC
/// dispatch's STREAMED arm counts request messages on its decoded frame
/// stream, as the buffered arms do. A binary upload's trailer frame is not a
/// message, and a `grpc-web-text` upload, here as independently padded base64
/// segments, is decoded across chunk boundaries that split both frames and
/// base64 groups.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_web_passthrough_streamed_uploads_count_decoded_request_messages() {
    let (_binary_backend, binary_port) =
        spawn_h2c_backend("application/grpc-web+proto", passthrough_binary_body()).await;
    let (_text_backend, text_port) =
        spawn_h2c_backend("application/grpc-web-text+proto", passthrough_text_body()).await;

    // This plain route takes the streamed arm because it has no
    // `response_body_mode: buffer`, no body plugin, and the upload has unknown length.
    let mut proxies = Vec::new();
    for suffix in ["h1", "h2"] {
        for (mode, backend_port) in [("bin", binary_port), ("text", text_port)] {
            let proxy_id = format!("count-stream-{mode}-{suffix}");
            proxies.push(route(&proxy_id, backend_port, json!([])));
        }
    }
    let config = json!({
        "version": "1",
        "proxies": proxies,
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [
            {
                "id": "access-log",
                "plugin_name": "stdout_logging",
                "config": {},
                "scope": "global",
                "enabled": true,
            },
            // Marks the transaction as observing gRPC messages.
            {
                "id": "prometheus",
                "plugin_name": "prometheus_metrics",
                "config": { "render_cache_ttl_seconds": 0 },
                "scope": "global",
                "enabled": true,
            },
        ],
    });
    let harness = GatewayHarness::builder()
        .file_config(to_file_mode_yaml(&config))
        .log_level("info")
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");
    let base = harness.proxy_base_url().to_string();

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
    let binary = passthrough_upload();
    let text: Vec<u8> = passthrough_upload_frames()
        .iter()
        .flat_map(|frame| BASE64.encode(frame).into_bytes())
        .collect();
    assert_ne!(
        text,
        BASE64.encode(&binary).into_bytes(),
        "the text upload carries padding inside the body"
    );
    // The cuts fall inside frame headers and payloads of the binary upload
    // and inside base64 groups of the text upload.
    let cuts = [1, 6, 11, 30];
    let uploads = [
        ("bin", "application/grpc-web+proto", binary),
        ("text", "application/grpc-web-text+proto", text),
    ];
    let mut proxy_ids = Vec::new();
    for (client, suffix) in [(&h1, "h1"), (&h2, "h2")] {
        for (mode, content_type, upload) in &uploads {
            let proxy_id = format!("count-stream-{mode}-{suffix}");
            let response = client
                .post(format!("{base}/{proxy_id}/echo.Echo/ClientStream"))
                .header("content-type", *content_type)
                .header("x-grpc-web", "1")
                .body(chunked_upload(upload, &cuts))
                .send()
                .await
                .expect("streamed gRPC-Web request");
            assert_eq!(response.status(), reqwest::StatusCode::OK, "{proxy_id}");
            response.bytes().await.expect("gRPC-Web body");
            proxy_ids.push(proxy_id);
        }
    }

    let logs = harness
        .wait_for_log_contains(
            |logs| {
                proxy_ids
                    .iter()
                    .all(|proxy_id| !logged_grpc_status(logs, proxy_id).is_empty())
            },
            Duration::from_secs(10),
        )
        .await;
    for proxy_id in &proxy_ids {
        assert_eq!(
            logged_summary_field(&logs, proxy_id, "grpc_request_messages"),
            vec![json!(3)],
            "{proxy_id}: three decoded messages, never the base64 armour or the trailer \
             frame; logs:\n{logs}"
        );
    }
}

/// Issue #5784: pass-through gRPC-Web over the GENERIC relay path. A
/// `mesh.unix_socket` HTTP/1.1 target makes the native gRPC branch fall through
/// (`grpc_mesh_dispatch_falls_through`), so the H1/H2 response funnel's generic
/// relay carries the backend body, with the client `grpc-timeout` deadline
/// wrapper stacked beneath the pass-through relay.
#[cfg(unix)]
mod generic_relay_mesh_fall_through {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use ferrum_edge::config::EnvConfig;
    use serde_json::Value;
    use tempfile::TempDir;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UnixListener};

    use crate::common::{TrustedProjectedGateway, TrustedProjectedGatewayOptions};
    use crate::scaffolding::port_registry::TestSocket;

    use super::{frame, passthrough_binary_body, post_grpc_web_with_headers, trailer_frames};

    const PROXY_ID: &str = "grpc-web-unix";
    const SINK_OK: &[u8] = b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n";

    fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack
            .windows(needle.len())
            .position(|window| window == needle)
    }

    /// Read one HTTP/1.1 request, head and body (`Content-Length` or chunked).
    async fn read_http1_request<S>(stream: &mut S) -> Option<Vec<u8>>
    where
        S: AsyncRead + Unpin,
    {
        let mut request = Vec::new();
        let mut buf = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(head_end) = find(&request, b"\r\n\r\n") {
                let request_head = String::from_utf8_lossy(&request[..head_end]);
                let request_head = request_head.to_ascii_lowercase();
                let body = &request[head_end + 4..];
                let complete = if request_head.contains("transfer-encoding: chunked") {
                    find(body, b"0\r\n\r\n").is_some()
                } else {
                    let length = request_head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .and_then(|value| value.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    body.len() >= length
                };
                if complete {
                    return Some(request);
                }
            }
            let read = stream.read(&mut buf);
            match tokio::time::timeout_at(deadline, read).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return None,
                Ok(Ok(n)) => request.extend_from_slice(&buf[..n]),
            }
        }
    }

    /// An HTTP/1.1 gRPC-Web backend on a Unix-domain socket that answers every
    /// complete request with `body`.
    fn spawn_unix_grpc_web_backend(listener: UnixListener, body: Vec<u8>) {
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    continue;
                };
                let body = body.clone();
                tokio::spawn(async move {
                    if read_http1_request(&mut stream).await.is_none() {
                        return;
                    }
                    let mut response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/grpc-web+proto\r\n\
                         content-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    )
                    .into_bytes();
                    response.extend_from_slice(&body);
                    let _ = stream.write_all(&response).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
    }

    /// Minimal HTTP/1.1 sink recording the JSON transaction summaries the
    /// `http_logging` plugin posts (the in-process gateway's stdout is not
    /// captured).
    async fn start_http_logging_sink() -> (u16, Arc<Mutex<Vec<Value>>>) {
        let listener = TcpListener::bind_test("127.0.0.1:0")
            .await
            .expect("bind http_logging sink");
        let port = listener.local_addr().expect("sink addr").port();
        let entries = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&entries);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    continue;
                };
                let captured = Arc::clone(&captured);
                tokio::spawn(async move {
                    let Some(request) = read_http1_request(&mut stream).await else {
                        return;
                    };
                    if let Some(head_end) = find(&request, b"\r\n\r\n") {
                        let posted = &request[head_end + 4..];
                        if let Ok(posted) = serde_json::from_slice::<Value>(posted)
                            && let Ok(mut guard) = captured.lock()
                        {
                            match posted {
                                Value::Array(batch) => guard.extend(batch),
                                entry => guard.push(entry),
                            }
                        }
                    }
                    let _ = stream.write_all(SINK_OK).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (port, entries)
    }

    fn logged_entries(entries: &Mutex<Vec<Value>>) -> Vec<Value> {
        let Ok(guard) = entries.lock() else {
            return Vec::new();
        };
        guard
            .iter()
            .filter(|entry| entry["proxy_id"] == PROXY_ID)
            .cloned()
            .collect()
    }

    /// Trusted-projected fixture: one route whose only target carries the
    /// reserved `mesh.unix_socket` tag, plus an `http_logging` sink. The global
    /// `prometheus_metrics` instance marks the transaction as observing gRPC
    /// messages, so the logged summary carries the message counters.
    fn fixture_yaml(socket_path: &str, placeholder_port: u16, sink_port: u16) -> String {
        format!(
            r#"version: "1"
proxies:
  - id: "{PROXY_ID}"
    listen_path: "/{PROXY_ID}"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {placeholder_port}
    upstream_id: "{PROXY_ID}-upstream"
    strip_listen_path: true
    pool_enable_http2: false
    updated_at: "2026-09-26T00:00:00Z"
upstreams:
  - id: "{PROXY_ID}-upstream"
    name: "{PROXY_ID}-upstream"
    algorithm: round_robin
    updated_at: "2026-09-26T00:00:00Z"
    targets:
      - host: "127.0.0.1"
        port: {placeholder_port}
        weight: 1
        tags:
          mesh.unix_socket: "{socket_path}"
          mesh.unix_socket_h2c: "false"
consumers: []
plugin_configs:
  - id: "{PROXY_ID}-http-log"
    plugin_name: http_logging
    scope: global
    enabled: true
    config:
      endpoint_url: "http://127.0.0.1:{sink_port}/logs"
      batch_size: 1
      flush_interval_ms: 100
  - id: "{PROXY_ID}-prometheus"
    plugin_name: prometheus_metrics
    scope: global
    enabled: true
    config:
      render_cache_ttl_seconds: 0
"#
        )
    }

    #[ignore]
    #[test]
    fn grpc_web_passthrough_generic_relay_with_grpc_timeout_over_mesh_fall_through() {
        crate::common::run_trusted_projected_gateway_test(generic_relay_inner);
    }

    async fn generic_relay_inner() {
        let temp = TempDir::new().expect("temp dir");
        // The dial-time containment gate compares the symlink-resolved path.
        let root = temp
            .path()
            .canonicalize()
            .expect("canonicalize the unix-socket containment root");
        let socket_path = root.join("grpc-web.sock");
        let listener = UnixListener::bind(&socket_path).expect("bind unix socket");
        let backend_body = passthrough_binary_body();
        spawn_unix_grpc_web_backend(listener, backend_body.clone());
        let (sink_port, entries) = start_http_logging_sink().await;
        // Never dialed: a TCP fallback would hit this idle listener instead.
        let placeholder = TcpListener::bind_test("127.0.0.1:0")
            .await
            .expect("bind placeholder port");
        let placeholder_port = placeholder.local_addr().expect("placeholder addr").port();

        let socket = socket_path.to_str().expect("utf-8 socket path");
        let config = fixture_yaml(socket, placeholder_port, sink_port);
        let root = root.to_str().expect("utf-8 containment root").to_string();
        let mut gateway = TrustedProjectedGateway::spawn_from_yaml(
            &config,
            TrustedProjectedGatewayOptions {
                env: EnvConfig {
                    pool_warmup_enabled: false,
                    log_level: "warn".into(),
                    ..Default::default()
                },
                mesh_unix_socket_allowed_roots: vec![root],
                ..TrustedProjectedGatewayOptions::default()
            },
        )
        .await
        .expect("start trusted projected gateway");
        gateway
            .wait_for_proxy_port(Duration::from_secs(10))
            .await
            .expect("proxy port ready");

        let client = reqwest::Client::builder()
            .http1_only()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("h1 client");
        let url = gateway.proxy_url(&format!("/{PROXY_ID}/echo.Echo/Unary"));
        let (_, _, body) = post_grpc_web_with_headers(
            &client,
            &url,
            "application/grpc-web+proto",
            frame(0x00, b"ping"),
            &[("grpc-timeout", "30S")],
        )
        .await;
        assert_eq!(
            body, backend_body,
            "the generic relay forwards the backend body byte for byte"
        );
        assert_eq!(
            trailer_frames(&body).len(),
            1,
            "only the backend's own trailer frame; the relay appends none"
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let logged = loop {
            let logged = logged_entries(&entries);
            if !logged.is_empty() || tokio::time::Instant::now() >= deadline {
                break logged;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(logged.len(), 1, "one transaction summary: {logged:?}");
        assert_eq!(
            logged[0]["grpc_status"], 7,
            "the logged status comes from the backend's trailer frame: {logged:?}"
        );
        assert_eq!(
            logged[0]["grpc_request_messages"], 1,
            "the upload's one message frame is counted: {logged:?}"
        );
        assert_eq!(
            logged[0]["grpc_response_messages"], 1,
            "the backend's message frame is counted, its trailer frame is not: {logged:?}"
        );
        gateway.shutdown().await;
    }
}
