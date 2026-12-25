//! Behavioral retry-target rotation coverage for issue #3285.
//!
//! The live functional fixture exercises deterministic same-target replay over
//! sidecar SVID mTLS. This focused integration test separately exercises the
//! production load-balancer rotation primitive and the same
//! `direct_http_mesh_transport_refusal` screen the generic HTTP retry loop
//! consults before a plaintext dial, covering all three fail-closed shapes
//! (HBONE, sidecar mTLS, and cross-cluster-only).
//!
//! It also covers the replay-safety gate at the top of the same retry loop: a
//! first attempt that fails BEFORE request-body preparation (DNS resolution and
//! the backend egress screen both precede it) leaves nothing to replay, and the
//! loop must refuse rather than dispatch a body-less copy of a request the
//! client sent a body with.

use ferrum_edge::_test_support::{
    direct_http_mesh_transport_refusal_for_test, inbound_request_may_carry_body_for_test,
    retry_replay_preserves_request_body_for_test, set_inbound_request_body_may_follow_for_test,
};
use ferrum_edge::LoadBalancerCache;
use ferrum_edge::config::types::{GatewayConfig, UpstreamTarget};
use ferrum_edge::plugins::RequestContext;
use http::HeaderMap;
use std::sync::Arc;
use std::time::Duration;

use crate::scaffolding::Http2Client;
use crate::scaffolding::backends::{HttpStep, RequestMatcher, ScriptedHttp1Backend};
use crate::scaffolding::harness::GatewayHarness;
use crate::scaffolding::ports::{reserve_port, reserve_refused_tcp_port};
use crate::scaffolding::to_file_mode_yaml;

/// Returns the `Arc<UpstreamTarget>` the production load balancer hands the
/// retry planner — the LB shares targets by `Arc` rather than cloning them, so
/// keeping that shape here means the fixture exercises exactly what dispatch
/// sees. Deref coercion covers the `&UpstreamTarget` call sites below.
fn rotate_onto_second_target(upstream_json: serde_json::Value) -> Arc<UpstreamTarget> {
    let mut config: GatewayConfig = serde_json::from_value(serde_json::json!({
        "version": "1",
        "proxies": [],
        "consumers": [],
        "plugin_configs": [],
        "upstreams": [upstream_json]
    }))
    .expect("retry rotation config should deserialize");
    config.normalize_fields();

    let previous = &config.upstreams[0].targets[0];
    let cache = LoadBalancerCache::new(&config);
    let snapshot = cache.load();
    LoadBalancerCache::select_next_target_from(
        &snapshot,
        "ferrum",
        config.upstreams[0].id.as_str(),
        "stable-retry-key",
        previous,
        None,
    )
    .expect("the remaining target should be selected for retry")
}

#[test]
fn retry_rotation_preserves_the_selected_targets_secure_mesh_transport() {
    let retry = rotate_onto_second_target(serde_json::json!({
        "id": "mesh-retry-mtls",
        "algorithm": "round_robin",
        "targets": [
            {
                "host": "first-attempt.local",
                "port": 8080
            },
            {
                "host": "secure-retry.local",
                "port": 15443,
                "tags": {
                    "mesh.mtls": "true",
                    "mesh.spiffe_id": "spiffe://cluster.local/ns/default/sa/backend"
                }
            }
        ]
    }));

    assert_eq!(retry.host, "secure-retry.local");
    assert_eq!(retry.port, 15443);
    assert_eq!(
        direct_http_mesh_transport_refusal_for_test(&retry),
        Some("Sidecar mTLS dispatch required for this backend target"),
        "rotation must not admit a plaintext direct dial for the mesh-mTLS target"
    );
}

#[test]
fn retry_rotation_refuses_hbone_tagged_target_for_direct_dial() {
    let retry = rotate_onto_second_target(serde_json::json!({
        "id": "mesh-retry-hbone",
        "algorithm": "round_robin",
        "targets": [
            {
                "host": "first-attempt.local",
                "port": 8080
            },
            {
                "host": "hbone-retry.local",
                "port": 15008,
                "tags": {
                    "mesh.hbone": "true",
                    "mesh.spiffe_id": "spiffe://cluster.local/ns/default/sa/backend"
                }
            }
        ]
    }));

    assert_eq!(retry.host, "hbone-retry.local");
    assert_eq!(
        direct_http_mesh_transport_refusal_for_test(&retry),
        Some("HBONE dispatch required for this backend target"),
        "rotation must not admit a plaintext direct dial for the HBONE target"
    );
}

#[test]
fn retry_rotation_refuses_cross_cluster_only_target_for_direct_dial() {
    // Regression for the generic HTTP retry loop: cross-cluster alone (no
    // mesh.hbone / mesh.mtls base tag) must still fail closed via the shared
    // refusal helper the loop consults before reqwest/H3 dial.
    let retry = rotate_onto_second_target(serde_json::json!({
        "id": "mesh-retry-cross-cluster",
        "algorithm": "round_robin",
        "targets": [
            {
                "host": "first-attempt.local",
                "port": 8080
            },
            {
                "host": "eastwest-gateway.remote",
                "port": 15443,
                "tags": {
                    "mesh.cross_cluster": "true",
                    "mesh.eastwest_sni": "svc.remote.svc.cluster.local",
                    "mesh.trust_domain": "remote.local"
                }
            }
        ]
    }));

    assert_eq!(retry.host, "eastwest-gateway.remote");
    assert_eq!(retry.port, 15443);
    assert_eq!(
        direct_http_mesh_transport_refusal_for_test(&retry),
        Some("cross-cluster mesh transport dispatch required for this backend target"),
        "cross-cluster-only rotation must not admit a plaintext direct dial"
    );
}

/// Build a request context carrying `raw` as its pristine inbound field lines,
/// materialized exactly as the proxy path does before plugins run.
fn request_ctx_with_raw_headers(method: &str, raw: HeaderMap) -> RequestContext {
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        method.to_string(),
        "/upload".to_string(),
    );
    ctx.set_raw_headers(raw);
    ctx.materialize_headers();
    ctx
}

fn raw_header(name: &'static str, value: &str) -> HeaderMap {
    let mut raw = HeaderMap::new();
    raw.insert(
        http::HeaderName::from_static(name),
        http::HeaderValue::from_bytes(value.as_bytes()).expect("header value"),
    );
    raw
}

#[test]
fn declared_body_without_a_retained_copy_is_never_replayed() {
    // A POST whose first attempt died at DNS resolution — before
    // `prepare_mesh_request_body` / the reqwest collect ever ran — has no
    // retained body, but the client's body was already consumed. Replaying it
    // would truncate a non-idempotent request.
    let ctx = request_ctx_with_raw_headers("POST", raw_header("content-length", "1024"));
    let may_carry_body = inbound_request_may_carry_body_for_test(&ctx);
    assert!(
        may_carry_body,
        "content-length: 1024 declares a request body"
    );
    assert!(
        !retry_replay_preserves_request_body_for_test(may_carry_body, false),
        "a declared body with nothing retained must refuse replay on every transport"
    );
}

#[test]
fn chunked_upload_without_a_retained_copy_is_never_replayed() {
    let ctx = request_ctx_with_raw_headers("POST", raw_header("transfer-encoding", "chunked"));
    let may_carry_body = inbound_request_may_carry_body_for_test(&ctx);
    assert!(
        may_carry_body,
        "a transfer-encoding field line declares a request body"
    );
    assert!(
        !retry_replay_preserves_request_body_for_test(may_carry_body, false),
        "a chunked upload with nothing retained must refuse replay"
    );
}

#[test]
fn unparseable_content_length_refuses_replay_fail_closed() {
    // `check_protocol_headers` rejects malformed lengths before routing, so this
    // shape should be unreachable — the gate still fails closed rather than
    // treating an unparseable declaration as "no body".
    let ctx = request_ctx_with_raw_headers("POST", raw_header("content-length", "not-a-number"));
    let may_carry_body = inbound_request_may_carry_body_for_test(&ctx);
    assert!(
        may_carry_body,
        "an unparseable content-length is not a zero-length body"
    );
    assert!(!retry_replay_preserves_request_body_for_test(
        may_carry_body,
        false
    ));
}

#[test]
fn bodyless_request_still_retries_normally() {
    let ctx = request_ctx_with_raw_headers("GET", raw_header("accept", "application/json"));
    let may_carry_body = inbound_request_may_carry_body_for_test(&ctx);
    assert!(!may_carry_body);
    assert!(
        retry_replay_preserves_request_body_for_test(may_carry_body, false),
        "a request that declared no body must keep retrying pre-wire failures"
    );

    let zero_length = request_ctx_with_raw_headers("POST", raw_header("content-length", "0"));
    let zero_length_may_carry_body = inbound_request_may_carry_body_for_test(&zero_length);
    assert!(!zero_length_may_carry_body);
    assert!(retry_replay_preserves_request_body_for_test(
        zero_length_may_carry_body,
        false
    ));
}

/// HTTP/2 needs no `Content-Length` to carry a body, so what the transport saw
/// decides when the head declares nothing.
#[test]
fn an_undeclared_body_that_was_not_read_is_never_replayed() {
    let undeclared = || raw_header("accept", "application/json");
    for (case, raw, may_follow, may_carry_body) in [
        ("the stream stayed open", undeclared(), Some(true), true),
        (
            "the head ended the stream",
            undeclared(),
            Some(false),
            false,
        ),
        (
            "a declared zero length",
            raw_header("content-length", "0"),
            Some(true),
            false,
        ),
        (
            "a declared length",
            raw_header("content-length", "1024"),
            Some(true),
            true,
        ),
    ] {
        let mut ctx = request_ctx_with_raw_headers("POST", raw);
        set_inbound_request_body_may_follow_for_test(&mut ctx, may_follow);
        assert_eq!(
            inbound_request_may_carry_body_for_test(&ctx),
            may_carry_body,
            "{case}"
        );
        assert_eq!(
            retry_replay_preserves_request_body_for_test(may_carry_body, false),
            !may_carry_body,
            "{case}: the body was not read"
        );
        assert!(
            retry_replay_preserves_request_body_for_test(may_carry_body, true),
            "{case}: the whole body was read"
        );
    }
}

#[test]
fn declared_body_with_a_retained_copy_still_replays() {
    let ctx = request_ctx_with_raw_headers("POST", raw_header("content-length", "1024"));
    let may_carry_body = inbound_request_may_carry_body_for_test(&ctx);
    assert!(
        retry_replay_preserves_request_body_for_test(may_carry_body, true),
        "the ordinary post-buffering retry path must be unaffected by the gate"
    );
}

/// Sends the same HTTP/2 request twice through a gateway whose first target
/// fails and whose second one answers, with one retry. Round robin starts the
/// first request on the failing target. Returns the statuses the client got and
/// the bodies the answering target received.
async fn send_twice_past_a_failing_target(
    failing_target: serde_json::Value,
    method: reqwest::Method,
    upload: Option<&'static [u8]>,
) -> (Vec<u16>, Vec<Vec<u8>>) {
    let reservation = reserve_port().await.expect("reserve backend port");
    let backend_port = reservation.port;
    let backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .steps([
            HttpStep::ExpectRequest(RequestMatcher::any()),
            HttpStep::RespondStatus {
                status: 200,
                reason: "OK".into(),
            },
            HttpStep::RespondHeader {
                name: "Content-Length".into(),
                value: "0".into(),
            },
            HttpStep::RespondBodyEnd,
        ])
        .spawn()
        .expect("spawn backend");
    let config = serde_json::json!({
        "version": "1",
        "proxies": [{
            "id": "undeclared-body",
            "listen_path": "/api",
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "upstream_id": "undeclared-body",
            "retry": {
                "max_retries": 1,
                "retry_on_connect_failure": true,
                "backoff": { "fixed": { "delay_ms": 1 } }
            }
        }],
        "consumers": [],
        "upstreams": [{
            "id": "undeclared-body",
            "name": "undeclared-body",
            "algorithm": "round_robin",
            "targets": [
                failing_target,
                { "host": "127.0.0.1", "port": backend_port, "weight": 1 }
            ]
        }],
        "plugin_configs": []
    });
    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(to_file_mode_yaml(&config))
        .spawn()
        .await
        .expect("spawn gateway");
    let client = Http2Client::h2c_prior_knowledge().expect("h2c client");

    let mut statuses = Vec::new();
    for _ in 0..2 {
        let mut request = client
            .as_reqwest()
            .request(method.clone(), harness.proxy_url("/api/thing"));
        if let Some(upload) = upload {
            // A streamed body has no `Content-Length`. The pause keeps the
            // stream open while the gateway reads the request head.
            request = request.body(reqwest::Body::wrap_stream(futures_util::stream::once(
                async move {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    Ok::<_, std::io::Error>(bytes::Bytes::from_static(upload))
                },
            )));
        }
        let response = request.send().await.expect("gateway response");
        statuses.push(response.status().as_u16());
    }
    let bodies = backend
        .received_requests()
        .await
        .into_iter()
        .map(|request| {
            assert!(!request.body_truncated, "{request:?}");
            request.body
        })
        .collect();
    (statuses, bodies)
}

/// An HTTP/2 client may send a body without declaring it. When the name of the
/// first target does not resolve, the gateway has not read that body and cannot
/// send it again, so the second target must not get the request without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undeclared_upload_is_never_sent_again_without_its_body() {
    let unresolvable =
        serde_json::json!({ "host": "first-attempt.invalid", "port": 80, "weight": 1 });
    let (statuses, bodies) =
        send_twice_past_a_failing_target(unresolvable, reqwest::Method::POST, Some(b"payload"))
            .await;

    assert!(
        bodies.iter().all(|body| body == b"payload"),
        "the target got a request without its body: {bodies:?}, statuses {statuses:?}"
    );
    let answered = statuses.iter().filter(|status| **status == 200).count();
    assert_eq!(bodies.len(), answered, "{statuses:?}");
    assert!(
        statuses.contains(&502),
        "a request that started on the unresolvable target must fail: {statuses:?}"
    );
}

/// Nothing is lost when the request has no body, or when the first attempt
/// failed after the gateway had read all of it, also when it was empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_http2_request_is_sent_again_when_no_body_is_lost() {
    let unresolvable =
        serde_json::json!({ "host": "first-attempt.invalid", "port": 80, "weight": 1 });
    let refused_port = reserve_refused_tcp_port().expect("reserve refused port");
    let refusing = serde_json::json!({
        "host": "127.0.0.1",
        "port": refused_port.local_addr().port(),
        "weight": 1
    });
    for (case, failing_target, method, upload) in [
        (
            "no body, unresolvable target",
            unresolvable,
            reqwest::Method::GET,
            None,
        ),
        (
            "body, refusing target",
            refusing.clone(),
            reqwest::Method::POST,
            Some(&b"payload"[..]),
        ),
        (
            "empty body, refusing target",
            refusing,
            reqwest::Method::POST,
            Some(&b""[..]),
        ),
    ] {
        let (statuses, bodies) =
            send_twice_past_a_failing_target(failing_target, method, upload).await;
        assert_eq!(statuses, [200, 200], "{case}");
        let expected = upload.unwrap_or_default().to_vec();
        assert_eq!(bodies, [expected.clone(), expected], "{case}");
    }
}
