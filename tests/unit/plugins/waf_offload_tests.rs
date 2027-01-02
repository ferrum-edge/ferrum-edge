//! Large WAF body scans run on the blocking pool (issue #8489).
//!
//! * A large body or message waits for a scan slot while small ones pass.
//! * It is decided exactly like a small one: rules, `conditions`, exemptions,
//!   gRPC framing, and the scan budget.
//! * A scan that cannot complete refuses the body in every mode.
//! * The copy that it needs counts as a buffered body.

use base64::Engine as _;
use ferrum_edge::_test_support::{ResponseBufferBudgetProbe, bind_waf_body_budget_for_test};
use ferrum_edge::plugins::waf::{Waf, with_scan_slots_for_test};
use ferrum_edge::plugins::{Plugin, PluginResult, RequestContext, WebSocketFrameDirection};
use futures_util::FutureExt;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio_tungstenite::tungstenite::protocol::Message;

/// From this size on, a scan leaves the request-serving thread.
const THRESHOLD: usize = 2 * 1024;

const NEEDLE: &str = "offload-needle";

fn config(extra: Value) -> Value {
    let rule = |id: &str, target: &str| {
        json!({
            "id": id,
            "name": id,
            "category": "custom",
            "severity": "high",
            "target": target,
            "match_kind": "contains",
            "pattern": NEEDLE,
            "action": "enforce",
            "conditions": {"paths": ["/scanned"]},
        })
    };
    let mut config = json!({
        "mode": "enforce",
        "include_default_rules": false,
        "scan_budget_ms": 0,
        "response_inspection": true,
        "response_body_inspection": true,
        "global_exemptions": {
            "header_present": {"x-trusted-hop": "trusted-hop-shared-secret"},
        },
        "custom_rules": [rule("REQUEST", "body_text"), rule("RESPONSE", "response_body")],
    });
    let (Some(config_map), Value::Object(extra)) = (config.as_object_mut(), extra) else {
        panic!("the config and its overrides are objects");
    };
    config_map.extend(extra);
    config
}

fn waf(extra: Value) -> Arc<Waf> {
    Arc::new(Waf::new(&config(extra)).expect("valid waf config"))
}

/// `length` bytes of text; `hit` puts the needle at the very end.
fn body(length: usize, hit: bool) -> Vec<u8> {
    let mut body = vec![b'a'; length];
    if hit {
        let start = length - NEEDLE.len();
        body[start..].copy_from_slice(NEEDLE.as_bytes());
    }
    body
}

fn request(path: &str) -> RequestContext {
    RequestContext::new("203.0.113.10".into(), "POST".into(), path.into())
}

#[derive(Clone, Copy, Debug)]
enum Surface {
    Request,
    Response,
    ClientMessage,
    BackendMessage,
}

const SURFACES: [Surface; 4] = [
    Surface::Request,
    Surface::Response,
    Surface::ClientMessage,
    Surface::BackendMessage,
];

/// Whether the WAF let `body` pass on `surface`, and the status of a refusal.
async fn decide(
    waf: &Arc<Waf>,
    mut ctx: RequestContext,
    surface: Surface,
    body: Vec<u8>,
) -> Result<RequestContext, u16> {
    let headers = HashMap::from([("content-type".to_string(), "text/plain".to_string())]);
    let result = match surface {
        Surface::Request => {
            waf.on_final_request_body_with_context(&mut ctx, &headers, &body)
                .await
        }
        Surface::Response => {
            waf.finalize_client_visible_response_body(&mut ctx, 200, &headers, &body)
                .await
        }
        Surface::ClientMessage | Surface::BackendMessage => {
            let direction = match surface {
                Surface::ClientMessage => WebSocketFrameDirection::ClientToBackend,
                _ => WebSocketFrameDirection::BackendToClient,
            };
            let plugin: Arc<dyn Plugin> = waf.clone();
            let session = plugin.bind_ws_session(&ctx).expect("a message policy");
            let text = String::from_utf8(body).expect("text");
            return match session
                .on_ws_frame("proxy", 1, direction, &Message::Text(text.into()))
                .await
            {
                None => Ok(ctx),
                Some(Message::Close(Some(close))) => Err(close.code.into()),
                Some(other) => panic!("unexpected replacement {other:?}"),
            };
        }
    };
    match result {
        PluginResult::Continue => Ok(ctx),
        PluginResult::Reject { status_code, .. } => Err(status_code),
        other => panic!("unexpected result {other:?}"),
    }
}

/// The status or close code a matched rule answers with.
fn blocked(surface: Surface) -> u16 {
    match surface {
        Surface::Request | Surface::Response => 403,
        Surface::ClientMessage | Surface::BackendMessage => 1008,
    }
}

/// One thread serves this runtime, so a scan on it would be over before the
/// small body gets its turn.
#[tokio::test]
async fn a_large_scan_waits_for_a_slot_and_a_small_one_does_not() {
    let waf = waf(json!({}));
    for surface in SURFACES {
        let slots = Arc::new(Semaphore::new(0));
        let large = decide(&waf, request("/scanned"), surface, body(THRESHOLD, true));
        let large = with_scan_slots_for_test(slots.clone(), large);
        tokio::pin!(large);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut large)
                .await
                .is_err(),
            "{surface:?}: no slot is free"
        );
        let small = decide(
            &waf,
            request("/scanned"),
            surface,
            body(THRESHOLD - 1, true),
        );
        let small = with_scan_slots_for_test(slots.clone(), small).await;
        assert_eq!(small.err(), Some(blocked(surface)), "{surface:?}");

        slots.add_permits(1);
        assert_eq!(large.await.err(), Some(blocked(surface)), "{surface:?}");
        assert_eq!(
            slots.available_permits(),
            1,
            "{surface:?}: the slot is free"
        );
    }
}

/// The scan does not use the thread that serves requests, and a wait for a
/// thread is not charged to the scan budget.
#[test]
fn a_large_scan_runs_on_the_blocking_pool() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let waf = waf(json!({"scan_budget_ms": 2000, "on_scan_timeout": "block"}));
        for surface in SURFACES {
            let (release, released) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || released.recv());
            let scan = decide(&waf, request("/scanned"), surface, body(THRESHOLD, false));
            let scan = with_scan_slots_for_test(Arc::new(Semaphore::new(1)), scan);
            tokio::pin!(scan);
            assert!(
                tokio::time::timeout(Duration::from_millis(2100), &mut scan)
                    .await
                    .is_err(),
                "{surface:?}: the only blocking thread is taken"
            );
            release.send(()).expect("the blocker waits");
            assert!(
                scan.await.is_ok(),
                "{surface:?}: the scan itself was within its budget"
            );
            blocker.await.expect("blocker").expect("released");
        }
    });
}

/// A large body gets the verdict of a small one, on each side of the threshold.
#[tokio::test]
async fn the_size_does_not_change_the_verdict() {
    let waf = waf(json!({}));
    let trusted = || {
        let mut ctx = request("/scanned");
        ctx.headers.insert(
            "x-trusted-hop".to_string(),
            "trusted-hop-shared-secret".to_string(),
        );
        ctx
    };
    for surface in SURFACES {
        for length in [THRESHOLD - 1, THRESHOLD, 4 * THRESHOLD] {
            let case = format!("{surface:?}, {length} bytes");
            let hit = decide(&waf, request("/scanned"), surface, body(length, true)).await;
            assert_eq!(hit.err(), Some(blocked(surface)), "{case}");
            for (what, ctx, hit) in [
                ("a clean body", request("/scanned"), false),
                ("a path outside `conditions`", request("/other"), true),
                ("an exempt request", trusted(), true),
            ] {
                let passed = decide(&waf, ctx, surface, body(length, hit)).await;
                assert!(passed.is_ok(), "{case}: {what}");
            }
        }
    }
}

/// A body longer than `max_scan_bytes` is scanned up to there, and says so.
#[tokio::test]
async fn a_large_prefix_scan_is_recorded_as_truncated() {
    let waf = waf(json!({
        "max_scan_bytes": THRESHOLD,
        "on_body_too_large": "scan_truncated",
    }));
    for surface in [Surface::Request, Surface::Response] {
        let passed = decide(
            &waf,
            request("/scanned"),
            surface,
            body(2 * THRESHOLD, true),
        )
        .await;
        let ctx = passed.unwrap_or_else(|status| panic!("{surface:?}: {status}"));
        assert_eq!(
            ctx.metadata.get("waf.scan_truncated").map(String::as_str),
            Some("true"),
            "{surface:?}"
        );
    }
}

/// Each message of a framed gRPC body is its own document, and a message that the
/// WAF cannot read is refused. The size of the messages changes neither.
#[tokio::test]
async fn a_large_grpc_body_is_read_message_by_message() {
    let waf = waf(json!({"custom_rules": [{
        "id": "BIO",
        "name": "bio",
        "category": "custom",
        "severity": "high",
        "target": {"type": "body_json_path", "path": "user.bio"},
        "match_kind": "contains",
        "pattern": NEEDLE,
        "action": "enforce",
    }]}));
    let frame = |padding: usize, compressed: bool, bio: &str| {
        let message = json!({"pad": "a".repeat(padding), "user": {"bio": bio}}).to_string();
        let mut frame = vec![u8::from(compressed)];
        frame.extend_from_slice(&u32::try_from(message.len()).expect("length").to_be_bytes());
        frame.extend_from_slice(message.as_bytes());
        frame
    };
    let headers = HashMap::from([(
        "content-type".to_string(),
        "application/grpc+json".to_string(),
    )]);
    for (compressed, bio, refused) in [
        (false, "fine", false),
        (false, NEEDLE, true),
        (true, "fine", true),
    ] {
        let mut recorded = Vec::new();
        for padding in [16, THRESHOLD] {
            let body = [
                frame(padding, false, "fine"),
                frame(padding, compressed, bio),
            ]
            .concat();
            let mut ctx = request("/scanned");
            let result = waf
                .on_final_request_body_with_context(&mut ctx, &headers, &body)
                .await;
            assert_eq!(
                matches!(result, PluginResult::Reject { .. }),
                refused,
                "compressed {compressed}, {bio}, {padding} bytes: {result:?}"
            );
            let waf_metadata: BTreeMap<String, String> = ctx
                .metadata
                .iter()
                .filter(|(name, _)| name.starts_with("waf."))
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect();
            recorded.push(waf_metadata);
        }
        assert_eq!(recorded[0], recorded[1], "compressed {compressed}, {bio}");
    }
}

/// Nothing is known about a body whose scan did not complete, so even a WAF that
/// only monitors refuses it.
#[tokio::test]
async fn a_scan_that_cannot_complete_refuses_the_body() {
    for mode in ["enforce", "monitor"] {
        let waf = waf(json!({"mode": mode, "on_scan_timeout": "allow"}));
        for surface in SURFACES {
            let slots = Arc::new(Semaphore::new(1));
            slots.close();
            let scan = decide(&waf, request("/scanned"), surface, body(THRESHOLD, false));
            let refused = with_scan_slots_for_test(slots, scan).await;
            let status = match surface {
                Surface::Request | Surface::Response => 503,
                Surface::ClientMessage | Surface::BackendMessage => 1008,
            };
            assert_eq!(refused.err(), Some(status), "{mode} {surface:?}");
        }
    }
}

/// The copy of a body is charged while the scan has it. Without room for a copy,
/// the scan runs on the thread of the request.
#[test]
fn the_copy_of_a_body_is_charged() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let budget: &'static ResponseBufferBudgetProbe =
            Box::leak(Box::new(ResponseBufferBudgetProbe::new(0, 1024 * 1024)));
        let idle = budget.available_bytes();
        let mut waf = Waf::new(&config(json!({}))).expect("valid waf config");
        bind_waf_body_budget_for_test(&mut waf, budget);
        let waf = Arc::new(waf);
        for surface in [Surface::Request, Surface::Response] {
            let (release, released) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || released.recv());
            let scan = |hit| {
                let scan = decide(&waf, request("/scanned"), surface, body(THRESHOLD, hit));
                with_scan_slots_for_test(Arc::new(Semaphore::new(2)), scan)
            };

            let copied = scan(true);
            tokio::pin!(copied);
            assert!(
                tokio::time::timeout(Duration::from_millis(20), &mut copied)
                    .await
                    .is_err(),
                "{surface:?}: the only blocking thread is taken"
            );
            assert!(budget.available_bytes() < idle, "{surface:?}: no charge");

            let rest = budget
                .try_reserve(budget.available_bytes())
                .expect("the rest of the budget");
            assert_eq!(scan(true).await.err(), Some(403), "{surface:?}: in place");
            assert!(scan(false).await.is_ok(), "{surface:?}: in place");
            drop(rest);

            release.send(()).expect("the blocker waits");
            assert_eq!(copied.await.err(), Some(403), "{surface:?}");
            blocker.await.expect("blocker").expect("released");
            assert_eq!(budget.available_bytes(), idle, "{surface:?}: still charged");
        }
    });
}

/// A gRPC-Web text body with one message that a rule matches, once decoded.
fn grpc_web_text_hit() -> (HashMap<String, String>, String) {
    let mut message = vec![0];
    message.extend((THRESHOLD as u32).to_be_bytes());
    message.extend(body(THRESHOLD, true));
    let headers = HashMap::from([(
        "content-type".to_string(),
        "application/grpc-web-text+json".to_string(),
    )]);
    let text = base64::engine::general_purpose::STANDARD.encode(message);
    (headers, text)
}

/// A scan that waits for a thread has the room for its decode already, so
/// nothing that is buffered in the meantime can take it.
#[test]
fn a_waiting_scan_keeps_the_room_for_its_decode() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let budget: &'static ResponseBufferBudgetProbe =
            Box::leak(Box::new(ResponseBufferBudgetProbe::new(0, 1024 * 1024)));
        let idle = budget.available_bytes();
        let mut waf = Waf::new(&config(json!({}))).expect("valid waf config");
        bind_waf_body_budget_for_test(&mut waf, budget);
        let (headers, text) = grpc_web_text_hit();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let blocker = tokio::task::spawn_blocking(move || released.recv());

        let mut ctx = request("/scanned");
        let scan = with_scan_slots_for_test(Arc::new(Semaphore::new(1)), async {
            waf.finalize_client_visible_response_body(&mut ctx, 200, &headers, text.as_bytes())
                .await
        });
        tokio::pin!(scan);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut scan)
                .await
                .is_err(),
            "the only blocking thread is taken"
        );
        let rest = budget
            .try_reserve(budget.available_bytes())
            .expect("the rest of the budget");
        release.send(()).expect("the blocker waits");
        let PluginResult::Reject { status_code, .. } = scan.await else {
            panic!("the rule matches the decoded message");
        };
        assert_eq!(status_code, 403);
        blocker.await.expect("blocker").expect("released");
        drop(rest);
        assert_eq!(budget.available_bytes(), idle, "still charged");
    });
}

/// The copy leaves room for the decode of the same body, and a scan in place
/// counts against the limit too.
#[tokio::test]
async fn a_scan_without_room_for_a_copy_keeps_its_slot_and_can_decode() {
    let budget: &'static ResponseBufferBudgetProbe =
        Box::leak(Box::new(ResponseBufferBudgetProbe::new(0, 0)));
    let mut waf = Waf::new(&config(json!({}))).expect("valid waf config");
    bind_waf_body_budget_for_test(&mut waf, budget);
    let waf = Arc::new(waf);

    let (headers, text) = grpc_web_text_hit();

    // One block is left: enough for the decode or for the copy, not for both.
    let block = {
        let one = budget.try_reserve(1).expect("an idle budget");
        let taken = budget.available_bytes();
        drop(one);
        budget.available_bytes() - taken
    };
    let _rest = budget
        .try_reserve(budget.available_bytes() - block)
        .expect("all but one block");

    let slots = Arc::new(Semaphore::new(0));
    let mut ctx = request("/scanned");
    let scan = with_scan_slots_for_test(slots.clone(), async {
        waf.finalize_client_visible_response_body(&mut ctx, 200, &headers, text.as_bytes())
            .await
    });
    tokio::pin!(scan);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut scan)
            .await
            .is_err(),
        "the scan waits for a slot"
    );
    slots.add_permits(1);
    // It lets others run before it scans in place, and they cannot take what it
    // needs.
    assert!((&mut scan).now_or_never().is_none());
    assert_eq!(slots.available_permits(), 0);
    assert!(budget.try_reserve(1).is_none(), "the decode has no room");
    let PluginResult::Reject { status_code, .. } = scan.await else {
        panic!("the rule matches the decoded message");
    };
    assert_eq!(status_code, 403);
    assert_eq!(slots.available_permits(), 1);
}

/// A cancelled request gives up its place in the queue.
#[tokio::test]
async fn a_cancelled_wait_takes_no_slot() {
    let waf = waf(json!({}));
    let slots = Arc::new(Semaphore::new(0));
    let scan = decide(
        &waf,
        request("/scanned"),
        Surface::Request,
        body(THRESHOLD, true),
    );
    let waiting = with_scan_slots_for_test(slots.clone(), scan);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), waiting)
            .await
            .is_err()
    );
    slots.add_permits(1);
    assert_eq!(slots.available_permits(), 1);
    assert_send(decide(&waf, request("/"), Surface::Request, Vec::new()));
}

fn assert_send<F: Future + Send>(_: F) {}
