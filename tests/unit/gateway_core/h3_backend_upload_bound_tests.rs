//! A streamed upload to a native HTTP/3 backend ends within the route's
//! response-header bound (`backend_read_timeout_ms`), as on every other
//! streamed-upload dispatcher.
//!
//! The paused-clock tests drive the production read and write bounds of the
//! two relay loops (`do_request_streaming_body` for an HTTP/3 client,
//! `forward_incoming_body_and_read_response` for an HTTP/1.1 or HTTP/2 client)
//! with frames that arrive and relay on a schedule. The structural tests pin
//! that both loops use them, and that every dispatch arm answers the client's
//! stall with the neutral `408`. On-the-wire proof:
//! `stalled_upload_to_an_http3_backend_does_not_open_the_circuit_breaker` in
//! `functional_circuit_breaker_retry_test.rs`.

use std::time::Duration;

use ferrum_edge::_test_support::{
    NativeH3UploadEndForTest as UploadEnd, drive_native_h3_upload_for_test,
    drive_native_h3_upload_write_for_test,
};
use ferrum_edge::proxy::auth_lifetime::{
    StreamAuthDeadline, StreamAuthProtocolFamily, StreamAuthTermination, StreamAuthTerminationLatch,
};

const CLIENT: &str = include_str!("../../../src/http3/client.rs");
const SERVER: &str = include_str!("../../../src/http3/server.rs");
const PROXY: &str = include_str!("../../../src/proxy/mod.rs");

/// The response-header bound of every bounded case.
const BOUND_MS: u64 = 1_000;

const NOW: Duration = Duration::ZERO;

fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

/// Drive one upload and return how it ended, when, and whether it armed its
/// timer.
async fn drive(
    client_deadline: Option<Duration>,
    credential_expiry: Option<Duration>,
    upload_timeout_ms: u64,
    write_timeout_ms: u64,
    frames: &[(Duration, Duration)],
) -> (UploadEnd, Duration, bool) {
    let started = tokio::time::Instant::now();
    let plan = credential_expiry.map(|after| {
        (
            StreamAuthDeadline {
                at: started + after,
                termination: StreamAuthTermination::CredentialExpired,
            },
            StreamAuthProtocolFamily::Http,
            StreamAuthTerminationLatch::default(),
        )
    });
    let (end, timer_armed) = drive_native_h3_upload_for_test(
        client_deadline.map(|after| started + after),
        plan.as_ref(),
        upload_timeout_ms,
        write_timeout_ms,
        frames,
    )
    .await;
    (end, started.elapsed(), timer_armed)
}

fn assert_ended_at(case: &str, elapsed: Duration, expected_ms: u64) {
    assert!(
        elapsed >= ms(expected_ms) && elapsed <= ms(expected_ms + 5),
        "{case}: ended after {elapsed:?}, expected {expected_ms}ms"
    );
}

#[tokio::test(start_paused = true)]
async fn a_client_that_stops_sending_is_ended_at_the_header_bound() {
    let (end, elapsed, armed) =
        drive(None, None, BOUND_MS, 0, &[(NOW, NOW), (ms(60_000), NOW)]).await;
    assert_eq!(end, UploadEnd::ClientStalled);
    assert_ended_at("stalled", elapsed, BOUND_MS);
    assert!(armed);
}

#[tokio::test(start_paused = true)]
async fn frames_that_trickle_in_do_not_extend_the_bound() {
    let trickle = [(ms(300), NOW); 50];
    let (end, elapsed, _) = drive(None, None, BOUND_MS, 0, &trickle).await;
    assert_eq!(end, UploadEnd::ClientStalled);
    assert_ended_at("trickling", elapsed, BOUND_MS);
}

#[tokio::test(start_paused = true)]
async fn a_backend_that_stops_taking_the_upload_is_not_the_clients_timeout() {
    // Even with no write timeout, a relayed frame cannot outlive the bound.
    let (end, elapsed, _) = drive(None, None, BOUND_MS, 0, &[(NOW, ms(60_000))]).await;
    assert_eq!(end, UploadEnd::BackendTimeout);
    assert_ended_at("no write timeout", elapsed, BOUND_MS);

    // The idle write timeout keeps its own, earlier, expiry.
    let (end, elapsed, _) = drive(None, None, BOUND_MS, 400, &[(NOW, ms(60_000))]).await;
    assert_eq!(end, UploadEnd::BackendTimeout);
    assert_ended_at("write timeout", elapsed, 400);

    // A frame that arrives at the bound itself: the client was still sending.
    let (end, elapsed, _) = drive(None, None, BOUND_MS, 0, &[(ms(BOUND_MS), NOW)]).await;
    assert_eq!(end, UploadEnd::BackendTimeout);
    assert_ended_at("frame at the bound", elapsed, BOUND_MS);
}

/// Drive one coalesced write whose parts the backend accepts after `accepts`,
/// under a 400ms write timeout. Returns how it ended, and when.
async fn drive_batch(
    credential_expiry: Option<Duration>,
    upload_timeout_ms: u64,
    accepts: &[Duration],
) -> (UploadEnd, Duration) {
    let started = tokio::time::Instant::now();
    let plan = credential_expiry.map(|after| {
        (
            StreamAuthDeadline {
                at: started + after,
                termination: StreamAuthTermination::CredentialExpired,
            },
            StreamAuthProtocolFamily::Http,
            StreamAuthTerminationLatch::default(),
        )
    });
    let end =
        drive_native_h3_upload_write_for_test(None, plan.as_ref(), upload_timeout_ms, 400, accepts)
            .await;
    (end, started.elapsed())
}

#[tokio::test(start_paused = true)]
async fn the_write_timeout_restarts_whenever_the_backend_accepts_part_of_a_batch() {
    // Slow but steady: far past the write timeout in total, never idle for it.
    let (end, elapsed) = drive_batch(None, 0, &[ms(300); 20]).await;
    assert_eq!(end, UploadEnd::Relayed);
    assert_ended_at("slow but steady", elapsed, 6_000);

    // A backend that stops partway is timed out from the last byte it took.
    let (end, elapsed) = drive_batch(None, 0, &[ms(300), ms(300), ms(60_000)]).await;
    assert_eq!(end, UploadEnd::BackendTimeout);
    assert_ended_at("stopped partway", elapsed, 600 + 400);
}

#[tokio::test(start_paused = true)]
async fn progress_within_a_batch_extends_no_absolute_bound() {
    let (end, elapsed) = drive_batch(None, BOUND_MS, &[ms(300); 20]).await;
    assert_eq!(end, UploadEnd::BackendTimeout);
    assert_ended_at("response-header bound", elapsed, BOUND_MS);

    let (end, elapsed) = drive_batch(Some(ms(700)), BOUND_MS, &[ms(300); 20]).await;
    assert_eq!(end, UploadEnd::AuthorizationLifetime);
    assert_ended_at("credential expiry", elapsed, 700);
}

#[tokio::test(start_paused = true)]
async fn an_upload_that_keeps_up_is_relayed_and_arms_at_most_one_timer() {
    // Frames that are always ready never arm the timer.
    let ready = [(NOW, NOW); 64];
    let (end, _, armed) = drive(None, None, BOUND_MS, 0, &ready).await;
    assert_eq!(end, UploadEnd::Relayed);
    assert!(!armed, "an upload that never waits must arm no timer");

    let (end, elapsed, armed) = drive(
        None,
        None,
        BOUND_MS,
        0,
        &[(ms(300), NOW), (ms(300), ms(100)), (ms(200), NOW)],
    )
    .await;
    assert_eq!(end, UploadEnd::Relayed);
    assert_ended_at("within the bound", elapsed, 900);
    assert!(armed);
}

#[tokio::test(start_paused = true)]
async fn a_zero_header_bound_leaves_the_upload_unbounded() {
    let hour = Duration::from_secs(3_600);
    let (end, elapsed, armed) = drive(None, None, 0, 0, &[(NOW, NOW), (hour, hour)]).await;
    assert_eq!(end, UploadEnd::Relayed);
    assert!(elapsed >= hour * 2);
    assert!(!armed);
}

#[tokio::test(start_paused = true)]
async fn the_earliest_of_the_upload_client_and_credential_bounds_wins() {
    for (case, client, credential, expected, at_ms) in [
        (
            "client deadline first",
            Some(400),
            None,
            UploadEnd::ClientDeadline,
            400,
        ),
        (
            "client deadline tie",
            Some(BOUND_MS),
            None,
            UploadEnd::ClientDeadline,
            BOUND_MS,
        ),
        (
            "client deadline later",
            Some(5_000),
            None,
            UploadEnd::ClientStalled,
            BOUND_MS,
        ),
        (
            "credential first",
            None,
            Some(400),
            UploadEnd::AuthorizationLifetime,
            400,
        ),
        (
            "credential later",
            None,
            Some(5_000),
            UploadEnd::ClientStalled,
            BOUND_MS,
        ),
        (
            "credential before the client deadline",
            Some(700),
            Some(400),
            UploadEnd::AuthorizationLifetime,
            400,
        ),
    ] {
        let (end, elapsed, _) = drive(
            client.map(ms),
            credential.map(ms),
            BOUND_MS,
            0,
            &[(NOW, NOW), (ms(60_000), NOW)],
        )
        .await;
        assert_eq!(end, expected, "{case}");
        assert_ended_at(case, elapsed, at_ms);
    }
}

/// `src` from `start` to the first `end` after it, without whitespace.
fn squeezed_region(src: &str, start: &str, end: &str) -> String {
    src.split(start)
        .nth(1)
        .unwrap_or_else(|| panic!("missing {start:?}"))
        .split(end)
        .next()
        .unwrap_or_else(|| panic!("unbounded region after {start:?}"))
        .split_whitespace()
        .collect()
}

#[test]
fn both_native_h3_upload_loops_bound_every_client_read_and_keep_the_head_wait_fresh() {
    for (signature, bound, reads) in [
        (
            "async fn do_request_streaming_body(",
            "letauth=auth.bounding_upload(header_read_timeout_ms);",
            // The DATA loop and the end-of-stream read after it.
            2,
        ),
        (
            "async fn forward_incoming_body_and_read_response(",
            "letauth=auth.bounding_upload(proxy.backend_read_timeout_ms);",
            1,
        ),
    ] {
        let relay = squeezed_region(CLIENT, signature, "\n    }\n");
        assert!(relay.contains(bound), "{signature}: no upload bound");
        assert_eq!(
            relay
                .matches("await_h3_client_upload(auth,upload_timer.as_mut(),")
                .count(),
            reads,
            "{signature}: every client read must run under the upload bound"
        );
        assert!(
            relay.contains("iflen==0{auth.refuse_elapsed_upload()?;continue;}"),
            "{signature}: an empty frame must not outlast the bound"
        );
        let head = relay
            .split("recv_h3_response_under_authorization(")
            .nth(1)
            .and_then(|call| call.split(".await").next())
            .unwrap_or_else(|| panic!("{signature}: no response-head wait"));
        assert!(
            head.contains("response_auth"),
            "{signature}: the response-head wait must not inherit the upload bound"
        );
    }
}

#[test]
fn every_native_h3_dispatch_arm_answers_a_stalled_upload_with_the_neutral_408() {
    let h1_h2 = squeezed_region(PROXY, "async fn proxy_to_backend_http3(", "\n}\n");
    let arm = h1_h2
        .split("==Some(crate::http3::client::H3ClientRequestFault::UploadStalled){")
        .nth(1)
        .and_then(|arm| arm.split("}elseif").next())
        .expect("the HTTP/1.1 and HTTP/2 dispatch handles the stall");
    assert!(
        arm.contains("client_upload_stall_backend_response(&proxy.id,\"http3\",resolved_ip,)"),
        "an HTTP/1.1 or HTTP/2 client takes the shared stall terminal"
    );
    let h3 = squeezed_region(
        SERVER,
        "fn h3_malformed_client_request_status_body(",
        "\n}\n",
    );
    assert!(
        h3.contains(
            "Some(crate::http3::client::H3ClientRequestFault::UploadStalled)=>Some((\
             StatusCode::REQUEST_TIMEOUT,r#\"{\"error\":\"Requestbodyreadtimedout\"}\"#,))"
        ),
        "an HTTP/3 client gets the same status and body"
    );
    let class = squeezed_region(SERVER, "fn classify_h3_error(", "\n}\n");
    let stall = class
        .find("H3ClientRequestFault::UploadStalled")
        .expect("the stall has its own class");
    let neutral = class
        .find("returncrate::retry::ErrorClass::ClientDisconnect;")
        .expect("the health-neutral class");
    assert!(stall < neutral);
}
