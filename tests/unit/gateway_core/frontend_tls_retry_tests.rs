//! The schedule a data plane re-stages Gateway frontend TLS on while a
//! listener is withdrawn because its certificate could not be read.

use std::time::{Duration, Instant};

use ferrum_edge::grpc::frontend_tls_retry::{
    FIRST_RETRY_DELAY_SECS, MAX_RETRY_DELAY_SECS, RetryProgress, WITHDRAWN_LISTENERS_METRIC,
    WithdrawnListenerCounts, WithdrawnListenerGauge, WithdrawnListenerRetry,
    render_withdrawn_listeners_prometheus,
};

/// Fixed jitter entropy, so a test is deterministic. Waits are still checked
/// against the whole ±25% jitter window.
const ENTROPY: u64 = 0;

fn seconds(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

/// The wait a schedule was set with lies within ±25% of `delay_secs`.
fn assert_jittered_wait(retry: &WithdrawnListenerRetry, delay_secs: u64) {
    let wait = retry.wait().expect("a retry is scheduled");
    let base = seconds(delay_secs);
    assert!(
        wait >= base.mul_f64(0.75) && wait <= base.mul_f64(1.25),
        "wait {wait:?} is not within 25% of {base:?}"
    );
}

#[test]
fn no_timer_when_nothing_retryable_is_withdrawn() {
    let mut retry = WithdrawnListenerRetry::default();
    assert_eq!(retry.due(), None);

    // A snapshot that withdrew nothing for a retryable reason (nothing at
    // all, or only invalid / expired / revoked material) arms nothing.
    retry.after_snapshot(0, Instant::now(), ENTROPY);
    assert_eq!(retry.due(), None);
    assert_eq!(retry.wait(), None);
}

#[test]
fn a_retryable_withdrawal_schedules_the_first_retry_within_seconds() {
    let now = Instant::now();
    for entropy in [0, 1, 999, 1_000, u64::MAX] {
        let mut retry = WithdrawnListenerRetry::default();
        retry.after_snapshot(1, now, entropy);
        let due = retry.due().expect("a retry is scheduled");
        assert!(due > now);
        assert_jittered_wait(&retry, FIRST_RETRY_DELAY_SECS);
        assert_eq!(due, now + retry.wait().expect("wait"));
    }
}

#[test]
fn an_unchanged_retry_backs_off_exponentially_up_to_the_cap() {
    let now = Instant::now();
    let mut retry = WithdrawnListenerRetry::default();
    retry.after_snapshot(2, now, ENTROPY);
    let mut expected = FIRST_RETRY_DELAY_SECS;
    for _ in 0..10 {
        assert_eq!(retry.after_retry(2, now, ENTROPY), RetryProgress::Unchanged);
        expected = (expected * 2).min(MAX_RETRY_DELAY_SECS);
        assert_jittered_wait(&retry, expected);
    }
    assert_eq!(expected, MAX_RETRY_DELAY_SECS);
    assert!(retry.wait().expect("wait") <= seconds(MAX_RETRY_DELAY_SECS).mul_f64(1.25));
}

#[test]
fn progress_resets_the_delay_and_a_cure_stops_retrying() {
    let now = Instant::now();
    let mut retry = WithdrawnListenerRetry::default();
    retry.after_snapshot(3, now, ENTROPY);
    for _ in 0..4 {
        retry.after_retry(3, now, ENTROPY);
    }
    assert_jittered_wait(&retry, 32);

    assert_eq!(retry.after_retry(1, now, ENTROPY), RetryProgress::Improved);
    assert_jittered_wait(&retry, FIRST_RETRY_DELAY_SECS);

    assert_eq!(retry.after_retry(0, now, ENTROPY), RetryProgress::Done);
    assert_eq!(retry.due(), None, "nothing retryable is withdrawn any more");
}

#[test]
fn a_new_snapshot_supersedes_a_pending_retry() {
    let now = Instant::now();
    let mut retry = WithdrawnListenerRetry::default();
    retry.after_snapshot(1, now, ENTROPY);
    for _ in 0..5 {
        retry.after_retry(1, now, ENTROPY);
    }
    assert_jittered_wait(&retry, MAX_RETRY_DELAY_SECS);

    // A later snapshot that still withdraws a listener restarts the schedule
    // from the first delay, measured from its own commit.
    let later = now + seconds(10);
    retry.after_snapshot(1, later, ENTROPY);
    assert_jittered_wait(&retry, FIRST_RETRY_DELAY_SECS);
    assert!(retry.due().expect("due") > later);

    // One that withdraws nothing retryable cancels the pending retry.
    retry.after_snapshot(0, later, ENTROPY);
    assert_eq!(retry.due(), None);
}

#[test]
fn a_failed_retry_backs_off_and_is_reported_once() {
    let now = Instant::now();
    let mut retry = WithdrawnListenerRetry::default();
    assert!(
        !retry.after_failed_retry(now, ENTROPY),
        "an idle schedule has nothing to back off"
    );
    assert_eq!(retry.due(), None);

    retry.after_snapshot(1, now, ENTROPY);
    assert!(retry.after_failed_retry(now, ENTROPY), "first failure");
    assert_jittered_wait(&retry, FIRST_RETRY_DELAY_SECS * 2);
    assert!(!retry.after_failed_retry(now, ENTROPY), "a repeat");
    assert_jittered_wait(&retry, FIRST_RETRY_DELAY_SECS * 4);

    // A retry that stages again ends the failure streak.
    assert_eq!(retry.after_retry(1, now, ENTROPY), RetryProgress::Unchanged);
    assert!(retry.after_failed_retry(now, ENTROPY));
}

#[test]
fn cancel_stops_retrying() {
    let mut retry = WithdrawnListenerRetry::default();
    retry.after_snapshot(1, Instant::now(), ENTROPY);
    retry.cancel();
    assert_eq!(retry.due(), None);
}

/// Issue #8061: the committed resolver's withdrawals split into listeners a
/// background retry can restore and listeners only a new snapshot can.
#[test]
fn withdrawn_listener_counts_split_retrying_from_invalid() {
    assert_eq!(
        WithdrawnListenerCounts::from_withdrawn(3, 1),
        WithdrawnListenerCounts {
            retrying: 1,
            invalid: 2,
        }
    );
    assert_eq!(
        WithdrawnListenerCounts::from_withdrawn(0, 0),
        WithdrawnListenerCounts::default()
    );
}

/// The gauge is absent until a data plane commits CP-delivered frontend TLS,
/// then always reports the last committed resolver, back to zero once a
/// retry restores the listeners.
#[test]
fn withdrawn_listener_gauge_reports_the_last_committed_resolver() {
    let gauge = WithdrawnListenerGauge::new();
    assert_eq!(gauge.snapshot(), None);

    gauge.record(WithdrawnListenerCounts::from_withdrawn(2, 2));
    assert_eq!(
        gauge.snapshot(),
        Some(WithdrawnListenerCounts {
            retrying: 2,
            invalid: 0,
        })
    );

    gauge.record(WithdrawnListenerCounts::default());
    assert_eq!(gauge.snapshot(), Some(WithdrawnListenerCounts::default()));
}

/// Fixed cardinality: one series per bounded reason, the standard namespace
/// label, and nothing naming a listener, hostname or Secret.
#[test]
fn withdrawn_listener_gauge_renders_fixed_cardinality_series() {
    let mut output = String::new();
    render_withdrawn_listeners_prometheus(&mut output, ",namespace=\"edge\"", None);
    assert!(output.is_empty(), "absent outside a data plane");

    render_withdrawn_listeners_prometheus(
        &mut output,
        ",namespace=\"edge\"",
        Some(WithdrawnListenerCounts {
            retrying: 1,
            invalid: 3,
        }),
    );
    assert_eq!(
        WITHDRAWN_LISTENERS_METRIC,
        "ferrum_frontend_tls_withdrawn_listeners"
    );
    assert_eq!(
        output,
        "# HELP ferrum_frontend_tls_withdrawn_listeners Gateway API listeners whose certificate \
         this data plane does not serve, by bounded reason.\n\
         # TYPE ferrum_frontend_tls_withdrawn_listeners gauge\n\
         ferrum_frontend_tls_withdrawn_listeners{reason=\"retrying\",namespace=\"edge\"} 1\n\
         ferrum_frontend_tls_withdrawn_listeners{reason=\"invalid\",namespace=\"edge\"} 3\n"
    );
}
