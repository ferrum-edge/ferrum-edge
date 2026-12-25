//! Coverage for the OIDC refresh single-flight registry (issue #4640): the
//! cap-reached eviction pass, expired-record replacement, cancelled-leader
//! cleanup, and the follower wait outcomes. Every test drives the registry
//! through the `_test_support` seams with shrunken limits, so no wall-clock
//! sleep is involved and every assertion is deterministic.

use ferrum_edge::_test_support::{
    OidcRefreshFlightJoinForTest, OidcRefreshFlightLeaderForTest, OidcRefreshFlightWaitForTest,
    OidcRefreshFlightsForTest, oidc_refresh_failure_from_string_for_test,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn key(id: u8) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[0] = id;
    key
}

fn lead(flights: &OidcRefreshFlightsForTest, id: u8) -> OidcRefreshFlightLeaderForTest<'_> {
    match flights.join(key(id)) {
        OidcRefreshFlightJoinForTest::Leader(leader) => leader,
        OidcRefreshFlightJoinForTest::Follower(_) => panic!("key {id} already has a live leader"),
        OidcRefreshFlightJoinForTest::Completed => panic!("key {id} already completed"),
    }
}

fn complete(flights: &OidcRefreshFlightsForTest, id: u8, age: Duration) {
    lead(flights, id)
        .publish_completed_ago(age)
        .expect("the monotonic clock represents the requested age");
}

fn is_follower(join: &OidcRefreshFlightJoinForTest<'_>) -> bool {
    matches!(join, OidcRefreshFlightJoinForTest::Follower(_))
}

#[test]
fn refresh_failure_from_string_is_a_deferrable_other_failure() {
    // Transport, parse, and token-type failures reach `RefreshFailure` through
    // `?` on a `String`; they must never be classified as a spent credential.
    assert_eq!(
        oidc_refresh_failure_from_string_for_test("{\"error\":\"Token refresh failed\"}".into()),
        Some("{\"error\":\"Token refresh failed\"}".to_string())
    );
}

#[test]
fn cap_reached_join_drops_expired_records_before_any_live_completed_record() {
    let retention = Duration::from_secs(10);
    let flights = OidcRefreshFlightsForTest::new(retention, 3);
    complete(&flights, 1, Duration::from_secs(20));
    complete(&flights, 2, Duration::from_secs(5));
    complete(&flights, 3, Duration::from_secs(1));
    assert_eq!(flights.flight_count(), 3);

    // The cap is reached, so the join runs the eviction pass first. Only the
    // expired record goes; once the map is under the cap nothing else does.
    let newcomer = lead(&flights, 4);
    assert!(!flights.contains(&key(1)), "the expired record is evicted");
    assert!(flights.contains(&key(2)), "a record inside retention stays");
    assert!(flights.contains(&key(3)), "a record inside retention stays");
    assert!(flights.contains(&key(4)), "the newcomer owns a fresh slot");
    assert_eq!(flights.flight_count(), 3);

    // A cancelled newcomer frees its own slot and nothing else.
    drop(newcomer);
    assert!(!flights.contains(&key(4)));
    assert_eq!(flights.flight_count(), 2);
}

#[test]
fn cap_reached_join_of_a_retained_key_adopts_its_record_instead_of_evicting_it() {
    let flights = OidcRefreshFlightsForTest::new(Duration::from_secs(60), 2);
    complete(&flights, 1, Duration::from_secs(5));
    complete(&flights, 2, Duration::from_secs(1));
    assert_eq!(flights.flight_count(), 2);

    // Key 1 holds the oldest completed record. At the cap its own joiner must
    // adopt that record rather than run the eviction pass, which would remove
    // it and hand the joiner a fresh leadership: a second submission of the
    // token inside the retention window.
    assert!(
        matches!(
            flights.join(key(1)),
            OidcRefreshFlightJoinForTest::Completed
        ),
        "a within-retention record is adopted at the cap"
    );
    assert!(flights.contains(&key(1)));
    assert!(flights.contains(&key(2)));
    assert_eq!(flights.flight_count(), 2);
}

#[test]
fn cap_reached_join_evicts_the_oldest_completed_record_and_never_a_live_flight() {
    let flights = OidcRefreshFlightsForTest::new(Duration::from_secs(60), 3);
    let live = lead(&flights, 1);
    complete(&flights, 2, Duration::from_secs(5));
    complete(&flights, 3, Duration::from_secs(2));
    assert_eq!(flights.flight_count(), 3);

    // Nothing is expired, so the pass falls through to oldest-completed
    // eviction. The live flight is older than both records but is untouchable:
    // evicting it would let a second leader submit the same token.
    let newcomer = lead(&flights, 4);
    assert!(
        flights.contains(&key(1)),
        "the live flight is never evicted"
    );
    assert!(
        !flights.contains(&key(2)),
        "the oldest completed record is evicted"
    );
    assert!(
        flights.contains(&key(3)),
        "the newer completed record stays"
    );
    assert!(flights.contains(&key(4)));
    assert_eq!(flights.flight_count(), 3);
    assert!(
        is_follower(&flights.join(key(1))),
        "the surviving live flight still coalesces later requests"
    );

    drop(newcomer);
    drop(live);
    assert_eq!(
        flights.flight_count(),
        1,
        "only the retained record remains"
    );
}

#[test]
fn eviction_pass_with_only_live_flights_removes_nothing() {
    let flights = OidcRefreshFlightsForTest::new(Duration::from_secs(60), 2);
    let first = lead(&flights, 1);
    let second = lead(&flights, 2);
    flights.evict_completed();
    assert_eq!(
        flights.flight_count(),
        2,
        "live flights are not eviction candidates"
    );

    // Even over the cap, a new generation still gets its leader: the bound
    // limits retained records, not in-flight transitions.
    let third = lead(&flights, 3);
    assert_eq!(flights.flight_count(), 3);
    drop(third);
    drop(second);
    drop(first);
    assert_eq!(flights.flight_count(), 0);
}

#[test]
fn completed_record_inside_retention_is_adopted_and_an_expired_one_is_replaced() {
    let retention = Duration::from_secs(5);
    let flights = OidcRefreshFlightsForTest::new(retention, 64);
    complete(&flights, 1, Duration::from_secs(1));
    complete(&flights, 2, Duration::from_secs(6));
    assert_eq!(flights.flight_count(), 2);

    assert!(
        matches!(
            flights.join(key(1)),
            OidcRefreshFlightJoinForTest::Completed
        ),
        "a record inside retention is adopted instead of re-submitting the token"
    );

    // The expired record is replaced in place by a new leader for the same key.
    let replacement = lead(&flights, 2);
    assert_eq!(flights.flight_count(), 2, "replacement reuses the entry");
    assert!(
        is_follower(&flights.join(key(2))),
        "the replacement leader now owns the key"
    );

    // Cancelling the replacement removes exactly its own slot.
    drop(replacement);
    assert!(!flights.contains(&key(2)));
    assert!(flights.contains(&key(1)));
}

/// Issue #8290: making room examines the records it drops plus at most one, not
/// every retained record, and never evicts more than it did before.
#[test]
fn eviction_examines_only_the_records_it_drops() {
    let wide_key = |id: u32| {
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(&id.to_be_bytes());
        key
    };
    // One clock reading, so a slow run cannot reorder the completions.
    let now = Instant::now();
    let complete = |flights: &OidcRefreshFlightsForTest, id: u32, age: Duration| {
        let OidcRefreshFlightJoinForTest::Leader(leader) = flights.join(wide_key(id)) else {
            panic!("key {id} is new");
        };
        let completed_at = now
            .checked_sub(age)
            .expect("the monotonic clock represents the requested age");
        leader.publish_completed_at(completed_at);
    };
    for retained in [1024u32, 4096] {
        let cap = retained as usize;
        let flights = OidcRefreshFlightsForTest::new(Duration::from_secs(60), cap);
        // Completed out of key order: the highest id is the oldest.
        for id in 0..retained {
            complete(&flights, id, Duration::from_millis(u64::from(id)));
        }
        assert!(flights.completion_index_matches());
        assert_eq!(flights.evict_completed(), 1, "{retained} recent records");
        assert_eq!(flights.flight_count(), cap - 1);
        assert!(!flights.contains(&wide_key(retained - 1)), "oldest goes");
        assert!(flights.contains(&wide_key(retained - 2)));

        // Below the cap nothing recent goes.
        assert_eq!(flights.evict_completed(), 1);
        assert_eq!(flights.flight_count(), cap - 1);

        // A burst of expired records goes at once, and nothing else with it.
        let expired = OidcRefreshFlightsForTest::new(Duration::from_secs(60), cap);
        for id in 0..retained {
            let age = if id < 16 { 90 } else { 1 };
            complete(&expired, id, Duration::from_secs(age));
        }
        assert_eq!(expired.evict_completed(), 17);
        assert_eq!(expired.flight_count(), cap - 16);
        assert!(!expired.contains(&wide_key(15)));
        assert!(expired.contains(&wide_key(16)));
        assert!(expired.completion_index_matches());
    }

    // Live flights are not examined at all.
    let flights = OidcRefreshFlightsForTest::new(Duration::from_secs(60), 2);
    let _live: Vec<_> = (0..4).map(|id| lead(&flights, id)).collect();
    assert_eq!(flights.evict_completed(), 0);
    assert_eq!(flights.flight_count(), 4);
}

/// Yields that let another thread run up to the lock it is about to wait for.
/// Too few only weaken a test; they never fail it.
const HANDOFF_YIELDS: usize = 10_000;

/// Issue #8290: a completed record is never visible before the completion index
/// holds it, or a join at the cap would find nothing to evict and exceed it.
#[test]
fn completed_record_is_not_visible_before_it_is_indexed() {
    type Finish = fn(OidcRefreshFlightLeaderForTest<'_>);
    let finishes: [(&str, Finish); 2] = [
        ("publish", |leader| {
            leader.publish_completed_at(Instant::now());
        }),
        ("cancel after grant", |leader| leader.cancel_after_grant()),
    ];
    for (label, finish) in finishes {
        let flights = OidcRefreshFlightsForTest::new(Duration::from_secs(60), 1);
        let leader = lead(&flights, 1);
        let started = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            flights.with_completion_index_held(|| {
                scope.spawn(|| {
                    started.fetch_add(1, Ordering::SeqCst);
                    finish(leader);
                });
                while started.load(Ordering::SeqCst) == 0 {
                    std::thread::yield_now();
                }
                for _ in 0..HANDOFF_YIELDS {
                    assert!(
                        is_follower(&flights.join(key(1))),
                        "{label}: visible while the index cannot hold it"
                    );
                    std::thread::yield_now();
                }
            });
        });
        assert!(flights.completion_index_matches(), "{label}");

        // Visible and indexed: the next join at the cap evicts it.
        let newcomer = lead(&flights, 2);
        assert!(!flights.contains(&key(1)), "{label}");
        assert_eq!(flights.flight_count(), 1, "{label}");
        drop(newcomer);
    }
}

/// Issue #8290: when two passes start at the cap and dropping an expired record
/// already makes room, neither may evict an unexpired one, whose token a later
/// request would then submit again.
#[test]
fn concurrent_evictions_keep_an_unexpired_record_once_there_is_room() {
    for _ in 0..16 {
        let flights = OidcRefreshFlightsForTest::new(Duration::from_secs(60), 2);
        complete(&flights, 1, Duration::from_secs(90));
        complete(&flights, 2, Duration::from_secs(1));
        let started = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            flights.with_completion_index_held(|| {
                for _ in 0..2 {
                    scope.spawn(|| {
                        started.fetch_add(1, Ordering::SeqCst);
                        flights.evict_completed();
                    });
                }
                while started.load(Ordering::SeqCst) < 2 {
                    std::thread::yield_now();
                }
                for _ in 0..HANDOFF_YIELDS {
                    std::thread::yield_now();
                }
            });
        });
        assert!(!flights.contains(&key(1)), "the expired record goes");
        assert!(flights.contains(&key(2)), "the unexpired record stays");
        assert!(flights.completion_index_matches());
    }
}

/// Issue #8290: replacing an expired record, cancelling its new leader, and
/// cancelling a leader after the grant all keep the completion index equal to
/// the completed slots, so no newer flight is evicted for an old record.
#[tokio::test]
async fn completion_index_follows_replacement_and_cancellation() {
    let flights = OidcRefreshFlightsForTest::new(Duration::from_secs(5), 2);
    complete(&flights, 1, Duration::from_secs(6));
    assert!(flights.completion_index_matches());

    // The new leader's live flight is not the expired record it replaced.
    let replacement = lead(&flights, 1);
    assert!(flights.completion_index_matches());
    let other = lead(&flights, 2);
    assert_eq!(flights.evict_completed(), 0);
    assert!(is_follower(&flights.join(key(1))));
    drop(other);
    assert!(flights.completion_index_matches());

    // Cancelled after the provider accepted the grant: a follower adopts the
    // published record instead of submitting the spent token again.
    let OidcRefreshFlightJoinForTest::Follower(mut follower) = flights.join(key(1)) else {
        panic!("a second request for the same token must follow the leader");
    };
    replacement.cancel_after_grant();
    assert_eq!(
        follower.wait().await,
        OidcRefreshFlightWaitForTest::LeaderGone
    );
    assert!(matches!(
        flights.join(key(1)),
        OidcRefreshFlightJoinForTest::Completed
    ));
    assert!(flights.completion_index_matches());

    // That record is an ordinary eviction candidate.
    let live = lead(&flights, 3);
    let newcomer = lead(&flights, 4);
    assert!(!flights.contains(&key(1)), "the only completed record goes");
    assert!(flights.contains(&key(3)));
    assert!(flights.completion_index_matches());
    drop(newcomer);
    drop(live);
    assert_eq!(flights.flight_count(), 0);
    assert!(flights.completion_index_matches());
}

#[tokio::test]
async fn published_outcome_reaches_a_waiting_follower_and_stays_adoptable() {
    let flights = OidcRefreshFlightsForTest::new(Duration::from_secs(25), 64);
    let leader = lead(&flights, 1);
    let OidcRefreshFlightJoinForTest::Follower(mut follower) = flights.join(key(1)) else {
        panic!("a second request for the same token must follow the leader");
    };

    leader
        .publish_completed_ago(Duration::ZERO)
        .expect("the monotonic clock represents now");
    assert_eq!(
        follower.wait().await,
        OidcRefreshFlightWaitForTest::Published
    );
    assert!(
        matches!(
            flights.join(key(1)),
            OidcRefreshFlightJoinForTest::Completed
        ),
        "a published leader retains its record for late arrivals"
    );
}

#[tokio::test]
async fn cancelled_leader_frees_the_slot_and_a_follower_re_elects() {
    let flights = OidcRefreshFlightsForTest::new(Duration::from_secs(25), 64);
    let leader = lead(&flights, 1);
    let OidcRefreshFlightJoinForTest::Follower(mut follower) = flights.join(key(1)) else {
        panic!("a second request for the same token must follow the leader");
    };

    // The leader's request is cancelled before it publishes: its cleanup must
    // remove the slot so the follower observes the closed channel and can take
    // over as the single replacement leader.
    drop(leader);
    assert!(
        !flights.contains(&key(1)),
        "a cancelled leader frees its slot"
    );
    assert_eq!(
        follower.wait().await,
        OidcRefreshFlightWaitForTest::LeaderGone
    );
    let replacement = lead(&flights, 1);
    assert_eq!(flights.flight_count(), 1);
    drop(replacement);
}

#[tokio::test(start_paused = true)]
async fn follower_wait_times_out_without_stealing_the_live_flight() {
    let flights = OidcRefreshFlightsForTest::new(Duration::from_secs(25), 64);
    let leader = lead(&flights, 1);
    let OidcRefreshFlightJoinForTest::Follower(mut follower) = flights.join(key(1)) else {
        panic!("a second request for the same token must follow the leader");
    };

    // The clock is paused, so the only way the wait finishes is the follower
    // bound firing: nothing is ever published and the sender stays alive.
    assert_eq!(
        follower.wait().await,
        OidcRefreshFlightWaitForTest::TimedOut
    );
    assert!(
        is_follower(&flights.join(key(1))),
        "a timed-out follower leaves the live leader in place"
    );
    drop(leader);
    assert!(!flights.contains(&key(1)));
}
