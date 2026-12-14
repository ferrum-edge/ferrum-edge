//! Concurrency coverage for the single-flight DB health cache behind
//! `/health` and `/status`: many simultaneous cold/expired-cache callers must
//! collapse to one backend probe per refresh window, fresh-cache hits must not
//! probe at all, a hung probe must be abandoned at the explicit timeout, and
//! an expired entry is served stale while a detached probe refreshes it
//! (issue #7698).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use ferrum_edge::admin::{CachedDbHealthResult, cached_db_health_connected};

/// Deliberately generous relative to the work each test performs: the
/// assertions below count probes, never elapsed time, so a wide freshness
/// window only removes the chance that runner preemption between two bursts
/// expires an entry the test expects to still be fresh.
const TTL: Duration = Duration::from_secs(2);
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);

type HealthCache = Arc<ArcSwap<Option<CachedDbHealthResult>>>;
type RefreshLock = Arc<tokio::sync::Mutex<()>>;

fn new_cache() -> (HealthCache, RefreshLock) {
    (
        Arc::new(ArcSwap::new(Arc::new(None))),
        Arc::new(tokio::sync::Mutex::new(())),
    )
}

struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

async fn ok_probe(probe_calls: Arc<AtomicUsize>, latency: Duration) -> Result<(), std::io::Error> {
    probe_calls.fetch_add(1, Ordering::SeqCst);
    tokio::time::sleep(latency).await;
    Ok(())
}

/// Wait until no refresh is in flight. The detached refresh task holds the
/// single-flight lock until it has stored its result.
async fn wait_for_refresh(refresh_lock: &RefreshLock) {
    drop(refresh_lock.lock().await);
}

async fn burst(
    cache: &HealthCache,
    refresh_lock: &RefreshLock,
    factory_calls: &Arc<AtomicUsize>,
    probe_calls: &Arc<AtomicUsize>,
) {
    let results = futures::future::join_all((0..8).map(|_| {
        let factory_calls = Arc::clone(factory_calls);
        let probe_calls = Arc::clone(probe_calls);
        cached_db_health_connected(cache, refresh_lock, TTL, PROBE_TIMEOUT, move || {
            factory_calls.fetch_add(1, Ordering::SeqCst);
            ok_probe(probe_calls, Duration::ZERO)
        })
    }))
    .await;
    assert!(results.iter().all(|connected| *connected));
}

#[tokio::test]
async fn concurrent_cold_cache_callers_share_one_probe() {
    let (cache, refresh_lock) = new_cache();
    let factory_calls = Arc::new(AtomicUsize::new(0));
    let probe_calls = Arc::new(AtomicUsize::new(0));

    let results = futures::future::join_all((0..16).map(|_| {
        let factory_calls = Arc::clone(&factory_calls);
        let probe_calls = Arc::clone(&probe_calls);
        cached_db_health_connected(
            &cache,
            &refresh_lock,
            TTL,
            PROBE_TIMEOUT,
            // Slow enough that every caller observes the empty cache before
            // the first refresh completes.
            move || {
                factory_calls.fetch_add(1, Ordering::SeqCst);
                ok_probe(probe_calls, Duration::from_millis(100))
            },
        )
    }))
    .await;

    assert!(results.iter().all(|connected| *connected));
    assert_eq!(
        factory_calls.load(Ordering::SeqCst),
        1,
        "only the refresh owner may invoke its lazy probe factory"
    );
    assert_eq!(
        probe_calls.load(Ordering::SeqCst),
        1,
        "16 concurrent cold-cache callers must collapse to one probe"
    );

    // A follow-up burst within the TTL is served from the fresh cache and
    // never constructs a boxed async-trait probe future or reaches the database.
    burst(&cache, &refresh_lock, &factory_calls, &probe_calls).await;
    burst(&cache, &refresh_lock, &factory_calls, &probe_calls).await;
    assert_eq!(
        factory_calls.load(Ordering::SeqCst),
        1,
        "fresh-cache hits must not invoke the probe factory"
    );
    assert_eq!(
        probe_calls.load(Ordering::SeqCst),
        1,
        "fresh-cache hits must not probe"
    );
}

#[tokio::test]
async fn expired_cache_refreshes_once_per_window() {
    let (cache, refresh_lock) = new_cache();
    let factory_calls = Arc::new(AtomicUsize::new(0));
    let probe_calls = Arc::new(AtomicUsize::new(0));

    // First window: cold cache elects a single refresher.
    burst(&cache, &refresh_lock, &factory_calls, &probe_calls).await;
    assert_eq!(factory_calls.load(Ordering::SeqCst), 1);
    assert_eq!(probe_calls.load(Ordering::SeqCst), 1);

    // Let the entry expire, then confirm the next burst (served stale) starts
    // exactly one refresh for the new window.
    tokio::time::sleep(TTL * 2).await;
    burst(&cache, &refresh_lock, &factory_calls, &probe_calls).await;
    assert_eq!(factory_calls.load(Ordering::SeqCst), 2);
    wait_for_refresh(&refresh_lock).await;
    assert_eq!(
        probe_calls.load(Ordering::SeqCst),
        2,
        "an expired entry must refresh exactly once per window"
    );

    // The refreshed entry is immediately fresh again.
    burst(&cache, &refresh_lock, &factory_calls, &probe_calls).await;
    assert_eq!(factory_calls.load(Ordering::SeqCst), 2);
    assert_eq!(probe_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn failed_probe_caches_failure_for_the_window() {
    let (cache, refresh_lock) = new_cache();
    let probe_calls = Arc::new(AtomicUsize::new(0));

    let failing_probe = |probe_calls: Arc<AtomicUsize>| async move {
        probe_calls.fetch_add(1, Ordering::SeqCst);
        Err(std::io::Error::other("database unreachable"))
    };

    let results = futures::future::join_all((0..8).map(|_| {
        let probe_calls = Arc::clone(&probe_calls);
        cached_db_health_connected(&cache, &refresh_lock, TTL, PROBE_TIMEOUT, move || {
            failing_probe(probe_calls)
        })
    }))
    .await;
    assert!(results.iter().all(|connected| !*connected));
    assert_eq!(probe_calls.load(Ordering::SeqCst), 1);

    // The failure result is cached like a success: callers within the window
    // get the coarse not-connected signal without re-hitting the database.
    let results = futures::future::join_all((0..8).map(|_| {
        let probe_calls = Arc::clone(&probe_calls);
        cached_db_health_connected(&cache, &refresh_lock, TTL, PROBE_TIMEOUT, move || {
            failing_probe(probe_calls)
        })
    }))
    .await;
    assert!(results.iter().all(|connected| !*connected));
    assert_eq!(probe_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn hung_probe_is_abandoned_at_the_timeout() {
    let (cache, refresh_lock) = new_cache();
    let probe_calls = Arc::new(AtomicUsize::new(0));
    let probe_cancelled = Arc::new(AtomicBool::new(false));
    let probe_timeout = Duration::from_millis(100);

    let started = tokio::time::Instant::now();
    let probe_calls_for_factory = Arc::clone(&probe_calls);
    let probe_cancelled_for_factory = Arc::clone(&probe_cancelled);
    let connected = cached_db_health_connected(
        &cache,
        &refresh_lock,
        TTL,
        probe_timeout,
        move || async move {
            probe_calls_for_factory.fetch_add(1, Ordering::SeqCst);
            let _drop_flag = DropFlag(probe_cancelled_for_factory);
            std::future::pending::<Result<(), std::io::Error>>().await
        },
    )
    .await;

    assert!(!connected, "a hung probe must report not-connected");
    assert_eq!(probe_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        started.elapsed(),
        probe_timeout,
        "paused time must advance by exactly the configured per-call timeout"
    );
    assert!(
        probe_cancelled.load(Ordering::SeqCst),
        "timing out must drop and cancel the in-flight probe future"
    );

    // The timeout outcome is cached for the window, so a follow-up caller is
    // answered without another doomed probe.
    let connected = cached_db_health_connected(&cache, &refresh_lock, TTL, PROBE_TIMEOUT, || {
        ok_probe(Arc::clone(&probe_calls), Duration::ZERO)
    })
    .await;
    assert!(!connected);
    assert_eq!(probe_calls.load(Ordering::SeqCst), 1);
}

/// Issue #7698: once the entry expires, callers get the stale value at once
/// while one detached probe refreshes it. A hung database must not stall the
/// readiness answer for the probe timeout.
#[tokio::test]
async fn expired_entry_is_served_stale_while_a_hung_probe_refreshes() {
    let (cache, refresh_lock) = new_cache();
    let ttl = Duration::from_millis(50);
    let probe_timeout = Duration::from_millis(400);

    assert!(
        cached_db_health_connected(&cache, &refresh_lock, ttl, probe_timeout, || async {
            Ok::<(), std::io::Error>(())
        })
        .await
    );
    tokio::time::sleep(ttl * 2).await;

    let factory_calls = Arc::new(AtomicUsize::new(0));
    let started = std::time::Instant::now();
    let results = futures::future::join_all((0..8).map(|_| {
        let factory_calls = Arc::clone(&factory_calls);
        cached_db_health_connected(&cache, &refresh_lock, ttl, probe_timeout, move || {
            factory_calls.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<Result<(), std::io::Error>>()
        })
    }))
    .await;
    assert!(
        started.elapsed() < probe_timeout / 2,
        "stale-cache callers must not wait for the hung probe (took {:?})",
        started.elapsed()
    );
    assert!(
        results.iter().all(|connected| *connected),
        "the stale connected value is served while the refresh runs"
    );
    assert_eq!(
        factory_calls.load(Ordering::SeqCst),
        1,
        "exactly one background refresh starts for the expired window"
    );

    // While the refresh is still in flight, further callers keep getting the
    // stale value without starting another probe.
    assert!(
        cached_db_health_connected(&cache, &refresh_lock, ttl, probe_timeout, || {
            factory_calls.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<Result<(), std::io::Error>>()
        })
        .await
    );
    assert_eq!(factory_calls.load(Ordering::SeqCst), 1);

    // The detached refresh times out and stores `false` for the next caller.
    wait_for_refresh(&refresh_lock).await;
    let probe_calls = Arc::new(AtomicUsize::new(0));
    assert!(
        !cached_db_health_connected(&cache, &refresh_lock, ttl, probe_timeout, || {
            ok_probe(Arc::clone(&probe_calls), Duration::ZERO)
        })
        .await,
        "the timed-out refresh caches not-connected"
    );
    assert_eq!(probe_calls.load(Ordering::SeqCst), 0);
}

/// Issue #7698: a caller that is dropped while it waits for the cold-cache
/// probe (for example a probe client that hit its own deadline) must not
/// cancel the refresh; the next caller is answered from its stored result.
#[tokio::test]
async fn dropped_cold_cache_caller_does_not_cancel_the_refresh() {
    let (cache, refresh_lock) = new_cache();
    let probe_calls = Arc::new(AtomicUsize::new(0));

    let probe_calls_for_factory = Arc::clone(&probe_calls);
    let abandoned = tokio::time::timeout(
        Duration::from_millis(20),
        cached_db_health_connected(&cache, &refresh_lock, TTL, PROBE_TIMEOUT, move || {
            ok_probe(probe_calls_for_factory, Duration::from_millis(200))
        }),
    )
    .await;
    assert!(
        abandoned.is_err(),
        "the caller gives up before the probe ends"
    );

    wait_for_refresh(&refresh_lock).await;
    assert_eq!(probe_calls.load(Ordering::SeqCst), 1);
    let factory_calls = Arc::new(AtomicUsize::new(0));
    let factory_calls_for_factory = Arc::clone(&factory_calls);
    assert!(
        cached_db_health_connected(&cache, &refresh_lock, TTL, PROBE_TIMEOUT, move || {
            factory_calls_for_factory.fetch_add(1, Ordering::SeqCst);
            ok_probe(Arc::new(AtomicUsize::new(0)), Duration::ZERO)
        })
        .await,
        "the refresh started by the dropped caller stored its result"
    );
    assert_eq!(
        factory_calls.load(Ordering::SeqCst),
        0,
        "the stored result is fresh, so no second probe runs"
    );
}
