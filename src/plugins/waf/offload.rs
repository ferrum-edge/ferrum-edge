//! Runs the body scans that are too long for a request-serving thread.
//!
//! A scan is CPU work without a pause. On a tokio worker it would hold up every
//! other request of that worker, so a body of at least
//! [`OFFLOAD_THRESHOLD_BYTES`] is scanned on the blocking pool (issue #8489).
//!
//! The number of scans at a time is fixed and shared by all WAF instances. On a
//! machine with many CPUs it leaves some of them to the tokio workers, and it
//! leaves blocking threads for DNS, files and the overload monitor. A scan that
//! finds no free slot waits for one in arrival order. It is not refused: its
//! request or message is already admitted, and waiting costs no thread.

use std::sync::{Arc, LazyLock, OnceLock};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Bodies and WebSocket messages of at least this many bytes are scanned on the
/// blocking pool. With the built-in rules a scan of this size takes milliseconds,
/// and handing it over and back takes tens of microseconds. With a few cheap
/// rules, the hand-over would dominate for much smaller bodies.
pub(super) const OFFLOAD_THRESHOLD_BYTES: usize = 2 * 1024;

/// One of this many CPUs is left to the tokio workers.
const RESERVED_CPU_DIVISOR: usize = 8;

/// Scans may use one of this many blocking threads at most.
const BLOCKING_POOL_DIVISOR: usize = 4;

/// The scan did not run to completion, so nothing is known about the body. The
/// caller must refuse it, whatever the mode or the configured dispositions are.
#[derive(Debug)]
pub(super) struct ScanFailed;

static CONFIGURED_SLOTS: OnceLock<usize> = OnceLock::new();
static SLOTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| {
    let slots = *CONFIGURED_SLOTS.get_or_init(|| derive_scan_slots(None, available_cpus()));
    Arc::new(Semaphore::new(slots))
});

tokio::task_local! {
    /// Replaces the process-wide slots, so that a test can hold or close them
    /// without an effect on other tests.
    static TEST_SLOTS: Arc<Semaphore>;
}

fn available_cpus() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

/// One per CPU, less one for every eight CPUs, but not more than a quarter of
/// the blocking pool, and at least one.
///
/// Scans use all the CPU time they get, so a lower limit would cost scan
/// throughput on a machine that has nothing else to do.
fn derive_scan_slots(blocking_threads: Option<usize>, cpus: usize) -> usize {
    let pool = blocking_threads.unwrap_or(crate::proxy::tcp_proxy::DEFAULT_BLOCKING_THREADS);
    (cpus - cpus / RESERVED_CPU_DIVISOR)
        .min(pool / BLOCKING_POOL_DIVISOR)
        .max(1)
}

/// Size the slots from the process configuration. Called once at startup, before
/// a listener is bound; later calls change nothing.
pub(super) fn initialize(blocking_threads: Option<usize>) {
    let _ = CONFIGURED_SLOTS.set(derive_scan_slots(blocking_threads, available_cpus()));
}

pub(super) async fn with_test_slots<F: Future>(slots: Arc<Semaphore>, future: F) -> F::Output {
    TEST_SLOTS.scope(slots, future).await
}

/// Wait for a free slot.
pub(super) async fn slot() -> Result<OwnedSemaphorePermit, ScanFailed> {
    let slots = TEST_SLOTS
        .try_with(Arc::clone)
        .unwrap_or_else(|_| SLOTS.clone());
    slots.acquire_owned().await.map_err(|_| ScanFailed)
}

/// Run `scan` on the blocking pool.
///
/// The slot stays taken until the scan ends, also when the caller is cancelled:
/// a running scan cannot be stopped.
pub(super) async fn run<T: Send + 'static>(
    slot: OwnedSemaphorePermit,
    scan: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ScanFailed> {
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        scan()
    })
    .await
    .map_err(|_| ScanFailed)
}

#[cfg(test)]
mod tests {
    use super::derive_scan_slots;

    #[test]
    fn slots_leave_room_for_workers_and_other_blocking_work() {
        for (blocking_threads, cpus, slots) in [
            (None, 1, 1),
            (None, 2, 2),
            (None, 7, 7),
            (None, 8, 7),
            (None, 16, 14),
            (Some(8), 16, 2),
            (Some(1), 16, 1),
            (None, 4096, 128),
        ] {
            assert_eq!(
                derive_scan_slots(blocking_threads, cpus),
                slots,
                "{blocking_threads:?} blocking threads, {cpus} CPUs"
            );
        }
    }
}
