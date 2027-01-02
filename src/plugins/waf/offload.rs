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

use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Bodies and WebSocket messages of at least this many bytes are scanned on the
/// blocking pool. With the built-in rules a scan of this size takes milliseconds,
/// and handing it over and back takes tens of microseconds. With a few cheap
/// rules, the hand-over would dominate for much smaller bodies.
const OFFLOAD_THRESHOLD_BYTES: usize = 2 * 1024;

/// One of this many CPUs is left to the tokio workers.
const RESERVED_CPU_DIVISOR: usize = 8;

/// Scans may use one of this many blocking threads at most. io_uring splice
/// relays can hold half of them for the life of their connections
/// (`derive_io_uring_splice_max_concurrent`).
const BLOCKING_POOL_DIVISOR: usize = 4;

/// The scan did not run to completion, so nothing is known about the body. The
/// caller must refuse it, whatever the mode or the configured dispositions are.
/// That is a runtime that stops, and in a build that unwinds also a scan that
/// panics. A release build ends with the panic.
#[derive(Debug)]
pub(super) struct ScanFailed;

static CONFIGURED_SLOTS: OnceLock<usize> = OnceLock::new();
static SLOTS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(configured_slots())));

#[cfg(any(test, feature = "test-support"))]
tokio::task_local! {
    /// Replaces the process-wide slots, so that a test can hold or close them
    /// without an effect on other tests.
    static TEST_SLOTS: Arc<Semaphore>;
}

fn available_cpus() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

fn configured_slots() -> usize {
    *CONFIGURED_SLOTS.get_or_init(|| derive_scan_slots(None, available_cpus()))
}

/// One per CPU, less one for every eight CPUs, but not more than a quarter of
/// the blocking pool.
///
/// Scans use all the CPU time they get, so a lower limit would cost scan
/// throughput on a machine that has nothing else to do.
///
/// Zero means that every scan runs in place: other long tasks can hold all the
/// threads of a pool of fewer than four, and a scan would wait for them.
fn derive_scan_slots(blocking_threads: Option<usize>, cpus: usize) -> usize {
    let pool = blocking_threads.unwrap_or(crate::proxy::tcp_proxy::DEFAULT_BLOCKING_THREADS);
    (cpus - cpus / RESERVED_CPU_DIVISOR).min(pool / BLOCKING_POOL_DIVISOR)
}

/// Size the slots from the process configuration. Called once at startup, before
/// a listener is bound; later calls change nothing.
pub(super) fn initialize(blocking_threads: Option<usize>) {
    let _ = CONFIGURED_SLOTS.set(derive_scan_slots(blocking_threads, available_cpus()));
}

#[cfg(any(test, feature = "test-support"))]
pub(super) async fn with_test_slots<F: Future>(slots: Arc<Semaphore>, future: F) -> F::Output {
    TEST_SLOTS.scope(slots, future).await
}

/// Whether a scan of `length` bytes leaves the thread that serves the request.
pub(super) fn applies(length: usize) -> bool {
    length >= OFFLOAD_THRESHOLD_BYTES && (configured_slots() > 0 || test_slots().is_some())
}

#[cfg(any(test, feature = "test-support"))]
fn test_slots() -> Option<Arc<Semaphore>> {
    TEST_SLOTS.try_with(Arc::clone).ok()
}

#[cfg(not(any(test, feature = "test-support")))]
fn test_slots() -> Option<Arc<Semaphore>> {
    None
}

/// Wait for a free slot.
pub(super) async fn slot() -> Result<OwnedSemaphorePermit, ScanFailed> {
    let slots = test_slots().unwrap_or_else(|| SLOTS.clone());
    slots.acquire_owned().await.map_err(|_| ScanFailed)
}

/// A scan until a thread of the blocking pool takes it. If the caller is
/// cancelled, the scan is dropped. Tokio would keep the closure of an aborted
/// task, and with it the memory of the body, until a thread comes to it.
struct Waiting<S>(Arc<Mutex<Option<S>>>);

impl<S> Drop for Waiting<S> {
    fn drop(&mut self) {
        drop(take(&self.0));
    }
}

fn take<S>(waiting: &Mutex<Option<S>>) -> Option<S> {
    waiting
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
}

/// Run `scan` on the blocking pool.
///
/// If the caller is cancelled, a scan that still waits for a thread does not run
/// and gives back its memory at once. It keeps its slot until a thread comes to
/// its empty task, so that cancelled scans cannot fill the queue of the pool. A
/// scan that runs cannot be stopped, so it keeps both until it ends.
pub(super) async fn run<T: Send + 'static>(
    slot: OwnedSemaphorePermit,
    scan: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ScanFailed> {
    let waiting = Waiting(Arc::new(Mutex::new(Some(scan))));
    let for_thread = Arc::clone(&waiting.0);
    let task = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let scan = take(&for_thread)?;
        Some(scan())
    });
    task.await.ok().flatten().ok_or(ScanFailed)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::time::Duration;

    use futures_util::FutureExt;
    use tokio::sync::{OwnedSemaphorePermit, Semaphore};

    use super::{derive_scan_slots, run, slot, with_test_slots};

    #[test]
    fn slots_leave_room_for_workers_and_other_blocking_work() {
        for (blocking_threads, cpus, slots) in [
            (None, 1, 1),
            (None, 2, 2),
            (None, 7, 7),
            (None, 8, 7),
            (None, 16, 14),
            (Some(8), 16, 2),
            (Some(4), 16, 1),
            (Some(3), 16, 0),
            (Some(1), 1, 0),
            (None, 4096, 128),
        ] {
            assert_eq!(
                derive_scan_slots(blocking_threads, cpus),
                slots,
                "{blocking_threads:?} blocking threads, {cpus} CPUs"
            );
        }
    }

    async fn take_slot(slots: &Arc<Semaphore>) -> OwnedSemaphorePermit {
        let taken = with_test_slots(slots.clone(), slot()).await;
        taken.expect("the slots are open")
    }

    async fn wait_for_free_slot(slots: &Arc<Semaphore>) {
        tokio::time::timeout(Duration::from_secs(10), slots.acquire())
            .await
            .expect("the slot is free again")
            .expect("the slots are open")
            .forget();
    }

    #[tokio::test]
    async fn slots_are_given_in_arrival_order() {
        let slots = Arc::new(Semaphore::new(0));
        let mut first = Box::pin(take_slot(&slots));
        let mut second = Box::pin(take_slot(&slots));
        assert!((&mut first).now_or_never().is_none());
        assert!((&mut second).now_or_never().is_none());

        slots.add_permits(1);
        assert!((&mut second).now_or_never().is_none());
        drop(first.await);
        drop(second.await);
    }

    #[tokio::test]
    async fn a_scan_that_panics_fails_and_frees_its_slot() {
        let slots = Arc::new(Semaphore::new(1));
        let result = run(take_slot(&slots).await, || panic!("scan")).await;
        assert!(matches!(result, Err::<(), _>(super::ScanFailed)));
        wait_for_free_slot(&slots).await;
    }

    #[tokio::test]
    async fn a_cancelled_scan_that_runs_keeps_its_slot_until_it_ends() {
        let slots = Arc::new(Semaphore::new(1));
        let (started, has_started) = tokio::sync::oneshot::channel();
        let (release, released) = mpsc::channel::<()>();
        let scan = run(take_slot(&slots).await, move || {
            started.send(()).expect("the test waits");
            released.recv()
        });
        tokio::select! {
            _ = scan => panic!("the scan waits for its release"),
            started = has_started => started.expect("the scan runs"),
        }
        assert_eq!(slots.available_permits(), 0);
        release.send(()).expect("the scan still runs");
        wait_for_free_slot(&slots).await;
    }

    #[test]
    fn a_cancelled_scan_that_waits_for_a_thread_does_not_run() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let slots = Arc::new(Semaphore::new(1));
            let (release, released) = mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || released.recv());
            let (ran, has_run) = mpsc::channel::<()>();
            let mut scan = Box::pin(run(take_slot(&slots).await, move || ran.send(())));
            assert!((&mut scan).now_or_never().is_none());
            assert_eq!(slots.available_permits(), 0);
            drop(scan);

            // The only thread is still taken. What the scan held is free, but its
            // empty task still waits in the queue and counts.
            assert_eq!(has_run.try_recv(), Err(mpsc::TryRecvError::Disconnected));
            assert_eq!(slots.available_permits(), 0);
            release.send(()).expect("the blocker waits");
            blocker.await.expect("blocker").expect("released");
            wait_for_free_slot(&slots).await;
        });
    }
}
