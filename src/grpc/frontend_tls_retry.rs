//! When a data plane re-stages Gateway frontend TLS for listeners it withdrew
//! because a certificate read failed or was not attempted.
//!
//! A data plane builds its Gateway certificate resolver when it stages a
//! control-plane snapshot. A listener whose Secret cannot be read at that
//! moment (for example a new pod whose first snapshot arrives while the
//! Kubernetes API is briefly unreachable) is withdrawn, the rest of the
//! snapshot applies, and the pod becomes ready. Without a retry that listener
//! would stay withdrawn until the next snapshot, which on a quiet control
//! plane can be as late as the ConfigSync stream rotation. The ConfigSync loop
//! therefore stages the applied snapshot's frontend TLS again on this
//! schedule while any listener is withdrawn for a retryable reason.
//!
//! This type only decides *when*. It holds no configuration and performs no
//! I/O, so it is driven with explicit instants and jitter entropy.

use std::time::{Duration, Instant};

use crate::util::backoff::jittered_backoff_with_entropy;

/// Delay before the first retry once a snapshot (or a retry that made
/// progress) leaves a listener withdrawn over a failed read.
///
/// Two seconds: the outages this covers (an API server restart or failover, a
/// brief network partition) usually clear within seconds, and a failed read
/// already took up to the per-source timeout, so a sooner retry would mostly
/// fail again.
pub const FIRST_RETRY_DELAY_SECS: u64 = 2;

/// Longest delay between retries.
///
/// One minute bounds how long a listener stays withdrawn after its Secret
/// becomes readable again (plus up to 25% jitter), while a data plane whose
/// Secret stays unreadable (for example one missing RBAC) reads it at most
/// about once a minute. A retry reads only the listeners that are not
/// serving, so a fleet of data planes adds little Kubernetes API load.
pub const MAX_RETRY_DELAY_SECS: u64 = 60;

/// What a retry achieved, as reported by
/// [`WithdrawnListenerRetry::after_retry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryProgress {
    /// No listener remains withdrawn for a retryable reason; retries stop.
    Done,
    /// Fewer listeners are withdrawn for a retryable reason than before; the
    /// next retry comes after the first delay again.
    Improved,
    /// No fewer listeners are withdrawn for a retryable reason; the delay
    /// grows.
    Unchanged,
}

/// The retry schedule for one applied snapshot's withdrawn listeners.
///
/// Capped exponential backoff with ±25% jitter, from
/// [`FIRST_RETRY_DELAY_SECS`] up to [`MAX_RETRY_DELAY_SECS`]. Idle (no timer)
/// whenever nothing retryable is withdrawn.
#[derive(Debug, Default)]
pub struct WithdrawnListenerRetry {
    next: Option<ScheduledRetry>,
}

#[derive(Debug, Clone, Copy)]
struct ScheduledRetry {
    due: Instant,
    /// The jittered wait from scheduling to `due`.
    wait: Duration,
    /// The unjittered delay; the next one doubles it.
    delay_secs: u64,
    /// Listeners withdrawn for a retryable reason when this was scheduled.
    retryable: usize,
    /// The last attempt could not be staged at all.
    failed: bool,
}

impl WithdrawnListenerRetry {
    /// When the next retry is due; `None` when no retry is scheduled.
    pub fn due(&self) -> Option<Instant> {
        self.next.map(|next| next.due)
    }

    /// The jittered wait the current schedule was set with, for logging.
    pub fn wait(&self) -> Option<Duration> {
        self.next.map(|next| next.wait)
    }

    /// A snapshot's frontend TLS was committed leaving `retryable` listeners
    /// withdrawn over a failed or skipped read. Replaces any pending retry,
    /// including its backoff: the new snapshot supersedes it.
    pub fn after_snapshot(&mut self, retryable: usize, now: Instant, entropy: u64) {
        self.next =
            (retryable > 0).then(|| scheduled(FIRST_RETRY_DELAY_SECS, retryable, now, entropy));
    }

    /// A retry was staged and left `retryable` listeners withdrawn for a
    /// retryable reason. Schedules the next retry, or stops when none
    /// remains.
    pub fn after_retry(&mut self, retryable: usize, now: Instant, entropy: u64) -> RetryProgress {
        let previous = self.next.take();
        if retryable == 0 {
            return RetryProgress::Done;
        }
        let improved = previous.is_some_and(|previous| retryable < previous.retryable);
        let delay_secs = match previous {
            Some(previous) if !improved => grow(previous.delay_secs),
            _ => FIRST_RETRY_DELAY_SECS,
        };
        self.next = Some(scheduled(delay_secs, retryable, now, entropy));
        if improved {
            RetryProgress::Improved
        } else {
            RetryProgress::Unchanged
        }
    }

    /// A retry could not be staged at all; nothing was committed. Backs off
    /// further while keeping the listeners it waits for. Returns `true` for
    /// the first failure in a row, so it is reported once rather than on
    /// every attempt.
    pub fn after_failed_retry(&mut self, now: Instant, entropy: u64) -> bool {
        let Some(previous) = self.next else {
            return false;
        };
        let mut next = scheduled(grow(previous.delay_secs), previous.retryable, now, entropy);
        next.failed = true;
        self.next = Some(next);
        !previous.failed
    }

    /// Stop retrying.
    pub fn cancel(&mut self) {
        self.next = None;
    }
}

fn grow(delay_secs: u64) -> u64 {
    delay_secs.saturating_mul(2).min(MAX_RETRY_DELAY_SECS)
}

fn scheduled(delay_secs: u64, retryable: usize, now: Instant, entropy: u64) -> ScheduledRetry {
    let wait = jittered_backoff_with_entropy(delay_secs, entropy);
    ScheduledRetry {
        // An `Instant` this far ahead cannot overflow on any supported
        // platform; if it ever did, retrying immediately is the safe answer.
        due: now.checked_add(wait).unwrap_or(now),
        wait,
        delay_secs,
        retryable,
        failed: false,
    }
}
