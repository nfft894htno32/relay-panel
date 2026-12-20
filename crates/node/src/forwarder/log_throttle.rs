//! node-v1.3.2 (N7): lock-free monotonic rate limiter for hot-path warnings.
//!
//! Prevents error storms (unreachable targets, spoofed PROXY headers, SNI
//! fallback floods, PerIpLimiter overflow, or transient accept/recv EMFILE
//! bursts) from saturating CPU and journald disk I/O while preserving the first
//! occurrence immediately and summarizing suppressed repeats.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Instant;

fn epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

/// Lock-free per-callsite log rate limiter.
///
/// Uses a process-wide monotonic `Instant` shifted by `+ 1` second so every
/// valid timestamp is `>= 1`, reserving `0` exclusively as the "never emitted"
/// sentinel (avoiding the 0th-second boundary bug where `elapsed == 0` would
/// look indistinguishable from "never logged").
pub struct LogThrottle {
    last_secs: AtomicU64,
    suppressed: AtomicU64,
}

impl LogThrottle {
    pub const fn new() -> Self {
        Self {
            last_secs: AtomicU64::new(0),
            suppressed: AtomicU64::new(0),
        }
    }

    /// Check whether a throttled warning should be emitted now.
    ///
    /// Returns `Some(suppressed_since_last_emit)` for the single winning caller
    /// in each `interval_secs` window (strictly `Some(0)` on the very first call),
    /// or `None` when suppressed (incrementing the suppressed counter).
    #[inline]
    pub fn check(&self, interval_secs: u64) -> Option<u64> {
        // node-v1.3.2 (N7): +1 guarantees `now >= 1` even during the first
        // second of process uptime so `0` strictly means "never emitted".
        let now = epoch().elapsed().as_secs() + 1;
        self.check_at(now, interval_secs)
    }

    #[inline]
    fn check_at(&self, now: u64, interval_secs: u64) -> Option<u64> {
        debug_assert!(now >= 1, "monotonic timestamp must be >= 1; 0 is sentinel");
        let last = self.last_secs.load(Ordering::Relaxed);
        if (last == 0 || now.saturating_sub(last) >= interval_secs)
            && self
                .last_secs
                .compare_exchange(last, now, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            return Some(self.suppressed.swap(0, Ordering::Relaxed));
        }
        self.suppressed.fetch_add(1, Ordering::Relaxed);
        None
    }
}

impl Default for LogThrottle {
    fn default() -> Self {
        Self::new()
    }
}

/// Emit a throttled `tracing::warn!` at most once every `$interval_secs`
/// seconds through `$throttle` (`&LogThrottle`), appending
/// `"({} similar suppressed in the last {}s)"` whenever prior events were
/// suppressed, and downgrading suppressed repeats to `tracing::debug!`.
macro_rules! warn_throttled {
    ($throttle:expr, $interval_secs:expr, $($arg:tt)+) => {{
        let interval: u64 = $interval_secs;
        match ($throttle).check(interval) {
            Some(0) => ::tracing::warn!($($arg)+),
            Some(suppressed) => ::tracing::warn!(
                "{} ({} similar suppressed in the last {}s)",
                format_args!($($arg)+),
                suppressed,
                interval
            ),
            None => ::tracing::debug!($($arg)+),
        }
    }};
}

pub(crate) use warn_throttled;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn first_call_at_zero_uptime_emits_once_and_counts_suppressed_in_window() {
        let t = LogThrottle::new();
        // Simulate 0th second of process uptime (`elapsed == 0` -> `now == 1`).
        assert_eq!(t.check_at(1, 60), Some(0));
        assert_eq!(t.check_at(1, 60), None);
        assert_eq!(t.check_at(30, 60), None);
        // Just shy of 60s (`60 - 1 == 59 < 60`) -> still suppressed.
        assert_eq!(t.check_at(60, 60), None);
        // Window elapsed (`61 - 1 == 60 >= 60`) -> emits and reports 3 suppressed.
        assert_eq!(t.check_at(61, 60), Some(3));
    }

    #[test]
    fn cross_window_resets_suppressed_counter_cleanly() {
        let t = LogThrottle::new();
        assert_eq!(t.check_at(10, 10), Some(0));
        assert_eq!(t.check_at(12, 10), None);
        assert_eq!(t.check_at(15, 10), None);
        assert_eq!(t.check_at(20, 10), Some(2));
        // Quiet window with zero suppressed events -> next emission reports 0.
        assert_eq!(t.check_at(35, 10), Some(0));
        // Real monotonic clock call must also return Some(0) on a fresh instance.
        let fresh = LogThrottle::new();
        assert_eq!(fresh.check(60), Some(0));
        assert_eq!(fresh.check(60), None);
    }

    #[test]
    fn concurrent_threads_allow_strictly_one_emission_per_window() {
        const THREADS: usize = 24;
        let throttle = Arc::new(LogThrottle::new());
        let barrier = Arc::new(Barrier::new(THREADS));

        // Window 1: all threads race simultaneously on a fresh throttle (`last == 0`).
        let mut handles = Vec::with_capacity(THREADS);
        for _ in 0..THREADS {
            let t = throttle.clone();
            let b = barrier.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                t.check_at(1, 60)
            }));
        }
        let results1: Vec<Option<u64>> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners1: Vec<u64> = results1.into_iter().flatten().collect();
        assert_eq!(
            winners1,
            vec![0],
            "strictly 1 thread may win the initial window, with 0 prior suppressed"
        );

        // Window 2: advance past interval (`now = 61`); all threads race again.
        let mut handles2 = Vec::with_capacity(THREADS);
        for _ in 0..THREADS {
            let t = throttle.clone();
            let b = barrier.clone();
            handles2.push(std::thread::spawn(move || {
                b.wait();
                t.check_at(61, 60)
            }));
        }
        let results2: Vec<Option<u64>> = handles2.into_iter().map(|h| h.join().unwrap()).collect();
        let winners2: Vec<u64> = results2.into_iter().flatten().collect();
        assert_eq!(
            winners2.len(),
            1,
            "strictly 1 thread may win the second window"
        );
        // The remaining THREADS - 1 losers from Window 1 were counted before
        // Window 2's swap(0) (plus any Window 2 losers that ran fetch_add before swap).
        let total_after = winners2[0] + throttle.suppressed.load(Ordering::Relaxed);
        assert_eq!(
            total_after,
            ((THREADS - 1) * 2) as u64,
            "every losing concurrent call across both windows must be accounted for"
        );
    }
}
