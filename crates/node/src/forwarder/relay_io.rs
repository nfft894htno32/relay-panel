//! node-v1.3.2 (N1): shared TCP bidirectional copy watchdog for half-close
//! idle timeouts (`TCP_HALF_CLOSE_IDLE_SECS`, default 60s) and optional
//! full-connection idle timeouts (`TCP_IDLE_TIMEOUT_SECS`, default 0 = off).
//!
//! Used by both the cross-platform userspace copy loop (`tcp.rs`) and the
//! Linux `splice(2)` zero-copy loop (`splice.rs`) so half-closed connections
//! whose peer never sends its own FIN/RST cannot leak file descriptors and
//! rule connection-cap slots indefinitely.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::time::Instant;

const DEFAULT_HALF_CLOSE_IDLE_SECS: u64 = 60;
const MAX_HALF_CLOSE_IDLE_SECS: u64 = 86_400;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 0;
const MAX_IDLE_TIMEOUT_SECS: u64 = 604_800;

/// Parse `TCP_HALF_CLOSE_IDLE_SECS`: default `60`, `0` disables (`None`),
/// clamped to `<= 86_400`s so absurd values cannot overflow `Instant`/`sleep`.
/// Invalid or negative values fall back to the `60`s default.
pub fn half_close_idle_from(env: Option<String>) -> Option<Duration> {
    let secs = match env.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => DEFAULT_HALF_CLOSE_IDLE_SECS,
        Some(raw) => raw.parse::<u64>().unwrap_or(DEFAULT_HALF_CLOSE_IDLE_SECS),
    }
    .min(MAX_HALF_CLOSE_IDLE_SECS);
    (secs > 0).then(|| Duration::from_secs(secs))
}

/// Parse `TCP_IDLE_TIMEOUT_SECS`: default `0` (`None`, disabled),
/// clamped to `<= 604_800`s so absurd values cannot overflow `Instant`/`sleep`.
/// Invalid or `0` values return `None`.
pub fn idle_timeout_from(env: Option<String>) -> Option<Duration> {
    let secs = match env.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => DEFAULT_IDLE_TIMEOUT_SECS,
        Some(raw) => raw.parse::<u64>().unwrap_or(DEFAULT_IDLE_TIMEOUT_SECS),
    }
    .min(MAX_IDLE_TIMEOUT_SECS);
    (secs > 0).then(|| Duration::from_secs(secs))
}

/// Configured half-close idle timeout (`TCP_HALF_CLOSE_IDLE_SECS`).
pub fn tcp_half_close_idle() -> Option<Duration> {
    static VAL: OnceLock<Option<Duration>> = OnceLock::new();
    *VAL.get_or_init(|| {
        let val = half_close_idle_from(std::env::var("TCP_HALF_CLOSE_IDLE_SECS").ok());
        match val {
            Some(d) => tracing::info!("TCP: half-close idle timeout = {}s", d.as_secs()),
            None => tracing::info!("TCP: half-close idle timeout disabled (0)"),
        }
        val
    })
}

/// Configured bidirectional idle timeout (`TCP_IDLE_TIMEOUT_SECS`).
pub fn tcp_idle_timeout() -> Option<Duration> {
    static VAL: OnceLock<Option<Duration>> = OnceLock::new();
    *VAL.get_or_init(|| {
        let val = idle_timeout_from(std::env::var("TCP_IDLE_TIMEOUT_SECS").ok());
        match val {
            Some(d) => tracing::info!("TCP: bidirectional idle timeout = {}s", d.as_secs()),
            None => tracing::info!("TCP: bidirectional idle timeout disabled (0)"),
        }
        val
    })
}

/// Lock-free monotonic activity timestamp shared by the two copy directions.
///
/// Hot-path `touch()` performs only an `Instant::elapsed()` read and a single
/// `Ordering::Relaxed` atomic store — zero timer resets or locks per chunk.
pub struct Activity {
    base: Instant,
    last_ms: AtomicU64,
    /// Active directions currently sleeping inside token-bucket rate-limit
    /// `acquire_*` after reading `n > 0` bytes. While non-zero, the relay itself
    /// is pacing buffered data, so `idle_for()` returns `Duration::ZERO` and a
    /// 32 KiB chunk throttled >60s cannot be killed by the half-close/idle timer.
    throttled: AtomicU64,
}

pub struct ThrottleGuard<'a> {
    activity: &'a Activity,
}

impl Drop for ThrottleGuard<'_> {
    fn drop(&mut self) {
        // Touch BEFORE clearing `throttled` so a concurrent `idle_for()` reader
        // never observes `throttled == 0` alongside a pre-sleep `last_ms`.
        self.activity.touch();
        self.activity.throttled.fetch_sub(1, Ordering::Release);
    }
}

impl Activity {
    pub fn new() -> Self {
        Self {
            base: Instant::now(),
            last_ms: AtomicU64::new(0),
            throttled: AtomicU64::new(0),
        }
    }

    /// Record progress on either direction of the connection.
    #[inline]
    pub fn touch(&self) {
        let now_ms = self.base.elapsed().as_millis().min(u64::MAX as u128) as u64;
        self.last_ms.store(now_ms, Ordering::Relaxed);
    }

    /// Mark that a copy direction has read bytes and is waiting on rate-limiter
    /// token refill; dropping the guard refreshes `touch()`.
    #[inline]
    pub fn begin_throttle(&self) -> ThrottleGuard<'_> {
        self.throttled.fetch_add(1, Ordering::Acquire);
        ThrottleGuard { activity: self }
    }

    /// Elapsed time since the last `touch()` (or construction), or `Duration::ZERO`
    /// while a direction is actively throttled by the rate limiter.
    ///
    /// node-v1.3.2: uses `saturating_sub` so slightly out-of-order concurrent
    /// `touch()` stores from two worker threads can never underflow.
    #[inline]
    pub fn idle_for(&self) -> Duration {
        if self.throttled.load(Ordering::Acquire) > 0 {
            return Duration::ZERO;
        }
        let now_ms = self.base.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let last = self.last_ms.load(Ordering::Relaxed);
        Duration::from_millis(now_ms.saturating_sub(last))
    }
}

impl Default for Activity {
    fn default() -> Self {
        Self::new()
    }
}

enum FirstFinished<A, B> {
    A(A),
    B(B),
}

/// Drive both copy directions `a` and `b` using the process-configured
/// `TCP_HALF_CLOSE_IDLE_SECS` and `TCP_IDLE_TIMEOUT_SECS` timeouts.
pub async fn join_with_timeouts<FA, FB, A, B>(
    activity: &Activity,
    a: FA,
    b: FB,
) -> (Option<A>, Option<B>)
where
    FA: Future<Output = A>,
    FB: Future<Output = B>,
{
    join_with_timeouts_cfg(activity, a, b, tcp_half_close_idle(), tcp_idle_timeout()).await
}

/// Testable inner implementation of [`join_with_timeouts`] with explicit
/// timeout parameters.
///
/// Returns `(Some(ra), Some(rb))` when both directions complete normally,
/// `(Some(ra), None)` / `(None, Some(rb))` when the remaining direction is cut
/// after half-close idle timeout, or `(None, None)` when cut by the global
/// bidirectional idle timeout while both directions are still open.
pub async fn join_with_timeouts_cfg<FA, FB, A, B>(
    activity: &Activity,
    a: FA,
    b: FB,
    half_close_idle: Option<Duration>,
    idle_timeout: Option<Duration>,
) -> (Option<A>, Option<B>)
where
    FA: Future<Output = A>,
    FB: Future<Output = B>,
{
    // Fast path: when both timeouts are disabled (0), run a plain join with
    // zero timer allocations.
    if half_close_idle.is_none() && idle_timeout.is_none() {
        let (ra, rb) = tokio::join!(a, b);
        return (Some(ra), Some(rb));
    }

    tokio::pin!(a);
    tokio::pin!(b);

    // Phase 1: both directions are still open.
    let first = match idle_timeout {
        Some(global_grace) => loop {
            // node-v1.3.2: read `idle_for()` ONCE per check and compute the
            // remaining sleep via `saturating_sub` — never `grace - activity.idle_for()`.
            let idle = activity.idle_for();
            if idle >= global_grace {
                return (None, None);
            }
            tokio::select! {
                ra = &mut a => break FirstFinished::A(ra),
                rb = &mut b => break FirstFinished::B(rb),
                () = tokio::time::sleep(global_grace.saturating_sub(idle)) => {}
            }
        },
        None => tokio::select! {
            ra = &mut a => FirstFinished::A(ra),
            rb = &mut b => FirstFinished::B(rb),
        },
    };

    // Phase 2: one direction has finished (half-closed).
    // node-v1.3.2: MUST touch `activity` right at half-close entry so a
    // connection that sat idle for >grace while bidirectionally open (allowed
    // when `idle_timeout` is None) still grants the peer a full `grace` window
    // to respond or send its own FIN rather than killing it in 0ms.
    activity.touch();

    let phase2_grace = match (half_close_idle, idle_timeout) {
        (Some(hc), Some(id)) => hc.min(id),
        (Some(hc), None) => hc,
        (None, Some(id)) => id,
        (None, None) => unreachable!("handled by (None, None) fast path above"),
    };

    match first {
        FirstFinished::A(ra) => loop {
            let idle = activity.idle_for();
            if idle >= phase2_grace {
                return (Some(ra), None);
            }
            tokio::select! {
                rb = &mut b => return (Some(ra), Some(rb)),
                () = tokio::time::sleep(phase2_grace.saturating_sub(idle)) => {}
            }
        },
        FirstFinished::B(rb) => loop {
            let idle = activity.idle_for();
            if idle >= phase2_grace {
                return (None, Some(rb));
            }
            tokio::select! {
                ra = &mut a => return (Some(ra), Some(rb)),
                () = tokio::time::sleep(phase2_grace.saturating_sub(idle)) => {}
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_parsers_handle_defaults_zero_and_invalid_values() {
        assert_eq!(half_close_idle_from(None), Some(Duration::from_secs(60)));
        assert_eq!(
            half_close_idle_from(Some(String::new())),
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            half_close_idle_from(Some("  ".into())),
            Some(Duration::from_secs(60))
        );
        assert_eq!(half_close_idle_from(Some("0".into())), None);
        assert_eq!(half_close_idle_from(Some(" 0 ".into())), None);
        assert_eq!(
            half_close_idle_from(Some("15".into())),
            Some(Duration::from_secs(15))
        );
        assert_eq!(
            half_close_idle_from(Some("invalid".into())),
            Some(Duration::from_secs(60))
        );

        assert_eq!(idle_timeout_from(None), None);
        assert_eq!(idle_timeout_from(Some(String::new())), None);
        assert_eq!(idle_timeout_from(Some("0".into())), None);
        assert_eq!(idle_timeout_from(Some("bad".into())), None);
        assert_eq!(
            idle_timeout_from(Some("120".into())),
            Some(Duration::from_secs(120))
        );
        assert_eq!(
            half_close_idle_from(Some(u64::MAX.to_string())),
            Some(Duration::from_secs(MAX_HALF_CLOSE_IDLE_SECS))
        );
        assert_eq!(
            idle_timeout_from(Some(u64::MAX.to_string())),
            Some(Duration::from_secs(MAX_IDLE_TIMEOUT_SECS))
        );
    }

    #[test]
    fn activity_idle_for_never_underflows_even_if_last_ms_is_ahead() {
        let act = Activity::new();
        // Simulate an out-of-order future timestamp store from a racing thread.
        act.last_ms.store(u64::MAX, Ordering::Relaxed);
        assert_eq!(act.idle_for(), Duration::ZERO);
    }

    #[tokio::test]
    async fn cuts_hung_half_closed_direction_after_grace() {
        let act = Activity::new();
        let start = Instant::now();
        let (ra, rb) = join_with_timeouts_cfg(
            &act,
            async { 42u32 },
            std::future::pending::<u32>(),
            Some(Duration::from_millis(100)),
            None,
        )
        .await;
        let elapsed = start.elapsed();
        assert_eq!(ra, Some(42));
        assert_eq!(rb, None);
        assert!(elapsed >= Duration::from_millis(90));
        assert!(elapsed < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn half_close_resets_baseline_after_long_bidirectional_silence() {
        let act = Activity::new();
        // Sit completely silent for 180ms (> 100ms half-close grace) while BOTH
        // directions are still open (`idle_timeout = None`). When `a` finally
        // finishes at 180ms, `b` must still get a fresh 100ms window and
        // succeed at +50ms rather than being killed immediately.
        let (ra, rb) = join_with_timeouts_cfg(
            &act,
            async {
                tokio::time::sleep(Duration::from_millis(180)).await;
                "a_done"
            },
            async {
                tokio::time::sleep(Duration::from_millis(230)).await;
                "b_done"
            },
            Some(Duration::from_millis(100)),
            None,
        )
        .await;
        assert_eq!(ra, Some("a_done"));
        assert_eq!(rb, Some("b_done"));
    }

    #[tokio::test]
    async fn active_half_closed_stream_is_never_cut_while_touching() {
        let act = Activity::new();
        let act_b = &act;
        // `a` closes immediately; `b` runs for 240ms (2.4x the 100ms grace),
        // touching every 35ms. Must finish cleanly without timeout.
        let (ra, rb) = join_with_timeouts_cfg(
            &act,
            async { "eof" },
            async move {
                for _ in 0..7 {
                    tokio::time::sleep(Duration::from_millis(35)).await;
                    act_b.touch();
                }
                "completed_all_chunks"
            },
            Some(Duration::from_millis(100)),
            None,
        )
        .await;
        assert_eq!(ra, Some("eof"));
        assert_eq!(rb, Some("completed_all_chunks"));
    }

    #[tokio::test]
    async fn global_idle_timeout_cuts_silent_open_connection_when_enabled() {
        let act = Activity::new();
        let (ra, rb) = join_with_timeouts_cfg(
            &act,
            std::future::pending::<()>(),
            std::future::pending::<()>(),
            Some(Duration::from_secs(60)),
            Some(Duration::from_millis(100)),
        )
        .await;
        assert_eq!((ra, rb), (None, None));
    }

    #[tokio::test]
    async fn both_timeouts_disabled_waits_for_both_directions() {
        let act = Activity::new();
        let (ra, rb) = join_with_timeouts_cfg(
            &act,
            async {
                tokio::time::sleep(Duration::from_millis(30)).await;
                1
            },
            async {
                tokio::time::sleep(Duration::from_millis(60)).await;
                2
            },
            None,
            None,
        )
        .await;
        assert_eq!((ra, rb), (Some(1), Some(2)));
    }
}
