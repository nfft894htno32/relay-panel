//! v1.0.4: IPv4 outbound source-address binding for multi-NIC servers.
//!
//! Servers with separate NICs for IPv6 ingress and IPv4 egress need the
//! outbound TCP/UDP connection to originate from a specific IPv4 address.
//! This module provides a clean, testable abstraction over that choice.
//!
//! Configuration priority:
//! 1. OUTBOUND_BIND_IPV4 → use that exact IPv4 (fail on parse/not-local).
//! 2. OUTBOUND_INTERFACE → resolve the NIC's IPv4 address.
//! 3. Neither / OUTBOUND_INTERFACE=auto → system auto-route (no bind).

use dashmap::DashMap;
use futures_util::stream::{FuturesUnordered, StreamExt};
use socket2::{Domain, Protocol as S2Protocol, Socket, Type};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::Mutex as AsyncMutex;

// ── errors ──

#[allow(dead_code)]
#[derive(Debug)]
pub enum OutboundError {
    InvalidIp(String),
    IpNotLocal(String, String),
    InterfaceNotFound(String),
    InterfaceNoIpv4(String),
    Bind(std::io::Error),
    Connect(std::io::Error),
}

impl std::fmt::Display for OutboundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidIp(s) => write!(f, "invalid IPv4 address: {}", s),
            Self::IpNotLocal(ip, iface) => write!(f, "IPv4 {} is not on interface {}", ip, iface),
            Self::InterfaceNotFound(name) => write!(f, "interface not found: {}", name),
            Self::InterfaceNoIpv4(name) => {
                write!(f, "interface {} has no IPv4 address", name)
            }
            Self::Bind(e) => write!(f, "bind failed: {}", e),
            Self::Connect(e) => write!(f, "connect failed: {}", e),
        }
    }
}

impl std::error::Error for OutboundError {}

// ── config ──

#[derive(Debug, Clone)]
pub struct OutboundConfig {
    /// Exact IPv4 source address, e.g. "10.0.2.61".
    pub bind_ipv4: Option<String>,
    /// NIC name to resolve IPv4 from, e.g. "ens18". "auto" means no bind.
    pub interface: String,
}

impl Default for OutboundConfig {
    fn default() -> Self {
        Self {
            bind_ipv4: None,
            interface: "auto".to_string(),
        }
    }
}

/// Resolve the source IPv4 address from the outbound configuration.
/// Returns None when the system should auto-route (no bind).
fn resolve_bind_ipv4(config: &OutboundConfig) -> Result<Option<Ipv4Addr>, OutboundError> {
    // Priority 1: explicit OUTBOUND_BIND_IPV4.
    if let Some(ref raw) = config.bind_ipv4 {
        let ip: Ipv4Addr = raw
            .parse()
            .map_err(|_| OutboundError::InvalidIp(raw.clone()))?;
        // Verify the IP is actually local.
        if !is_local_ipv4(ip) {
            return Err(OutboundError::IpNotLocal(
                raw.clone(),
                config.interface.clone(),
            ));
        }
        tracing::info!("outbound: source IPv4 = {} (explicit)", ip);
        return Ok(Some(ip));
    }

    // Priority 2: OUTBOUND_INTERFACE (if not "auto").
    if config.interface != "auto" {
        let ip = interface_ipv4(&config.interface)?;
        tracing::info!(
            "outbound: source IPv4 = {} (from interface {})",
            ip,
            config.interface
        );
        return Ok(Some(ip));
    }

    // Priority 3: auto-route.
    tracing::info!("outbound: system auto-route (no source bind)");
    Ok(None)
}

// ── platform helpers ──

/// v1.0.4: verify an IPv4 address actually belongs to this host by trying to
/// bind a UDP socket to it. A non-local address fails with EADDRNOTAVAIL.
/// This is cross-platform and needs no external commands — the kernel is the
/// authority on which addresses are local. Used at startup so a typo'd or
/// foreign OUTBOUND_BIND_IPV4 aborts the node instead of silently sending
/// traffic from the wrong (or no) source.
fn is_local_ipv4(ip: Ipv4Addr) -> bool {
    std::net::UdpSocket::bind(SocketAddrV4::new(ip, 0)).is_ok()
}

fn interface_ipv4(name: &str) -> Result<Ipv4Addr, OutboundError> {
    // Use the OS to find the interface's IPv4 address.
    // Cross-platform approach: iterate network interfaces.
    #[cfg(target_os = "linux")]
    {
        // On Linux, we can use `ip -4 addr show dev {name}` via std::process.
        // For a no-dependency approach, try creating a UDP socket bound to the
        // interface via SO_BINDTODEVICE and reading the local address.
        // Fallback: try `getifaddrs` or parse `/proc/net/fib_trie`.
        let output = std::process::Command::new("ip")
            .args(["-4", "addr", "show", "dev", name, "scope", "global"])
            .output()
            .map_err(|_| OutboundError::InterfaceNotFound(name.to_string()))?;

        if !output.status.success() {
            return Err(OutboundError::InterfaceNotFound(name.to_string()));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("inet ") {
                // "inet 10.0.2.61/23 brd 10.0.2.255 scope global ens18"
                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                if parts.len() >= 2 {
                    let cidr = parts[1];
                    if let Some(ip_str) = cidr.split('/').next() {
                        if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                            return Ok(ip);
                        }
                    }
                }
            }
        }
        Err(OutboundError::InterfaceNoIpv4(name.to_string()))
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = name;
        Err(OutboundError::InterfaceNotFound(
            "interface resolution only supported on Linux".into(),
        ))
    }
}

// ── TCP (node-v1.3.2 N12: configurable connect timeout + Happy Eyeballs) ──

const DEFAULT_TCP_CONNECT_TIMEOUT_SECS: u64 = 5;
const MIN_TCP_CONNECT_TIMEOUT_SECS: u64 = 1;
const MAX_TCP_CONNECT_TIMEOUT_SECS: u64 = 30;
const DEFAULT_HAPPY_EYEBALLS_DELAY_MS: u64 = 250;

/// node-v1.3.2 (N12): parse `TCP_CONNECT_TIMEOUT_SECS` (default `5`, valid range `1..=30`).
/// Out-of-range (`0`, `> 30`) or malformed values fall back to the `5`s default.
pub fn tcp_connect_timeout_from(env: Option<String>) -> Duration {
    let secs = env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| (MIN_TCP_CONNECT_TIMEOUT_SECS..=MAX_TCP_CONNECT_TIMEOUT_SECS).contains(n))
        .unwrap_or(DEFAULT_TCP_CONNECT_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

/// Configured outbound TCP connect (and initial payload write) timeout.
pub fn tcp_connect_timeout() -> Duration {
    static TIMEOUT: OnceLock<Duration> = OnceLock::new();
    *TIMEOUT.get_or_init(|| {
        let d = tcp_connect_timeout_from(std::env::var("TCP_CONNECT_TIMEOUT_SECS").ok());
        tracing::info!("outbound: TCP connect timeout = {}s", d.as_secs());
        d
    })
}

const MAX_HAPPY_EYEBALLS_DELAY_MS: u64 = 10_000;

/// node-v1.3.2 (N12): parse `TCP_HAPPY_EYEBALLS_DELAY_MS` (default `250`,
/// `0` = serial, clamped to `<= 10_000`ms so extreme values cannot overflow `Instant`/`sleep`).
pub fn happy_eyeballs_delay_from(env: Option<String>) -> Duration {
    let ms = env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_HAPPY_EYEBALLS_DELAY_MS)
        .min(MAX_HAPPY_EYEBALLS_DELAY_MS);
    Duration::from_millis(ms)
}

/// Configured Happy Eyeballs stagger delay (`Duration::ZERO` means serial fallback).
pub fn happy_eyeballs_delay() -> Duration {
    static DELAY: OnceLock<Duration> = OnceLock::new();
    *DELAY.get_or_init(|| {
        let d = happy_eyeballs_delay_from(std::env::var("TCP_HAPPY_EYEBALLS_DELAY_MS").ok());
        if d.is_zero() {
            tracing::info!("outbound: Happy Eyeballs disabled (0ms -> serial connect)");
        } else {
            tracing::info!(
                "outbound: Happy Eyeballs stagger delay = {}ms",
                d.as_millis()
            );
        }
        d
    })
}

/// node-v1.3.2 (N12): RFC 8305 address-family interleaving.
///
/// Preserves the priority of the first address's family, alternates v6/v4 (or
/// v4/v6), and appends any remaining tail addresses from whichever family had
/// more entries in their original relative order.
pub fn interleave_addr_families(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    if addrs.len() <= 1 {
        return addrs.to_vec();
    }
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for &a in addrs {
        if a.is_ipv6() {
            v6.push(a);
        } else {
            v4.push(a);
        }
    }
    if v6.is_empty() || v4.is_empty() {
        return addrs.to_vec();
    }
    let (primary, secondary) = if addrs[0].is_ipv6() {
        (v6, v4)
    } else {
        (v4, v6)
    };
    let mut out = Vec::with_capacity(addrs.len());
    let mut p_it = primary.into_iter();
    let mut s_it = secondary.into_iter();
    loop {
        match (p_it.next(), s_it.next()) {
            (Some(p), Some(s)) => {
                out.push(p);
                out.push(s);
            }
            (Some(p), None) => {
                out.push(p);
                out.extend(p_it);
                break;
            }
            (None, Some(s)) => {
                out.push(s);
                out.extend(s_it);
                break;
            }
            (None, None) => break,
        }
    }
    out
}

/// node-v1.3.2 (N12): Happy Eyeballs connection racer with an injectable dialer.
///
/// - `delay.is_zero()` (or a single address) takes an explicit serial `for`
///   loop — never passing `Duration::ZERO` to `sleep` (which would fire every
///   address concurrently).
/// - When an in-flight attempt fails immediately and more candidates remain,
///   starts the next candidate right away and resets the stagger timer.
/// - Guards `in_flight.next()` with `!in_flight.is_empty()` so an empty
///   `FuturesUnordered` can never cause a 100% CPU busy spin.
async fn race_connect<F, Fut, S>(
    addrs: &[SocketAddr],
    delay: Duration,
    mut dial: F,
) -> Result<S, OutboundError>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<S, OutboundError>>,
{
    if addrs.is_empty() {
        return Err(OutboundError::Connect(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "could not resolve target",
        )));
    }

    let ordered = interleave_addr_families(addrs);

    // Explicit serial path when Happy Eyeballs is disabled (`delay == 0`) or
    // only one address exists.
    if ordered.len() == 1 || delay.is_zero() {
        let mut bind_err: Option<OutboundError> = None;
        let mut last_err: Option<OutboundError> = None;
        for addr in ordered {
            match dial(addr).await {
                Ok(stream) => return Ok(stream),
                Err(e @ OutboundError::Bind(_)) => {
                    if bind_err.is_none() {
                        bind_err = Some(e);
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }
        return Err(bind_err.or(last_err).unwrap_or_else(|| {
            OutboundError::Connect(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "no address",
            ))
        }));
    }

    let mut in_flight = FuturesUnordered::new();
    let mut next_idx: usize = 0;

    in_flight.push(dial(ordered[next_idx]));
    next_idx += 1;

    let stagger = tokio::time::sleep(delay);
    tokio::pin!(stagger);

    let mut bind_err: Option<OutboundError> = None;
    let mut last_err: Option<OutboundError> = None;

    loop {
        if in_flight.is_empty() && next_idx >= ordered.len() {
            break;
        }
        if in_flight.is_empty() {
            in_flight.push(dial(ordered[next_idx]));
            next_idx += 1;
            stagger.as_mut().reset(tokio::time::Instant::now() + delay);
        }

        tokio::select! {
            Some(res) = in_flight.next(), if !in_flight.is_empty() => {
                match res {
                    Ok(stream) => return Ok(stream),
                    Err(e @ OutboundError::Bind(_)) => {
                        if bind_err.is_none() {
                            bind_err = Some(e);
                        }
                    }
                    Err(e) => {
                        last_err = Some(e);
                    }
                }
                // Fast-advance: an attempt failed before the stagger timer
                // expired — launch the next candidate immediately and reset the
                // stagger timer.
                if next_idx < ordered.len() {
                    in_flight.push(dial(ordered[next_idx]));
                    next_idx += 1;
                    stagger.as_mut().reset(tokio::time::Instant::now() + delay);
                }
            }
            () = &mut stagger, if next_idx < ordered.len() => {
                in_flight.push(dial(ordered[next_idx]));
                next_idx += 1;
                if next_idx < ordered.len() {
                    stagger.as_mut().reset(tokio::time::Instant::now() + delay);
                }
            }
        }
    }

    Err(bind_err.or(last_err).unwrap_or_else(|| {
        OutboundError::Connect(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "no address",
        ))
    }))
}

/// Create a TCP stream connected to `target`, optionally binding IPv4 attempts
/// to `source_ipv4:0` first, racing dual-stack candidates via Happy Eyeballs.
///
/// v1.0.8: TCP_NODELAY is set on the outbound stream.
/// node-v1.3.2 (N12): removed unused `_timeout_secs` parameter; callers apply
/// `tcp_connect_timeout()` (or `diagnose`'s `PROBE_TIMEOUT`).
pub async fn tcp_connect(
    target: &str,
    source_ipv4: Option<Ipv4Addr>,
) -> Result<TcpStream, OutboundError> {
    let addrs = resolve_cached(target)
        .await
        .map_err(OutboundError::Connect)?;
    if addrs.is_empty() {
        return Err(OutboundError::Connect(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "could not resolve target",
        )));
    }
    let delay = happy_eyeballs_delay();
    let stream = match source_ipv4 {
        None => {
            race_connect(&addrs, delay, |addr| async move {
                TcpStream::connect(addr)
                    .await
                    .map_err(OutboundError::Connect)
            })
            .await?
        }
        Some(src) => tcp_connect_bound(&addrs, src, delay).await?,
    };
    // Non-fatal: a socket that just connected virtually never rejects this.
    if let Err(e) = stream.set_nodelay(true) {
        tracing::debug!("outbound: set_nodelay(true) failed for {}: {}", target, e);
    }
    apply_keepalive(&stream, "outbound");
    Ok(stream)
}

/// Enable TCP keepalive on a forwarded socket — applied to BOTH the accepted
/// client socket (see `tcp::serve_tcp_listener`) and the dialed target socket
/// above, so a dead peer on either side is detected.
///
/// idle 60s, then a probe every 15s up to 4 times → a dead peer is reaped
/// within ~120s. A live connection resets the idle timer on every byte, so busy
/// links never emit a probe.
pub(super) fn apply_keepalive(stream: &TcpStream, ctx: &str) {
    #[cfg(unix)]
    {
        let ka = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(60))
            .with_interval(Duration::from_secs(15))
            .with_retries(4);
        if let Err(e) = socket2::SockRef::from(stream).set_tcp_keepalive(&ka) {
            tracing::debug!("{}: set_tcp_keepalive failed: {}", ctx, e);
        }
    }
    #[cfg(not(unix))]
    {
        // Keepalive tuning is a unix concern; the node only runs on Linux.
        let _ = (stream, ctx);
    }
}

async fn tcp_connect_bound(
    addrs: &[SocketAddr],
    src: Ipv4Addr,
    delay: Duration,
) -> Result<TcpStream, OutboundError> {
    // node-v1.3.2 (N12): races all resolved addresses with Happy Eyeballs while
    // binding IPv4 candidates to `src:0` (preserving `OutboundError::Bind` vs
    // `OutboundError::Connect`) and connecting IPv6 candidates directly.
    race_connect(addrs, delay, move |addr| async move {
        match addr {
            SocketAddr::V4(v4) => {
                let sock = TcpSocket::new_v4().map_err(OutboundError::Bind)?;
                sock.bind(SocketAddrV4::new(src, 0).into())
                    .map_err(OutboundError::Bind)?;
                sock.connect(SocketAddr::from(v4))
                    .await
                    .map_err(OutboundError::Connect)
            }
            SocketAddr::V6(_) => TcpStream::connect(addr)
                .await
                .map_err(OutboundError::Connect),
        }
    })
    .await
}

// ── DNS cache (node-v1.3.2 N5: lock-free-write hits + singleflight + negative cache) ──

/// Positive cache TTL: 30s follows DDNS changes within half a minute while
/// sparing per-connection DNS queries.
const DNS_CACHE_TTL: Duration = Duration::from_secs(30);
/// Negative cache TTL: 5s prevents thundering-herd DNS storms when a domain is
/// unreachable or misconfigured (and prevents SNI anti-loop fallback self-amplification).
const DNS_NEGATIVE_TTL: Duration = Duration::from_secs(5);
/// Per-lookup resolver timeout.
const DNS_RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);
/// Idle eviction threshold (10 minutes since last hit).
const DNS_IDLE_EVICT_SECS: u64 = 10 * 60;
/// Run idle sweep every 256 insertions or whenever map length exceeds 1024
/// (throttled to at most once per second while over cap).
const DNS_GC_STRIDE: u64 = 256;
const DNS_MAX_LEN: usize = 1024;
const DNS_MAX_LEN_GC_COOLDOWN_SECS: u64 = 1;

enum DnsEntryKind {
    Ok {
        addrs: Arc<[SocketAddr]>,
        at: Instant,
    },
    Fail {
        stale: Option<Arc<[SocketAddr]>>,
        error_kind: std::io::ErrorKind,
        error_msg: Arc<str>,
        at: Instant,
    },
}

struct DnsEntry {
    kind: DnsEntryKind,
    /// Monotonic seconds since `DnsCache::base`, updated via `Ordering::Relaxed`
    /// under `DashMap::get` (shared shard read lock — no `get_mut` write lock!).
    last_used: AtomicU64,
}

/// RAII cleanup guard for `DnsCache::inflight`.
///
/// MUST be declared BEFORE acquiring `MutexGuard<'_, ()>` on `arc` so Rust's
/// reverse drop order releases the `MutexGuard` FIRST (waking any next waiter)
/// and THEN removes the `inflight` map entry iff no other waiter holds a clone
/// (`Arc::strong_count(v) == 2`: one in `inflight`, one in `self.arc`).
struct InflightCleanup<'a> {
    inflight: &'a DashMap<String, Arc<AsyncMutex<()>>>,
    key: &'a str,
    arc: Arc<AsyncMutex<()>>,
}

impl Drop for InflightCleanup<'_> {
    fn drop(&mut self) {
        let arc = &self.arc;
        self.inflight.remove_if(self.key, |_, v| {
            Arc::ptr_eq(v, arc) && Arc::strong_count(v) == 2
        });
    }
}

pub(super) struct DnsCache {
    base: Instant,
    pos_ttl: Duration,
    neg_ttl: Duration,
    resolve_timeout: Duration,
    idle_evict_secs: u64,
    entries: DashMap<String, DnsEntry>,
    inflight: DashMap<String, Arc<AsyncMutex<()>>>,
    inserts: AtomicU64,
    /// Encoded monotonic second (`now_s + 1`; `0` = never run) of last full-table GC.
    last_full_gc_secs: AtomicU64,
}

impl DnsCache {
    fn new() -> Self {
        Self {
            base: Instant::now(),
            pos_ttl: DNS_CACHE_TTL,
            neg_ttl: DNS_NEGATIVE_TTL,
            resolve_timeout: DNS_RESOLVE_TIMEOUT,
            idle_evict_secs: DNS_IDLE_EVICT_SECS,
            entries: DashMap::new(),
            inflight: DashMap::new(),
            inserts: AtomicU64::new(0),
            last_full_gc_secs: AtomicU64::new(0),
        }
    }

    #[inline]
    fn now_secs(&self) -> u64 {
        self.base.elapsed().as_secs()
    }

    /// Fast read-only cache lookup using ONLY `DashMap::get` (shared shard read lock).
    fn try_read_fast(&self, target: &str) -> Option<std::io::Result<Vec<SocketAddr>>> {
        let guard = self.entries.get(target)?;
        match &guard.kind {
            DnsEntryKind::Ok { addrs, at } => {
                if at.elapsed() < self.pos_ttl {
                    guard.last_used.store(self.now_secs(), Ordering::Relaxed);
                    return Some(Ok(addrs.to_vec()));
                }
                None
            }
            DnsEntryKind::Fail {
                stale,
                error_kind,
                error_msg,
                at,
            } => {
                if at.elapsed() < self.neg_ttl {
                    guard.last_used.store(self.now_secs(), Ordering::Relaxed);
                    return match stale {
                        Some(s) => Some(Ok(s.to_vec())),
                        None => Some(Err(std::io::Error::new(*error_kind, error_msg.as_ref()))),
                    };
                }
                None
            }
        }
    }

    fn maybe_evict_idle(&self, now_s: u64) {
        let count = self.inserts.fetch_add(1, Ordering::Relaxed) + 1;
        let stride_due = count.is_multiple_of(DNS_GC_STRIDE);
        let over_cap = self.entries.len() > DNS_MAX_LEN;
        if !stride_due && !over_cap {
            return;
        }
        if over_cap {
            // node-v1.3.2: throttle over-cap full-table `retain` sweeps to at most
            // once per second (including on stride hits) so >1024 active domains
            // cannot trigger exclusive shard sweeps on every cache insert.
            let prev = self.last_full_gc_secs.load(Ordering::Relaxed);
            if prev != 0 && now_s.saturating_sub(prev - 1) < DNS_MAX_LEN_GC_COOLDOWN_SECS {
                return;
            }
            if self
                .last_full_gc_secs
                .compare_exchange(
                    prev,
                    now_s.saturating_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_err()
            {
                return;
            }
        } else {
            self.last_full_gc_secs
                .store(now_s.saturating_add(1), Ordering::Relaxed);
        }
        let max_idle = self.idle_evict_secs;
        self.entries.retain(|_, entry| {
            let last = entry.last_used.load(Ordering::Relaxed);
            now_s.saturating_sub(last) <= max_idle
        });
    }

    async fn resolve_with<R, Fut>(
        &self,
        target: &str,
        resolver: R,
    ) -> std::io::Result<Vec<SocketAddr>>
    where
        R: FnOnce(String) -> Fut,
        Fut: Future<Output = std::io::Result<Vec<SocketAddr>>>,
    {
        // 1. O(1) literal `ip:port` / `[ipv6]:port` short-circuit — never touches
        //    DashMap or `lookup_host`.
        if let Ok(addr) = target.parse::<SocketAddr>() {
            return Ok(vec![addr]);
        }

        // 2. Shared-lock fast path (`DashMap::get` only, no `get_mut`).
        if let Some(hit) = self.try_read_fast(target) {
            return hit;
        }

        // 3. Cancellation-safe singleflight: clone the per-key `Arc<Mutex<()>>`
        //    under a brief shard lock, drop the shard lock BEFORE `.await`,
        //    then serialize on the async mutex.
        let lock_arc = self
            .inflight
            .entry(target.to_string())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .value()
            .clone();

        // Declared BEFORE `_mutex_guard` so `_mutex_guard` drops FIRST on exit
        // or task cancellation, then `cleanup` prunes `inflight` if idle.
        let cleanup = InflightCleanup {
            inflight: &self.inflight,
            key: target,
            arc: lock_arc,
        };
        let _mutex_guard = cleanup.arc.lock().await;

        // 4. Double-check cache after acquiring singleflight lock.
        if let Some(hit) = self.try_read_fast(target) {
            return hit;
        }

        // Capture any previously cached good addresses before refreshing so a
        // transient DNS outage keeps forwarding to the last known good IPs.
        let prev_stale: Option<Arc<[SocketAddr]>> =
            self.entries.get(target).and_then(|g| match &g.kind {
                DnsEntryKind::Ok { addrs, .. } => Some(addrs.clone()),
                DnsEntryKind::Fail { stale, .. } => stale.clone(),
            });

        // 5. Bounded 3s lookup; empty address list is also treated as a failure.
        let outcome: std::io::Result<Vec<SocketAddr>> =
            match tokio::time::timeout(self.resolve_timeout, resolver(target.to_string())).await {
                Ok(Ok(addrs)) if !addrs.is_empty() => Ok(addrs),
                Ok(Ok(_)) => Err(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("DNS lookup for {} returned no addresses", target),
                )),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "DNS lookup for {} timed out after {:?}",
                        target, self.resolve_timeout
                    ),
                )),
            };

        let now_s = self.now_secs();
        match outcome {
            Ok(addrs) => {
                let arc_addrs: Arc<[SocketAddr]> = Arc::from(addrs.as_slice());
                self.entries.insert(
                    target.to_string(),
                    DnsEntry {
                        kind: DnsEntryKind::Ok {
                            addrs: arc_addrs,
                            at: Instant::now(),
                        },
                        last_used: AtomicU64::new(now_s),
                    },
                );
                self.maybe_evict_idle(now_s);
                Ok(addrs)
            }
            Err(e) => {
                let error_kind = e.kind();
                let error_msg: Arc<str> = Arc::from(e.to_string());
                self.entries.insert(
                    target.to_string(),
                    DnsEntry {
                        kind: DnsEntryKind::Fail {
                            stale: prev_stale.clone(),
                            error_kind,
                            error_msg,
                            at: Instant::now(),
                        },
                        last_used: AtomicU64::new(now_s),
                    },
                );
                self.maybe_evict_idle(now_s);
                if let Some(stale) = prev_stale {
                    tracing::debug!(
                        "outbound: DNS for {} failed ({}); using stale cached addrs",
                        target,
                        e
                    );
                    Ok(stale.to_vec())
                } else {
                    Err(e)
                }
            }
        }
    }
}

fn dns_cache() -> &'static DnsCache {
    static CACHE: OnceLock<DnsCache> = OnceLock::new();
    CACHE.get_or_init(DnsCache::new)
}

#[cfg(test)]
async fn resolve_cached_with<R, Fut>(
    cache: &DnsCache,
    target: &str,
    resolver: R,
) -> std::io::Result<Vec<SocketAddr>>
where
    R: FnOnce(String) -> Fut,
    Fut: Future<Output = std::io::Result<Vec<SocketAddr>>>,
{
    cache.resolve_with(target, resolver).await
}

/// Resolve `target` ("host:port") to socket addresses, caching positive hits
/// for `DNS_CACHE_TTL` (30s) and negative hits for `DNS_NEGATIVE_TTL` (5s)
/// with cancellation-safe singleflight and stale-entry fallback.
pub(super) async fn resolve_cached(target: &str) -> std::io::Result<Vec<SocketAddr>> {
    // O(1) fast literal check before even touching OnceLock.
    if let Ok(addr) = target.parse::<SocketAddr>() {
        return Ok(vec![addr]);
    }
    dns_cache()
        .resolve_with(target, |host| async move {
            let it = tokio::net::lookup_host(&host).await?;
            Ok(it.collect())
        })
        .await
}

// ── UDP ──

/// v1.0.9: requested UDP socket buffer size (bytes) for both send and receive.
/// Absorbs bursts / high packet rates so the kernel drops fewer datagrams. The
/// OS clamps this to net.core.{r,w}mem_max, so requesting more than the cap is
/// harmless (best-effort — a failure to set never fails the bind).
const UDP_SOCKET_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// Bind a UDP socket for outbound traffic to `target`, in the target's address
/// family. An IPv4 target binds `{src}:0` when `source_ipv4` is set, otherwise
/// `0.0.0.0:0` (system auto). An IPv6 target binds `[::]:0`: the IPv4 source
/// cannot apply to it, as with TCP (see `tcp_connect_bound`).
///
/// node-v1.2.8: every outbound UDP socket used to be IPv4, so a session could
/// never reach an IPv6 target — nor a domain whose first address is IPv6. TCP
/// has always dialled either family.
pub async fn udp_outbound_socket(
    target: SocketAddr,
    source_ipv4: Option<Ipv4Addr>,
) -> Result<UdpSocket, OutboundError> {
    let (domain, bind_addr): (Domain, SocketAddr) = match (target, source_ipv4) {
        (SocketAddr::V6(_), _) => (
            Domain::IPV6,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        ),
        (SocketAddr::V4(_), Some(src)) => (Domain::IPV4, SocketAddr::V4(SocketAddrV4::new(src, 0))),
        (SocketAddr::V4(_), None) => (
            Domain::IPV4,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        ),
    };
    // v1.0.9: build via socket2 so we can enlarge the send/recv buffers before
    // the socket goes live.
    let sock =
        Socket::new(domain, Type::DGRAM, Some(S2Protocol::UDP)).map_err(OutboundError::Bind)?;
    sock.set_nonblocking(true).map_err(OutboundError::Bind)?;
    let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUFFER_BYTES);
    let _ = sock.set_send_buffer_size(UDP_SOCKET_BUFFER_BYTES);
    sock.bind(&bind_addr.into()).map_err(OutboundError::Bind)?;
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock).map_err(OutboundError::Bind)
}

// ── dual-stack listener binding ──

/// Build a TCP listener bound to the given IP + port. For IPv6 addresses,
/// sets IPV6_V6ONLY so the IPv6 socket does NOT also claim the IPv4 wildcard
/// (which would make a separate 0.0.0.0 bind fail with EADDRINUSE on Linux,
/// where bindv6only defaults to 0).
///
/// The address is constructed via SocketAddr::new — NEVER string-formatted —
/// so "::" + port can never produce the broken ":::port" form.
pub fn bind_tcp_listener(ip: IpAddr, port: u16) -> Result<TcpListener, OutboundError> {
    let addr = SocketAddr::new(ip, port);
    let domain = match ip {
        IpAddr::V4(_) => Domain::IPV4,
        IpAddr::V6(_) => Domain::IPV6,
    };
    let sock =
        Socket::new(domain, Type::STREAM, Some(S2Protocol::TCP)).map_err(OutboundError::Bind)?;
    if ip.is_ipv6() {
        sock.set_only_v6(true).map_err(OutboundError::Bind)?;
    }
    sock.set_reuse_address(true).map_err(OutboundError::Bind)?;
    sock.set_nonblocking(true).map_err(OutboundError::Bind)?;
    sock.bind(&addr.into()).map_err(OutboundError::Bind)?;
    sock.listen(1024).map_err(OutboundError::Bind)?;
    let std_listener: std::net::TcpListener = sock.into();
    TcpListener::from_std(std_listener).map_err(OutboundError::Bind)
}

/// Build a UDP socket bound to the given IP + port (for inbound listeners).
/// IPv6 sockets get IPV6_V6ONLY for the same reason as TCP.
///
/// node-v1.3.2 (N14): `reuse_port` enables `SO_REUSEPORT` on Linux ONLY when
/// `UDP_LISTENER_SOCKETS > 1`. Single-socket binds (`count == 1` or fallback)
/// MUST pass `reuse_port = false` so another same-UID process cannot bind the
/// same UDP port and hijack datagrams.
pub fn bind_udp_socket(
    ip: IpAddr,
    port: u16,
    reuse_port: bool,
) -> Result<UdpSocket, OutboundError> {
    let addr = SocketAddr::new(ip, port);
    let domain = match ip {
        IpAddr::V4(_) => Domain::IPV4,
        IpAddr::V6(_) => Domain::IPV6,
    };
    let sock =
        Socket::new(domain, Type::DGRAM, Some(S2Protocol::UDP)).map_err(OutboundError::Bind)?;
    if ip.is_ipv6() {
        sock.set_only_v6(true).map_err(OutboundError::Bind)?;
    }
    sock.set_reuse_address(true).map_err(OutboundError::Bind)?;
    #[cfg(target_os = "linux")]
    if reuse_port {
        sock.set_reuse_port(true).map_err(OutboundError::Bind)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = reuse_port;
    sock.set_nonblocking(true).map_err(OutboundError::Bind)?;
    // v1.0.9: enlarge inbound UDP buffers to absorb bursts (best-effort).
    let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUFFER_BYTES);
    let _ = sock.set_send_buffer_size(UDP_SOCKET_BUFFER_BYTES);
    sock.bind(&addr.into()).map_err(OutboundError::Bind)?;
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock).map_err(OutboundError::Bind)
}

/// node-v1.3.2 (N14): testable multi-socket UDP binder with strict drop-before-fallback.
///
/// - `count <= 1`: binds one socket with `reuse_port = false`.
/// - `count > 1`: binds `count` sockets with `reuse_port = true`. If binding
///   socket `k` fails, ALL `0..k` already-bound sockets are explicitly dropped
///   FIRST before attempting a single `reuse_port = false` fallback bind so our
///   own half-bound `SO_REUSEPORT` sockets cannot trigger `EADDRINUSE`.
fn bind_udp_sockets_with<S, E, F>(
    addr: SocketAddr,
    count: usize,
    mut bind_one: F,
) -> Result<Vec<S>, E>
where
    E: std::fmt::Display,
    F: FnMut(bool) -> Result<S, E>,
{
    let n = count.max(1);
    if n == 1 {
        return bind_one(false).map(|s| vec![s]);
    }

    let mut sockets = Vec::with_capacity(n);
    for idx in 0..n {
        match bind_one(true) {
            Ok(s) => sockets.push(s),
            Err(e) => {
                let partial = sockets.len();
                drop(sockets);
                tracing::warn!(
                    "UDP {}: multi-socket bind ({}/{}, SO_REUSEPORT) failed: {}; \
                     dropped {} partial socket(s) and falling back to single socket",
                    addr,
                    idx + 1,
                    n,
                    e,
                    partial
                );
                return bind_one(false).map(|s| vec![s]);
            }
        }
    }
    Ok(sockets)
}

/// Bind `count` inbound UDP sockets on `(ip, port)` (falling back cleanly to 1
/// non-`SO_REUSEPORT` socket if multi-socket binding fails mid-way).
pub fn bind_udp_sockets(
    ip: IpAddr,
    port: u16,
    count: usize,
) -> Result<Vec<Arc<UdpSocket>>, OutboundError> {
    let addr = SocketAddr::new(ip, port);
    bind_udp_sockets_with(addr, count, |reuse_port| {
        bind_udp_socket(ip, port, reuse_port).map(Arc::new)
    })
}

/// Parse a listen address string ("0.0.0.0", "::", or empty) into an IpAddr.
/// Returns None when the string is empty (family disabled).
pub fn parse_listen_ip(s: &str) -> Option<IpAddr> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    t.parse::<IpAddr>().ok()
}

// ── init ──

/// Called once at startup. Validates the outbound config and returns
/// the resolved source IPv4 (or None for auto-route).
///
/// v1.0.4 fix: a MISCONFIGURED outbound (invalid IP, missing interface,
/// non-local IP) returns Err — the caller decides whether to abort. It does
/// NOT silently fall back to auto-route, which could send traffic out the
/// wrong NIC without the operator noticing.
pub fn init_outbound(config: &OutboundConfig) -> Result<Option<Ipv4Addr>, OutboundError> {
    resolve_bind_ipv4(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// v1.0.9: resolve_cached returns an IP target verbatim (lookup_host on an
    /// IP:port is local, no network) and a second call is served identically —
    /// exercising the cache-hit path.
    #[tokio::test]
    async fn dns_cache_resolves_and_reuses_ip_target() {
        let want: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let a = resolve_cached("127.0.0.1:9").await.expect("resolve ok");
        assert_eq!(a, vec![want]);
        let b = resolve_cached("127.0.0.1:9").await.expect("cached ok");
        assert_eq!(a, b);
    }

    /// v1.2: apply_keepalive must not error on a live connected socket, and on
    /// unix must actually turn SO_KEEPALIVE on. Exercises the real setsockopt
    /// path on Linux (CI + the node's real target); a no-op elsewhere.
    /// Regression guard for the fd-exhaustion fix.
    #[tokio::test]
    async fn apply_keepalive_enables_so_keepalive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let server = accept.await.unwrap();
        // The two call sites in production: the dialed (outbound) and accepted
        // (inbound) sockets.
        apply_keepalive(&client, "test-client");
        apply_keepalive(&server, "test-server");
        #[cfg(unix)]
        {
            assert!(
                socket2::SockRef::from(&client).keepalive().unwrap(),
                "SO_KEEPALIVE must be on after apply_keepalive (client)"
            );
            assert!(
                socket2::SockRef::from(&server).keepalive().unwrap(),
                "SO_KEEPALIVE must be on after apply_keepalive (server)"
            );
        }
    }

    #[test]
    fn auto_mode_no_bind() {
        let cfg = OutboundConfig::default();
        let ip = init_outbound(&cfg).expect("auto must succeed");
        assert!(ip.is_none(), "auto should not bind");
    }

    #[test]
    fn invalid_ip_rejected() {
        let cfg = OutboundConfig {
            bind_ipv4: Some("not-an-ip".into()),
            interface: "auto".into(),
        };
        // v1.0.4: invalid IP must ERROR, not silently fall back.
        assert!(init_outbound(&cfg).is_err(), "invalid IP must be an error");
    }

    #[test]
    fn explicit_ip_accepted_if_valid() {
        // 127.0.0.1 is always local, so it should be accepted.
        let cfg = OutboundConfig {
            bind_ipv4: Some("127.0.0.1".into()),
            interface: "auto".into(),
        };
        let ip = init_outbound(&cfg).expect("valid local IP must succeed");
        assert_eq!(ip, Some(Ipv4Addr::new(127, 0, 0, 1)));
    }

    #[test]
    fn non_local_ip_rejected_at_startup() {
        // 192.0.2.1 is TEST-NET-1 (RFC 5737), never assigned to a real host,
        // so binding to it fails → init_outbound must Err, not silently accept.
        let cfg = OutboundConfig {
            bind_ipv4: Some("192.0.2.1".into()),
            interface: "auto".into(),
        };
        let result = init_outbound(&cfg);
        assert!(
            matches!(result, Err(OutboundError::IpNotLocal(_, _))),
            "non-local IP must be rejected at startup, got {:?}",
            result
        );
    }

    #[test]
    fn outbound_config_default_is_safe() {
        let cfg = OutboundConfig::default();
        assert!(cfg.bind_ipv4.is_none());
        assert_eq!(cfg.interface, "auto");
    }

    // ── v1.0.4: dual-stack listen tests ──

    #[test]
    fn parse_listen_ip_handles_v4_v6_empty() {
        assert_eq!(
            parse_listen_ip("0.0.0.0"),
            Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        );
        assert!(parse_listen_ip("::").is_some(), ":: must parse");
        assert!(parse_listen_ip("::").unwrap().is_ipv6());
        assert_eq!(parse_listen_ip(""), None, "empty = disabled");
        assert_eq!(parse_listen_ip("  "), None, "whitespace = disabled");
    }

    #[tokio::test]
    async fn tcp_binds_both_v4_and_v6_same_port() {
        // Pick an ephemeral port by binding v4 to :0 first, then reuse the
        // resolved port for both families on loopback.
        let v4 = bind_tcp_listener(IpAddr::V4(Ipv4Addr::LOCALHOST), 0).unwrap();
        let port = v4.local_addr().unwrap().port();
        drop(v4);
        // Now bind BOTH families to the same explicit port.
        let v4 = bind_tcp_listener(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
        let v6 = bind_tcp_listener(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), port);
        assert!(v4.is_ok(), "IPv4 bind must succeed: {:?}", v4.err());
        assert!(
            v6.is_ok(),
            "IPv6 bind must succeed alongside IPv4 (V6ONLY): {:?}",
            v6.err()
        );
    }

    #[tokio::test]
    async fn udp_binds_both_v4_and_v6_same_port() {
        let v4 = bind_udp_socket(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, false).unwrap();
        let port = v4.local_addr().unwrap().port();
        drop(v4);
        let v4 = bind_udp_socket(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port, false);
        let v6 = bind_udp_socket(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), port, false);
        assert!(v4.is_ok(), "UDP IPv4 bind must succeed: {:?}", v4.err());
        assert!(
            v6.is_ok(),
            "UDP IPv6 bind must succeed alongside IPv4: {:?}",
            v6.err()
        );
    }

    #[tokio::test]
    async fn ipv6_address_never_produces_triple_colon() {
        // Regression: SocketAddr::new must never stringify to ":::port".
        let addr = SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 33418);
        let s = addr.to_string();
        assert!(!s.contains(":::"), "got broken addr string: {}", s);
        assert_eq!(s, "[::]:33418");
    }

    // ── v1.0.5: outbound source-bind tests ──

    #[tokio::test]
    async fn tcp_connect_with_explicit_source_binds_and_connects() {
        // #6: a TCP connection with an explicit source IPv4 must bind that
        // source, then reach the target. Use loopback for both so the test is
        // hermetic (127.0.0.1 is always local).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let target = format!("127.0.0.1:{}", port);

        let accept = tokio::spawn(async move { listener.accept().await.map(|(s, _)| s) });

        let stream = tcp_connect(&target, Some(Ipv4Addr::LOCALHOST))
            .await
            .expect("connect with source bind must succeed");
        // The connection's local (source) address must be the bound 127.0.0.1.
        assert_eq!(
            stream.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert!(accept.await.unwrap().is_ok(), "server must accept it");
    }

    #[tokio::test]
    async fn tcp_connect_without_source_uses_auto_route() {
        // #8: no source configured → system auto-route still connects.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let target = format!("127.0.0.1:{}", port);
        let accept = tokio::spawn(async move { listener.accept().await.map(|(s, _)| s) });

        let stream = tcp_connect(&target, None)
            .await
            .expect("auto-route connect must succeed");
        assert!(stream.peer_addr().unwrap().port() == port);
        assert!(accept.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn tcp_connect_sets_nodelay() {
        // v1.0.8: the outbound stream MUST have TCP_NODELAY enabled (Nagle off)
        // — the core of the long-chain jitter fix. Verify via the getter for
        // both the auto-route and the source-bound paths.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let target = format!("127.0.0.1:{}", port);
        let accept = tokio::spawn(async move {
            // Accept twice (auto + bound connects below).
            let a = listener.accept().await.map(|(s, _)| s);
            let b = listener.accept().await.map(|(s, _)| s);
            (a, b)
        });

        let auto = tcp_connect(&target, None).await.expect("auto connect");
        assert!(
            auto.nodelay().unwrap(),
            "auto-route stream must have NODELAY"
        );

        let bound = tcp_connect(&target, Some(Ipv4Addr::LOCALHOST))
            .await
            .expect("bound connect");
        assert!(
            bound.nodelay().unwrap(),
            "source-bound stream must have NODELAY"
        );

        let (ra, rb) = accept.await.unwrap();
        assert!(ra.is_ok() && rb.is_ok());
    }

    /// Any IPv4 target: the outbound family follows the target, not the port.
    fn v4_target() -> SocketAddr {
        "127.0.0.1:9".parse().unwrap()
    }

    #[tokio::test]
    async fn udp_outbound_socket_binds_explicit_source() {
        // #7: an explicit source IPv4 must produce a socket bound to {src}:0.
        let sock = udp_outbound_socket(v4_target(), Some(Ipv4Addr::LOCALHOST))
            .await
            .expect("udp source bind must succeed");
        let local = sock.local_addr().unwrap();
        assert_eq!(local.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(local.port(), 0, "kernel must assign an ephemeral port");
    }

    #[tokio::test]
    async fn udp_outbound_socket_auto_binds_wildcard() {
        // #8: no source → bind 0.0.0.0:0 (system auto), backward compatible.
        let sock = udp_outbound_socket(v4_target(), None)
            .await
            .expect("udp auto bind must succeed");
        assert_eq!(
            sock.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        );
    }

    /// node-v1.2.8: an IPv6 target gets an IPv6 socket — with or without an
    /// IPv4 source, which cannot apply to it — and a datagram makes the round
    /// trip. The IPv4-only socket could not even connect to it.
    #[tokio::test]
    async fn udp_outbound_socket_reaches_an_ipv6_target() {
        let Ok(echo) = UdpSocket::bind("[::1]:0").await else {
            eprintln!("skipped: no IPv6 loopback on this host");
            return;
        };
        let target = echo.local_addr().unwrap();
        for source in [None, Some(Ipv4Addr::LOCALHOST)] {
            let sock = udp_outbound_socket(target, source)
                .await
                .expect("an IPv6 target must get a socket");
            assert!(sock.local_addr().unwrap().is_ipv6(), "source {source:?}");
            sock.connect(target)
                .await
                .expect("connect to the IPv6 target");
            sock.send(b"ping").await.unwrap();
            let mut buf = [0u8; 16];
            let (n, from) = echo.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"ping");
            echo.send_to(b"pong", from).await.unwrap();
            let n = sock.recv(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"pong");
        }
    }

    #[test]
    fn nonexistent_interface_is_an_error() {
        // #11: a typo'd / missing NIC must surface a clear error, never silently
        // fall back to auto-route out the wrong interface.
        let cfg = OutboundConfig {
            bind_ipv4: None,
            interface: "rp-no-such-nic-xyz".into(),
        };
        let result = init_outbound(&cfg);
        assert!(
            result.is_err(),
            "missing interface must error, got {:?}",
            result
        );
    }

    // ── node-v1.3.2 (N5): DNS cache unit tests ──

    #[tokio::test]
    async fn dns_literal_ip_short_circuits_without_touching_cache_or_resolver() {
        let cache = DnsCache::new();
        let calls = Arc::new(AtomicU64::new(0));
        let c = calls.clone();
        let got = resolve_cached_with(&cache, "203.0.113.8:8443", move |_| {
            c.fetch_add(1, Ordering::SeqCst);
            async { Err(std::io::Error::other("must not be called")) }
        })
        .await
        .unwrap();
        assert_eq!(got, vec!["203.0.113.8:8443".parse::<SocketAddr>().unwrap()]);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            cache.entries.len(),
            0,
            "literal IP must not pollute DashMap"
        );

        let got_v6 = resolve_cached_with(&cache, "[2001:db8::1]:443", |_| async {
            Err(std::io::Error::other("must not be called"))
        })
        .await
        .unwrap();
        assert_eq!(
            got_v6,
            vec!["[2001:db8::1]:443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(cache.entries.len(), 0);
    }

    #[tokio::test]
    async fn dns_singleflight_coalesces_50_concurrent_lookups_and_cleans_inflight() {
        let cache = Arc::new(DnsCache::new());
        let calls = Arc::new(AtomicU64::new(0));
        let want: SocketAddr = "198.51.100.42:443".parse().unwrap();

        let mut handles = Vec::with_capacity(50);
        for _ in 0..50 {
            let cache_c = cache.clone();
            let calls_c = calls.clone();
            handles.push(tokio::spawn(async move {
                resolve_cached_with(&cache_c, "singleflight.example.com:443", move |_| {
                    calls_c.fetch_add(1, Ordering::SeqCst);
                    async move {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        Ok(vec![want])
                    }
                })
                .await
                .unwrap()
            }));
        }

        for h in handles {
            assert_eq!(h.await.unwrap(), vec![want]);
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "50 concurrent lookups must invoke resolver strictly once"
        );
        assert_eq!(
            cache.inflight.len(),
            0,
            "inflight map must be completely empty after waiters finish"
        );
    }

    #[tokio::test]
    async fn dns_singleflight_leader_cancellation_does_not_deadlock_waiter() {
        let cache = Arc::new(DnsCache::new());
        let started = Arc::new(tokio::sync::Notify::new());
        let want: SocketAddr = "198.51.100.55:443".parse().unwrap();

        let cache_leader = cache.clone();
        let started_leader = started.clone();
        let leader = tokio::spawn(async move {
            let _ = resolve_cached_with(
                &cache_leader,
                "cancel.example.com:443",
                move |_| async move {
                    started_leader.notify_one();
                    std::future::pending::<std::io::Result<Vec<SocketAddr>>>().await
                },
            )
            .await;
        });

        started.notified().await;

        let cache_waiter = cache.clone();
        let waiter = tokio::spawn(async move {
            resolve_cached_with(
                &cache_waiter,
                "cancel.example.com:443",
                move |_| async move { Ok(vec![want]) },
            )
            .await
            .unwrap()
        });
        // Give waiter a moment to park on the singleflight mutex, then abort leader!
        tokio::time::sleep(Duration::from_millis(20)).await;
        leader.abort();

        let got = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("waiter must NOT deadlock when leader is cancelled")
            .unwrap();
        assert_eq!(got, vec![want]);
        assert_eq!(cache.inflight.len(), 0);
    }

    #[tokio::test]
    async fn dns_negative_cache_holds_errors_and_empty_results_for_neg_ttl() {
        let mut cache = DnsCache::new();
        cache.neg_ttl = Duration::from_millis(180);
        let calls = Arc::new(AtomicU64::new(0));

        // 1. Resolver returns empty Vec -> treated as failure and negative-cached.
        let c1 = calls.clone();
        let r1 = resolve_cached_with(&cache, "empty.example.com:443", move |_| {
            c1.fetch_add(1, Ordering::SeqCst);
            async { Ok(Vec::new()) }
        })
        .await;
        assert!(r1.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 2. Within negative TTL -> immediate cached Err without calling resolver!
        let c2 = calls.clone();
        let r2 = resolve_cached_with(&cache, "empty.example.com:443", move |_| {
            c2.fetch_add(1, Ordering::SeqCst);
            async { Ok(vec!["198.51.100.1:443".parse().unwrap()]) }
        })
        .await;
        assert!(r2.is_err());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "negative cache must suppress repeat resolver call"
        );

        // 3. After negative TTL expires -> resolver runs again and succeeds.
        tokio::time::sleep(Duration::from_millis(210)).await;
        let want: SocketAddr = "198.51.100.1:443".parse().unwrap();
        let c3 = calls.clone();
        let r3 = resolve_cached_with(&cache, "empty.example.com:443", move |_| {
            c3.fetch_add(1, Ordering::SeqCst);
            async move { Ok(vec![want]) }
        })
        .await
        .unwrap();
        assert_eq!(r3, vec![want]);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn dns_failure_preserves_and_serves_stale_positive_addrs() {
        let mut cache = DnsCache::new();
        cache.pos_ttl = Duration::from_millis(50);
        cache.neg_ttl = Duration::from_millis(200);
        let good: SocketAddr = "203.0.113.99:443".parse().unwrap();

        let first = resolve_cached_with(&cache, "stale.example.com:443", move |_| async move {
            Ok(vec![good])
        })
        .await
        .unwrap();
        assert_eq!(first, vec![good]);

        // Expire positive TTL, then fail the refresh.
        tokio::time::sleep(Duration::from_millis(70)).await;
        let calls = Arc::new(AtomicU64::new(0));
        let c1 = calls.clone();
        let fallback = resolve_cached_with(&cache, "stale.example.com:443", move |_| {
            c1.fetch_add(1, Ordering::SeqCst);
            async { Err(std::io::Error::other("servfail")) }
        })
        .await
        .unwrap();
        assert_eq!(fallback, vec![good], "must return stale good addresses");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Subsequent call during the 5s negative window returns stale WITHOUT re-querying.
        let c2 = calls.clone();
        let fallback2 = resolve_cached_with(&cache, "stale.example.com:443", move |_| {
            c2.fetch_add(1, Ordering::SeqCst);
            async { Err(std::io::Error::other("should not run")) }
        })
        .await
        .unwrap();
        assert_eq!(fallback2, vec![good]);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn dns_lookup_enforces_resolve_timeout() {
        let mut cache = DnsCache::new();
        cache.resolve_timeout = Duration::from_millis(80);
        let start = Instant::now();
        let err = resolve_cached_with(&cache, "slow.example.com:443", |_| async {
            tokio::time::sleep(Duration::from_secs(10)).await;
            Ok(vec!["127.0.0.1:443".parse().unwrap()])
        })
        .await
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn dns_idle_eviction_prunes_entries_older_than_10_minutes_on_stride() {
        // Shift `base` back by 20 minutes so `now_secs()` is ~1200s, letting us
        // test the real 600s (10-minute) threshold deterministically in <10ms!
        let mut cache = DnsCache::new();
        cache.base = Instant::now() - Duration::from_secs(1200);
        let addr: SocketAddr = "127.0.0.1:80".parse().unwrap();

        // Insert an old entry and backdate its `last_used` to t=100s (idle ~1100s > 600s).
        cache.entries.insert(
            "ancient.example.com:80".to_string(),
            DnsEntry {
                kind: DnsEntryKind::Ok {
                    addrs: Arc::from(&[addr][..]),
                    at: Instant::now(),
                },
                last_used: AtomicU64::new(100),
            },
        );
        // Insert another backdated entry, then perform a fast read hit on it —
        // `try_read_fast` must refresh `last_used` to ~1200s under `DashMap::get`!
        cache.entries.insert(
            "active.example.com:80".to_string(),
            DnsEntry {
                kind: DnsEntryKind::Ok {
                    addrs: Arc::from(&[addr][..]),
                    at: Instant::now(),
                },
                last_used: AtomicU64::new(100),
            },
        );
        assert_eq!(
            resolve_cached_with(&cache, "active.example.com:80", |_| async {
                Err(std::io::Error::other("must hit cache"))
            })
            .await
            .unwrap(),
            vec![addr]
        );

        // Set `inserts` to 255 so the very next insert hits stride 256 and sweeps.
        cache.inserts.store(DNS_GC_STRIDE - 1, Ordering::Relaxed);
        resolve_cached_with(&cache, "trigger.example.com:80", move |_| async move {
            Ok(vec![addr])
        })
        .await
        .unwrap();

        assert!(
            !cache.entries.contains_key("ancient.example.com:80"),
            "entry idle > 10 minutes must be evicted on 256-insert stride"
        );
        assert!(
            cache.entries.contains_key("active.example.com:80"),
            "entry touched via read-only hit must survive eviction"
        );
        assert!(cache.entries.contains_key("trigger.example.com:80"));
    }

    // ── node-v1.3.2 (N12): Happy Eyeballs & connect timeout unit tests ──

    #[test]
    fn connect_timeout_and_happy_eyeballs_env_parsers() {
        assert_eq!(tcp_connect_timeout_from(None), Duration::from_secs(5));
        assert_eq!(
            tcp_connect_timeout_from(Some("".into())),
            Duration::from_secs(5)
        );
        assert_eq!(
            tcp_connect_timeout_from(Some("1".into())),
            Duration::from_secs(1)
        );
        assert_eq!(
            tcp_connect_timeout_from(Some("30".into())),
            Duration::from_secs(30)
        );
        assert_eq!(
            tcp_connect_timeout_from(Some("0".into())),
            Duration::from_secs(5)
        );
        assert_eq!(
            tcp_connect_timeout_from(Some("31".into())),
            Duration::from_secs(5)
        );
        assert_eq!(
            tcp_connect_timeout_from(Some("abc".into())),
            Duration::from_secs(5)
        );

        assert_eq!(happy_eyeballs_delay_from(None), Duration::from_millis(250));
        assert_eq!(happy_eyeballs_delay_from(Some("0".into())), Duration::ZERO);
        assert_eq!(
            happy_eyeballs_delay_from(Some("100".into())),
            Duration::from_millis(100)
        );
        assert_eq!(
            happy_eyeballs_delay_from(Some("bad".into())),
            Duration::from_millis(250)
        );
        assert_eq!(
            happy_eyeballs_delay_from(Some(u64::MAX.to_string())),
            Duration::from_millis(MAX_HAPPY_EYEBALLS_DELAY_MS)
        );
    }

    #[test]
    fn dns_over_cap_eviction_honors_one_second_cooldown() {
        let cache = DnsCache::new();
        let addr: SocketAddr = "127.0.0.1:80".parse().unwrap();
        for i in 0..=DNS_MAX_LEN {
            cache.entries.insert(
                format!("h{}.example.com:80", i),
                DnsEntry {
                    kind: DnsEntryKind::Ok {
                        addrs: Arc::from(&[addr][..]),
                        at: Instant::now(),
                    },
                    last_used: AtomicU64::new(1000),
                },
            );
        }
        cache.maybe_evict_idle(1000);
        assert_eq!(cache.entries.len(), DNS_MAX_LEN + 1);

        // Insert an expired entry (`last_used = 0`) inside the same second (now_s = 1000):
        // cooldown MUST skip the full-table retain sweep even past DNS_GC_STRIDE!
        cache.entries.insert(
            "expired.example.com:80".into(),
            DnsEntry {
                kind: DnsEntryKind::Ok {
                    addrs: Arc::from(&[addr][..]),
                    at: Instant::now(),
                },
                last_used: AtomicU64::new(0),
            },
        );
        cache.inserts.store(DNS_GC_STRIDE - 1, Ordering::Relaxed);
        cache.maybe_evict_idle(1000);
        assert!(
            cache.entries.contains_key("expired.example.com:80"),
            "over-cap retain sweep must be suppressed within the 1s cooldown even on stride"
        );

        // Once 1s advances (now_s = 1001), the sweep runs and evicts the expired entry.
        cache.maybe_evict_idle(1001);
        assert!(
            !cache.entries.contains_key("expired.example.com:80"),
            "over-cap retain sweep must resume after the 1s cooldown"
        );
    }

    #[test]
    fn interleave_addr_families_alternates_and_preserves_tail() {
        let v6_1: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let v6_2: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let v6_3: SocketAddr = "[2001:db8::3]:443".parse().unwrap();
        let v4_1: SocketAddr = "198.51.100.1:443".parse().unwrap();
        let v4_2: SocketAddr = "198.51.100.2:443".parse().unwrap();

        // v6 first, more v6 than v4 -> v6_1, v4_1, v6_2, v6_3
        assert_eq!(
            interleave_addr_families(&[v6_1, v6_2, v6_3, v4_1]),
            vec![v6_1, v4_1, v6_2, v6_3]
        );
        // v4 first, more v6 than v4 -> v4_1, v6_1, v4_2, v6_2, v6_3
        assert_eq!(
            interleave_addr_families(&[v4_1, v4_2, v6_1, v6_2, v6_3]),
            vec![v4_1, v6_1, v4_2, v6_2, v6_3]
        );
        // Single family untouched
        assert_eq!(interleave_addr_families(&[v4_1, v4_2]), vec![v4_1, v4_2]);
        assert!(interleave_addr_families(&[]).is_empty());
    }

    #[tokio::test]
    async fn happy_eyeballs_wins_on_second_family_when_first_blackholes() {
        let blackhole_v6: SocketAddr = "[2001:db8::dead]:443".parse().unwrap();
        let healthy_v4: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let start = Instant::now();

        let winner = race_connect(
            &[blackhole_v6, healthy_v4],
            Duration::from_millis(250),
            |addr| async move {
                if addr == blackhole_v6 {
                    // Blackhole: never responds within the test window.
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    Err(OutboundError::Connect(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "blackhole",
                    )))
                } else {
                    Ok(addr)
                }
            },
        )
        .await
        .unwrap();

        let elapsed = start.elapsed();
        assert_eq!(winner, healthy_v4);
        assert!(
            elapsed >= Duration::from_millis(220) && elapsed < Duration::from_secs(2),
            "second family must launch after ~250ms stagger and win, took {:?}",
            elapsed
        );
    }

    #[tokio::test]
    async fn happy_eyeballs_fast_failure_advances_immediately_without_waiting_delay() {
        let refused_v6: SocketAddr = "[2001:db8::bad]:443".parse().unwrap();
        let healthy_v4: SocketAddr = "198.51.100.20:443".parse().unwrap();
        let start = Instant::now();

        // Even with a huge 10s stagger delay, an immediate failure on candidate #1
        // must launch candidate #2 right away!
        let winner = race_connect(
            &[refused_v6, healthy_v4],
            Duration::from_secs(10),
            |addr| async move {
                if addr == refused_v6 {
                    Err(OutboundError::Connect(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "refused",
                    )))
                } else {
                    Ok(addr)
                }
            },
        )
        .await
        .unwrap();

        assert_eq!(winner, healthy_v4);
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "fast failure must advance immediately without waiting for stagger delay"
        );
    }

    #[tokio::test]
    async fn happy_eyeballs_zero_delay_runs_strictly_serially() {
        let first_v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let second_v4: SocketAddr = "198.51.100.2:443".parse().unwrap();
        let in_flight_now = Arc::new(AtomicU64::new(0));
        let max_concurrent = Arc::new(AtomicU64::new(0));

        let cur = in_flight_now.clone();
        let peak = max_concurrent.clone();
        let winner = race_connect(&[first_v6, second_v4], Duration::ZERO, move |addr| {
            let cur = cur.clone();
            let peak = peak.clone();
            async move {
                let now = cur.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(50)).await;
                cur.fetch_sub(1, Ordering::SeqCst);
                if addr == first_v6 {
                    Err(OutboundError::Connect(std::io::Error::other(
                        "first failed",
                    )))
                } else {
                    Ok(addr)
                }
            }
        })
        .await
        .unwrap();

        assert_eq!(winner, second_v4);
        assert_eq!(
            max_concurrent.load(Ordering::SeqCst),
            1,
            "delay == 0 must run strictly serially (max concurrency = 1), never full-parallel"
        );
    }

    // ── node-v1.3.2 (N14): multi-socket UDP bind & drop-before-fallback tests ──

    #[test]
    fn bind_udp_sockets_single_passes_reuse_port_false() {
        let addr: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        let mut flags = Vec::new();
        let res = bind_udp_sockets_with(addr, 1, |reuse_port| {
            flags.push(reuse_port);
            Ok::<usize, &'static str>(42)
        })
        .unwrap();
        assert_eq!(res, vec![42]);
        assert_eq!(
            flags,
            vec![false],
            "count == 1 must strictly disable SO_REUSEPORT to prevent same-UID port hijacking"
        );
    }

    #[test]
    fn bind_udp_sockets_midway_failure_drops_partial_sockets_before_single_fallback() {
        use std::sync::atomic::AtomicUsize;

        struct TrackedMockSock(Arc<AtomicUsize>);
        impl Drop for TrackedMockSock {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }

        let addr: SocketAddr = "127.0.0.1:9001".parse().unwrap();
        let live_bound = Arc::new(AtomicUsize::new(0));
        let mut calls = Vec::new();

        // Request 4 sockets: succeed on #0 and #1 (`reuse_port = true`), fail on #2,
        // and verify inside the fallback `reuse_port = false` call that `live_bound == 0`!
        let live_ref = live_bound.clone();
        let res = bind_udp_sockets_with(addr, 4, |reuse_port| {
            let call_idx = calls.len();
            calls.push(reuse_port);
            if reuse_port {
                if call_idx < 2 {
                    live_ref.fetch_add(1, Ordering::SeqCst);
                    Ok(TrackedMockSock(live_ref.clone()))
                } else {
                    Err("EMFILE simulated on 3rd socket")
                }
            } else {
                assert_eq!(
                    live_ref.load(Ordering::SeqCst),
                    0,
                    "all 0..k partial SO_REUSEPORT sockets MUST be dropped BEFORE fallback bind(false)"
                );
                live_ref.fetch_add(1, Ordering::SeqCst);
                Ok(TrackedMockSock(live_ref.clone()))
            }
        })
        .expect("fallback single-socket bind must succeed");

        assert_eq!(res.len(), 1);
        assert_eq!(live_bound.load(Ordering::SeqCst), 1);
        assert_eq!(calls, vec![true, true, true, false]);
        drop(res);
        assert_eq!(live_bound.load(Ordering::SeqCst), 0);
    }
}
