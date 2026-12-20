// UDP forwarding engine with session-based routing.
//
// Architecture per listen port:
//   - One bound UdpSocket `inbound`  (clients send to this)
//   - Per-client source addr, a dedicated UdpSocket `outbound` connected to the
//     chosen target. The outbound socket is used to both send datagrams to the
//     target AND receive the target's replies; replies are then forwarded back
//     to the client through `inbound`.
//
// This yields correct bidirectional UDP for protocols like DNS/QUIC where the
// reply comes from the target. A periodic task expires idle sessions.
//
// Session accounting: each unique (client_addr, rule_id) is one "connection"
// from the panel's point of view. We register/refresh it on every datagram
// via ConnectionTracker::udp_touch, and the tracker expires it after
// UDP_SESSION_TIMEOUT (60s) of inactivity. This makes the panel's
// "connections" column reflect real UDP activity instead of always 0.

use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time;

use super::limiter::{ConnRateLimit, RateLimit};
use super::log_throttle::{warn_throttled, LogThrottle};
use super::outbound::OutboundError;
use super::selector::TargetSelector;
use crate::reporter::{ConnectionTracker, RuleCounterHandle, TrafficCounter, UDP_SESSION_TIMEOUT};

const UDP_BUF_SIZE: usize = 65535;
/// How often the periodic sweeper runs. Sessions themselves expire on the
/// shared UDP_SESSION_TIMEOUT; this just controls how quickly an idle node
// converges back to 0 in the absence of new datagrams.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(15);

const DEFAULT_UDP_LISTENER_SOCKETS: usize = 1;
const MAX_UDP_LISTENER_SOCKETS: usize = 16;
const UDP_BACKOFF_INITIAL: Duration = Duration::from_secs(1);
const UDP_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// node-v1.3.2 (N14): pure parser for `UDP_LISTENER_SOCKETS`.
///
/// - Default `1` (`SO_REUSEPORT` off).
/// - `"auto"`: `cpu_cores` clamped to `1..=16`.
/// - Explicit integer `>= 1`: clamped to `1..=16` (`0` or malformed -> `1`).
/// - Non-Linux platforms: forced to `1` regardless of configuration.
pub fn udp_listener_sockets_from(env: Option<&str>, cpu_cores: usize, is_linux: bool) -> usize {
    if !is_linux {
        return DEFAULT_UDP_LISTENER_SOCKETS;
    }
    let Some(raw) = env.map(str::trim).filter(|s| !s.is_empty()) else {
        return DEFAULT_UDP_LISTENER_SOCKETS;
    };
    if raw.eq_ignore_ascii_case("auto") {
        return cpu_cores.clamp(1, MAX_UDP_LISTENER_SOCKETS);
    }
    match raw.parse::<usize>() {
        Ok(n) if n >= 1 => n.clamp(1, MAX_UDP_LISTENER_SOCKETS),
        _ => DEFAULT_UDP_LISTENER_SOCKETS,
    }
}

/// Configured number of inbound UDP sockets per address family (`1..=16`).
pub fn udp_listener_sockets() -> usize {
    static SOCKETS: OnceLock<usize> = OnceLock::new();
    *SOCKETS.get_or_init(|| {
        let raw = std::env::var("UDP_LISTENER_SOCKETS").ok();
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let is_linux = cfg!(target_os = "linux");
        let count = udp_listener_sockets_from(raw.as_deref(), cores, is_linux);
        if !is_linux
            && raw
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty() && s != "1")
        {
            tracing::info!(
                "UDP: UDP_LISTENER_SOCKETS={:?} forced to 1 on non-Linux platform",
                raw.as_deref().unwrap_or("")
            );
        } else {
            tracing::info!("UDP: listener sockets per family = {}", count);
        }
        count
    })
}

/// node-v1.3.2 (N6): lock-free listener-local exponential backoff (1s ..= 30s)
/// for new UDP sessions when no target is reachable.
///
/// Guards ONLY the new-session slow path (before `SessionSlot::acquire`), so
/// existing sessions in `sessions` continue forwarding at full speed.
struct NewSessionBackoff {
    retry_at: Option<tokio::time::Instant>,
    next_delay: Duration,
    suppressed: u64,
}

impl NewSessionBackoff {
    fn new() -> Self {
        Self {
            retry_at: None,
            next_delay: UDP_BACKOFF_INITIAL,
            suppressed: 0,
        }
    }

    #[inline]
    fn should_try(&mut self, now: tokio::time::Instant) -> bool {
        if let Some(until) = self.retry_at {
            if now < until {
                self.suppressed = self.suppressed.saturating_add(1);
                return false;
            }
        }
        true
    }

    fn on_failure(&mut self, now: tokio::time::Instant) -> (Duration, u64) {
        let delay = self.next_delay;
        self.retry_at = Some(now + delay);
        self.next_delay = (delay * 2).min(UDP_BACKOFF_MAX);
        (delay, self.suppressed)
    }

    #[inline]
    fn on_success(&mut self) -> u64 {
        if self.retry_at.is_none() && self.suppressed == 0 {
            return 0;
        }
        self.retry_at = None;
        self.next_delay = UDP_BACKOFF_INITIAL;
        std::mem::replace(&mut self.suppressed, 0)
    }
}

type Sessions = DashMap<SocketAddr, UdpSession>;

/// v1.2.12: live UDP sessions across ALL rules on this node. Each one holds a
/// real socket (an fd) plus a reader task until it has been idle for
/// UDP_SESSION_TIMEOUT, and a new session is opened for every new source
/// address — including spoofed ones. Unbounded, a flood of forged sources
/// used up the process's file descriptors, and then every rule stopped (TCP
/// included) while the node still looked online. New sessions beyond
/// `udp_session_cap()` are refused; existing ones carry on.
static UDP_SESSIONS: AtomicUsize = AtomicUsize::new(0);

/// The node-wide session cap: `UDP_MAX_SESSIONS` if set, otherwise half the
/// file-descriptor limit (so the other half stays for TCP and the node
/// itself) — 32768 under the installer's LimitNOFILE=65536. Read on first use,
/// after main() has raised the soft limit.
fn udp_session_cap() -> usize {
    static CAP: OnceLock<usize> = OnceLock::new();
    *CAP.get_or_init(|| {
        let cap = session_cap_from(std::env::var("UDP_MAX_SESSIONS").ok(), nofile_limit());
        tracing::info!("UDP: at most {} concurrent sessions node-wide", cap);
        cap
    })
}

fn session_cap_from(env: Option<String>, nofile: Option<u64>) -> usize {
    if let Some(n) = env
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n > 0)
    {
        return n;
    }
    match nofile {
        Some(n) => (n / 2).clamp(256, 524_288) as usize,
        None => 4096,
    }
}

#[cfg(unix)]
// rlim_t is u64 on the targets we ship (Linux x86_64/aarch64), which makes the
// cast a no-op there, but it is not u64 on every unix.
#[allow(clippy::unnecessary_cast)]
fn nofile_limit() -> Option<u64> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes into a local rlimit we own.
    (unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } == 0).then_some(lim.rlim_cur as u64)
}

#[cfg(not(unix))]
fn nofile_limit() -> Option<u64> {
    None
}

/// One counted place in `counter`, given back on drop. Held by the session's
/// socket (`SessionSocket`), so it counts sockets that are really open.
struct SessionSlot(&'static AtomicUsize);

impl SessionSlot {
    fn acquire(counter: &'static AtomicUsize, cap: usize) -> Option<Self> {
        counter
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < cap).then_some(n + 1)
            })
            .ok()
            .map(|_| SessionSlot(counter))
    }
}

impl Drop for SessionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A session's outbound socket together with its place under the cap. The
/// place is given back only when the socket itself closes — once the map
/// entry, the reply reader and any in-flight send have all let go of it — so
/// the cap bounds the sockets actually open, not just the map entries.
struct SessionSocket {
    sock: UdpSocket,
    _slot: SessionSlot,
}

impl std::ops::Deref for SessionSocket {
    type Target = UdpSocket;

    fn deref(&self) -> &UdpSocket {
        &self.sock
    }
}

/// Refused new sessions since the last warning, and when that was (unix secs).
static REFUSED_SESSIONS: AtomicU64 = AtomicU64::new(0);
static LAST_CAP_WARNING: AtomicU64 = AtomicU64::new(0);

/// Count a refused session; warn at most once a minute so a flood cannot
/// flood the log too.
fn note_session_refused(port: u16) {
    REFUSED_SESSIONS.fetch_add(1, Ordering::Relaxed);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let last = LAST_CAP_WARNING.load(Ordering::Relaxed);
    if now.saturating_sub(last) >= 60
        && LAST_CAP_WARNING
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        tracing::warn!(
            "UDP session limit reached ({} sessions node-wide); refused {} new session(s) \
             since the last warning (latest on port {}). Existing sessions are unaffected. \
             If this is real traffic, raise UDP_MAX_SESSIONS (and LimitNOFILE).",
            udp_session_cap(),
            REFUSED_SESSIONS.swap(0, Ordering::Relaxed),
            port
        );
    }
}

struct UdpSession {
    /// v1.2.12: carries this session's place under the node-wide cap.
    outbound: Arc<SessionSocket>,
    client_limit: ConnRateLimit,
    /// node-v1.3.2 (N8): lock-free per-rule atomic byte counter handle.
    ///
    /// Billing safety with `commit_read` and `prune_rule`:
    /// - Holding this handle inside `UdpSession` (and `ReplyRelay`) keeps the
    ///   underlying `Arc` `strong_count > 1` for as long as the session is open,
    ///   preventing `commit_read` from dropping a zeroed entry mid-session and
    ///   orphaning subsequent datagrams.
    /// - Once the session is evicted or torn down and `ReplyRelay` exits, all
    ///   handles drop (`strong_count == 1`), letting the next reporting cycle
    ///   clean up drained entries.
    /// - On rule deletion, `prune_rule` unmaps the `Arc` from `TrafficCounter`;
    ///   any final in-flight datagram increments the detached `Arc` harmlessly
    ///   without re-inserting a deleted `rule_id` that would poison a batch.
    bytes: RuleCounterHandle,
    last_active: tokio::time::Instant,
    /// v1.2.12: the session's reply reader waits on the other end. Dropping
    /// this — i.e. the session leaving the map by idle eviction or listener
    /// teardown — stops the reader. Before, eviction only dropped the map
    /// entry: the reader kept its socket and sat in `recv()` forever when the
    /// target never answered again, leaking a task and an fd per idle client.
    _stop: oneshot::Sender<()>,
}

/// Monotonic per-listener ownership token stored in `ConnectionTracker::udp` so
/// an abnormally aborted older listener's `SessionsTeardown::drop` can never
/// delete sessions owned by a newly restarted listener for the same rule.
fn next_udp_listener_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// v1.2.12 / node-v1.3.2 (N9): tears down a listener's session state when
/// `serve_udp_listener` returns or is aborted (rule removed / restarted).
/// Synchronously removes this listener's `(client_addr, rule_id)` entries from
/// `ConnectionTracker` (only if still owned by `owner_id`) so deleted/restarted
/// rules never leave 60s of ghost active connections on the panel.
struct SessionsTeardown {
    sessions: Arc<Sessions>,
    connections: Arc<ConnectionTracker>,
    rule_id: i64,
    owner_id: u64,
    sweeper: tokio::task::AbortHandle,
}

impl Drop for SessionsTeardown {
    fn drop(&mut self) {
        self.sweeper.abort();
        let clients: Vec<SocketAddr> = self.sessions.iter().map(|e| *e.key()).collect();
        self.sessions.clear();
        for client_addr in clients {
            self.connections
                .udp_close_sync(client_addr, self.rule_id, self.owner_id);
        }
    }
}

/// v1.0.4: serve an ALREADY-BOUND UDP socket. Binding happens in the manager
/// (synchronously, so errors surface immediately and per-family success is
/// known). This function only runs the receive loop.
#[allow(clippy::too_many_arguments)]
pub async fn serve_udp_listener(
    inbound: Arc<UdpSocket>,
    targets: Vec<String>,
    selector: Arc<TargetSelector>,
    rate_limit: RateLimit,
    counter: Arc<TrafficCounter>,
    connections: Arc<ConnectionTracker>,
    rule_id: i64,
    source_ipv4: Option<Ipv4Addr>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    serve_udp_listener_with_dialer(
        inbound,
        targets,
        selector,
        rate_limit,
        counter,
        connections,
        rule_id,
        move |addr| async move {
            let sock = super::outbound::udp_outbound_socket(addr, source_ipv4)
                .await
                .map_err(|e| match addr {
                    SocketAddr::V4(_) => AttemptError::Local(e),
                    SocketAddr::V6(_) => AttemptError::Target(std::io::Error::other(e.to_string())),
                })?;
            sock.connect(addr).await?;
            Ok(sock)
        },
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve_udp_listener_with_dialer<D, Fut>(
    inbound: Arc<UdpSocket>,
    targets: Vec<String>,
    selector: Arc<TargetSelector>,
    rate_limit: RateLimit,
    counter: Arc<TrafficCounter>,
    connections: Arc<ConnectionTracker>,
    rule_id: i64,
    mut dial: D,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    D: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<UdpSocket, AttemptError>>,
{
    let listen_addr = inbound
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    if targets.is_empty() {
        tracing::warn!("UDP listener on {}: no targets configured", listen_addr);
    }
    tracing::info!("UDP listening on {} (rule {})", listen_addr, rule_id);

    let port = listen_addr.port();

    // v1.0.9: sharded concurrent map — per-packet lookups take a per-shard lock
    // (keyed by client addr) instead of one listener-wide mutex, so datagrams
    // from different clients don't serialize on each other.
    let sessions: Arc<Sessions> = Arc::new(DashMap::new());

    // node-v1.3.2 (N9): local sweeper prunes ONLY this listener's local
    // outbound sockets (`sessions_clone`); global `ConnectionTracker` expiry is
    // handled once per process by `ConnectionTracker::spawn_udp_pruner`.
    let sessions_clone = sessions.clone();
    let sweeper = tokio::spawn(async move {
        let mut interval = time::interval(CLEANUP_INTERVAL);
        loop {
            interval.tick().await;
            let before = sessions_clone.len();
            sessions_clone.retain(|_, s| s.last_active.elapsed() < UDP_SESSION_TIMEOUT);
            // saturating: len() is read across shards without a global lock, so a
            // concurrent insert between the two reads must not underflow usize.
            let removed = before.saturating_sub(sessions_clone.len());
            if removed > 0 {
                tracing::debug!(
                    "UDP port {}: cleaned up {} expired outbound sockets",
                    port,
                    removed
                );
            }
        }
    });
    let owner_id = next_udp_listener_id();
    let _teardown = SessionsTeardown {
        sessions: sessions.clone(),
        connections: connections.clone(),
        rule_id,
        owner_id,
        sweeper: sweeper.abort_handle(),
    };

    let mut backoff = NewSessionBackoff::new();
    let mut buf = vec![0u8; UDP_BUF_SIZE];
    loop {
        // v0.3.6: recv_from resilience. A transient error used to `?`-propagate
        // and kill the listener task, leaving the UDP port dead. Now transient
        // errors back off and retry; only a permanent error ends the task (and
        // the manager's is_finished recovery can restart it).
        let (n, src) = match inbound.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) if is_transient_recv_error(&e) => {
                // node-v1.3.2 (N7): throttle transient recv_from warnings to 10s.
                static RECV_ERR_LOG: LogThrottle = LogThrottle::new();
                warn_throttled!(
                    &RECV_ERR_LOG,
                    10,
                    "UDP listener on {} (rule {}): transient recv_from error: {}; retrying in 100ms",
                    listen_addr,
                    rule_id,
                    e
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            Err(e) => return Err(Box::new(e) as Box<dyn std::error::Error + Send + Sync>),
        };

        // Fast path: existing session. The session map is a sharded DashMap, so
        // this per-packet lookup takes only a per-shard lock (sync guard, dropped
        // before any .await).
        let existing = sessions.get_mut(&src).map(|mut s| {
            s.last_active = tokio::time::Instant::now();
            (s.outbound.clone(), s.client_limit.clone(), s.bytes.clone())
        });

        let (outbound_sock, client_limit, bytes) = if let Some(triple) = existing {
            triple
        } else {
            // node-v1.3.2 (N6): check target failure backoff BEFORE acquiring a
            // global `SessionSlot`, sparing FD slots, DNS lookups, and warn spam
            // during target outages while leaving existing sessions untouched.
            if !backoff.should_try(tokio::time::Instant::now()) {
                continue;
            }

            // v1.2.12: a place under the node-wide cap first, before any
            // socket is opened. Refused: drop the datagram.
            let Some(slot) = SessionSlot::acquire(&UDP_SESSIONS, udp_session_cap()) else {
                note_session_refused(port);
                continue;
            };

            let Some((target, sock)) =
                connect_udp_target(&targets, &selector, port, &mut dial).await
            else {
                let (delay, suppressed) = backoff.on_failure(tokio::time::Instant::now());
                if suppressed > 0 {
                    tracing::warn!(
                        "UDP port {} (rule {}): no reachable target for new session; \
                         extending new-session backoff to {}s ({} packet(s) suppressed so far)",
                        port,
                        rule_id,
                        delay.as_secs(),
                        suppressed
                    );
                } else {
                    tracing::warn!(
                        "UDP port {} (rule {}): no reachable target for new session; \
                         backing off new sessions for {}s (existing sessions unaffected)",
                        port,
                        rule_id,
                        delay.as_secs()
                    );
                }
                continue;
            };

            let suppressed = backoff.on_success();
            if suppressed > 0 {
                tracing::info!(
                    "UDP port {} (rule {}): target recovered for new sessions \
                     ({} packet(s) suppressed during backoff)",
                    port,
                    rule_id,
                    suppressed
                );
            }

            let outbound = Arc::new(SessionSocket { sock, _slot: slot });
            // node-v1.3.2 (N8): MUST acquire `RuleCounterHandle` BEFORE
            // `sessions.entry(src)` — never hold a DashMap shard guard across `.await`!
            let new_bytes = counter.handle(rule_id).await;

            // Publish via the entry API (per-shard lock, sync — no .await while
            // the guard is held). Double-check for a concurrent datagram from the
            // same client that won the race while we were connecting: if one did,
            // use the winner and drop ours.
            let now = tokio::time::Instant::now();
            let new_client_limit = rate_limit.for_client(src.ip());
            let (chosen, chosen_limit, chosen_bytes, reader_stop) = match sessions.entry(src) {
                Entry::Occupied(mut e) => {
                    e.get_mut().last_active = now;
                    (
                        e.get().outbound.clone(),
                        e.get().client_limit.clone(),
                        e.get().bytes.clone(),
                        None,
                    )
                }
                Entry::Vacant(e) => {
                    let (stop_tx, stop_rx) = oneshot::channel();
                    e.insert(UdpSession {
                        outbound: outbound.clone(),
                        client_limit: new_client_limit.clone(),
                        bytes: new_bytes.clone(),
                        last_active: now,
                        _stop: stop_tx,
                    });
                    (outbound.clone(), new_client_limit, new_bytes, Some(stop_rx))
                }
            };

            if let Some(stop) = reader_stop {
                // Log the new session (the target is known only on this path).
                tracing::debug!(
                    "UDP port {}: new session {} -> {} (rule {})",
                    port,
                    src,
                    target,
                    rule_id
                );
                // Spawn the target -> client reader for OUR socket.
                let relay = ReplyRelay {
                    outbound: outbound.clone(),
                    inbound: inbound.clone(),
                    sessions: sessions.clone(),
                    connections: connections.clone(),
                    bytes: chosen_bytes.clone(),
                    rate_limit: chosen_limit.clone(),
                    src,
                    rule_id,
                    owner_id,
                    port,
                };
                tokio::spawn(relay.run(stop));
            }
            (chosen, chosen_limit, chosen_bytes)
        };

        // Register/refresh this client with the tracker on every datagram that
        // has a session. The tracker is a sharded DashMap (keyed by
        // client+rule), so this is a cheap per-shard op and keeps the panel's
        // count accurate. v1.2.12: only after the session exists — a datagram
        // refused by the cap (or with no reachable target) used to add a
        // tracker entry per spoofed source all the same.
        connections.udp_touch(src, rule_id, owner_id).await;

        // Forward client datagram to target via the connected outbound socket.
        // v0.4.6 / v1.3.1: throttle client→target (upload) bytes through the
        // rule + per-client-IP limiter BEFORE sending.
        client_limit.acquire_upload(n as u64).await;
        if let Err(e) = outbound_sock.send(&buf[..n]).await {
            tracing::debug!("UDP port {}: send to target failed: {}", port, e);
        } else {
            // node-v1.3.2 (N8): lock-free atomic upload byte add.
            bytes.add_upload(n as u64);
        }
    }
}

/// The target -> client half of one UDP session: reads the target's replies on
/// the session's connected `outbound` socket and forwards them to `src`.
struct ReplyRelay {
    outbound: Arc<SessionSocket>,
    inbound: Arc<UdpSocket>,
    sessions: Arc<Sessions>,
    connections: Arc<ConnectionTracker>,
    bytes: RuleCounterHandle,
    rate_limit: ConnRateLimit,
    src: SocketAddr,
    rule_id: i64,
    owner_id: u64,
    port: u16,
}

impl ReplyRelay {
    /// Runs until `stop` fires (the session left the map) or the socket fails.
    async fn run(self, mut stop: oneshot::Receiver<()>) {
        let mut rbuf = vec![0u8; UDP_BUF_SIZE];
        loop {
            // Evicted or torn down: the entry is already gone (and may by now
            // be a NEWER session for the same client), so there is nothing of
            // ours left to clean up. `biased` checks stop first, so a reader
            // with more datagrams queued still stops at once.
            let m = tokio::select! {
                biased;
                _ = &mut stop => return,
                r = self.outbound.recv(&mut rbuf) => match r {
                    Ok(m) => m,
                    Err(e) => {
                        tracing::debug!("UDP port {}: outbound recv ended: {}", self.port, e);
                        break;
                    }
                },
            };
            // v0.4.6: throttle target→client (download) bytes through the
            // shared per-rule limiter BEFORE forwarding back to the client.
            // v1.2.12: this wait can be long on a slow rule with many sessions
            // backed up, so it gives way to stop too — otherwise an evicted
            // session's reader kept its socket until the wait ended and then
            // still forwarded the queued datagram. (The limiter charges before
            // it sleeps, so leaving mid-wait does not disturb its accounting.)
            tokio::select! {
                biased;
                _ = &mut stop => return,
                _ = self.rate_limit.acquire_download(m as u64) => {}
            }
            // node-v1.3.2: re-check `stop` AFTER `acquire_download` so a session
            // evicted/torn down concurrently cannot re-insert a 60s ghost entry
            // into `ConnectionTracker.udp` via `udp_touch`.
            if !matches!(stop.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
                return;
            }
            // node-v1.3.2 (N8): lock-free atomic download byte add.
            self.bytes.add_download(m as u64);
            // A reply is activity too: refresh the tracker (cheap, sharded) and
            // the session's last_active so a long request/response flow isn't
            // expired.
            self.connections
                .udp_touch(self.src, self.rule_id, self.owner_id)
                .await;
            let sent = tokio::select! {
                biased;
                _ = &mut stop => return,
                r = self.inbound.send_to(&rbuf[..m], self.src) => r,
            };
            if sent.is_err() {
                break;
            }
            if let Some(mut s) = self.sessions.get_mut(&self.src) {
                if Arc::ptr_eq(&s.outbound, &self.outbound) {
                    s.last_active = tokio::time::Instant::now();
                }
            }
        }
        // Our socket failed (target unreachable / error): release this
        // client's session now rather than waiting for the idle timeout. Only
        // if the entry is still OURS — v1.2.12: a plain remove(&src) here used
        // to delete a newer session that had replaced ours for the same client.
        let ours = |_: &SocketAddr, s: &UdpSession| Arc::ptr_eq(&s.outbound, &self.outbound);
        if self.sessions.remove_if(&self.src, ours).is_some() {
            self.connections
                .udp_close(self.src, self.rule_id, self.owner_id)
                .await;
        }
    }
}

/// Resolve the outbound target for a NEW UDP session, honoring the rule's
/// load-balance order and following DNS changes.
///
/// v1.2.x: unlike the pre-split code — which resolved every target ONCE at
/// listener startup and reused those addresses forever — this re-resolves
/// through the shared DNS cache (`resolve_cached`, 30s TTL) at session-open
/// time. A DDNS target whose IP changes is picked up by the next new session
/// within the cache TTL, instead of being pinned to the boot-time IP until the
/// rule or node restarts. (Established sessions keep their socket and age out on
/// the 60s idle timeout, after which new datagrams open a fresh session against
/// the current IP.)
///
/// Connect to the first target, in selector order, that both resolves and
/// accepts the connect: `connect` opens a socket for the resolved address and
/// connects it. Returns that address and the socket, or None — logged here —
/// when every target failed or a local fault stopped the attempt.
///
/// Resolution is LAZY — a target is only looked up when its turn comes. This
/// runs on the listener's receive loop for every new session, so resolving all
/// targets up front would make a healthy primary pay for the DNS of standbys it
/// never uses, and would stall the whole port on a cold cache.
///
/// Failed connects are reported to the shared circuit breaker so a target that
/// keeps refusing drops out of `selector.order()` for the break window; a
/// success clears that target's failure state. Note this only ever observes
/// LOCAL connect results: UDP is connectionless, so `connect` merely fixes the
/// peer and does a route lookup — it cannot tell whether the far side is alive.
async fn connect_udp_target<F, Fut, S>(
    targets: &[String],
    selector: &TargetSelector,
    port: u16,
    mut connect: F,
) -> Option<(SocketAddr, S)>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<S, AttemptError>>,
{
    for idx in selector.order() {
        let Some(t) = targets.get(idx) else { continue };
        let addr = match super::outbound::resolve_cached(t).await {
            Ok(addrs) => match addrs.into_iter().next() {
                Some(addr) => addr,
                None => {
                    // node-v1.3.2 (N6): report empty DNS result to circuit breaker
                    // so `[broken_domain, healthy_ip]` trips for 30s instead of
                    // stalling the UDP recv loop on DNS every 5s.
                    selector.report(idx, false);
                    tracing::debug!("UDP port {}: target {} resolved to no address", port, t);
                    continue;
                }
            },
            Err(e) => {
                // node-v1.3.2 (N6): report DNS failure to circuit breaker.
                selector.report(idx, false);
                tracing::debug!("UDP port {}: failed to resolve target {}: {}", port, t, e);
                continue;
            }
        };
        match connect(addr).await {
            Ok(sock) => {
                selector.report(idx, true);
                return Some((addr, sock));
            }
            Err(AttemptError::Target(e)) => {
                selector.report(idx, false);
                tracing::debug!("UDP port {}: target {} connect failed: {}", port, addr, e);
            }
            Err(AttemptError::Local(e)) => {
                // node-v1.3.2 (N6): caller logs throttled backoff warning once per window.
                tracing::debug!("UDP port {}: failed to bind outbound: {}", port, e);
                return None;
            }
        }
    }
    tracing::debug!("UDP port {}: no reachable target for session", port);
    None
}

/// Why one target attempt gave a new session no socket.
enum AttemptError {
    /// This target cannot be reached from here: reported to the circuit
    /// breaker, and the next target is tried.
    Target(std::io::Error),
    /// A fault on this host that every target would hit alike. Not the
    /// target's: not reported, and no other target is tried.
    Local(OutboundError),
}

impl From<std::io::Error> for AttemptError {
    fn from(e: std::io::Error) -> Self {
        Self::Target(e)
    }
}

/// Classify whether a `recv_from` error is worth retrying (mirrors the TCP
/// accept classifier). Transient OS-level resource exhaustion clears on its
/// own; retrying keeps the listener alive. A bad-fd / closed-socket error is
/// permanent and ends the task (the manager can restart it).
fn is_transient_recv_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        e.kind(),
        ErrorKind::Interrupted
            | ErrorKind::WouldBlock
            | ErrorKind::TimedOut
            | ErrorKind::ResourceBusy
    ) || e.raw_os_error().is_some_and(|c| {
        // EMFILE (24) / ENFILE (23) / ENOBUFS (105) / ENOMEM (12).
        matches!(c, 24 | 23 | 105 | 12)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use relay_shared::protocol::LoadBalanceStrategy;

    // All targets below are IP literals ("ip:port"), which resolve LOCALLY via
    // lookup_host with no DNS query — keeping these tests hermetic (no network).

    /// A connect that always succeeds — used to assert selection order without
    /// touching the network.
    async fn always_ok(_: SocketAddr) -> Result<(), AttemptError> {
        Ok(())
    }

    /// The chosen address alone, for tests whose sockets are `()`.
    fn addr_of(got: Option<(SocketAddr, ())>) -> Option<SocketAddr> {
        got.map(|(addr, ())| addr)
    }

    /// Failover order picks the first (primary) target and resolves it.
    #[tokio::test]
    async fn connect_udp_target_picks_first_in_order() {
        let targets = vec!["127.0.0.1:9".to_string(), "127.0.0.2:9".to_string()];
        let selector = TargetSelector::new(LoadBalanceStrategy::Failover, 2);
        let got = connect_udp_target(&targets, &selector, 5000, always_ok).await;
        assert_eq!(addr_of(got), Some("127.0.0.1:9".parse().unwrap()));
    }

    /// Round-robin advances the shared cursor across successive new sessions,
    /// so consecutive sessions pin to different targets.
    #[tokio::test]
    async fn connect_udp_target_follows_round_robin() {
        let targets = vec!["127.0.0.1:9".to_string(), "127.0.0.2:9".to_string()];
        let selector = TargetSelector::new(LoadBalanceStrategy::RoundRobin, 2);
        let (a, ()) = connect_udp_target(&targets, &selector, 5000, always_ok)
            .await
            .unwrap();
        let (b, ()) = connect_udp_target(&targets, &selector, 5000, always_ok)
            .await
            .unwrap();
        assert_eq!(a, "127.0.0.1:9".parse().unwrap());
        assert_eq!(b, "127.0.0.2:9".parse().unwrap());
    }

    /// A target that can't be resolved (no port → immediate parse error, no DNS)
    /// is skipped, falling through to the next resolvable target in order.
    #[tokio::test]
    async fn connect_udp_target_skips_unresolvable() {
        let targets = vec!["nocolon-no-port".to_string(), "127.0.0.1:9".to_string()];
        let selector = TargetSelector::new(LoadBalanceStrategy::Failover, 2);
        let got = connect_udp_target(&targets, &selector, 5000, always_ok).await;
        assert_eq!(addr_of(got), Some("127.0.0.1:9".parse().unwrap()));
    }

    /// A failed connect must fall through to the next target in selector order
    /// instead of dropping the session's first datagram.
    #[tokio::test]
    async fn connect_udp_target_falls_back_after_connect_failure() {
        let targets = vec!["127.0.0.1:9".to_string(), "127.0.0.2:9".to_string()];
        let primary: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let selector = TargetSelector::new(LoadBalanceStrategy::Failover, 2);

        let chosen = connect_udp_target(&targets, &selector, 5000, |target| async move {
            if target == primary {
                Err(std::io::Error::other("primary connect failed").into())
            } else {
                Ok(())
            }
        })
        .await;

        assert_eq!(addr_of(chosen), Some("127.0.0.2:9".parse().unwrap()));
    }

    /// A local fault (the IPv4 source address is gone) is not the target's:
    /// the attempt stops there, untried standbys are left alone, and the
    /// breaker hears nothing — so the primary is still first next time.
    #[tokio::test]
    async fn connect_udp_target_stops_on_a_local_fault() {
        let targets = vec!["127.0.0.1:9".to_string(), "127.0.0.2:9".to_string()];
        let selector = TargetSelector::new(LoadBalanceStrategy::Failover, 2);
        let attempted = std::cell::Cell::new(0usize);
        for _ in 0..10 {
            let got = connect_udp_target(&targets, &selector, 5000, |_| {
                attempted.set(attempted.get() + 1);
                async move {
                    Err::<(), _>(AttemptError::Local(OutboundError::Bind(
                        std::io::Error::other("source address gone"),
                    )))
                }
            })
            .await;
            assert!(got.is_none());
        }
        assert_eq!(attempted.get(), 10, "the standby must not be attempted");
        assert_eq!(
            selector.order().first(),
            Some(&0),
            "the primary must not be tripped"
        );
    }

    /// node-v1.2.8: a session to an IPv6 target, end to end through the real
    /// connect closure's socket choice — the datagram arrives and the reply
    /// comes back on the same socket.
    #[tokio::test]
    async fn connect_udp_target_reaches_an_ipv6_target() {
        let Ok(echo) = UdpSocket::bind("[::1]:0").await else {
            eprintln!("skipped: no IPv6 loopback on this host");
            return;
        };
        let targets = vec![echo.local_addr().unwrap().to_string()];
        let selector = TargetSelector::new(LoadBalanceStrategy::Failover, 1);
        let (addr, sock) = connect_udp_target(&targets, &selector, 5000, |addr| async move {
            let sock = super::super::outbound::udp_outbound_socket(addr, Some(Ipv4Addr::LOCALHOST))
                .await
                .map_err(|e| AttemptError::Target(std::io::Error::other(e.to_string())))?;
            sock.connect(addr).await?;
            Ok(sock)
        })
        .await
        .expect("the IPv6 target must be reachable");
        assert!(addr.is_ipv6());
        sock.send(b"ping").await.unwrap();
        let mut buf = [0u8; 16];
        let (n, from) = echo.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        echo.send_to(b"pong", from).await.unwrap();
        let n = sock.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pong");
    }

    /// Targets are resolved LAZILY: a healthy primary must not cost a lookup
    /// for standbys it never uses. This runs on the receive loop for every new
    /// session, so eager resolution made every session pay for all of them.
    #[tokio::test]
    async fn connect_udp_target_stops_at_the_first_working_target() {
        let targets = vec!["127.0.0.1:9".to_string(), "127.0.0.2:9".to_string()];
        let selector = TargetSelector::new(LoadBalanceStrategy::Failover, 2);
        let attempted = std::cell::Cell::new(0usize);
        let got = connect_udp_target(&targets, &selector, 5000, |_| {
            attempted.set(attempted.get() + 1);
            async move { Ok(()) }
        })
        .await;
        assert_eq!(addr_of(got), Some("127.0.0.1:9".parse().unwrap()));
        assert_eq!(
            attempted.get(),
            1,
            "the standby must not be resolved or attempted once the primary connects"
        );
    }

    async fn loopback_udp() -> UdpSocket {
        UdpSocket::bind("127.0.0.1:0").await.unwrap()
    }

    /// An outbound socket connected to a port nobody listens on, with one
    /// datagram already sent: the ICMP port-unreachable it provokes makes the
    /// socket's next `recv` fail, as a dead target does in production.
    async fn outbound_to_dead_port() -> Arc<SessionSocket> {
        let dead = loopback_udp().await;
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let sock = loopback_udp().await;
        sock.connect(dead_addr).await.unwrap();
        sock.send(b"ping").await.unwrap();
        tracked(sock)
    }

    /// Slots for sessions built by these tests, apart from the node-wide count.
    static TEST_SLOTS: AtomicUsize = AtomicUsize::new(0);

    /// A session socket counted under TEST_SLOTS.
    fn tracked(sock: UdpSocket) -> Arc<SessionSocket> {
        Arc::new(SessionSocket {
            sock,
            _slot: SessionSlot::acquire(&TEST_SLOTS, usize::MAX).unwrap(),
        })
    }

    fn relay(
        outbound: Arc<SessionSocket>,
        inbound: Arc<UdpSocket>,
        sessions: Arc<Sessions>,
    ) -> ReplyRelay {
        ReplyRelay {
            outbound,
            inbound,
            sessions,
            connections: Arc::new(ConnectionTracker::new()),
            bytes: RuleCounterHandle::new_for_test(),
            rate_limit: ConnRateLimit::unlimited(),
            src: "127.0.0.1:40000".parse().unwrap(),
            rule_id: 1,
            owner_id: 1,
            port: 5000,
        }
    }

    fn session(outbound: &Arc<SessionSocket>) -> (UdpSession, oneshot::Receiver<()>) {
        let (tx, rx) = oneshot::channel();
        let s = UdpSession {
            outbound: outbound.clone(),
            client_limit: ConnRateLimit::unlimited(),
            bytes: RuleCounterHandle::new_for_test(),
            last_active: tokio::time::Instant::now(),
            _stop: tx,
        };
        (s, rx)
    }

    /// v1.2.12: the node-wide UDP session cap — explicit setting first, else
    /// half the fd limit (bounded), else a fixed fallback.
    #[test]
    fn session_cap_follows_setting_then_fd_limit() {
        assert_eq!(session_cap_from(Some("5000".into()), Some(65_536)), 5000);
        assert_eq!(session_cap_from(None, Some(65_536)), 32_768);
        // A bad or zero setting falls back to the fd-based cap.
        assert_eq!(session_cap_from(Some("lots".into()), Some(65_536)), 32_768);
        assert_eq!(session_cap_from(Some("0".into()), Some(65_536)), 32_768);
        // A tiny fd limit still leaves some sessions; a huge one is bounded.
        assert_eq!(session_cap_from(None, Some(100)), 256);
        assert_eq!(session_cap_from(None, Some(u64::MAX)), 524_288);
        assert_eq!(session_cap_from(None, None), 4096);
    }

    /// v1.2.12: past the cap a new session gets no slot, and a slot comes back
    /// when its holder is dropped.
    #[test]
    fn session_slots_stop_at_the_cap_and_come_back() {
        static SLOTS: AtomicUsize = AtomicUsize::new(0);
        let a = SessionSlot::acquire(&SLOTS, 2).expect("first");
        let _b = SessionSlot::acquire(&SLOTS, 2).expect("second");
        assert!(SessionSlot::acquire(&SLOTS, 2).is_none(), "cap reached");
        drop(a);
        assert!(
            SessionSlot::acquire(&SLOTS, 2).is_some(),
            "a freed slot is reusable"
        );
    }

    /// v1.2.12: a session's place comes back when its socket closes — when
    /// the map entry AND everyone else holding the socket (the reply reader,
    /// an in-flight send) have let go. Freeing it with the map entry alone let
    /// more sockets stay open than the cap allows.
    #[tokio::test]
    async fn a_slot_is_held_until_the_socket_closes() {
        static SLOTS: AtomicUsize = AtomicUsize::new(0);
        let outbound = Arc::new(SessionSocket {
            sock: loopback_udp().await,
            _slot: SessionSlot::acquire(&SLOTS, 1).unwrap(),
        });
        let reader_copy = outbound.clone(); // what a still-running reader holds
        let sessions: Arc<Sessions> = Arc::new(DashMap::new());
        let src: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let (tx, _rx) = oneshot::channel();
        sessions.insert(
            src,
            UdpSession {
                outbound,
                client_limit: ConnRateLimit::unlimited(),
                bytes: RuleCounterHandle::new_for_test(),
                last_active: tokio::time::Instant::now(),
                _stop: tx,
            },
        );
        assert!(SessionSlot::acquire(&SLOTS, 1).is_none());
        sessions.remove(&src);
        assert!(
            SessionSlot::acquire(&SLOTS, 1).is_none(),
            "the socket is still open, so its place is still taken"
        );
        drop(reader_copy);
        assert!(SessionSlot::acquire(&SLOTS, 1).is_some());
    }

    /// v1.2.12: a reader waiting on the rate limit stops as soon as its
    /// session is evicted, and does not forward the datagram it was holding.
    #[tokio::test]
    async fn a_throttled_reader_stops_when_its_session_is_evicted() {
        let target = loopback_udp().await;
        let outbound = tracked(loopback_udp().await);
        outbound
            .connect(target.local_addr().unwrap())
            .await
            .unwrap();
        let client = loopback_udp().await;
        let sessions: Arc<Sessions> = Arc::new(DashMap::new());

        let mut r = relay(
            outbound.clone(),
            Arc::new(loopback_udp().await),
            sessions.clone(),
        );
        // 1000 B/s with a 1 s burst: a 5000-byte reply owes ~4 s of waiting.
        r.src = client.local_addr().unwrap();
        r.rate_limit = RateLimit::new(None, Some(1000)).for_client(r.src.ip());
        let src = r.src;
        let (s, stop) = session(&outbound);
        sessions.insert(src, s);
        drop(outbound);
        let reader = tokio::spawn(r.run(stop));

        target
            .send_to(
                &[7u8; 5000],
                sessions.get(&src).unwrap().outbound.local_addr().unwrap(),
            )
            .await
            .unwrap();
        // Let the reader take the datagram and start waiting on the limiter.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!reader.is_finished());

        sessions.remove(&src);
        tokio::time::timeout(Duration::from_secs(1), reader)
            .await
            .expect("an evicted reader must not sit out the rate-limit wait")
            .unwrap();
        let mut buf = [0u8; 8192];
        assert!(
            tokio::time::timeout(Duration::from_millis(300), client.recv_from(&mut buf))
                .await
                .is_err(),
            "the queued datagram must not be forwarded after eviction"
        );
    }

    /// v1.2.12 (H2): evicting an idle session must end its reply reader. The
    /// target here never answers, so a reader that only watched `recv()` would
    /// wait forever, holding its socket — one leaked task + fd per idle client.
    #[tokio::test]
    async fn evicting_a_session_stops_its_reader() {
        let target = loopback_udp().await; // alive, never replies
        let outbound = tracked(loopback_udp().await);
        outbound
            .connect(target.local_addr().unwrap())
            .await
            .unwrap();
        let inbound = Arc::new(loopback_udp().await);
        let sessions: Arc<Sessions> = Arc::new(DashMap::new());

        let r = relay(outbound.clone(), inbound, sessions.clone());
        let src = r.src;
        let (s, stop) = session(&outbound);
        sessions.insert(src, s);
        let reader = tokio::spawn(r.run(stop));

        // What the idle sweeper's retain() does.
        sessions.remove(&src);
        tokio::time::timeout(Duration::from_secs(2), reader)
            .await
            .expect("reader must stop once its session is evicted")
            .unwrap();
    }

    /// v1.2.12 (H3): a reader whose socket fails must not remove a NEWER
    /// session that has since replaced its own entry for the same client.
    #[tokio::test]
    async fn a_failing_stale_reader_leaves_the_current_session_alone() {
        let stale = outbound_to_dead_port().await;
        let current = tracked(loopback_udp().await);
        let inbound = Arc::new(loopback_udp().await);
        let sessions: Arc<Sessions> = Arc::new(DashMap::new());

        let r = relay(stale.clone(), inbound, sessions.clone());
        let src = r.src;
        // Keep the stale reader's stop sender alive so only the socket error
        // can end it; the map holds the current session for the same client.
        let (_stale_entry, stale_stop) = session(&stale);
        let (s, _current_stop) = session(&current);
        sessions.insert(src, s);

        tokio::time::timeout(Duration::from_secs(5), r.run(stale_stop))
            .await
            .expect("the dead target's error must end the stale reader");
        let entry = sessions.get(&src).expect("current session must survive");
        assert!(Arc::ptr_eq(&entry.outbound, &current));
    }

    /// The error path still cleans up its OWN session right away.
    #[tokio::test]
    async fn a_failing_reader_removes_its_own_session() {
        let outbound = outbound_to_dead_port().await;
        let inbound = Arc::new(loopback_udp().await);
        let sessions: Arc<Sessions> = Arc::new(DashMap::new());

        let r = relay(outbound.clone(), inbound, sessions.clone());
        let src = r.src;
        let (s, stop) = session(&outbound);
        sessions.insert(src, s);

        tokio::time::timeout(Duration::from_secs(5), r.run(stop))
            .await
            .expect("the dead target's error must end the reader");
        assert!(sessions.get(&src).is_none());
    }

    /// No targets → None (the caller drops the datagram and warns).
    #[tokio::test]
    async fn connect_udp_target_none_when_no_target_exists() {
        let targets: Vec<String> = vec![];
        let selector = TargetSelector::new(LoadBalanceStrategy::RoundRobin, 0);
        assert!(addr_of(connect_udp_target(&targets, &selector, 5000, always_ok).await).is_none());
    }

    // ── node-v1.3.2 (N6, N8, N9, N14): UDP backoff, circuit break, live billing & cleanup tests ──

    #[test]
    fn udp_listener_sockets_parser_handles_defaults_auto_clamping_and_non_linux() {
        assert_eq!(udp_listener_sockets_from(None, 8, true), 1);
        assert_eq!(udp_listener_sockets_from(Some(""), 8, true), 1);
        assert_eq!(udp_listener_sockets_from(Some("0"), 8, true), 1);
        assert_eq!(udp_listener_sockets_from(Some("bad"), 8, true), 1);
        assert_eq!(udp_listener_sockets_from(Some("4"), 8, true), 4);
        assert_eq!(udp_listener_sockets_from(Some("99"), 8, true), 16);
        assert_eq!(udp_listener_sockets_from(Some("auto"), 0, true), 1);
        assert_eq!(udp_listener_sockets_from(Some("AUTO"), 8, true), 8);
        assert_eq!(udp_listener_sockets_from(Some("auto"), 64, true), 16);
        // Non-Linux MUST clamp strictly to 1 regardless of explicit / auto config.
        assert_eq!(udp_listener_sockets_from(Some("8"), 8, false), 1);
        assert_eq!(udp_listener_sockets_from(Some("auto"), 8, false), 1);
    }

    #[test]
    fn new_session_backoff_doubles_to_30s_cap_and_resets_with_suppressed_count() {
        let t0 = tokio::time::Instant::now();
        let mut b = NewSessionBackoff::new();
        assert!(b.should_try(t0));
        assert_eq!(b.on_success(), 0);

        // 1st failure -> 1s backoff
        assert_eq!(b.on_failure(t0), (Duration::from_secs(1), 0));
        assert!(!b.should_try(t0 + Duration::from_millis(200)));
        assert!(!b.should_try(t0 + Duration::from_millis(999)));
        // Past 1s -> allowed to retry
        let t1 = t0 + Duration::from_secs(1);
        assert!(b.should_try(t1));

        // 2nd..6th failures -> 2s, 4s, 8s, 16s, 30s (capped), 30s (capped)
        let mut cur = t1;
        for expected_secs in [2u64, 4, 8, 16, 30, 30] {
            let (d, sup) = b.on_failure(cur);
            assert_eq!(d, Duration::from_secs(expected_secs));
            assert_eq!(sup, 2, "suppressed count carries forward until recovery");
            cur += d;
            assert!(b.should_try(cur));
        }

        // Recovery returns total suppressed count (2) and resets delay back to 1s.
        assert_eq!(b.on_success(), 2);
        assert_eq!(b.on_success(), 0);
        assert_eq!(b.on_failure(cur), (Duration::from_secs(1), 0));
    }

    #[tokio::test]
    async fn connect_udp_target_circuit_breaks_unresolvable_primary_after_three_failures() {
        // Primary has no `:port` -> `resolve_cached` returns `Err` immediately (hermetic, no DNS).
        let targets = vec![
            "unresolvable-no-port".to_string(),
            "127.0.0.1:9".to_string(),
        ];
        let selector = TargetSelector::new(LoadBalanceStrategy::Failover, 2);

        for _ in 0..3 {
            let got = connect_udp_target(&targets, &selector, 5000, always_ok).await;
            assert_eq!(addr_of(got), Some("127.0.0.1:9".parse().unwrap()));
        }
        assert_eq!(
            selector.order(),
            vec![1],
            "unresolvable primary target MUST trip 30s circuit breaker after 3 failures"
        );
    }

    #[tokio::test]
    async fn udp_backoff_protects_existing_sessions_bills_live_and_cleans_tracker_on_teardown() {
        use std::sync::atomic::AtomicBool;

        // Real UDP echo server.
        let echo = Arc::new(loopback_udp().await);
        let echo_addr = echo.local_addr().unwrap();
        let echo_srv = echo.clone();
        let echo_task = tokio::spawn(async move {
            let mut b = [0u8; 256];
            while let Ok((n, from)) = echo_srv.recv_from(&mut b).await {
                let _ = echo_srv.send_to(&b[..n], from).await;
            }
        });

        let inbound = Arc::new(loopback_udp().await);
        let relay_addr = inbound.local_addr().unwrap();
        let counter = Arc::new(TrafficCounter::new());
        let connections = Arc::new(ConnectionTracker::new());
        let selector = Arc::new(TargetSelector::new(LoadBalanceStrategy::First, 1));

        let allow_new = Arc::new(AtomicBool::new(true));
        let dial_calls = Arc::new(AtomicUsize::new(0));
        let allow_c = allow_new.clone();
        let dial_c = dial_calls.clone();
        let ctr_c = counter.clone();
        let conn_c = connections.clone();

        let listener_task = tokio::spawn(async move {
            let _ = serve_udp_listener_with_dialer(
                inbound,
                vec![echo_addr.to_string()],
                selector,
                RateLimit::unlimited(),
                ctr_c,
                conn_c,
                77,
                move |addr| {
                    let ok = allow_c.load(Ordering::Acquire);
                    let calls = dial_c.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        if !ok {
                            return Err(AttemptError::Target(std::io::Error::other(
                                "simulated target outage",
                            )));
                        }
                        let s = UdpSocket::bind("127.0.0.1:0").await?;
                        s.connect(addr).await?;
                        Ok(s)
                    }
                },
            )
            .await;
        });

        // 1. Client 1 establishes a session and round-trips a datagram.
        let client1 = loopback_udp().await;
        client1.send_to(b"hello-udp", relay_addr).await.unwrap();
        let mut rbuf = [0u8; 64];
        let (n1, _) = tokio::time::timeout(Duration::from_secs(2), client1.recv_from(&mut rbuf))
            .await
            .expect("client1 must receive UDP echo")
            .unwrap();
        assert_eq!(&rbuf[..n1], b"hello-udp");
        assert_eq!(dial_calls.load(Ordering::SeqCst), 1);

        // N8 check: while Client 1's session is STILL ALIVE, `counter.snapshot()`
        // must already hold exact upload + download bytes via lock-free `RuleCounterHandle`.
        let mut billed = None;
        for _ in 0..30 {
            let snap = counter.snapshot().await;
            if let Some(e) = snap.entries.iter().find(|e| e.rule_id == 77) {
                if e.upload == 9 && e.download == 9 {
                    billed = Some((e.upload, e.download));
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            billed,
            Some((9, 9)),
            "live UDP session must bill immediately"
        );
        assert_eq!(connections.current().await, 1);

        // 2. Simulate target outage for NEW sessions -> send 8 datagrams from new clients.
        allow_new.store(false, Ordering::Release);
        for _ in 0..8 {
            let c_new = loopback_udp().await;
            c_new.send_to(b"flood", relay_addr).await.unwrap();
        }
        // Wait briefly for the listener loop to drain all 8 datagrams.
        // Client 1's echo right after acts as a synchronization barrier!
        client1.send_to(b"still-alive", relay_addr).await.unwrap();
        let (n2, _) = tokio::time::timeout(Duration::from_secs(2), client1.recv_from(&mut rbuf))
            .await
            .expect("existing session MUST keep forwarding unaffected during new-session backoff")
            .unwrap();
        assert_eq!(&rbuf[..n2], b"still-alive");

        // N6 check: out of 8 new-client packets, strictly ONE attempted `dial` (entering
        // 1s backoff); the remaining 7 were suppressed before `SessionSlot::acquire`!
        assert_eq!(
            dial_calls.load(Ordering::SeqCst),
            2,
            "backoff must suppress repeat new-session dial attempts during the 1s window"
        );
        assert_eq!(
            connections.current().await,
            1,
            "refused/backed-off new sources must not pollute ConnectionTracker"
        );

        // 3. N9 check: aborting the UDP listener runs `SessionsTeardown::drop`,
        // immediately removing Client 1's `(client_addr, rule_id)` from `ConnectionTracker`!
        listener_task.abort();
        let _ = listener_task.await;
        assert_eq!(
            connections.current().await,
            0,
            "listener teardown must purge ConnectionTracker UDP entries immediately (no 60s ghost)"
        );
        echo_task.abort();
    }

    #[tokio::test]
    async fn sessions_teardown_preserves_newer_listener_session() {
        let connections = Arc::new(ConnectionTracker::new());
        let src: SocketAddr = "198.51.100.25:40000".parse().unwrap();
        let rule_id = 88;
        let old_owner = next_udp_listener_id();
        let new_owner = next_udp_listener_id();
        assert!(new_owner > old_owner);

        // Simulate a restarted listener already tracking `src` under `new_owner`.
        connections.udp_touch(src, rule_id, new_owner).await;
        assert_eq!(connections.current().await, 1);

        let sessions: Arc<Sessions> = Arc::new(DashMap::new());
        let sock = Arc::new(SessionSocket {
            sock: loopback_udp().await,
            _slot: SessionSlot::acquire(&UDP_SESSIONS, udp_session_cap()).unwrap(),
        });
        let (stop_tx, _stop_rx) = oneshot::channel();
        let counter = Arc::new(TrafficCounter::new());
        let bytes = counter.handle(rule_id).await;
        sessions.insert(
            src,
            UdpSession {
                outbound: sock,
                client_limit: ConnRateLimit::unlimited(),
                bytes,
                last_active: tokio::time::Instant::now(),
                _stop: stop_tx,
            },
        );

        let sweeper = tokio::spawn(async {});
        let teardown = SessionsTeardown {
            sessions,
            connections: connections.clone(),
            rule_id,
            owner_id: old_owner,
            sweeper: sweeper.abort_handle(),
        };
        drop(teardown);

        assert_eq!(
            connections.current().await,
            1,
            "old listener teardown must NOT remove a session owned by a restarted listener"
        );
    }

    #[tokio::test]
    async fn reply_relay_does_not_reinsert_tracker_entry_if_stopped_during_download_limit() {
        let echo = Arc::new(loopback_udp().await);
        let echo_addr = echo.local_addr().unwrap();
        let inbound = Arc::new(loopback_udp().await);
        let out_sock = loopback_udp().await;
        let out_local = out_sock.local_addr().unwrap();
        out_sock.connect(echo_addr).await.unwrap();
        let src: SocketAddr = "198.51.100.30:40001".parse().unwrap();
        let owner_id = next_udp_listener_id();
        let connections = Arc::new(ConnectionTracker::new());
        let counter = Arc::new(TrafficCounter::new());
        let bytes = counter.handle(99).await;
        let rl = RateLimit::new(None, Some(100_000));
        let limit = rl.for_client(src.ip());
        // Pre-drain isn't needed for a closed-stop check: drop stop_tx right
        // after queuing a reply so whether `stop` wins before or right after
        // `acquire_download`, `ReplyRelay` exits cleanly without calling `udp_touch`.
        let (stop_tx, stop_rx) = oneshot::channel();
        let relay = ReplyRelay {
            outbound: Arc::new(SessionSocket {
                sock: out_sock,
                _slot: SessionSlot::acquire(&UDP_SESSIONS, udp_session_cap()).unwrap(),
            }),
            inbound,
            sessions: Arc::new(DashMap::new()),
            connections: connections.clone(),
            bytes,
            rate_limit: limit,
            src,
            rule_id: 99,
            owner_id,
            port: 0,
        };
        let task = tokio::spawn(relay.run(stop_rx));
        let _ = echo.send_to(b"reply", out_local).await;
        drop(stop_tx);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("ReplyRelay must exit promptly when stop closes")
            .unwrap();
        assert_eq!(
            connections.current().await,
            0,
            "stopped ReplyRelay must never re-insert a ghost entry into ConnectionTracker.udp"
        );
    }
}
