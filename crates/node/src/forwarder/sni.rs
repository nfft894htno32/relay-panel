use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use super::gate::RuleGate;
use super::limiter::RateLimit;
use super::log_throttle::{warn_throttled, LogThrottle};
use super::proxy_protocol::{ParsedCidr, PreparedProxyProtocol};
use super::selector::TargetSelector;
use crate::reporter::{ConnectionTracker, NodeMetrics, TrafficCounter};

const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HELLO_BYTES: usize = 16 * 1024;
const LOOP_IP_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const LOOP_IP_RETRY_INTERVAL: Duration = Duration::from_secs(5);

/// node-v1.3.2 (N2): parse `SNI_FALLBACK_MAX_CONNECTIONS` (default `0` = unlimited).
///
/// CRITICAL: `0` MUST map to `None` (`.filter(|&n| n > 0)`), because
/// `RuleRuntime::gate(Some(0))` would reject 100% of connections!
pub fn sni_fallback_max_connections_from(env: Option<String>) -> Option<u32> {
    env.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&n| n > 0)
}

/// Configured per-SNI-port concurrent fallback connection cap (`None` = unlimited).
pub fn sni_fallback_max_connections() -> Option<u32> {
    static CAP: OnceLock<Option<u32>> = OnceLock::new();
    *CAP.get_or_init(|| {
        let cap =
            sni_fallback_max_connections_from(std::env::var("SNI_FALLBACK_MAX_CONNECTIONS").ok());
        match cap {
            Some(n) => tracing::info!("SNI: fallback max connections per port = {}", n),
            None => tracing::info!("SNI: fallback max connections per port = unlimited (0)"),
        }
        cap
    })
}

/// One rule's routing entry inside a shared SNI port listener.
#[derive(Clone)]
pub struct SniRouteEntry {
    pub rule_id: i64,
    /// Lowercase normalized SNI pattern (exact like `"a.example.com"` or wildcard `"*.example.com"`).
    pub sni: String,
    pub targets: Arc<[String]>,
    pub selector: Arc<TargetSelector>,
    pub rate_limit: RateLimit,
    pub gate: RuleGate,
    pub proxy_protocol: Arc<PreparedProxyProtocol>,
}

/// Extract canonicalized non-loopback literal target IPs and unique domain
/// target strings (`host:port`) across all routes on an SNI port.
///
/// ## Equivalence of excluding loopback from `loop_target_ips`
/// Let `ip = client_ip.to_canonical()` and `tip = target_addr.ip().to_canonical()`.
/// In `is_loop_source`, Step 1 runs `if bypass_loopback && ip.is_loopback() { return true; }`
/// before Step 4 (`(!tip.is_loopback() || bypass_loopback) && tip == ip`):
/// - When `bypass_loopback == true`: any loopback `ip` already returned `true`
///   at Step 1; any `ip` reaching Step 4 satisfies `!ip.is_loopback()`, so it
///   can never equal a loopback `tip`.
/// - When `bypass_loopback == false`: Step 4 simplifies directly to
///   `!tip.is_loopback() && tip == ip`.
///
/// Therefore, under BOTH `bypass_loopback == true` and `bypass_loopback == false`,
/// Step 4 is 100% equivalent to `non_loopback_target_ips.contains(&ip)`.
fn collect_literals_and_domains(routes: &[SniRouteEntry]) -> (HashSet<IpAddr>, Vec<String>) {
    let mut literals = HashSet::new();
    let mut seen_domains = HashSet::new();
    let mut domains = Vec::new();
    for route in routes {
        for target in route.targets.iter() {
            if let Ok(sa) = target.parse::<SocketAddr>() {
                let tip = sa.ip().to_canonical();
                if !tip.is_loopback() {
                    literals.insert(tip);
                }
            } else if seen_domains.insert(target.clone()) {
                domains.push(target.clone());
            }
        }
    }
    (literals, domains)
}

/// Shared routing table for a single TCP port (e.g. `:443`).
/// Updated atomically in-place when rules are added/removed/restarted on that port
/// so the underlying `TcpListener` never needs to unbind/rebind while at least
/// one SNI rule remains on the port.
///
/// node-v1.3.2 (N3 & N4):
/// - `routes`, `fallback_addr`, and pre-parsed `loop_bypass_ips` are `Arc`-shared
///   so per-connection snapshotting is 3 atomic refcount increments with zero
///   heap allocations or CIDR parsing.
/// - `loop_target_ips` precomputes canonical non-loopback target IPs (literal +
///   background-refreshed DNS) gated by `loop_ips_ready` and monotonic `table_gen`.
pub struct SniRouteTable {
    pub routes: Arc<[SniRouteEntry]>,
    pub fallback_addr: Arc<str>,
    pub loop_bypass_ips: Arc<[ParsedCidr]>,
    pub bypass_loopback: bool,
    pub loop_target_ips: Arc<RwLock<Arc<HashSet<IpAddr>>>>,
    pub loop_ips_ready: Arc<AtomicBool>,
    pub table_gen: Arc<AtomicU64>,
    pub refresh_notify: Arc<Notify>,
}

impl SniRouteTable {
    pub fn new(
        routes: Vec<SniRouteEntry>,
        fallback_addr: String,
        loop_bypass_ips: Vec<String>,
    ) -> Self {
        let (literals, domains) = collect_literals_and_domains(&routes);
        let ready = domains.is_empty();
        let notify = Arc::new(Notify::new());
        if !ready {
            notify.notify_one();
        }
        Self {
            routes: Arc::from(routes),
            fallback_addr: Arc::from(fallback_addr),
            loop_bypass_ips: ParsedCidr::parse_list(&loop_bypass_ips),
            bypass_loopback: true,
            loop_target_ips: Arc::new(RwLock::new(Arc::new(literals))),
            loop_ips_ready: Arc::new(AtomicBool::new(ready)),
            table_gen: Arc::new(AtomicU64::new(1)),
            refresh_notify: notify,
        }
    }

    /// Hot-replace routes, fallback address, and bypass CIDRs in-place while
    /// maintaining `loop_target_ips`, `loop_ips_ready`, `table_gen`, and waking
    /// the background DNS refresher when domain targets are present.
    pub fn update(
        &mut self,
        routes: Vec<SniRouteEntry>,
        fallback_addr: String,
        loop_bypass_ips: Vec<String>,
    ) {
        let (literals, domains) = collect_literals_and_domains(&routes);
        self.routes = Arc::from(routes);
        self.fallback_addr = Arc::from(fallback_addr);
        self.loop_bypass_ips = ParsedCidr::parse_list(&loop_bypass_ips);
        self.table_gen.fetch_add(1, Ordering::AcqRel);
        *self.loop_target_ips.write().unwrap() = Arc::new(literals);
        if domains.is_empty() {
            self.loop_ips_ready.store(true, Ordering::Release);
        } else {
            self.loop_ips_ready.store(false, Ordering::Release);
            self.refresh_notify.notify_one();
        }
    }
}

/// node-v1.3.2 (N4): spawn the per-SNI-port background DNS refresher that keeps
/// `SniRouteTable::loop_target_ips` precomputed. Aborted by `ForwarderManager`
/// whenever the SNI port listener stops.
pub fn spawn_loop_ip_refresher(table: Arc<RwLock<SniRouteTable>>) -> JoinHandle<()> {
    spawn_loop_ip_refresher_with(
        table,
        LOOP_IP_REFRESH_INTERVAL,
        LOOP_IP_RETRY_INTERVAL,
        |domain| async move { super::outbound::resolve_cached(&domain).await },
    )
}

/// Testable background refresher with injectable resolver and intervals.
pub fn spawn_loop_ip_refresher_with<R, Fut>(
    table: Arc<RwLock<SniRouteTable>>,
    ok_interval: Duration,
    retry_interval: Duration,
    mut resolver: R,
) -> JoinHandle<()>
where
    R: FnMut(String) -> Fut + Send + 'static,
    Fut: Future<Output = std::io::Result<Vec<SocketAddr>>> + Send,
{
    tokio::spawn(async move {
        let mut last_good: HashMap<String, Vec<IpAddr>> = HashMap::new();
        loop {
            let (gen_snapshot, mut merged_ips, domains, notify) = {
                let guard = table.read().unwrap();
                let g = guard.table_gen.load(Ordering::Acquire);
                let (literals, domain_list) = collect_literals_and_domains(&guard.routes);
                (g, literals, domain_list, guard.refresh_notify.clone())
            };

            let active_domains: HashSet<&str> = domains.iter().map(String::as_str).collect();
            last_good.retain(|k, _| active_domains.contains(k.as_str()));

            if domains.is_empty() {
                let unchanged = {
                    let guard = table.read().unwrap();
                    if guard.table_gen.load(Ordering::Acquire) == gen_snapshot {
                        *guard.loop_target_ips.write().unwrap() = Arc::new(merged_ips);
                        guard.loop_ips_ready.store(true, Ordering::Release);
                        true
                    } else {
                        false
                    }
                };
                if !unchanged {
                    continue;
                }
                notify.notified().await;
                continue;
            }

            let mut aborted_by_gen_change = false;
            let mut has_unresolved_domain = false;
            for domain in &domains {
                if table.read().unwrap().table_gen.load(Ordering::Acquire) != gen_snapshot {
                    aborted_by_gen_change = true;
                    break;
                }
                match resolver(domain.clone()).await {
                    Ok(addrs) if !addrs.is_empty() => {
                        let ips: Vec<IpAddr> = addrs
                            .into_iter()
                            .map(|sa| sa.ip().to_canonical())
                            .filter(|ip| !ip.is_loopback())
                            .collect();
                        for &ip in &ips {
                            merged_ips.insert(ip);
                        }
                        last_good.insert(domain.clone(), ips);
                    }
                    _ => {
                        if let Some(prev) = last_good.get(domain) {
                            for &ip in prev {
                                merged_ips.insert(ip);
                            }
                        } else {
                            // Never successfully resolved yet: keep `loop_ips_ready = false`
                            // so `is_loop_source` falls back to `resolve_cached` (5s negative
                            // cache) and retries every 5s instead of leaving a 30s blind spot.
                            has_unresolved_domain = true;
                        }
                    }
                }
            }

            if aborted_by_gen_change {
                continue;
            }

            // Commit under `table.read()` (mutually exclusive with `update()`'s
            // `table.write()`) so `table_gen` cannot change mid-commit.
            let committed = {
                let guard = table.read().unwrap();
                if guard.table_gen.load(Ordering::Acquire) != gen_snapshot {
                    false
                } else {
                    *guard.loop_target_ips.write().unwrap() = Arc::new(merged_ips);
                    guard
                        .loop_ips_ready
                        .store(!has_unresolved_domain, Ordering::Release);
                    true
                }
            };

            if !committed {
                continue;
            }

            let wait = if has_unresolved_domain {
                retry_interval
            } else {
                ok_interval
            };
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = notify.notified() => {}
            }
        }
    })
}

/// Match an extracted lowercase SNI hostname against `routes`.
/// Priority:
/// 1. Exact match (`route.sni == host`)
/// 2. Wildcard match (`route.sni == "*.suffix"`), single-label subdomain only
///    (e.g. `*.example.com` matches `a.example.com` but NOT `example.com` and
///    NOT `a.b.example.com`). Longest suffix wins if multiple wildcards match.
pub fn match_sni_route<'a>(routes: &'a [SniRouteEntry], host: &str) -> Option<&'a SniRouteEntry> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }

    for r in routes {
        if !r.sni.starts_with("*.") && r.sni.eq_ignore_ascii_case(&host) {
            return Some(r);
        }
    }

    let mut best: Option<&'a SniRouteEntry> = None;
    let mut best_suffix_len = 0usize;
    for r in routes {
        if let Some(suffix) = r.sni.strip_prefix("*.") {
            let suffix_lower = suffix.to_ascii_lowercase();
            if host.len() > suffix_lower.len() + 1
                && host.ends_with(&suffix_lower)
                && host.as_bytes()[host.len() - suffix_lower.len() - 1] == b'.'
            {
                let prefix = &host[..host.len() - suffix_lower.len() - 1];
                if !prefix.is_empty()
                    && !prefix.contains('.')
                    && suffix_lower.len() > best_suffix_len
                {
                    best = Some(r);
                    best_suffix_len = suffix_lower.len();
                }
            }
        }
    }
    best
}

/// Parse a TLS ClientHello message from one or more consecutive TLS Handshake
/// records (`0x16`) in `buf` and extract the SNI `host_name` extension (`0x0000`),
/// if present.
///
/// Returns:
/// - `Ok(Some(Some(sni)))` if a complete ClientHello was parsed and had an SNI hostname
/// - `Ok(Some(None))` if a complete ClientHello was parsed and had no SNI extension
/// - `Ok(None)` if `buf` is a prefix of valid TLS Handshake record(s) that need more bytes
/// - `Err(())` if `buf` is definitely not a TLS ClientHello (e.g. plain HTTP, SSH, or corrupt)
pub fn parse_tls_client_hello_sni(buf: &[u8]) -> Result<Option<Option<String>>, ()> {
    if buf.is_empty() {
        return Ok(None);
    }
    // First byte must be ContentType: Handshake (0x16)
    if buf[0] != 0x16 {
        return Err(());
    }
    if buf.len() < 5 {
        return Ok(None);
    }
    if buf[1] != 0x03 {
        return Err(());
    }
    let first_record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if first_record_len == 0 || first_record_len > MAX_HELLO_BYTES {
        return Err(());
    }

    // Fast path: single TLS record containing the entire ClientHello handshake message.
    let reassembled: Vec<u8>;
    let body: &[u8] = if first_record_len >= 4 && buf.len() >= 9 {
        if buf[5] != 0x01 {
            return Err(());
        }
        let hello_len = ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
        if hello_len > MAX_HELLO_BYTES {
            return Err(());
        }
        if first_record_len >= 4 + hello_len {
            if buf.len() < 5 + 4 + hello_len {
                return Ok(None);
            }
            &buf[9..9 + hello_len]
        } else {
            reassembled = reassemble_handshake_records(buf)?;
            let Some(b) = extract_hello_body(&reassembled)? else {
                return Ok(None);
            };
            b
        }
    } else {
        reassembled = reassemble_handshake_records(buf)?;
        let Some(b) = extract_hello_body(&reassembled)? else {
            return Ok(None);
        };
        b
    };

    if body.len() < 34 {
        return Err(());
    }
    let mut pos = 34;

    if pos >= body.len() {
        return Err(());
    }
    let session_id_len = body[pos] as usize;
    pos += 1;
    if pos + session_id_len > body.len() {
        return Err(());
    }
    pos += session_id_len;

    if pos + 2 > body.len() {
        return Err(());
    }
    let cipher_suites_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + cipher_suites_len > body.len() {
        return Err(());
    }
    pos += cipher_suites_len;

    if pos >= body.len() {
        return Err(());
    }
    let compression_len = body[pos] as usize;
    pos += 1;
    if pos + compression_len > body.len() {
        return Err(());
    }
    pos += compression_len;

    if pos == body.len() {
        return Ok(Some(None));
    }
    if pos + 2 > body.len() {
        return Err(());
    }
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len > body.len() {
        return Err(());
    }
    let exts_end = pos + exts_len;

    while pos + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > exts_end {
            return Err(());
        }
        let ext_data = &body[pos..pos + ext_len];
        pos += ext_len;

        if ext_type == 0x0000 {
            if ext_data.len() < 2 {
                return Err(());
            }
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            if 2 + list_len > ext_data.len() {
                return Err(());
            }
            let mut lpos = 2;
            let lend = 2 + list_len;
            while lpos + 3 <= lend {
                let name_type = ext_data[lpos];
                let name_len =
                    u16::from_be_bytes([ext_data[lpos + 1], ext_data[lpos + 2]]) as usize;
                lpos += 3;
                if lpos + name_len > lend {
                    return Err(());
                }
                if name_type == 0x00 {
                    let raw_name = &ext_data[lpos..lpos + name_len];
                    if let Ok(s) = std::str::from_utf8(raw_name) {
                        let clean = s.trim().trim_end_matches('.').to_ascii_lowercase();
                        if !clean.is_empty() {
                            return Ok(Some(Some(clean)));
                        }
                    }
                }
                lpos += name_len;
            }
            return Ok(Some(None));
        }
    }

    Ok(Some(None))
}

fn reassemble_handshake_records(buf: &[u8]) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut needed: Option<usize> = None;

    while offset < buf.len() {
        if buf[offset] != 0x16 {
            return Err(());
        }
        if offset + 5 > buf.len() {
            break;
        }
        if buf[offset + 1] != 0x03 {
            return Err(());
        }
        let rec_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
        if rec_len == 0 || rec_len > MAX_HELLO_BYTES {
            return Err(());
        }
        let payload_start = offset + 5;
        let avail = buf.len().saturating_sub(payload_start).min(rec_len);
        if out.len() + avail > 4 + MAX_HELLO_BYTES {
            return Err(());
        }
        out.extend_from_slice(&buf[payload_start..payload_start + avail]);

        if needed.is_none() && out.len() >= 4 {
            if out[0] != 0x01 {
                return Err(());
            }
            let hello_len =
                ((out[1] as usize) << 16) | ((out[2] as usize) << 8) | (out[3] as usize);
            if hello_len > MAX_HELLO_BYTES {
                return Err(());
            }
            needed = Some(4 + hello_len);
        }
        if let Some(target_len) = needed {
            if out.len() >= target_len {
                break;
            }
        }
        if avail < rec_len {
            break;
        }
        offset = payload_start + rec_len;
    }

    Ok(out)
}

fn extract_hello_body(hs: &[u8]) -> Result<Option<&[u8]>, ()> {
    if hs.len() < 4 {
        return Ok(None);
    }
    if hs[0] != 0x01 {
        return Err(());
    }
    let hello_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hello_len > MAX_HELLO_BYTES {
        return Err(());
    }
    if hs.len() < 4 + hello_len {
        return Ok(None);
    }
    Ok(Some(&hs[4..4 + hello_len]))
}

async fn read_initial_client_hello(stream: &mut TcpStream) -> (Option<String>, Vec<u8>) {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    const MAX_READ_BUF_BYTES: usize = MAX_HELLO_BYTES + 512;

    let read_loop = async {
        loop {
            if buf.len() >= MAX_READ_BUF_BYTES {
                return None;
            }
            match stream.read(&mut chunk).await {
                Ok(0) => return None,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    match parse_tls_client_hello_sni(&buf) {
                        Ok(Some(sni)) => return sni,
                        Ok(None) => continue,
                        Err(()) => return None,
                    }
                }
                Err(_) => return None,
            }
        }
    };

    let sni = tokio::time::timeout(HELLO_TIMEOUT, read_loop)
        .await
        .unwrap_or(None);
    (sni, buf)
}

/// Check if `client_ip` is an anti-loop source that must bypass SNI routing
/// and go directly to `fallback_addr` (`127.0.0.1:10443`):
/// 1. Loopback (`127.0.0.1`, `::1`) when `bypass_loopback` is true
/// 2. Any of this node's own public IPs (`NodeMetrics::own_public_ips()`)
/// 3. Any pre-parsed IP or CIDR in `loop_bypass_ips`
/// 4. Any target IP of any rule on this shared port (`precomputed_target_ips`
///    O(1) lookup when `loop_ips_ready` is true, or `resolve_cached` fallback
///    when a domain target has not completed its initial background resolution)
pub async fn is_loop_source(
    client_ip: IpAddr,
    metrics: &NodeMetrics,
    routes: &[SniRouteEntry],
    loop_bypass_ips: &[ParsedCidr],
    bypass_loopback: bool,
    precomputed_target_ips: Option<&HashSet<IpAddr>>,
) -> bool {
    let ip = client_ip.to_canonical();
    if bypass_loopback && ip.is_loopback() {
        return true;
    }

    if metrics.own_public_ips().contains(&ip) {
        return true;
    }

    if loop_bypass_ips.iter().any(|cidr| cidr.matches(ip)) {
        return true;
    }

    if let Some(target_ips) = precomputed_target_ips {
        return target_ips.contains(&ip);
    }

    // Cold-start / DNS-not-ready fallback path: hits N5's singleflight + 5s
    // negative cache so unreachable domains return O(1) without self-amplifying.
    for route in routes {
        for target in route.targets.iter() {
            if let Ok(sock_addr) = target.parse::<SocketAddr>() {
                let tip = sock_addr.ip().to_canonical();
                if (!tip.is_loopback() || bypass_loopback) && tip == ip {
                    return true;
                }
            } else if let Ok(resolved) = super::outbound::resolve_cached(target).await {
                for addr in resolved {
                    let tip = addr.ip().to_canonical();
                    if (!tip.is_loopback() || bypass_loopback) && tip == ip {
                        return true;
                    }
                }
            }
        }
    }

    false
}

#[allow(clippy::too_many_arguments)]
pub async fn serve_sni_tcp_listener(
    listener: TcpListener,
    table: Arc<RwLock<SniRouteTable>>,
    counter: Arc<TrafficCounter>,
    connections: Arc<ConnectionTracker>,
    metrics: Arc<NodeMetrics>,
    source_ipv4: Option<Ipv4Addr>,
    fallback_gate: RuleGate,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listen_addr = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    tracing::info!("SNI shared TCP listening on {}", listen_addr);

    loop {
        match listener.accept().await {
            Ok((inbound, client_addr)) => {
                if let Err(e) = inbound.set_nodelay(true) {
                    tracing::debug!(
                        "SNI TCP accept {}: set_nodelay(true) failed: {}",
                        client_addr,
                        e
                    );
                }
                super::outbound::apply_keepalive(&inbound, "SNI TCP accept");

                let table = table.clone();
                let counter = counter.clone();
                let connections = connections.clone();
                let metrics = metrics.clone();
                let fallback_gate = fallback_gate.clone();

                tokio::spawn(async move {
                    let _guard = connections.tcp_handle();
                    if let Err(e) = handle_sni_connection(
                        inbound,
                        client_addr,
                        table,
                        counter,
                        metrics,
                        source_ipv4,
                        fallback_gate,
                    )
                    .await
                    {
                        tracing::debug!("SNI TCP connection error ({}): {}", client_addr, e);
                    }
                });
            }
            Err(e) if super::tcp::is_transient_accept_error(&e) => {
                // node-v1.3.2 (N7): throttle transient accept warnings to 10s.
                static ACCEPT_ERR_LOG: LogThrottle = LogThrottle::new();
                warn_throttled!(
                    &ACCEPT_ERR_LOG,
                    10,
                    "SNI TCP listener on {}: transient accept error: {}; retrying in 100ms",
                    listen_addr,
                    e
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => {
                return Err(Box::new(e) as Box<dyn std::error::Error + Send + Sync>);
            }
        }
    }
}

/// node-v1.3.2 (N2): admit a fallback connection against the SNI port's
/// `fallback_gate` and drive `forward_to_fallback` under `fallback_gate.cancelled()`.
async fn forward_via_fallback_gate(
    inbound: TcpStream,
    initial_bytes: &[u8],
    fallback_addr: &str,
    source_ipv4: Option<Ipv4Addr>,
    fallback_gate: &mut RuleGate,
    listen_port: u16,
    client_addr: SocketAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let Some(_fb_guard) = fallback_gate.admit() else {
        // node-v1.3.2 (N7): throttle fallback connection-cap warnings to 60s.
        static FALLBACK_CAP_LOG: LogThrottle = LogThrottle::new();
        warn_throttled!(
            &FALLBACK_CAP_LOG,
            60,
            "SNI fallback (port {}): at connection cap ({} live / {} max), rejecting {}",
            listen_port,
            fallback_gate.live(),
            fallback_gate.max_connections.unwrap_or(0),
            client_addr
        );
        return Ok(());
    };

    tokio::select! {
        _ = fallback_gate.cancelled() => {
            tracing::debug!(
                "SNI fallback (port {}): dropping fallback connection from {} (port stopped)",
                listen_port,
                client_addr
            );
            Ok(())
        }
        r = super::tcp::forward_to_fallback(inbound, initial_bytes, fallback_addr, source_ipv4) => r,
    }
}

async fn handle_sni_connection(
    mut inbound: TcpStream,
    client_addr: SocketAddr,
    table: Arc<RwLock<SniRouteTable>>,
    counter: Arc<TrafficCounter>,
    metrics: Arc<NodeMetrics>,
    source_ipv4: Option<Ipv4Addr>,
    mut fallback_gate: RuleGate,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let local_addr = inbound.local_addr()?;
    let (routes_snapshot, fallback_addr, loop_bypass_ips, bypass_loopback, precomputed_loop_ips) = {
        let guard = table.read().unwrap();
        let ready = guard.loop_ips_ready.load(Ordering::Acquire);
        let precomputed = if ready {
            Some(guard.loop_target_ips.read().unwrap().clone())
        } else {
            None
        };
        (
            guard.routes.clone(),
            guard.fallback_addr.clone(),
            guard.loop_bypass_ips.clone(),
            guard.bypass_loopback,
            precomputed,
        )
    };

    // 1. Anti-loop gate
    if is_loop_source(
        client_addr.ip(),
        &metrics,
        &routes_snapshot,
        &loop_bypass_ips,
        bypass_loopback,
        precomputed_loop_ips.as_deref(),
    )
    .await
    {
        // node-v1.3.2 (N3): drop route-table snapshot references before entering
        // long-lived forwarding so hot-swapped old tables can be freed immediately.
        drop(routes_snapshot);
        drop(precomputed_loop_ips);
        drop(loop_bypass_ips);
        tracing::debug!(
            "SNI anti-loop triggered for client {} -> forwarding directly to fallback {}",
            client_addr,
            fallback_addr
        );
        return forward_via_fallback_gate(
            inbound,
            &[],
            &fallback_addr,
            source_ipv4,
            &mut fallback_gate,
            local_addr.port(),
            client_addr,
        )
        .await;
    }

    // 2. Peek/read initial bytes to extract TLS ClientHello SNI.
    let (sni_opt, initial_bytes) = read_initial_client_hello(&mut inbound).await;
    if initial_bytes.is_empty() {
        return Ok(());
    }

    // 3. Match SNI against active routes on this port, then immediately release
    //    the table snapshot before entering either fallback or rule forwarding!
    let matched = sni_opt
        .as_deref()
        .and_then(|host| match_sni_route(&routes_snapshot, host).cloned());
    drop(routes_snapshot);
    drop(precomputed_loop_ips);
    drop(loop_bypass_ips);

    let Some(mut route) = matched else {
        tracing::debug!(
            "SNI unmatched ({:?}) from {} -> forwarding to fallback {}",
            sni_opt,
            client_addr,
            fallback_addr
        );
        return forward_via_fallback_gate(
            inbound,
            &initial_bytes,
            &fallback_addr,
            source_ipv4,
            &mut fallback_gate,
            local_addr.port(),
            client_addr,
        )
        .await;
    };

    // 4. Matched a rule! Enforce its per-rule connection cap and cancellation token.
    let Some(_conn_guard) = route.gate.admit() else {
        if route.gate.should_warn_cap() {
            tracing::warn!(
                "SNI TCP rule {} ({}): at connection cap ({} live / {} max), rejecting {}",
                route.rule_id,
                route.sni,
                route.gate.live(),
                route.gate.max_connections.unwrap_or(0),
                client_addr
            );
        }
        return Ok(());
    };

    let targets = route.targets.clone();
    let selector = route.selector.clone();
    let rate_limit = route.rate_limit.clone();
    let rule_id = route.rule_id;
    let proxy_protocol = route.proxy_protocol.clone();

    tokio::select! {
        _ = route.gate.cancelled() => {
            tracing::debug!(
                "SNI TCP rule {}: dropping connection from {} (rule restarted)",
                rule_id,
                client_addr
            );
            Ok(())
        }
        r = super::tcp::forward_to_rule_targets(
            inbound,
            client_addr,
            client_addr,
            local_addr,
            &initial_bytes,
            &targets,
            &selector,
            rate_limit,
            &counter,
            rule_id,
            source_ipv4,
            &proxy_protocol,
        ) => r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use relay_shared::protocol::LoadBalanceStrategy;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    pub fn build_client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(host) = sni {
            let host_bytes = host.as_bytes();
            let list_len = (3 + host_bytes.len()) as u16;
            let ext_len = 2 + list_len;
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            exts.push(0x00);
            exts.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
            exts.extend_from_slice(host_bytes);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x11; 32]);
        body.push(0x00);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(0x01);
        body.push(0x00);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut handshake = Vec::new();
        handshake.push(0x01);
        let blen = body.len();
        handshake.push(((blen >> 16) & 0xff) as u8);
        handshake.push(((blen >> 8) & 0xff) as u8);
        handshake.push((blen & 0xff) as u8);
        handshake.extend_from_slice(&body);

        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    fn dummy_route(rule_id: i64, sni: &str, targets: Vec<String>) -> SniRouteEntry {
        let rt = super::super::gate::RuleRuntime::new();
        let gate = rt.gate(None);
        std::mem::forget(rt);
        SniRouteEntry {
            rule_id,
            sni: sni.to_ascii_lowercase(),
            targets: Arc::from(targets),
            selector: Arc::new(TargetSelector::new(LoadBalanceStrategy::First, 1)),
            rate_limit: RateLimit::unlimited(),
            gate,
            proxy_protocol: Arc::new(PreparedProxyProtocol::default()),
        }
    }

    #[test]
    fn parses_tls_client_hello_sni_correctly() {
        let pkt = build_client_hello(Some("Sub.Example.COM"));
        assert_eq!(
            parse_tls_client_hello_sni(&pkt),
            Ok(Some(Some("sub.example.com".to_string())))
        );

        assert_eq!(parse_tls_client_hello_sni(&pkt[..10]), Ok(None));

        // Fragmented ClientHello across two TLS 0x16 Handshake records
        let hs = &pkt[5..];
        let split_at = 20;
        let (part1, part2) = hs.split_at(split_at);
        let mut multi_rec = Vec::new();
        multi_rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        multi_rec.extend_from_slice(&(part1.len() as u16).to_be_bytes());
        multi_rec.extend_from_slice(part1);
        // Only first record present so far -> needs more bytes
        assert_eq!(parse_tls_client_hello_sni(&multi_rec), Ok(None));
        // Append second record -> completes ClientHello
        multi_rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        multi_rec.extend_from_slice(&(part2.len() as u16).to_be_bytes());
        multi_rec.extend_from_slice(part2);
        assert_eq!(
            parse_tls_client_hello_sni(&multi_rec),
            Ok(Some(Some("sub.example.com".to_string())))
        );

        let no_sni = build_client_hello(None);
        assert_eq!(parse_tls_client_hello_sni(&no_sni), Ok(Some(None)));

        assert_eq!(parse_tls_client_hello_sni(b"GET / HTTP/1.1\r\n"), Err(()));
    }

    #[test]
    fn matches_exact_and_wildcard_sni_with_priority() {
        let routes = vec![
            dummy_route(1, "*.example.com", vec![]),
            dummy_route(2, "api.example.com", vec![]),
            dummy_route(3, "*.sub.example.com", vec![]),
        ];

        assert_eq!(
            match_sni_route(&routes, "api.example.com").map(|r| r.rule_id),
            Some(2)
        );
        assert_eq!(
            match_sni_route(&routes, "web.example.com").map(|r| r.rule_id),
            Some(1)
        );
        assert_eq!(
            match_sni_route(&routes, "dev.sub.example.com").map(|r| r.rule_id),
            Some(3)
        );
        assert!(match_sni_route(&routes, "example.com").is_none());
        assert!(match_sni_route(&routes, "a.b.example.com").is_none());
    }

    #[tokio::test]
    async fn anti_loop_detects_loopback_target_ip_and_bypass_cidr() {
        let metrics = NodeMetrics::new("auto");
        metrics.set_public_ipv4(Some("198.51.100.200".into())).await;
        let routes = vec![dummy_route(
            1,
            "a.example.com",
            vec!["203.0.113.50:443".into()],
        )];
        let table = SniRouteTable::new(
            routes,
            "127.0.0.1:10443".into(),
            vec!["198.51.100.0/24".to_string()],
        );
        assert!(
            table.loop_ips_ready.load(Ordering::Acquire),
            "pure literal IP table must mark loop_ips_ready = true immediately"
        );
        let precomputed = table.loop_target_ips.read().unwrap().clone();

        assert!(
            is_loop_source(
                "127.0.0.1".parse().unwrap(),
                &metrics,
                &table.routes,
                &table.loop_bypass_ips,
                true,
                Some(&precomputed),
            )
            .await
        );
        assert!(
            is_loop_source(
                "203.0.113.50".parse().unwrap(),
                &metrics,
                &table.routes,
                &table.loop_bypass_ips,
                false,
                Some(&precomputed),
            )
            .await
        );
        // Canonicalized IPv4-mapped IPv6 matches the IPv4 target in O(1) set!
        assert!(
            is_loop_source(
                "::ffff:203.0.113.50".parse().unwrap(),
                &metrics,
                &table.routes,
                &table.loop_bypass_ips,
                false,
                Some(&precomputed),
            )
            .await
        );
        assert!(
            is_loop_source(
                "198.51.100.99".parse().unwrap(),
                &metrics,
                &table.routes,
                &table.loop_bypass_ips,
                false,
                Some(&precomputed),
            )
            .await
        );
        assert!(
            is_loop_source(
                "198.51.100.200".parse().unwrap(),
                &metrics,
                &table.routes,
                &[],
                false,
                Some(&precomputed),
            )
            .await,
            "cached own_public_ips must trigger anti-loop synchronously"
        );
        assert!(
            !is_loop_source(
                "8.8.8.8".parse().unwrap(),
                &metrics,
                &table.routes,
                &table.loop_bypass_ips,
                true,
                Some(&precomputed),
            )
            .await
        );
    }

    #[tokio::test]
    async fn end_to_end_sni_multiplexing_and_fallback() {
        // Spawn 3 mock backends: Target A, Target B, and Fallback (10443)
        async fn spawn_tag_server(tag: &'static [u8]) -> SocketAddr {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = l.accept().await {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(tag).await;
                    let _ = s.shutdown().await;
                }
            });
            addr
        }

        let target_a = spawn_tag_server(b"TARGET_A").await;
        let target_b = spawn_tag_server(b"TARGET_B").await;
        let fallback = spawn_tag_server(b"FALLBACK_10443").await;

        let routes = vec![
            dummy_route(10, "node-a.example.com", vec![target_a.to_string()]),
            dummy_route(20, "*.wild.example.com", vec![target_b.to_string()]),
        ];
        let mut table_inner = SniRouteTable::new(routes, fallback.to_string(), Vec::new());
        table_inner.bypass_loopback = false;
        let table = Arc::new(RwLock::new(table_inner));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let counter = Arc::new(TrafficCounter::new());
        let connections = Arc::new(ConnectionTracker::new());
        let metrics = Arc::new(NodeMetrics::new("auto"));
        let fb_rt = super::super::gate::RuleRuntime::new();

        tokio::spawn(serve_sni_tcp_listener(
            listener,
            table.clone(),
            counter.clone(),
            connections,
            metrics,
            None,
            fb_rt.gate(None),
        ));
        let _fb_rt = fb_rt;

        async fn send_and_read(addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(payload).await.unwrap();
            let mut out = Vec::new();
            let _ = s.read_to_end(&mut out).await;
            out
        }

        // 1. Exact SNI match -> Target A
        let resp_a =
            send_and_read(listen_addr, &build_client_hello(Some("node-a.example.com"))).await;
        assert_eq!(resp_a, b"TARGET_A");

        // 2. Wildcard SNI match -> Target B
        let resp_b = send_and_read(
            listen_addr,
            &build_client_hello(Some("sub.wild.example.com")),
        )
        .await;
        assert_eq!(resp_b, b"TARGET_B");

        // 3. Unmatched SNI -> Fallback (10443)
        let resp_fb = send_and_read(
            listen_addr,
            &build_client_hello(Some("unknown.example.com")),
        )
        .await;
        assert_eq!(resp_fb, b"FALLBACK_10443");

        // 4. Non-TLS traffic -> Fallback (10443)
        let resp_http = send_and_read(listen_addr, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert_eq!(resp_http, b"FALLBACK_10443");

        // 5. Enable bypass_loopback (production default): loopback connection bypasses SNI and goes straight to Fallback
        table.write().unwrap().bypass_loopback = true;
        let resp_loop =
            send_and_read(listen_addr, &build_client_hello(Some("node-a.example.com"))).await;
        assert_eq!(resp_loop, b"FALLBACK_10443");
    }

    // ── node-v1.3.2 (N2, N3, N4): SNI lifecycle, Arc drop, and precomputed anti-loop tests ──

    #[test]
    fn sni_fallback_max_connections_parser_maps_zero_to_none() {
        // CRITICAL regression guard: 0 MUST map to None, NEVER Some(0) (which rejects 100%!).
        assert_eq!(sni_fallback_max_connections_from(None), None);
        assert_eq!(sni_fallback_max_connections_from(Some(String::new())), None);
        assert_eq!(sni_fallback_max_connections_from(Some("0".into())), None);
        assert_eq!(sni_fallback_max_connections_from(Some(" 0 ".into())), None);
        assert_eq!(sni_fallback_max_connections_from(Some("bad".into())), None);
        assert_eq!(
            sni_fallback_max_connections_from(Some("64".into())),
            Some(64)
        );
    }

    #[tokio::test]
    async fn sni_fallback_gate_enforces_cap_and_cancels_live_fallback_streams() {
        let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = fb_listener.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 256];
                    loop {
                        match s.read(&mut b).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if s.write_all(&b[..n]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });

        let mut table_inner = SniRouteTable::new(Vec::new(), fb_addr.to_string(), Vec::new());
        table_inner.bypass_loopback = false;
        let table = Arc::new(RwLock::new(table_inner));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let fb_rt = super::super::gate::RuleRuntime::new();

        tokio::spawn(serve_sni_tcp_listener(
            listener,
            table,
            Arc::new(TrafficCounter::new()),
            Arc::new(ConnectionTracker::new()),
            Arc::new(NodeMetrics::new("auto")),
            None,
            fb_rt.gate(Some(1)), // cap = 1 concurrent fallback connection!
        ));

        // 1st unmatched fallback connection fits under cap 1 and echoes.
        let mut c1 = TcpStream::connect(listen_addr).await.unwrap();
        c1.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut buf = [0u8; 64];
        let n = c1.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"GET / HTTP/1.1\r\n\r\n");

        // 2nd unmatched fallback connection exceeds cap 1 -> rejected immediately (EOF)!
        let mut c2 = TcpStream::connect(listen_addr).await.unwrap();
        c2.write_all(b"GET /2 HTTP/1.1\r\n\r\n").await.unwrap();
        let n2 = tokio::time::timeout(Duration::from_secs(2), c2.read(&mut buf))
            .await
            .expect("over-cap fallback connection must close promptly")
            .unwrap_or(0);
        assert_eq!(n2, 0, "over-cap fallback connection must not forward");

        // Cancelling `fb_rt` drops the live 1st fallback connection immediately!
        assert_eq!(fb_rt.cancel_all(), 1);
        let n_after = tokio::time::timeout(Duration::from_secs(2), c1.read(&mut buf))
            .await
            .expect("cancelled fallback connection must close promptly")
            .unwrap_or(0);
        assert_eq!(n_after, 0);
    }

    #[tokio::test]
    async fn sni_connection_drops_route_table_snapshot_before_forwarding() {
        // Hold-open echo backend so we can inspect `Arc::strong_count(&routes)`
        // while an SNI connection is actively forwarding!
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = backend.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 512];
                    loop {
                        match s.read(&mut b).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                let _ = s.write_all(b"OK").await;
                                let _ = n;
                            }
                        }
                    }
                });
            }
        });

        let routes = vec![dummy_route(
            1,
            "hold.example.com",
            vec![backend_addr.to_string()],
        )];
        let mut table_inner = SniRouteTable::new(routes, backend_addr.to_string(), Vec::new());
        table_inner.bypass_loopback = false;
        let table = Arc::new(RwLock::new(table_inner));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let fb_rt = super::super::gate::RuleRuntime::new();
        tokio::spawn(serve_sni_tcp_listener(
            listener,
            table.clone(),
            Arc::new(TrafficCounter::new()),
            Arc::new(ConnectionTracker::new()),
            Arc::new(NodeMetrics::new("auto")),
            None,
            fb_rt.gate(None),
        ));
        let _fb_rt = fb_rt;

        let mut client = TcpStream::connect(listen_addr).await.unwrap();
        client
            .write_all(&build_client_hello(Some("hold.example.com")))
            .await
            .unwrap();
        let mut ack = [0u8; 8];
        let n = client.read(&mut ack).await.unwrap();
        assert_eq!(&ack[..n], b"OK");

        // `client` is STILL OPEN and forwarding! Only `SniRouteTable` itself
        // may hold a reference to `routes` (`strong_count == 1`).
        let strong = Arc::strong_count(&table.read().unwrap().routes);
        assert_eq!(
            strong, 1,
            "active SNI connection must drop routes_snapshot before forwarding"
        );
    }

    #[tokio::test]
    async fn loopback_target_equivalence_holds_for_both_bypass_loopback_modes() {
        let metrics = NodeMetrics::new("auto");
        // Targets include both 127.0.0.1, ::1, and a public IP 203.0.113.10.
        let routes = vec![dummy_route(
            1,
            "a.example.com",
            vec![
                "127.0.0.1:8443".into(),
                "[::1]:8443".into(),
                "203.0.113.10:8443".into(),
            ],
        )];
        let table = SniRouteTable::new(routes, "127.0.0.1:10443".into(), Vec::new());
        let precomputed = table.loop_target_ips.read().unwrap().clone();

        for bypass_loopback in [true, false] {
            for candidate_str in [
                "127.0.0.1",
                "::1",
                "::ffff:127.0.0.1",
                "203.0.113.10",
                "198.51.100.5",
            ] {
                let candidate: IpAddr = candidate_str.parse().unwrap();
                // Compare precomputed fast path (`Some(&precomputed)`) vs cold
                // per-target fallback path (`None`), which executes the exact
                // legacy `(!tip.is_loopback() || bypass_loopback) && tip == ip` predicate!
                let fast = is_loop_source(
                    candidate,
                    &metrics,
                    &table.routes,
                    &table.loop_bypass_ips,
                    bypass_loopback,
                    Some(&precomputed),
                )
                .await;
                let legacy = is_loop_source(
                    candidate,
                    &metrics,
                    &table.routes,
                    &table.loop_bypass_ips,
                    bypass_loopback,
                    None,
                )
                .await;
                assert_eq!(
                    fast, legacy,
                    "mismatch for ip={} bypass_loopback={}",
                    candidate_str, bypass_loopback
                );
            }
        }
    }

    #[tokio::test]
    async fn n4_refresher_keeps_ready_false_on_initial_dns_error_then_recovers_and_handles_hot_swap(
    ) {
        let metrics = NodeMetrics::new("auto");
        let routes = vec![dummy_route(
            1,
            "app.example.com",
            vec!["backend1.example.com:443".into()],
        )];
        let table = Arc::new(RwLock::new(SniRouteTable::new(
            routes,
            "127.0.0.1:10443".into(),
            Vec::new(),
        )));
        assert!(
            !table.read().unwrap().loop_ips_ready.load(Ordering::Acquire),
            "domain target must start with loop_ips_ready = false"
        );

        // Phase 1: DNS is initially failing -> refresher MUST keep ready = false
        // and retry quickly (`retry_interval = 40ms`).
        let dns_up = Arc::new(AtomicBool::new(false));
        let dns_up_c = dns_up.clone();
        let refresher = spawn_loop_ip_refresher_with(
            table.clone(),
            Duration::from_secs(30),
            Duration::from_millis(40),
            move |domain| {
                let up = dns_up_c.load(Ordering::Acquire);
                async move {
                    if !up {
                        return Err(std::io::Error::other("initial DNS outage"));
                    }
                    match domain.as_str() {
                        "backend1.example.com:443" => Ok(vec!["203.0.113.71:443".parse().unwrap()]),
                        "backend2.example.com:443" => Ok(vec!["203.0.113.72:443".parse().unwrap()]),
                        _ => Err(std::io::Error::other("unknown domain")),
                    }
                }
            },
        );

        tokio::time::sleep(Duration::from_millis(70)).await;
        assert!(
            !table.read().unwrap().loop_ips_ready.load(Ordering::Acquire),
            "initial DNS failure on never-resolved domain MUST keep loop_ips_ready = false"
        );

        // Phase 2: DNS recovers -> within one 40ms retry tick `loop_ips_ready` flips to true!
        dns_up.store(true, Ordering::Release);
        for _ in 0..30 {
            if table.read().unwrap().loop_ips_ready.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            table.read().unwrap().loop_ips_ready.load(Ordering::Acquire),
            "refresher must mark loop_ips_ready = true as soon as DNS recovers"
        );
        {
            let set = table
                .read()
                .unwrap()
                .loop_target_ips
                .read()
                .unwrap()
                .clone();
            assert!(
                is_loop_source(
                    "203.0.113.71".parse().unwrap(),
                    &metrics,
                    &[],
                    &[],
                    false,
                    Some(&set),
                )
                .await
            );
        }

        // Phase 3: Hot-swap `SniRouteTable` with `backend2.example.com:443` ->
        // `update()` immediately resets `ready = false`, increments `table_gen`,
        // wakes refresher via `Notify` (not waiting 30s!), and populates `.72`.
        {
            let new_routes = vec![dummy_route(
                2,
                "app2.example.com",
                vec!["backend2.example.com:443".into()],
            )];
            table
                .write()
                .unwrap()
                .update(new_routes, "127.0.0.1:10443".into(), Vec::new());
        }
        for _ in 0..30 {
            if table.read().unwrap().loop_ips_ready.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(table.read().unwrap().loop_ips_ready.load(Ordering::Acquire));
        let set2 = table
            .read()
            .unwrap()
            .loop_target_ips
            .read()
            .unwrap()
            .clone();
        assert!(set2.contains(&"203.0.113.72".parse::<IpAddr>().unwrap()));
        assert!(
            !set2.contains(&"203.0.113.71".parse::<IpAddr>().unwrap()),
            "removed domain's IP must be pruned on hot-swap"
        );

        refresher.abort();
    }
}
