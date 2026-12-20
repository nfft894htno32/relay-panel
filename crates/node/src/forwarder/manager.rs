use super::gate::RuleRuntime;
use super::limiter::RateLimit;
use super::proxy_protocol::PreparedProxyProtocol;
use super::selector::TargetSelector;
use super::sni::{self, SniRouteEntry, SniRouteTable};
use super::tcp;
use super::udp;
use crate::reporter::{ConnectionTracker, NodeMetrics, TrafficCounter};
use relay_shared::protocol::{
    ListenerConfig, ListenerError, LoadBalanceStrategy, NodeConfigResponse, Protocol,
    ProxyProtocolConfig,
};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

type ListenerKey = (u16, Protocol);

#[derive(Clone, Debug, PartialEq, Eq)]
struct ListenerFingerprint {
    rule_id: i64,
    targets: Vec<String>,
    sni: Option<String>,
    sni_fallback_addr: String,
    sni_loop_bypass_ips: Vec<String>,
    load_balance_strategy: LoadBalanceStrategy,
    upload_limit_bps: Option<u64>,
    download_limit_bps: Option<u64>,
    per_ip_upload_limit_bps: Option<u64>,
    per_ip_download_limit_bps: Option<u64>,
    max_connections: Option<u32>,
    proxy_protocol: ProxyProtocolConfig,
}

impl ListenerFingerprint {
    fn from_listener(l: &ListenerConfig) -> Self {
        Self {
            rule_id: l.rule_id,
            targets: l.targets.clone(),
            sni: l.sni.clone(),
            sni_fallback_addr: l.sni_fallback_addr.clone(),
            sni_loop_bypass_ips: l.sni_loop_bypass_ips.clone(),
            load_balance_strategy: l.load_balance_strategy,
            upload_limit_bps: l.upload_limit_bps,
            download_limit_bps: l.download_limit_bps,
            per_ip_upload_limit_bps: l.per_ip_upload_limit_bps,
            per_ip_download_limit_bps: l.per_ip_download_limit_bps,
            max_connections: l.max_connections,
            proxy_protocol: l.proxy_protocol.clone(),
        }
    }
}

struct ManagedListener {
    handle: JoinHandle<()>,
    /// node-v1.3.2 (N14): graceful stop signal for multi-socket UDP supervisors
    /// so `stop()` aborts and awaits all child socket tasks deterministically.
    stop_tx: Option<tokio::sync::watch::Sender<bool>>,
    fingerprint: ListenerFingerprint,
}

impl ManagedListener {
    fn is_finished(&self) -> bool {
        self.handle.is_finished()
    }

    async fn stop(self) {
        if let Some(tx) = self.stop_tx {
            let _ = tx.send(true);
            let _ = self.handle.await;
        } else {
            let handle = self.handle;
            handle.abort();
            let _ = (&mut { handle }).await;
        }
    }
}

struct ChildAbortGuard(Vec<tokio::task::AbortHandle>);

impl Drop for ChildAbortGuard {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

struct ManagedSniListener {
    handle: JoinHandle<()>,
    /// node-v1.3.2 (N4): background DNS refresher for precomputed anti-loop target IPs.
    refresher: JoinHandle<()>,
    table: Arc<RwLock<SniRouteTable>>,
    rule_fingerprints: HashMap<i64, ListenerFingerprint>,
}

#[derive(Debug, Clone)]
pub struct ListenerInfo {
    pub port: u16,
    pub protocol: String,
    pub transport: String,
    pub targets: Vec<String>,
    pub running: bool,
}

pub struct ForwarderManager {
    listeners: HashMap<ListenerKey, ManagedListener>,
    sni_listeners: HashMap<u16, ManagedSniListener>,
    rule_runtime: HashMap<i64, RuleRuntime>,
    /// node-v1.3.2 (N2): per-SNI-port fallback connection cap & cancellation runtime.
    /// Held at top level (NOT inside `ManagedSniListener`) so `stop_accepting()`
    /// draining `sni_listeners` during graceful shutdown keeps in-flight fallback
    /// connections alive through the 5s drain window instead of force-killing them.
    sni_fallback_runtime: HashMap<u16, RuleRuntime>,
    last_config: Option<NodeConfigResponse>,
    /// node-v1.3.2 (N15): true if the most recent `apply_config` recorded any
    /// bind failure, prompting `heal_if_needed()` to retry every 10s and keep
    /// surfacing `listener_errors` to the panel even when HTTP polling gets 304
    /// or is relaxed while WebSocket is live.
    had_bind_errors: bool,
    counter: Arc<TrafficCounter>,
    connections: Arc<ConnectionTracker>,
    metrics: Arc<NodeMetrics>,
    listener_errors: Arc<Mutex<Vec<ListenerError>>>,
    listen_ipv4: String,
    listen_ipv6: String,
    source_ipv4: Option<std::net::Ipv4Addr>,
    shutting_down: bool,
}

fn is_sni_tcp(l: &ListenerConfig) -> bool {
    l.protocol == Protocol::Tcp && l.sni.as_deref().is_some_and(|s| !s.trim().is_empty())
}

impl ForwarderManager {
    pub fn new(
        counter: Arc<TrafficCounter>,
        connections: Arc<ConnectionTracker>,
        metrics: Arc<NodeMetrics>,
    ) -> Self {
        Self {
            listeners: HashMap::new(),
            sni_listeners: HashMap::new(),
            rule_runtime: HashMap::new(),
            sni_fallback_runtime: HashMap::new(),
            last_config: None,
            had_bind_errors: false,
            counter,
            connections,
            metrics,
            listener_errors: Arc::new(Mutex::new(Vec::new())),
            listen_ipv4: "0.0.0.0".into(),
            listen_ipv6: "::".into(),
            source_ipv4: None,
            shutting_down: false,
        }
    }

    pub async fn stop_accepting(&mut self) -> usize {
        self.shutting_down = true;
        let mut closed = 0;
        for (_, m) in self.listeners.drain() {
            closed += 1;
            m.stop().await;
        }
        for (_, m) in self.sni_listeners.drain() {
            closed += 1;
            let refresher = m.refresher;
            let handle = m.handle;
            refresher.abort();
            handle.abort();
            let _ = (&mut { handle }).await;
            let _ = (&mut { refresher }).await;
        }
        closed
    }

    /// node-v1.3.2: resolved outbound IPv4 source bind address (if configured),
    /// shared with `diagnose::probe_tcp` so diagnostics use the exact same
    /// egress NIC/IP as forwarded traffic.
    pub fn source_ipv4(&self) -> Option<std::net::Ipv4Addr> {
        self.source_ipv4
    }

    pub fn set_network_config(
        &mut self,
        cfg: &crate::config::NodeConfig,
    ) -> Result<(), crate::forwarder::outbound::OutboundError> {
        self.listen_ipv4 = cfg.listen_ipv4.clone();
        self.listen_ipv6 = cfg.listen_ipv6.clone();
        self.source_ipv4 = crate::forwarder::outbound::init_outbound(
            &crate::forwarder::outbound::OutboundConfig {
                bind_ipv4: cfg.outbound_bind_ipv4.clone(),
                interface: cfg.outbound_interface.clone(),
            },
        )?;
        Ok(())
    }

    pub async fn take_listener_errors(&self) -> Vec<ListenerError> {
        self.listener_errors.lock().await.drain(..).collect()
    }

    pub fn listener_info_for_rule_tcp(&self, rule_id: i64) -> Option<ListenerInfo> {
        for ((port, proto), ml) in &self.listeners {
            if ml.fingerprint.rule_id == rule_id && *proto == Protocol::Tcp {
                return Some(ListenerInfo {
                    port: *port,
                    protocol: "tcp".to_string(),
                    transport: "raw".to_string(),
                    targets: ml.fingerprint.targets.clone(),
                    running: !ml.handle.is_finished(),
                });
            }
        }
        for (port, m) in &self.sni_listeners {
            if let Some(fp) = m.rule_fingerprints.get(&rule_id) {
                return Some(ListenerInfo {
                    port: *port,
                    protocol: "tcp".to_string(),
                    transport: "sni".to_string(),
                    targets: fp.targets.clone(),
                    running: !m.handle.is_finished(),
                });
            }
        }
        None
    }

    fn rule_still_referenced(&self, rule_id: i64) -> bool {
        self.listeners
            .values()
            .any(|live| live.fingerprint.rule_id == rule_id)
            || self
                .sni_listeners
                .values()
                .any(|m| m.rule_fingerprints.contains_key(&rule_id))
    }

    pub async fn apply_config(&mut self, config: &NodeConfigResponse) {
        if self.shutting_down {
            tracing::debug!("apply_config: ignored, node is shutting down");
            return;
        }

        // ── Step 1: recover dead listeners ──
        let dead_raw: Vec<ListenerKey> = self
            .listeners
            .iter()
            .filter(|(_, m)| m.is_finished())
            .map(|(k, _)| *k)
            .collect();
        let mut dead_rule_ids: Vec<i64> = Vec::new();
        for key in &dead_raw {
            let (port, proto) = *key;
            tracing::warn!(
                "listener {:?} on port {} has exited; will restart if still desired",
                proto,
                port
            );
            if let Some(m) = self.listeners.remove(key) {
                dead_rule_ids.push(m.fingerprint.rule_id);
            }
        }

        let dead_sni: Vec<u16> = self
            .sni_listeners
            .iter()
            .filter(|(_, m)| m.handle.is_finished() || m.refresher.is_finished())
            .map(|(p, _)| *p)
            .collect();
        for port in &dead_sni {
            tracing::warn!(
                "SNI shared TCP listener on port {} has exited; will restart if still desired",
                port
            );
            if let Some(m) = self.sni_listeners.remove(port) {
                // node-v1.3.2: abort and await BOTH tasks so a dead refresher
                // never detaches `handle` holding the bound port in an
                // EADDRINUSE retry loop every 10s.
                let refresher = m.refresher;
                let handle = m.handle;
                refresher.abort();
                handle.abort();
                let _ = (&mut { handle }).await;
                let _ = (&mut { refresher }).await;
                dead_rule_ids.extend(m.rule_fingerprints.keys().copied());
            }
            if let Some(rt) = self.sni_fallback_runtime.remove(port) {
                rt.cancel_all();
            }
        }

        // ── Step 2: partition desired listeners into raw vs SNI shared TCP ──
        let mut raw_desired: Vec<&ListenerConfig> = Vec::new();
        let mut sni_by_port: HashMap<u16, Vec<&ListenerConfig>> = HashMap::new();
        for l in &config.listeners {
            if l.protocol == Protocol::TcpUdp {
                continue;
            }
            if is_sni_tcp(l) {
                sni_by_port.entry(l.port).or_default().push(l);
            } else {
                raw_desired.push(l);
            }
        }

        let active_raw_keys: HashSet<ListenerKey> =
            raw_desired.iter().map(|l| (l.port, l.protocol)).collect();
        let active_sni_ports: HashSet<u16> = sni_by_port.keys().copied().collect();
        let desired_rule_ids: HashSet<i64> = config.listeners.iter().map(|l| l.rule_id).collect();

        // ── Step 3: stop raw listeners that are removed or changed, and SNI port
        // listeners whose port is no longer an SNI shared port ──
        let mut raw_to_stop: Vec<ListenerKey> = self
            .listeners
            .keys()
            .filter(|k| !active_raw_keys.contains(k))
            .copied()
            .collect();
        for listener in &raw_desired {
            let key = (listener.port, listener.protocol);
            if let Some(m) = self.listeners.get(&key) {
                if m.fingerprint != ListenerFingerprint::from_listener(listener) {
                    raw_to_stop.push(key);
                }
            }
        }
        for key in raw_to_stop {
            if let Some(m) = self.listeners.remove(&key) {
                let (port, proto) = key;
                let stopped_rule_id = m.fingerprint.rule_id;
                m.stop().await;
                dead_rule_ids.push(stopped_rule_id);
                tracing::info!(
                    "stopped {:?} listener on port {} for reconfiguration",
                    proto,
                    port
                );
            }
        }

        let sni_ports_to_stop: Vec<u16> = self
            .sni_listeners
            .keys()
            .filter(|p| !active_sni_ports.contains(p))
            .copied()
            .collect();
        for port in sni_ports_to_stop {
            if let Some(m) = self.sni_listeners.remove(&port) {
                let refresher = m.refresher;
                let handle = m.handle;
                refresher.abort();
                handle.abort();
                let _ = (&mut { handle }).await;
                let _ = (&mut { refresher }).await;
                dead_rule_ids.extend(m.rule_fingerprints.keys().copied());
                tracing::info!(
                    "stopped SNI shared TCP listener on port {} for reconfiguration",
                    port
                );
            }
            if let Some(rt) = self.sni_fallback_runtime.remove(&port) {
                rt.cancel_all();
            }
        }

        // Also track rules removed from still-running SNI ports so their counters get pruned.
        for (port, m) in &self.sni_listeners {
            if let Some(desired_for_port) = sni_by_port.get(port) {
                let desired_port_rules: HashSet<i64> =
                    desired_for_port.iter().map(|l| l.rule_id).collect();
                for old_rid in m.rule_fingerprints.keys() {
                    if !desired_port_rules.contains(old_rid) {
                        dead_rule_ids.push(*old_rid);
                    }
                }
            }
        }

        // ── Step 4a: start new / changed raw listeners ──
        let mut had_bind_errors = false;
        let mut rule_limiters: HashMap<i64, RateLimit> = HashMap::new();
        let ip_v4 = crate::forwarder::outbound::parse_listen_ip(&self.listen_ipv4);
        let ip_v6 = crate::forwarder::outbound::parse_listen_ip(&self.listen_ipv6);

        for listener in &raw_desired {
            let key = (listener.port, listener.protocol);
            if let Some(m) = self.listeners.get(&key) {
                if m.fingerprint == ListenerFingerprint::from_listener(listener) {
                    continue;
                }
            }

            let targets = listener.targets.clone();
            let selector = Arc::new(TargetSelector::new(
                listener.load_balance_strategy,
                targets.len(),
            ));
            let rate_limit = rule_limiters
                .entry(listener.rule_id)
                .or_insert_with(|| {
                    RateLimit::with_per_ip(
                        listener.upload_limit_bps,
                        listener.download_limit_bps,
                        listener.per_ip_upload_limit_bps,
                        listener.per_ip_download_limit_bps,
                    )
                })
                .clone();
            let counter = self.counter.clone();
            let connections = self.connections.clone();
            let port = listener.port;
            let rule_id = listener.rule_id;
            let errors = self.listener_errors.clone();
            let src_ipv4 = self.source_ipv4;
            let proto_str = match listener.protocol {
                Protocol::Tcp => "tcp",
                Protocol::Udp => "udp",
                Protocol::TcpUdp => "tcpudp",
            }
            .to_string();

            let (handle, stop_tx): (JoinHandle<()>, Option<tokio::sync::watch::Sender<bool>>) =
                match listener.protocol {
                    Protocol::Tcp => {
                        use crate::forwarder::outbound::bind_tcp_listener;
                        let mut v4_listener = None;
                        let mut v6_listener = None;
                        if let Some(ip4) = ip_v4 {
                            match bind_tcp_listener(ip4, port) {
                                Ok(l) => {
                                    tracing::info!(
                                        "TCP bound {} (rule {})",
                                        SocketAddr::new(ip4, port),
                                        rule_id
                                    );
                                    v4_listener = Some(l);
                                }
                                Err(e) => {
                                    had_bind_errors = true;
                                    tracing::error!("TCP IPv4 bind {}:{} failed: {}", ip4, port, e);
                                    errors.lock().await.push(ListenerError {
                                        port,
                                        protocol: proto_str.clone(),
                                        error: format!("IPv4: {}", e),
                                    });
                                }
                            }
                        }
                        if let Some(ip6) = ip_v6 {
                            match bind_tcp_listener(ip6, port) {
                                Ok(l) => {
                                    tracing::info!(
                                        "TCP bound {} (rule {})",
                                        SocketAddr::new(ip6, port),
                                        rule_id
                                    );
                                    v6_listener = Some(l);
                                }
                                Err(e) => {
                                    had_bind_errors = true;
                                    tracing::warn!(
                                        "TCP IPv6 bind [{}]:{} failed: {} — IPv4 continues",
                                        ip6,
                                        port,
                                        e
                                    );
                                    errors.lock().await.push(ListenerError {
                                        port,
                                        protocol: proto_str.clone(),
                                        error: format!("IPv6: {}", e),
                                    });
                                }
                            }
                        }
                        if v4_listener.is_none() && v6_listener.is_none() {
                            tracing::error!(
                                "TCP rule {}: no listener bound on port {} (all families failed)",
                                rule_id,
                                port
                            );
                            continue;
                        }
                        let tgt = targets.clone();
                        let sel = selector.clone();
                        let rl = rate_limit.clone();
                        let ctr = counter.clone();
                        let cn = connections.clone();
                        let rid = rule_id;
                        let ipv4_src = src_ipv4;
                        let gate4 = self
                            .rule_runtime
                            .entry(rule_id)
                            .or_default()
                            .gate(listener.max_connections);
                        let gate6 = gate4.clone();
                        let pp =
                            Arc::new(PreparedProxyProtocol::from_config(&listener.proxy_protocol));
                        let h = tokio::spawn(async move {
                            type SrvResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;
                            let (tgt4, sel4, rl4, ctr4, cn4, pp4) = (
                                tgt.clone(),
                                sel.clone(),
                                rl.clone(),
                                ctr.clone(),
                                cn.clone(),
                                pp.clone(),
                            );
                            let v4_fut = async move {
                                if let Some(l) = v4_listener {
                                    tcp::serve_tcp_listener(
                                        l, tgt4, sel4, rl4, ctr4, cn4, rid, ipv4_src, gate4, pp4,
                                    )
                                    .await
                                } else {
                                    std::future::pending::<SrvResult>().await
                                }
                            };
                            let v6_fut = async move {
                                if let Some(l) = v6_listener {
                                    tcp::serve_tcp_listener(
                                        l, tgt, sel, rl, ctr, cn, rid, ipv4_src, gate6, pp,
                                    )
                                    .await
                                } else {
                                    std::future::pending::<SrvResult>().await
                                }
                            };
                            tokio::select! {
                                r = v4_fut => { if let Err(e) = r { tracing::error!("TCP v4 serve ended (rule {}): {}", rid, e); } }
                                r = v6_fut => { if let Err(e) = r { tracing::error!("TCP v6 serve ended (rule {}): {}", rid, e); } }
                            }
                        });
                        (h, None)
                    }
                    Protocol::Udp => {
                        // node-v1.3.2 (N14): bind `UDP_LISTENER_SOCKETS` per family
                        // (falling back cleanly to 1 non-SO_REUSEPORT socket) and
                        // supervise parallel socket tasks via `select_all`.
                        use crate::forwarder::outbound::bind_udp_sockets;
                        let sock_count = udp::udp_listener_sockets();
                        let mut all_socks: Vec<Arc<tokio::net::UdpSocket>> = Vec::new();
                        if let Some(ip4) = ip_v4 {
                            match bind_udp_sockets(ip4, port, sock_count) {
                                Ok(socks) => {
                                    tracing::info!(
                                        "UDP bound {} ({} socket(s), rule {})",
                                        SocketAddr::new(ip4, port),
                                        socks.len(),
                                        rule_id
                                    );
                                    all_socks.extend(socks);
                                }
                                Err(e) => {
                                    had_bind_errors = true;
                                    tracing::error!("UDP IPv4 bind {}:{} failed: {}", ip4, port, e);
                                    errors.lock().await.push(ListenerError {
                                        port,
                                        protocol: proto_str.clone(),
                                        error: format!("IPv4: {}", e),
                                    });
                                }
                            }
                        }
                        if let Some(ip6) = ip_v6 {
                            match bind_udp_sockets(ip6, port, sock_count) {
                                Ok(socks) => {
                                    tracing::info!(
                                        "UDP bound {} ({} socket(s), rule {})",
                                        SocketAddr::new(ip6, port),
                                        socks.len(),
                                        rule_id
                                    );
                                    all_socks.extend(socks);
                                }
                                Err(e) => {
                                    had_bind_errors = true;
                                    tracing::warn!(
                                        "UDP IPv6 bind [{}]:{} failed: {} — IPv4 continues",
                                        ip6,
                                        port,
                                        e
                                    );
                                    errors.lock().await.push(ListenerError {
                                        port,
                                        protocol: proto_str.clone(),
                                        error: format!("IPv6: {}", e),
                                    });
                                }
                            }
                        }
                        if all_socks.is_empty() {
                            tracing::error!(
                                "UDP rule {}: no listener bound on port {} (all families failed)",
                                rule_id,
                                port
                            );
                            continue;
                        }
                        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
                        let mut socket_tasks = Vec::with_capacity(all_socks.len());
                        let mut abort_handles = Vec::with_capacity(all_socks.len());
                        for sock in all_socks {
                            let tgt = targets.clone();
                            let sel = selector.clone();
                            let rl = rate_limit.clone();
                            let ctr = counter.clone();
                            let cn = connections.clone();
                            let rid = rule_id;
                            let ipv4_src = src_ipv4;
                            let task = tokio::spawn(async move {
                                udp::serve_udp_listener(sock, tgt, sel, rl, ctr, cn, rid, ipv4_src)
                                    .await
                            });
                            abort_handles.push(task.abort_handle());
                            socket_tasks.push(task);
                        }
                        let rid = rule_id;
                        let h = tokio::spawn(async move {
                            let abort_guard = ChildAbortGuard(abort_handles);
                            let mut sel = futures_util::future::select_all(socket_tasks);
                            tokio::select! {
                                (join_res, _idx, remaining) = &mut sel => {
                                    for child in remaining {
                                        child.abort();
                                        let _ = child.await;
                                    }
                                    match join_res {
                                        Ok(Err(e)) => {
                                            tracing::error!("UDP serve ended (rule {}): {}", rid, e);
                                        }
                                        Err(e) if !e.is_cancelled() => {
                                            tracing::error!("UDP serve task panicked (rule {}): {}", rid, e);
                                        }
                                        _ => {}
                                    }
                                }
                                _ = stop_rx.changed() => {
                                    for abort_h in &abort_guard.0 {
                                        abort_h.abort();
                                    }
                                    let mut pending = Some(sel);
                                    while let Some(cur) = pending.take() {
                                        let (_res, _idx, rest) = cur.await;
                                        if !rest.is_empty() {
                                            pending = Some(futures_util::future::select_all(rest));
                                        }
                                    }
                                }
                            }
                        });
                        (h, Some(stop_tx))
                    }
                    Protocol::TcpUdp => continue,
                };

            self.listeners.insert(
                key,
                ManagedListener {
                    handle,
                    stop_tx,
                    fingerprint: ListenerFingerprint::from_listener(listener),
                },
            );
        }

        // ── Step 4b: start or hot-update shared SNI TCP listeners ──
        for (port, sni_configs) in sni_by_port {
            let mut new_fps: HashMap<i64, ListenerFingerprint> = HashMap::new();
            for lc in &sni_configs {
                new_fps.insert(lc.rule_id, ListenerFingerprint::from_listener(lc));
            }

            // If already running on this port and every rule's fingerprint matches, keep as-is.
            if let Some(existing) = self.sni_listeners.get(&port) {
                if existing.rule_fingerprints == new_fps {
                    continue;
                }
            }

            // Build the new SniRouteTable, reusing existing routes for rules whose fingerprint
            // did not change so their round-robin cursor and rate-limiter buckets stay intact.
            let prev_routes: HashMap<i64, SniRouteEntry> = self
                .sni_listeners
                .get(&port)
                .map(|m| {
                    let guard = m.table.read().unwrap();
                    guard
                        .routes
                        .iter()
                        .filter(|r| m.rule_fingerprints.get(&r.rule_id) == new_fps.get(&r.rule_id))
                        .map(|r| (r.rule_id, r.clone()))
                        .collect()
                })
                .unwrap_or_default();

            let fallback_addr = sni_configs
                .first()
                .map(|l| l.sni_fallback_addr.clone())
                .unwrap_or_else(relay_shared::models::default_sni_fallback_addr);
            let loop_bypass_ips = sni_configs
                .first()
                .map(|l| l.sni_loop_bypass_ips.clone())
                .unwrap_or_default();

            let mut routes: Vec<SniRouteEntry> = Vec::with_capacity(sni_configs.len());
            for lc in &sni_configs {
                if let Some(reused) = prev_routes.get(&lc.rule_id) {
                    routes.push(reused.clone());
                    continue;
                }
                let sni_domain = lc.sni.as_deref().unwrap_or("").trim().to_ascii_lowercase();
                let targets = lc.targets.clone();
                let selector =
                    Arc::new(TargetSelector::new(lc.load_balance_strategy, targets.len()));
                let rate_limit = rule_limiters
                    .entry(lc.rule_id)
                    .or_insert_with(|| {
                        RateLimit::with_per_ip(
                            lc.upload_limit_bps,
                            lc.download_limit_bps,
                            lc.per_ip_upload_limit_bps,
                            lc.per_ip_download_limit_bps,
                        )
                    })
                    .clone();
                let gate = self
                    .rule_runtime
                    .entry(lc.rule_id)
                    .or_default()
                    .gate(lc.max_connections);
                let proxy_protocol =
                    Arc::new(PreparedProxyProtocol::from_config(&lc.proxy_protocol));
                routes.push(SniRouteEntry {
                    rule_id: lc.rule_id,
                    sni: sni_domain,
                    targets: Arc::from(targets),
                    selector,
                    rate_limit,
                    gate,
                    proxy_protocol,
                });
            }

            // If the listener task is already running on `port`, hot-swap its table in-place!
            // node-v1.3.2 (N2 & N4): `SniRouteTable::update` refreshes precomputed
            // anti-loop target IPs & wakes the background refresher, while keeping
            // `self.sni_fallback_runtime[&port]` intact so live fallback streams continue.
            if let Some(existing) = self.sni_listeners.get_mut(&port) {
                existing
                    .table
                    .write()
                    .unwrap()
                    .update(routes, fallback_addr, loop_bypass_ips);
                existing.rule_fingerprints = new_fps;
                tracing::info!(
                    "SNI shared TCP listener on port {} updated in-place ({} route(s))",
                    port,
                    existing.rule_fingerprints.len()
                );
                continue;
            }

            // Otherwise, bind dual-stack TCP listeners on `port` and spawn `serve_sni_tcp_listener`.
            use crate::forwarder::outbound::bind_tcp_listener;
            let mut v4_listener = None;
            let mut v6_listener = None;
            let errors = self.listener_errors.clone();
            if let Some(ip4) = ip_v4 {
                match bind_tcp_listener(ip4, port) {
                    Ok(l) => {
                        tracing::info!(
                            "SNI TCP bound {} ({} route(s))",
                            SocketAddr::new(ip4, port),
                            routes.len()
                        );
                        v4_listener = Some(l);
                    }
                    Err(e) => {
                        had_bind_errors = true;
                        tracing::error!("SNI TCP IPv4 bind {}:{} failed: {}", ip4, port, e);
                        errors.lock().await.push(ListenerError {
                            port,
                            protocol: "tcp".into(),
                            error: format!("IPv4: {}", e),
                        });
                    }
                }
            }
            if let Some(ip6) = ip_v6 {
                match bind_tcp_listener(ip6, port) {
                    Ok(l) => {
                        tracing::info!(
                            "SNI TCP bound {} ({} route(s))",
                            SocketAddr::new(ip6, port),
                            routes.len()
                        );
                        v6_listener = Some(l);
                    }
                    Err(e) => {
                        had_bind_errors = true;
                        tracing::warn!(
                            "SNI TCP IPv6 bind [{}]:{} failed: {} — IPv4 continues",
                            ip6,
                            port,
                            e
                        );
                        errors.lock().await.push(ListenerError {
                            port,
                            protocol: "tcp".into(),
                            error: format!("IPv6: {}", e),
                        });
                    }
                }
            }
            if v4_listener.is_none() && v6_listener.is_none() {
                tracing::error!(
                    "SNI TCP port {}: no listener bound (all families failed)",
                    port
                );
                continue;
            }

            let table = Arc::new(RwLock::new(SniRouteTable::new(
                routes,
                fallback_addr,
                loop_bypass_ips,
            )));
            let refresher = sni::spawn_loop_ip_refresher(table.clone());
            let fb_gate4 = self
                .sni_fallback_runtime
                .entry(port)
                .or_default()
                .gate(sni::sni_fallback_max_connections());
            let fb_gate6 = fb_gate4.clone();
            let tbl4 = table.clone();
            let tbl6 = table.clone();
            let ctr4 = self.counter.clone();
            let ctr6 = self.counter.clone();
            let cn4 = self.connections.clone();
            let cn6 = self.connections.clone();
            let met4 = self.metrics.clone();
            let met6 = self.metrics.clone();
            let ipv4_src = self.source_ipv4;

            let handle = tokio::spawn(async move {
                type SrvResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;
                let v4_fut = async move {
                    if let Some(l) = v4_listener {
                        sni::serve_sni_tcp_listener(l, tbl4, ctr4, cn4, met4, ipv4_src, fb_gate4)
                            .await
                    } else {
                        std::future::pending::<SrvResult>().await
                    }
                };
                let v6_fut = async move {
                    if let Some(l) = v6_listener {
                        sni::serve_sni_tcp_listener(l, tbl6, ctr6, cn6, met6, ipv4_src, fb_gate6)
                            .await
                    } else {
                        std::future::pending::<SrvResult>().await
                    }
                };
                tokio::select! {
                    r = v4_fut => { if let Err(e) = r { tracing::error!("SNI TCP v4 serve ended (port {}): {}", port, e); } }
                    r = v6_fut => { if let Err(e) = r { tracing::error!("SNI TCP v6 serve ended (port {}): {}", port, e); } }
                }
            });

            self.sni_listeners.insert(
                port,
                ManagedSniListener {
                    handle,
                    refresher,
                    table,
                    rule_fingerprints: new_fps,
                },
            );
        }

        // ── Step 5: prune counters and runtime state for removed rules ──
        for rule_id in dead_rule_ids {
            if !desired_rule_ids.contains(&rule_id) && !self.rule_still_referenced(rule_id) {
                self.counter.prune_rule(rule_id).await;
            }
        }
        self.rule_runtime
            .retain(|rule_id, _| desired_rule_ids.contains(rule_id));
        self.sni_fallback_runtime.retain(|port, rt| {
            if self.sni_listeners.contains_key(port) {
                true
            } else {
                rt.cancel_all();
                false
            }
        });
        self.had_bind_errors = had_bind_errors;
        self.last_config = Some(config.clone());
    }

    /// node-v1.3.2 (N15): pure in-memory health check run on 10s poll ticks that
    /// skipped `apply_config` (WS-live relaxation, HTTP 304 NotModified,
    /// transient network errors, or 426 protocol-mismatch backoff).
    ///
    /// Re-runs `apply_config` against `last_config` iff the previous apply had
    /// bind errors or any TCP / UDP / SNI listener task has finished, ensuring
    /// 10s port-rebind self-healing and `listener_errors` reporting never degrade.
    pub async fn heal_if_needed(&mut self) -> bool {
        if self.shutting_down {
            return false;
        }
        let Some(ref cfg) = self.last_config else {
            return false;
        };
        let has_dead_listener = self.listeners.values().any(|m| m.is_finished())
            || self
                .sni_listeners
                .values()
                .any(|m| m.handle.is_finished() || m.refresher.is_finished());
        if !self.had_bind_errors && !has_dead_listener {
            return false;
        }
        let cfg = cfg.clone();
        self.apply_config(&cfg).await;
        true
    }

    pub async fn restart_rule(&mut self, rule_id: i64) -> (u64, usize) {
        let dropped = self
            .rule_runtime
            .get(&rule_id)
            .map(|rt| rt.cancel_all())
            .unwrap_or(0);

        let raw_keys: Vec<ListenerKey> = self
            .listeners
            .iter()
            .filter(|(_, m)| m.fingerprint.rule_id == rule_id)
            .map(|(k, _)| *k)
            .collect();

        let sni_ports: Vec<u16> = self
            .sni_listeners
            .iter()
            .filter(|(_, m)| m.rule_fingerprints.contains_key(&rule_id))
            .map(|(p, _)| *p)
            .collect();

        if raw_keys.is_empty() && sni_ports.is_empty() {
            return (dropped, 0);
        }

        for key in &raw_keys {
            if let Some(m) = self.listeners.remove(key) {
                m.stop().await;
            }
        }

        // For an SNI rule on a shared port, remove its fingerprint entry so
        // `apply_config` below rebuilds its SniRouteEntry (fresh gate + selector)
        // in-place WITHOUT tearing down the shared port listener or interrupting
        // sibling SNI rules on the same port.
        for port in &sni_ports {
            if let Some(m) = self.sni_listeners.get_mut(port) {
                m.rule_fingerprints.remove(&rule_id);
            }
        }

        let restarted = raw_keys.len() + sni_ports.len();
        if restarted > 0 {
            if let Some(cfg) = self.last_config.clone() {
                self.apply_config(&cfg).await;
            } else {
                tracing::warn!(
                    "rule {}: restart tore down {} listener(s) but no cached config exists",
                    rule_id,
                    restarted
                );
            }
        }

        tracing::info!(
            "rule {}: restarted — dropped {} connection(s), rebuilt {} listener(s)",
            rule_id,
            dropped,
            restarted
        );
        (dropped, restarted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reporter::{ConnectionTracker, NodeMetrics, TrafficCounter};
    use relay_shared::models::default_sni_fallback_addr;
    use relay_shared::protocol::{ListenerConfig, NodeConfigResponse, Protocol};
    use std::sync::Arc;
    use std::time::Duration;

    impl ForwarderManager {
        fn listener_keys(&self) -> Vec<ListenerKey> {
            self.listeners.keys().copied().collect()
        }
    }

    fn one_rule(port: u16, proto: Protocol) -> NodeConfigResponse {
        NodeConfigResponse {
            listeners: vec![ListenerConfig {
                rule_id: 1,
                port,
                protocol: proto,
                targets: vec!["127.0.0.1:1".into()],
                sni: None,
                sni_fallback_addr: default_sni_fallback_addr(),
                sni_loop_bypass_ips: Vec::new(),
                load_balance_strategy: relay_shared::protocol::LoadBalanceStrategy::First,
                upload_limit_bps: None,
                download_limit_bps: None,
                per_ip_upload_limit_bps: None,
                per_ip_download_limit_bps: None,
                max_connections: None,
                proxy_protocol: Default::default(),
            }],
        }
    }

    fn cfg(port: u16, proto: Protocol, targets: Vec<&str>) -> NodeConfigResponse {
        NodeConfigResponse {
            listeners: vec![ListenerConfig {
                rule_id: 1,
                port,
                protocol: proto,
                targets: targets.into_iter().map(String::from).collect(),
                sni: None,
                sni_fallback_addr: default_sni_fallback_addr(),
                sni_loop_bypass_ips: Vec::new(),
                load_balance_strategy: relay_shared::protocol::LoadBalanceStrategy::First,
                upload_limit_bps: None,
                download_limit_bps: None,
                per_ip_upload_limit_bps: None,
                per_ip_download_limit_bps: None,
                max_connections: None,
                proxy_protocol: Default::default(),
            }],
        }
    }

    fn fresh_mgr() -> ForwarderManager {
        ForwarderManager::new(
            Arc::new(TrafficCounter::new()),
            Arc::new(ConnectionTracker::new()),
            Arc::new(NodeMetrics::new("auto")),
        )
    }

    #[test]
    fn rate_limit_change_alters_fingerprint() {
        let mut l = one_rule(40050, Protocol::Tcp).listeners.pop().unwrap();
        let unlimited = ListenerFingerprint::from_listener(&l);

        l.upload_limit_bps = Some(1_000_000);
        let up_limited = ListenerFingerprint::from_listener(&l);
        assert_ne!(unlimited, up_limited);

        l.upload_limit_bps = None;
        l.download_limit_bps = Some(2_000_000);
        let down_limited = ListenerFingerprint::from_listener(&l);
        assert_ne!(up_limited, down_limited);
        assert_ne!(unlimited, down_limited);

        l.download_limit_bps = None;
        l.per_ip_download_limit_bps = Some(10_000_000);
        let per_ip_limited = ListenerFingerprint::from_listener(&l);
        assert_ne!(unlimited, per_ip_limited);
        assert_ne!(down_limited, per_ip_limited);
    }

    #[test]
    fn max_connections_change_alters_fingerprint() {
        let mut l = one_rule(40051, Protocol::Tcp).listeners.pop().unwrap();
        let uncapped = ListenerFingerprint::from_listener(&l);

        l.max_connections = Some(100);
        let capped = ListenerFingerprint::from_listener(&l);
        assert_ne!(uncapped, capped);

        l.max_connections = Some(200);
        assert_ne!(capped, ListenerFingerprint::from_listener(&l));
    }

    async fn echo_target() -> SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
        addr
    }

    #[tokio::test]
    async fn restart_rule_drops_live_connections_and_rebuilds_listener() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let target = echo_target().await;
        let mut mgr = fresh_mgr();
        mgr.listen_ipv6 = String::new();
        let port = 40561;
        let c = cfg(port, Protocol::Tcp, vec![&target.to_string()]);
        mgr.apply_config(&c).await;

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("listener must be up");
        client.write_all(b"before").await.unwrap();
        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"before");

        let (dropped, restarted) = mgr.restart_rule(1).await;
        assert_eq!(dropped, 1);
        assert_eq!(restarted, 1);

        let r = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf)).await;
        match r {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            Ok(Ok(n)) => panic!(
                "restart did NOT drop the connection — it echoed {:?}",
                String::from_utf8_lossy(&buf[..n])
            ),
            Err(_) => panic!("restart did NOT drop the connection — the read is still hanging"),
        }

        let mut fresh = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("listener must be re-bound after restart");
        fresh.write_all(b"after").await.unwrap();
        let n = fresh.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"after");
    }

    #[tokio::test]
    async fn stop_accepting_refuses_new_connections_but_keeps_live_ones_forwarding() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let target = echo_target().await;
        let mut mgr = fresh_mgr();
        mgr.listen_ipv6 = String::new();
        let port = 40581;
        let c = cfg(port, Protocol::Tcp, vec![&target.to_string()]);
        mgr.apply_config(&c).await;

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("listener must be up");
        client.write_all(b"before").await.unwrap();
        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"before");

        assert_eq!(mgr.stop_accepting().await, 1);

        client.write_all(b"during").await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("a live connection must keep forwarding after stop_accepting")
            .unwrap();
        assert_eq!(&buf[..n], b"during");

        assert!(tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err());

        mgr.apply_config(&c).await;
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn restart_unknown_rule_is_a_noop() {
        let mut mgr = fresh_mgr();
        assert_eq!(mgr.restart_rule(999).await, (0, 0));
        assert!(mgr.rule_runtime.is_empty());
    }

    #[tokio::test]
    async fn restart_udp_only_rule_rebuilds_its_listener() {
        let mut mgr = fresh_mgr();
        mgr.listen_ipv6 = String::new();
        let c = cfg(40571, Protocol::Udp, vec!["127.0.0.1:9"]);
        mgr.apply_config(&c).await;
        assert_eq!(mgr.listener_keys().len(), 1);

        let (dropped, restarted) = mgr.restart_rule(1).await;
        assert_eq!(restarted, 1);
        assert_eq!(dropped, 0);
        assert_eq!(mgr.listener_keys().len(), 1);
    }

    #[tokio::test]
    async fn shared_port_sni_rules_coexist_and_diagnose_or_restart_per_rule() {
        let mut mgr = fresh_mgr();
        mgr.listen_ipv6 = String::new();
        let port = 40591;
        let c = NodeConfigResponse {
            listeners: vec![
                ListenerConfig {
                    rule_id: 101,
                    port,
                    protocol: Protocol::Tcp,
                    targets: vec!["127.0.0.1:8001".into()],
                    sni: Some("a.example.com".into()),
                    sni_fallback_addr: default_sni_fallback_addr(),
                    sni_loop_bypass_ips: Vec::new(),
                    load_balance_strategy: relay_shared::protocol::LoadBalanceStrategy::First,
                    upload_limit_bps: None,
                    download_limit_bps: None,
                    per_ip_upload_limit_bps: None,
                    per_ip_download_limit_bps: None,
                    max_connections: None,
                    proxy_protocol: Default::default(),
                },
                ListenerConfig {
                    rule_id: 102,
                    port,
                    protocol: Protocol::Tcp,
                    targets: vec!["127.0.0.1:8002".into()],
                    sni: Some("b.example.com".into()),
                    sni_fallback_addr: default_sni_fallback_addr(),
                    sni_loop_bypass_ips: Vec::new(),
                    load_balance_strategy: relay_shared::protocol::LoadBalanceStrategy::First,
                    upload_limit_bps: None,
                    download_limit_bps: None,
                    per_ip_upload_limit_bps: None,
                    per_ip_download_limit_bps: None,
                    max_connections: None,
                    proxy_protocol: Default::default(),
                },
            ],
        };
        mgr.apply_config(&c).await;
        assert_eq!(mgr.sni_listeners.len(), 1);

        let info1 = mgr.listener_info_for_rule_tcp(101).unwrap();
        assert_eq!(info1.port, port);
        assert_eq!(info1.transport, "sni");
        assert_eq!(info1.targets, vec!["127.0.0.1:8001".to_string()]);
        assert!(info1.running);

        let info2 = mgr.listener_info_for_rule_tcp(102).unwrap();
        assert_eq!(info2.targets, vec!["127.0.0.1:8002".to_string()]);
        assert!(info2.running);

        let (_, restarted) = mgr.restart_rule(101).await;
        assert_eq!(restarted, 1);
        assert!(mgr.listener_info_for_rule_tcp(101).unwrap().running);
        assert!(mgr.listener_info_for_rule_tcp(102).unwrap().running);
    }

    #[tokio::test]
    async fn deleted_rule_prunes_traffic_counter() {
        let counter = Arc::new(TrafficCounter::new());
        let connections = Arc::new(ConnectionTracker::new());
        let metrics = Arc::new(NodeMetrics::new("auto"));
        let mut mgr = ForwarderManager::new(counter.clone(), connections, metrics);

        mgr.apply_config(&one_rule(40003, Protocol::Tcp)).await;
        counter.add(1, 100, 50).await;
        assert!(counter.has_rule(1).await);

        mgr.apply_config(&NodeConfigResponse {
            listeners: Vec::new(),
        })
        .await;

        assert!(
            !counter.has_rule(1).await,
            "orphan rule_id must be pruned after rule deletion"
        );
    }

    /// node-v1.3.2 (N2): graceful shutdown `stop_accepting()` MUST NOT drop
    /// `sni_fallback_runtime`, so in-flight SNI fallback connections survive
    /// `stop_accepting()` and can finish during the 5s shutdown drain window.
    #[tokio::test]
    async fn stop_accepting_keeps_live_sni_fallback_connections_forwarding() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let fallback = echo_target().await;
        let mut mgr = fresh_mgr();
        mgr.listen_ipv6 = String::new();
        let port = 45595;
        let c = NodeConfigResponse {
            listeners: vec![ListenerConfig {
                rule_id: 201,
                port,
                protocol: Protocol::Tcp,
                targets: vec!["203.0.113.1:443".into()],
                sni: Some("a.example.com".into()),
                sni_fallback_addr: fallback.to_string(),
                sni_loop_bypass_ips: Vec::new(),
                load_balance_strategy: relay_shared::protocol::LoadBalanceStrategy::First,
                upload_limit_bps: None,
                download_limit_bps: None,
                per_ip_upload_limit_bps: None,
                per_ip_download_limit_bps: None,
                max_connections: None,
                proxy_protocol: Default::default(),
            }],
        };
        mgr.apply_config(&c).await;

        // Connect from 127.0.0.1 (triggers loopback anti-loop -> fallback echo server).
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        client.write_all(b"before-stop").await.unwrap();
        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"before-stop");

        assert_eq!(mgr.stop_accepting().await, 1);

        // Live fallback stream MUST continue forwarding during drain!
        client.write_all(b"during-drain").await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("live SNI fallback connection must survive stop_accepting()")
            .unwrap();
        assert_eq!(&buf[..n], b"during-drain");
    }

    /// node-v1.3.2 (N2): hot-updating routes on an SNI port preserves live
    /// fallback connections, whereas removing the SNI port cancels them cleanly.
    #[tokio::test]
    async fn hot_update_preserves_sni_fallback_connections_and_port_removal_cancels_them() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let fallback = echo_target().await;
        let mut mgr = fresh_mgr();
        mgr.listen_ipv6 = String::new();
        let port = 45596;
        let make_cfg = |sni_host: &str| NodeConfigResponse {
            listeners: vec![ListenerConfig {
                rule_id: 202,
                port,
                protocol: Protocol::Tcp,
                targets: vec!["203.0.113.2:443".into()],
                sni: Some(sni_host.into()),
                sni_fallback_addr: fallback.to_string(),
                sni_loop_bypass_ips: Vec::new(),
                load_balance_strategy: relay_shared::protocol::LoadBalanceStrategy::First,
                upload_limit_bps: None,
                download_limit_bps: None,
                per_ip_upload_limit_bps: None,
                per_ip_download_limit_bps: None,
                max_connections: None,
                proxy_protocol: Default::default(),
            }],
        };
        mgr.apply_config(&make_cfg("v1.example.com")).await;

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        client.write_all(b"one").await.unwrap();
        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"one");

        // Hot-swap route table on the same port -> fallback connection stays alive!
        mgr.apply_config(&make_cfg("v2.example.com")).await;
        client.write_all(b"two").await.unwrap();
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"two");

        // Remove SNI port altogether -> fallback connection is cancelled!
        mgr.apply_config(&NodeConfigResponse {
            listeners: Vec::new(),
        })
        .await;
        let r = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf)).await;
        match r {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            other => panic!(
                "expected cancelled fallback connection to close, got {:?}",
                other
            ),
        }
    }

    // ── node-v1.3.2 (N15): heal_if_needed self-healing & continuous error tests ──

    #[tokio::test]
    async fn heal_if_needed_is_noop_when_healthy_and_recovers_dead_listener() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let target = echo_target().await;
        let mut mgr = fresh_mgr();
        mgr.listen_ipv4 = "127.0.0.1".into();
        mgr.listen_ipv6 = String::new();
        let port = 45597;
        let c = cfg(port, Protocol::Tcp, vec![&target.to_string()]);
        mgr.apply_config(&c).await;

        assert!(
            !mgr.heal_if_needed().await,
            "healthy listeners must make heal_if_needed() a pure in-memory no-op"
        );

        // Simulate unexpected listener task crash while HTTP poll is skipped / 304.
        mgr.listeners
            .get(&(port, Protocol::Tcp))
            .unwrap()
            .handle
            .abort();
        for _ in 0..20 {
            if mgr
                .listeners
                .get(&(port, Protocol::Tcp))
                .unwrap()
                .is_finished()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        assert!(
            mgr.heal_if_needed().await,
            "dead listener must trigger self-healing via cached config"
        );
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("healed TCP listener must accept connections again");
        client.write_all(b"healed").await.unwrap();
        let mut buf = [0u8; 32];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"healed");
        mgr.stop_accepting().await;
    }

    #[tokio::test]
    async fn heal_if_needed_retries_bind_failures_and_sustains_listener_errors_until_recovered() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let target = echo_target().await;
        let mut mgr = fresh_mgr();
        // RFC 5737 TEST-NET-1 is non-local on every OS, so bind fails deterministically.
        mgr.listen_ipv4 = "192.0.2.1".into();
        mgr.listen_ipv6 = String::new();
        let port = 45598;
        let c = cfg(port, Protocol::Tcp, vec![&target.to_string()]);

        mgr.apply_config(&c).await;
        assert!(mgr.had_bind_errors);
        assert_eq!(mgr.take_listener_errors().await.len(), 1);

        // Next 10s cycle skips fetch_config (e.g. 304 or WS live): heal_if_needed()
        // MUST re-attempt the bind and emit a fresh ListenerError (no false green light!).
        assert!(mgr.heal_if_needed().await);
        assert!(mgr.had_bind_errors);
        assert_eq!(
            mgr.take_listener_errors().await.len(),
            1,
            "persistent bind failure must keep reporting listener_errors on 304/skipped ticks"
        );

        // Once the address becomes bindable, the next 10s heal_if_needed() binds
        // it automatically and clears had_bind_errors.
        mgr.listen_ipv4 = "127.0.0.1".into();
        assert!(mgr.heal_if_needed().await);
        assert!(!mgr.had_bind_errors);
        assert!(mgr.take_listener_errors().await.is_empty());
        assert!(!mgr.heal_if_needed().await);

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("recovered listener must forward traffic");
        client.write_all(b"rebound").await.unwrap();
        let mut buf = [0u8; 32];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"rebound");
        mgr.stop_accepting().await;
    }

    #[tokio::test]
    async fn dead_sni_refresher_aborts_listener_handle_and_rebinds_without_eaddrinuse() {
        let mut mgr = fresh_mgr();
        mgr.listen_ipv4 = "127.0.0.1".into();
        mgr.listen_ipv6 = String::new();
        let port = 45599;
        let c = NodeConfigResponse {
            listeners: vec![ListenerConfig {
                rule_id: 301,
                port,
                protocol: Protocol::Tcp,
                targets: vec!["127.0.0.1:8001".into()],
                sni: Some("sni-heal.example.com".into()),
                sni_fallback_addr: String::new(),
                sni_loop_bypass_ips: Vec::new(),
                load_balance_strategy: relay_shared::protocol::LoadBalanceStrategy::First,
                upload_limit_bps: None,
                download_limit_bps: None,
                per_ip_upload_limit_bps: None,
                per_ip_download_limit_bps: None,
                max_connections: None,
                proxy_protocol: Default::default(),
            }],
        };

        mgr.apply_config(&c).await;
        assert!(!mgr.had_bind_errors);
        assert_eq!(mgr.sni_listeners.len(), 1);

        // Abort ONLY the refresher while the accept handle is still running.
        mgr.sni_listeners.get(&port).unwrap().refresher.abort();
        for _ in 0..20 {
            if mgr
                .sni_listeners
                .get(&port)
                .unwrap()
                .refresher
                .is_finished()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(mgr
            .sni_listeners
            .get(&port)
            .unwrap()
            .refresher
            .is_finished());

        assert!(
            mgr.heal_if_needed().await,
            "dead SNI refresher must trigger SNI listener recovery"
        );
        assert!(
            !mgr.had_bind_errors,
            "old SNI handle must be aborted & awaited before rebinding so no EADDRINUSE occurs"
        );
        assert!(mgr.take_listener_errors().await.is_empty());
        assert!(mgr.listener_info_for_rule_tcp(301).unwrap().running);
        assert!(!mgr
            .sni_listeners
            .get(&port)
            .unwrap()
            .refresher
            .is_finished());
        mgr.stop_accepting().await;
    }
}
