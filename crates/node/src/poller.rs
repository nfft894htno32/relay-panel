use crate::config::NodeConfig;
use relay_shared::protocol::{NodeConfigResponse, CONFIG_PROTOCOL_VERSION};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Mutex as AsyncMutex;

/// Path for the config cache file. Used when the panel is unreachable.
const CACHE_FILE: &str = "config-cache.json";

/// File holding this node's stable identity. Generated once on first start
/// (a random hex string) and reused forever after, so the panel can tell
/// multiple nodes sharing one group token apart (fixes status overwrite:
/// node_status:{group_id} was a single key overwritten by every node).
const NODE_ID_FILE: &str = "node-id";

const DEFAULT_CONFIG_POLL_INTERVAL_WS_SECS: u64 = 60;

/// Backoff duration (seconds) after HTTP 426 config protocol mismatch. Shared
/// by `main.rs` and `ws_client.rs` (`config_changed`).
pub const MISMATCH_BACKOFF_SECS: u64 = 300;

/// v0.4.0 / node-v1.3.2 (N15): outcome of a config fetch, distinguishing HTTP
/// 200 (`Ok`), HTTP 304 (`NotModified`), superseded in-flight fetch (`Stale`),
/// permanent protocol mismatch 426 (`ProtocolMismatch`), and transient failures
/// (`Transient`).
#[derive(Debug)]
pub enum FetchResult {
    /// A valid config was received (HTTP 200). Callers MUST validate & commit
    /// `(seq, etag)` via [`try_begin_http_apply`] while holding `manager.lock()`,
    /// apply the config, release `manager.lock()`, and then persist via
    /// [`save_cache_for_seq`].
    Ok {
        config: NodeConfigResponse,
        seq: u64,
        etag: Option<String>,
    },
    /// node-v1.3.2 (N15): HTTP 304 Not Modified — ETag matches the panel's
    /// current config, so deserialization, listener diffing, and disk writes
    /// are all skipped.
    NotModified,
    /// A newer WS snapshot or HTTP config was already applied while this HTTP
    /// request was in flight. Ignore it without touching live listeners,
    /// `last_config_ok`, `LAST_ETAG`, or `config-cache.json`.
    Stale,
    /// The panel reports a permanent config-protocol mismatch (426). The node
    /// keeps its cached config; the caller backs off config fetches for 5 min
    /// while keeping 10s traffic/status reporting alive.
    ProtocolMismatch,
    /// Transient failure (network error, 5xx, non-JSON body). The caller keeps
    /// the cached config and retries on the normal interval.
    Transient,
}

/// node-v1.3.2 (N15): pure parser for `CONFIG_POLL_INTERVAL_WS_SECS`
/// (default `60`, `0` disables WS-live HTTP poll relaxation).
pub fn config_poll_interval_ws_secs_from(env: Option<&str>) -> u64 {
    match env.map(str::trim).filter(|s| !s.is_empty()) {
        None => DEFAULT_CONFIG_POLL_INTERVAL_WS_SECS,
        Some(raw) => raw
            .parse::<u64>()
            .unwrap_or(DEFAULT_CONFIG_POLL_INTERVAL_WS_SECS),
    }
}

/// Configured HTTP config poll interval (seconds) while WebSocket is live.
pub fn config_poll_interval_ws_secs() -> u64 {
    static SECS: OnceLock<u64> = OnceLock::new();
    *SECS.get_or_init(|| {
        let v = config_poll_interval_ws_secs_from(
            std::env::var("CONFIG_POLL_INTERVAL_WS_SECS")
                .ok()
                .as_deref(),
        );
        if v == 0 {
            tracing::info!("poller: WS-live HTTP config poll relaxation disabled (0)");
        } else {
            tracing::info!("poller: WS-live HTTP config poll interval = {}s", v);
        }
        v
    })
}

/// node-v1.3.2 (N15 & 426 fix): pure decision function for whether the 10s
/// main loop tick should execute an HTTP `fetch_config` call.
///
/// - During 426 `mismatch_until` backoff: skips `fetch_config` (`false`) while
///   allowing 10s `report_traffic` / `report_status` / `heal_if_needed` to run.
/// - When `!ws_live`: always polls (`true`) — immediate fallback the moment WS drops.
/// - When `ws_poll_interval_secs <= poll_interval_secs` (including `0`): always polls (`true`).
/// - When `last_config_ok` is `None`: always polls (`true`) until first sync succeeds.
/// - Otherwise (`ws_live` with a valid baseline): polls once `ws_poll_interval_secs` has elapsed.
pub fn should_fetch_config(
    now: Instant,
    mismatch_until: Option<Instant>,
    ws_live: bool,
    last_config_ok: Option<Instant>,
    poll_interval_secs: u64,
    ws_poll_interval_secs: u64,
) -> bool {
    if mismatch_until.is_some_and(|until| now < until) {
        return false;
    }
    if !ws_live {
        return true;
    }
    if ws_poll_interval_secs <= poll_interval_secs {
        return true;
    }
    match last_config_ok {
        None => true,
        Some(ok_at) => {
            now.saturating_duration_since(ok_at) >= Duration::from_secs(ws_poll_interval_secs)
        }
    }
}

/// Serializes concurrent HTTP `fetch_config` requests ONLY (never held across
/// disk I/O or acquired by WS snapshot application).
fn fetch_lock() -> &'static AsyncMutex<()> {
    static LOCK: OnceLock<AsyncMutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| AsyncMutex::new(()))
}

struct ConfigSyncState {
    next_seq: u64,
    latest_applied_seq: u64,
    last_etag: Option<String>,
}

/// Synchronous ordering state shared by HTTP `fetch_config` and WS snapshots.
/// Never held across `.await` or disk I/O, so `ws_client.rs` can clear
/// `last_etag` and advance `latest_applied_seq` BEFORE releasing
/// `manager.lock()`, making stale HTTP rollbacks and stale 304s impossible.
fn sync_state() -> &'static StdMutex<ConfigSyncState> {
    static STATE: OnceLock<StdMutex<ConfigSyncState>> = OnceLock::new();
    STATE.get_or_init(|| {
        StdMutex::new(ConfigSyncState {
            next_seq: 0,
            latest_applied_seq: 0,
            last_etag: None,
        })
    })
}

#[derive(Default)]
struct SavedCacheState {
    path: Option<PathBuf>,
    hash: Option<[u8; 32]>,
    seq: Option<u64>,
}

/// Serializes `seq` ordering + SHA-256 hash comparison + unique `.tmp` write +
/// atomic `rename` strictly inside `spawn_blocking` (and startup
/// `load_cache_at`), so cancelling an async caller can never collide on a temp
/// file or allow an older snapshot to overwrite a newer one.
fn cache_io_state() -> &'static StdMutex<SavedCacheState> {
    static STATE: OnceLock<StdMutex<SavedCacheState>> = OnceLock::new();
    STATE.get_or_init(|| StdMutex::new(SavedCacheState::default()))
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn unique_tmp_cache_path(path: &Path) -> PathBuf {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut s = path.as_os_str().to_os_string();
    s.push(format!(".{}.{}.tmp", std::process::id(), seq));
    PathBuf::from(s)
}

#[cfg(test)]
pub async fn reset_poller_state_for_test() {
    let _guard = fetch_lock().lock().await;
    *sync_state()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = ConfigSyncState {
        next_seq: 0,
        latest_applied_seq: 0,
        last_etag: None,
    };
    *cache_io_state()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = SavedCacheState::default();
}

/// Shared HTTP client for panel API calls (`poller`, `reporter`, `diagnose`).
/// Reusing one client preserves the TLS root store and HTTP keep-alive pool.
pub fn http_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .tcp_keepalive(std::time::Duration::from_secs(60))
            .pool_idle_timeout(std::time::Duration::from_secs(90))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

pub async fn fetch_config(config: &NodeConfig) -> FetchResult {
    // node-v1.3.2 (N15): serialize HTTP config fetches against each other only
    // (never holding `fetch_lock` across disk I/O or blocking WS snapshot apply).
    let _http_guard = fetch_lock().lock().await;
    let (req_seq, req_etag) = {
        let mut st = sync_state()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.next_seq = st.next_seq.saturating_add(1);
        (st.next_seq, st.last_etag.clone())
    };

    let url = format!("{}/api/v1/node/config", config.panel_url);
    let client = http_client();

    let mut req = client
        .get(&url)
        .header("Authorization", format!("Bearer {}", config.token))
        .header("X-Node-Token", &config.token)
        // v0.4.0: send our config-protocol version so the panel can refuse to
        // send config we can't deserialize (keeps old nodes on their cached
        // config instead of crashing on unknown fields/enum variants).
        .header("X-Config-Protocol-Version", CONFIG_PROTOCOL_VERSION)
        .timeout(std::time::Duration::from_secs(5));
    if let Some(ref etag) = req_etag {
        req = req.header(reqwest::header::IF_NONE_MATCH, etag.as_str());
    }

    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("fetch_config: network error: {}", e);
            return FetchResult::Transient;
        }
    };

    let status = resp.status();
    if status == reqwest::StatusCode::NOT_MODIFIED {
        let new_etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let mut st = sync_state()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if req_seq <= st.latest_applied_seq {
            tracing::debug!(
                req_seq,
                latest_applied_seq = st.latest_applied_seq,
                "fetch_config: ignoring stale 304 (newer snapshot already applied)"
            );
            return FetchResult::Stale;
        }
        st.latest_applied_seq = req_seq;
        if let Some(ne) = new_etag {
            st.last_etag = Some(ne);
        }
        tracing::debug!("fetch_config: 304 Not Modified");
        return FetchResult::NotModified;
    }
    if status == reqwest::StatusCode::UPGRADE_REQUIRED {
        // Permanent: the panel's config protocol doesn't match ours. Parse the
        // structured body for a clear log line, then back off.
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        let required = body.get("required").and_then(|v| v.as_u64());
        tracing::warn!(
            required = ?required,
            "fetch_config: config protocol mismatch (panel requires v{:?}, node has v{}); \
             keeping cached config — upgrade relay-node",
            required,
            CONFIG_PROTOCOL_VERSION
        );
        return FetchResult::ProtocolMismatch;
    }
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        tracing::error!(
            status = %status,
            "fetch_config: node token rejected by panel (401/403); keeping cached config and running listeners"
        );
        return FetchResult::Transient;
    }
    if !status.is_success() {
        tracing::warn!(status = %status, "fetch_config: non-2xx response; keeping cached config");
        return FetchResult::Transient;
    }

    let resp_etag = resp
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    match resp.json::<NodeConfigResponse>().await {
        Ok(cfg) => {
            let st = sync_state()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if req_seq <= st.latest_applied_seq {
                tracing::debug!(
                    req_seq,
                    latest_applied_seq = st.latest_applied_seq,
                    "fetch_config: discarding stale HTTP config (newer snapshot already applied)"
                );
                return FetchResult::Stale;
            }
            FetchResult::Ok {
                config: cfg,
                seq: req_seq,
                etag: resp_etag,
            }
        }
        Err(e) => {
            tracing::warn!("fetch_config: response parse failed: {}", e);
            FetchResult::Transient
        }
    }
}

/// node-v1.3.2 (N15): validate and commit an HTTP fetch's `(seq, etag)` while
/// holding `manager.lock()`, immediately before `apply_config`.
///
/// Returns `None` if a newer WS snapshot or HTTP config was already applied
/// since `fetch_config` started — in that case the caller MUST skip applying
/// and persisting the stale config.
pub fn try_begin_http_apply(seq: u64, etag: Option<String>) -> Option<u64> {
    let mut st = sync_state()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if seq <= st.latest_applied_seq {
        return None;
    }
    st.latest_applied_seq = seq;
    st.last_etag = etag;
    Some(seq)
}

/// node-v1.3.2 (N10/N15): advance ordering seq and clear `last_etag = None`
/// synchronously while holding `manager.lock()`, immediately after applying a
/// full WebSocket `NodeConfigResponse` snapshot and BEFORE unlocking `manager`.
///
/// Zero `.await` and zero disk I/O: prevents both (a) an in-flight HTTP fetch
/// reverting live rules to a stale config and (b) a subsequent HTTP poll
/// receiving a stale 304 after panel rollback.
pub fn record_ws_snapshot_applied() -> u64 {
    let mut st = sync_state()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    st.next_seq = st.next_seq.saturating_add(1);
    let seq = st.next_seq;
    st.latest_applied_seq = seq;
    st.last_etag = None;
    seq
}

/// Load cached config from config-cache.json.
/// Returns None if file doesn't exist or is corrupt.
pub fn load_cache() -> Option<NodeConfigResponse> {
    load_cache_at(&cache_path())
}

fn load_cache_at(path: &Path) -> Option<NodeConfigResponse> {
    let data = std::fs::read_to_string(path).ok()?;
    let resp: NodeConfigResponse = serde_json::from_str(&data).ok()?;
    // node-v1.3.2 (N10): initialize `LAST_SAVED` from the loaded cache so the
    // first identical panel sync after startup skips rewriting the disk.
    if let Ok(pretty) = serde_json::to_string_pretty(&resp) {
        let hash = sha256_bytes(pretty.as_bytes());
        let mut st = cache_io_state()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.path = Some(path.to_path_buf());
        st.hash = Some(hash);
        st.seq = None;
    }
    tracing::info!(
        "Loaded cached config from {} ({} listeners)",
        path.display(),
        resp.listeners.len()
    );
    Some(resp)
}

/// Save config to config-cache.json atomically if its SHA-256 changed and no
/// newer snapshot (`seq`) has already been persisted.
pub async fn save_cache_for_seq(config: &NodeConfigResponse, seq: u64) {
    let _ = save_cache_at(config, cache_path(), Some(seq)).await;
}

/// Save config to config-cache.json atomically if its SHA-256 changed.
#[allow(dead_code)]
pub async fn save_cache(config: &NodeConfigResponse) {
    let _ = save_cache_at(config, cache_path(), None).await;
}

async fn save_cache_at(config: &NodeConfigResponse, path: PathBuf, seq: Option<u64>) -> bool {
    let json = match serde_json::to_string_pretty(config) {
        Ok(j) => j,
        Err(e) => {
            tracing::warn!("Failed to serialize config cache: {}", e);
            return false;
        }
    };
    let hash = sha256_bytes(json.as_bytes());
    let target_path = path.clone();

    // node-v1.3.2 (N10): serialize `seq` check + SHA-256 dedup + unique
    // `.pid.seq.tmp` write + atomic rename strictly inside `spawn_blocking` so
    // cancelling an async caller can never collide on `.tmp` or let an older
    // write overwrite a newer snapshot.
    let write_res = tokio::task::spawn_blocking(move || -> std::io::Result<bool> {
        let mut st = cache_io_state()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let same_path = st.path.as_deref() == Some(target_path.as_path());
        if same_path {
            if let (Some(s), Some(last_s)) = (seq, st.seq) {
                if s < last_s {
                    tracing::debug!(
                        seq = s,
                        last_seq = last_s,
                        "config cache write skipped (older seq)"
                    );
                    return Ok(false);
                }
            }
            if st.hash == Some(hash) {
                if let Some(s) = seq {
                    st.seq = Some(st.seq.map_or(s, |prev| prev.max(s)));
                }
                tracing::debug!("config cache unchanged (sha256 match); skipping disk write");
                return Ok(false);
            }
        }

        let tmp_path = unique_tmp_cache_path(&target_path);
        if let Some(parent) = tmp_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        if let Err(e) = std::fs::write(&tmp_path, json.as_bytes()) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&tmp_path, &target_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        let next_seq = if same_path {
            match (st.seq, seq) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => b.or(a),
            }
        } else {
            seq
        };
        st.path = Some(target_path);
        st.hash = Some(hash);
        st.seq = next_seq;
        Ok(true)
    })
    .await;

    match write_res {
        Ok(Ok(wrote)) => wrote,
        Ok(Err(e)) => {
            tracing::warn!("Failed to write config cache to {}: {}", path.display(), e);
            false
        }
        Err(e) => {
            tracing::warn!(
                "Config cache write task panicked for {}: {}",
                path.display(),
                e
            );
            false
        }
    }
}

fn cache_path() -> PathBuf {
    #[cfg(test)]
    if std::env::var_os("RELAY_NODE_DIR").is_none() {
        return std::env::temp_dir().join(format!(
            "relaypanel-test-default-cache-{}.json",
            std::process::id()
        ));
    }
    state_dir(std::env::var_os("RELAY_NODE_DIR")).join(CACHE_FILE)
}

/// Resolve where the node-id file lives — same directory as cache_path so the
/// two files sit together.
fn node_id_path() -> PathBuf {
    state_dir(std::env::var_os("RELAY_NODE_DIR")).join(NODE_ID_FILE)
}

/// Directory holding the node's state files. v1.2.12: `RELAY_NODE_DIR`, which
/// the installer writes into start.sh, wins — before it, a second instance
/// installed with `-s` (into /opt/<name>) still used /opt/relay-node whenever
/// that existed, sharing the first instance's node id and config cache. Without
/// it (start.sh from older installers) the old order stays: /opt/relay-node
/// if present (production), else the current directory (dev).
fn state_dir(relay_node_dir: Option<std::ffi::OsString>) -> PathBuf {
    if let Some(dir) = relay_node_dir.filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    let prod = PathBuf::from("/opt/relay-node");
    if prod.exists() {
        return prod;
    }
    PathBuf::new()
}

/// Get this node's stable identity, generating + persisting it on first call.
///
/// The id is a random hex string generated once and reused across restarts, so
/// the panel can distinguish multiple physical nodes that share one inbound
/// group token (each gets its own node_status:{group_id}:{node_id} key instead
/// of all overwriting node_status:{group_id}).
///
/// Generation uses the OS random source via std; we deliberately do NOT derive
/// it from hostname/MAC (those can change/DHCP) — a stable random id is the
/// contract the panel's status dedup depends on.
pub fn get_or_create_node_id() -> String {
    get_or_create_node_id_at(&node_id_path())
}

/// Inner implementation taking an explicit path, so it's unit-testable without
/// touching the real /opt/relay-node or cwd.
fn get_or_create_node_id_at(path: &std::path::Path) -> String {
    // Try to load an existing id first.
    if let Ok(existing) = std::fs::read_to_string(path) {
        let trimmed = existing.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    // No id yet: generate one (16 random bytes → 32 hex chars). std's
    // fill_bytes uses the OS CSPRNG; we don't need cryptographic strength but
    // it's the most portable "good enough random" available without extra deps.
    // /dev/urandom on Linux (the only supported platform); fall back to a
    // time+pid-based id if unavailable so the node still boots.
    let id = match random_hex_16() {
        Some(id) => id,
        None => {
            tracing::warn!("could not read /dev/urandom for node_id; using fallback");
            fallback_id()
        }
    };
    if let Err(e) = std::fs::write(path, &id) {
        tracing::warn!("failed to persist node_id to {}: {}", path.display(), e);
        // Non-fatal: we return the in-memory id; it'll regenerate next start,
        // which means status may flap for this node until the file is writable.
    } else {
        tracing::info!("generated node_id {} -> {}", id, path.display());
    }
    id
}

/// 16 random bytes from /dev/urandom as 32 hex characters, or `None` where
/// that cannot be read (not Linux).
pub(crate) fn random_hex_16() -> Option<String> {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .ok()?;
    Some(hex_encode(&bytes))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Fallback id when /dev/urandom is unavailable. Not random, but unique enough
/// per (host, pid, time) to avoid collisions in practice — and only used on
/// broken systems where /dev/urandom is missing (shouldn't happen on Linux).
fn fallback_id() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("node-{}-{}", std::process::id(), now)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// v1.2.12: an instance installed with `-s` keeps its state in its own
    /// install dir (RELAY_NODE_DIR from start.sh), not in /opt/relay-node.
    #[test]
    fn state_dir_follows_relay_node_dir() {
        assert_eq!(
            state_dir(Some("/opt/relay-node-hk".into())),
            PathBuf::from("/opt/relay-node-hk")
        );
        // Unset or empty (start.sh from an older installer): the old lookup.
        let legacy = if PathBuf::from("/opt/relay-node").exists() {
            PathBuf::from("/opt/relay-node")
        } else {
            PathBuf::new()
        };
        assert_eq!(state_dir(None), legacy);
        assert_eq!(state_dir(Some("".into())), legacy);
    }

    /// A node_id generated once must be reused verbatim on every subsequent
    /// call — this stability is the contract the panel's status dedup depends
    /// on. If this breaks, a restarting node would look like a NEW node and its
    /// old status entry would stale forever.
    #[test]
    fn node_id_is_stable_across_calls() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "relaypanel-test-nodeid-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let first = get_or_create_node_id_at(&path);
        let second = get_or_create_node_id_at(&path);
        assert!(!first.is_empty(), "first id must be non-empty");
        assert_eq!(
            first, second,
            "node_id must be stable: a restart must reuse the persisted id"
        );
        // The file must exist and hold exactly the id (so it survives a real
        // process restart, not just in-memory caching).
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert_eq!(on_disk.trim(), first);
        let _ = std::fs::remove_file(&path);
    }

    /// Two different nodes (different id files) must get DIFFERENT ids. This is
    /// what lets the panel tell them apart — if they collided, the status
    /// overwrite bug would be back.
    #[test]
    fn distinct_nodes_get_distinct_ids() {
        let dir = std::env::temp_dir();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path_a = dir.join(format!("relaypanel-test-nodeid-a-{}", stamp));
        let path_b = dir.join(format!("relaypanel-test-nodeid-b-{}", stamp));
        let a = get_or_create_node_id_at(&path_a);
        let b = get_or_create_node_id_at(&path_b);
        assert_ne!(a, b, "two fresh nodes must not share an id");
        let _ = std::fs::remove_file(&path_a);
        let _ = std::fs::remove_file(&path_b);
    }

    /// A pre-existing node-id file must be honored as-is (an operator who set
    /// a specific id, or a node restored from backup, keeps that identity).
    #[test]
    fn existing_node_id_file_is_honored() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "relaypanel-test-nodeid-existing-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, "my-fixed-id-12345").unwrap();
        let id = get_or_create_node_id_at(&path);
        assert_eq!(id, "my-fixed-id-12345");
        let _ = std::fs::remove_file(&path);
    }

    // ── node-v1.3.2 (N10 & N15): atomic cache, ETag/304, WS snapshot & poll tests ──

    fn poller_test_lock() -> &'static AsyncMutex<()> {
        static TEST_LOCK: OnceLock<AsyncMutex<()>> = OnceLock::new();
        TEST_LOCK.get_or_init(|| AsyncMutex::new(()))
    }

    fn unique_temp_cache(tag: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir()
            .join(format!(
                "relaypanel-poller-{}-{}-{}-{}",
                tag,
                std::process::id(),
                nanos,
                n
            ))
            .join("config-cache.json")
    }

    fn sample_cfg(port: u16) -> NodeConfigResponse {
        use relay_shared::models::default_sni_fallback_addr;
        use relay_shared::protocol::{ListenerConfig, LoadBalanceStrategy, Protocol};
        NodeConfigResponse {
            listeners: vec![ListenerConfig {
                rule_id: port as i64,
                port,
                protocol: Protocol::Tcp,
                targets: vec!["127.0.0.1:8080".into()],
                sni: None,
                sni_fallback_addr: default_sni_fallback_addr(),
                sni_loop_bypass_ips: Vec::new(),
                load_balance_strategy: LoadBalanceStrategy::First,
                upload_limit_bps: None,
                download_limit_bps: None,
                per_ip_upload_limit_bps: None,
                per_ip_download_limit_bps: None,
                max_connections: None,
                proxy_protocol: Default::default(),
            }],
        }
    }

    fn test_node_config(panel_url: String) -> NodeConfig {
        NodeConfig {
            panel_url,
            token: "tok-test".into(),
            poll_interval: 10,
            network_interface: "auto".into(),
            listen_ipv4: "0.0.0.0".into(),
            listen_ipv6: "::".into(),
            outbound_interface: "auto".into(),
            outbound_bind_ipv4: None,
            shutdown_drain_secs: 5,
        }
    }

    #[test]
    fn ws_poll_interval_parser_and_should_fetch_config_decision_logic() {
        assert_eq!(config_poll_interval_ws_secs_from(None), 60);
        assert_eq!(config_poll_interval_ws_secs_from(Some("")), 60);
        assert_eq!(config_poll_interval_ws_secs_from(Some("0")), 0);
        assert_eq!(config_poll_interval_ws_secs_from(Some(" 90 ")), 90);
        assert_eq!(config_poll_interval_ws_secs_from(Some("bad")), 60);

        let t0 = Instant::now();
        // 1. 426 mismatch backoff suppresses config fetches while active, resumes once expired.
        assert!(!should_fetch_config(
            t0 + Duration::from_secs(10),
            Some(t0 + Duration::from_secs(300)),
            false,
            None,
            10,
            60
        ));
        assert!(should_fetch_config(
            t0 + Duration::from_secs(300),
            Some(t0 + Duration::from_secs(300)),
            false,
            None,
            10,
            60
        ));

        // 2. WS live: skips until 60s elapsed (provided at least one sync succeeded).
        assert!(
            should_fetch_config(t0, None, true, None, 10, 60),
            "must fetch when no config has ever succeeded yet"
        );
        assert!(!should_fetch_config(
            t0 + Duration::from_secs(10),
            None,
            true,
            Some(t0),
            10,
            60
        ));
        assert!(!should_fetch_config(
            t0 + Duration::from_secs(59),
            None,
            true,
            Some(t0),
            10,
            60
        ));
        assert!(should_fetch_config(
            t0 + Duration::from_secs(60),
            None,
            true,
            Some(t0),
            10,
            60
        ));

        // 3. WS disconnects (`ws_live = false`) -> IMMEDIATELY fetches on next 10s tick!
        assert!(should_fetch_config(
            t0 + Duration::from_secs(5),
            None,
            false,
            Some(t0),
            10,
            60
        ));

        // 4. `CONFIG_POLL_INTERVAL_WS_SECS = 0` disables relaxation even when WS is live.
        assert!(should_fetch_config(
            t0 + Duration::from_secs(10),
            None,
            true,
            Some(t0),
            10,
            0
        ));
    }

    fn has_tmp_siblings(path: &Path) -> bool {
        let Some(parent) = path.parent() else {
            return false;
        };
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        let prefix = format!("{}.", name);
        std::fs::read_dir(parent)
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| {
                let fname = e.file_name();
                let s = fname.to_string_lossy();
                s.starts_with(&prefix) && s.ends_with(".tmp")
            })
    }

    #[tokio::test]
    async fn atomic_cache_dedups_hash_seeds_on_load_and_serializes_concurrent_writes() {
        let _serial = poller_test_lock().lock().await;
        reset_poller_state_for_test().await;

        let path = unique_temp_cache("atomic");
        let cfg1 = sample_cfg(21001);
        let cfg2 = sample_cfg(21002);

        // 1st save writes via unique `.pid.seq.tmp` + `rename` and leaves no temp file.
        assert!(save_cache_at(&cfg1, path.clone(), Some(1)).await);
        assert!(path.exists());
        assert!(!has_tmp_siblings(&path));

        // 2nd save of identical config skips disk I/O completely.
        assert!(
            !save_cache_at(&cfg1, path.clone(), Some(2)).await,
            "unchanged SHA-256 must skip disk write"
        );
        // Older seq must also skip even if payload differs.
        assert!(
            !save_cache_at(&cfg2, path.clone(), Some(1)).await,
            "stale lower seq must never overwrite newer cached config"
        );

        // Simulate fresh process restart: clear state, call `load_cache_at`,
        // and verify `cache_io_state` was initialized so the next identical save still skips!
        reset_poller_state_for_test().await;
        let loaded = load_cache_at(&path).expect("must load persisted config");
        assert_eq!(loaded.listeners.len(), 1);
        assert_eq!(loaded.listeners[0].port, 21001);
        assert!(
            !save_cache_at(&cfg1, path.clone(), Some(1)).await,
            "load_cache must initialize hash state to prevent post-boot redundant write"
        );

        // Modified config writes atomically.
        assert!(save_cache_at(&cfg2, path.clone(), Some(2)).await);
        assert_eq!(load_cache_at(&path).unwrap().listeners[0].port, 21002);

        // Concurrent writes from two tasks (`main.rs` + `ws_client.rs`) must never
        // fail with sharing violations, leave torn JSON, or let lower seq win.
        let cfg3 = sample_cfg(21003);
        let cfg4 = sample_cfg(21004);
        tokio::join!(
            save_cache_at(&cfg3, path.clone(), Some(3)),
            save_cache_at(&cfg4, path.clone(), Some(4)),
        );
        let final_loaded = load_cache_at(&path).expect("concurrent atomic save must stay valid");
        assert_eq!(final_loaded.listeners[0].port, 21004);
        assert!(!has_tmp_siblings(&path));
    }

    #[tokio::test]
    async fn fetch_config_honors_etag_304_and_on_ws_snapshot_clears_etag_for_rollback() {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _serial = poller_test_lock().lock().await;
        reset_poller_state_for_test().await;

        let cache_file = unique_temp_cache("etag");
        let cfg_a = sample_cfg(31001);
        let cfg_b = sample_cfg(31002);

        // Shared panel state: `(current_etag, current_json_body)` + recorded `If-None-Match` headers.
        let body_a = serde_json::to_string(&cfg_a).unwrap();
        let panel_state = Arc::new(StdMutex::new(("\"etag-a\"".to_string(), body_a.clone())));
        let seen_inm = Arc::new(StdMutex::new(Vec::<Option<String>>::new()));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = panel_state.clone();
        let inm_srv = seen_inm.clone();
        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let st = st_srv.clone();
                let inm_log = inm_srv.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 2048];
                    loop {
                        let n = sock.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let req_text = String::from_utf8_lossy(&buf);
                    let inm = req_text.lines().find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("if-none-match")
                            .then(|| v.trim().to_string())
                    });
                    inm_log.lock().unwrap().push(inm.clone());

                    let (etag, body) = st.lock().unwrap().clone();
                    let resp = if inm.as_deref() == Some(etag.as_str()) {
                        format!(
                            "HTTP/1.1 304 Not Modified\r\nETag: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            etag
                        )
                    } else {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            etag,
                            body.len(),
                            body
                        )
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let node_cfg = test_node_config(format!("http://{}", addr));

        // 1. Initial fetch: no If-None-Match -> 200 OK with ETag "etag-a", committed & written to cache.
        match fetch_config(&node_cfg).await {
            FetchResult::Ok { config, seq, etag } => {
                assert_eq!(config.listeners[0].port, 31001);
                let applied = try_begin_http_apply(seq, etag).expect("initial seq must apply");
                save_cache_at(&config, cache_file.clone(), Some(applied)).await;
            }
            other => panic!("expected Ok on initial fetch, got {:?}", other),
        }
        assert_eq!(load_cache_at(&cache_file).unwrap().listeners[0].port, 31001);

        // 2. Second fetch while panel still holds "etag-a": sends If-None-Match: "etag-a" -> 304 NotModified!
        match fetch_config(&node_cfg).await {
            FetchResult::NotModified => {}
            other => panic!("expected NotModified on matching ETag, got {:?}", other),
        }

        // 3. WS pushes Config B -> `record_ws_snapshot_applied()` clears `last_etag`
        //    synchronously and `save_cache_at` persists Config B.
        let ws_seq = record_ws_snapshot_applied();
        assert!(save_cache_at(&cfg_b, cache_file.clone(), Some(ws_seq)).await);
        assert_eq!(load_cache_at(&cache_file).unwrap().listeners[0].port, 31002);

        // 4. Panel rolls back to Config A ("etag-a") and WS drops: next HTTP fetch MUST NOT
        //    send stale "etag-a", so it receives 200 OK with Config A instead of bogus 304!
        let (stale_cfg, stale_seq, stale_etag) = match fetch_config(&node_cfg).await {
            FetchResult::Ok { config, seq, etag } => {
                assert_eq!(
                    config.listeners[0].port, 31001,
                    "rollback to Config A after WS snapshot B must return 200 OK, not 304"
                );
                (config, seq, etag)
            }
            other => panic!("expected Ok after WS snapshot ETag clear, got {:?}", other),
        };

        // 5. Simulate WS applying a newer Config B BEFORE the HTTP caller commits Config A.
        let ws_seq2 = record_ws_snapshot_applied();
        assert!(ws_seq2 > stale_seq);
        // Identical Config B skips redundant disk write (SHA-256 dedup) while still advancing `st.seq`.
        assert!(
            !save_cache_at(&cfg_b, cache_file.clone(), Some(ws_seq2)).await,
            "identical Config B must skip redundant write while advancing seq"
        );

        // 6. Stale HTTP Config A MUST be rejected by both `try_begin_http_apply` and `save_cache_at`,
        //    leaving disk cache on B (31002) and `last_etag = None` (next fetch sends no If-None-Match).
        assert!(
            try_begin_http_apply(stale_seq, stale_etag).is_none(),
            "stale HTTP fetch must not overwrite a newer WS snapshot"
        );
        assert!(
            !save_cache_at(&stale_cfg, cache_file.clone(), Some(stale_seq)).await,
            "stale HTTP fetch must not overwrite newer disk cache"
        );
        assert_eq!(load_cache_at(&cache_file).unwrap().listeners[0].port, 31002);

        match fetch_config(&node_cfg).await {
            FetchResult::Ok { config, seq, etag } => {
                assert_eq!(config.listeners[0].port, 31001);
                let applied = try_begin_http_apply(seq, etag).expect("fresh fetch must apply");
                save_cache_at(&config, cache_file.clone(), Some(applied)).await;
            }
            other => panic!(
                "expected Ok after stale rejection kept ETag clear, got {:?}",
                other
            ),
        }
        assert_eq!(load_cache_at(&cache_file).unwrap().listeners[0].port, 31001);

        let recorded = seen_inm.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec![None, Some("\"etag-a\"".to_string()), None, None],
            "If-None-Match must be sent on poll #2 and remain cleared after WS snapshots"
        );
        server.abort();
    }
}
