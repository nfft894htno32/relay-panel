//! v1.3.5: Shared single-node cleanup routine for manual `DELETE /nodes/{group_id}`
//! and scheduled retention pruning (`history_prune::prune_stale_nodes_and_geoip`).

use std::collections::HashSet;

use chrono::{DateTime, Utc};

use crate::api::stats::{public_ips_from_status_json, status_last_seen};
use crate::api::AppState;
use crate::db::error::DbError;
use crate::service::node_traffic::NodeTrafficGuard;

fn resolve_keys(group_id: i64, node_id: Option<&str>) -> (Option<&str>, String, String) {
    let clean_nid = node_id.map(str::trim).filter(|s| !s.is_empty());
    let (status_key, node_key) = match clean_nid {
        Some(nid) => (
            format!("node_status:{group_id}:{nid}"),
            format!("{group_id}:{nid}"),
        ),
        None => (format!("node_status:{group_id}"), format!("{group_id}")),
    };
    (clean_nid, status_key, node_key)
}

/// v1.3.5: Remove a node's `node_status:*`, unshared `geoip:*`, `node_traffic:*`, lock entry,
/// and `node_label:*` under `node_traffic_locks`, then record an audit entry.
///
/// Returns `Ok(0)` without writing an audit entry when the `node_status:*` row did not exist.
pub async fn remove_node(
    state: &AppState,
    group_id: i64,
    node_id: Option<&str>,
    actor_id: Option<i64>,
    audit_action: &str,
) -> Result<u64, DbError> {
    let (clean_nid, status_key, node_key) = resolve_keys(group_id, node_id);
    let guard = state.node_traffic_locks.lock(&node_key).await;
    // v1.3.5: propagate transient DB read errors (matching prune_stale_node_if_expired)
    // instead of swallowing them and skipping unshared geoip:{ip} cleanup.
    let raw_status = match state.db.get(&status_key).await {
        Ok(val) => val,
        Err(e) => {
            state
                .node_traffic_locks
                .remove_if_uncontended(&node_key, &guard)
                .await;
            return Err(e);
        }
    };
    remove_node_with_guard(
        state,
        group_id,
        clean_nid,
        &status_key,
        &node_key,
        raw_status,
        guard,
        actor_id,
        audit_action,
    )
    .await
}

/// v1.3.5: Prune an offline node only if, AFTER acquiring its per-node lock, it still has no live
/// WebSocket control channel and its latest stored `last_seen` is parseable and strictly `< cutoff`.
pub async fn prune_stale_node_if_expired(
    state: &AppState,
    group_id: i64,
    node_id: Option<&str>,
    cutoff: DateTime<Utc>,
) -> Result<u64, DbError> {
    let (clean_nid, status_key, node_key) = resolve_keys(group_id, node_id);
    let guard = state.node_traffic_locks.lock(&node_key).await;

    if let Some(nid) = clean_nid {
        if state
            .node_connections
            .connected_nodes()
            .await
            .contains(&(group_id, nid.to_string()))
        {
            // v1.3.5: release uncontended lock entry on skip so sweeps don't leak map entries.
            state
                .node_traffic_locks
                .remove_if_uncontended(&node_key, &guard)
                .await;
            return Ok(0);
        }
    }

    let raw_status = match state.db.get(&status_key).await {
        Ok(Some(raw)) => raw,
        Ok(None) => {
            state
                .node_traffic_locks
                .remove_if_uncontended(&node_key, &guard)
                .await;
            return Ok(0);
        }
        Err(e) => {
            // v1.3.5: avoid leaving an orphan lock entry when the status lookup errors.
            state
                .node_traffic_locks
                .remove_if_uncontended(&node_key, &guard)
                .await;
            return Err(e);
        }
    };

    // Corrupt / missing `last_seen` or a fresh heartbeat that landed while waiting for `guard` -> skip.
    let Some(last_seen) = status_last_seen(&raw_status) else {
        // v1.3.5: prevent corrupt/unparseable offline rows from pinning lock entries permanently.
        state
            .node_traffic_locks
            .remove_if_uncontended(&node_key, &guard)
            .await;
        return Ok(0);
    };
    if last_seen >= cutoff {
        // v1.3.5: release uncontended lock entry when a concurrent heartbeat refreshed last_seen.
        state
            .node_traffic_locks
            .remove_if_uncontended(&node_key, &guard)
            .await;
        return Ok(0);
    }

    remove_node_with_guard(
        state,
        group_id,
        clean_nid,
        &status_key,
        &node_key,
        Some(raw_status),
        guard,
        None,
        "prune_stale_node",
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn remove_node_with_guard(
    state: &AppState,
    group_id: i64,
    clean_nid: Option<&str>,
    status_key: &str,
    node_key: &str,
    raw_status: Option<String>,
    guard: NodeTrafficGuard,
    actor_id: Option<i64>,
    audit_action: &str,
) -> Result<u64, DbError> {
    let deleted = state.db.delete(status_key).await?;
    if deleted == 0 {
        state
            .node_traffic_locks
            .remove_if_uncontended(node_key, &guard)
            .await;
        return Ok(0);
    }

    if clean_nid.is_none() {
        state
            .legacy_status_absent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(group_id);
    }

    // v1.3.5: delete `geoip:{ip}` ONLY when no remaining `node_status:*` row still references `ip`
    // (protects reinstalled nodes on the same VPS or sibling nodes behind shared NAT).
    if let Some(ips) = raw_status
        .as_deref()
        .and_then(public_ips_from_status_json)
        .filter(|v| !v.is_empty())
    {
        match state.db.scan_prefix("node_status:").await {
            Ok(remaining_rows) => {
                let mut still_referenced: HashSet<String> = HashSet::new();
                for (_, val) in &remaining_rows {
                    if let Some(rem_ips) = public_ips_from_status_json(val) {
                        still_referenced.extend(rem_ips);
                    }
                }
                for ip in &ips {
                    if still_referenced.contains(ip) {
                        continue;
                    }
                    let geoip_key = format!("geoip:{ip}");
                    match state.db.delete(&geoip_key).await {
                        Ok(n) if n > 0 => {
                            tracing::info!(
                                "deleted geoip cache {} ({} row(s)) for node status {}",
                                geoip_key,
                                n,
                                status_key
                            );
                        }
                        Ok(_) => {}
                        Err(e) => {
                            tracing::warn!(
                                "failed to delete geoip cache {} during node status {} cleanup: {}",
                                geoip_key,
                                status_key,
                                e
                            );
                        }
                    }
                }
            }
            Err(e) => {
                tracing::warn!(
                    "node_cleanup: scan_prefix(node_status:) failed ({}); skipping geoip delete to protect sibling nodes",
                    e
                );
            }
        }
    }

    if let Err(e) = crate::service::node_traffic::delete_record(state.db.as_ref(), node_key).await {
        tracing::warn!(
            "node_cleanup: removing traffic record {} failed: {}",
            node_key,
            e
        );
    }

    if let Some(nid) = clean_nid {
        if let Err(e) =
            crate::service::node_labels::set_label(state.db.as_ref(), group_id, nid, None).await
        {
            tracing::warn!(
                "node_cleanup: removing label for {}:{} failed: {}",
                group_id,
                nid,
                e
            );
        }
    }

    state
        .node_traffic_locks
        .remove_if_uncontended(node_key, &guard)
        .await;
    drop(guard);

    tracing::info!(
        action = audit_action,
        status_key = status_key,
        "removed node status record"
    );
    crate::service::audit::record(
        state,
        actor_id,
        audit_action,
        "node",
        clean_nid.unwrap_or(""),
        &format!(
            "分组 {}",
            crate::service::audit::group_label(state, group_id).await
        ),
    )
    .await;

    Ok(deleted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{diagnose::DiagnoseRegistry, system::ReleaseCache, ws::NodeConnections};
    use crate::config::Config;
    use crate::db::sqlite_repo::SqliteRepository;
    use crate::service::node_traffic::NodeTrafficLocks;
    use sqlx::sqlite::SqlitePoolOptions;
    use std::sync::Arc;

    async fn test_state() -> AppState {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query(crate::db::schema::SCHEMA_SQL)
            .execute(&pool)
            .await
            .unwrap();
        AppState {
            db: Arc::new(SqliteRepository::new(pool)),
            config: Config {
                database_path: "sqlite::memory:".into(),
                listen: "127.0.0.1:0".into(),
                key: "test-key".into(),
                jwt_secret: "a".repeat(32),
                public_dir: String::new(),
                public_panel_url: String::new(),
                cors_origins: vec![],
                geoip_enabled: false,
                geoip_cache_ttl: 604_800,
                sqlite_synchronous: Default::default(),
                node_status_retention_days: 30,
            },
            release_cache: ReleaseCache::new(),
            node_connections: NodeConnections::new(),
            diagnose: DiagnoseRegistry::new(),
            geoip_in_flight: Arc::new(tokio::sync::Mutex::new(HashSet::new())),
            node_traffic_locks: NodeTrafficLocks::new(),
            legacy_status_absent: Arc::new(std::sync::Mutex::new(HashSet::new())),
        }
    }

    /// v1.3.5: every early-return skip branch in `prune_stale_node_if_expired`
    /// (WS live, corrupt JSON `last_seen`, fresh `last_seen >= cutoff`) must release
    /// its uncontended `node_traffic_locks` entry rather than accumulating permanently.
    #[tokio::test]
    async fn prune_stale_node_if_expired_releases_lock_entries_on_skip_branches() {
        let state = test_state().await;
        let now = Utc::now();
        let cutoff = now - chrono::Duration::days(30);
        let old_ts = (now - chrono::Duration::days(45)).to_rfc3339();
        let fresh_ts = (now - chrono::Duration::days(5)).to_rfc3339();

        // 1. WS-connected stale node -> skipped, lock entry removed.
        state
            .db
            .set(
                "node_status:7:ws_live",
                &serde_json::json!({"node_id":"ws_live","last_seen":old_ts}).to_string(),
            )
            .await
            .unwrap();
        let (_conn_id, _rx) = state
            .node_connections
            .register(7, Some("ws_live".into()))
            .await;
        assert_eq!(
            prune_stale_node_if_expired(&state, 7, Some("ws_live"), cutoff)
                .await
                .unwrap(),
            0
        );
        assert_eq!(state.node_traffic_locks.tracked_len().await, 0);
        assert!(state
            .db
            .get("node_status:7:ws_live")
            .await
            .unwrap()
            .is_some());

        // 2. Corrupt / unparseable `last_seen` -> skipped, lock entry removed.
        state
            .db
            .set(
                "node_status:7:corrupt",
                r#"{"node_id":"corrupt","last_seen":"not-a-date"}"#,
            )
            .await
            .unwrap();
        assert_eq!(
            prune_stale_node_if_expired(&state, 7, Some("corrupt"), cutoff)
                .await
                .unwrap(),
            0
        );
        assert_eq!(state.node_traffic_locks.tracked_len().await, 0);
        assert!(state
            .db
            .get("node_status:7:corrupt")
            .await
            .unwrap()
            .is_some());

        // 3. Fresh heartbeat >= cutoff -> skipped, lock entry removed.
        state
            .db
            .set(
                "node_status:7:fresh",
                &serde_json::json!({"node_id":"fresh","last_seen":fresh_ts}).to_string(),
            )
            .await
            .unwrap();
        assert_eq!(
            prune_stale_node_if_expired(&state, 7, Some("fresh"), cutoff)
                .await
                .unwrap(),
            0
        );
        assert_eq!(state.node_traffic_locks.tracked_len().await, 0);
        assert!(state.db.get("node_status:7:fresh").await.unwrap().is_some());

        // 4. Stale offline node -> deleted along with unshared geoip, lock entry removed.
        state
            .db
            .set(
                "node_status:7:stale",
                &serde_json::json!({"node_id":"stale","last_seen":old_ts,"public_ipv4":"198.51.100.7"}).to_string(),
            )
            .await
            .unwrap();
        state
            .db
            .set(
                "geoip:198.51.100.7",
                r#"{"country_code":"JP","cached_at":1}"#,
            )
            .await
            .unwrap();
        assert_eq!(
            prune_stale_node_if_expired(&state, 7, Some("stale"), cutoff)
                .await
                .unwrap(),
            1
        );
        assert_eq!(state.node_traffic_locks.tracked_len().await, 0);
        assert!(state.db.get("node_status:7:stale").await.unwrap().is_none());
        assert!(state.db.get("geoip:198.51.100.7").await.unwrap().is_none());
    }
}
