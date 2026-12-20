//! Node traffic + status-key service logic.
//!
//! Extracted from `api/node.rs` so the business rules (traffic-report overflow
//! pre-check + batch-result interpretation, legacy status-key cleanup) live
//! behind the `Repository` trait and are unit-testable without the HTTP layer. The handlers keep only the node-compat wire format
//! (business `code` in the JSON body, GeoIP fire-and-forget, status JSON
//! assembly).

use std::collections::{BTreeSet, HashSet};
use std::sync::Mutex;

use crate::db::error::DbError;
use crate::db::repo::TrafficEntryResult;
use crate::db::Repository;
use crate::service::node_traffic::NodeTrafficLocks;
use relay_shared::protocol::TrafficEntry;

/// Outcome of applying a node traffic report. The handler maps each variant to
/// the node-compat wire response (business `code` in the JSON body).
#[derive(Debug)]
pub enum TrafficReportError {
    /// One or more entries (or their cumulative effect) overflow i64. Maps to a
    /// uniform 400 — never echoes a rule_id.
    Overflow,
    /// One or more rules are missing OR belong to another group. Deliberately
    /// indistinguishable (closes the rule-id existence oracle). Maps to a
    /// uniform 403.
    Unavailable,
    Database(DbError),
}

/// Apply a node's traffic report atomically.
///
/// Business rules (all preserved from the original handler):
///   - Pre-validate obvious overflow before opening a transaction (cheap path;
///     the DB layer re-checks the cumulative case).
///   - The whole batch is one atomic transaction inside `apply_traffic_batch`;
///     any non-Ok entry rolls back the whole batch.
///   - A rule missing OR foreign → [`TrafficReportError::Unavailable`] (uniform,
///     no oracle). Overflow → [`TrafficReportError::Overflow`].
///
/// Heavy lifting (ownership check, per-rule/per-user cumulative overflow,
/// duplicate rule_id aggregation) lives in `Repository::apply_traffic_batch`.
///
/// v1.2.12: with a `batch_id`, a batch already applied is acknowledged again
/// (`Ok`) without being billed a second time, and `acked_batch_id` (the node's
/// previous, acknowledged batch) is forgotten — see
/// `Repository::apply_traffic_batch_with_id`.
pub async fn apply_traffic_report(
    db: &dyn Repository,
    group_id: i64,
    batch_id: Option<&str>,
    acked_batch_id: Option<&str>,
    reports: &[TrafficEntry],
) -> Result<(), TrafficReportError> {
    // Pre-validate obvious overflow before starting a transaction. The message
    // the handler emits must stay generic — it's the node's OWN reported id, so
    // it leaks nothing, but we keep it uniform for consistency.
    for entry in reports {
        let sum = entry
            .upload
            .checked_add(entry.download)
            .ok_or(TrafficReportError::Overflow)?;
        if sum > i64::MAX as u64 {
            return Err(TrafficReportError::Overflow);
        }
    }

    // apply_traffic_batch returns Ok(vec![result]) even on rejection; the
    // element(s) tell us which uniform response to send.
    let results = db
        .apply_traffic_batch_with_id(group_id, batch_id, acked_batch_id, reports)
        .await
        .map_err(TrafficReportError::Database)?;

    if results
        .iter()
        .any(|r| matches!(r, TrafficEntryResult::AlreadyApplied))
    {
        tracing::info!(
            "report_traffic: group {} re-sent batch {} that was already applied; acknowledged, not billed again",
            group_id,
            batch_id.unwrap_or("?")
        );
        return Ok(());
    }

    // Any non-Ok result is a whole-batch rejection (rolled back inside).
    if results
        .iter()
        .any(|r| matches!(r, TrafficEntryResult::Unavailable))
    {
        return Err(TrafficReportError::Unavailable);
    }
    if results
        .iter()
        .any(|r| matches!(r, TrafficEntryResult::Overflow))
    {
        return Err(TrafficReportError::Overflow);
    }
    Ok(())
}

/// Delete the legacy per-group status key for `group_id` if its stored
/// public_ip matches `ip`. This cleans up the ghost entry left when a node
/// upgrades from pre-v0.3.1 (no node_id) to v0.3.1+ (per-node key).
///
/// Safety: only matches on public_ip, so a DIFFERENT physical node still
/// running an old version (different IP, same group) is NOT deleted — it keeps
/// reporting into its legacy key until it too upgrades.
///
/// v1.3.5: caches confirmed absence in `legacy_status_absent` (`Ok(None)`, or IP match +
/// successful `db.delete`) so steady-state heartbeats never re-query `node_status:{group_id}`,
/// and serializes deletion under `NodeTrafficLocks`.
pub async fn cleanup_legacy_status(
    db: &dyn Repository,
    locks: &NodeTrafficLocks,
    legacy_status_absent: &Mutex<HashSet<i64>>,
    group_id: i64,
    ip: &str,
) {
    if legacy_status_absent
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&group_id)
    {
        return;
    }

    let legacy_node_key = group_id.to_string();
    let guard = locks.lock(&legacy_node_key).await;

    if legacy_status_absent
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&group_id)
    {
        locks.remove_if_uncontended(&legacy_node_key, &guard).await;
        return;
    }

    let legacy_key = format!("node_status:{}", group_id);
    // Read the legacy value; only delete if its public_ip matches this node.
    let value = match db.get(&legacy_key).await {
        Ok(Some(v)) => v,
        Ok(None) => {
            legacy_status_absent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(group_id);
            locks.remove_if_uncontended(&legacy_node_key, &guard).await;
            return;
        }
        Err(e) => {
            tracing::warn!("cleanup_legacy_status: kvs get failed: {}", e);
            locks.remove_if_uncontended(&legacy_node_key, &guard).await;
            return;
        }
    };
    let matches_ip = serde_json::from_str::<serde_json::Value>(&value)
        .ok()
        .and_then(|v| v.get("public_ip").and_then(|p| p.as_str()).map(|p| p == ip))
        .unwrap_or(false);
    if matches_ip {
        match db.delete(&legacy_key).await {
            Ok(_) => {
                legacy_status_absent
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(group_id);
                tracing::info!(
                    "cleaned up legacy node_status:{} (upgraded node_id, same public_ip {})",
                    group_id,
                    ip
                );
            }
            Err(e) => {
                tracing::warn!("cleanup_legacy_status: kvs delete failed: {}", e);
            }
        }
    }
    locks.remove_if_uncontended(&legacy_node_key, &guard).await;
}

/// Delete every node_status row of `group_id`: the per-node keys
/// (`node_status:{gid}:{node_id}`) and the legacy per-group one
/// (`node_status:{gid}`). For when the group itself is deleted — its nodes can
/// no longer report (the token is gone), so the rows could only sit there,
/// offline, until the stale sweep took them a day later.
///
/// Matches the exact group segment, so group 1 never takes group 10's rows
/// with it. Returns how many rows were deleted.
///
/// v1.3.5: acquires `NodeTrafficLocks` per `node_key` before deleting KVS keys and cleans up
/// uncontended lock entries while holding each guard.
pub async fn remove_group_status(
    db: &dyn Repository,
    locks: &NodeTrafficLocks,
    group_id: i64,
) -> Result<u64, DbError> {
    let gid_str = group_id.to_string();
    let gid_colon = format!("{gid_str}:");

    let mut node_keys: BTreeSet<String> = BTreeSet::new();
    let status_legacy = format!("node_status:{group_id}");
    for (key, _) in db.scan_prefix(&status_legacy).await? {
        if let Some(nk) = key.strip_prefix("node_status:") {
            if nk == gid_str || nk.starts_with(&gid_colon) {
                node_keys.insert(nk.to_string());
            }
        }
    }
    let label_prefix = format!("{}{}:", crate::service::node_labels::LABEL_PREFIX, group_id);
    for (key, _) in db.scan_prefix(&label_prefix).await? {
        if let Some(nk) = key.strip_prefix(crate::service::node_labels::LABEL_PREFIX) {
            if nk.starts_with(&gid_colon) {
                node_keys.insert(nk.to_string());
            }
        }
    }
    let traffic_legacy = format!(
        "{}{}",
        crate::service::node_traffic::NODE_TRAFFIC_PREFIX,
        group_id
    );
    for (key, _) in db.scan_prefix(&traffic_legacy).await? {
        if let Some(nk) = key.strip_prefix(crate::service::node_traffic::NODE_TRAFFIC_PREFIX) {
            if nk == gid_str || nk.starts_with(&gid_colon) {
                node_keys.insert(nk.to_string());
            }
        }
    }

    let mut removed = 0;
    for node_key in node_keys {
        let guard = locks.lock(&node_key).await;
        removed += db.delete(&format!("node_status:{node_key}")).await?;
        if node_key.starts_with(&gid_colon) {
            removed += db
                .delete(&format!(
                    "{}{}",
                    crate::service::node_labels::LABEL_PREFIX,
                    node_key
                ))
                .await?;
        }
        removed += crate::service::node_traffic::delete_record(db, &node_key).await?;
        locks.remove_if_uncontended(&node_key, &guard).await;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::sqlite_repo::SqliteRepository;
    use sqlx::sqlite::{SqlitePool, SqlitePoolOptions};

    /// Minimal in-memory DB with just the kvs table (all the status functions
    /// touch). Faster than full fresh_pool and isolates these tests from the
    /// schema migrations.
    async fn kvs_pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query("CREATE TABLE kvs (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            .execute(&pool)
            .await
            .unwrap();
        pool
    }

    /// Wrap a kvs-only pool in a SqliteRepository so the service-layer helpers
    /// (cleanup_legacy_status) can be exercised via the
    /// Repository trait the same way the production code does.
    fn repo(pool: &SqlitePool) -> SqliteRepository {
        SqliteRepository::new(pool.clone())
    }

    /// Helper: insert a status row with the given key + public_ip + last_seen.
    async fn put_status(pool: &SqlitePool, key: &str, public_ip: Option<&str>, last_seen: &str) {
        let v = serde_json::json!({
            "public_ip": public_ip,
            "last_seen": last_seen,
            "cpu": 10.0,
        });
        sqlx::query("INSERT OR REPLACE INTO kvs (key, value) VALUES (?, ?)")
            .bind(key)
            .bind(v.to_string())
            .execute(pool)
            .await
            .unwrap();
    }
    async fn exists(pool: &SqlitePool, key: &str) -> bool {
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM kvs WHERE key=?")
            .bind(key)
            .fetch_one(pool)
            .await
            .unwrap();
        n > 0
    }

    /// Legacy key with the SAME public_ip is cleaned up when the upgraded node
    /// reports. This is the core fix: a node that moved from
    /// node_status:{gid} to node_status:{gid}:{node_id} must take its old
    /// ghost entry with it.
    #[tokio::test]
    async fn legacy_status_same_ip_is_cleaned() {
        let pool = kvs_pool().await;
        let locks = NodeTrafficLocks::new();
        let absent = Mutex::new(HashSet::new());
        put_status(
            &pool,
            "node_status:5",
            Some("1.2.3.4"),
            "2026-01-01T00:00:00Z",
        )
        .await;
        cleanup_legacy_status(&repo(&pool), &locks, &absent, 5, "1.2.3.4").await;
        assert!(
            !exists(&pool, "node_status:5").await,
            "legacy entry with matching IP must be deleted"
        );
        assert!(
            absent.lock().unwrap().contains(&5),
            "deleted legacy key must mark group_id absent"
        );
    }

    /// Legacy key with a DIFFERENT public_ip must NOT be deleted — it belongs
    /// to a different physical node still running an old version.
    #[tokio::test]
    async fn legacy_status_different_ip_is_kept() {
        let pool = kvs_pool().await;
        let locks = NodeTrafficLocks::new();
        let absent = Mutex::new(HashSet::new());
        put_status(
            &pool,
            "node_status:5",
            Some("9.9.9.9"),
            "2026-01-01T00:00:00Z",
        )
        .await;
        cleanup_legacy_status(&repo(&pool), &locks, &absent, 5, "1.2.3.4").await;
        assert!(
            exists(&pool, "node_status:5").await,
            "legacy entry with a DIFFERENT IP must be kept (another node)"
        );
        assert!(
            !absent.lock().unwrap().contains(&5),
            "different-IP legacy entry must NOT mark group_id absent"
        );
    }

    /// No legacy key at all → cleanup is a no-op (no error, nothing deleted).
    #[tokio::test]
    async fn legacy_cleanup_noop_when_absent() {
        let pool = kvs_pool().await;
        let locks = NodeTrafficLocks::new();
        let absent = Mutex::new(HashSet::new());
        cleanup_legacy_status(&repo(&pool), &locks, &absent, 5, "1.2.3.4").await;
        assert!(absent.lock().unwrap().contains(&5));
    }

    /// An offline node's row is never removed by `cleanup_legacy_status`: a
    /// report from another node leaves sibling per-node rows untouched.
    #[tokio::test]
    async fn long_offline_status_is_kept_and_still_offline() {
        let pool = kvs_pool().await;
        let locks = NodeTrafficLocks::new();
        let absent = Mutex::new(HashSet::new());
        let old = (chrono::Utc::now() - chrono::Duration::days(30)).to_rfc3339();
        let fresh = chrono::Utc::now().to_rfc3339();
        put_status(&pool, "node_status:1:old", Some("1.1.1.1"), &old).await;
        put_status(&pool, "node_status:1:new", Some("2.2.2.2"), &fresh).await;
        // The only cleanup that runs on a report removes the reporting node's
        // own legacy key; it must leave other nodes' rows alone.
        cleanup_legacy_status(&repo(&pool), &locks, &absent, 1, "2.2.2.2").await;
        assert!(
            exists(&pool, "node_status:1:old").await,
            "a node offline for 30 days must still be listed"
        );
        assert!(exists(&pool, "node_status:1:new").await);
        let (value,): (String,) =
            sqlx::query_as("SELECT value FROM kvs WHERE key='node_status:1:old'")
                .fetch_one(&pool)
                .await
                .unwrap();
        let v: serde_json::Value = serde_json::from_str(&value).unwrap();
        assert_eq!(v["last_seen"].as_str().unwrap(), old, "last_seen untouched");
    }

    /// The overflow pre-check rejects an entry whose upload+download overflows
    /// u64 BEFORE touching the DB (the kvs-only pool has no forward_rules table,
    /// so reaching apply_traffic_batch would error — proving the early return).
    #[tokio::test]
    async fn apply_traffic_report_rejects_overflow_before_db() {
        let pool = kvs_pool().await;
        let err = apply_traffic_report(
            &repo(&pool),
            10,
            None,
            None,
            &[TrafficEntry {
                rule_id: 100,
                upload: u64::MAX,
                download: 1,
            }],
        )
        .await
        .expect_err("overflow must be rejected");
        assert!(matches!(err, TrafficReportError::Overflow));
    }

    /// A sum that exceeds i64::MAX (but does not overflow u64) is also rejected.
    #[tokio::test]
    async fn apply_traffic_report_rejects_above_i64_max() {
        let pool = kvs_pool().await;
        let err = apply_traffic_report(
            &repo(&pool),
            10,
            None,
            None,
            &[TrafficEntry {
                rule_id: 100,
                upload: i64::MAX as u64,
                download: 1,
            }],
        )
        .await
        .expect_err("sum above i64::MAX must be rejected");
        assert!(matches!(err, TrafficReportError::Overflow));
    }
}
