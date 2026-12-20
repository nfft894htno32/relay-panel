// v0.4.3 PR1: SQLite implementation of the Repository traits.
//
// All SQL that was previously inline in handler files (admin.rs, node.rs,
// config.rs, stats.rs, auth.rs, middleware.rs, ws.rs) lives here now.
// Handlers call `state.db.method()` and never write SQL directly.
//
// The SQL itself is UNCHANGED from the v0.4.2 codebase — same SQLite dialect,
// same ? placeholders, same statements. This is a pure mechanical move,
// not a rewrite. PR2 will add PgRepository with PostgreSQL-native SQL.

use sqlx::SqlitePool;
use std::sync::Arc;
use tokio::sync::{Mutex, OwnedMutexGuard};

mod announcements;
mod groups;
mod kvs;
mod rules;
mod stats;
#[cfg(test)]
mod tests;
mod traffic;
mod users;

/// v1.3.5: write transaction guard ensuring at most 1 pool connection is ever occupied by a writer.
///
/// Field declaration order is load-bearing: `tx` MUST precede `_guard` so Rust drops (and schedules
/// rollback of) the SQLite transaction BEFORE releasing the in-process async `write_lock`.
pub(super) struct SqliteWriteTx {
    tx: sqlx::Transaction<'static, sqlx::Sqlite>,
    _guard: OwnedMutexGuard<()>,
}

impl SqliteWriteTx {
    pub(super) async fn commit(self) -> Result<(), sqlx::Error> {
        let Self { tx, _guard } = self;
        let res = tx.commit().await;
        drop(_guard);
        res
    }

    pub(super) async fn rollback(self) -> Result<(), sqlx::Error> {
        let Self { tx, _guard } = self;
        let res = tx.rollback().await;
        drop(_guard);
        res
    }
}

impl std::ops::Deref for SqliteWriteTx {
    type Target = sqlx::SqliteConnection;

    fn deref(&self) -> &Self::Target {
        &self.tx
    }
}

impl std::ops::DerefMut for SqliteWriteTx {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.tx
    }
}

pub struct SqliteRepository {
    pub(super) pool: SqlitePool,
    /// v1.3.5: serialize in-process SQLite writers BEFORE borrowing a connection from `pool`,
    /// guaranteeing concurrent writers occupy at most 1 of the 5 pool connections while the
    /// remaining 4 connections stay dedicated to non-blocking WAL readers.
    write_lock: Arc<Mutex<()>>,
}

impl SqliteRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            pool,
            write_lock: Arc::new(Mutex::new(())),
        }
    }

    /// v1.2.12 / v1.3.5: open a serialized write transaction (`BEGIN IMMEDIATE`).
    /// Acquires `write_lock` BEFORE checking out a connection from `pool` so bursts of
    /// heartbeats/traffic reports can never exhaust all 5 pool connections and starve readers.
    pub(super) async fn begin_write(&self) -> Result<SqliteWriteTx, sqlx::Error> {
        let guard = self.write_lock.clone().lock_owned().await;
        let tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        Ok(SqliteWriteTx { tx, _guard: guard })
    }
}

// ── Aggregate Repository ──
//
// The aggregate trait has no methods of its own — it just combines the domain
// traits. A blanket impl for any type satisfying all supertraits would work,
// but spelling it out keeps the impl block discoverable and avoids coherence
// surprises when PgRepository is added in PR2.
#[async_trait::async_trait]
impl super::repo::Repository for SqliteRepository {}

#[cfg(test)]
mod write_lock_tests {
    use super::*;
    use crate::config::SqliteSynchronous;
    use crate::db::init::init_db_with_synchronous;
    use crate::db::repo::KvsRepository;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// v1.3.5: even when 10 writers contend simultaneously on a 5-connection SQLite WAL pool,
    /// queued writers wait on `write_lock` before borrowing from `pool`, so concurrent WAL readers
    /// complete immediately on the remaining 4 connections without `PoolTimedOut`.
    #[tokio::test]
    async fn concurrent_writers_do_not_exhaust_pool_or_starve_wal_readers() {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "rp-wal-isolation-{}-{}-{}",
            std::process::id(),
            nanos,
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let url = format!("sqlite:{}?mode=rwc", dir.join("wal.db").display());

        let pool = init_db_with_synchronous(&url, SqliteSynchronous::Normal)
            .await
            .unwrap();
        let repo = Arc::new(SqliteRepository::new(pool.clone()));
        repo.set("seed_key", "seed_val").await.unwrap();

        // Hold one active write transaction, and park 8 more writers behind it (> 5 pool connections!).
        let tx_holder = repo.begin_write().await.unwrap();
        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut writer_handles = Vec::new();
        for i in 0..8 {
            let r = repo.clone();
            let s = started_tx.clone();
            writer_handles.push(tokio::spawn(async move {
                let _ = s.send(i);
                let mut tx = r.begin_write().await.unwrap();
                sqlx::query("INSERT OR REPLACE INTO kvs (key, value) VALUES (?, ?)")
                    .bind(format!("w:{i}"))
                    .bind("ok")
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
            }));
        }
        for _ in 0..8 {
            started_rx.recv().await.unwrap();
        }
        // Let the 8 spawned writers park on `begin_write()`.
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        // While 1 writer holds `BEGIN IMMEDIATE` and 8 writers are queued, 4 concurrent WAL reads
        // must still acquire pool connections and finish immediately.
        let mut read_handles = Vec::new();
        for _ in 0..4 {
            let r = repo.clone();
            read_handles.push(tokio::spawn(async move {
                tokio::time::timeout(Duration::from_secs(1), r.get("seed_key"))
                    .await
                    .expect("WAL reader must not be starved by queued writers")
                    .unwrap()
            }));
        }
        for h in read_handles {
            assert_eq!(h.await.unwrap().as_deref(), Some("seed_val"));
        }

        // Release the active write transaction; all 8 queued writers now drain cleanly.
        tx_holder.commit().await.unwrap();
        for h in writer_handles {
            h.await.unwrap();
        }
        assert_eq!(repo.get("w:7").await.unwrap().as_deref(), Some("ok"));
        pool.close().await;
    }
}
