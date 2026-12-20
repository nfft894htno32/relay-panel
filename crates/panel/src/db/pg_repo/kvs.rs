use super::PgRepository;
use crate::db::error::DbError;
use crate::db::repo::*;
use async_trait::async_trait;

// ── KvsRepository ──

#[async_trait]
impl KvsRepository for PgRepository {
    async fn get(&self, key: &str) -> Result<Option<String>, DbError> {
        let row: Option<(String,)> = sqlx::query_as("SELECT value FROM kvs WHERE key = $1")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|(v,)| v))
    }

    async fn set(&self, key: &str, value: &str) -> Result<(), DbError> {
        // PG upsert: ON CONFLICT (key) DO UPDATE. Equivalent to SQLite's
        // INSERT OR REPLACE (which is delete-then-insert; PG's update-in-place
        // is fine here because kvs has no FK dependents).
        sqlx::query(
            "INSERT INTO kvs (key, value) VALUES ($1, $2) \
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        )
        .bind(key)
        .bind(value)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<u64, DbError> {
        let result = sqlx::query("DELETE FROM kvs WHERE key = $1")
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }

    async fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, String)>, DbError> {
        // v1.3.5: empty prefix reads directly; non-empty escapes `\`, `%`, `_` so literal `_`
        // (such as `node_status`) is never treated as a single-char wildcard and hits
        // `idx_kvs_key_pattern` (`text_pattern_ops`).
        if prefix.is_empty() {
            let rows: Vec<(String, String)> = sqlx::query_as("SELECT key, value FROM kvs")
                .fetch_all(&self.pool)
                .await?;
            return Ok(rows);
        }
        let pattern = crate::db::repo::like_prefix_pattern(prefix);
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT key, value FROM kvs WHERE key LIKE $1 ESCAPE '\\'")
                .bind(&pattern)
                .fetch_all(&self.pool)
                .await?;
        Ok(rows)
    }
}
