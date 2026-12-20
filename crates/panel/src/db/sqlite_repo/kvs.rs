use super::SqliteRepository;
use crate::db::error::DbError;
use crate::db::repo::*;
use async_trait::async_trait;

// ── KvsRepository ──

/// v1.3.5: Compute exclusive upper bound `[prefix, upper)` for SQLite `BINARY` primary-key range scan.
///
/// Succeeds whenever `prefix` is non-empty and its last character is ASCII `< 0x7F` (so incrementing
/// that trailing byte stays valid 1-byte UTF-8 and preserves exact UTF-8 `memcmp` prefix ordering).
/// Returns `None` for empty prefixes, trailing `0x7F` (`DEL`), or trailing multi-byte UTF-8 chars.
pub(crate) fn prefix_upper_bound(prefix: &str) -> Option<String> {
    let last = prefix.chars().next_back()?;
    if !last.is_ascii() || (last as u8) >= 0x7F {
        return None;
    }
    let next_char = ((last as u8) + 1) as char;
    let mut upper = prefix[..prefix.len() - 1].to_string();
    upper.push(next_char);
    Some(upper)
}

/// v1.3.5: Escape SQLite `GLOB` metacharacters (`*`, `?`, `[`) in a literal prefix and append `*`.
///
/// Used as the fallback when [`prefix_upper_bound`] returns `None`: unlike `LIKE` (which defaults to
/// case-insensitive ASCII matching and cannot use the `BINARY` primary-key index), SQLite `GLOB` is
/// natively case-sensitive `BINARY` and still uses the primary-key index on any leading literal prefix.
pub(crate) fn sqlite_glob_prefix_pattern(prefix: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + 4);
    for ch in prefix.chars() {
        match ch {
            '*' => out.push_str("[*]"),
            '?' => out.push_str("[?]"),
            '[' => out.push_str("[[]"),
            _ => out.push(ch),
        }
    }
    out.push('*');
    out
}

#[async_trait]
impl KvsRepository for SqliteRepository {
    async fn get(&self, key: &str) -> Result<Option<String>, DbError> {
        let row: Option<(String,)> = sqlx::query_as("SELECT value FROM kvs WHERE key = ?")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|(v,)| v))
    }

    async fn set(&self, key: &str, value: &str) -> Result<(), DbError> {
        // INSERT OR REPLACE is the SQLite upsert — used by report_status to
        // store node status JSON keyed by node_status:{gid}[:{node_id}].
        sqlx::query("INSERT OR REPLACE INTO kvs (key, value) VALUES (?, ?)")
            .bind(key)
            .bind(value)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<u64, DbError> {
        let result = sqlx::query("DELETE FROM kvs WHERE key = ?")
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }

    async fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, String)>, DbError> {
        // v1.3.5: avoid full-table `LIKE` scans on `kvs`.
        // 1. Empty prefix -> direct table read.
        // 2. Trailing ASCII `< 0x7F` -> half-open range `key >= ?1 AND key < ?2` on PRIMARY KEY.
        // 3. Otherwise -> `key GLOB ?1` (case-sensitive BINARY + primary-key index prefix seek).
        if prefix.is_empty() {
            let rows: Vec<(String, String)> = sqlx::query_as("SELECT key, value FROM kvs")
                .fetch_all(&self.pool)
                .await?;
            return Ok(rows);
        }
        if let Some(upper) = prefix_upper_bound(prefix) {
            let rows: Vec<(String, String)> =
                sqlx::query_as("SELECT key, value FROM kvs WHERE key >= ? AND key < ?")
                    .bind(prefix)
                    .bind(&upper)
                    .fetch_all(&self.pool)
                    .await?;
            return Ok(rows);
        }
        let pattern = sqlite_glob_prefix_pattern(prefix);
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT key, value FROM kvs WHERE key GLOB ?")
                .bind(&pattern)
                .fetch_all(&self.pool)
                .await?;
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::{prefix_upper_bound, sqlite_glob_prefix_pattern};
    use sqlx::sqlite::SqlitePoolOptions;

    #[test]
    fn prefix_upper_bound_handles_ascii_del_and_unicode_boundaries() {
        assert_eq!(prefix_upper_bound(""), None);
        assert_eq!(
            prefix_upper_bound("node_status:"),
            Some("node_status;".to_string())
        );
        assert_eq!(prefix_upper_bound("abc\x7e"), Some("abc\x7f".to_string()));
        assert_eq!(prefix_upper_bound("abc\x7f"), None);
        assert_eq!(prefix_upper_bound("节点"), None);
        assert_eq!(prefix_upper_bound("节点:"), Some("节点;".to_string()));
    }

    #[test]
    fn sqlite_glob_prefix_pattern_escapes_glob_metacharacters() {
        assert_eq!(
            sqlite_glob_prefix_pattern("a*b?c[d]e_f%g\\h"),
            "a[*]b[?]c[[]d]e_f%g\\h*"
        );
    }

    /// v1.3.5: verify SQLite's query planner uses `SEARCH` on the primary key autoindex
    /// (not `SCAN`) for both range and `GLOB` prefix queries.
    #[tokio::test]
    async fn sqlite_scan_prefix_query_plan_uses_primary_key_search_not_scan() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query("CREATE TABLE kvs (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            .execute(&pool)
            .await
            .unwrap();

        let range_plan: Vec<(i32, i32, i32, String)> = sqlx::query_as(
            "EXPLAIN QUERY PLAN SELECT key, value FROM kvs WHERE key >= ? AND key < ?",
        )
        .bind("node_status:")
        .bind("node_status;")
        .fetch_all(&pool)
        .await
        .unwrap();
        let range_detail = range_plan
            .iter()
            .map(|r| r.3.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        assert!(
            range_detail.contains("SEARCH") && !range_detail.contains("SCAN"),
            "expected primary-key SEARCH in range query plan, got: {range_detail}"
        );

        // v1.3.5: bind the GLOB pattern via `?` to match the real production query in `scan_prefix`.
        let glob_pattern = sqlite_glob_prefix_pattern("节点");
        let glob_plan: Vec<(i32, i32, i32, String)> =
            sqlx::query_as("EXPLAIN QUERY PLAN SELECT key, value FROM kvs WHERE key GLOB ?")
                .bind(&glob_pattern)
                .fetch_all(&pool)
                .await
                .unwrap();
        let glob_detail = glob_plan
            .iter()
            .map(|r| r.3.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        assert!(
            glob_detail.contains("SEARCH") && !glob_detail.contains("SCAN"),
            "expected primary-key SEARCH in GLOB fallback query plan, got: {glob_detail}"
        );
    }
}
