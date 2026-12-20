use super::SqliteRepository;
use crate::db::error::DbError;
use crate::db::repo::*;
use crate::db::schema::SCHEMA_SQL;
use relay_shared::protocol::{RuleTargetRequest, TrafficEntry};
use sqlx::sqlite::SqlitePoolOptions;

async fn repo() -> SqliteRepository {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::query(SCHEMA_SQL).execute(&pool).await.unwrap();
    SqliteRepository::new(pool)
}

async fn seed_group(db: &SqliteRepository, gid: i64) {
    sqlx::query(
        "INSERT INTO device_groups (id, name, group_type, token, uid) \
         VALUES (?, 'gin', 'in', ?, 1)",
    )
    .bind(gid)
    .bind(format!("tok-{gid}"))
    .execute(&db.pool)
    .await
    .unwrap();
}

async fn seed_group_with_range(db: &SqliteRepository, gid: i64, range: &str) {
    sqlx::query(
        "INSERT INTO device_groups (id, name, group_type, token, uid, port_range) \
         VALUES (?, 'gin', 'in', ?, 1, ?)",
    )
    .bind(gid)
    .bind(format!("tok-{gid}"))
    .bind(range)
    .execute(&db.pool)
    .await
    .unwrap();
}

// ── UserRepository ──

#[tokio::test]
async fn user_lookup_and_password_round_trip() {
    let db = repo().await;
    assert!(db.exists_by_id(1).await.unwrap());
    assert!(db.is_admin(1).await.unwrap());
    assert!(!db.exists_by_id(999_999).await.unwrap());
    assert!(!db.is_admin(999_999).await.unwrap());

    assert_eq!(db.count_placeholder_admin_password().await.unwrap(), 1);
    db.replace_placeholder_admin_password("$2b$12$realhash")
        .await
        .unwrap();
    assert_eq!(db.count_placeholder_admin_password().await.unwrap(), 0);

    let u = db.find_by_username("admin").await.unwrap().unwrap();
    assert_eq!(u.id, 1);
    assert!(u.admin);
    assert!(u.must_change_password);

    let (ver, must_change, is_admin) = db.find_auth_state_by_id(1).await.unwrap().unwrap();
    assert_eq!(ver, 0);
    assert!(must_change);
    assert!(is_admin);

    db.change_own_password(1, "$2b$12$newhash").await.unwrap();
    let (ver2, must_change2, _) = db.find_auth_state_by_id(1).await.unwrap().unwrap();
    assert_eq!(ver2, 1);
    assert!(!must_change2);
    assert_eq!(
        db.find_password_by_id(1).await.unwrap().as_deref(),
        Some("$2b$12$newhash")
    );
}

// ── GroupRepository ──

#[tokio::test]
async fn group_crud_and_sni_settings_round_trip() {
    let db = repo().await;
    db.insert_group(
        "HK-Entry",
        "in",
        "tok-hk",
        1,
        "1.2.3.4",
        "10000-20000",
        "127.0.0.1:10443",
        "203.0.113.10,198.51.100.20",
    )
    .await
    .unwrap();

    let g = db.find_by_token("tok-hk").await.unwrap().unwrap();
    assert_eq!(g.name, "HK-Entry");
    assert_eq!(g.sni_fallback_addr, "127.0.0.1:10443");
    assert_eq!(g.sni_loop_bypass_ips, "203.0.113.10,198.51.100.20");

    db.update_group_fields(
        g.id,
        &ResourceScope::All,
        Some("HK-Renamed"),
        None,
        None,
        None,
        Some("127.0.0.1:18443"),
        Some(""),
    )
    .await
    .unwrap();

    let g2 = GroupRepository::find_by_id(&db, g.id, &ResourceScope::All)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(g2.name, "HK-Renamed");
    assert_eq!(g2.sni_fallback_addr, "127.0.0.1:18443");
    assert_eq!(g2.sni_loop_bypass_ips, "");
}

// ── RuleRepository (including SNI multiplexing & batch targets) ──

#[tokio::test]
async fn rule_create_full_supports_sni_multiplexing_and_conn_controls() {
    let db = repo().await;
    seed_group(&db, 1).await;

    let id1 = db
        .create_rule_full(
            "sni-1",
            1,
            443,
            "tcp",
            Some("region-de01.example.com"),
            1,
            None,
            "direct",
            "10.0.0.1",
            443,
            &[RuleTargetRequest {
                host: "10.0.0.1".into(),
                port: 443,
                enabled: true,
            }],
            "first",
            100,
            100,
            80,
            80,
            200,
            15,
            &RuleProxyProtocol::default(),
        )
        .await
        .expect("sni-1 created");

    // Second SNI rule on same port 443 with different SNI succeeds
    let id2 = db
        .create_rule_full(
            "sni-2",
            1,
            443,
            "tcp",
            Some("region-de02.example.com"),
            1,
            None,
            "direct",
            "10.0.0.2",
            443,
            &[RuleTargetRequest {
                host: "10.0.0.2".into(),
                port: 443,
                enabled: true,
            }],
            "round_robin",
            0,
            0,
            0,
            0,
            0,
            0,
            &RuleProxyProtocol::default(),
        )
        .await
        .expect("sni-2 created");
    assert_ne!(id1, id2);

    // Duplicate SNI on same port 443 fails with PortConflict
    let dup = db
        .create_rule_full(
            "sni-dup",
            1,
            443,
            "tcp",
            Some("region-de01.example.com"),
            1,
            None,
            "direct",
            "10.0.0.3",
            443,
            &[],
            "first",
            0,
            0,
            0,
            0,
            0,
            0,
            &RuleProxyProtocol::default(),
        )
        .await;
    assert!(matches!(dup, Err(DbError::PortConflict)));

    // Plain TCP rule (no SNI) on port 443 fails with PortConflict because SNI rules occupy 443
    let plain = db
        .create_rule_full(
            "plain-443",
            1,
            443,
            "tcp",
            None,
            1,
            None,
            "direct",
            "10.0.0.4",
            443,
            &[],
            "first",
            0,
            0,
            0,
            0,
            0,
            0,
            &RuleProxyProtocol::default(),
        )
        .await;
    assert!(matches!(plain, Err(DbError::PortConflict)));

    // Pure UDP rule on port 443 succeeds (does not overlap TCP)
    let id_udp = db
        .create_rule_full(
            "udp-443",
            1,
            443,
            "udp",
            None,
            1,
            None,
            "direct",
            "10.0.0.5",
            443,
            &[],
            "first",
            0,
            0,
            0,
            0,
            0,
            0,
            &RuleProxyProtocol::default(),
        )
        .await
        .expect("udp-443 created");
    assert!(id_udp > 0);

    // Verify list_rules batch loads targets and fields
    let rules = db.list_rules(&ResourceScope::All).await.unwrap();
    assert_eq!(rules.len(), 3);
    let r1 = rules.iter().find(|r| r.id == id1).unwrap();
    assert_eq!(r1.sni.as_deref(), Some("region-de01.example.com"));
    assert_eq!(r1.per_ip_upload_limit_mbps, 80);
    assert_eq!(r1.per_ip_download_limit_mbps, 80);
    assert_eq!(r1.max_connections, 200);
    assert_eq!(r1.auto_restart_minutes, 15);
    assert_eq!(r1.targets.len(), 1);
    assert_eq!(r1.targets[0].host, "10.0.0.1");
    assert_eq!(r1.targets[0].position, 1);
}

#[tokio::test]
async fn legacy_not_null_sni_column_compatible_with_none_sni() {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let legacy_schema = SCHEMA_SQL.replace("sni TEXT,", "sni TEXT NOT NULL DEFAULT '',");
    sqlx::query(&legacy_schema).execute(&pool).await.unwrap();
    let db = SqliteRepository::new(pool);
    seed_group(&db, 1).await;

    let rid = db
        .create_rule_full(
            "raw-tcp",
            1,
            8443,
            "tcp",
            None,
            1,
            None,
            "direct",
            "10.0.0.9",
            443,
            &[
                RuleTargetRequest {
                    host: "10.0.0.9".into(),
                    port: 443,
                    enabled: true,
                },
                RuleTargetRequest {
                    host: "10.0.0.10".into(),
                    port: 443,
                    enabled: true,
                },
            ],
            "first",
            0,
            0,
            0,
            0,
            0,
            0,
            &RuleProxyProtocol::default(),
        )
        .await
        .expect("create with None sni on legacy NOT NULL sni column succeeds");

    let fetched = db
        .find_rule_by_id(rid, &ResourceScope::All)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched.sni, None);
    assert_eq!(fetched.targets.len(), 2);
    assert_eq!(fetched.targets[0].position, 1);
    assert_eq!(fetched.targets[1].position, 2);

    // Update to set SNI, then clear back to None
    let upd = RuleUpdate {
        sni: Some(Some("sub.example.com")),
        ..Default::default()
    };
    db.update_rule_full(rid, &ResourceScope::All, &upd)
        .await
        .unwrap();
    let fetched2 = db
        .find_rule_by_id(rid, &ResourceScope::All)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched2.sni.as_deref(), Some("sub.example.com"));

    let clear_upd = RuleUpdate {
        sni: Some(None),
        ..Default::default()
    };
    db.update_rule_full(rid, &ResourceScope::All, &clear_upd)
        .await
        .unwrap();
    let fetched3 = db
        .find_rule_by_id(rid, &ResourceScope::All)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched3.sni, None);
}

#[tokio::test]
async fn auto_assign_port_respects_group_range() {
    use crate::service::rules::auto_assign_port;
    let db = repo().await;
    seed_group_with_range(&db, 1, "50000-50000").await;
    let p = auto_assign_port(&db, 1, "tcp").await.unwrap();
    assert_eq!(p, 50000);
}

// ── TrafficRepository ──

#[tokio::test]
async fn apply_traffic_batch_counts_real_bytes_and_updates_stats() {
    let db = repo().await;
    seed_group(&db, 1).await;
    let rid = db
        .create_rule_full(
            "r1",
            1,
            20000,
            "tcp",
            None,
            1,
            None,
            "direct",
            "127.0.0.1",
            80,
            &[],
            "first",
            0,
            0,
            0,
            0,
            0,
            0,
            &RuleProxyProtocol::default(),
        )
        .await
        .unwrap();

    let res = db
        .apply_traffic_batch(
            1,
            &[TrafficEntry {
                rule_id: rid,
                upload: 1000,
                download: 2000,
            }],
        )
        .await
        .unwrap();
    assert_eq!(res, vec![TrafficEntryResult::Ok]);

    let r = db
        .find_rule_by_id(rid, &ResourceScope::All)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.traffic_used, 3000);
    let u = UserRepository::find_by_id(&db, 1).await.unwrap().unwrap();
    assert_eq!(u.traffic_used, 3000);
}

// ── v1.3.5: KvsRepository scan_prefix & TrafficRepository atomic writes ──

#[tokio::test]
async fn scan_prefix_matches_exact_prefix_and_escapes_wildcards() {
    let db = repo().await;
    for (k, v) in [
        ("node_status:1", "legacy-1"),
        ("node_status:1:n1", "per-node-1"),
        ("node_statusX:1", "underscore-trap-1"),
        ("nodeXstatus:1", "underscore-trap-2"),
        ("NODE_STATUS:1", "uppercase-trap"),
        ("pct%key:1", "pct-ok"),
        ("pctXkey:1", "pct-trap"),
        (r"bs\key:1", "bs-ok"),
        ("glob*?[key\x7f:1", "glob-range-ok"),
        ("glob*?[key\x7f", "glob-del-root"),
        ("glob*?[key\x7fa", "glob-del-child"),
        ("globX?[key\x7fa", "glob-del-trap"),
        ("节点状态_1", "cjk-1"),
        ("节点状态X1", "cjk-underscore-trap"),
        ("节点状态", "cjk-exact"),
        ("节点其他", "cjk-other"),
    ] {
        db.set(k, v).await.unwrap();
    }

    // Empty prefix returns every row.
    let all = db.scan_prefix("").await.unwrap();
    assert_eq!(all.len(), 16);

    let keys_of = |mut rows: Vec<(String, String)>| -> Vec<String> {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows.into_iter().map(|(k, _)| k).collect()
    };

    // Standard colon-terminated prefix: exact, case-sensitive, `_` literal.
    assert_eq!(
        keys_of(db.scan_prefix("node_status:").await.unwrap()),
        vec!["node_status:1", "node_status:1:n1"]
    );
    // Prefix containing `_` without trailing colon: does not match `nodeXstatus:1`,
    // while `node_statusX:1` starts with `node_status` so check `node_status:` vs `node_status`.
    assert_eq!(
        keys_of(db.scan_prefix("node_status").await.unwrap()),
        vec!["node_status:1", "node_status:1:n1", "node_statusX:1"]
    );
    // Literal `%` and `\`.
    assert_eq!(
        keys_of(db.scan_prefix("pct%key:").await.unwrap()),
        vec!["pct%key:1"]
    );
    assert_eq!(
        keys_of(db.scan_prefix(r"bs\key:").await.unwrap()),
        vec![r"bs\key:1"]
    );
    // Trailing 0x7F (DEL) + GLOB metacharacters (`*`, `?`, `[`) triggers SQLite GLOB fallback.
    assert_eq!(
        keys_of(db.scan_prefix("glob*?[key\x7f").await.unwrap()),
        vec!["glob*?[key\x7f", "glob*?[key\x7f:1", "glob*?[key\x7fa"]
    );
    // Trailing multi-byte UTF-8 (CJK) triggers SQLite GLOB fallback and PG LIKE escape.
    assert_eq!(
        keys_of(db.scan_prefix("节点状态").await.unwrap()),
        vec!["节点状态", "节点状态X1", "节点状态_1"]
    );
    assert_eq!(
        keys_of(db.scan_prefix("节点状态_").await.unwrap()),
        vec!["节点状态_1"]
    );
}

#[tokio::test]
async fn apply_status_report_commits_all_and_rolls_back_on_failure() {
    let db = repo().await;
    seed_group(&db, 1).await;

    let sample = NodeMetricSample {
        node_id: "n1".into(),
        group_id: 1,
        hour_ts: "2026-10-15 12:00:00".into(),
        cpu: 25.0,
        mem: 40.0,
        connections: 12,
    };
    let writes = StatusReportWrites {
        status_key: "node_status:1:n1",
        status_json: r#"{"node_id":"n1","cpu":25.0}"#,
        traffic_record: Some(("node_traffic:1:n1", r#"{"total_bytes":1000}"#)),
        metrics: Some(&sample),
    };
    db.apply_status_report(&writes).await.unwrap();

    assert_eq!(
        db.get("node_status:1:n1").await.unwrap().as_deref(),
        Some(r#"{"node_id":"n1","cpu":25.0}"#)
    );
    assert_eq!(
        db.get("node_traffic:1:n1").await.unwrap().as_deref(),
        Some(r#"{"total_bytes":1000}"#)
    );
    let metrics = db
        .query_node_metrics("2026-10-15 00:00:00", false)
        .await
        .unwrap();
    assert_eq!(metrics.len(), 1);
    assert_eq!(metrics[0].conn_max, 12);

    // Drop `node_metrics_history` so the 3rd statement in `apply_status_report` fails;
    // the entire transaction must roll back, leaving both KVS keys untouched.
    sqlx::query("DROP TABLE node_metrics_history")
        .execute(&db.pool)
        .await
        .unwrap();
    let bad_writes = StatusReportWrites {
        status_key: "node_status:1:n2",
        status_json: r#"{"node_id":"n2","cpu":99.0}"#,
        traffic_record: Some(("node_traffic:1:n2", r#"{"total_bytes":9999}"#)),
        metrics: Some(&NodeMetricSample {
            node_id: "n2".into(),
            ..sample
        }),
    };
    assert!(db.apply_status_report(&bad_writes).await.is_err());
    assert!(
        db.get("node_status:1:n2").await.unwrap().is_none(),
        "status_key write must roll back when metrics write fails"
    );
    assert!(
        db.get("node_traffic:1:n2").await.unwrap().is_none(),
        "traffic_record write must roll back when metrics write fails"
    );
}

#[tokio::test]
async fn apply_traffic_batch_coalesces_same_owner_and_sorts_rules() {
    let db = repo().await;
    seed_group(&db, 1).await;
    sqlx::query(
        "INSERT INTO users (id, username, password, admin) VALUES (2, 'bob', '$2b$04$hash', 0)",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    let r1 = db
        .create_rule_full(
            "r1",
            1,
            20001,
            "tcp",
            None,
            1,
            None,
            "direct",
            "127.0.0.1",
            80,
            &[],
            "first",
            0,
            0,
            0,
            0,
            0,
            0,
            &RuleProxyProtocol::default(),
        )
        .await
        .unwrap();
    let r2 = db
        .create_rule_full(
            "r2",
            2,
            20002,
            "tcp",
            None,
            1,
            None,
            "direct",
            "127.0.0.1",
            81,
            &[],
            "first",
            0,
            0,
            0,
            0,
            0,
            0,
            &RuleProxyProtocol::default(),
        )
        .await
        .unwrap();
    let r3 = db
        .create_rule_full(
            "r3",
            1,
            20003,
            "tcp",
            None,
            1,
            None,
            "direct",
            "127.0.0.1",
            82,
            &[],
            "first",
            0,
            0,
            0,
            0,
            0,
            0,
            &RuleProxyProtocol::default(),
        )
        .await
        .unwrap();

    // Feed out-of-order + duplicate rule_ids sharing owner 1 alongside owner 2.
    let res = db
        .apply_traffic_batch_with_id(
            1,
            Some("batch-coalesce-1"),
            None,
            &[
                TrafficEntry {
                    rule_id: r3,
                    upload: 300,
                    download: 700,
                },
                TrafficEntry {
                    rule_id: r1,
                    upload: 100,
                    download: 200,
                },
                TrafficEntry {
                    rule_id: r2,
                    upload: 50,
                    download: 150,
                },
                TrafficEntry {
                    rule_id: r1,
                    upload: 400,
                    download: 300,
                },
            ],
        )
        .await
        .unwrap();
    assert_eq!(res, vec![TrafficEntryResult::Ok]);

    assert_eq!(
        db.find_rule_by_id(r1, &ResourceScope::All)
            .await
            .unwrap()
            .unwrap()
            .traffic_used,
        1000
    );
    assert_eq!(
        db.find_rule_by_id(r2, &ResourceScope::All)
            .await
            .unwrap()
            .unwrap()
            .traffic_used,
        200
    );
    assert_eq!(
        db.find_rule_by_id(r3, &ResourceScope::All)
            .await
            .unwrap()
            .unwrap()
            .traffic_used,
        1000
    );
    assert_eq!(
        UserRepository::find_by_id(&db, 1)
            .await
            .unwrap()
            .unwrap()
            .traffic_used,
        2000
    );
    assert_eq!(
        UserRepository::find_by_id(&db, 2)
            .await
            .unwrap()
            .unwrap()
            .traffic_used,
        200
    );
}
