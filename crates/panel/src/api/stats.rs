use crate::api::middleware::{AdminOnly, AuthUser};
use crate::api::AppState;
use axum::{
    extract::{Query, State},
    Json,
};
use relay_shared::models::Statistic;
use relay_shared::protocol::*;
use serde::Deserialize;

/// v0.4.12 PR1: the single backend source of truth for "is a node online".
/// A node is online if its last reported `last_seen` is within this many
/// seconds of now. Both the node-status read path and the shared-node
/// aggregation use this — frontend pages must NOT compute their own threshold.
pub(crate) const NODE_ONLINE_WINDOW_SECS: i64 = 30;

/// Parse a node_status kvs key into (group_id, node_id).
///
/// Two formats coexist for backward compat:
///   - legacy:  "node_status:{group_id}"        (older nodes, single-node group)
///   - v0.3.0:  "node_status:{group_id}:{node_id}" (per-node dedup)
///
/// Returns None if the key isn't a node_status key or group_id isn't an int.
/// node_id is None for the legacy format. Pure function so it's unit-testable
/// without a DB.
pub(crate) fn parse_status_key(key: &str) -> Option<(i64, Option<&str>)> {
    let rest = key.strip_prefix("node_status:")?;
    let (group_id_str, node_id) = match rest.split_once(':') {
        Some((g, n)) => (g, Some(n)),
        None => (rest, None),
    };
    let group_id = group_id_str.parse().ok()?;
    Some((group_id, node_id))
}

/// v0.4.12 PR1: extract `last_seen` (RFC3339) from a stored status JSON value.
/// Returns None if the value isn't JSON or has no parseable last_seen.
pub(crate) fn status_last_seen(value: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let v: serde_json::Value = serde_json::from_str(value).ok()?;
    let s = v.get("last_seen").and_then(|s| s.as_str())?;
    chrono::DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|t| t.with_timezone(&chrono::Utc))
}

/// v0.4.12 PR1: unified online check from a stored status JSON value, relative
/// to `now`. A row with no parseable last_seen is treated as offline.
pub(crate) fn status_is_online(value: &str, now: chrono::DateTime<chrono::Utc>) -> bool {
    status_last_seen(value)
        .map(|t| (now - t).num_seconds() <= NODE_ONLINE_WINDOW_SECS)
        .unwrap_or(false)
}

/// Extract the public IPs from a stored node_status JSON blob.
///
/// Used before deleting one node_status row so we can clean only that node's
/// GeoIP cache entries. Returns None when the JSON is corrupt; callers should
/// still delete the node_status row but skip GeoIP cleanup.
pub(crate) fn public_ips_from_status_json(raw: &str) -> Option<Vec<String>> {
    let status_json: serde_json::Value = serde_json::from_str(raw).ok()?;
    let mut ips: Vec<String> = Vec::new();
    for field in ["public_ipv4", "public_ipv6", "public_ip"] {
        if let Some(ip) = status_json
            .get(field)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            ips.push(ip.to_string());
        }
    }
    ips.sort();
    ips.dedup();
    Some(ips)
}

#[derive(Deserialize)]
pub struct StatsQuery {
    pub stat_type: Option<String>,
    pub stat_key: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
}

/// GET /stats — global statistics.
///
/// v0.4.10: temporarily ADMIN-ONLY. These rows are not yet owner-scoped, so a
/// regular user would otherwise see every user's aggregate stats. Per-user
/// private statistics are a PR2 deliverable; until then this stays admin-gated
/// rather than leak cross-tenant data.
pub async fn get_stats(
    _admin: AdminOnly,
    State(state): State<AppState>,
    Query(q): Query<StatsQuery>,
) -> Json<ApiResponse<Vec<Statistic>>> {
    let stats: Vec<Statistic> = match state
        .db
        .query_stats(
            q.stat_type.as_deref(),
            q.stat_key.as_deref(),
            q.from.as_deref(),
            q.to.as_deref(),
        )
        .await
    {
        Ok(stats) => stats,
        Err(e) => {
            tracing::error!("get_stats: db error: {}", e);
            return Json(ApiResponse {
                code: 500,
                message: "数据库错误".into(),
                data: None,
            });
        }
    };

    Json(ApiResponse::success(stats))
}

/// v1.2.0: query for the traffic-history chart.
#[derive(Debug, serde::Deserialize)]
pub struct TrafficHistoryQuery {
    /// "1d" | "7d" | "30d".
    pub range: String,
    /// Optional drill-down to one rule.
    #[serde(default)]
    pub rule_id: Option<i64>,
}

#[derive(Debug, serde::Serialize)]
pub struct TrafficHistoryResponse {
    /// "hour" | "day" — tells the chart how to format the x axis.
    pub granularity: String,
    /// Inclusive UTC lower bound actually used, so the chart can render empty
    /// leading buckets instead of starting at the first datapoint.
    pub since: String,
    pub buckets: Vec<crate::db::repo::TrafficHistoryBucket>,
}

/// The first hour a chart window covers, as stored (`%Y-%m-%d %H:00:00` UTC).
///
/// v1.2.14: the 24-hour view is exactly 24 hourly buckets, the current one
/// included. It used to start at now − 24h, which is 25: the first and the
/// last bucket share an "HH:00" label, so the charts put the current hour on
/// top of the one a day earlier — every node line jumped back across the
/// chart, and the traffic chart put two hours under one label. The day views
/// keep now − N days: they fold hours into days client-side.
fn window_since(days: i64, now: chrono::DateTime<chrono::Utc>) -> String {
    let start = if days == 1 {
        now - chrono::Duration::hours(23)
    } else {
        now - chrono::Duration::days(days)
    };
    start.format("%Y-%m-%d %H:00:00").to_string()
}

/// GET /api/v1/stats/traffic?range=1d|7d|30d[&rule_id=N]
///
/// Owner-scoped: a regular user's query is FORCED to `uid = caller` regardless
/// of what they pass — a foreign rule_id then simply matches nothing, which
/// also means the endpoint can't be used to probe whether a rule id exists.
/// Admins see everything.
///
/// ALWAYS returns hourly buckets, even for 7d/30d (≤ 720 rows — trivial). Day
/// grouping happens client-side in the VIEWER'S timezone: buckets are stored
/// in UTC, and a server-side UTC "day" starts at 08:00 for a CST viewer, which
/// would visibly misfile "yesterday's" traffic for every non-UTC operator.
/// (The repo's daily aggregation still exists for UTC-day consumers.)
pub async fn get_traffic_history(
    user: AuthUser,
    State(state): State<AppState>,
    Query(q): Query<TrafficHistoryQuery>,
) -> Json<ApiResponse<TrafficHistoryResponse>> {
    let days = match q.range.as_str() {
        "1d" => 1,
        "7d" => 7,
        "30d" => 30,
        other => {
            return Json(ApiResponse {
                code: 400,
                message: format!("range 只能是 1d / 7d / 30d,收到: {other}"),
                data: None,
            });
        }
    };
    let since = window_since(days, chrono::Utc::now());
    // The scope decision, in one place: admin = unrestricted, everyone else =
    // pinned to their own uid. The repo layer trusts this argument.
    let uid = if user.admin { None } else { Some(user.user_id) };

    match state
        .db
        .query_traffic_history(uid, q.rule_id, &since, false)
        .await
    {
        Ok(buckets) => Json(ApiResponse::success(TrafficHistoryResponse {
            granularity: "hour".into(),
            since,
            buckets,
        })),
        Err(e) => {
            tracing::error!("get_traffic_history: db error: {}", e);
            Json(ApiResponse {
                code: 500,
                message: "数据库错误".into(),
                data: None,
            })
        }
    }
}

#[derive(Debug, serde::Deserialize)]
pub struct NodeMetricsQuery {
    pub range: String,
}

#[derive(Debug, serde::Serialize)]
pub struct NodeMetricsResponse {
    pub granularity: String,
    pub since: String,
    pub buckets: Vec<crate::db::repo::NodeMetricBucket>,
    /// The admin's names for nodes, keyed `{group_id}:{node_id}`, so the chart
    /// legend can say "HK-1" instead of the first six hex characters of an id.
    /// (This endpoint is admin-only, so every label is the caller's to see.)
    pub node_labels: std::collections::HashMap<String, String>,
}

/// GET /api/v1/stats/node-metrics?range=1d|7d
///
/// ADMIN ONLY, unlike the traffic chart. Traffic is owner-scoped because a user
/// owns their own rules' traffic; node CPU/memory is a property of the operator's
/// machines, and a tenant has no business reading it.
///
/// Hourly buckets, like the traffic endpoint, for the same reason: day grouping
/// belongs in the viewer's timezone, which only the client knows.
pub async fn get_node_metrics(
    _admin: AdminOnly,
    State(state): State<AppState>,
    Query(q): Query<NodeMetricsQuery>,
) -> Json<ApiResponse<NodeMetricsResponse>> {
    // Capped at 7d because that is the retention — offering 30d would render
    // an empty left half and look like data loss.
    let days = match q.range.as_str() {
        "1d" => 1,
        "7d" => 7,
        other => {
            return Json(ApiResponse {
                code: 400,
                message: format!("range 只能是 1d / 7d,收到: {other}"),
                data: None,
            });
        }
    };
    let since = window_since(days, chrono::Utc::now());

    match state.db.query_node_metrics(&since, false).await {
        Ok(buckets) => Json(ApiResponse::success(NodeMetricsResponse {
            granularity: "hour".into(),
            since,
            buckets,
            node_labels: crate::service::node_labels::visible_labels(&state, true).await,
        })),
        Err(e) => {
            tracing::error!("get_node_metrics: db error: {}", e);
            Json(ApiResponse {
                code: 500,
                message: "数据库错误".into(),
                data: None,
            })
        }
    }
}

pub async fn get_node_status(
    user: AuthUser,
    State(state): State<AppState>,
) -> Json<ApiResponse<Vec<serde_json::Value>>> {
    // v0.4.10: node-status rows are keyed by group, so we owner-filter them via
    // the group's ownership. An admin (scope All) sees every group's nodes; a
    // regular user only sees status rows for groups they own. The scoped
    // find_name_by_id returns None both for "group gone" and "group not yours"
    // (indistinguishable by design); a non-admin treats None as "not mine" and
    // drops the row, while an admin keeps it with a fallback name.
    let scope = user.resource_scope();
    // Admin-given node names: all for an admin, and for anyone else only when
    // the site setting shows them to users.
    let labels = crate::service::node_labels::visible_labels(&state, user.admin).await;
    // Per-node traffic quota & accounting records, read once in O(1) scan.
    let traffic_records = match crate::service::node_traffic::all_records(state.db.as_ref()).await {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!(
                "get_node_status: loading node traffic records failed: {}",
                e
            );
            Default::default()
        }
    };
    let today_local = chrono::Local::now().date_naive();

    let rows: Vec<(String, String)> = match state.db.scan_prefix("node_status:").await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!("get_node_status: scan_prefix failed: {}", e);
            return Json(ApiResponse {
                code: 500,
                message: "数据库错误".into(),
                data: None,
            });
        }
    };

    let mut statuses: Vec<serde_json::Value> = Vec::new();
    // v1.2.12: which nodes have a live WS control channel, read once.
    let ws_live = state.node_connections.connected_nodes().await;
    // v0.4.15 PR3: stamp `online` on every admin row using the SAME source of
    // truth (status_is_online / NODE_ONLINE_WINDOW_SECS) the shared-node
    // endpoint uses, so the admin /nodes board and the user /nodes/shared board
    // never disagree about who's online. The frontend must NOT recompute it.
    let now = chrono::Utc::now();
    // v1.3.5: load visible groups ONCE into `(name, sort_order)` map instead of N per-row SQL
    // queries. If `list_groups` fails transiently, fall back to per-row `find_name_by_id` while
    // strictly dropping rows on `Ok(None)` OR `Err` for non-admins (closing the error leak).
    let groups_map: Option<std::collections::HashMap<i64, (String, i32)>> =
        match state.db.list_groups(&scope).await {
            Ok(groups) => Some(
                groups
                    .into_iter()
                    .map(|g| (g.id, (g.name, g.sort_order)))
                    .collect(),
            ),
            Err(e) => {
                tracing::warn!(
                    "get_node_status: list_groups failed, falling back to per-row lookup: {}",
                    e
                );
                None
            }
        };

    // v1.3.5: lazily populated on the first visible node that carries a non-empty public IP,
    // replacing up to 2N individual `kvs` queries with at most 1 `scan_prefix("geoip:")`.
    let mut geoip_cache: Option<std::collections::HashMap<String, crate::api::geoip::GeoIpEntry>> =
        None;

    for (key, value) in &rows {
        let (group_id, node_id_from_key) = match parse_status_key(key) {
            Some(parsed) => parsed,
            None => continue,
        };
        let mut status: serde_json::Value = match serde_json::from_str(value) {
            Ok(v) => v,
            Err(_) => continue,
        };

        let (group_name, group_sort_order): (Option<String>, Option<i32>) =
            if let Some(ref map) = groups_map {
                match map.get(&group_id) {
                    Some((name, order)) => (Some(name.clone()), Some(*order)),
                    None => {
                        if scope.owner_id().is_some() {
                            // Non-admin: group not owned by caller (or deleted) -> hide row.
                            continue;
                        }
                        (None, None)
                    }
                }
            } else {
                match state.db.find_name_by_id(group_id, &scope).await {
                    Ok(Some(n)) => (Some(n), None),
                    Ok(None) => {
                        if scope.owner_id().is_some() {
                            continue;
                        }
                        (None, None)
                    }
                    Err(e) => {
                        tracing::warn!("get_node_status: find_name_by_id failed: {}", e);
                        if scope.owner_id().is_some() {
                            // v1.3.5 security fix: never fall through to "Group {id}" for non-admins on DB error.
                            continue;
                        }
                        (None, None)
                    }
                }
            };

        status["group_id"] = serde_json::json!(group_id);
        status["group_name"] =
            serde_json::json!(group_name.unwrap_or_else(|| format!("Group {}", group_id)));
        if let Some(order) = group_sort_order {
            status["group_sort_order"] = serde_json::json!(order);
        }
        // Surface the node identity so the frontend can render multiple nodes
        // per group distinctly. Prefer the JSON field the node sent (canonical);
        // fall back to the key segment for older status rows that predate it.
        if status.get("node_id").is_none() {
            status["node_id"] = serde_json::json!(node_id_from_key);
        }
        // v1.2.12: whether this node's WS control channel is up. A node can be
        // online — reporting over HTTP every cycle — with no WS at all, and
        // then remote upgrade and diagnosis cannot reach it. null when the row
        // has no node id to match (legacy rows).
        status["ws_connected"] = match status.get("node_id").and_then(|v| v.as_str()) {
            Some(nid) if !nid.is_empty() => {
                serde_json::json!(ws_live.contains(&(group_id, nid.to_string())))
            }
            _ => serde_json::Value::Null,
        };

        // v1.3.5: treat explicit null or empty public_ipv4 the same as missing so
        // legacy public_ip fallback and lazy GeoIP loading still run.
        let has_public_ipv4 = status
            .get("public_ipv4")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty());
        if !has_public_ipv4 {
            if let Some(ip) = status
                .get("public_ip")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                status["public_ipv4"] = serde_json::json!(ip);
            }
        }
        for ip_key in ["public_ipv4", "public_ipv6"] {
            if let Some(ip) = status
                .get(ip_key)
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
            {
                let cache = match geoip_cache {
                    Some(ref c) => c,
                    None => {
                        let loaded =
                            match crate::api::geoip::read_all_cached(state.db.as_ref()).await {
                                Ok(m) => m,
                                Err(e) => {
                                    tracing::warn!(
                                        "get_node_status: loading geoip cache failed: {}",
                                        e
                                    );
                                    Default::default()
                                }
                            };
                        geoip_cache.insert(loaded)
                    }
                };
                if let Some(entry) = cache.get(&ip) {
                    let cc_key = format!("{}_country_code", ip_key.replace("public_", ""));
                    let cn_key = format!("{}_country_name", ip_key.replace("public_", ""));
                    status[&cc_key] = serde_json::json!(entry.country_code);
                    status[&cn_key] = serde_json::json!(entry.country_name);
                }
            }
        }

        status["online"] = serde_json::json!(status_is_online(value, now));

        if let Some(node_key) = key.strip_prefix("node_status:") {
            if let Some(label) = labels.get(node_key) {
                status["label"] = serde_json::json!(label);
            }
            if let Some(rec) = traffic_records.get(node_key) {
                status["traffic_quota"] = serde_json::json!(rec.summary(today_local));
            }
        }

        statuses.push(status);
    }

    Json(ApiResponse::success(statuses))
}

/// Manually remove a node's status record from kvs.
///
/// This does NOT uninstall or stop the node — it only deletes the panel's
/// cached status row. If the node is still online and reporting, the record
/// reappears on its next report. Offline rows are never removed automatically, so
/// this is how a decommissioned node's leftover row goes.
///
/// Admin-only since v0.4.12 (nodes are admin-managed), so there is no
/// ownership to check. v1.2.13: nor does the group have to exist. A record can
/// outlive its group, and the old "does this group exist?" lookup made exactly
/// those records impossible to remove: the button answered "status record not
/// found" for a row the node list was showing.
///
/// Security: the key is CONSTRUCTED from the validated group_id + node_id
/// params, never interpolated from raw user input. The DELETE's WHERE clause
/// binds the exact constructed key, so it can only ever touch a node_status:*
/// row — never an arbitrary kvs entry, never another group/node.
pub async fn delete_node_status(
    _admin: AdminOnly,
    State(state): State<AppState>,
    axum::extract::Path((group_id,)): axum::extract::Path<(i64,)>,
    axum::extract::Query(q): axum::extract::Query<DeleteStatusQuery>,
) -> Json<ApiResponse<()>> {
    // Build the target key from validated inputs.
    // node_id present → per-node key; absent → legacy per-group key.
    let key = match &q.node_id {
        Some(nid) if !nid.trim().is_empty() => {
            format!("node_status:{}:{}", group_id, nid.trim())
        }
        _ => format!("node_status:{}", group_id),
    };

    // Defense-in-depth: the constructed key MUST still parse back to the same
    // group_id (guards against any path/segment trickery). If it doesn't, the
    // input was malformed and we refuse to delete.
    match parse_status_key(&key) {
        Some((parsed_gid, _)) if parsed_gid == group_id => {}
        _ => {
            return Json(ApiResponse {
                code: 400,
                message: "invalid group_id / node_id combination".into(),
                data: None,
            })
        }
    }

    // v1.3.5: delegate to `service::node_cleanup::remove_node`, which serializes under
    // `node_traffic_locks`, protects shared sibling-node GeoIP entries, and cleans all KVS keys.
    match crate::service::node_cleanup::remove_node(
        &state,
        group_id,
        q.node_id.as_deref(),
        Some(_admin.user_id),
        "delete_node_status",
    )
    .await
    {
        Ok(0) => Json(ApiResponse {
            code: 404,
            message: "status record not found".into(),
            data: None,
        }),
        Ok(_) => Json(ApiResponse::success(())),
        Err(e) => {
            tracing::error!("delete_node_status: cleanup failed: {}", e);
            Json(ApiResponse {
                code: 500,
                message: "database error".into(),
                data: None,
            })
        }
    }
}

#[derive(Debug, serde::Deserialize)]
pub struct SetLabelRequest {
    /// The node's new label. Empty or blank removes it.
    #[serde(default)]
    pub label: String,
}

/// PUT /nodes/{group_id}/label/{node_id} — an admin names one machine.
///
/// The node must have a status row: a label for a machine the panel has never
/// heard from would be an orphan nothing could ever show or remove.
pub async fn set_node_label(
    admin: AdminOnly,
    State(state): State<AppState>,
    axum::extract::Path((group_id, node_id)): axum::extract::Path<(i64, String)>,
    Json(req): Json<SetLabelRequest>,
) -> Json<ApiResponse<Option<String>>> {
    use crate::service::node_labels::{normalize_label, set_label, LabelError};

    let node_id = node_id.trim().to_string();
    let status_key = format!("node_status:{}:{}", group_id, node_id);
    // Same defence as the delete: the key built from the path must parse back
    // to this group, and a node id cannot smuggle in another key.
    match parse_status_key(&status_key) {
        Some((gid, Some(nid))) if gid == group_id && nid == node_id && !node_id.is_empty() => {}
        _ => {
            return Json(ApiResponse {
                code: 400,
                message: "invalid group_id / node_id combination".into(),
                data: None,
            })
        }
    }

    let label = match normalize_label(&req.label) {
        Ok(l) => l,
        Err(LabelError::TooLong) => {
            return Json(ApiResponse {
                code: 400,
                message: format!(
                    "备注最多 {} 个字符",
                    crate::service::node_labels::MAX_LABEL_CHARS
                ),
                data: None,
            })
        }
        Err(LabelError::ControlChars) => {
            return Json(ApiResponse {
                code: 400,
                message: "备注不能包含换行或控制字符".into(),
                data: None,
            })
        }
    };

    match state.db.get(&status_key).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return Json(ApiResponse {
                code: 404,
                message: "status record not found".into(),
                data: None,
            })
        }
        Err(e) => {
            tracing::error!("set_node_label: status lookup failed: {}", e);
            return Json(ApiResponse {
                code: 500,
                message: "database error".into(),
                data: None,
            });
        }
    }

    if let Err(e) = set_label(state.db.as_ref(), group_id, &node_id, label.as_deref()).await {
        tracing::error!("set_node_label: save failed: {}", e);
        return Json(ApiResponse {
            code: 500,
            message: "database error".into(),
            data: None,
        });
    }

    crate::service::audit::record(
        &state,
        Some(admin.user_id),
        "set_node_label",
        "node",
        &node_id,
        &format!(
            "分组 {} / 备注 {}",
            crate::service::audit::group_label(&state, group_id).await,
            label.as_deref().unwrap_or("(已清除)")
        ),
    )
    .await;
    Json(ApiResponse::success(label))
}

#[derive(Debug, serde::Deserialize)]
pub struct UpdateNodeTrafficRequest {
    /// Total traffic quota in bytes. `0` = unlimited (clears quota alerts while keeping tracking).
    pub total_bytes: u64,
    /// Optional manually calibrated used traffic in bytes.
    /// Omit to keep live-tracked counters untouched; provide to calibrate used traffic.
    #[serde(default)]
    pub used_bytes: Option<u64>,
    #[serde(default)]
    pub direction: crate::service::node_traffic::TrafficDirection,
    /// Warning threshold percentages in `1..=99` (e.g. `[80, 90]`). 100% exhaustion is built in.
    #[serde(default)]
    pub warn_thresholds: Vec<u8>,
    /// Optional monthly auto-reset day (`1..=31`). `None` or `Some(0)` = manual reset only.
    #[serde(default)]
    pub reset_day: Option<u8>,
}

/// PUT /nodes/{group_id}/traffic/{node_id} — configure a node's traffic quota,
/// optional calibrated used traffic, billing direction, warning thresholds, and monthly reset day.
pub async fn update_node_traffic(
    admin: AdminOnly,
    State(state): State<AppState>,
    axum::extract::Path((group_id, node_id)): axum::extract::Path<(i64, String)>,
    Json(req): Json<UpdateNodeTrafficRequest>,
) -> Json<ApiResponse<crate::service::node_traffic::NodeTrafficSummary>> {
    use crate::service::node_traffic::{
        format_bytes_human, load_record, next_reset_date, normalize_reset_day,
        normalize_thresholds, save_record, spawn_alert_delivery, NodeTrafficRecord,
        TrafficAlertContext,
    };
    use crate::service::notify::{self, NotifyConfig};

    let node_id = node_id.trim().to_string();
    let status_key = format!("node_status:{group_id}:{node_id}");
    match parse_status_key(&status_key) {
        Some((gid, Some(nid))) if gid == group_id && nid == node_id && !node_id.is_empty() => {}
        _ => {
            return Json(ApiResponse {
                code: 400,
                message: "invalid group_id / node_id combination".into(),
                data: None,
            })
        }
    }

    let warn_thresholds = match normalize_thresholds(&req.warn_thresholds) {
        Ok(v) => v,
        Err(msg) => {
            return Json(ApiResponse {
                code: 400,
                message: msg,
                data: None,
            })
        }
    };
    let reset_day = match normalize_reset_day(req.reset_day) {
        Ok(v) => v,
        Err(msg) => {
            return Json(ApiResponse {
                code: 400,
                message: msg,
                data: None,
            })
        }
    };

    let status_json = match state.db.get(&status_key).await {
        Ok(Some(raw)) => raw,
        Ok(None) => {
            return Json(ApiResponse {
                code: 404,
                message: "status record not found".into(),
                data: None,
            })
        }
        Err(e) => {
            tracing::error!("update_node_traffic: status lookup failed: {}", e);
            return Json(ApiResponse {
                code: 500,
                message: "database error".into(),
                data: None,
            });
        }
    };

    let node_key = format!("{group_id}:{node_id}");
    let now_local = chrono::Local::now();
    let now_utc = now_local.with_timezone(&chrono::Utc);
    let today_local = now_local.date_naive();

    let (summary, pending_alert) = {
        let _guard = state.node_traffic_locks.lock(&node_key).await;
        let mut record = match load_record(state.db.as_ref(), &node_key).await {
            Ok(Some(r)) => r,
            Ok(None) => {
                let mut r = NodeTrafficRecord::default();
                r.seed_baseline_from_status_json(&status_json);
                r
            }
            Err(e) => {
                tracing::error!("update_node_traffic: load failed: {}", e);
                return Json(ApiResponse {
                    code: 500,
                    message: "database error".into(),
                    data: None,
                });
            }
        };

        let prev_reset_day = record.reset_day;
        record.total_bytes = req.total_bytes;
        record.direction = req.direction;
        record.warn_thresholds = warn_thresholds;
        record.reset_day = reset_day;
        // Anchor last_reset_at when enabling monthly auto-reset so setting reset_day
        // does not immediately wipe freshly configured usage on the same cycle.
        if reset_day.is_some() && (prev_reset_day.is_none() || record.last_reset_at.is_none()) {
            record.last_reset_at = Some(now_utc.to_rfc3339());
        }
        if let Some(used) = req.used_bytes {
            record.base_bytes = used;
            record.period_upload_bytes = 0;
            record.period_download_bytes = 0;
        }
        record.reconcile_notified_state();

        let mut pending = None;
        if record.total_bytes > 0 {
            let raw_cfg = state.db.get(notify::NOTIFY_CONFIG_KEY).await.ok().flatten();
            let cfg = NotifyConfig::from_json(raw_cfg.as_deref());
            if cfg.any_channel_enabled() && cfg.notify_traffic {
                if let Some(alert) = record.evaluate_alert(true) {
                    let next_reset = record.reset_day.map(|d| {
                        next_reset_date(today_local, d)
                            .format("%Y-%m-%d")
                            .to_string()
                    });
                    pending = Some((cfg, record.direction, record.reset_day, next_reset, alert));
                }
            }
        }

        if let Err(e) = save_record(state.db.as_ref(), &node_key, &record).await {
            tracing::error!("update_node_traffic: save failed: {}", e);
            return Json(ApiResponse {
                code: 500,
                message: "database error".into(),
                data: None,
            });
        }

        (record.summary(today_local), pending)
    };

    let group_label = crate::service::audit::group_label(&state, group_id).await;
    if let Some((cfg, direction, rday, next_reset, alert)) = pending_alert {
        let group_name = state
            .db
            .find_name_by_id(group_id, &crate::db::repo::ResourceScope::All)
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| format!("Group {group_id}"));
        spawn_alert_delivery(
            state.clone(),
            cfg,
            TrafficAlertContext {
                group_name,
                node_key: node_key.clone(),
                status_json,
                direction,
                reset_day: rday,
                next_reset,
                alert,
            },
        );
    }

    crate::service::audit::record(
        &state,
        Some(admin.user_id),
        "set_node_traffic",
        "node",
        &node_id,
        &format!(
            "{}分组 {} / 总额 {} / 已用 {} / 方向 {}",
            crate::service::node_labels::audit_prefix(state.db.as_ref(), group_id, &node_id).await,
            group_label,
            if summary.total_bytes == 0 {
                "不限".to_string()
            } else {
                format_bytes_human(summary.total_bytes)
            },
            format_bytes_human(summary.used_bytes),
            summary.direction.label_zh(),
        ),
    )
    .await;

    Json(ApiResponse::success(summary))
}

/// POST /nodes/{group_id}/traffic/{node_id}/reset — reset a node's used traffic and alert state to 0.
pub async fn reset_node_traffic(
    admin: AdminOnly,
    State(state): State<AppState>,
    axum::extract::Path((group_id, node_id)): axum::extract::Path<(i64, String)>,
) -> Json<ApiResponse<crate::service::node_traffic::NodeTrafficSummary>> {
    use crate::service::node_traffic::{load_record, save_record, NodeTrafficRecord};

    let node_id = node_id.trim().to_string();
    let status_key = format!("node_status:{group_id}:{node_id}");
    match parse_status_key(&status_key) {
        Some((gid, Some(nid))) if gid == group_id && nid == node_id && !node_id.is_empty() => {}
        _ => {
            return Json(ApiResponse {
                code: 400,
                message: "invalid group_id / node_id combination".into(),
                data: None,
            })
        }
    }

    let status_json = match state.db.get(&status_key).await {
        Ok(Some(raw)) => raw,
        Ok(None) => {
            return Json(ApiResponse {
                code: 404,
                message: "status record not found".into(),
                data: None,
            })
        }
        Err(e) => {
            tracing::error!("reset_node_traffic: status lookup failed: {}", e);
            return Json(ApiResponse {
                code: 500,
                message: "database error".into(),
                data: None,
            });
        }
    };

    let node_key = format!("{group_id}:{node_id}");
    let now_local = chrono::Local::now();
    let now_utc = now_local.with_timezone(&chrono::Utc);
    let today_local = now_local.date_naive();

    let summary = {
        let _guard = state.node_traffic_locks.lock(&node_key).await;
        let mut record = match load_record(state.db.as_ref(), &node_key).await {
            Ok(Some(r)) => r,
            Ok(None) => {
                let mut r = NodeTrafficRecord::default();
                r.seed_baseline_from_status_json(&status_json);
                r
            }
            Err(e) => {
                tracing::error!("reset_node_traffic: load failed: {}", e);
                return Json(ApiResponse {
                    code: 500,
                    message: "database error".into(),
                    data: None,
                });
            }
        };
        record.reset_usage(now_utc);
        if let Err(e) = save_record(state.db.as_ref(), &node_key, &record).await {
            tracing::error!("reset_node_traffic: save failed: {}", e);
            return Json(ApiResponse {
                code: 500,
                message: "database error".into(),
                data: None,
            });
        }
        record.summary(today_local)
    };

    crate::service::audit::record(
        &state,
        Some(admin.user_id),
        "reset_node_traffic",
        "node",
        &node_id,
        &format!(
            "{}分组 {} / 已手动清零已用流量与告警状态",
            crate::service::node_labels::audit_prefix(state.db.as_ref(), group_id, &node_id).await,
            crate::service::audit::group_label(&state, group_id).await,
        ),
    )
    .await;

    Json(ApiResponse::success(summary))
}

#[derive(Debug, serde::Deserialize)]
pub struct DeleteStatusQuery {
    /// The node_id segment of the status key. Omit for legacy per-group keys.
    #[serde(default)]
    pub node_id: Option<String>,
}

/// v1.0.10: POST /nodes/{group_id}/upgrade/{node_id} — admin triggers a directed
/// self-upgrade on ONE node. The command goes over the WS control channel
/// (`send_node` reaches only that node's live connection); the node then pulls
/// the latest official release for its arch, verifies its sha256, swaps its
/// binary, and restarts. Returns 409 when the node has no live WS connection.
///
/// v1.2: the upgrade target is the latest NODE release (`node-v*`), resolved
/// from GitHub — NOT the panel's own version. A panel-only release (e.g. v1.2.0
/// with no node binary) must NEVER be sent as an upgrade target, or nodes would
/// try to download a non-existent asset. If the node-version check fails or
/// there is no node release, we refuse with 503 instead of falling back to the
/// panel version.
pub async fn upgrade_node(
    _admin: AdminOnly,
    State(state): State<AppState>,
    axum::extract::Path((group_id, node_id)): axum::extract::Path<(i64, String)>,
) -> Json<ApiResponse<()>> {
    let node_id = node_id.trim().to_string();
    if node_id.is_empty() {
        return Json(ApiResponse {
            code: 400,
            message: "node_id required".into(),
            data: None,
        });
    }
    // v1.2: resolve the upgrade target from the latest node release. This MUST
    // NOT fall back to the panel version under any circumstance.
    let target_version = match state.release_cache.resolve_latest_node_version().await {
        Ok(Some(v)) => v,
        Ok(None) => {
            return Json(ApiResponse {
                code: 503,
                message: "暂无可用的节点版本（尚未发布 node-v* 版本），无法下发升级".into(),
                data: None,
            });
        }
        Err(e) => {
            tracing::warn!("upgrade_node: node version check failed: {}", e);
            return Json(ApiResponse {
                code: 503,
                message: "节点版本检查失败，无法确定升级目标，请稍后重试".into(),
                data: None,
            });
        }
    };
    let msg = match serde_json::to_string(&relay_shared::protocol::UpgradeNodeMessage {
        msg_type: "upgrade_node".into(),
        node_id: node_id.clone(),
        version: target_version.clone(),
    }) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("upgrade_node: serialize failed: {}", e);
            return Json(ApiResponse {
                code: 500,
                message: "serialize error".into(),
                data: None,
            });
        }
    };
    let sent = state
        .node_connections
        .send_node(group_id, &node_id, &msg)
        .await;
    if sent == 0 {
        return Json(ApiResponse {
            code: 409,
            message: "节点当前无 WS 控制通道（离线或旧版本不支持远程升级），无法下发升级".into(),
            data: None,
        });
    }
    tracing::info!(
        action = "upgrade_node",
        group_id,
        node_id = %node_id,
        target = %target_version,
        "sent self-upgrade command to node"
    );
    // v1.2.8: the wording says DISPATCHED, because that is all this moment
    // knows. `send_node` returning non-zero means the command reached the WS
    // socket; the node still has to download the binary, verify its sha256,
    // back up the old one, swap and restart, and any of those can fail — the
    // download routinely does where GitHub is unreachable. The node logs the
    // failure locally and never reports it back, so an entry that read like a
    // completed upgrade was making a claim the panel cannot support. The real
    // outcome is the node's reported version on the node-status page.
    crate::service::audit::record(
        &state,
        Some(_admin.user_id),
        "upgrade_node",
        "node",
        &node_id,
        &format!(
            "{}分组 {} · 已下发 → {target_version}（升级结果以节点上报版本为准）",
            crate::service::node_labels::audit_prefix(state.db.as_ref(), group_id, &node_id).await,
            crate::service::audit::group_label(&state, group_id).await
        ),
    )
    .await;
    Json(ApiResponse::success(()))
}

/// POST /api/v1/node/upgrade_result — a node reports that a self-upgrade it was
/// told to perform FAILED.
///
/// Authenticated by NODE_TOKEN, like `/node/diagnose_result`. There is no
/// success counterpart: a successful upgrade exits the process, and the node's
/// new version arrives in the ordinary status report instead.
///
/// Authorization is the group token PLUS an existence check: the reported
/// `node_id` must already have a status row under the token's own group. The id
/// arrives as node-controlled text and is written into the audit `target_id`,
/// so resolving it against real rows keeps one group's token from filing a
/// report about another group's node — and keeps invented ids out of the log
/// entirely.
pub async fn receive_upgrade_result(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<UpgradeResult>,
) -> Json<ApiResponse<()>> {
    let Some(token) = crate::api::node::extract_node_token(&headers) else {
        return Json(ApiResponse {
            code: 401,
            message: "Invalid token".into(),
            data: None,
        });
    };
    let group = match state.db.find_by_token(&token).await {
        Ok(Some(g)) => g,
        Ok(None) => {
            return Json(ApiResponse {
                code: 401,
                message: "Invalid token".into(),
                data: None,
            })
        }
        Err(e) => {
            tracing::error!("upgrade_result: find_by_token failed: {}", e);
            return Json(ApiResponse {
                code: 500,
                message: "database error".into(),
                data: None,
            });
        }
    };

    // The node must be one this group actually has. Both key shapes are
    // accepted for the same reason the diagnose path accepts both: a node that
    // reports no node_id stores its status under the legacy per-group key.
    let status_key = if req.node_id.is_empty() {
        format!("node_status:{}", group.id)
    } else {
        format!("node_status:{}:{}", group.id, req.node_id)
    };
    match state.db.get(&status_key).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return Json(ApiResponse {
                code: 404,
                message: "node not found in this group".into(),
                data: None,
            })
        }
        Err(e) => {
            tracing::error!("upgrade_result: kvs get failed: {}", e);
            return Json(ApiResponse {
                code: 500,
                message: "database error".into(),
                data: None,
            });
        }
    }

    // Re-sanitize rather than trust the node's own pass: this string came off
    // the network, and the node that sent it is by definition malfunctioning.
    let reason = sanitize_upgrade_error(&req.error);
    let from = sanitize_upgrade_error(&req.from_version);
    let target = sanitize_upgrade_error(&req.target_version);
    tracing::warn!(
        group_id = group.id,
        node_id = %req.node_id,
        from = %from,
        target = %target,
        "node reported a failed self-upgrade: {}",
        reason
    );

    // actor is None ("system"): no admin is present on this request. The admin
    // who pressed the button is already on the `upgrade_node` entry that
    // preceded this one.
    crate::service::audit::record(
        &state,
        None,
        "upgrade_node_failed",
        "node",
        &req.node_id,
        &format!(
            "{}分组 {} · {from} → {target} 升级失败：{reason}",
            crate::service::node_labels::audit_prefix(state.db.as_ref(), group.id, &req.node_id)
                .await,
            crate::service::audit::group_label(&state, group.id).await
        ),
    )
    .await;

    Json(ApiResponse::success(()))
}

#[cfg(test)]
mod upgrade_result_tests {
    use super::*;
    use crate::api::system::ReleaseCache;
    use crate::api::ws::NodeConnections;
    use crate::config::Config;
    use crate::db::repo::AuditEntry;
    use crate::db::schema::SCHEMA_SQL;
    use crate::db::sqlite_repo::SqliteRepository;
    use axum::http::HeaderMap;
    use sqlx::sqlite::SqlitePoolOptions;
    use std::sync::Arc;

    const TOKEN: &str = "group-token-for-tests";

    async fn state_with_group() -> AppState {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query(SCHEMA_SQL).execute(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO device_groups (id, name, group_type, token, uid) \
             VALUES (9, 'HK entry', 'in', ?, 1)",
        )
        .bind(TOKEN)
        .execute(&pool)
        .await
        .unwrap();
        AppState {
            db: Arc::new(SqliteRepository::new(pool)),
            config: Config {
                database_path: "sqlite::memory:".into(),
                listen: "127.0.0.1:0".into(),
                key: "test-key".into(),
                jwt_secret: "test-secret".into(),
                public_dir: "public".into(),
                public_panel_url: String::new(),
                cors_origins: vec![],
                geoip_enabled: false,
                geoip_cache_ttl: 604_800,
                sqlite_synchronous: Default::default(),
                node_status_retention_days: 30,
            },
            release_cache: ReleaseCache::new(),
            node_connections: NodeConnections::new(),
            diagnose: crate::api::diagnose::DiagnoseRegistry::new(),
            geoip_in_flight: Arc::new(tokio::sync::Mutex::new(std::collections::HashSet::new())),
            node_traffic_locks: crate::service::node_traffic::NodeTrafficLocks::new(),
            legacy_status_absent: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
        }
    }

    fn auth(token: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("Authorization", format!("Bearer {token}").parse().unwrap());
        h
    }

    fn result_for(node_id: &str, error: &str) -> UpgradeResult {
        UpgradeResult::new(node_id.into(), "1.2.3".into(), "1.2.4".into(), error)
    }

    async fn audit_rows(state: &AppState) -> Vec<AuditEntry> {
        state
            .db
            .query_audit_log(Some("upgrade_node_failed"), 10, 0)
            .await
            .unwrap()
    }

    /// A report about a node the group does not have is refused. The id arrives
    /// as node-controlled text and is written into the audit `target_id`, so
    /// resolving it against a real status row is what stops one group's token
    /// from filing a report against another group's node — or an invented one.
    #[tokio::test]
    async fn a_node_without_a_status_row_in_this_group_is_rejected() {
        let state = state_with_group().await;
        // A status row exists, but under a DIFFERENT group.
        state.db.set("node_status:4:nodeA", "{}").await.unwrap();

        let resp = receive_upgrade_result(
            State(state.clone()),
            auth(TOKEN),
            Json(result_for("nodeA", "download failed")),
        )
        .await;

        assert_eq!(resp.0.code, 404);
        assert!(
            audit_rows(&state).await.is_empty(),
            "a rejected report must not write an audit entry"
        );
    }

    #[tokio::test]
    async fn an_unknown_token_is_rejected_before_anything_is_written() {
        let state = state_with_group().await;
        state.db.set("node_status:9:nodeA", "{}").await.unwrap();

        let resp = receive_upgrade_result(
            State(state.clone()),
            auth("not-a-real-token"),
            Json(result_for("nodeA", "download failed")),
        )
        .await;

        assert_eq!(resp.0.code, 401);
        assert!(audit_rows(&state).await.is_empty());
    }

    /// The happy path records the group's NAME (v1.2.8's rule) and the reason,
    /// under a "system" actor — no admin is present on this request.
    #[tokio::test]
    async fn a_reported_failure_is_recorded_with_the_group_name_and_reason() {
        let state = state_with_group().await;
        state.db.set("node_status:9:nodeA", "{}").await.unwrap();

        let resp = receive_upgrade_result(
            State(state.clone()),
            auth(TOKEN),
            Json(result_for("nodeA", "sha256 mismatch")),
        )
        .await;
        assert_eq!(resp.0.code, 0);

        let rows = audit_rows(&state).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].target_id, "nodeA");
        assert_eq!(rows[0].actor_name, "system");
        assert!(
            rows[0].detail.contains("HK entry (#9)"),
            "{}",
            rows[0].detail
        );
        assert!(rows[0].detail.contains("1.2.3"));
        assert!(rows[0].detail.contains("1.2.4"));
        assert!(rows[0].detail.contains("sha256 mismatch"));
    }

    /// The panel re-sanitizes rather than trusting the node's own pass: this
    /// field comes off the network, and the node that sent it is by definition
    /// malfunctioning. An audit detail renders one line per entry, so a
    /// newline-bearing reason could otherwise draw rows that look like separate
    /// audited actions.
    #[tokio::test]
    async fn a_hand_forged_multiline_reason_cannot_add_lines_to_the_audit_log() {
        let state = state_with_group().await;
        state.db.set("node_status:9:nodeA", "{}").await.unwrap();

        // Bypasses UpgradeResult::new, exactly as a hostile poster would.
        let forged = UpgradeResult {
            msg_type: "upgrade_result".into(),
            node_id: "nodeA".into(),
            from_version: "1.2.3".into(),
            target_version: "1.2.4".into(),
            error: "boom\n2026-01-01 admin deleted everything".into(),
        };
        let _ = receive_upgrade_result(State(state.clone()), auth(TOKEN), Json(forged)).await;

        let rows = audit_rows(&state).await;
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].detail.contains('\n'), "{}", rows[0].detail);
    }

    /// The node decides this string's length; the audit table should not have
    /// to store whatever it sends.
    #[tokio::test]
    async fn an_oversized_reason_is_capped_before_it_is_stored() {
        let state = state_with_group().await;
        state.db.set("node_status:9:nodeA", "{}").await.unwrap();

        let huge = "x".repeat(10_000);
        let forged = UpgradeResult {
            msg_type: "upgrade_result".into(),
            node_id: "nodeA".into(),
            from_version: "1.2.3".into(),
            target_version: "1.2.4".into(),
            error: huge,
        };
        let _ = receive_upgrade_result(State(state.clone()), auth(TOKEN), Json(forged)).await;

        let rows = audit_rows(&state).await;
        assert_eq!(rows.len(), 1);
        assert!(
            rows[0].detail.chars().count() < MAX_UPGRADE_ERROR_LEN + 200,
            "detail was {} chars",
            rows[0].detail.chars().count()
        );
    }

    // ── node labels ──

    async fn put_status(state: &AppState, node_id: &str) {
        let status = serde_json::json!({
            "node_id": node_id,
            "last_seen": chrono::Utc::now().to_rfc3339(),
            "public_ipv4": "1.2.3.4",
        });
        state
            .db
            .set(&format!("node_status:9:{node_id}"), &status.to_string())
            .await
            .unwrap();
    }

    async fn set_label_as_admin(
        state: &AppState,
        node_id: &str,
        label: &str,
    ) -> ApiResponse<Option<String>> {
        let Json(resp) = set_node_label(
            AdminOnly { user_id: 1 },
            State(state.clone()),
            axum::extract::Path((9, node_id.to_string())),
            Json(SetLabelRequest {
                label: label.to_string(),
            }),
        )
        .await;
        resp
    }

    async fn labels_seen_by(state: &AppState, user: AuthUser) -> Vec<(String, Option<String>)> {
        let Json(resp) = get_node_status(user, State(state.clone())).await;
        let mut rows: Vec<(String, Option<String>)> = resp
            .data
            .unwrap()
            .into_iter()
            .map(|s| {
                (
                    s["node_id"].as_str().unwrap().to_string(),
                    s["label"].as_str().map(str::to_string),
                )
            })
            .collect();
        rows.sort();
        rows
    }

    #[tokio::test]
    async fn an_admin_can_name_a_node_and_see_the_name() {
        let state = state_with_group().await;
        put_status(&state, "n1").await;
        put_status(&state, "n2").await;
        let r = set_label_as_admin(&state, "n1", "  香港 HK-1  ").await;
        assert_eq!(r.code, 0, "{}", r.message);
        assert_eq!(r.data, Some(Some("香港 HK-1".to_string())));

        let admin = AuthUser {
            user_id: 1,
            admin: true,
        };
        assert_eq!(
            labels_seen_by(&state, admin).await,
            vec![
                ("n1".to_string(), Some("香港 HK-1".to_string())),
                ("n2".to_string(), None),
            ]
        );
    }

    #[tokio::test]
    async fn a_blank_label_clears_it() {
        let state = state_with_group().await;
        put_status(&state, "n1").await;
        set_label_as_admin(&state, "n1", "HK-1").await;
        let r = set_label_as_admin(&state, "n1", "   ").await;
        assert_eq!(r.code, 0, "{}", r.message);
        assert_eq!(r.data, Some(None));
        assert!(state.db.get("node_label:9:n1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_bad_label_or_an_unknown_node_is_refused_and_nothing_is_stored() {
        let state = state_with_group().await;
        put_status(&state, "n1").await;
        assert_eq!(
            set_label_as_admin(&state, "n1", &"x".repeat(41)).await.code,
            400
        );
        assert_eq!(set_label_as_admin(&state, "n1", "a\nb").await.code, 400);
        // A node the panel has never heard from: no orphan label.
        assert_eq!(set_label_as_admin(&state, "ghost", "HK-1").await.code, 404);
        assert!(state
            .db
            .scan_prefix("node_label:")
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn users_see_labels_only_when_the_site_setting_allows_it() {
        let state = state_with_group().await;
        put_status(&state, "n1").await;
        set_label_as_admin(&state, "n1", "HK-1").await;
        // The group's owner is user 1, so a non-admin user 1 sees its nodes.
        let user = || AuthUser {
            user_id: 1,
            admin: false,
        };

        // Off by default: the node is listed, without its name.
        assert_eq!(
            labels_seen_by(&state, user()).await,
            vec![("n1".to_string(), None)]
        );

        let on = crate::service::site::SiteConfig {
            show_node_labels: true,
            ..Default::default()
        };
        state
            .db
            .set(
                crate::service::site::SITE_CONFIG_KEY,
                &serde_json::to_string(&on).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            labels_seen_by(&state, user()).await,
            vec![("n1".to_string(), Some("HK-1".to_string()))]
        );
    }

    #[tokio::test]
    async fn removing_a_node_removes_its_label_and_only_its_label() {
        let state = state_with_group().await;
        put_status(&state, "n1").await;
        put_status(&state, "n2").await;
        set_label_as_admin(&state, "n1", "HK-1").await;
        set_label_as_admin(&state, "n2", "HK-2").await;

        let Json(resp) = delete_node_status(
            AdminOnly { user_id: 1 },
            State(state.clone()),
            axum::extract::Path((9,)),
            axum::extract::Query(DeleteStatusQuery {
                node_id: Some("n1".into()),
            }),
        )
        .await;
        assert_eq!(resp.code, 0, "{}", resp.message);
        assert!(state.db.get("node_label:9:n1").await.unwrap().is_none());
        assert_eq!(
            state.db.get("node_label:9:n2").await.unwrap().as_deref(),
            Some("HK-2")
        );
    }

    #[tokio::test]
    async fn the_audit_log_names_the_node_by_its_label() {
        let state = state_with_group().await;
        put_status(&state, "n1").await;
        set_label_as_admin(&state, "n1", "HK-1").await;
        assert_eq!(
            crate::service::node_labels::audit_prefix(state.db.as_ref(), 9, "n1").await,
            "节点「HK-1」· "
        );
        assert_eq!(
            crate::service::node_labels::audit_prefix(state.db.as_ref(), 9, "n2").await,
            ""
        );
    }

    /// What a diagnose or restart response carries: the labels of THIS group's
    /// nodes by node id — nothing of another group's, and for a user only when
    /// the site setting allows it.
    #[tokio::test]
    async fn a_groups_labels_are_by_node_id_and_follow_the_visibility_setting() {
        use crate::service::node_labels::visible_labels_of_group;
        let state = state_with_group().await;
        state.db.set("node_label:9:n1", "HK-1").await.unwrap();
        state
            .db
            .set("node_label:10:n9", "other group")
            .await
            .unwrap();

        let admin = visible_labels_of_group(&state, true, 9).await;
        assert_eq!(admin.len(), 1);
        assert_eq!(admin["n1"], "HK-1");
        assert!(visible_labels_of_group(&state, false, 9).await.is_empty());

        let on = crate::service::site::SiteConfig {
            show_node_labels: true,
            ..Default::default()
        };
        state
            .db
            .set(
                crate::service::site::SITE_CONFIG_KEY,
                &serde_json::to_string(&on).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            visible_labels_of_group(&state, false, 9).await["n1"],
            "HK-1"
        );
    }

    /// The node-metrics chart names a multi-node group's lines by label; the
    /// response carries every label, keyed `{group}:{node}`.
    #[tokio::test]
    async fn the_metrics_response_carries_the_node_labels() {
        let state = state_with_group().await;
        put_status(&state, "n1").await;
        set_label_as_admin(&state, "n1", "HK-1").await;
        let Json(resp) = get_node_metrics(
            AdminOnly { user_id: 1 },
            State(state.clone()),
            axum::extract::Query(NodeMetricsQuery { range: "1d".into() }),
        )
        .await;
        let data = resp.data.expect("metrics");
        assert_eq!(
            data.node_labels.get("9:n1").map(String::as_str),
            Some("HK-1")
        );
    }

    /// Delivery-log entries record `{group}:{node}`; the admin's history page
    /// gets the node's label beside it.
    #[tokio::test]
    async fn the_delivery_history_names_the_node_by_its_label() {
        use crate::service::notify::DeliveryLogEntry;
        let state = state_with_group().await;
        put_status(&state, "n1").await;
        set_label_as_admin(&state, "n1", "HK-1").await;
        let entry = DeliveryLogEntry {
            id: "1".into(),
            created_at: "2026-10-30T00:00:00Z".into(),
            event: "offline".into(),
            channel: "telegram".into(),
            status: "sent".into(),
            node_key: Some("9:n1".into()),
            detail: String::new(),
        };
        state
            .db
            .set(
                "notify:history:test",
                &serde_json::to_string(&entry).unwrap(),
            )
            .await
            .unwrap();
        let Json(resp) =
            crate::api::notify::get_notify_history(AdminOnly { user_id: 1 }, State(state.clone()))
                .await;
        let rows = resp.data.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].node_label.as_deref(), Some("HK-1"));
        // The entry itself is untouched, and still reads as before.
        assert_eq!(rows[0].entry.node_key.as_deref(), Some("9:n1"));
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_status_key, window_since};
    use chrono::TimeZone;

    /// The 24-hour view must hold exactly 24 hourly buckets, the current one
    /// included: 25 gave two buckets one "HH:00" label and the charts folded
    /// them onto each other.
    #[test]
    fn a_day_window_is_twenty_four_hours_including_this_one() {
        let now = chrono::Utc
            .with_ymd_and_hms(2026, 10, 15, 12, 34, 56)
            .unwrap();
        let since = window_since(1, now);
        assert_eq!(since, "2026-10-14 13:00:00");
        let first = chrono::NaiveDateTime::parse_from_str(&since, "%Y-%m-%d %H:%M:%S").unwrap();
        let current = now.naive_utc().date().and_hms_opt(12, 0, 0).unwrap();
        assert_eq!((current - first).num_hours() + 1, 24);
        // the day views are unchanged
        assert_eq!(window_since(7, now), "2026-10-08 12:00:00");
        assert_eq!(window_since(30, now), "2026-09-15 12:00:00");
    }

    /// The v0.3.0 per-node key must parse into (group_id, Some(node_id)). This
    /// is what lets two nodes sharing one group token keep separate status rows
    /// instead of overwriting each other.
    #[test]
    fn parses_per_node_key() {
        let (gid, nid) = parse_status_key("node_status:42:abc123def").unwrap();
        assert_eq!(gid, 42);
        assert_eq!(nid, Some("abc123def"));
    }

    /// The legacy single-segment key (older nodes, or a group with one node
    /// that didn't report a node_id) must still parse — group_id extracted,
    /// node_id None. This is backward compat: existing deployments don't break.
    #[test]
    fn parses_legacy_key() {
        let (gid, nid) = parse_status_key("node_status:7").unwrap();
        assert_eq!(gid, 7);
        assert_eq!(nid, None);
    }

    /// node_id may itself contain characters that aren't digits — make sure the
    /// split-on-first-colon logic doesn't misread them as part of group_id.
    /// (node_ids are hex strings, so ':' inside them would be a bug elsewhere,
    /// but the FIRST colon is the separator by design.)
    #[test]
    fn node_id_with_dashes_parses() {
        let (gid, nid) = parse_status_key("node_status:100:node-a1b2-").unwrap();
        assert_eq!(gid, 100);
        assert_eq!(nid, Some("node-a1b2-"));
    }

    // ── delete_node_status safety (v0.3.4) ──
    // The endpoint must only ever delete a row whose key parses back to the
    // (group_id, node_id) passed in the URL. Any input that fails that round-
    // trip check must be rejected. These tests use a real in-memory kvs table
    // and call the handler's logic (the SQL+parse portion) directly — the
    // axum extractors/JSON envelope are not under test here.

    use sqlx::sqlite::{SqlitePool, SqlitePoolOptions};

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

    async fn put_kvs(pool: &SqlitePool, key: &str, val: &str) {
        sqlx::query("INSERT OR REPLACE INTO kvs (key, value) VALUES (?, ?)")
            .bind(key)
            .bind(val)
            .execute(pool)
            .await
            .unwrap();
    }

    async fn exists(pool: &SqlitePool, key: &str) -> bool {
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM kvs WHERE key = ?")
            .bind(key)
            .fetch_one(pool)
            .await
            .unwrap();
        n > 0
    }

    /// The exact handler-side SQL delete (single-line, parameterized) is the
    /// only thing that touches kvs in delete_node_status. We assert the
    /// constructed WHERE key matches what we passed in, AND that nothing else
    /// is deleted — even when the kvs table contains other node_status rows
    /// AND a non-node_status key (e.g. a future feature's storage).
    #[tokio::test]
    async fn delete_only_touches_targeted_node_status_key() {
        let pool = kvs_pool().await;
        // Four rows: the target, a sibling node in the same group, a row in a
        // different group, and a non-node_status key (regression — must never
        // be touchable via this endpoint even if a future caller's key is
        // misformatted upstream).
        put_kvs(&pool, "node_status:5:nid-A", "target").await;
        put_kvs(&pool, "node_status:5:nid-B", "sibling-in-same-group").await;
        put_kvs(&pool, "node_status:6:nid-X", "different-group").await;
        put_kvs(&pool, "some_future_feature:5:nid-A", "non-node-status-key").await;

        // Construct the key the same way the handler does and delete.
        let target_key = "node_status:5:nid-A";
        let n = sqlx::query("DELETE FROM kvs WHERE key = ?")
            .bind(target_key)
            .execute(&pool)
            .await
            .unwrap()
            .rows_affected();
        assert_eq!(n, 1, "exactly one row deleted");

        assert!(!exists(&pool, "node_status:5:nid-A").await, "target gone");
        assert!(
            exists(&pool, "node_status:5:nid-B").await,
            "sibling must be untouched"
        );
        assert!(
            exists(&pool, "node_status:6:nid-X").await,
            "other group must be untouched"
        );
        assert!(
            exists(&pool, "some_future_feature:5:nid-A").await,
            "non-node-status key must be untouched"
        );
    }

    /// The key parse-back check (the handler runs parse_status_key on its
    /// constructed key and compares to the URL group_id) must reject anything
    /// that would round-trip to a different group — defends against any
    /// downstream path that builds the key differently than expected.
    #[test]
    fn parse_back_check_rejects_mismatch() {
        // A key where everything past "node_status:" parses to group 5, but the
        // caller's URL said group=6 — parse-back check should reject.
        let key = "node_status:5:nid-A";
        let parsed = parse_status_key(key).unwrap();
        assert_eq!(parsed.0, 5);
        // Caller passed group_id=6, parsed.0=5, mismatch → reject.
        // (Verified manually here; the handler does this check inline.)
        assert_ne!(parsed.0, 6);
    }

    /// Legacy per-group key (no node_id segment) must also be correctly
    /// reconstructable for the delete path.
    #[test]
    fn legacy_key_round_trip() {
        let key = "node_status:9";
        let (gid, nid) = parse_status_key(key).unwrap();
        assert_eq!(gid, 9);
        assert_eq!(nid, None);
    }

    /// Non-node_status keys and malformed keys must return None (skipped by the
    /// status reader) rather than panicking.
    #[test]
    fn rejects_non_status_and_malformed_keys() {
        assert!(parse_status_key("something_else:5").is_none());
        assert!(parse_status_key("node_status:").is_none()); // empty group_id
        assert!(parse_status_key("node_status:abc").is_none()); // non-int group
    }

    // ── GeoIP cache cleanup on node delete (v0.4.19) ──

    #[test]
    fn public_ips_from_status_json_extracts_ipv4_ipv6_and_legacy_public_ip() {
        let raw = r#"{
            "public_ipv4": "1.1.1.1",
            "public_ipv6": "2001::1",
            "public_ip": "8.8.8.8"
        }"#;
        let ips = super::public_ips_from_status_json(raw).unwrap();
        assert_eq!(ips, vec!["1.1.1.1", "2001::1", "8.8.8.8"]);
    }

    #[test]
    fn public_ips_from_status_json_filters_empty_strings_and_deduplicates() {
        let raw = r#"{
            "public_ipv4": "8.8.8.8",
            "public_ipv6": "",
            "public_ip": "8.8.8.8"
        }"#;
        let ips = super::public_ips_from_status_json(raw).unwrap();
        assert_eq!(ips, vec!["8.8.8.8"]);
    }

    #[test]
    fn public_ips_from_status_json_returns_none_for_corrupt_json() {
        assert!(super::public_ips_from_status_json("not-json{{{").is_none());
    }

    #[tokio::test]
    async fn delete_node_a_cleans_only_node_a_status_and_geoip_cache() {
        let pool = kvs_pool().await;
        put_kvs(
            &pool,
            "node_status:5:A",
            r#"{"public_ipv4":"1.1.1.1","public_ipv6":"2001::1"}"#,
        )
        .await;
        put_kvs(
            &pool,
            "node_status:5:B",
            r#"{"public_ipv4":"2.2.2.2","public_ipv6":"2001::2"}"#,
        )
        .await;
        put_kvs(&pool, "geoip:1.1.1.1", "node-a-v4").await;
        put_kvs(&pool, "geoip:2001::1", "node-a-v6").await;
        put_kvs(&pool, "geoip:2.2.2.2", "node-b-v4").await;
        put_kvs(&pool, "geoip:2001::2", "node-b-v6").await;

        let raw = sqlx::query_as::<_, (String,)>("SELECT value FROM kvs WHERE key = ?")
            .bind("node_status:5:A")
            .fetch_one(&pool)
            .await
            .unwrap()
            .0;
        let ips = super::public_ips_from_status_json(&raw).unwrap();
        for ip in ips {
            sqlx::query("DELETE FROM kvs WHERE key = ?")
                .bind(format!("geoip:{ip}"))
                .execute(&pool)
                .await
                .unwrap();
        }
        sqlx::query("DELETE FROM kvs WHERE key = ?")
            .bind("node_status:5:A")
            .execute(&pool)
            .await
            .unwrap();

        assert!(
            !exists(&pool, "node_status:5:A").await,
            "node A status gone"
        );
        assert!(
            exists(&pool, "node_status:5:B").await,
            "node B status retained"
        );
        assert!(
            !exists(&pool, "geoip:1.1.1.1").await,
            "node A IPv4 geoip gone"
        );
        assert!(
            !exists(&pool, "geoip:2001::1").await,
            "node A IPv6 geoip gone"
        );
        assert!(
            exists(&pool, "geoip:2.2.2.2").await,
            "node B IPv4 geoip retained"
        );
        assert!(
            exists(&pool, "geoip:2001::2").await,
            "node B IPv6 geoip retained"
        );
    }

    #[tokio::test]
    async fn corrupt_status_json_still_allows_node_status_delete_without_geoip_cleanup() {
        let pool = kvs_pool().await;
        put_kvs(&pool, "node_status:5:A", "not-json{{{").await;
        put_kvs(&pool, "geoip:1.1.1.1", "cached").await;

        let raw = sqlx::query_as::<_, (String,)>("SELECT value FROM kvs WHERE key = ?")
            .bind("node_status:5:A")
            .fetch_one(&pool)
            .await
            .unwrap()
            .0;
        assert!(super::public_ips_from_status_json(&raw).is_none());

        sqlx::query("DELETE FROM kvs WHERE key = ?")
            .bind("node_status:5:A")
            .execute(&pool)
            .await
            .unwrap();

        assert!(!exists(&pool, "node_status:5:A").await);
        assert!(exists(&pool, "geoip:1.1.1.1").await);
    }
}

#[cfg(test)]
mod node_traffic_api_tests {
    use super::*;
    use crate::api::middleware::{AdminOnly, AuthUser};
    use crate::api::node::report_status;
    use crate::api::system::ReleaseCache;
    use crate::api::ws::NodeConnections;
    use crate::config::Config;
    use crate::db::schema::SCHEMA_SQL;
    use crate::db::sqlite_repo::SqliteRepository;
    use crate::service::node_traffic::{load_record, TrafficDirection};
    use axum::http::HeaderMap;
    use sqlx::sqlite::SqlitePoolOptions;
    use std::sync::Arc;

    const TOKEN: &str = "traffic-test-token";
    const GB: u64 = 1024 * 1024 * 1024;

    async fn test_state() -> AppState {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query(SCHEMA_SQL).execute(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO device_groups (id, name, group_type, token, uid) \
             VALUES (7, 'JP-Relay', 'in', ?, 1)",
        )
        .bind(TOKEN)
        .execute(&pool)
        .await
        .unwrap();
        AppState {
            db: Arc::new(SqliteRepository::new(pool)),
            config: Config {
                database_path: "sqlite::memory:".into(),
                listen: "127.0.0.1:0".into(),
                key: "test-key".into(),
                jwt_secret: "test-secret".into(),
                public_dir: "public".into(),
                public_panel_url: String::new(),
                cors_origins: vec![],
                geoip_enabled: false,
                geoip_cache_ttl: 604_800,
                sqlite_synchronous: Default::default(),
                node_status_retention_days: 30,
            },
            release_cache: ReleaseCache::new(),
            node_connections: NodeConnections::new(),
            diagnose: crate::api::diagnose::DiagnoseRegistry::new(),
            geoip_in_flight: Arc::new(tokio::sync::Mutex::new(std::collections::HashSet::new())),
            node_traffic_locks: crate::service::node_traffic::NodeTrafficLocks::new(),
            legacy_status_absent: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
        }
    }

    fn auth_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("Authorization", format!("Bearer {TOKEN}").parse().unwrap());
        h
    }

    fn status_report(node_id: &str, boot_up: u64, boot_down: u64) -> StatusReport {
        StatusReport {
            cpu_usage: 12.0,
            mem_usage: 30.0,
            active_connections: 5,
            uptime_secs: 3600,
            public_ip: Some("203.0.113.7".into()),
            public_ipv4: Some("203.0.113.7".into()),
            public_ipv6: None,
            disk_total: None,
            disk_used: None,
            disk_usage_percent: None,
            disk_mount: None,
            upload_bps: Some(1000),
            download_bps: Some(2000),
            boot_upload_bytes: Some(boot_up),
            boot_download_bytes: Some(boot_down),
            network_interface: Some("eth0".into()),
            node_id: Some(node_id.into()),
            process_uptime_secs: Some(100),
            node_version: Some("1.3.0".into()),
            config_protocol_version: Some(CONFIG_PROTOCOL_VERSION),
            listener_errors: None,
            install_method: Some("systemd".into()),
            cpu_model: None,
            cpu_cores: None,
            mem_total: None,
            mem_used: None,
            disks: Vec::new(),
        }
    }

    #[tokio::test]
    async fn full_lifecycle_heartbeat_quota_calibrate_reset_and_delete() {
        let state = test_state().await;

        // 1. Heartbeat 1 seeds baseline (50 GB up, 40 GB down) -> used remains 0
        let Json(r1) = report_status(
            State(state.clone()),
            auth_headers(),
            Json(status_report("node-1", 50 * GB, 40 * GB)),
        )
        .await;
        assert_eq!(r1.code, 0);
        let rec = load_record(state.db.as_ref(), "7:node-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rec.used_bytes(), 0);

        // 2. Heartbeat 2 adds +3 GB up, +7 GB down -> used = 10 GB
        let _ = report_status(
            State(state.clone()),
            auth_headers(),
            Json(status_report("node-1", 53 * GB, 47 * GB)),
        )
        .await;
        let rec = load_record(state.db.as_ref(), "7:node-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rec.used_bytes(), 10 * GB);

        // 3. Admin configures quota (100 GB total, calibrated used = 75 GB, thresholds [80, 90], reset_day = 15)
        let Json(upd) = update_node_traffic(
            AdminOnly { user_id: 1 },
            State(state.clone()),
            axum::extract::Path((7, "node-1".to_string())),
            Json(UpdateNodeTrafficRequest {
                total_bytes: 100 * GB,
                used_bytes: Some(75 * GB),
                direction: TrafficDirection::Both,
                warn_thresholds: vec![90, 80],
                reset_day: Some(15),
            }),
        )
        .await;
        assert_eq!(upd.code, 0);
        let summary = upd.data.unwrap();
        assert_eq!(summary.total_bytes, 100 * GB);
        assert_eq!(summary.used_bytes, 75 * GB);
        assert_eq!(summary.warn_thresholds, vec![80, 90]);
        assert_eq!(summary.reset_day, Some(15));
        assert_eq!(summary.status, "normal");

        // 4. Heartbeat 3 adds +4 GB up, +3 GB down -> used = 82 GB (warning!)
        let _ = report_status(
            State(state.clone()),
            auth_headers(),
            Json(status_report("node-1", 57 * GB, 50 * GB)),
        )
        .await;

        // 5. Updating total_bytes WITHOUT used_bytes preserves live 82 GB
        let Json(upd2) = update_node_traffic(
            AdminOnly { user_id: 1 },
            State(state.clone()),
            axum::extract::Path((7, "node-1".to_string())),
            Json(UpdateNodeTrafficRequest {
                total_bytes: 100 * GB,
                used_bytes: None,
                direction: TrafficDirection::Both,
                warn_thresholds: vec![80, 90],
                reset_day: Some(15),
            }),
        )
        .await;
        assert_eq!(upd2.code, 0);
        let s2 = upd2.data.unwrap();
        assert_eq!(s2.used_bytes, 82 * GB);
        assert_eq!(s2.status, "warning");

        // 6. GET /nodes includes traffic_quota on the node row
        let Json(nodes_resp) = get_node_status(
            AuthUser {
                user_id: 1,
                admin: true,
            },
            State(state.clone()),
        )
        .await;
        assert_eq!(nodes_resp.code, 0);
        let rows = nodes_resp.data.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0]["traffic_quota"]["used_bytes"].as_u64(),
            Some(82 * GB)
        );
        assert_eq!(rows[0]["traffic_quota"]["status"].as_str(), Some("warning"));

        // 7. Reset clears used traffic to 0 while keeping quota & NIC baseline
        let Json(rst) = reset_node_traffic(
            AdminOnly { user_id: 1 },
            State(state.clone()),
            axum::extract::Path((7, "node-1".to_string())),
        )
        .await;
        assert_eq!(rst.code, 0);
        let s3 = rst.data.unwrap();
        assert_eq!(s3.used_bytes, 0);
        assert_eq!(s3.total_bytes, 100 * GB);
        assert_eq!(s3.status, "normal");

        // Next heartbeat (+1 GB up, +1 GB down) adds only +2 GB on top of 0
        let _ = report_status(
            State(state.clone()),
            auth_headers(),
            Json(status_report("node-1", 58 * GB, 51 * GB)),
        )
        .await;
        let rec = load_record(state.db.as_ref(), "7:node-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rec.used_bytes(), 2 * GB);

        // 8. Deleting node status also removes its traffic record
        let Json(del) = delete_node_status(
            AdminOnly { user_id: 1 },
            State(state.clone()),
            axum::extract::Path((7,)),
            axum::extract::Query(DeleteStatusQuery {
                node_id: Some("node-1".into()),
            }),
        )
        .await;
        assert_eq!(del.code, 0);
        assert!(load_record(state.db.as_ref(), "7:node-1")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn update_node_traffic_validates_inputs_and_missing_node() {
        let state = test_state().await;

        // Missing node -> 404
        let Json(resp) = update_node_traffic(
            AdminOnly { user_id: 1 },
            State(state.clone()),
            axum::extract::Path((7, "missing".to_string())),
            Json(UpdateNodeTrafficRequest {
                total_bytes: 100 * GB,
                used_bytes: None,
                direction: TrafficDirection::Both,
                warn_thresholds: vec![80],
                reset_day: None,
            }),
        )
        .await;
        assert_eq!(resp.code, 404);

        // Invalid threshold -> 400
        let Json(resp2) = update_node_traffic(
            AdminOnly { user_id: 1 },
            State(state.clone()),
            axum::extract::Path((7, "n1".to_string())),
            Json(UpdateNodeTrafficRequest {
                total_bytes: 100 * GB,
                used_bytes: None,
                direction: TrafficDirection::Both,
                warn_thresholds: vec![0],
                reset_day: None,
            }),
        )
        .await;
        assert_eq!(resp2.code, 400);

        // Invalid reset_day -> 400
        let Json(resp3) = update_node_traffic(
            AdminOnly { user_id: 1 },
            State(state.clone()),
            axum::extract::Path((7, "n1".to_string())),
            Json(UpdateNodeTrafficRequest {
                total_bytes: 100 * GB,
                used_bytes: None,
                direction: TrafficDirection::Both,
                warn_thresholds: vec![80],
                reset_day: Some(32),
            }),
        )
        .await;
        assert_eq!(resp3.code, 400);
    }

    /// v1.3.5 (P3): verify `get_node_status` batch group & lazy GeoIP enrichment preserves exact
    /// JSON shape (legacy `public_ip` -> `public_ipv4`, stale GeoIP retained, missing GeoIP omitted
    /// without `null`, admin orphan fallback `"Group {id}"` without `group_sort_order`).
    #[tokio::test]
    async fn get_node_status_batches_groups_and_geoip_preserving_exact_json_fields() {
        let state = test_state().await;
        // Node 1 in existing group 7 with legacy `public_ip` only + stale cached GeoIP.
        state
            .db
            .set(
                "node_status:7:n1",
                r#"{"public_ip":"8.8.8.8","last_seen":"2026-10-15T12:00:00Z"}"#,
            )
            .await
            .unwrap();
        state
            .db
            .set(
                "geoip:8.8.8.8",
                r#"{"country_code":"US","country_name":"United States","cached_at":1}"#,
            )
            .await
            .unwrap();
        // Node 2 in deleted/orphan group 99 with uncached IP 1.1.1.1.
        state
            .db
            .set(
                "node_status:99:n2",
                r#"{"node_id":"n2","public_ipv4":"1.1.1.1","last_seen":"2026-10-15T12:00:00Z"}"#,
            )
            .await
            .unwrap();

        let Json(admin_resp) = get_node_status(
            AuthUser {
                user_id: 1,
                admin: true,
            },
            State(state.clone()),
        )
        .await;
        let rows = admin_resp.data.unwrap();
        assert_eq!(rows.len(), 2);
        let r7 = rows.iter().find(|r| r["group_id"] == 7).unwrap();
        assert_eq!(r7["group_name"], "JP-Relay");
        assert!(r7.get("group_sort_order").is_some());
        assert_eq!(r7["public_ipv4"], "8.8.8.8");
        assert_eq!(r7["ipv4_country_code"], "US");
        assert_eq!(r7["ipv4_country_name"], "United States");

        let r99 = rows.iter().find(|r| r["group_id"] == 99).unwrap();
        assert_eq!(r99["group_name"], "Group 99");
        assert!(
            r99.get("group_sort_order").is_none(),
            "orphan group must not carry group_sort_order"
        );
        assert!(
            r99.get("ipv4_country_code").is_none(),
            "uncached IP must omit ipv4_country_code rather than writing null"
        );

        // Non-admin user 2 owns neither group -> sees 0 rows.
        let Json(user_resp) = get_node_status(
            AuthUser {
                user_id: 2,
                admin: false,
            },
            State(state),
        )
        .await;
        assert!(user_resp.data.unwrap().is_empty());
    }

    /// v1.3.5: explicit `public_ipv4: null` or `public_ipv4: ""` must still fall back to
    /// legacy `public_ip` so GeoIP enrichment runs instead of being skipped.
    #[tokio::test]
    async fn get_node_status_falls_back_to_public_ip_when_public_ipv4_is_null_or_empty() {
        let state = test_state().await;
        state
            .db
            .set(
                "node_status:7:null_v4",
                r#"{"node_id":"null_v4","public_ipv4":null,"public_ip":"8.8.8.8","last_seen":"2026-10-15T12:00:00Z"}"#,
            )
            .await
            .unwrap();
        state
            .db
            .set(
                "node_status:7:empty_v4",
                r#"{"node_id":"empty_v4","public_ipv4":"","public_ip":"8.8.8.8","last_seen":"2026-10-15T12:00:00Z"}"#,
            )
            .await
            .unwrap();
        state
            .db
            .set(
                "geoip:8.8.8.8",
                r#"{"country_code":"US","country_name":"United States","cached_at":1}"#,
            )
            .await
            .unwrap();

        let Json(resp) = get_node_status(
            AuthUser {
                user_id: 1,
                admin: true,
            },
            State(state),
        )
        .await;
        let rows = resp.data.unwrap();
        assert_eq!(rows.len(), 2);
        for nid in ["null_v4", "empty_v4"] {
            let row = rows
                .iter()
                .find(|r| r["node_id"] == nid)
                .expect("expected status row");
            assert_eq!(row["public_ipv4"], "8.8.8.8");
            assert_eq!(row["ipv4_country_code"], "US");
            assert_eq!(row["ipv4_country_name"], "United States");
        }
    }

    /// v1.3.5 (P3): fault-injection test verifying `get_node_status` falls back to `find_name_by_id`
    /// when `list_groups` fails, AND never leaks rows to non-admins even when `find_name_by_id` also errors.
    #[tokio::test]
    async fn get_node_status_falls_back_when_list_groups_fails_and_never_leaks_to_non_admin() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        // Omit `sort_order` on `device_groups` so `list_groups` returns `Err(no such column: sort_order)`
        // while `find_name_by_id` (`SELECT name FROM device_groups WHERE id = ? AND uid = ?`) succeeds!
        sqlx::query("CREATE TABLE kvs (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE device_groups (id INTEGER PRIMARY KEY, name TEXT NOT NULL, uid INTEGER NOT NULL)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO device_groups (id, name, uid) VALUES (1, 'AdminGroup', 1), (2, 'AliceGroup', 2)",
        )
        .execute(&pool)
        .await
        .unwrap();

        let state = AppState {
            db: Arc::new(SqliteRepository::new(pool.clone())),
            config: Config {
                database_path: "sqlite::memory:".into(),
                listen: "127.0.0.1:0".into(),
                key: "test-key".into(),
                jwt_secret: "test-secret".into(),
                public_dir: "public".into(),
                public_panel_url: String::new(),
                cors_origins: vec![],
                geoip_enabled: false,
                geoip_cache_ttl: 604_800,
                sqlite_synchronous: Default::default(),
                node_status_retention_days: 30,
            },
            release_cache: ReleaseCache::new(),
            node_connections: NodeConnections::new(),
            diagnose: crate::api::diagnose::DiagnoseRegistry::new(),
            geoip_in_flight: Arc::new(tokio::sync::Mutex::new(std::collections::HashSet::new())),
            node_traffic_locks: crate::service::node_traffic::NodeTrafficLocks::new(),
            legacy_status_absent: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
        };
        state
            .db
            .set(
                "node_status:1:n1",
                r#"{"node_id":"n1","public_ipv4":"1.1.1.1"}"#,
            )
            .await
            .unwrap();
        state
            .db
            .set(
                "node_status:2:n2",
                r#"{"node_id":"n2","public_ipv4":"2.2.2.2"}"#,
            )
            .await
            .unwrap();

        // 1. `list_groups` errors -> fallback `find_name_by_id` returns ONLY AliceGroup (group 2) to Alice!
        let Json(alice_ok) = get_node_status(
            AuthUser {
                user_id: 2,
                admin: false,
            },
            State(state.clone()),
        )
        .await;
        let alice_rows = alice_ok.data.unwrap();
        assert_eq!(alice_rows.len(), 1);
        assert_eq!(alice_rows[0]["group_id"], 2);
        assert_eq!(alice_rows[0]["group_name"], "AliceGroup");

        // 2. Drop `device_groups` so BOTH `list_groups` AND `find_name_by_id` return `Err`!
        sqlx::query("DROP TABLE device_groups")
            .execute(&pool)
            .await
            .unwrap();

        let Json(alice_err) = get_node_status(
            AuthUser {
                user_id: 2,
                admin: false,
            },
            State(state.clone()),
        )
        .await;
        assert!(
            alice_err.data.unwrap().is_empty(),
            "non-admin must never see foreign nodes when find_name_by_id errors"
        );

        let Json(admin_err) = get_node_status(
            AuthUser {
                user_id: 1,
                admin: true,
            },
            State(state),
        )
        .await;
        assert_eq!(admin_err.data.unwrap().len(), 2);
    }

    /// v1.3.5 (P5): deleting a node preserves shared NAT/reinstall GeoIP cache entries still
    /// referenced by sibling nodes, removes unshared GeoIP/traffic/label rows, and writes no audit on 404.
    #[tokio::test]
    async fn delete_node_status_retains_shared_geoip_for_siblings_and_skips_audit_on_404() {
        let state = test_state().await;
        state
            .db
            .set(
                "node_status:7:nA",
                r#"{"node_id":"nA","public_ipv4":"1.2.3.4","public_ipv6":"2001::a"}"#,
            )
            .await
            .unwrap();
        state
            .db
            .set(
                "node_status:7:nB",
                r#"{"node_id":"nB","public_ipv4":"1.2.3.4","public_ipv6":"2001::b"}"#,
            )
            .await
            .unwrap();
        for (k, v) in [
            ("geoip:1.2.3.4", r#"{"country_code":"JP","cached_at":100}"#),
            ("geoip:2001::a", r#"{"country_code":"JP","cached_at":100}"#),
            ("geoip:2001::b", r#"{"country_code":"JP","cached_at":100}"#),
            ("node_label:7:nA", "Tokyo-A"),
            ("node_traffic:7:nA", r#"{"total_bytes":100}"#),
        ] {
            state.db.set(k, v).await.unwrap();
        }

        let Json(not_found) = delete_node_status(
            AdminOnly { user_id: 1 },
            State(state.clone()),
            axum::extract::Path((7,)),
            axum::extract::Query(DeleteStatusQuery {
                node_id: Some("ghost".into()),
            }),
        )
        .await;
        assert_eq!(not_found.code, 404);
        assert_eq!(
            state
                .db
                .count_audit_log(Some("delete_node_status"))
                .await
                .unwrap(),
            0
        );

        let Json(ok) = delete_node_status(
            AdminOnly { user_id: 1 },
            State(state.clone()),
            axum::extract::Path((7,)),
            axum::extract::Query(DeleteStatusQuery {
                node_id: Some("nA".into()),
            }),
        )
        .await;
        assert_eq!(ok.code, 0);
        assert!(state.db.get("node_status:7:nA").await.unwrap().is_none());
        assert!(state.db.get("node_label:7:nA").await.unwrap().is_none());
        assert!(state.db.get("node_traffic:7:nA").await.unwrap().is_none());
        assert!(state.db.get("geoip:2001::a").await.unwrap().is_none());
        assert!(
            state.db.get("geoip:1.2.3.4").await.unwrap().is_some(),
            "shared NAT/reinstall IP geoip cache must remain for online sibling nB"
        );
        assert!(state.db.get("geoip:2001::b").await.unwrap().is_some());
        assert_eq!(
            state
                .db
                .count_audit_log(Some("delete_node_status"))
                .await
                .unwrap(),
            1
        );
    }

    /// v1.3.5 (P5): verify `history_prune::prune_stale_nodes_and_geoip` honors retention days,
    /// skips WS-connected and corrupt-JSON nodes, disables node pruning when `retention_days == 0`,
    /// and cleans up only unreferenced + TTL-expired `geoip:*` entries.
    #[tokio::test]
    async fn prune_stale_nodes_and_geoip_respects_retention_ws_liveness_corrupt_json_and_orphan_ttl(
    ) {
        let mut state = test_state().await;
        state.config.geoip_cache_ttl = 3600;
        let now = chrono::Utc::now();
        let old_ts = (now - chrono::Duration::days(45)).to_rfc3339();
        let fresh_ts = (now - chrono::Duration::days(5)).to_rfc3339();

        state
            .db
            .set(
                "node_status:7:stale",
                &serde_json::json!({"node_id":"stale","last_seen":old_ts,"public_ipv4":"198.51.100.1"}).to_string(),
            )
            .await
            .unwrap();
        state.db.set("node_label:7:stale", "OldBox").await.unwrap();
        state
            .db
            .set("node_traffic:7:stale", r#"{"total_bytes":500}"#)
            .await
            .unwrap();

        state
            .db
            .set(
                "node_status:7:ws_alive",
                &serde_json::json!({"node_id":"ws_alive","last_seen":old_ts,"public_ipv4":"198.51.100.2"}).to_string(),
            )
            .await
            .unwrap();
        let (_conn_id, _ws_rx) = state
            .node_connections
            .register(7, Some("ws_alive".into()))
            .await;

        state
            .db
            .set(
                "node_status:7:fresh",
                &serde_json::json!({"node_id":"fresh","last_seen":fresh_ts,"public_ipv4":"198.51.100.3"}).to_string(),
            )
            .await
            .unwrap();

        state
            .db
            .set(
                "node_status:7:corrupt",
                r#"{"node_id":"corrupt","last_seen":"not-a-date"}"#,
            )
            .await
            .unwrap();

        let expired_at = now.timestamp() - 7200;
        let fresh_at = now.timestamp() - 60;
        state
            .db
            .set(
                "geoip:198.51.100.3",
                &serde_json::json!({"country_code":"JP","cached_at":expired_at}).to_string(),
            )
            .await
            .unwrap();
        state
            .db
            .set(
                "geoip:203.0.113.99",
                &serde_json::json!({"country_code":"US","cached_at":fresh_at}).to_string(),
            )
            .await
            .unwrap();
        state
            .db
            .set(
                "geoip:203.0.113.200",
                &serde_json::json!({"country_code":"DE","cached_at":expired_at}).to_string(),
            )
            .await
            .unwrap();

        state.config.node_status_retention_days = 0;
        crate::service::history_prune::prune_stale_nodes_and_geoip(&state).await;
        assert!(state.db.get("node_status:7:stale").await.unwrap().is_some());
        assert!(state.db.get("geoip:203.0.113.200").await.unwrap().is_none());
        assert!(state.db.get("geoip:203.0.113.99").await.unwrap().is_some());
        assert!(state.db.get("geoip:198.51.100.3").await.unwrap().is_some());

        state.config.node_status_retention_days = 30;
        crate::service::history_prune::prune_stale_nodes_and_geoip(&state).await;

        assert!(state.db.get("node_status:7:stale").await.unwrap().is_none());
        assert!(state.db.get("node_label:7:stale").await.unwrap().is_none());
        assert!(state
            .db
            .get("node_traffic:7:stale")
            .await
            .unwrap()
            .is_none());
        assert!(state
            .db
            .get("node_status:7:ws_alive")
            .await
            .unwrap()
            .is_some());
        assert!(state.db.get("node_status:7:fresh").await.unwrap().is_some());
        assert!(state
            .db
            .get("node_status:7:corrupt")
            .await
            .unwrap()
            .is_some());
        assert_eq!(
            state
                .db
                .count_audit_log(Some("prune_stale_node"))
                .await
                .unwrap(),
            1
        );
    }
}
