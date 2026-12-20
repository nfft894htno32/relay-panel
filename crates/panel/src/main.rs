mod api;
mod cli;
mod config;
mod db;
mod service;

use axum::Router;
use config::Config;
use db::init::{init_db_with_synchronous, init_pg, is_postgres_url};
use db::pg_repo::PgRepository;
use db::repo::Repository;
use db::sqlite_repo::SqliteRepository;
use std::net::SocketAddr;
use std::sync::Arc;
use tower_http::compression::CompressionLayer;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let config = Config::load();

    // v1.2.5: CLI subcommands run against the same database and then exit —
    // they never start the HTTP server. Checked before anything else binds a
    // port, so a recovery command works on a host where the panel is already
    // running.
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(cmd) = args.first() {
        match cmd.as_str() {
            "reset-admin-password" => {
                let db = open_database(&config).await;
                let username = args.get(1).map(String::as_str).unwrap_or("admin");
                std::process::exit(cli::reset_admin_password(db, username).await);
            }
            "--help" | "-h" | "help" => {
                print!("{}", cli::USAGE);
                std::process::exit(0);
            }
            other => {
                eprintln!("未知命令：{other}\n");
                print!("{}", cli::USAGE);
                std::process::exit(2);
            }
        }
    }

    let db = open_database(&config).await;

    if !config.cors_origins.is_empty() && config.cors_origins.iter().any(|o| o == "*") {
        // v1.2.12: tower-http panics on a wildcard in an origin LIST, so
        // CORS_ORIGINS=* used to crash the panel with a bare panic message.
        // Wildcard CORS is not supported on purpose (it would let any site
        // call the admin API); say so plainly instead.
        eprintln!(
            "FATAL: CORS_ORIGINS=* is not supported — list the exact origins \
             that may call the API, e.g. CORS_ORIGINS=https://panel.example.com\n  \
             (leave it unset for the normal same-origin deployment)."
        );
        std::process::exit(1);
    }
    if !config.cors_origins.is_empty() {
        tracing::info!(
            "CORS enabled for origins: {} (same-origin requests are unaffected)",
            config.cors_origins.join(", ")
        );
    } else {
        tracing::info!(
            "CORS disabled (same-origin deployment). Set CORS_ORIGINS for cross-origin dev/split deploy."
        );
    }

    let state = api::AppState {
        db,
        config: config.clone(),
        release_cache: api::system::ReleaseCache::new(),
        node_connections: api::ws::NodeConnections::new(),
        diagnose: api::diagnose::DiagnoseRegistry::new(),
        geoip_in_flight: std::sync::Arc::new(tokio::sync::Mutex::new(
            std::collections::HashSet::new(),
        )),
        node_traffic_locks: service::node_traffic::NodeTrafficLocks::new(),
        legacy_status_absent: std::sync::Arc::new(std::sync::Mutex::new(
            std::collections::HashSet::new(),
        )),
    };

    // v1.2.0: scheduled rule restarts. Shares the AppState (and therefore the
    // same node WS registry) with the HTTP handlers, so a scheduled restart goes
    // out over exactly the same control channel as a manual one.
    service::auto_restart::spawn(state.clone());

    // v1.2.0: node offline/recovery alerting. Runs unconditionally — it tracks
    // state even when notifications are disabled, so turning them on later
    // doesn't immediately fire for outages that started before.
    service::node_watch::spawn(state.clone());

    // v1.2.0: traffic-history retention. The history table has no FK, so this
    // sweeper is the only thing that ever deletes its rows.
    service::history_prune::spawn(state.clone());

    let app = build_app_router(state);

    let addr: SocketAddr = config.listen.parse().expect("Invalid listen address");
    tracing::info!(
        "RelayPanel listening on {} (public dir: {})",
        addr,
        config.public_dir
    );

    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    // v1.2.12: connect info gives login/register the TCP peer for their
    // per-IP attempt limit (api::auth_throttle).
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .unwrap();
}

/// Open the configured backend, run migrations, and return the repository.
/// Shared by the server path and the CLI subcommands so they can never
/// diverge on which database they touch.
async fn open_database(config: &Config) -> Arc<dyn Repository> {
    // v0.4.3: backend is chosen at startup by the database_url prefix and is
    // fixed for the process lifetime — NO runtime switching, NO fallback. If
    // the URL is a PostgreSQL DSN, we init PG; anything else (including the
    // default SQLite file path) inits SQLite.
    //
    // Fail-fast contract: a configured PG backend that can't connect MUST
    // terminate startup. Falling back to SQLite would silently write data
    // locally while the user believes it's in PG — strictly worse than a crash.
    // The `?` in init_db/init_pg propagates errors to `.expect()`, which panics
    // and exits with a non-zero status. No `unwrap_or_else(fallback)` branch.
    if is_postgres_url(&config.database_path) {
        tracing::info!("database backend: PostgreSQL");
        let pool = init_pg(&config.database_path)
            .await
            .expect("Failed to initialize PostgreSQL database");
        Arc::new(PgRepository::new(pool))
    } else {
        if config.database_path == "sqlite::memory:" || config.database_path.is_empty() {
            tracing::info!("database backend: SQLite (in-memory / default)");
        } else {
            tracing::info!("database backend: SQLite ({})", config.database_path);
        }
        let pool = init_db_with_synchronous(&config.database_path, config.sqlite_synchronous)
            .await
            .expect("Failed to initialize SQLite database");
        Arc::new(SqliteRepository::new(pool))
    }
}

/// v1.3.5: Build the complete HTTP router (API + SPA `ServeDir` fallback + `Cache-Control` +
/// gzip/br `CompressionLayer` + optional `CorsLayer` + outermost security headers).
fn build_app_router(state: api::AppState) -> Router {
    let public_dir = ServeDir::new(&state.config.public_dir).fallback(ServeFile::new(format!(
        "{}/index.html",
        state.config.public_dir
    )));

    let mut app = Router::new()
        .nest("/api/v1", api::routes())
        .fallback_service(public_dir)
        // Inner-most response layer: stamps Cache-Control based on path, status, and Content-Type
        // BEFORE CompressionLayer encodes the body.
        .layer(axum::middleware::from_fn(apply_cache_control_header))
        // Compress eligible API JSON and static SPA responses with gzip / brotli.
        .layer(CompressionLayer::new());

    if !state.config.cors_origins.is_empty() {
        let origins: Vec<axum::http::HeaderValue> = state
            .config
            .cors_origins
            .iter()
            .filter_map(|o| o.parse().ok())
            .collect();
        app = app.layer(
            CorsLayer::new()
                .allow_origin(AllowOrigin::list(origins))
                .allow_headers(tower_http::cors::Any)
                .allow_methods(tower_http::cors::Any),
        );
    }

    // Outermost layer: security headers apply unconditionally to every response.
    let app = api::security_headers::apply_security_headers(app);
    app.with_state(state)
}

/// v1.3.5: Set `Cache-Control` headers while preventing 1-year SPA fallback cache poisoning:
/// - Existing `Cache-Control` header on response -> preserved untouched.
/// - `/api` or `/api/*` -> no `Cache-Control` header added.
/// - `304 Not Modified` -> preserved untouched so revalidating `/assets/*` does not downgrade
///   a cached `immutable` entry to `no-cache` (RFC 9111 §4.3.4), and a `304` from the SPA
///   `index.html` fallback under `/assets/*` is never stamped `immutable`.
/// - `/assets/*` -> `public, max-age=31536000, immutable` ONLY when `status.is_success()` AND
///   `Content-Type` does NOT start with `text/html` (a missing chunk falling back to `index.html`
///   or returning 404 gets `no-cache` instead of poisoning browser caches for 1 year).
/// - All other routes (`/`, `/index.html`, SPA client routes) -> `no-cache`.
async fn apply_cache_control_header(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = req.uri().path().to_string();
    let mut resp = next.run(req).await;

    if resp
        .headers()
        .contains_key(axum::http::header::CACHE_CONTROL)
    {
        return resp;
    }
    if path == "/api" || path.starts_with("/api/") {
        return resp;
    }
    // v1.3.5: leave 304 Not Modified untouched (do not inject `no-cache` or blindly stamp `immutable`).
    if resp.status() == axum::http::StatusCode::NOT_MODIFIED {
        return resp;
    }

    let header_val = if path.starts_with("/assets/") {
        let is_html = resp
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| {
                ct.trim_start()
                    .get(..9)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("text/html"))
            });
        if resp.status().is_success() && !is_html {
            axum::http::HeaderValue::from_static("public, max-age=31536000, immutable")
        } else {
            axum::http::HeaderValue::from_static("no-cache")
        }
    } else {
        axum::http::HeaderValue::from_static("no-cache")
    };

    resp.headers_mut()
        .insert(axum::http::header::CACHE_CONTROL, header_val);
    resp
}

#[cfg(test)]
mod router_tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::{header, Request, StatusCode};
    use sqlx::sqlite::SqlitePoolOptions;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tower::ServiceExt;

    fn temp_public_dir() -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "rp-public-p8-{}-{}-{}",
            std::process::id(),
            nanos,
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(dir.join("assets")).unwrap();
        std::fs::write(
            dir.join("index.html"),
            "<!doctype html><html><body>RelayPanel SPA Shell Padding For Compression Test</body></html>",
        )
        .unwrap();
        std::fs::write(
            dir.join("assets").join("app-a1b2c3.js"),
            "console.log('RelayPanel hashed asset bundle content long enough to exceed 32 bytes for gzip');\n",
        )
        .unwrap();
        dir
    }

    async fn test_app(public_dir: &std::path::Path) -> Router {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query(db::schema::SCHEMA_SQL)
            .execute(&pool)
            .await
            .unwrap();
        let state = api::AppState {
            db: Arc::new(SqliteRepository::new(pool)),
            config: Config {
                database_path: "sqlite::memory:".into(),
                listen: "127.0.0.1:0".into(),
                key: "test-key".into(),
                jwt_secret: "a".repeat(32),
                public_dir: public_dir.to_string_lossy().into_owned(),
                public_panel_url: String::new(),
                cors_origins: vec![],
                geoip_enabled: false,
                geoip_cache_ttl: 604_800,
                sqlite_synchronous: Default::default(),
                node_status_retention_days: 30,
            },
            release_cache: api::system::ReleaseCache::new(),
            node_connections: api::ws::NodeConnections::new(),
            diagnose: api::diagnose::DiagnoseRegistry::new(),
            geoip_in_flight: Arc::new(tokio::sync::Mutex::new(std::collections::HashSet::new())),
            node_traffic_locks: service::node_traffic::NodeTrafficLocks::new(),
            legacy_status_absent: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
        };
        build_app_router(state)
    }

    fn assert_security_headers(headers: &axum::http::HeaderMap) {
        assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            headers.get("referrer-policy").unwrap(),
            "strict-origin-when-cross-origin"
        );
        assert!(headers.contains_key("content-security-policy"));
        assert!(headers.contains_key("permissions-policy"));
    }

    /// v1.3.5 (P8): hashed `/assets/*.js` gets 1-year `immutable` caching + gzip compression + security headers.
    #[tokio::test]
    async fn hashed_asset_gets_immutable_cache_and_gzip_compression() {
        let dir = temp_public_dir();
        let app = test_app(&dir).await;

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/assets/app-a1b2c3.js")
                    .header(header::ACCEPT_ENCODING, "gzip, br")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "public, max-age=31536000, immutable"
        );
        let encoding = resp
            .headers()
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            encoding == "gzip" || encoding == "br",
            "expected gzip or br Content-Encoding on >32B asset, got: {encoding:?}"
        );
        assert_security_headers(resp.headers());

        // Also verify explicit `Accept-Encoding: gzip` produces gzip magic bytes (0x1f, 0x8b).
        let app2 = test_app(&dir).await;
        let gz_resp = app2
            .oneshot(
                Request::builder()
                    .uri("/assets/app-a1b2c3.js")
                    .header(header::ACCEPT_ENCODING, "gzip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            gz_resp.headers().get(header::CONTENT_ENCODING).unwrap(),
            "gzip"
        );
        let bytes = to_bytes(gz_resp.into_body(), 64 * 1024).await.unwrap();
        assert!(
            bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b,
            "response body must be valid gzip stream"
        );
    }

    /// v1.3.5 (P8): missing `/assets/missing.js` that falls back to `index.html` (`text/html`)
    /// MUST receive `no-cache` (never 1-year `immutable` cache poisoning!), as must SPA routes;
    /// `/api/v1/*` receives no `Cache-Control` header while retaining security headers.
    #[tokio::test]
    async fn missing_asset_html_fallback_and_spa_routes_are_no_cache_and_api_has_no_cache_header() {
        let dir = temp_public_dir();

        // 1. Missing `/assets/missing.js` -> ServeDir falls back to `index.html` (`text/html`).
        let resp_missing = test_app(&dir)
            .await
            .oneshot(
                Request::builder()
                    .uri("/assets/missing-old-chunk.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_missing.status(), StatusCode::OK);
        assert!(resp_missing
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/html"));
        assert_eq!(
            resp_missing.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-cache",
            "HTML fallback under /assets/* must NEVER be marked immutable"
        );
        assert_security_headers(resp_missing.headers());

        // 2. SPA client route `/dashboard` -> `no-cache`.
        let resp_spa = test_app(&dir)
            .await
            .oneshot(
                Request::builder()
                    .uri("/dashboard")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_spa.status(), StatusCode::OK);
        assert_eq!(
            resp_spa.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-cache"
        );
        assert_security_headers(resp_spa.headers());

        // 3. `/api/v1/health` -> NO `Cache-Control` header added, security headers intact.
        let resp_api = test_app(&dir)
            .await
            .oneshot(
                Request::builder()
                    .uri("/api/v1/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_api.status(), StatusCode::OK);
        assert!(
            resp_api.headers().get(header::CACHE_CONTROL).is_none(),
            "/api/* responses must not have Cache-Control injected"
        );
        assert_security_headers(resp_api.headers());
    }

    /// v1.3.5: conditional `304 Not Modified` on `/assets/*` (real asset or SPA fallback)
    /// MUST leave `Cache-Control` untouched — neither overwriting a cached `immutable` entry
    /// with `no-cache` nor falsely stamping `immutable` onto a revalidated `index.html` fallback.
    #[tokio::test]
    async fn not_modified_asset_and_fallback_leave_cache_control_untouched() {
        let dir = temp_public_dir();

        // 1. Real hashed asset: 200 -> immutable, then If-Modified-Since -> 304 without Cache-Control.
        let resp_ok = test_app(&dir)
            .await
            .oneshot(
                Request::builder()
                    .uri("/assets/app-a1b2c3.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_ok.status(), StatusCode::OK);
        assert_eq!(
            resp_ok.headers().get(header::CACHE_CONTROL).unwrap(),
            "public, max-age=31536000, immutable"
        );
        let last_modified = resp_ok
            .headers()
            .get(header::LAST_MODIFIED)
            .expect("ServeDir must emit Last-Modified on static asset")
            .clone();

        let resp_304 = test_app(&dir)
            .await
            .oneshot(
                Request::builder()
                    .uri("/assets/app-a1b2c3.js")
                    .header(header::IF_MODIFIED_SINCE, last_modified)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_304.status(), StatusCode::NOT_MODIFIED);
        assert!(
            resp_304.headers().get(header::CACHE_CONTROL).is_none(),
            "304 on /assets/* must not overwrite cached immutable header with no-cache"
        );
        assert_security_headers(resp_304.headers());

        // 2. Missing asset falling back to index.html: 200 -> no-cache, then 304 without Cache-Control.
        let fallback_ok = test_app(&dir)
            .await
            .oneshot(
                Request::builder()
                    .uri("/assets/missing-old-chunk.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fallback_ok.status(), StatusCode::OK);
        assert_eq!(
            fallback_ok.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-cache"
        );
        let fallback_lm = fallback_ok
            .headers()
            .get(header::LAST_MODIFIED)
            .expect("ServeFile fallback must emit Last-Modified on index.html")
            .clone();

        let fallback_304 = test_app(&dir)
            .await
            .oneshot(
                Request::builder()
                    .uri("/assets/missing-old-chunk.js")
                    .header(header::IF_MODIFIED_SINCE, fallback_lm)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fallback_304.status(), StatusCode::NOT_MODIFIED);
        assert!(
            fallback_304.headers().get(header::CACHE_CONTROL).is_none(),
            "304 on SPA fallback under /assets/* must not be stamped immutable or no-cache"
        );
        assert_security_headers(fallback_304.headers());
    }
}
