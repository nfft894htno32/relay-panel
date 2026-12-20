use serde::Deserialize;

/// Sentinel value that, if seen in JWT_SECRET at startup, means the operator
/// forgot to override the example from docker-compose.yaml. We refuse to boot.
const INSECURE_JWT_SECRET: &str = "change-me-jwt-secret";

/// The compiled-in app version. Bumped per release.
///
/// **Single source of truth for the panel version.** This MUST stay in sync
/// with the entries listed in `docs/VERSIONS.md` (the version-sync checklist):
/// `crates/node/Cargo.toml`, `scripts/relay-node-install.sh` (SCRIPT_VERSION),
/// `docker-compose.release.yaml` (GHCR image tags), the README version badges,
/// and this constant.
///
/// Overridable at runtime via the `APP_VERSION` env var — used by CI to inject
/// the version into the Docker image without rebuilding. If the env var is
/// unset, the compiled-in default below is used.
const COMPILED_APP_VERSION: &str = "1.3.5";

/// Resolve the effective app version: the `APP_VERSION` env var if set,
/// otherwise the compiled-in default. Cached for the process lifetime.
pub fn app_version() -> &'static str {
    static CACHED: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CACHED.get_or_init(|| {
        std::env::var("APP_VERSION").unwrap_or_else(|_| COMPILED_APP_VERSION.to_string())
    })
}

/// v1.3.5: SQLite `PRAGMA synchronous` durability level (`SQLITE_SYNCHRONOUS`).
/// Defaults to `Normal` (recommended for WAL mode); `Full` forces an extra fsync on every commit.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum SqliteSynchronous {
    #[default]
    Normal,
    Full,
}

impl SqliteSynchronous {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Full => "full",
        }
    }

    pub fn to_sqlx(self) -> sqlx::sqlite::SqliteSynchronous {
        match self {
            Self::Normal => sqlx::sqlite::SqliteSynchronous::Normal,
            Self::Full => sqlx::sqlite::SqliteSynchronous::Full,
        }
    }
}

/// v1.3.5: default and maximum retention days for offline `node_status:*` records (`NODE_STATUS_RETENTION_DAYS`).
pub const DEFAULT_NODE_STATUS_RETENTION_DAYS: u64 = 30;
pub const MAX_NODE_STATUS_RETENTION_DAYS: u64 = 3650;

#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    pub database_path: String,
    pub listen: String,
    // License/panel key — read from env so future endpoints can validate
    // installations, but no handler uses it yet in this MVP.
    #[allow(dead_code)]
    pub key: String,
    pub jwt_secret: String,
    pub public_dir: String,
    /// The public-facing panel URL that nodes should connect to.
    /// e.g. "http://203.0.113.10:18888" or "https://panel.example.com".
    /// If empty, the frontend falls back to window.location.origin.
    pub public_panel_url: String,
    /// Allowed CORS origins for the API. Comma-separated, e.g.
    /// "http://localhost:5173,https://panel.example.com". Empty (default) → no
    /// CORS layer is applied at all, which is correct for the standard
    /// same-origin deployment (panel serves the built frontend itself).
    ///
    /// v0.3.9: replaces the old `CorsLayer::permissive()`, which allowed ANY
    /// origin to call the admin API with the browser's credentials. Set this
    /// only for cross-origin dev (Vite dev server) or a split frontend/backend.
    pub cors_origins: Vec<String>,
    /// v0.4.19: GeoIP enrichment (node-level region from public IP). Uses
    /// built-in primary (ipinfo.io Lite) + fallback (ipwho.is) providers;
    /// the GeoIP URL is no longer user-configurable. Caches results in KVS
    /// for `geoip_cache_ttl` seconds. Failure degrades to "未知", never
    /// blocks node status or forwarding.
    pub geoip_enabled: bool,
    pub geoip_cache_ttl: u64,
    /// v1.3.5: SQLite WAL synchronous level (`normal` or `full`, default `normal`).
    pub sqlite_synchronous: SqliteSynchronous,
    /// v1.3.5: auto-prune offline node records older than N days (`0` = disabled, default `30`, max `3650`).
    pub node_status_retention_days: u64,
}

impl Config {
    pub fn load() -> Self {
        let database_path = std::env::var("DATABASE_URL")
            .or_else(|_| std::env::var("DATABASE_PATH"))
            .unwrap_or_else(|_| "sqlite:data.db?mode=rwc".into());
        let listen = std::env::var("LISTEN").unwrap_or_else(|_| "0.0.0.0:18888".into());
        let key = std::env::var("PANEL_KEY").unwrap_or_else(|_| "default-key".into());
        let jwt_secret =
            std::env::var("JWT_SECRET").unwrap_or_else(|_| uuid::Uuid::new_v4().to_string());
        let public_dir = std::env::var("PUBLIC_DIR").unwrap_or_else(|_| "public".into());
        let public_panel_url = std::env::var("PUBLIC_PANEL_URL").unwrap_or_else(|_| String::new());
        let cors_origins = std::env::var("CORS_ORIGINS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>();

        let geoip_enabled = parse_geoip_enabled(std::env::var("GEOIP_ENABLED").ok());
        let geoip_cache_ttl = std::env::var("GEOIP_CACHE_TTL")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(604_800); // 7 days
                                 // v1.3.5: parse SQLITE_SYNCHRONOUS and NODE_STATUS_RETENTION_DAYS at config load time
                                 // so database init and background sweepers never read process-global env vars directly.
        let sqlite_synchronous =
            parse_sqlite_synchronous(std::env::var("SQLITE_SYNCHRONOUS").ok().as_deref());
        let node_status_retention_days = parse_node_status_retention_days(
            std::env::var("NODE_STATUS_RETENTION_DAYS").ok().as_deref(),
        );

        let cfg = Self {
            database_path,
            listen,
            key,
            jwt_secret,
            public_dir,
            public_panel_url,
            cors_origins,
            geoip_enabled,
            geoip_cache_ttl,
            sqlite_synchronous,
            node_status_retention_days,
        };
        cfg.validate();
        cfg
    }

    /// Refuse to start with an obviously-insecure JWT secret. In production
    /// (where JWT_SECRET is set from docker-compose), the placeholder value
    /// must be replaced. The random fallback above is fine for local dev
    /// because it is generated fresh each run and passes the check.
    fn validate(&self) {
        if let Some(problem) = jwt_secret_problem(&self.jwt_secret) {
            eprintln!(
                "FATAL: JWT_SECRET {}.\n  \
                 Generate one with:  openssl rand -hex 32\n  \
                 Then set JWT_SECRET in your environment / .env and restart.\n  \
                 (deploy.sh replaces a short JWT_SECRET in .env automatically.)",
                problem
            );
            std::process::exit(1);
        }
    }
}

/// v1.2.12: minimum JWT_SECRET length in bytes. Tokens are HS256-signed, so
/// anyone holding one issued token can brute-force the secret offline and then
/// mint an admin token; a short secret falls quickly. 32 bytes is the HS256 key
/// size (`openssl rand -hex 32` gives 64 characters, the uuid dev fallback 36).
const MIN_JWT_SECRET_LEN: usize = 32;

/// Why `secret` is unusable as the JWT signing key, or `None` if it is fine.
fn jwt_secret_problem(secret: &str) -> Option<String> {
    if secret.is_empty() {
        return Some("is empty".into());
    }
    if secret == INSECURE_JWT_SECRET {
        return Some(format!(
            "is still the insecure placeholder \"{INSECURE_JWT_SECRET}\""
        ));
    }
    if secret.len() < MIN_JWT_SECRET_LEN {
        return Some(format!(
            "is too short ({} bytes, at least {MIN_JWT_SECRET_LEN} required)",
            secret.len()
        ));
    }
    None
}

/// v0.4.16: parse `GEOIP_ENABLED` into a boolean. Extracted as a pure function
/// so the truth table is unit-testable.
///
/// Semantics (GeoIP defaults ON since v0.4.16):
/// - `None` (env var unset) → `true` (the new default — opt-out model)
/// - `Some("0")` / `Some("false")` (any case) → `false` (explicit opt-out)
/// - any other value → `true`
///
/// Note the inversion vs v0.4.15's opt-in logic: an UNSET var now enables
/// GeoIP, and only an explicit `0`/`false` disables it. This keeps a fat-finger
/// typo (e.g. `GEOIP_ENABLED=ttru`) from silently disabling GeoIP — it stays
/// on, matching the operator's intent of "default on".
fn parse_geoip_enabled(raw: Option<String>) -> bool {
    match raw {
        Some(v) => !(v == "0" || v.eq_ignore_ascii_case("false")),
        None => true,
    }
}

/// v1.3.5: parse `SQLITE_SYNCHRONOUS` (case-insensitive `normal` / `full`, default `normal`).
/// Invalid values log a warning and fall back to `normal` (never `off`, which risks DB corruption).
pub(crate) fn parse_sqlite_synchronous(raw: Option<&str>) -> SqliteSynchronous {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return SqliteSynchronous::Normal;
    };
    if trimmed.eq_ignore_ascii_case("normal") {
        SqliteSynchronous::Normal
    } else if trimmed.eq_ignore_ascii_case("full") {
        SqliteSynchronous::Full
    } else {
        tracing::warn!(
            "SQLITE_SYNCHRONOUS={:?} is invalid (expected 'normal' or 'full'); falling back to 'normal'",
            trimmed
        );
        SqliteSynchronous::Normal
    }
}

/// v1.3.5: parse `NODE_STATUS_RETENTION_DAYS` (`0` disables pruning; clamped to `<= 3650` days).
pub(crate) fn parse_node_status_retention_days(raw: Option<&str>) -> u64 {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return DEFAULT_NODE_STATUS_RETENTION_DAYS;
    };
    match trimmed.parse::<u64>() {
        Ok(d) if d > MAX_NODE_STATUS_RETENTION_DAYS => {
            tracing::warn!(
                "NODE_STATUS_RETENTION_DAYS={} exceeds max {}; clamping to {}",
                d,
                MAX_NODE_STATUS_RETENTION_DAYS,
                MAX_NODE_STATUS_RETENTION_DAYS
            );
            MAX_NODE_STATUS_RETENTION_DAYS
        }
        Ok(d) => d,
        Err(_) => {
            tracing::warn!(
                "NODE_STATUS_RETENTION_DAYS={:?} is invalid; falling back to {}",
                trimmed,
                DEFAULT_NODE_STATUS_RETENTION_DAYS
            );
            DEFAULT_NODE_STATUS_RETENTION_DAYS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        jwt_secret_problem, parse_geoip_enabled, parse_node_status_retention_days,
        parse_sqlite_synchronous, SqliteSynchronous, DEFAULT_NODE_STATUS_RETENTION_DAYS,
        INSECURE_JWT_SECRET, MAX_NODE_STATUS_RETENTION_DAYS,
    };

    /// v1.2.12: a short JWT_SECRET is brute-forceable offline from any issued
    /// token, so the panel must refuse it — not only the empty/placeholder case.
    #[test]
    fn jwt_secret_must_be_long_enough() {
        assert!(jwt_secret_problem("").is_some());
        assert!(jwt_secret_problem(INSECURE_JWT_SECRET).is_some());
        assert!(jwt_secret_problem("abc").is_some());
        assert!(jwt_secret_problem(&"a".repeat(31)).is_some());

        assert!(jwt_secret_problem(&"a".repeat(32)).is_none());
        // What deploy.sh generates (openssl rand -hex 32).
        assert!(jwt_secret_problem(&"0f".repeat(32)).is_none());
        // The dev fallback when JWT_SECRET is unset.
        assert!(jwt_secret_problem(&uuid::Uuid::new_v4().to_string()).is_none());
    }

    /// v0.4.16: pin the GEOIP_ENABLED truth table. The default flipped from
    /// false (v0.4.15, opt-in) to true (opt-out). This test guards against a
    /// future refactor that silently reverts the default or mis-parses the
    /// opt-out spellings.
    #[test]
    fn geoip_enabled_truth_table() {
        // Unset → ON (the v0.4.16 default flip).
        assert!(parse_geoip_enabled(None));

        // Explicit opt-out spellings → OFF.
        assert!(!parse_geoip_enabled(Some("false".into())));
        assert!(!parse_geoip_enabled(Some("FALSE".into())));
        assert!(!parse_geoip_enabled(Some("False".into())));
        assert!(!parse_geoip_enabled(Some("0".into())));

        // Explicit opt-in (and anything else) → ON.
        assert!(parse_geoip_enabled(Some("true".into())));
        assert!(parse_geoip_enabled(Some("1".into())));
        assert!(parse_geoip_enabled(Some("yes".into())));
        // A typo must NOT silently disable GeoIP (default-on intent).
        assert!(parse_geoip_enabled(Some("ttru".into())));
        assert!(parse_geoip_enabled(Some("".into())));
    }

    /// v1.3.5: verify SQLITE_SYNCHRONOUS parsing is case-insensitive and safely falls back to Normal.
    #[test]
    fn sqlite_synchronous_truth_table() {
        assert_eq!(parse_sqlite_synchronous(None), SqliteSynchronous::Normal);
        assert_eq!(
            parse_sqlite_synchronous(Some("")),
            SqliteSynchronous::Normal
        );
        assert_eq!(
            parse_sqlite_synchronous(Some("  ")),
            SqliteSynchronous::Normal
        );
        assert_eq!(
            parse_sqlite_synchronous(Some("normal")),
            SqliteSynchronous::Normal
        );
        assert_eq!(
            parse_sqlite_synchronous(Some("NORMAL")),
            SqliteSynchronous::Normal
        );
        assert_eq!(
            parse_sqlite_synchronous(Some("Full")),
            SqliteSynchronous::Full
        );
        assert_eq!(
            parse_sqlite_synchronous(Some("  FULL  ")),
            SqliteSynchronous::Full
        );
        // Unsafe `off` or typos fall back to `Normal`.
        assert_eq!(
            parse_sqlite_synchronous(Some("off")),
            SqliteSynchronous::Normal
        );
        assert_eq!(
            parse_sqlite_synchronous(Some("0")),
            SqliteSynchronous::Normal
        );
        assert_eq!(
            parse_sqlite_synchronous(Some("bogus")),
            SqliteSynchronous::Normal
        );
    }

    /// v1.3.5: verify NODE_STATUS_RETENTION_DAYS default, 0 opt-out, clamping, and invalid fallback.
    #[test]
    fn node_status_retention_days_truth_table() {
        assert_eq!(
            parse_node_status_retention_days(None),
            DEFAULT_NODE_STATUS_RETENTION_DAYS
        );
        assert_eq!(
            parse_node_status_retention_days(Some("")),
            DEFAULT_NODE_STATUS_RETENTION_DAYS
        );
        assert_eq!(parse_node_status_retention_days(Some("0")), 0);
        assert_eq!(parse_node_status_retention_days(Some("15")), 15);
        assert_eq!(
            parse_node_status_retention_days(Some("3650")),
            MAX_NODE_STATUS_RETENTION_DAYS
        );
        assert_eq!(
            parse_node_status_retention_days(Some("999999")),
            MAX_NODE_STATUS_RETENTION_DAYS
        );
        assert_eq!(
            parse_node_status_retention_days(Some("-5")),
            DEFAULT_NODE_STATUS_RETENTION_DAYS
        );
        assert_eq!(
            parse_node_status_retention_days(Some("abc")),
            DEFAULT_NODE_STATUS_RETENTION_DAYS
        );
    }
}
