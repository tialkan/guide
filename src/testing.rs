use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use laravel::Application;
use laravel::foundation::ApplicationBuilder;

/// Create a fresh application for tests, reading `.env.testing` or `.env` with the overrides below.
pub fn create() -> Application {
    configure().create()
}

pub fn configure() -> ApplicationBuilder {
    base(crate::configure()).refresh_database()
}

fn base(builder: ApplicationBuilder) -> ApplicationBuilder {
    builder.for_testing(env!("CARGO_MANIFEST_DIR")).with_envs([
        ("APP_ENV", "testing"),
        ("APP_DEBUG", "true"),
        ("BCRYPT_ROUNDS", "4"),
        ("BROADCAST_CONNECTION", "discard"),
        ("CACHE_STORE", "memory"),
        ("FEATURE_STORE", "memory"),
        ("MAIL_MAILER", "log"),
        ("OTEL_SDK_DISABLED", "true"),
        ("QUEUE_CONNECTION", "sync"),
        ("SEARCH_ENGINE", "database"),
        ("SESSION_DRIVER", "memory"),
        ("SMS_SENDER", "log"),
        ("WORKFLOW_STORE", "memory"),
    ])
}

/// A GUIDE node on a real SQLite file and data directory of its own (no rollback wrapper), so
/// tests can restart the edge on the same state, race real transactions and inspect the disk.
pub fn node() -> Application {
    node_in(&fresh_dir())
}

pub fn node_in(dir: &Path) -> Application {
    node_with(dir, &[])
}

/// As [`node_in`], with extra environment values (e.g. `GUIDE_LDAP_URL`).
pub fn node_with(dir: &Path, envs: &[(&str, &str)]) -> Application {
    std::fs::create_dir_all(dir).expect("test data dir");
    let url = format!(
        "sqlite://{}/guide.sqlite?mode=rwc&journal_mode=wal&synchronous=full&busy_timeout=5000",
        dir.display()
    );
    base(crate::configure())
        .with_envs([
            ("DATABASE_URL", url.as_str()),
            ("GUIDE_DATA_DIR", &dir.display().to_string()),
            ("GUIDE_NODE_ID", "test-node"),
            // The development host disk may be nearly full; quota-based 507 is tested separately...
            ("GUIDE_MIN_FREE_PERCENT", "0"),
        ])
        .with_envs(envs.iter().copied())
        .create()
}

pub fn fresh_dir() -> PathBuf {
    std::env::temp_dir()
        .join("guide-tests")
        .join(uuid::Uuid::new_v4().to_string())
}

/// Shorter time limits for one node, so timeout tests do not wait for the production values.
#[derive(Debug, Default, Clone, Copy)]
pub struct Limits {
    pub ldap: Option<Duration>,
    pub ws_ping: Option<Duration>,
    pub body_gap: Option<Duration>,
    pub anonymous_life: Option<Duration>,
}

/// Keyed by data directory: nodes of other tests in this process keep the production limits.
static LIMITS: LazyLock<Mutex<HashMap<PathBuf, Limits>>> = LazyLock::new(Default::default);

pub fn set_limits(limits: Limits) {
    LIMITS
        .lock()
        .unwrap()
        .insert(crate::services::support::data_dir(), limits);
}

pub fn limits() -> Limits {
    LIMITS
        .lock()
        .unwrap()
        .get(&crate::services::support::data_dir())
        .copied()
        .unwrap_or_default()
}
