use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use axum::http::StatusCode;
use axum::http::header::{CONNECTION, HeaderValue};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use guide_contracts::ApiError;
use laravel::db::{self, Transaction};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};

use crate::config::guide::Guide;

/// Current time in Unix milliseconds from the application clock (travels in tests only).
pub fn now_ms() -> i64 {
    test_clock::adjust(laravel::now().timestamp().as_millisecond())
}

/// Environment variable naming the injected-clock file (feature `test-clock` only).
pub const TEST_CLOCK_ENV: &str = "GUIDE_TEST_CLOCK";

/// Whether `serve` may honour `GUIDE_TEST_CLOCK`: only a `test-clock` build outside production.
pub const fn test_clock_permitted(feature: bool, production: bool) -> bool {
    feature && !production
}

/// Acceptance tests (T07) move a running edge's clock through the file named by
/// `GUIDE_TEST_CLOCK`: an integer is an offset in milliseconds added to the real clock;
/// `=<unix ms>` freezes the application clock at that instant (exact 1 ms boundaries).
/// Compiled only with the `test-clock` feature; production builds have no such hook and `serve`
/// refuses to start when the variable is set.
#[cfg(feature = "test-clock")]
mod test_clock {
    pub fn adjust(real_ms: i64) -> i64 {
        let text = std::env::var_os(super::TEST_CLOCK_ENV).and_then(|path| std::fs::read_to_string(path).ok());
        apply(text.as_deref(), real_ms)
    }

    pub fn apply(text: Option<&str>, real_ms: i64) -> i64 {
        let text = text.map(str::trim).unwrap_or("");
        match text.strip_prefix('=') {
            Some(abs) => abs.trim().parse().unwrap_or(real_ms),
            None => real_ms + text.parse::<i64>().unwrap_or(0),
        }
    }

    #[cfg(test)]
    #[test]
    fn offset_and_frozen() {
        assert_eq!(apply(None, 10), 10);
        assert_eq!(apply(Some("5\n"), 10), 15);
        assert_eq!(apply(Some("-3"), 10), 7);
        assert_eq!(apply(Some("=1234"), 10), 1234);
        assert_eq!(apply(Some("junk"), 10), 10);
    }
}

#[cfg(not(feature = "test-clock"))]
mod test_clock {
    pub const fn adjust(real_ms: i64) -> i64 {
        real_ms
    }
}

/// RFC 3339 UTC rendering used everywhere on the wire. Deterministic for a stored value.
pub fn iso(ms: i64) -> String {
    match laravel::time::Timestamp::from_millisecond(ms) {
        Ok(ts) if ms % 1000 == 0 => ts.strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
        Ok(ts) => ts.strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        Err(_) => String::new(),
    }
}

pub fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub fn sha256_b64(bytes: &[u8]) -> String {
    b64(&Sha256::digest(bytes))
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).expect("operating system RNG");
    out
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

pub fn parse_uuid(s: &str) -> Result<uuid::Uuid, ApiErr> {
    s.parse().map_err(|_| ApiErr::not_found())
}

/// Parse a JSON body strictly (contract types reject unknown fields).
pub fn parse_json<T: DeserializeOwned>(body: &[u8]) -> Result<T, ApiErr> {
    serde_json::from_slice(body).map_err(|error| {
        let mut fields = serde_json::Map::new();
        fields.insert("body".into(), serde_json::Value::String(schema_message(&error)));
        ApiErr::new(StatusCode::BAD_REQUEST, "invalid_request").fields(fields)
    })
}

fn schema_message(error: &serde_json::Error) -> String {
    let text = error.to_string();
    text.split(" at line")
        .next()
        .unwrap_or("invalid")
        .chars()
        .take(160)
        .collect()
}

/// Error rendered as the contract `ApiError` body. Never carries paths, stacks or secrets.
#[derive(Debug, Clone)]
pub struct ApiErr {
    pub status: StatusCode,
    pub code: &'static str,
    pub retryable: bool,
    pub field_errors: Option<serde_json::Map<String, serde_json::Value>>,
    /// Session ended as a side effect (internal; never rendered).
    pub session: Option<String>,
}

impl ApiErr {
    pub fn with_session(mut self, session: &str) -> Self {
        self.session = Some(session.into());
        self
    }
    pub fn new(status: StatusCode, code: &'static str) -> Self {
        let retryable = matches!(status.as_u16(), 429 | 503 | 507);
        Self {
            status,
            code,
            retryable,
            field_errors: None,
            session: None,
        }
    }
    pub fn fields(mut self, fields: serde_json::Map<String, serde_json::Value>) -> Self {
        self.field_errors = Some(fields);
        self
    }
    pub fn field(self, name: &str, message: &str) -> Self {
        let mut map = serde_json::Map::new();
        map.insert(name.into(), serde_json::Value::String(message.into()));
        self.fields(map)
    }
    pub fn bad_request(code: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code)
    }
    pub fn unauthorized(code: &'static str) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, code)
    }
    pub fn forbidden(code: &'static str) -> Self {
        Self::new(StatusCode::FORBIDDEN, code)
    }
    pub fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found")
    }
    pub fn conflict(code: &'static str) -> Self {
        Self::new(StatusCode::CONFLICT, code)
    }
    pub fn gone(code: &'static str) -> Self {
        Self::new(StatusCode::GONE, code)
    }
    pub fn too_large() -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, "too_large")
    }
    pub fn integrity(code: &'static str) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, code)
    }
    pub fn rate_limited() -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited")
    }
    pub fn unavailable(code: &'static str) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, code)
    }
    pub fn insufficient_storage() -> Self {
        Self::new(StatusCode::INSUFFICIENT_STORAGE, "insufficient_storage")
    }
    pub fn internal() -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal")
    }
}

impl fmt::Display for ApiErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.status.as_u16(), self.code)
    }
}

impl std::error::Error for ApiErr {}

impl From<laravel::Error> for ApiErr {
    fn from(error: laravel::Error) -> Self {
        if let Some(api) = error.downcast_ref::<ApiErr>() {
            return api.clone();
        }
        if db::is_unique_violation(&error) {
            return ApiErr::conflict("conflict");
        }
        tracing::error!(error = %error, "internal error");
        ApiErr::internal()
    }
}

impl laravel::http::IntoResponse for ApiErr {
    fn into_response(self) -> laravel::http::Response {
        laravel::http::IntoResponse::into_response(IntoResponse::into_response(self))
    }
}

/// Marks responses rendered from `ApiErr` (removed before leaving the API group).
pub const ERROR_MARKER: &str = "x-guide-api-error";
/// The `ApiErr` code, for the rejection audit (removed before leaving the API group).
pub const ERROR_CODE_HEADER: &str = "x-guide-api-error-code";

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        let body = ApiError {
            code: self.code.to_string(),
            request_id: new_id(),
            retryable: self.retryable,
            field_errors: self.field_errors,
        };
        let mut response = (
            self.status,
            [(ERROR_MARKER, "1"), (ERROR_CODE_HEADER, self.code)],
            axum::Json(body),
        )
            .into_response();
        if self.code == super::auth::CERT_EXPIRED {
            response
                .headers_mut()
                .insert(CONNECTION, HeaderValue::from_static("close"));
        }
        response
    }
}

pub type ApiResult<T> = Result<T, ApiErr>;

/// Run a transaction; `ApiErr`s returned inside roll back and surface unchanged.
///
/// The first statement changes no row but takes SQLite's write lock. `BEGIN` is deferred: a
/// transaction that reads first and writes later fails at once with SQLITE_BUSY when another
/// process (a console command, a backup) wrote in between, and `busy_timeout` does not apply.
pub async fn tx<T, F>(callback: F) -> ApiResult<T>
where
    F: AsyncFnOnce(&mut Transaction<'_>) -> laravel::Result<T>,
{
    db::transaction(async |t| {
        db::query!("UPDATE audit_events SET seq = seq WHERE 0").update().await?;
        callback(t).await
    })
    .await
    .map_err(ApiErr::from)
}

/// Abort a transaction with an API error.
pub fn fail<T>(error: ApiErr) -> laravel::Result<T> {
    Err(laravel::Error::from(error))
}

pub fn data_dir() -> PathBuf {
    Guide::current().data_dir()
}

static KEYS: LazyLock<Mutex<HashMap<PathBuf, [u8; 32]>>> = LazyLock::new(Default::default);

/// A 32-byte secret stored in `<data_dir>/keys/<name>.key` (0600), created on first use.
pub fn secret_key(name: &str) -> laravel::Result<[u8; 32]> {
    secret_key_at(data_dir().join("keys").join(format!("{name}.key")))
}

/// A 32-byte secret at `path`, created only when the file does not exist yet. Any other read
/// error stops the caller: silently replacing a key would end sessions or orphan checkpoints.
pub fn secret_key_at(path: PathBuf) -> laravel::Result<[u8; 32]> {
    let mut cache = KEYS.lock().unwrap();
    if let Some(key) = cache.get(&path) {
        return Ok(*key);
    }
    let key = load_or_create_key(&path)?;
    cache.insert(path, key);
    Ok(key)
}

fn load_or_create_key(path: &Path) -> laravel::Result<[u8; 32]> {
    match std::fs::read(path) {
        Ok(bytes) => {
            return bytes
                .as_slice()
                .try_into()
                .map_err(|_| laravel::Error::msg("key file has wrong length"));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(laravel::Error::msg(format!("key file unreadable: {}", error.kind()))),
    }
    let key = random_bytes::<32>();
    guide_pki::write_file(path, &key, 0o600)?;
    Ok(key)
}

/// F-15: `?cursor=&limit=` on list endpoints. Without either, the endpoint keeps its old
/// bare-array response; with one, it answers `guide_contracts::Page`.
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct PageQuery {
    pub cursor: Option<String>,
    pub limit: Option<u32>,
}

impl PageQuery {
    pub fn paged(&self) -> bool {
        self.cursor.is_some() || self.limit.is_some()
    }
    pub fn limit(&self) -> i64 {
        i64::from(self.limit.unwrap_or(50).clamp(1, guide_contracts::MAX_PAGE_LIMIT))
    }
    /// `<ms>:<id>` keyset cursor; anything else is a 400, never a silent restart.
    pub fn time_key(&self) -> ApiResult<Option<(i64, String)>> {
        let Some(cursor) = &self.cursor else { return Ok(None) };
        let (at, id) = cursor
            .split_once(':')
            .ok_or_else(|| ApiErr::bad_request("invalid_cursor"))?;
        Ok(Some((
            at.parse().map_err(|_| ApiErr::bad_request("invalid_cursor"))?,
            id.to_string(),
        )))
    }
}

/// Serialize as `Page` when paged, else as the bare array.
pub fn page_or_list<T: serde::Serialize>(query: &PageQuery, items: Vec<T>, next: Option<String>) -> serde_json::Value {
    if query.paged() {
        serde_json::to_value(guide_contracts::Page {
            items,
            next_cursor: next,
        })
        .unwrap_or_default()
    } else {
        serde_json::to_value(items).unwrap_or_default()
    }
}
