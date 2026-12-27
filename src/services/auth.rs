//! Authentication (section 4.1): Argon2id passwords, JWT access tokens bound to the TLS client
//! certificate, rotating refresh tokens, per-request user/session/device/CIDR checks.

use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use guide_contracts::{ACCESS_TOKEN_SECS, REFRESH_TOKEN_SECS, Role, TokenPair};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use laravel::db;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use super::audit::{self, Event};
use super::settings;
use super::support::{ApiErr, ApiResult, b64, iso, new_id, now_ms, random_bytes, secret_key, sha256_b64, tx};
use crate::config::guide::Guide;

/// Connection facts the TLS listener attaches to every request. Never derived from headers.
#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub ip: IpAddr,
    pub cert_fingerprint: Option<String>,
    /// End of that certificate, or of the issuing CA presented with it if that is earlier; Unix ms.
    pub cert_not_after: Option<i64>,
}

impl PeerInfo {
    /// TLS compared the dates when the connection started; it may have outlived them since.
    pub fn cert_expired(&self) -> bool {
        self.cert_not_after.is_some_and(|end| now_ms() > end)
    }
}

/// 401 code for [`PeerInfo::cert_expired`]. The answer also closes the connection, so the client's next
/// try meets TLS, whose refusal every client version explains as an expired certificate.
pub const CERT_EXPIRED: &str = "certificate_expired";

/// Request headers the listener strips from client input (and sets itself, informationally).
pub const PEER_CERT_HEADER: &str = "x-guide-client-cert-fingerprint";
pub const PEER_IP_HEADER: &str = "x-guide-peer-ip";

/// The verified peer: TLS facts plus the CIDR policy.
#[derive(Debug, Clone)]
pub struct Peer(pub PeerInfo);

impl Peer {
    pub fn fingerprint(&self) -> ApiResult<&str> {
        self.0
            .cert_fingerprint
            .as_deref()
            .ok_or(ApiErr::unauthorized("client_certificate_required"))
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Peer {
    type Rejection = ApiErr;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiErr> {
        let info = parts
            .extensions
            .get::<PeerInfo>()
            .cloned()
            .ok_or(ApiErr::unauthorized("tls_required"))?;
        check_cidr(info.ip).await?;
        if info.cert_expired() {
            return Err(ApiErr::unauthorized(CERT_EXPIRED));
        }
        // ADR 0005: a revoked certificate is refused here too, whatever the TLS layer decided.
        if let Some(fp) = &info.cert_fingerprint
            && super::pki_issuing::is_revoked(fp).await?
        {
            return Err(ApiErr::unauthorized("certificate_revoked"));
        }
        Ok(Peer(info))
    }
}

/// Used when neither GUIDE_ALLOWED_CIDRS nor the policy names a network (ADR 0006): private
/// RFC 1918 ranges, IPv6 unique-local and loopback. "Any address" must be configured explicitly.
pub const DEFAULT_CIDRS: &[&str] = guide_contracts::DEFAULT_PRIVATE_CIDRS;

pub fn default_cidrs() -> Vec<ipnet::IpNet> {
    DEFAULT_CIDRS
        .iter()
        .map(|c| c.parse().expect("valid default CIDR"))
        .collect()
}

/// Both allow-lists apply; when both are empty the private default does (never "any").
pub async fn check_cidr(ip: IpAddr) -> ApiResult<()> {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    let install = Guide::current()
        .cidrs()
        .map_err(|_| ApiErr::forbidden("address_not_allowed"))?;
    let policy = settings::current().await?.allowed_cidrs();
    let lists = if install.is_empty() && policy.is_empty() {
        vec![default_cidrs()]
    } else {
        vec![install, policy]
    };
    for list in lists {
        if !list.is_empty() && !list.iter().any(|net| net.contains(&ip)) {
            return Err(ApiErr::forbidden("address_not_allowed"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- passwords

/// One permit per core: an Argon2id run takes about 19 MiB, and requests waiting for a permit cost
/// next to nothing, so a flood of sign-ins cannot use up the memory of a small node.
static ARGON2: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(argon2_permits())));
/// Below the 30 s limit of a request, so the client gets the retryable answer.
const ARGON2_WAIT: Duration = Duration::from_secs(20);

fn argon2_permits() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get())
}

/// Every Argon2id run of the node goes through here. The permit belongs to the running work: a
/// request that gives up does not make room for another while its run still holds the memory.
async fn argon2<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> ApiResult<T> {
    let permit = tokio::time::timeout(ARGON2_WAIT, ARGON2.clone().acquire_owned())
        .await
        .map_err(|_| ApiErr::unavailable("busy"))?
        .map_err(|_| ApiErr::internal())?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|_| ApiErr::internal())
}

pub async fn hash_password(password: String) -> ApiResult<String> {
    if password.chars().count() < 10 {
        return Err(ApiErr::bad_request("weak_password").field("password", "en az 10 karakter"));
    }
    argon2(move || {
        let salt = SaltString::encode_b64(&random_bytes::<16>()).map_err(|_| ApiErr::internal())?;
        Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map(|hash| hash.to_string())
            .map_err(|_| ApiErr::internal())
    })
    .await?
}

/// An error means the password was not checked (the node is busy), not that it is wrong.
pub async fn verify_password(hash: String, password: String) -> ApiResult<bool> {
    argon2(move || {
        PasswordHash::new(&hash)
            .is_ok_and(|parsed| Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok())
    })
    .await
}

// ---------------------------------------------------------------- tokens

#[derive(Debug, Serialize, Deserialize)]
struct Cnf {
    #[serde(rename = "x5t#S256")]
    x5t: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Claims {
    iss: String,
    aud: String,
    sub: String,
    sid: String,
    device_id: Option<String>,
    jti: String,
    iat: i64,
    exp: i64,
    cnf: Cnf,
}

fn jwt_key() -> laravel::Result<[u8; 32]> {
    secret_key("jwt")
}

fn access_token(session: &str, user: &str, device: Option<&str>, fingerprint: &str) -> laravel::Result<(String, i64)> {
    let now = now_ms() / 1000;
    let exp = now + ACCESS_TOKEN_SECS as i64;
    let issuer = Guide::current().issuer();
    let claims = Claims {
        iss: issuer.clone(),
        aud: issuer,
        sub: user.into(),
        sid: session.into(),
        device_id: device.map(Into::into),
        jti: new_id(),
        iat: now,
        exp,
        cnf: Cnf {
            x5t: fingerprint.into(),
        },
    };
    let token = jsonwebtoken::encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(&jwt_key()?),
    )?;
    Ok((token, exp * 1000))
}

fn decode_access(token: &str) -> ApiResult<Claims> {
    let issuer = Guide::current().issuer();
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.set_issuer(&[&issuer]);
    validation.set_audience(&[&issuer]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    let key = jwt_key().map_err(ApiErr::from)?;
    let data = jsonwebtoken::decode::<Claims>(token, &DecodingKey::from_secret(&key), &validation)
        .map_err(|_| ApiErr::unauthorized("invalid_token"))?;
    if now_ms() / 1000 >= data.claims.exp {
        return Err(ApiErr::unauthorized("token_expired"));
    }
    Ok(data.claims)
}

fn new_refresh_token() -> String {
    format!("grt_{}", b64(&random_bytes::<32>()))
}

/// How long the response to a refresh can be fetched again with the token it consumed.
const REFRESH_REPLAY_MS: i64 = 10_000;

/// HMAC-SHA256 (base64url) under the node key `name`.
fn node_mac(name: &str, text: &str) -> laravel::Result<String> {
    let key = EncodingKey::from_secret(&secret_key(name)?);
    Ok(jsonwebtoken::crypto::sign(text.as_bytes(), &key, Algorithm::HS256)?)
}

/// The token that replaces `token`: a MAC under a node key. Only hashes are stored, so this
/// is what lets a lost response be repeated with the very same successor instead of a second one.
fn successor_token(token: &str) -> laravel::Result<String> {
    Ok(format!("grt_{}", node_mac("refresh", token)?))
}

/// Stored in place of a network source. Keyed: a plain digest of an IPv4 address is undone by
/// trying all addresses.
pub(super) fn source_ref(source: &str) -> laravel::Result<String> {
    node_mac("source", source)
}

/// Store `refresh` as the session's current token and issue the pair, inside the current transaction.
async fn issue(
    refresh: String,
    session: &str,
    user: &str,
    device: Option<&str>,
    fingerprint: &str,
    session_expires: i64,
) -> laravel::Result<TokenPair> {
    let hash = sha256_b64(refresh.as_bytes());
    let now = now_ms();
    db::query!("INSERT INTO refresh_tokens (token_hash, session_id, created_at) VALUES ({hash}, {session}, {now})")
        .insert()
        .await?;
    db::query!("UPDATE auth_sessions SET refresh_hash = {hash}, rotated_at = {now} WHERE id = {session}")
        .update()
        .await?;
    token_pair(refresh, session, user, device, fingerprint, session_expires)
}

fn token_pair(
    refresh: String,
    session: &str,
    user: &str,
    device: Option<&str>,
    fingerprint: &str,
    session_expires: i64,
) -> laravel::Result<TokenPair> {
    let (access, access_exp) = access_token(session, user, device, fingerprint)?;
    Ok(TokenPair {
        access_token: access,
        refresh_token: refresh,
        access_expires_at: iso(access_exp),
        refresh_expires_at: iso(session_expires),
    })
}

#[derive(db::FromRow)]
pub struct UserRow {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub password_hash: String,
    pub roles: String,
    pub status: String,
    pub failed_logins: i64,
    pub locked_until: Option<i64>,
    pub admin_cert_fingerprint: Option<String>,
    /// `local` (Argon2id) or `ldap` (ADR 0005; no local password).
    pub auth_source: String,
    pub ldap_guid: Option<String>,
}

impl UserRow {
    pub fn roles(&self) -> Vec<Role> {
        serde_json::from_str(&self.roles).unwrap_or_default()
    }
}

pub async fn find_user_by_name(username: &str) -> laravel::Result<Option<UserRow>> {
    db::query!(
        "SELECT id, username, display_name, password_hash, roles, status, failed_logins, locked_until, admin_cert_fingerprint,
                auth_source, ldap_guid
         FROM users WHERE username = {username}"
    )
    .select_one_as::<UserRow>()
    .await
}

pub async fn find_user(id: &str) -> laravel::Result<Option<UserRow>> {
    db::query!(
        "SELECT id, username, display_name, password_hash, roles, status, failed_logins, locked_until, admin_cert_fingerprint,
                auth_source, ldap_guid
         FROM users WHERE id = {id}"
    )
    .select_one_as::<UserRow>()
    .await
}

const MAX_FAILED_LOGINS: i64 = 5;
const LOCKOUT_MS: i64 = 15 * 60 * 1000;

/// Attempts are counted per (username, source), where the source is the TLS certificate
/// and peer address hashed together: a holder of one certificate can only lock themselves out,
/// not the account (F-04). Unknown and known usernames behave identically.
fn login_source(peer: &Peer) -> laravel::Result<String> {
    source_ref(&format!(
        "{}|{}",
        peer.0.ip,
        peer.0.cert_fingerprint.as_deref().unwrap_or("-")
    ))
}

/// Counter key of a typed name. Directories ignore case, so every spelling shares one counter.
fn name_key(username: &str) -> String {
    username.trim().to_lowercase().chars().take(64).collect()
}

/// Second counter key of a directory account, for spellings only the directory equates.
fn guid_key(guid: &str) -> String {
    format!("guid:{guid}")
}

/// Whether this attempt may go on to the password. It is counted before the password is checked,
/// so parallel attempts cannot pass the limit together: `forget` clears the counter after a success,
/// `release` takes back an attempt that never reached a decision.
async fn reserve(key: &str, source: &str, actor: Option<&str>) -> ApiResult<bool> {
    #[derive(db::FromRow)]
    struct Row {
        locked_until: Option<i64>,
        refused: i64,
    }
    let now = now_ms();
    let lock_at = now + LOCKOUT_MS;
    tx(async |_| {
        let row = db::query!("SELECT locked_until, refused FROM login_failures WHERE username = {key} AND source_hash = {source}")
            .select_one_as::<Row>()
            .await?;
        if let Some(Row { locked_until: Some(until), refused }) = row {
            if until > now {
                // One event per lock; the repeats follow as a number (`report_refused`).
                if refused == 0 {
                    audit::append(Event::new("auth.login").result("denied").actor(actor).reason(LOCKED)).await?;
                }
                db::query!("UPDATE login_failures SET refused = refused + 1 WHERE username = {key} AND source_hash = {source}")
                    .update()
                    .await?;
                return Ok(false);
            }
            report_refused(refused, actor).await?;
        }
        db::query!(
            "INSERT INTO login_failures (username, source_hash, failures, locked_until, updated_at) VALUES ({key}, {source}, 1, NULL, {now})
             ON CONFLICT(username, source_hash) DO UPDATE SET
                failures = CASE WHEN locked_until IS NULL THEN failures + 1 ELSE 1 END,
                locked_until = NULL, refused = 0, updated_at = {now}"
        )
        .insert()
        .await?;
        db::query!(
            "UPDATE login_failures SET locked_until = {lock_at}
             WHERE username = {key} AND source_hash = {source} AND failures >= {MAX_FAILED_LOGINS}"
        )
        .update()
        .await?;
        Ok(true)
    })
    .await
}

/// Take back one reserved attempt: the directory or the node could not check the password.
async fn release(key: &str, source: &str) -> laravel::Result<()> {
    db::query!(
        "UPDATE login_failures SET failures = MAX(failures - 1, 0),
            locked_until = CASE WHEN failures - 1 >= {MAX_FAILED_LOGINS} THEN locked_until END
         WHERE username = {key} AND source_hash = {source}"
    )
    .update()
    .await?;
    Ok(())
}

async fn forget(key: &str, source: &str) -> laravel::Result<()> {
    db::query!("DELETE FROM login_failures WHERE username = {key} AND source_hash = {source}")
        .delete()
        .await?;
    Ok(())
}

/// How often attempts were refused during a lock, beyond the one its event already stands for.
async fn report_refused(refused: i64, actor: Option<&str>) -> laravel::Result<()> {
    if refused > 1 {
        let reason = format!("locked:+{}", refused - 1);
        audit::append(
            Event::new("auth.login")
                .result("denied")
                .actor(actor)
                .reason(reason.as_str()),
        )
        .await?;
    }
    Ok(())
}

/// Clear every counter of an account (inside a transaction): an administrator changed it.
pub(super) async fn clear_lockout(user: &UserRow) -> laravel::Result<()> {
    let name = name_key(&user.username);
    let guid = user.ldap_guid.as_deref().map(guid_key);
    let refused = db::query!("SELECT refused FROM login_failures WHERE username = {name} OR username = {guid}")
        .select_as::<i64>()
        .await?;
    for refused in refused {
        report_refused(refused, Some(&user.id)).await?;
    }
    db::query!("DELETE FROM login_failures WHERE username = {name} OR username = {guid}")
        .delete()
        .await?;
    Ok(())
}

/// Write the repeat counts of locks that ended without another attempt. Called by the cleanup pass.
pub async fn report_ended_locks() -> ApiResult<()> {
    #[derive(db::FromRow)]
    struct Row {
        refused: i64,
        user_id: Option<String>,
    }
    let now = now_ms();
    tx(async |_| {
        let rows = db::query!(
            "SELECT f.refused, (SELECT u.id FROM users u WHERE lower(u.username) = f.username OR 'guid:' || u.ldap_guid = f.username LIMIT 1) AS user_id
             FROM login_failures f WHERE f.refused > 0 AND f.locked_until <= {now}"
        )
        .select_as::<Row>()
        .await?;
        if rows.is_empty() {
            return Ok(());
        }
        for row in rows {
            report_refused(row.refused, row.user_id.as_deref()).await?;
        }
        db::query!("UPDATE login_failures SET refused = 0 WHERE refused > 0 AND locked_until <= {now}")
            .update()
            .await?;
        Ok(())
    })
    .await
}

/// Reason of a refusal during a lock; `reserve` has written its event.
pub(super) const LOCKED: &str = "locked";

/// A refused sign-in.
pub(super) struct Refusal {
    /// Audit reason code.
    pub reason: &'static str,
    /// The password was judged; false when the directory could not be asked.
    pub counted: bool,
}

/// Limits the tries at one directory account from one source, whatever spelling finds it.
pub(super) struct AccountLimit<'a> {
    source: &'a str,
}

impl AccountLimit<'_> {
    pub async fn reserve(&self, guid: &str) -> ApiResult<bool> {
        reserve(&guid_key(guid), self.source, None).await
    }
    pub async fn release(&self, guid: &str) -> laravel::Result<()> {
        release(&guid_key(guid), self.source).await
    }
    pub async fn forget(&self, guid: &str) -> laravel::Result<()> {
        forget(&guid_key(guid), self.source).await
    }
}

/// Check username + password with lockout. Used by login and enrollment; enrollment names the
/// `owner` of its code, and a password is never tried on anybody else.
pub async fn authenticate(peer: &Peer, username: &str, password: &str, owner: Option<&UserRow>) -> ApiResult<UserRow> {
    let source = login_source(peer)?;
    let key = name_key(username);
    let user = find_user_by_name(username).await?;
    let actor = user.as_ref().map(|u| u.id.clone());
    if !reserve(&key, &source, actor.as_deref()).await? {
        return Err(ApiErr::rate_limited());
    }
    // ADR 0005: a local account always uses its Argon2id hash; any other name goes to the
    // directory when LDAP is configured. Every failure answers the same 401.
    let local = user.as_ref().is_some_and(|u| u.auth_source == "local");
    let ldap_on = matches!(super::ldap::config(), Ok(Some(_)));
    let (user, failure) = if local || !ldap_on {
        let (hash, usable) = match &user {
            Some(user) if local => (user.password_hash.clone(), true),
            _ => (DUMMY_HASH.into(), false),
        };
        let valid = match verify_password(hash, password.into()).await {
            Ok(valid) => valid && usable,
            Err(error) => {
                release(&key, &source).await?;
                return Err(error);
            }
        };
        let wrong = Refusal {
            reason: "invalid_credentials",
            counted: true,
        };
        if valid {
            (user, None)
        } else {
            (None, Some((wrong, "auth.login")))
        }
    } else {
        let limit = AccountLimit { source: &source };
        match super::ldap::sign_in(user.as_ref(), owner, username, password, &limit).await {
            Ok(row) => (Some(row), None),
            Err(refusal) => (None, Some((refusal, "auth.ldap.denied"))),
        }
    };
    if let Some((refusal, kind)) = failure {
        tx(async |_| {
            if !refusal.counted {
                release(&key, &source).await?;
            }
            if refusal.reason != LOCKED {
                audit::append(
                    Event::new(kind)
                        .result("denied")
                        .actor(actor.as_deref())
                        .reason(refusal.reason),
                )
                .await?;
            }
            Ok(())
        })
        .await?;
        return Err(ApiErr::unauthorized("invalid_credentials"));
    }
    let user = user.expect("valid credentials imply a user");
    forget(&key, &source).await?;
    if user.status != "ACTIVE" {
        return Err(ApiErr::forbidden("user_inactive"));
    }
    Ok(user)
}

const DUMMY_HASH: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$Zm9vYmFyYmF6cXV4cXV1eHF1dXhxdXV4cXV1eHF1dXg";

#[derive(db::FromRow)]
struct DeviceAuth {
    id: String,
    user_id: String,
    status: String,
}

/// POST /auth/login: password + approved certificate (device, or the admin browser certificate).
pub async fn login(peer: &Peer, username: &str, password: &str) -> ApiResult<TokenPair> {
    let fingerprint = peer.fingerprint()?.to_string();
    let user = authenticate(peer, username, password, None).await?;
    let device = db::query!("SELECT id, user_id, status FROM devices WHERE cert_fingerprint = {fingerprint}")
        .select_one_as::<DeviceAuth>()
        .await?;
    let device_id = match device {
        Some(device) if device.user_id == user.id && device.status == "ACTIVE" => Some(device.id),
        Some(device) if device.user_id == user.id && device.status == "PENDING" => {
            return Err(ApiErr::forbidden("device_pending"));
        }
        Some(_) => return Err(ApiErr::forbidden("device_not_allowed")),
        None if user.admin_cert_fingerprint.as_deref() == Some(fingerprint.as_str()) => {
            // Registered by fingerprint only, or before the end date was kept.
            super::identity::keep_admin_cert_end(&user.id, &fingerprint, peer.0.cert_not_after).await?;
            None
        }
        None => return Err(ApiErr::forbidden("device_not_allowed")),
    };
    let session = new_id();
    let now = now_ms();
    let expires = now + REFRESH_TOKEN_SECS as i64 * 1000;
    let user_id = user.id.clone();
    tx(async |_| {
        let placeholder = new_id();
        db::query!(
            "INSERT INTO auth_sessions (id, user_id, device_id, cert_fingerprint, refresh_hash, created_at, expires_at)
             VALUES ({session}, {user_id}, {device_id}, {fingerprint}, {placeholder}, {now}, {expires})"
        )
        .insert()
        .await?;
        audit::append(
            Event::new("auth.login")
                .actor(user_id.as_str())
                .device(device_id.as_deref()),
        )
        .await?;
        let refresh = new_refresh_token();
        issue(refresh, &session, &user_id, device_id.as_deref(), &fingerprint, expires).await
    })
    .await
}

#[derive(db::FromRow)]
struct RefreshRow {
    session_id: String,
    used_at: Option<i64>,
    user_id: String,
    device_id: Option<String>,
    cert_fingerprint: String,
    expires_at: i64,
    revoked_at: Option<i64>,
    refresh_hash: String,
}

/// POST /auth/refresh: one-time rotation; reusing an old token ends the session. The one
/// exception is a client whose response was lost: for [`REFRESH_REPLAY_MS`] after the rotation,
/// with the same certificate and while the successor is unused, it gets that successor again.
pub async fn refresh(peer: &Peer, token: &str) -> ApiResult<TokenPair> {
    let fingerprint = peer.fingerprint()?.to_string();
    let hash = sha256_b64(token.as_bytes());
    // Before the rotation: an abandoned or timed-out directory check must not burn the token.
    ldap_refresh_check(&hash, &fingerprint).await?;
    let now = now_ms();
    let outcome = tx(async |_| {
        let row = db::query!(
            "SELECT r.session_id, r.used_at, s.user_id, s.device_id, s.cert_fingerprint, s.expires_at, s.revoked_at, s.refresh_hash
             FROM refresh_tokens r JOIN auth_sessions s ON s.id = r.session_id WHERE r.token_hash = {hash}"
        )
        .select_one_as::<RefreshRow>()
        .await?;
        let Some(row) = row else {
            return Ok(Err(ApiErr::unauthorized("invalid_token")));
        };
        if row.revoked_at.is_some() || row.expires_at <= now || row.cert_fingerprint != fingerprint {
            return Ok(Err(ApiErr::unauthorized("session_ended")));
        }
        let next = successor_token(token)?;
        let replay = row.used_at.is_some_and(|used| (0..REFRESH_REPLAY_MS).contains(&(now - used)))
            && row.refresh_hash == sha256_b64(next.as_bytes());
        if row.used_at.is_some() && !replay {
            revoke_session_rows(&row.session_id, "REFRESH_REUSE").await?;
            audit::append(
                Event::new("auth.refresh")
                    .result("denied")
                    .actor(row.user_id.as_str())
                    .reason("REFRESH_REUSE"),
            )
            .await?;
            return Ok(Err(ApiErr::unauthorized("refresh_reused").with_session(&row.session_id)));
        }
        let ok = active_identity(&row.user_id, row.device_id.as_deref(), &fingerprint).await?;
        if let Err(error) = ok {
            return Ok(Err(error));
        }
        if replay {
            audit::append(Event::new("auth.refresh").actor(row.user_id.as_str()).reason("REFRESH_REPLAY")).await?;
            return Ok(Ok(token_pair(
                next,
                &row.session_id,
                &row.user_id,
                row.device_id.as_deref(),
                &fingerprint,
                row.expires_at,
            )?));
        }
        db::query!("UPDATE refresh_tokens SET used_at = {now} WHERE token_hash = {hash}")
            .update()
            .await?;
        Ok(Ok(issue(
            next,
            &row.session_id,
            &row.user_id,
            row.device_id.as_deref(),
            &fingerprint,
            row.expires_at,
        )
        .await?))
    })
    .await?;
    if let Err(error) = &outcome
        && let Some(session) = &error.session
    {
        crate::signaling::hub().close_session(session, "REFRESH_REUSE");
    }
    outcome
}

/// ADR 0005: a directory account that was disabled or left the GUIDE group is refused at
/// refresh; its sessions end and the local record is disabled. An unreachable directory lets
/// the refresh through. Only a token `refresh` would accept (unused, or inside the replay window)
/// is worth asking about: any other is left to `refresh`, which reports it.
async fn ldap_refresh_check(token_hash: &str, fingerprint: &str) -> ApiResult<()> {
    #[derive(db::FromRow)]
    struct Row {
        session_id: String,
        user_id: String,
        username: String,
        auth_source: String,
        ldap_guid: Option<String>,
    }
    let now = now_ms();
    let replay_since = now - REFRESH_REPLAY_MS;
    let row = db::query!(
        "SELECT s.id AS session_id, u.id AS user_id, u.username, u.auth_source, u.ldap_guid
         FROM refresh_tokens r JOIN auth_sessions s ON s.id = r.session_id JOIN users u ON u.id = s.user_id
         WHERE r.token_hash = {token_hash} AND (r.used_at IS NULL OR r.used_at > {replay_since}) AND s.revoked_at IS NULL AND s.expires_at > {now}
           AND s.cert_fingerprint = {fingerprint} AND u.status = 'ACTIVE'"
    )
    .select_one_as::<Row>()
    .await?;
    let Some(row) = row.filter(|r| r.auth_source == "ldap") else {
        return Ok(());
    };
    if super::ldap::still_allowed(&row.username, row.ldap_guid.as_deref()).await != Some(false) {
        return Ok(());
    }
    let now = now_ms();
    tx(async |_| {
        db::query!("UPDATE users SET status = 'DISABLED', disabled_by = 'ldap', updated_at = {now} WHERE id = {row.user_id} AND status = 'ACTIVE'").update().await?;
        db::query!("UPDATE auth_sessions SET revoked_at = {now}, revoke_reason = 'LDAP_DISABLED' WHERE user_id = {row.user_id} AND revoked_at IS NULL")
            .update()
            .await?;
        let devices = db::query!("SELECT id FROM devices WHERE user_id = {row.user_id}").select_as::<String>().await?;
        for device in devices {
            crate::transfers::fail_open_for_device(&device, "USER_LOCKED").await?;
        }
        audit::append(Event::new("auth.ldap.denied").result("denied").actor(row.user_id.as_str()).reason("refresh_directory_denied")).await?;
        Ok(())
    })
    .await?;
    crate::transfers::flush_notifications().await;
    crate::signaling::hub().close_session(&row.session_id, "LDAP_DISABLED");
    crate::signaling::hub().close_user(&row.user_id, "LDAP_DISABLED");
    Err(ApiErr::unauthorized("session_ended"))
}

pub async fn logout(principal: &Principal) -> ApiResult<()> {
    let Some(session) = principal.session_id.clone() else {
        return Err(ApiErr::forbidden("not_a_session"));
    };
    let user = principal.user_id.clone();
    tx(async |_| {
        revoke_session_rows(&session, "LOGOUT").await?;
        audit::append(Event::new("auth.logout").actor(user.as_str())).await?;
        Ok(())
    })
    .await?;
    crate::signaling::hub().close_session(&session, "LOGOUT");
    Ok(())
}

pub async fn revoke_session_rows(session: &str, reason: &str) -> laravel::Result<()> {
    let now = now_ms();
    db::query!("UPDATE auth_sessions SET revoked_at = {now}, revoke_reason = {reason} WHERE id = {session} AND revoked_at IS NULL")
        .update()
        .await?;
    Ok(())
}

// ---------------------------------------------------------------- principal

#[derive(Debug, Clone)]
pub struct Principal {
    pub user_id: String,
    pub roles: Vec<Role>,
    pub session_id: Option<String>,
    pub device_id: Option<String>,
    pub cert_fingerprint: String,
    pub ip: IpAddr,
}

impl Principal {
    pub fn has(&self, role: Role) -> bool {
        self.roles.contains(&role)
    }
    pub fn require(&self, role: Role) -> ApiResult<()> {
        if self.has(role) {
            Ok(())
        } else {
            Err(ApiErr::forbidden("forbidden"))
        }
    }
    /// A USER acting through an approved device.
    pub fn sender_device(&self) -> ApiResult<&str> {
        self.require(Role::User)?;
        self.device_id.as_deref().ok_or(ApiErr::forbidden("device_required"))
    }
    pub fn actor(&self) -> &str {
        &self.user_id
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Principal {
    type Rejection = ApiErr;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiErr> {
        let peer = Peer::from_request_parts(parts, state).await?;
        let header = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let token = header
            .strip_prefix("Bearer ")
            .ok_or(ApiErr::unauthorized("missing_token"))?;
        authorize(&peer, token).await
    }
}

/// Validate a bearer token for this connection. Used by HTTP and WebSocket.
pub async fn authorize(peer: &Peer, token: &str) -> ApiResult<Principal> {
    let fingerprint = peer.fingerprint()?.to_string();
    if token.starts_with("gsk_") {
        return super::service_keys::authorize(token, &fingerprint, peer.0.ip).await;
    }
    let claims = decode_access(token)?;
    if claims.cnf.x5t != fingerprint {
        return Err(ApiErr::unauthorized("certificate_mismatch"));
    }
    let session = db::query!(
        "SELECT user_id, device_id, cert_fingerprint, expires_at, revoked_at FROM auth_sessions WHERE id = {claims.sid}"
    )
    .select_one_as::<SessionRow>()
    .await?
    .ok_or(ApiErr::unauthorized("session_ended"))?;
    if session.revoked_at.is_some()
        || session.expires_at <= now_ms()
        || session.user_id != claims.sub
        || session.cert_fingerprint != fingerprint
        || session.device_id != claims.device_id
    {
        return Err(ApiErr::unauthorized("session_ended"));
    }
    let roles = active_identity(&claims.sub, claims.device_id.as_deref(), &fingerprint).await??;
    Ok(Principal {
        user_id: claims.sub,
        roles,
        session_id: Some(claims.sid),
        device_id: claims.device_id,
        cert_fingerprint: fingerprint,
        ip: peer.0.ip,
    })
}

/// The session behind a long-lived connection is still valid (independent of access-token
/// expiry, so sockets survive token refresh but not revocation, lockout or device loss).
pub async fn session_alive(principal: &Principal) -> bool {
    let Some(session) = &principal.session_id else {
        return false;
    };
    let Ok(Some(row)) = db::query!(
        "SELECT user_id, device_id, cert_fingerprint, expires_at, revoked_at FROM auth_sessions WHERE id = {session}"
    )
    .select_one_as::<SessionRow>()
    .await
    else {
        return false;
    };
    if row.revoked_at.is_some() || row.expires_at <= now_ms() {
        return false;
    }
    matches!(
        active_identity(&row.user_id, row.device_id.as_deref(), &row.cert_fingerprint).await,
        Ok(Ok(_))
    )
}

#[derive(db::FromRow)]
struct SessionRow {
    user_id: String,
    device_id: Option<String>,
    cert_fingerprint: String,
    expires_at: i64,
    revoked_at: Option<i64>,
}

/// The user is active and the device (if any) is approved and owns this certificate.
async fn active_identity(
    user_id: &str,
    device_id: Option<&str>,
    fingerprint: &str,
) -> laravel::Result<ApiResult<Vec<Role>>> {
    let Some(user) = find_user(user_id).await? else {
        return Ok(Err(ApiErr::unauthorized("session_ended")));
    };
    if user.status != "ACTIVE" {
        return Ok(Err(ApiErr::forbidden("user_inactive")));
    }
    match device_id {
        Some(device) => {
            let row = db::query!(
                "SELECT id, user_id, status FROM devices WHERE id = {device} AND cert_fingerprint = {fingerprint}"
            )
            .select_one_as::<DeviceAuth>()
            .await?;
            match row {
                Some(row) if row.status == "ACTIVE" && row.user_id == user.id => {}
                _ => return Ok(Err(ApiErr::forbidden("device_not_allowed"))),
            }
        }
        None if user.admin_cert_fingerprint.as_deref() != Some(fingerprint) => {
            return Ok(Err(ApiErr::forbidden("device_not_allowed")));
        }
        None => {}
    }
    Ok(Ok(user.roles()))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    async fn password_hashing_concurrency_is_bounded() {
        static RUNNING: AtomicUsize = AtomicUsize::new(0);
        static PEAK: AtomicUsize = AtomicUsize::new(0);
        let work = || {
            PEAK.fetch_max(RUNNING.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(20));
            RUNNING.fetch_sub(1, Ordering::SeqCst);
        };
        let runs = (0..argon2_permits() * 4).map(|n| async move {
            if n % 4 == 0 {
                // A request that gives up while its run goes on.
                let _ = tokio::time::timeout(Duration::from_millis(5), argon2(work)).await;
            } else {
                argon2(work).await.unwrap();
            }
        });
        futures_util::future::join_all(runs).await;
        let peak = PEAK.load(Ordering::SeqCst);
        assert!((1..=argon2_permits()).contains(&peak), "{peak} at once");
    }

    #[test]
    fn every_spelling_of_a_name_shares_one_counter() {
        assert_eq!(name_key(" AYSE "), name_key("ayse"));
        assert_eq!(name_key(&"x".repeat(300)).len(), 64);
    }
}
