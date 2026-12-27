//! Edge HTTP API client (SDK). All paths are in [`paths`]; every assumption
//! beyond `guide-contracts` is listed in `docs/desktop/client.md`.
//!
//! Access JWT is kept only in memory and only ever sent in the `Authorization`
//! header; it never appears in URLs or logs. Concurrent refreshes are
//! single-flighted through one async mutex.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use guide_contracts::*;
use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::backoff;
use crate::error::{ClientError, Result};

/// Header carrying the download lease id on chunk GET (edge `LEASE_HEADER`).
pub const H_LEASE_ID: &str = guide_contracts::LEASE_ID_HEADER;
pub const H_IDEMPOTENCY: &str = "idempotency-key";

pub mod paths {
    use uuid::Uuid;
    pub const HEALTH_LIVE: &str = "/health/live";
    pub const HEALTH_READY: &str = "/health/ready";
    pub const CHALLENGE: &str = "/devices/challenge";
    pub const ENROLL: &str = "/devices/enroll";
    pub const LOGIN: &str = "/auth/login";
    pub const REFRESH: &str = "/auth/refresh";
    pub const LOGOUT: &str = "/auth/logout";
    pub const ME: &str = "/me";
    pub const DIRECTORY: &str = "/directory";
    pub const TRANSFERS: &str = "/transfers";
    pub const WS: &str = "/ws";
    pub const CERT_RENEW: &str = "/devices/me/certificate";
    pub const CERT_RECOVER: &str = "/devices/certificate/recover";
    pub fn enrollment(id: &str) -> String {
        format!("/devices/enrollment/{id}")
    }
    pub fn device_keys(id: Uuid, v: u32) -> String {
        format!("/devices/{id}/keys/{v}")
    }
    pub fn transfer(id: Uuid) -> String {
        format!("/transfers/{id}")
    }
    pub fn transfer_sub(id: Uuid, sub: &str) -> String {
        format!("/transfers/{id}/{sub}")
    }
    pub fn chunk(id: Uuid, n: u64) -> String {
        format!("/transfers/{id}/chunks/{n}")
    }
}

/// Lists may be a bare array or `{items, nextCursor}`.
#[derive(Deserialize)]
#[serde(untagged)]
enum ListOf<T> {
    Bare(Vec<T>),
    Wrapped { items: Vec<T> },
}
impl<T> ListOf<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            Self::Bare(v) | Self::Wrapped { items: v } => v,
        }
    }
}

/// Decode a list item by item: an entry this version cannot read is left out (and named once on
/// stderr by its id), the rest of the list stays usable.
fn readable<T: DeserializeOwned>(items: Vec<serde_json::Value>, id: &str) -> (Vec<T>, Vec<Uuid>) {
    let (mut good, mut bad) = (vec![], vec![]);
    for v in items {
        let item = v.get(id).and_then(|i| i.as_str()).and_then(|s| s.parse().ok());
        match serde_json::from_value(v) {
            Ok(t) => good.push(t),
            Err(e) => {
                let item = item.unwrap_or(Uuid::nil());
                static NAMED: std::sync::Mutex<std::collections::BTreeSet<Uuid>> =
                    std::sync::Mutex::new(std::collections::BTreeSet::new());
                if NAMED.lock().unwrap_or_else(|p| p.into_inner()).insert(item) {
                    eprintln!("guide: okunamayan kayıt atlandı ({id} {item}): {e}");
                }
                bad.push(item);
            }
        }
    }
    (good, bad)
}

/// The place of a message in the edge's order, as `after` expects it (`<ms>_<id>`).
pub(crate) fn message_cursor(received_at: &str, id: Uuid) -> Option<String> {
    let ms = crate::fsutil::parse_rfc3339(received_at)?.unix_timestamp_nanos() / 1_000_000;
    Some(format!("{ms}_{id}"))
}

/// One reply of a message list.
#[derive(Debug, Default, Clone)]
pub struct MessageBatch {
    pub messages: Vec<MessageView>,
    /// Entries this version cannot read (a newer format): never acknowledged, so they stay on the
    /// edge for a client that can.
    pub unreadable: Vec<Uuid>,
    /// Where the last entry stands, readable or not.
    pub last: Option<String>,
    /// More entries follow (always `false` for the pending list, which does not say).
    pub more: bool,
}

impl MessageBatch {
    fn new(items: Vec<serde_json::Value>, more: bool) -> Self {
        let last = items.last().and_then(|v| {
            let id = v.get("messageId")?.as_str()?.parse().ok()?;
            message_cursor(v.get("receivedAt")?.as_str()?, id)
        });
        let (messages, unreadable) = readable(items, "messageId");
        Self {
            messages,
            unreadable,
            last,
            more,
        }
    }

    pub(crate) fn ids(&self) -> impl Iterator<Item = Uuid> + '_ {
        self.messages
            .iter()
            .map(|m| m.message_id)
            .chain(self.unreadable.iter().copied())
    }
}

/// `GET /devices/{id}/keys/{version}` — lenient view, only what verification needs.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceKeysView {
    pub sign_public_key: String,
    pub wrap_public_key: String,
    #[serde(default)]
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Incoming,
    Outgoing,
}

#[derive(Clone)]
enum Body {
    None,
    Json(Vec<u8>),
    Raw(Bytes),
}

/// Called with the rotated refresh token so the caller can persist it in the KeyStore.
pub type RefreshSink = Arc<dyn Fn(Option<&str>) + Send + Sync>;
/// Reads the currently persisted refresh token (another process may have rotated it).
pub type RefreshSource = Arc<dyn Fn() -> Option<String> + Send + Sync>;

// Receipt responses use `guide_contracts::ReceiptView` (same wire shape as before).

pub struct ApiClient {
    http: reqwest::Client,
    base: String,
    tokens: Mutex<Option<Session>>,
    refresh_sink: Option<RefreshSink>,
    refresh_source: Option<RefreshSource>,
    /// From the start of `logout` to the next login: no refresh stores its token.
    signed_out: AtomicBool,
    /// End of the presented client certificate, Unix seconds.
    cert_ends: Option<i64>,
    max_attempts: u32,
}

/// Tokens and when the access token was fetched. Its age is measured here instead of comparing the
/// edge's expiry with this device's clock, which may be off by hours.
struct Session {
    pair: TokenPair,
    since: std::time::Instant,
}

impl Session {
    fn new(pair: TokenPair) -> Self {
        Self {
            pair,
            since: std::time::Instant::now(),
        }
    }
}

/// A chunk request may outlast the edge's own limit (120 s) for it, so that the edge's answer
/// arrives and not a client-side abort.
const CHUNK_TIMEOUT: Duration = Duration::from_secs(130);

/// Attempts for certificate calls: they run inside a login, which must not wait for them long.
const CERT_ATTEMPTS: u32 = 2;

impl std::fmt::Debug for ApiClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiClient")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl ApiClient {
    #[cfg(test)]
    pub(crate) fn try_once(&mut self) {
        self.max_attempts = 1;
    }

    pub fn new(edge_url: &str, tls: Arc<rustls::ClientConfig>) -> Result<Self> {
        let url =
            reqwest::Url::parse(edge_url).map_err(|e| ClientError::Profile(format!("sunucu adresi geçersiz: {e}")))?;
        if url.scheme() != "https" {
            return Err(ClientError::Profile("sunucu adresi https olmalı".into()));
        }
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured((*tls).clone())
            .https_only(true)
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .build()?;
        Ok(Self {
            http,
            base: format!("{}{}", edge_url.trim_end_matches('/'), API_BASE),
            tokens: Mutex::new(None),
            refresh_sink: None,
            refresh_source: None,
            signed_out: AtomicBool::new(false),
            cert_ends: None,
            max_attempts: 6,
        })
    }

    pub fn with_refresh_sink(mut self, s: RefreshSink) -> Self {
        self.refresh_sink = Some(s);
        self
    }

    pub fn with_refresh_source(mut self, s: RefreshSource) -> Self {
        self.refresh_source = Some(s);
        self
    }

    /// End of the presented client certificate: a connection that fails after it is reported as
    /// [`ClientError::CertExpired`], since the edge ends the TLS handshake without saying why.
    pub fn with_cert_end(mut self, not_after: Option<i64>) -> Self {
        self.cert_ends = not_after;
        self
    }

    /// `e`, or the reason behind it when the client certificate has expired.
    pub(crate) fn explain(&self, e: ClientError) -> ClientError {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        match e {
            ClientError::Network(_) if self.cert_ends.is_some_and(|end| now > end) => ClientError::CertExpired,
            e => e,
        }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    /// Seed a refresh token (from the KeyStore); access token is obtained lazily.
    pub async fn set_refresh_token(&self, refresh: String) {
        *self.tokens.lock().await = Some(Session::new(TokenPair {
            access_token: String::new(),
            refresh_token: refresh,
            access_expires_at: String::new(),
            refresh_expires_at: String::new(),
        }));
    }

    /// Current access token, refreshed when missing or within 30 s of expiry.
    pub async fn access_token(&self) -> Result<String> {
        let (cur, age) = {
            let g = self.tokens.lock().await;
            let t = g.as_ref().ok_or(ClientError::NotLoggedIn)?;
            (t.pair.access_token.clone(), t.since.elapsed())
        };
        if !cur.is_empty() && age < Duration::from_secs(ACCESS_TOKEN_SECS - 30) {
            return Ok(cur);
        }
        self.refresh_after(&cur).await
    }

    /// Force a refresh unless another task already replaced `stale` (e.g. after a WS 401).
    pub async fn refresh_now(&self, stale: &str) -> Result<String> {
        self.refresh_after(stale).await
    }

    /// Single-flight refresh: if another task already replaced `stale`, reuse its result.
    async fn refresh_after(&self, stale: &str) -> Result<String> {
        let mut g = self.tokens.lock().await;
        let t = &g.as_ref().ok_or(ClientError::NotLoggedIn)?.pair;
        if t.access_token != stale && !t.access_token.is_empty() {
            return Ok(t.access_token.clone());
        }
        // Another process (e.g. a CLI command next to `watch`) may have rotated the token.
        let mut rt = t.refresh_token.clone();
        if let Some(src) = &self.refresh_source
            && let Some(stored) = src()
        {
            rt = stored;
        }
        let body = serde_json::to_vec(&RefreshRequest { refresh_token: rt }).expect("json");
        let r = self
            .raw(
                Method::POST,
                paths::REFRESH,
                &Body::Json(body),
                None,
                Some(&new_idempotency_key()),
                None,
            )
            .await;
        match r {
            Ok((_, b)) => {
                let pair: TokenPair = decode(&b)?;
                let access = pair.access_token.clone();
                if let Some(s) = &self.refresh_sink
                    && !self.signed_out.load(Ordering::SeqCst)
                {
                    s(Some(&pair.refresh_token));
                }
                *g = Some(Session::new(pair));
                Ok(access)
            }
            // Any other refusal (this network is not allowed, a proxy answered) says nothing about
            // the session: the token stays, and the caller sees the real reason.
            Err(e) if e.ends_session() => {
                *g = None;
                if let Some(s) = &self.refresh_sink {
                    s(None);
                }
                Err(ClientError::NotLoggedIn)
            }
            Err(e) => Err(e),
        }
    }

    async fn raw(
        &self,
        method: Method,
        path: &str,
        body: &Body,
        bearer: Option<&str>,
        idem: Option<&str>,
        extra: Option<(&str, String)>,
    ) -> Result<(u16, Bytes)> {
        let mut rb = self
            .http
            .request(method, format!("{}{}", self.base, path))
            .header("accept", "application/json");
        if let Some(t) = bearer {
            rb = rb.bearer_auth(t);
        }
        if let Some(k) = idem {
            rb = rb.header(H_IDEMPOTENCY, k);
        }
        if let Some((h, v)) = extra {
            rb = rb.header(h, v);
        }
        if path.contains("/chunks/") {
            rb = rb.timeout(CHUNK_TIMEOUT);
        }
        rb = match body {
            Body::None => rb,
            Body::Json(b) => rb.header("content-type", "application/json").body(b.clone()),
            Body::Raw(b) => rb.header("content-type", "application/octet-stream").body(b.clone()),
        };
        let resp = rb.send().await.map_err(|e| self.explain(e.into()))?;
        let status = resp.status().as_u16();
        let bytes = resp.bytes().await.map_err(|e| self.explain(e.into()))?;
        if (200..300).contains(&status) {
            Ok((status, bytes))
        } else {
            Err(ClientError::from_api(status, &bytes))
        }
    }

    /// Authenticated (or not) request with 401→refresh once, and backoff on transient errors.
    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Body,
        auth: bool,
        idem: Option<String>,
        extra: Option<(&str, String)>,
    ) -> Result<Bytes> {
        self.call_up_to(self.max_attempts, method, path, body, auth, idem, extra)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn call_up_to(
        &self,
        max_attempts: u32,
        method: Method,
        path: &str,
        body: Body,
        auth: bool,
        idem: Option<String>,
        extra: Option<(&str, String)>,
    ) -> Result<Bytes> {
        let mut attempt = 0u32;
        let mut refreshed = false;
        loop {
            let token = if auth { Some(self.access_token().await?) } else { None };
            match self
                .raw(
                    method.clone(),
                    path,
                    &body,
                    token.as_deref(),
                    idem.as_deref(),
                    extra.clone(),
                )
                .await
            {
                Ok((_, b)) => return Ok(b),
                Err(e) if auth && e.status() == Some(401) && !refreshed => {
                    refreshed = true;
                    self.refresh_after(token.as_deref().unwrap_or("")).await?;
                }
                Err(e) if e.is_retryable() && attempt + 1 < max_attempts => {
                    tokio::time::sleep(backoff::delay(attempt)).await;
                    attempt += 1;
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        decode(&self.call(Method::GET, path, Body::None, true, None, None).await?)
    }

    async fn post<B: Serialize, T: DeserializeOwned>(&self, path: &str, body: &B, auth: bool) -> Result<T> {
        let b = serde_json::to_vec(body).expect("json");
        decode_or_null(
            &self
                .call(
                    Method::POST,
                    path,
                    Body::Json(b),
                    auth,
                    Some(new_idempotency_key()),
                    None,
                )
                .await?,
        )
    }

    // ------------------------------------------------------------ endpoints

    pub async fn health_live(&self) -> Result<serde_json::Value> {
        decode_or_null(
            &self
                .call(Method::GET, paths::HEALTH_LIVE, Body::None, false, None, None)
                .await?,
        )
    }
    pub async fn health_ready(&self) -> Result<serde_json::Value> {
        decode_or_null(
            &self
                .call(Method::GET, paths::HEALTH_READY, Body::None, false, None, None)
                .await?,
        )
    }
    pub async fn challenge(&self) -> Result<ChallengeView> {
        self.post(paths::CHALLENGE, &serde_json::json!({}), false).await
    }
    /// Sent once: the edge spends the code and the challenge when it accepts the request, so a
    /// repeat after a lost answer could only be refused and would hide what happened.
    pub async fn enroll(&self, req: &EnrollRequest) -> Result<serde_json::Value> {
        let sent = self
            .http
            .post(format!("{}{}", self.base, paths::ENROLL))
            .header("accept", "application/json")
            .header(H_IDEMPOTENCY, new_idempotency_key())
            .json(req)
            .send()
            .await;
        let resp = match sent {
            Err(e) if e.is_connect() => return Err(e.into()),
            r => r.map_err(enrollment_unconfirmed)?,
        };
        let status = resp.status().as_u16();
        let body = resp.bytes().await.map_err(enrollment_unconfirmed)?;
        match status {
            200..300 => decode(&body).map_err(|e| ClientError::EnrollmentUnconfirmed(e.to_string())),
            500 | 502 | 504 => Err(ClientError::EnrollmentUnconfirmed(
                ClientError::from_api(status, &body).to_string(),
            )),
            _ => Err(ClientError::from_api(status, &body)),
        }
    }
    /// ADR 0005 poll: no client certificate, poll secret only in a header (never in the URL).
    pub async fn enrollment_status(&self, enrollment_id: &str, poll_secret: &str) -> Result<EnrollmentStatus> {
        decode(
            &self
                .call(
                    Method::GET,
                    &paths::enrollment(enrollment_id),
                    Body::None,
                    false,
                    None,
                    Some((POLL_SECRET_HEADER, poll_secret.to_owned())),
                )
                .await?,
        )
    }
    /// `POST /devices/me/certificate` over the current mTLS session.
    pub async fn renew_certificate(&self, csr_pem: &str) -> Result<EnrollmentStatus> {
        let request = CertificateRenewRequest { csr: csr_pem.into() };
        self.certificate(paths::CERT_RENEW, &request, true).await
    }
    /// `POST /devices/certificate/recover` (ADR 0008), sent without a client certificate.
    pub async fn recover_certificate(
        &self,
        request: &guide_contracts::CertificateRecoverRequest,
    ) -> Result<EnrollmentStatus> {
        self.certificate(paths::CERT_RECOVER, request, false).await
    }
    async fn certificate<B: Serialize>(&self, path: &str, request: &B, auth: bool) -> Result<EnrollmentStatus> {
        let body = Body::Json(serde_json::to_vec(request).expect("json"));
        let key = Some(new_idempotency_key());
        decode(
            &self
                .call_up_to(CERT_ATTEMPTS, Method::POST, path, body, auth, key, None)
                .await?,
        )
    }
    pub async fn login(&self, username: &str, password: &str) -> Result<TokenPair> {
        let pair: TokenPair = self
            .post(
                paths::LOGIN,
                &LoginRequest {
                    username: username.into(),
                    password: password.into(),
                },
                false,
            )
            .await?;
        self.signed_out.store(false, Ordering::SeqCst);
        if let Some(s) = &self.refresh_sink {
            s(Some(&pair.refresh_token));
        }
        *self.tokens.lock().await = Some(Session::new(pair.clone()));
        Ok(pair)
    }
    /// The stored refresh token goes first: the caller may give up waiting for the edge, and a
    /// request still under way must not store a new one afterwards.
    pub async fn logout(&self) -> Result<()> {
        self.signed_out.store(true, Ordering::SeqCst);
        if let Some(s) = &self.refresh_sink {
            s(None);
        }
        let res = if self.tokens.lock().await.is_some() {
            self.call(Method::POST, paths::LOGOUT, Body::None, true, None, None)
                .await
                .map(|_| ())
        } else {
            Ok(())
        };
        *self.tokens.lock().await = None;
        if let Some(s) = &self.refresh_sink {
            s(None);
        }
        res
    }
    pub async fn me(&self) -> Result<MeView> {
        self.get(paths::ME).await
    }
    pub async fn directory(&self) -> Result<Vec<DirectoryEntry>> {
        Ok(self.get::<ListOf<DirectoryEntry>>(paths::DIRECTORY).await?.into_vec())
    }
    pub async fn device_keys(&self, device: Uuid, version: u32) -> Result<DeviceKeysView> {
        self.get(&paths::device_keys(device, version)).await
    }
    pub async fn create_transfer(&self, req: &CreateTransferRequest, idempotency_key: &str) -> Result<TransferView> {
        let b = serde_json::to_vec(req).expect("json");
        decode(
            &self
                .call(
                    Method::POST,
                    paths::TRANSFERS,
                    Body::Json(b),
                    true,
                    Some(idempotency_key.into()),
                    None,
                )
                .await?,
        )
    }
    pub async fn list_transfers(&self, dir: Option<Direction>) -> Result<Vec<TransferView>> {
        let p = match dir {
            Some(Direction::Incoming) => format!("{}?direction=incoming", paths::TRANSFERS),
            Some(Direction::Outgoing) => format!("{}?direction=outgoing", paths::TRANSFERS),
            None => paths::TRANSFERS.into(),
        };
        let items = self.get::<ListOf<serde_json::Value>>(&p).await?.into_vec();
        Ok(readable(items, "transferId").0)
    }
    /// F-15 keyset page (`?cursor=&limit=`); follow `next_cursor` until `None`.
    pub async fn list_transfers_page(
        &self,
        dir: Option<Direction>,
        state: Option<TransferState>,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<guide_contracts::Page<TransferView>> {
        let mut p = format!("{}?limit={limit}", paths::TRANSFERS);
        match dir {
            Some(Direction::Incoming) => p.push_str("&direction=incoming"),
            Some(Direction::Outgoing) => p.push_str("&direction=outgoing"),
            None => {}
        }
        if let Some(st) = state {
            p.push_str("&state=");
            p.push_str(st.as_str());
        }
        if let Some(c) = cursor {
            p.push_str("&cursor=");
            p.extend(c.bytes().map(|b| match b {
                b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'-' => (b as char).to_string(),
                _ => format!("%{b:02X}"),
            }));
        }
        let page: guide_contracts::Page<serde_json::Value> = self.get(&p).await?;
        Ok(guide_contracts::Page {
            items: readable(page.items, "transferId").0,
            next_cursor: page.next_cursor,
        })
    }
    pub async fn get_transfer(&self, id: Uuid) -> Result<TransferView> {
        self.get(&paths::transfer(id)).await
    }
    pub async fn put_envelope(&self, id: Uuid, env: &Envelope) -> Result<serde_json::Value> {
        let b = serde_json::to_vec(env).expect("json");
        decode_or_null(
            &self
                .call(
                    Method::PUT,
                    &paths::transfer_sub(id, "envelope"),
                    Body::Json(b),
                    true,
                    None,
                    None,
                )
                .await?,
        )
    }
    pub async fn get_envelope(&self, id: Uuid) -> Result<Envelope> {
        let raw: serde_json::Value = self.get(&paths::transfer_sub(id, "envelope")).await?;
        // A newer version may carry fields this one does not know: that is not a damaged envelope.
        let protocol = raw.pointer("/body/header/protocol").and_then(|v| v.as_u64());
        if protocol.is_some_and(|p| p != u64::from(PROTOCOL_VERSION)) {
            return Err(ClientError::UnsupportedVersion);
        }
        serde_json::from_value(raw).map_err(|e| ClientError::Decode(e.to_string()))
    }
    pub async fn route(&self, id: Uuid, req: &RouteRequest) -> Result<serde_json::Value> {
        self.post(&paths::transfer_sub(id, "route"), req, true).await
    }
    pub async fn lease(&self, id: Uuid, req: &LeaseRequest) -> Result<LeaseView> {
        self.post(&paths::transfer_sub(id, "lease"), req, true).await
    }
    pub async fn put_chunk(&self, id: Uuid, n: u64, sealed: Vec<u8>) -> Result<()> {
        self.call(
            Method::PUT,
            &paths::chunk(id, n),
            Body::Raw(sealed.into()),
            true,
            None,
            None,
        )
        .await
        .map(|_| ())
    }
    pub async fn get_chunk(&self, id: Uuid, n: u64, lease_id: Uuid) -> Result<Vec<u8>> {
        self.call(
            Method::GET,
            &paths::chunk(id, n),
            Body::None,
            true,
            None,
            Some((H_LEASE_ID, lease_id.to_string())),
        )
        .await
        .map(Vec::from)
    }
    pub async fn commit(&self, id: Uuid, expected_version: u64) -> Result<serde_json::Value> {
        self.post(
            &paths::transfer_sub(id, "commit"),
            &VersionRequest { expected_version },
            true,
        )
        .await
    }
    pub async fn post_receipt(&self, id: Uuid, r: &Receipt) -> Result<ReceiptView> {
        self.post(&paths::transfer_sub(id, "receipt"), r, true).await
    }
    pub async fn get_receipt(&self, id: Uuid) -> Result<ReceiptView> {
        self.get(&paths::transfer_sub(id, "receipt")).await
    }
    pub async fn cancel(&self, id: Uuid, expected_version: u64) -> Result<serde_json::Value> {
        self.post(
            &paths::transfer_sub(id, "cancel"),
            &VersionRequest { expected_version },
            true,
        )
        .await
    }
    pub async fn reject(&self, id: Uuid, expected_version: u64) -> Result<serde_json::Value> {
        self.reject_with(id, expected_version, None).await
    }
    /// `POST /transfers/{id}/reject` with `{expectedVersion, reason?}`. `reason` is omitted
    /// when `None`, so the body stays a valid `VersionRequest` for older edges.
    pub async fn reject_with(
        &self,
        id: Uuid,
        expected_version: u64,
        reason: Option<RejectReason>,
    ) -> Result<serde_json::Value> {
        self.post(
            &paths::transfer_sub(id, "reject"),
            &reject_body(expected_version, reason),
            true,
        )
        .await
    }

    // ------------------------------------------------------------ messaging (ADR 0003)

    pub async fn conversations(&self) -> Result<Vec<ConversationView>> {
        Ok(self
            .get::<ListOf<ConversationView>>(message_api::CONVERSATIONS)
            .await?
            .into_vec())
    }
    pub async fn create_conversation(&self, req: &CreateConversationRequest) -> Result<ConversationView> {
        self.post(message_api::CONVERSATIONS, req, true).await
    }
    pub async fn conversation(&self, id: Uuid) -> Result<ConversationView> {
        self.get(&msg_path(message_api::CONVERSATION, id)).await
    }
    pub async fn update_members(&self, id: Uuid, req: &UpdateMembersRequest) -> Result<ConversationView> {
        let b = serde_json::to_vec(req).expect("json");
        decode(
            &self
                .call(
                    Method::PATCH,
                    &msg_path(message_api::MEMBERS, id),
                    Body::Json(b),
                    true,
                    Some(new_idempotency_key()),
                    None,
                )
                .await?,
        )
    }
    pub async fn leave_conversation(&self, id: Uuid) -> Result<()> {
        self.call(
            Method::POST,
            &msg_path(message_api::LEAVE, id),
            Body::None,
            true,
            Some(new_idempotency_key()),
            None,
        )
        .await
        .map(|_| ())
    }
    pub async fn conversation_devices(&self, id: Uuid) -> Result<ConversationDevices> {
        self.get(&msg_path(message_api::DEVICES, id)).await
    }
    pub async fn post_message(&self, conv: Uuid, m: &SealedMessage) -> Result<MessageView> {
        self.post(&msg_path(message_api::MESSAGES, conv), m, true).await
    }
    pub async fn messages(&self, conv: Uuid, after: Option<&str>, limit: u32) -> Result<MessageBatch> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Raw {
            messages: Vec<serde_json::Value>,
            next_cursor: Option<String>,
        }
        let mut p = format!("{}?limit={limit}", msg_path(message_api::MESSAGES, conv));
        if let Some(a) = after {
            p.push_str(&format!("&after={}", urlencode(a)));
        }
        let page: Raw = self.get(&p).await?;
        let mut batch = MessageBatch::new(page.messages, page.next_cursor.is_some());
        batch.last = page.next_cursor.or(batch.last);
        Ok(batch)
    }
    pub async fn pending_messages(&self) -> Result<Vec<MessageView>> {
        Ok(self.pending_after(None).await?.messages)
    }
    /// Undelivered messages after `after`. An edge up to v0.1.1 ignores the parameter and starts
    /// from the oldest one again.
    pub async fn pending_after(&self, after: Option<&str>) -> Result<MessageBatch> {
        let mut p = message_api::PENDING.to_owned();
        if let Some(a) = after {
            p.push_str(&format!("?after={}", urlencode(a)));
        }
        let items = self.get::<ListOf<serde_json::Value>>(&p).await?.into_vec();
        Ok(MessageBatch::new(items, false))
    }
    pub async fn read_messages(&self, conv: Uuid, up_to: Uuid) -> Result<()> {
        let b = serde_json::to_vec(&ReadMessagesRequest {
            conversation_id: conv,
            up_to_message_id: up_to,
        })
        .expect("json");
        self.call(
            Method::POST,
            message_api::READ,
            Body::Json(b),
            true,
            Some(new_idempotency_key()),
            None,
        )
        .await
        .map(|_| ())
    }
    pub async fn receipts(&self, conv: Uuid) -> Result<ConversationReceipts> {
        self.get(&msg_path(message_api::RECEIPTS, conv)).await
    }
    pub async fn update_preferences(&self, read_receipts: bool) -> Result<ReadReceiptsSetting> {
        let b = serde_json::to_vec(&PreferencesPatch { read_receipts }).expect("json");
        decode(
            &self
                .call(
                    Method::PATCH,
                    message_api::PREFERENCES,
                    Body::Json(b),
                    true,
                    Some(new_idempotency_key()),
                    None,
                )
                .await?,
        )
    }
    pub async fn ack_messages(&self, ids: &[Uuid]) -> Result<()> {
        let b = serde_json::to_vec(&AckMessagesRequest {
            message_ids: ids.to_vec(),
        })
        .expect("json");
        self.call(
            Method::POST,
            message_api::ACK,
            Body::Json(b),
            true,
            Some(new_idempotency_key()),
            None,
        )
        .await
        .map(|_| ())
    }
}

pub fn reject_body(expected_version: u64, reason: Option<RejectReason>) -> RejectRequest {
    RejectRequest {
        expected_version,
        reason,
    }
}

/// Fill `{id}` in a `message_api` path template.
pub fn msg_path(template: &str, id: Uuid) -> String {
    template.replace("{id}", &id.to_string())
}

pub fn new_idempotency_key() -> String {
    Uuid::new_v4().to_string()
}

fn decode<T: DeserializeOwned>(b: &[u8]) -> Result<T> {
    serde_json::from_slice(b).map_err(|e| ClientError::Decode(e.to_string()))
}

fn decode_or_null<T: DeserializeOwned>(b: &[u8]) -> Result<T> {
    if b.is_empty() { decode(b"null") } else { decode(b) }
}

fn enrollment_unconfirmed(e: reqwest::Error) -> ClientError {
    ClientError::EnrollmentUnconfirmed(ClientError::from(e).to_string())
}

fn urlencode(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

#[cfg(test)]
pub(crate) mod tests;
