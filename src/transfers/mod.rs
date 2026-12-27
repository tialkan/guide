//! Transfer state machine (section 6.1), envelope pinning, leases, encrypted chunk queue,
//! commit, receipts, cancel/reject. Every transition is a conditional `version` write recorded
//! in the audit chain inside the same SQLite transaction.

pub mod cleanup;
pub mod clock;
pub mod store;

use std::collections::HashMap;

use axum::http::StatusCode;
use guide_contracts::{
    CHUNK_SIZE, CreateTransferRequest, DIRECT_SETUP_SECS, DIRECT_STALL_SECS, Envelope, LEASE_SECS, LeaseKind,
    LeaseRequest, LeaseView, MAX_ENVELOPE_BYTES, MAX_FILE_BYTES, MAX_TTL_SECS, PROTOCOL_VERSION, Receipt, RejectReason,
    Route, RouteReason, RouteRequest, TransferState as S, TransferView, chunk_count, events, plain_chunk_len,
};
use laravel::db;
use serde::Deserialize;
use serde_json::json;

use crate::services::audit::{self, Event};
use crate::services::auth::Principal;
use crate::services::identity;
use crate::services::settings;
use crate::services::support::{ApiErr, ApiResult, PageQuery, fail, iso, new_id, now_ms, sha256_b64, tx};

/// Open transfers one user may have sent. Wide on purpose: a file shared with a full group opens one
/// transfer per recipient device.
pub const MAX_OPEN_TRANSFERS: i64 = 1000;

#[derive(Debug, Clone, db::FromRow)]
pub struct Transfer {
    pub id: String,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub sender_key_version: i64,
    pub recipient_user_id: String,
    pub recipient_device_id: String,
    pub recipient_key_version: i64,
    pub size_bytes: i64,
    pub chunk_count: i64,
    pub state: String,
    pub route: String,
    pub version: i64,
    pub reason: Option<String>,
    pub created_at: i64,
    pub expires_at: i64,
    pub cleanup_state: String,
    pub updated_at: i64,
}

impl Transfer {
    pub fn state(&self) -> S {
        S::parse(&self.state).unwrap_or(S::Failed)
    }
    pub fn is_open(&self) -> bool {
        !self.state().is_terminal()
    }
    pub fn is_due(&self, now: i64) -> bool {
        self.is_open() && now >= self.expires_at
    }
    /// Total encrypted bytes (every chunk plus its 16-byte tag).
    pub fn cipher_bytes(&self) -> i64 {
        self.size_bytes + 16 * self.chunk_count
    }
    fn route(&self) -> Route {
        serde_json::from_value(json!(self.route)).unwrap_or(Route::None)
    }
}

pub async fn load(id: &str) -> laravel::Result<Option<Transfer>> {
    db::query!(
        "SELECT id, sender_user_id, sender_device_id, sender_key_version, recipient_user_id, recipient_device_id,
                recipient_key_version, size_bytes, chunk_count, state, route, version, reason, created_at, expires_at, cleanup_state, updated_at
         FROM transfers WHERE id = {id}"
    )
    .select_one_as::<Transfer>()
    .await
}

// ---------------------------------------------------------------- transitions

/// Conditionally move `t` to `to`. Fails with 409 when another writer won the race.
async fn transition(
    t: &Transfer,
    to: S,
    route: Route,
    reason: Option<&str>,
    actor: Option<&str>,
) -> laravel::Result<Transfer> {
    let now = now_ms();
    let (to_text, route_text) = (to.as_str(), route_str(route));
    let version = t.version + 1;
    let terminal = to.is_terminal().then_some(now);
    let cleanup = if to.is_terminal() {
        "PENDING"
    } else {
        t.cleanup_state.as_str()
    };
    let direct = (to == S::Direct).then_some(now);
    let changed = db::query!(
        "UPDATE transfers SET state = {to_text}, route = {route_text}, version = {version}, reason = COALESCE({reason}, reason),
                updated_at = {now}, terminal_at = COALESCE(terminal_at, {terminal}), cleanup_state = {cleanup},
                direct_at = COALESCE(direct_at, {direct})
         WHERE id = {t.id} AND version = {t.version}"
    )
    .update()
    .await?;
    if changed != 1 {
        return fail(ApiErr::conflict("version_conflict"));
    }
    if to.is_terminal() {
        db::query!("UPDATE leases SET active = 0 WHERE transfer_id = {t.id} AND active = 1")
            .update()
            .await?;
        db::query!(
            "INSERT INTO outbox (kind, transfer_id, state, created_at, updated_at) VALUES ('cleanup', {t.id}, 'PENDING', {now}, {now})"
        )
        .insert()
        .await?;
    }
    let kind = format!("transfer.{}", to_text.to_lowercase());
    audit::append(Event::new(&kind).actor(actor).transfer(&t.id).reason(reason)).await?;
    let event = if t.state() == S::Uploading && to == S::Queued {
        events::TRANSFER_AVAILABLE
    } else {
        events::TRANSFER_CHANGED
    };
    notify(&[&t.sender_device_id, &t.recipient_device_id], event, &t.id, version).await?;
    Ok(load(&t.id).await?.expect("transfer exists"))
}

fn route_str(route: Route) -> &'static str {
    match route {
        Route::None => "NONE",
        Route::P2p => "P2P",
        Route::Tcp => "TCP",
        Route::Store => "STORE",
    }
}

/// Apply the server's own clocks now (inside a transaction): expiry when `now >= expiresAt`, the
/// 10 s NEGOTIATING setup limit and the 15 s DIRECT no-progress limit (section 3 start values).
async fn settle(t: Transfer) -> laravel::Result<Transfer> {
    let now = now_ms();
    if t.is_due(now) && !clock::paused() {
        return transition(&t, S::Expired, t.route(), Some("TTL_EXPIRED"), None).await;
    }
    match t.state() {
        S::Negotiating if now >= t.updated_at + DIRECT_SETUP_SECS as i64 * 1000 => {
            fall_back(&t, RouteReason::ConnectFailed).await
        }
        S::Direct => {
            // Progress on the direct path is the parties renewing their direct permits every 5 s.
            let renewed =
                db::query!("SELECT MAX(expires_at) FROM leases WHERE transfer_id = {t.id} AND kind = 'direct'")
                    .scalar::<Option<i64>>()
                    .await?
                    .flatten()
                    .unwrap_or(0);
            let deadline = (t.updated_at + DIRECT_STALL_SECS as i64 * 1000).max(renewed);
            if now >= deadline {
                fall_back(&t, RouteReason::ProgressTimeout).await
            } else {
                Ok(t)
            }
        }
        _ => Ok(t),
    }
}

/// Server-side timeout: close the signaling session (version bump) and move to the edge path.
async fn fall_back(t: &Transfer, reason: RouteReason) -> laravel::Result<Transfer> {
    db::query!("UPDATE leases SET active = 0 WHERE transfer_id = {t.id} AND kind = 'direct' AND active = 1")
        .update()
        .await?;
    if let Err(error) = reserve(t).await {
        if ApiErr::from(error).status == StatusCode::INSUFFICIENT_STORAGE {
            return transition(t, S::Failed, t.route(), Some("NO_CAPACITY"), None).await;
        }
        return fail(ApiErr::internal());
    }
    transition(t, S::Uploading, Route::Tcp, Some(reason.code()), None).await
}

/// Apply the route timers to every NEGOTIATING/DIRECT transfer (1 s tick in `serve`).
pub async fn enforce_route_timers() -> ApiResult<usize> {
    let ids = db::query!("SELECT id FROM transfers WHERE state IN ('NEGOTIATING','DIRECT')")
        .select_as::<String>()
        .await?;
    let mut moved = 0;
    for id in ids {
        let changed = tx(async |_| {
            let Some(t) = load(&id).await? else { return Ok(false) };
            let before = t.version;
            Ok(settle(t).await?.version != before)
        })
        .await?;
        moved += usize::from(changed);
    }
    if moved > 0 {
        flush_notifications().await;
    }
    Ok(moved)
}

/// Load a transfer with expiry applied and committed; 404 when missing.
pub async fn fresh(id: &str) -> ApiResult<Transfer> {
    let t = tx(async |_| match load(id).await? {
        Some(t) => Ok(Some(settle(t).await?)),
        None => Ok(None),
    })
    .await?
    .ok_or(ApiErr::not_found())?;
    flush_notifications().await;
    Ok(t)
}

// ---------------------------------------------------------------- access

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Party {
    Sender,
    Recipient,
}

/// Visibility: only the two users. Knowing an id grants nothing (404 for everyone else).
fn party(t: &Transfer, p: &Principal) -> ApiResult<Party> {
    if p.has(guide_contracts::Role::User) {
        if t.sender_user_id == p.user_id {
            return Ok(Party::Sender);
        }
        if t.recipient_user_id == p.user_id {
            return Ok(Party::Recipient);
        }
    }
    Err(ApiErr::not_found())
}

/// `party` for content (envelope, chunks, receipt): an administrator outside the transfer gets
/// the same 404, and the attempt is written to the audit chain (section 4.2, F-08).
async fn content_party(t: &Transfer, p: &Principal, what: &'static str) -> ApiResult<Party> {
    let result = party(t, p);
    if result.is_err() && p.has(guide_contracts::Role::Admin) {
        let id = t.id.clone();
        tx(async |_| {
            audit::append(
                Event::new("admin.content.denied")
                    .result("denied")
                    .actor(p.actor())
                    .transfer(&id)
                    .reason(what),
            )
            .await?;
            Ok(())
        })
        .await?;
    }
    result
}

/// The party acting through the exact device bound to the transfer.
fn device_party(t: &Transfer, p: &Principal) -> ApiResult<Party> {
    let party = party(t, p)?;
    let device = p.device_id.as_deref().ok_or(ApiErr::forbidden("device_required"))?;
    let expected = match party {
        Party::Sender => &t.sender_device_id,
        Party::Recipient => &t.recipient_device_id,
    };
    if device != expected {
        return Err(ApiErr::forbidden("wrong_device"));
    }
    Ok(party)
}

fn require(party: Party, wanted: Party) -> ApiResult<()> {
    if party == wanted {
        Ok(())
    } else {
        Err(ApiErr::forbidden("forbidden"))
    }
}

fn open_or_gone(t: &Transfer) -> ApiResult<()> {
    match t.state() {
        S::Expired => Err(ApiErr::gone("expired")),
        state if state.is_terminal() => Err(ApiErr::conflict("terminal")),
        _ => Ok(()),
    }
}

fn check_version(t: &Transfer, expected: u64) -> ApiResult<()> {
    if t.version as u64 == expected {
        Ok(())
    } else {
        Err(ApiErr::conflict("version_conflict"))
    }
}

// ---------------------------------------------------------------- views

pub async fn view(t: &Transfer) -> laravel::Result<TransferView> {
    let stored = db::query!("SELECT idx FROM chunks WHERE transfer_id = {t.id} AND verified = 1 ORDER BY idx")
        .select_as::<i64>()
        .await?;
    Ok(view_with(t, stored))
}

fn view_with(t: &Transfer, stored: Vec<i64>) -> TransferView {
    let uuid = |s: &str| s.parse().unwrap_or_default();
    TransferView {
        transfer_id: uuid(&t.id),
        state: t.state(),
        route: t.route(),
        version: t.version as u64,
        sender_user_id: uuid(&t.sender_user_id),
        sender_device_id: uuid(&t.sender_device_id),
        sender_key_version: t.sender_key_version as u32,
        recipient_user_id: uuid(&t.recipient_user_id),
        recipient_device_id: uuid(&t.recipient_device_id),
        recipient_key_version: t.recipient_key_version as u32,
        size_bytes: t.size_bytes as u64,
        chunk_count: t.chunk_count as u64,
        created_at: iso(t.created_at),
        expires_at: iso(t.expires_at),
        reason: t.reason.clone(),
        stored_chunks: stored.into_iter().map(|i| i as u64).collect(),
    }
}

pub async fn show(p: &Principal, id: &str) -> ApiResult<TransferView> {
    let t = fresh(id).await?;
    content_party(&t, p, "transfer").await?;
    Ok(view(&t).await?)
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ListFilter {
    /// "incoming" or "outgoing"; both when absent.
    pub direction: Option<String>,
    pub state: Option<String>,
}

/// Filters apply in SQL before the limit (F-15). Unpaged requests keep the old 200-row cap.
pub async fn list(
    p: &Principal,
    filter: ListFilter,
    page: &PageQuery,
) -> ApiResult<(Vec<TransferView>, Option<String>)> {
    p.require(guide_contracts::Role::User)?;
    let me = &p.user_id;
    cleanup::expire_due_of(me).await?;
    let (direction, state) = (filter.direction.clone(), filter.state.clone());
    let limit = if page.paged() { page.limit() } else { 200 };
    let (after_at, after_id) = match page.time_key()? {
        Some((at, id)) => (Some(at), Some(id)),
        None => (None, None),
    };
    let fetch = limit + 1;
    let mut rows = db::query!(
        "SELECT id, sender_user_id, sender_device_id, sender_key_version, recipient_user_id, recipient_device_id,
                recipient_key_version, size_bytes, chunk_count, state, route, version, reason, created_at, expires_at, cleanup_state, updated_at
         FROM transfers
         WHERE (sender_user_id = {me} OR recipient_user_id = {me})
           AND ({direction} IS NULL OR {direction} NOT IN ('incoming','outgoing')
                OR ({direction} = 'incoming' AND recipient_user_id = {me}) OR ({direction} = 'outgoing' AND sender_user_id = {me}))
           AND ({state} IS NULL OR state = {state})
           AND ({after_at} IS NULL OR created_at < {after_at} OR (created_at = {after_at} AND id < {after_id}))
         ORDER BY created_at DESC, id DESC LIMIT {fetch}"
    )
    .select_as::<Transfer>()
    .await?;
    let next = if rows.len() as i64 > limit && page.paged() {
        rows.truncate(limit as usize);
        rows.last().map(|t| format!("{}:{}", t.created_at, t.id))
    } else {
        rows.truncate(limit as usize);
        None
    };
    let ids = serde_json::to_string(&rows.iter().map(|t| &t.id).collect::<Vec<_>>()).unwrap();
    let mut stored: HashMap<String, Vec<i64>> = HashMap::new();
    for row in db::query!(
        "SELECT transfer_id, idx FROM chunks WHERE transfer_id IN (SELECT value FROM json_each({ids})) AND verified = 1
         ORDER BY transfer_id, idx"
    )
    .select()
    .await?
    {
        stored
            .entry(row.try_get("transfer_id")?)
            .or_default()
            .push(row.try_get("idx")?);
    }
    let out = rows
        .iter()
        .map(|t| view_with(t, stored.remove(&t.id).unwrap_or_default()))
        .collect();
    Ok((out, next))
}

// ---------------------------------------------------------------- create

/// POST /transfers. Idempotent per (device, key): same body → same response, different → 409.
pub async fn create(
    p: &Principal,
    req: CreateTransferRequest,
    idem_key: Option<String>,
) -> ApiResult<(StatusCode, serde_json::Value)> {
    let device = p.sender_device()?.to_string();
    if req.size_bytes > MAX_FILE_BYTES {
        return Err(ApiErr::too_large().field("sizeBytes", "1000000000"));
    }
    if idem_key.as_deref().is_some_and(|k| k.is_empty() || k.len() > 128) {
        return Err(ApiErr::bad_request("invalid_idempotency_key"));
    }
    let request_hash = sha256_b64(&serde_json::to_vec(&req).unwrap());
    let actor = format!("{}:{device}", p.user_id);
    let recipient = req.recipient_device_id.to_string();
    let id = new_id();
    let now = now_ms();
    let policy = settings::current().await?;
    let expires = (now / 1000 + policy.ttl_secs) * 1000;
    let chunks = chunk_count(req.size_bytes) as i64;
    let size = req.size_bytes as i64;
    let user = p.user_id.clone();
    // No open transfer is older than the longest TTL: the bound keeps the count on recent rows.
    let oldest = now - MAX_TTL_SECS as i64 * 1000;

    let result = tx(async |_| {
        if let Some(key) = &idem_key {
            let previous = db::query!(
                "SELECT request_hash, status, response FROM idempotency WHERE actor = {actor} AND operation = 'transfers.create' AND idem_key = {key}"
            )
            .select_one()
            .await?;
            if let Some(row) = previous {
                let hash: String = row.try_get("request_hash")?;
                if hash != request_hash {
                    return fail(ApiErr::conflict("idempotency_mismatch"));
                }
                let status: i64 = row.try_get("status")?;
                let body: String = row.try_get("response")?;
                return Ok((status as u16, serde_json::from_str::<serde_json::Value>(&body)?));
            }
        }
        let open = db::query!(
            "SELECT COUNT(*) FROM transfers WHERE sender_user_id = {user} AND created_at >= {oldest}
             AND state IN ('PREPARING','NEGOTIATING','DIRECT','UPLOADING','QUEUED','DOWNLOADING')"
        )
        .scalar::<i64>()
        .await?
        .unwrap_or(0);
        if open >= MAX_OPEN_TRANSFERS {
            return fail(ApiErr::new(StatusCode::TOO_MANY_REQUESTS, "too_many_open_transfers"));
        }
        let target = db::query!(
            "SELECT d.user_id, d.current_key_version FROM devices d JOIN users u ON u.id = d.user_id
             WHERE d.id = {recipient} AND d.status = 'ACTIVE' AND u.status = 'ACTIVE' AND u.roles LIKE '%\"USER\"%'"
        )
        .select_one()
        .await?;
        let Some(target) = target else { return fail(ApiErr::not_found()) };
        if recipient == device {
            return fail(ApiErr::bad_request("self_transfer"));
        }
        let recipient_user: String = target.try_get("user_id")?;
        if !crate::services::identity::may_reach(&user, &recipient_user).await? {
            return fail(ApiErr::not_found());
        }
        let recipient_version: i64 = target.try_get("current_key_version")?;
        if recipient_version != req.recipient_key_version as i64 {
            return fail(ApiErr::conflict("recipient_key_changed"));
        }
        let sender_version = db::query!("SELECT current_key_version FROM devices WHERE id = {device}").scalar::<i64>().await?.unwrap_or(1);
        db::query!(
            "INSERT INTO transfers (id, sender_user_id, sender_device_id, sender_key_version, recipient_user_id, recipient_device_id,
                recipient_key_version, size_bytes, chunk_count, state, route, version, created_at, expires_at, updated_at)
             VALUES ({id}, {user}, {device}, {sender_version}, {recipient_user}, {recipient}, {recipient_version}, {size},
                {chunks}, 'PREPARING', 'NONE', 1, {now}, {expires}, {now})"
        )
        .insert()
        .await?;
        audit::append(Event::new("transfer.preparing").actor(user.as_str()).device(device.as_str()).transfer(&id)).await?;
        let t = load(&id).await?.expect("inserted");
        let body = serde_json::to_value(view(&t).await?)?;
        if let Some(key) = &idem_key {
            let text = body.to_string();
            db::query!(
                "INSERT INTO idempotency (actor, operation, idem_key, request_hash, status, response, transfer_id, created_at)
                 VALUES ({actor}, 'transfers.create', {key}, {request_hash}, 201, {text}, {id}, {now})"
            )
            .insert()
            .await?;
        }
        Ok((201u16, body))
    })
    .await?;
    Ok((StatusCode::from_u16(result.0).unwrap_or(StatusCode::CREATED), result.1))
}

// ---------------------------------------------------------------- envelope

/// PUT /transfers/{id}/envelope: verify and pin once, then choose the route.
pub async fn put_envelope(p: &Principal, id: &str, raw: &[u8]) -> ApiResult<TransferView> {
    if raw.len() > MAX_ENVELOPE_BYTES {
        return Err(ApiErr::too_large());
    }
    let envelope: Envelope = crate::services::support::parse_json(raw)?;
    let t = fresh(id).await?;
    require(device_party(&t, p)?, Party::Sender)?;
    open_or_gone(&t)?;
    check_header(&t, &envelope)?;
    let sign_key = identity::sign_public_key(&t.sender_device_id, t.sender_key_version)
        .await?
        .ok_or(ApiErr::integrity("sender_key_missing"))?;
    guide_crypto::verify_envelope(&envelope, &sign_key).map_err(|_| ApiErr::integrity("envelope_invalid"))?;
    let body_text = serde_json::to_string(&envelope).map_err(|_| ApiErr::internal())?;
    let online = crate::signaling::hub().is_online(&t.recipient_device_id);
    let now = now_ms();

    let t = tx(async |_| {
        let t = settle(load(id).await?.expect("exists")).await?;
        let pinned = db::query!("SELECT envelope_hash FROM envelopes WHERE transfer_id = {id}").scalar::<String>().await?;
        if let Some(hash) = pinned {
            if hash == envelope.envelope_hash {
                return Ok(t);
            }
            return fail(ApiErr::conflict("envelope_already_pinned"));
        }
        if t.state() != S::Preparing {
            return fail(ApiErr::conflict("invalid_state"));
        }
        db::query!(
            "INSERT INTO envelopes (transfer_id, envelope_hash, body, created_at) VALUES ({id}, {envelope.envelope_hash}, {body_text}, {now})"
        )
        .insert()
        .await?;
        audit::append(Event::new("transfer.envelope").actor(p.actor()).transfer(id)).await?;
        if online {
            transition(&t, S::Negotiating, Route::P2p, None, Some(p.actor())).await
        } else {
            reserve(&t).await?;
            transition(&t, S::Uploading, Route::Store, Some(RouteReason::RecipientOffline.code()), Some(p.actor())).await
        }
    })
    .await?;
    flush_notifications().await;
    Ok(view(&t).await?)
}

trait Code {
    fn code(self) -> &'static str;
}

impl Code for RouteReason {
    fn code(self) -> &'static str {
        match self {
            RouteReason::DirectReady => "DIRECT_READY",
            RouteReason::ConnectFailed => "CONNECT_FAILED",
            RouteReason::ProgressTimeout => "PROGRESS_TIMEOUT",
            RouteReason::RecipientOffline => "RECIPIENT_OFFLINE",
        }
    }
}

fn check_header(t: &Transfer, envelope: &Envelope) -> ApiResult<()> {
    let h = &envelope.body.header;
    let same = h.protocol == PROTOCOL_VERSION
        && h.transfer_id.to_string() == t.id
        && h.sender_user_id.to_string() == t.sender_user_id
        && h.sender_device_id.to_string() == t.sender_device_id
        && h.sender_key_version as i64 == t.sender_key_version
        && h.recipient_user_id.to_string() == t.recipient_user_id
        && h.recipient_device_id.to_string() == t.recipient_device_id
        && h.recipient_key_version as i64 == t.recipient_key_version
        && h.size_bytes as i64 == t.size_bytes
        && h.chunk_count as i64 == t.chunk_count
        && h.expires_at == iso(t.expires_at)
        && envelope.body.cipher_hashes.len() as i64 == t.chunk_count;
    if same {
        Ok(())
    } else {
        Err(ApiErr::integrity("header_mismatch"))
    }
}

pub async fn envelope(p: &Principal, id: &str) -> ApiResult<serde_json::Value> {
    let t = fresh(id).await?;
    content_party(&t, p, "envelope").await?;
    device_party(&t, p)?;
    // Section 7: a delivered, cancelled or expired transfer's envelope is a gone resource.
    match t.state() {
        S::Expired => return Err(ApiErr::gone("expired")),
        state if state.is_terminal() => return Err(ApiErr::gone("terminal")),
        _ => {}
    }
    let body = db::query!("SELECT body FROM envelopes WHERE transfer_id = {id}")
        .scalar::<Option<String>>()
        .await?
        .flatten();
    let body = body.ok_or(ApiErr::not_found())?;
    serde_json::from_str(&body).map_err(|_| ApiErr::internal())
}

// ---------------------------------------------------------------- capacity

/// Reserve queue capacity (user quota, node quota, ≥10% free disk). Call inside a transaction.
async fn reserve(t: &Transfer) -> laravel::Result<()> {
    let exists = db::query!("SELECT COUNT(*) FROM reservations WHERE transfer_id = {t.id} AND released_at IS NULL")
        .scalar::<i64>()
        .await?;
    if exists.unwrap_or(0) > 0 {
        return Ok(());
    }
    let policy = settings::current().await?;
    let bytes = t.cipher_bytes();
    let user_used = db::query!(
        "SELECT COALESCE(SUM(bytes), 0) FROM reservations WHERE user_id = {t.sender_user_id} AND released_at IS NULL"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0);
    let node_used = reserved_bytes().await?;
    if user_used + bytes > policy.user_quota_bytes || node_used + bytes > policy.node_quota_bytes {
        return fail(ApiErr::insufficient_storage().field("quota", "exceeded"));
    }
    check_free_disk(node_used, bytes).await?;
    let now = now_ms();
    db::query!(
        "INSERT INTO reservations (transfer_id, user_id, bytes, created_at) VALUES ({t.id}, {t.sender_user_id}, {bytes}, {now})
         ON CONFLICT(transfer_id) DO UPDATE SET bytes = excluded.bytes, released_at = NULL"
    )
    .insert()
    .await?;
    Ok(())
}

/// Queue bytes promised to open transfers.
pub async fn reserved_bytes() -> laravel::Result<i64> {
    Ok(
        db::query!("SELECT COALESCE(SUM(bytes), 0) FROM reservations WHERE released_at IS NULL")
            .scalar::<i64>()
            .await?
            .unwrap_or(0),
    )
}

/// 507 unless the disk keeps its free floor (≥10%) after `bytes` more and after everything the
/// `reserved` queue bytes may still write. Files and messages share this check.
pub async fn check_free_disk(reserved: i64, bytes: i64) -> laravel::Result<()> {
    let Some((total, available)) = store::disk_space() else {
        return Ok(());
    };
    let floor = total / 100 * crate::config::guide::Guide::current().min_free_percent();
    let enough = |pending: i64| available.saturating_sub(pending as u64).saturating_sub(bytes as u64) >= floor;
    // Usually there is room even if nothing reserved had arrived yet: no need to add up the chunks.
    if enough(reserved) {
        return Ok(());
    }
    let stored = db::query!("SELECT COALESCE(SUM(cipher_len), 0) FROM chunks")
        .scalar::<i64>()
        .await?
        .unwrap_or(0);
    if enough((reserved - stored).max(0)) {
        return Ok(());
    }
    fail(ApiErr::insufficient_storage().field("disk", "free space below the reserved floor"))
}

// ---------------------------------------------------------------- route

/// POST /transfers/{id}/route. Only forward moves: NEGOTIATING→DIRECT, NEGOTIATING/DIRECT→UPLOADING.
pub async fn change_route(p: &Principal, id: &str, req: RouteRequest) -> ApiResult<TransferView> {
    let t = fresh(id).await?;
    let party = device_party(&t, p)?;
    open_or_gone(&t)?;
    let t = tx(async |_| {
        let t = settle(load(id).await?.expect("exists")).await?;
        if let Err(e) = open_or_gone(&t).and_then(|_| check_version(&t, req.expected_version)) {
            return fail(e);
        }
        match (req.reason, t.state()) {
            (RouteReason::DirectReady, S::Negotiating) => {
                transition(&t, S::Direct, Route::P2p, Some("DIRECT_READY"), Some(p.actor())).await
            }
            (RouteReason::ConnectFailed | RouteReason::ProgressTimeout, S::Negotiating | S::Direct) => {
                reserve(&t).await?;
                db::query!(
                    "UPDATE leases SET active = 0 WHERE transfer_id = {t.id} AND kind = 'direct' AND active = 1"
                )
                .update()
                .await?;
                transition(&t, S::Uploading, Route::Tcp, Some(req.reason.code()), Some(p.actor())).await
            }
            (RouteReason::RecipientOffline, S::Negotiating) if party == Party::Sender => {
                reserve(&t).await?;
                transition(
                    &t,
                    S::Uploading,
                    Route::Store,
                    Some("RECIPIENT_OFFLINE"),
                    Some(p.actor()),
                )
                .await
            }
            _ => fail(ApiErr::conflict("invalid_transition")),
        }
    })
    .await?;
    flush_notifications().await;
    Ok(view(&t).await?)
}

// ---------------------------------------------------------------- leases

#[derive(db::FromRow)]
struct ActiveLease {
    id: String,
    kind: String,
    transfer_version: i64,
    expires_at: i64,
}

impl ActiveLease {
    /// Whether the permit still stands for `t` as it is now. A direct permit taken while NEGOTIATING
    /// outlives the one step to DIRECT; any other new version ends it.
    fn stands(&self, t: &Transfer) -> bool {
        match self.kind.as_str() {
            "download" => t.state() == S::Downloading && self.transfer_version == t.version,
            _ => match t.state() {
                S::Negotiating => self.transfer_version == t.version,
                S::Direct => (t.version - 1..=t.version).contains(&self.transfer_version),
                _ => false,
            },
        }
    }
}

/// POST /transfers/{id}/lease: a 15 s permit bound to device and transfer version.
pub async fn lease(p: &Principal, id: &str, req: LeaseRequest) -> ApiResult<LeaseView> {
    let t = fresh(id).await?;
    let party = device_party(&t, p)?;
    open_or_gone(&t)?;
    let device = p.device_id.clone().unwrap_or_default();
    let now = now_ms();
    let expires = now + LEASE_SECS as i64 * 1000;
    let view = tx(async |_| {
        let mut t = settle(load(id).await?.expect("exists")).await?;
        if let Err(e) = open_or_gone(&t) {
            return fail(e);
        }
        let active = db::query!("SELECT id, kind, transfer_version, expires_at FROM leases WHERE transfer_id = {id} AND device_id = {device} AND active = 1")
            .select_one_as::<ActiveLease>()
            .await?;
        let kind = match req.kind {
            LeaseKind::Direct => "direct",
            LeaseKind::Download => "download",
        };
        if let (Some(lease_id), Some(active)) = (req.lease_id, &active)
            && lease_id.to_string() == active.id
        {
            // The caller knows the version of its grant or, after a renewal, the present one.
            let known = [active.transfer_version as u64, t.version as u64].contains(&req.expected_version);
            if active.expires_at <= now || active.kind != kind || !active.stands(&t) || !known {
                return fail(ApiErr::conflict("lease_lost"));
            }
            db::query!("UPDATE leases SET expires_at = {expires} WHERE id = {active.id}").update().await?;
            return Ok(LeaseView { lease_id, kind: req.kind, expires_at: iso(expires), version: t.version as u64 });
        }
        if let Err(e) = check_version(&t, req.expected_version) {
            return fail(e);
        }
        match req.kind {
            LeaseKind::Direct => {
                if !matches!(t.state(), S::Negotiating | S::Direct) {
                    return fail(ApiErr::conflict("invalid_state"));
                }
                if active.as_ref().is_some_and(|l| l.expires_at > now) {
                    return fail(ApiErr::conflict("lease_held"));
                }
            }
            LeaseKind::Download => {
                if party != Party::Recipient {
                    return fail(ApiErr::forbidden("forbidden"));
                }
                match t.state() {
                    S::Queued => {}
                    S::Downloading if active.as_ref().is_none_or(|l| l.expires_at <= now) => {
                        db::query!("UPDATE leases SET active = 0 WHERE transfer_id = {id} AND active = 1").update().await?;
                        t = transition(&t, S::Queued, t.route(), Some("LEASE_EXPIRED"), None).await?;
                    }
                    S::Downloading => return fail(ApiErr::conflict("lease_held")),
                    _ => return fail(ApiErr::conflict("invalid_state")),
                }
                t = transition(&t, S::Downloading, t.route(), None, Some(p.actor())).await?;
            }
        }
        db::query!("UPDATE leases SET active = 0 WHERE transfer_id = {id} AND device_id = {device} AND active = 1").update().await?;
        let lease_id = uuid::Uuid::new_v4();
        let lease_text = lease_id.to_string();
        db::query!(
            "INSERT INTO leases (id, transfer_id, kind, device_id, transfer_version, expires_at, active, created_at)
             VALUES ({lease_text}, {id}, {kind}, {device}, {t.version}, {expires}, 1, {now})"
        )
        .insert()
        .await?;
        Ok(LeaseView { lease_id, kind: req.kind, expires_at: iso(expires), version: t.version as u64 })
    })
    .await?;
    flush_notifications().await;
    Ok(view)
}

// ---------------------------------------------------------------- chunks

/// PUT /transfers/{id}/chunks/{n}: raw ciphertext||tag, hash pinned by the envelope.
pub async fn put_chunk(
    p: &Principal,
    id: &str,
    index: u64,
    content_length: Option<u64>,
    bytes: &[u8],
) -> ApiResult<StatusCode> {
    let t = fresh(id).await?;
    require(device_party(&t, p)?, Party::Sender)?;
    open_or_gone(&t)?;
    if t.state() != S::Uploading {
        return Err(ApiErr::conflict("invalid_state"));
    }
    if index == 0 || index > t.chunk_count as u64 {
        return Err(ApiErr::not_found());
    }
    let expected_len = guide_crypto::cipher_len(plain_chunk_len(t.size_bytes as u64, index));
    let Some(declared) = content_length else {
        return Err(ApiErr::bad_request("content_length_required"));
    };
    if declared > CHUNK_SIZE + 16 {
        return Err(ApiErr::too_large());
    }
    if declared != expected_len || bytes.len() as u64 != expected_len {
        return Err(ApiErr::bad_request("chunk_length"));
    }
    let hash = sha256_b64(bytes);
    let envelope = db::query!("SELECT body FROM envelopes WHERE transfer_id = {id}")
        .scalar::<Option<String>>()
        .await?
        .flatten();
    let envelope: Envelope = envelope
        .and_then(|b| serde_json::from_str(&b).ok())
        .ok_or(ApiErr::conflict("no_envelope"))?;
    if envelope.body.cipher_hashes.get(index as usize - 1) != Some(&hash) {
        return Err(ApiErr::integrity("chunk_hash_mismatch"));
    }
    let idx = index as i64;
    if let Some(stored) = db::query!("SELECT cipher_hash FROM chunks WHERE transfer_id = {id} AND idx = {idx}")
        .scalar::<String>()
        .await?
    {
        return if stored == hash {
            Ok(StatusCode::OK)
        } else {
            Err(ApiErr::conflict("chunk_conflict"))
        };
    }

    // A task of its own: a client that hangs up drops this request, but never between the file and
    // its row.
    let (id, bytes) = (id.to_string(), bytes.to_vec());
    laravel::task::spawn(async move { record_chunk(&id, idx, &hash, bytes).await })
        .await
        .map_err(|_| ApiErr::internal())?
}

/// Write the chunk file, then its row. A file that got no row is removed again.
async fn record_chunk(id: &str, idx: i64, hash: &str, bytes: Vec<u8>) -> ApiResult<StatusCode> {
    let (len, now) = (bytes.len() as i64, now_ms());
    let key = store::chunk_key(id, idx as u64, &bytes);
    let target = key.clone();
    laravel::task::spawn_blocking(move || store::put(&target, &bytes))
        .await
        .map_err(|_| ApiErr::internal())?
        .map_err(|_| ApiErr::insufficient_storage())?;
    let outcome = tx(async |_| {
        let t = settle(load(id).await?.expect("exists")).await?;
        if t.state() != S::Uploading {
            return Ok(Err(ApiErr::conflict("invalid_state")));
        }
        // A failed attempt at the same chunk may have removed the file since (`discard_unrecorded`).
        if !store::exists(&key) {
            return Ok(Err(ApiErr::unavailable("chunk_unavailable")));
        }
        let inserted = db::query!(
            "INSERT INTO chunks (transfer_id, idx, cipher_len, cipher_hash, object_key, verified, created_at)
             VALUES ({id}, {idx}, {len}, {hash}, {key}, 1, {now}) ON CONFLICT(transfer_id, idx) DO NOTHING"
        )
        .insert()
        .await?;
        Ok(Ok(inserted.rows_affected() == 1))
    })
    .await;
    let outcome = outcome.and_then(|recorded| recorded);
    if !matches!(outcome, Ok(true)) {
        discard_unrecorded(&key).await;
    }
    Ok(if outcome? { StatusCode::CREATED } else { StatusCode::OK })
}

/// Remove a chunk file unless a row names it: the same chunk sent twice at once has one file, and
/// the other attempt may have recorded it. Under the write lock, so no row appears meanwhile.
async fn discard_unrecorded(key: &str) {
    let removed = tx(async |_| {
        let rows = db::query!("SELECT COUNT(*) FROM chunks WHERE object_key = {key}")
            .scalar::<i64>()
            .await?;
        if rows == Some(0) {
            store::remove(key)?;
        }
        Ok(())
    })
    .await;
    if let Err(error) = removed {
        tracing::warn!(error = %error, "unrecorded chunk file left for the start-up reconciliation");
    }
}

/// GET /transfers/{id}/chunks/{n}: only the recipient device holding the active download lease.
pub async fn get_chunk(p: &Principal, id: &str, index: u64, lease_id: Option<&str>) -> ApiResult<Vec<u8>> {
    let t = fresh(id).await?;
    content_party(&t, p, "chunk").await?;
    require(device_party(&t, p)?, Party::Recipient)?;
    open_or_gone(&t)?;
    if t.state() != S::Downloading {
        return Err(ApiErr::conflict("lease_required"));
    }
    let device = p.device_id.clone().unwrap_or_default();
    let now = now_ms();
    let lease = lease_id.ok_or(ApiErr::conflict("lease_required"))?;
    let valid = db::query!(
        "SELECT COUNT(*) FROM leases WHERE id = {lease} AND transfer_id = {id} AND kind = 'download' AND active = 1
         AND device_id = {device} AND expires_at > {now}"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0);
    if valid != 1 {
        return Err(ApiErr::conflict("lease_lost"));
    }
    let idx = index as i64;
    let key = db::query!("SELECT object_key FROM chunks WHERE transfer_id = {id} AND idx = {idx} AND verified = 1")
        .scalar::<String>()
        .await?
        .ok_or(ApiErr::not_found())?;
    let expected = db::query!("SELECT cipher_hash FROM chunks WHERE transfer_id = {id} AND idx = {idx}")
        .scalar::<String>()
        .await?;
    let bytes = laravel::task::spawn_blocking(move || store::get(&key))
        .await
        .map_err(|_| ApiErr::internal())?
        .map_err(|_| ApiErr::unavailable("chunk_unavailable"))?;
    if Some(sha256_b64(&bytes)) != expected {
        // A corrupt stored chunk is a permanent fault: never offer this queue again (6.2.3).
        tx(async |_| {
            if let Some(t) = load(id).await?
                && matches!(t.state(), S::Queued | S::Downloading)
            {
                transition(&t, S::Failed, t.route(), Some("CHUNK_CORRUPT"), None).await?;
            }
            Ok(())
        })
        .await?;
        flush_notifications().await;
        return Err(ApiErr::integrity("stored_chunk_corrupt"));
    }
    Ok(bytes)
}

// ---------------------------------------------------------------- commit

pub async fn commit(p: &Principal, id: &str, expected_version: u64) -> ApiResult<TransferView> {
    let t = fresh(id).await?;
    require(device_party(&t, p)?, Party::Sender)?;
    open_or_gone(&t)?;
    let t = tx(async |_| {
        let t = settle(load(id).await?.expect("exists")).await?;
        if let Err(e) = open_or_gone(&t).and_then(|_| check_version(&t, expected_version)) {
            return fail(e);
        }
        if t.state() != S::Uploading {
            return fail(ApiErr::conflict("invalid_state"));
        }
        let rows =
            db::query!("SELECT idx, cipher_len FROM chunks WHERE transfer_id = {id} AND verified = 1 ORDER BY idx")
                .select()
                .await?;
        let mut missing = Vec::new();
        let mut next = 1i64;
        let mut stored = std::collections::HashMap::new();
        for row in rows {
            stored.insert(row.try_get::<i64>("idx")?, row.try_get::<i64>("cipher_len")?);
        }
        while next <= t.chunk_count {
            let want = guide_crypto::cipher_len(plain_chunk_len(t.size_bytes as u64, next as u64)) as i64;
            if stored.get(&next) != Some(&want) {
                missing.push(next);
            }
            next += 1;
        }
        if !missing.is_empty() {
            return fail(ApiErr::conflict("chunks_missing").field("missing", &format!("{missing:?}")));
        }
        transition(&t, S::Queued, t.route(), None, Some(p.actor())).await
    })
    .await?;
    flush_notifications().await;
    Ok(view(&t).await?)
}

// ---------------------------------------------------------------- receipt

pub use guide_contracts::ReceiptView;

/// POST /transfers/{id}/receipt: first valid signed receipt closes the transfer atomically.
pub async fn post_receipt(p: &Principal, id: &str, receipt: Receipt) -> ApiResult<ReceiptView> {
    let t = tx(async |_| Ok(load(id).await?)).await?.ok_or(ApiErr::not_found())?;
    require(device_party(&t, p)?, Party::Recipient)?;
    if let Some(existing) = stored_receipt(id).await? {
        return if existing.receipt == receipt {
            Ok(existing)
        } else {
            Err(ApiErr::conflict("receipt_exists"))
        };
    }
    let t = fresh(id).await?;
    if let Err(error) = open_or_gone(&t) {
        return closed_by_same(id, &receipt, error).await;
    }
    let envelope_hash = db::query!("SELECT envelope_hash FROM envelopes WHERE transfer_id = {id}")
        .scalar::<String>()
        .await?
        .ok_or(ApiErr::conflict("no_envelope"))?;
    let key = identity::sign_public_key(&t.recipient_device_id, t.recipient_key_version)
        .await?
        .ok_or(ApiErr::integrity("recipient_key_missing"))?;
    let transfer_uuid = t.id.parse().map_err(|_| ApiErr::internal())?;
    let device_uuid = t.recipient_device_id.parse().map_err(|_| ApiErr::internal())?;
    guide_crypto::verify_receipt(&receipt, &key, transfer_uuid, &envelope_hash, device_uuid)
        .map_err(|_| ApiErr::integrity("receipt_invalid"))?;
    let text = serde_json::to_string(&receipt).map_err(|_| ApiErr::internal())?;
    let device = t.recipient_device_id.clone();
    let now = now_ms();
    let closed = tx(async |_| {
        let t = settle(load(id).await?.expect("exists")).await?;
        if let Err(e) = open_or_gone(&t) {
            return fail(e);
        }
        // F-11: a receipt closes only a transfer that reached a delivery path. A direct permit
        // counts once the transfer was DIRECT; a download permit always counts.
        if matches!(t.state(), S::Preparing | S::Negotiating) {
            return fail(ApiErr::conflict("no_delivery_permit"));
        }
        let granted = db::query!(
            "SELECT COUNT(*) FROM leases l JOIN transfers t ON t.id = l.transfer_id
             WHERE l.transfer_id = {id} AND l.device_id = {device}
               AND (l.kind = 'download' OR (l.kind = 'direct' AND t.direct_at IS NOT NULL))"
        )
        .scalar::<i64>()
        .await?;
        if granted.unwrap_or(0) == 0 {
            return fail(ApiErr::conflict("no_delivery_permit"));
        }
        db::query!(
            "INSERT INTO receipts (transfer_id, envelope_hash, recipient_device_id, key_version, receipt, received_at)
             VALUES ({id}, {envelope_hash}, {device}, {t.recipient_key_version}, {text}, {now})"
        )
        .insert()
        .await?;
        transition(&t, S::Delivered, t.route(), Some("RECEIPT"), Some(p.actor())).await?;
        Ok(())
    })
    .await;
    if let Err(error) = closed {
        return closed_by_same(id, &receipt, error).await;
    }
    flush_notifications().await;
    stored_receipt(id).await?.ok_or(ApiErr::internal())
}

/// The transfer closed after the first look at the stored receipt: when a concurrent repeat of
/// this very receipt closed it, both get the same answer. Anything else keeps its error.
async fn closed_by_same(id: &str, receipt: &Receipt, error: ApiErr) -> ApiResult<ReceiptView> {
    match stored_receipt(id).await? {
        Some(existing) if existing.receipt == *receipt => Ok(existing),
        _ => Err(error),
    }
}

pub async fn get_receipt(p: &Principal, id: &str) -> ApiResult<ReceiptView> {
    let t = fresh(id).await?;
    content_party(&t, p, "receipt").await?;
    stored_receipt(id).await?.ok_or(ApiErr::not_found())
}

async fn stored_receipt(id: &str) -> laravel::Result<Option<ReceiptView>> {
    let row = db::query!(
        "SELECT r.receipt, r.received_at, r.key_version, t.state FROM receipts r JOIN transfers t ON t.id = r.transfer_id WHERE r.transfer_id = {id}"
    )
    .select_one()
    .await?;
    let Some(row) = row else { return Ok(None) };
    let receipt: String = row.try_get("receipt")?;
    let state: String = row.try_get("state")?;
    Ok(Some(ReceiptView {
        transfer_id: id.into(),
        state: S::parse(&state).unwrap_or(S::Delivered),
        receipt: serde_json::from_str(&receipt)?,
        received_at: iso(row.try_get("received_at")?),
        key_version: row.try_get("key_version")?,
    }))
}

// ---------------------------------------------------------------- cancel / reject

/// Sender cancel, recipient reject, or the recipient reporting that verification failed
/// (`INTEGRITY_FAILED` → FAILED). All are terminal: no fallback path starts from here.
pub async fn cancel(
    p: &Principal,
    id: &str,
    expected_version: u64,
    wanted: Party,
    why: Option<RejectReason>,
) -> ApiResult<TransferView> {
    let t = fresh(id).await?;
    require(device_party(&t, p)?, wanted)?;
    open_or_gone(&t)?;
    let (to, reason) = match (wanted, why) {
        (Party::Sender, _) => (S::Cancelled, "SENDER_CANCELLED"),
        (Party::Recipient, Some(RejectReason::IntegrityFailed)) => (S::Failed, "INTEGRITY_FAILED"),
        (Party::Recipient, _) => (S::Rejected, "RECIPIENT_REJECTED"),
    };
    let t = tx(async |_| {
        let t = settle(load(id).await?.expect("exists")).await?;
        if let Err(e) = open_or_gone(&t).and_then(|_| check_version(&t, expected_version)) {
            return fail(e);
        }
        transition(&t, to, t.route(), Some(reason), Some(p.actor())).await
    })
    .await?;
    flush_notifications().await;
    Ok(view(&t).await?)
}

/// Stop every open transfer of a revoked device (call inside a transaction).
pub async fn fail_open_for_device(device: &str, reason: &str) -> laravel::Result<()> {
    let ids = db::query!(
        "SELECT id FROM transfers WHERE (sender_device_id = {device} OR recipient_device_id = {device})
         AND state NOT IN ('DELIVERED','EXPIRED','CANCELLED','REJECTED','FAILED')"
    )
    .select_as::<String>()
    .await?;
    for id in ids {
        if let Some(t) = load(&id).await? {
            transition(&t, S::Failed, t.route(), Some(reason), None).await?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- notifications (outbox)

async fn notify(devices: &[&str], kind: &str, transfer: &str, version: i64) -> laravel::Result<()> {
    let payload = json!({"devices": devices, "type": kind, "transferId": transfer, "version": version}).to_string();
    let now = now_ms();
    db::query!(
        "INSERT INTO outbox (kind, transfer_id, payload, state, created_at, updated_at) VALUES ('notify', {transfer}, {payload}, 'PENDING', {now}, {now})"
    )
    .insert()
    .await?;
    Ok(())
}

/// Deliver committed notifications over WebSocket (hints only; clients re-read state).
pub async fn flush_notifications() {
    let rows =
        db::query!("SELECT id, payload FROM outbox WHERE kind = 'notify' AND state = 'PENDING' ORDER BY id LIMIT 500")
            .select()
            .await
            .unwrap_or_default();
    let now = now_ms();
    for row in rows {
        let (Ok(id), Ok(payload)) = (row.try_get::<i64>("id"), row.try_get::<String>("payload")) else {
            continue;
        };
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&payload) {
            crate::signaling::hub().deliver_notification(&value);
        }
        let _ = db::query!("UPDATE outbox SET state = 'DONE', done_at = {now}, updated_at = {now} WHERE id = {id}")
            .update()
            .await;
    }
}
