//! Personal and group messaging (ADR 0003). The edge stores only sealed messages, the recipient
//! device list and delivery state; it checks the sender's signature and that every message is
//! wrapped to exactly the conversation's current active device set.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::http::StatusCode;

use guide_contracts::{
    AckMessagesRequest, ConversationDevices, ConversationKind, ConversationReceipts, ConversationView,
    CreateConversationRequest, DirectoryEntry, MAX_GROUP_MEMBERS, MAX_GROUP_TITLE_CHARS, MAX_SEALED_MESSAGE_BYTES,
    MemberRole, MemberView, MessagePage, MessageReceipt, MessageView, ReadMessagesRequest, Role, SealedMessage,
    UpdateMembersRequest, message_events,
};
use laravel::db;
use serde_json::json;
use uuid::Uuid;

use super::audit::{self, Event};
use super::auth::Principal;
use super::support::{ApiErr, ApiResult, data_dir, fail, iso, new_id, now_ms, parse_json, tx};

pub const PAGE_LIMIT: u64 = 100;
pub const PENDING_LIMIT: i64 = 500;
/// With `after`, one answer carries at most this much message JSON (but always one message).
pub const PENDING_BYTES: usize = 8 * 1024 * 1024;
const PENDING_STEP: i64 = 50;
pub const MAX_ACK_IDS: usize = 500;
/// Stored message bytes one sender may have waiting for delivery, apart from the file quota: 507
/// `message_quota_exceeded`. Wide, so a recipient who is offline for weeks blocks nobody.
pub const MESSAGE_QUOTA_BYTES: i64 = 500_000_000;
/// New messages one device may post per minute (429 `rate_limited`); repeats are not counted.
pub const MESSAGES_PER_MINUTE: u32 = 300;
pub const RECEIPTS_LIMIT: i64 = 200;

// ---------------------------------------------------------------- rows

#[derive(Debug, Clone, db::FromRow)]
struct ConversationRow {
    id: String,
    kind: String,
    title: Option<String>,
    version: i64,
    created_at: i64,
    last_message_at: Option<i64>,
}

#[derive(db::FromRow)]
struct MemberRow {
    user_id: String,
    display_name: String,
    role: String,
}

#[derive(db::FromRow)]
struct MessageRow {
    id: String,
    conversation_id: String,
    sender_user_id: String,
    sender_device_id: String,
    body: Option<String>,
    received_at: i64,
    expires_at: i64,
    delivered: i64,
    devices: i64,
}

#[derive(db::FromRow)]
struct DeviceKeyRow {
    user_id: String,
    display_name: String,
    device_id: String,
    device_name: String,
    key_version: i64,
    sign_public_key: String,
    wrap_public_key: String,
    fingerprint: String,
}

fn kind_of(text: &str) -> ConversationKind {
    if text == "DIRECT" {
        ConversationKind::Direct
    } else {
        ConversationKind::Group
    }
}

/// A USER acting through an approved device (admins without a device cannot use messaging).
fn caller(p: &Principal) -> ApiResult<(String, String)> {
    let device = p.sender_device()?.to_string();
    Ok((p.user_id.clone(), device))
}

async fn load(id: &str) -> laravel::Result<Option<ConversationRow>> {
    db::query!("SELECT id, kind, title, version, created_at, last_message_at FROM conversations WHERE id = {id}")
        .select_one_as::<ConversationRow>()
        .await
}

async fn is_member(conversation: &str, user: &str) -> laravel::Result<bool> {
    Ok(db::query!(
        "SELECT COUNT(*) FROM conversation_members WHERE conversation_id = {conversation} AND user_id = {user}"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0)
        > 0)
}

async fn role_of(conversation: &str, user: &str) -> laravel::Result<Option<String>> {
    db::query!("SELECT role FROM conversation_members WHERE conversation_id = {conversation} AND user_id = {user}")
        .scalar::<String>()
        .await
}

/// The conversation, visible to members only. Anyone else (an administrator included) gets the
/// same 404; an administrator's attempt is written to the audit chain.
async fn visible(p: &Principal, id: &str) -> ApiResult<ConversationRow> {
    let id = id.parse::<Uuid>().map_err(|_| ApiErr::not_found())?.to_string();
    let row = load(&id).await?;
    match row {
        Some(row) if is_member(&row.id, &p.user_id).await? => Ok(row),
        _ => {
            if p.has(Role::Admin) {
                tx(async |_| {
                    audit::append(
                        Event::new("admin.content.denied")
                            .result("denied")
                            .actor(p.actor())
                            .reason("conversation"),
                    )
                    .await?;
                    Ok(())
                })
                .await?;
            }
            Err(ApiErr::not_found())
        }
    }
}

async fn members(conversation: &str) -> laravel::Result<Vec<MemberRow>> {
    db::query!(
        "SELECT m.user_id, u.display_name, m.role FROM conversation_members m JOIN users u ON u.id = m.user_id
         WHERE m.conversation_id = {conversation} ORDER BY m.joined_at, m.user_id"
    )
    .select_as::<MemberRow>()
    .await
}

/// Every active approved device (current key) of every active USER member. Locked users and
/// revoked devices drop out here, so new messages are never wrapped to them.
async fn active_devices(conversation: &str) -> laravel::Result<Vec<DeviceKeyRow>> {
    db::query!(
        "SELECT u.id AS user_id, u.display_name, d.id AS device_id, d.name AS device_name, k.version AS key_version,
                k.sign_public_key, k.wrap_public_key, k.fingerprint
         FROM conversation_members m JOIN users u ON u.id = m.user_id
         JOIN devices d ON d.user_id = u.id
         JOIN device_keys k ON k.device_id = d.id AND k.version = d.current_key_version
         WHERE m.conversation_id = {conversation} AND u.status = 'ACTIVE' AND u.roles LIKE '%\"USER\"%'
           AND d.status = 'ACTIVE' AND k.approved_at IS NOT NULL AND k.revoked_at IS NULL
         ORDER BY d.id"
    )
    .select_as::<DeviceKeyRow>()
    .await
}

async fn view(row: &ConversationRow, device: &str) -> laravel::Result<ConversationView> {
    let now = now_ms();
    let unread = db::query!(
        "SELECT COUNT(*) FROM message_deliveries d JOIN messages m ON m.id = d.message_id
         WHERE m.conversation_id = {row.id} AND d.device_id = {device} AND d.acked_at IS NULL
           AND m.body IS NOT NULL AND m.expires_at > {now}"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0);
    Ok(conversation_view(row, unread, members(&row.id).await?))
}

fn conversation_view(row: &ConversationRow, unread: i64, members: Vec<MemberRow>) -> ConversationView {
    let members = members
        .into_iter()
        .filter_map(|m| {
            Some(MemberView {
                user_id: m.user_id.parse().ok()?,
                display_name: m.display_name,
                role: if m.role == "OWNER" {
                    MemberRole::Owner
                } else {
                    MemberRole::Member
                },
            })
        })
        .collect();
    ConversationView {
        conversation_id: row.id.parse().unwrap_or_default(),
        kind: kind_of(&row.kind),
        title: row.title.clone(),
        members,
        version: row.version as u64,
        created_at: iso(row.created_at),
        last_message_at: row.last_message_at.map(iso),
        unread: unread as u64,
    }
}

/// Push a content-free hint to the given devices (clients re-read through the API).
fn hint(devices: impl IntoIterator<Item = String>, kind: &str, version: Option<u64>, payload: serde_json::Value) {
    let text = crate::signaling::event(kind, None, version, payload);
    for device in devices {
        crate::signaling::hub().send_device(&device, &text);
    }
}

async fn member_devices(conversation: &str) -> Vec<String> {
    active_devices(conversation)
        .await
        .map(|rows| rows.into_iter().map(|r| r.device_id).collect())
        .unwrap_or_default()
}

// ---------------------------------------------------------------- conversations

fn clean_title(title: Option<&str>) -> ApiResult<Option<String>> {
    let Some(title) = title.map(str::trim) else {
        return Ok(None);
    };
    if title.is_empty() || title.chars().count() > MAX_GROUP_TITLE_CHARS || title.chars().any(char::is_control) {
        return Err(ApiErr::bad_request("invalid_title").field("title", "1..80"));
    }
    Ok(Some(title.to_string()))
}

/// Active users with the USER role among `ids` that `me` may reach (F-14); any other id is
/// refused as a whole.
async fn eligible_users(me: &str, ids: &BTreeSet<Uuid>) -> ApiResult<Vec<String>> {
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        let id = id.to_string();
        let ok =
            db::query!("SELECT COUNT(*) FROM users WHERE id = {id} AND status = 'ACTIVE' AND roles LIKE '%\"USER\"%'")
                .scalar::<i64>()
                .await?
                .unwrap_or(0);
        if ok == 0 || !super::identity::may_reach(me, &id).await? {
            return Err(ApiErr::not_found().field("memberUserIds", "unknown or inactive user"));
        }
        out.push(id);
    }
    Ok(out)
}

/// POST /conversations. DIRECT is unique per pair (existing → 200); GROUP ≤ 64 members.
pub async fn create(p: &Principal, raw: &[u8]) -> ApiResult<(bool, ConversationView)> {
    let (me, device) = caller(p)?;
    let input: CreateConversationRequest = parse_json(raw)?;
    let others: BTreeSet<Uuid> = input.member_user_ids.iter().copied().collect();
    if others.iter().any(|u| u.to_string() == me) {
        return Err(ApiErr::bad_request("invalid_members").field("memberUserIds", "caller is added by the server"));
    }
    let now = now_ms();
    let id = new_id();
    match input.kind {
        ConversationKind::Direct => {
            if others.len() != 1 || input.title.is_some() {
                return Err(ApiErr::bad_request("invalid_members")
                    .field("memberUserIds", "DIRECT: exactly one other user, no title"));
            }
            let peer = eligible_users(&me, &others).await?.remove(0);
            let mut pair = [me.clone(), peer.clone()];
            pair.sort();
            let key = pair.join(":");
            let (created, conversation) = tx(async |_| {
                if let Some(existing) = db::query!("SELECT id FROM conversations WHERE direct_key = {key}").scalar::<String>().await? {
                    return Ok((false, existing));
                }
                db::query!(
                    "INSERT INTO conversations (id, kind, title, direct_key, version, created_by, created_at, updated_at)
                     VALUES ({id}, 'DIRECT', NULL, {key}, 1, {me}, {now}, {now})"
                )
                .insert()
                .await?;
                for user in [&me, &peer] {
                    db::query!(
                        "INSERT INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES ({id}, {user}, 'MEMBER', {now})"
                    )
                    .insert()
                    .await?;
                }
                audit::append(Event::new("conversation.created").actor(me.as_str()).device(device.as_str()).reason("DIRECT")).await?;
                Ok((true, id.clone()))
            })
            .await?;
            let row = load(&conversation).await?.ok_or(ApiErr::internal())?;
            if created {
                hint(
                    member_devices(&row.id).await,
                    message_events::CONVERSATION_CHANGED,
                    Some(1),
                    json!({"conversationId": row.id}),
                );
            }
            Ok((created, view(&row, &device).await?))
        }
        ConversationKind::Group => {
            if others.is_empty() || others.len() + 1 > MAX_GROUP_MEMBERS {
                return Err(ApiErr::bad_request("invalid_members").field("memberUserIds", "GROUP: 1..63 other users"));
            }
            let title = clean_title(input.title.as_deref())?;
            let users = eligible_users(&me, &others).await?;
            tx(async |_| {
                db::query!(
                    "INSERT INTO conversations (id, kind, title, direct_key, version, created_by, created_at, updated_at)
                     VALUES ({id}, 'GROUP', {title}, NULL, 1, {me}, {now}, {now})"
                )
                .insert()
                .await?;
                db::query!("INSERT INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES ({id}, {me}, 'OWNER', {now})")
                    .insert()
                    .await?;
                for user in &users {
                    db::query!(
                        "INSERT INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES ({id}, {user}, 'MEMBER', {now})"
                    )
                    .insert()
                    .await?;
                }
                audit::append(Event::new("conversation.created").actor(me.as_str()).device(device.as_str()).reason("GROUP")).await?;
                Ok(())
            })
            .await?;
            let row = load(&id).await?.ok_or(ApiErr::internal())?;
            hint(
                member_devices(&row.id).await,
                message_events::CONVERSATION_CHANGED,
                Some(1),
                json!({"conversationId": row.id}),
            );
            Ok((true, view(&row, &device).await?))
        }
    }
}

pub async fn list(p: &Principal) -> ApiResult<Vec<ConversationView>> {
    let (me, device) = caller(p)?;
    let rows = db::query!(
        "SELECT c.id, c.kind, c.title, c.version, c.created_at, c.last_message_at FROM conversations c
         JOIN conversation_members m ON m.conversation_id = c.id WHERE m.user_id = {me}
         ORDER BY COALESCE(c.last_message_at, c.created_at) DESC"
    )
    .select_as::<ConversationRow>()
    .await?;
    // As `view`, but one statement each for all conversations of the caller.
    let now = now_ms();
    let mut unread = HashMap::new();
    for row in db::query!(
        "SELECT m.conversation_id, COUNT(*) AS unread FROM message_deliveries d JOIN messages m ON m.id = d.message_id
         WHERE d.device_id = {device} AND d.acked_at IS NULL AND m.body IS NOT NULL AND m.expires_at > {now}
         GROUP BY m.conversation_id"
    )
    .select()
    .await?
    {
        unread.insert(row.try_get::<String>("conversation_id")?, row.try_get::<i64>("unread")?);
    }
    let mut members: HashMap<String, Vec<MemberRow>> = HashMap::new();
    for row in db::query!(
        "SELECT m.conversation_id, m.user_id, u.display_name, m.role FROM conversation_members m JOIN users u ON u.id = m.user_id
         WHERE m.conversation_id IN (SELECT conversation_id FROM conversation_members WHERE user_id = {me})
         ORDER BY m.joined_at, m.user_id"
    )
    .select()
    .await?
    {
        members.entry(row.try_get("conversation_id")?).or_default().push(MemberRow {
            user_id: row.try_get("user_id")?,
            display_name: row.try_get("display_name")?,
            role: row.try_get("role")?,
        });
    }
    Ok(rows
        .iter()
        .map(|row| {
            conversation_view(
                row,
                unread.get(&row.id).copied().unwrap_or(0),
                members.remove(&row.id).unwrap_or_default(),
            )
        })
        .collect())
}

pub async fn show(p: &Principal, id: &str) -> ApiResult<ConversationView> {
    let (_, device) = caller(p)?;
    let row = visible(p, id).await?;
    Ok(view(&row, &device).await?)
}

pub async fn devices(p: &Principal, id: &str) -> ApiResult<ConversationDevices> {
    caller(p)?;
    let row = visible(p, id).await?;
    let devices = active_devices(&row.id)
        .await?
        .into_iter()
        .filter_map(|r| {
            Some(DirectoryEntry {
                user_id: r.user_id.parse().ok()?,
                display_name: r.display_name,
                device_id: r.device_id.parse().ok()?,
                device_name: r.device_name,
                key_version: r.key_version as u32,
                sign_public_key: r.sign_public_key,
                wrap_public_key: r.wrap_public_key,
                fingerprint: r.fingerprint,
            })
        })
        .collect();
    Ok(ConversationDevices {
        conversation_id: row.id.parse().unwrap_or_default(),
        version: row.version as u64,
        devices,
    })
}

/// PATCH /conversations/{id}/members: GROUP owner only, version-checked.
pub async fn update_members(p: &Principal, id: &str, raw: &[u8]) -> ApiResult<ConversationView> {
    let (me, device) = caller(p)?;
    let input: UpdateMembersRequest = parse_json(raw)?;
    // Every id costs a lookup: no list longer than a full group, and only for the owner.
    let add: BTreeSet<Uuid> = input.add_user_ids.iter().copied().collect();
    let remove: BTreeSet<Uuid> = input.remove_user_ids.iter().copied().collect();
    for (ids, field) in [(&add, "addUserIds"), (&remove, "removeUserIds")] {
        if ids.len() > MAX_GROUP_MEMBERS {
            return Err(ApiErr::bad_request("invalid_members").field(field, "at most 64 users"));
        }
    }
    let row = visible(p, id).await?;
    if row.kind != "GROUP" {
        return Err(ApiErr::conflict("not_group"));
    }
    if role_of(&row.id, &me).await?.as_deref() != Some("OWNER") {
        return Err(ApiErr::forbidden("owner_required"));
    }
    let title = match &input.title {
        Some(t) => Some(clean_title(Some(t))?),
        None => None,
    };
    let add = eligible_users(&me, &add).await?;
    let remove: Vec<String> = remove.iter().map(Uuid::to_string).collect();
    if remove.contains(&me) {
        return Err(ApiErr::bad_request("invalid_members").field("removeUserIds", "use /leave"));
    }
    let before = member_devices(&row.id).await;
    let now = now_ms();
    let conversation = row.id.clone();
    tx(async |_| {
        let current = load(&conversation).await?.ok_or(ApiErr::not_found())?;
        if current.version as u64 != input.expected_version {
            return fail(ApiErr::conflict("version_conflict"));
        }
        // Again under the write lock: ownership may have passed on since.
        let role = role_of(&conversation, &me).await?;
        if role.as_deref() != Some("OWNER") {
            return fail(ApiErr::forbidden("owner_required"));
        }
        for user in &remove {
            db::query!("DELETE FROM conversation_members WHERE conversation_id = {conversation} AND user_id = {user}").delete().await?;
        }
        for user in &add {
            db::query!(
                "INSERT INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES ({conversation}, {user}, 'MEMBER', {now})
                 ON CONFLICT(conversation_id, user_id) DO NOTHING"
            )
            .insert()
            .await?;
        }
        let count = db::query!("SELECT COUNT(*) FROM conversation_members WHERE conversation_id = {conversation}").scalar::<i64>().await?.unwrap_or(0);
        if count as usize > MAX_GROUP_MEMBERS {
            return fail(ApiErr::conflict("too_many_members"));
        }
        let new_title = title.clone().unwrap_or(current.title.clone());
        let version = current.version + 1;
        db::query!(
            "UPDATE conversations SET version = {version}, title = {new_title}, updated_at = {now} WHERE id = {conversation} AND version = {current.version}"
        )
        .update()
        .await?;
        audit::append(Event::new("conversation.members.changed").actor(me.as_str()).device(device.as_str())).await?;
        Ok(())
    })
    .await?;
    let row = load(&row.id).await?.ok_or(ApiErr::not_found())?;
    let mut targets: BTreeSet<String> = before.into_iter().collect();
    targets.extend(member_devices(&row.id).await);
    hint(
        targets,
        message_events::CONVERSATION_CHANGED,
        Some(row.version as u64),
        json!({"conversationId": row.id}),
    );
    Ok(view(&row, &device).await?)
}

/// POST /conversations/{id}/leave: GROUP only; an owner hands ownership to the oldest member.
pub async fn leave(p: &Principal, id: &str) -> ApiResult<()> {
    let (me, device) = caller(p)?;
    let row = visible(p, id).await?;
    if row.kind != "GROUP" {
        return Err(ApiErr::conflict("not_group"));
    }
    let before = member_devices(&row.id).await;
    let now = now_ms();
    let conversation = row.id.clone();
    tx(async |_| {
        let role = db::query!("SELECT role FROM conversation_members WHERE conversation_id = {conversation} AND user_id = {me}")
            .scalar::<String>()
            .await?;
        db::query!("DELETE FROM conversation_members WHERE conversation_id = {conversation} AND user_id = {me}").delete().await?;
        if role.as_deref() == Some("OWNER") {
            let heir = db::query!(
                "SELECT user_id FROM conversation_members WHERE conversation_id = {conversation} ORDER BY joined_at, user_id LIMIT 1"
            )
            .scalar::<String>()
            .await?;
            if let Some(heir) = heir {
                db::query!("UPDATE conversation_members SET role = 'OWNER' WHERE conversation_id = {conversation} AND user_id = {heir}")
                    .update()
                    .await?;
            }
        }
        db::query!("UPDATE conversations SET version = version + 1, updated_at = {now} WHERE id = {conversation}").update().await?;
        audit::append(Event::new("conversation.members.changed").actor(me.as_str()).device(device.as_str()).reason("LEAVE")).await?;
        Ok(())
    })
    .await?;
    let version = load(&row.id).await?.map(|r| r.version as u64);
    hint(
        before,
        message_events::CONVERSATION_CHANGED,
        version,
        json!({"conversationId": row.id}),
    );
    Ok(())
}

// ---------------------------------------------------------------- messages

/// `None` when the ciphertext is gone or unreadable. An unreadable record is never acknowledged on
/// the reader's behalf; its id goes to the log.
fn message_view(row: MessageRow) -> Option<MessageView> {
    let sealed = match serde_json::from_str::<SealedMessage>(&row.body?) {
        Ok(sealed) => sealed,
        Err(error) => {
            tracing::error!(message = %row.id, line = error.line(), column = error.column(), "stored message cannot be decoded");
            return None;
        }
    };
    Some(MessageView {
        message_id: row.id.parse().unwrap_or_default(),
        conversation_id: row.conversation_id.parse().unwrap_or_default(),
        sender_user_id: row.sender_user_id.parse().unwrap_or_default(),
        sender_device_id: row.sender_device_id.parse().unwrap_or_default(),
        received_at: iso(row.received_at),
        expires_at: iso(row.expires_at),
        sealed,
        delivered_devices: row.delivered as u64,
        recipient_devices: row.devices as u64,
    })
}

async fn load_message(id: &str) -> laravel::Result<Option<MessageRow>> {
    db::query!(
        "SELECT m.id, m.conversation_id, m.sender_user_id, m.sender_device_id, m.body, m.received_at, m.expires_at,
                (SELECT COUNT(*) FROM message_deliveries x WHERE x.message_id = m.id AND x.acked_at IS NOT NULL) AS delivered,
                (SELECT COUNT(*) FROM message_deliveries x WHERE x.message_id = m.id) AS devices
         FROM messages m WHERE m.id = {id}"
    )
    .select_one_as::<MessageRow>()
    .await
}

type Window = (Instant, u32);

/// Messages posted per (data directory, device) in the running minute.
static POSTED: LazyLock<Mutex<HashMap<(PathBuf, String), Window>>> = LazyLock::new(Default::default);

const MINUTE: Duration = Duration::from_secs(60);

fn within_rate(device: &str) -> bool {
    let mut posted = POSTED.lock().unwrap();
    if posted.len() > 4096 {
        posted.retain(|_, (since, _)| since.elapsed() < MINUTE);
    }
    let now = Instant::now();
    let window = posted.entry((data_dir(), device.to_string())).or_insert((now, 0));
    counted(window, now)
}

/// Count one more message at `now`; `false` above the limit of the running minute.
fn counted((since, count): &mut Window, now: Instant) -> bool {
    if now.duration_since(*since) >= MINUTE {
        (*since, *count) = (now, 0);
    }
    *count += 1;
    *count <= MESSAGES_PER_MINUTE
}

/// POST /conversations/{id}/messages. Returns (created, view).
pub async fn store(p: &Principal, id: &str, raw: &[u8]) -> ApiResult<(bool, MessageView)> {
    let (me, device) = caller(p)?;
    if raw.len() > MAX_SEALED_MESSAGE_BYTES {
        return Err(ApiErr::too_large());
    }
    let row = visible(p, id).await?;
    let sealed: SealedMessage = parse_json(raw)?;
    let header = &sealed.body.header;
    if header.conversation_id.to_string() != row.id {
        return Err(ApiErr::bad_request("conversation_mismatch"));
    }
    if header.sender_user_id.to_string() != me || header.sender_device_id.to_string() != device {
        return Err(ApiErr::forbidden("sender_mismatch"));
    }
    let message_id = header.message_id.to_string();
    if let Some(existing) = load_message(&message_id).await? {
        let same = db::query!("SELECT message_hash FROM messages WHERE id = {message_id}")
            .scalar::<String>()
            .await?;
        if existing.conversation_id == row.id
            && same.as_deref() == Some(sealed.message_hash.as_str())
            && let Some(view) = message_view(existing)
        {
            return Ok((false, view));
        }
        return Err(ApiErr::conflict("message_exists"));
    }
    if !within_rate(&device) {
        return Err(ApiErr::rate_limited());
    }
    let current_key = db::query!("SELECT current_key_version FROM devices WHERE id = {device}")
        .scalar::<i64>()
        .await?
        .unwrap_or(0);
    if header.sender_key_version as i64 != current_key {
        return Err(ApiErr::conflict("sender_key_changed"));
    }
    let sign_key = super::identity::sign_public_key(&device, current_key)
        .await?
        .ok_or(ApiErr::integrity("sender_key_missing"))?;
    guide_crypto::message::verify_message(&sealed, &sign_key).map_err(|_| ApiErr::integrity("message_invalid"))?;
    let wrapped: Vec<(String, i64)> = sealed
        .body
        .recipients
        .iter()
        .map(|r| (r.device_id.to_string(), r.key_version as i64))
        .collect();
    let wrapped_set: HashSet<(String, i64)> = wrapped.iter().cloned().collect();
    if wrapped_set.len() != wrapped.len() {
        return Err(ApiErr::integrity("duplicate_recipient"));
    }
    let body = serde_json::to_string(&sealed).map_err(|_| ApiErr::internal())?;
    let size = body.len() as i64;
    let now = now_ms();
    let ttl = super::settings::current().await?.message_ttl_secs;
    let expires = now + ttl * 1000;
    let conversation = row.id.clone();
    let hash = sealed.message_hash.clone();
    let conversation_version = header.conversation_version as i64;
    let recipients = tx(async |_| {
        let current = load(&conversation).await?.ok_or(ApiErr::not_found())?;
        if current.version != conversation_version {
            return fail(ApiErr::conflict("conversation_version"));
        }
        let active = active_devices(&conversation).await?;
        // Else the message would count as delivered with the sender's own device alone.
        if !active.iter().any(|d| d.user_id != me) {
            return fail(ApiErr::conflict("recipient_without_device"));
        }
        let expected: HashSet<(String, i64)> = active.iter().map(|d| (d.device_id.clone(), d.key_version)).collect();
        if expected != wrapped_set {
            return fail(ApiErr::conflict("recipients_mismatch"));
        }
        let waiting = db::query!(
            "SELECT COALESCE(SUM(size_bytes), 0) FROM messages WHERE sender_user_id = {me} AND body IS NOT NULL"
        )
        .scalar::<i64>()
        .await?
        .unwrap_or(0);
        if waiting + size > MESSAGE_QUOTA_BYTES {
            return fail(
                ApiErr::new(StatusCode::INSUFFICIENT_STORAGE, "message_quota_exceeded").field("quota", "exceeded"),
            );
        }
        crate::transfers::check_free_disk(crate::transfers::reserved_bytes().await?, size).await?;
        db::query!(
            "INSERT INTO messages (id, conversation_id, sender_user_id, sender_device_id, conversation_version, message_hash, body, size_bytes, received_at, expires_at)
             VALUES ({message_id}, {conversation}, {me}, {device}, {conversation_version}, {hash}, {body}, {size}, {now}, {expires})"
        )
        .insert()
        .await?;
        for d in &active {
            // The sending device holds the plaintext already: it counts as delivered.
            let acked = (d.device_id == device).then_some(now);
            db::query!(
                "INSERT INTO message_deliveries (message_id, device_id, user_id, key_version, acked_at)
                 VALUES ({message_id}, {d.device_id}, {d.user_id}, {d.key_version}, {acked})"
            )
            .insert()
            .await?;
        }
        db::query!("UPDATE conversations SET last_message_at = {now} WHERE id = {conversation}").update().await?;
        audit::append(Event::new("message.stored").actor(me.as_str()).device(device.as_str())).await?;
        Ok(active.into_iter().map(|d| d.device_id).filter(|d| *d != device).collect::<Vec<_>>())
    })
    .await?;
    hint(
        recipients,
        message_events::MESSAGE_NEW,
        Some(conversation_version as u64),
        json!({"conversationId": row.id, "messageId": message_id}),
    );
    let view = message_view(load_message(&message_id).await?.ok_or(ApiErr::internal())?).ok_or(ApiErr::internal())?;
    Ok((true, view))
}

#[derive(Debug, Default, serde::Deserialize)]
pub struct PageQuery {
    pub after: Option<String>,
    pub limit: Option<u64>,
}

fn parse_cursor(cursor: &str) -> ApiResult<(i64, String)> {
    let (at, id) = cursor.split_once('_').ok_or(ApiErr::bad_request("invalid_cursor"))?;
    let at = at.parse().map_err(|_| ApiErr::bad_request("invalid_cursor"))?;
    let id = id
        .parse::<Uuid>()
        .map_err(|_| ApiErr::bad_request("invalid_cursor"))?
        .to_string();
    Ok((at, id))
}

/// GET /conversations/{id}/messages: messages wrapped to the caller's device, oldest first.
pub async fn page(p: &Principal, id: &str, query: PageQuery) -> ApiResult<MessagePage> {
    let (_, device) = caller(p)?;
    let row = visible(p, id).await?;
    let limit = query.limit.unwrap_or(PAGE_LIMIT).clamp(1, PAGE_LIMIT) as i64;
    let (after_at, after_id) = match query.after.as_deref() {
        Some(cursor) => parse_cursor(cursor)?,
        None => (-1, String::new()),
    };
    let now = now_ms();
    let fetch = limit + 1;
    let rows = db::query!(
        "SELECT m.id, m.conversation_id, m.sender_user_id, m.sender_device_id, m.body, m.received_at, m.expires_at,
                (SELECT COUNT(*) FROM message_deliveries x WHERE x.message_id = m.id AND x.acked_at IS NOT NULL) AS delivered,
                (SELECT COUNT(*) FROM message_deliveries x WHERE x.message_id = m.id) AS devices
         FROM messages m JOIN message_deliveries d ON d.message_id = m.id AND d.device_id = {device}
         WHERE m.conversation_id = {row.id} AND m.body IS NOT NULL AND m.expires_at > {now}
           AND (m.received_at > {after_at} OR (m.received_at = {after_at} AND m.id > {after_id}))
         ORDER BY m.received_at, m.id LIMIT {fetch}"
    )
    .select_as::<MessageRow>()
    .await?;
    let more = rows.len() as i64 > limit;
    let mut messages = Vec::new();
    let mut cursor = None;
    for row in rows.into_iter().take(limit as usize) {
        cursor = Some(format!("{}_{}", row.received_at, row.id));
        messages.extend(message_view(row));
    }
    Ok(MessagePage {
        messages,
        next_cursor: if more { cursor } else { None },
    })
}

/// GET /messages/pending: undelivered messages for the caller's device, across conversations
/// the caller still belongs to. Without `after` one page of up to [`PENDING_LIMIT`]. With it, the
/// messages behind that cursor, cut at [`PENDING_BYTES`]; only an empty answer means the end.
pub async fn pending(p: &Principal, after: Option<&str>) -> ApiResult<Vec<MessageView>> {
    let (me, device) = caller(p)?;
    let (mut cursor, limit) = match after {
        Some(cursor) => (parse_cursor(cursor)?, PENDING_STEP),
        None => ((-1, String::new()), PENDING_LIMIT),
    };
    let mut out = Vec::new();
    let mut bytes = 0;
    loop {
        let rows = pending_rows(&me, &device, &cursor, limit).await?;
        let end = (rows.len() as i64) < limit;
        for row in rows {
            let size = row.body.as_ref().map_or(0, String::len);
            if after.is_some() && !out.is_empty() && bytes + size > PENDING_BYTES {
                return Ok(out);
            }
            cursor = (row.received_at, row.id.clone());
            if let Some(view) = message_view(row) {
                bytes += size;
                out.push(view);
            }
        }
        // Records that cannot be decoded must not look like the end: read on until something can.
        if end || out.len() as i64 >= PENDING_LIMIT || (after.is_none() && !out.is_empty()) {
            return Ok(out);
        }
    }
}

async fn pending_rows(
    me: &str,
    device: &str,
    (after_at, after_id): &(i64, String),
    limit: i64,
) -> laravel::Result<Vec<MessageRow>> {
    let now = now_ms();
    db::query!(
        "SELECT m.id, m.conversation_id, m.sender_user_id, m.sender_device_id, m.body, m.received_at, m.expires_at,
                (SELECT COUNT(*) FROM message_deliveries x WHERE x.message_id = m.id AND x.acked_at IS NOT NULL) AS delivered,
                (SELECT COUNT(*) FROM message_deliveries x WHERE x.message_id = m.id) AS devices
         FROM messages m JOIN message_deliveries d ON d.message_id = m.id AND d.device_id = {device}
         JOIN conversation_members c ON c.conversation_id = m.conversation_id AND c.user_id = {me}
         WHERE d.acked_at IS NULL AND m.body IS NOT NULL AND m.expires_at > {now}
           AND (m.received_at > {after_at} OR (m.received_at = {after_at} AND m.id > {after_id}))
         ORDER BY m.received_at, m.id LIMIT {limit}"
    )
    .select_as::<MessageRow>()
    .await
}

/// POST /messages/ack: idempotent delivery marks for the caller's device; senders get a hint.
pub async fn ack(p: &Principal, raw: &[u8]) -> ApiResult<()> {
    let (me, device) = caller(p)?;
    let input: AckMessagesRequest = parse_json(raw)?;
    if input.message_ids.len() > MAX_ACK_IDS {
        return Err(ApiErr::too_large());
    }
    let now = now_ms();
    let mut newly = Vec::new();
    tx(async |_| {
        for id in &input.message_ids {
            let id = id.to_string();
            let changed = db::query!(
                "UPDATE message_deliveries SET acked_at = {now} WHERE message_id = {id} AND device_id = {device} AND user_id = {me} AND acked_at IS NULL"
            )
            .update()
            .await?;
            if changed == 1 {
                newly.push(id);
            }
        }
        Ok(())
    })
    .await?;
    for id in newly {
        if let Some(row) = load_message(&id).await? {
            hint(
                [row.sender_device_id],
                message_events::MESSAGE_DELIVERED,
                None,
                json!({"conversationId": row.conversation_id, "messageId": id, "deliveredDevices": row.delivered}),
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- read receipts

/// Read state flows only when the organisation policy and the user's own preference are on.
async fn reads_on(user: &str) -> ApiResult<bool> {
    Ok(super::identity::read_receipts(user).await?.effective())
}

/// POST /messages/read: as strict as ack plus membership. The caller must be a current member,
/// the anchor message must belong to the conversation and either be the caller's own or have
/// been wrapped to one of the caller's devices. Reads are per user, stamped with edge time.
pub async fn read(p: &Principal, raw: &[u8]) -> ApiResult<()> {
    let (me, device) = caller(p)?;
    let input: ReadMessagesRequest = parse_json(raw)?;
    if !super::settings::current().await?.read_receipts_enabled {
        return Err(ApiErr::forbidden("read_receipts_disabled"));
    }
    let row = visible(p, &input.conversation_id.to_string()).await?;
    let anchor = input.up_to_message_id.to_string();
    let Some(message) = load_message(&anchor).await? else {
        return Err(ApiErr::not_found());
    };
    let mine_or_wrapped = message.sender_user_id == me
        || db::query!("SELECT COUNT(*) FROM message_deliveries WHERE message_id = {anchor} AND user_id = {me}")
            .scalar::<i64>()
            .await?
            .unwrap_or(0)
            > 0;
    if message.conversation_id != row.id || !mine_or_wrapped {
        return Err(ApiErr::not_found());
    }
    if !reads_on(&me).await? {
        return Ok(());
    }
    let now = now_ms();
    let at = message.received_at;
    let conversation = row.id.clone();
    let senders = tx(async |_| {
        let rows = db::query!(
            "SELECT m.id, m.sender_user_id FROM messages m
             WHERE m.conversation_id = {conversation} AND m.sender_user_id != {me} AND m.expires_at > {now}
               AND (m.received_at < {at} OR (m.received_at = {at} AND m.id <= {anchor}))
               AND EXISTS (SELECT 1 FROM message_deliveries d WHERE d.message_id = m.id AND d.user_id = {me})
               AND NOT EXISTS (SELECT 1 FROM message_reads r WHERE r.message_id = m.id AND r.user_id = {me})"
        )
        .select()
        .await?;
        let mut senders = BTreeSet::new();
        for row in rows {
            let (id, sender): (String, String) = (row.try_get("id")?, row.try_get("sender_user_id")?);
            db::query!(
                "INSERT INTO message_reads (message_id, user_id, device_id, read_at) VALUES ({id}, {me}, {device}, {now})
                 ON CONFLICT(message_id, user_id) DO NOTHING"
            )
            .insert()
            .await?;
            senders.insert(sender);
        }
        Ok(senders)
    })
    .await?;
    if senders.is_empty() {
        return Ok(());
    }
    let mut targets = Vec::new();
    for d in active_devices(&row.id).await? {
        if senders.contains(&d.user_id) && reads_on(&d.user_id).await? {
            targets.push(d.device_id);
        }
    }
    hint(
        targets,
        message_events::MESSAGE_READ,
        None,
        json!({"conversationId": row.id}),
    );
    Ok(())
}

/// GET /conversations/{id}/receipts: delivery and read state of the caller's own messages.
/// Read counts are withheld unless policy and the caller's preference are on, and only readers
/// whose preference is (still) on are counted.
pub async fn receipts(p: &Principal, id: &str) -> ApiResult<ConversationReceipts> {
    let (me, _) = caller(p)?;
    let row = visible(p, id).await?;
    let visible_reads = reads_on(&me).await?;
    let now = now_ms();
    let rows = db::query!(
        "SELECT m.id,
            (SELECT COUNT(*) FROM message_deliveries d WHERE d.message_id = m.id AND d.acked_at IS NOT NULL) AS delivered,
            (SELECT COUNT(*) FROM message_deliveries d WHERE d.message_id = m.id) AS devices,
            (SELECT COUNT(DISTINCT d.user_id) FROM message_deliveries d WHERE d.message_id = m.id AND d.user_id != m.sender_user_id) AS users,
            (SELECT COUNT(*) FROM message_reads r JOIN users u ON u.id = r.user_id
              WHERE r.message_id = m.id AND u.read_receipts = 1) AS reads
         FROM messages m WHERE m.conversation_id = {row.id} AND m.sender_user_id = {me} AND m.expires_at > {now}
         ORDER BY m.received_at DESC, m.id DESC LIMIT {RECEIPTS_LIMIT}"
    )
    .select()
    .await?;
    let mut receipts = Vec::with_capacity(rows.len());
    for r in rows {
        let (id, delivered, devices, users, reads): (String, i64, i64, i64, i64) = (
            r.try_get("id")?,
            r.try_get("delivered")?,
            r.try_get("devices")?,
            r.try_get("users")?,
            r.try_get("reads")?,
        );
        receipts.push(MessageReceipt {
            message_id: id.parse().unwrap_or_default(),
            delivered_devices: delivered as u64,
            recipient_devices: devices as u64,
            read_users: if visible_reads { reads as u64 } else { 0 },
            recipient_users: users as u64,
        });
    }
    Ok(ConversationReceipts {
        conversation_id: row.id.parse().unwrap_or_default(),
        reads_visible: visible_reads,
        receipts,
    })
}

/// Read rows live as long as their message's TTL, not its ciphertext: a body purged after full
/// delivery still shows its read state until `expires_at`.
///
/// A pass looks only at messages that expired since the previous one (with a day to spare): message
/// rows stay for good, and no read can be added to an expired message. The first pass of a process
/// looks at all of them.
pub async fn purge_expired_reads() -> ApiResult<u64> {
    static DONE_TO: LazyLock<Mutex<HashMap<PathBuf, i64>>> = LazyLock::new(Default::default);
    let now = now_ms();
    let from = DONE_TO
        .lock()
        .unwrap()
        .get(&data_dir())
        .map_or(0, |done| done.min(&now) - 86_400_000);
    let removed = tx(async |_| {
        let removed = db::query!(
            "DELETE FROM message_reads WHERE message_id IN (SELECT id FROM messages WHERE expires_at > {from} AND expires_at <= {now})"
        )
        .delete()
        .await?;
        super::retention::count_purged("message_reads", removed).await?;
        Ok(removed)
    })
    .await?;
    DONE_TO.lock().unwrap().insert(data_dir(), now);
    Ok(removed)
}

// ---------------------------------------------------------------- retention

/// Messages whose ciphertext can go: TTL passed, or every device that can still receive it
/// (active device of an active current member) acknowledged it.
/// Body, disposal record and audit event change in one transaction per message; the worker adds
/// the physical evidence after the WAL checkpoint. Returns how many bodies were purged.
pub async fn purge_due() -> ApiResult<usize> {
    let now = now_ms();
    let rows = db::query!(
        "SELECT m.id, m.size_bytes, CASE WHEN m.expires_at <= {now} THEN 'TTL_EXPIRED' ELSE 'ALL_ACKED' END AS reason
         FROM messages m WHERE m.purged_at IS NULL AND m.body IS NOT NULL AND (m.expires_at <= {now} OR NOT EXISTS (
            SELECT 1 FROM message_deliveries d
            JOIN devices dv ON dv.id = d.device_id AND dv.status = 'ACTIVE'
            JOIN users u ON u.id = d.user_id AND u.status = 'ACTIVE'
            JOIN conversation_members c ON c.conversation_id = m.conversation_id AND c.user_id = d.user_id
            WHERE d.message_id = m.id AND d.acked_at IS NULL))
         LIMIT 500"
    )
    .select()
    .await?;
    let mut purged = 0;
    for row in rows {
        let (id, size, reason): (String, i64, String) =
            (row.try_get("id")?, row.try_get("size_bytes")?, row.try_get("reason")?);
        purged += tx(async |_| {
            let changed = db::query!(
                "UPDATE messages SET body = NULL, purged_at = {now}, purge_reason = {reason} WHERE id = {id} AND body IS NOT NULL"
            )
            .update()
            .await?;
            if changed != 1 {
                return Ok(0);
            }
            db::query!(
                "INSERT INTO disposal_records (subject_kind, message_id, method, objects, bytes, verified, result, created_at)
                 VALUES ('message', {id}, 'sealed message body nulled in place', 1, {size}, 1, 'DONE', {now})"
            )
            .insert()
            .await?;
            audit::append(Event::new("message.purged").reason(reason.as_str())).await?;
            Ok(1)
        })
        .await?;
    }
    Ok(purged)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_gets_its_messages_back_after_a_minute() {
        let start = Instant::now();
        let mut window = (start, 0);
        for _ in 0..MESSAGES_PER_MINUTE {
            assert!(counted(&mut window, start + MINUTE / 2));
        }
        assert!(!counted(&mut window, start + MINUTE - Duration::from_millis(1)));
        assert!(counted(&mut window, start + MINUTE));
        assert_eq!(window, (start + MINUTE, 1));
    }
}
