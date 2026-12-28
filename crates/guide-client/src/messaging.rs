//! End-to-end messaging (ADR 0003) on top of `guide.message.v1`.
//!
//! Send: `GET devices` → TOFU over every listed device (all pending devices reported at
//! once, approvals bound to device id + fingerprint) → seal to exactly that set with its
//! `version` → POST. Re-seal rule on `409`:
//! - `conversation_version` / `recipients_mismatch`: nothing was stored. Re-read the
//!   devices, re-run TOFU, seal again with a **new** `messageId` (the contract answers
//!   "same messageId + different body → 409", so a new body never reuses an id), once.
//! - `409 recipient_without_device`: nobody else could read it. Final.
//! - any other `409` (id collision): one more try with a new id and fresh devices.
//! - transport retries inside `ApiClient` resend the byte-identical sealed message (same
//!   id, same body → `200` with the same view), so a lost response never duplicates.
//!
//! Receive: `pending` (+ `messages(after)` per conversation) → sender key from
//! `/devices/{id}/keys/{version}`, fingerprint compared with the trust store (shown as
//! Known/New/Changed, never auto-approved) → `open_message` → durable local encrypted
//! store → `ack`. Failed verification is recorded locally and never acked. A message in a newer
//! format is neither: it stays on the edge for a version that can read it.
//!
//! Members: the edge says who is in a conversation, so the client keeps its own record in
//! `peers.json` ([`Peers`]). A direct chat stays bound to the person first seen in it; a person who
//! joins a group is shown once, whatever is known of their devices.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};

use guide_contracts::*;
use guide_crypto::DeviceKeys;
use guide_crypto::message::{RecipientKey, open_message, seal_message};
use uuid::Uuid;

use crate::api::{ApiClient, DeviceKeysView, MessageBatch};
use crate::error::{ClientError, PendingTrust, Result};
use crate::fsutil::{now_rfc3339, write_atomic};
use crate::localstore::{LocalRecord, LocalStore, SenderTrust, StoredMessage};
use crate::profile::{TrustStatus, TrustStore};

/// The edge calls messaging needs (implemented by [`ApiClient`]; faked in tests).
pub trait MessageApi: Send + Sync {
    fn conversation(&self, conv: Uuid) -> impl Future<Output = Result<ConversationView>> + Send;
    fn devices(&self, conv: Uuid) -> impl Future<Output = Result<ConversationDevices>> + Send;
    fn post(&self, conv: Uuid, m: &SealedMessage) -> impl Future<Output = Result<MessageView>> + Send;
    fn pending(&self, after: Option<String>) -> impl Future<Output = Result<MessageBatch>> + Send;
    fn page(&self, conv: Uuid, after: Option<String>) -> impl Future<Output = Result<MessageBatch>> + Send;
    fn sender_keys(&self, device: Uuid, version: u32) -> impl Future<Output = Result<DeviceKeysView>> + Send;
    fn ack(&self, ids: Vec<Uuid>) -> impl Future<Output = Result<()>> + Send;
}

impl MessageApi for ApiClient {
    fn conversation(&self, conv: Uuid) -> impl Future<Output = Result<ConversationView>> + Send {
        self.conversation(conv)
    }
    fn devices(&self, conv: Uuid) -> impl Future<Output = Result<ConversationDevices>> + Send {
        self.conversation_devices(conv)
    }
    fn post(&self, conv: Uuid, m: &SealedMessage) -> impl Future<Output = Result<MessageView>> + Send {
        self.post_message(conv, m)
    }
    async fn pending(&self, after: Option<String>) -> Result<MessageBatch> {
        self.pending_after(after.as_deref()).await
    }
    async fn page(&self, conv: Uuid, after: Option<String>) -> Result<MessageBatch> {
        self.messages(conv, after.as_deref(), 100).await
    }
    fn sender_keys(&self, device: Uuid, version: u32) -> impl Future<Output = Result<DeviceKeysView>> + Send {
        self.device_keys(device, version)
    }
    async fn ack(&self, ids: Vec<Uuid>) -> Result<()> {
        self.ack_messages(&ids).await
    }
}

/// Who is sending, and with which keys.
pub struct Me<'a> {
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub key_version: u32,
    pub keys: &'a DeviceKeys,
}

/// User-confirmed fingerprints for this send: `(device id, fingerprint)`.
pub type Approvals = [(Uuid, String)];

/// TOFU over a conversation's device set. Every listed fingerprint must match its keys;
/// our own device must carry our local keys; every New/Changed device needs an approval
/// for exactly the listed fingerprint. All pending devices are returned together. A
/// declined device is never silently dropped (the edge requires the exact set).
pub fn check_devices(trust_path: &Path, devices: &[DirectoryEntry], me: &Me<'_>, approvals: &Approvals) -> Result<()> {
    let _writing = TrustStore::writing();
    let mut store = TrustStore::load(trust_path)?;
    let (pending, changed) = examine(&mut store, devices, me, approvals, &|_| false)?;
    if changed {
        store.save(trust_path)?;
    }
    if pending.is_empty() {
        Ok(())
    } else {
        Err(ClientError::TrustRequired(pending))
    }
}

/// The comparison behind [`check_devices`], without writing anything: what still needs an approval,
/// and whether approvals changed `store`. Devices of a `newcomer` need one even when confirmed.
fn examine(
    store: &mut TrustStore,
    devices: &[DirectoryEntry],
    me: &Me<'_>,
    approvals: &Approvals,
    newcomer: &dyn Fn(Uuid) -> bool,
) -> Result<(Vec<PendingTrust>, bool)> {
    let mut pending = vec![];
    let mut changed = false;
    for e in devices {
        let computed = guide_crypto::key_fingerprint(&e.sign_public_key, &e.wrap_public_key)?;
        if computed != e.fingerprint {
            return Err(ClientError::Crypto(guide_crypto::CryptoError::Key));
        }
        if e.device_id == me.device_id {
            if e.fingerprint != me.keys.fingerprint() || e.user_id != me.user_id {
                return Err(ClientError::Crypto(guide_crypto::CryptoError::Key));
            }
            continue;
        }
        let status = store.status(e);
        let new_member = newcomer(e.user_id);
        if status == TrustStatus::Known && !new_member {
            continue;
        }
        if approvals
            .iter()
            .any(|(d, fp)| *d == e.device_id && *fp == e.fingerprint)
        {
            store.confirm(e);
            changed = true;
        } else {
            pending.push(PendingTrust {
                new_member,
                ..store.pending(e.clone(), status)
            });
        }
    }
    Ok((pending, changed))
}

/// `peers.json`: the people of each conversation as this device knows them. The edge's own lists
/// never overwrite it.
#[derive(Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Peers {
    /// Direct chats: the other person, fixed when the chat is first seen.
    #[serde(default)]
    direct: BTreeMap<Uuid, Uuid>,
    /// Groups: the members at first sight and those approved since.
    #[serde(default)]
    groups: BTreeMap<Uuid, BTreeSet<Uuid>>,
}

/// Next to the trust store.
pub fn peers_path(trust_path: &Path) -> PathBuf {
    trust_path.with_file_name("peers.json")
}

/// Next to the local store: a new store starts without cursors.
pub fn cursors_path(local_path: &Path) -> PathBuf {
    local_path.with_file_name("cursors.json")
}

fn read_json<T: Default + serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| ClientError::Profile(format!("{} bozuk: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(e.into()),
    }
}

impl Peers {
    pub fn load(path: &Path) -> Result<Self> {
        read_json(path)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        Ok(write_atomic(path, &serde_json::to_vec_pretty(self).expect("json"))?)
    }

    /// Held from reading the file to writing it.
    pub(crate) fn writing() -> std::sync::MutexGuard<'static, ()> {
        static WRITING: std::sync::Mutex<()> = std::sync::Mutex::new(());
        WRITING.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Whether the people of `conv` are on record.
    pub fn knows(&self, conv: Uuid) -> bool {
        self.direct.contains_key(&conv) || self.groups.contains_key(&conv)
    }

    /// Record a conversation seen for the first time. A known one only loses the people who left
    /// the group: they are shown again if they come back. `true`: something changed.
    pub fn note(&mut self, v: &ConversationView, me: Uuid) -> bool {
        let id = v.conversation_id;
        if self.direct.contains_key(&id) {
            return false;
        }
        if let Some(known) = self.groups.get_mut(&id) {
            let before = known.len();
            known.retain(|u| v.members.iter().any(|m| m.user_id == *u));
            return known.len() != before;
        }
        match v.kind {
            ConversationKind::Direct => {
                let mut others = v.members.iter().map(|m| m.user_id).filter(|u| *u != me);
                // Anything but one other person is left open and stops at the check.
                let (Some(peer), None) = (others.next(), others.next()) else {
                    return false;
                };
                self.direct.insert(id, peer);
            }
            ConversationKind::Group => {
                self.groups.insert(id, v.members.iter().map(|m| m.user_id).collect());
            }
        }
        true
    }

    /// The user started the direct chat `id` with this person. One already bound stays as it is.
    pub fn chosen(&mut self, id: Uuid, peer: Uuid) -> bool {
        let new = !self.direct.contains_key(&id);
        self.direct.entry(id).or_insert(peer);
        new
    }

    /// The user founded the group `id` with these people (and `me`). A conversation already known
    /// under this id stays what it is.
    pub fn founded(&mut self, id: Uuid, me: Uuid, users: &[Uuid]) -> bool {
        let new = !self.knows(id);
        if new {
            self.groups.insert(id, users.iter().copied().chain([me]).collect());
        }
        new
    }

    /// The user added these people to the group in this app, which is their approval.
    pub fn joined(&mut self, group: Uuid, users: &[Uuid]) -> bool {
        self.groups.get_mut(&group).is_some_and(|known| {
            let before = known.len();
            known.extend(users);
            known.len() != before
        })
    }
}

/// The devices of `conv`, and of no other conversation the edge may answer with.
pub async fn devices_of<A: MessageApi>(api: &A, conv: Uuid) -> Result<ConversationDevices> {
    let devs = api.devices(conv).await?;
    if devs.conversation_id != conv {
        return Err(ClientError::State(
            "sunucu başka bir konuşmanın cihazlarını döndürdü".into(),
        ));
    }
    Ok(devs)
}

/// [`check_devices`] for a conversation: also the people behind the devices. In a direct chat every
/// device must belong to the user or to the person first seen there, or nothing is sent; someone new
/// in a group is reported once like an unconfirmed device. `save` is for sending: it writes what was
/// approved, and somebody else must then have a device to read it with.
pub async fn check_conversation<A: MessageApi>(
    api: &A,
    trust_path: &Path,
    devs: &ConversationDevices,
    me: &Me<'_>,
    approvals: &Approvals,
    save: bool,
) -> Result<()> {
    let id = devs.conversation_id;
    let path = peers_path(trust_path);
    let first = if Peers::load(&path)?.knows(id) {
        None
    } else {
        Some(api.conversation(id).await?)
    };
    // From here to the end nothing waits, so no other change of the file can be lost.
    let _writing = Peers::writing();
    let mut peers = Peers::load(&path)?;
    let mut noted = false;
    if let Some(v) = first {
        if v.conversation_id != id {
            return Err(ClientError::State(
                "sunucu başka bir konuşmanın bilgisini döndürdü".into(),
            ));
        }
        noted = peers.note(&v, me.user_id);
        if !peers.knows(id) && v.members.len() > 1 {
            let stranger = v.members.iter().rfind(|m| m.user_id != me.user_id);
            return Err(ClientError::ForeignDevice {
                name: stranger.map(|m| m.display_name.clone()).unwrap_or_default(),
            });
        }
    }
    let known = peers.groups.get(&id).cloned();
    if known.is_none() {
        let peer = peers.direct.get(&id);
        let foreign = |e: &&DirectoryEntry| e.user_id != me.user_id && Some(&e.user_id) != peer;
        if let Some(e) = devs.devices.iter().find(foreign) {
            return Err(ClientError::ForeignDevice {
                name: e.display_name.clone(),
            });
        }
    }
    let newcomer = |user: Uuid| user != me.user_id && known.as_ref().is_some_and(|k| !k.contains(&user));
    let _trust = TrustStore::writing();
    let mut store = TrustStore::load(trust_path)?;
    let (pending, changed) = examine(&mut store, &devs.devices, me, approvals, &newcomer)?;
    if save {
        if changed {
            store.save(trust_path)?;
        }
        if pending.is_empty()
            && let Some(known) = peers.groups.get_mut(&id)
        {
            let before = known.len();
            known.extend(devs.devices.iter().map(|e| e.user_id));
            noted |= known.len() != before;
        }
        if noted {
            peers.save(&path)?;
        }
        if devs.devices.iter().all(|e| e.user_id == me.user_id) {
            return Err(ClientError::NoRecipientDevice);
        }
    }
    if pending.is_empty() {
        Ok(())
    } else {
        Err(ClientError::TrustRequired(pending))
    }
}

fn is_reseal_conflict(e: &ClientError) -> bool {
    e.is_api_code("conversation_version") || e.is_api_code("recipients_mismatch")
}

/// Seal and post with the re-seal rule in the module docs. Returns the edge view and the
/// sealed message actually accepted. `before_post` gets every message before it goes out; its error
/// ends the send.
pub async fn send_sealed<A: MessageApi>(
    api: &A,
    trust_path: &Path,
    me: &Me<'_>,
    approvals: &Approvals,
    conv: Uuid,
    plain: &MessagePlain,
    before_post: &mut (dyn FnMut(&SealedMessage) -> Result<()> + Send),
) -> Result<(MessageView, SealedMessage)> {
    let mut attempts = 0;
    loop {
        // Version and keys come from the same snapshot.
        let devs = devices_of(api, conv).await?;
        check_conversation(api, trust_path, &devs, me, approvals, true).await?;
        let recipients: Vec<RecipientKey> = devs
            .devices
            .iter()
            .map(|e| RecipientKey {
                device_id: e.device_id,
                key_version: e.key_version,
                wrap_public_key: e.wrap_public_key.clone(),
            })
            .collect();
        let header = MessageHeader {
            protocol: PROTOCOL_VERSION,
            message_id: Uuid::new_v4(),
            conversation_id: conv,
            conversation_version: devs.version,
            sender_user_id: me.user_id,
            sender_device_id: me.device_id,
            sender_key_version: me.key_version,
            sent_at: now_rfc3339(),
        };
        let sealed = seal_message(header, plain, &recipients, me.keys)?;
        before_post(&sealed)?;
        match api.post(conv, &sealed).await {
            Ok(v) => return Ok((v, sealed)),
            Err(e) if attempts < 2 && e.status() == Some(409) => {
                if !is_reseal_conflict(&e) && attempts >= 1 {
                    return Err(e);
                }
                attempts += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Result of one inbound pass.
#[derive(Debug, Default, Clone)]
pub struct SyncReport {
    pub new_messages: Vec<Uuid>,
    pub conversations: Vec<Uuid>,
    pub failed: Vec<(Uuid, String)>,
    /// Left unread and unacknowledged for a newer version of this client: `(id, code)`.
    pub skipped: Vec<(Uuid, String)>,
    /// A message was put off because the edge did not hand out its sender's key just now.
    pub unfinished: bool,
}

impl SyncReport {
    pub(crate) fn merge(&mut self, r: SyncReport) {
        self.new_messages.extend(r.new_messages);
        self.failed.extend(r.failed);
        self.skipped.extend(r.skipped);
        self.unfinished |= r.unfinished;
        for c in r.conversations {
            if !self.conversations.contains(&c) {
                self.conversations.push(c);
            }
        }
    }
}

impl From<TrustStatus> for SenderTrust {
    fn from(s: TrustStatus) -> Self {
        match s {
            TrustStatus::Known => Self::Known,
            TrustStatus::New => Self::New,
            TrustStatus::Changed => Self::Changed,
        }
    }
}

/// How the sender of a stored message stands now: a sender confirmed since then, with the very key
/// that signed the message, is no longer new. `Changed` stays what it was.
pub fn current_trust(trust: &TrustStore, m: &StoredMessage) -> SenderTrust {
    let confirmed = m
        .sender_fingerprint
        .as_ref()
        .is_some_and(|fp| trust.compare(m.sender_device_id, m.sender_user_id, fp) == TrustStatus::Known);
    match m.sender_trust {
        SenderTrust::New if confirmed => SenderTrust::Known,
        t => t,
    }
}

/// Where a batch comes from: everything in the pending list still waits for this device's
/// acknowledgement, while a known message of a conversation page got it when it was stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Pending,
    Page,
}

/// Verify, open and durably store a batch of message views, then ack what is stored.
/// Already-known ids only refresh delivery counts; from the pending list they are acked again
/// (an earlier ack was lost).
pub async fn ingest<A: MessageApi>(
    api: &A,
    local: &LocalStore,
    trust_path: &Path,
    me: &Me<'_>,
    source: Source,
    batch: MessageBatch,
) -> Result<SyncReport> {
    /// The sender's key could not be had this time, or the edge no longer has it.
    const RETRY: &str = "RETRY";
    const NO_KEY: &str = "NO_KEY";
    let (keys, my_device) = (me.keys, me.device_id);
    let unreadable = batch
        .unreadable
        .iter()
        .map(|id| (*id, "UNREADABLE".to_owned()))
        .collect();
    if batch.messages.is_empty() {
        return Ok(SyncReport {
            skipped: unreadable,
            ..Default::default()
        });
    }
    let views = batch.messages;
    let st = local.load()?;
    let trust = TrustStore::load(trust_path)?;
    let mut recs = vec![];
    let mut ack = vec![];
    let mut rep = SyncReport {
        skipped: unreadable,
        ..Default::default()
    };
    let mut key_cache: BTreeMap<(Uuid, u32), Result<(String, String), String>> = BTreeMap::new();
    for v in views {
        let id = v.message_id;
        if let Some(m) = st.messages.get(&id) {
            if m.delivered_devices != v.delivered_devices || m.recipient_devices != v.recipient_devices {
                recs.push(LocalRecord::Delivery {
                    message_id: id,
                    delivered: v.delivered_devices,
                    total: v.recipient_devices,
                });
            }
            if source == Source::Pending {
                ack.push(id);
            }
            continue;
        }
        if st.failed.contains_key(&id) || rep.new_messages.contains(&id) {
            continue;
        }
        let h = &v.sealed.body.header;
        if h.protocol != PROTOCOL_VERSION {
            rep.skipped.push((id, "UNSUPPORTED_VERSION".into()));
            continue;
        }
        let consistent = h.message_id == id
            && h.conversation_id == v.conversation_id
            && h.sender_device_id == v.sender_device_id
            && h.sender_user_id == v.sender_user_id;
        let opened: std::result::Result<(MessagePlain, SenderTrust, String), String> = async {
            if !consistent {
                return Err("VIEW_MISMATCH".to_owned());
            }
            // A message of this very device: only its own key counts, not what the edge lists.
            if h.sender_device_id == my_device {
                if h.sender_user_id != me.user_id || h.sender_key_version != me.key_version {
                    return Err("OWN_KEY_MISMATCH".to_owned());
                }
                let plain = open_message(&v.sealed, &keys.sign_public_b64(), keys, my_device).map_err(|e| match e {
                    guide_crypto::CryptoError::Signature => "OWN_KEY_MISMATCH".to_owned(),
                    e => format!("VERIFY_FAILED:{e}"),
                })?;
                return Ok((plain, SenderTrust::Known, keys.fingerprint()));
            }
            let k = (h.sender_device_id, h.sender_key_version);
            if let std::collections::btree_map::Entry::Vacant(e) = key_cache.entry(k) {
                let r = match api.sender_keys(k.0, k.1).await {
                    Ok(kv) => match guide_crypto::key_fingerprint(&kv.sign_public_key, &kv.wrap_public_key) {
                        Ok(fp) if kv.fingerprint.as_deref().is_none_or(|f| f == fp) => Ok((kv.sign_public_key, fp)),
                        _ => Err("SENDER_KEY_MISMATCH".to_owned()),
                    },
                    // Leave unacked, retry on the next pass.
                    Err(e) => {
                        let gone = e.is_permanent_transfer_error() || matches!(e, ClientError::NotFound(_));
                        return Err(if gone { NO_KEY } else { RETRY }.to_owned());
                    }
                };
                e.insert(r);
            }
            let (sign, fp) = key_cache[&k].clone()?;
            let plain = open_message(&v.sealed, &sign, keys, my_device).map_err(|e| format!("VERIFY_FAILED:{e}"))?;
            let status = trust.compare(h.sender_device_id, h.sender_user_id, &fp);
            Ok((plain, status.into(), fp))
        }
        .await;
        match opened {
            Ok((plain, st_trust, fingerprint)) => {
                recs.push(LocalRecord::Message(StoredMessage {
                    message_id: id,
                    conversation_id: v.conversation_id,
                    sender_user_id: v.sender_user_id,
                    sender_device_id: v.sender_device_id,
                    sent_at: h.sent_at.clone(),
                    received_at: v.received_at.clone(),
                    text: plain.text,
                    reply_to: plain.reply_to,
                    transfer_ids: plain.transfer_ids,
                    outgoing: v.sender_device_id == my_device,
                    sender_trust: st_trust,
                    sender_fingerprint: Some(fingerprint),
                    delivered_devices: v.delivered_devices,
                    recipient_devices: v.recipient_devices,
                    read_users: 0,
                    recipient_users: 0,
                }));
                ack.push(id);
                rep.new_messages.push(id);
                if !rep.conversations.contains(&v.conversation_id) {
                    rep.conversations.push(v.conversation_id);
                }
            }
            Err(code) if code == NO_KEY => {}
            Err(code) if code == RETRY => rep.unfinished = true,
            Err(code) => {
                recs.push(LocalRecord::Failed {
                    message_id: id,
                    code: code.clone(),
                });
                rep.failed.push((id, code));
            }
        }
    }
    // The store changes its copy in place when nobody else holds it.
    drop(st);
    // Durable before ack: a crash here re-delivers, never loses.
    local.append(&recs)?;
    if !ack.is_empty() {
        api.ack(ack).await?;
    }
    Ok(rep)
}

/// Pull everything this device has not acknowledged yet. The cursor lives for this pass only, so
/// messages that cannot be opened (never acked) do not hide the ones behind them.
pub async fn sync_pending<A: MessageApi>(
    api: &A,
    local: &LocalStore,
    trust_path: &Path,
    me: &Me<'_>,
) -> Result<SyncReport> {
    let mut all = SyncReport::default();
    let mut seen = HashSet::new();
    let mut after = None;
    loop {
        let batch = api.pending(after.clone()).await?;
        // An edge up to v0.1.1 ignores the cursor and starts over: nothing in it is new then.
        let mut fresh = false;
        for id in batch.ids() {
            fresh |= seen.insert(id);
        }
        if !fresh {
            return Ok(all);
        }
        let last = batch.last.clone();
        all.merge(ingest(api, local, trust_path, me, Source::Pending, batch).await?);
        if last.is_none() || last == after {
            return Ok(all);
        }
        after = last;
    }
}

/// Pull the pages of one conversation (oldest first) behind the last one seen and ingest them.
/// What this device has not acknowledged comes through [`sync_pending`] in any case, also when the
/// edge's clock was set back behind the cursor.
pub async fn sync_conversation<A: MessageApi>(
    api: &A,
    local: &LocalStore,
    trust_path: &Path,
    me: &Me<'_>,
    conv: Uuid,
) -> Result<SyncReport> {
    let path = cursors_path(local.path());
    let mut cursors: BTreeMap<Uuid, String> = if local.path().exists() {
        read_json(&path).unwrap_or_default()
    } else {
        BTreeMap::new()
    };
    let known = !cursors.is_empty();
    let start = cursors.get(&conv).cloned();
    let mut after = start.clone();
    // Where the next pass starts: never behind a page with a message that was put off.
    let mut done = start.clone();
    let mut all = SyncReport::default();
    for _ in 0..1000 {
        let page = match api.page(conv, after.clone()).await {
            // Not a cursor of this edge (any more): start from the beginning.
            Err(e) if e.is_api_code("invalid_cursor") && after.is_some() => {
                after = None;
                continue;
            }
            r => r?,
        };
        let (last, more) = (page.last.clone(), page.more);
        all.merge(ingest(api, local, trust_path, me, Source::Page, page).await?);
        let stuck = last.is_none() || last == after;
        after = last.or(after);
        if !all.unfinished {
            done = after.clone();
        }
        if !more || stuck {
            break;
        }
    }
    // Gone since they were read: records were lost or erased, and with them what the cursors mean.
    let forgotten = known && !path.exists();
    if done != start
        && !forgotten
        && let Some(c) = done
    {
        cursors.insert(conv, c);
        // Lost cursors only cost a longer pull next time.
        let _ = write_atomic(&path, &serde_json::to_vec(&cursors).expect("json"));
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::message_cursor;
    use std::sync::Mutex;

    async fn send_sealed<A: MessageApi>(
        api: &A,
        trust_path: &Path,
        me: &Me<'_>,
        approvals: &Approvals,
        conv: Uuid,
        plain: &MessagePlain,
    ) -> Result<(MessageView, SealedMessage)> {
        super::send_sealed(api, trust_path, me, approvals, conv, plain, &mut |_| Ok(())).await
    }

    fn entry(user: Uuid, dev: Uuid, k: &DeviceKeys, name: &str) -> DirectoryEntry {
        DirectoryEntry {
            user_id: user,
            display_name: name.into(),
            device_id: dev,
            device_name: format!("{name}-pc"),
            key_version: 1,
            sign_public_key: k.sign_public_b64(),
            wrap_public_key: k.wrap_public_b64(),
            fingerprint: k.fingerprint(),
        }
    }

    /// In-memory edge enforcing the contract's version and recipient-set checks.
    struct FakeEdge {
        conv: Uuid,
        kind: ConversationKind,
        /// v0.1.1: `pending` knows no cursor.
        old: bool,
        /// Messages in one `pending` reply and in one page.
        limits: (usize, usize),
        pages: Mutex<usize>,
        version: Mutex<u64>,
        devices: Mutex<Vec<DirectoryEntry>>,
        /// Applied after the first `devices` read: simulates a member change racing the send.
        race: Mutex<Option<(u64, Vec<DirectoryEntry>)>>,
        stored: Mutex<Vec<MessageView>>,
        posts: Mutex<Vec<Uuid>>,
        acked: Mutex<Vec<Uuid>>,
        /// Requests for sender keys that still fail before one is answered.
        outage: Mutex<usize>,
        keys: Vec<(Uuid, DeviceKeysView)>,
    }

    /// The entries behind `after`, at most `limit`, as the edge answers them.
    fn slice(all: &[MessageView], after: Option<String>, limit: usize) -> MessageBatch {
        let place = |m: &MessageView| message_cursor(&m.received_at, m.message_id);
        let start = after
            .and_then(|a| all.iter().position(|m| place(m).as_ref() == Some(&a)))
            .map_or(0, |i| i + 1);
        let messages: Vec<MessageView> = all[start..].iter().take(limit).cloned().collect();
        MessageBatch {
            last: messages.last().and_then(place),
            more: start + messages.len() < all.len(),
            messages,
            unreadable: vec![],
        }
    }

    impl MessageApi for FakeEdge {
        fn conversation(&self, id: Uuid) -> impl Future<Output = Result<ConversationView>> + Send {
            let mut members: Vec<MemberView> = vec![];
            for d in self.devices.lock().unwrap().iter() {
                if !members.iter().any(|m| m.user_id == d.user_id) {
                    members.push(MemberView {
                        user_id: d.user_id,
                        display_name: d.display_name.clone(),
                        role: MemberRole::Member,
                    });
                }
            }
            let v = ConversationView {
                conversation_id: id,
                kind: self.kind,
                title: None,
                members,
                version: *self.version.lock().unwrap(),
                created_at: now_rfc3339(),
                last_message_at: None,
                unread: 0,
            };
            async move { Ok(v) }
        }
        fn devices(&self, _c: Uuid) -> impl Future<Output = Result<ConversationDevices>> + Send {
            let r = ConversationDevices {
                conversation_id: self.conv,
                version: *self.version.lock().unwrap(),
                devices: self.devices.lock().unwrap().clone(),
            };
            if let Some((v, d)) = self.race.lock().unwrap().take() {
                *self.version.lock().unwrap() = v;
                *self.devices.lock().unwrap() = d;
            }
            async move { Ok(r) }
        }
        fn post(&self, conv: Uuid, m: &SealedMessage) -> impl Future<Output = Result<MessageView>> + Send {
            self.posts.lock().unwrap().push(m.body.header.message_id);
            let conflict = |code: &str| {
                ClientError::from_api(
                    409,
                    format!(r#"{{"code":"{code}","requestId":"r","retryable":false}}"#).as_bytes(),
                )
            };
            let mut want: Vec<Uuid> = self.devices.lock().unwrap().iter().map(|d| d.device_id).collect();
            want.sort();
            let got: Vec<Uuid> = m.body.recipients.iter().map(|r| r.device_id).collect();
            let sender = m.body.header.sender_user_id;
            let alone = self.devices.lock().unwrap().iter().all(|d| d.user_id == sender);
            let r = if alone {
                Err(conflict("recipient_without_device"))
            } else if m.body.header.conversation_version != *self.version.lock().unwrap() {
                Err(conflict("conversation_version"))
            } else if got != want {
                Err(conflict("recipients_mismatch"))
            } else {
                let v = MessageView {
                    message_id: m.body.header.message_id,
                    conversation_id: conv,
                    sender_user_id: m.body.header.sender_user_id,
                    sender_device_id: m.body.header.sender_device_id,
                    received_at: now_rfc3339(),
                    expires_at: "2099-01-01T00:00:00Z".into(),
                    sealed: m.clone(),
                    delivered_devices: 0,
                    recipient_devices: got.len() as u64,
                };
                self.stored.lock().unwrap().push(v.clone());
                Ok(v)
            };
            async move { r }
        }
        fn pending(&self, after: Option<String>) -> impl Future<Output = Result<MessageBatch>> + Send {
            let acked = self.acked.lock().unwrap().clone();
            let mut open = self.stored.lock().unwrap().clone();
            open.retain(|m| !acked.contains(&m.message_id) || after.is_some());
            let mut b = slice(&open, after.filter(|_| !self.old), self.limits.0);
            b.messages.retain(|m| !acked.contains(&m.message_id));
            b.more = false;
            async move { Ok(b) }
        }
        fn page(&self, _c: Uuid, after: Option<String>) -> impl Future<Output = Result<MessageBatch>> + Send {
            *self.pages.lock().unwrap() += 1;
            let b = slice(&self.stored.lock().unwrap(), after, self.limits.1);
            async move { Ok(b) }
        }
        fn sender_keys(&self, device: Uuid, _v: u32) -> impl Future<Output = Result<DeviceKeysView>> + Send {
            let k = self.keys.iter().find(|(d, _)| *d == device).map(|(_, k)| k.clone());
            let mut outage = self.outage.lock().unwrap();
            let down = *outage > 0;
            *outage = outage.saturating_sub(1);
            async move {
                match down {
                    true => Err(ClientError::Network("kesildi".into())),
                    false => k.ok_or_else(|| ClientError::NotFound("key".into())),
                }
            }
        }
        fn ack(&self, ids: Vec<Uuid>) -> impl Future<Output = Result<()>> + Send {
            self.acked.lock().unwrap().extend(ids);
            async { Ok(()) }
        }
    }

    struct World {
        dir: std::path::PathBuf,
        alice: (Uuid, Uuid, DeviceKeys),
        bob: (Uuid, Uuid, DeviceKeys),
        bob2: (Uuid, Uuid, DeviceKeys),
        carol: (Uuid, Uuid, DeviceKeys),
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn world() -> World {
        let dir = std::env::temp_dir().join(format!("guide-msg-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let bob_user = Uuid::new_v4();
        World {
            dir,
            alice: (Uuid::new_v4(), Uuid::new_v4(), DeviceKeys::generate()),
            bob: (bob_user, Uuid::new_v4(), DeviceKeys::generate()),
            bob2: (bob_user, Uuid::new_v4(), DeviceKeys::generate()),
            carol: (Uuid::new_v4(), Uuid::new_v4(), DeviceKeys::generate()),
        }
    }

    fn edge(w: &World, devices: Vec<DirectoryEntry>) -> FakeEdge {
        FakeEdge {
            conv: Uuid::new_v4(),
            kind: ConversationKind::Group,
            old: false,
            limits: (500, 100),
            pages: Mutex::default(),
            version: Mutex::new(3),
            devices: Mutex::new(devices),
            race: Mutex::new(None),
            stored: Mutex::default(),
            posts: Mutex::default(),
            acked: Mutex::default(),
            outage: Mutex::default(),
            keys: [&w.alice, &w.bob, &w.bob2, &w.carol]
                .iter()
                .map(|(_, d, k)| {
                    (
                        *d,
                        DeviceKeysView {
                            sign_public_key: k.sign_public_b64(),
                            wrap_public_key: k.wrap_public_b64(),
                            fingerprint: Some(k.fingerprint()),
                        },
                    )
                })
                .collect(),
        }
    }

    fn plain(t: &str) -> MessagePlain {
        MessagePlain {
            text: t.into(),
            reply_to: None,
            transfer_ids: vec![],
        }
    }

    #[tokio::test]
    async fn group_tofu_reports_every_pending_device_and_binds_fingerprints() {
        let w = world();
        let tp = w.dir.join("trust.json");
        let devs = vec![
            entry(w.alice.0, w.alice.1, &w.alice.2, "Alice"),
            entry(w.bob.0, w.bob.1, &w.bob.2, "Bob"),
            entry(w.carol.0, w.carol.1, &w.carol.2, "Carol"),
        ];
        let me = Me {
            user_id: w.alice.0,
            device_id: w.alice.1,
            key_version: 1,
            keys: &w.alice.2,
        };
        // Own device is checked against local keys, never prompted; both others pending at once.
        let ClientError::TrustRequired(p) = check_devices(&tp, &devs, &me, &[]).unwrap_err() else {
            panic!()
        };
        let ids: Vec<Uuid> = p.iter().map(|x| x.entry.device_id).collect();
        assert_eq!(ids, [w.bob.1, w.carol.1]);
        assert!(p.iter().all(|x| x.status == TrustStatus::New));
        // Approving a different fingerprint does not count.
        let wrong = [(w.bob.1, w.carol.2.fingerprint()), (w.carol.1, w.carol.2.fingerprint())];
        let ClientError::TrustRequired(p) = check_devices(&tp, &devs, &me, &wrong).unwrap_err() else {
            panic!()
        };
        assert_eq!(p.len(), 1);
        // Carol was persisted; approve Bob → all known.
        check_devices(&tp, &devs, &me, &[(w.bob.1, w.bob.2.fingerprint())]).unwrap();
        check_devices(&tp, &devs, &me, &[]).unwrap();
        // Bob's key changes → Changed, with the stored fingerprint shown.
        let newk = DeviceKeys::generate();
        let mut d2 = devs.clone();
        d2[1] = entry(w.bob.0, w.bob.1, &newk, "Bob");
        let ClientError::TrustRequired(p) = check_devices(&tp, &d2, &me, &[]).unwrap_err() else {
            panic!()
        };
        assert_eq!(p[0].status, TrustStatus::Changed);
        assert_eq!(p[0].stored.as_deref(), Some(w.bob.2.fingerprint().as_str()));
        // A listed fingerprint that does not match its keys is a hard failure.
        let mut bad = devs.clone();
        bad[2].fingerprint = w.bob.2.fingerprint();
        assert!(matches!(
            check_devices(&tp, &bad, &me, &[]),
            Err(ClientError::Crypto(_))
        ));
        // Edge listing a foreign key for our own device is a hard failure.
        let mut own = devs.clone();
        own[0] = entry(w.alice.0, w.alice.1, &newk, "Alice");
        assert!(matches!(
            check_devices(&tp, &own, &me, &[]),
            Err(ClientError::Crypto(_))
        ));
    }

    #[tokio::test]
    async fn reseal_on_membership_race_uses_new_id_and_exact_device_set() {
        let w = world();
        let tp = w.dir.join("trust.json");
        let a = entry(w.alice.0, w.alice.1, &w.alice.2, "Alice");
        let b = entry(w.bob.0, w.bob.1, &w.bob.2, "Bob");
        let b2 = entry(w.bob2.0, w.bob2.1, &w.bob2.2, "Bob");
        let fe = edge(&w, vec![a.clone(), b.clone()]);
        // Bob adds a second device between our devices read and our POST.
        *fe.race.lock().unwrap() = Some((4, vec![a.clone(), b.clone(), b2.clone()]));
        let me = Me {
            user_id: w.alice.0,
            device_id: w.alice.1,
            key_version: 1,
            keys: &w.alice.2,
        };
        let approvals = [(w.bob.1, w.bob.2.fingerprint())];
        // The new device needs approval: reseal stops with TrustRequired, nothing stored.
        let e = send_sealed(&fe, &tp, &me, &approvals, fe.conv, &plain("selam"))
            .await
            .unwrap_err();
        let ClientError::TrustRequired(p) = e else {
            panic!("{e:?}")
        };
        assert_eq!(p[0].entry.device_id, w.bob2.1);
        assert!(fe.stored.lock().unwrap().is_empty());
        // With approval: one rejected post, one accepted, different message ids.
        fe.posts.lock().unwrap().clear();
        *fe.version.lock().unwrap() = 4;
        *fe.devices.lock().unwrap() = vec![a.clone(), b.clone()];
        *fe.race.lock().unwrap() = Some((5, vec![a, b, b2]));
        let (v, sealed) = send_sealed(
            &fe,
            &tp,
            &me,
            &[(w.bob2.1, w.bob2.2.fingerprint())],
            fe.conv,
            &plain("selam"),
        )
        .await
        .unwrap();
        let posts = fe.posts.lock().unwrap().clone();
        assert_eq!(posts.len(), 2);
        assert_ne!(posts[0], posts[1], "a re-sealed body never reuses the message id");
        assert_eq!(v.message_id, posts[1]);
        assert_eq!(sealed.body.header.conversation_version, 5);
        assert_eq!(sealed.body.recipients.len(), 3, "own device included");
    }

    /// Bob's only device is revoked: before our look at the group, and between it and the message.
    #[tokio::test]
    async fn a_message_nobody_could_read_is_not_tried_again() {
        let w = world();
        let tp = w.dir.join("trust.json");
        let a = entry(w.alice.0, w.alice.1, &w.alice.2, "Alice");
        let b = entry(w.bob.0, w.bob.1, &w.bob.2, "Bob");
        let me = me(&w.alice);
        let yes = [(w.bob.1, w.bob.2.fingerprint())];
        let fe = edge(&w, vec![a.clone(), b]);
        *fe.race.lock().unwrap() = Some((3, vec![a]));
        for posts in [1, 0] {
            let r = send_sealed(&fe, &tp, &me, &yes, fe.conv, &plain("x")).await;
            assert_eq!(r.unwrap_err().code(), "RECIPIENT_WITHOUT_DEVICE");
            assert_eq!(std::mem::take(&mut *fe.posts.lock().unwrap()).len(), posts);
        }
    }

    #[tokio::test]
    async fn persistent_conflict_is_bounded() {
        let w = world();
        let a = entry(w.alice.0, w.alice.1, &w.alice.2, "Alice");
        let b = entry(w.bob.0, w.bob.1, &w.bob.2, "Bob");
        let fe = edge(&w, vec![a, b]);
        let yes = [(w.bob.1, w.bob.2.fingerprint())];
        let me = Me {
            user_id: w.alice.0,
            device_id: w.alice.1,
            key_version: 1,
            keys: &w.alice.2,
        };
        // Every devices read bumps the version → always stale.
        struct Always<'a>(&'a FakeEdge);
        impl MessageApi for Always<'_> {
            fn conversation(&self, c: Uuid) -> impl Future<Output = Result<ConversationView>> + Send {
                self.0.conversation(c)
            }
            fn devices(&self, c: Uuid) -> impl Future<Output = Result<ConversationDevices>> + Send {
                let v = *self.0.version.lock().unwrap();
                *self.0.race.lock().unwrap() = Some((v + 1, self.0.devices.lock().unwrap().clone()));
                self.0.devices(c)
            }
            fn post(&self, c: Uuid, m: &SealedMessage) -> impl Future<Output = Result<MessageView>> + Send {
                self.0.post(c, m)
            }
            fn pending(&self, a: Option<String>) -> impl Future<Output = Result<MessageBatch>> + Send {
                self.0.pending(a)
            }
            fn page(&self, c: Uuid, a: Option<String>) -> impl Future<Output = Result<MessageBatch>> + Send {
                self.0.page(c, a)
            }
            fn sender_keys(&self, d: Uuid, v: u32) -> impl Future<Output = Result<DeviceKeysView>> + Send {
                self.0.sender_keys(d, v)
            }
            fn ack(&self, ids: Vec<Uuid>) -> impl Future<Output = Result<()>> + Send {
                self.0.ack(ids)
            }
        }
        let e = send_sealed(&Always(&fe), &w.dir.join("t.json"), &me, &yes, fe.conv, &plain("x"))
            .await
            .unwrap_err();
        assert!(e.is_api_code("conversation_version"));
        assert_eq!(fe.posts.lock().unwrap().len(), 3, "first try + two re-seals");
    }

    #[tokio::test]
    async fn ingest_stores_encrypted_then_acks_and_never_acks_failures() {
        let w = world();
        let tp = w.dir.join("trust.json");
        let a = entry(w.alice.0, w.alice.1, &w.alice.2, "Alice");
        let b = entry(w.bob.0, w.bob.1, &w.bob.2, "Bob");
        let fe = edge(&w, vec![a, b]);
        let alice = Me {
            user_id: w.alice.0,
            device_id: w.alice.1,
            key_version: 1,
            keys: &w.alice.2,
        };
        send_sealed(
            &fe,
            &tp,
            &alice,
            &[(w.bob.1, w.bob.2.fingerprint())],
            fe.conv,
            &plain("gizli plan"),
        )
        .await
        .unwrap();
        // A forged message: signature made by Carol but claiming Alice's device.
        let mut forged = fe.stored.lock().unwrap()[0].clone();
        forged.message_id = Uuid::new_v4();
        forged.sealed.body.header.message_id = forged.message_id;
        forged.sealed.message_hash = guide_crypto::message::message_hash(&forged.sealed.body).unwrap();
        forged.sealed.signature = w
            .carol
            .2
            .sign(&guide_crypto::message::message_signing_bytes(&forged.sealed.message_hash).unwrap());
        fe.stored.lock().unwrap().push(forged.clone());

        let bob_dir = w.dir.join("bob");
        std::fs::create_dir_all(&bob_dir).unwrap();
        let local = LocalStore::with_key(
            bob_dir.join("local.enc"),
            guide_crypto::zeroize::Zeroizing::new([1u8; 32]),
        );
        let pend = fe.pending(None).await.unwrap();
        let bob = me(&w.bob);
        let bob_trust = bob_dir.join("trust.json");
        let r = ingest(&fe, &local, &bob_trust, &bob, Source::Pending, pend.clone())
            .await
            .unwrap();
        assert_eq!(r.new_messages.len(), 1);
        assert_eq!(r.failed.len(), 1);
        assert_eq!(
            *fe.acked.lock().unwrap(),
            r.new_messages,
            "only the verified one is acked"
        );
        let st = local.load().unwrap();
        let m = st.conversation(fe.conv)[0].clone();
        assert_eq!(m.text, "gizli plan");
        assert_eq!(
            m.sender_trust,
            SenderTrust::New,
            "Bob never confirmed Alice's fingerprint"
        );
        assert!(!std::fs::read_to_string(local.path()).unwrap().contains("gizli"));
        // Second pass: still pending means the ack was lost, so it is sent again (idempotent); in
        // a conversation page a known message is not. The forged one is never retried or acked.
        fe.acked.lock().unwrap().clear();
        for (source, acks) in [(Source::Page, 0), (Source::Pending, 1)] {
            let r2 = ingest(&fe, &local, &bob_trust, &bob, source, pend.clone())
                .await
                .unwrap();
            assert!(r2.new_messages.is_empty() && r2.failed.is_empty());
            assert_eq!(fe.acked.lock().unwrap().len(), acks);
        }
        assert_eq!(local.load().unwrap().unread(fe.conv), 1);
        // The sender's own copy opens on its own device and is marked outgoing.
        let al = LocalStore::with_key(w.dir.join("al.enc"), guide_crypto::zeroize::Zeroizing::new([2u8; 32]));
        let views = fe.page(fe.conv, None).await.unwrap().messages;
        sync_conversation(&fe, &al, &tp, &alice, fe.conv).await.unwrap();
        let st = al.load().unwrap();
        assert!(st.messages[&views[0].message_id].outgoing);
        assert_eq!(st.unread(fe.conv), 0);
    }

    fn me(p: &(Uuid, Uuid, DeviceKeys)) -> Me<'_> {
        Me {
            user_id: p.0,
            device_id: p.1,
            key_version: 1,
            keys: &p.2,
        }
    }

    fn store(dir: &Path) -> LocalStore {
        std::fs::create_dir_all(dir).unwrap();
        LocalStore::with_key(dir.join("local.enc"), guide_crypto::zeroize::Zeroizing::new([3u8; 32]))
    }

    /// `n` messages from Alice to Bob, one second apart; the edge has them, nobody read them.
    fn letters(w: &World, conv: Uuid, first: usize, n: usize) -> Vec<MessageView> {
        let to = [(&w.alice.1, &w.alice.2), (&w.bob.1, &w.bob.2)].map(|(d, k)| RecipientKey {
            device_id: *d,
            key_version: 1,
            wrap_public_key: k.wrap_public_b64(),
        });
        let start = crate::fsutil::parse_rfc3339("2026-12-01T00:00:00Z").unwrap();
        let sealed = |i: usize| {
            let header = MessageHeader {
                protocol: PROTOCOL_VERSION,
                message_id: Uuid::new_v4(),
                conversation_id: conv,
                conversation_version: 3,
                sender_user_id: w.alice.0,
                sender_device_id: w.alice.1,
                sender_key_version: 1,
                sent_at: now_rfc3339(),
            };
            seal_message(header, &plain(&i.to_string()), &to, &w.alice.2).unwrap()
        };
        (first..first + n)
            .map(|i| {
                let sealed = sealed(i);
                let at = start + time::Duration::seconds(i as i64);
                MessageView {
                    message_id: sealed.body.header.message_id,
                    conversation_id: conv,
                    sender_user_id: w.alice.0,
                    sender_device_id: w.alice.1,
                    received_at: at.format(&time::format_description::well_known::Rfc3339).unwrap(),
                    expires_at: "2099-01-01T00:00:00Z".into(),
                    sealed,
                    delivered_devices: 0,
                    recipient_devices: 2,
                }
            })
            .collect()
    }

    /// The history is pulled again after it was erased here: acknowledged long ago, so the pages are
    /// the only source.
    #[tokio::test]
    async fn a_page_with_a_message_put_off_is_pulled_again() {
        let w = world();
        let mut fe = edge(&w, vec![]);
        fe.limits.1 = 2;
        let all = letters(&w, fe.conv, 0, 6);
        *fe.stored.lock().unwrap() = all.clone();
        let local = store(&w.dir.join("bob"));
        let tp = w.dir.join("bob/trust.json");
        let sync = async || sync_conversation(&fe, &local, &tp, &me(&w.bob), fe.conv).await.unwrap();
        // The first message has no key yet; the second one asks again and gets it.
        *fe.outage.lock().unwrap() = 1;
        let first = sync().await.new_messages;
        assert_eq!(first.len(), 5, "the rest does not wait");
        assert_eq!(sync().await.new_messages, [all[0].message_id]);
        assert_eq!(local.load().unwrap().conversation(fe.conv).len(), 6);
        // Nothing is open any more: the next pull starts behind the last page.
        *fe.pages.lock().unwrap() = 0;
        assert!(sync().await.new_messages.is_empty());
        assert_eq!(*fe.pages.lock().unwrap(), 1);
    }

    /// The edge knows the sender's key no more: that does not hold the history for good.
    #[tokio::test]
    async fn a_sender_key_that_is_gone_does_not_hold_the_history() {
        let w = world();
        let mut fe = edge(&w, vec![]);
        fe.limits.1 = 2;
        fe.keys.clear();
        *fe.stored.lock().unwrap() = letters(&w, fe.conv, 0, 6);
        let local = store(&w.dir.join("bob"));
        let tp = w.dir.join("bob/trust.json");
        // Cursors count only next to a store.
        let code = "VIEW_MISMATCH".into();
        let message_id = Uuid::new_v4();
        local.append(&[LocalRecord::Failed { message_id, code }]).unwrap();
        for pages in [3, 1] {
            *fe.pages.lock().unwrap() = 0;
            sync_conversation(&fe, &local, &tp, &me(&w.bob), fe.conv).await.unwrap();
            assert_eq!(*fe.pages.lock().unwrap(), pages);
        }
    }

    /// The edge serves a key of its own for this very device and signs with it.
    #[tokio::test]
    async fn a_message_in_our_name_needs_our_own_key() {
        let w = world();
        let mut fe = edge(&w, vec![]);
        let conv = fe.conv;
        fe.keys = vec![(
            w.alice.1,
            DeviceKeysView {
                sign_public_key: w.carol.2.sign_public_b64(),
                wrap_public_key: w.carol.2.wrap_public_b64(),
                fingerprint: Some(w.carol.2.fingerprint()),
            },
        )];
        let mut forged = letters(&w, conv, 0, 2);
        let m = &mut forged[0].sealed;
        m.signature = w
            .carol
            .2
            .sign(&guide_crypto::message::message_signing_bytes(&m.message_hash).unwrap());
        *fe.stored.lock().unwrap() = forged.clone();
        let local = store(&w.dir.join("al"));
        let tp = w.dir.join("al/trust.json");
        let r = sync_pending(&fe, &local, &tp, &me(&w.alice)).await.unwrap();
        assert_eq!(r.failed, [(forged[0].message_id, "OWN_KEY_MISMATCH".to_owned())]);
        // Really ours: opens although the edge lists a foreign key for the device.
        assert_eq!(r.new_messages, [forged[1].message_id]);
        // Same device, another person.
        let other = Me {
            user_id: w.carol.0,
            ..me(&w.alice)
        };
        let local = store(&w.dir.join("al2"));
        fe.acked.lock().unwrap().clear();
        let r = sync_pending(&fe, &local, &tp, &other).await.unwrap();
        assert!(r.new_messages.is_empty());
        assert!(r.failed.iter().all(|(_, c)| c == "OWN_KEY_MISMATCH") && r.failed.len() == 2);
    }

    #[tokio::test]
    async fn a_confirmation_holds_for_one_person_and_counts_their_devices() {
        let w = world();
        let tp = w.dir.join("trust.json");
        let me = me(&w.alice);
        let a = entry(w.alice.0, w.alice.1, &w.alice.2, "Alice");
        let b = entry(w.bob.0, w.bob.1, &w.bob.2, "Bob");
        let pending = |devs: &[DirectoryEntry]| match check_devices(&tp, devs, &me, &[]) {
            Err(ClientError::TrustRequired(p)) => p,
            r => panic!("{r:?}"),
        };
        assert_eq!(pending(std::slice::from_ref(&b))[0].known_devices_of_user, 0);
        // A v0.1.1 record (no name) stays known, under whatever name, and is not filled in.
        let old = format!(
            r#"{{"devices":{{"{}":{{"userId":"{}","keyVersion":1,"fingerprint":"{}","confirmedAt":"2026-12-01T00:00:00Z"}}}}}}"#,
            w.bob.1,
            w.bob.0,
            w.bob.2.fingerprint()
        );
        std::fs::write(&tp, &old).unwrap();
        check_devices(&tp, &[a, b.clone()], &me, &[]).unwrap();
        assert_eq!(std::fs::read_to_string(&tp).unwrap(), old);
        // Bob's second device.
        let b2 = entry(w.bob2.0, w.bob2.1, &w.bob2.2, "Bob");
        let p = pending(&[b2]);
        assert_eq!((p[0].status, p[0].known_devices_of_user), (TrustStatus::New, 1));
        // The confirmed device, listed for Carol.
        let stolen = DirectoryEntry {
            user_id: w.carol.0,
            ..b.clone()
        };
        let p = pending(&[stolen]);
        assert_eq!(p[0].status, TrustStatus::Changed);
        assert_eq!(p[0].stored.as_deref(), Some(b.fingerprint.as_str()));
        // Confirmed with a name: another name is shown once, then recorded.
        TrustStore::default()
            .check(
                &tp,
                &b,
                crate::profile::TrustDecision {
                    accept_new: true,
                    accept_changed: false,
                },
            )
            .unwrap();
        let renamed = DirectoryEntry {
            display_name: "Ayşe".into(),
            ..b.clone()
        };
        let p = pending(std::slice::from_ref(&renamed));
        assert_eq!(
            (p[0].status, p[0].stored_name.as_deref()),
            (TrustStatus::Changed, Some("Bob"))
        );
        let yes = [(b.device_id, b.fingerprint.clone())];
        check_devices(&tp, std::slice::from_ref(&renamed), &me, &yes).unwrap();
        check_devices(&tp, &[renamed], &me, &[]).unwrap();
    }

    #[tokio::test]
    async fn a_known_device_cannot_slip_into_a_direct_chat() {
        let w = world();
        let tp = w.dir.join("trust.json");
        let a = entry(w.alice.0, w.alice.1, &w.alice.2, "Alice");
        let b = entry(w.bob.0, w.bob.1, &w.bob.2, "Bob");
        let c = entry(w.carol.0, w.carol.1, &w.carol.2, "Carol");
        let mut fe = edge(&w, vec![a.clone(), b.clone()]);
        fe.kind = ConversationKind::Direct;
        let me = me(&w.alice);
        let yes = [(w.bob.1, w.bob.2.fingerprint()), (w.carol.1, w.carol.2.fingerprint())];
        check_devices(&tp, &[b.clone(), c.clone()], &me, &yes).unwrap();
        send_sealed(&fe, &tp, &me, &[], fe.conv, &plain("ikimiz"))
            .await
            .unwrap();
        fe.posts.lock().unwrap().clear();
        // Carol's device is confirmed, and it still does not belong here; nor does she in Bob's
        // place, nor when the edge now calls the chat a group.
        for (kind, devs) in [
            (ConversationKind::Direct, vec![a.clone(), b.clone(), c.clone()]),
            (ConversationKind::Direct, vec![a.clone(), c.clone()]),
            (ConversationKind::Group, vec![a.clone(), b.clone(), c.clone()]),
        ] {
            fe.kind = kind;
            *fe.devices.lock().unwrap() = devs;
            let r = send_sealed(&fe, &tp, &me, &yes, fe.conv, &plain("x")).await;
            assert_eq!(r.unwrap_err().code(), "FOREIGN_DEVICE");
        }
        // First sight of a direct chat that already has three people.
        fe.kind = ConversationKind::Direct;
        let r = send_sealed(&fe, &tp, &me, &yes, Uuid::new_v4(), &plain("x")).await;
        assert!(r.is_err());
        fe.conv = Uuid::new_v4();
        let r = send_sealed(&fe, &tp, &me, &yes, fe.conv, &plain("x")).await;
        assert_eq!(r.unwrap_err().code(), "FOREIGN_DEVICE");
        assert!(fe.posts.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_new_group_member_is_shown_once_even_with_a_known_device() {
        let w = world();
        let tp = w.dir.join("trust.json");
        let a = entry(w.alice.0, w.alice.1, &w.alice.2, "Alice");
        let b = entry(w.bob.0, w.bob.1, &w.bob.2, "Bob");
        let c = entry(w.carol.0, w.carol.1, &w.carol.2, "Carol");
        let me = me(&w.alice);
        let yes = [(w.bob.1, w.bob.2.fingerprint()), (w.carol.1, w.carol.2.fingerprint())];
        check_devices(&tp, &[b.clone(), c.clone()], &me, &yes).unwrap();
        let mut fe = edge(&w, vec![a.clone(), b.clone()]);
        send_sealed(&fe, &tp, &me, &[], fe.conv, &plain("1")).await.unwrap();
        *fe.devices.lock().unwrap() = vec![a, b, c];
        for _ in 0..2 {
            let r = send_sealed(&fe, &tp, &me, &[], fe.conv, &plain("2")).await;
            let Err(ClientError::TrustRequired(p)) = r else {
                panic!("{r:?}")
            };
            assert_eq!(p.len(), 1);
            assert_eq!((p[0].entry.user_id, p[0].status), (w.carol.0, TrustStatus::Known));
            assert!(p[0].new_member);
        }
        send_sealed(&fe, &tp, &me, &yes[1..], fe.conv, &plain("2"))
            .await
            .unwrap();
        send_sealed(&fe, &tp, &me, &[], fe.conv, &plain("3")).await.unwrap();
        // Slipped into a group the user has just founded without her.
        let first = std::mem::replace(&mut fe.conv, Uuid::new_v4());
        let mut peers = Peers::load(&peers_path(&tp)).unwrap();
        assert!(peers.founded(fe.conv, w.alice.0, &[w.bob.0]));
        assert!(!peers.founded(first, w.alice.0, &[]), "a known group keeps its members");
        peers.save(&peers_path(&tp)).unwrap();
        let r = send_sealed(&fe, &tp, &me, &[], fe.conv, &plain("x")).await;
        assert!(matches!(r, Err(ClientError::TrustRequired(p)) if p[0].new_member));
        fe.conv = first;
        // Left and came back: shown again.
        let mut peers = Peers::load(&peers_path(&tp)).unwrap();
        let mut v = fe.conversation(fe.conv).await.unwrap();
        v.members.retain(|m| m.user_id != w.carol.0);
        assert!(peers.note(&v, w.alice.0));
        peers.save(&peers_path(&tp)).unwrap();
        let r = send_sealed(&fe, &tp, &me, &[], fe.conv, &plain("4")).await;
        assert!(matches!(r, Err(ClientError::TrustRequired(_))));
        assert_eq!(fe.posts.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn one_new_message_costs_one_page_and_one_ack() {
        let w = world();
        let fe = edge(&w, vec![]);
        let bob = me(&w.bob);
        let dir = w.dir.join("bob");
        let local = store(&dir);
        let tp = dir.join("trust.json");
        let n = 250;
        let mut all = letters(&w, fe.conv, 0, n + 1);
        let new = all.pop().unwrap();
        *fe.stored.lock().unwrap() = all;
        let r = sync_pending(&fe, &local, &tp, &bob).await.unwrap();
        assert_eq!(r.new_messages.len(), n);
        sync_conversation(&fe, &local, &tp, &bob, fe.conv).await.unwrap();
        *fe.pages.lock().unwrap() = 0;
        fe.acked.lock().unwrap().clear();
        fe.stored.lock().unwrap().push(new.clone());
        let r = sync_conversation(&fe, &local, &tp, &bob, fe.conv).await.unwrap();
        assert_eq!(r.new_messages, [new.message_id]);
        assert_eq!(*fe.pages.lock().unwrap(), 1);
        assert_eq!(*fe.acked.lock().unwrap(), [new.message_id]);
        // Without the local store the cursor means nothing: the whole history is pulled again.
        std::fs::remove_file(local.path()).unwrap();
        let r = sync_conversation(&fe, &local, &tp, &bob, fe.conv).await.unwrap();
        assert_eq!(r.new_messages.len(), n + 1);
    }

    /// The cursor stands behind messages that a damaged store has lost, and the edge does not
    /// send acknowledged messages again.
    #[tokio::test]
    async fn messages_lost_with_a_damaged_store_are_pulled_again() {
        use crate::keystore::{ITEM_LOCAL_STORE, KeyStore, mem::MemKeyStore};
        let w = world();
        let fe = edge(&w, vec![]);
        let bob = me(&w.bob);
        for (tag, damaged, recover) in [("ilk", 0, true), ("son", 2, false)] {
            let dir = w.dir.join(tag);
            let local = store(&dir);
            let tp = dir.join("trust.json");
            *fe.stored.lock().unwrap() = letters(&w, fe.conv, 0, 3);
            sync_conversation(&fe, &local, &tp, &bob, fe.conv).await.unwrap();
            let text = std::fs::read_to_string(local.path()).unwrap();
            let mut lines: Vec<&str> = text.lines().collect();
            assert_eq!(lines.len(), 3);
            lines[damaged] = "bozuk";
            std::fs::write(local.path(), lines.join("\n") + "\n").unwrap();
            if recover {
                let ks = MemKeyStore::default();
                ks.put(ITEM_LOCAL_STORE, &[3u8; 32]).unwrap();
                assert_eq!(LocalStore::recover(local.path(), &ks).unwrap().skipped, 1);
            } else {
                // The next message cuts the damaged line off; the cursor is held in memory then.
                fe.stored.lock().unwrap().extend(letters(&w, fe.conv, 3, 1));
                sync_conversation(&fe, &local, &tp, &bob, fe.conv).await.unwrap();
            }
            sync_conversation(&fe, &local, &tp, &bob, fe.conv).await.unwrap();
            let all = fe.stored.lock().unwrap().len();
            assert_eq!(local.load().unwrap().conversation(fe.conv).len(), all, "{tag}");
        }
    }

    #[tokio::test]
    async fn unreadable_messages_do_not_hide_the_ones_behind_them() {
        let w = world();
        let mut fe = edge(&w, vec![]);
        fe.limits.0 = 5;
        let bob = me(&w.bob);
        let mut all = letters(&w, fe.conv, 0, 8);
        for m in &mut all[..6] {
            m.sealed.signature = w.carol.2.sign(b"x");
        }
        // A newer protocol is neither a failure nor acknowledged.
        all[6].sealed.body.header.protocol = PROTOCOL_VERSION + 1;
        *fe.stored.lock().unwrap() = all.clone();
        let local = store(&w.dir.join("new"));
        let tp = w.dir.join("new/trust.json");
        let r = sync_pending(&fe, &local, &tp, &bob).await.unwrap();
        assert_eq!(r.new_messages, [all[7].message_id]);
        assert_eq!(r.failed.len(), 6);
        assert_eq!(r.skipped, [(all[6].message_id, "UNSUPPORTED_VERSION".to_owned())]);
        assert_eq!(*fe.acked.lock().unwrap(), [all[7].message_id]);
        assert!(!local.load().unwrap().failed.contains_key(&all[6].message_id));
        // An edge that ignores the cursor: the first five come again, and that ends the pass.
        fe.old = true;
        fe.acked.lock().unwrap().clear();
        let local = store(&w.dir.join("old"));
        let r = sync_pending(&fe, &local, &tp, &bob).await.unwrap();
        assert_eq!((r.new_messages.len(), r.failed.len()), (0, 5));
        assert!(fe.acked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_new_sender_becomes_known_only_with_the_same_key() {
        let w = world();
        let fe = edge(&w, vec![]);
        *fe.stored.lock().unwrap() = letters(&w, fe.conv, 0, 1);
        let local = store(&w.dir.join("bob"));
        let tp = w.dir.join("bob/trust.json");
        sync_pending(&fe, &local, &tp, &me(&w.bob)).await.unwrap();
        let m = local.load().unwrap().conversation(fe.conv)[0].clone();
        assert_eq!(m.sender_trust, SenderTrust::New);
        let trusted = |user, k: &DeviceKeys| {
            let mut t = TrustStore::default();
            t.confirm(&entry(user, w.alice.1, k, "Alice"));
            t
        };
        let same = trusted(w.alice.0, &w.alice.2);
        assert_eq!(current_trust(&same, &m), SenderTrust::Known);
        for other in [
            TrustStore::default(),
            trusted(w.alice.0, &w.carol.2),
            trusted(w.carol.0, &w.alice.2),
        ] {
            assert_eq!(current_trust(&other, &m), SenderTrust::New);
        }
        // Written by v0.1.1, or changed when it came: stays as it is.
        let old = StoredMessage {
            sender_fingerprint: None,
            ..m.clone()
        };
        assert_eq!(current_trust(&same, &old), SenderTrust::New);
        let changed = StoredMessage {
            sender_trust: SenderTrust::Changed,
            ..m
        };
        assert_eq!(current_trust(&same, &changed), SenderTrust::Changed);
    }
}
