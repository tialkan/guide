//! End-to-end messaging (ADR 0003) on top of `guide.message.v1`.
//!
//! Send: `GET devices` → TOFU over every listed device (all pending devices reported at
//! once, approvals bound to device id + fingerprint) → seal to exactly that set with its
//! `version` → POST. Re-seal rule on `409`:
//! - `conversation_version` / `recipients_mismatch`: nothing was stored. Re-read the
//!   devices, re-run TOFU, seal again with a **new** `messageId` (the contract answers
//!   "same messageId + different body → 409", so a new body never reuses an id), once.
//! - any other `409` (id collision): one more try with a new id and fresh devices.
//! - transport retries inside `ApiClient` resend the byte-identical sealed message (same
//!   id, same body → `200` with the same view), so a lost response never duplicates.
//!
//! Receive: `pending` (+ `messages(after)` per conversation) → sender key from
//! `/devices/{id}/keys/{version}`, fingerprint compared with the trust store (shown as
//! Known/New/Changed, never auto-approved) → `open_message` → durable local encrypted
//! store → `ack`. Failed verification is recorded locally and never acked.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;

use guide_contracts::*;
use guide_crypto::DeviceKeys;
use guide_crypto::message::{RecipientKey, open_message, seal_message};
use uuid::Uuid;

use crate::api::{ApiClient, DeviceKeysView};
use crate::error::{ClientError, PendingTrust, Result};
use crate::fsutil::now_rfc3339;
use crate::localstore::{LocalRecord, LocalState, LocalStore, SenderTrust, StoredMessage};
use crate::profile::{TrustStatus, TrustStore, TrustedDevice};

/// The edge calls messaging needs (implemented by [`ApiClient`]; faked in tests).
pub trait MessageApi: Send + Sync {
    fn devices(&self, conv: Uuid) -> impl Future<Output = Result<ConversationDevices>> + Send;
    fn post(&self, conv: Uuid, m: &SealedMessage) -> impl Future<Output = Result<MessageView>> + Send;
    fn pending(&self) -> impl Future<Output = Result<Vec<MessageView>>> + Send;
    fn page(&self, conv: Uuid, after: Option<String>) -> impl Future<Output = Result<MessagePage>> + Send;
    fn sender_keys(&self, device: Uuid, version: u32) -> impl Future<Output = Result<DeviceKeysView>> + Send;
    fn ack(&self, ids: Vec<Uuid>) -> impl Future<Output = Result<()>> + Send;
}

impl MessageApi for ApiClient {
    fn devices(&self, conv: Uuid) -> impl Future<Output = Result<ConversationDevices>> + Send {
        self.conversation_devices(conv)
    }
    fn post(&self, conv: Uuid, m: &SealedMessage) -> impl Future<Output = Result<MessageView>> + Send {
        self.post_message(conv, m)
    }
    fn pending(&self) -> impl Future<Output = Result<Vec<MessageView>>> + Send {
        self.pending_messages()
    }
    async fn page(&self, conv: Uuid, after: Option<String>) -> Result<MessagePage> {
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
    let mut store = TrustStore::load(trust_path)?;
    let mut pending = vec![];
    let mut changed = false;
    for e in devices {
        let computed = guide_crypto::key_fingerprint(&e.sign_public_key, &e.wrap_public_key)?;
        if computed != e.fingerprint {
            return Err(ClientError::Crypto(guide_crypto::CryptoError::Key));
        }
        if e.device_id == me.device_id {
            if e.fingerprint != me.keys.fingerprint() {
                return Err(ClientError::Crypto(guide_crypto::CryptoError::Key));
            }
            continue;
        }
        let status = store.status(e);
        if status == TrustStatus::Known {
            continue;
        }
        if approvals
            .iter()
            .any(|(d, fp)| *d == e.device_id && *fp == e.fingerprint)
        {
            store.devices.insert(
                e.device_id,
                TrustedDevice {
                    user_id: e.user_id,
                    key_version: e.key_version,
                    fingerprint: e.fingerprint.clone(),
                    confirmed_at: now_rfc3339(),
                },
            );
            changed = true;
        } else {
            let stored = store.devices.get(&e.device_id).map(|t| t.fingerprint.clone());
            pending.push(PendingTrust {
                entry: e.clone(),
                status,
                stored,
            });
        }
    }
    if changed {
        store.save(trust_path)?;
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
/// sealed message actually accepted.
pub async fn send_sealed<A: MessageApi>(
    api: &A,
    trust_path: &Path,
    me: &Me<'_>,
    approvals: &Approvals,
    conv: Uuid,
    plain: &MessagePlain,
) -> Result<(MessageView, SealedMessage)> {
    let mut attempts = 0;
    loop {
        // Version and keys come from the same snapshot.
        let devs = api.devices(conv).await?;
        if devs.conversation_id != conv {
            return Err(ClientError::State(
                "edge başka bir konuşmanın cihazlarını döndürdü".into(),
            ));
        }
        check_devices(trust_path, &devs.devices, me, approvals)?;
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
}

impl SyncReport {
    pub(crate) fn merge(&mut self, r: SyncReport) {
        self.new_messages.extend(r.new_messages);
        self.failed.extend(r.failed);
        for c in r.conversations {
            if !self.conversations.contains(&c) {
                self.conversations.push(c);
            }
        }
    }
}

fn sender_trust(trust: &TrustStore, my_device: Uuid, device: Uuid, fp: &str) -> SenderTrust {
    if device == my_device {
        return SenderTrust::Known;
    }
    match trust.devices.get(&device) {
        None => SenderTrust::New,
        Some(t) if t.fingerprint == fp => SenderTrust::Known,
        Some(_) => SenderTrust::Changed,
    }
}

/// Verify, open and durably store a batch of message views, then ack what is stored.
/// Already-known ids are acked again (idempotent) and only refresh delivery counts.
pub async fn ingest<A: MessageApi>(
    api: &A,
    local: &LocalStore,
    trust_path: &Path,
    keys: &DeviceKeys,
    my_device: Uuid,
    views: Vec<MessageView>,
) -> Result<SyncReport> {
    let st: LocalState = local.load()?;
    let trust = TrustStore::load(trust_path)?;
    let mut recs = vec![];
    let mut ack = vec![];
    let mut rep = SyncReport::default();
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
            ack.push(id);
            continue;
        }
        if st.failed.contains_key(&id) || rep.new_messages.contains(&id) {
            continue;
        }
        let h = &v.sealed.body.header;
        let consistent = h.message_id == id
            && h.conversation_id == v.conversation_id
            && h.sender_device_id == v.sender_device_id
            && h.sender_user_id == v.sender_user_id;
        let opened: std::result::Result<(MessagePlain, SenderTrust), String> = async {
            if !consistent {
                return Err("VIEW_MISMATCH".to_owned());
            }
            let k = (h.sender_device_id, h.sender_key_version);
            if let std::collections::btree_map::Entry::Vacant(e) = key_cache.entry(k) {
                let r = match api.sender_keys(k.0, k.1).await {
                    Ok(kv) => match guide_crypto::key_fingerprint(&kv.sign_public_key, &kv.wrap_public_key) {
                        Ok(fp) if kv.fingerprint.as_deref().is_none_or(|f| f == fp) => Ok((kv.sign_public_key, fp)),
                        _ => Err("SENDER_KEY_MISMATCH".to_owned()),
                    },
                    // Transient: leave unacked, retry on the next pass.
                    Err(e) => return Err(format!("RETRY:{}", e.code())),
                };
                e.insert(r);
            }
            let (sign, fp) = key_cache[&k].clone()?;
            let plain = open_message(&v.sealed, &sign, keys, my_device).map_err(|e| format!("VERIFY_FAILED:{e}"))?;
            Ok((plain, sender_trust(&trust, my_device, h.sender_device_id, &fp)))
        }
        .await;
        match opened {
            Ok((plain, st_trust)) => {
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
            Err(code) if code.starts_with("RETRY:") => {}
            Err(code) => {
                recs.push(LocalRecord::Failed {
                    message_id: id,
                    code: code.clone(),
                });
                rep.failed.push((id, code));
            }
        }
    }
    // Durable before ack: a crash here re-delivers, never loses.
    local.append(&recs)?;
    if !ack.is_empty() {
        api.ack(ack).await?;
    }
    Ok(rep)
}

/// Pull every page of one conversation (oldest first) and ingest it.
pub async fn sync_conversation<A: MessageApi>(
    api: &A,
    local: &LocalStore,
    trust_path: &Path,
    keys: &DeviceKeys,
    my_device: Uuid,
    conv: Uuid,
) -> Result<SyncReport> {
    let mut after = None;
    let mut all = SyncReport::default();
    for _ in 0..1000 {
        let page = api.page(conv, after.clone()).await?;
        let r = ingest(api, local, trust_path, keys, my_device, page.messages).await?;
        all.merge(r);
        match page.next_cursor {
            Some(c) if Some(&c) != after.as_ref() => after = Some(c),
            _ => break,
        }
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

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
        version: Mutex<u64>,
        devices: Mutex<Vec<DirectoryEntry>>,
        /// Applied after the first `devices` read: simulates a member change racing the send.
        race: Mutex<Option<(u64, Vec<DirectoryEntry>)>>,
        stored: Mutex<Vec<MessageView>>,
        posts: Mutex<Vec<Uuid>>,
        acked: Mutex<Vec<Uuid>>,
        keys: Vec<(Uuid, DeviceKeysView)>,
    }

    impl MessageApi for FakeEdge {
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
            let r = if m.body.header.conversation_version != *self.version.lock().unwrap() {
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
        fn pending(&self) -> impl Future<Output = Result<Vec<MessageView>>> + Send {
            let v = self.stored.lock().unwrap().clone();
            async move { Ok(v) }
        }
        fn page(&self, _c: Uuid, _a: Option<String>) -> impl Future<Output = Result<MessagePage>> + Send {
            let v = self.stored.lock().unwrap().clone();
            async move {
                Ok(MessagePage {
                    messages: v,
                    next_cursor: None,
                })
            }
        }
        fn sender_keys(&self, device: Uuid, _v: u32) -> impl Future<Output = Result<DeviceKeysView>> + Send {
            let k = self.keys.iter().find(|(d, _)| *d == device).map(|(_, k)| k.clone());
            async move { k.ok_or_else(|| ClientError::NotFound("key".into())) }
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
            version: Mutex::new(3),
            devices: Mutex::new(devices),
            race: Mutex::new(None),
            stored: Mutex::default(),
            posts: Mutex::default(),
            acked: Mutex::default(),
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

    #[tokio::test]
    async fn persistent_conflict_is_bounded() {
        let w = world();
        let a = entry(w.alice.0, w.alice.1, &w.alice.2, "Alice");
        let fe = edge(&w, vec![a.clone()]);
        let me = Me {
            user_id: w.alice.0,
            device_id: w.alice.1,
            key_version: 1,
            keys: &w.alice.2,
        };
        // Every devices read bumps the version → always stale.
        struct Always<'a>(&'a FakeEdge);
        impl MessageApi for Always<'_> {
            fn devices(&self, c: Uuid) -> impl Future<Output = Result<ConversationDevices>> + Send {
                let v = *self.0.version.lock().unwrap();
                *self.0.race.lock().unwrap() = Some((v + 1, self.0.devices.lock().unwrap().clone()));
                self.0.devices(c)
            }
            fn post(&self, c: Uuid, m: &SealedMessage) -> impl Future<Output = Result<MessageView>> + Send {
                self.0.post(c, m)
            }
            fn pending(&self) -> impl Future<Output = Result<Vec<MessageView>>> + Send {
                self.0.pending()
            }
            fn page(&self, c: Uuid, a: Option<String>) -> impl Future<Output = Result<MessagePage>> + Send {
                self.0.page(c, a)
            }
            fn sender_keys(&self, d: Uuid, v: u32) -> impl Future<Output = Result<DeviceKeysView>> + Send {
                self.0.sender_keys(d, v)
            }
            fn ack(&self, ids: Vec<Uuid>) -> impl Future<Output = Result<()>> + Send {
                self.0.ack(ids)
            }
        }
        let e = send_sealed(&Always(&fe), &w.dir.join("t.json"), &me, &[], fe.conv, &plain("x"))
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
        let pend = fe.pending().await.unwrap();
        let r = ingest(
            &fe,
            &local,
            &bob_dir.join("trust.json"),
            &w.bob.2,
            w.bob.1,
            pend.clone(),
        )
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
        // Second pass: duplicate is acked again (idempotent), forged one is not retried.
        fe.acked.lock().unwrap().clear();
        let r2 = ingest(&fe, &local, &bob_dir.join("trust.json"), &w.bob.2, w.bob.1, pend)
            .await
            .unwrap();
        assert!(r2.new_messages.is_empty() && r2.failed.is_empty());
        assert_eq!(fe.acked.lock().unwrap().len(), 1);
        assert_eq!(local.load().unwrap().unread(fe.conv), 1);
        // The sender's own copy opens on its own device and is marked outgoing.
        let al = LocalStore::with_key(w.dir.join("al.enc"), guide_crypto::zeroize::Zeroizing::new([2u8; 32]));
        let views = fe.page(fe.conv, None).await.unwrap().messages;
        sync_conversation(&fe, &al, &tp, &w.alice.2, w.alice.1, fe.conv)
            .await
            .unwrap();
        let st = al.load().unwrap();
        assert!(st.messages[&views[0].message_id].outgoing);
        assert_eq!(st.unread(fe.conv), 0);
    }
}
