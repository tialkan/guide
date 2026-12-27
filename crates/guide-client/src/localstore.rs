//! Encrypted local store for decrypted messages and local-only transfer metadata
//! (file names, peer names). Nothing here is ever sent to the edge.
//!
//! Format: append-only JSONL at `<profile>/local.enc`, mode 0600. Each line is
//! `base64url(nonce[12] || AES-256-GCM(key, nonce, JSON(record), aad="guide.local.v1"))`.
//! The 32-byte key lives only in the OS-protected KeyStore (item `local-store-key`).
//! One fsynced write per batch; a torn last line (crash mid-write) is ignored on load and cut off
//! before the next append.
//!
//! State changes (read marks, delivery counts, conversation views) add lines, so opening the store
//! rewrites it once enough lines are superseded: the folded state is sealed again under fresh
//! random nonces, read back, compared and moved over the old file. No message is ever dropped.
//! Appends and the rewrite exclude each other through `local.enc.lock`.

use std::collections::{BTreeMap, HashMap};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use guide_crypto::zeroize::Zeroizing;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ClientError, Result};
use crate::fsutil::{open_private_rw, parse_rfc3339, write_atomic};
use crate::keystore::{ITEM_LOCAL_STORE, KeyStore};

const AAD: &[u8] = b"guide.local.v1";

/// Whether timestamp `a` is after `b`. The edge omits zero milliseconds, so the text order of
/// `…05Z` and `…05.500Z` is wrong.
pub(crate) fn later(a: &str, b: &str) -> bool {
    match (parse_rfc3339(a), parse_rfc3339(b)) {
        (Some(a), Some(b)) => a > b,
        _ => a > b,
    }
}

/// How the sender's signing key compared with the local trust store when the message was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SenderTrust {
    /// Own device or a fingerprint the user confirmed earlier.
    Known,
    /// First time this device is seen; signature valid, fingerprint not yet confirmed.
    New,
    /// The device's fingerprint differs from the confirmed one.
    Changed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredMessage {
    pub message_id: Uuid,
    pub conversation_id: Uuid,
    pub sender_user_id: Uuid,
    pub sender_device_id: Uuid,
    pub sent_at: String,
    pub received_at: String,
    pub text: String,
    pub reply_to: Option<Uuid>,
    #[serde(default)]
    pub transfer_ids: Vec<Uuid>,
    pub outgoing: bool,
    pub sender_trust: SenderTrust,
    pub delivered_devices: u64,
    pub recipient_devices: u64,
    /// Outgoing only: other members that read it, of `recipient_users` (members at send time).
    #[serde(default)]
    pub read_users: u64,
    #[serde(default)]
    pub recipient_users: u64,
    /// Fingerprint of the key that signed the message (absent in records up to v0.1.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_fingerprint: Option<String>,
}

/// What an outgoing bubble shows: one tick, two ticks, two coloured ticks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutgoingStatus {
    Sent,
    Delivered,
    Read,
}

impl StoredMessage {
    /// Read by every other member that was in the conversation when it was sent.
    pub fn read_by_all(&self) -> bool {
        self.recipient_users > 0 && self.read_users >= self.recipient_users
    }

    pub fn status(&self) -> OutgoingStatus {
        if self.read_by_all() {
            OutgoingStatus::Read
        } else if self.recipient_devices > 0 && self.delivered_devices >= self.recipient_devices {
            OutgoingStatus::Delivered
        } else {
            OutgoingStatus::Sent
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LocalDirection {
    Out,
    In,
}

/// Local-only metadata of a transfer (the edge never learns the file name).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferMeta {
    pub transfer_id: Uuid,
    pub direction: LocalDirection,
    pub file_name: String,
    pub peer_name: Option<String>,
    pub peer_device_id: Option<Uuid>,
    pub conversation_id: Option<Uuid>,
    pub recorded_at: String,
    // The fields below are absent in records up to v0.1.1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    /// Outgoing: what the recipient's receipt has to name, and the key it has to be signed with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_sign_key: Option<String>,
    /// Outgoing: the receipt as checked on this device. `None`: not checked (yet).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<ReceiptCheck>,
    /// Incoming: where the file was saved, and its SHA-256.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_hash: Option<String>,
}

/// Result of checking the recipient's signed delivery receipt on the sending device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReceiptCheck {
    Verified,
    /// The edge says delivered, but its receipt is not one of the recipient's device.
    Invalid,
}

impl TransferMeta {
    pub fn new(transfer_id: Uuid, direction: LocalDirection, file_name: String, recorded_at: String) -> Self {
        Self {
            transfer_id,
            direction,
            file_name,
            peer_name: None,
            peer_device_id: None,
            conversation_id: None,
            recorded_at,
            size_bytes: None,
            envelope_hash: None,
            recipient_sign_key: None,
            receipt: None,
            saved_path: None,
            file_hash: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum LocalRecord {
    Message(StoredMessage),
    Delivery {
        message_id: Uuid,
        delivered: u64,
        total: u64,
    },
    /// Verification failed; never acked, never retried automatically.
    Failed {
        message_id: Uuid,
        code: String,
    },
    /// Delivery and read state from `GET /conversations/{id}/receipts` (own messages).
    Receipt {
        message_id: Uuid,
        delivered: u64,
        total: u64,
        read_users: u64,
        recipient_users: u64,
    },
    /// A read report up to this edge time was accepted by the edge (not sent again).
    ReadReported {
        conversation_id: Uuid,
        up_to: String,
    },
    /// Everything received up to this edge time in the conversation has been read.
    Read {
        conversation_id: Uuid,
        up_to: String,
    },
    Transfer(TransferMeta),
    /// Last seen conversation view (title, members) for offline display.
    Conversation(guide_contracts::ConversationView),
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct LocalState {
    pub messages: BTreeMap<Uuid, StoredMessage>,
    pub failed: HashMap<Uuid, String>,
    pub read: HashMap<Uuid, String>,
    pub reported: HashMap<Uuid, String>,
    pub transfers: HashMap<Uuid, TransferMeta>,
    pub conversations: HashMap<Uuid, guide_contracts::ConversationView>,
}

impl LocalState {
    fn apply(&mut self, r: LocalRecord) {
        match r {
            LocalRecord::Message(m) => {
                self.messages.entry(m.message_id).or_insert(m);
            }
            LocalRecord::Delivery {
                message_id,
                delivered,
                total,
            } => {
                if let Some(m) = self.messages.get_mut(&message_id) {
                    m.delivered_devices = m.delivered_devices.max(delivered);
                    m.recipient_devices = total;
                }
            }
            LocalRecord::Receipt {
                message_id,
                delivered,
                total,
                read_users,
                recipient_users,
            } => {
                if let Some(m) = self.messages.get_mut(&message_id) {
                    m.delivered_devices = m.delivered_devices.max(delivered);
                    m.recipient_devices = total;
                    // Not max(): the count drops to 0 when read state is hidden (policy/preference).
                    m.read_users = read_users;
                    m.recipient_users = recipient_users;
                }
            }
            LocalRecord::ReadReported { conversation_id, up_to } => {
                let e = self.reported.entry(conversation_id).or_default();
                if later(&up_to, e) {
                    *e = up_to;
                }
            }
            LocalRecord::Failed { message_id, code } => {
                self.failed.insert(message_id, code);
            }
            LocalRecord::Read { conversation_id, up_to } => {
                let e = self.read.entry(conversation_id).or_default();
                if later(&up_to, e) {
                    *e = up_to;
                }
            }
            LocalRecord::Transfer(t) => {
                self.transfers.insert(t.transfer_id, t);
            }
            LocalRecord::Conversation(c) => {
                self.conversations.insert(c.conversation_id, c);
            }
        }
    }

    /// The fewest records that fold to this state.
    fn records(&self) -> Vec<LocalRecord> {
        // Exhaustive, so that a new field cannot be left out of the rewrite.
        let Self {
            messages,
            failed,
            read,
            reported,
            transfers,
            conversations,
        } = self;
        let mut v: Vec<LocalRecord> = messages.values().cloned().map(LocalRecord::Message).collect();
        v.extend(failed.iter().map(|(id, code)| LocalRecord::Failed {
            message_id: *id,
            code: code.clone(),
        }));
        v.extend(read.iter().map(|(id, up_to)| LocalRecord::Read {
            conversation_id: *id,
            up_to: up_to.clone(),
        }));
        v.extend(reported.iter().map(|(id, up_to)| LocalRecord::ReadReported {
            conversation_id: *id,
            up_to: up_to.clone(),
        }));
        v.extend(transfers.values().cloned().map(LocalRecord::Transfer));
        v.extend(conversations.values().cloned().map(LocalRecord::Conversation));
        v
    }

    /// Messages of one conversation, oldest first (edge receive time, then id).
    pub fn conversation(&self, id: Uuid) -> Vec<&StoredMessage> {
        let mut v: Vec<_> = self.messages.values().filter(|m| m.conversation_id == id).collect();
        v.sort_by_cached_key(|m| (parse_rfc3339(&m.received_at), m.message_id));
        v
    }

    /// Incoming messages newer than the local read mark. Tracked locally because acking
    /// delivery on fetch may already zero the edge's `unread` counter.
    pub fn unread(&self, id: Uuid) -> u64 {
        let mark = self.read.get(&id).map(String::as_str).unwrap_or("");
        self.messages
            .values()
            .filter(|m| m.conversation_id == id && !m.outgoing && later(&m.received_at, mark))
            .count() as u64
    }
}

pub struct LocalStore {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
}

/// Two `Guide`s in one process may share a store (a session being replaced), and not every
/// platform has file locks, so access within the process is serialized for all stores.
static IO: Mutex<()> = Mutex::new(());

/// Superseded lines worth a rewrite: at least this many and a quarter of the file.
const COMPACT_MIN_LINES: usize = 64;

struct Folded {
    state: LocalState,
    lines: usize,
    /// The last line is complete but unreadable: `load` tolerates it, a rewrite would erase it.
    bad_last_line: bool,
}

impl std::fmt::Debug for LocalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

fn b64(b: &[u8]) -> String {
    guide_crypto::b64(b)
}

/// Length up to and including the last newline: anything after it is a torn write.
fn complete_len(f: &mut std::fs::File, len: u64) -> std::io::Result<u64> {
    let mut end = len;
    let mut buf = [0u8; 8192];
    while end > 0 {
        let n = end.min(buf.len() as u64) as usize;
        f.seek(SeekFrom::Start(end - n as u64))?;
        f.read_exact(&mut buf[..n])?;
        if let Some(i) = buf[..n].iter().rposition(|b| *b == b'\n') {
            return Ok(end - n as u64 + i as u64 + 1);
        }
        end -= n as u64;
    }
    Ok(0)
}

impl LocalStore {
    /// Open with the key from the KeyStore, creating a random key on first use.
    pub fn open(path: PathBuf, store: &dyn KeyStore) -> Result<Self> {
        let key = match store.get(ITEM_LOCAL_STORE)? {
            Some(k) if k.len() == 32 => {
                let mut a = Zeroizing::new([0u8; 32]);
                a.copy_from_slice(&k);
                a
            }
            Some(_) => return Err(ClientError::KeyStore("yerel depo anahtarı bozuk".into())),
            None => {
                if path.exists() {
                    // Never silently replace the key of existing data.
                    return Err(ClientError::KeyStore(
                        "yerel mesaj deposunun anahtarı anahtar deposunda yok".into(),
                    ));
                }
                let mut a = Zeroizing::new([0u8; 32]);
                getrandom::fill(&mut a[..]).map_err(|e| ClientError::Other(e.to_string()))?;
                store.put(ITEM_LOCAL_STORE, &a[..])?;
                a
            }
        };
        let store = Self::with_key(path, key);
        // Best effort: on any failure the old file stays as it is, and `load` reports damage.
        let _ = store.compact();
        Ok(store)
    }

    pub fn with_key(path: PathBuf, key: Zeroizing<[u8; 32]>) -> Self {
        Self { path, key }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn seal(&self, rec: &LocalRecord) -> Result<String> {
        let plain = Zeroizing::new(serde_json::to_vec(rec).map_err(|e| ClientError::Other(e.to_string()))?);
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|e| ClientError::Other(e.to_string()))?;
        let aead = Aes256Gcm::new_from_slice(&self.key[..]).map_err(|_| ClientError::Other("anahtar".into()))?;
        let n: Nonce<_> = nonce.into();
        let ct = aead
            .encrypt(&n, Payload { msg: &plain, aad: AAD })
            .map_err(|_| ClientError::Other("şifreleme".into()))?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        Ok(b64(&out))
    }

    fn open_line(&self, line: &str) -> Result<LocalRecord> {
        let raw = guide_crypto::unb64(line.trim())?;
        if raw.len() < 12 + 16 {
            return Err(ClientError::Crypto(guide_crypto::CryptoError::Length));
        }
        let aead = Aes256Gcm::new_from_slice(&self.key[..]).map_err(|_| ClientError::Other("anahtar".into()))?;
        let nonce: [u8; 12] = raw[..12].try_into().expect("12");
        let n: Nonce<_> = nonce.into();
        let plain = Zeroizing::new(
            aead.decrypt(
                &n,
                Payload {
                    msg: &raw[12..],
                    aad: AAD,
                },
            )
            .map_err(|_| ClientError::Crypto(guide_crypto::CryptoError::Decrypt))?,
        );
        serde_json::from_slice(&plain).map_err(|e| ClientError::Decode(e.to_string()))
    }

    /// Append records durably (one write + fsync for the batch).
    pub fn append(&self, recs: &[LocalRecord]) -> Result<()> {
        if recs.is_empty() {
            return Ok(());
        }
        let mut buf = String::new();
        for r in recs {
            buf.push_str(&self.seal(r)?);
            buf.push('\n');
        }
        let _io = IO.lock().unwrap_or_else(|p| p.into_inner());
        let _file = self.lock_file()?;
        let mut o = OpenOptions::new();
        o.read(true).append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&self.path)?;
        let len = f.metadata()?.len();
        let keep = complete_len(&mut f, len)?;
        if keep < len {
            f.set_len(keep)?;
        }
        if let Err(e) = f.write_all(buf.as_bytes()).and_then(|()| f.sync_data()) {
            let _ = f.set_len(keep);
            return Err(e.into());
        }
        Ok(())
    }

    /// Exclude other processes. `None` where the platform has no file locks. A separate file,
    /// because a rewrite replaces the store itself.
    fn lock_file(&self) -> Result<Option<std::fs::File>> {
        let mut name = self.path.clone().into_os_string();
        name.push(".lock");
        let f = open_private_rw(Path::new(&name))?;
        match f.lock() {
            Ok(()) => Ok(Some(f)),
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Load and fold every record. A damaged last line (torn write) is skipped; damage
    /// anywhere else is reported, never ignored.
    pub fn load(&self) -> Result<LocalState> {
        let _io = IO.lock().unwrap_or_else(|p| p.into_inner());
        match std::fs::read_to_string(&self.path) {
            Ok(text) => Ok(self.fold(&text)?.state),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(LocalState::default()),
            Err(e) => Err(e.into()),
        }
    }

    fn fold(&self, text: &str) -> Result<Folded> {
        let mut out = Folded {
            state: LocalState::default(),
            lines: text.lines().count(),
            bad_last_line: false,
        };
        for (i, l) in text.lines().enumerate() {
            if l.trim().is_empty() {
                continue;
            }
            match self.open_line(l) {
                Ok(r) => out.state.apply(r),
                Err(_) if i + 1 == out.lines => out.bad_last_line = text.ends_with('\n'),
                Err(e) => {
                    return Err(ClientError::Other(format!(
                        "yerel mesaj deposu bozuk (satır {}): {e}",
                        i + 1
                    )));
                }
            }
        }
        Ok(out)
    }

    /// Rewrite the store without superseded lines when there are enough of them. Returns whether
    /// it did. The old file is replaced by one atomic rename, after the new content has been
    /// decrypted again and folds to the same state.
    fn compact(&self) -> Result<bool> {
        let _io = IO.lock().unwrap_or_else(|p| p.into_inner());
        let file = self.lock_file()?;
        // An Android app is one process, so `IO` is enough there; elsewhere another process may
        // be appending to the file this would replace.
        if file.is_none() && !cfg!(target_os = "android") {
            return Ok(false);
        }
        self.remove_interrupted_rewrites();
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let old = self.fold(&text)?;
        let records = old.state.records();
        let superseded = old.lines.saturating_sub(records.len());
        if old.bad_last_line || superseded < COMPACT_MIN_LINES || superseded * 4 < old.lines {
            return Ok(false);
        }
        let mut new = String::with_capacity(text.len());
        for r in &records {
            new.push_str(&self.seal(r)?);
            new.push('\n');
        }
        if self.fold(&new)?.state != old.state {
            return Err(ClientError::Other("yerel mesaj deposu sıkıştırılamadı".into()));
        }
        write_atomic(&self.path, new.as_bytes())?;
        Ok(true)
    }

    /// Temporary files of a rewrite that a crash cut short (`fsutil::write_atomic` names).
    fn remove_interrupted_rewrites(&self) {
        let (Some(dir), Some(name)) = (self.path.parent(), self.path.file_name().and_then(|n| n.to_str())) else {
            return;
        };
        let prefix = format!(".{name}.");
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            if e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(&prefix) && n.ends_with(".tmp"))
            {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::mem::MemKeyStore;

    fn msg(conv: Uuid, text: &str, at: &str, outgoing: bool) -> StoredMessage {
        StoredMessage {
            message_id: Uuid::new_v4(),
            conversation_id: conv,
            sender_user_id: Uuid::new_v4(),
            sender_device_id: Uuid::new_v4(),
            sent_at: at.into(),
            received_at: at.into(),
            text: text.into(),
            reply_to: None,
            transfer_ids: vec![],
            outgoing,
            sender_trust: SenderTrust::Known,
            delivered_devices: 0,
            recipient_devices: 3,
            read_users: 0,
            recipient_users: 0,
            sender_fingerprint: None,
        }
    }

    #[test]
    fn receipts_drive_the_three_bubble_states_and_old_records_still_load() {
        let conv = Uuid::new_v4();
        let mut m = msg(conv, "x", "2026-12-16T10:00:00Z", true);
        let mut st = LocalState::default();
        st.apply(LocalRecord::Message(m.clone()));
        assert_eq!(st.messages[&m.message_id].status(), OutgoingStatus::Sent);
        let receipt = |read_users| LocalRecord::Receipt {
            message_id: m.message_id,
            delivered: 3,
            total: 3,
            read_users,
            recipient_users: 2,
        };
        st.apply(receipt(1));
        let s = &st.messages[&m.message_id];
        assert_eq!((s.status(), s.read_users), (OutgoingStatus::Delivered, 1));
        st.apply(receipt(2));
        assert_eq!(st.messages[&m.message_id].status(), OutgoingStatus::Read);
        // Hidden again (policy or preference off): back to delivered.
        st.apply(receipt(0));
        assert_eq!(st.messages[&m.message_id].status(), OutgoingStatus::Delivered);
        st.apply(LocalRecord::ReadReported {
            conversation_id: conv,
            up_to: "2026-12-16T10:00:00Z".into(),
        });
        assert_eq!(st.reported[&conv], "2026-12-16T10:00:00Z");
        // A record written before read receipts existed has no read fields.
        m.read_users = 9;
        let mut old = serde_json::to_value(&m).unwrap();
        old.as_object_mut().unwrap().remove("readUsers");
        old.as_object_mut().unwrap().remove("recipientUsers");
        let back: StoredMessage = serde_json::from_value(old).unwrap();
        assert_eq!((back.read_users, back.recipient_users), (0, 0));
    }

    #[test]
    fn append_after_a_torn_write_keeps_the_store_readable() {
        let dir = std::env::temp_dir().join(format!("guide-torn-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("local.enc");
        let s = LocalStore::open(path.clone(), &MemKeyStore::default()).unwrap();
        let conv = Uuid::new_v4();
        let m: Vec<_> = (0..3)
            .map(|i| msg(conv, &format!("{i}"), &format!("2026-12-16T10:00:0{i}Z"), false))
            .collect();
        s.append(&[LocalRecord::Message(m[0].clone())]).unwrap();
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"yarim-kalan-satir").unwrap();
        for m in &m[1..] {
            s.append(&[LocalRecord::Message(m.clone())]).unwrap();
        }
        let st = s.load().unwrap();
        let texts: Vec<_> = st.conversation(conv).iter().map(|m| m.text.clone()).collect();
        assert_eq!(texts, ["0", "1", "2"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A store whose file has many superseded lines, and the state it folds to.
    fn grown(dir: &Path, ks: &MemKeyStore) -> (PathBuf, LocalState) {
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join("local.enc");
        let s = LocalStore::open(path.clone(), ks).unwrap();
        let conv = Uuid::new_v4();
        let m: Vec<_> = (0..5)
            .map(|i| msg(conv, &format!("{i}"), &format!("2026-12-16T10:00:0{i}Z"), i % 2 == 0))
            .collect();
        s.append(&m.iter().cloned().map(LocalRecord::Message).collect::<Vec<_>>())
            .unwrap();
        s.append(&[LocalRecord::Failed {
            message_id: Uuid::new_v4(),
            code: "VERIFY_FAILED".into(),
        }])
        .unwrap();
        let mut recs = vec![];
        for i in 0..60 {
            let at = format!("2026-12-16T10:01:{i:02}Z");
            recs.push(LocalRecord::Read {
                conversation_id: conv,
                up_to: at.clone(),
            });
            recs.push(LocalRecord::ReadReported {
                conversation_id: conv,
                up_to: at.clone(),
            });
            recs.push(LocalRecord::Receipt {
                message_id: m[0].message_id,
                // The highest count is not in the last record.
                delivered: 3 - u64::from(i == 59),
                total: 3,
                read_users: i % 3,
                recipient_users: 2,
            });
            recs.push(LocalRecord::Transfer(TransferMeta::new(
                conv,
                LocalDirection::In,
                format!("{i}.txt"),
                at,
            )));
        }
        s.append(&recs).unwrap();
        let st = s.load().unwrap();
        (path, st)
    }

    fn lines(path: &Path) -> Vec<String> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn opening_a_grown_store_shrinks_it_without_losing_anything() {
        let dir = std::env::temp_dir().join(format!("guide-compact-{}", Uuid::new_v4()));
        let ks = MemKeyStore::default();
        let (path, before) = grown(&dir, &ks);
        let old = lines(&path);
        // Left by a rewrite that was cut short.
        let stale = dir.join(".local.enc.yarim.tmp");
        std::fs::write(&stale, b"yarim").unwrap();

        let s = LocalStore::open(path.clone(), &ks).unwrap();
        assert_eq!(s.load().unwrap(), before);
        let new = lines(&path);
        assert_eq!(new.len(), before.records().len());
        assert!(new.len() < old.len());
        assert!(!stale.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // Every sealed line, old and new, has its own nonce.
        let nonces: std::collections::HashSet<_> = old
            .iter()
            .chain(&new)
            .map(|l| guide_crypto::unb64(l).unwrap()[..12].to_vec())
            .collect();
        assert_eq!(nonces.len(), old.len() + new.len());

        // Nothing left to gain: the next open keeps the file as it is.
        LocalStore::open(path.clone(), &ks).unwrap();
        assert_eq!(lines(&path), new);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_store_opened_before_the_rewrite_still_appends_to_the_new_file() {
        let dir = std::env::temp_dir().join(format!("guide-compact-two-{}", Uuid::new_v4()));
        let ks = MemKeyStore::default();
        let (path, before) = grown(&dir, &ks);
        let key = Zeroizing::new(ks.get(ITEM_LOCAL_STORE).unwrap().unwrap()[..].try_into().unwrap());
        let earlier = LocalStore::with_key(path.clone(), key);
        let threads: Vec<_> = (0..4)
            .map(|t| {
                let key = earlier.key.clone();
                let path = path.clone();
                std::thread::spawn(move || {
                    let s = LocalStore::with_key(path, key);
                    for i in 0..20 {
                        let m = msg(Uuid::nil(), &format!("{t}-{i}"), "2026-12-16T11:00:00Z", false);
                        s.append(&[LocalRecord::Message(m)]).unwrap();
                    }
                })
            })
            .collect();
        LocalStore::open(path.clone(), &ks).unwrap();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(earlier.load().unwrap().messages.len(), before.messages.len() + 80);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn damage_is_never_rewritten_away() {
        let dir = std::env::temp_dir().join(format!("guide-compact-bad-{}", Uuid::new_v4()));
        let ks = MemKeyStore::default();
        let (path, before) = grown(&dir, &ks);
        let good = std::fs::read_to_string(&path).unwrap();
        // Torn tail: a write that never finished. It goes, everything before it stays.
        std::fs::write(&path, format!("{good}yarim")).unwrap();
        let s = LocalStore::open(path.clone(), &ks).unwrap();
        assert_eq!(s.load().unwrap(), before);
        assert!(lines(&path).len() < good.lines().count());
        // A complete but unreadable last line, damage in the middle, or another key: untouched.
        for bad in [format!("{good}AAAA\n"), format!("AAAA\n{good}")] {
            std::fs::write(&path, &bad).unwrap();
            LocalStore::open(path.clone(), &ks).unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), bad);
        }
        std::fs::write(&path, &good).unwrap();
        let other = MemKeyStore::default();
        other.put(ITEM_LOCAL_STORE, &[9u8; 32]).unwrap();
        let s = LocalStore::open(path.clone(), &other).unwrap();
        assert!(s.load().is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), good);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn times_without_a_fraction_order_before_times_with_one() {
        let conv = Uuid::new_v4();
        let mut st = LocalState::default();
        for (text, at) in [("b", "2026-12-16T10:00:05.500Z"), ("a", "2026-12-16T10:00:05Z")] {
            st.apply(LocalRecord::Message(msg(conv, text, at, false)));
        }
        let texts: Vec<_> = st.conversation(conv).iter().map(|m| m.text.clone()).collect();
        assert_eq!(texts, ["a", "b"]);
        st.apply(LocalRecord::Read {
            conversation_id: conv,
            up_to: "2026-12-16T10:00:05Z".into(),
        });
        assert_eq!(st.unread(conv), 1);
    }

    #[test]
    fn store_is_encrypted_at_rest_and_roundtrips() {
        let dir = std::env::temp_dir().join(format!("guide-local-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ks = MemKeyStore::default();
        let s = LocalStore::open(dir.join("local.enc"), &ks).unwrap();
        let conv = Uuid::new_v4();
        let m1 = msg(conv, "Gizli toplantı notu: bütçe 42", "2026-12-16T10:00:00Z", false);
        let m2 = msg(conv, "yanıt", "2026-12-16T10:01:00Z", true);
        let tid = Uuid::new_v4();
        s.append(&[
            LocalRecord::Message(m1.clone()),
            LocalRecord::Message(m2.clone()),
            LocalRecord::Delivery {
                message_id: m2.message_id,
                delivered: 2,
                total: 3,
            },
            LocalRecord::Transfer(TransferMeta {
                peer_name: Some("Ayşe".into()),
                conversation_id: Some(conv),
                ..TransferMeta::new(
                    tid,
                    LocalDirection::Out,
                    "maaş-bordrosu.pdf".into(),
                    "2026-12-16T10:00:00Z".into(),
                )
            }),
        ])
        .unwrap();
        // Ciphertext only on disk: no plaintext text, file name or JSON keys.
        let raw = std::fs::read_to_string(dir.join("local.enc")).unwrap();
        for needle in ["Gizli", "bütçe", "maaş", "Ayşe", "messageId", "text"] {
            assert!(!raw.contains(needle), "{needle} leaked");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(dir.join("local.enc")).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        // Re-open with the same KeyStore key: same state.
        let s2 = LocalStore::open(dir.join("local.enc"), &ks).unwrap();
        let st = s2.load().unwrap();
        assert_eq!(
            st.conversation(conv)
                .iter()
                .map(|m| m.text.as_str())
                .collect::<Vec<_>>(),
            ["Gizli toplantı notu: bütçe 42", "yanıt"]
        );
        assert_eq!(st.messages[&m2.message_id].delivered_devices, 2);
        assert_eq!(st.transfers[&tid].file_name, "maaş-bordrosu.pdf");
        assert_eq!(st.unread(conv), 1);
        s2.append(&[LocalRecord::Read {
            conversation_id: conv,
            up_to: "2026-12-16T10:01:00Z".into(),
        }])
        .unwrap();
        assert_eq!(s2.load().unwrap().unread(conv), 0);

        // Wrong key cannot read it; a missing key with existing data is an error, not a new key.
        let other = LocalStore::with_key(dir.join("local.enc"), Zeroizing::new([9u8; 32]));
        assert!(other.load().is_err());
        assert!(LocalStore::open(dir.join("local.enc"), &MemKeyStore::default()).is_err());

        // Torn last line (crash mid-append) is skipped; earlier damage is not.
        let mut f = OpenOptions::new().append(true).open(dir.join("local.enc")).unwrap();
        f.write_all(b"AAAA").unwrap();
        assert_eq!(s2.load().unwrap().messages.len(), 2);
        let mut damaged = raw.clone();
        damaged.replace_range(5..6, if &raw[5..6] == "A" { "B" } else { "A" });
        std::fs::write(dir.join("local.enc"), damaged + "\n" + &raw).unwrap();
        assert!(s2.load().is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
