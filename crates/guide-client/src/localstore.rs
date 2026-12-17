//! Encrypted local store for decrypted messages and local-only transfer metadata
//! (file names, peer names). Nothing here is ever sent to the edge.
//!
//! Format: append-only JSONL at `<profile>/local.enc`, mode 0600. Each line is
//! `base64url(nonce[12] || AES-256-GCM(key, nonce, JSON(record), aad="guide.local.v1"))`.
//! The 32-byte key lives only in the OS-protected KeyStore (item `local-store-key`).
//! One fsynced write per record; a torn last line (crash mid-write) is ignored on load.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use guide_crypto::zeroize::Zeroizing;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ClientError, Result};
use crate::keystore::{ITEM_LOCAL_STORE, KeyStore};

const AAD: &[u8] = b"guide.local.v1";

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

#[derive(Debug, Default, Clone)]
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
                if up_to > *e {
                    *e = up_to;
                }
            }
            LocalRecord::Failed { message_id, code } => {
                self.failed.insert(message_id, code);
            }
            LocalRecord::Read { conversation_id, up_to } => {
                let e = self.read.entry(conversation_id).or_default();
                if up_to > *e {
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

    /// Messages of one conversation, oldest first (edge receive time, then id).
    pub fn conversation(&self, id: Uuid) -> Vec<&StoredMessage> {
        let mut v: Vec<_> = self.messages.values().filter(|m| m.conversation_id == id).collect();
        v.sort_by(|a, b| a.received_at.cmp(&b.received_at).then(a.message_id.cmp(&b.message_id)));
        v
    }

    /// Incoming messages newer than the local read mark. Tracked locally because acking
    /// delivery on fetch may already zero the edge's `unread` counter.
    pub fn unread(&self, id: Uuid) -> u64 {
        let mark = self.read.get(&id).map(String::as_str).unwrap_or("");
        self.messages
            .values()
            .filter(|m| m.conversation_id == id && !m.outgoing && m.received_at.as_str() > mark)
            .count() as u64
    }

    pub fn known_ids(&self) -> HashSet<Uuid> {
        self.messages.keys().chain(self.failed.keys()).copied().collect()
    }
}

pub struct LocalStore {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    lock: Mutex<()>,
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
        Ok(Self::with_key(path, key))
    }

    pub fn with_key(path: PathBuf, key: Zeroizing<[u8; 32]>) -> Self {
        Self {
            path,
            key,
            lock: Mutex::new(()),
        }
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
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut o = OpenOptions::new();
        o.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&self.path)?;
        f.write_all(buf.as_bytes())?;
        f.sync_data()?;
        Ok(())
    }

    /// Load and fold every record. A damaged last line (torn write) is skipped; damage
    /// anywhere else is reported, never ignored.
    pub fn load(&self) -> Result<LocalState> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut st = LocalState::default();
        let f = match std::fs::File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(st),
            Err(e) => return Err(e.into()),
        };
        let lines: Vec<String> = std::io::BufReader::new(f).lines().collect::<std::io::Result<_>>()?;
        let last = lines.len().saturating_sub(1);
        for (i, l) in lines.iter().enumerate() {
            if l.trim().is_empty() {
                continue;
            }
            match self.open_line(l) {
                Ok(r) => st.apply(r),
                Err(_) if i == last => {}
                Err(e) => {
                    return Err(ClientError::Other(format!(
                        "yerel mesaj deposu bozuk (satır {}): {e}",
                        i + 1
                    )));
                }
            }
        }
        Ok(st)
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
                transfer_id: tid,
                direction: LocalDirection::Out,
                file_name: "maaş-bordrosu.pdf".into(),
                peer_name: Some("Ayşe".into()),
                peer_device_id: None,
                conversation_id: Some(conv),
                recorded_at: "2026-12-16T10:00:00Z".into(),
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
