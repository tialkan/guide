//! Encrypted local store for decrypted messages and local-only transfer metadata
//! (file names, peer names). Nothing here is ever sent to the edge.
//!
//! Format: append-only JSONL at `<profile>/local.enc`, mode 0600. Each line is
//! `base64url(nonce[12] || AES-256-GCM(key, nonce, JSON(record), aad="guide.local.v1"))`.
//! The 32-byte key lives only in the OS-protected KeyStore (item `local-store-key`).
//! One fsynced write per batch; a torn last line (crash mid-write) is ignored on load and cut off
//! before the next append. A complete last line that cannot be decrypted is cut off then as well,
//! after a copy of the whole file was put aside. Damage anywhere else stops the store until
//! [`LocalStore::recover`] is called: it is never repaired silently, because it may be tampering.
//!
//! The folded state stays in memory while the store is open, in plain text, so that a new message
//! does not decrypt the whole history again. It is valid as long as the file keeps its identity,
//! length and modification time.
//!
//! State changes (read marks, delivery counts, conversation views) add lines, so opening the store
//! rewrites it once enough lines are superseded: the folded state is sealed again under fresh
//! random nonces, read back, compared and moved over the old file. No message is ever dropped.
//! Appends and the rewrite exclude each other through `local.enc.lock`.

use std::collections::{BTreeMap, HashMap};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use guide_crypto::zeroize::Zeroizing;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ClientError, Result};
use crate::fsutil::{create_private, fsync_dir, open_private_rw, parse_rfc3339, write_atomic};
use crate::keystore::{ITEM_LOCAL_STORE, KeyStore};
use crate::publish::identity_of;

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
    cache: Mutex<Option<Cache>>,
    /// Lines decrypted so far.
    #[cfg(test)]
    opened: std::sync::atomic::AtomicUsize,
}

/// The folded file as it was when it looked like `stamp`.
struct Cache {
    stamp: Stamp,
    state: Arc<LocalState>,
}

/// Changes whenever another process appends to the file or replaces it.
#[derive(Debug, Clone, PartialEq)]
struct Stamp {
    identity: Option<(u64, u64)>,
    len: u64,
    modified: Option<SystemTime>,
}

fn stamp(f: &std::fs::File) -> std::io::Result<Stamp> {
    let m = f.metadata()?;
    Ok(Stamp {
        identity: identity_of(f),
        len: m.len(),
        modified: m.modified().ok(),
    })
}

/// What [`LocalStore::recover`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovery {
    /// Records that are in the store now.
    pub kept: usize,
    /// Records that could not be read.
    pub skipped: usize,
    /// Where the damaged file was put. `None`: nothing was damaged and nothing changed.
    pub saved_as: Option<PathBuf>,
}

/// Two `Guide`s in one process may share a store (a session being replaced), and not every
/// platform has file locks, so access within the process is serialized for all stores. Holds the
/// hashes of the keys erased by this process: a store opened before that must not write again.
static IO: Mutex<Vec<String>> = Mutex::new(Vec::new());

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

fn lines(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    data.strip_suffix(b"\n").unwrap_or(data).split(|b| *b == b'\n')
}

/// Copies of damaged stores next to `path` (`local.enc.bozuk-<time>`).
pub(crate) fn set_aside_copies(path: &Path) -> Vec<PathBuf> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return vec![];
    };
    let prefix = format!("{name}.bozuk-");
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with(&prefix)))
        .map(|e| e.path())
        .collect()
}

/// Write `data`, the content of a damaged store, durably to a new file next to it.
fn set_aside(path: &Path, data: &[u8]) -> Result<PathBuf> {
    let now = time::OffsetDateTime::now_utc();
    let format = time::macros::format_description!("[year][month][day]-[hour][minute][second]");
    let day = now.format(format).map_err(|e| ClientError::Other(e.to_string()))?;
    for k in 0..1000 {
        let mut name = path.to_owned().into_os_string();
        name.push(format!(".bozuk-{day}"));
        if k > 0 {
            name.push(format!("-{k}"));
        }
        let to = PathBuf::from(name);
        let mut f = match create_private(&to) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            r => r?,
        };
        if let Err(e) = f.write_all(data).and_then(|()| f.sync_all()) {
            let _ = std::fs::remove_file(&to);
            return Err(e.into());
        }
        fsync_dir(path.parent().unwrap_or(Path::new(".")))?;
        return Ok(to);
    }
    Err(ClientError::Other("bozuk yerel depo kenara kopyalanamadı".into()))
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
                    return Err(ClientError::LocalStore("anahtarı anahtar deposunda yok".into()));
                }
                Self::new_key(store)?
            }
        };
        let store = Self::with_key(path, key);
        // Best effort: on any failure the old file stays as it is, and `load` reports damage.
        let _ = store.compact();
        Ok(store)
    }

    fn new_key(store: &dyn KeyStore) -> Result<Zeroizing<[u8; 32]>> {
        let mut a = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut a[..]).map_err(|e| ClientError::Other(e.to_string()))?;
        store.put(ITEM_LOCAL_STORE, &a[..])?;
        Ok(a)
    }

    /// Delete the key from the KeyStore. Whoever still holds a store opened with it gets an error
    /// from `append`: its records would make a new, unreadable file.
    pub(crate) fn erase_key(store: &dyn KeyStore) -> Result<()> {
        let mut erased = IO.lock().unwrap_or_else(|p| p.into_inner());
        let key = store.get(ITEM_LOCAL_STORE).ok().flatten();
        store.delete(ITEM_LOCAL_STORE)?;
        erased.extend(key.map(|k| guide_crypto::sha256_b64(&k)));
        Ok(())
    }

    pub fn with_key(path: PathBuf, key: Zeroizing<[u8; 32]>) -> Self {
        Self {
            path,
            key,
            cache: Mutex::default(),
            #[cfg(test)]
            opened: Default::default(),
        }
    }

    /// Bring a store back that [`load`](Self::load) refuses. Only on the user's explicit request.
    /// The damaged file is put aside as it is; the records that can still be read stay in the
    /// store. Without its key none can, and the store starts empty under a new one. A key store
    /// that cannot be reached is an error, never a missing key. No other `LocalStore` of this file
    /// should be in use.
    pub fn recover(path: &Path, store: &dyn KeyStore) -> Result<Recovery> {
        let key = store.get(ITEM_LOCAL_STORE)?;
        let known = key.as_ref().and_then(|k| <[u8; 32]>::try_from(&k[..]).ok());
        // Without a usable key every line counts as unreadable, whatever this one is.
        let old = Self::with_key(path.to_owned(), Zeroizing::new(known.unwrap_or_default()));
        let _io = IO.lock().unwrap_or_else(|p| p.into_inner());
        let _file = old.lock_file()?;
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) if e.kind() == ErrorKind::NotFound => vec![],
            Err(e) => return Err(e.into()),
        };
        // What follows the last newline is a write that never finished, not a record.
        let whole = &data[..data.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1)];
        let (good, bad): (Vec<&[u8]>, Vec<&[u8]>) = lines(whole)
            .filter(|l| !l.trim_ascii().is_empty())
            .partition(|l| known.is_some() && old.open_line(l).is_ok());
        let mut done = Recovery {
            kept: good.len(),
            skipped: bad.len(),
            saved_as: None,
        };
        if known.is_some() && bad.is_empty() {
            return Ok(done);
        }
        if !data.is_empty() {
            done.saved_as = Some(set_aside(path, &data)?);
        }
        let mut kept = good.join(&b'\n');
        if !kept.is_empty() {
            kept.push(b'\n');
        }
        old.forget_cursors();
        // The file first: a new key never meets records of the old one.
        if path.exists() {
            write_atomic(path, &kept)?;
        }
        if known.is_none() {
            Self::new_key(store)?;
        }
        Ok(done)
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

    /// `Decode`: the line was written with this key but holds something this version does not know.
    fn open_line(&self, line: &[u8]) -> Result<LocalRecord> {
        #[cfg(test)]
        self.opened.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let line = std::str::from_utf8(line).map_err(|_| guide_crypto::CryptoError::Base64)?;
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
        let erased = IO.lock().unwrap_or_else(|p| p.into_inner());
        if erased.contains(&guide_crypto::sha256_b64(&self.key[..])) {
            return Err(ClientError::State("yerel geçmiş bu sırada silindi".into()));
        }
        let _file = self.lock_file()?;
        // Not in append mode: Windows does not let such a handle cut the file.
        let mut f = open_private_rw(&self.path)?;
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        let before = stamp(&f)?;
        // Until the write is through, nothing is known about the file.
        let known = match cache.take() {
            Some(c) if c.stamp == before => Some(c.state),
            _ if before.len == 0 => Some(Arc::default()),
            _ => None,
        };
        let mut keep = complete_len(&mut f, before.len)?;
        if keep < before.len {
            f.set_len(keep)?;
        }
        let good = self.without_bad_last_line(&mut f, keep)?;
        if good < keep {
            self.forget_cursors();
            f.set_len(good)?;
            keep = good;
        }
        f.seek(SeekFrom::Start(keep))?;
        if let Err(e) = f.write_all(buf.as_bytes()).and_then(|()| f.sync_data()) {
            let _ = f.set_len(keep);
            return Err(e.into());
        }
        if let Some(mut state) = known {
            let st = Arc::make_mut(&mut state);
            for r in recs {
                st.apply(r.clone());
            }
            *cache = Some(Cache {
                stamp: stamp(&f)?,
                state,
            });
        }
        Ok(())
    }

    /// Records were lost, maybe messages the cursors stand behind: let the edge send everything
    /// it still has once more.
    fn forget_cursors(&self) {
        let _ = std::fs::remove_file(crate::messaging::cursors_path(&self.path));
    }

    /// Where the next record goes in a file of `len` bytes that ends in a newline: before the last
    /// line if that one is damaged, which would make the store unreadable once it is in the
    /// middle. The file as it is gets copied aside first.
    fn without_bad_last_line(&self, f: &mut std::fs::File, len: u64) -> Result<u64> {
        let start = complete_len(f, len.saturating_sub(1))?;
        let mut line = vec![0u8; (len - start) as usize];
        f.seek(SeekFrom::Start(start))?;
        f.read_exact(&mut line)?;
        match self.open_line(&line) {
            _ if line.trim_ascii().is_empty() => return Ok(len),
            Ok(_) => return Ok(len),
            // Written by a newer version: neither damaged nor to be buried under older records.
            Err(ClientError::Decode(e)) => return Err(ClientError::LocalStore(e)),
            Err(_) => {}
        }
        let mut data = vec![0u8; len as usize];
        f.seek(SeekFrom::Start(0))?;
        f.read_exact(&mut data)?;
        // More damage, or another key altogether: that is for `recover`.
        self.fold(&data)?;
        set_aside(&self.path, &data)?;
        Ok(start)
    }

    /// Exclude other processes. `None` where the platform has no file locks. A separate file,
    /// because a rewrite replaces the store itself.
    fn lock_file(&self) -> Result<Option<std::fs::File>> {
        let mut name = self.path.clone().into_os_string();
        name.push(".lock");
        let f = open_private_rw(Path::new(&name))?;
        match f.lock() {
            Ok(()) => Ok(Some(f)),
            Err(e) if e.kind() == ErrorKind::Unsupported => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Every record, folded. A damaged last line (torn write) is skipped; damage anywhere else is
    /// reported, never ignored. The file is only read when it changed since the last time.
    pub fn load(&self) -> Result<Arc<LocalState>> {
        let _io = IO.lock().unwrap_or_else(|p| p.into_inner());
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        let mut f = match std::fs::File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                *cache = None;
                return Ok(Arc::default());
            }
            Err(e) => return Err(e.into()),
        };
        // Taken before reading: what another process adds meanwhile makes the next load read again.
        let now = stamp(&f)?;
        if let Some(c) = cache.as_ref().filter(|c| c.stamp == now) {
            return Ok(c.state.clone());
        }
        *cache = None;
        let mut data = vec![];
        f.read_to_end(&mut data)?;
        let state = Arc::new(self.fold(&data)?.state);
        *cache = Some(Cache {
            stamp: now,
            state: state.clone(),
        });
        Ok(state)
    }

    fn fold(&self, data: &[u8]) -> Result<Folded> {
        let mut out = Folded {
            state: LocalState::default(),
            lines: lines(data).count(),
            bad_last_line: false,
        };
        for (i, l) in lines(data).enumerate() {
            if l.trim_ascii().is_empty() {
                continue;
            }
            match self.open_line(l) {
                Ok(r) => out.state.apply(r),
                Err(_) if i + 1 == out.lines => out.bad_last_line = data.ends_with(b"\n"),
                Err(e) => return Err(ClientError::LocalStore(format!("satır {} bozuk ({e})", i + 1))),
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
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        let mut f = match std::fs::File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let now = stamp(&f)?;
        let mut data = vec![];
        f.read_to_end(&mut data)?;
        drop(f);
        let old = self.fold(&data)?;
        let mut keep = |stamp, state| {
            *cache = Some(Cache {
                stamp,
                state: Arc::new(state),
            })
        };
        let records = old.state.records();
        let superseded = old.lines.saturating_sub(records.len());
        if old.bad_last_line || superseded < COMPACT_MIN_LINES || superseded * 4 < old.lines {
            keep(now, old.state);
            return Ok(false);
        }
        let mut new = String::with_capacity(data.len());
        for r in &records {
            new.push_str(&self.seal(r)?);
            new.push('\n');
        }
        if self.fold(new.as_bytes())?.state != old.state {
            return Err(ClientError::Other("yerel mesaj deposu sıkıştırılamadı".into()));
        }
        write_atomic(&self.path, new.as_bytes())?;
        keep(stamp(&std::fs::File::open(&self.path)?)?, old.state);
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
    use std::fs::OpenOptions;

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
        (path, (*st).clone())
    }

    fn lines_of(path: &Path) -> Vec<String> {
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
        let old = lines_of(&path);
        // Left by a rewrite that was cut short.
        let stale = dir.join(".local.enc.yarim.tmp");
        std::fs::write(&stale, b"yarim").unwrap();

        let s = LocalStore::open(path.clone(), &ks).unwrap();
        assert_eq!(*s.load().unwrap(), before);
        let new = lines_of(&path);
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
        assert_eq!(lines_of(&path), new);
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
        assert_eq!(*s.load().unwrap(), before);
        assert!(lines_of(&path).len() < good.lines().count());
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

    fn decrypted(s: &LocalStore) -> usize {
        s.opened.swap(0, std::sync::atomic::Ordering::SeqCst)
    }

    fn store_dir(tag: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("guide-{tag}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("local.enc");
        (dir, path)
    }

    fn add(s: &LocalStore, text: &str) {
        let m = msg(Uuid::nil(), text, "2026-12-16T10:00:00Z", false);
        s.append(&[LocalRecord::Message(m)]).unwrap();
    }

    fn texts(s: &LocalStore) -> Vec<String> {
        let mut v: Vec<_> = s.load().unwrap().messages.values().map(|m| m.text.clone()).collect();
        v.sort();
        v
    }

    #[test]
    fn a_damaged_last_line_is_put_aside_before_the_next_record() {
        let (dir, path) = store_dir("bad-last");
        let ks = MemKeyStore::default();
        for damage in [&b"AAAA\n"[..], b"\xff\xfe\n"] {
            let s = LocalStore::open(path.clone(), &ks).unwrap();
            add(&s, "a");
            let mut bad = std::fs::read(&path).unwrap();
            bad.extend_from_slice(damage);
            std::fs::write(&path, &bad).unwrap();
            add(&s, "b");
            // Also for a store that never saw the damage.
            assert_eq!(texts(&LocalStore::open(path.clone(), &ks).unwrap()), ["a", "b"]);
            assert_eq!(texts(&s), ["a", "b"]);
            let copies = set_aside_copies(&path);
            assert_eq!(copies.len(), 1);
            assert_eq!(std::fs::read(&copies[0]).unwrap(), bad);
            std::fs::remove_file(&copies[0]).unwrap();
            std::fs::remove_file(&path).unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn appending_never_cuts_what_another_key_or_a_newer_version_wrote() {
        let (dir, path) = store_dir("not-damage");
        let ks = MemKeyStore::default();
        let s = LocalStore::open(path.clone(), &ks).unwrap();
        add(&s, "a");
        add(&s, "b");
        let before = std::fs::read(&path).unwrap();
        let other = LocalStore::with_key(path.clone(), Zeroizing::new([9; 32]));
        let m = LocalRecord::Message(msg(Uuid::nil(), "c", "2026-12-16T10:00:00Z", false));
        let r = other.append(std::slice::from_ref(&m));
        assert!(matches!(r, Err(ClientError::LocalStore(_))), "{r:?}");
        assert_eq!(std::fs::read(&path).unwrap(), before);

        // Sealed with the right key, but not a record this version knows.
        let aead = Aes256Gcm::new_from_slice(&s.key[..]).unwrap();
        let n: Nonce<_> = [7u8; 12].into();
        let msg = br#"{"t":"yeniTur"}"#;
        let ct = aead.encrypt(&n, Payload { msg, aad: AAD }).unwrap();
        let newer = [&before[..], b64(&[&[7u8; 12][..], &ct].concat()).as_bytes(), b"\n"].concat();
        std::fs::write(&path, &newer).unwrap();
        let r = s.append(&[m]);
        assert!(matches!(r, Err(ClientError::LocalStore(_))), "{r:?}");
        assert_eq!(std::fs::read(&path).unwrap(), newer);
        assert!(set_aside_copies(&path).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn recovery_keeps_the_readable_records_and_runs_only_when_asked() {
        let (dir, path) = store_dir("recover");
        let ks = MemKeyStore::default();
        let s = LocalStore::open(path.clone(), &ks).unwrap();
        for t in ["a", "b", "c", "d"] {
            add(&s, t);
        }
        let healthy = LocalStore::recover(&path, &ks).unwrap();
        assert_eq!((healthy.kept, healthy.skipped, healthy.saved_as), (4, 0, None));
        let mut l = lines_of(&path);
        l[1] = "bozuk".into();
        let bad = l.join("\n") + "\n";
        std::fs::write(&path, &bad).unwrap();
        // Opening, loading and appending leave it as it is.
        let s = LocalStore::open(path.clone(), &ks).unwrap();
        assert!(matches!(s.load(), Err(ClientError::LocalStore(_))));
        add(&s, "e");
        assert!(s.load().is_err());
        let now = std::fs::read(&path).unwrap();
        assert!(now.starts_with(bad.as_bytes()));

        let r = LocalStore::recover(&path, &ks).unwrap();
        assert_eq!((r.kept, r.skipped), (4, 1));
        assert_eq!(std::fs::read(r.saved_as.unwrap()).unwrap(), now);
        assert_eq!(texts(&s), ["a", "c", "d", "e"]);

        // The key is gone: nothing can be read, nothing is thrown away.
        let empty = MemKeyStore::default();
        assert!(matches!(
            LocalStore::open(path.clone(), &empty),
            Err(ClientError::LocalStore(_))
        ));
        let r = LocalStore::recover(&path, &empty).unwrap();
        assert_eq!((r.kept, r.skipped), (0, 4));
        let s = LocalStore::open(path.clone(), &empty).unwrap();
        add(&s, "yeni");
        assert_eq!(texts(&s), ["yeni"]);
        assert_eq!(set_aside_copies(&path).len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_new_message_does_not_decrypt_the_history_again() {
        let (dir, path) = store_dir("cache");
        let ks = MemKeyStore::default();
        let s = LocalStore::open(path.clone(), &ks).unwrap();
        let old: Vec<_> = (0..50_000)
            .map(|i| LocalRecord::Message(msg(Uuid::nil(), &i.to_string(), "2026-12-16T10:00:00Z", false)))
            .collect();
        s.append(&old).unwrap();
        decrypted(&s);
        add(&s, "yeni");
        assert_eq!(s.load().unwrap().messages.len(), 50_001);
        assert!(decrypted(&s) <= 3);
        // Another store opens it once, not once per question.
        let t = LocalStore::open(path.clone(), &ks).unwrap();
        for _ in 0..3 {
            assert_eq!(t.load().unwrap().messages.len(), 50_001);
        }
        assert_eq!(decrypted(&t), 50_001);
        // What is in memory is what is in the file.
        assert_eq!(s.load().unwrap(), t.load().unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Runs in the other process of the next test.
    #[test]
    #[ignore]
    fn other_process() {
        let path = PathBuf::from(std::env::var_os("GUIDE_TEST_STORE").expect("started by the test below"));
        let s = LocalStore::with_key(path, Zeroizing::new([5; 32]));
        (0..40).for_each(|i| add(&s, &format!("b{i:02}")));
    }

    #[test]
    fn two_processes_append_to_one_store() {
        let (dir, path) = store_dir("processes");
        let s = LocalStore::with_key(path.clone(), Zeroizing::new([5; 32]));
        add(&s, "a");
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "localstore::tests::other_process", "--ignored"])
            .env("GUIDE_TEST_STORE", &path)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut own = 0;
        while child.try_wait().unwrap().is_none() {
            add(&s, "a");
            own += 1;
            s.load().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(child.wait().unwrap().success());
        let all = texts(&s);
        assert_eq!(all.iter().filter(|t| *t == "a").count(), own + 1);
        assert_eq!(all.iter().filter(|t| t.starts_with('b')).count(), 40);
        let fresh = LocalStore::with_key(path, Zeroizing::new([5; 32]));
        assert_eq!(s.load().unwrap(), fresh.load().unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Two stores of one file, as two processes have them.
    #[test]
    fn records_of_another_store_are_seen() {
        let (dir, path) = store_dir("two");
        let ks = MemKeyStore::default();
        let (a, b) = (
            LocalStore::open(path.clone(), &ks).unwrap(),
            LocalStore::open(path.clone(), &ks).unwrap(),
        );
        for (s, t) in [(&a, "1"), (&b, "2"), (&b, "3"), (&a, "4"), (&b, "5")] {
            add(s, t);
        }
        assert_eq!(texts(&a), ["1", "2", "3", "4", "5"]);
        assert_eq!(a.load().unwrap(), b.load().unwrap());
        // Replaced by a file of the same length: another history, not the one in memory.
        let l = lines_of(&path);
        std::fs::write(dir.join("x"), format!("{}\n{}\n", l[4], l[..4].join("\n"))).unwrap();
        std::fs::rename(dir.join("x"), &path).unwrap();
        decrypted(&a);
        a.load().unwrap();
        assert_eq!(decrypted(&a), 5);
        std::fs::remove_file(&path).unwrap();
        assert!(a.load().unwrap().messages.is_empty());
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
