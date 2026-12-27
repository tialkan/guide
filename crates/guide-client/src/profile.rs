//! Profile directory, config.json and the local recipient trust store (TOFU).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use guide_contracts::DirectoryEntry;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ClientError, PendingTrust, Result};
use crate::fsutil::{now_rfc3339, open_private_rw, private_dir, write_atomic};
use crate::messaging;

/// Environment override for the profiles root (tests, portable installs).
pub const PROFILE_DIR_ENV: &str = "GUIDE_PROFILE_DIR";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    /// e.g. `https://guide.test:8443`
    pub edge_url: String,
    pub ca_path: PathBuf,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub user_id: Option<Uuid>,
    #[serde(default)]
    pub device_id: Option<Uuid>,
    #[serde(default = "one")]
    pub key_version: u32,
    /// Public device key fingerprint (not a secret), kept so the enrollment-pending screen can
    /// show it without unlocking the key store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_fingerprint: Option<String>,
}

fn one() -> u32 {
    1
}

#[derive(Debug, Clone)]
pub struct Profile {
    pub name: String,
    pub dir: PathBuf,
}

pub fn validate_profile_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(ClientError::Profile(
            "profil adı yalnız harf, rakam, - ve _ içerebilir (en çok 64)".into(),
        ))
    }
}

/// Root holding `profiles/<name>`: `$GUIDE_PROFILE_DIR` or the platform app-data dir.
pub fn profiles_root() -> Result<PathBuf> {
    if let Some(p) = std::env::var_os(PROFILE_DIR_ENV) {
        return Ok(PathBuf::from(p));
    }
    // Windows: %LOCALAPPDATA%\GUIDE (per-user, not roaming; default ACL is user-only).
    #[cfg(windows)]
    if let Some(p) = std::env::var_os("LOCALAPPDATA") {
        return Ok(PathBuf::from(p).join("GUIDE"));
    }
    let home = std::env::var_os("HOME").ok_or_else(|| ClientError::Profile("HOME tanımsız".into()))?;
    let home = PathBuf::from(home);
    Ok(if cfg!(target_os = "macos") {
        home.join("Library/Application Support/GUIDE")
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/share"))
            .join("guide")
    })
}

impl Profile {
    pub fn open(name: &str) -> Result<Self> {
        Self::open_in(&profiles_root()?, name)
    }

    pub fn open_in(root: &Path, name: &str) -> Result<Self> {
        validate_profile_name(name)?;
        let dir = root.join("profiles").join(name);
        private_dir(&dir)?;
        private_dir(&dir.join("tmp"))?;
        Ok(Self { name: name.into(), dir })
    }

    pub fn config_path(&self) -> PathBuf {
        self.dir.join("config.json")
    }
    pub fn tmp_dir(&self) -> PathBuf {
        self.dir.join("tmp")
    }
    pub fn journal_path(&self) -> PathBuf {
        self.dir.join("journal.json")
    }
    pub fn trust_path(&self) -> PathBuf {
        self.dir.join("trust.json")
    }
    /// Who the conversations are with, as first seen or approved (see `messaging`).
    pub fn peers_path(&self) -> PathBuf {
        messaging::peers_path(&self.trust_path())
    }
    /// How far each conversation has been read from the edge.
    pub fn cursors_path(&self) -> PathBuf {
        messaging::cursors_path(&self.local_store_path())
    }
    pub fn csr_path(&self) -> PathBuf {
        self.dir.join("device.csr.pem")
    }
    pub fn cert_path(&self) -> PathBuf {
        self.dir.join("device.crt.pem")
    }
    /// When a certificate renewal was last tried (Unix seconds).
    pub fn renewal_mark_path(&self) -> PathBuf {
        self.dir.join("cert-renewal")
    }
    /// Encrypted local message/metadata store (see `localstore`).
    pub fn local_store_path(&self) -> PathBuf {
        self.dir.join("local.enc")
    }
    pub fn send_spool(&self, transfer_id: Uuid) -> PathBuf {
        self.tmp_dir().join(format!("send-{transfer_id}"))
    }

    pub fn load_config(&self) -> Result<Config> {
        let b = std::fs::read(self.config_path())
            .map_err(|_| ClientError::Profile(format!("'{}' profili kurulmamış", self.name)))?;
        serde_json::from_slice(&b).map_err(|e| ClientError::Profile(format!("config.json bozuk: {e}")))
    }

    pub fn save_config(&self, c: &Config) -> Result<()> {
        Ok(write_atomic(
            &self.config_path(),
            &serde_json::to_vec_pretty(c).expect("json"),
        )?)
    }
}

/// One process at a time works with a profile (journal, refresh token, trust store). Held by the
/// CLI and the desktop app for as long as they run; the operating system releases it when the
/// process ends, however it ends. A phone app is a single process and does not need it.
#[derive(Debug)]
pub struct ProfileLock(#[allow(dead_code)] Option<std::fs::File>);

impl Profile {
    /// The user whose messages are on this device, when `username` is someone else: another person
    /// must not take over the history. `None` once it is erased.
    pub fn other_user(&self, username: &str) -> Result<Option<String>> {
        if !self.local_store_path().exists() {
            return Ok(None);
        }
        let owner = self.load_config()?.username;
        Ok(owner.filter(|o| o.trim().to_lowercase() != username.trim().to_lowercase()))
    }

    /// `ProfileInUse` when another holder exists. The file itself means nothing and stays behind.
    pub fn lock(&self) -> Result<ProfileLock> {
        let f = open_private_rw(&self.dir.join("profile.lock"))?;
        match f.try_lock() {
            Ok(()) => Ok(ProfileLock(Some(f))),
            Err(std::fs::TryLockError::WouldBlock) => Err(ClientError::ProfileInUse),
            // File systems without locks keep working as they did.
            Err(std::fs::TryLockError::Error(e)) if e.kind() == std::io::ErrorKind::Unsupported => {
                Ok(ProfileLock(None))
            }
            Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
        }
    }

    /// Like [`Profile::lock`], but gives a holder that is about to finish up to `patience`.
    pub async fn lock_within(&self, patience: std::time::Duration) -> Result<ProfileLock> {
        let deadline = tokio::time::Instant::now() + patience;
        loop {
            match self.lock() {
                Err(ClientError::ProfileInUse) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                r => return r,
            }
        }
    }
}

// ------------------------------------------------------------ trust store

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TrustedDevice {
    pub user_id: Uuid,
    pub key_version: u32,
    pub fingerprint: String,
    pub confirmed_at: String,
    /// Name shown when the user confirmed the device (absent in records up to v0.1.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct TrustStore {
    #[serde(default)]
    pub devices: BTreeMap<Uuid, TrustedDevice>,
}

/// User decision for a fingerprint check.
#[derive(Debug, Clone, Copy, Default)]
pub struct TrustDecision {
    /// User confirmed a first-seen fingerprint.
    pub accept_new: bool,
    /// User re-confirmed a changed fingerprint.
    pub accept_changed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustStatus {
    Known,
    New,
    Changed,
}

impl TrustStore {
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| ClientError::Profile(format!("trust.json bozuk: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        Ok(write_atomic(path, &serde_json::to_vec_pretty(self).expect("json"))?)
    }

    /// The one comparison with the confirmed records: a confirmation holds for this device, this
    /// person and this key together.
    pub fn compare(&self, device: Uuid, user: Uuid, fingerprint: &str) -> TrustStatus {
        match self.devices.get(&device) {
            None => TrustStatus::New,
            Some(t) if t.user_id == user && t.fingerprint == fingerprint => TrustStatus::Known,
            Some(_) => TrustStatus::Changed,
        }
    }

    /// [`TrustStore::compare`] for a listed device. A person listed under another name than at the
    /// confirmation counts as changed too: the user is asked once and the new name is recorded.
    pub fn status(&self, e: &DirectoryEntry) -> TrustStatus {
        match self.compare(e.device_id, e.user_id, &e.fingerprint) {
            TrustStatus::Known if self.stored_name(e.device_id, &e.display_name).is_some() => TrustStatus::Changed,
            s => s,
        }
    }

    /// The name `device` was confirmed under, when it is known and not `listed`.
    pub fn stored_name(&self, device: Uuid, listed: &str) -> Option<String> {
        let name = self.devices.get(&device)?.name.clone()?;
        (name != listed).then_some(name)
    }

    /// Confirmed devices of `user` besides `device`.
    pub fn known_devices_of(&self, user: Uuid, device: Uuid) -> usize {
        self.devices
            .iter()
            .filter(|(d, t)| **d != device && t.user_id == user)
            .count()
    }

    /// What the user has to decide about `entry`.
    pub fn pending(&self, entry: DirectoryEntry, status: TrustStatus) -> PendingTrust {
        PendingTrust {
            status,
            stored: self.devices.get(&entry.device_id).map(|t| t.fingerprint.clone()),
            stored_name: self.stored_name(entry.device_id, &entry.display_name),
            known_devices_of_user: self.known_devices_of(entry.user_id, entry.device_id),
            new_member: false,
            entry,
        }
    }

    /// Record a device the user confirmed (not saved yet).
    pub(crate) fn confirm(&mut self, e: &DirectoryEntry) {
        self.devices.insert(
            e.device_id,
            TrustedDevice {
                user_id: e.user_id,
                key_version: e.key_version,
                fingerprint: e.fingerprint.clone(),
                confirmed_at: now_rfc3339(),
                name: Some(e.display_name.clone()).filter(|n| !n.is_empty()),
            },
        );
    }

    /// Held from reading the file to writing it, and never while waiting for the network. Whoever
    /// also needs `Peers::writing` takes that one first.
    pub(crate) fn writing() -> std::sync::MutexGuard<'static, ()> {
        static WRITING: std::sync::Mutex<()> = std::sync::Mutex::new(());
        WRITING.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// [`TrustStore::check`] for each of `devices`, on the file as it is now.
    pub fn confirm_in(path: &Path, devices: &[&DirectoryEntry], d: TrustDecision) -> Result<()> {
        let _writing = Self::writing();
        let mut store = Self::load(path)?;
        devices.iter().try_for_each(|e| store.check(path, e, d))
    }

    /// TOFU: verify the directory fingerprint matches the keys, then require explicit
    /// confirmation for first use and for any change. Persists on acceptance.
    pub fn check(&mut self, path: &Path, e: &DirectoryEntry, d: TrustDecision) -> Result<()> {
        let computed = guide_crypto::key_fingerprint(&e.sign_public_key, &e.wrap_public_key)?;
        if computed != e.fingerprint {
            return Err(ClientError::Crypto(guide_crypto::CryptoError::Key));
        }
        match self.status(e) {
            TrustStatus::Known => Ok(()),
            TrustStatus::New if !d.accept_new => Err(ClientError::FingerprintUnconfirmed {
                device_id: e.device_id,
                fingerprint: e.fingerprint.clone(),
            }),
            TrustStatus::Changed if !d.accept_changed => Err(ClientError::FingerprintChanged {
                device_id: e.device_id,
                stored: self.devices[&e.device_id].fingerprint.clone(),
                current: e.fingerprint.clone(),
            }),
            _ => {
                self.confirm(e);
                self.save(path)
            }
        }
    }
}
