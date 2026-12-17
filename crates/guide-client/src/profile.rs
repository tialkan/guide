//! Profile directory, config.json and the local recipient trust store (TOFU).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use guide_contracts::DirectoryEntry;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ClientError, Result};
use crate::fsutil::{now_rfc3339, private_dir, write_atomic};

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
    pub fn csr_path(&self) -> PathBuf {
        self.dir.join("device.csr.pem")
    }
    pub fn cert_path(&self) -> PathBuf {
        self.dir.join("device.crt.pem")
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

// ------------------------------------------------------------ trust store

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TrustedDevice {
    pub user_id: Uuid,
    pub key_version: u32,
    pub fingerprint: String,
    pub confirmed_at: String,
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

    pub fn status(&self, e: &DirectoryEntry) -> TrustStatus {
        match self.devices.get(&e.device_id) {
            None => TrustStatus::New,
            Some(t) if t.fingerprint == e.fingerprint => TrustStatus::Known,
            Some(_) => TrustStatus::Changed,
        }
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
                self.devices.insert(
                    e.device_id,
                    TrustedDevice {
                        user_id: e.user_id,
                        key_version: e.key_version,
                        fingerprint: e.fingerprint.clone(),
                        confirmed_at: now_rfc3339(),
                    },
                );
                self.save(path)
            }
        }
    }
}
