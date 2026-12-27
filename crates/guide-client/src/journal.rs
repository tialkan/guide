//! Durable local receive journal (`profile/journal.json`).
//! Stage order: Downloading → Verified → Published → ReceiptSent.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use guide_contracts::Receipt;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ClientError, Result};
use crate::fsutil::{now_rfc3339, write_atomic};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Stage {
    Downloading,
    Verified,
    Published,
    ReceiptSent,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JournalEntry {
    pub transfer_id: Uuid,
    pub dest_dir: PathBuf,
    pub stage: Stage,
    pub envelope_hash: String,
    #[serde(default)]
    pub file_name: Option<String>,
    #[serde(default)]
    pub temp_path: Option<PathBuf>,
    /// At stage `Verified`: a copy being written there, `temp_identity` is then its identity
    /// (`publish::settle_copy`).
    #[serde(default)]
    pub final_path: Option<PathBuf>,
    /// (device, inode) of the verified temp file, recorded before publishing. Where `link(2)`
    /// is not allowed (Android SELinux) the temp file is renamed instead, so after a crash it
    /// no longer exists and recovery finds the published file by this identity.
    #[serde(default)]
    pub temp_identity: Option<(u64, u64)>,
    #[serde(default)]
    pub size_bytes: u64,
    /// Plain whole-file SHA-256 from the verified manifest (local only, never sent to edge).
    #[serde(default)]
    pub file_hash: Option<String>,
    /// Signed receipt, persisted so a retry sends identical bytes.
    #[serde(default)]
    pub receipt: Option<Receipt>,
    pub updated_at: String,
}

impl JournalEntry {
    /// Human status (Turkish).
    pub fn status_text(&self) -> &'static str {
        match self.stage {
            Stage::Downloading => "İndiriliyor",
            Stage::Verified => "Doğrulandı, yayımlanmayı bekliyor",
            Stage::Published => "Kaydedildi, teslim onayı alınamadı",
            Stage::ReceiptSent => "Kaydedildi ve teslim onaylandı",
        }
    }
}

#[derive(Debug)]
pub struct Journal {
    path: PathBuf,
    pub entries: BTreeMap<Uuid, JournalEntry>,
}

impl Journal {
    pub fn load(path: &Path) -> Result<Self> {
        let entries = match std::fs::read(path) {
            Ok(b) => {
                serde_json::from_slice(&b).map_err(|e| ClientError::Profile(format!("journal.json bozuk: {e}")))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            path: path.to_owned(),
            entries,
        })
    }

    pub fn get(&self, id: Uuid) -> Option<&JournalEntry> {
        self.entries.get(&id)
    }

    /// Insert/replace and durably persist before returning.
    pub fn put(&mut self, mut e: JournalEntry) -> Result<()> {
        e.updated_at = now_rfc3339();
        self.entries.insert(e.transfer_id, e);
        self.save()
    }

    pub fn save(&self) -> Result<()> {
        Ok(write_atomic(
            &self.path,
            &serde_json::to_vec_pretty(&self.entries).expect("json"),
        )?)
    }

    pub fn pending(&self) -> Vec<JournalEntry> {
        self.entries
            .values()
            .filter(|e| e.stage != Stage::ReceiptSent)
            .cloned()
            .collect()
    }
}
