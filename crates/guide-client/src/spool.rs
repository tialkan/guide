//! Sender core (network-free): size check, single-pass sealing into a private
//! local spool. The spool is the only copy of the sealed bytes; resume and the
//! TCP fallback re-read it, never re-encrypt.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use guide_contracts::{CHUNK_SIZE, Envelope, Header, MAX_FILE_BYTES, TAG_LEN, chunk_count, plain_chunk_len};
use guide_crypto::{DeviceKeys, Sealer};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ClientError, Result};
use crate::fsutil::{create_private, ensure_space, fsync_dir, private_dir, write_atomic};

/// Reject before any network call: not a regular file, or > 1 GB.
pub fn check_source(path: &Path) -> Result<u64> {
    let md = std::fs::metadata(path)?;
    if !md.is_file() {
        return Err(ClientError::Other("yalnız normal dosya gönderilebilir".into()));
    }
    let size = md.len();
    if size > MAX_FILE_BYTES {
        return Err(ClientError::TooLarge {
            size,
            max: MAX_FILE_BYTES,
        });
    }
    Ok(size)
}

/// Total sealed bytes the spool will need.
pub fn spool_bytes(size: u64) -> u64 {
    size + chunk_count(size) * TAG_LEN
}

/// Spool state saved next to the chunks (no file path, no plaintext metadata beyond the base name).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpoolState {
    pub transfer_id: Uuid,
    pub file_name: String,
    pub size_bytes: u64,
    pub chunk_count: u64,
    pub recipient_device_id: Uuid,
}

pub fn chunk_path(dir: &Path, n: u64) -> PathBuf {
    dir.join(format!("{n:06}.chunk"))
}

pub fn envelope_path(dir: &Path) -> PathBuf {
    dir.join("envelope.json")
}

/// Seal `src` into `dir` in one pass with a bounded 1 MiB buffer and return the signed envelope.
pub fn seal_to_spool(
    src: &Path,
    file_name: &str,
    header: Header,
    recipient_wrap_pub: &str,
    keys: &DeviceKeys,
    dir: &Path,
    mut progress: impl FnMut(u64, u64),
) -> Result<Envelope> {
    let safe = guide_crypto::safe_file_name(file_name)?;
    let size = header.size_bytes;
    let n = header.chunk_count;
    if n != chunk_count(size) || size > MAX_FILE_BYTES {
        return Err(ClientError::State("header boyut/parça sayısı tutarsız".into()));
    }
    private_dir(dir)?;
    ensure_space(dir, spool_bytes(size))?;
    let mut f = File::open(src)?;
    if f.metadata()?.len() != size {
        return Err(ClientError::State("dosya hazırlık sırasında değişti".into()));
    }
    let transfer_id = header.transfer_id;
    let recipient = header.recipient_device_id;
    let mut sealer = Sealer::new(header, recipient_wrap_pub)?;
    let mut buf = vec![0u8; CHUNK_SIZE as usize];
    for i in 1..=n {
        let len = plain_chunk_len(size, i) as usize;
        f.read_exact(&mut buf[..len])
            .map_err(|_| ClientError::State("dosya hazırlık sırasında kısaldı".into()))?;
        let sealed = sealer.seal_chunk(i, &buf[..len])?;
        let p = chunk_path(dir, i);
        let _ = std::fs::remove_file(&p);
        let mut out = create_private(&p)?;
        out.write_all(&sealed)?;
        out.sync_all()?;
        progress(i, n);
    }
    let mut extra = [0u8; 1];
    if f.read(&mut extra)? != 0 {
        return Err(ClientError::State("dosya hazırlık sırasında büyüdü".into()));
    }
    buf.iter_mut().for_each(|b| *b = 0);
    let env = sealer.finish(&safe, keys)?;
    write_atomic(&envelope_path(dir), &serde_json::to_vec(&env).expect("json"))?;
    let st = SpoolState {
        transfer_id,
        file_name: safe,
        size_bytes: size,
        chunk_count: n,
        recipient_device_id: recipient,
    };
    write_atomic(&dir.join("state.json"), &serde_json::to_vec(&st).expect("json"))?;
    fsync_dir(dir)?;
    Ok(env)
}

pub fn read_envelope(dir: &Path) -> Result<Envelope> {
    let b = std::fs::read(envelope_path(dir))
        .map_err(|_| ClientError::State("yerel şifreli kopya eksik; yeni gönderim gerekli".into()))?;
    serde_json::from_slice(&b).map_err(|e| ClientError::Decode(e.to_string()))
}

pub fn read_state(dir: &Path) -> Result<SpoolState> {
    let b =
        std::fs::read(dir.join("state.json")).map_err(|_| ClientError::State("yerel şifreli kopya eksik".into()))?;
    serde_json::from_slice(&b).map_err(|e| ClientError::Decode(e.to_string()))
}

/// Read sealed chunk `n` and check it against the envelope's cipher hash (detect local loss/corruption).
pub fn read_chunk(dir: &Path, env: &Envelope, n: u64) -> Result<Vec<u8>> {
    let b = std::fs::read(chunk_path(dir, n))
        .map_err(|_| ClientError::State(format!("yerel şifreli parça {n} kayıp; yeni gönderim gerekli")))?;
    let want = env
        .body
        .cipher_hashes
        .get((n - 1) as usize)
        .ok_or_else(|| ClientError::State("parça sırası geçersiz".into()))?;
    if &guide_crypto::sha256_b64(&b) != want {
        return Err(ClientError::State(format!(
            "yerel şifreli parça {n} bozuk; yeni gönderim gerekli"
        )));
    }
    Ok(b)
}

pub fn remove_spool(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
}
