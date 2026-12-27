//! Recipient core (network-free): verify-in-order into a private temp file,
//! full verification before any publish, receipt construction.

use std::future::Future;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use guide_contracts::{Envelope, Manifest, RECEIPT_KIND, Receipt, ReceiptBody, plain_chunk_len};
use guide_crypto::{DeviceKeys, Opener, RECEIPT_RESULT_SAVED, cipher_len};
use uuid::Uuid;

use crate::error::{ClientError, Result};
use crate::fsutil::{open_private_rw, private_dir, write_atomic};
use crate::publish::create_temp_in;

/// Source of sealed chunks (edge download, direct channel, or test vector).
pub trait ChunkSource {
    fn fetch(&mut self, n: u64) -> impl Future<Output = Result<Vec<u8>>> + Send;
}

/// Verify the envelope, then fetch/verify chunks 1..=n in order and write plaintext to a
/// 0600 temp file in `dest_dir`, fsynced. On any failure the temp file is removed and
/// nothing is published. Returns (temp path, manifest).
pub async fn open_verify_to_temp<S: ChunkSource>(
    env: &Envelope,
    sender_sign_pub: &str,
    keys: &DeviceKeys,
    my_device: Uuid,
    src: &mut S,
    dest_dir: &Path,
    progress: impl FnMut(u64, u64),
) -> Result<(PathBuf, Manifest)> {
    open_verify_resumable(env, sender_sign_pub, keys, my_device, src, dest_dir, None, progress)
        .await
        .map(|r| (r.temp, r.manifest))
}

pub struct Opened {
    pub temp: PathBuf,
    pub manifest: Manifest,
    /// Chunks replayed from the local sealed sidecar (not downloaded again).
    pub replayed: u64,
}

pub const SIDECAR_SEALED: &str = "sealed.bin";
pub const SIDECAR_TAG: &str = "envelope-hash";

/// Like [`open_verify_to_temp`], resumable (guide §6.1 fallback path: "the recipient does
/// not download locally verified chunks again").
///
/// `Opener` only accepts sealed chunks in order, so every chunk that passed verification is
/// also appended (ciphertext, never plaintext) to `sidecar/sealed.bin`. On the next attempt
/// with the same envelope hash the sidecar prefix is replayed through a fresh `Opener` —
/// each chunk is verified again — the plaintext temp file is rebuilt, and only chunks after
/// the verified prefix are fetched. A sidecar chunk that fails verification (local damage)
/// truncates the sidecar there; it is not an edge integrity failure.
///
/// Errors: `ClientError::Crypto` means an edge-supplied object failed verification (the
/// caller wipes the sidecar and may report `INTEGRITY_FAILED`); any other error leaves the
/// sidecar in place for a later resume.
#[allow(clippy::too_many_arguments)]
pub async fn open_verify_resumable<S: ChunkSource>(
    env: &Envelope,
    sender_sign_pub: &str,
    keys: &DeviceKeys,
    my_device: Uuid,
    src: &mut S,
    dest_dir: &Path,
    sidecar: Option<&Path>,
    mut progress: impl FnMut(u64, u64),
) -> Result<Opened> {
    let (mut opener, manifest) = Opener::open(env, sender_sign_pub, keys, my_device)?;
    let n = opener.header().chunk_count;
    let size = opener.header().size_bytes;
    let (tmp, mut f) = create_temp_in(dest_dir, &env.body.header.transfer_id.to_string())?;
    let mut replayed = 0u64;
    let res: Result<()> = async {
        let mut side = None;
        if let Some(dir) = sidecar {
            private_dir(dir)?;
            let sp = dir.join(SIDECAR_SEALED);
            let tag = dir.join(SIDECAR_TAG);
            if std::fs::read_to_string(&tag).ok().as_deref() != Some(env.envelope_hash.as_str()) {
                let _ = std::fs::remove_file(&sp);
                write_atomic(&tag, env.envelope_hash.as_bytes())?;
            }
            let mut sf = open_private_rw(&sp)?;
            let mut good = 0u64;
            for i in 1..=n {
                let len = cipher_len(plain_chunk_len(size, i)) as usize;
                let mut buf = vec![0u8; len];
                if sf.read_exact(&mut buf).is_err() {
                    break;
                }
                // `open_chunk` checks before advancing, so a failure leaves the opener at `i`.
                match opener.open_chunk(i, &buf) {
                    Ok(plain) => {
                        f.write_all(&plain)?;
                        good += len as u64;
                        replayed = i;
                        progress(i, n);
                        // Up to 1 GB without waiting for anything: let the WebSocket have its turn.
                        tokio::task::yield_now().await;
                    }
                    Err(_) => break,
                }
            }
            sf.set_len(good)?;
            sf.seek(SeekFrom::Start(good))?;
            side = Some(sf);
        }
        for i in replayed + 1..=n {
            let sealed = src.fetch(i).await?;
            let plain = opener.open_chunk(i, &sealed)?;
            if let Some(s) = side.as_mut() {
                s.write_all(&sealed)?;
                s.sync_data()?;
            }
            f.write_all(&plain)?;
            progress(i, n);
        }
        opener.finish()?;
        f.sync_all()?;
        Ok(())
    }
    .await;
    drop(f);
    match res {
        Ok(()) => Ok(Opened {
            temp: tmp,
            manifest,
            replayed,
        }),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            if matches!(e, ClientError::Crypto(_))
                && let Some(dir) = sidecar
            {
                let _ = std::fs::remove_dir_all(dir);
            }
            Err(e)
        }
    }
}

/// Re-verify a published file against size and whole-file hash (journal resume).
pub fn verify_file(path: &Path, size: u64, file_hash: &str) -> Result<()> {
    use sha2::Digest;
    let md = std::fs::symlink_metadata(path)?;
    if !md.is_file() || md.len() != size {
        return Err(ClientError::Crypto(guide_crypto::CryptoError::FileHash));
    }
    let mut f = std::fs::File::open(path)?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let k = f.read(&mut buf)?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
    }
    if guide_crypto::b64(&h.finalize()) != file_hash {
        return Err(ClientError::Crypto(guide_crypto::CryptoError::FileHash));
    }
    Ok(())
}

pub fn make_receipt(keys: &DeviceKeys, env: &Envelope, my_device: Uuid, saved_at: String) -> Result<Receipt> {
    Ok(guide_crypto::sign_receipt(
        keys,
        ReceiptBody {
            kind: RECEIPT_KIND.into(),
            transfer_id: env.body.header.transfer_id,
            envelope_hash: env.envelope_hash.clone(),
            recipient_device_id: my_device,
            saved_at,
            result: RECEIPT_RESULT_SAVED.into(),
        },
    )?)
}
