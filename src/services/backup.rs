//! Management backup and restore (guide 9 "Yedek ve kurtarma").
//!
//! `backup:create` takes an online, consistent copy with `VACUUM INTO`, strips the encrypted
//! queue and message content from the copy (envelope and message bodies, chunk rows), compacts
//! it again so no stripped page survives, and encrypts it with AES-256-GCM under a key file
//! (32 raw bytes) or a passphrase file (Argon2id). The plain copy lives only in a 0600 temp
//! file inside the data directory and is removed before returning.
//!
//! `backup:restore` replaces the node database (writer lock held, see `node_lock`), revokes every
//! session and refresh token, fails every open transfer as `RESTORED_WITHOUT_DATA` and marks
//! every unpurged message as purged with the same reason. Deleted content is never brought back:
//! the backup does not carry it. Keys (TLS, audit, issuing CA) are files, not database rows, and
//! are backed up separately by the operator.

use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use laravel::config::database::ConnectionConfig;
use laravel::db::{self, DatabaseManager};
use serde::Serialize;

use super::audit::{self, Event};
use super::support::{data_dir, now_ms, random_bytes, tx};

const MAGIC: &[u8; 8] = b"GUIDEBK1";
const KIND_RAW: u8 = 0;
const KIND_PASSPHRASE: u8 = 1;
const HEADER_LEN: usize = 8 + 1 + 16 + 12;

#[derive(Debug, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RestoreReport {
    pub sessions_revoked: u64,
    pub refresh_tokens_removed: u64,
    pub transfers_failed: u64,
    pub messages_marked: u64,
}

fn derive_key(secret: &[u8], kind: u8, salt: &[u8; 16]) -> laravel::Result<[u8; 32]> {
    match kind {
        KIND_RAW => secret
            .try_into()
            .map_err(|_| laravel::Error::msg("anahtar dosyası 32 bayt olmalı")),
        _ => {
            let pass = std::str::from_utf8(secret)
                .map_err(|_| laravel::Error::msg("parola dosyası UTF-8 değil"))?
                .trim_end_matches(['\r', '\n']);
            if pass.chars().count() < 12 {
                return Err(laravel::Error::msg("parola en az 12 karakter olmalı"));
            }
            let mut key = [0u8; 32];
            argon2::Argon2::default()
                .hash_password_into(pass.as_bytes(), salt, &mut key)
                .map_err(|e| laravel::Error::msg(format!("anahtar türetilemedi: {e}")))?;
            Ok(key)
        }
    }
}

/// Encrypt `plain` under the key/passphrase file contents. A 32-byte file is a raw key.
pub fn seal(secret: &[u8], plain: &[u8]) -> laravel::Result<Vec<u8>> {
    let kind = if secret.len() == 32 { KIND_RAW } else { KIND_PASSPHRASE };
    let salt = random_bytes::<16>();
    let nonce = random_bytes::<12>();
    let key = derive_key(secret, kind, &salt)?;
    let mut out = Vec::with_capacity(HEADER_LEN + plain.len() + 16);
    out.extend_from_slice(MAGIC);
    out.push(kind);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| laravel::Error::msg("anahtar"))?;
    let sealed = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plain,
                aad: &out[..HEADER_LEN],
            },
        )
        .map_err(|_| laravel::Error::msg("yedek şifrelenemedi"))?;
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Decrypt a backup; any tampering or a wrong key fails.
pub fn open(secret: &[u8], sealed: &[u8]) -> laravel::Result<Vec<u8>> {
    if sealed.len() < HEADER_LEN + 16 || &sealed[..8] != MAGIC {
        return Err(laravel::Error::msg("GUIDE yedeği değil"));
    }
    let kind = sealed[8];
    let salt: [u8; 16] = sealed[9..25].try_into().unwrap();
    let key = derive_key(secret, kind, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| laravel::Error::msg("anahtar"))?;
    cipher
        .decrypt(
            &Nonce::try_from(&sealed[25..37]).map_err(|_| laravel::Error::msg("nonce"))?,
            Payload {
                msg: &sealed[HEADER_LEN..],
                aad: &sealed[..HEADER_LEN],
            },
        )
        .map_err(|_| laravel::Error::msg("yedek çözülemedi (yanlış anahtar veya bozuk dosya)"))
}

fn sqlite_url(path: &Path) -> String {
    format!("sqlite://{}?mode=rw", path.display())
}

/// Path of the node's SQLite file, from `DATABASE_URL`.
pub fn database_path() -> laravel::Result<PathBuf> {
    let config = &laravel::config().database;
    let url = match config.connections.get(&config.default).map(|c| &c.source) {
        Some(laravel::config::database::Source::Url(url)) => url.clone(),
        _ => return Err(laravel::Error::msg("varsayılan veritabanı bağlantısı URL değil")),
    };
    let rest = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))
        .ok_or_else(|| laravel::Error::msg("yedek yalnız SQLite düğümünde çalışır"))?;
    Ok(PathBuf::from(rest.split('?').next().unwrap_or(rest)))
}

fn temp_path(tag: &str) -> laravel::Result<PathBuf> {
    let dir = data_dir().join("tmp");
    std::fs::create_dir_all(&dir)?;
    Ok(dir.join(format!("{tag}-{}.sqlite", uuid::Uuid::new_v4())))
}

fn remove_sqlite(path: &Path) {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

/// `backup:create`: returns the number of bytes written to `out`.
pub async fn create(manager: &DatabaseManager, secret: &[u8], out: &Path) -> laravel::Result<usize> {
    let copy = temp_path("backup")?;
    let result = async {
        let target = copy.display().to_string();
        db::query!("VACUUM INTO {target}").statement().await?;
        #[cfg(unix)]
        std::fs::set_permissions(&copy, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        {
            let conn = manager.connect(ConnectionConfig::new(sqlite_url(&copy)))?;
            // The copy inherits WAL mode; without DELETE mode the scrub would sit in `-wal` while
            // the main file (the one encrypted below) still held the content.
            db::query!(conn, "PRAGMA journal_mode = DELETE").select().await?;
            db::query!(conn, "PRAGMA secure_delete = ON").statement().await?;
            db::query!(conn, "UPDATE envelopes SET body = NULL").update().await?;
            db::query!(conn, "UPDATE messages SET body = NULL").update().await?;
            db::query!(conn, "DELETE FROM chunks").delete().await?;
            db::query!(conn, "DELETE FROM idempotency").delete().await?;
            // Read receipts are short-lived communication metadata (ADR 0003 ek): not backed up.
            // Absent on a database not yet migrated to 000700 (pre-migrate backup of an older
            // release): nothing to scrub then.
            let has_reads = db::query!(
                conn,
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'message_reads'"
            )
            .scalar::<i64>()
            .await?;
            if has_reads == Some(1) {
                db::query!(conn, "DELETE FROM message_reads").delete().await?;
            }
            db::query!(conn, "VACUUM").statement().await?;
            let left = db::query!(
                conn,
                "SELECT (SELECT COUNT(body) FROM envelopes) + (SELECT COUNT(body) FROM messages)"
            )
            .scalar::<i64>()
            .await?;
            if left != Some(0) {
                return Err(laravel::Error::msg("yedek kopyasından içerik silinemedi"));
            }
        }
        let plain = std::fs::read(&copy)?;
        let sealed = seal(secret, &plain)?;
        guide_pki::write_file(out, &sealed, 0o600)?;
        Ok::<usize, laravel::Error>(sealed.len())
    }
    .await;
    remove_sqlite(&copy);
    let written = result?;
    // In a transaction: the serving process appends to the same chain at the same time.
    tx(async |_| {
        audit::append(Event::new("backup.created")).await?;
        Ok(())
    })
    .await
    .map_err(laravel::Error::from)?;
    Ok(written)
}

/// Put `staged` in place of the database. The old file stays until the rename replaces it, and a
/// failed rename gives it back its WAL: an old database never loses its last transactions, a new
/// one never meets an old log.
fn replace_database(staged: &Path, db_path: &Path) -> std::io::Result<()> {
    let beside = |suffix: &str| PathBuf::from(format!("{}{suffix}", db_path.display()));
    let mut aside = Vec::new();
    let mut swap = || {
        for suffix in ["-wal", "-journal"] {
            let (from, to) = (beside(suffix), beside(&format!("{suffix}.old")));
            match std::fs::rename(&from, &to) {
                Ok(()) => aside.push((from, to)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        std::fs::rename(staged, db_path)
    };
    if let Err(error) = swap() {
        for (from, to) in aside {
            std::fs::rename(to, from)?;
        }
        return Err(error);
    }
    // The new database is in place: from here on the restore rules (sessions revoked, open
    // transfers failed) must run, so leftovers are reported, not returned as an error.
    for (_, old) in aside {
        if let Err(error) = std::fs::remove_file(&old) {
            tracing::warn!(error = %error, file = %old.display(), "old database log not removed");
        }
    }
    let _ = std::fs::remove_file(beside("-shm"));
    #[cfg(unix)]
    if let Some(dir) = db_path.parent().filter(|d| !d.as_os_str().is_empty())
        && let Err(error) = std::fs::File::open(dir).and_then(|d| d.sync_all())
    {
        tracing::warn!(error = %error, "database directory not synced");
    }
    Ok(())
}

/// `backup:restore`: replace the database with the backup and apply the restore rules.
pub async fn restore(secret: &[u8], input: &Path) -> laravel::Result<RestoreReport> {
    let plain = open(secret, &std::fs::read(input)?)?;
    let db_path = database_path()?;
    // Beside the database, not in the data directory: a rename is atomic only within one filesystem.
    let staged = PathBuf::from(format!("{}.restore-{}", db_path.display(), uuid::Uuid::new_v4()));
    let swapped = guide_pki::write_file(&staged, &plain, 0o600)
        .map_err(laravel::Error::from)
        .and_then(|()| Ok(replace_database(&staged, &db_path)?));
    if let Err(error) = swapped {
        // Never leave the decrypted copy behind (`write_file` stages into `.tmp`).
        let _ = std::fs::remove_file(&staged);
        let _ = std::fs::remove_file(staged.with_extension("tmp"));
        return Err(error);
    }

    let now = now_ms();
    let mut report = RestoreReport {
        sessions_revoked: db::query!(
            "UPDATE auth_sessions SET revoked_at = {now}, revoke_reason = 'RESTORED' WHERE revoked_at IS NULL"
        )
        .update()
        .await?,
        refresh_tokens_removed: db::query!("DELETE FROM refresh_tokens").delete().await?,
        ..Default::default()
    };
    db::query!("DELETE FROM sessions").delete().await?;
    report.transfers_failed = crate::transfers::cleanup::fail_restored_transfers()
        .await
        .map_err(laravel::Error::from)?;
    report.messages_marked = db::query!(
        "UPDATE messages SET body = NULL, purged_at = {now}, purge_reason = 'RESTORED_WITHOUT_DATA' WHERE purged_at IS NULL"
    )
    .update()
    .await?;
    db::query!("UPDATE envelopes SET purged_at = COALESCE(purged_at, {now})")
        .update()
        .await?;
    audit::append(Event::new("backup.restored").reason(Some("RESTORED_WITHOUT_DATA"))).await?;
    crate::transfers::cleanup::reconcile()
        .await
        .map_err(laravel::Error::from)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> PathBuf {
        let dir = std::env::temp_dir()
            .join("guide-tests")
            .join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_failed_swap_keeps_the_old_database_and_its_wal() {
        let dir = dir();
        let db = dir.join("guide.sqlite");
        std::fs::write(&db, "old").unwrap();
        std::fs::write(dir.join("guide.sqlite-wal"), "old wal").unwrap();
        assert!(replace_database(&dir.join("missing"), &db).is_err());
        assert_eq!(std::fs::read_to_string(&db).unwrap(), "old");
        assert_eq!(
            std::fs::read_to_string(dir.join("guide.sqlite-wal")).unwrap(),
            "old wal"
        );
        assert_eq!(names(&dir), ["guide.sqlite", "guide.sqlite-wal"]);
    }

    #[test]
    fn a_swap_leaves_only_the_new_database() {
        let dir = dir();
        let db = dir.join("guide.sqlite");
        std::fs::write(&db, "old").unwrap();
        for suffix in ["-wal", "-shm", "-journal"] {
            std::fs::write(dir.join(format!("guide.sqlite{suffix}")), "old").unwrap();
        }
        let staged = dir.join("staged");
        std::fs::write(&staged, "new").unwrap();
        replace_database(&staged, &db).unwrap();
        assert_eq!(std::fs::read_to_string(&db).unwrap(), "new");
        assert_eq!(names(&dir), ["guide.sqlite"]);
    }
}
