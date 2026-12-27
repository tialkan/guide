//! Management backup and restore (guide 9 "Yedek ve kurtarma").
//!
//! `backup:create` takes an online, consistent copy with `VACUUM INTO`, strips the encrypted
//! queue and message content from the copy (envelope and message bodies, chunk rows), compacts
//! it again so no stripped page survives, checks its integrity and encrypts it with AES-256-GCM
//! under a key file (32 raw bytes) or a passphrase file (Argon2id). The plain copy lives only in a
//! 0600 temp file inside the data directory and is removed before returning; one that a power cut
//! left behind goes at the next start or backup (`clear_stale_copies`).
//!
//! `backup:restore` replaces the node database (writer lock held, see `node_lock`). Access granted
//! by the old copy is withdrawn before that copy becomes the database (`prepare_copy`): the
//! backup cannot know what was revoked after it was taken. Afterwards (`finish_restore`) every open
//! transfer fails as `RESTORED_WITHOUT_DATA` and every unpurged message is marked purged with the
//! same reason. The copy carries a marker until that is done, so an interrupted restore is finished
//! by the next start. Pending migrations are reported, never run: a rollback restores with the new
//! binary and then returns to the old one.
//! Deleted content is never brought back: the backup does not carry it. Keys (TLS, audit, issuing
//! CA) are files, not database rows, and are backed up separately by the operator.
//!
//! `backup:seal-archive` / `backup:open-archive` encrypt the audit archives that travel with a
//! backup, under the same key but another magic: an archive is never accepted as a database.

use std::io::Read;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use laravel::config::database::ConnectionConfig;
use laravel::db::{self, DatabaseManager};
use serde::Serialize;

use super::audit::{self, Event};
use super::node_lock;
use super::support::{data_dir, iso, now_ms, random_bytes, tx};

const MAGIC: &[u8; 8] = b"GUIDEBK1";
const ARCHIVE_MAGIC: &[u8; 8] = b"GUIDEAR1";
const KIND_RAW: u8 = 0;
const KIND_PASSPHRASE: u8 = 1;
const HEADER_LEN: usize = 8 + 1 + 16 + 12;
const TAG_LEN: usize = 16;

#[derive(Debug, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RestoreReport {
    /// Active devices that wait for the administrator's approval again.
    pub devices_pending: u64,
    pub service_keys_revoked: u64,
    pub enrollment_codes_expired: u64,
    pub sessions_revoked: u64,
    pub refresh_tokens_removed: u64,
    pub transfers_failed: u64,
    pub messages_marked: u64,
    /// Accounts that can open the panel after the restore (active, with a browser certificate).
    pub active_admins: Vec<String>,
    /// Last audit event of the backup: what happened after it is not in the restored log.
    pub backup_last_seq: i64,
    /// Migrations of this binary the restored database has not run: `migrate --force` before `serve`.
    pub pending_migrations: Vec<&'static str>,
    /// What `--force` accepted (`PRAGMA integrity_check`, `foreign_key_check`).
    pub integrity_problems: Vec<String>,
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
    seal_as(MAGIC, secret, plain)
}

/// Encrypt an archive file that accompanies a backup.
pub fn seal_archive(secret: &[u8], plain: &[u8]) -> laravel::Result<Vec<u8>> {
    seal_as(ARCHIVE_MAGIC, secret, plain)
}

fn seal_as(magic: &[u8; 8], secret: &[u8], plain: &[u8]) -> laravel::Result<Vec<u8>> {
    let mut buffer = Vec::with_capacity(HEADER_LEN + plain.len() + TAG_LEN);
    buffer.resize(HEADER_LEN, 0);
    buffer.extend_from_slice(plain);
    seal_in_place(magic, secret, buffer)
}

/// Encrypt what follows the first [`HEADER_LEN`] bytes of `buffer` where it stands and fill in the
/// header: a backup needs the memory of one copy, not three.
fn seal_in_place(magic: &[u8; 8], secret: &[u8], mut buffer: Vec<u8>) -> laravel::Result<Vec<u8>> {
    let kind = if secret.len() == 32 { KIND_RAW } else { KIND_PASSPHRASE };
    let salt = random_bytes::<16>();
    let nonce = random_bytes::<12>();
    let key = derive_key(secret, kind, &salt)?;
    let (header, body) = buffer.split_at_mut(HEADER_LEN);
    header[..8].copy_from_slice(magic);
    header[8] = kind;
    header[9..25].copy_from_slice(&salt);
    header[25..].copy_from_slice(&nonce);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| laravel::Error::msg("anahtar"))?;
    let tag = cipher
        .encrypt_inout_detached(&Nonce::from(nonce), header, body.into())
        .map_err(|_| laravel::Error::msg("yedek şifrelenemedi"))?;
    buffer.extend_from_slice(&tag);
    Ok(buffer)
}

/// Decrypt a backup; any tampering or a wrong key fails.
pub fn open(secret: &[u8], sealed: &[u8]) -> laravel::Result<Vec<u8>> {
    open_owned(secret, sealed.to_vec())
}

fn open_owned(secret: &[u8], sealed: Vec<u8>) -> laravel::Result<Vec<u8>> {
    open_as(MAGIC, "GUIDE yedeği değil", secret, sealed)
}

/// Decrypt a `seal_archive` file; any tampering or a wrong key fails.
pub fn open_archive(secret: &[u8], sealed: &[u8]) -> laravel::Result<Vec<u8>> {
    open_as(ARCHIVE_MAGIC, "GUIDE denetim arşivi değil", secret, sealed.to_vec())
}

fn open_as(magic: &[u8; 8], refusal: &'static str, secret: &[u8], mut sealed: Vec<u8>) -> laravel::Result<Vec<u8>> {
    if sealed.len() < HEADER_LEN + TAG_LEN || &sealed[..8] != magic {
        return Err(laravel::Error::msg(refusal));
    }
    let kind = sealed[8];
    let salt: [u8; 16] = sealed[9..25].try_into().unwrap();
    let key = derive_key(secret, kind, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| laravel::Error::msg("anahtar"))?;
    let end = sealed.len() - TAG_LEN;
    let (rest, tag) = sealed.split_at_mut(end);
    let (header, body) = rest.split_at_mut(HEADER_LEN);
    let nonce = Nonce::try_from(&header[25..]).map_err(|_| laravel::Error::msg("nonce"))?;
    let tag = Tag::try_from(&tag[..]).map_err(|_| laravel::Error::msg("etiket"))?;
    cipher
        .decrypt_inout_detached(&nonce, header, body.into(), &tag)
        .map_err(|_| laravel::Error::msg("yedek çözülemedi (yanlış anahtar veya bozuk dosya)"))?;
    sealed.truncate(end);
    sealed.drain(..HEADER_LEN);
    Ok(sealed)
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
    #[cfg(unix)]
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    Ok(dir.join(format!("{tag}-{}.sqlite", uuid::Uuid::new_v4())))
}

/// Remove the plain copies an interrupted `backup:create` left in `<data_dir>/tmp`. A backup that
/// runs now holds the lock, and its copy stays. Returns how many files were removed.
pub fn clear_stale_copies() -> usize {
    match node_lock::try_backup_lock(&data_dir()) {
        Ok(Some(_lock)) => remove_copies(),
        Ok(None) => 0,
        Err(error) => {
            tracing::warn!(error = %error, "backup lock unavailable; old backup copies not checked");
            0
        }
    }
}

/// Call with the backup lock held.
fn remove_copies() -> usize {
    remove_matching(&data_dir().join("tmp"), |name| {
        name.starts_with("backup-") && name.contains(".sqlite")
    })
}

fn remove_matching(dir: &Path, matches: impl Fn(&str) -> bool) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else { return 0 };
    entries
        .flatten()
        .filter(|e| matches(&e.file_name().to_string_lossy()) && std::fs::remove_file(e.path()).is_ok())
        .count()
}

/// Wait for a backup that is running (the nightly one, while an upgrade wants its own).
async fn lock_backups() -> laravel::Result<std::fs::File> {
    for _ in 0..600 {
        if let Some(lock) = node_lock::try_backup_lock(&data_dir())? {
            return Ok(lock);
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    Err(laravel::Error::msg("başka bir yedek 5 dakikadır sürüyor"))
}

/// Refuse a backup the disk cannot hold: the copy, and the journal of its scrub, are each about as
/// large as the database.
fn check_space(db_path: &Path) -> laravel::Result<()> {
    let size: u64 = ["", "-wal"]
        .iter()
        .filter_map(|suffix| std::fs::metadata(format!("{}{suffix}", db_path.display())).ok())
        .map(|m| m.len())
        .sum();
    let Some((_, free)) = crate::transfers::store::disk_space() else {
        return Ok(());
    };
    if free < size * 2 {
        return Err(laravel::Error::msg(format!(
            "yedek için boş alan yetersiz: {} MB gerekli, {} MB boş",
            size * 2 / 1_000_000,
            free / 1_000_000
        )));
    }
    Ok(())
}

/// What SQLite finds wrong with a copy; empty when it is sound.
async fn integrity_problems(conn: &db::Connection) -> laravel::Result<Vec<String>> {
    let mut problems: Vec<String> = db::query!(conn, "PRAGMA integrity_check")
        .select_as::<String>()
        .await?
        .into_iter()
        .filter(|line| line != "ok")
        .collect();
    let orphans = db::query!(conn, "PRAGMA foreign_key_check").select().await?;
    if !orphans.is_empty() {
        let table: String = orphans[0].try_get("table")?;
        problems.push(format!("foreign_key_check: {} satır, ilki {table}", orphans.len()));
    }
    Ok(problems)
}

/// When the last backup of this node finished (Unix ms), from the audit chain.
pub async fn last_success() -> laravel::Result<Option<i64>> {
    Ok(
        db::query!("SELECT MAX(at) FROM audit_events WHERE type = 'backup.created'")
            .scalar::<Option<i64>>()
            .await?
            .flatten(),
    )
}

fn remove_sqlite(path: &Path) {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

/// `backup:create`: returns the number of bytes written to `out`.
pub async fn create(manager: &DatabaseManager, secret: &[u8], out: &Path) -> laravel::Result<usize> {
    let _lock = lock_backups().await?;
    remove_copies();
    check_space(&database_path()?)?;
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
            // Not backed up: read receipts (short-lived communication metadata, ADR 0003 ek), panel
            // sessions (address and browser of the administrator), login counters and challenges. A
            // table may be absent in the database of an older release (pre-migrate backup).
            for (table, sql) in [
                ("message_reads", "DELETE FROM message_reads"),
                ("sessions", "DELETE FROM sessions"),
                ("login_failures", "DELETE FROM login_failures"),
                ("challenges", "DELETE FROM challenges"),
            ] {
                let exists = db::query!(
                    conn,
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = {table}"
                )
                .scalar::<i64>()
                .await?;
                if exists == Some(1) {
                    conn.query(sql).delete().await?;
                }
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
            let problems = integrity_problems(&conn).await?;
            if !problems.is_empty() {
                return Err(laravel::Error::msg(format!(
                    "veritabanı bozuk, yedek yazılmadı: {}",
                    problems.join("; ")
                )));
            }
        }
        let size = std::fs::metadata(&copy)?.len() as usize;
        let mut buffer = Vec::with_capacity(HEADER_LEN + size + TAG_LEN);
        buffer.resize(HEADER_LEN, 0);
        std::fs::File::open(&copy)?.read_to_end(&mut buffer)?;
        let sealed = seal_in_place(MAGIC, secret, buffer)?;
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

/// Withdraw every access the backup `copy` would grant, because revocations made after the backup
/// are not in it: sessions and refresh tokens end, unused enrollment codes and service keys stop
/// working, and active devices go back to PENDING. A device keeps its keys and certificate, so the
/// administrator's fingerprint comparison alone brings it back. Administrators use their browser
/// certificate, which no device state affects. Runs on databases of older releases too: only
/// tables of the first migration.
///
/// Also leaves the marker for [`finish_restore`] in the copy: it takes effect with the very rename
/// that puts the copy in place. A copy that fails the integrity check goes on only with `force`.
async fn prepare_copy(manager: &DatabaseManager, copy: &Path, force: bool) -> laravel::Result<RestoreReport> {
    let conn = manager.connect(ConnectionConfig::new(sqlite_url(copy)))?;
    // Changes must be in the main file, the only one that is moved into place.
    db::query!(conn, "PRAGMA journal_mode = DELETE").select().await?;
    let integrity_problems = integrity_problems(&conn).await?;
    if !integrity_problems.is_empty() && !force {
        return Err(laravel::Error::msg(format!(
            "yedekteki veritabanı bozuk: {}. Elinizde başka yedek yoksa --force ile yükleyin",
            integrity_problems.join("; ")
        )));
    }
    let now = now_ms();
    let backup_last_seq = db::query!(conn, "SELECT COALESCE(MAX(seq), 0) FROM audit_events")
        .scalar::<i64>()
        .await?
        .unwrap_or(0);
    db::query!(
        conn,
        "CREATE TABLE IF NOT EXISTS restore_pending (id INTEGER PRIMARY KEY CHECK (id = 1), last_seq INTEGER NOT NULL, restored_at INTEGER NOT NULL)"
    )
    .statement()
    .await?;
    db::query!(
        conn,
        "INSERT OR REPLACE INTO restore_pending (id, last_seq, restored_at) VALUES (1, {backup_last_seq}, {now})"
    )
    .insert()
    .await?;
    let report = RestoreReport {
        backup_last_seq,
        integrity_problems,
        devices_pending: db::query!(
            conn,
            "UPDATE devices SET status = 'PENDING', approved_at = NULL, approved_by = NULL WHERE status = 'ACTIVE'"
        )
        .update()
        .await?,
        service_keys_revoked: db::query!(
            conn,
            "UPDATE service_keys SET revoked_at = {now} WHERE revoked_at IS NULL"
        )
        .update()
        .await?,
        enrollment_codes_expired: db::query!(
            conn,
            "UPDATE enrollments SET expires_at = {now} WHERE used_at IS NULL AND expires_at > {now}"
        )
        .update()
        .await?,
        sessions_revoked: db::query!(
            conn,
            "UPDATE auth_sessions SET revoked_at = {now}, revoke_reason = 'RESTORED' WHERE revoked_at IS NULL"
        )
        .update()
        .await?,
        refresh_tokens_removed: db::query!(conn, "DELETE FROM refresh_tokens").delete().await?,
        active_admins: db::query!(
            conn,
            "SELECT username FROM users WHERE status = 'ACTIVE' AND roles LIKE '%\"ADMIN\"%'
             AND admin_cert_fingerprint IS NOT NULL ORDER BY username"
        )
        .select_as::<String>()
        .await?,
        ..Default::default()
    };
    db::query!(conn, "DELETE FROM sessions").delete().await?;
    Ok(report)
}

/// `backup:restore`: replace the database with the backup and apply the restore rules.
pub async fn restore(
    manager: &DatabaseManager,
    secret: &[u8],
    input: &Path,
    force: bool,
) -> laravel::Result<RestoreReport> {
    let mut report = replace_with_backup(manager, secret, input, force).await?;
    if let Some((failed, marked)) = finish_restore().await? {
        (report.transfers_failed, report.messages_marked) = (failed, marked);
    }
    report.pending_migrations = crate::app::pending_migrations().await?;
    crate::transfers::cleanup::reconcile()
        .await
        .map_err(laravel::Error::from)?;
    Ok(report)
}

/// The first half of [`restore`]: from here on the backup is the node's database, marked as
/// unfinished until [`finish_restore`].
pub async fn replace_with_backup(
    manager: &DatabaseManager,
    secret: &[u8],
    input: &Path,
    force: bool,
) -> laravel::Result<RestoreReport> {
    let plain = open_owned(secret, std::fs::read(input)?)?;
    if !plain.starts_with(b"SQLite format 3\0") {
        return Err(laravel::Error::msg("yedeğin içinde veritabanı yok"));
    }
    let db_path = database_path()?;
    // Beside the database, not in the data directory: a rename is atomic only within one filesystem.
    let staged = PathBuf::from(format!("{}.restore-{}", db_path.display(), uuid::Uuid::new_v4()));
    // Plain copies of an interrupted restore; the writer lock keeps a second one out.
    if let (Some(dir), Some(name)) = (db_path.parent(), db_path.file_name()) {
        let prefix = format!("{}.restore-", name.to_string_lossy());
        remove_matching(dir, |name| name.starts_with(&prefix));
    }
    let swapped = async {
        guide_pki::write_file(&staged, &plain, 0o600)?;
        drop(plain);
        let report = prepare_copy(manager, &staged, force).await?;
        replace_database(&staged, &db_path)?;
        Ok::<_, laravel::Error>(report)
    }
    .await;
    if swapped.is_err() {
        // Never leave the decrypted copy behind (`write_file` stages into `.tmp`).
        remove_sqlite(&staged);
        let _ = std::fs::remove_file(staged.with_extension("tmp"));
    }
    swapped
}

/// The second half of a restore, also run by `serve` at start-up: when the database still carries
/// the marker, fail the work whose content is not in the backup, move the checkpoint files of the
/// replaced log aside, record the restore, and remove the marker. Repeating any of it is harmless.
/// Returns (transfers failed, messages marked), or `None` when there was nothing to finish.
pub async fn finish_restore() -> laravel::Result<Option<(u64, u64)>> {
    let marked = db::query!("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'restore_pending'")
        .scalar::<i64>()
        .await?;
    if marked != Some(1) {
        return Ok(None);
    }
    let marker = db::query!("SELECT last_seq, restored_at FROM restore_pending WHERE id = 1")
        .select_one()
        .await?;
    let (last_seq, restored_at) = match marker {
        Some(row) => (row.try_get::<i64>("last_seq")?, row.try_get::<i64>("restored_at")?),
        None => (0, now_ms()),
    };
    let failed = crate::transfers::cleanup::fail_restored_transfers()
        .await
        .map_err(laravel::Error::from)?;
    // The restored log goes on from an older number and would overwrite files of the same name.
    set_checkpoints_aside(&iso(restored_at).replace([':', '.'], ""))?;
    let now = now_ms();
    let reason = format!("RESTORED_WITHOUT_DATA seq {last_seq}");
    let messages = tx(async |_| {
        let messages = db::query!(
            "UPDATE messages SET body = NULL, purged_at = {now}, purge_reason = 'RESTORED_WITHOUT_DATA' WHERE purged_at IS NULL"
        )
        .update()
        .await?;
        db::query!("UPDATE envelopes SET purged_at = COALESCE(purged_at, {now})")
            .update()
            .await?;
        audit::append(Event::new("backup.restored").reason(reason.as_str())).await?;
        audit::append(Event::new("backup.access_withdrawn").reason("DEVICES_PENDING")).await?;
        db::query!("DROP TABLE restore_pending").statement().await?;
        Ok(messages)
    })
    .await
    .map_err(laravel::Error::from)?;
    Ok(Some((failed, messages)))
}

/// Move `<data_dir>/checkpoints/*.json` to `checkpoints/onceki-<stamp>/`; only files directly in the
/// directory are read as checkpoints.
fn set_checkpoints_aside(stamp: &str) -> std::io::Result<()> {
    let dir = data_dir().join("checkpoints");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Ok(());
    };
    let aside = dir.join(format!("onceki-{stamp}"));
    for file in entries.flatten().map(|e| e.path()) {
        if file.extension().is_some_and(|x| x == "json")
            && let Some(name) = file.file_name()
        {
            std::fs::create_dir_all(&aside)?;
            std::fs::rename(&file, aside.join(name))?;
        }
    }
    Ok(())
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

    /// The bytes earlier versions wrote: header, then ciphertext and tag from the one-shot call.
    #[test]
    fn a_backup_of_an_earlier_version_opens() {
        use aes_gcm::aead::{Aead, Payload};
        let (secret, plain) = ([9u8; 32], b"SQLite format 3\0 eski yedek".as_slice());
        let mut old = Vec::new();
        old.extend_from_slice(MAGIC);
        old.push(KIND_RAW);
        old.extend_from_slice(&[1; 16]);
        old.extend_from_slice(&[2; 12]);
        let sealed = Aes256Gcm::new_from_slice(&secret)
            .unwrap()
            .encrypt(&Nonce::from([2; 12]), Payload { msg: plain, aad: &old })
            .unwrap();
        old.extend_from_slice(&sealed);
        assert_eq!(open(&secret, &old).unwrap(), plain);
        old[9] ^= 1;
        assert!(open(&secret, &old).is_err(), "the header is authenticated");
        let new = seal(&secret, plain).unwrap();
        assert_eq!(new.len(), HEADER_LEN + plain.len() + TAG_LEN);
        assert_eq!(open(&secret, &new).unwrap(), plain);
        assert!(open_archive(&secret, &new).is_err());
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
