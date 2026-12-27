//! Single writer per data directory (guide section 9 "İki düğüm", 6.2 WAL on local disk).
//!
//! `serve`, `migrate*` and `backup:restore` take an exclusive OS file lock (`flock`) on
//! `<data_dir>/edge.lock` for the whole process lifetime. A second writer on the same data
//! directory is refused at startup with the holder's node id and PID. The lock dies with the
//! process (also on `kill -9`), so a stale file never blocks a restart: only the lock counts,
//! never the file's existence. Read-only and one-shot maintenance commands (`guide:cleanup`,
//! `audit:*`, `admin:*`, `backup:create`) do not take it; SQLite's own locking covers them.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const LOCK_FILE: &str = "edge.lock";

/// Commands that write the node's state and must be the only writer.
pub fn command_needs_lock(command: &str) -> bool {
    command == "serve" || command == "migrate" || command.starts_with("migrate:") || command == "backup:restore"
}

/// A held lock; dropping it (or process exit) releases it.
#[derive(Debug)]
pub struct NodeLock {
    file: File,
    path: PathBuf,
}

impl NodeLock {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for NodeLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Try to take the lock in `data_dir`. The file is opened without truncation, locked, and
/// only then rewritten with `nodeId` and `pid`, so a refused process never clobbers the
/// holder's identity.
pub fn acquire(data_dir: &Path, node_id: &str) -> Result<NodeLock, String> {
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("veri dizini oluşturulamadı ({}): {e}", data_dir.display()))?;
    let path = data_dir.join(LOCK_FILE);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| format!("kilit dosyası açılamadı ({}): {e}", path.display()))?;
    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            let mut holder = String::new();
            let _ = file.read_to_string(&mut holder);
            let holder = holder.split_whitespace().collect::<Vec<_>>().join(" ");
            return Err(format!(
                "veri dizini başka bir yazıcı tarafından kilitli ({}; sahip: {}). Aynı veri dizininde ikinci bir serve/migrate çalıştırılamaz (kılavuz 9: tek yazıcı).",
                path.display(),
                if holder.is_empty() { "bilinmiyor" } else { &holder }
            ));
        }
        Err(TryLockError::Error(e)) => return Err(format!("kilit alınamadı ({}): {e}", path.display())),
    }
    let body = format!("nodeId={node_id}\npid={}\n", std::process::id());
    file.set_len(0)
        .and_then(|_| file.seek(SeekFrom::Start(0)).map(|_| ()))
        .and_then(|_| file.write_all(body.as_bytes()))
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("kilit dosyası yazılamadı: {e}"))?;
    Ok(NodeLock { file, path })
}

/// Held while `backup:create` keeps its plain copy in `<data_dir>/tmp`; beside that directory, not
/// in it, because the directory is empty between two backups.
pub const BACKUP_LOCK_FILE: &str = "backup.lock";

/// Held while an audit period is closed: `serve` and `guide:cleanup` may reach the same one.
pub const ARCHIVE_LOCK_FILE: &str = "audit-archive.lock";

/// The backup lock, or `None` while another backup holds it. Released on drop and process exit.
pub fn try_backup_lock(data_dir: &Path) -> std::io::Result<Option<File>> {
    try_lock(data_dir, BACKUP_LOCK_FILE)
}

/// As [`try_backup_lock`], for the job that `name` stands for.
pub fn try_lock(data_dir: &Path, name: &str) -> std::io::Result<Option<File>> {
    std::fs::create_dir_all(data_dir)?;
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(data_dir.join(name))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

static HELD: OnceLock<NodeLock> = OnceLock::new();

/// Boot hook: when this process is the `guide-edge` binary running a writer command, take the
/// lock and keep it until exit. Test harnesses (other executables) are never affected.
pub fn hold_for_process() -> laravel::Result<()> {
    let mut args = std::env::args();
    let exe = args.next().unwrap_or_default();
    let is_edge = Path::new(&exe).file_stem().is_some_and(|s| s == "guide-edge");
    let Some(command) = args.find(|a| !a.starts_with('-')) else {
        return Ok(());
    };
    if !is_edge || !command_needs_lock(&command) {
        return Ok(());
    }
    let guide = crate::config::guide::Guide::current();
    let lock = acquire(&guide.data_dir(), &guide.node_id()).map_err(laravel::Error::msg)?;
    let _ = HELD.set(lock);
    Ok(())
}

/// Read the holder line (`nodeId=… pid=…`) of a lock file, for diagnostics and tests.
pub fn holder(data_dir: &Path) -> Option<String> {
    std::fs::read_to_string(data_dir.join(LOCK_FILE)).ok()
}
