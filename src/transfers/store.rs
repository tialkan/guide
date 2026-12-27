//! Encrypted chunk object store on local disk. Object keys are server-generated; client-supplied
//! names never become paths. Writes go temp file → fsync → atomic rename → directory fsync.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::services::support::{data_dir, new_id};

pub fn objects_dir() -> PathBuf {
    data_dir().join("queue").join("objects")
}

pub fn tmp_dir() -> PathBuf {
    data_dir().join("queue").join("tmp")
}

fn object_path(key: &str) -> Option<PathBuf> {
    let valid = key.split('/').count() == 2
        && key
            .split('/')
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_hexdigit() || c == '-'));
    valid.then(|| objects_dir().join(key))
}

/// The object key of a chunk. It follows from the content, so storing the same chunk twice writes
/// the same file and no attempt leaves a second one behind.
pub fn chunk_key(transfer: &str, index: u64, bytes: &[u8]) -> String {
    let digest: String = Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect();
    format!("{transfer}/{index}-{digest}")
}

/// Durably store `bytes` under `key`.
pub fn put(key: &str, bytes: &[u8]) -> std::io::Result<()> {
    let path = object_path(key).ok_or_else(|| std::io::Error::other("invalid object key"))?;
    let parent = path.parent().expect("object has a parent");
    fs::create_dir_all(parent)?;
    fs::create_dir_all(tmp_dir())?;
    let tmp = tmp_dir().join(new_id());
    let write = || {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()
    };
    // A full disk must not keep the half-written file either.
    if let Err(error) = write().and_then(|()| fs::rename(&tmp, &path)) {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    sync_dir(parent)?;
    Ok(())
}

pub fn get(key: &str) -> std::io::Result<Vec<u8>> {
    fs::read(object_path(key).ok_or_else(|| std::io::Error::other("invalid object key"))?)
}

pub fn exists(key: &str) -> bool {
    object_path(key).is_some_and(|p| p.is_file())
}

/// Remove an object; Ok(true) once it is verifiably gone.
pub fn remove(key: &str) -> std::io::Result<bool> {
    let Some(path) = object_path(key) else { return Ok(false) };
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    if let Some(parent) = path.parent() {
        sync_dir(parent).ok();
    }
    Ok(!path.exists())
}

/// Remove a transfer's object directory once empty (or forcibly with leftovers). Returns bytes freed.
pub fn remove_transfer_dir(transfer: &str) -> std::io::Result<u64> {
    let dir = objects_dir().join(transfer);
    if !dir.starts_with(objects_dir()) || transfer.contains('/') || transfer.contains("..") {
        return Ok(0);
    }
    let mut freed = 0;
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten() {
            freed += entry.metadata().map(|m| m.len()).unwrap_or(0);
            fs::remove_file(entry.path())?;
        }
    }
    let _ = fs::remove_dir(&dir);
    if dir.exists() {
        Err(std::io::Error::other("object directory still present"))
    } else {
        Ok(freed)
    }
}

/// Every stored object key (for reconciliation).
pub fn all_keys() -> Vec<String> {
    let mut keys = Vec::new();
    let Ok(dirs) = fs::read_dir(objects_dir()) else {
        return keys;
    };
    for dir in dirs.flatten() {
        let name = dir.file_name().to_string_lossy().to_string();
        if let Ok(files) = fs::read_dir(dir.path()) {
            for file in files.flatten() {
                keys.push(format!("{name}/{}", file.file_name().to_string_lossy()));
            }
        }
    }
    keys
}

/// Remove abandoned temporary files. Returns how many were removed.
pub fn clear_tmp() -> usize {
    let Ok(entries) = fs::read_dir(tmp_dir()) else { return 0 };
    entries.flatten().filter(|e| fs::remove_file(e.path()).is_ok()).count()
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// (total, available) bytes of the filesystem holding the queue.
pub fn disk_space() -> Option<(u64, u64)> {
    let dir = data_dir();
    fs::create_dir_all(&dir).ok()?;
    space_at(&dir)
}

/// (total, available) bytes of the filesystem holding the existing path `dir`.
pub fn space_at(dir: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: valid NUL-terminated path and an out-pointer to a zeroed struct...
        if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
            return None;
        }
        let frsize = stat.f_frsize as u64;
        Some((stat.f_blocks as u64 * frsize, stat.f_bavail as u64 * frsize))
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}
