//! Private files, atomic writes, free-space checks.

use std::fs::{File, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use crate::error::{ClientError, Result};

/// Create a new file with mode 0600; fails if it exists.
///
/// Windows: no POSIX mode; the file inherits its directory's ACL. Profile/spool/sidecar
/// files live under the user profile (default ACL: user, SYSTEM, Administrators). The
/// plaintext `.part` temp file lives in the user-chosen destination directory and gets
/// that directory's ACL, as the published file will. No explicit DACL is set (see
/// docs/desktop/p2p.md, "Windows").
pub fn create_private(path: &Path) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    o.mode(0o600);
    o.open(path)
}

/// Open (or create) a private file for read/write without truncating it, mode 0600.
pub fn open_private_rw(path: &Path) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    o.mode(0o600);
    o.open(path)
}

/// Create a directory (and parents) with mode 0700.
pub fn private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Persist directory entries. Windows cannot open a directory handle via `File::open`;
/// NTFS journals metadata (rename/link) itself, so this is a no-op there.
pub fn fsync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Atomic replace of a small state file (tmp + fsync + rename + dir fsync), mode 0600.
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("f"),
        uuid::Uuid::new_v4()
    ));
    let written = create_private(&tmp)
        .and_then(|mut f| f.write_all(data).and_then(|()| f.sync_all()))
        .and_then(|()| std::fs::rename(&tmp, path));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    fsync_dir(dir)
}

/// Free bytes available to this user on the file system holding `path`.
#[cfg(unix)]
pub fn free_space(path: &Path) -> Result<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| ClientError::Other("yol geçersiz".into()))?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: valid C string and out-pointer.
    let rc = unsafe { libc::statvfs(c.as_ptr(), &mut st) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(st.f_bavail as u64 * st.f_frsize as u64)
}

/// Free bytes available to this user (quota-aware) via `GetDiskFreeSpaceExW`.
#[cfg(windows)]
pub fn free_space(path: &Path) -> Result<u64> {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut avail: u64 = 0;
    // SAFETY: NUL-terminated wide string and valid out-pointer; other outputs may be null.
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut avail,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(avail)
}

pub fn ensure_space(dir: &Path, needed: u64) -> Result<()> {
    let free = free_space(dir)?;
    // Keep 10% headroom on top of the need.
    let want = needed.saturating_add(needed / 10).saturating_add(16 * 1024 * 1024);
    if free < want {
        return Err(ClientError::NoSpace { needed: want, free });
    }
    Ok(())
}

pub fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .expect("rfc3339")
}

pub fn parse_rfc3339(s: &str) -> Option<time::OffsetDateTime> {
    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()
}
